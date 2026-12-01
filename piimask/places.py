"""地名识别：全国省市县三级行政区划词库 + 村镇后缀规则 + 本地可扩展词库。

两级策略
--------
1. **内置全国三级词库（`places_data.json`）**：覆盖全国省、地级市、区县（约 3,600 条，
   含省/地级市常用简称，区县保留全称以防通用词误伤）。
   使用按首字分桶的哈希最长匹配索引 + 懒加载，模块导入零开销，扫描复杂度 O(N)。
2. **村镇后缀规则**：`XX村`、`XX社区`、`XX镇`、`XX乡`、`XX街道`（带停用词过滤，
   避免把“城镇”“乡镇”“家乡”“所在街道”当成地名）。

按需扩展地方乡镇/简称：在项目根目录放 `places.json`（JSON 字符串数组），
首次调用 `find_places()` 时会自动合并加载。
"""

from __future__ import annotations

import json
import os
import re
from functools import lru_cache
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from .segmenter import is_word_aligned, trim_leading_clauses

CJK = "\u3400-\u4dbf\u4e00-\u9fff"
Span = Tuple[int, int, str]
_BucketIndex = Dict[str, Tuple[Tuple[int, ...], Set[str]]]

_DATA_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "places_data.json")
_EXTRA_FILE = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "places.json"
)
_PLUGIN_EXTRA_FILE = str(
    Path.home() / ".gemini" / "config" / "plugins" / "pii-masker" / "places.json"
)

# --- 村镇后缀规则 -----------------------------------------------------------

_GENERIC_RE = re.compile(rf"([{CJK}]{{2,8}})(村|社区|镇|乡|街道)")

_NAME_STOP = {
    "农村", "乡村", "城镇", "乡镇", "小城", "家乡", "故乡", "他乡", "异乡", "梦乡",
    "水乡", "山乡", "侨乡", "全村", "本村", "该村", "邻村", "行政", "自然", "新村",
    "小区", "所在", "这条", "那条", "每条", "这个", "那个", "各个", "本地", "当地",
    "一些", "偏僻", "偏远", "开源", "开发者", "地球", "度假", "海边度假", "特色小",
    "工业重", "鱼米之", "返", "下", "回", "繁华", "商业", "步行", "该", "本", "新",
}
_PLACE_LEADING_STOPS = frozenset({
    "迁至", "前往", "住在", "居住", "位于", "坐落", "来到", "到达", "离开",
    "走访", "走访了", "巡查", "巡查了", "经过", "路过", "走过", "考察", "建设",
    "践行", "入住", "活跃", "老街", "管理", "和", "与", "及", "在", "到", "去", "的",
    "这条", "那条", "该", "本", "一个",
})
_QUANT = set("一二三四五六七八九十几每各本全某该这那哪些个条")
_ADMIN_CHARS = set("省市区县州")
_TAIL_STOP = (
    "家乡", "故乡", "他乡", "异乡", "梦乡", "水乡", "山乡", "侨乡",
    "农村", "乡村", "城镇", "乡镇", "返乡", "下乡", "回乡", "鱼米之乡",
    "行政村", "自然村", "示范村", "文明村", "空心村", "中心村", "城中村",
    "地球村", "度假村", "开源社区", "开发者社区", "特色小镇", "工业重镇",
    "繁华街道", "商业街道", "步行街道", "这条街道", "那条街道", "该镇", "邻村", "该村", "本村", "新兴街道",
    "城乡",
)


def _extract_generic_place(match: "re.Match", text: str) -> Optional[Span]:
    raw_name = match.group(1)
    suffix = match.group(2)
    start = match.start(1)
    end = match.end()

    # 排除“住房和城乡建设局”“城乡规划”等把“城乡”误切成“某某乡”
    if suffix == "乡" and (
        raw_name.endswith("城")
        or (end < len(text) and text[end] in "建规统发一居结合")
    ):
        return None

    # 若前缀包含省市区县字，仅截取最后一个行政字之后的部分（如“余杭区仓前” -> “仓前”），
    # 避免误吞前序区县又保证不会因区县先脱敏导致二次脱敏非幂等。
    last_admin = -1
    for idx, ch in enumerate(raw_name):
        if ch in _ADMIN_CHARS:
            last_admin = idx
    if last_admin != -1:
        cut = last_admin + 1
        raw_name = raw_name[cut:]
        start += cut
    if not raw_name:
        return None

    trimmed = trim_leading_clauses(raw_name, extra_stop_words=_PLACE_LEADING_STOPS)
    if len(trimmed) < len(raw_name):
        start += len(raw_name) - len(trimmed)
        raw_name = trimmed
    while raw_name and raw_name[0] in _QUANT:
        raw_name = raw_name[1:]
        start += 1
    if not (2 <= len(raw_name) <= 5):
        return None

    full = raw_name + suffix
    if raw_name in _NAME_STOP or any(w in raw_name for w in ("偏僻", "偏远", "开源", "开发", "地球", "度假", "特色", "重镇", "鱼米", "繁华", "商业", "步行")):
        return None
    if full.endswith(_TAIL_STOP) or full in _TAIL_STOP:
        return None
    if not is_word_aligned(text, start, end):
        return None
    return (start, end, "PLACE")


# --- 懒加载首字分桶最长匹配索引 ---------------------------------------------


def _load_terms() -> Set[str]:
    terms: Set[str] = set()
    candidate_files = [(_DATA_FILE, True), (_EXTRA_FILE, False), (_PLUGIN_EXTRA_FILE, False)]
    env_places = os.environ.get("PII_MASKER_PLACES_PATH", "").strip()
    if env_places:
        candidate_files.append((env_places, False))

    seen_paths: Set[str] = set()
    for fpath, is_builtin in candidate_files:
        if not fpath:
            continue
        norm = os.path.normcase(os.path.abspath(fpath))
        if norm in seen_paths:
            continue
        seen_paths.add(norm)
        if not os.path.isfile(fpath):
            continue
        try:
            with open(fpath, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            if isinstance(data, list):
                for item in data:
                    if isinstance(item, str):
                        val = item.strip()
                        if not (2 <= len(val) <= 16):
                            continue
                        # 内置全国地名库取消 2 字简称的无边界全篇裸扫，仅保留带行政区划后缀的全称
                        if is_builtin and len(val) < 3 and val[-1] not in "省市区县镇乡州盟旗":
                            continue
                        terms.add(val)
        except Exception:
            pass
    return terms


@lru_cache(maxsize=1)
def _get_index() -> _BucketIndex:
    """按首字分桶构建 (降序长度列表, 词集合) 索引，首次调用时懒加载。"""
    raw: Dict[str, Set[str]] = {}
    for term in _load_terms():
        raw.setdefault(term[0], set()).add(term)
    index: _BucketIndex = {}
    for ch, words in raw.items():
        lengths = tuple(sorted({len(w) for w in words}, reverse=True))
        index[ch] = (lengths, words)
    return index


def reload_places() -> None:
    """清空地名索引缓存（修改 places.json 后可调用刷新）。"""
    _get_index.cache_clear()


def find_places(text: str) -> List[Span]:
    out: List[Span] = []
    index = _get_index()
    n = len(text)
    i = 0
    while i < n:
        bucket = index.get(text[i])
        if bucket is not None:
            lengths, words = bucket
            matched = 0
            for length in lengths:
                end = i + length
                if end <= n and text[i:end] in words and is_word_aligned(text, i, end):
                    out.append((i, end, "PLACE"))
                    matched = length
                    break
            if matched:
                i += matched
                continue
        i += 1

    for m in _GENERIC_RE.finditer(text):
        sp = _extract_generic_place(m, text)
        if sp is not None:
            out.append(sp)
    return out
