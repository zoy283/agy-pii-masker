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
from typing import Dict, List, Set, Tuple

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
#
# 规则本身很松（2~4 个汉字 + 村/社区/镇/乡/街道），必须过滤三类误伤：
#   1) 普通词：城镇、乡镇、家乡、水乡、所在街道 …
#   2) 数量/指代词开头：一个乡镇、该村、这条街道 …
#   3) 贪婪匹配吞到前面的行政区划字：嵊州市甘霖镇 → “州市甘霖镇”

_GENERIC_RE = re.compile(rf"([{CJK}]{{2,4}})(村|社区|镇|乡|街道)")

_NAME_STOP = {
    "农村", "乡村", "城镇", "乡镇", "小城", "家乡", "故乡", "他乡", "异乡", "梦乡",
    "水乡", "山乡", "侨乡", "全村", "本村", "该村", "邻村", "行政", "自然", "新村",
    "小区", "所在", "这条", "那条", "每条", "这个", "那个", "各个", "本地", "当地",
    "一些", "偏僻", "偏远",
}
_QUANT = set("一二三四五六七八九十几每各本全某该这那哪些个")
_ADMIN_CHARS = set("省市区县州")
_TAIL_STOP = (
    "家乡", "故乡", "他乡", "异乡", "梦乡", "水乡", "山乡", "侨乡",
    "农村", "乡村", "城镇", "乡镇",
    "行政村", "自然村", "示范村", "文明村", "空心村", "中心村", "城中村",
)


def _generic_ok(match: "re.Match") -> bool:
    name = match.group(1)
    if name in _NAME_STOP:
        return False
    if any(w in name for w in ("偏僻", "偏远")):
        return False
    if name[0] in _QUANT:
        return False
    if any(ch in _ADMIN_CHARS for ch in name):
        return False  # 吞到了前面的省市区县，说明起点不对
    if match.group(0).endswith(_TAIL_STOP):
        return False
    return True


# --- 懒加载首字分桶最长匹配索引 ---------------------------------------------


def _load_terms() -> Set[str]:
    terms: Set[str] = set()
    candidate_files = [_DATA_FILE, _EXTRA_FILE, _PLUGIN_EXTRA_FILE]
    env_places = os.environ.get("PII_MASKER_PLACES_PATH", "").strip()
    if env_places:
        candidate_files.append(env_places)

    seen_paths: Set[str] = set()
    for fpath in candidate_files:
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
                        if 2 <= len(val) <= 16:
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
                if end <= n and text[i:end] in words:
                    out.append((i, end, "PLACE"))
                    matched = length
                    break
            if matched:
                i += matched
                continue
        i += 1

    for m in _GENERIC_RE.finditer(text):
        if _generic_ok(m):
            out.append((m.start(), m.end(), "PLACE"))
    return out
