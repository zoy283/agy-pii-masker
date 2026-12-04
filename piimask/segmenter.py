"""轻量级中文词边界与词法切分模块（基于 jieba 懒加载，无 jieba 时优雅降级）。"""

from __future__ import annotations

import logging
import re
from functools import lru_cache
from typing import FrozenSet, Tuple

CJK_RE = re.compile(r"[\u3400-\u4dbf\u4e00-\u9fff]")

_JIEBA_TRIED = False
_JIEBA = None
_POSSEG = None

# 用于剥离前缀动词/介词/连词/助词的词性集合
_STOP_POS = frozenset({
    "p", "pba", "pbei",      # 介词（根据/由/向/在/从/把/被/对/为/于/往/按/经）
    "c",                     # 连词（和/与/及/并/或/而/但）
    "d",                     # 副词（均/系/都/已/未/不/将/再/才/就）
    "r",                     # 代词（该/本/此/某/各/其/我/你/他/她/它）
    "u", "ud", "ug", "uj", "ul", "uv", "uz",  # 助词（的/地/得/了/着/过）
    "y", "e", "o",           # 语气/叹词
    "m",                     # 数词（注：慎用，只在停用词中保留如“第一/第1”，避免误删“九三学社”）
    "v", "vd", "vf", "vg", "vi", "vl", "vx",  # 动词（注意不含 vn 名动词如“投资/建设/开发”）
})

# 默认前缀停用词（覆盖 jieba 可能标成 n/vn/nr 等的非专名角色/动词）
DEFAULT_LEADING_STOP_WORDS: FrozenSet[str] = frozenset({
    "的", "了", "着", "过", "是", "为", "系", "在", "于", "向", "从", "由", "经",
    "与", "和", "及", "并", "或", "对", "把", "被", "将", "按", "据", "依", "因",
    "该", "本", "此", "各", "某", "其", "这", "那", "每", "全", "已", "未", "不",
    "委托", "起诉", "诉", "签约", "原告", "被告", "第三人", "甲方", "乙方", "丙方",
    "根据", "按照", "依照", "依据", "前往", "报送", "送达", "迁至", "搬迁", "住在",
    "居住", "位于", "坐落", "走访", "巡查", "投保", "开户", "转入", "转给", "汇入",
    "涉及", "提交", "设立", "成立", "入住", "就读", "合作", "合作方", "供应商",
    "采购方", "收款方", "付款方", "购买方", "销售方", "投保公司", "开户行", "主管机关",
    "曾", "任职", "突发", "不适", "移送", "符合", "关于", "印发", "下发", "收到",
    "详见", "参考", "参见", "请", "致", "联系", "代表", "共同", "联合", "以及",
})


def _ensure_jieba() -> bool:
    """懒加载 jieba 与 posseg；不可用时返回 False。"""
    global _JIEBA_TRIED, _JIEBA, _POSSEG
    if _JIEBA_TRIED:
        return _JIEBA is not None
    _JIEBA_TRIED = True
    try:
        import jieba
        import jieba.posseg as pseg

        jieba.setLogLevel(logging.ERROR)
        # 预置高频业务专名后缀/复合词，防止误切
        for w in ("有限公司", "股份有限公司", "有限责任公司", "税务局", "税务所", "稽查局", "营业部"):
            jieba.add_word(w, freq=100000)
        _JIEBA = jieba
        _POSSEG = pseg
        return True
    except Exception:
        _JIEBA = None
        _POSSEG = None
        return False


def is_segmenter_available() -> bool:
    return _ensure_jieba()


def clear_caches() -> None:
    """清空分词器 LRU 缓存，减少常驻进程内存明文滞留。"""
    tokenize_with_offsets.cache_clear()
    word_boundaries.cache_clear()
    pos_tokenize.cache_clear()


def _is_cjk(ch: str) -> bool:
    return bool(ch) and ("\u3400" <= ch <= "\u4dbf" or "\u4e00" <= ch <= "\u9fff")


@lru_cache(maxsize=256)
def tokenize_with_offsets(text: str) -> Tuple[Tuple[str, int, int], ...]:
    """返回 ((word, start, end), ...)；若无 jieba 则按字符降级。"""
    if not text:
        return ()
    if not _ensure_jieba() or _JIEBA is None:
        return tuple((ch, i, i + 1) for i, ch in enumerate(text))
    return tuple((w, s, e) for w, s, e in _JIEBA.tokenize(text, mode="default"))


@lru_cache(maxsize=256)
def word_boundaries(text: str) -> FrozenSet[int]:
    """返回所有合法分词起止偏移集合。"""
    if not text:
        return frozenset({0})
    bounds = {0, len(text)}
    for _, s, e in tokenize_with_offsets(text):
        bounds.add(s)
        bounds.add(e)
    return frozenset(bounds)


def is_word_aligned(text: str, start: int, end: int) -> bool:
    """判断 [start, end) 是否与中文词边界对齐。

    规则：
    - 若左侧紧邻字符为汉字，start 必须位于分词左边界；否则左侧视作自然边界（兼容中英混排）。
    - 若右侧紧邻字符为汉字，end 必须位于分词右边界；否则右侧视作自然边界。
    """
    n = len(text)
    if start < 0 or end > n or start >= end:
        return False
    need_left = start > 0 and _is_cjk(text[start - 1]) and _is_cjk(text[start])
    need_right = end < n and _is_cjk(text[end - 1]) and _is_cjk(text[end])
    if not need_left and not need_right:
        return True
    # 超长文本使用局部窗口分词，保持 O(1) 边界判断开销
    if n > 1024:
        win_start = max(0, start - 32)
        win_end = min(n, end + 32)
        bounds = word_boundaries(text[win_start:win_end])
        local_s = start - win_start
        local_e = end - win_start
        if need_left and local_s not in bounds:
            return False
        if need_right and local_e not in bounds:
            return False
        return True
    bounds = word_boundaries(text)
    if need_left and start not in bounds:
        return False
    if need_right and end not in bounds:
        return False
    return True


@lru_cache(maxsize=256)
def pos_tokenize(text: str) -> Tuple[Tuple[str, str, int, int], ...]:
    """返回 ((word, pos_flag, start, end), ...)。"""
    if not text:
        return ()
    if not _ensure_jieba() or _POSSEG is None:
        return tuple((ch, "x", i, i + 1) for i, ch in enumerate(text))
    out = []
    pos = 0
    for pair in _POSSEG.cut(text):
        w = pair.word
        end = pos + len(w)
        out.append((w, pair.flag, pos, end))
        pos = end
    return tuple(out)


_AMBIGUOUS_COMMON_WORDS: FrozenSet[str] = frozenset({
    "高明", "和平", "光明", "文明", "自由", "民主", "幸福", "平安", "安全",
    "健康", "康复", "自然", "管理组", "项目组", "工作组", "财务部", "人事部",
    "全额", "明确", "费用", "方案", "成果", "关系", "高管", "商家", "项目",
    "文秘", "华东", "华南", "华北", "华中", "西南", "西北", "东北", "常驻",
    "测试", "安排", "应当", "胡说",
})

_NON_NAME_POS = frozenset({
    "n", "nz", "ng", "v", "vn", "vg", "a", "ad", "an", "ag",
    "d", "p", "c", "r", "m", "q", "t", "f", "s", "ns", "nt",
    "b", "z", "zg", "u",
})


def is_common_non_name(word: str) -> bool:
    """判断短词是否明显为普通业务词汇（非人名），用于过滤误脱。"""
    w = (word or "").strip()
    if not w:
        return True
    if w in DEFAULT_LEADING_STOP_WORDS or w in _AMBIGUOUS_COMMON_WORDS:
        return True
    if not _ensure_jieba():
        return False
    tokens = pos_tokenize(w)
    if not tokens:
        return False
    if len(tokens) == 1:
        _, flag, _, _ = tokens[0]
        if flag == "nr":
            return False
        if flag in _NON_NAME_POS:
            return True
    elif all(flag in _NON_NAME_POS for _, flag, _, _ in tokens):
        return True
    return False


def trim_leading_clauses(
    prefix: str,
    extra_stop_words: FrozenSet[str] = frozenset(),
) -> str:
    """利用 jieba 词性与停用词从左向右剥离机构/地名前置动词、介词与角色词。"""
    if not prefix:
        return ""
    stops = DEFAULT_LEADING_STOP_WORDS | extra_stop_words
    tokens = pos_tokenize(prefix)
    cut_idx = 0
    for w, flag, s, e in tokens:
        w_strip = w.strip()
        if not w_strip or w_strip in "、，,.。;；:：()（）[]【】〔〕 \t\r\n":
            cut_idx = e
            continue
        if w_strip in stops:
            cut_idx = e
            continue
        # 若词性为介词/连词/副词/代词/助词/纯动词（且不是机构常见地名/专名），继续剥离
        if flag in _STOP_POS and len(w_strip) <= 3:
            # 防止剥离“中华人民共和国”等字眼
            if w_strip in {"中华", "人民", "中国", "国家"}:
                break
            cut_idx = e
            continue
        # 特殊：如果前面是“原告/被告/甲方/乙方...”之后紧接非专名连接词
        break
    return prefix[cut_idx:]
