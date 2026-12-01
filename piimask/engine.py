"""脱敏引擎：候选区间收集 -> 优先级调度 -> 占位符替换 / 还原 / 残留审计。"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

from . import places, rules
from .rules import Span, priority_of
from .segmenter import is_common_non_name, is_word_aligned, pos_tokenize
from .vault import Vault

# 占位符匹配：宽容对待模型可能造成的“变形”（多空格、全角括号、单层方括号、转义反斜杠）
_OPEN2 = r"(?:\\?\[\s*\\?\[|【|〔|［\s*［)"
_CLOSE2 = r"(?:\\?\]\s*\\?\]|】|〕|］\s*］)"
TOKEN_RE = re.compile(
    _OPEN2 + r"\s*([A-Za-z][A-Za-z0-9]{0,15})\s*[_\-]\s*(\d{1,6})\s*" + _CLOSE2
)
# 模型把双层方括号改成单层的兜底
TOKEN_SINGLE_RE = re.compile(
    r"(?<![A-Za-z0-9])\[\s*([A-Za-z][A-Za-z0-9]{0,15})\s*[_\-]\s*(\d{1,6})\s*\]"
)

# 残留审计用的“宽松”规则：不校验校验位，只用于发现“可能没脱干净”的痕迹
_AUDIT_ALNUM = re.compile(r"(?<![\dA-Za-z])([0-9A-Za-z]{11,19})(?![\dA-Za-z])")
_AUDIT_EMAIL = re.compile(r"[A-Za-z0-9_.%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")


def iter_tokens(text: str):
    """遍历文本中所有占位符（含宽容匹配到的变形写法），保证区间互不重叠。"""
    double = list(TOKEN_RE.finditer(text))
    yield from double
    spans = [(m.start(), m.end()) for m in double]
    for m in TOKEN_SINGLE_RE.finditer(text):
        s, e = m.span()
        if any(s < de and e > ds for ds, de in spans):
            continue  # 已经在 [[X_1]] 内部，跳过
        yield m


def count_tokens(text: str) -> int:
    return sum(1 for _ in iter_tokens(text))


@dataclass
class MaskItem:
    type: str
    token: str
    count: int = 1


@dataclass
class MaskResult:
    text: str
    items: List[MaskItem] = field(default_factory=list)

    @property
    def total(self) -> int:
        return sum(i.count for i in self.items)


def resolve_spans(spans: Sequence[Span], text_len: int = 0) -> List[Span]:
    """按“优先级高 -> 长度长 -> 位置靠前”贪心选择互不重叠的区间。

    用 bytearray 标记已占用位置，避免大量区间时 O(n²) 的插入开销。
    """
    if not spans:
        return []
    seen = set()
    uniq: List[Span] = []
    for s in spans:
        key = (s[0], s[1], s[2])
        if key in seen:
            continue
        seen.add(key)
        uniq.append(s)
    uniq.sort(key=lambda s: (-priority_of(s[2]), -(s[1] - s[0]), s[0]))

    if text_len <= 0:
        text_len = max(s[1] for s in uniq)
    occupied = bytearray(text_len)
    chosen: List[Span] = []
    for s in uniq:
        start, end = s[0], s[1]
        if start < 0 or end > text_len:
            continue
        if occupied.find(1, start, end) == -1:
            occupied[start:end] = b"\x01" * (end - start)
            chosen.append(s)
    chosen.sort(key=lambda s: (s[0], s[1]))
    return chosen


_LiteralIndex = Dict[str, Tuple[Tuple[int, ...], set[str]]]


def _build_literal_index(term_to_type: Dict[str, str]) -> _LiteralIndex:
    """按首字分桶预构建字面量长度与集合索引，供大文档/表格 O(1) 复用。"""
    if not term_to_type:
        return {}
    raw: Dict[str, set[str]] = {}
    for term in term_to_type:
        if not term or rules.is_token(term):
            continue
        raw.setdefault(term[0], set()).add(term)
    if not raw:
        return {}
    return {
        ch: (tuple(sorted({len(w) for w in words}, reverse=True)), words)
        for ch, words in raw.items()
    }


def _scan_literal_index(
    text: str,
    index: _LiteralIndex,
    term_to_type: Dict[str, str],
    require_word_boundary: bool = False,
) -> List[Span]:
    """使用预构建索引执行字面量扫描，自动避开文本中已有的占位符区间。"""
    if not text or not index or not term_to_type:
        return []

    n = len(text)
    if "[[" not in text and "[" not in text and "【" not in text and "〔" not in text and "［" not in text:
        protected = None
    else:
        protected = bytearray(n)
        for m in iter_tokens(text):
            s, e = m.span()
            if 0 <= s < e <= n:
                protected[s:e] = b"\x01" * (e - s)

    out: List[Span] = []
    i = 0
    while i < n:
        if protected is not None and protected[i]:
            i += 1
            continue
        bucket = index.get(text[i])
        if bucket is not None:
            lengths, words = bucket
            matched = 0
            for length in lengths:
                end = i + length
                if end <= n and (protected is None or protected.find(1, i, end) == -1):
                    sub = text[i:end]
                    if sub in words and (not require_word_boundary or is_word_aligned(text, i, end)):
                        out.append((i, end, term_to_type[sub]))
                        matched = length
                        break
            if matched:
                i += matched
                continue
        i += 1
    return out


def _find_literal_bucket(
    text: str, term_to_type: Dict[str, str], require_word_boundary: bool = False
) -> List[Span]:
    """按首字分桶的最长匹配字面量扫描，自动避开文本中已有的占位符区间。"""
    if not text or not term_to_type:
        return []
    index = _build_literal_index(term_to_type)
    return _scan_literal_index(text, index, term_to_type, require_word_boundary=require_word_boundary)


_VAULT_ALWAYS_TYPES = frozenset({
    "CUSTOM", "IDCARD", "USCC", "TAXNO", "BANKCARD", "PHONE", "TEL", "EMAIL",
    "PASSPORT", "PLATE", "PROPERTY", "LICENSE", "INVOICECODE", "INVOICENO",
    "PROJCODE", "DOCNO", "TAXCODE", "SECRET", "IP", "SOCIAL",
})
_VAULT_LONG_TYPES = frozenset({"ORG", "TAXORG", "BANKNAME", "ADDRESS", "PROJECT"})
_HIGH_SPEC_ALIGN_TYPES = frozenset({"PROJECT", "ORG", "TAXORG", "BANKNAME", "ADDRESS"})
_ADMIN_CHARS_CALIB = set("省市区县州镇乡国")


def _calibrate_rule_and_ner_spans(
    text: str,
    rule_spans: Sequence[Span],
    ner_high_spans: Sequence[Tuple[int, int, str, float]],
) -> List[Span]:
    """规则与高置信 NER 的双向边界协同校准，替代盲目的“长区间通吃”：

    1) 校准 A：当规则 ORG 严格包含高置信 NER ORG（score >= 0.90）且右端对齐、
       规则多出的左前缀不含行政区划与地名（多为“开票方”“方案是由”等角色/叙述词）时，
       采信 NER 的精准左边界；
    2) 校准 B：当高置信 NER ORG 以单字行政区划后缀开头（如“市园林管理处”）且紧邻其左
       恰好被 PLACE 匹配了前序地名（如“嵊州市”），向左合并为完整机构名，避免残留“嵊州”。
    """
    if not ner_high_spans:
        return list(rule_spans)

    ner_org_by_end: Dict[int, List[int]] = {}
    place_by_end: Dict[int, List[int]] = {}
    for ns, ne, nt, sc in ner_high_spans:
        if nt == "ORG" and sc >= 0.90:
            ner_org_by_end.setdefault(ne, []).append(ns)
        elif nt == "PLACE":
            place_by_end.setdefault(ne, []).append(ns)

    calibrated_rules: List[Span] = []
    for rs, re_, rt in rule_spans:
        new_rs = rs
        if rt == "ORG":
            ns_list = ner_org_by_end.get(re_)
            if ns_list:
                for ns in ns_list:
                    if new_rs < ns:
                        extra = text[new_rs:ns]
                        if not extra or len(extra) > 16:
                            continue
                        if any(ch in _ADMIN_CHARS_CALIB for ch in extra) or places.find_places(extra):
                            continue
                        if any(tag == "ns" for _, tag, _, _ in pos_tokenize(extra)):
                            continue
                        new_rs = ns
        calibrated_rules.append((new_rs, re_, rt))
        if rt == "PLACE":
            place_by_end.setdefault(re_, []).append(new_rs)

    calibrated_ner: List[Span] = []
    for ns, ne, nt, _ in ner_high_spans:
        new_ns = ns
        if nt == "ORG" and 0 < ns < len(text) and text[ns] in "省市区县镇乡":
            best_ps = ns
            for target_end in (ns, ns + 1):
                for ps in place_by_end.get(target_end, ()):
                    if ps < best_ps:
                        best_ps = ps
            new_ns = best_ps
        calibrated_ner.append((new_ns, ne, nt))

    return calibrated_rules + calibrated_ner


class Masker:
    def __init__(
        self,
        vault: Vault,
        extra_rules: Sequence = (),
        enabled_types: Optional[Iterable[str]] = None,
        use_ner: bool = False,
        audit_ner: bool = True,
        whitelist: Optional[Iterable[str]] = None,
        blacklist: Optional[Iterable[str]] = None,
        use_vault_terms: bool = False,
        ner_auto_threshold: float = 0.78,
        ner_review_threshold: float = 0.50,
    ) -> None:
        self.vault = vault
        self.extra_rules = list(extra_rules)
        self.enabled = set(enabled_types) if enabled_types else None
        self.use_ner = use_ner
        self.audit_ner = audit_ner
        self.ner_auto_threshold = float(ner_auto_threshold)
        self.ner_review_threshold = float(ner_review_threshold)
        self._pending_ner_alerts: List[Tuple[str, str]] = []
        self._last_ner_ran: bool = False
        if whitelist is not None:
            self.whitelist = {str(w).strip() for w in whitelist if str(w).strip()}
        else:
            try:
                from .whitelist import load_whitelist
                self.whitelist = load_whitelist()
            except Exception:
                self.whitelist = set()
        self.blacklist: set[str] = (
            {str(w).strip() for w in blacklist if str(w).strip()}
            if blacklist is not None
            else set()
        )
        self.use_vault_terms: bool = bool(use_vault_terms)
        self._doc_terms: Dict[str, str] = {}
        self._doc_terms_ver: int = 0
        self._doc_terms_cached_ver: int = -1
        self._doc_terms_index: _LiteralIndex = {}
        self._vterm_cache_key: Optional[Tuple[int, bool]] = None
        self._vterm_map_cache: Dict[str, str] = {}
        self._vterm_index_cache: _LiteralIndex = {}
        self._vexact_cache_len: int = -1
        self._vexact_map_cache: Dict[str, str] = {}
        self._bl_map: Dict[str, str] = {w: "CUSTOM" for w in self.blacklist}
        self._bl_index: _LiteralIndex = _build_literal_index(self._bl_map) if self._bl_map else {}
        self._ner_batch_cache: Optional[Dict[str, List[Tuple[int, int, str, float]]]] = None
        self.whitelisted_hits: List[Tuple[str, str]] = []
        self.restore_stats = {"restored": 0, "missing": 0, "missing_tokens": []}

    def reset_restore_stats(self) -> None:
        self.restore_stats = {"restored": 0, "missing": 0, "missing_tokens": []}

    def set_ner_batch_cache(self, cache: Optional[Dict[str, List[Tuple[int, int, str, float]]]]) -> None:
        """注入批量 NER 预计算缓存（如大 Excel 工作簿场景），加速逐格检测。"""
        self._ner_batch_cache = cache

    def clear_ner_batch_cache(self) -> None:
        self._ner_batch_cache = None

    def _vault_term_map(self) -> Dict[str, str]:
        if not self.use_vault_terms or not getattr(self.vault, "entries", None):
            return {}
        term_map: Dict[str, str] = {}
        for entry in self.vault.entries:
            val = str(entry.get("value") or "").strip()
            ent_type = str(entry.get("type") or "").strip().upper()
            if not ent_type or len(val) < 2 or rules.is_token(val):
                continue
            if val in self.blacklist:
                continue
            if val in self.whitelist:
                continue
            # 仅高专指度词条参与跨句字面回灌，杜绝短姓名/短地名把普通词汇切碎或跨句污染
            if ent_type in _VAULT_ALWAYS_TYPES:
                pass
            elif ent_type in _VAULT_LONG_TYPES:
                if len(val) < 4:
                    continue
            elif ent_type == "PLACE":
                if len(val) < 3 or val[-1] not in "省市区县镇乡州盟旗":
                    continue
            elif ent_type == "NAME":
                if self.use_ner and len(val) <= 3:
                    continue
                if is_common_non_name(val):
                    continue
            else:
                if len(val) < 4:
                    continue
            term_map.setdefault(val, ent_type)
        return term_map

    def _vault_exact_type_map(self) -> Dict[str, str]:
        """返回 Vault 中高专指实体的类型映射（仅用于防止同一词在同一文档分裂为不同类型编号）。"""
        if not getattr(self.vault, "entries", None):
            return {}
        out: Dict[str, str] = {}
        for entry in self.vault.entries:
            val = str(entry.get("value") or "").strip()
            ent_type = str(entry.get("type") or "").strip().upper()
            if len(val) < 3 or ent_type not in _HIGH_SPEC_ALIGN_TYPES or rules.is_token(val):
                continue
            if val in self.blacklist or val in self.whitelist:
                continue
            out.setdefault(val, ent_type)
        return out

    def _vault_term_map_and_index(self) -> Tuple[Dict[str, str], _LiteralIndex]:
        if not self.use_vault_terms or not getattr(self.vault, "entries", None):
            return {}, {}
        key = (len(self.vault.entries), bool(self.use_ner))
        if self._vterm_cache_key != key:
            v_map = self._vault_term_map()
            self._vterm_map_cache = v_map
            self._vterm_index_cache = _build_literal_index(v_map) if v_map else {}
            self._vterm_cache_key = key
        return self._vterm_map_cache, self._vterm_index_cache

    def _vault_exact_type_map_cached(self) -> Dict[str, str]:
        entries = getattr(self.vault, "entries", None)
        if not entries:
            return {}
        cur_len = len(entries)
        if self._vexact_cache_len != cur_len:
            self._vexact_map_cache = self._vault_exact_type_map()
            self._vexact_cache_len = cur_len
        return self._vexact_map_cache

    def _doc_terms_index_cached(self) -> _LiteralIndex:
        if not self._doc_terms:
            return {}
        if self._doc_terms_cached_ver != self._doc_terms_ver:
            self._doc_terms_index = _build_literal_index(self._doc_terms)
            self._doc_terms_cached_ver = self._doc_terms_ver
        return self._doc_terms_index

    def clear_document_terms(self) -> None:
        if self._doc_terms:
            self._doc_terms.clear()
            self._doc_terms_ver += 1

    def register_document_term(self, value: str, ent_type: str) -> None:
        """登记当前文档内明确定义的高专指实体（仅服务于本文件内前后一致性）。"""
        val = str(value or "").strip()
        t = str(ent_type or "").strip().upper()
        if len(val) < 3 or not t or rules.is_token(val) or self.has_tokens(val):
            return
        if val in self.blacklist or val in self.whitelist:
            return
        if val in rules._ORG_GENERIC_EXACT:
            return
        if t == "PROJECT":
            if val.endswith(("项目", "工程")) and len(val) >= 5:
                core = val[:-2].strip()
                if len(core) >= 3 and core not in self.blacklist and core not in self.whitelist:
                    if self._doc_terms.get(core) != "PROJECT":
                        self._doc_terms[core] = "PROJECT"
                        self._doc_terms_ver += 1
                return
            if self._doc_terms.get(val) != "PROJECT":
                self._doc_terms[val] = "PROJECT"
                self._doc_terms_ver += 1
            return
        if val not in self._doc_terms:
            self._doc_terms[val] = t
            self._doc_terms_ver += 1

    def preseed_document_terms(self, text: str) -> None:
        """对单个文档（<= 20 万字）做轻量级强定义实体预收集，解决“前文简称/后文定义”漏脱与类型分裂。"""
        self.clear_document_terms()
        if not text or len(text) > 200_000:
            return
        for s, e, t in rules.find_projects(text):
            self.register_document_term(text[s:e], t)
        for s, e, t in rules.find_tax_orgs(text):
            if e - s >= 5:
                self.register_document_term(text[s:e], t)
        for s, e, t in rules.find_orgs(text):
            if e - s >= 6:
                self.register_document_term(text[s:e], t)

    # -- 检测 -------------------------------------------------------------
    def detect(self, text: str, whole_cells: bool = False) -> List[Span]:
        rule_spans = rules.find_all(text, self.extra_rules, use_ner=False)
        ner_high: List[Tuple[int, int, str, float]] = []
        review_candidates: List[Tuple[int, int, str, float]] = []

        if self.use_ner and text:
            try:
                scored = None
                if self._ner_batch_cache is not None and text in self._ner_batch_cache:
                    self._last_ner_ran = True
                    scored = self._ner_batch_cache[text]
                else:
                    from .ner import NERDetector

                    det = NERDetector.get_instance()
                    if det is not None:
                        self._last_ner_ran = True
                        scored = det.find_scored_spans(text, min_conf=self.ner_review_threshold)
                if scored:
                    for s, e, t, sc in scored:
                        if sc >= self.ner_auto_threshold:
                            ner_high.append((s, e, t, sc))
                        else:
                            review_candidates.append((s, e, t, sc))
            except Exception:
                pass

        spans = _calibrate_rule_and_ner_spans(text, rule_spans, ner_high)

        # 文档级强定义实体回灌 + 同段内 PROJECT 实体就地对齐
        extra_proj_terms: Dict[str, str] = {}
        for s, e, t in rule_spans:
            if t == "PROJECT":
                pval = text[s:e].strip()
                if len(pval) >= 3 and pval not in self.blacklist and pval not in self.whitelist and pval not in self._doc_terms:
                    extra_proj_terms[pval] = "PROJECT"

        if self._doc_terms or extra_proj_terms:
            if extra_proj_terms:
                active_doc_terms = dict(self._doc_terms)
                active_doc_terms.update(extra_proj_terms)
                doc_index = _build_literal_index(active_doc_terms)
            else:
                active_doc_terms = self._doc_terms
                doc_index = self._doc_terms_index_cached()
            rewritten_doc: List[Span] = []
            for s, e, t in spans:
                if t != "CUSTOM":
                    sub = text[s:e]
                    if sub in active_doc_terms:
                        t = active_doc_terms[sub]
                rewritten_doc.append((s, e, t))
            spans = rewritten_doc
            spans.extend(_scan_literal_index(text, doc_index, active_doc_terms, require_word_boundary=True))

        # 即便关闭全局 use_vault_terms，也保持当前文档已入库的高专指词条类型一致（防止 [[PROJECT_1]] vs [[PLACE_3]] 分裂）
        v_type_map = self._vault_exact_type_map_cached()
        if v_type_map:
            spans = [
                (s, e, v_type_map[text[s:e]] if (t != "CUSTOM" and text[s:e] in v_type_map) else t)
                for s, e, t in spans
            ]

        if self._bl_index:
            spans.extend(_scan_literal_index(text, self._bl_index, self._bl_map, require_word_boundary=False))

        if self.use_vault_terms:
            v_map, v_index = self._vault_term_map_and_index()
            if v_map and v_index:
                rewritten: List[Span] = []
                for s, e, t in spans:
                    if t != "CUSTOM":
                        sub = text[s:e]
                        if sub in v_map:
                            t = v_map[sub]
                    rewritten.append((s, e, t))
                spans = rewritten
                spans.extend(_scan_literal_index(text, v_index, v_map, require_word_boundary=True))

        if self.enabled is not None:
            spans = [s for s in spans if s[2] in self.enabled]
        # 跳过已经是占位符的片段（幂等）
        spans = [s for s in spans if not rules.is_token(text[s[0]:s[1]])]

        # 白名单过滤（黑名单优先级高于白名单）：如果片段匹配白名单且不在黑名单中，放行并记录
        if self.whitelist:
            kept_spans: List[Span] = []
            for s in spans:
                val = text[s[0]:s[1]].strip()
                if val in self.whitelist and val not in self.blacklist:
                    self.whitelisted_hits.append((s[2], val))
                else:
                    kept_spans.append(s)
            spans = kept_spans

        chosen = resolve_spans(spans, len(text))

        # Tier 2 中置信度候选收集（供后续 audit_ner_entities 单遍返回，避免二次 ONNX 推理）
        if self.use_ner and self.audit_ner and review_candidates:
            seen_alerts = set(self._pending_ner_alerts)
            for s, e, t, _sc in review_candidates:
                if any(s < ce and e > cs for cs, ce, _ in chosen):
                    continue
                val = text[s:e].strip()
                if len(val) < 2 or rules.is_token(val):
                    continue
                if self.blacklist and val in self.blacklist:
                    continue
                if self.whitelist and val in self.whitelist:
                    continue
                if self.enabled is not None and t not in self.enabled:
                    continue
                pair = (t, val)
                if pair not in seen_alerts:
                    seen_alerts.add(pair)
                    self._pending_ner_alerts.append(pair)

        return chosen

    # -- 脱敏 -------------------------------------------------------------
    def mask_text(self, text: str, stats: Optional[dict] = None) -> MaskResult:
        spans = self.detect(text)
        return self._apply(text, spans, stats)

    def mask_cell(self, text: str, type_: str, stats: Optional[dict] = None) -> MaskResult:
        """整格脱敏：表格里“姓名/身份证”这类列，整格都是隐私。"""
        if not text:
            return MaskResult(text="")
        value = text.strip()
        if not value or rules.is_token(value):
            return MaskResult(text=text)
        if self.whitelist and value in self.whitelist and value not in self.blacklist:
            self.whitelisted_hits.append((type_, value))
            return MaskResult(text=text)

        effective_type = type_
        if self.blacklist and value in self.blacklist:
            effective_type = "CUSTOM"
        elif self.use_vault_terms:
            v_map = self._vault_term_map()
            if value in v_map:
                effective_type = v_map[value]

        token = self.vault.get_or_create(effective_type, value, haystack=text)
        self.vault.bump(token)
        if stats is not None:
            stats[effective_type] = stats.get(effective_type, 0) + 1
        lead = text[: len(text) - len(text.lstrip())]
        trail = text[len(text.rstrip()):]
        return MaskResult(text=f"{lead}{token}{trail}", items=[MaskItem(effective_type, token, 1)])

    def _apply(self, text: str, spans: Sequence[Span], stats: Optional[dict]) -> MaskResult:
        if not spans:
            return MaskResult(text=text)
        out: List[str] = []
        items: List[MaskItem] = []
        pos = 0
        for start, end, type_ in spans:
            if start < pos:
                continue
            out.append(text[pos:start])
            value = text[start:end]
            token = self.vault.get_or_create(type_, value, haystack=text)
            self.vault.bump(token)
            out.append(token)
            items.append(MaskItem(type_, token, 1))
            if stats is not None:
                stats[type_] = stats.get(type_, 0) + 1
            pos = end
        out.append(text[pos:])
        return MaskResult(text="".join(out), items=items)

    def token_for(self, value: str, type_: str, stats: Optional[dict] = None) -> str:
        """为一段原文分配（或复用）占位符。"""
        token = self.vault.get_or_create(type_, value, haystack=value)
        self.vault.bump(token)
        if stats is not None:
            stats[type_] = stats.get(type_, 0) + 1
        return token

    # -- 还原 -------------------------------------------------------------
    def _restore_regex(self, regex: re.Pattern, text: str, annotate: bool = False) -> str:
        def _rep(m: re.Match) -> str:
            type_ = m.group(1).upper()
            n = int(m.group(2))
            value = self.vault.value_of_parts(type_, n)
            if value is None:
                self.restore_stats["missing"] += 1
                if len(self.restore_stats["missing_tokens"]) < 20:
                    self.restore_stats["missing_tokens"].append(m.group(0))
                return m.group(0)
            self.restore_stats["restored"] += 1
            if annotate:
                canonical = f"[[{type_}_{n}]]"
                return f"{value}({canonical})"
            return value

        return regex.sub(_rep, text)

    def restore_text(self, text: str, annotate: bool = False) -> str:
        # 统一单遍 iter_tokens 替换：
        # 1) annotate=True 时避免将 value([[TYPE_1]]) 中的 [[TYPE_1]] 二次替换；
        # 2) annotate=False 时避免未匹配保留的 [[ORG_99]] 被 TOKEN_SINGLE_RE 二次计数为 [ORG_99]；
        # 3) 同步兼容 [[TYPE_1]]、【TYPE_1】、[TYPE_1] 等容错变形且互不重叠。
        spans: List[Tuple[int, int, str, int, str]] = []
        for m in self.iter_tokens(text):
            spans.append((m.start(), m.end(), m.group(1).upper(), int(m.group(2)), m.group(0)))
        spans.sort(key=lambda item: item[0])
        if spans:
            parts: List[str] = []
            pos = 0
            for s, e, type_, n, raw in spans:
                if s < pos:
                    continue
                parts.append(text[pos:s])
                value = self.vault.value_of_parts(type_, n)
                if value is None:
                    self.restore_stats["missing"] += 1
                    if len(self.restore_stats["missing_tokens"]) < 20:
                        self.restore_stats["missing_tokens"].append(raw)
                    parts.append(raw)
                else:
                    self.restore_stats["restored"] += 1
                    if annotate:
                        canonical = f"[[{type_}_{n}]]"
                        if text[:s].endswith(f"{value}(") and text[e:].startswith(")"):
                            parts.append(raw)
                        else:
                            parts.append(f"{value}({canonical})")
                    else:
                        parts.append(value)
                pos = e
            parts.append(text[pos:])
            out = "".join(parts)
        else:
            out = text
        if hasattr(self.vault, "restore_filenames"):
            out = self.vault.restore_filenames(out, annotate=annotate)
        return out

    def has_tokens(self, text: str) -> bool:
        return TOKEN_RE.search(text) is not None or TOKEN_SINGLE_RE.search(text) is not None

    def iter_tokens(self, text: str):
        return iter_tokens(text)

    # -- 残留审计 ---------------------------------------------------------
    def audit(self, text: str) -> List[Tuple[str, str, bool]]:
        """检查脱敏后的文本里是否还有“像隐私”的片段。

        返回 (类型, 片段, 是否高置信)。高置信 = 通过校验位，或本身就是强特征
        （手机号 / 邮箱）。低置信只做提示，不阻断流程。
        """
        found: List[Tuple[str, str, bool]] = []
        for m in _AUDIT_ALNUM.finditer(text):
            s = m.group(1)
            n = len(s)
            type_ = None
            confident = False
            if n == 18 and s.isdigit():
                type_ = "IDCARD"
                confident = rules.id_card_valid(s)
            elif n == 18 and s.isalnum():
                type_ = "USCC" if s[0] in "159Y" else "IDCARD"
                confident = rules.uscc_valid(s.upper())
            elif n == 11 and s.isdigit() and s[0] == "1" and s[1] in "3456789":
                type_, confident = "PHONE", True
            elif 16 <= n <= 19 and s.isdigit():
                type_ = "BANKCARD"
                confident = rules.luhn_ok(s)
            elif n == 15 and s.isdigit():
                type_ = "IDCARD"
                confident = rules.id15_valid(s)
            if type_ is None or (self.enabled is not None and type_ not in self.enabled):
                continue
            found.append((type_, s, confident))
        for m in _AUDIT_EMAIL.finditer(text):
            if self.enabled is None or "EMAIL" in self.enabled:
                found.append(("EMAIL", m.group(0), True))
        return found

    def audit_split(self, text: str) -> Tuple[List[Tuple[str, str]], int]:
        hits = self.audit(text)
        confident = [(t, v) for t, v, c in hits if c]
        suspects = sum(1 for _, _, c in hits if not c)
        return confident, suspects

    def audit_ner_entities(self, text: str, max_chars: int = 50000) -> List[Tuple[str, str]]:
        """返回本地 NER 模型识别出的疑似未脱敏实体列表 [(类型, 文本), ...]。

        - 当 use_ner=True 且本次检测已运行过 NER（_last_ner_ran）时，直接消费 Tier 2 中置信缓存，
          避免对同一文本重复执行 ONNX 推理；
        - 当 use_ner=False 或未预先运行 detect() 时，对脱敏后文本执行单遍 NER 审查。
        """
        if not self.audit_ner or not text:
            self._pending_ner_alerts = []
            self._last_ner_ran = False
            return []

        if self.use_ner and self._last_ner_ran:
            pending = self._pending_ner_alerts
            self._pending_ner_alerts = []
            self._last_ner_ran = False
            hits: List[Tuple[str, str]] = []
            seen: set[Tuple[str, str]] = set()
            for t, val in pending:
                val_clean = val.strip()
                if len(val_clean) < 2 or rules.is_token(val_clean):
                    continue
                if self.blacklist and val_clean in self.blacklist:
                    continue
                if self.whitelist and val_clean in self.whitelist:
                    continue
                if self.enabled is not None and t not in self.enabled:
                    continue
                if val_clean not in text:
                    continue
                pair = (t, val_clean)
                if pair not in seen:
                    seen.add(pair)
                    hits.append(pair)
            return hits

        try:
            from .ner import NERDetector
            det = NERDetector.get_instance()
            if not det:
                return []
            scan_text = text if len(text) <= max_chars else text[:max_chars]
            spans = det.find_spans(scan_text, min_conf=self.ner_review_threshold)
            hits: List[Tuple[str, str]] = []
            for s, e, t in spans:
                val = scan_text[s:e].strip()
                if not rules.is_token(val) and len(val) >= 2:
                    if self.blacklist and val in self.blacklist:
                        continue
                    if self.whitelist and val in self.whitelist:
                        continue
                    if self.enabled is None or t in self.enabled:
                        hits.append((t, val))
            return hits
        except Exception:
            return []
