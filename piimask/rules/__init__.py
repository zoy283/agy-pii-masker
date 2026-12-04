"""隐私识别规则集包入口：聚合各领域规则并提供外部规则装配接口。"""

from __future__ import annotations

import json
import re
from typing import Callable, List, Sequence, Tuple

from ..places import find_places
from .common import (
    CJK,
    PRIORITY,
    TOKEN_LIKE,
    TYPES,
    Span,
    id15_valid,
    id_card_struct_ok,
    id_card_valid,
    is_token,
    luhn_ok,
    priority_of,
    uscc_struct_ok,
    uscc_valid,
)
from .finance_tax import (
    find_bank_names,
    find_doc_numbers,
    find_invoice_numbers,
    find_licenses,
    find_project_codes,
    find_projects,
    find_property_numbers,
    find_tax_codes,
    find_tax_numbers,
    find_tax_orgs,
)
from .org_place import (
    ADDR_LABELS,
    ORG_GENERIC_EXACT,
    ORG_LABELS,
    _ORG_GENERIC_EXACT,
    _is_generic_org,
    _looks_like_org,
    _merge_overlapping,
    _trim_org,
    find_addresses,
    find_orgs,
)
from .personal import (
    COMPOUND_SURNAMES,
    NAME_LABELS,
    SURNAMES,
    _clean_name,
    find_emails,
    find_identifiers,
    find_ips,
    find_names,
    find_passports,
    find_phones,
    find_plates,
    find_secrets,
    find_social,
    find_tels,
    looks_like_name,
)

BUILTIN_FINDERS: Tuple[Callable[[str], List[Span]], ...] = (
    find_secrets,
    find_identifiers,
    find_tax_numbers,
    find_invoice_numbers,
    find_project_codes,
    find_projects,
    find_doc_numbers,
    find_tax_codes,
    find_property_numbers,
    find_licenses,
    find_passports,
    find_emails,
    find_phones,
    find_tels,
    find_plates,
    find_social,
    find_bank_names,
    find_addresses,
    find_orgs,
    find_tax_orgs,
    find_names,
    find_places,
    find_ips,
)


def load_extra_rules(path: str) -> List[Callable[[str], List[Span]]]:
    """加载外部 JSON 规则。"""
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    finders: List[Callable[[str], List[Span]]] = []
    for item in data.get("rules", []):
        name = str(item["name"]).upper()
        label = item.get("label") or name
        if name not in TYPES:
            TYPES[name] = label
            PRIORITY.setdefault(name, int(item.get("priority", 72)))
        rx = re.compile(item["pattern"])

        def _make(rx=rx, name=name):
            def _find(text: str) -> List[Span]:
                return [(m.start(), m.end(), name) for m in rx.finditer(text)]

            return _find

        finders.append(_make())
    return finders


def make_literal_finders(entities: Sequence[Tuple[str, str]]) -> List[Callable[[str], List[Span]]]:
    """为用户交互选定的特定实体词构建精确字面量匹配规则。"""
    by_type: dict[str, list[str]] = {}
    for t, val in entities:
        v = val.strip()
        if v:
            by_type.setdefault(t, []).append(re.escape(v))
    finders: List[Callable[[str], List[Span]]] = []
    for t, words in by_type.items():
        words.sort(key=len, reverse=True)
        rx = re.compile(rf"(?:{'|'.join(words)})")

        def _make_finder(rx=rx, ent_type=t):
            def _find(text: str) -> List[Span]:
                return [(m.start(), m.end(), ent_type) for m in rx.finditer(text)]

            return _find

        finders.append(_make_finder())
    return finders


def find_ner(text: str) -> List[Span]:
    """通过本地 NER 小模型提取自由语境中的裸姓名、机构名、地名。"""
    try:
        from ..ner import NERDetector

        det = NERDetector.get_instance()
        if det:
            return det.find_spans(text)
    except Exception:
        pass
    return []


def find_all(
    text: str,
    extra: Sequence[Callable[[str], List[Span]]] = (),
    use_ner: bool = False,
) -> List[Span]:
    spans: List[Span] = []
    for finder in BUILTIN_FINDERS:
        spans.extend(finder(text))
    for finder in extra:
        spans.extend(finder(text))
    if use_ner:
        spans.extend(find_ner(text))
    return spans


__all__ = [
    "ADDR_LABELS",
    "BUILTIN_FINDERS",
    "CJK",
    "COMPOUND_SURNAMES",
    "NAME_LABELS",
    "ORG_GENERIC_EXACT",
    "ORG_LABELS",
    "PRIORITY",
    "SURNAMES",
    "TOKEN_LIKE",
    "TYPES",
    "Span",
    "find_addresses",
    "find_all",
    "find_bank_names",
    "find_doc_numbers",
    "find_emails",
    "find_identifiers",
    "find_invoice_numbers",
    "find_ips",
    "find_licenses",
    "find_names",
    "find_ner",
    "find_orgs",
    "find_passports",
    "find_phones",
    "find_places",
    "find_plates",
    "find_project_codes",
    "find_projects",
    "find_property_numbers",
    "find_secrets",
    "find_social",
    "find_tax_codes",
    "find_tax_numbers",
    "find_tax_orgs",
    "find_tels",
    "id15_valid",
    "id_card_struct_ok",
    "id_card_valid",
    "is_token",
    "load_extra_rules",
    "looks_like_name",
    "luhn_ok",
    "make_literal_finders",
    "priority_of",
    "uscc_struct_ok",
    "uscc_valid",
]
