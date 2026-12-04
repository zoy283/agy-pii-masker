"""财税、证照、发票、项目与公文文号规则。"""

from __future__ import annotations

import re
from typing import List

from ..segmenter import trim_leading_clauses
from .common import CJK, Span, uscc_valid
from .org_place import ORG_GENERIC_EXACT

_BANK_LABEL_RE = re.compile(r"(?:开户行|开户银行|银行名称|收款银行|开户机构)\s*(?:[:：]\s*|为\s*|[ \t]+)")
_BANK_VALUE_RE = re.compile(rf"[{CJK}A-Za-z0-9（）()·\-/]{{2,50}}")
_BANK_PLACEHOLDERS = frozenset({"见附件", "见附件一", "见附件二", "暂无", "无", "同上", "略", "待补充"})


def find_bank_names(text: str) -> List[Span]:
    out: List[Span] = []
    for m in _BANK_LABEL_RE.finditer(text):
        vm = _BANK_VALUE_RE.match(text, m.end())
        if not vm:
            continue
        val = re.split(r"(?:的|为|是|，|,|。|;|；|\n|账号|户名|地址|电话|手机|税号)", vm.group(0))[0].strip()
        if 2 <= len(val) <= 45 and val not in _BANK_PLACEHOLDERS:
            out.append((m.end(), m.end() + len(val), "BANKNAME"))
    return out


_TAXNO_LABEL_RE = re.compile(r"(?:纳税人识别号|老税号|税号|税务登记号)\s*(?:[:：]\s*|为\s*|是\s*|[ \t]+)")
_TAXNO_VALUE_RE = re.compile(r"([0-9A-Za-z]{15,20})")


def find_tax_numbers(text: str) -> List[Span]:
    out: List[Span] = []
    for m in _TAXNO_LABEL_RE.finditer(text):
        vm = _TAXNO_VALUE_RE.match(text, m.end())
        if not vm:
            continue
        raw = vm.group(1)
        if len(raw) == 18 and uscc_valid(raw):
            continue
        if len(raw) >= 15:
            out.append((vm.start(1), vm.end(1), "TAXNO"))
    return out


_TAXORG_SUFFIX_RE = re.compile(r"(?:税务局|税务所|税务分局|稽查局)")
_TAXORG_LEAD_STOP = set("向在到由经与和及对为是该本此各某其了着主管所级当地的、，。：:")
_TAXORG_GENERIC_PREFIX = frozenset({"省级", "基层", "主管", "主管税务", "市县", "各市县", "第一"})


def find_tax_orgs(text: str) -> List[Span]:
    out: List[Span] = []
    for m in _TAXORG_SUFFIX_RE.finditer(text):
        s, e = m.span()
        if e < len(text) and text[e] in "（(：:":
            continue
        i = s
        while i > 0 and s - i < 36:
            ch = text[i - 1]
            if not (ch.isalnum() or ch in "·（）()"):
                break
            i -= 1
        seg = text[i:s]
        if seg.startswith("*"):
            continue
        for sep_pos in (seg.rfind("及"), seg.rfind("与"), seg.rfind("和"), seg.rfind("、")):
            if sep_pos != -1:
                seg = seg[sep_pos + 1:]
                break
        j = 0
        while j < len(seg) and seg[j] in _TAXORG_LEAD_STOP:
            j += 1
        seg = seg[j:].strip("、，。：:")
        seg = trim_leading_clauses(
            seg,
            extra_stop_words=frozenset({"主管机关", "主管税务机关", "税务机关", "机关", "报送", "并移送", "移送", "向", "请向"}),
        )
        if len(seg) < 2 or seg in _TAXORG_GENERIC_PREFIX or (seg + m.group(0)) in ORG_GENERIC_EXACT:
            continue
        out.append((s - len(seg), e, "TAXORG"))
    return out


_TAXCODE_LABEL_RE = re.compile(
    r"(?:税务机关代码|税务机构代码|税务机关编码|税务代码|税务机关统一代码)\s*(?:[:：]\s*|为\s*)?"
)
_TAXCODE_VALUE_RE = re.compile(r"[0-9A-Z]{6,20}")


def find_tax_codes(text: str) -> List[Span]:
    out: List[Span] = []
    for m in _TAXCODE_LABEL_RE.finditer(text):
        vm = _TAXCODE_VALUE_RE.match(text, m.end())
        if vm:
            out.append((vm.start(), vm.end(), "TAXCODE"))
    return out


_PROPERTY_LABELS = (
    "不动产权证号", "不动产权证书号", "不动产权证明号", "房产证号", "房屋所有权证号",
    "土地使用权证号", "土地证号", "产权证号", "产权证书号", "不动产单元号", "他项权证号",
    "房产编号", "房源编号", "税源编号", "土地编号", "不动产编号",
)
_PROPERTY_LABEL_RE = re.compile(
    r"(?:" + "|".join(sorted(_PROPERTY_LABELS, key=len, reverse=True)) + r")\s*(?:[:：]\s*|为\s*)?"
)
_PROPERTY_VALUE_RE = re.compile(rf"[{CJK}0-9A-Za-z（）()〔〕\-—第号]{{4,40}}")
_PROPERTY_GENERIC_RE = re.compile(
    rf"[{CJK}]{{1,2}}[(（〔]\d{{4}}[)）〕][{CJK}]{{0,12}}不动产权第?\s*\d{{1,12}}\s*号"
)
_PROPERTY_FC_GENERIC_RE = re.compile(
    rf"[{CJK}]{{1,4}}房权证[{CJK}]{{1,6}}字第\s*\d{{3,12}}\s*号"
)
_PROPERTY_CODE_RE = re.compile(r"(?<![0-9A-Za-z])([FT]\d{17})(?![0-9A-Za-z])")
_PROPERTY_NON_PII_PREFIX_RE = re.compile(r"(?:电商订单|物流单|运单|订单|单号)\s*$")


def find_property_numbers(text: str) -> List[Span]:
    out: List[Span] = []
    if "证号" in text or "不动产权" in text or "房产证" in text or "房权证" in text or "编号" in text:
        for m in _PROPERTY_LABEL_RE.finditer(text):
            vm = _PROPERTY_VALUE_RE.match(text, m.end())
            if not vm:
                continue
            val = vm.group(0).rstrip("。，,;；、")
            m_ft = _PROPERTY_CODE_RE.match(val)
            if m_ft:
                val = m_ft.group(1)
            else:
                m_hao = re.search(r"第\s*\d{1,12}\s*号", val)
                if m_hao and m_hao.end() < len(val):
                    val = val[:m_hao.end()]
            if len(val) >= 4 and re.search(r"\d", val):
                out.append((m.end(), m.end() + len(val), "PROPERTY"))
    if "不动产权" in text:
        for m in _PROPERTY_GENERIC_RE.finditer(text):
            out.append((m.start(), m.end(), "PROPERTY"))
    if "房权证" in text:
        for m in _PROPERTY_FC_GENERIC_RE.finditer(text):
            out.append((m.start(), m.end(), "PROPERTY"))
    for m in _PROPERTY_CODE_RE.finditer(text):
        ctx = text[max(0, m.start(1) - 6):m.start(1)]
        if _PROPERTY_NON_PII_PREFIX_RE.search(ctx):
            continue
        out.append((m.start(1), m.end(1), "PROPERTY"))
    return out


_LICENSE_LABEL_RE = re.compile(
    r"(?:许可证号|许可证编号|许可证号码|经营许可证号|营业执照号|营业执照注册号|"
    r"资质证书号|备案号|批准文号)\s*(?:[:：]\s*|为\s*)?"
)
_LICENSE_VALUE_RE = re.compile(rf"[{CJK}0-9A-Za-z\-（）()／/]{{5,32}}")
_LICENSE_GENERIC_RE = re.compile(
    rf"(?:(?:建|地|施|预售|售|规划)字第\s*(?:[0-9A-Za-z\-]{{6,24}}\s*号|\d{{8,20}})"
    rf"|(?:(?![号为])[{CJK}]){{1,2}}售许字[（(〔【]\d{{4}}[）)〕】]第?[0-9A-Za-z\-]{{3,16}}号)"
)
_LICENSE_PERMIT_CTX_RE = re.compile(
    r"(?:编号为|许可证编号[：:]?\s*)([0-9A-Za-z\-]{10,24})(?=\s*(?:建筑工程施工许可证|建设工程规划许可证|建设用地规划许可证|商品房预售许可证))"
)


def find_licenses(text: str) -> List[Span]:
    out: List[Span] = []
    for m in _LICENSE_LABEL_RE.finditer(text):
        vm = _LICENSE_VALUE_RE.match(text, m.end())
        if not vm:
            continue
        val = re.split(r"[，,。;；、\s]", vm.group(0))[0]
        if len(val) >= 5 and re.search(r"\d{4,}", val):
            out.append((vm.start(), vm.start() + len(val), "LICENSE"))
    for m in _LICENSE_GENERIC_RE.finditer(text):
        out.append((m.start(), m.end(), "LICENSE"))
    for m in _LICENSE_PERMIT_CTX_RE.finditer(text):
        out.append((m.start(1), m.end(1), "LICENSE"))
    return out


_INVOICE_CODE_LABEL_RE = re.compile(r"(?:发票代码)\s*(?:[:：]\s*|为\s*)?")
_INVOICE_CODE_VALUE_RE = re.compile(r"\d{10,12}")
_INVOICE_NO_LABEL_RE = re.compile(r"(?:发票号码|发票号|税票号码)\s*(?:[:：]\s*|为\s*)?")
_INVOICE_NO_VALUE_RE = re.compile(r"(?:\d{8,20}|\d{4}(?: \d{4}){4})")


def find_invoice_numbers(text: str) -> List[Span]:
    out: List[Span] = []
    for m in _INVOICE_CODE_LABEL_RE.finditer(text):
        vm = _INVOICE_CODE_VALUE_RE.match(text, m.end())
        if vm:
            out.append((vm.start(), vm.end(), "INVOICECODE"))
    for m in _INVOICE_NO_LABEL_RE.finditer(text):
        vm = _INVOICE_NO_VALUE_RE.match(text, m.end())
        if vm:
            out.append((vm.start(), vm.end(), "INVOICENO"))
    return out


_PROJCODE_LABEL_RE = re.compile(
    r"(?:投资项目代码|项目代码|项目编码|发改立项代码|立项代码)\s*(?:[:：]\s*|为\s*)?"
)
_PROJCODE_VALUE_RE = re.compile(r"[0-9A-Za-z\-—/]{8,40}")
_PROJCODE_RE = re.compile(
    r"(?<![\dA-Za-z])(\d{4}-\d{6}-\d{2}-\d{2}-\d{6}(?:-\d{3})?)(?![\dA-Za-z])"
)


def find_project_codes(text: str) -> List[Span]:
    out: List[Span] = []
    for m in _PROJCODE_LABEL_RE.finditer(text):
        vm = _PROJCODE_VALUE_RE.match(text, m.end())
        if vm:
            out.append((vm.start(), vm.end(), "PROJCODE"))
    for m in _PROJCODE_RE.finditer(text):
        out.append((m.start(1), m.end(1), "PROJCODE"))
    return out


_PROJECT_LABEL_RE = re.compile(
    r"(?:项目名称|工程名称|建设项目名称|用地项目名称)\s*[:：]\s*"
)
_PROJECT_VALUE_RE = re.compile(rf"[{CJK}A-Za-z0-9（）()·\-、]{{2,45}}")
_PROJECT_STOP_RE = re.compile(r"(?:已于|已经|将于|拟于|位于|通过验收|已通过|、$)")


def find_projects(text: str) -> List[Span]:
    out: List[Span] = []
    for m in _PROJECT_LABEL_RE.finditer(text):
        vm = _PROJECT_VALUE_RE.match(text, m.end())
        if vm:
            val = vm.group(0)
            sm = _PROJECT_STOP_RE.search(val)
            if sm:
                val = val[:sm.start()]
            val = val.rstrip("、")
            if len(val) >= 2:
                out.append((vm.start(), vm.start() + len(val), "PROJECT"))
    return out


_DOCNO_TAIL_RE = re.compile(
    rf"[〔\[［【(（]\s*(\d{{4}})\s*[〕\]］】)）]\s*第?\s*(\d{{1,6}})\s*号"
)
_DOCNO_STOP_CHARS = set("，,。;；：:、 \t\r\n（）()《》【】“”\"'号")
_DOCNO_STOP_WORDS = (
    "关于", "按照", "依照", "详见", "送达", "印发", "下发", "收到", "依据", "根据",
    "文号", "编号", "及", "与", "和", "为", "于", "由", "经", "向", "在", "的",
)
_DOCNO_GENERIC_PREFIX = frozenset({
    "合同", "附件", "产品批次", "批次", "条款", "表格", "附表", "协议", "清单",
})
_PUBLIC_NATIONAL_DOCNO_PREFIXES = frozenset({
    "国税发", "国税函", "国税公告", "税总发", "税总函", "税总公告",
    "税总货劳函", "税总纳服发", "税总征科发",
    "财税", "财预", "财会", "财办税", "财企", "财法",
    "国发", "国办发", "国办函",
    "国家税务总局公告", "财政部税务总局公告", "财政部公告",
    "发改价格", "建房", "建市", "建标", "建质",
})


def find_doc_numbers(text: str) -> List[Span]:
    out: List[Span] = []
    for m in _DOCNO_TAIL_RE.finditer(text):
        s = m.start()
        i = s
        while i > 0 and s - i < 18 and text[i - 1] not in _DOCNO_STOP_CHARS:
            i -= 1
        prefix = text[i:s]
        for w in ("关于", "按照", "要求按", "要求", "依照", "详见", "送达", "印发", "下发", "收到", "依据", "根据", "按", "文号", "编号", "及", "与", "和"):
            pos = prefix.rfind(w)
            if pos != -1 and pos + len(w) < len(prefix):
                delta = pos + len(w)
                prefix = prefix[delta:]
                i += delta
        changed = True
        while changed and prefix:
            changed = False
            for w in _DOCNO_STOP_WORDS:
                if prefix.startswith(w) and len(prefix) > len(w):
                    prefix = prefix[len(w):]
                    i += len(w)
                    changed = True
                    break
        if len(prefix) < 2 or prefix in _DOCNO_GENERIC_PREFIX or prefix in _PUBLIC_NATIONAL_DOCNO_PREFIXES:
            continue
        out.append((i, m.end(), "DOCNO"))
    return out
