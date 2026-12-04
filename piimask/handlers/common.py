"""文件处理器公共基础：格式常量、表头/标签分类、字节编码检测、run 偏移回写与审计辅助。"""

from __future__ import annotations

import codecs
import os
import re
import warnings
import zipfile
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Tuple

from ..engine import Masker, consolidate_ner_alerts
from ..office_bridge import LEGACY_OFFICE_MAP
from ..rules import is_token

warnings.filterwarnings("ignore", module="openpyxl")

TEXT_EXTS = {
    ".txt", ".md", ".markdown", ".log", ".json", ".jsonl", ".xml", ".yaml", ".yml",
    ".ini", ".cfg", ".conf", ".properties", ".sql", ".html", ".htm", ".py", ".js",
    ".ts", ".tsx", ".jsx", ".java", ".go", ".rs", ".cs", ".c", ".h", ".cpp", ".ps1",
    ".sh", ".bat", ".tex", ".rst", ".toml", ".env", ".srt", ".vtt",
}
CSV_EXTS = {".csv", ".tsv"}
DOCX_EXTS = {".docx"}
XLSX_EXTS = {".xlsx", ".xlsm"}
PPTX_EXTS = {".pptx"}
PDF_EXTS = {".pdf"}
LEGACY_OFFICE_EXTS = set(LEGACY_OFFICE_MAP.keys())

ALL_EXTS = TEXT_EXTS | CSV_EXTS | DOCX_EXTS | XLSX_EXTS | PPTX_EXTS | PDF_EXTS | LEGACY_OFFICE_EXTS

HEADER_RULES: Tuple[Tuple[Tuple[str, ...], str], ...] = (
    (("统一社会信用代码", "信用代码", "纳税人识别号", "税号", "税务登记号"), "USCC"),
    (("身份证", "证件号码", "证件号"), "IDCARD"),
    (("护照",), "PASSPORT"),
    (("发票代码",), "INVOICECODE"),
    (("发票号码",), "INVOICENO"),
    (("税务机关代码", "税务机构代码"), "TAXCODE"),
    (("投资项目代码", "项目编码", "项目代码"), "PROJCODE"),
    (("产权证", "不动产权", "房产证", "房产编号", "房源编号", "税源编号"), "PROPERTY"),
    (("许可证", "营业执照"), "LICENSE"),
    (("税务机关", "税务局", "税务所"), "TAXORG"),
    (("银行卡", "银行账号", "账号", "账户", "卡号"), "BANKCARD"),
    (("开户行", "开户银行"), "BANKNAME"),
    (("邮箱", "email", "e-mail", "电子邮件"), "EMAIL"),
    (("手机", "电话", "联系方式", "联系电话"), "PHONE"),
    (("地址", "住址", "通讯地址", "联系地址"), "ADDRESS"),
    (("车牌", "牌照"), "PLATE"),
    (("公司", "单位", "企业名称", "客户名称", "供应商名称", "纳税人名称", "机构名称"), "ORG"),
    (("姓名", "名字", "联系人", "负责人", "法定代表人", "法人", "户名", "经办人", "审核人", "复核人", "签字人", "申请人", "收款人", "付款人", "委托人", "办税员"), "NAME"),
)

_EMPTY_MARKERS = {"", "无", "暂无", "-", "--", "/", "n/a", "na", "null", "none", "nan"}
_PERSON_ATTRS = {"author", "last_modified_by", "creator", "lastModifiedBy"}
_GENERIC_AUTHORS = {"admin", "administrator", "user", "microsoft", "wps", "office", "unknown", "openpyxl", "python-docx"}

_NON_PII_HEADER_SUFFIXES = (
    "数据", "情况", "金额", "面积", "比例", "合计", "小计", "单价",
    "税率", "征收率", "方法", "规模", "日期", "时间", "报告", "是否",
)

_CELL_LABELS: Dict[str, str] = {
    "纳税人识别号": "USCC", "统一社会信用代码": "USCC", "税号": "USCC",
    "纳税人名称": "ORG", "单位名称": "ORG", "公司名称": "ORG", "客户名称": "ORG",
    "项目名称": "PROJECT", "建设项目名称": "PROJECT", "用地项目名称": "PROJECT", "工程名称": "PROJECT", "清算项目名称": "PROJECT",
    "项目地址": "ADDRESS", "地址": "ADDRESS", "注册地址": "ADDRESS", "项目所在地": "ADDRESS", "纳税人地址": "ADDRESS", "清算项目地址": "ADDRESS",
    "主管税务机关": "TAXORG", "项目所在地主管税务机关": "TAXORG", "税务机关": "TAXORG",
    "投资项目代码": "PROJCODE", "项目代码": "PROJCODE", "项目编码": "PROJCODE",
    "不动产权证号": "PROPERTY", "不动产权证书号": "PROPERTY", "不动产单元号": "PROPERTY",
    "房产证号": "PROPERTY", "土地证号": "PROPERTY",
    "建设用地规划许可证编号": "LICENSE", "建设工程规划许可证编号": "LICENSE",
    "许可证编号": "LICENSE", "许可证号": "LICENSE", "营业执照号": "LICENSE",
    "发票代码": "INVOICECODE", "发票号码": "INVOICENO",
    "开户行": "BANKNAME", "开户银行": "BANKNAME",
    "姓名": "NAME", "联系人": "NAME", "法定代表人": "NAME",
    "法定代表人（负责人）姓名": "NAME", "法定代表人(负责人)姓名": "NAME", "法定代表人姓名": "NAME",
    "财务负责人姓名": "NAME", "财务负责人": "NAME",
    "清算小组组长": "NAME", "清算小组成员": "NAME", "审核小组组长": "NAME", "审核小组成员": "NAME",
    "身份证号": "IDCARD", "身份证号码": "IDCARD",
    "联系电话": "PHONE", "手机号": "PHONE", "电话": "PHONE",
}

_LABEL_TAILS = (
    "名称", "编号", "代码", "编码", "证号", "证书", "日期", "时间", "金额", "面积",
    "位置", "单位", "类型", "状态", "方式", "地点", "期限", "说明", "备注", "序号",
    "文号", "帐号", "账号", "电话", "邮箱", "性质", "率", "地址",
    "规模", "方法", "报告", "是否", "数据", "情况", "总额", "合计", "小计", "税率", "征收率",
)

_EMBEDDED_IMAGE_EXTS = (
    ".png", ".jpg", ".jpeg", ".bmp", ".gif", ".tif", ".tiff", ".webp", ".emf", ".wmf",
)


def classify_header(text: object) -> Optional[str]:
    h = re.sub(r"[\s（）()【】\[\]·•:：]", "", str(text)).lower()
    if not h:
        return None
    if h.startswith("是否") or h.endswith(_NON_PII_HEADER_SUFFIXES):
        return None
    for keys, type_ in HEADER_RULES:
        for k in keys:
            if k in h:
                return type_
    if ("发票" in h or "票据" in h) and "代码" in h:
        return "INVOICECODE"
    if ("发票" in h or "票据" in h) and "号码" in h:
        return "INVOICENO"
    if "税务" in h and "代码" in h:
        return "TAXCODE"
    if "不动产" in h and "单元" in h:
        return "PROPERTY"
    if "项目" in h and "代码" in h:
        return "PROJCODE"
    if "项目" in h and "名称" in h:
        return "PROJECT"
    return None


def _looks_like_header(cells: Sequence[object]) -> bool:
    """表头行特征：都是短文本，且不含长数字或已脱敏占位符（排除把数据行误判成表头）。"""
    values = [str(c).strip() for c in cells if c is not None and str(c).strip()]
    if not values:
        return False
    for v in values:
        if is_token(v) or "[[" in v:
            return False
        if v.count("\n") > 1 or len(v.replace("\n", "")) > 14 or re.search(r"\d{4,}", v):
            return False
    return True


def _norm_label(text: str) -> str:
    t = str(text).strip().lstrip("*＊").strip()
    return re.sub(r"[\s:：]+$", "", t)


def _label_type(text: str) -> Optional[str]:
    """判断单元格是不是“纯标签格”（整格只有标签，没有值）。"""
    t = _norm_label(text)
    if not t or ":" in t or "：" in t or len(t) > 16:
        return None
    if t in _CELL_LABELS:
        return _CELL_LABELS[t]
    if t.startswith("是否") or t.endswith((
        "费", "税", "类型", "车位", "面积", "金额", "单价", "成本", "价格", "合计", "小计", "比例",
        "日期", "时间", "年限", "规模", "数量", "方法", "状态", "说明", "报告", "是否", "数据", "情况", "征收率",
    )):
        return None
    if t.endswith(("姓名", "组长", "成员")) and any(
        k in t for k in ("法定代表人", "负责人", "财务", "清算", "审核", "联系", "经办")
    ):
        return "NAME"
    if "发票" in t or "票据" in t:
        if "代码" in t:
            return "INVOICECODE"
        if "号码" in t or "编号" in t:
            return "INVOICENO"
    if "税务" in t and "代码" in t:
        return "TAXCODE"
    if "许可证" in t or "执照" in t:
        return "LICENSE"
    if "备案" in t and ("编号" in t or "号" in t or "码" in t):
        return "LICENSE"
    if t.endswith(("证书编号", "证号", "证书号")):
        return "LICENSE"
    if any(k in t for k in ("不动产权证", "不动产证", "不动产单元", "房产证", "房屋所有权证", "土地使用权证", "土地证号", "产权证", "房产编号", "房源编号", "税源编号", "不动产编号")):
        return "PROPERTY"
    if t.endswith(("地址", "地点", "位置")):
        return "ADDRESS"
    if "项目" in t and ("代码" in t or "编码" in t):
        return "PROJCODE"
    if t.endswith("名称") and any(k in t for k in ("项目", "工程", "楼盘", "小区")):
        return "PROJECT"
    if t.endswith("名称") and any(k in t for k in ("单位", "公司", "客户", "企业")):
        return "ORG"
    return None


def _cell_fits(value: str, type_: str) -> bool:
    """列/标签指向的单元格，内容是否像该类型（避免把表头残留的 * / 编号当数据）。"""
    v = value.strip()
    if not v or v in {"*", "＊"} or v.lower() in _EMPTY_MARKERS:
        return False
    if type_ == "NAME":
        return 2 <= len(v) <= 8 and bool(re.search(r"[\u4e00-\u9fff]", v))
    if type_ in ("ORG", "PROJECT", "ADDRESS", "BANKNAME", "TAXORG"):
        if len(v) < 4:
            return False
        if re.fullmatch(r"[\d.,\-+\s]+", v) or re.fullmatch(r"\d{4}[-/年]\d{1,2}[-/月]\d{1,2}日?", v):
            return False
        if v.startswith(("金额单位", "面积单位")):
            return False
        return True
    if type_ == "IDCARD":
        return bool(re.fullmatch(r"\d{15}[\dXx]?", v))
    if type_ == "USCC":
        return bool(re.fullmatch(r"[0-9A-Za-z]{15,18}", v))
    if type_ == "PHONE":
        return bool(re.fullmatch(r"[\d+\- ]{7,20}", v))
    if type_ == "EMAIL":
        return "@" in v
    if type_ == "BANKCARD":
        return bool(re.fullmatch(r"[\d ]{12,25}", v))
    if type_ in ("INVOICECODE", "INVOICENO", "TAXCODE"):
        return bool(re.fullmatch(r"\d{4,20}", v))
    if type_ in ("LICENSE", "PROPERTY", "PROJCODE"):
        if re.fullmatch(r"\d{4}[-/]\d{1,2}[-/]\d{1,2}", v):
            return False
        return len(v) >= 4 and "." not in v and any(ch.isdigit() for ch in v) and not re.fullmatch(r"\d{1,6}", v)
    if type_ == "PLATE":
        return len(v) >= 6
    return len(v) >= 2


def _is_labelish(text: str) -> bool:
    """粗判“这是字段名而不是值”，避免把“合同开工日期”“用地位置”“分配方法”当数据脱敏。"""
    t = _norm_label(text)
    if not t or len(t) > 16 or re.search(r"\d", t):
        return False
    if t.startswith(("是否", "金额单位", "面积单位")):
        return True
    if t in _CELL_LABELS or _label_type(t):
        return True
    if t.endswith(_LABEL_TAILS):
        return True
    if t.endswith("人") and len(t) <= 6:
        return True
    if t.endswith("号") and len(t) <= 5:
        return True
    return False


@dataclass
class FileResult:
    src: str
    dst: str
    fmt: str
    action: str
    stats: Dict[str, int] = field(default_factory=dict)
    residual: List[Tuple[str, str]] = field(default_factory=list)
    ner_alerts: List[Tuple[str, str]] = field(default_factory=list)
    whitelisted: List[Tuple[str, str]] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)
    ms: float = 0.0
    size: int = 0
    restored: int = 0
    missing: int = 0
    missing_tokens: List[str] = field(default_factory=list)
    suspect: int = 0

    @property
    def total(self) -> int:
        return sum(self.stats.values())


def decode_bytes(data: bytes) -> Tuple[str, str]:
    if data.startswith(codecs.BOM_UTF8):
        return data.decode("utf-8-sig"), "utf-8-sig"
    for enc in ("utf-8", "gb18030"):
        try:
            return data.decode(enc), enc
        except UnicodeDecodeError:
            continue
    return data.decode("latin-1"), "latin-1"


def read_text(path: str) -> Tuple[str, str]:
    with open(path, "rb") as fh:
        data = fh.read()
    return decode_bytes(data)


def write_text(path: str, text: str, encoding: str) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding=encoding, newline="") as fh:
        fh.write(text)


def looks_binary(data: bytes) -> bool:
    return b"\x00" in data[:8192]


def _scan_text(text: str, masker: Masker, res: FileResult) -> None:
    for _, _, type_ in masker.detect(text):
        res.stats[type_] = res.stats.get(type_, 0) + 1


def _audit(text: str, masker: Masker, res: FileResult) -> None:
    """脱敏后自检：高置信残留进 residual（会阻断），低置信只计数提示，NER 二次审查记录 alerts。"""
    confident, suspects = masker.audit_split(text)
    if confident:
        res.residual.extend(confident)
    if suspects:
        res.suspect += suspects
    ner_hits = masker.audit_ner_entities(text)
    if ner_hits:
        seen_alerts = set(res.ner_alerts)
        for item in ner_hits:
            if item not in seen_alerts:
                seen_alerts.add(item)
                res.ner_alerts.append(item)
    if masker.whitelisted_hits:
        res.whitelisted.extend(masker.whitelisted_hits)
        masker.whitelisted_hits = []


def _finalize_ner_alerts(res: FileResult, masker: Masker) -> None:
    if res.ner_alerts:
        res.ner_alerts = consolidate_ner_alerts(
            res.ner_alerts,
            masked_compacts=masker.masked_compact_set(),
        )


def _embedded_image_note(count: int) -> str:
    return f"文档包含 {count} 张内嵌图片（未自动脱敏，请人工核查是否含证照/印章/截图）"


def _count_zip_media_images(src: str, prefix: str) -> int:
    try:
        with zipfile.ZipFile(src, "r") as zf:
            found = {
                name.lower()
                for name in zf.namelist()
                if name.lower().startswith(prefix) and name.lower().endswith(_EMBEDDED_IMAGE_EXTS)
            }
            return len(found)
    except Exception:
        return 0


def _run_spans(runs, edits: Sequence[Tuple[int, int, str]]) -> None:
    """把 (start, end, replacement) 按字符偏移映射回各个 run。"""
    for start, end, repl in sorted(edits, key=lambda s: s[0], reverse=True):
        offsets: List[Tuple[int, int]] = []
        pos = 0
        for r in runs:
            txt = r.text or ""
            offsets.append((pos, pos + len(txt)))
            pos += len(txt)

        i = next((k for k, (s, e) in enumerate(offsets) if s <= start < e), None)
        j = next((k for k, (s, e) in enumerate(offsets) if s < end <= e), None)
        if i is None or j is None:
            continue
        if i == j:
            t = runs[i].text or ""
            ls = start - offsets[i][0]
            le = end - offsets[i][0]
            runs[i].text = t[:ls] + repl + t[le:]
        else:
            runs[i].text = (runs[i].text or "")[: start - offsets[i][0]] + repl
            for k in range(i + 1, j):
                runs[k].text = ""
            runs[j].text = (runs[j].text or "")[end - offsets[j][0]:]
