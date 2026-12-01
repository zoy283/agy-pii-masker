"""隐私识别规则集：中国大陆个人信息 + 企业信息基线。

设计原则
--------
1. **召回优先**：宁可多脱，不可漏脱；但对“身份证 / 统一社会信用代码 / 银行卡”
   这类有校验位的编号，必须通过校验才命中，避免把订单号、物料号误当隐私。
2. **单遍线性扫描**：所有规则都是 C 层正则 ``finditer``，先收集候选区间，
   再由引擎做“优先级 + 长度”区间调度，避免多轮替换。
3. **可扩展**：``load_extra_rules()`` 支持外部 JSON 增加自定义规则。

每条规则返回 ``(start, end, type)`` 三元组，type 是 ``TYPES`` 中的键。
"""

from __future__ import annotations

import json
import re
from functools import lru_cache
from typing import Callable, List, Optional, Sequence, Tuple

from .places import find_places
from .segmenter import is_common_non_name, is_word_aligned, pos_tokenize, trim_leading_clauses

Span = Tuple[int, int, str]

# ---------------------------------------------------------------------------
# 类型与优先级
# ---------------------------------------------------------------------------

CJK = "\u3400-\u4dbf\u4e00-\u9fff"
_CJK_CHAR_RE = re.compile(f"[{CJK}]")

TYPES: dict[str, str] = {
    "NAME": "姓名",
    "IDCARD": "身份证号",
    "USCC": "统一社会信用代码",
    "TAXNO": "纳税人识别号(老15位)",
    "BANKCARD": "银行卡号",
    "PHONE": "手机号",
    "TEL": "固定电话",
    "EMAIL": "电子邮箱",
    "ADDRESS": "地址",
    "ORG": "单位/企业名称",
    "BANKNAME": "开户行",
    "PLATE": "车牌号",
    "PASSPORT": "护照号",
    "SOCIAL": "微信号/QQ",
    "IP": "IP地址",
    "SECRET": "密码/密钥/令牌",
    "TAXORG": "税务机关/税务所",
    "TAXCODE": "税务机关代码",
    "PROPERTY": "产权证号",
    "LICENSE": "许可证号/营业执照号",
    "INVOICECODE": "发票代码",
    "INVOICENO": "发票号码",
    "PROJCODE": "投资项目代码/项目编码",
    "PROJECT": "项目名称",
    "DOCNO": "公文文号",
    "PLACE": "地名/行政区划",
    "CUSTOM": "自定义敏感词",
}

# 数字越大越优先；重叠时保留高优先级，避免“银行卡号吃掉了身份证号”。
PRIORITY: dict[str, int] = {
    "CUSTOM": 105,
    "SECRET": 100,
    "IDCARD": 95,
    "USCC": 90,
    "BANKCARD": 85,
    "PASSPORT": 80,
    "EMAIL": 75,
    "PHONE": 70,
    "TEL": 68,
    "PLATE": 66,
    "BANKNAME": 60,
    "SOCIAL": 58,
    "ADDRESS": 55,
    "ORG": 50,
    "NAME": 45,
    "IP": 30,
    "TAXNO": 92,
    # 证照/发票类：格式不固定，靠标签定位，优先级放在数字类之前避免被抢
    "INVOICECODE": 89,
    "INVOICENO": 89,
    "TAXCODE": 87,
    "PROPERTY": 86,
    "LICENSE": 85,
    "TAXORG": 84,
    "PROJCODE": 83,
    "PROJECT": 82,
    "DOCNO": 88,
    "PLACE": 42,
}


def priority_of(t: str) -> int:
    return PRIORITY.get(t, 40)


# 已生成的占位符，二次扫描时必须跳过，保证幂等
TOKEN_LIKE = re.compile(r"\[\[\s*[A-Z][A-Z0-9]{0,15}\s*_\s*\d+\s*\]\]")


def is_token(s: str) -> bool:
    return TOKEN_LIKE.fullmatch(s) is not None


# ---------------------------------------------------------------------------
# 校验位算法
# ---------------------------------------------------------------------------

_ID_WEIGHTS = (7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2)
_ID_CHECK = "10X98765432"
_PROVINCE = set(range(11, 16)) | {21, 22, 23} | set(range(31, 38)) | set(range(41, 47)) | {
    50, 51, 52, 53, 54
} | set(range(61, 66)) | {71, 81, 82, 83}


def _valid_date(y: int, m: int, d: int) -> bool:
    if not (1900 <= y <= 2100):
        return False
    if not (1 <= m <= 12):
        return False
    days = (31, 29 if (y % 4 == 0 and y % 100 != 0 or y % 400 == 0) else 28,
            31, 30, 31, 30, 31, 31, 30, 31, 30, 31)
    return 1 <= d <= days[m - 1]


@lru_cache(maxsize=8192)
def id_card_valid(s: str) -> bool:
    """GB 11643 十八位身份证校验。"""
    s = s.strip().upper()
    if len(s) != 18 or not s[:17].isdigit():
        return False
    if int(s[:2]) not in _PROVINCE:
        return False
    if not _valid_date(int(s[6:10]), int(s[10:12]), int(s[12:14])):
        return False
    total = sum(int(c) * w for c, w in zip(s[:17], _ID_WEIGHTS))
    return _ID_CHECK[total % 11] == s[17]


@lru_cache(maxsize=8192)
def id_card_struct_ok(s: str) -> bool:
    """只校验结构（省份 + 生日 + 末位字符合法），不校验位 —— 用于“写错一位但仍像身份证”的情况。"""
    s = s.strip().upper()
    if len(s) != 18 or not s[:17].isdigit() or s[17] not in "0123456789X":
        return False
    if int(s[:2]) not in _PROVINCE:
        return False
    return _valid_date(int(s[6:10]), int(s[10:12]), int(s[12:14]))


@lru_cache(maxsize=8192)
def uscc_struct_ok(s: str) -> bool:
    """只校验结构（登记部门 + 行政区划 + 字符集），不校验位。

    现实数据里常见校验位写错、或标注“与实际不符”的信用代码，
    但 91+330683+组织机构代码 这种形状本身就是强标识，仍应脱敏。
    """
    s = s.strip().upper()
    if len(s) != 18:
        return False
    if s[0] not in "159Y":
        return False
    if not s[1].isdigit() or not s[2:8].isdigit():
        return False
    return all(c in _USCC_CHARS for c in s)


@lru_cache(maxsize=8192)
def id15_valid(s: str) -> bool:
    """老式十五位身份证：无校验位，只做省份 + 生日合法性判断。"""
    if len(s) != 15 or not s.isdigit():
        return False
    if int(s[:2]) not in _PROVINCE:
        return False
    yy, mm, dd = int(s[6:8]), int(s[8:10]), int(s[10:12])
    year = 1900 + yy if yy > 30 else 2000 + yy
    return _valid_date(year, mm, dd)


_USCC_CHARS = "0123456789ABCDEFGHJKLMNPQRTUWXY"
_USCC_WEIGHTS = (1, 3, 9, 27, 19, 26, 16, 17, 20, 29, 25, 13, 8, 24, 10, 30, 28)


@lru_cache(maxsize=8192)
def uscc_valid(s: str) -> bool:
    """GB 32100 统一社会信用代码校验。"""
    s = s.strip().upper()
    if len(s) != 18 or any(c not in _USCC_CHARS for c in s):
        return False
    total = sum(_USCC_CHARS.index(c) * w for c, w in zip(s[:17], _USCC_WEIGHTS))
    check = 31 - total % 31
    if check == 31:
        check = 0
    return _USCC_CHARS[check] == s[17]


@lru_cache(maxsize=8192)
def luhn_ok(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = ord(ch) - 48
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


# ---------------------------------------------------------------------------
# 基础正则
# ---------------------------------------------------------------------------

# 长串字母数字：身份证 / 统一社会信用代码 / 银行卡 / 老税号统一在这里分流，
# 一次扫描完成，比每种编号各扫一遍快一个数量级。
_IDENT_RE = re.compile(r"(?<![0-9A-Za-z])([0-9A-Za-z]{15,20})(?![0-9A-Za-z])")
_IDCARD_SPACED_RE = re.compile(r"(?<![0-9A-Za-z])(\d{6}[ \-]\d{8}[ \-]\d{3}[\dXx])(?![0-9A-Za-z])")
_IDENT_NON_PII_PREFIX_RE = re.compile(
    r"(?:电商订单号|支付订单|订单号|订单|系统流水号|结算流水号|流水号|批次号|物流跟踪号|运单号|跟踪号)\s*[:：为是]?\s*$"
)
_IDENT_PII_PREFIX_RE = re.compile(
    r"(?:身份证号?|证件号码?|公民身份号码|统一社会信用代码|信用代码|银行卡号?|卡号|银行账号|对公账户|账号)\s*[:：为是]?\s*$"
)
_CORP_ACCT_LABEL_RE = re.compile(
    r"(?:银行账号|对公基本户账号|基本户账号|对公账户|一般户账号|一般户|收款账号|付款账号|账户号|账号)\s*(?:[:：]\s*|为\s*)?(\d{10,25})(?!\d)"
)

_PHONE_RE = re.compile(
    r"(?<![\d.])(?:(?:\(\+?86\)|(?:\+|00)86)[ \-－.]?)?"
    r"(?:1[3-9]\d{9}|1[3-9]\d([ \-－—.])\d{4}\1\d{4}|1[3-9]\d{2}([ \-－—.])\d{3}\2\d{4}|[１][３-９][０-９]{9})(?![\d０-９])"
)
_PHONE_ALPHA_OK = ("tel", "phone", "mob", "mobile", "cell", "call")
_PHONE_NON_PII_SUFFIX = set("元万件个台吨米克升条批")

_TEL_PAREN_RE = re.compile(r"[(（](0\d{2,3})[)）][ \-－]?(\d{7,8})(?:[\-－转](\d{1,6}))?(?!\d)")
_TEL_STD_RE = re.compile(r"(?<![\dA-Za-z])(0\d{2,3})([ \-－]?)(\d{7,8})(?:([\-－转])(\d{1,6}))?(?!\d)")
_TEL_NON_PII_PREFIX_RE = re.compile(
    r"(?:发票代码|单据代码|代码|单号|流水号|订单号|版本号|版本|编号|税号)\s*[:：为是]?\s*$"
)

_EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9_.%+\-])[A-Za-z0-9_.%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,}(?![A-Za-z0-9_\-])"
)
_IP_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
_IP_NON_PII_PREFIX_RE = re.compile(r"(?:版本号?|第|编号)\s*[:：]?\s*$")

_PLATE_PROVINCES = "京津冀晋蒙辽吉黑沪苏浙皖闽赣鲁豫鄂湘粤桂琼渝川贵云藏陕甘青宁新"
_PLATE_RE = re.compile(
    rf"(?<![A-Za-z0-9])([{_PLATE_PROVINCES}][A-HJ-NP-Za-hj-np-z][·•・ \-]?"
    rf"[A-HJ-NP-Za-hj-np-z0-9]{{4,5}}[A-HJ-NP-Za-hj-np-z0-9挂学警港澳]"
    rf"|使\d{{6}}|WJ[{_PLATE_PROVINCES}]\d{{5}})(?![A-Za-z0-9])"
)
_PLATE_NON_PII_PREFIX_RE = re.compile(r"(?:设备批次|批次|传感器|设备型号|型号|规格|产品|编号)\s*[:：]?\s*$")

_PASSPORT_RE = re.compile(r"(?<![A-Za-z0-9])([EG]\d{8}|E[A-HJ-NP-Z]\d{7})(?![A-Za-z0-9])")
_PASSPORT_LABEL_RE = re.compile(
    r"(?:护照号?|护照号码|外交护照|外交|公务护照|公务)(?:护照|号码?)?\s*(?:[:：]\s*|为\s*)?([A-Za-z]{1,2}\d{7,8})(?![A-Za-z0-9])"
)
_PASSPORT_NON_PII_PREFIX_RE = re.compile(r"(?:设备型号|型号|批次|零件号|物料|产品|编号|订单)\s*[:：]?\s*$")

_SOCIAL_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:企业微信|微信号?|weixin|wechat|WeChat|QQ号?|qq号?|钉钉(?:ID|id)?|抖音号?)\s*"
    r"(?:号|ID|id)?\s*(?:[:：]\s*|为\s*|\s*)"
    r"([A-Za-z_][A-Za-z0-9_\-]{4,31}|\d{5,12})(?![A-Za-z0-9_])"
)
_SOCIAL_SHORT_LABEL_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:wx|WX)\s*(?:号|ID|id)?\s*(?:[:：]\s*|\s+)([A-Za-z_][A-Za-z0-9_\-]{4,31}|\d{5,12})(?![A-Za-z0-9_])"
)
_SOCIAL_WX_PREFIX_RE = re.compile(r"(?<![A-Za-z0-9_])(wx_[A-Za-z0-9_\-]{3,28})(?![A-Za-z0-9_])")

# 密钥类：先用子串预筛，命中才跑正则（绝大多数文档不含这些词）
_SECRET_KEYS = (
    "password", "passwd", "pwd", "secret", "token", "api_key", "apikey", "api-key",
    "access_key", "access-key", "private_key", "client_secret", "app_secret",
    "secret_key", "api_secret", "bearer", "密码", "密钥", "秘钥", "口令", "授权码",
)
_SECRET_KW_RE = re.compile(
    r"(?i)(?:[\"']?(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|"
    r"private[_-]?key|client[_-]?secret|app[_-]?secret|[A-Za-z0-9_]+_(?:secret|key|token))[\"']?)"
    r"\s*[:=]\s*(?:\"([^\"\r\n]{4,200})\"|'([^'\r\n]{4,200})'|([^\s\"'，,。;；]{4,200}))"
)
_SECRET_CN_RE = re.compile(
    r"(?:登录密码|初始密码|密码|密钥|秘钥|口令|授权码)\s*[:：]\s*"
    r"(?:\"([^\"\r\n]{4,128})\"|'([^'\r\n]{4,128})'|([^\s\"'，,。;；]{4,128}))"
)
_SECRET_BEARER_RE = re.compile(r"(?i)\bBearer\s+([A-Za-z0-9._\-]{12,256})")
_SECRET_FMT_RE = re.compile(
    r"\b(sk-[A-Za-z0-9_\-]{16,}"
    r"|AKIA[0-9A-Z]{16}"
    r"|LTAI[0-9A-Za-z]{16,}"
    r"|AIza[0-9A-Za-z_\-]{24,}"
    r"|gh[pou]_[A-Za-z0-9]{20,}"
    r"|xox[baprs]-[A-Za-z0-9\-]{10,}"
    r"|eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,})"
)
_SECRET_PEM_RE = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S
)
_SECRET_FMT_HINTS = ("sk-", "AKIA", "LTAI", "AIza", "ghp_", "gho_", "ghu_", "xox", "eyJ")
_SECRET_PLACEHOLDERS = frozenset({
    "null", "none", "true", "false", "n/a", "na", "redacted", "example", "xxx",
    "必填", "必填项", "选填", "无", "暂无", "用于身份验证", "请向管理员申请",
    "your_api_key_here", "your_secret_here", "changeme", "placeholder",
})


# ---------------------------------------------------------------------------
# 单条规则
# ---------------------------------------------------------------------------


_BANKCARD_GROUPED_RE = re.compile(
    r"(?<![\dA-Za-z])(\d{4}(?:[ \-\u3000]\d{3,6}){2,4}(?:[ \-\u3000]\d{1,9})?)(?![\dA-Za-z])"
)


def _has_non_pii_id_prefix(text: str, start: int) -> bool:
    ctx = text[max(0, start - 12):start]
    if _IDENT_PII_PREFIX_RE.search(ctx):
        return False
    return _IDENT_NON_PII_PREFIX_RE.search(ctx) is not None


_IDCARD_PERMIT_RIGHT_RE = re.compile(r"许可证|施工许可|规划许可|预售许可")
_IDCARD_PERMIT_LEFT_RE = re.compile(r"(?:施工|规划|预售|工程)许可证?(?:编号|号码)?\s*(?:为|[:：])?\s*$")


def find_identifiers(text: str) -> List[Span]:
    """一次扫描，按长度与校验位分流身份证 / 统一社会信用代码 / 银行卡。"""
    out: List[Span] = []
    for m in _IDENT_RE.finditer(text):
        s = m.group(1)
        n = len(s)
        st, en = m.span(1)
        non_pii = _has_non_pii_id_prefix(text, st)
        if n == 18:
            if id_card_valid(s):
                if not non_pii:
                    out.append((st, en, "IDCARD"))
                continue
            if uscc_valid(s):
                if not non_pii:
                    out.append((st, en, "USCC"))
                continue
            if id_card_struct_ok(s):
                if not non_pii and not _IDCARD_PERMIT_RIGHT_RE.search(text[en:en + 16]) and not _IDCARD_PERMIT_LEFT_RE.search(text[max(0, st - 16):st]):
                    out.append((st, en, "IDCARD"))
                continue
            if uscc_struct_ok(s):
                if not non_pii:
                    out.append((st, en, "USCC"))
                continue
        if n == 15 and s.isdigit():
            if id15_valid(s) and not non_pii:
                out.append((st, en, "IDCARD"))
            continue
        if n >= 16 and s.isdigit() and luhn_ok(s):
            if not non_pii:
                out.append((st, en, "BANKCARD"))
    for m in _IDCARD_SPACED_RE.finditer(text):
        raw_id = m.group(1)
        clean_id = re.sub(r"[ \-]", "", raw_id)
        if id_card_valid(clean_id) or id_card_struct_ok(clean_id):
            out.append((m.start(1), m.end(1), "IDCARD"))
    for m in _BANKCARD_GROUPED_RE.finditer(text):
        raw_card = m.group(1)
        digits = re.sub(r"[ \-\u3000]", "", raw_card)
        if 16 <= len(digits) <= 19 and digits.isdigit() and luhn_ok(digits):
            if not _has_non_pii_id_prefix(text, m.start(1)):
                out.append((m.start(1), m.end(1), "BANKCARD"))
    for m in _CORP_ACCT_LABEL_RE.finditer(text):
        out.append((m.start(1), m.end(1), "BANKCARD"))
    return out


def find_phones(text: str) -> List[Span]:
    out: List[Span] = []
    n = len(text)
    for m in _PHONE_RE.finditer(text):
        raw = m.group(0)
        if "." in raw and raw.count(".") == 1:
            continue
        st, en = m.span()
        if st > 0 and text[st - 1].isascii() and text[st - 1].isalpha():
            prefix = text[max(0, st - 8):st].lower()
            if not any(prefix.endswith(k) for k in _PHONE_ALPHA_OK):
                continue
        if en < n and text[en] in _PHONE_NON_PII_SUFFIX:
            ctx = text[max(0, st - 12):st]
            if not any(w in ctx for w in ("手机", "电话", "联系", "电：", "tel", "TEL")):
                continue
        out.append((st, en, "PHONE"))
    return out


def _valid_area_code(area: str) -> bool:
    if len(area) == 3:
        return area == "010" or (area.startswith("02") and area[2].isdigit())
    if len(area) == 4:
        return area[1] in "3456789"
    return False


def find_tels(text: str) -> List[Span]:
    out: List[Span] = []
    for m in _TEL_PAREN_RE.finditer(text):
        area = m.group(1)
        if _valid_area_code(area):
            out.append((m.start(), m.end(), "TEL"))
    for m in _TEL_STD_RE.finditer(text):
        area, sep, _body = m.group(1), m.group(2), m.group(3)
        if not _valid_area_code(area):
            continue
        if not sep and _TEL_NON_PII_PREFIX_RE.search(text[max(0, m.start() - 12):m.start()]):
            continue
        out.append((m.start(), m.end(), "TEL"))
    return out


def find_emails(text: str) -> List[Span]:
    return [(m.start(), m.end(), "EMAIL") for m in _EMAIL_RE.finditer(text)]


def find_ips(text: str) -> List[Span]:
    out: List[Span] = []
    n = len(text)
    for m in _IP_RE.finditer(text):
        st, en = m.span()
        if st > 0 and text[st - 1] in "vV":
            continue
        ctx_l = text[max(0, st - 6):st]
        if _IP_NON_PII_PREFIX_RE.search(ctx_l):
            continue
        if en < n and text[en] == "条" and "第" in ctx_l:
            continue
        parts = m.group(0).split(".")
        if all(0 <= int(p) <= 255 for p in parts):
            out.append((st, en, "IP"))
    return out


def find_plates(text: str) -> List[Span]:
    out: List[Span] = []
    for m in _PLATE_RE.finditer(text):
        st = m.start(1)
        ctx = text[max(0, st - 8):st]
        if _PLATE_NON_PII_PREFIX_RE.search(ctx) and "车牌" not in ctx and "牌照" not in ctx:
            continue
        out.append((st, m.end(1), "PLATE"))
    return out


def find_passports(text: str) -> List[Span]:
    out: List[Span] = []
    for m in _PASSPORT_RE.finditer(text):
        val = m.group(1)
        st = m.start(1)
        ctx = text[max(0, st - 8):st]
        has_label = "护照" in ctx
        if not has_label:
            if (val.startswith("E20") or val.startswith("G20")) and val[1:].isdigit():
                continue
            if _PASSPORT_NON_PII_PREFIX_RE.search(ctx):
                continue
        out.append((st, m.end(1), "PASSPORT"))
    if "护照" in text or "外交" in text or "公务" in text:
        for m in _PASSPORT_LABEL_RE.finditer(text):
            out.append((m.start(1), m.end(1), "PASSPORT"))
    return out


def find_social(text: str) -> List[Span]:
    out = [(m.start(1), m.end(1), "SOCIAL") for m in _SOCIAL_RE.finditer(text)]
    out.extend((m.start(1), m.end(1), "SOCIAL") for m in _SOCIAL_SHORT_LABEL_RE.finditer(text))
    if "wx_" in text:
        out.extend((m.start(1), m.end(1), "SOCIAL") for m in _SOCIAL_WX_PREFIX_RE.finditer(text))
    return out


_SECRET_URI_RE = re.compile(r"://[^/\s:@]{1,64}:([^/\s]{3,128})@(?=[A-Za-z0-9.\-:\[\]]+)")


def _is_placeholder_secret(val: str, key_hint: str = "") -> bool:
    v = val.strip()
    if len(v) < 4:
        return True
    low = v.lower().rstrip("。.,;；")
    if low in _SECRET_PLACEHOLDERS:
        return True
    if key_hint == "token" and v.isdigit() and len(v) <= 6:
        return True
    return False


def find_secrets(text: str) -> List[Span]:
    out: List[Span] = []
    lower = text.lower()
    if any(k in lower for k in _SECRET_KEYS):
        for m in _SECRET_KW_RE.finditer(text):
            for g in (1, 2, 3):
                val = m.group(g)
                if val is not None:
                    if g == 3 and not is_token(val):
                        val = val.rstrip("]}")
                    if is_token(val) or val.startswith("[["):
                        break
                    key_ctx = m.group(0).split(":", 1)[0].split("=", 1)[0].strip(" \"'").lower()
                    if not _is_placeholder_secret(val, key_hint=key_ctx):
                        out.append((m.start(g), m.start(g) + len(val), "SECRET"))
                    break
        for m in _SECRET_CN_RE.finditer(text):
            for g in (1, 2, 3):
                val = m.group(g)
                if val is not None:
                    if is_token(val) or val.startswith("[["):
                        break
                    if not _is_placeholder_secret(val):
                        out.append((m.start(g), m.end(g), "SECRET"))
                    break
        if "bearer" in lower:
            for m in _SECRET_BEARER_RE.finditer(text):
                out.append((m.start(1), m.end(1), "SECRET"))
    if any(h in text for h in _SECRET_FMT_HINTS):
        for m in _SECRET_FMT_RE.finditer(text):
            out.append((m.start(1), m.end(1), "SECRET"))
    if "PRIVATE KEY" in text:
        for m in _SECRET_PEM_RE.finditer(text):
            out.append((m.start(), m.end(), "SECRET"))
    if "://" in text and "@" in text:
        for m in _SECRET_URI_RE.finditer(text):
            out.append((m.start(1), m.end(1), "SECRET"))
    return out


# ---------------------------------------------------------------------------
# 姓名
# ---------------------------------------------------------------------------

# 常见单姓（覆盖率 ~99% 的国内姓氏人口）+ 常见复姓
SURNAMES = frozenset(
    "王李张刘陈杨黄赵吴周徐孙马朱胡郭何高林罗郑梁谢宋唐许韩冯邓曹彭曾肖田董袁潘于蒋蔡余杜叶程苏魏吕丁任沈姚卢姜崔钟谭陆汪范金石廖贾夏韦付方白邹孟熊秦邱江尹薛闫段雷侯龙史陶黎贺顾毛郝龚邵万钱严覃武戴莫孔向汤常温康施文牛樊葛邢安齐易乔伍庞颜倪庄聂章鲁岳翟殷詹申欧耿关兰焦俞左柳甘祝包宁尚符舒阮柯纪梅童凌毕单季裴霍涂成苗谷盛曲翁冉骆蓝路游辛靳管柴蒙鲍华喻祁蒲房滕屈饶解牟艾尤阳时穆农司卓古吉缪简车项连芦麦褚娄窦戚岑景党宫费卜冷晏席卫米柏宗瞿桂全佟应臧闵苟邬边卞姬师和仇栾隋商刁沙荣巫寇桑郎甄丛仲虞敖巩明佘池查麻苑迟邝"
)
COMPOUND_SURNAMES = frozenset(
    "欧阳 司马 司空 司徒 上官 诸葛 东方 独孤 南宫 慕容 皇甫 尉迟 长孙 宇文 申屠 夏侯 公孙 公羊 令狐 钟离 澹台 太史 端木 万俟 闻人 赫连 拓跋 轩辕 呼延 羊舌 微生 梁丘 左丘 东门 西门 南门 北宫 东郭 百里 濮阳 淳于 单于 仲孙 鲜于 闾丘 宗政 段干 乐正 漆雕 谷梁 第五".split()
)

# 姓名里不应出现的字（仅用于无强标签或句末边界的停用截断）
_NAME_STOP_CHARS = set("的是在和与及对为等并或把被从由向于以就都也还又而但却则如若因所其之了着过们么呢吧啊呀嘛本该公司单位部委办局处科室厅中心院校厂店行号楼层栋室路街镇乡村省市区县年月日时分秒第各每某个位员工作权利义务")
_STRONG_LABEL_TAIL_STOP = set("的是了着过公单位部委办局处科室厅院校厂店号楼层栋室")
_NAME_TRAILING_WORDS = (
    "先生", "女士", "小姐", "同志", "老师", "医生", "经理", "主任", "总监", "总",
    "同学", "教授", "律师",
)
# 强人名标签（允许紧接或空格/冒号/为/是/系）
_STRONG_NAME_LABELS = (
    "姓名", "名字", "客户名", "联系人", "负责人", "法定代表人", "法人代表",
    "委托代理人", "代理人", "经办人", "审核人", "批准人", "签发人", "签署人", "签字人", "签约人",
    "收款人", "付款人", "开户人", "持卡人", "户名", "户主", "申请人", "提交人",
    "制表人", "复核人", "签收人", "验收人", "授权代表", "代表人", "编制人", "拟稿人",
    "审批人", "校对人",
    "委托人", "受托人", "担保人", "收货人", "紧急联系人",
    "甲方代表", "乙方代表", "办税员", "办税人", "税务代理人", "扣缴义务人",
    "财务负责人", "纳税经办人", "曾用名", "主治医师", "收件人", "寄件人",
)
# 易歧义角色标签（要求冒号/为/是/系，或后续分词非普通业务词）
_WEAK_NAME_LABELS = (
    "客户", "用户", "对方", "编制", "经办", "员工", "职工", "股东", "董事", "监事",
    "法人", "经理", "主任", "项目经理", "老师", "医生", "患者", "业主", "房东", "租客",
    "配偶", "家属", "采购人", "对接人", "业务员", "销售员", "客服", "会计", "出纳",
)
NAME_LABELS = _STRONG_NAME_LABELS + _WEAK_NAME_LABELS

_SPACED_NAME_LABELS = (
    r"拟[ \t]*稿[ \t]*人", r"审[ \t]*核[ \t]*人", r"编[ \t]*制[ \t]*人",
    r"复[ \t]*核[ \t]*人", r"审[ \t]*批[ \t]*人", r"校[ \t]*对[ \t]*人",
    r"制[ \t]*表[ \t]*人",
)
_STRONG_NAME_LABEL_RE = re.compile(
    r"(?:"
    + "|".join(sorted(_STRONG_NAME_LABELS, key=len, reverse=True))
    + "|"
    + "|".join(_SPACED_NAME_LABELS)
    + r")\s*(?:[:：]\s*|为\s*|是\s*|系\s*|[ \t]*)"
)
_WEAK_NAME_LABEL_RE = re.compile(
    r"(?:" + "|".join(sorted(_WEAK_NAME_LABELS, key=len, reverse=True)) + r")(?:\s*(?:[:：]\s*|为\s*|是\s*|系\s*)|(?=[{CJK}]{{2,4}}))".format(CJK=CJK)
)
# “由王建国负责”这类叙述句式
_NAME_AGENT_RE = re.compile(
    rf"(?:由|经|向|与|和|及)\s*([{CJK}]{{2,4}})(?=负责|经办|签署|代表|办理|审核|确认|对接|验收|签字)"
)
# “赵武，13852621530” / “赵武 13852621530” / “赵武（13852621530）” 这类姓名紧邻手机号/身份证/邮箱的写法
_NAME_BEFORE_CONTACT_RE = re.compile(
    rf"(?:^|[\r\n，,；;、\s：:（(])([{CJK}]{{2,4}})(?=\s*[,，、:：;；\s（(]\s*(?:(?:\+?86[\s\-]?)?1[3-9]\d{{9}}|\d{{17}}[\dXx]|[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{{2,}}))"
)
# 无前缀但含少数民族间隔号（·/•/・）的规范全名（至少各2字，避免匹配普通中文句读或小圆点列表）
_MINORITY_INLINE_RE = re.compile(rf"(?<![{CJK}])([{CJK}]{{2,6}}(?:[·•・][{CJK}]{{2,6}})+)(?![{CJK}])")
_NAME_CONTACT_EXCLUDES = set(NAME_LABELS) | {
    "手机", "电话", "联系", "邮箱", "固话", "座机", "传真", "微信", "账号",
    "号码", "客服", "经理", "先生", "女士", "小姐", "同志", "手机号码", "联系电话",
    "身份证", "身份证号", "证件号", "电子邮箱", "银行卡", "银行账号", "方案", "常驻", "测试",
}
_MINORITY_NAME_RE = re.compile(rf"^[{CJK}]{{2,8}}(?:[·•・.][{CJK}]{{1,8}})+$")
_NAME_VALUE_RE = re.compile(rf"([{CJK}]{{2,8}}(?:[·•・.][{CJK}]{{1,8}})+|[{CJK}]{{2,4}})")
_NAME_SUFFIX_RE = re.compile(rf"([{CJK}]{{2,5}})(?=先生|女士|小姐|同志)")


def _clean_name(raw: str, *, strict_stop: bool = True) -> Optional[str]:
    """把“张伟先生”“张伟是负责人”之类裁剪成规范姓名（兼容复姓与少数民族间隔号姓名）。"""
    if not raw:
        return None
    name = raw
    if _MINORITY_NAME_RE.match(name):
        return name
    for w in _NAME_TRAILING_WORDS:
        if name.endswith(w) and len(name) > len(w):
            name = name[: -len(w)]
            break
    # 复姓（如司马/公孙/第五）首两字跳过停用字截断，避免“司”“公”“第”被误截
    is_compound = len(name) >= 3 and name[:2] in COMPOUND_SURNAMES
    scan_start = 2 if is_compound else 0
    stop_set = _NAME_STOP_CHARS if strict_stop else _STRONG_LABEL_TAIL_STOP
    cut = len(name)
    for i in range(scan_start, len(name)):
        if name[i] in stop_set:
            cut = i
            break
    name = name[:cut]
    if len(name) < 2 or len(name) > 4:
        return None
    if name in ("先生", "女士", "小姐", "同志"):
        return None
    if len(name) >= 3 and name[:2] in COMPOUND_SURNAMES:
        return name
    if name[0] in SURNAMES:
        return name if len(name) >= 2 else None
    return None


def looks_like_name(s: str) -> bool:
    """整串是否像一个中文姓名（用于文档属性等无上下文场景）。"""
    return _clean_name(s.strip(), strict_stop=True) == s.strip()


def find_names(text: str) -> List[Span]:
    out: List[Span] = []
    # 1) 强人名标签（允许空格/冒号/换行后接姓名，兼容停用字真名与顿号并列多姓名）
    for m in _STRONG_NAME_LABEL_RE.finditer(text):
        pos = m.end()
        # 若冒号后存在换行+姓名（如“姓名：\n张伟”），仅当标签明确含冒号时允许跨行
        if pos < len(text) and text[pos] in "\r\n" and ":" not in m.group(0) and "：" not in m.group(0):
            continue
        first = True
        while pos < len(text):
            if not first:
                if text[pos] in "、":
                    pos += 1
                    while pos < len(text) and text[pos] in " \t":
                        pos += 1
                else:
                    break
            vm = _NAME_VALUE_RE.match(text, pos)
            if not vm:
                break
            raw_val = vm.group(1)
            name = _clean_name(raw_val, strict_stop=False)
            # 若遇“是负责人”等整句尾巴未裁净，回退 strict_stop 尝试
            if not name and len(raw_val) >= 3:
                name = _clean_name(raw_val, strict_stop=True)
            if name and text[pos:pos + len(name)] == name:
                if len(name) == 4 and name[:2] not in COMPOUND_SURNAMES:
                    toks = pos_tokenize(name)
                    if len(toks) >= 2 and len(toks[0][0]) in (2, 3) and toks[0][0][0] in SURNAMES and toks[1][1] in ("d", "v", "c", "p", "u"):
                        name = toks[0][0]
                is_compound_name = len(name) >= 3 and name[:2] in COMPOUND_SURNAMES
                if not is_compound_name and is_common_non_name(name):
                    break
                out.append((pos, pos + len(name), "NAME"))
                pos += len(name)
                first = False
            else:
                break

    # 2) 易歧义角色标签（要求冒号或分词排除普通词）
    for m in _WEAK_NAME_LABEL_RE.finditer(text):
        start = m.end()
        vm = _NAME_VALUE_RE.match(text, start)
        if not vm:
            continue
        has_sep = any(ch in m.group(0) for ch in (":", "：", "为", "是", "系"))
        raw_val = vm.group(1)
        name = _clean_name(raw_val, strict_stop=True)
        if not name and not is_common_non_name(raw_val):
            name = _clean_name(raw_val, strict_stop=False)
        if not name or text[start:start + len(name)] != name:
            continue
        if is_common_non_name(name):
            continue
        if not has_sep:
            # 无冒号时（如“患者张安康”、“家属王和平”），进一步验证不能与后续字符粘成普通词
            if not is_word_aligned(text, start, start + len(name)):
                continue
        out.append((start, start + len(name), "NAME"))

    # 3) 称谓后缀：“致张伟先生”、“请王建国先生”、“联系李四女士”
    for m in _NAME_SUFFIX_RE.finditer(text):
        raw_pre = m.group(1)
        trimmed = trim_leading_clauses(raw_pre)
        offset = len(raw_pre) - len(trimmed)
        cand = trimmed
        name = _clean_name(cand, strict_stop=False) if cand else None
        if not name and len(raw_pre) >= 3:
            # 若仍含未切开的单字前缀动词（如“致”），向右滑找合法姓氏起点的 2~3 字姓名
            for shift in range(1, len(raw_pre) - 1):
                sub = raw_pre[shift:]
                if 2 <= len(sub) <= 3:
                    n_try = _clean_name(sub, strict_stop=False)
                    if n_try == sub:
                        name = n_try
                        offset = shift
                        break
        if name and not is_common_non_name(name):
            st = m.start(1) + offset
            if text[st:st + len(name)] == name:
                out.append((st, st + len(name), "NAME"))

    # 4) 叙述句主语：“由王建国负责”
    for m in _NAME_AGENT_RE.finditer(text):
        raw_cand = m.group(1)
        if is_common_non_name(raw_cand):
            continue
        name = _clean_name(raw_cand, strict_stop=True)
        if name and not is_common_non_name(name):
            out.append((m.start(1), m.start(1) + len(name), "NAME"))

    # 5) 联系方式前姓名：“赵武，13852621530”
    for m in _NAME_BEFORE_CONTACT_RE.finditer(text):
        raw_cand = m.group(1)
        if raw_cand in _NAME_CONTACT_EXCLUDES or is_common_non_name(raw_cand):
            continue
        name = _clean_name(raw_cand, strict_stop=True)
        if name and name == raw_cand and name not in _NAME_CONTACT_EXCLUDES:
            out.append((m.start(1), m.end(1), "NAME"))

    # 6) 含间隔号的少数民族姓名：“合力木妮萨·阿卜力克木”（至少一段>=3字且排除地名/“中国·绍兴”）
    for m in _MINORITY_INLINE_RE.finditer(text):
        val = m.group(1)
        if any(ch in val for ch in "省市区县州"):
            continue
        parts = re.split(r"[·•・]", val)
        if max(len(p) for p in parts) < 3:
            continue
        if any(p in ("中国", "中华", "全国", "国际") for p in parts):
            continue
        out.append((m.start(1), m.end(1), "NAME"))
    return out


# ---------------------------------------------------------------------------
# 机构 / 企业名称
# ---------------------------------------------------------------------------

_ORG_STRONG_SUFFIX = (
    "有限责任公司", "股份有限公司", "有限公司", "集团", "分公司", "子公司",
    "事务所", "研究院", "设计院", "设计研究院", "建筑设计院", "工程咨询院",
    "测绘院", "勘察院", "规划院", "检测院",
    "合作社", "工作室", "基金会", "协会",
    "银行", "支行", "分行", "信用社", "营业部",
    # 政府机关 / 事业单位
    "人民政府", "政府", "街道办事处", "办事处", "管委会", "村委会", "居委会",
    "委员会", "法院", "检察院", "派出所", "公安局", "财政局", "国土资源局", "教育局",
    "建设局", "住建局", "自然资源局", "规划局", "环保局", "生态环境局",
    "交通运输局", "水利局", "农业农村局", "审计局", "统计局", "民政局",
    "人社局", "医保局", "卫健委", "发改委", "经信局", "科技局", "商务局",
    "文旅局", "应急管理局", "管理局", "监督局", "分局", "总局", "管理处",
)
_ORG_WEAK_SUFFIX = ("公司", "中心", "医院", "学校", "大学", "学院", "工厂", "厂",
                    "商行", "商店", "门市部", "农场", "酒店", "宾馆", "超市", "药房", "诊所", "物业")
_ORG_CHAIN_SUFFIX = frozenset({
    "有限责任公司", "股份有限公司", "有限公司", "集团", "分公司", "子公司",
    "支行", "分行", "营业部", "研发中心", "研究院", "设计院",
})
_ORG_SUFFIX_RE = re.compile(
    "(?:" + "|".join(sorted(_ORG_STRONG_SUFFIX + _ORG_WEAK_SUFFIX, key=len, reverse=True)) + ")"
)
_ORG_CHAR = re.compile(rf"[{CJK}A-Za-z0-9·（）()]")
_ORG_LEAD_STOP = set("的本该贵我你他她它们此各某全分总母子弟并和与及或等对为是在由从于将把被向给按据经已未不没无非很更最又再才就都也还而但却则如若因所其之了着过么呢吧啊呀嘛")
_ORG_EXTRA_STOPS = frozenset({
    "委托", "起诉", "诉", "签约", "原告", "被告", "第三人", "甲方", "乙方", "丙方",
    "根据", "按照", "依照", "前往", "报送", "投保公司", "投保", "开户行", "开户银行",
    "转入", "转给", "合作方", "曾任职", "任职", "突发", "不适", "入住", "并移送",
    "移送", "涉及", "提交", "设立", "成立", "就读", "符合", "抵押给", "抵押",
    "开票方", "收款方", "付款方", "出票方", "施工方", "设计方", "监理方",
    "承建方", "承包方", "发包方", "开发商", "是由", "系由", "均由", "提供",
    "勘察单位", "设计单位", "施工单位", "监理单位", "建设单位", "代建单位",
    "委托单位", "审计单位", "编制单位", "主送单位", "抄送单位", "拟稿部门",
    "移交给", "移交", "交付给", "转交", "发包给", "委托给",
    "贵公司", "本公司", "该公司",
})

# 通用行业/机构泛称与国家级公开部委，绝不误脱为专名机构
_ORG_GENERIC_EXACT = frozenset({
    "互联网公司", "房地产公司", "科技公司", "贸易公司", "商业银行", "地方政府",
    "人民法院", "基层法院", "审计委员会", "律师事务所", "会计师事务所",
    "税务师事务所", "会计事务所", "造价事务所", "审计事务所", "主管税务机关",
    "云计算中心", "政务服务中心", "职业技术学院", "五星级酒店", "境外子公司",
    "控股集团", "省级税务局", "基层税务所", "主管税务分局", "税务分局",
    "市县财政局", "财政局", "税务局", "税务所", "稽查局", "开户银行", "收款银行",
    "开户行", "银行", "法院", "政府", "医院", "学校", "工厂", "超市", "药房",
    "民营厂", "民办学校", "营业部", "企业", "单位", "公司", "机构", "事务所",
    "股份有限公司", "有限责任公司", "有限公司", "委员会", "研究所", "研究院",
    "第一稽查局", "税务机关",
    "贵公司", "本公司", "该公司", "总公司", "分子公司", "各区域公司",
    "我们接受委托", "成本管理部",
    "市政府", "省政府", "区政府", "县政府", "镇政府", "乡政府",
    "管理处", "建设局", "住建局", "自然资源局", "规划局", "医保局", "发改委",
    "测绘院", "勘察院", "规划院", "检测院",
    # 国家级公开部委与机关（保留完整法条与政策引用语境）
    "国务院", "财政部", "国家税务总局", "税务总局", "司法部", "商务部",
    "住建部", "住房和城乡建设部", "自然资源部", "人力资源和社会保障部",
    "中国人民银行", "证监会", "中国证监会", "国家发展和改革委员会", "国家发改委",
    "国家市场监督管理总局", "最高人民法院", "最高人民检察院",
    "全国人大常委会", "全国人民代表大会",
})
_ORG_GENERIC_PREFIX_WORDS = frozenset({
    "互联网", "房地产", "商业", "地方", "人民", "基层", "审计", "律师", "会计师",
    "云计算", "政务服务", "职业技术", "五星级", "境外", "控股", "省级", "市县",
    "民营", "民办", "外资", "合资", "国有", "公办", "私立", "私立", "普通",
})

ORG_LABELS = (
    "公司名称", "单位名称", "企业名称", "客户名称", "供应商名称", "纳税人名称",
    "购买方名称", "销售方名称", "开户名称", "账户名称", "单位", "公司", "企业",
    "客户", "供应商", "服务商", "承运人", "抬头",
)
_ORG_LABEL_RE = re.compile(
    r"(?:" + "|".join(sorted(ORG_LABELS, key=len, reverse=True)) + r")\s*[:：]\s*"
)
_ORG_VALUE_RE = re.compile(rf"[{CJK}A-Za-z0-9·（）()]{{2,36}}")
_ORG_TAIL_OK = set("公司集团厂店行中心院校院所部会站场室队社")


_ORG_LEAD_WORDS = re.compile(
    r"(?:名称为|更正为|变更为|更名为|称为|作为|定为|改为|投保公司为|开户行为|"
    r"是由|系由|均由|按规定向|规定向|依法向|应当向|"
    r"开票方|收款方|付款方|出票方|购买方|销售方|承建方|"
    r"施工方|设计方|监理方|代建方|受托方|委托方|发包方|承包方|出租方|"
    r"承租方|开发商|供应商|服务商|采购方|被投资企业|"
    r"勘察单位|设计单位|施工单位|监理单位|建设单位|代建单位|委托单位|审计单位|"
    r"编制单位|主送单位|抄送单位|拟稿部门|移交给|移交|交付给|转交|发包给|委托给)"
)
_NON_ORG_UNIT_RE = re.compile(r"(?:人民币|万元|元/|角分|平均工资|考核|比例|百分比|\d+/\d+)")


_ORG_SPLIT_CHAIN_RE = re.compile(
    r"(?:有限责任公司|股份有限公司|有限公司|集团|银行|法院|医院|学校|机关|事务所|协会)(?:诉被告|诉|与乙方|与|和乙方|和|以及|及)"
)


_ORG_DATE_LEAD_RE = re.compile(r"\d{2,4}年\d{1,2}月(?:\d{1,2}日)?[向在到由从]?")


def _trim_org(pre: str) -> Optional[str]:
    i = 0
    while i < len(pre) and (pre[i] in _ORG_LEAD_STOP or pre[i].isdigit() or pre[i] in "、，,.。;；:：()（）"):
        i += 1
    pre = pre[i:]
    # 剥离如“2019年9月30日向”之类的日期叙述前缀
    pre = _ORG_DATE_LEAD_RE.split(pre)[-1]
    # 叙述句里的“名称为/更正为”不属于机构名
    hits = list(_ORG_LEAD_WORDS.finditer(pre))
    if hits:
        pre = pre[hits[-1].end():]
    # 若回溯跨越了前一家已闭合机构+连接词（如“原告A公司诉被告B”），截断只保留后半段
    split_hits = list(_ORG_SPLIT_CHAIN_RE.finditer(pre))
    if split_hits:
        pre = pre[split_hits[-1].end():]
    pre = trim_leading_clauses(pre, extra_stop_words=_ORG_EXTRA_STOPS)
    pre = pre.strip("、，,.。;；:：()（）")
    if not (2 <= len(pre) <= 34):
        return None
    return pre


_ORG_HINTS = (
    "公司", "集团", "厂", "中心", "事务所", "研究院", "设计院", "医院", "学校", "大学",
    "学院", "银行", "支行", "分行", "合作社", "工作室", "协会", "基金会", "酒店", "宾馆",
    "超市", "药房", "诊所", "物业", "局", "院", "校", "所", "社", "委", "办",
    "站", "店", "场", "馆", "园", "政府", "办事处", "村委会", "居委会",
)


def _looks_like_org(value: str) -> bool:
    """“单位：人民币元(列至角分)”这种不是机构名，需要排除。"""
    v = value.strip()
    if len(v) < 3 or v in _ORG_GENERIC_EXACT or _NON_ORG_UNIT_RE.search(v):
        return False
    return any(h in v for h in _ORG_HINTS)


def _is_generic_org(pre: str, suffix: str, full: str) -> bool:
    if full in _ORG_GENERIC_EXACT:
        return True
    if pre in _ORG_GENERIC_PREFIX_WORDS:
        return True
    if suffix == "营业部" and not any(k in pre for k in ("银行", "分行", "支行", "证券", "信托", "保险")):
        return True
    return False


def _merge_overlapping(spans: List[Span], text: str = "") -> List[Span]:
    """仅合并真正重叠的区间，或直接相接且后者为机构延伸后缀（如 银行 + 股份有限公司 + 营业部）。"""
    if not spans:
        return spans
    spans = sorted(spans)
    merged: List[List] = [[spans[0][0], spans[0][1], spans[0][2]]]
    for s, e, t in spans[1:]:
        prev_s, prev_e, _ = merged[-1]
        if s < prev_e:
            merged[-1][1] = max(prev_e, e)
        elif s == prev_e and text and text[s:e] in _ORG_CHAIN_SUFFIX:
            merged[-1][1] = e
        else:
            merged.append([s, e, t])
    return [(a, b, t) for a, b, t in merged]


_ORG_BRANCH_TAIL_RE = re.compile(rf"([{CJK}]{{1,8}})(分公司|支行|分行|营业部)")
_ORG_PRONOUN_PREFIXES = ("贵", "本", "该", "其", "此", "某", "各", "分子", "区域", "各区域")


def find_orgs(text: str) -> List[Span]:
    out: List[Span] = []
    n = len(text)
    # 1) 后缀扫描：命中后缀后向前回溯机构名主体（纯字符判断 + 括号平衡校验 + jieba 词边界清洗前缀动词）
    for m in _ORG_SUFFIX_RE.finditer(text):
        s, e = m.span()
        i = s
        paren_depth = 0
        while i > 0 and s - i < 36:
            ch = text[i - 1]
            if ch in "）)":
                paren_depth += 1
            elif ch in "（(":
                if paren_depth <= 0:
                    break
                paren_depth -= 1
                # 若括号内包含6位以上数字（如身份证/手机号/编号），说明括号属于前一个实体，不可跨过
                inner_close = text.find("）", i) if ch == "（" else text.find(")", i)
                if inner_close != -1 and inner_close < s:
                    inner = text[i:inner_close]
                    if re.search(r"\d{6,}", inner):
                        i = inner_close + 1
                        break
            elif not (ch.isalnum() or ch == "·"):
                break
            i -= 1
        # 若回溯结束时仍存在未闭合的右括号（如“...0012）因突发...”），回退到最右侧未闭合右括号之后
        if paren_depth > 0:
            last_close = max(text.rfind("）", i, s), text.rfind(")", i, s))
            if last_close != -1:
                i = last_close + 1
        pre = _trim_org(text[i:s])
        if not pre:
            continue
        start = s - len(pre)
        suffix = m.group(0)
        full = text[start:e]
        if e < n and text[e] == "法":
            continue
        if suffix == "公司" and pre.endswith(_ORG_PRONOUN_PREFIXES):
            continue
        if _is_generic_org(pre, suffix, full):
            continue
        # 弱后缀容易误伤普通词，要求名称主体至少 3 个字，或前面有明确标签
        if suffix in _ORG_WEAK_SUFFIX and len(pre) < 3 and not _ORG_LABEL_RE.search(text[max(0, start - 8):start]):
            continue
        # 延伸拼接紧跟其后的分支后缀（如“...股份有限公司”+“嵊州分公司”），防止二次翻转
        if full.endswith(("公司", "集团", "银行")):
            bm = _ORG_BRANCH_TAIL_RE.match(text, e)
            if bm and not any(c in "的和与及或在到由为是并等" for c in bm.group(1)):
                e = bm.end()
        out.append((start, e, "ORG"))
    # 2) 标签捕获：“纳税人名称：xxx”
    for m in _ORG_LABEL_RE.finditer(text):
        vm = _ORG_VALUE_RE.match(text, m.end())
        if not vm:
            continue
        val = vm.group(0)
        val = re.split(r"(?:的|为|是|，|,|。|;|；)", val)[0]
        if 2 <= len(val) <= 36 and _looks_like_org(val):
            out.append((m.end(), m.end() + len(val), "ORG"))
    return _merge_overlapping(out, text)


# ---------------------------------------------------------------------------
# 地址
# ---------------------------------------------------------------------------

ADDR_LABELS = (
    "地址", "住址", "所在地", "注册地址", "经营地址", "办公地址", "通信地址",
    "收货地址", "开户地址", "注册地", "经营场所", "住所", "营业地址", "联系地址",
    "建设位置", "用地位置", "坐落位置", "项目位置",
)
_ADDR_LABEL_RE = re.compile(
    r"(?:" + "|".join(sorted(ADDR_LABELS, key=len, reverse=True)) + r")[ \t]*(?:[:：][ \t]*|为[ \t]*|[ \t]+)"
)
_ADDR_ANCHOR_RE = re.compile(
    rf"(?:[{CJK}]{{1,8}}(?:小区|花园|大厦|广场|公寓|园区|写字楼|商城|市场|天地)"
    rf"|[{CJK}]{{1,10}}(?:大道|大街|街道|路|街|巷|胡同|弄)"
    rf"|[{CJK}]{{1,6}}(?:镇|乡|村))"
)
_ADDR_LEFT_STOP = set("址于在住往到由自从向的是：:，,。；;、\n\r\t 的")
_ADDR_TAIL_RE = re.compile(
    rf"(?:[A-Za-z]\d{{0,2}}(?:栋|幢|座|区|单元|楼|室)"
    rf"|(?:\d{{1,6}}|[一二三四五六七八九十百千万甲乙丙丁]{{1,5}})(?:号楼|号院|号|栋|幢|单元|室|楼|层|座|户|铺|院)){{0,6}}"
)
_ADDR_RIGHT_OK = re.compile(rf"[{CJK}0-9A-Za-z\-－]")
_ADDR_STOP_KEYWORDS = (
    "。", "；", ";", "联系电话", "电话", "手机", "邮编", "电子邮箱", "邮箱", "传真",
    "联系人", "法定代表人", "法人", "单位", "公司名称", "开户银行", "开户行",
    "银行账号", "账号", "纳税人", "统一社会信用代码", "公民身份号码", "身份证", "微信",
)
_ADDR_NON_PLACE_RE = re.compile(r"^(?:同上|详见附件|见附件|与营业执照一致|暂未|暂无|无|略)")
_ADDR_GENERIC_ANCHORS = frozenset({
    "商住小区", "住宅小区", "老旧小区", "新建小区", "普通小区", "高档小区",
    "商业小区", "居民小区", "安置小区", "工业园区", "产业园区", "科技园区",
    "物流园区", "商业广场", "购物广场", "办公大厦", "商务大厦", "农贸市场",
    "消费市场", "资本市场", "人才市场", "交易市场",
})
_ADDR_ANCHOR_SUFFIX_RE = re.compile(
    r"(?:小区|园区|开发区|广场|大厦|花园|公寓|写字楼|商城|市场|天地)$"
)


def find_addresses(text: str) -> List[Span]:
    out: List[Span] = []
    n = len(text)

    # 1) 标签捕获：禁止跨换行与句号/其他字段边界，超长时截断而非抛弃
    for m in _ADDR_LABEL_RE.finditer(text):
        start = m.end()
        end = min(n, start + 100)
        nl = text.find("\n", start, end)
        if nl != -1:
            end = nl
        seg = text[start:end]
        cut = len(seg)
        for kw in _ADDR_STOP_KEYWORDS:
            p = seg.find(kw)
            if p != -1:
                cut = min(cut, p)
        seg = seg[:cut].strip().strip("，,。;；:：")
        if seg.endswith("联系"):
            seg = seg[:-2].strip("，,。;；:： ")
        if len(seg) > 80:
            seg = seg[:80].rstrip("，,。;；:： ")
        if len(seg) >= 5 and not _ADDR_NON_PLACE_RE.match(seg):
            out.append((start, start + len(seg), "ADDRESS"))

    # 2) 锚点回溯：兜住无标签的地址
    for m in _ADDR_ANCHOR_RE.finditer(text):
        s, e = m.span()
        i = s
        while i > 0 and s - i < 34:
            ch = text[i - 1]
            if ch in _ADDR_LEFT_STOP or not (ch.isalnum() or ch in "-－"):
                break
            i -= 1
        while i < s and text[i] in _ADDR_LEFT_STOP:
            i += 1
        tail = _ADDR_TAIL_RE.match(text, e)
        j = tail.end() if tail else e
        # 地址后面紧跟普通汉字，说明“村/路/街”只是词的一部分（如“农村商业银行”），不是地址
        if j < n and _CJK_CHAR_RE.match(text[j]) and text[j] not in "号栋室楼单元院层座户组区":
            continue
        raw_prefix = text[i:s]
        trimmed_prefix = trim_leading_clauses(
            raw_prefix,
            extra_stop_words=frozenset({"研发部", "办公点", "居住于", "搬迁至", "建设位置为", "用地位置为", "位置为", "建设位置"}),
        )
        if len(trimmed_prefix) < len(raw_prefix):
            i += len(raw_prefix) - len(trimmed_prefix)
        for lead_stop in ("建设位置为", "用地位置为", "坐落位置为", "项目位置为", "位置为", "地址为", "地址是"):
            p = text.find(lead_stop, i, min(j, i + 12))
            if p != -1:
                i = p + len(lead_stop)
                break
        cand = text[i:j]
        if not (6 <= len(cand) <= 80):
            continue
        has_digit = bool(re.search(r"\d", cand))
        if not has_digit and not is_word_aligned(text, i, j):
            continue
        # 剔除锚点后缀本身自带的“区/园”字（如“商住小区”“工业园区”），防止自证通过省市区县门槛
        cand_body = _ADDR_ANCHOR_SUFFIX_RE.sub("", cand)
        has_admin = bool(re.search(r"[省市区县]", cand_body))
        if not (re.search(rf"[{CJK}]", cand) and (has_digit or has_admin)):
            continue
        if not has_digit and not has_admin and any(cand.endswith(ga) for ga in _ADDR_GENERIC_ANCHORS):
            continue
        out.append((i, j, "ADDRESS"))
    return out


# ---------------------------------------------------------------------------
# 开户行 / 老税号
# ---------------------------------------------------------------------------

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
            continue  # 已由 USCC 规则覆盖
        if len(raw) >= 15:
            out.append((vm.start(1), vm.end(1), "TAXNO"))
    return out


# ---------------------------------------------------------------------------
# 税务 / 证照 / 发票
# ---------------------------------------------------------------------------

# 税务机关：以“税务局/税务所/税务分局/稽查局”为锚点向前回溯
_TAXORG_SUFFIX_RE = re.compile(r"(?:税务局|税务所|税务分局|稽查局)")
_TAXORG_LEAD_STOP = set("向在到由经与和及对为是该本此各某其了着主管所级当地的、，。：:")
_TAXORG_GENERIC_PREFIX = frozenset({"省级", "基层", "主管", "主管税务", "市县", "各市县", "第一"})


def find_tax_orgs(text: str) -> List[Span]:
    out: List[Span] = []
    for m in _TAXORG_SUFFIX_RE.finditer(text):
        s, e = m.span()
        # “主管税务所（科/分局）”这类是字段名，不是机构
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
        # 若跨越前一个税务所/局的并列连接词（如“基层税务所及主管税务分局”），只取最后一个连接词之后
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
        if len(seg) < 2 or seg in _TAXORG_GENERIC_PREFIX or (seg + m.group(0)) in _ORG_GENERIC_EXACT:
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
# 房产/税源编号：F33068320240008241、T330683...
_PROPERTY_CODE_RE = re.compile(r"(?<![0-9A-Za-z])([FT]\d{17})(?![0-9A-Za-z])")
_PROPERTY_NON_PII_PREFIX_RE = re.compile(r"(?:电商订单|物流单|运单|订单|单号)\s*$")


def find_property_numbers(text: str) -> List[Span]:
    out: List[Span] = []
    # 先用子串预筛，普通文档直接跳过
    if "证号" in text or "不动产权" in text or "房产证" in text or "房权证" in text or "编号" in text:
        for m in _PROPERTY_LABEL_RE.finditer(text):
            vm = _PROPERTY_VALUE_RE.match(text, m.end())
            if not vm:
                continue
            val = vm.group(0).rstrip("。，,;；、")
            # 若开头就是 F/T + 17 位编码（如 F33068320240008241及不动产权证号...），仅取编码本身
            m_ft = _PROPERTY_CODE_RE.match(val)
            if m_ft:
                val = m_ft.group(1)
            else:
                # 遇到“第001号已抵押给银行”这类，在“号”后立即截断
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
# 全国投资项目在线审批监管平台代码：2017-330000-70-03-088760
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


# 公文文号：嵊州税甘通〔2025〕2021号、京财税【2024】15号、京财税〔2024〕第15号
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
# 国家级公开法律法规/规范性文件文号前缀，默认保留以便准确引用税法条文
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
        # 先截断落在前缀内部的连接/动词停用词（如“...税务所下发杭税西通” -> “杭税西通”）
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


# ---------------------------------------------------------------------------
# 规则装配
# ---------------------------------------------------------------------------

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
    """加载外部 JSON 规则。

    文件格式::

        {"rules": [
          {"name": "EMP_ID", "label": "工号", "pattern": "(?<=工号[:：])\\\\s*[A-Z]{2}\\\\d{6}"},
          {"name": "PROJECT", "label": "项目代号", "pattern": "PRJ-\\\\d{4}-\\\\d{3}"}
        ]}
    """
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
    """为用户交互选定的特定实体词构建精确字面量匹配规则。

    entities: 形如 [("NAME", "刘晓庆"), ("ORG", "管理组"), ...]
    """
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
        from .ner import NERDetector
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
