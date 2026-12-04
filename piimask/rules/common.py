"""隐私规则公共基线：类型定义、优先级、占位符判定与校验位算法。"""

from __future__ import annotations

import re
from functools import lru_cache
from typing import Tuple

Span = Tuple[int, int, str]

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


TOKEN_LIKE = re.compile(r"\[\[\s*[A-Z][A-Z0-9]{0,15}\s*_\s*\d+\s*\]\]")


def is_token(s: str) -> bool:
    return TOKEN_LIKE.fullmatch(s) is not None


_ID_WEIGHTS = (7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2)
_ID_CHECK = "10X98765432"
_PROVINCE = (
    set(range(11, 16))
    | {21, 22, 23}
    | set(range(31, 38))
    | set(range(41, 47))
    | {50, 51, 52, 53, 54}
    | set(range(61, 66))
    | {71, 81, 82, 83}
)

_USCC_CHARS = "0123456789ABCDEFGHJKLMNPQRTUWXY"
_USCC_WEIGHTS = (1, 3, 9, 27, 19, 26, 16, 17, 20, 29, 25, 13, 8, 24, 10, 30, 28)


def _valid_date(y: int, m: int, d: int) -> bool:
    if not (1900 <= y <= 2100):
        return False
    if not (1 <= m <= 12):
        return False
    days = (
        31,
        29 if (y % 4 == 0 and y % 100 != 0 or y % 400 == 0) else 28,
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    )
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
    """只校验结构（省份 + 生日 + 末位字符合法），不校验位。"""
    s = s.strip().upper()
    if len(s) != 18 or not s[:17].isdigit() or s[17] not in "0123456789X":
        return False
    if int(s[:2]) not in _PROVINCE:
        return False
    return _valid_date(int(s[6:10]), int(s[10:12]), int(s[12:14]))


@lru_cache(maxsize=8192)
def uscc_struct_ok(s: str) -> bool:
    """只校验结构（登记部门 + 行政区划 + 字符集），不校验位。"""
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
