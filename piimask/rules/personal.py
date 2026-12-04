"""个人敏感信息与通信/凭据规则：证件、银行卡、电话、邮箱、IP、车牌、护照、社交、密钥、姓名。"""

from __future__ import annotations

import re
from typing import List, Optional

from ..segmenter import is_common_non_name, is_word_aligned, pos_tokenize, trim_leading_clauses
from .common import (
    CJK,
    Span,
    id15_valid,
    id_card_struct_ok,
    id_card_valid,
    is_token,
    luhn_ok,
    uscc_struct_ok,
    uscc_valid,
)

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
_SECRET_URI_RE = re.compile(r"://[^/\s:@]{1,64}:([^/\s]{3,128})@(?=[A-Za-z0-9.\-:\[\]]+)")

_BANKCARD_GROUPED_RE = re.compile(
    r"(?<![\dA-Za-z])(\d{4}(?:[ \-\u3000]\d{3,6}){2,4}(?:[ \-\u3000]\d{1,9})?)(?![\dA-Za-z])"
)
_IDCARD_PERMIT_RIGHT_RE = re.compile(r"许可证|施工许可|规划许可|预售许可")
_IDCARD_PERMIT_LEFT_RE = re.compile(r"(?:施工|规划|预售|工程)许可证?(?:编号|号码)?\s*(?:为|[:：])?\s*$")


def _has_non_pii_id_prefix(text: str, start: int) -> bool:
    ctx = text[max(0, start - 12):start]
    if _IDENT_PII_PREFIX_RE.search(ctx):
        return False
    return _IDENT_NON_PII_PREFIX_RE.search(ctx) is not None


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


SURNAMES = frozenset(
    "王李张刘陈杨黄赵吴周徐孙马朱胡郭何高林罗郑梁谢宋唐许韩冯邓曹彭曾肖田董袁潘于蒋蔡余杜叶程苏魏吕丁任沈姚卢姜崔钟谭陆汪范金石廖贾夏韦付方白邹孟熊秦邱江尹薛闫段雷侯龙史陶黎贺顾毛郝龚邵万钱严覃武戴莫孔向汤常温康施文牛樊葛邢安齐易乔伍庞颜倪庄聂章鲁岳翟殷詹申欧耿关兰焦俞左柳甘祝包宁尚符舒阮柯纪梅童凌毕单季裴霍涂成苗谷盛曲翁冉骆蓝路游辛靳管柴蒙鲍华喻祁蒲房滕屈饶解牟艾尤阳时穆农司卓古吉缪简车项连芦麦褚娄窦戚岑景党宫费卜冷晏席卫米柏宗瞿桂全佟应臧闵苟邬边卞姬师和仇栾隋商刁沙荣巫寇桑郎甄丛仲虞敖巩明佘池查麻苑迟邝"
)
COMPOUND_SURNAMES = frozenset(
    "欧阳 司马 司空 司徒 上官 诸葛 东方 独孤 南宫 慕容 皇甫 尉迟 长孙 宇文 申屠 夏侯 公孙 公羊 令狐 钟离 澹台 太史 端木 万俟 闻人 赫连 拓跋 轩辕 呼延 羊舌 微生 梁丘 左丘 东门 西门 南门 北宫 东郭 百里 濮阳 淳于 单于 仲孙 鲜于 闾丘 宗政 段干 乐正 漆雕 谷梁 第五".split()
)

_NAME_STOP_CHARS = set("的是在和与及对为等并或把被从由向于以就都也还又而但却则如若因所其之了着过们么呢吧啊呀嘛本该公司单位部委办局处科室厅中心院校厂店行号楼层栋室路街镇乡村省市区县年月日时分秒第各每某个位员工作权利义务")
_STRONG_LABEL_TAIL_STOP = set("的是了着过公单位部委办局处科室厅院校厂店号楼层栋室")
_NAME_TRAILING_WORDS = (
    "先生", "女士", "小姐", "同志", "老师", "医生", "经理", "主任", "总监", "总",
    "同学", "教授", "律师",
)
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
_NAME_AGENT_RE = re.compile(
    rf"(?:由|经|向|与|和|及)\s*([{CJK}]{{2,4}})(?=负责|经办|签署|代表|办理|审核|确认|对接|验收|签字)"
)
_NAME_BEFORE_CONTACT_RE = re.compile(
    rf"(?:^|[\r\n，,；;、\s：:（(])([{CJK}]{{2,4}})(?=\s*[,，、:：;；\s（(]\s*(?:(?:\+?86[\s\-]?)?1[3-9]\d{{9}}|\d{{17}}[\dXx]|[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{{2,}}))"
)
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
    for m in _STRONG_NAME_LABEL_RE.finditer(text):
        pos = m.end()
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
        if not has_sep and not is_word_aligned(text, start, start + len(name)):
            continue
        out.append((start, start + len(name), "NAME"))

    for m in _NAME_SUFFIX_RE.finditer(text):
        raw_pre = m.group(1)
        trimmed = trim_leading_clauses(raw_pre)
        offset = len(raw_pre) - len(trimmed)
        cand = trimmed
        name = _clean_name(cand, strict_stop=False) if cand else None
        if not name and len(raw_pre) >= 3:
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

    for m in _NAME_AGENT_RE.finditer(text):
        raw_cand = m.group(1)
        if is_common_non_name(raw_cand):
            continue
        name = _clean_name(raw_cand, strict_stop=True)
        if name and not is_common_non_name(name):
            out.append((m.start(1), m.start(1) + len(name), "NAME"))

    for m in _NAME_BEFORE_CONTACT_RE.finditer(text):
        raw_cand = m.group(1)
        if raw_cand in _NAME_CONTACT_EXCLUDES or is_common_non_name(raw_cand):
            continue
        name = _clean_name(raw_cand, strict_stop=True)
        if name and name == raw_cand and name not in _NAME_CONTACT_EXCLUDES:
            out.append((m.start(1), m.end(1), "NAME"))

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
