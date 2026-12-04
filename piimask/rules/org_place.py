"""机构/企业名称与地址识别规则。"""

from __future__ import annotations

import re
from typing import List, Optional

from ..segmenter import is_word_aligned, trim_leading_clauses
from .common import CJK, Span, _CJK_CHAR_RE

_ORG_STRONG_SUFFIX = (
    "有限责任公司", "股份有限公司", "有限公司", "集团", "分公司", "子公司",
    "事务所", "研究院", "设计院", "设计研究院", "建筑设计院", "工程咨询院",
    "测绘院", "勘察院", "规划院", "检测院",
    "合作社", "工作室", "基金会", "协会",
    "银行", "支行", "分行", "信用社", "营业部",
    "人民政府", "政府", "街道办事处", "办事处", "管委会", "村委会", "居委会",
    "委员会", "法院", "检察院", "派出所", "公安局", "财政局", "国土资源局", "教育局",
    "建设局", "住建局", "自然资源局", "规划局", "环保局", "生态环境局",
    "交通运输局", "水利局", "农业农村局", "审计局", "统计局", "民政局",
    "人社局", "医保局", "卫健委", "发改委", "经信局", "科技局", "商务局",
    "文旅局", "应急管理局", "管理局", "监督局", "分局", "总局", "管理处",
)
_ORG_WEAK_SUFFIX = (
    "公司", "中心", "医院", "学校", "大学", "学院", "工厂", "厂",
    "商行", "商店", "门市部", "农场", "酒店", "宾馆", "超市", "药房", "诊所", "物业",
)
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
ORG_GENERIC_EXACT = frozenset({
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
    "国务院", "财政部", "国家税务总局", "税务总局", "司法部", "商务部",
    "住建部", "住房和城乡建设部", "自然资源部", "人力资源和社会保障部",
    "中国人民银行", "证监会", "中国证监会", "国家发展和改革委员会", "国家发改委",
    "国家市场监督管理总局", "最高人民法院", "最高人民检察院",
    "全国人大常委会", "全国人民代表大会",
})
_ORG_GENERIC_EXACT = ORG_GENERIC_EXACT

_ORG_GENERIC_PREFIX_WORDS = frozenset({
    "互联网", "房地产", "商业", "地方", "人民", "基层", "审计", "律师", "会计师",
    "云计算", "政务服务", "职业技术", "五星级", "境外", "控股", "省级", "市县",
    "民营", "民办", "外资", "合资", "国有", "公办", "私立", "普通",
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
    pre = _ORG_DATE_LEAD_RE.split(pre)[-1]
    hits = list(_ORG_LEAD_WORDS.finditer(pre))
    if hits:
        pre = pre[hits[-1].end():]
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
    v = value.strip()
    if len(v) < 3 or v in ORG_GENERIC_EXACT or _NON_ORG_UNIT_RE.search(v):
        return False
    return any(h in v for h in _ORG_HINTS)


def _is_generic_org(pre: str, suffix: str, full: str) -> bool:
    if full in ORG_GENERIC_EXACT:
        return True
    if pre in _ORG_GENERIC_PREFIX_WORDS:
        return True
    if suffix == "营业部" and not any(k in pre for k in ("银行", "分行", "支行", "证券", "信托", "保险")):
        return True
    return False


def _merge_overlapping(spans: List[Span], text: str = "") -> List[Span]:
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
                inner_close = text.find("）", i) if ch == "（" else text.find(")", i)
                if inner_close != -1 and inner_close < s:
                    inner = text[i:inner_close]
                    if re.search(r"\d{6,}", inner):
                        i = inner_close + 1
                        break
            elif not (ch.isalnum() or ch == "·"):
                break
            i -= 1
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
        if suffix in _ORG_WEAK_SUFFIX and len(pre) < 3 and not _ORG_LABEL_RE.search(text[max(0, start - 8):start]):
            continue
        if full.endswith(("公司", "集团", "银行")):
            bm = _ORG_BRANCH_TAIL_RE.match(text, e)
            if bm and not any(c in "的和与及或在到由为是并等" for c in bm.group(1)):
                e = bm.end()
        out.append((start, e, "ORG"))
    for m in _ORG_LABEL_RE.finditer(text):
        vm = _ORG_VALUE_RE.match(text, m.end())
        if not vm:
            continue
        val = vm.group(0)
        val = re.split(r"(?:的|为|是|，|,|。|;|；)", val)[0]
        if 2 <= len(val) <= 36 and _looks_like_org(val):
            out.append((m.end(), m.end() + len(val), "ORG"))
    return _merge_overlapping(out, text)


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
        cand_body = _ADDR_ANCHOR_SUFFIX_RE.sub("", cand)
        has_admin = bool(re.search(r"[省市区县]", cand_body))
        if not (re.search(rf"[{CJK}]", cand) and (has_digit or has_admin)):
            continue
        if not has_digit and not has_admin and any(cand.endswith(ga) for ga in _ADDR_GENERIC_ANCHORS):
            continue
        out.append((i, j, "ADDRESS"))
    return out
