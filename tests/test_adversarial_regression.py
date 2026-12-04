# -*- coding: utf-8 -*-
"""高强度对抗回归测试套件（236 条单句样本 + 引擎机制边界断言）。

覆盖 Stage 1 修复的核心脱敏漏洞与稳定性基线：
1. 零未捕获异常（税号 15/20 位崩溃清零）
2. 纯规则模式 100% 幂等（236/236）
3. 纯规则与 NER 增强模式 100% 还原一致（236/236）
4. P0 高危泄漏（邮箱中文粘连、身份证 X/83/分隔、对公银行账号、JSON/Python/中文/URI/云密钥）全部拦截
5. P0/P1 高频误脱与多脱（2 字地名跨词、村镇动词、泛称机构、机构合并、地址跨句/跨行、Vault 跨句污染）修复验证
"""

from __future__ import annotations

import sys
import tempfile
import time
import unittest
from pathlib import Path
from typing import Dict, List
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from piimask.engine import Masker
from piimask.handlers import FileResult, extract_all_text, process
from piimask.ner import NERDetector, is_ner_available
from piimask.vault import Vault


# ---------------------------------------------------------------------------
# 校验位构造辅助
# ---------------------------------------------------------------------------
_ID_W = (7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2)
_ID_C = "10X98765432"


def _make_id18(prefix17: str) -> str:
    total = sum(int(c) * w for c, w in zip(prefix17, _ID_W))
    return prefix17 + _ID_C[total % 11]


def _make_bad_id18(prefix17: str) -> str:
    good = _make_id18(prefix17)
    return prefix17 + ("0" if good[-1] != "0" else "1")


_USCC_CHARS = "0123456789ABCDEFGHJKLMNPQRTUWXY"
_USCC_W = (1, 3, 9, 27, 19, 26, 16, 17, 20, 29, 25, 13, 8, 24, 10, 30, 28)


def _make_uscc(prefix17: str) -> str:
    total = sum(_USCC_CHARS.index(c) * w for c, w in zip(prefix17, _USCC_W))
    chk = 31 - total % 31
    if chk == 31:
        chk = 0
    return prefix17 + _USCC_CHARS[chk]


def _make_bad_uscc(prefix17: str) -> str:
    good = _make_uscc(prefix17)
    return prefix17 + ("A" if good[-1] != "A" else "B")


def _make_luhn(prefix: str) -> str:
    tmp = [int(c) for c in prefix] + [0]
    total = 0
    for i, d in enumerate(reversed(tmp)):
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return prefix + str((10 - (total % 10)) % 10)


def _make_bad_luhn(prefix: str) -> str:
    good = _make_luhn(prefix)
    return prefix + str((int(good[-1]) + 1) % 10)


ID_VALID_NUM = _make_id18("11010519900307001")
ID_VALID_X = next(_make_id18(f"11010519900307{k:03d}") for k in range(100) if _make_id18(f"11010519900307{k:03d}").endswith("X"))
ID_INVALID_X = next(f"33010619880512{k:03d}X" for k in range(100) if not _make_id18(f"33010619880512{k:03d}").endswith("X"))
ID_INVALID_DIGIT = _make_bad_id18("33010619880512001")
ID_HK_81 = _make_id18("81000019950615001")
ID_MO_82 = _make_id18("82000019921001001")
ID_TW_83 = _make_id18("83000019910228001")

USCC_VALID = _make_uscc("91110108MA01ABCD2")
USCC_INVALID = _make_bad_uscc("91330683146384600")
USCC_FAKE_ORDER = _make_uscc("9120240501ABCDE12")

CARD_16_VALID = _make_luhn("622202100112345")
CARD_19_VALID = _make_luhn("622848001812345678")
CARD_16_INVALID = _make_bad_luhn("120202070990012")
CARD_19_INVALID = _make_bad_luhn("120202070990012345")
ORDER_16_LUHN = _make_luhn("202505010000000")
SEQ_16_LUHN = _make_luhn("123456789012345")


def _build_cases() -> Dict[str, str]:
    cases: List[str] = [
        # 1. IDCARD (14)
        f"申请人身份证号：{ID_VALID_NUM}。",
        f"证件号码为{ID_VALID_X}，请核验。",
        f"证件号码为{ID_VALID_X.lower()}，请核验。",
        f"身份证：{ID_VALID_NUM[:6]} {ID_VALID_NUM[6:14]} {ID_VALID_NUM[14:]}",
        f"身份证：{ID_VALID_NUM[:6]}-{ID_VALID_NUM[6:14]}-{ID_VALID_NUM[14:]}",
        f"手误登记身份证号{ID_INVALID_DIGIT}，请确认。",
        f"手误登记身份证号{ID_INVALID_X}，请确认。",
        "一代身份证号码为110105790307001，仍在使用。",
        "未成年人15位老号110105050307001测试。",
        f"香港居民居住证：{ID_HK_81}。",
        f"澳门居民居住证：{ID_MO_82}。",
        f"台湾居民居住证：{ID_TW_83}。",
        f"日志记录ID{ID_VALID_NUM}与SFZ{ID_VALID_NUM}已提交。",
        "系统流水号110001202405010001，批次号310101250101001已完成。",
        # 2. USCC / TAXNO (10)
        f"统一社会信用代码：{USCC_VALID}。",
        f"统一社会信用代码：{USCC_VALID.lower()}。",
        f"信用代码{USCC_INVALID}与工商公示不一致。",
        f"物流跟踪号{USCC_FAKE_ORDER}已签收。",
        f"信用代码：{USCC_VALID[:6]}-{USCC_VALID[6:14]}-{USCC_VALID[14:]}。",
        "纳税人识别号：330106123456789。",
        "税号 330106123456789 已核销。",
        "企业老税号为330106789012345，需换证。",
        "税号：33010612345678x，请核对。",
        "税务登记号：33010691330106123456。",
        # 3. BANK (14)
        f"个人借记卡号：{CARD_16_VALID}。",
        f"收款卡号：{CARD_19_VALID}。",
        f"卡号：{CARD_16_VALID[:4]} {CARD_16_VALID[4:8]} {CARD_16_VALID[8:12]} {CARD_16_VALID[12:]}。",
        f"卡号：{CARD_16_VALID[:4]}-{CARD_16_VALID[4:8]}-{CARD_16_VALID[8:12]}-{CARD_16_VALID[12:]}。",
        f"卡号：{CARD_19_VALID[:4]} {CARD_19_VALID[4:10]} {CARD_19_VALID[10:]}。",
        f"卡号：{CARD_16_VALID[:4]}\u3000{CARD_16_VALID[4:8]}\u3000{CARD_16_VALID[8:12]}\u3000{CARD_16_VALID[12:]}。",
        f"银行账号：{CARD_19_INVALID}，对公账户：{CARD_16_INVALID}。",
        "对公基本户账号：120202070990012，一般户：330016161350。",
        f"电商订单号{ORDER_16_LUHN}，结算流水号{SEQ_16_LUHN}。",
        "开户银行：中国工商银行杭州西湖支行账号1202020709900123456。",
        "开户行 中国建设银行北京中关村支行。",
        "开户银行：中国农业银行股份有限公司浙江省杭州高新技术产业开发区科技城支行。",
        "开户银行：见附件一，收款银行：暂无。",
        "开户行：招商银行杭州分部-高新支行/科技园网点。",
        # 4. PHONE / TEL (16)
        "联系电话：13800138000，备用：+86 13912345678，国际：0086-18688889999。",
        "海外格式：(86)13800138000，(+86) 13900139000。",
        "拨打138.0013.8000或138—0013—8000联系客服。",
        "紧急手机：1380-013-8000 或 1380 013 8000。",
        "log: tel13800138000, id=13800138000abc。",
        "全角号码：１３８００１３８０００。",
        "本次预算金额15000000001元，物料编码13900000000件。",
        "座机：(010)88886666，杭州：（0571）88886666，分机(021)-55556666。",
        "电话：010-88886666 2025年签约生效。",
        "传真：0571-88886666转123456，另一部0571-88886666-801。",
        "单据代码011002100311，补零单号00000012345，版本号01012345678。",
        "全国服务热线400-800-8888，客服800-820-1234，短号95588。",
        "联系人手机13758533712请回复。",
        "致电057188886666预约。",
        "新号段16600112233、19988776655、14711223344。",
        "编号02025010101已归档。",
        # 5. EMAIL (10)
        "邮箱：zhang.san+work@sub.company-tech.com.cn。",
        "联系邮箱zhangsan@company.com，请查收。",
        "请发至zhangsan@qq.com确认收悉。",
        "发送邮件至wangwu@163.com或li@test.cn即可。",
        "邮件（alice@demo.org）及\"bob@demo.net\"。",
        "非标写法：张三@company.com 或 admin@公司.com。",
        "安装依赖npm@10.2.0，并在群里@所有人通知。",
        "本地账户dev@localhost，内网测试root@intranet。",
        "极短邮箱a@b.cn与x@y.io。",
        "异常域名test@my_domain.com或a_b@c-d.com。",
        # 6. MISC_ID (20)
        "护照号：E12345678，旧版G87654321，电子EA1234567。",
        "小写e12345678，外交D12345678，公务P12345678，外国护照US98765432。",
        "设备型号E20250101，批次G20241231，零件号EA1234567，物料EB1234567。",
        "车牌：京A88888，新能源浙AD12345，挂车沪A1234挂，教练浙A1234学。",
        "车牌京A·88888，浙A·D12345，沪A 12345，粤B-88888，小写京a88888。",
        "使馆使224001，领馆粤Z8888港，武警WJ京12345。",
        "设备批次新A202401，传感器云S202401，产品京B1234567。",
        "微信号：wx_test_12345，QQ：123456789，钉钉ID：ding_abc99。",
        "微信号为wx_test_12345，请加QQ号123456789，微信zhangsan888。",
        "微信：_wx_12345，微信：wx_very_long_account_name_2025。",
        "企业微信：wecom_user1，抖音号：dy_889900，Telegram：@dev_alice。",
        "服务器IP：192.168.1.100，公网203.0.113.45，环回127.0.0.1。",
        "升级至v1.2.3.4，环境JDK 1.8.0.321，浏览器Chrome 120.0.6099.130。",
        "依据第1.2.3.4条及编号10.20.30.40规定执行。",
        "无效地址999.888.1.1或256.1.1.1不应脱敏。",
        "IPv6主机2001:0db8:85a3:0000:0000:8a2e:0370:7334与缩写2001:db8::1。",
        "放行网段10.0.0.0/24与端口172.16.0.5:8080。",
        "车牌号京A88888已入库。",
        "QQ：1234，微信：abcd。",
        "护照号E12345678已过期。",
        # 7. SECRET (14)
        '{"password": "SuperSecret123", "api_key": "abc12345678"}',
        "{'password': 'SuperSecret123', 'client_secret': 'xyz_987654321'}",
        "密码：Abc123456!，初始密码：123456，登录密码：P@ssw0rd，密钥：my_secret_key_99，授权码：auth_998877。",
        '配置 password="my pass word" 与 secret=\'hello world 123\'。',
        "Header: Authorization: Bearer abcdef1234567890abcdef。",
        "Keys: LTAI5t8A9B0C1D2E3F4G, AIzaSyD8901234567890123456789, gho_1234567890abcdefghij123456, xoxb-123456-789012-abcdef。",
        "postgres://admin:p@ssword123@db.internal.com:5432/prod",
        "说明：token: 用于身份验证，password=必填项，secret: 请向管理员申请，api_key=your_api_key_here，password=null。",
        "注意：token=1000 或 max_tokens=4096 属于模型参数。",
        "export SECRET_KEY=prod_key_99887766\nAPI_SECRET=live_1234567890",
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
        "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA1234567890\n-----END RSA PRIVATE KEY-----",
        "OPENAI_API_KEY=sk-proj-abcdef1234567890abcdef1234567890",
        "aws_access_key_id = AKIAIOSFODNN7EXAMPLE",
        # 8. NAME (32)
        "致张伟先生：请王建国先生审阅，并联系李四女士。",
        "感谢王先生支持，李女士表示同意，赵总已批示。",
        "联系人：林心如，经办人：刘若英，负责人：杨过，姓名：王为民，姓名：李向阳。",
        "姓名：赵本山，姓名：陈时中，姓名：张月华，姓名：王日升，姓名：高义，姓名：李在明。",
        "联系人：王志工，经办人：陈建工，负责人：刘海师。",
        "姓名：仝伟，联系人：冼明，负责人：谌强，经办人：楚天，姓名：储亮，姓名：操勇。",
        "联系人：欧阳修，经办人：司马迁，负责人：第五明，签约人：诸葛亮。",
        "姓名：阿卜杜拉·买买提，联系人：古丽娜尔•艾力，无标签买买提·吐尔逊前往现场。",
        "姓名：买买提.吐尔逊，经办人：迪丽热巴.木拉提。",
        "联系人：Michael Wang，代表John Smith签署了协议。",
        "签字人：张伟、李强、王芳、赵敏共同确认。",
        "会议纪要：张伟李强共同出席并发表意见。",
        "客户方案已提交，保障用户安全，提升客户体验。",
        "对方全额退款，对方明确表示同意，对方和解协议，对方费用由对方承担。",
        "编制方案如下，编制成果验收，编制项目预算，编制说明见附表。",
        "员工安全培训，维护员工关系，客户关系管理，客户高管出席，患者康复出院。",
        "项目经理安排会议，主任医师查房，老师傅手艺精湛。",
        "本单由高管确认，由商家确认，由安全负责，由项目负责，由文秘办理，由华东负责。",
        "方案：13800138000，常驻，13800138000，测试（13800138000）。",
        "陈大锤与李铁牛在食堂讨论，林黛玉和贾宝玉也到了。",
        "法定代表人：张伟，财务负责人：周敏，办税员：吴磊。",
        "姓名：张 伟，联系人：王 建 国。",
        "经办人为张伟，联系人是李强，负责人系王芳。",
        "由张伟主任负责，经李强经理审核，与王芳律师确认。",
        "代表大会召开，委托事项已办结，申请人的权利。",
        "股东大会决议，董事会会议记录，监事会报告。",
        "采购人应当依法公示，收货人地址见下表。",
        "项目经理胡说一通，由高先生与胡先生签字。",
        "姓名：王公，联系人：张公司，负责人：李单位。",
        "联系人：张欧阳华，经办人：易烊千玺。",
        "客服中心电话，销售员业绩考核，业务员培训手册。",
        "姓名：\n张伟\n手机：13800138000",
        # 9. ORG_TAX (26)
        "涉及互联网公司、房地产公司、商业银行、地方政府、人民法院、基层法院。",
        "提交审计委员会、律师事务所、会计师事务所、云计算中心、政务服务中心。",
        "就读职业技术学院，入住五星级酒店，设立境外子公司，成立控股集团。",
        "请向省级税务局、基层税务所及主管税务分局咨询。",
        "单位：人民币（银行间），单位：社会平均工资，单位：项目部考核，单位：万元/公司。",
        "委托北京华远科技有限公司，起诉上海星辰贸易有限公司，签约杭州西湖软件有限公司。",
        "原告北京光明建筑工程有限公司诉被告杭州明德实业有限公司买卖合同纠纷。",
        "甲方杭州明德实业有限公司与乙方宁波海天机械集团有限公司约定。",
        "根据上海市市场监督管理局规定，前往中国工商银行办理，报送杭州市西湖区税务局审核。",
        "投保公司为中国平安财产保险股份有限公司浙江分公司杭州市西湖区支公司。",
        "开户行为中国建设银行股份有限公司浙江省分行营业部，转入杭州银行营业部。",
        "主管机关为国家税务总局新疆维吾尔自治区乌鲁木齐市高新技术产业开发区税务局。",
        "字节跳动与拼多多展开竞争，美团和宁德时代达成合作，小红书和哔哩哔哩联合发布。",
        "Apple Inc.与Microsoft Corporation及OpenAI签订技术许可协议。",
        "关于《杭州星河科技有限公司章程》及“北京云海数据中心”的批复。",
        "采购方：杭州市美好的明天科技有限公司，收款方：上海那年花开餐饮有限公司。",
        "合作方为大唐电信科技有限公司、新东方教育科技集团、中粮集团有限公司、小鹏汽车有限公司。",
        "由浙江大华技术股份有限公司（以下简称大华股份）提供设备。",
        "该工厂与该医院均系民营厂及民办学校，前往超市与药房。",
        "主管税务所（科、分局）：国家税务总局杭州市西湖区税务局第一税务所。",
        "税务机关：***税务局（已脱敏占位）。",
        "供应商包括：阿里云计算有限公司、腾讯云科技有限公司、华为技术有限公司。",
        "成立杭州第19届亚运会组委会及12345政务服务热线中心。",
        "法院应当查明事实，银行不得擅自扣划，政府部门依法行政。",
        "北京华远科技有限公司研发中心人工智能研究院。",
        "由杭州市税务局稽查局立案调查，并移送第一稽查局。",
        # 10. ADDR (18)
        "住址：北京市朝阳区建国路88号。甲方应于本合同签订后5日内支付首付款。",
        "地址：上海市浦东新区陆家嘴环路1000号，法定代表人：张伟，单位：上海星辰科技有限公司。",
        "## 注册地址\n本条规定企业注册地址变更应当提前30日备案。",
        "注册地址：与营业执照一致，详见附件二；办公地址：同上。",
        "2024年全国资本市场表现平稳，第3季度消费市场回暖。",
        "北京市消费市场规模扩大，上海市人才市场活跃。",
        "早上乘坐12路公交车，换乘305路到终点站。",
        "江苏省全域农村基础设施建设推进会及浙江省美丽乡村示范村评选。",
        "2025年新天地商业模式与第2代智慧园区解决方案。",
        "提出3条出路解决难题，排查5G网络线路故障，第1大道理论。",
        "公司位于深圳市南山区科技园南路18号A栋1203室。",
        "位于北京市海淀区知春路甲四十八号盈都大厦C座十五层。",
        "公司已搬迁至中关村软件园二期西区，研发中心位于望京SOHO塔三。",
        "办公点在上海张江高科技园区碧波路，研发部在西湖区文三路。",
        "地址：北京。",
        "地址：浙江省杭州市余杭区五常街道文一西路969号阿里巴巴西溪园区A区1号楼3单元12层1208室东侧研发工位及地下车库B2层C区018号车位附近。",
        "联系地址：广东省深圳市福田区深南大道6008号特区报业大厦15楼 联系电话：0755-88889999",
        "被告居住于江苏省南京市鼓楼区汉口路22号3幢2单元401室。",
        # 11. PLACE (24)
        "欢迎各位来宾莅临指导，祝您端午安康，身体安康。",
        "退还担保定金，确保国家长治久安，做事四平八稳。",
        "不要夸下海口，任务完成都可以提交，不要东山再起。",
        "加上海外业务拓展，把东西安排妥当，保持中立态度。",
        "积极沟通和解矛盾，会议顺延安排，保持和平发展。",
        "举办盛大庆典，今天水电费已缴，泡一杯普洱茶。",
        "他穿着中山装，购买阿里云服务器，使用华为云桌面。",
        "切勿擅自贡献代码，召开高清远程会议，提升城市运力。",
        "保持吉安平安，学习黄山精神，研究岳阳楼记。",
        "活跃的开源社区与开发者社区，践行地球村理念，入住海边度假村。",
        "建设特色小镇与工业重镇，江南鱼米之乡，春节返乡潮与送法下乡活动。",
        "走过繁华街道，考察商业街道与步行街道，管理这条街道。",
        "2025年迁至甘霖镇开展业务，前往甲山村调研，住在翠苑社区。",
        "走访了该镇和邻村，巡查了老街和新兴街道。",
        "推进京沪穗深四地联动，深化粤港澳大湾区与长三角协同。",
        "高管前往硅谷、纽约、东京及新加坡出差考察。",
        "周末去西湖散步，参观故宫博物院，游览长江大桥。",
        "同仁堂药店购买中药，宝山钢铁产量提升，凤县与和县。",
        "清晨朝阳升起，面向朝阳奔跑，天气晴朗。",
        "此事大连通融，顺理成章，抚慰人心。",
        "全盘锦上添花，荷泽万物。",
        "雨过天晴，玉树临风，纯白色衬衫。",
        "新昌县、嵊州市、余杭区、浦东新区、西双版纳傣族自治州。",
        "济济一堂，南来北往，苏州园林工艺。",
        # 12. BIZ_DOC (20)
        "由于未取得不动产权证号暂缓办理，房产证号暂无。",
        "房产证号：浙2020杭州市不动产权第001号已抵押给银行。",
        "现持有京房权证海字第12345号房屋所有权证。",
        "取得浙〔2020〕杭州市不动产权第001234号证书。",
        "电商订单T20250501000000001已完成，物流单F20250501000000002已发货。",
        "网站备案号：京ICP备2021001234号-1，批准文号：国药准字Z20050001，经营许可证号：浙卫消证字(2020)第0012号。",
        "开具发票号码为24332000000123456789，发票代码为011002100311。",
        "发票号：12345678，税票号码：87654321。",
        "项目名称：杭州A、B地块改造项目，工程名称：钱塘江1期、2期治理工程。",
        "项目名称：智慧园区改造已于昨日开工建设。",
        "投资项目代码为2024-330106-70-03-088760，项目编码为PRJ20250001。",
        "依据合同(2025)3号条款，详见附件(2024)1号，产品批次[2024]05号。",
        "关于印发浙税函〔2025〕8号的通知，收到依据京政发〔2024〕1号。",
        "国家市场监督管理总局令〔2024〕88号已公布。",
        "下发京财税【2024】15号与沪税通【2025】108号文件。",
        "税务机关代码：11010800000，税务代码为33010600。",
        "备案号：暂未取得，批准文号：无适用项。",
        "发票号码：2433 2000 0001 2345 6789。",
        "杭州市未来科技城一期基础设施建设项目已通过验收。",
        "根据下发杭税稽通〔2025〕12号决定。",
        # 13. COMPLEX (10)
        f"甲方：杭州星辰科技有限公司，统一社会信用代码：{USCC_VALID}，法定代表人：张伟，地址：浙江省杭州市西湖区文三路199号创业大厦A座502室，开户银行：中国工商银行杭州西湖支行，账号：{CARD_19_INVALID}，联系电话：0571-88886666，电子邮箱contact@xingchen.cn。",
        f"经查，杭州明德实业有限公司（纳税人识别号：330106123456789）办税员王为民（身份证号：{ID_VALID_X}，手机：13800138000）于2025年3月申报房产编号F33068320240008241及不动产权证号浙(2020)杭州市不动产权第001234号时，主管税务机关国家税务总局杭州市西湖区税务局第一税务所下发杭税西通〔2025〕109号。",
        f"原告北京光明建筑工程有限公司诉被告上海宏达贸易有限公司及第三人刘若英（住址：北京市海淀区中关村南大街5号，公民身份号码{ID_INVALID_X}）买卖合同纠纷一案，委托代理人李四律师（执业证号11101201810123456，电话13911112222，邮箱lisi@lawfirm.cn）出庭。",
        f"付款人：陈建工，付款卡号：{CARD_16_VALID[:4]} {CARD_16_VALID[4:8]} {CARD_16_VALID[8:12]} {CARD_16_VALID[12:]}，开户行 中国建设银行北京分行，收款单位：深圳华大智造科技股份有限公司，收款账号：{CARD_16_INVALID}，附言：支付订单{ORDER_16_LUHN}货款，发票号码24332000000123456789。",
        "[2025-05-01 14:22:10] ERROR auth-service 10.24.18.92:8080 - Login failed for user zhangwei@corp.com (tel:13800138000, wx:wx_zhang99), DB=postgres://app:my@pass@10.24.18.10:5432/core, token=sk-proj-1234567890abcdef123456, version=v2.4.1.0",
        "客服：您好，请提供订单号。\n用户：订单2025050112345678，我是致远先生，电话(021)62345678，住上海市徐汇区漕河泾开发区宜山路900号B栋3楼，微信发您wx_zhiyuan88，邮箱发zhiyuan@qq.com请尽快处理。",
        f"个人简历：姓名 司马光，民族 维吾尔族，曾用名 阿卜杜拉·买买提，身份证 {ID_VALID_NUM}，现居杭州市余杭区仓前街道欧美金融城T2栋1801室，紧急联系人 张月华（18612345678），曾任职于字节跳动和杭州海康威视数字技术股份有限公司。",
        "患者张安康（110105197506010012）因突发不适入住北京协和医院心内科，家属王和平（13500135000）签字确认，主治医师林心如，报销地医保局：北京市医疗保障局。",
        "关于印发浙财税〔2025〕18号及京财税【2025】2号的通知：各市县财政局、税务局，现将2025年城镇土地使用税、农村集体经济组织减免及杭州市西湖区灵隐街道白乐桥村试点名单公布如下，联系人：第五天，电话：0571-87654321。",
        "浙江嵊州农村商业银行股份有限公司甘霖支行位于浙江省绍兴市嵊州市甘霖镇振兴路108号，负责人：赵本山，车牌：浙D·88990。",
        # 14. NER (8)
        ("这是一段用于测试滑动窗口边界的长文本填充内容，探讨企业合规管理制度与内部控制规范的通用原则，不涉及具体个人隐私数据。" * 7)[:396] + "张伟和北京星河科技有限公司达成协议" + "，后续流程按照标准化制度执行。",
        "出席人员有张伟李强王芳赵敏。",
        "阿里巴巴腾讯百度字节跳动联合发布倡议。",
        "调研团队先后前往北京上海广州深圳杭州成都。",
        "本次培训涵盖人工智能、大语言模型、云计算、区块链、民法典、增值税、企业所得税、Python与Java架构。",
        "经董事会、监事会、股东大会审议通过，符合中华人民共和国公司法及清明节假期安排。",
        "请由[[NAME_1]]转交刘晓庆，再由王铁柱发送给[[ORG_1]]。",
        "大家讨论方案和计划，推进项目落地并完成总结报告。",
    ]
    return {f"T{i + 1:03d}": txt for i, txt in enumerate(cases)}


CASES = _build_cases()


class TestAdversarialRegression(unittest.TestCase):
    def test_01_all_236_cases_no_crash_restore_and_rules_idempotent(self) -> None:
        self.assertEqual(len(CASES), 236)
        use_ner_modes = (False, True) if is_ner_available() else (False,)
        for cid, txt in CASES.items():
            for use_ner in use_ner_modes:
                with self.subTest(case=cid, use_ner=use_ner):
                    v = Vault()
                    m = Masker(v, use_ner=use_ner, audit_ner=False, whitelist=set(), blacklist=set())
                    res1 = m.mask_text(txt)
                    self.assertEqual(m.restore_text(res1.text), txt, f"{cid} restore failed")
                    res2 = m.mask_text(res1.text)
                    mode_name = "hybrid-ner" if use_ner else "pure-rules"
                    self.assertEqual(res2.text, res1.text, f"{cid} {mode_name} not idempotent")
                    self.assertEqual(res2.total, 0, f"{cid} {mode_name} second pass hit")

    def test_02_p0_structured_leaks_fixed(self) -> None:
        def mask_pure(text: str) -> str:
            return Masker(Vault(), use_ner=False, audit_ner=False, whitelist=set(), blacklist=set()).mask_text(text).text

        # Tax number crash & matching (T020, T024, T220)
        self.assertIn("[[TAXNO_1]]", mask_pure(CASES["T020"]))
        self.assertIn("[[TAXNO_1]]", mask_pure(CASES["T024"]))

        # ID card: spaced, bad-check X, Taiwan 83 (T004, T005, T007, T012)
        self.assertNotIn(ID_VALID_NUM[6:14], mask_pure(CASES["T004"]))
        self.assertNotIn(ID_VALID_NUM[6:14], mask_pure(CASES["T005"]))
        self.assertNotIn(ID_INVALID_X, mask_pure(CASES["T007"]))
        self.assertNotIn(ID_TW_83, mask_pure(CASES["T012"]))

        # Corporate non-Luhn / short bank accounts (T031, T032)
        t31 = mask_pure(CASES["T031"])
        self.assertNotIn(CARD_19_INVALID, t31)
        self.assertNotIn(CARD_16_INVALID, t31)
        self.assertNotIn("120202070990012", mask_pure(CASES["T032"]))

        # Email CJK adjacency & separation (T056, T057, T058, T063, T064)
        t56 = mask_pure(CASES["T056"])
        self.assertTrue(t56.startswith("联系邮箱[[EMAIL_"), t56)
        self.assertNotIn("zhangsan@qq.com", mask_pure(CASES["T057"]))
        t58 = mask_pure(CASES["T058"])
        self.assertNotIn("wangwu@163.com", t58)
        self.assertNotIn("li@test.cn", t58)
        t63 = mask_pure(CASES["T063"])
        self.assertNotIn("a@", t63)
        self.assertIn("与", t63)

        # Secrets: JSON, Python dict, Chinese labels, Bearer, cloud keys, URI with @, env (T085-T091, T094)
        for cid in ("T085", "T086", "T087", "T089", "T090", "T091", "T094"):
            out = mask_pure(CASES[cid])
            self.assertIn("[[SECRET_", out, f"{cid} failed: {out}")
        self.assertNotIn("SuperSecret123", mask_pure(CASES["T085"]))
        self.assertNotIn("p@ssword123", mask_pure(CASES["T091"]))
        self.assertNotIn("AIzaSyD8901234567890123456789", mask_pure(CASES["T090"]))

    def test_03_false_positives_and_overmasking_fixed(self) -> None:
        def mask_pure(text: str) -> str:
            return Masker(Vault(), use_ner=False, audit_ner=False, whitelist=set(), blacklist=set()).mask_text(text).text

        # Non-PII IDs/orders/versions/clauses/placeholders untouched
        for cid in ("T014", "T018", "T033", "T045", "T049", "T067", "T071", "T077", "T078", "T092", "T093",
                    "T111", "T112", "T113", "T114", "T116", "T131", "T132", "T133", "T135", "T160",
                    "T175", "T176", "T178", "T180", "T184", "T185", "T186", "T199", "T210"):
            self.assertEqual(mask_pure(CASES[cid]), CASES[cid], f"{cid} should not false-positive")

        # Tel does not eat year (T047)
        t47 = mask_pure(CASES["T047"])
        self.assertIn("2025年签约生效", t47)

        # Address does not swallow clause/fields/markdown heading, and keeps A栋/C座 (T157-T159, T167, T168)
        self.assertIn("甲方应于本合同签订后5日内支付首付款", mask_pure(CASES["T157"]))
        t158 = mask_pure(CASES["T158"])
        self.assertIn("法定代表人：[[NAME_1]]", t158)
        self.assertIn("单位：[[ORG_1]]", t158)
        self.assertEqual(mask_pure(CASES["T159"]), CASES["T159"])
        self.assertNotIn("A栋1203室", mask_pure(CASES["T167"]))
        self.assertNotIn("C座十五层", mask_pure(CASES["T168"]))

        # Orgs do not merge across 诉/与 (T137, T138)
        t137 = mask_pure(CASES["T137"])
        self.assertIn("原告[[ORG_1]]诉被告[[ORG_2]]", t137)
        t138 = mask_pure(CASES["T138"])
        self.assertIn("甲方[[ORG_1]]与乙方[[ORG_2]]", t138)

        # Name fixes (T099, T101, T103, T109)
        t99 = mask_pure(CASES["T099"])
        self.assertEqual(t99, "致[[NAME_1]]先生：请[[NAME_2]]先生审阅，并联系[[NAME_3]]女士。")
        t103 = mask_pure(CASES["T103"])
        self.assertEqual(t103, "联系人：[[NAME_1]]，经办人：[[NAME_2]]，负责人：[[NAME_3]]。")
        t109 = mask_pure(CASES["T109"])
        self.assertEqual(t109, "签字人：[[NAME_1]]、[[NAME_2]]、[[NAME_3]]、[[NAME_4]]共同确认。")

    def test_04_vault_recall_cross_sentence_isolation(self) -> None:
        # M01: 高明 / 来宾 must not pollute normal business sentences
        v_a = Vault()
        m_a = Masker(v_a, use_ner=False, audit_ner=False, whitelist=set(), blacklist=set(), use_vault_terms=True)
        m_a.mask_text("联系人：高明，客户方案已确认，欢迎来宾。")
        s2 = "这套技术方案非常高明，能够有效提升来宾接待效率。"
        self.assertEqual(m_a.mask_text(s2).text, s2)

        # M02: 上海 / 张伟 must not split 加上海外 or 张伟大的事业 across jieba word boundaries
        v_b = Vault()
        m_b = Masker(v_b, use_ner=False, audit_ner=False, whitelist=set(), blacklist=set(), use_vault_terms=True)
        m_b.mask_text("负责人：张伟，前往北京市和上海市考察。")
        out_b = m_b.mask_text("加上海外业务，张伟大的事业。").text
        self.assertEqual(out_b, "加上海外业务，张伟大的事业。")

    def test_05_annotate_idempotency(self) -> None:
        v = Vault()
        m = Masker(v, use_ner=False, audit_ner=False, whitelist=set(), blacklist=set())
        raw = "公司：杭州星辰(集团)有限公司，联系人：张伟。"
        masked = m.mask_text(raw).text
        ann1 = m.restore_text(masked, annotate=True)
        ann2 = m.restore_text(ann1, annotate=True)
        self.assertEqual(ann1, ann2)

    @unittest.skipUnless(is_ner_available(), "NER 模型或 onnxruntime 未安装")
    def test_06_stage2_ner_quality_and_latency(self) -> None:
        def mask_hybrid(text: str) -> str:
            return Masker(Vault(), use_ner=True, audit_ner=True, whitelist=set(), blacklist=set()).mask_text(text).text

        # 紧邻姓名拆分 (T230) 与地名列表拆分 (T232)
        t230 = mask_hybrid(CASES["T230"])
        self.assertEqual(t230, "出席人员有[[NAME_1]][[NAME_2]][[NAME_3]][[NAME_4]]。")
        t232 = mask_hybrid(CASES["T232"])
        self.assertEqual(t232, "调研团队先后前往[[PLACE_1]][[PLACE_2]][[PLACE_3]][[PLACE_4]][[PLACE_5]][[PLACE_6]]。")

        # 自由场景裸姓名 (T118)
        t118 = mask_hybrid(CASES["T118"])
        self.assertEqual(t118, "[[NAME_1]]与[[NAME_2]]在食堂讨论，[[NAME_3]]和[[NAME_4]]也到了。")

        # 泛称机构/风景名胜/法规名称不误脱 (T124, T191, T234)
        self.assertEqual(mask_hybrid(CASES["T124"]), CASES["T124"])
        self.assertEqual(mask_hybrid(CASES["T191"]), CASES["T191"])
        self.assertEqual(mask_hybrid(CASES["T234"]), CASES["T234"])

        # 英文与代码日志零幻觉 (T013, T062, T080, T090)
        self.assertEqual(mask_hybrid(CASES["T013"]), CASES["T013"])
        self.assertEqual(mask_hybrid(CASES["T062"]), CASES["T062"])
        self.assertEqual(mask_hybrid(CASES["T080"]), CASES["T080"])
        self.assertEqual(mask_hybrid(CASES["T090"]), "Keys: [[SECRET_1]], [[SECRET_2]], [[SECRET_3]], [[SECRET_4]]。")

        # 5000 字独一无二中文推理性能校验 (<= 6.0s)
        det = NERDetector.get_instance()
        self.assertIsNotNone(det)
        surnames = "赵钱孙李周吴郑王冯陈褚卫蒋沈韩杨朱秦尤许"
        chars = "明华国建文平志强伟芳敏静磊军勇艳超杰秀英"
        sentences = []
        for idx in range(250):
            s1 = surnames[idx % len(surnames)] + chars[idx % len(chars)]
            s2 = surnames[(idx + 7) % len(surnames)] + chars[(idx + 11) % len(chars)]
            sentences.append(f"第{idx:03d}条业务记录：{s1}和{s2}于2025年核验通过，提交审批备查。")
        long_text = "".join(sentences)[:5000]
        # 预热一次单例
        det.find_scored_spans("张伟和李强核对文本。")
        t0 = time.perf_counter()
        spans = det.find_scored_spans(long_text)
        elapsed = time.perf_counter() - t0
        self.assertGreater(len(spans), 50)
        self.assertLessEqual(elapsed, 6.0, f"5000 字推理耗时过长: {elapsed:.2f}s")

    def test_07_audit_report_rules_and_statutes(self) -> None:
        use_ner = is_ner_available()

        def mask_hybrid(text: str) -> str:
            return Masker(Vault(), use_ner=use_ner, audit_ner=True, whitelist=set(), blacklist=set()).mask_text(text).text

        # E04: 商住小区/工业园区无前置省市区或门牌时不误脱为 ADDRESS
        s_addr_fp = "该开发项目类型属商住小区，邻近工业园区。另有住宅小区配套改造。"
        out_addr_fp = mask_hybrid(s_addr_fp)
        self.assertIn("商住小区", out_addr_fp)
        self.assertIn("工业园区", out_addr_fp)
        self.assertIn("住宅小区", out_addr_fp)
        self.assertNotIn("[[ADDRESS_", out_addr_fp)

        # E05 & 规则日期前缀: 住建局整体脱敏，住房和城乡不拆为 PLACE，日期叙述前缀不被吞入
        s_zjj = "项目于2019年9月30日向临江市住房和城乡建设局办理竣工备案手续。"
        out_zjj = mask_hybrid(s_zjj)
        self.assertIn("项目于2019年9月30日向[[ORG_", out_zjj)
        self.assertNotIn("临江市住房和城乡建设局", out_zjj)
        self.assertNotIn("住房和城乡", out_zjj)

        # E06: 国家级公开部委与公开法规文号默认保留，地方机关与个案文号严格脱敏
        s_statute = (
            "依据《国家税务总局关于印发<土地增值税清算管理规程>的通知》（国税发〔2009〕91号）、"
            "国税发【2006】187号及财政部规定，市政府要求按临地税政【2006】76号、"
            "国家税务总局临江市海城区税务局与临江市地方税务局通知执行。"
        )
        out_statute = mask_hybrid(s_statute)
        self.assertIn("国家税务总局", out_statute)
        self.assertIn("国税发〔2009〕91号", out_statute)
        self.assertIn("国税发【2006】187号", out_statute)
        self.assertIn("财政部", out_statute)
        self.assertIn("市政府", out_statute)
        self.assertNotIn("临地税政【2006】76号", out_statute)
        self.assertNotIn("国家税务总局临江市海城区税务局", out_statute)
        self.assertNotIn("临江市地方税务局", out_statute)
        self.assertIn("[[DOCNO_", out_statute)
        self.assertIn("[[TAXORG_", out_statute)

        # E08 & E09: 机构回溯不吞噬“设计方案是由”“开票方”等叙述/角色前缀
        s_prefix = "该开发项目的设计方案是由东海建筑设计有限公司提供。开票方临江市通达渣土运输公司开具发票。"
        out_prefix = mask_hybrid(s_prefix)
        self.assertIn("设计方案是由[[ORG_", out_prefix)
        self.assertIn("开票方[[ORG_", out_prefix)
        self.assertNotIn("东海建筑设计有限公司", out_prefix)
        self.assertNotIn("临江市通达渣土运输公司", out_prefix)

        # E10, E11, E12: 管理处与测绘院完整脱敏，不残缺
        s_units = (
            "1）43#临江市市容环境卫生管理处 生活垃圾处置费；"
            "2）23#江南有色测绘院 地下室测绘；"
            "3）24#江南煤炭测绘院 土方测绘；"
            "4）207#临江市园林管理处 绿化补偿费。"
        )
        out_units = mask_hybrid(s_units)
        for u in ("临江市市容环境卫生管理处", "江南有色测绘院", "江南煤炭测绘院", "临江市园林管理处"):
            self.assertNotIn(u, out_units)
        self.assertEqual(out_units.count("[[ORG_"), 4, out_units)

        # E13: 无前置标签的规划/施工许可证编号
        s_lic = "该项目按《建设工程规划许可证》（建字第330600201710001号）确认清算单位。"
        out_lic = mask_hybrid(s_lic)
        self.assertIn("[[LICENSE_", out_lic)
        self.assertNotIn("建字第330600201710001号", out_lic)

    def test_08_docx_kv_form_nested_table_and_tier2_alerts(self) -> None:
        from docx import Document

        use_ner = is_ner_available()
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            src = base / "audit_synthetic.docx"
            dst1 = base / "masked1.docx"
            dst2 = base / "masked2.docx"
            restored = base / "restored.docx"

            doc = Document()
            doc.add_paragraph("土地增值税项目清算审核报告")

            t0 = doc.add_table(rows=6, cols=5)
            rows_data = [
                ("基本情况", "纳税人名称", "临江星辰置业有限公司", "纳税人识别号", USCC_VALID),
                ("基本情况", "纳税人地址", "浙江省杭州市西湖区文三路10号", "联系电话", ""),
                ("基本情况", "清算项目名称", "星辰华府项目", "清算项目地址", "杭州市西湖区文三路10号。"),
                ("基本情况", "法定代表人（负责人）姓名", "陈志远", "联系电话", ""),
                ("基本情况", "财务负责人姓名", "林秀英", "联系电话", ""),
                ("", "清算小组组长", "赵建国", "清算小组成员", "孙丽丽"),
            ]
            for ri, row_vals in enumerate(rows_data):
                for ci, val in enumerate(row_vals):
                    t0.rows[ri].cells[ci].text = val
            # 第1、3、4行联系电话嵌套小表
            for ri, phone in ((1, "13800138000"), (3, "13900139000"), (4, "13800138000")):
                nt = t0.rows[ri].cells[4].add_table(rows=1, cols=1)
                nt.rows[0].cells[0].text = "\n" + phone

            t1 = doc.add_table(rows=1, cols=2)
            t1.rows[0].cells[0].text = "清算审核情况"
            c1 = t1.rows[0].cells[1]
            c1.paragraphs[0].text = "临江星辰置业有限公司开发的“星辰华府”项目已达清算条件。"
            c1.add_paragraph("2017年4月在临江市备案，项目名称：星辰华府。")
            # 嵌套财务数值小表（验证 有产权车位 | 6230.34 等不会被误脱为 PROPERTY）
            nt_fin = c1.add_table(rows=4, cols=3)
            fin_rows = [
                ("房产类型", "平均价", "含税金额"),
                ("有产权车位", "6230.34", "528847.41"),
                ("无产权车位", "73422.03", "123456.78"),
                ("土地证费", "344.44", "205.56"),
            ]
            for ri, rvals in enumerate(fin_rows):
                for ci, val in enumerate(rvals):
                    nt_fin.rows[ri].cells[ci].text = val
            doc.save(str(src))

            vault1 = Vault()
            m1 = Masker(vault1, use_ner=use_ner, audit_ner=True, whitelist=set(), blacklist=set(), use_vault_terms=False)
            res1 = FileResult(src=str(src), dst=str(dst1), fmt="docx", action="mask", size=src.stat().st_size)
            process(str(src), str(dst1), m1, "mask", res1)

            masked_all = extract_all_text(str(dst1))
            # E03 & E14: 表0全部KV值与前后文项目名统一脱敏且不分裂
            for secret in ("临江星辰置业有限公司", "星辰华府", "陈志远", "林秀英", "赵建国", "孙丽丽", "13800138000", "13900139000"):
                self.assertNotIn(secret, masked_all)
            proj_entries = [e for e in vault1.entries if "星辰华府" in e["value"]]
            self.assertEqual(len(proj_entries), 1, vault1.entries)
            self.assertEqual(proj_entries[0]["type"], "PROJECT")
            self.assertGreaterEqual(proj_entries[0]["count"], 3)
            # 嵌套财务数值表不被误判为 PROPERTY
            for amt in ("有产权车位", "6230.34", "73422.03", "344.44"):
                self.assertIn(amt, masked_all)
            self.assertEqual(res1.stats.get("PROPERTY", 0), 0)

            # E01: 二次脱敏完全幂等（表0字段名 0 受损）
            vault2 = Vault()
            m2 = Masker(vault2, use_ner=use_ner, audit_ner=True, whitelist=set(), blacklist=set(), use_vault_terms=False)
            res2 = FileResult(src=str(dst1), dst=str(dst2), fmt="docx", action="mask", size=dst1.stat().st_size)
            process(str(dst1), str(dst2), m2, "mask", res2)
            self.assertEqual(res2.total, 0, f"Word 二次脱敏应为0命中，实际命中: {vault2.entries}")
            masked2_all = extract_all_text(str(dst2))
            for label in ("纳税人地址", "联系电话", "清算项目名称", "法定代表人（负责人）姓名", "清算小组组长"):
                self.assertIn(label, masked2_all)

            # E01/nested: 100% 文本还原（含嵌套小表中的手机号）
            res_r = FileResult(src=str(dst1), dst=str(restored), fmt="docx", action="restore", size=dst1.stat().st_size)
            process(str(dst1), str(restored), m1, "restore", res_r)
            self.assertEqual(extract_all_text(str(restored)), extract_all_text(str(src)))

            # E02: 无自动命中段落的 Tier-2 中置信实体不静默丢失，且跨段去重
            if use_ner:
                det = NERDetector.get_instance()
                self.assertIsNotNone(det)
                tier2_doc = base / "tier2.docx"
                tier2_out = base / "tier2_out.docx"
                tdoc = Document()
                tdoc.add_paragraph("第一段涉及疑似测绘机构无其他自动命中。")
                tdoc.add_paragraph("第二段涉及疑似测绘机构且包含电话13800138000。")
                tdoc.save(str(tier2_doc))

                def fake_scored(text: str, min_conf: float = 0.50, **_kw):
                    idx = text.find("疑似测绘机构")
                    if idx != -1:
                        return [(idx, idx + 6, "ORG", 0.65)]
                    return []

                with patch.object(det, "find_scored_spans", side_effect=fake_scored):
                    mt = Masker(Vault(), use_ner=True, audit_ner=True, whitelist=set(), blacklist=set())
                    t_res = FileResult(src=str(tier2_doc), dst=str(tier2_out), fmt="docx", action="mask")
                    process(str(tier2_doc), str(tier2_out), mt, "mask", t_res)
                self.assertEqual(t_res.ner_alerts, [("ORG", "疑似测绘机构")])

    def test_09_samples_audit_rules_and_scanned_pdf(self):
        from pypdf import PdfWriter
        from piimask.handlers import extract_pdf_text

        v = Vault()
        m = Masker(v, use_ner=True, audit_ner=True, whitelist=set(), blacklist=set())

        # 1) Decimal numbers must never be masked as PHONE
        res_dec = m.mask_text("本次审核确认可售面积1468325.8992平方米，金额1468325.89元。").text
        self.assertIn("1468325.8992", res_dec)
        self.assertNotIn("PHONE_", res_dec)

        # 2) Pronouns/generic tax/agency words skipped; branch extension & lead-word trim; zero pass-2 leaks
        org_text = (
            "我们接受委托对贵公司开展审核，核定贵公司税款，"
            "按规定向主管税务机关及税务师事务所报送。"
            "施工单位某省建设集团有限公司于2021年移交某省服务集团股份有限公司临江分公司管理。"
        )
        masked_org = m.mask_text(org_text).text
        for kept in ("贵公司", "核定贵公司", "主管税务机关", "税务师事务所", "施工单位"):
            self.assertIn(kept, masked_org)
        self.assertNotIn("某省建设集团有限公司", masked_org)
        self.assertNotIn("临江分公司", masked_org)
        self.assertEqual(Masker(v, use_ner=False).detect(masked_org), [])

        # 3) Building permit numeric/char IDs -> LICENSE (not IDCARD), "号为" & "建设位置为" preserved
        doc_text = (
            "项目取得编号为330600202009150201建筑工程施工许可证，"
            "以及编号为临售许字（2021）第ZJ00003号商品房预售许可证，"
            "建设位置为临江市工业园二路68号。"
        )
        masked_doc = m.mask_text(doc_text).text
        self.assertNotIn("IDCARD_", masked_doc)
        self.assertIn("LICENSE_", masked_doc)
        self.assertIn("编号为[[LICENSE_", masked_doc)
        self.assertIn("建设位置为[[ADDRESS_", masked_doc)
        self.assertNotIn("330600202009150201", masked_doc)
        self.assertNotIn("临售许字（2021）第ZJ00003号", masked_doc)
        self.assertNotIn("临江市工业园二路68号", masked_doc)

        # 4) Spaced name label & middot name vs place name
        name_text = "拟 稿 人 张三\n中国·绍兴峰会代表团，成员 合力木妮萨·阿卜力克木 出席。"
        masked_name = m.mask_text(name_text).text
        self.assertIn("中国·绍兴", masked_name)
        self.assertNotIn("张三", masked_name)
        self.assertNotIn("合力木妮萨·阿卜力克木", masked_name)

        # 5) Blank multi-page scanned PDF emits OCR warning
        with tempfile.TemporaryDirectory() as td:
            pdf_path = Path(td) / "scanned_blank.pdf"
            w = PdfWriter()
            for _ in range(3):
                w.add_blank_page(width=595, height=842)
            with open(pdf_path, "wb") as fh:
                w.write(fh)
            txt, notes = extract_pdf_text(str(pdf_path))
            self.assertEqual(txt, "")
            self.assertEqual(notes, ["PDF 无文字层（可能是扫描件），需先 OCR 才能脱敏"])

    def test_10_xlsx_large_workbook_perf_and_label_plan(self):
        from openpyxl import Workbook, load_workbook

        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "large_audit.xlsx"
            masked = Path(td) / "large_audit_masked.xlsx"
            restored = Path(td) / "large_audit_restored.xlsx"

            wb = Workbook()
            ws1 = wb.active
            ws1.title = "T10000"
            ws1.append(["纳税人名称", "临江宏远置业有限公司"])
            ws1.append(["项目名称", "临江商业中心二期"])
            ws1.append(["土地使用权证发证日期", "2018-11-13"])
            ws1.append(["建设规模", 38375.68])

            ws2 = wb.create_sheet("T20000")
            ws2.append(["纳税人名称", "临江宏远置业有限公司", "税务机关审核数据", "分配方法"])
            ws2.append(["金额单位:人民币元(列至角分)", "=SUM(D3:D4)", "普通住宅", 1468325.8992])
            ws2.append(["商业用房", "已售", "普通住宅", 100.25])
            ws2.append(["商业用房", "已售", "普通住宅", 200.50])

            ws3 = wb.create_sheet("T23100")
            ws3.append(["*项目名称", "*是否已办理项目报告", "建筑面积"])
            ws3.append(["临江商业中心二期", "是", 1468325.8992])

            ws4 = wb.create_sheet("Details")
            ws4.append(["序号", "业态", "销售状态", "合同金额"])
            for idx in range(1, 5201):
                ws4.append([idx, "商业用房", "已售", 1468325.8992 if idx % 2 else 98765.43])

            wb.save(src)
            wb.close()

            v = Vault()
            m = Masker(v, use_ner=True, audit_ner=True, whitelist=set(), blacklist=set(), use_vault_terms=True)
            res_mask = FileResult(src=str(src), dst=str(masked), fmt="xlsx", action="mask")
            t0 = time.perf_counter()
            process(str(src), str(masked), m, "mask", res_mask)
            elapsed = time.perf_counter() - t0
            self.assertLessEqual(elapsed, 10.0)

            masked_txt = extract_all_text(str(masked))
            for leaked in ("临江宏远置业有限公司", "临江商业中心二期"):
                self.assertNotIn(leaked, masked_txt)
            for preserved in ("2018-11-13", "38375.68", "金额单位", "普通住宅", "分配方法", "*是否已办理项目报告", "1468325.8992"):
                self.assertIn(preserved, masked_txt)

            res_rest = FileResult(src=str(masked), dst=str(restored), fmt="xlsx", action="restore")
            process(str(masked), str(restored), m, "restore", res_rest)

            wb_orig = load_workbook(src, read_only=True, data_only=False)
            wb_rest = load_workbook(restored, read_only=True, data_only=False)
            try:
                self.assertEqual(wb_orig.sheetnames, wb_rest.sheetnames)
                for sname in wb_orig.sheetnames:
                    rows_orig = list(wb_orig[sname].iter_rows(values_only=True))
                    rows_rest = list(wb_rest[sname].iter_rows(values_only=True))
                    self.assertEqual(rows_orig, rows_rest, msg=f"Restore mismatch in sheet {sname}")
            finally:
                wb_orig.close()
                wb_rest.close()

    def test_11_embedded_image_warnings(self):
        import base64
        import io
        import zipfile
        from docx import Document
        from openpyxl import Workbook
        from openpyxl.drawing.image import Image as XLImage
        from pptx import Presentation
        from pptx.util import Inches

        png_bytes = base64.b64decode(
            "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYAAAAAYAAjCB0C8AAAAASUVORK5CYII="
        )
        expected_note = "文档包含 1 张内嵌图片（未自动脱敏，请人工核查是否含证照/印章/截图）"

        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            v = Vault()
            m = Masker(v, use_ner=False, audit_ner=False, whitelist=set(), blacklist=set())

            # 1) DOCX with embedded image
            docx_src = td_p / "img.docx"
            docx_m = td_p / "img_m.docx"
            docx_r = td_p / "img_r.docx"
            doc = Document()
            doc.add_paragraph("甲方：浙江星辰科技有限公司")
            doc.add_picture(io.BytesIO(png_bytes))
            doc.save(docx_src)

            res_dm = FileResult(src=str(docx_src), dst=str(docx_m), fmt="docx", action="mask")
            process(str(docx_src), str(docx_m), m, "mask", res_dm)
            self.assertIn(expected_note, res_dm.notes)
            with zipfile.ZipFile(docx_m, "r") as zf:
                self.assertTrue(any(n.lower().startswith("word/media/") for n in zf.namelist()))
            res_dr = FileResult(src=str(docx_m), dst=str(docx_r), fmt="docx", action="restore")
            process(str(docx_m), str(docx_r), m, "restore", res_dr)
            self.assertNotIn(expected_note, res_dr.notes)
            self.assertEqual(extract_all_text(str(docx_src)), extract_all_text(str(docx_r)))

            # 2) XLSX with embedded image
            xlsx_src = td_p / "img.xlsx"
            xlsx_m = td_p / "img_m.xlsx"
            xlsx_r = td_p / "img_r.xlsx"
            wb = Workbook()
            ws = wb.active
            ws.append(["单位名称", "浙江星辰科技有限公司"])
            ws.add_image(XLImage(io.BytesIO(png_bytes)), "A3")
            wb.save(xlsx_src)
            wb.close()

            res_xm = FileResult(src=str(xlsx_src), dst=str(xlsx_m), fmt="xlsx", action="mask")
            process(str(xlsx_src), str(xlsx_m), m, "mask", res_xm)
            self.assertIn(expected_note, res_xm.notes)
            with zipfile.ZipFile(xlsx_m, "r") as zf:
                self.assertTrue(any(n.lower().startswith("xl/media/") for n in zf.namelist()))
            res_xr = FileResult(src=str(xlsx_m), dst=str(xlsx_r), fmt="xlsx", action="restore")
            process(str(xlsx_m), str(xlsx_r), m, "restore", res_xr)
            self.assertNotIn(expected_note, res_xr.notes)
            self.assertIn("浙江星辰科技有限公司", extract_all_text(str(xlsx_r)))

            # 3) PPTX with embedded image
            pptx_src = td_p / "img.pptx"
            pptx_m = td_p / "img_m.pptx"
            pptx_r = td_p / "img_r.pptx"
            prs = Presentation()
            slide = prs.slides.add_slide(prs.slide_layouts[6])
            tb = slide.shapes.add_textbox(Inches(1), Inches(0.5), Inches(6), Inches(1))
            tb.text_frame.text = "合作方：浙江星辰科技有限公司"
            slide.shapes.add_picture(io.BytesIO(png_bytes), Inches(1), Inches(2))
            prs.save(pptx_src)

            res_pm = FileResult(src=str(pptx_src), dst=str(pptx_m), fmt="pptx", action="mask")
            process(str(pptx_src), str(pptx_m), m, "mask", res_pm)
            self.assertIn(expected_note, res_pm.notes)
            with zipfile.ZipFile(pptx_m, "r") as zf:
                self.assertTrue(any(n.lower().startswith("ppt/media/") for n in zf.namelist()))
            res_pr = FileResult(src=str(pptx_m), dst=str(pptx_r), fmt="pptx", action="restore")
            process(str(pptx_m), str(pptx_r), m, "restore", res_pr)
            self.assertNotIn(expected_note, res_pr.notes)
            self.assertEqual(extract_all_text(str(pptx_src)), extract_all_text(str(pptx_r)))

            # 4) Mixed text + image PDF
            pdf_src = td_p / "mixed.pdf"
            pdf_m = td_p / "mixed.pdf.txt"
            stream = b"BT /F1 12 Tf 72 720 Td (Tel: 13800138000) Tj ET"
            objs = [
                b"<< /Type /Catalog /Pages 2 0 R >>",
                b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> /XObject << /Im1 6 0 R >> >> >>",
                b"<< /Length " + str(len(stream)).encode() + b" >>\nstream\n" + stream + b"\nendstream",
                b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
                b"<< /Type /XObject /Subtype /Image /Width 1 /Height 1 /ColorSpace /DeviceRGB /BitsPerComponent 8 /Length 3 >>\nstream\n\x00\xff\x00\nendstream",
            ]
            pdf_buf = bytearray(b"%PDF-1.4\n")
            offs = [0]
            for idx, body in enumerate(objs, 1):
                offs.append(len(pdf_buf))
                pdf_buf += f"{idx} 0 obj\n".encode() + body + b"\nendobj\n"
            xref_pos = len(pdf_buf)
            pdf_buf += f"xref\n0 {len(objs)+1}\n0000000000 65535 f \n".encode()
            for off in offs[1:]:
                pdf_buf += f"{off:010d} 00000 n \n".encode()
            pdf_buf += f"trailer\n<< /Size {len(objs)+1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode()
            pdf_src.write_bytes(bytes(pdf_buf))

            res_pdf = FileResult(src=str(pdf_src), dst=str(pdf_m), fmt="pdf", action="mask")
            process(str(pdf_src), str(pdf_m), m, "mask", res_pdf)
            self.assertIn(expected_note, res_pdf.notes)
            self.assertNotIn("13800138000", pdf_m.read_text(encoding="utf-8"))

    def test_12_cjk_spaced_matching_and_derived_aliases(self):
        v = Vault()
        m = Masker(v, use_ner=True, audit_ner=True, whitelist=set(), blacklist=set())

        # 1) Known document term + spaced typography variant + lossless spaced restore
        doc_spaced = (
            "临 江 星 海 商 业 中 心 二 期\n"
            "拟 稿 人 张三\n"
            "名单：张三 李四 王五\n"
            "项目全称为临江星海商业中心二期，现进入审核流程。"
        )
        m.preseed_document_terms(doc_spaced)
        try:
            masked_spaced = m.mask_text(doc_spaced).text
        finally:
            m.clear_document_terms()
        self.assertNotIn("临 江 星 海 商 业 中 心 二 期", masked_spaced)
        self.assertNotIn("临江星海商业中心二期", masked_spaced)
        self.assertIn("拟 稿 人 [[NAME_", masked_spaced)
        # "张三 李四 王五" and exact original spaces on restore must survive untouched
        restored_spaced = m.restore_text(masked_spaced)
        self.assertEqual(restored_spaced, doc_spaced)

        # 2) Standalone CJK-spaced title line without unspaced occurrence
        v2 = Vault()
        m2 = Masker(v2, use_ner=True, audit_ner=True, whitelist=set(), blacklist=set())
        standalone = "浙 江 宏 远 置 业 有 限 公 司\n项目概况说明"
        masked_sa = m2.mask_text(standalone).text
        self.assertNotIn("浙 江 宏 远 置 业 有 限 公 司", masked_sa)
        self.assertIn("[[ORG_", masked_sa)
        self.assertEqual(m2.restore_text(masked_sa), standalone)

        # 3) Tiered derived aliases + generic term exclusion + 2-3 char alert only on presence
        v3 = Vault()
        m3 = Masker(v3, use_ner=False, audit_ner=True, whitelist=set(), blacklist=set())
        with tempfile.TemporaryDirectory() as td:
            src_txt = Path(td) / "alias_doc.txt"
            dst_txt = Path(td) / "alias_doc_masked.txt"
            src_txt.write_text(
                "本项目为临江星海商业中心二期。商业中心配套及房地产开发均由浙江华星幕墙装饰有限公司承建。\n"
                "后文简称临江星海商业中心、星海商业中心，以及华星幕墙装饰共同推进。\n"
                "补充说明：华星于本月底提交竣工资料。\n",
                encoding="utf-8",
            )
            res_a = FileResult(src=str(src_txt), dst=str(dst_txt), fmt="txt", action="mask")
            process(str(src_txt), str(dst_txt), m3, "mask", res_a)
            out_a = dst_txt.read_text(encoding="utf-8")

        for leaked in ("临江星海商业中心二期", "临江星海商业中心", "星海商业中心", "浙江华星幕墙装饰有限公司", "华星幕墙装饰"):
            self.assertNotIn(leaked, out_a)
        for kept in ("商业中心配套", "房地产开发", "华星于本月底"):
            self.assertIn(kept, out_a)
        self.assertIn(("ORG", "华星"), res_a.ner_alerts)
        # Document scope cleared after process(): standalone mask_text with use_vault_terms=False stays isolated
        iso_out = m3.mask_text("华星幕墙装饰正在施工").text
        self.assertIn("华星幕墙装饰", iso_out)

    def test_13_ner_alerts_strict_denoise_and_dedup(self):
        from piimask.engine import consolidate_ner_alerts
        from piimask.ner import _clean_entity_span

        # 1) Generic fragments, CJK-spaced fragments, multi-type dupes, substring fragments
        raw_alerts = [
            ("ORG", "分局"),
            ("ORG", "派出所"),
            ("ORG", "发改部门"),
            ("ORG", "世家"),
            ("ORG", "星 海 商"),
            ("PLACE", "业 中 心"),
            ("PLACE", "临江星海世"),
            ("ORG", "临江星海世家"),
            ("PLACE", "临江星海世家"),
            ("PLACE", "星海世家"),
            ("ORG", "已脱敏测试公司"),
            ("ORG", "已知短商号"),
        ]
        cleaned = consolidate_ner_alerts(raw_alerts, masked_compacts={"已脱敏测试公司"})
        self.assertEqual(cleaned, [("ORG", "临江星海世家"), ("ORG", "已知短商号")])

        # 2) Truncated English fragment vs valid full English organization
        bad_txt = "Welcome to Beijing Huayuan Technology Co."
        # Slice starting mid-word ("ijing Huayuan Technology")
        bad_s = bad_txt.index("ijing")
        bad_e = bad_s + len("ijing Huayuan Technology")
        self.assertIsNone(_clean_entity_span(bad_txt, bad_s, bad_e, "ORG"))

        line_broken = "Be\nijing Huayuan Technology is a partner."
        lb_s = line_broken.index("ijing")
        lb_e = lb_s + len("ijing Huayuan Technology")
        self.assertIsNone(_clean_entity_span(line_broken, lb_s, lb_e, "ORG"))

        ok_s = bad_txt.index("Beijing")
        ok_e = ok_s + len("Beijing Huayuan Technology")
        self.assertEqual(_clean_entity_span(bad_txt, ok_s, ok_e, "ORG"), (ok_s, ok_e, "ORG"))

    def test_14_office_bridge_windows_com_retry(self):
        import subprocess
        from types import SimpleNamespace
        from piimask import office_bridge

        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            src = td_p / "sample.doc"
            src.write_bytes(b"dummy-doc")

            # 1) Transient returncode=1 on first attempt -> succeeds on second attempt
            dst1 = td_p / "out1.docx"
            calls1 = []

            def fake_run_transient(cmd, **kwargs):
                calls1.append(cmd)
                if len(calls1) == 1:
                    return SimpleNamespace(returncode=1)
                dst1.write_bytes(b"ok-docx")
                return SimpleNamespace(returncode=0)

            with (
                patch.object(office_bridge.sys, "platform", "win32"),
                patch.object(office_bridge.subprocess, "run", side_effect=fake_run_transient),
                patch.object(office_bridge.time, "sleep") as mock_sleep,
            ):
                self.assertTrue(office_bridge._try_windows_com(src, ".docx", dst1))
                self.assertEqual(len(calls1), 2)
                self.assertEqual(mock_sleep.call_count, 1)

            # 2) returncode=2 (no COM installed) -> immediate failure without retry/sleep
            dst2 = td_p / "out2.docx"
            with (
                patch.object(office_bridge.sys, "platform", "win32"),
                patch.object(office_bridge.subprocess, "run", return_value=SimpleNamespace(returncode=2)) as mock_run2,
                patch.object(office_bridge.time, "sleep") as mock_sleep2,
            ):
                self.assertFalse(office_bridge._try_windows_com(src, ".docx", dst2))
                self.assertEqual(mock_run2.call_count, 1)
                self.assertEqual(mock_sleep2.call_count, 0)

            # 3) TimeoutExpired on first attempt -> succeeds on second attempt
            dst3 = td_p / "out3.docx"
            calls3 = []

            def fake_run_timeout(cmd, **kwargs):
                calls3.append(cmd)
                if len(calls3) == 1:
                    raise subprocess.TimeoutExpired(cmd=cmd, timeout=25)
                dst3.write_bytes(b"ok-docx")
                return SimpleNamespace(returncode=0)

            with (
                patch.object(office_bridge.sys, "platform", "win32"),
                patch.object(office_bridge.subprocess, "run", side_effect=fake_run_timeout),
                patch.object(office_bridge.time, "sleep") as mock_sleep3,
            ):
                self.assertTrue(office_bridge._try_windows_com(src, ".docx", dst3))
                self.assertEqual(len(calls3), 2)
                self.assertEqual(mock_sleep3.call_count, 1)


if __name__ == "__main__":
    unittest.main()
