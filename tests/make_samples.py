"""生成带有“地面真值”的样本文件，用于端到端验收。

这里的校验位算法是**独立实现**的（不复用 piimask.rules），
这样测试才能真正验证识别侧的实现，而不是自己验证自己。
"""

from __future__ import annotations

import json
import os
import sys
from typing import Dict, List

for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SAMPLES = os.path.join(ROOT, "samples")

# --- 校验位（独立实现） ----------------------------------------------------

_ID_W = (7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2)
_ID_C = "10X98765432"


def make_id(body17: str) -> str:
    assert len(body17) == 17 and body17.isdigit()
    total = sum(int(c) * w for c, w in zip(body17, _ID_W))
    return body17 + _ID_C[total % 11]


_USCC_C = "0123456789ABCDEFGHJKLMNPQRTUWXY"
_USCC_W = (1, 3, 9, 27, 19, 26, 16, 17, 20, 29, 25, 13, 8, 24, 10, 30, 28)


def make_uscc(body17: str) -> str:
    assert len(body17) == 17
    total = sum(_USCC_C.index(c) * w for c, w in zip(body17, _USCC_W))
    c = 31 - total % 31
    if c == 31:
        c = 0
    return body17 + _USCC_C[c]


def luhn_ok(s: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(s)):
        d = int(ch)
        if i % 2:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def make_card(prefix: str, length: int = 16) -> str:
    filler = "0" * (length - 1 - len(prefix))
    body = prefix + filler
    for d in "0123456789":
        if luhn_ok(body + d):
            return body + d
    raise RuntimeError("no check digit")


# --- 数据 ------------------------------------------------------------------

PEOPLE = [
    dict(name="张伟", idno=make_id("11010519900307001"), phone="13800138000",
         email="zhangwei@huayuan-tech.com", addr="北京市海淀区中关村大街1号院3号楼501室",
         org="北京华远科技有限公司", uscc=make_uscc("91110108MA01ABCD2"),
         card=make_card("622202020011234"), bank="中国工商银行北京中关村支行"),
    dict(name="李娜", idno=make_id("31011519880715002"), phone="13912345678",
         email="lina@yuanhang-trade.com", addr="上海市浦东新区世纪大道100号环球金融中心28层",
         org="上海远航贸易有限公司", uscc=make_uscc("91310115MA1K3XYW7"),
         card=make_card("621700001001234"), bank="中国建设银行上海浦东分行"),
    dict(name="王建国", idno=make_id("44030519750522003"), phone="18688889999",
         email="wangjg@xingchen-elec.com", addr="深圳市南山区科技园南路18号A栋1203",
         org="深圳市星辰电子有限公司", uscc=make_uscc("91440300MA5F8QWE3"),
         card=make_card("622848001234567"), bank="中国农业银行深圳科技园支行"),
    dict(name="陈晓明", idno=make_id("33010619921108004"), phone="13566667777",
         email="chenxm@yuntu-info.com", addr="杭州市西湖区文三路90号东部软件园2号楼",
         org="杭州云图信息技术有限公司", uscc=make_uscc("91330106MA2G7RTY9"),
         card=make_card("621483001122334"), bank="招商银行杭州文三路支行"),
    dict(name="欧阳娜娜", idno=make_id("51010719980830005"), phone="13700001111",
         email="ouyangnn@nanfang-med.com", addr="广州市天河区体育西路103号维多利广场B座",
         org="广州南方医疗器械有限公司", uscc=make_uscc("91440101MA9U2WER5"),
         card=make_card("622609001133445"), bank="中国银行广州天河支行"),
]

IP_LIST = ["192.168.1.23", "10.0.0.5", "203.0.113.45", "172.16.8.100"]
SECRETS = [
    "sk-live-7f3a9b2c4d5e6f8a1b0c2d3e",
    "AKIAIOSFODNN7EXAMPLE",
    "ghp_16C7e42F292c6912E7710c838347Ae178B4a",
]
PLATES = ["京A12345", "沪B88888"]
PASSPORTS = ["E12345678"]


def write_text(path: str, lines: List[str], encoding: str = "utf-8") -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding=encoding, newline="\r\n" if os.name == "nt" else "\n") as fh:
        fh.write("\n".join(lines) + "\n")


def build_txt(gt: Dict[str, List[str]]) -> None:
    p = PEOPLE[0]
    lines = [
        "项目合作说明（内部资料）",
        "",
        f"甲方：{p['org']}",
        f"统一社会信用代码：{p['uscc']}",
        f"法定代表人为{p['name']}，身份证号 {p['idno']}。",
        f"联系人：{p['name']}  手机：{p['phone']}  邮箱：{p['email']}",
        f"通讯地址：{p['addr']}",
        f"开户行：{p['bank']}",
        f"银行账号：{p['card']}",
        "",
        "本次交付由王建国负责，联系电话 186-8888-9999。",
        "办公地址：深圳市南山区科技园南路18号A栋1203",
        f"车牌：{PLATES[0]}，随行车辆 {PLATES[1]}。",
        f"护照号 {PASSPORTS[0]}。",
        f"访问日志显示 192.168.1.23 与 203.0.113.45 在异常时段登录。",
        f"接口密钥：{SECRETS[0]}",
        "内部备注：经办人李娜于 2024 年 3 月完成对账。",
    ]
    write_text(os.path.join(SAMPLES, "合同条款.txt"), lines)
    gt["合同条款.txt"] = [
        p["org"], p["uscc"], p["name"], p["idno"], p["phone"], p["email"], p["addr"],
        p["bank"], p["card"], "王建国", "186-8888-9999", "深圳市南山区科技园南路18号A栋1203",
        PLATES[0], PLATES[1], PASSPORTS[0], "192.168.1.23", "203.0.113.45", SECRETS[0], "李娜",
    ]


def build_log(gt: Dict[str, List[str]]) -> None:
    card = PEOPLE[0]["card"]
    lines = [
        '2024-03-18T09:12:33+08:00 INFO  user=zhangwei@huayuan-tech.com ip=192.168.1.23 action=login',
        '2024-03-18T09:15:02+08:00 WARN  ip=10.0.0.5 retry=3 phone=13800138000',
        f'2024-03-18T09:20:41+08:00 ERROR token={SECRETS[2]} ip=172.16.8.100',
        '2024-03-18T10:01:07+08:00 INFO  user=lina@yuanhang-trade.com ip=203.0.113.45 action=export',
        f'2024-03-18T10:02:11+08:00 INFO  card={card} amount=12800.00',
    ]
    write_text(os.path.join(SAMPLES, "access.log"), lines)
    gt["access.log"] = [
        "zhangwei@huayuan-tech.com", "192.168.1.23", "10.0.0.5", "13800138000",
        SECRETS[2], "172.16.8.100", "lina@yuanhang-trade.com", "203.0.113.45", card,
    ]


def build_csv(gt: Dict[str, List[str]]) -> None:
    lines = ["客户名称,联系人,联系电话,收货地址,纳税人识别号"]
    vals: List[str] = []
    for p in PEOPLE[:3]:
        lines.append(f"{p['org']},{p['name']},{p['phone']},{p['addr']},{p['uscc']}")
        vals += [p["org"], p["name"], p["phone"], p["addr"], p["uscc"]]
    write_text(os.path.join(SAMPLES, "客户数据.csv"), lines, encoding="utf-8-sig")
    gt["客户数据.csv"] = vals


def build_xlsx(gt: Dict[str, List[str]]) -> None:
    from openpyxl import Workbook

    wb = Workbook()
    ws = wb.active
    ws.title = "客户清单"
    headers = ["姓名", "身份证号", "手机号", "电子邮箱", "通讯地址", "公司名称",
               "统一社会信用代码", "银行卡号", "开户行"]
    ws.append(headers)
    vals: List[str] = []
    for p in PEOPLE:
        row = [p["name"], p["idno"], p["phone"], p["email"], p["addr"], p["org"],
               p["uscc"], p["card"], p["bank"]]
        ws.append(row)
        vals += row
    for i, w in enumerate([10, 22, 15, 30, 40, 28, 22, 22, 30], start=1):
        ws.column_dimensions[ws.cell(row=1, column=i).column_letter].width = w

    ws2 = wb.create_sheet("回款记录")
    ws2.append(["日期", "金额", "付款方", "备注"])
    ws2.append(["2024-03-01", 12800.0, "上海远航贸易有限公司", "由李娜经办，电话 13912345678"])
    ws2.append(["2024-03-15", 8600.5, "杭州云图信息技术有限公司", "发票寄至杭州市西湖区文三路90号"])
    vals += ["上海远航贸易有限公司", "李娜", "13912345678",
             "杭州云图信息技术有限公司", "杭州市西湖区文三路90号"]
    wb.properties.creator = "张伟"
    wb.properties.lastModifiedBy = "李娜"
    os.makedirs(SAMPLES, exist_ok=True)
    wb.save(os.path.join(SAMPLES, "客户清单.xlsx"))
    gt["客户清单.xlsx"] = vals + ["张伟", "李娜"]


def build_docx(gt: Dict[str, List[str]]) -> None:
    from docx import Document

    doc = Document()
    doc.add_heading("项目合作说明", level=1)
    p1 = PEOPLE[0]
    p2 = PEOPLE[1]
    doc.add_paragraph(f"本说明由 {p1['org']} 与 {p2['org']} 共同签署。")
    doc.add_paragraph(
        f"联系人：{p1['name']}，手机 {p1['phone']}，邮箱 {p1['email']}，"
        f"身份证号 {p1['idno']}，通讯地址 {p1['addr']}。"
    )
    doc.add_paragraph(f"统一社会信用代码：{p1['uscc']}；开户行：{p1['bank']}。")

    table = doc.add_table(rows=3, cols=3)
    table.style = "Table Grid"
    for c, text in enumerate(["姓名", "职务", "手机"]):
        table.cell(0, c).text = text
    table.cell(1, 0).text = p1["name"]
    table.cell(1, 1).text = "项目经理"
    table.cell(1, 2).text = p1["phone"]
    table.cell(2, 0).text = p2["name"]
    table.cell(2, 1).text = "财务总监"
    table.cell(2, 2).text = p2["phone"]

    section = doc.sections[0]
    section.header.paragraphs[0].text = f"内部资料 · 编制人：{p2['name']}"
    section.footer.paragraphs[0].text = f"地址：{p1['addr']}"

    doc.core_properties.author = p1["name"]
    doc.core_properties.last_modified_by = p2["name"]
    os.makedirs(SAMPLES, exist_ok=True)
    doc.save(os.path.join(SAMPLES, "项目说明.docx"))

    gt["项目说明.docx"] = [
        p1["org"], p2["org"], p1["name"], p1["phone"], p1["email"], p1["idno"],
        p1["addr"], p1["uscc"], p1["bank"], p2["name"], p2["phone"],
    ]


def _pdf_escape(s: str) -> str:
    return s.replace("\\", r"\\").replace("(", r"\(").replace(")", r"\)")


def build_pdf(gt: Dict[str, List[str]]) -> None:
    """手写一个最小 PDF（Helvetica + ASCII），用于验证 PDF 文字层抽取链路。"""
    card = PEOPLE[0]["card"]
    uscc = PEOPLE[0]["uscc"]
    lines = [
        "SERVICE AGREEMENT (INTERNAL)",
        "",
        "Party A: Beijing Huayuan Technology Co., Ltd.",
        "Contact: Zhang Wei",
        "Mobile: 13800138000",
        "Email: zhangwei@huayuan-tech.com",
        f"Bank Card: {card}",
        f"Tax ID: {uscc}",
        "Server IP: 10.20.30.40",
    ]
    content_lines = ["BT", "/F1 12 Tf", "72 720 Td"]
    for i, line in enumerate(lines):
        if i:
            content_lines.append("0 -20 Td")
        content_lines.append(f"({_pdf_escape(line)}) Tj")
    content_lines.append("ET")
    stream = "\n".join(content_lines).encode("latin-1")

    objs: List[bytes] = []
    objs.append(b"<< /Type /Catalog /Pages 2 0 R >>")
    objs.append(b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>")
    objs.append(
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
        b"/Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>"
    )
    objs.append(b"<< /Length " + str(len(stream)).encode() + b" >>\nstream\n" + stream + b"\nendstream")
    objs.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")

    out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets = [0]
    for i, body in enumerate(objs, start=1):
        offsets.append(len(out))
        out += f"{i} 0 obj\n".encode() + body + b"\nendobj\n"
    xref_pos = len(out)
    out += f"xref\n0 {len(objs)+1}\n".encode()
    out += b"0000000000 65535 f \n"
    for off in offsets[1:]:
        out += f"{off:010d} 00000 n \n".encode()
    out += (
        f"trailer\n<< /Size {len(objs)+1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n"
    ).encode()
    os.makedirs(SAMPLES, exist_ok=True)
    with open(os.path.join(SAMPLES, "服务协议.pdf"), "wb") as fh:
        fh.write(bytes(out))

    gt["服务协议.pdf"] = [
        "13800138000", "zhangwei@huayuan-tech.com", card, uscc, "10.20.30.40",
    ]


def build_all() -> Dict[str, List[str]]:
    gt: Dict[str, List[str]] = {}
    os.makedirs(SAMPLES, exist_ok=True)
    build_txt(gt)
    build_log(gt)
    build_csv(gt)
    build_xlsx(gt)
    build_docx(gt)
    build_pdf(gt)
    with open(os.path.join(ROOT, "tests", "ground_truth.json"), "w", encoding="utf-8") as fh:
        json.dump({"files": gt}, fh, ensure_ascii=False, indent=2)
    return gt


if __name__ == "__main__":
    data = build_all()
    print(f"已生成 {len(data)} 个样本，共 {sum(len(v) for v in data.values())} 条真值")
