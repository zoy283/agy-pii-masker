"""端到端验收：脱敏 -> 残留检查 -> 还原 -> 一致性 / 幂等 / 性能。

运行：python tests/run_checks.py
退出码 0 表示全部通过。
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from typing import Dict, List, Tuple

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

from piimask.handlers import extract_all_text, read_text  # noqa: E402
import make_samples  # noqa: E402

SAMPLES = os.path.join(ROOT, "samples")
OUT = os.path.join(ROOT, "out", "_checks")
MASKED = os.path.join(OUT, "masked")
RESTORED = os.path.join(OUT, "restored")
VAULT = os.path.join(OUT, "vault.json")
ENV = dict(os.environ, PYTHONIOENCODING="utf-8", PYTHONPATH=ROOT)

results: List[Tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    results.append((name, ok, detail))
    flag = "PASS" if ok else "FAIL"
    print(f"[{flag}] {name}" + (f"  — {detail}" if detail and not ok else ""))


def run_cli(*args: str) -> Tuple[int, str]:
    proc = subprocess.run(
        [sys.executable, "-m", "piimask", *args],
        cwd=ROOT, env=ENV, capture_output=True, text=True, encoding="utf-8", errors="replace",
    )
    return proc.returncode, (proc.stdout or "") + (proc.stderr or "")


def masked_path(name: str) -> str:
    if name.lower().endswith(".pdf"):
        return os.path.join(MASKED, name + ".txt")
    return os.path.join(MASKED, name)


def restored_path(name: str) -> str:
    return os.path.join(RESTORED, name + (".txt" if name.lower().endswith(".pdf") else ""))


def main() -> int:
    print("=" * 70)
    print("1. 生成样本")
    print("=" * 70)
    gt = make_samples.build_all()
    truth = {k: v for k, v in gt.items()}
    print(f"    {len(truth)} 个文件，{sum(len(v) for v in truth.values())} 条真值")

    for d in (MASKED, RESTORED):
        if os.path.isdir(d):
            import shutil
            shutil.rmtree(d)
    if os.path.exists(VAULT):
        os.remove(VAULT)

    print()
    print("=" * 70)
    print("2. 脱敏")
    print("=" * 70)
    rc, out = run_cli("mask", SAMPLES, "-o", MASKED, "--vault", VAULT)
    print(out.rstrip())
    check("mask 退出码为 0（无残留告警）", rc == 0, f"rc={rc}")
    check("vault 已生成", os.path.exists(VAULT))

    report_file = os.path.join(MASKED, "_pii-mask-mask-report.json")
    report = json.load(open(report_file, encoding="utf-8")) if os.path.exists(report_file) else {}
    per_file = {}
    for item in report.get("files", []):
        per_file[os.path.basename(item["src"])] = item
    check("报告覆盖全部文件", len(per_file) == len(truth), f"{len(per_file)}/{len(truth)}")

    print()
    print("=" * 70)
    print("3. 残留检查（脱敏产物里不得出现任何真值）")
    print("=" * 70)
    leaks: List[str] = []
    for name, values in truth.items():
        path = masked_path(name)
        if not os.path.exists(path):
            leaks.append(f"{name}: 产物不存在")
            continue
        try:
            text = extract_all_text(path)
        except Exception as exc:
            leaks.append(f"{name}: 读取失败 {exc}")
            continue
        for v in values:
            if v and v in text:
                leaks.append(f"{name}: 仍包含 {v!r}")
    check("无真值泄漏", not leaks, "; ".join(leaks[:8]))
    residual = [r for item in report.get("files", []) for r in item.get("residual", [])]
    check("引擎残留审计为 0", not residual, f"{len(residual)} 处：{residual[:5]}")

    print()
    print("=" * 70)
    print("4. 还原一致性")
    print("=" * 70)
    rc, out = run_cli("restore", MASKED, "-o", RESTORED, "--vault", VAULT)
    print(out.rstrip())
    check("restore 退出码为 0", rc == 0, f"rc={rc}")

    mismatches: List[str] = []
    for name in truth:
        src = os.path.join(SAMPLES, name)
        dst = restored_path(name)
        if not os.path.exists(dst):
            mismatches.append(f"{name}: 还原产物不存在")
            continue
        try:
            a = extract_all_text(src)
            b = extract_all_text(dst)
        except Exception as exc:
            mismatches.append(f"{name}: 读取失败 {exc}")
            continue
        if a != b:
            first = next((i for i, (x, y) in enumerate(zip(a, b)) if x != y), min(len(a), len(b)))
            mismatches.append(f"{name}: 首个差异在 {first}（原 {a[first:first+20]!r} / 还原 {b[first:first+20]!r}）")
    check("原文与还原文本完全一致", not mismatches, "; ".join(mismatches[:5]))

    exact_files = [n for n in truth if n.endswith((".txt", ".log", ".txt"))]
    byte_bad = []
    for name in exact_files:
        src = os.path.join(SAMPLES, name)
        dst = restored_path(name)
        with open(src, "rb") as fh:
            a = fh.read()
        with open(dst, "rb") as fh:
            b = fh.read()
        if a != b:
            byte_bad.append(name)
    check("文本文件字节级一致（txt/log）", not byte_bad, ", ".join(byte_bad))

    print()
    print("=" * 70)
    print("5. 幂等（对已脱敏文件再脱敏不应产生新替换）")
    print("=" * 70)
    masked2 = os.path.join(OUT, "masked2")
    rc2, out2 = run_cli("mask", MASKED, "-o", masked2, "--vault", os.path.join(OUT, "vault2.json"))
    rep2_file = os.path.join(masked2, "_pii-mask-mask-report.json")
    rep2 = json.load(open(rep2_file, encoding="utf-8")) if os.path.exists(rep2_file) else {}
    total2 = sum(item.get("total", 0) for item in rep2.get("files", []))
    check("二次脱敏命中 0 处", total2 == 0, f"命中 {total2} 处（已脱敏内容不应再被识别）")

    print()
    print("=" * 70)
    print("6. 性能")
    print("=" * 70)
    perf_dir = os.path.join(OUT, "perf")
    os.makedirs(perf_dir, exist_ok=True)
    perf_file = os.path.join(perf_dir, "big.txt")
    if not os.path.exists(perf_file):
        unit = (
            "客户张伟，手机 13800138000，邮箱 zhangwei@huayuan-tech.com，"
            "身份证 110105199003070017，地址 北京市海淀区中关村大街1号院3号楼501室，"
            "单位 北京华远科技有限公司，统一社会信用代码 91110108MA01ABCD2H。\n"
        )
        with open(perf_file, "w", encoding="utf-8") as fh:
            for _ in range(46000):
                fh.write(unit)
    size_mb = os.path.getsize(perf_file) / 1024 / 1024
    t0 = time.perf_counter()
    rc3, out3 = run_cli("mask", perf_file, "-o", os.path.join(perf_dir, "masked"),
                        "--vault", os.path.join(perf_dir, "vault.json"))
    elapsed = time.perf_counter() - t0
    check("大文件脱敏成功", rc3 == 0, f"rc={rc3}")
    print(f"    {size_mb:.1f} MB / {elapsed:.2f}s = {size_mb/elapsed:.2f} MB/s")

    print()
    print("=" * 70)
    print("7. 边界场景")
    print("=" * 70)
    edge = os.path.join(OUT, "edge")
    os.makedirs(edge, exist_ok=True)

    # 7.1 无隐私文件：不应产生任何改动
    clean = os.path.join(edge, "clean.txt")
    with open(clean, "w", encoding="utf-8") as fh:
        fh.write("这份文档只讨论流程，没有任何个人或企业信息。\n")
    rc, _ = run_cli("mask", clean, "-o", os.path.join(edge, "clean_out"), "--vault", os.path.join(edge, "clean_vault.json"))
    same = read_text(os.path.join(edge, "clean_out", "clean.txt"))[0] == read_text(clean)[0]
    check("无隐私文件保持原样", rc == 0 and same, f"rc={rc}, same={same}")

    # 7.2 GBK 编码文件
    gbk = os.path.join(edge, "gbk.txt")
    with open(gbk, "w", encoding="gb18030", newline="") as fh:
        fh.write("客户：王建国\r\n手机：18688889999\r\n地址：深圳市南山区科技园南路18号A栋1203\r\n")
    rc, out = run_cli("mask", gbk, "-o", os.path.join(edge, "gbk_out"), "--vault", os.path.join(edge, "gbk_vault.json"))
    masked_gbk = read_text(os.path.join(edge, "gbk_out", "gbk.txt"))[0]
    no_leak = "18688889999" not in masked_gbk and "王建国" not in masked_gbk
    rc2, _ = run_cli("restore", os.path.join(edge, "gbk_out"), "-o", os.path.join(edge, "gbk_restored"),
                     "--vault", os.path.join(edge, "gbk_vault.json"))
    with open(gbk, "rb") as fh:
        a = fh.read()
    with open(os.path.join(edge, "gbk_restored", "gbk.txt"), "rb") as fh:
        b = fh.read()
    check("GBK 文件脱敏与还原", rc == 0 and no_leak and rc2 == 0 and a == b, f"rc={rc},{rc2} leak={not no_leak}")

    # 7.3 空文件
    empty = os.path.join(edge, "empty.txt")
    open(empty, "w").close()
    rc, _ = run_cli("mask", empty, "-o", os.path.join(edge, "empty_out"), "--vault", os.path.join(edge, "empty_vault.json"))
    check("空文件不报错", rc == 0 and os.path.getsize(os.path.join(edge, "empty_out", "empty.txt")) == 0, f"rc={rc}")

    # 7.4 二进制文件：应被跳过/报错而不是崩溃
    binary = os.path.join(edge, "data.bin")
    with open(binary, "wb") as fh:
        fh.write(b"\x00\x01\x02PK\x03\x04binary")
    rc, out = run_cli("mask", binary, "-o", os.path.join(edge, "bin_out"), "--vault", os.path.join(edge, "bin_vault.json"), "--all")
    check("二进制文件不崩溃", rc == 1 and "不支持的二进制格式" in out, f"rc={rc}")

    # 7.5 自定义规则
    rules_path = os.path.join(edge, "rules.json")
    with open(rules_path, "w", encoding="utf-8") as fh:
        json.dump({"rules": [{"name": "PROJECT", "label": "项目代号", "pattern": r"PRJ-\d{4}-\d{3}"}]}, fh, ensure_ascii=False)
    custom = os.path.join(edge, "custom.txt")
    with open(custom, "w", encoding="utf-8") as fh:
        fh.write("本批货物属于项目 PRJ-2024-001，负责人张伟。\n")
    rc, _ = run_cli("mask", custom, "-o", os.path.join(edge, "custom_out"),
                    "--vault", os.path.join(edge, "custom_vault.json"), "--rules", rules_path)
    custom_out = read_text(os.path.join(edge, "custom_out", "custom.txt"))[0]
    check("自定义规则生效", rc == 0 and "PRJ-2024-001" not in custom_out and "[[PROJECT_" in custom_out, custom_out.strip())

    # 7.6 --types 只启用姓名：手机号应保留
    typed = os.path.join(edge, "typed.txt")
    with open(typed, "w", encoding="utf-8") as fh:
        fh.write("联系人：张伟，手机 13800138000。\n")
    rc, _ = run_cli("mask", typed, "-o", os.path.join(edge, "typed_out"),
                    "--vault", os.path.join(edge, "typed_vault.json"), "--types", "NAME")
    typed_out = read_text(os.path.join(edge, "typed_out", "typed.txt"))[0]
    check("--types 精确限定类型", rc == 0 and "13800138000" in typed_out and "[[NAME_" in typed_out, typed_out.strip())

    # 7.7 用错 vault 还原：必须给出警告而不是静默失败
    wrong_vault = os.path.join(edge, "wrong_vault.json")
    with open(wrong_vault, "w", encoding="utf-8") as fh:
        json.dump({"version": 1, "entries": []}, fh)
    rc, out = run_cli("restore", os.path.join(edge, "typed_out"), "-o", os.path.join(edge, "wrong_out"),
                      "--vault", wrong_vault)
    check("错误 vault 有明确告警", rc == 2 and ("找不到对应原文" in out or "没能还原" in out), f"rc={rc}")

    # 7.8 新增的税务/证照/发票类型
    tax = os.path.join(edge, "tax.txt")
    tax_values = [
        "国家税务总局北京市海淀区税务局",
        "北京市海淀区税务局第一税务所",
        "110108",
        "京(2019)海淀区不动产权第0001234号",
        "京房权证海字第12345号",
        "JY11101080001234",
        "110108000123456",
        "011002100311",
        "12345678",
    ]
    with open(tax, "w", encoding="utf-8") as fh:
        fh.write(
            "主管税务机关：国家税务总局北京市海淀区税务局\n"
            "代征税务所：北京市海淀区税务局第一税务所\n"
            "税务机关代码：110108\n"
            "不动产权证号：京(2019)海淀区不动产权第0001234号\n"
            "房产证号：京房权证海字第12345号\n"
            "食品经营许可证号：JY11101080001234\n"
            "营业执照注册号：110108000123456\n"
            "发票代码：011002100311\n"
            "发票号码：12345678\n"
        )
    rc, out = run_cli("mask", tax, "-o", os.path.join(edge, "tax_out"),
                      "--vault", os.path.join(edge, "tax_vault.json"))
    tax_out = read_text(os.path.join(edge, "tax_out", "tax.txt"))[0]
    left = [v for v in tax_values if v in tax_out]
    check("新增税务/证照/发票类型", rc == 0 and not left, f"未脱敏：{left}")
    if tax_out:
        print("    " + " / ".join(line.split("：")[-1] for line in tax_out.splitlines()[:6]))
    rc, _ = run_cli("restore", os.path.join(edge, "tax_out"), "-o", os.path.join(edge, "tax_restored"),
                    "--vault", os.path.join(edge, "tax_vault.json"))
    with open(tax, "rb") as fh:
        a = fh.read()
    with open(os.path.join(edge, "tax_restored", "tax.txt"), "rb") as fh:
        b = fh.read()
    check("新类型可完整还原", rc == 0 and a == b, f"rc={rc}")

    # 7.9 模型改写占位符后的还原容错
    tolerant = os.path.join(edge, "tolerant.txt")
    masked_src = read_text(os.path.join(edge, "typed_out", "typed.txt"))[0]  # 含 [[NAME_1]]
    with open(tolerant, "w", encoding="utf-8") as fh:
        fh.write(masked_src.replace("[[NAME_1]]", "【NAME_1】").replace("\n", "") + "\n")
    rc, out = run_cli("restore", tolerant, "-o", os.path.join(edge, "tolerant_out"),
                      "--vault", os.path.join(edge, "typed_vault.json"))
    tolerant_out = read_text(os.path.join(edge, "tolerant_out", "tolerant.txt"))[0]
    check("全角/单层括号也能还原", rc == 0 and "张伟" in tolerant_out and "NAME_1" not in tolerant_out, tolerant_out.strip())

    # 7.10 表格版式：标签格邻接、发票(凭据)代码、单位说明不误伤
    from openpyxl import Workbook

    layout = os.path.join(edge, "layout.xlsx")
    wb = Workbook()
    ws = wb.active
    ws["A1"] = "金额单位:人民币元(列至角分)"
    ws["A3"] = "不动产权证号"
    ws["B3"] = "浙(2018)嵊州市不动产权第0084393"
    ws["A5"] = "投资项目代码"
    ws["B5"] = "2017-330000-70-03-088760"
    ws["A7"] = "序号"
    ws["B7"] = "发票(凭据)代码"
    ws["C7"] = "发票(凭据)号码"
    ws["A8"] = "1"
    ws["B8"] = "011002100311"
    ws["C8"] = "12345678"
    wb.save(layout)

    masked_layout = os.path.join(edge, "layout_out", "layout.xlsx")
    rc, out = run_cli("mask", layout, "-o", os.path.join(edge, "layout_out"),
                      "--vault", os.path.join(edge, "layout_vault.json"))
    from openpyxl import load_workbook

    mws = load_workbook(masked_layout).active
    a1 = mws["A1"].value
    b3, b5, b8, c8 = mws["B3"].value, mws["B5"].value, mws["B8"].value, mws["C8"].value
    ok = (
        rc == 0
        and a1 == "金额单位:人民币元(列至角分)"
        and str(b3).startswith("[[PROPERTY_")
        and str(b5).startswith("[[PROJCODE_")
        and str(b8).startswith("[[INVOICECODE_")
        and str(c8).startswith("[[INVOICENO_")
        and mws["B7"].value == "发票(凭据)代码"
    )
    check("表格版式（标签邻接/带括号表头/单位说明）", ok,
          f"a1={a1!r} b3={b3!r} b5={b5!r} b8={b8!r} c8={c8!r}")

    # 7.11 批量模式：排除 vault / 脚本 / 子目录
    batch_dir = os.path.join(edge, "batchdir")
    os.makedirs(os.path.join(batch_dir, "masked"), exist_ok=True)
    with open(os.path.join(batch_dir, "only.txt"), "w", encoding="utf-8") as fh:
        fh.write("联系人：张伟，手机 13800138000\n")
    with open(os.path.join(batch_dir, "vault.json"), "w", encoding="utf-8") as fh:
        json.dump({}, fh)
    with open(os.path.join(batch_dir, "run.cmd"), "w", encoding="utf-8") as fh:
        fh.write("@echo off\n")
    with open(os.path.join(batch_dir, "masked", "keep.txt"), "w", encoding="utf-8") as fh:
        fh.write("旧产物\n")
    rc, out = run_cli("batch", "mask", batch_dir)
    rep = os.path.join(batch_dir, "masked", "_pii-mask-mask-report.json")
    data = json.load(open(rep, encoding="utf-8")) if os.path.exists(rep) else {}
    names = [os.path.basename(i["src"]) for i in data.get("files", [])]
    check("批量模式排除 vault/脚本/子目录", rc == 0 and names == ["only.txt"], f"rc={rc} files={names}")
    rc2, _ = run_cli("batch", "restore", batch_dir)
    restored = read_text(os.path.join(batch_dir, "restored", "only.txt"))[0]
    check("批量还原可用", rc2 == 0 and "张伟" in restored and "[[NAME_" not in restored, restored.strip())

    # 7.12 docx 修订痕迹 / 公文文号 / 政府机关名
    from docx import Document as Docx
    from docx.oxml import parse_xml
    from docx.oxml.ns import nsdecls

    rev = os.path.join(edge, "revision.docx")
    doc = Docx()
    doc.add_paragraph("管理组送达《税务事项通知书》（限期缴纳税款通知）（嵊州税甘通〔2025〕2021号）")
    p = doc.add_paragraph("取得")
    p._p.append(parse_xml(
        '<w:del %s w:id="1" w:author="t" w:date="2026-01-01T00:00:00Z">'
        "<w:r><w:delText>甘霖镇政府</w:delText></w:r></w:del>" % nsdecls("w")
    ))
    doc.save(rev)

    rc, _ = run_cli("mask", rev, "-o", os.path.join(edge, "rev_out"),
                    "--vault", os.path.join(edge, "rev_vault.json"))
    import zipfile

    with zipfile.ZipFile(os.path.join(edge, "rev_out", "revision.docx")) as zf:
        xml = zf.read("word/document.xml").decode("utf-8")
    rev_ok = (
        rc == 0
        and "甘霖镇政府" not in xml
        and "嵊州税甘通" not in xml
        and "[[DOCNO_" in xml
        and "[[ORG_" in xml
        and "税务事项通知书" in xml
    )
    check("docx 修订痕迹/公文文号/政府机关名", rev_ok,
          f"rc={rc} 镇={xml.count('甘霖镇政府')} 文号={xml.count('嵊州税甘通')}")

    rc, _ = run_cli("restore", os.path.join(edge, "rev_out"), "-o", os.path.join(edge, "rev_restored"),
                    "--vault", os.path.join(edge, "rev_vault.json"))
    with zipfile.ZipFile(os.path.join(edge, "rev_restored", "revision.docx")) as zf:
        xml2 = zf.read("word/document.xml").decode("utf-8")
    check("修订痕迹可完整还原", rc == 0 and "甘霖镇政府" in xml2 and "嵊州税甘通" in xml2 and "[[" not in xml2,
          f"rc={rc}")

    # 7.13 真实底稿里遇到的漏点：房产编号 / 办税员姓名 / 校验位错误的信用代码 / 被地址切断的机构名
    biz = os.path.join(edge, "biz.txt")
    biz_text = (
        "应对联系人为企业办税员袁美玉（330683198401191626，13758533712）。\n"
        "编号F33068320240008241房产原值由16928896.43元更正。\n"
        "社会信用代码为“91330683146384600Y”，与实际数据不符。\n"
        "被投资企业名称更正为浙江嵊州农村商业银行股份有限公司。\n"
    )
    with open(biz, "w", encoding="utf-8") as fh:
        fh.write(biz_text)
    rc, _ = run_cli("mask", biz, "-o", os.path.join(edge, "biz_out"),
                    "--vault", os.path.join(edge, "biz_vault.json"))
    masked_biz = read_text(os.path.join(edge, "biz_out", "biz.txt"))[0]
    leaks = [k for k in ("F33068320240008241", "袁美玉", "91330683146384600Y",
                         "浙江嵊州农村商业银行股份有限公司") if k in masked_biz]
    check("房产编号/办税员/结构信用代码/机构名", rc == 0 and not leaks, f"未脱敏：{leaks}")
    rc2, _ = run_cli("restore", os.path.join(edge, "biz_out"), "-o", os.path.join(edge, "biz_restored"),
                     "--vault", os.path.join(edge, "biz_vault.json"))
    restored_biz = read_text(os.path.join(edge, "biz_restored", "biz.txt"))[0]
    original_biz = read_text(biz)[0]
    check("上述漏点可完整还原", rc2 == 0 and restored_biz == original_biz, f"rc={rc2}")

    # 7.14 地名（全国省市县三级词库 + 村镇后缀）
    place = os.path.join(edge, "place.txt")
    place_text = (
        "企业生产经营地位于新昌县，2025年6月迁至杭州市西湖区。\n"
        "主管税务机关：新昌县税务局。\n"
        "现址为嵊州市甘霖镇甲山村。\n"
        "城镇土地使用税按年申报。\n"
    )
    with open(place, "w", encoding="utf-8") as fh:
        fh.write(place_text)
    rc, _ = run_cli("mask", place, "-o", os.path.join(edge, "place_out"),
                    "--vault", os.path.join(edge, "place_vault.json"))
    masked_place = read_text(os.path.join(edge, "place_out", "place.txt"))[0]
    place_leaks = [k for k in ("新昌县", "杭州市", "西湖区", "嵊州市", "甲山村") if k in masked_place]
    check("地名（区县/乡镇/村）脱敏",
          rc == 0 and not place_leaks and "[[PLACE_" in masked_place
          and "城镇土地使用税" in masked_place, f"未脱敏：{place_leaks}")
    rc2, _ = run_cli("restore", os.path.join(edge, "place_out"), "-o", os.path.join(edge, "place_restored"),
                     "--vault", os.path.join(edge, "place_vault.json"))
    check("地名可完整还原",
          rc2 == 0 and read_text(os.path.join(edge, "place_restored", "place.txt"))[0] == read_text(place)[0],
          f"rc={rc2}")

    # 7.15 本地 NER 小模型深度脱敏与二次审查
    ner_file = os.path.join(edge, "ner_sample.txt")
    ner_raw = "昨天刘晓庆与王铁柱在腾讯北京总部就新项目达成初步协议。\n"
    with open(ner_file, "w", encoding="utf-8") as fh:
        fh.write(ner_raw)

    # 关闭自动 NER（--no-ner）纯规则未脱敏时，脱敏后二次审查应给出提示
    rc_audit, out_audit = run_cli("mask", ner_file, "-o", os.path.join(edge, "ner_audit_out"),
                                  "--vault", os.path.join(edge, "ner_audit_vault.json"), "--no-ner")
    check("NER 二次审查告警提示生效",
          rc_audit == 0 and "【二次审查提示】" in out_audit,
          f"rc={rc_audit}")

    # 默认混合引擎下（无需显式 --ner），裸实体被自动深度脱敏并可 100% 还原
    rc_mask, _ = run_cli("mask", ner_file, "-o", os.path.join(edge, "ner_masked"),
                         "--vault", os.path.join(edge, "ner_vault.json"))
    masked_ner = read_text(os.path.join(edge, "ner_masked", "ner_sample.txt"))[0]
    check("NER 增强脱敏（裸姓名/自由机构名）",
          rc_mask == 0 and "[[NAME_" in masked_ner and "[[ORG_" in masked_ner and "刘晓庆" not in masked_ner,
          f"rc={rc_mask}")

    rc_rest, _ = run_cli("restore", os.path.join(edge, "ner_masked"),
                         "-o", os.path.join(edge, "ner_restored"),
                         "--vault", os.path.join(edge, "ner_vault.json"))
    restored_ner = read_text(os.path.join(edge, "ner_restored", "ner_sample.txt"))[0]
    check("NER 脱敏内容 100% 完整还原",
          rc_rest == 0 and restored_ner == read_text(ner_file)[0],
          f"rc={rc_rest}")

    print()
    print("=" * 70)
    passed = sum(1 for _, ok, _ in results if ok)
    print(f"结果：{passed}/{len(results)} 项通过")
    for name, ok, detail in results:
        if not ok:
            print(f"  FAIL {name}: {detail}")
    print("=" * 70)
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
