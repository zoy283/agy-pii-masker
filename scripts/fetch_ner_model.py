"""本地中文 NER 模型完整性校验与按需拉取工具。

用法：
  python scripts/fetch_ner_model.py --verify-only
  PII_MASKER_NER_MODEL_URL=https://.../model_quantized.onnx python scripts/fetch_ner_model.py
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import tempfile
import urllib.request
from pathlib import Path
from typing import Dict

ROOT = Path(__file__).resolve().parent.parent
MODEL_DIR = ROOT / "vendor" / "models" / "ner"
MANIFEST_PATH = MODEL_DIR / "manifest.json"


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def verify_model_files(model_dir: Path = MODEL_DIR, manifest_path: Path = MANIFEST_PATH) -> bool:
    if not manifest_path.is_file():
        print(f"[错误] 未找到清单文件: {manifest_path}", file=sys.stderr)
        return False
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    files: Dict[str, dict] = manifest.get("files") or {}
    if not files:
        print("[错误] manifest.json 中缺少 files 字段", file=sys.stderr)
        return False

    all_ok = True
    for name, meta in files.items():
        fpath = model_dir / name
        if not fpath.is_file():
            print(f"[缺失] {fpath}")
            all_ok = False
            continue
        size = fpath.stat().st_size
        digest = _sha256(fpath)
        exp_size = int(meta.get("bytes", -1))
        exp_sha = str(meta.get("sha256", "")).lower()
        if size != exp_size or digest.lower() != exp_sha:
            print(f"[校验失败] {name}: size={size}/{exp_size}, sha256={digest[:12]}.../{exp_sha[:12]}...")
            all_ok = False
        else:
            print(f"[OK] {name} ({size} bytes, sha256={digest[:12]}...)")
    return all_ok


def download_onnx_if_needed(model_dir: Path = MODEL_DIR, manifest_path: Path = MANIFEST_PATH) -> bool:
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    meta = (manifest.get("files") or {}).get("model_quantized.onnx") or {}
    target = model_dir / "model_quantized.onnx"
    exp_sha = str(meta.get("sha256", "")).lower()
    if target.is_file() and _sha256(target).lower() == exp_sha:
        return verify_model_files(model_dir, manifest_path)

    url = os.environ.get("PII_MASKER_NER_MODEL_URL", "").strip()
    if not url:
        print(
            "[错误] 本地缺少或未通过校验的 model_quantized.onnx，请设置环境变量 PII_MASKER_NER_MODEL_URL 后重试。",
            file=sys.stderr,
        )
        return False

    model_dir.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(model_dir), suffix=".onnx.tmp")
    os.close(fd)
    tmp_path = Path(tmp_name)
    try:
        print(f"正在下载 ONNX 模型: {url}")
        urllib.request.urlretrieve(url, str(tmp_path))
        got_sha = _sha256(tmp_path).lower()
        if exp_sha and got_sha != exp_sha:
            raise RuntimeError(f"SHA-256 不匹配: {got_sha} != {exp_sha}")
        os.replace(str(tmp_path), str(target))
    except BaseException:
        if tmp_path.exists():
            tmp_path.unlink()
        raise
    return verify_model_files(model_dir, manifest_path)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="pii-masker 本地 NER 模型校验/下载脚本")
    parser.add_argument("--verify-only", action="store_true", help="仅校验本地模型文件完整性")
    args = parser.parse_args(argv)
    if args.verify_only:
        return 0 if verify_model_files() else 1
    return 0 if download_onnx_if_needed() else 1


if __name__ == "__main__":
    raise SystemExit(main())
