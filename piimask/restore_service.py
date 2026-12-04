"""统一本地还原服务：供 MCP Server 与 PostInvocation Hook 共同复用。

职责：
1. resolve_restored_filename: 精确匹配 / PDF 转录稿 .txt / 派生编号或 doc_N 词干与 [[TYPE_N]] 还原 / 普通文件防重名
2. restore_file_to_dir: 只读源文件、输出纯干净明文 (annotate=False) 到 restored_dir、跨源路径碰撞防覆盖
3. file_needs_restore: 校验文件存在、格式可读，且文件名命中混淆名/已入库占位符，或正文含实际存在于 vault 的占位符
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
from pathlib import Path
from typing import Any, Dict, Optional

from .engine import Masker, iter_tokens
from .handlers import ALL_EXTS, FileResult, extract_all_text, looks_binary, process
from .office_bridge import target_modern_ext
from .vault import Vault

__all__ = [
    "resolve_restored_filename",
    "restore_file_to_dir",
    "restore_file_guarded",
    "file_needs_restore",
]

_WIN_ILLEGAL_CHARS_RE = re.compile(r'[\\/:*?"<>|\x00-\x1f]')


def _sanitize_filename(name: str) -> str:
    cleaned = _WIN_ILLEGAL_CHARS_RE.sub("_", str(name)).strip()
    return cleaned or "untitled.txt"


def _safe_basename(filename: str) -> str:
    name = os.path.basename(str(filename).replace("\\", "/")).strip()
    name = name.replace("\r", "").replace("\n", "")
    return name or "untitled.txt"


def _to_posix(path: str | Path) -> str:
    return str(path).replace("\\", "/")


def _has_vault_token(text: str, vault: Vault) -> bool:
    """检查字符串中是否包含实际存在于当前 vault 中的占位符（含容错变形写法）。"""
    if not text or not vault.entries:
        return False
    for m in iter_tokens(text):
        type_ = m.group(1).upper()
        n = int(m.group(2))
        if vault.value_of_parts(type_, n) is not None:
            return True
    return False


def _resolve_restored_filename_info(input_name: str, vault: Vault) -> tuple[str, bool]:
    """解析还原后文件名，并返回 (restored_name, filename_restored)。

    filename_restored 仅当文件名从混淆名（如 1.docx、1_修订版.docx、doc_1.docx）
    或文件名内已入库占位符发生实质还原时为 True；普通文件仅附加 `_已还原` 后缀时为 False。
    """
    base = _safe_basename(input_name)

    # 1) 精确匹配已注册的混淆文件名
    meta = vault.files.get(base)
    if meta:
        if hasattr(vault, "touch_file"):
            vault.touch_file(base)
        orig_name = _safe_basename(str(meta.get("original_name") or "")) or base
        in_ext = os.path.splitext(base)[1].lower()
        orig_stem, orig_ext = os.path.splitext(orig_name)
        if orig_ext.lower() == ".pdf" and in_ext == ".txt":
            return _sanitize_filename(f"{orig_stem}_已还原.txt"), True
        modern = target_modern_ext(orig_ext)
        if modern and in_ext == modern:
            return _sanitize_filename(f"{orig_stem}{modern}"), True
        return _sanitize_filename(orig_name), True

    # 2) 文件名内 [[TYPE_N]] 占位符还原 + 派生混淆文件名 / 词干还原
    restored = Masker(vault, use_ner=False, audit_ner=False).restore_text(base, annotate=False)
    if restored != base:
        restored = _sanitize_filename(restored)
        in_ext = os.path.splitext(base)[1].lower()
        out_stem, out_ext = os.path.splitext(restored)
        if in_ext == ".txt" and out_ext.lower() == ".pdf":
            return _sanitize_filename(f"{out_stem}_已还原.txt"), True
        modern2 = target_modern_ext(out_ext)
        if modern2 and in_ext == modern2:
            return _sanitize_filename(f"{out_stem}{modern2}"), True
        return restored, True

    # 3) 普通文件名
    stem, ext = os.path.splitext(base)
    if stem.endswith("_已还原"):
        return _sanitize_filename(base), False
    return _sanitize_filename(f"{stem}_已还原{ext}"), False


def resolve_restored_filename(input_name: str, vault: Vault) -> str:
    """将输入文件名还原为本地可读的明文输出文件名。

    规则优先级：
    1. 精确匹配 vault.files 中已注册的混淆文件名：
       - 若原件为 .pdf 且当前输入为 .txt 转录稿 -> `<原词干>_已还原.txt`（避免以 .pdf 落地纯文本）
       - 其余返回原文件名（如 `1.docx` / `doc_1.docx` -> `张三_合同.docx`）
    2. 还原文件名中的 `[[TYPE_N]]` 占位符及派生词干（如 `1_修订版.docx` -> `张三_合同_修订版.docx`、
       `[[ORG_1]]_分析.md` -> `北京华远科技有限公司_分析.md`），并清洗 Windows 非法文件名字符为 `_`
    3. 普通文件名防重名：`报告.md` -> `报告_已还原.md`（若已含 `_已还原` 后缀则不重复叠加）
    """
    return _resolve_restored_filename_info(input_name, vault)[0]


# ---------------------------------------------------------------------------
# 目标目录去重防覆盖索引（存放在系统临时目录，不污染 restored_dir）
# ---------------------------------------------------------------------------


def _index_path_for(restored_dir: Path) -> Path:
    norm = os.path.normcase(os.path.abspath(str(restored_dir)))
    digest = hashlib.sha1(norm.encode("utf-8")).hexdigest()[:12]
    return Path(tempfile.gettempdir()) / f"piimask_restore_idx_{digest}.json"


def _load_restore_index(restored_dir: Path) -> Dict[str, Dict[str, str]]:
    idx_path = _index_path_for(restored_dir)
    if not idx_path.is_file():
        return {}
    try:
        with open(idx_path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        if isinstance(data, dict):
            return {
                str(k): v
                for k, v in data.items()
                if isinstance(v, dict) and isinstance(v.get("source"), str)
            }
    except Exception:
        pass
    return {}


def _save_restore_index(restored_dir: Path, index: Dict[str, Dict[str, str]]) -> None:
    idx_path = _index_path_for(restored_dir)
    try:
        idx_path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=str(idx_path.parent), suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(index, fh, ensure_ascii=False, indent=2)
            os.replace(tmp, idx_path)
        except BaseException:
            if os.path.exists(tmp):
                os.unlink(tmp)
            raise
    except Exception:
        # 索引写入失败时静默降级，不影响主还原流程
        pass


def _choose_output_name(
    base_name: str,
    src_path: Path,
    restored_dir: Path,
    source_key: str,
    overwrite: bool,
) -> tuple[str, Dict[str, Dict[str, str]]]:
    """为还原输出选择安全的文件名，保证绝不覆盖 src_path 且不覆盖不同源路径的同名产物。"""
    index = _load_restore_index(restored_dir)
    src_resolved = src_path.resolve()
    stem, ext = os.path.splitext(base_name)

    def _is_same_as_src(name: str) -> bool:
        try:
            return (restored_dir / name).resolve() == src_resolved
        except Exception:
            return False

    if overwrite:
        # 若该 source_key 已有针对同一 base_name 的落盘记录，复用其名称（保证重复更新幂等覆盖）
        for key, entry in index.items():
            if entry.get("source") == source_key and entry.get("base") == base_name:
                prev_name = entry.get("name") or ""
                if prev_name and not _is_same_as_src(prev_name):
                    cand = restored_dir / prev_name
                    if cand.exists() or prev_name == base_name:
                        return prev_name, index

        cand_path = restored_dir / base_name
        existing = index.get(base_name.lower())
        if not _is_same_as_src(base_name):
            if not cand_path.exists():
                return base_name, index
            if existing is None or existing.get("source") == source_key:
                return base_name, index

        # 不同源路径碰撞同名（或与 src_path 相同）：附加源路径短 hash 区分
        short_hash = hashlib.sha1(source_key.encode("utf-8")).hexdigest()[:6]
        hashed = f"{stem}_{short_hash}{ext}"
        n = 1
        candidate = hashed
        while True:
            cand_p = restored_dir / candidate
            rec = index.get(candidate.lower())
            if not _is_same_as_src(candidate) and (
                not cand_p.exists() or (rec is not None and rec.get("source") == source_key)
            ):
                return candidate, index
            n += 1
            candidate = f"{stem}_{short_hash}_{n}{ext}"

    # overwrite=False：永不覆盖已存在文件
    if not (restored_dir / base_name).exists() and not _is_same_as_src(base_name):
        return base_name, index
    n = 2
    while True:
        candidate = f"{stem}_{n}{ext}"
        if not (restored_dir / candidate).exists() and not _is_same_as_src(candidate):
            return candidate, index
        n += 1


def restore_file_to_dir(
    src_path: str | Path,
    vault: Vault,
    restored_dir: str | Path,
    *,
    input_name: str | None = None,
    overwrite: bool = True,
    vault_path: str | Path | None = None,
) -> dict[str, Any]:
    """将含占位符的文件只读还原为纯干净明文 (annotate=False) 并保存到 restored_dir。

    约束：
    - 绝对不修改 src_path 原文件；
    - 输出纯干净明文，不带 `([[TYPE_N]])` 对照括号；
    - 不同源路径映射到同名输出文件时自动加短 hash 去重防覆盖；
    - 同一源文件重复更新且 overwrite=True 时覆盖原还原文件，避免目录膨胀。
    """
    src = Path(src_path)
    if not src.is_file():
        raise FileNotFoundError(f"待还原文件不存在: {src}")

    out_dir = Path(restored_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    effective_input_name = _safe_basename(input_name) if input_name is not None else _safe_basename(src.name)
    base_out_name, filename_restored = _resolve_restored_filename_info(effective_input_name, vault)

    # PDF 还原产物为纯文本，不能以 .pdf 扩展名落地
    if src.suffix.lower() == ".pdf" and base_out_name.lower().endswith(".pdf"):
        p_stem, _ = os.path.splitext(base_out_name)
        base_out_name = f"{p_stem}_已还原.txt"

    if input_name is not None:
        source_key = f"upload:{effective_input_name.lower()}"
    else:
        source_key = f"path:{os.path.normcase(os.path.abspath(str(src)))}"

    out_name, index = _choose_output_name(
        base_out_name, src, out_dir, source_key, overwrite=overwrite
    )
    dst_path = out_dir / out_name

    # 双重安全防线：绝不写入源文件路径
    if dst_path.resolve() == src.resolve():
        raise RuntimeError(f"还原输出路径与源文件冲突，已中止写入: {dst_path}")

    masker = Masker(vault, use_ner=False, audit_ner=False)
    res = FileResult(
        src=str(src),
        dst=str(dst_path),
        fmt="",
        action="restore",
        size=src.stat().st_size,
    )
    process(str(src), str(dst_path), masker, "restore", res)
    if (res.restored > 0 or filename_restored) and vault_path is not None and hasattr(vault, "flush_last_used"):
        try:
            vault.flush_last_used(vault_path)
        except Exception:
            pass

    index[out_name.lower()] = {
        "name": out_name,
        "base": base_out_name,
        "source": source_key,
    }
    _save_restore_index(out_dir, index)

    return {
        "inputName": effective_input_name,
        "restoredName": out_name,
        "restoredPath": _to_posix(dst_path),
        "restoredCount": int(res.restored),
        "missingCount": int(res.missing),
        "missingTokens": list(res.missing_tokens),
        "filenameRestored": bool(filename_restored),
        "restoredDir": _to_posix(out_dir),
    }


def file_needs_restore(
    src_path: str | Path,
    vault: Vault,
    *,
    require_masked_filename: bool = False,
    include_body_filenames: bool = False,
) -> bool:
    """判断本地文件是否存在、格式可读，且确实需要还原。

    - require_masked_filename=True（供 PostInvocation 自动还原使用）：
      仅当文件名本身 (p.name) 命中 vault.files 中已注册的混淆名/派生前缀，或文件名本身包含当前 vault 中存在映射的占位符时返回 True；
    - require_masked_filename=False（默认，供手动拖入使用）：
      文件名命中或文件正文含实际存在于当前 vault 中的占位符即返回 True；
      当 include_body_filenames=True（显式手动上传/拖入）时，正文仅含已注册混淆文件名也返回 True，
      默认 False 保持源码/文档零误触发防护。
    """
    if not vault.entries and not vault.files:
        return False

    p = Path(src_path)
    try:
        if not p.is_file():
            return False
    except OSError:
        return False

    ext = p.suffix.lower()
    if ext not in ALL_EXTS:
        try:
            with open(p, "rb") as fh:
                head = fh.read(8192)
        except OSError:
            return False
        if looks_binary(head):
            return False

    try:
        text = extract_all_text(str(p))
    except Exception:
        return False

    # (a) 文件名本身命中混淆文件名/派生词干，或文件名本身含当前 vault 中已映射的占位符
    if vault.files and vault.contains_masked_filename(p.name):
        return True
    if _has_vault_token(p.name, vault):
        return True

    if require_masked_filename:
        return False

    # (b) 文件正文含实际存在于当前 vault 中的占位符（或手动还原显式允许混淆文件名）
    if _has_vault_token(text, vault):
        return True
    if include_body_filenames and vault.files and vault.contains_masked_filename(text):
        return True

    return False


def restore_file_guarded(
    src_path: str | Path,
    vault: Vault,
    restored_dir: str | Path,
    *,
    input_name: Optional[str] = None,
    overwrite: bool = True,
    vault_path: Optional[str | Path] = None,
    require_masked_filename: bool = False,
    include_body_filenames: bool = False,
) -> Dict[str, Any]:
    """统一受保护还原用例：先判是否需要还原，执行还原并清理 0 命中且未改名的无意义产物。"""
    src = Path(src_path)
    out_dir = Path(restored_dir)
    effective_input_name = (
        _safe_basename(input_name) if input_name is not None else _safe_basename(src.name)
    )

    if not file_needs_restore(
        src,
        vault,
        require_masked_filename=require_masked_filename,
        include_body_filenames=include_body_filenames,
    ):
        return {
            "inputName": effective_input_name,
            "restoredName": "",
            "restoredPath": "",
            "restoredCount": 0,
            "missingCount": 0,
            "missingTokens": [],
            "filenameRestored": False,
            "skipped": True,
            "skipReason": "未命中已知占位符",
            "restoredDir": _to_posix(out_dir),
        }

    pre_existing = (
        {p.name.lower() for p in out_dir.iterdir() if p.is_file()}
        if out_dir.is_dir()
        else set()
    )
    result = restore_file_to_dir(
        src,
        vault,
        out_dir,
        input_name=input_name,
        overwrite=overwrite,
        vault_path=vault_path,
    )

    if int(result.get("restoredCount", 0)) == 0 and not bool(result.get("filenameRestored", False)):
        out_p = Path(str(result.get("restoredPath") or ""))
        if out_p.name and out_p.name.lower() not in pre_existing and out_p.is_file():
            try:
                out_p.unlink()
            except OSError:
                pass
        return {
            "inputName": effective_input_name,
            "restoredName": "",
            "restoredPath": "",
            "restoredCount": 0,
            "missingCount": int(result.get("missingCount", 0)),
            "missingTokens": list(result.get("missingTokens") or []),
            "filenameRestored": False,
            "skipped": True,
            "skipReason": "无有效还原内容",
            "restoredDir": _to_posix(out_dir),
        }

    result["skipped"] = False
    return result
