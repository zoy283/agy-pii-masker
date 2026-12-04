"""Antigravity MCP App Stdio Server for PII-Masker.

Stdlib-only JSON-RPC 2.0 over stdio:
- Model-visible tool: `open_pii_masker` (opens the right aux_pane UI)
- App-only tools (`visibility: ["app"]`, completely hidden from the model):
    * `app_get_state`          - load attached files, recent restored, whitelist, vault stats
    * `app_mask_upload`        - mask uploaded file locally, obfuscate name, return updateModelContext payload
    * `app_remove_attached`    - remove one or all attached files and refresh context payload
    * `app_restore_upload`     - restore uploaded placeholder file into local restored/ directory
    * `app_open_local_path`    - open restored file or restored/ folder locally via OS shell
    * `app_whitelist_add`      - add a word to global whitelist.json
    * `app_whitelist_remove`   - remove a word from global whitelist.json
    * `app_resolve_ner_alerts` - resolve NER secondary audit alerts (re-mask / whitelist / ignore / confirm attach)
- Resources:
    * `ui://pii-masker/app.html`      - side pane HTML (`text/html;profile=mcp-app`)
    * `pii://masked/<masked_name>`    - masked file content readable by the model
"""

from __future__ import annotations

import base64
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import unquote

PLUGIN_ROOT = Path(__file__).resolve().parent.parent
if str(PLUGIN_ROOT) not in sys.path:
    sys.path.insert(0, str(PLUGIN_ROOT))

from piimask import segmenter
from piimask.blacklist import (
    add_word as add_blacklist_word,
    load_blacklist,
    remove_word as remove_blacklist_word,
)
from piimask.engine import Masker
from piimask.handlers import (
    ALL_EXTS,
    DOCX_EXTS,
    PDF_EXTS,
    PPTX_EXTS,
    XLSX_EXTS,
    FileResult,
    extract_all_text,
    looks_binary,
    process,
)
from piimask.ner import NERDetector, is_ner_available
from piimask.restore_service import (
    file_needs_restore,
    resolve_restored_filename,
    restore_file_to_dir,
)
from piimask.rules import TYPES, make_literal_finders
from piimask.service import mask_file_atomic
from piimask.session import (
    cleanup_stale_data,
    clear_recent_restored,
    get_data_dir,
    get_masked_dir,
    get_restored_dir,
    get_shared_vault_path,
    load_shared_state,
    record_recent_restored,
    save_shared_state,
    update_shared_state,
)
from piimask.vault import Vault
from piimask.whitelist import add_word, load_whitelist, remove_word

APP_URI = "ui://pii-masker/app.html"
APP_MIME = "text/html;profile=mcp-app"
MASKED_URI_PREFIX = "pii://masked/"
DEFAULT_HTML_PATH = PLUGIN_ROOT / "ui" / "app.html"

MAX_UPLOAD_BYTES = 20 * 1024 * 1024  # 20 MiB

SERVER_INFO = {
    "name": "pii-masker",
    "version": "1.0.0",
}

APP_ONLY_META = {"ui": {"visibility": ["app"]}}

TOOLS: List[Dict[str, Any]] = [
    {
        "name": "open_pii_masker",
        "title": "隐私保护",
        "description": "打开隐私保护右侧辅助面板，用于导入前脱敏与手动还原文件。",
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
        "_meta": {
            "ui": {"resourceUri": APP_URI},
            "com.google.antigravity/ui": {
                "entrypoints": [{"type": "aux_pane", "title": "隐私保护"}]
            },
        },
    },
    {
        "name": "app_get_state",
        "title": "获取隐私保护状态",
        "description": "读取已挂载脱敏文件清单、全局白名单及映射库统计（仅面板可调用）。",
        "inputSchema": {"type": "object", "properties": {}},
        "_meta": APP_ONLY_META,
    },
    {
        "name": "app_mask_upload",
        "title": "本地脱敏上传文件",
        "description": "接收面板拖入的文件字节，本地脱敏并混淆文件名（仅面板可调用）。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "filename": {"type": "string"},
                "content_base64": {"type": "string"},
                "size": {"type": "integer"},
            },
            "required": ["filename", "content_base64"],
        },
        "_meta": APP_ONLY_META,
    },
    {
        "name": "app_remove_attached",
        "title": "移除已挂载文件",
        "description": "从当前上下文挂载清单中移除单个或全部脱敏文件（仅面板可调用）。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "masked_name": {"type": "string"},
            },
        },
        "_meta": APP_ONLY_META,
    },
    {
        "name": "app_restore_upload",
        "title": "本地还原上传文件",
        "description": "接收含占位符的文件字节，本地还原为明文并保存到 restored 目录（仅面板可调用）。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "filename": {"type": "string"},
                "content_base64": {"type": "string"},
            },
            "required": ["filename", "content_base64"],
        },
        "_meta": APP_ONLY_META,
    },
    {
        "name": "app_open_local_path",
        "title": "本地打开还原文件或目录",
        "description": "在本地系统打开 restored 目录或指定还原文件（仅面板可调用）。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string"},
            },
        },
        "_meta": APP_ONLY_META,
    },
    {
        "name": "app_whitelist_add",
        "title": "添加白名单词条",
        "description": "向全局白名单添加词条（仅面板可调用）。",
        "inputSchema": {
            "type": "object",
            "properties": {"word": {"type": "string"}},
            "required": ["word"],
        },
        "_meta": APP_ONLY_META,
    },
    {
        "name": "app_whitelist_remove",
        "title": "移除白名单词条",
        "description": "从全局白名单移除词条（仅面板可调用）。",
        "inputSchema": {
            "type": "object",
            "properties": {"word": {"type": "string"}},
            "required": ["word"],
        },
        "_meta": APP_ONLY_META,
    },
    {
        "name": "app_blacklist_add",
        "title": "添加黑名单词条",
        "description": "向全局黑名单添加强制脱敏词条（仅面板可调用）。",
        "inputSchema": {
            "type": "object",
            "properties": {"word": {"type": "string"}},
            "required": ["word"],
        },
        "_meta": APP_ONLY_META,
    },
    {
        "name": "app_blacklist_remove",
        "title": "移除黑名单词条",
        "description": "从全局黑名单移除词条（仅面板可调用）。",
        "inputSchema": {
            "type": "object",
            "properties": {"word": {"type": "string"}},
            "required": ["word"],
        },
        "_meta": APP_ONLY_META,
    },
    {
        "name": "app_resolve_ner_alerts",
        "title": "处理 NER 疑似漏脱实体",
        "description": "对疑似遗漏实体执行二次补脱敏、加入白名单或忽略，并确认挂入模型上下文（仅面板可调用）。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "masked_name": {"type": "string"},
                "mask_values": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "type": {"type": "string"},
                            "value": {"type": "string"},
                        },
                        "required": ["value"],
                    },
                },
                "whitelist_values": {
                    "type": "array",
                    "items": {"type": "string"},
                },
                "ignore_values": {
                    "type": "array",
                    "items": {"type": "string"},
                },
                "confirm_attach": {"type": "boolean"},
            },
            "required": ["masked_name"],
        },
        "_meta": APP_ONLY_META,
    },
    {
        "name": "app_clear_recent_restored",
        "title": "清空最近已还原列表",
        "description": "仅清空侧边面板最近已还原展示列表，不删除磁盘已还原文件或映射库（仅面板可调用）。",
        "inputSchema": {"type": "object", "properties": {}},
        "_meta": APP_ONLY_META,
    },
]


def _load_vault() -> Vault:
    vp = get_shared_vault_path()
    try:
        return Vault.load_locked(vp)
    except Exception:
        return Vault()


def _save_vault(vault: Vault) -> None:
    vault.save(str(get_shared_vault_path()))


def _get_whitelist_path() -> Optional[Path]:
    env_path = os.environ.get("PII_MASKER_WHITELIST_PATH", "").strip()
    return Path(env_path) if env_path else None


def _get_blacklist_path() -> Optional[Path]:
    env_path = os.environ.get("PII_MASKER_BLACKLIST_PATH", "").strip()
    return Path(env_path) if env_path else None


def _clear_memory_caches() -> None:
    try:
        NERDetector.clear_cache()
    except Exception:
        pass
    try:
        segmenter.clear_caches()
    except Exception:
        pass


def _safe_basename(filename: str) -> str:
    name = os.path.basename(filename.replace("\\", "/")).strip()
    return name or "untitled.txt"


def _build_model_context(attached_files: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Build updateModelContext content blocks containing ONLY obfuscated/masked info."""
    ready_files = [item for item in attached_files if not item.get("pendingReview")]
    if not ready_files:
        return []

    lines = [
        "[隐私保护 · 已脱敏安全副本]",
        "以下文件已在本地完成隐私脱敏与文件名混淆（原件与原文件名已物理隔离）。",
        "请优先通过 MCP 资源 (`read_resource`) 读取 `pii://masked/<文件名>` 或阅读脱敏副本进行分析；"
        "回答及调用 write_file / edit_file 产出文件时，请原样保留 `[[TYPE_N]]` 占位符与 `masked_file_N` 文件名，切勿翻译、拆改括号或猜测明文；"
        "修改或输出文件时请保持原脱敏文件名不变（如 `masked_file_1.docx`），确需另存衍生版时必须沿用 `masked_file_N_` 前缀（如 `masked_file_1_修订版.docx`）：",
    ]
    blocks: List[Dict[str, Any]] = []
    for item in ready_files:
        mname = item["maskedName"]
        mpath = item["maskedPath"]
        uri = item["resourceUri"]
        cnt = int(item.get("maskedCount", 0))
        note = f"已脱敏 {cnt} 处"
        wl = item.get("whitelisted") or []
        if wl:
            note += f"；白名单放行: {', '.join(wl)}"
        lines.append(f"- `{mname}`（{note}，资源 URI: `{uri}`，脱敏副本路径: `{mpath}`）")

    blocks.append({"type": "text", "text": "\n".join(lines)})
    for item in ready_files:
        blocks.append(
            {
                "type": "resource_link",
                "uri": item["resourceUri"],
                "name": item["maskedName"],
                "description": f"已脱敏安全副本（已屏蔽 {item.get('maskedCount', 0)} 处隐私）",
                "mimeType": "text/plain",
            }
        )
    return blocks


def _state_payload() -> Dict[str, Any]:
    """返回全局共享状态（绝不返回跨会话的 attachedFiles / modelContext）。"""
    state = load_shared_state()
    raw_recent = state.get("recent_restored", [])
    recent = [
        r for r in (raw_recent if isinstance(raw_recent, list) else [])
        if isinstance(r, dict) and os.path.isfile(r.get("restoredPath", ""))
    ]
    if len(recent) != len(raw_recent if isinstance(raw_recent, list) else []):
        def _prune_recent(latest_state: Dict[str, Any]) -> List[Dict[str, Any]]:
            cur_recent = latest_state.get("recent_restored", [])
            kept = [
                r for r in (cur_recent if isinstance(cur_recent, list) else [])
                if isinstance(r, dict) and os.path.isfile(r.get("restoredPath", ""))
            ]
            latest_state["recent_restored"] = kept
            return kept

        _, recent = update_shared_state(_prune_recent)

    vault = _load_vault()
    wl = sorted(load_whitelist(_get_whitelist_path()))
    bl = sorted(load_blacklist(_get_blacklist_path()))
    return {
        "whitelist": wl,
        "blacklist": bl,
        "vaultStats": {
            "entries": len(vault.entries),
            "files": len(vault.files),
        },
        "nerAvailable": is_ner_available(),
        "restoredDir": str(get_restored_dir()).replace("\\", "/"),
        "dataDir": str(get_data_dir()).replace("\\", "/"),
        "recentRestored": recent,
    }


def _handle_mask_upload(args: Dict[str, Any]) -> Dict[str, Any]:
    raw_name = _safe_basename(str(args.get("filename", "")))
    b64 = str(args.get("content_base64", ""))
    try:
        raw_bytes = base64.b64decode(b64, validate=False)
    except Exception as exc:
        raise ValueError(f"文件编码解析失败: {exc}") from exc

    if len(raw_bytes) > MAX_UPLOAD_BYTES:
        raise ValueError(f"文件超过 20MB 限制（当前 {len(raw_bytes) / 1048576:.1f} MB）")

    wl = load_whitelist(_get_whitelist_path())
    bl = load_blacklist(_get_blacklist_path())
    masked_dir = get_masked_dir()

    with tempfile.TemporaryDirectory(prefix="piimask_up_") as tmpdir:
        tmp_src = Path(tmpdir) / raw_name
        tmp_src.write_bytes(raw_bytes)

        try:
            with Vault.locked(get_shared_vault_path()) as vault:
                masked_name = vault.register_file(str(tmp_src))
                dst_path = masked_dir / masked_name
                res = mask_file_atomic(
                    tmp_src,
                    dst_path,
                    vault,
                    whitelist=wl,
                    blacklist=bl,
                    use_ner=True,
                    audit_ner=True,
                    use_vault_terms=True,
                )
        finally:
            _clear_memory_caches()

    wl_vals = sorted({val for _, val in (res.whitelisted or [])})
    seen_alert_vals: set[str] = set()
    ner_alerts: List[Dict[str, str]] = []
    for t, v in res.ner_alerts or []:
        val = str(v).strip()
        ent_type = str(t).strip().upper() or "ORG"
        if not val or val in bl or (val in wl and val not in bl) or val in seen_alert_vals:
            continue
        seen_alert_vals.add(val)
        ner_alerts.append(
            {
                "type": ent_type,
                "label": TYPES.get(ent_type, ent_type),
                "value": val,
            }
        )

    item = {
        "origName": raw_name,
        "maskedName": masked_name,
        "maskedPath": str(dst_path).replace("\\", "/"),
        "resourceUri": f"{MASKED_URI_PREFIX}{masked_name}",
        "size": len(raw_bytes),
        "maskedCount": res.total,
        "stats": res.stats,
        "whitelisted": wl_vals,
        "notes": res.notes,
        "residualCount": len(res.residual),
        "nerAlerts": ner_alerts,
        "pendingReview": len(ner_alerts) > 0,
    }

    # 仅按 masked_name 缓存脱敏元数据供 app_resolve_ner_alerts 查询，不作为全局挂载清单推给其他会话
    def _save_meta(state: Dict[str, Any]) -> None:
        raw_meta = state.get("file_meta")
        file_meta: Dict[str, Any] = {
            k: v
            for k, v in (raw_meta.items() if isinstance(raw_meta, dict) else [])
            if isinstance(v, dict) and os.path.isfile(v.get("maskedPath", ""))
        }
        file_meta[masked_name] = item
        state["file_meta"] = file_meta

    update_shared_state(_save_meta)

    payload = _state_payload()
    payload["file"] = item
    return payload


def _handle_resolve_ner_alerts(args: Dict[str, Any]) -> Dict[str, Any]:
    raw_masked_name = str(args.get("masked_name", "")).strip()
    if not raw_masked_name:
        raise ValueError("缺少参数 masked_name。")
    masked_name = _safe_basename(raw_masked_name)

    mask_values = args.get("mask_values") or []
    whitelist_values = args.get("whitelist_values") or []
    ignore_values = args.get("ignore_values") or []
    confirm_attach = bool(args.get("confirm_attach", False))

    state = load_shared_state()
    file_meta = state.get("file_meta")
    if not isinstance(file_meta, dict):
        file_meta = {}
        state["file_meta"] = file_meta

    item = file_meta.get(masked_name)
    if not isinstance(item, dict):
        # 兼容历史 state.json 中的 attached_files 记录
        legacy = state.get("attached_files", [])
        item = next(
            (f for f in legacy if isinstance(f, dict) and f.get("maskedName") == masked_name),
            None,
        )
    if not isinstance(item, dict):
        raise ValueError(f"未找到待复核的脱敏文件: {masked_name}")

    masked_dir = get_masked_dir().resolve()
    masked_path = Path(str(item.get("maskedPath", ""))).resolve()
    try:
        masked_path.relative_to(masked_dir)
    except ValueError as exc:
        raise ValueError("非法的脱敏文件路径。") from exc
    if not masked_path.is_file():
        raise FileNotFoundError(f"脱敏副本不存在: {masked_name}")

    wl_path = _get_whitelist_path()
    handled_values: set[str] = set()

    # 1) 白名单放行
    wl_existing = set(item.get("whitelisted") or [])
    if isinstance(whitelist_values, list):
        for w in whitelist_values:
            val = str(w).strip()
            if val:
                add_word(val, wl_path)
                handled_values.add(val)
                wl_existing.add(val)
    item["whitelisted"] = sorted(wl_existing)

    # 2) 忽略项
    if isinstance(ignore_values, list):
        for v in ignore_values:
            val = str(v).strip()
            if val:
                handled_values.add(val)

    # 3) 二次补脱敏（直接作用于 masked/<masked_name>，原子替换，不依赖原件）
    entities: List[tuple[str, str]] = []
    if isinstance(mask_values, list):
        for entry in mask_values:
            if isinstance(entry, dict):
                val = str(entry.get("value", "")).strip()
                ent_type = str(entry.get("type", "ORG")).strip().upper() or "ORG"
            elif isinstance(entry, str):
                val = entry.strip()
                ent_type = "ORG"
            else:
                continue
            if val:
                entities.append((ent_type, val))
                handled_values.add(val)

    if entities:
        wl = load_whitelist(wl_path) - {v for _, v in entities}
        extra_finders = make_literal_finders(entities)
        try:
            with Vault.locked(get_shared_vault_path()) as vault:
                res = mask_file_atomic(
                    masked_path,
                    masked_path,
                    vault,
                    whitelist=wl,
                    blacklist=None,
                    use_ner=False,
                    audit_ner=False,
                    use_vault_terms=False,
                    extra_rules=extra_finders,
                )
        finally:
            _clear_memory_caches()

        item["maskedCount"] = int(item.get("maskedCount", 0)) + int(res.total)
        stats = dict(item.get("stats") or {})
        for k, v in (res.stats or {}).items():
            stats[k] = int(stats.get(k, 0)) + int(v)
        item["stats"] = stats

    # 4) 更新待复核列表与挂入状态
    remaining = [
        a for a in (item.get("nerAlerts") or [])
        if isinstance(a, dict) and str(a.get("value", "")).strip() not in handled_values
    ]
    if confirm_attach:
        item["nerAlerts"] = []
        item["pendingReview"] = False
    else:
        item["nerAlerts"] = remaining
        item["pendingReview"] = len(remaining) > 0

    def _update_item(latest_state: Dict[str, Any]) -> None:
        fm = latest_state.get("file_meta")
        if not isinstance(fm, dict):
            fm = {}
            latest_state["file_meta"] = fm
        fm[masked_name] = item

    update_shared_state(_update_item)

    payload = _state_payload()
    payload["file"] = item
    return payload


def _handle_remove_attached(args: Dict[str, Any]) -> Dict[str, Any]:
    """兼容接口：会话已改为前端实例私有挂载，不修改其他会话状态，直接返回全局状态。"""
    _ = args
    return _state_payload()


def _resolve_restored_filename(input_name: str, vault: Vault) -> str:
    """Restore obfuscated filename (e.g. file_1.docx / doc_1.docx / 1.docx) back to original filename."""
    return resolve_restored_filename(input_name, vault)


def _handle_restore_upload(args: Dict[str, Any]) -> Dict[str, Any]:
    raw_name = _safe_basename(str(args.get("filename", "")))
    b64 = str(args.get("content_base64", ""))
    try:
        raw_bytes = base64.b64decode(b64, validate=False)
    except Exception as exc:
        raise ValueError(f"文件编码解析失败: {exc}") from exc

    if len(raw_bytes) > MAX_UPLOAD_BYTES:
        raise ValueError(f"文件超过 20MB 限制（当前 {len(raw_bytes) / 1048576:.1f} MB）")

    vault = _load_vault()
    if not vault.entries and not vault.files:
        raise ValueError("当前映射库为空，暂无可还原的脱敏记录。")

    ext = os.path.splitext(raw_name)[1].lower()
    if ext not in ALL_EXTS and looks_binary(raw_bytes[:8192]):
        raise ValueError(f"不支持的二进制格式：{ext or '(无扩展名)'}")

    restored_dir = get_restored_dir()
    with tempfile.TemporaryDirectory(prefix="piimask_rst_") as tmpdir:
        tmp_src = Path(tmpdir) / raw_name
        tmp_src.write_bytes(raw_bytes)

        if not file_needs_restore(tmp_src, vault, include_body_filenames=True):
            return {
                "inputName": raw_name,
                "restoredName": "",
                "restoredPath": "",
                "restoredCount": 0,
                "missingCount": 0,
                "missingTokens": [],
                "filenameRestored": False,
                "skipped": True,
                "restoredDir": str(restored_dir).replace("\\", "/"),
                "recentRestored": _state_payload()["recentRestored"],
            }

        existed_before = {p.name.lower() for p in restored_dir.iterdir() if p.is_file()}
        result = restore_file_to_dir(
            tmp_src,
            vault,
            restored_dir,
            input_name=raw_name,
            overwrite=True,
            vault_path=get_shared_vault_path(),
        )

    if result["restoredCount"] == 0 and not result.get("filenameRestored"):
        # 双重兜底：若实际还原 0 处且未改名，清理新落盘的无意义文件，不写入 recent_restored
        dst = Path(result["restoredPath"])
        if dst.name.lower() not in existed_before and dst.is_file():
            try:
                dst.unlink()
            except OSError:
                pass
        return {
            "inputName": raw_name,
            "restoredName": "",
            "restoredPath": "",
            "restoredCount": 0,
            "missingCount": int(result.get("missingCount", 0)),
            "missingTokens": list(result.get("missingTokens") or []),
            "filenameRestored": False,
            "skipped": True,
            "restoredDir": str(restored_dir).replace("\\", "/"),
            "recentRestored": _state_payload()["recentRestored"],
        }

    recent = record_recent_restored(result, source="manual")
    result["skipped"] = False
    result["recentRestored"] = [
        r for r in recent if os.path.isfile(r.get("restoredPath", ""))
    ]
    return result


def _handle_open_local_path(args: Dict[str, Any]) -> Dict[str, Any]:
    target = str(args.get("target", "")).strip()
    restored_dir = get_restored_dir().resolve()
    if not target:
        p = restored_dir
    else:
        p = Path(target).resolve()
        # Security: only allow opening inside restored_dir
        try:
            p.relative_to(restored_dir)
        except ValueError:
            if p != restored_dir:
                raise ValueError("仅允许打开 restored 目录内的已还原文件。")

    if not p.exists():
        raise ValueError(f"路径不存在: {p}")

    _open_path_foreground(p)
    return {"opened": str(p).replace("\\", "/")}


def _bring_hwnd_to_front(hwnd: int) -> None:
    """Windows: 解除前台锁并将目标窗口恢复并置顶到最前（不永久置顶）。"""
    if not hwnd or sys.platform != "win32":
        return
    try:
        import ctypes

        user32 = ctypes.windll.user32
        kernel32 = ctypes.windll.kernel32
        SW_RESTORE = 9
        HWND_TOPMOST = -1
        HWND_NOTOPMOST = -2
        SWP_NOMOVE = 0x0002
        SWP_NOSIZE = 0x0001
        SWP_SHOWWINDOW = 0x0040

        if user32.IsIconic(hwnd):
            user32.ShowWindow(hwnd, SW_RESTORE)

        fg_hwnd = user32.GetForegroundWindow()
        cur_tid = kernel32.GetCurrentThreadId()
        fg_tid = user32.GetWindowThreadProcessId(fg_hwnd, None) if fg_hwnd else 0

        attached = False
        if fg_tid and fg_tid != cur_tid:
            attached = bool(user32.AttachThreadInput(cur_tid, fg_tid, True))
        try:
            user32.AllowSetForegroundWindow(-1)
            user32.BringWindowToTop(hwnd)
            user32.SetForegroundWindow(hwnd)
            user32.SetWindowPos(
                hwnd, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW
            )
            user32.SetWindowPos(
                hwnd, HWND_NOTOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW
            )
        finally:
            if attached:
                user32.AttachThreadInput(cur_tid, fg_tid, False)
    except Exception:
        pass


def _find_explorer_hwnd(target_dir: Path) -> int:
    """Windows: 通过 Shell.Application 查找已打开指定目录的资源管理器窗口句柄。"""
    if sys.platform != "win32":
        return 0
    norm = str(target_dir.resolve()).rstrip("\\").lower()
    ps = (
        "$t = $env:PII_TARGET_DIR; "
        "$sh = New-Object -ComObject Shell.Application; "
        "foreach ($w in $sh.Windows()) { "
        "  try { "
        "    $p = $w.Document.Folder.Self.Path; "
        "    if ($p -and $p.TrimEnd('\\').ToLowerInvariant() -eq $t) { "
        "      Write-Output $w.HWND; break "
        "    } "
        "  } catch {} "
        "}"
    )
    try:
        env = os.environ.copy()
        env["PII_TARGET_DIR"] = norm
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        res = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps],
            capture_output=True,
            text=True,
            timeout=3,
            env=env,
            creationflags=creationflags,
        )
        out = (res.stdout or "").strip().splitlines()
        return int(out[0].strip()) if out and out[0].strip().isdigit() else 0
    except Exception:
        return 0


def _open_path_foreground(p: Path) -> None:
    """打开本地目录或文件，并在 Windows 下将窗口强制拉到最前。"""
    if sys.platform == "win32":
        try:
            import ctypes

            ctypes.windll.user32.AllowSetForegroundWindow(-1)
        except Exception:
            pass

        if p.is_dir():
            hwnd = _find_explorer_hwnd(p)
            if hwnd:
                _bring_hwnd_to_front(hwnd)
                return
            subprocess.Popen(["explorer.exe", str(p)])
            # 等待新资源管理器窗口创建完成并置顶
            for _ in range(10):
                time.sleep(0.15)
                hwnd = _find_explorer_hwnd(p)
                if hwnd:
                    _bring_hwnd_to_front(hwnd)
                    return
            return

        if hasattr(os, "startfile"):
            os.startfile(str(p))  # type: ignore[attr-defined]
        return

    if sys.platform == "darwin":
        subprocess.Popen(["open", str(p)])
    else:
        subprocess.Popen(["xdg-open", str(p)])


def _get_html_path() -> Path:
    env_path = os.environ.get("PII_MASKER_APP_HTML", "").strip()
    if env_path:
        p = Path(env_path)
        if p.is_file():
            return p
    return DEFAULT_HTML_PATH


def _list_resources() -> List[Dict[str, Any]]:
    resources: List[Dict[str, Any]] = [
        {
            "uri": APP_URI,
            "name": "pii-masker Side Pane",
            "description": "隐私保护右侧辅助面板 UI",
            "mimeType": APP_MIME,
            "_meta": {"ui": {"prefersBorder": False}},
        }
    ]
    masked_dir = get_masked_dir()
    for p in sorted(masked_dir.iterdir()):
        if p.is_file():
            resources.append(
                {
                    "uri": f"{MASKED_URI_PREFIX}{p.name}",
                    "name": p.name,
                    "description": "隐私保护脱敏安全副本",
                    "mimeType": "text/plain",
                }
            )
    return resources


def _read_masked_resource(name: str) -> str:
    safe_name = _safe_basename(unquote(name))
    masked_dir = get_masked_dir().resolve()
    target = (masked_dir / safe_name).resolve()
    try:
        target.relative_to(masked_dir)
    except ValueError as exc:
        raise ValueError("非法资源路径") from exc
    if not target.is_file():
        raise FileNotFoundError(f"脱敏副本不存在: {safe_name}")

    ext = target.suffix.lower()
    if ext in DOCX_EXTS or ext in XLSX_EXTS or ext in PPTX_EXTS or ext in PDF_EXTS:
        header = (
            f"# 脱敏安全副本: {safe_name}\n"
            f"# 本地脱敏路径: {str(target).replace(chr(92), '/')}\n"
            f"# 以下为自动抽取的脱敏文本内容（已屏蔽敏感信息）：\n\n"
        )
        return header + extract_all_text(str(target))
    return target.read_text(encoding="utf-8", errors="replace")


def _make_response(req_id: Any, result: Any) -> Dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _make_error(req_id: Any, code: int, message: str) -> Dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def _tool_ok(text: str, structured: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "content": [{"type": "text", "text": text}],
        "structuredContent": structured,
        "isError": False,
    }


def _tool_err(message: str) -> Dict[str, Any]:
    return {
        "content": [{"type": "text", "text": message}],
        "structuredContent": {"error": message},
        "isError": True,
    }


def _handle_tool_call(name: str, args: Dict[str, Any]) -> Dict[str, Any]:
    try:
        if name == "open_pii_masker":
            return _tool_ok(
                "已打开隐私保护侧边面板。",
                {"ready": True, "version": SERVER_INFO["version"]},
            )
        if name == "app_get_state":
            return _tool_ok("ok", _state_payload())
        if name == "app_mask_upload":
            data = _handle_mask_upload(args)
            f = data["file"]
            return _tool_ok(f"masked:{f['maskedName']}", data)
        if name == "app_remove_attached":
            return _tool_ok("ok", _handle_remove_attached(args))
        if name == "app_restore_upload":
            data = _handle_restore_upload(args)
            if data.get("skipped"):
                return _tool_ok("skipped:no_tokens", data)
            return _tool_ok(f"restored:{data['restoredName']}", data)
        if name == "app_open_local_path":
            return _tool_ok("ok", _handle_open_local_path(args))
        if name == "app_whitelist_add":
            word = str(args.get("word", "")).strip()
            wl_path = _get_whitelist_path()
            added = add_word(word, wl_path)
            return _tool_ok("ok", {"added": added, "whitelist": sorted(load_whitelist(wl_path))})
        if name == "app_whitelist_remove":
            word = str(args.get("word", "")).strip()
            wl_path = _get_whitelist_path()
            removed = remove_word(word, wl_path)
            return _tool_ok("ok", {"removed": removed, "whitelist": sorted(load_whitelist(wl_path))})
        if name == "app_blacklist_add":
            word = str(args.get("word", "")).strip()
            bl_path = _get_blacklist_path()
            added = add_blacklist_word(word, bl_path)
            return _tool_ok("ok", {"added": added, "blacklist": sorted(load_blacklist(bl_path))})
        if name == "app_blacklist_remove":
            word = str(args.get("word", "")).strip()
            bl_path = _get_blacklist_path()
            removed = remove_blacklist_word(word, bl_path)
            return _tool_ok("ok", {"removed": removed, "blacklist": sorted(load_blacklist(bl_path))})
        if name == "app_resolve_ner_alerts":
            return _tool_ok("ok", _handle_resolve_ner_alerts(args))
        if name == "app_clear_recent_restored":
            clear_recent_restored()
            return _tool_ok("ok", _state_payload())
        return _tool_err(f"Unknown tool: {name}")
    except Exception as exc:
        return _tool_err(str(exc))


def _handle_request(msg: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    method = msg.get("method")
    req_id = msg.get("id")
    params = msg.get("params") or {}

    if req_id is None:
        return None

    if method == "initialize":
        client_ver = params.get("protocolVersion") or "2025-03-26"
        return _make_response(
            req_id,
            {
                "protocolVersion": client_ver,
                "capabilities": {
                    "tools": {"listChanged": False},
                    "resources": {"subscribe": False, "listChanged": False},
                },
                "serverInfo": SERVER_INFO,
            },
        )

    if method == "ping":
        return _make_response(req_id, {})

    if method == "tools/list":
        return _make_response(req_id, {"tools": TOOLS})

    if method == "tools/call":
        name = str(params.get("name", ""))
        args = params.get("arguments") or {}
        if not isinstance(args, dict):
            args = {}
        return _make_response(req_id, _handle_tool_call(name, args))

    if method == "resources/list":
        return _make_response(req_id, {"resources": _list_resources()})

    if method == "resources/templates/list":
        return _make_response(
            req_id,
            {
                "resourceTemplates": [
                    {
                        "uriTemplate": "pii://masked/{name}",
                        "name": "Masked Document",
                        "description": "按脱敏混淆文件名读取安全副本内容",
                        "mimeType": "text/plain",
                    }
                ]
            },
        )

    if method == "resources/read":
        uri = str(params.get("uri", ""))
        if uri == APP_URI:
            try:
                html_text = _get_html_path().read_text(encoding="utf-8")
            except Exception as exc:
                return _make_error(req_id, -32603, f"Failed to read UI HTML: {exc}")
            return _make_response(
                req_id,
                {
                    "contents": [
                        {
                            "uri": APP_URI,
                            "mimeType": APP_MIME,
                            "text": html_text,
                            "_meta": {"ui": {"prefersBorder": False}},
                        }
                    ]
                },
            )
        if uri.startswith(MASKED_URI_PREFIX):
            mname = uri[len(MASKED_URI_PREFIX):]
            try:
                text = _read_masked_resource(mname)
            except Exception as exc:
                return _make_error(req_id, -32002, str(exc))
            return _make_response(
                req_id,
                {
                    "contents": [
                        {
                            "uri": uri,
                            "mimeType": "text/plain",
                            "text": text,
                        }
                    ]
                },
            )
        return _make_error(req_id, -32002, f"Resource not found: {uri}")

    return _make_error(req_id, -32601, f"Method not found: {method}")


def _write_message(obj: Dict[str, Any]) -> None:
    line = json.dumps(obj, ensure_ascii=False, separators=(",", ":")) + "\n"
    sys.stdout.buffer.write(line.encode("utf-8"))
    sys.stdout.buffer.flush()


def main() -> None:
    try:
        cleanup_stale_data()
    except Exception:
        pass
    stdin = sys.stdin.buffer
    while True:
        raw = stdin.readline()
        if not raw:
            break
        line = raw.decode("utf-8", errors="replace").strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(msg, dict):
            continue
        resp = _handle_request(msg)
        if resp is not None:
            _write_message(resp)


if __name__ == "__main__":
    main()
