"""Antigravity PostInvocation 自动还原钩子。

职责：
1. 需求 1（对话还原保留掩码对照）：
   - 对模型本轮最终回复执行链接安全还原，正文输出 `明文([[TYPE_N]])` 与 `原文件名(masked_file_1.docx)`；
   - 保护 Markdown 链接与裸 `file:///` URL 不被 `annotate=True` 污染，指向已旁路还原文件的链接自动重定向至 `restored/`。
2. 需求 2（文件“打开即还原”旁路方案）：
   - 收集本轮 `write_file`/`edit_file` 写出路径及回复中的 `file:///` 路径；
   - 过滤掉 `masked/`、`restored/` 目录内文件及不含占位符/混淆名的无关文件；
   - 旁路还原**纯干净明文**（`annotate=False`）至 `restored/` 目录，工作区原文件只读不改以便多轮续改。
3. 零明文回流云端：
   - 仅注入 `systemMessage: ""` + `metadata.user_markdown`，模型不可见任何明文；
   - 通过 `state.json["restored_steps"][conversationId]` 保证严格幂等。
"""

from __future__ import annotations

import json
import os
import re
import sys
import urllib.parse
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

PLUGIN_ROOT = Path(__file__).resolve().parent.parent
if str(PLUGIN_ROOT) not in sys.path:
    sys.path.insert(0, str(PLUGIN_ROOT))

from piimask.engine import Masker
from piimask.handlers import ALL_EXTS, PDF_EXTS, looks_binary
from piimask.restore_service import file_needs_restore, restore_file_to_dir
from piimask.session import (
    get_masked_dir,
    get_restored_dir,
    get_shared_vault_path,
    load_shared_state,
    record_recent_restored,
    update_shared_state,
)
from piimask.vault import Vault

# 收集本轮写/改文件工具名（小写）
_WRITE_TOOL_NAMES = {
    "write_file",
    "edit_file",
    "write_to_file",
    "replace_file_content",
    "multi_replace_file_content",
}

# 裸 file:// URL 匹配（排除空白、引号、尖括号、常见中文标点）
_BARE_FILE_URL_RE = re.compile(
    r"file://[^\s<>\"'`\)\]\u3002\uff0c\uff1b\u3001\uff01\uff1f\uff09\u3011]+",
    re.IGNORECASE,
)
# 裸 http(s):// URL 匹配（允许路径中含 [[TYPE_N]]，防止被注入中文对照破坏链接）
_BARE_WEB_URL_RE = re.compile(
    r"https?://(?:\[\[[A-Z]+_\d+\]\]|[^\s<>\"'`\)\]\u3002\uff0c\uff1b\u3001\uff01\uff1f\uff09\u3011])+",
    re.IGNORECASE,
)

# 链接保护哨兵前缀（避免与 [[TYPE_N]] 或 doc_N 冲突）
_SENTINEL_PREFIX = "\x00PIIHOOKLINK"
_SENTINEL_SUFFIX = "\x00"


# ---------------------------------------------------------------------------
# 路径与 URL 解析工具
# ---------------------------------------------------------------------------


def _unwrap_json_str(val: Any) -> str:
    """解包可能被二次 JSON 编码的字符串值（如 '"c:\\\\foo\\\\bar.md"'）。"""
    if not isinstance(val, str):
        return ""
    s = val.strip()
    for _ in range(2):
        if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
            try:
                decoded = json.loads(s)
                if isinstance(decoded, str):
                    s = decoded.strip()
                    continue
            except Exception:
                pass
        break
    return s


def _norm_path_key(path: str | Path) -> str:
    """规范化本地路径为可跨格式比较的唯一键（Windows 忽略大小写与斜杠差异）。"""
    try:
        abs_p = os.path.abspath(os.path.normpath(str(path)))
    except Exception:
        abs_p = os.path.normpath(str(path))
    return os.path.normcase(abs_p)


def _is_under_dir(path: str | Path, parent_dir: str | Path) -> bool:
    """判断 path 是否位于 parent_dir 内部（兼容 Windows 跨盘符）。"""
    try:
        p = _norm_path_key(path)
        d = _norm_path_key(parent_dir)
        return os.path.commonpath([p, d]) == d
    except ValueError:
        return False


def _file_url_to_local_path(url: str) -> Tuple[Optional[str], str]:
    """将 file:/// URL 解码为本地路径，返回 (local_path, fragment_with_hash)。"""
    raw = url.strip()
    if raw.startswith("<") and raw.endswith(">"):
        raw = raw[1:-1].strip()
    if not raw.lower().startswith("file://"):
        return None, ""

    parsed = urllib.parse.urlsplit(raw)
    fragment = f"#{parsed.fragment}" if parsed.fragment else ""
    netloc = parsed.netloc or ""
    path_part = parsed.path or ""

    if netloc and netloc.lower() != "localhost":
        if re.fullmatch(r"[A-Za-z]:", netloc):
            # 容错 file://c:/path/to/file
            combined = f"/{netloc}{path_part}"
        else:
            # UNC 路径 file://server/share/file
            decoded_unc = urllib.parse.unquote(path_part).replace("/", "\\")
            return os.path.normpath(f"\\\\{netloc}{decoded_unc}"), fragment
    else:
        combined = path_part

    decoded = urllib.parse.unquote(combined)
    # Windows 盘符归一化：/c:/foo/bar 或 /C:\foo\bar -> c:\foo\bar
    if re.match(r"^/[A-Za-z]:(?:[\\/]|$)", decoded):
        decoded = decoded[1:]

    if not decoded:
        return None, fragment

    if re.match(r"^[A-Za-z]:", decoded):
        decoded = decoded.replace("/", "\\")
    elif decoded.startswith("//"):
        decoded = "/" + decoded.lstrip("/")
    return os.path.normpath(decoded), fragment


def _local_path_to_file_url(path: str | Path, fragment: str = "") -> str:
    """将本地绝对路径转为安全的 file:/// URL（对空格、括号、中文等做 percent-encode）。"""
    abs_posix = os.path.abspath(str(path)).replace("\\", "/")
    encoded = urllib.parse.quote(abs_posix, safe="/:")
    if abs_posix.startswith("/"):
        base = f"file://{encoded}"
    else:
        base = f"file:///{encoded}"
    return f"{base}{fragment}" if fragment else base


def _resolve_candidate_path(
    raw_path: str,
    cwd: str,
    workspace_paths: List[str],
) -> Optional[str]:
    """将工具参数或链接中的原始路径规范化为本地绝对路径。"""
    p = raw_path.strip()
    if not p:
        return None
    if p.lower().startswith("file://"):
        local_p, _ = _file_url_to_local_path(p)
        return local_p

    if os.path.isabs(p):
        return os.path.normpath(p)

    bases: List[str] = []
    if cwd:
        bases.append(cwd)
    for ws in workspace_paths:
        if ws and ws not in bases:
            bases.append(ws)

    for base in bases:
        cand = os.path.normpath(os.path.join(base, p))
        if os.path.isfile(cand):
            return cand

    if bases:
        return os.path.normpath(os.path.join(bases[0], p))
    return os.path.normpath(p)


# ---------------------------------------------------------------------------
# Markdown 链接扫描（支持 label 内嵌 [[TYPE_N]] 方括号与 URL 内嵌圆括号）
# ---------------------------------------------------------------------------


def _split_md_dest(raw_dest: str) -> Tuple[str, str]:
    """拆分 Markdown 链接括号内的 url 与可选 title 部分。"""
    s = raw_dest.strip()
    if not s:
        return "", ""
    if s.startswith("<"):
        end_angle = s.find(">")
        if end_angle != -1:
            return s[1:end_angle], s[end_angle + 1:]
    # 检测尾部带引号的可选 title：url "title" 或 url 'title'
    m = re.search(r"""(\s+(?:"[^"]*"|'[^']*'))\s*$""", s)
    if m:
        url_part = s[: m.start(1)].rstrip()
        title_part = m.group(1)
        if url_part:
            return url_part, title_part
    return s, ""


def _iter_markdown_links(text: str) -> List[Tuple[int, int, str, str, str]]:
    """扫描所有 Markdown 链接 `[label](url)`，返回 (start, end, label, url, title_suffix)。"""
    results: List[Tuple[int, int, str, str, str]] = []
    n = len(text)
    i = 0
    while i < n:
        if text[i] != "[":
            i += 1
            continue
        # 跳过被反斜杠转义的 \[
        if i > 0 and text[i - 1] == "\\":
            i += 1
            continue

        # 平衡扫描 [label]
        depth = 0
        j = i
        close_bracket = -1
        while j < n:
            ch = text[j]
            if ch == "\\" and j + 1 < n:
                j += 2
                continue
            if ch == "\n" and j + 1 < n and text[j + 1] == "\n":
                break
            if ch == "[":
                depth += 1
            elif ch == "]":
                depth -= 1
                if depth == 0:
                    close_bracket = j
                    break
            j += 1

        if close_bracket == -1 or close_bracket + 1 >= n or text[close_bracket + 1] != "(":
            i += 1
            continue

        # 平衡扫描 (url)
        p_start = close_bracket + 2
        k = p_start
        close_paren = -1
        if k < n and text[k] == "<":
            end_angle = text.find(">", k + 1)
            if end_angle != -1:
                k = end_angle + 1
                while k < n and text[k] != ")" and text[k] != "\n":
                    k += 1
                if k < n and text[k] == ")":
                    close_paren = k
        else:
            p_depth = 0
            while k < n:
                ch = text[k]
                if ch == "\\" and k + 1 < n:
                    k += 2
                    continue
                if ch == "\n":
                    break
                if ch == "(":
                    p_depth += 1
                elif ch == ")":
                    if p_depth == 0:
                        close_paren = k
                        break
                    p_depth -= 1
                k += 1

        if close_paren == -1:
            i += 1
            continue

        label = text[i + 1 : close_bracket]
        raw_dest = text[p_start:close_paren]
        url_part, title_part = _split_md_dest(raw_dest)
        if url_part:
            results.append((i, close_paren + 1, label, url_part, title_part))
            i = close_paren + 1
        else:
            i += 1

    return results


# ---------------------------------------------------------------------------
# Transcript 读取与本轮候选路径收集
# ---------------------------------------------------------------------------


def _parse_jsonl_lines(raw_lines: List[bytes]) -> List[Dict[str, Any]]:
    steps: List[Dict[str, Any]] = []
    for raw_line in raw_lines:
        line = raw_line.decode("utf-8", errors="replace").strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
            if isinstance(obj, dict):
                steps.append(obj)
        except Exception:
            continue
    return steps


def _load_last_turn_steps(transcript_path_raw: str, chunk_size: int = 65536) -> List[Dict[str, Any]]:
    """从 transcript_full.jsonl 末尾逆向分块读取，仅解析最后一个 USER_INPUT 之后的本轮步骤。"""
    if not transcript_path_raw:
        return []
    t_path = Path(transcript_path_raw)
    full_path = t_path.with_name("transcript_full.jsonl")
    chosen = full_path if full_path.is_file() else t_path
    if not chosen.is_file():
        return []

    step_sz = max(1024, int(chunk_size))
    tail_steps: List[Dict[str, Any]] = []
    pending = b""

    try:
        with open(chosen, "rb") as fh:
            pos = fh.seek(0, os.SEEK_END)
            while pos > 0:
                read_len = min(step_sz, pos)
                pos -= read_len
                fh.seek(pos, os.SEEK_SET)
                data = fh.read(read_len) + pending

                if pos > 0:
                    first_nl = data.find(b"\n")
                    if first_nl == -1:
                        pending = data
                        continue
                    pending = data[:first_nl]
                    block = data[first_nl + 1 :]
                else:
                    pending = b""
                    block = data

                block_steps = _parse_jsonl_lines(block.splitlines())
                for idx in range(len(block_steps) - 1, -1, -1):
                    if block_steps[idx].get("type") == "USER_INPUT":
                        return block_steps[idx + 1 :] + tail_steps
                tail_steps = block_steps + tail_steps
    except Exception:
        return _slice_current_turn(_load_transcript_steps(transcript_path_raw))

    if pending:
        head_steps = _parse_jsonl_lines([pending])
        for idx in range(len(head_steps) - 1, -1, -1):
            if head_steps[idx].get("type") == "USER_INPUT":
                return head_steps[idx + 1 :] + tail_steps
        tail_steps = head_steps + tail_steps

    return tail_steps


def _load_transcript_steps(transcript_path_raw: str) -> List[Dict[str, Any]]:
    """优先读取同目录 transcript_full.jsonl，不存在时回退 transcriptPath。"""
    if not transcript_path_raw:
        return []
    t_path = Path(transcript_path_raw)
    full_path = t_path.with_name("transcript_full.jsonl")
    chosen = full_path if full_path.is_file() else t_path
    if not chosen.is_file():
        return []

    steps: List[Dict[str, Any]] = []
    try:
        with open(chosen, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                    if isinstance(obj, dict):
                        steps.append(obj)
                except Exception:
                    continue
    except Exception:
        return []
    return steps


def _slice_current_turn(steps: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """截取最后一个 USER_INPUT 之后的本轮步骤。"""
    last_user_idx = -1
    for idx, step in enumerate(steps):
        if step.get("type") == "USER_INPUT":
            last_user_idx = idx
    if last_user_idx >= 0:
        return steps[last_user_idx + 1 :]
    return steps


def _extract_tool_args(tc: Dict[str, Any]) -> Dict[str, Any]:
    raw_args = tc.get("args")
    if isinstance(raw_args, dict):
        return raw_args
    if isinstance(raw_args, str):
        try:
            parsed = json.loads(raw_args)
            if isinstance(parsed, dict):
                return parsed
        except Exception:
            pass
    alt = tc.get("arguments")
    if isinstance(alt, dict):
        return alt
    if isinstance(alt, str):
        try:
            parsed = json.loads(alt)
            if isinstance(parsed, dict):
                return parsed
        except Exception:
            pass
    return {}


def _trim_bare_url_trailing_punct(url: str) -> str:
    """剔除裸 file:// URL 末尾误粘连的英文句读符号（仅当去除后更合理时）。"""
    trimmed = url
    while trimmed and trimmed[-1] in ".,;:":
        cand = trimmed[:-1]
        local_full, _ = _file_url_to_local_path(trimmed)
        if local_full and os.path.isfile(local_full):
            break
        trimmed = cand
    return trimmed


def _collect_candidate_files(
    turn_steps: List[Dict[str, Any]],
    reply_content: str,
    cwd: str,
    workspace_paths: List[str],
) -> List[str]:
    """保序去重收集本轮写/改文件及回复中链接到的本地文件路径。"""
    candidates: List[str] = []
    seen_keys: set[str] = set()

    def _add(path: Optional[str]) -> None:
        if not path:
            return
        key = _norm_path_key(path)
        if key not in seen_keys:
            seen_keys.add(key)
            candidates.append(path)

    # 1. 从本轮所有 PLANNER_RESPONSE 的 write_file / edit_file 工具调用收集
    for step in turn_steps:
        if step.get("type") != "PLANNER_RESPONSE":
            continue
        for tc in step.get("tool_calls") or []:
            if not isinstance(tc, dict):
                continue
            tc_name = str(tc.get("name") or "").strip().lower()
            if tc_name not in _WRITE_TOOL_NAMES:
                continue
            args = _extract_tool_args(tc)
            raw_val = (
                args.get("Path")
                or args.get("path")
                or args.get("TargetFile")
                or args.get("target_file")
            )
            unwrapped = _unwrap_json_str(raw_val)
            resolved = _resolve_candidate_path(unwrapped, cwd, workspace_paths)
            _add(resolved)

    # 2. 从最终回复中的 Markdown 链接与裸 file:/// 链接收集
    if reply_content:
        md_links = _iter_markdown_links(reply_content)
        # 先屏蔽 Markdown 链接区间，避免重复扫描其中的 URL
        masked_chars = list(reply_content)
        for s, e, _label, url, _title in md_links:
            if url.lower().startswith("file://"):
                local_p, _ = _file_url_to_local_path(url)
                _add(local_p)
            for idx in range(s, e):
                masked_chars[idx] = " "
        remainder = "".join(masked_chars)
        for m in _BARE_FILE_URL_RE.finditer(remainder):
            bare_url = _trim_bare_url_trailing_punct(m.group(0))
            local_p, _ = _file_url_to_local_path(bare_url)
            _add(local_p)

    return candidates


def _is_supported_file(path: str) -> bool:
    """校验文件存在、非 PDF 且为支持的文本/Office 格式（排除二进制）。"""
    if not os.path.isfile(path):
        return False
    ext = os.path.splitext(path)[1].lower()
    if ext in PDF_EXTS:
        return False
    if ext in ALL_EXTS:
        return True
    try:
        with open(path, "rb") as fh:
            head = fh.read(8192)
        return not looks_binary(head)
    except Exception:
        return False


def _bypass_restore_files(
    candidates: List[str],
    vault: Vault,
) -> Tuple[Dict[str, Dict[str, Any]], List[Dict[str, Any]]]:
    """对符合条件的候选文件执行旁路还原（纯明文落盘至 restored/，工作区原文件只读不改）。"""
    masked_dir = get_masked_dir()
    restored_dir = get_restored_dir()

    restored_map: Dict[str, Dict[str, Any]] = {}
    restored_list: List[Dict[str, Any]] = []

    for cand in candidates:
        if _is_under_dir(cand, masked_dir) or _is_under_dir(cand, restored_dir):
            continue
        if not _is_supported_file(cand):
            continue

        pre_existing = (
            {p.name.lower() for p in restored_dir.iterdir() if p.is_file()}
            if restored_dir.is_dir()
            else set()
        )
        try:
            if not file_needs_restore(cand, vault, require_masked_filename=True):
                continue
            info = restore_file_to_dir(
                cand, vault, restored_dir, overwrite=True, vault_path=get_shared_vault_path()
            )
        except Exception:
            continue

        # 双重防线：0 处还原且文件名未发生实质还原时，清理新建无意义产物并跳过记录/重定向
        if int(info.get("restoredCount", 0)) == 0 and not bool(info.get("filenameRestored", False)):
            out_path = Path(str(info.get("restoredPath") or ""))
            if out_path.name and out_path.name.lower() not in pre_existing and out_path.is_file():
                try:
                    out_path.unlink()
                except Exception:
                    pass
            continue

        try:
            record_recent_restored(info, source="auto")
        except Exception:
            pass

        key = _norm_path_key(cand)
        restored_map[key] = info
        restored_list.append(info)

    return restored_map, restored_list


# ---------------------------------------------------------------------------
# 链接安全对照还原与用户视图拼装
# ---------------------------------------------------------------------------


def _restore_markdown_content(
    content: str,
    masker: Masker,
    restored_map: Dict[str, Dict[str, Any]],
) -> Tuple[str, bool]:
    """对回复正文执行链接安全的对照还原（annotate=True），并重定向已还原文件链接。"""
    if not content:
        return "", False

    sentinels: List[Tuple[str, str, str, str, str]] = []
    # (sentinel, kind, label, url, title_suffix)

    # 第一遍：用哨兵保护 Markdown 链接 [label](url)
    md_links = _iter_markdown_links(content)
    parts: List[str] = []
    pos = 0
    for s, e, label, url, title_suffix in md_links:
        parts.append(content[pos:s])
        token = f"{_SENTINEL_PREFIX}{len(sentinels)}{_SENTINEL_SUFFIX}"
        sentinels.append((token, "md", label, url, title_suffix))
        parts.append(token)
        pos = e
    parts.append(content[pos:])
    stage1 = "".join(parts)

    # 第二遍：用哨兵保护裸 file:// URL
    def _protect_bare(m: re.Match) -> str:
        raw_url = m.group(0)
        bare_url = _trim_bare_url_trailing_punct(raw_url)
        tail = raw_url[len(bare_url):]
        token = f"{_SENTINEL_PREFIX}{len(sentinels)}{_SENTINEL_SUFFIX}"
        sentinels.append((token, "bare", "", bare_url, ""))
        return token + tail

    def _protect_web(m: re.Match) -> str:
        raw_url = m.group(0)
        bare_url = _trim_bare_url_trailing_punct(raw_url)
        tail = raw_url[len(bare_url):]
        token = f"{_SENTINEL_PREFIX}{len(sentinels)}{_SENTINEL_SUFFIX}"
        sentinels.append((token, "web", "", bare_url, ""))
        return token + tail

    stage2 = _BARE_FILE_URL_RE.sub(_protect_bare, stage1)
    stage2 = _BARE_WEB_URL_RE.sub(_protect_web, stage2)

    # 第三遍：对非链接正文做对照还原（明文([[TYPE_N]]) + 原文件名(doc_1.docx)）
    masker.reset_restore_stats()
    restored_body = masker.restore_text(stage2, annotate=True)

    # 第四遍：回填受保护链接（命中已还原文件则重定向 URL，label 做对照还原）
    for sentinel, kind, label, url, title_suffix in sentinels:
        if kind == "md":
            new_url = url
            if url.lower().startswith("file://"):
                local_p, fragment = _file_url_to_local_path(url)
                if local_p:
                    info = restored_map.get(_norm_path_key(local_p))
                    if info:
                        new_url = _local_path_to_file_url(info["restoredPath"], fragment)
            new_label = masker.restore_text(label, annotate=True)
            replacement = f"[{new_label}]({new_url}{title_suffix})"
        elif kind == "web":
            replacement = url
        else:
            new_url = url
            local_p, fragment = _file_url_to_local_path(url)
            if local_p:
                info = restored_map.get(_norm_path_key(local_p))
                if info:
                    new_url = _local_path_to_file_url(info["restoredPath"], fragment)
            replacement = new_url

        restored_body = restored_body.replace(sentinel, replacement, 1)

    changed = (restored_body != content) or (masker.restore_stats["restored"] > 0)
    return restored_body, changed


def _build_user_markdown(
    restored_content: str,
    restored_list: List[Dict[str, Any]],
) -> str:
    """组装仅用户可见的还原对照视图 Markdown。"""
    lines: List[str] = [
        "> 🛡️ **隐私保护 · 还原对照视图**（仅你可见，明文不回流云端）",
        "",
    ]
    if restored_content:
        lines.append(restored_content)

    if restored_list:
        lines.extend([
            "",
            "---",
            "📁 **已自动还原文件**（点击即看纯明文，工作区脱敏版保留以便继续修改）：",
            "",
        ])
        for info in restored_list:
            r_name = str(info.get("restoredName") or "")
            r_path = str(info.get("restoredPath") or "")
            r_url = _local_path_to_file_url(r_path)
            r_cnt = int(info.get("restoredCount", 0))
            m_cnt = int(info.get("missingCount", 0))
            detail = f"已还原 {r_cnt} 处"
            if m_cnt > 0:
                missing_toks = info.get("missingTokens") or []
                suffix = f"：{', '.join(str(t) for t in missing_toks[:5])}" if missing_toks else ""
                detail += f"，⚠️ {m_cnt} 处占位符缺失{suffix}"
            lines.append(f"- [{r_name}]({r_url})（{detail}）")

    return "\n".join(lines)


# ---------------------------------------------------------------------------
# 主入口
# ---------------------------------------------------------------------------


def process_hook_payload(payload: Dict[str, Any]) -> Dict[str, Any]:
    """核心处理入口（便于单元测试直接调用与 stdin CLI 复用）。"""
    conversation_id = str(payload.get("conversationId") or "default")
    transcript_path_raw = str(payload.get("transcriptPath") or "")
    raw_ws = payload.get("workspacePaths")
    workspace_paths = [str(w) for w in raw_ws if w] if isinstance(raw_ws, list) else []
    cwd = str(payload.get("cwd") or "")

    # 1. 加载共享映射库；为空则直接跳过
    vault_file = get_shared_vault_path()
    if not vault_file.is_file():
        return {}
    try:
        vault = Vault.load_locked(str(vault_file))
    except Exception:
        return {}
    if not vault.entries and not vault.files:
        return {}

    # 2. 从末尾逆向读取 transcript，仅解析当前 turn（最后一个 USER_INPUT 之后）
    turn_steps = _load_last_turn_steps(transcript_path_raw)
    if not turn_steps:
        return {}

    last_planner: Optional[Dict[str, Any]] = None
    for step in reversed(turn_steps):
        if step.get("type") == "PLANNER_RESPONSE":
            last_planner = step
            break
    if last_planner is None:
        return {}

    # 中间工具调用阶段（尚未给出最终回复）不触发还原
    if last_planner.get("tool_calls"):
        return {}

    step_index = last_planner.get("step_index")
    state = load_shared_state()
    restored_steps = state.get("restored_steps")
    if not isinstance(restored_steps, dict):
        restored_steps = {}
        state["restored_steps"] = restored_steps

    # 严格幂等：同一会话同一 step_index 仅还原一次
    if step_index is not None and restored_steps.get(conversation_id) == step_index:
        return {}

    reply_content = str(last_planner.get("content") or "")

    # 3. 需求 2：收集候选产物文件并执行旁路还原（纯明文写入 restored/，原文件不动）
    candidates = _collect_candidate_files(turn_steps, reply_content, cwd, workspace_paths)
    restored_map, restored_list = _bypass_restore_files(candidates, vault)

    # 4. 需求 1：对话正文对照还原（annotate=True + 链接防破坏重定向）
    masker = Masker(vault, use_ner=False, audit_ner=False)
    restored_content, text_changed = _restore_markdown_content(
        reply_content, masker, restored_map
    )

    if getattr(vault, "_touched", False) and hasattr(vault, "flush_last_used"):
        try:
            vault.flush_last_used(vault_file)
        except Exception:
            pass

    if not text_changed and not restored_list:
        return {}

    user_markdown = _build_user_markdown(restored_content, restored_list)

    # 5. 记录已还原 step_index（跨进程事务锁更新，避免覆盖 record_recent_restored 写入）
    if step_index is not None:
        def _record_step(latest_state: Dict[str, Any]) -> None:
            latest_steps = latest_state.get("restored_steps")
            if not isinstance(latest_steps, dict):
                latest_steps = {}
                latest_state["restored_steps"] = latest_steps
            latest_steps[conversation_id] = step_index

        update_shared_state(_record_step)

    return {
        "injectSteps": [
            {
                "systemMessage": {
                    "systemMessage": "",
                    "metadata": {
                        "user_markdown": user_markdown,
                    },
                }
            }
        ]
    }


def main() -> None:
    try:
        raw = sys.stdin.read()
        if not raw.strip():
            sys.stdout.write("{}\n")
            return
        payload = json.loads(raw)
        if not isinstance(payload, dict):
            sys.stdout.write("{}\n")
            return
        resp = process_hook_payload(payload)
    except Exception:
        resp = {}
    sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")


if __name__ == "__main__":
    main()