"""Antigravity pii-masker 插件白名单部署与同步内核（纯 Python 3.9+ 标准库）。

统一供以下入口复用：
- scripts/sync_plugin.ps1
- scripts/install.ps1
- install.sh
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

IGNORE_DIR_NAMES = frozenset({"__pycache__", ".pytest_cache"})
IGNORE_FILE_SUFFIXES = (".pyc", ".pyo")

DEPRECATED_FILES: tuple[str, ...] = (
    "piimask/mcp_server.py",
    "piimask/handlers.py",
    "piimask/rules.py",
    "piimask/whitelist.py",
    "piimask/blacklist.py",
    "pre_invoc.cmd",
    "mcp_server.cmd",
    "post_invoc.cmd",
    "hooks/pre_invoc.py",
    "hooks/pre_invoc.cmd",
    "hooks/post_invoc.cmd",
    "hook_debug.log",
    "start_desktop.bat",
    "start_desktop.sh",
    "requirements-desktop.txt",
    "pii-mask.cmd",
    "install.bat",
    "install.sh",
    "desktop_state.json",
    "REFACTOR_PLAN.md",
)

DEPRECATED_DIRS: tuple[str, ...] = (
    "hooks",
    "ui",
    "desktop",
    "docs",
    "scripts",
    "samples",
    "tests",
)

PLUGIN_RUNTIME_FILES: tuple[str, ...] = (
    "__init__.py",
    "mcp_server.py",
    "post_invoc.py",
)

WINDOWS_CMD_FILES: tuple[str, ...] = (
    "mcp_server.cmd",
    "post_invoc.cmd",
)


def default_target_dir() -> Path:
    return Path.home() / ".gemini" / "config" / "plugins" / "pii-masker"


def default_data_dir() -> Path:
    return Path.home() / ".gemini" / "antigravity" / "plugin_data" / "pii-masker"


def _resolve_platform(platform: str) -> str:
    norm = (platform or "auto").strip().lower()
    if norm == "auto":
        return "windows" if os.name == "nt" else "posix"
    if norm in ("windows", "posix"):
        return norm
    raise ValueError(f"不支持的部署平台: {platform}")


def _should_skip_file(name: str) -> bool:
    return name.endswith(IGNORE_FILE_SUFFIXES)


def _copy_file(src: Path, dst: Path, *, dry_run: bool, copied: List[str]) -> None:
    if not dry_run:
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(str(src), str(dst))
    copied.append(dst.as_posix())


def _copy_tree(src_dir: Path, dst_dir: Path, *, dry_run: bool, copied: List[str]) -> None:
    if not src_dir.is_dir():
        return
    for root, dirs, files in os.walk(src_dir):
        dirs[:] = sorted(d for d in dirs if d not in IGNORE_DIR_NAMES)
        rel = Path(root).relative_to(src_dir)
        out_dir = dst_dir if rel == Path(".") else dst_dir / rel
        for fn in sorted(files):
            if _should_skip_file(fn):
                continue
            _copy_file(Path(root) / fn, out_dir / fn, dry_run=dry_run, copied=copied)


def _write_utf8(dst: Path, content: str, *, dry_run: bool, copied: List[str]) -> None:
    if not dry_run:
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_text(content, encoding="utf-8", newline="\n")
    copied.append(dst.as_posix())


def _remove_file_if_exists(path: Path, *, dry_run: bool, removed: List[str]) -> None:
    if path.is_file() or path.is_symlink():
        if not dry_run:
            path.unlink()
        removed.append(path.as_posix())


def _remove_dir_if_exists(path: Path, *, dry_run: bool, removed: List[str]) -> None:
    if path.is_dir():
        if not dry_run:
            shutil.rmtree(str(path), ignore_errors=False)
        removed.append(path.as_posix())


def deploy_plugin(
    source_dir: str | Path,
    target_dir: str | Path,
    *,
    data_dir: Optional[str | Path] = None,
    platform: str = "auto",
    dry_run: bool = False,
) -> Dict[str, Any]:
    """按白名单将插件运行时产物组装部署到目标插件目录。"""
    src = Path(source_dir).resolve()
    dst = Path(target_dir).resolve()
    plat = _resolve_platform(platform)
    resolved_data = Path(data_dir).resolve() if data_dir else default_data_dir().resolve()

    plugin_src = src / "agy_plugin"
    manifest_src = plugin_src / "plugin.json"
    if not manifest_src.is_file():
        raise FileNotFoundError(f"源目录无效，未找到 agy_plugin/plugin.json: {src}")

    copied: List[str] = []
    preserved: List[str] = []
    removed: List[str] = []

    if not dry_run:
        dst.mkdir(parents=True, exist_ok=True)

    # 1. Antigravity 插件根目录必需文件（plugin.json 与 rules/AGENTS.md）
    _copy_file(manifest_src, dst / "plugin.json", dry_run=dry_run, copied=copied)
    _copy_tree(plugin_src / "rules", dst / "rules", dry_run=dry_run, copied=copied)

    # 2. agy_plugin/ 运行时包（与源码仓同级深度，保证 Path(__file__).resolve().parent.parent == target）
    agy_dst = dst / "agy_plugin"
    for fn in PLUGIN_RUNTIME_FILES:
        file_src = plugin_src / fn
        if file_src.is_file():
            _copy_file(file_src, agy_dst / fn, dry_run=dry_run, copied=copied)
    if plat == "windows":
        for fn in WINDOWS_CMD_FILES:
            file_src = plugin_src / fn
            if file_src.is_file():
                _copy_file(file_src, agy_dst / fn, dry_run=dry_run, copied=copied)
    else:
        for fn in WINDOWS_CMD_FILES:
            _remove_file_if_exists(agy_dst / fn, dry_run=dry_run, removed=removed)
    _copy_tree(plugin_src / "ui", agy_dst / "ui", dry_run=dry_run, copied=copied)

    # 3. 核心库、依赖清单与离线 vendor（不复制 desktop/、docs/、tests/、scripts/、samples/、out/）
    _copy_tree(src / "piimask", dst / "piimask", dry_run=dry_run, copied=copied)
    _copy_tree(src / "vendor", dst / "vendor", dry_run=dry_run, copied=copied)
    req_src = src / "requirements.txt"
    if req_src.is_file():
        _copy_file(req_src, dst / "requirements.txt", dry_run=dry_run, copied=copied)

    # 4. 保护目标目录已有用户词表（whitelist.json / blacklist.json / places.json）
    for cfg_name in ("whitelist.json", "blacklist.json"):
        cfg_src = src / cfg_name
        cfg_dst = dst / cfg_name
        if cfg_dst.exists():
            preserved.append(cfg_dst.as_posix())
        elif cfg_src.is_file():
            _copy_file(cfg_src, cfg_dst, dry_run=dry_run, copied=copied)

    places_dst = dst / "places.json"
    if places_dst.exists():
        preserved.append(places_dst.as_posix())

    # 5. 生成/展开目标平台 mcp_config.json 与 hooks.json
    dst_slash = dst.as_posix()
    data_slash = resolved_data.as_posix()
    if plat == "windows":
        raw_mcp = (plugin_src / "mcp_config.json").read_text(encoding="utf-8")
        resolved_mcp = raw_mcp.replace("${PLUGIN_ROOT}", dst_slash).replace("${PLUGIN_DATA}", data_slash)
        _write_utf8(dst / "mcp_config.json", resolved_mcp, dry_run=dry_run, copied=copied)
        hooks_src = plugin_src / "hooks.json"
        if hooks_src.is_file():
            _copy_file(hooks_src, dst / "hooks.json", dry_run=dry_run, copied=copied)
    else:
        venv_py = f"{dst_slash}/.venv/bin/python"
        mcp_cfg = {
            "mcpServers": {
                "pii-masker": {
                    "command": venv_py,
                    "args": ["-u", f"{dst_slash}/agy_plugin/mcp_server.py"],
                    "env": {
                        "PYTHONUTF8": "1",
                        "PYTHONIOENCODING": "utf-8",
                        "PII_MASKER_APP_HTML": f"{dst_slash}/agy_plugin/ui/app.html",
                        "PII_MASKER_DATA_DIR": data_slash,
                    },
                }
            }
        }
        hooks_cfg = {
            "pii-masker": {
                "PostInvocation": [
                    {
                        "type": "command",
                        "command": f'"{venv_py}" "{dst_slash}/agy_plugin/post_invoc.py"',
                        "timeout": 30,
                    }
                ]
            }
        }
        _write_utf8(
            dst / "mcp_config.json",
            json.dumps(mcp_cfg, ensure_ascii=False, indent=2) + "\n",
            dry_run=dry_run,
            copied=copied,
        )
        _write_utf8(
            dst / "hooks.json",
            json.dumps(hooks_cfg, ensure_ascii=False, indent=2) + "\n",
            dry_run=dry_run,
            copied=copied,
        )

    # 6. 清理历史版本升级残留文件与非插件目录
    for rel in DEPRECATED_FILES:
        _remove_file_if_exists(dst / rel, dry_run=dry_run, removed=removed)
    for rel_dir in DEPRECATED_DIRS:
        _remove_dir_if_exists(dst / rel_dir, dry_run=dry_run, removed=removed)

    return {
        "source": src.as_posix(),
        "target": dst.as_posix(),
        "dataDir": data_slash,
        "platform": plat,
        "dryRun": bool(dry_run),
        "copiedCount": len(copied),
        "copied": copied,
        "preserved": preserved,
        "removed": removed,
    }


def _parse_args(argv: Optional[Iterable[str]] = None) -> argparse.Namespace:
    root_default = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(description="Antigravity pii-masker 插件白名单部署脚本")
    parser.add_argument("--source", default=str(root_default), help="项目源码根目录")
    parser.add_argument("--target", default=str(default_target_dir()), help="目标 Antigravity 插件目录")
    parser.add_argument("--data-dir", default=str(default_data_dir()), help="插件持久化数据目录")
    parser.add_argument(
        "--platform",
        choices=("auto", "windows", "posix"),
        default="auto",
        help="目标运行平台（默认 auto）",
    )
    parser.add_argument("--dry-run", action="store_true", help="仅预演输出，不修改目标磁盘")
    return parser.parse_args(list(argv) if argv is not None else None)


def main(argv: Optional[Iterable[str]] = None) -> int:
    args = _parse_args(argv)
    prefix = "[deploy_plugin] [DryRun]" if args.dry_run else "[deploy_plugin]"
    print(f"{prefix} 源目录: {Path(args.source).resolve()}")
    print(f"{prefix} 目标目录: {Path(args.target).resolve()}")
    res = deploy_plugin(
        args.source,
        args.target,
        data_dir=args.data_dir,
        platform=args.platform,
        dry_run=bool(args.dry_run),
    )
    print(
        f"{prefix} 平台={res['platform']}, 同步文件={res['copiedCount']}, "
        f"保留配置={len(res['preserved'])}, 清理残留={len(res['removed'])}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
