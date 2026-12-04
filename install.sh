#!/usr/bin/env bash
set -euo pipefail

echo "=================================================="
echo "  pii-masker (隐私保护) 一键安装脚本 (macOS / Linux)"
echo "=================================================="

SRC="$(cd "$(dirname "$0")" && pwd)"
TARGET="$HOME/.gemini/config/plugins/pii-masker"
DATA_DIR="$HOME/.gemini/antigravity/plugin_data/pii-masker"

if [ ! -f "$SRC/plugin.json" ]; then
  echo "[错误] 未找到 plugin.json，请在项目根目录运行 install.sh。"
  exit 1
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "[错误] 未检测到 python3，请先安装 Python 3.9+。"
  exit 1
fi

if ! python3 -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 9) else 1)"; then
  echo "[错误] 当前 Python 版本低于 3.9，请升级 Python 后重试。"
  exit 1
fi

echo "[1/4] 检测到可用 Python：$(python3 --version)"
echo "[2/4] 正在同步插件文件至：$TARGET"
mkdir -p "$TARGET"

python3 - "$SRC" "$TARGET" <<'PY'
import os, shutil, sys
src, dst = sys.argv[1], sys.argv[2]
exclude_dirs = {".tmp", "out", "samples", "tests", "__pycache__", ".venv", ".venv-desktop", ".desktop_data", "venv", ".git"}
exclude_files = {"hook_debug.log", "REFACTOR_PLAN.md", "whitelist.json", "blacklist.json", "places.json", "desktop_state.json", "install.bat", "install.sh"}

for root, dirs, files in os.walk(src):
    dirs[:] = [d for d in dirs if d not in exclude_dirs]
    rel = os.path.relpath(root, src)
    out_dir = dst if rel == "." else os.path.join(dst, rel)
    os.makedirs(out_dir, exist_ok=True)
    for fn in files:
        if fn in exclude_files or fn.endswith((".pyc", ".pyo")):
            continue
        shutil.copy2(os.path.join(root, fn), os.path.join(out_dir, fn))

for cfg_name in ("whitelist.json", "blacklist.json"):
    cfg_src = os.path.join(src, cfg_name)
    cfg_dst = os.path.join(dst, cfg_name)
    if os.path.isfile(cfg_src) and not os.path.exists(cfg_dst):
        shutil.copy2(cfg_src, cfg_dst)

for rel in (
    "piimask/handlers.py",
    "piimask/rules.py",
    "pre_invoc.cmd",
    "hooks/pre_invoc.py",
    "hooks/pre_invoc.cmd",
    "hooks/post_invoc.cmd",
):
    obs = os.path.join(dst, rel)
    if os.path.isfile(obs):
        os.remove(obs)
PY

echo "[3/4] 正在创建独立虚拟环境并安装依赖..."
if [ ! -x "$TARGET/.venv/bin/python" ]; then
  python3 -m venv "$TARGET/.venv"
fi

"$TARGET/.venv/bin/python" -m pip install --upgrade pip >/dev/null 2>&1 || true
if ! "$TARGET/.venv/bin/python" -m pip install -r "$TARGET/requirements.txt"; then
  echo "[提示] 默认源安装失败，尝试使用清华镜像源重试..."
  "$TARGET/.venv/bin/python" -m pip install -r "$TARGET/requirements.txt" -i https://pypi.tuna.tsinghua.edu.cn/simple
fi

echo "[4/4] 正在写入本机插件路径配置..."
"$TARGET/.venv/bin/python" - "$TARGET" "$DATA_DIR" <<'PY'
import json, pathlib, sys
target = pathlib.Path(sys.argv[1])
data_dir = sys.argv[2]
venv_py = str(target / ".venv" / "bin" / "python")

mcp_cfg = {
    "mcpServers": {
        "pii-masker": {
            "command": venv_py,
            "args": ["-u", str(target / "piimask" / "mcp_server.py")],
            "env": {
                "PYTHONUTF8": "1",
                "PYTHONIOENCODING": "utf-8",
                "PII_MASKER_APP_HTML": str(target / "ui" / "app.html"),
                "PII_MASKER_DATA_DIR": data_dir,
            },
        }
    }
}
(target / "mcp_config.json").write_text(json.dumps(mcp_cfg, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

hooks_cfg = {
    "pii-masker": {
        "PostInvocation": [
            {
                "type": "command",
                "command": f'"{venv_py}" "{target / "hooks" / "post_invoc.py"}"',
                "timeout": 30,
            }
        ]
    }
}
(target / "hooks.json").write_text(json.dumps(hooks_cfg, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
PY

echo ""
echo "=================================================="
echo "  安装完成！"
echo "  插件目录：$TARGET"
echo "  请在 Antigravity 中重启/刷新 pii-masker 插件即可使用。"
echo "=================================================="
