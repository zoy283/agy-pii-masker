#!/usr/bin/env bash
set -euo pipefail

echo "=================================================="
echo "  pii-masker (隐私保护) 一键安装脚本 (macOS / Linux)"
echo "=================================================="

SRC="$(cd "$(dirname "$0")" && pwd)"
TARGET="$HOME/.gemini/config/plugins/pii-masker"
DATA_DIR="$HOME/.gemini/antigravity/plugin_data/pii-masker"

if [ ! -f "$SRC/agy_plugin/plugin.json" ]; then
  echo "[错误] 未找到 agy_plugin/plugin.json，请在项目根目录运行 install.sh。"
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
echo "[2/4] 正在同步插件文件与配置至：$TARGET"
python3 "$SRC/scripts/deploy_plugin.py" \
  --source "$SRC" \
  --target "$TARGET" \
  --data-dir "$DATA_DIR" \
  --platform posix

echo "[3/4] 正在创建独立虚拟环境并安装依赖..."
if [ ! -x "$TARGET/.venv/bin/python" ]; then
  python3 -m venv "$TARGET/.venv"
fi

"$TARGET/.venv/bin/python" -m pip install --upgrade pip >/dev/null 2>&1 || true
if ! "$TARGET/.venv/bin/python" -m pip install -r "$TARGET/requirements.txt"; then
  echo "[提示] 默认源安装失败，尝试使用清华镜像源重试..."
  "$TARGET/.venv/bin/python" -m pip install -r "$TARGET/requirements.txt" -i https://pypi.tuna.tsinghua.edu.cn/simple
fi

echo "[4/4] 校验插件配置完成。"
echo ""
echo "=================================================="
echo "  安装完成！"
echo "  插件目录：$TARGET"
echo "  请在 Antigravity 中重启/刷新 pii-masker 插件即可使用。"
echo "=================================================="
