#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
VENV_DIR="$ROOT/.venv-desktop"
VENV_PY="$VENV_DIR/bin/python"

export PYTHONUTF8="1"
export PYTHONIOENCODING="utf-8"
export PYTHONPATH="$ROOT:${PYTHONPATH:-}"

if [ ! -f "$ROOT/requirements-desktop.txt" ]; then
  echo "[错误] 未找到 requirements-desktop.txt，请在项目根目录运行 start_desktop.sh。"
  exit 1
fi

check_py310() {
  local py="$1"
  [ -n "$py" ] && [ -x "$py" ] && "$py" -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)" >/dev/null 2>&1
}

NEED_CREATE=1
if [ -x "$VENV_PY" ] && check_py310 "$VENV_PY"; then
  NEED_CREATE=0
fi

if [ "$NEED_CREATE" -eq 1 ]; then
  SYS_PY=""
  if [ -n "${PII_MASKER_PYTHON:-}" ] && check_py310 "${PII_MASKER_PYTHON}"; then
    SYS_PY="${PII_MASKER_PYTHON}"
  fi

  if [ -z "$SYS_PY" ]; then
    for cand in python3.13 python3.12 python3.11 python3.10 python3 python \
      "$HOME/miniconda3/bin/python3" "$HOME/anaconda3/bin/python3" \
      "/opt/homebrew/bin/python3" "/usr/local/bin/python3"; do
      if command -v "$cand" >/dev/null 2>&1; then
        resolved="$(command -v "$cand")"
        if check_py310 "$resolved"; then
          SYS_PY="$resolved"
          break
        fi
      elif check_py310 "$cand"; then
        SYS_PY="$cand"
        break
      fi
    done
  fi

  if [ -z "$SYS_PY" ]; then
    echo "[错误] Desktop 桌面端要求 Python 3.10 及以上版本，未检测到可用解释器。"
    echo "请先安装 Python 3.10+ 或设置环境变量 PII_MASKER_PYTHON 指向 python3 可执行文件。"
    exit 1
  fi

  if [ -d "$VENV_DIR" ]; then
    rm -rf "$VENV_DIR"
  fi
  echo "[1/2] 正在基于 $SYS_PY 创建独立桌面虚拟环境 .venv-desktop ..."
  "$SYS_PY" -m venv "$VENV_DIR"
fi

if ! "$VENV_PY" -c "import webview, watchdog, docx, openpyxl, pypdf, pptx" >/dev/null 2>&1; then
  echo "[2/2] 正在安装桌面端与引擎依赖至 .venv-desktop ..."
  "$VENV_PY" -m pip install --upgrade pip >/dev/null 2>&1 || true
  if ! "$VENV_PY" -m pip install -r "$ROOT/requirements.txt" -r "$ROOT/requirements-desktop.txt"; then
    echo "[提示] 默认源安装失败，尝试使用清华镜像源重试..."
    "$VENV_PY" -m pip install -r "$ROOT/requirements.txt" -r "$ROOT/requirements-desktop.txt" -i https://pypi.tuna.tsinghua.edu.cn/simple
  fi
fi

exec "$VENV_PY" -m desktop.main "$@"
