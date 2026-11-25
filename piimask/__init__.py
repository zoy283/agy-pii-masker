"""piimask —— 本地隐私脱敏工具包。

核心能力：识别文件中的个人 + 企业敏感信息，替换成 ``[[TYPE_n]]`` 占位符；
映射库（vault）留在本地，云端模型返回后再用同一份 vault 精确还原。
"""

from __future__ import annotations

import os
import sys

__version__ = "1.0.0"

# 项目自带的 vendor 目录（例如 pypdf），避免污染系统 Python 环境
_VENDOR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "vendor")
if os.path.isdir(_VENDOR) and _VENDOR not in sys.path:
    sys.path.append(_VENDOR)

from .engine import Masker  # noqa: E402
from .vault import Vault  # noqa: E402

__all__ = ["Masker", "Vault", "__version__"]
