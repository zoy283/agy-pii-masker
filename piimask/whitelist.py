"""全局扁平白名单管理模块。

存储格式：纯 JSON 扁平字符串数组，如：
[
  "管理组",
  "外设门市部",
  "新昌县"
]

特点：
- 极简、零冗余字段
- 跨会话全局持久化（默认 ~/.gemini/config/plugins/pii-masker/whitelist.json）
- 支持随时随地加载、增删
"""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Iterable, List, Optional, Set

from .vault import atomic_replace, file_lock

GLOBAL_PLUGIN_DIR = Path.home() / ".gemini" / "config" / "plugins" / "pii-masker"
LOCAL_DIR = Path(__file__).resolve().parent.parent


def get_default_whitelist_path() -> Path:
    """获取默认白名单存储路径（优先全局插件目录，降级本地目录）。"""
    if GLOBAL_PLUGIN_DIR.exists():
        return GLOBAL_PLUGIN_DIR / "whitelist.json"
    # 如果全局插件目录尚未创建，优先使用全局路径，降级本地
    try:
        GLOBAL_PLUGIN_DIR.mkdir(parents=True, exist_ok=True)
        return GLOBAL_PLUGIN_DIR / "whitelist.json"
    except Exception:
        return LOCAL_DIR / "whitelist.json"


def load_whitelist(path: Optional[str | Path] = None) -> Set[str]:
    """读取白名单集合（返回去除首尾空白的词条集合）。"""
    p = Path(path) if path else get_default_whitelist_path()
    if not p.exists():
        return set()
    try:
        with open(p, "r", encoding="utf-8") as f:
            data = json.load(f)
            if isinstance(data, list):
                return {str(item).strip() for item in data if str(item).strip()}
            elif isinstance(data, dict) and "whitelist" in data:
                raw_list = data["whitelist"]
                items = set()
                for x in raw_list:
                    if isinstance(x, dict) and "text" in x:
                        items.add(str(x["text"]).strip())
                    elif isinstance(x, str):
                        items.add(x.strip())
                return items
    except Exception:
        pass
    return set()


def save_whitelist(words: Iterable[str], path: Optional[str | Path] = None) -> None:
    """持久化保存白名单（纯扁平 JSON 数组）。"""
    p = Path(path) if path else get_default_whitelist_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    clean_sorted = sorted({w.strip() for w in words if w and w.strip()})
    with file_lock(p):
        fd, tmp = tempfile.mkstemp(dir=str(p.parent), suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(clean_sorted, f, ensure_ascii=False, indent=2)
            atomic_replace(tmp, p)
        except BaseException:
            if os.path.exists(tmp):
                os.unlink(tmp)
            raise


def add_word(word: str, path: Optional[str | Path] = None) -> bool:
    """向白名单添加词条，返回是否为新添加。"""
    w = word.strip()
    if not w:
        return False
    p = Path(path) if path else get_default_whitelist_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    with file_lock(p):
        current = load_whitelist(p)
        if w in current:
            return False
        current.add(w)
        save_whitelist(current, p)
        return True


def remove_word(word: str, path: Optional[str | Path] = None) -> bool:
    """从白名单移除词条，返回是否存在并已移除。"""
    w = word.strip()
    if not w:
        return False
    p = Path(path) if path else get_default_whitelist_path()
    if not p.exists():
        return False
    with file_lock(p):
        current = load_whitelist(p)
        if w not in current:
            return False
        current.remove(w)
        save_whitelist(current, p)
        return True
