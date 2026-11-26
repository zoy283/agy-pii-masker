"""全局扁平黑名单管理模块（强制脱敏自定义词条，生成 [[CUSTOM_N]]）。

存储格式：纯 JSON 扁平字符串数组，与 whitelist.json 完全对称。
冲突规则：同一词同时存在于黑名单与白名单（或旧 places.json）时，黑名单优先。
"""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Iterable, Optional, Set

from .vault import atomic_replace, file_lock

GLOBAL_PLUGIN_DIR = Path.home() / ".gemini" / "config" / "plugins" / "pii-masker"
LOCAL_DIR = Path(__file__).resolve().parent.parent


def get_default_blacklist_path() -> Path:
    """获取默认黑名单存储路径（环境变量 > 全局插件目录 > 本地目录）。"""
    env_path = os.environ.get("PII_MASKER_BLACKLIST_PATH", "").strip()
    if env_path:
        return Path(env_path)
    if GLOBAL_PLUGIN_DIR.exists():
        return GLOBAL_PLUGIN_DIR / "blacklist.json"
    try:
        GLOBAL_PLUGIN_DIR.mkdir(parents=True, exist_ok=True)
        return GLOBAL_PLUGIN_DIR / "blacklist.json"
    except Exception:
        return LOCAL_DIR / "blacklist.json"


def load_blacklist(path: Optional[str | Path] = None) -> Set[str]:
    """读取黑名单集合（返回去除首尾空白的非空词条集合）。"""
    p = Path(path) if path else get_default_blacklist_path()
    if not p.exists():
        return set()
    try:
        with open(p, "r", encoding="utf-8") as f:
            data = json.load(f)
            if isinstance(data, list):
                return {str(item).strip() for item in data if str(item).strip()}
            if isinstance(data, dict) and "blacklist" in data:
                raw_list = data["blacklist"]
                items: Set[str] = set()
                for x in raw_list:
                    if isinstance(x, dict) and "text" in x:
                        val = str(x["text"]).strip()
                        if val:
                            items.add(val)
                    elif isinstance(x, str) and x.strip():
                        items.add(x.strip())
                return items
    except Exception:
        pass
    return set()


def save_blacklist(words: Iterable[str], path: Optional[str | Path] = None) -> None:
    """持久化保存黑名单（纯扁平 JSON 数组，带跨进程写锁与原子替换）。"""
    p = Path(path) if path else get_default_blacklist_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    clean_sorted = sorted({str(w).strip() for w in words if str(w).strip()})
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
    """向黑名单添加词条，返回是否为新添加。"""
    w = str(word).strip()
    if not w:
        return False
    p = Path(path) if path else get_default_blacklist_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    with file_lock(p):
        current = load_blacklist(p)
        if w in current:
            return False
        current.add(w)
        save_blacklist(current, p)
        return True


def remove_word(word: str, path: Optional[str | Path] = None) -> bool:
    """从黑名单移除词条，返回是否存在并已移除。"""
    w = str(word).strip()
    if not w:
        return False
    p = Path(path) if path else get_default_blacklist_path()
    if not p.exists():
        return False
    with file_lock(p):
        current = load_blacklist(p)
        if w not in current:
            return False
        current.remove(w)
        save_blacklist(current, p)
        return True
