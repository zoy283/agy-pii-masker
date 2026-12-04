"""通用扁平词表持久化管理模块（供白名单 whitelist.json 与黑名单 blacklist.json 共用）。"""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Iterable, Optional, Set

from .vault import atomic_replace, file_lock

GLOBAL_PLUGIN_DIR = Path.home() / ".gemini" / "config" / "plugins" / "pii-masker"
LOCAL_DIR = Path(__file__).resolve().parent.parent


def resolve_wordlist_path(
    env_var: str,
    filename: str,
    *,
    global_dir: Path = GLOBAL_PLUGIN_DIR,
    local_dir: Path = LOCAL_DIR,
) -> Path:
    """解析词表存储路径（环境变量 > 全局插件目录 > 本地目录）。"""
    env_path = os.environ.get(env_var, "").strip()
    if env_path:
        return Path(env_path)
    if global_dir.exists():
        return global_dir / filename
    try:
        global_dir.mkdir(parents=True, exist_ok=True)
        return global_dir / filename
    except Exception:
        return local_dir / filename


def load_wordlist(path: Path, legacy_key: str) -> Set[str]:
    """读取扁平 JSON 词表集合（兼容历史对象数组结构）。"""
    if not path.exists():
        return set()
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, list):
            return {str(item).strip() for item in data if str(item).strip()}
        if isinstance(data, dict) and legacy_key in data:
            raw_list = data[legacy_key]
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


def save_wordlist(words: Iterable[str], path: Path) -> None:
    """持久化保存扁平 JSON 数组词表（跨进程文件锁 + 原子替换）。"""
    path.parent.mkdir(parents=True, exist_ok=True)
    clean_sorted = sorted({str(w).strip() for w in words if w is not None and str(w).strip()})
    with file_lock(path):
        fd, tmp = tempfile.mkstemp(dir=str(path.parent), suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(clean_sorted, f, ensure_ascii=False, indent=2)
            atomic_replace(tmp, path)
        except BaseException:
            if os.path.exists(tmp):
                os.unlink(tmp)
            raise


def add_wordlist_word(word: str, path: Path, legacy_key: str) -> bool:
    """向词表添加词条，返回是否为新添加。"""
    w = str(word).strip()
    if not w:
        return False
    path.parent.mkdir(parents=True, exist_ok=True)
    with file_lock(path):
        current = load_wordlist(path, legacy_key)
        if w in current:
            return False
        current.add(w)
        save_wordlist(current, path)
        return True


def remove_wordlist_word(word: str, path: Path, legacy_key: str) -> bool:
    """从词表移除词条，返回是否存在并已移除。"""
    w = str(word).strip()
    if not w or not path.exists():
        return False
    with file_lock(path):
        current = load_wordlist(path, legacy_key)
        if w not in current:
            return False
        current.remove(w)
        save_wordlist(current, path)
        return True
