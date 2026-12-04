"""全局扁平白名单管理模块。

存储格式：纯 JSON 扁平字符串数组，如：
[
  "管理组",
  "外设门市部",
  "新昌县"
]
"""

from __future__ import annotations

from pathlib import Path
from typing import Iterable, Optional, Set

from .wordlist import (
    GLOBAL_PLUGIN_DIR,
    LOCAL_DIR,
    add_wordlist_word,
    load_wordlist,
    remove_wordlist_word,
    resolve_wordlist_path,
    save_wordlist,
)


def get_default_whitelist_path() -> Path:
    """获取默认白名单存储路径（环境变量 > 全局插件目录 > 本地目录）。"""
    return resolve_wordlist_path(
        "PII_MASKER_WHITELIST_PATH",
        "whitelist.json",
        global_dir=GLOBAL_PLUGIN_DIR,
        local_dir=LOCAL_DIR,
    )


def load_whitelist(path: Optional[str | Path] = None) -> Set[str]:
    """读取白名单集合（返回去除首尾空白的词条集合）。"""
    p = Path(path) if path else get_default_whitelist_path()
    return load_wordlist(p, "whitelist")


def save_whitelist(words: Iterable[str], path: Optional[str | Path] = None) -> None:
    """持久化保存白名单（纯扁平 JSON 数组）。"""
    p = Path(path) if path else get_default_whitelist_path()
    save_wordlist(words, p)


def add_word(word: str, path: Optional[str | Path] = None) -> bool:
    """向白名单添加词条，返回是否为新添加。"""
    p = Path(path) if path else get_default_whitelist_path()
    return add_wordlist_word(word, p, "whitelist")


def remove_word(word: str, path: Optional[str | Path] = None) -> bool:
    """从白名单移除词条，返回是否存在并已移除。"""
    p = Path(path) if path else get_default_whitelist_path()
    return remove_wordlist_word(word, p, "whitelist")
