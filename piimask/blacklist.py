"""全局扁平黑名单管理模块（强制脱敏自定义词条，生成 [[CUSTOM_N]]）。

存储格式：纯 JSON 扁平字符串数组，与 whitelist.json 完全对称。
冲突规则：同一词同时存在于黑名单与白名单（或旧 places.json）时，黑名单优先。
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


def get_default_blacklist_path() -> Path:
    """获取默认黑名单存储路径（环境变量 > 全局插件目录 > 本地目录）。"""
    return resolve_wordlist_path(
        "PII_MASKER_BLACKLIST_PATH",
        "blacklist.json",
        global_dir=GLOBAL_PLUGIN_DIR,
        local_dir=LOCAL_DIR,
    )


def load_blacklist(path: Optional[str | Path] = None) -> Set[str]:
    """读取黑名单集合（返回去除首尾空白的非空词条集合）。"""
    p = Path(path) if path else get_default_blacklist_path()
    return load_wordlist(p, "blacklist")


def save_blacklist(words: Iterable[str], path: Optional[str | Path] = None) -> None:
    """持久化保存黑名单（纯扁平 JSON 数组，带跨进程写锁与原子替换）。"""
    p = Path(path) if path else get_default_blacklist_path()
    save_wordlist(words, p)


def add_word(word: str, path: Optional[str | Path] = None) -> bool:
    """向黑名单添加词条，返回是否为新添加。"""
    p = Path(path) if path else get_default_blacklist_path()
    return add_wordlist_word(word, p, "blacklist")


def remove_word(word: str, path: Optional[str | Path] = None) -> bool:
    """从黑名单移除词条，返回是否存在并已移除。"""
    p = Path(path) if path else get_default_blacklist_path()
    return remove_wordlist_word(word, p, "blacklist")
