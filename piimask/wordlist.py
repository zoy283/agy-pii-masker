"""通用扁平词表持久化管理模块（供白名单 whitelist.json 与黑名单 blacklist.json 共用）。"""

from __future__ import annotations

import json
import os
import re
import tempfile
from pathlib import Path
from typing import Iterable, List, Optional, Pattern, Set, Tuple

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


def _resolve_typed_path(path: Optional[str | Path], env_var: str, filename: str) -> Path:
    return Path(path) if path else resolve_wordlist_path(
        env_var,
        filename,
        global_dir=GLOBAL_PLUGIN_DIR,
        local_dir=LOCAL_DIR,
    )


def get_default_whitelist_path() -> Path:
    """获取默认白名单存储路径（环境变量 > 全局插件目录 > 本地目录）。"""
    return _resolve_typed_path(None, "PII_MASKER_WHITELIST_PATH", "whitelist.json")


def load_whitelist(path: Optional[str | Path] = None) -> Set[str]:
    """读取白名单集合（返回去除首尾空白的词条集合）。"""
    return load_wordlist(_resolve_typed_path(path, "PII_MASKER_WHITELIST_PATH", "whitelist.json"), "whitelist")


def save_whitelist(words: Iterable[str], path: Optional[str | Path] = None) -> None:
    """持久化保存白名单（纯扁平 JSON 数组）。"""
    save_wordlist(words, _resolve_typed_path(path, "PII_MASKER_WHITELIST_PATH", "whitelist.json"))


def add_whitelist_word(word: str, path: Optional[str | Path] = None) -> bool:
    """向白名单添加词条，返回是否为新添加。"""
    return add_wordlist_word(word, _resolve_typed_path(path, "PII_MASKER_WHITELIST_PATH", "whitelist.json"), "whitelist")


def remove_whitelist_word(word: str, path: Optional[str | Path] = None) -> bool:
    """从白名单移除词条，返回是否存在并已移除。"""
    return remove_wordlist_word(word, _resolve_typed_path(path, "PII_MASKER_WHITELIST_PATH", "whitelist.json"), "whitelist")


def get_default_blacklist_path() -> Path:
    """获取默认黑名单存储路径（环境变量 > 全局插件目录 > 本地目录）。"""
    return _resolve_typed_path(None, "PII_MASKER_BLACKLIST_PATH", "blacklist.json")


def load_blacklist(path: Optional[str | Path] = None) -> Set[str]:
    """读取黑名单集合（返回去除首尾空白的非空词条集合）。"""
    return load_wordlist(_resolve_typed_path(path, "PII_MASKER_BLACKLIST_PATH", "blacklist.json"), "blacklist")


def save_blacklist(words: Iterable[str], path: Optional[str | Path] = None) -> None:
    """持久化保存黑名单（纯扁平 JSON 数组，带跨进程写锁与原子替换）。"""
    save_wordlist(words, _resolve_typed_path(path, "PII_MASKER_BLACKLIST_PATH", "blacklist.json"))


def add_blacklist_word(word: str, path: Optional[str | Path] = None) -> bool:
    """向黑名单添加词条，返回是否为新添加。"""
    return add_wordlist_word(word, _resolve_typed_path(path, "PII_MASKER_BLACKLIST_PATH", "blacklist.json"), "blacklist")


def remove_blacklist_word(word: str, path: Optional[str | Path] = None) -> bool:
    """从黑名单移除词条，返回是否存在并已移除。"""
    return remove_wordlist_word(word, _resolve_typed_path(path, "PII_MASKER_BLACKLIST_PATH", "blacklist.json"), "blacklist")


def parse_wordlist_entry(entry: str) -> Tuple[bool, Optional[Pattern[str]], str]:
    """解析词表条目：支持 `re:<pat>`、`regex:<pat>`、`<pat>` 形式的 `/<pat>/` 与 `/<pat>/i`。

    返回 `(is_regex, compiled_pattern, raw_stripped)`；语法错误或空模式时 `compiled_pattern` 为 `None`。
    """
    raw = str(entry or "").strip()
    if not raw:
        return False, None, ""

    low = raw.lower()
    pat: Optional[str] = None
    flags = 0

    if low.startswith("regex:"):
        pat = raw[6:]
    elif low.startswith("re:"):
        pat = raw[3:]
    elif len(raw) >= 3 and raw.startswith("/"):
        if raw.endswith("/i"):
            pat = raw[1:-2]
            flags = re.IGNORECASE
        elif raw.endswith("/"):
            pat = raw[1:-1]

    if pat is None:
        return False, None, raw

    if not pat:
        return True, None, raw
    try:
        return True, re.compile(pat, flags), raw
    except re.error:
        return True, None, raw


def validate_wordlist_entry(entry: str) -> Optional[str]:
    """校验词表条目，合法返回 None，非法正则返回简短中文错误提示。"""
    is_regex, compiled, raw = parse_wordlist_entry(entry)
    if not raw:
        return "词条不能为空"
    if is_regex and compiled is None:
        return f"无效正则表达式：{raw}"
    return None


def split_wordlist_entries(words: Iterable[str]) -> Tuple[Set[str], List[Pattern[str]]]:
    """将词表条目拆分为 `(字面量集合, 已编译正则列表)`，静默忽略无效正则。"""
    literals: Set[str] = set()
    regexes: List[Pattern[str]] = []
    seen_regex: Set[Tuple[str, int]] = set()
    for w in words:
        is_regex, compiled, raw = parse_wordlist_entry(w)
        if not raw:
            continue
        if is_regex:
            if compiled is not None:
                key = (compiled.pattern, compiled.flags)
                if key not in seen_regex:
                    seen_regex.add(key)
                    regexes.append(compiled)
        else:
            literals.add(raw)
    return literals, regexes
