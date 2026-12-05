"""轻量级中文 NER（命名实体识别）推理模块。

基于 ONNX Runtime + INT8 量化中文 RoBERTa-CLUENER2020 模型 + 标准 WordPiece 分词，
用于捕捉自由叙述语境中的裸姓名、自由机构/企业名、政府机关、地址与语境地名。

特点：
- 零 PyTorch / Transformers 运行时依赖（仅依赖 onnxruntime + numpy）
- 标准 WordPiece 分词器 + 精确字符级偏移回溯（Offset Mapping）
- 占位符语境中性映射保护（保障二次脱敏幂等性）
- 支持输出置信度分数的 ScoredSpan 供三态仲裁器调度
- 滑窗分块推理 + 块级 LRU 缓存 + 优雅降级
"""

from __future__ import annotations

import json
import os
import re
import threading
import unicodedata
from functools import lru_cache
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

from .rules.personal import COMPOUND_SURNAMES, SURNAMES
from .segmenter import (
    _AMBIGUOUS_COMMON_WORDS,
    DEFAULT_LEADING_STOP_WORDS,
    is_common_non_name,
    is_word_aligned,
    pos_tokenize,
)

Span = Tuple[int, int, str]
ScoredSpan = Tuple[int, int, str, float]

# 默认模型路径
DEFAULT_MODEL_DIR = Path(__file__).resolve().parent.parent / "vendor" / "models" / "ner"
ONNX_FILE = DEFAULT_MODEL_DIR / "model_quantized.onnx"
VOCAB_FILE = DEFAULT_MODEL_DIR / "vocab.txt"
CONFIG_FILE = DEFAULT_MODEL_DIR / "config.json"

_HAS_ORT = False
try:
    import numpy as np
    import onnxruntime as ort

    _HAS_ORT = True
except ImportError:
    _HAS_ORT = False

_TOKEN_RE = re.compile(r"\[\[\s*([A-Za-z][A-Za-z0-9]{0,15})\s*_\s*\d{1,6}\s*\]\]")
_NUMERIC_TOKEN_TYPES = frozenset({
    "IDCARD", "USCC", "TAXNO", "BANKCARD", "PHONE", "TEL", "IP", "SECRET",
    "PASSPORT", "PLATE", "PROPERTY", "LICENSE", "INVOICECODE", "INVOICENO",
    "PROJCODE", "DOCNO", "TAXCODE",
})
_ADDR_HINT_RE = re.compile(
    r"(?:大道|大街|街道|路|街|巷|胡同|弄|号|栋|幢|座|室|楼|层|单元|"
    r"大厦|广场|小区|花园|公寓|园区|软件园|科技园|开发区|高新区|SOHO|金融城)"
)
_TAXORG_TAIL_RE = re.compile(r"(?:税务局|税务所|税务分局|稽查局)$")

# CLUENER2020 与传统 MSRA/CoNLL 标签统一映射
_TAG_TO_PII = {
    "PER": "NAME",
    "name": "NAME",
    "ORG": "ORG",
    "company": "ORG",
    "organization": "ORG",
    "government": "ORG",
    "LOC": "PLACE",
    "GPE": "PLACE",
    "address": "ADDRESS",
}

_ASCII_TECH_NOISE = frozenset({
    "dev", "admin", "root", "localhost", "intranet", "http", "https", "www",
    "com", "org", "net", "cn", "io", "ipv", "ipv4", "ipv6", "key", "keys",
    "token", "tokens", "error", "info", "warn", "debug", "abcd", "wx", "qq",
    "tel", "id", "sfz", "db", "app", "user", "login", "failed", "version",
    "test", "bearer", "null", "none", "true", "false", "openai", "api",
    "python", "java", "jdk", "chrome", "postgres", "core", "auth", "service",
})

GENERIC_ENTITY_NOISE = frozenset({
    "董事会", "监事会", "股东大会", "代表大会", "管理组", "工作组", "项目组",
    "互联网公司", "房地产公司", "科技公司", "贸易公司", "商业银行", "地方政府",
    "人民法院", "基层法院", "审计委员会", "律师事务所", "会计师事务所",
    "云计算中心", "政务服务中心", "职业技术学院", "五星级酒店", "境外子公司",
    "控股集团", "省级税务局", "基层税务所", "主管税务分局", "市县财政局",
    "财政局", "税务局", "税务所", "税务分局", "稽查局", "税务机关", "开户银行",
    "收款银行", "开户行", "银行", "政府", "法院", "外交", "放行", "经济",
    "使馆", "领馆",
    "市政府", "省政府", "区政府", "县政府", "镇政府", "乡政府",
    "管理处", "建设局", "住建局", "自然资源局", "规划局", "医保局", "发改委",
    "测绘院", "勘察院", "规划院", "检测院",
    "主管税务机关", "税务师事务所", "会计事务所", "造价事务所", "审计事务所", "事务所",
    "贵公司", "本公司", "该公司", "总公司", "分子公司", "各区域公司",
    "我们接受委托", "成本管理部", "邮政", "贸易", "商业中心",
    "分局", "派出所", "发改部门", "税务部门", "财政部门", "住建部门", "规划部门",
    "国土部门", "自然资源部门", "监管部门", "主管部门", "职能部门", "有关部门", "相关部门",
    "行政部门", "审核部门", "审计部门", "财务部门", "法务部门", "工程部门", "成本部门",
    "营销部门", "销售部门", "项目部", "工程部", "财务部", "法务部", "成本部", "采购部",
    "开发部", "营销部", "综合部", "办公室", "管委会", "居委会", "村委会", "指挥部",
    "领导小组", "评审组", "审核组", "工作专班", "中心", "总部", "分部", "部门",
    "机构", "机关", "街道办", "办事处", "世家",
    "国务院", "财政部", "国家税务总局", "税务总局", "司法部", "商务部",
    "住建部", "住房和城乡建设部", "自然资源部", "人力资源和社会保障部",
    "中国人民银行", "证监会", "中国证监会", "国家发展和改革委员会", "国家发改委",
    "国家市场监督管理总局", "最高人民法院", "最高人民检察院",
    "全国人大常委会", "全国人民代表大会",
    "民营厂", "民办学校", "营业部", "公司", "企业", "单位", "个人", "用户",
    "客户", "对方", "甲方", "乙方", "丙方", "原告", "被告", "第三人",
    "中华人民共和国", "中国", "全国", "国际",
})
_GENERIC_ENTITY_NOISE = GENERIC_ENTITY_NOISE

_EDGE_STRIP_CHARS = " \t\r\n，,。；;：:、!！?？\"'“”‘’`·•"


def is_ner_available() -> bool:
    """检查 NER 深度学习引擎所需的环境和模型权重是否完备。"""
    return bool(_HAS_ORT and ONNX_FILE.exists() and VOCAB_FILE.exists())


def _needs_ner(text: str) -> bool:
    """快速预过滤：跳过纯数字、金额小数、日期、短编号与单字单元格，避免无效 ONNX 启动。"""
    s = text.strip()
    if len(s) < 2:
        return False
    if _TOKEN_RE.fullmatch(s):
        return False
    cjk_count = 0
    for ch in s:
        if _is_cjk_char(ch):
            cjk_count += 1
            if cjk_count >= 2:
                return True
    # 不足2个汉字时，仅放行包含连续2+英文字母的非编号文本（如“Michael Wang”“Apple Inc.”）
    return bool(re.search(r"[A-Za-z]{2,}", s))


def _is_cjk_char(ch: str) -> bool:
    cp = ord(ch)
    return (
        (0x4E00 <= cp <= 0x9FFF)
        or (0x3400 <= cp <= 0x4DBF)
        or (0x20000 <= cp <= 0x2A6DF)
        or (0xF900 <= cp <= 0xFAFF)
        or (0x3040 <= cp <= 0x30FF)
        or (0xAC00 <= cp <= 0xD7AF)
    )


def _is_punctuation(ch: str) -> bool:
    cp = ord(ch)
    if (33 <= cp <= 47) or (58 <= cp <= 64) or (91 <= cp <= 96) or (123 <= cp <= 126):
        return True
    return unicodedata.category(ch).startswith("P")


class BertWordPieceTokenizer:
    """支持中英文混排的标准 BERT WordPiece 分词器，精确保留原字符串字符偏移。"""

    def __init__(self, vocab_path: str | Path) -> None:
        self.vocab: dict[str, int] = {}
        self.inv_vocab: dict[int, str] = {}
        with open(vocab_path, "r", encoding="utf-8", newline="\n") as f:
            for idx, line in enumerate(f):
                token = line.rstrip("\r\n")
                self.vocab[token] = idx
                self.inv_vocab[idx] = token
        self.unk_id = self.vocab.get("[UNK]", 100)
        self.cls_id = self.vocab.get("[CLS]", 101)
        self.sep_id = self.vocab.get("[SEP]", 102)
        self.pad_id = self.vocab.get("[PAD]", 0)

    def _basic_tokenize(self, text: str) -> List[Tuple[str, int, int]]:
        """基础切分：中文逐字、标点独立、连续英数字保留整词，返回 (piece, start, end)。"""
        out: List[Tuple[str, int, int]] = []
        n = len(text)
        i = 0
        while i < n:
            ch = text[i]
            if ch.isspace() or unicodedata.category(ch) == "Zs" or ord(ch) == 0 or ord(ch) == 0xFFFD:
                i += 1
                continue
            if _is_cjk_char(ch) or _is_punctuation(ch):
                out.append((ch, i, i + 1))
                i += 1
                continue
            j = i + 1
            while j < n:
                nxt = text[j]
                if nxt.isspace() or unicodedata.category(nxt) == "Zs" or _is_cjk_char(nxt) or _is_punctuation(nxt):
                    break
                j += 1
            out.append((text[i:j], i, j))
            i = j
        return out

    def _wordpiece(self, word: str, start: int, end: int) -> List[Tuple[int, Tuple[int, int]]]:
        """对单个基础词执行 WordPiece 最长子词切分，并回映射精确偏移。"""
        lower_w = word.lower()
        if lower_w in self.vocab:
            return [(self.vocab[lower_w], (start, end))]
        if word in self.vocab:
            return [(self.vocab[word], (start, end))]
        if len(word) == 1:
            return [(self.unk_id, (start, end))]
        if len(word) > 100:
            return [(self.unk_id, (start, end))]

        sub_tokens: List[Tuple[int, Tuple[int, int]]] = []
        pos = 0
        wlen = len(lower_w)
        is_bad = False
        while pos < wlen:
            cur_end = wlen
            found_id: Optional[int] = None
            while pos < cur_end:
                sub = lower_w[pos:cur_end]
                if pos > 0:
                    sub = "##" + sub
                if sub in self.vocab:
                    found_id = self.vocab[sub]
                    break
                cur_end -= 1
            if found_id is None:
                is_bad = True
                break
            sub_tokens.append((found_id, (start + pos, start + cur_end)))
            pos = cur_end

        if is_bad:
            return [(self.unk_id, (start, end))]
        return sub_tokens

    def encode(
        self, text: str, max_length: int = 512
    ) -> Tuple[List[int], List[int], List[int], List[Tuple[int, int]]]:
        """将文本分词，返回 (input_ids, attention_mask, token_type_ids, offsets)。"""
        token_ids = [self.cls_id]
        offsets: List[Tuple[int, int]] = [(-1, -1)]

        for piece, st, en in self._basic_tokenize(text):
            if len(token_ids) >= max_length - 1:
                break
            for tid, off in self._wordpiece(piece, st, en):
                if len(token_ids) >= max_length - 1:
                    break
                token_ids.append(tid)
                offsets.append(off)

        token_ids.append(self.sep_id)
        offsets.append((-1, -1))

        attn_mask = [1] * len(token_ids)
        token_type_ids = [0] * len(token_ids)
        return token_ids, attn_mask, token_type_ids, offsets


# 保持旧名称兼容
BertCharTokenizer = BertWordPieceTokenizer


def _build_neutral_context(text: str) -> Tuple[str, List[int], List[int], frozenset[int]]:
    """将已有 [[TYPE_N]] 占位符映射为单字语法中性代词，保留句子语境并建立回映表。

    返回:
        clean_text: 替换后的待推理文本
        clean_to_orig_start: clean_text 每个下标对应原文的起始下标
        clean_to_orig_end: clean_text 每个下标对应原文的结束下标
        protected_clean_indices: clean_text 中属于占位符替身的索引集合
    """
    matches = list(_TOKEN_RE.finditer(text))
    if not matches:
        n = len(text)
        return text, list(range(n)), list(range(1, n + 1)), frozenset()

    chars: List[str] = []
    map_s: List[int] = []
    map_e: List[int] = []
    protected: set[int] = set()
    pos = 0
    for m in matches:
        st, en = m.span()
        if st > pos:
            for idx in range(pos, st):
                chars.append(text[idx])
                map_s.append(idx)
                map_e.append(idx + 1)
        tok_type = m.group(1).upper()
        sub_ch = "0" if tok_type in _NUMERIC_TOKEN_TYPES else "某"
        protected.add(len(chars))
        chars.append(sub_ch)
        map_s.append(st)
        map_e.append(en)
        pos = en
    if pos < len(text):
        for idx in range(pos, len(text)):
            chars.append(text[idx])
            map_s.append(idx)
            map_e.append(idx + 1)

    return "".join(chars), map_s, map_e, frozenset(protected)


def _clean_entity_span(
    text: str, s: int, e: int, ent_type: str, score: float = 0.0
) -> Optional[Tuple[int, int, str]]:
    """清洗并校验 NER 产出的实体区间，剔除碎片噪音、不配对括号与泛称词。"""
    n = len(text)
    if s < 0 or e > n or s >= e:
        return None
    while s < e and text[s] in _EDGE_STRIP_CHARS:
        s += 1
    while e > s and text[e - 1] in _EDGE_STRIP_CHARS:
        e -= 1
    if s >= e:
        return None

    val = text[s:e]
    # 剔除边界残留不配对括号
    for lbr, rbr in (("(", ")"), ("（", "）"), ("[", "]"), ("【", "】"), ("〔", "〕"), ("《", "》")):
        if val.startswith(lbr) and rbr not in val:
            s += 1
        elif val.endswith(rbr) and lbr not in val:
            e -= 1
    if s >= e:
        return None
    val = text[s:e]
    if len(val) < 2:
        return None
    if any(ch in val for ch in ("\n", "\r", "[", "]", "【", "】", "〔", "〕")):
        return None

    # 剔除机构名称末尾重复粘连的“ 公司”（如 PDF 换行/空格产生的“XX有限公司 公司”）
    if ent_type == "ORG" and re.search(r"公司\s+公司$", val):
        trimmed_co = re.sub(r"\s+公司$", "", val)
        if len(trimmed_co) >= 4:
            e = s + len(trimmed_co)
            val = text[s:e]

    # 细化类型映射（TAXORG / ADDRESS vs PLACE）
    mapped_type = ent_type
    if mapped_type == "ORG" and _TAXORG_TAIL_RE.search(val):
        mapped_type = "TAXORG"
    elif mapped_type in ("ADDRESS", "PLACE"):
        if _ADDR_HINT_RE.search(val) and len(val) >= 4:
            mapped_type = "ADDRESS"
        else:
            mapped_type = "PLACE"

    if mapped_type == "ORG" and val.endswith("事务所"):
        prefix_cjk = sum(1 for c in val[:-3] if _is_cjk_char(c))
        if prefix_cjk < 2:
            return None

    # 剔除单字插空被 NER 切碎的中文残片（如“锦 城 商”“业 中 心”）
    if re.search(r"[\u4e00-\u9fff][ \t\u3000\u00a0]+[\u4e00-\u9fff]", val):
        if sum(1 for tok in val.split() if len(tok) == 1 and "\u4e00" <= tok <= "\u9fff") >= 2:
            return None

    # 纯 ASCII / 符号碎片过滤（含词中截断及首词小写截断英文残片）
    if val.isascii():
        if (s > 0 and text[s - 1].isalpha()) or (e < n and text[e].isalpha()):
            return None
        low = val.lower()
        if low in _ASCII_TECH_NOISE:
            return None
        if len(val) < 3 or val.isdigit():
            return None
        # 纯小写无空格英文词大概率为系统字段/变量名，而非专名机构或姓名
        if val.islower() and " " not in val and "." not in val:
            return None
        ascii_words = val.split()
        if (
            len(ascii_words) >= 2
            and ascii_words[0][0].islower()
            and ascii_words[1][0].isupper()
            and ascii_words[0] not in {"of", "the", "and", "for", "de", "van", "von", "la", "le", "el", "al", "bin", "di"}
        ):
            return None

    if val in _GENERIC_ENTITY_NOISE:
        return None

    if mapped_type == "NAME":
        # 含数字的通常不是人名
        if any(ch.isdigit() for ch in val):
            return None
        if is_common_non_name(val):
            # 高置信度 NER 命中的 2~3 字纯中文姓氏开头人名，若被 jieba 拆成多段词性（如“郑/ns + 义美/nz”）
            # 且不在停用/歧义词表中，放行以避免误杀；单 token 词典词（如“郑重”“黄金”）仍继续拦截。
            is_high_conf_split_name = (
                score >= 0.80
                and 2 <= len(val) <= 3
                and all("\u4e00" <= ch <= "\u9fff" for ch in val)
                and (val[0] in SURNAMES or (len(val) == 3 and val[:2] in COMPOUND_SURNAMES))
                and val not in DEFAULT_LEADING_STOP_WORDS
                and val not in _AMBIGUOUS_COMMON_WORDS
                and len(pos_tokenize(val)) >= 2
            )
            if not is_high_conf_split_name:
                return None
    elif mapped_type in ("ORG", "TAXORG", "PLACE"):
        # 对长度<=3的纯中文非人名实体校验分词边界，防止切出“感器”“税务机”等碎片
        if len(val) <= 3 and all(_is_cjk_char(c) for c in val):
            if not is_word_aligned(text, s, e):
                return None

    return (s, e, mapped_type)


class NERDetector:
    """中文命名实体识别器（单例 / 懒加载）。"""

    _instance: Optional[NERDetector] = None
    _instance_lock = threading.Lock()

    def __init__(self, model_dir: Optional[Path] = None) -> None:
        self.model_dir = model_dir or DEFAULT_MODEL_DIR
        self.onnx_path = self.model_dir / "model_quantized.onnx"
        self.vocab_path = self.model_dir / "vocab.txt"
        self.config_path = self.model_dir / "config.json"

        self.session: Optional[ort.InferenceSession] = None
        self.tokenizer: Optional[BertWordPieceTokenizer] = None
        self._input_names: set[str] = set()
        self.id2label: dict[int, str] = {
            0: "O",
            1: "B-PER",
            2: "I-PER",
            3: "B-ORG",
            4: "I-ORG",
            5: "B-LOC",
            6: "I-LOC",
            7: "B-MISC",
            8: "I-MISC",
        }

    @classmethod
    def clear_cache(cls) -> None:
        """清空块级 NER 推理缓存，减少常驻内存明文滞留。"""
        cls._infer_chunk_cached.cache_clear()

    @classmethod
    def get_instance(cls) -> Optional[NERDetector]:
        if not is_ner_available():
            return None
        if cls._instance is None:
            with cls._instance_lock:
                if cls._instance is None:
                    inst = cls()
                    if inst._init_model():
                        cls._instance = inst
                    else:
                        return None
        return cls._instance

    def _init_model(self) -> bool:
        if not is_ner_available():
            return False
        try:
            opts = ort.SessionOptions()
            opts.intra_op_num_threads = min(8, max(4, os.cpu_count() or 4))
            opts.inter_op_num_threads = 1
            opts.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
            self.session = ort.InferenceSession(
                str(self.onnx_path),
                sess_options=opts,
                providers=["CPUExecutionProvider"],
            )
            self._input_names = {inp.name for inp in self.session.get_inputs()}
            self.tokenizer = BertWordPieceTokenizer(self.vocab_path)
            if self.config_path.exists():
                try:
                    with open(self.config_path, "r", encoding="utf-8") as f:
                        cfg = json.load(f)
                        id2lbl = cfg.get("id2label")
                        if id2lbl:
                            self.id2label = {int(k): str(v) for k, v in id2lbl.items()}
                except Exception:
                    pass
            return True
        except Exception:
            self.session = None
            return False

    @lru_cache(maxsize=4096)
    def _infer_chunk_cached(self, chunk_text: str) -> Tuple[ScoredSpan, ...]:
        """对单个不超过 500 字切片运行缓存推理，返回相对 chunk_text 的 ScoredSpan 元组。"""
        if not self.session or not self.tokenizer or not chunk_text.strip():
            return ()

        input_ids, attn_mask, token_type_ids, offsets = self.tokenizer.encode(chunk_text, max_length=512)
        if len(input_ids) <= 2:
            return ()

        inp: Dict[str, "np.ndarray"] = {
            "input_ids": np.array([input_ids], dtype=np.int64),
            "attention_mask": np.array([attn_mask], dtype=np.int64),
        }
        if "token_type_ids" in self._input_names:
            inp["token_type_ids"] = np.array([token_type_ids], dtype=np.int64)

        logits = self.session.run(None, inp)[0][0]
        exp_logits = np.exp(logits - np.max(logits, axis=-1, keepdims=True))
        probs = exp_logits / np.sum(exp_logits, axis=-1, keepdims=True)

        label2id = {v: k for k, v in self.id2label.items()}
        decoded: List[Tuple[str, float]] = []
        cur_raw_tag: Optional[str] = None

        for idx, off in enumerate(offsets):
            if off == (-1, -1):
                decoded.append(("O", 1.0))
                continue
            p = probs[idx]
            best_id = int(np.argmax(p))
            lbl = self.id2label.get(best_id, "O")
            conf = float(p[best_id])

            if lbl in ("[PAD]", "O"):
                cur_raw_tag = None
                decoded.append(("O", conf))
                continue

            # 仅修复连续内部抖动（I-Other -> I-Cur），绝不把 B-X 强转为 I-X，避免合并紧邻实体
            if cur_raw_tag and lbl.startswith("I-") and lbl[2:] != cur_raw_tag:
                legal_i = f"I-{cur_raw_tag}"
                lid = label2id.get(legal_i)
                if lid is not None and float(p[lid]) >= 0.25:
                    lbl = legal_i
                    conf = float(p[lid])

            if lbl.startswith(("B-", "I-")):
                cur_raw_tag = lbl[2:]
            elif lbl.startswith("S-"):
                cur_raw_tag = None
            else:
                cur_raw_tag = None
            decoded.append((lbl, conf))

        spans: List[ScoredSpan] = []
        cur_pii: Optional[str] = None
        cur_raw: Optional[str] = None
        cur_start = -1
        cur_end = -1
        cur_confs: List[float] = []

        def flush() -> None:
            nonlocal cur_pii, cur_raw, cur_start, cur_end, cur_confs
            if cur_pii and cur_start != -1 and cur_end > cur_start:
                avg_conf = sum(cur_confs) / max(1, len(cur_confs))
                if avg_conf >= 0.40:
                    spans.append((cur_start, cur_end, cur_pii, avg_conf))
            cur_pii = None
            cur_raw = None
            cur_start = -1
            cur_end = -1
            cur_confs = []

        for idx, (lbl, conf) in enumerate(decoded):
            off = offsets[idx]
            if off == (-1, -1):
                continue
            s, e = off

            if lbl.startswith("S-"):
                flush()
                raw_tag = lbl[2:]
                pii_type = _TAG_TO_PII.get(raw_tag)
                if pii_type and conf >= 0.40:
                    spans.append((s, e, pii_type, conf))
            elif lbl.startswith("B-"):
                flush()
                raw_tag = lbl[2:]
                pii_type = _TAG_TO_PII.get(raw_tag)
                if pii_type:
                    cur_pii = pii_type
                    cur_raw = raw_tag
                    cur_start = s
                    cur_end = e
                    cur_confs = [conf]
            elif lbl.startswith("I-"):
                raw_tag = lbl[2:]
                pii_type = _TAG_TO_PII.get(raw_tag)
                if cur_raw == raw_tag and cur_pii == pii_type and cur_end != -1:
                    # 允许英文词间单个空格或紧邻子词继续拼接
                    gap = chunk_text[cur_end:s]
                    if s == cur_end or (len(gap) <= 1 and gap.isspace()):
                        cur_end = e
                        cur_confs.append(conf)
                        continue
                flush()
                if pii_type:
                    cur_pii = pii_type
                    cur_raw = raw_tag
                    cur_start = s
                    cur_end = e
                    cur_confs = [conf]
            else:
                flush()

        flush()
        return tuple(spans)

    def find_scored_spans(
        self,
        text: str,
        min_conf: float = 0.50,
        chunk_size: int = 480,
        overlap: int = 32,
        max_chars: int = 200000,
    ) -> List[ScoredSpan]:
        """执行滑动窗口 NER 推理，返回去重、清洗且含置信度的 (start, end, type, score) 列表。"""
        if not text or not self.session or not _needs_ner(text):
            return []

        scan_src = text if len(text) <= max_chars else text[:max_chars]
        clean_text, map_s, map_e, protected = _build_neutral_context(scan_src)
        n = len(clean_text)
        if n == 0:
            return []

        raw_clean_spans: List[ScoredSpan] = []
        if n <= chunk_size:
            raw_clean_spans.extend(self._infer_chunk_cached(clean_text))
        else:
            step = max(1, chunk_size - overlap)
            pos = 0
            while pos < n:
                chunk = clean_text[pos : pos + chunk_size]
                for cs, ce, ctype, cscore in self._infer_chunk_cached(chunk):
                    raw_clean_spans.append((pos + cs, pos + ce, ctype, cscore))
                if pos + chunk_size >= n:
                    break
                pos += step

        mapped_spans: List[ScoredSpan] = []
        for cs, ce, ctype, cscore in raw_clean_spans:
            if cscore < min_conf:
                continue
            if cs < 0 or ce > n or cs >= ce:
                continue
            # 凡包含已脱敏占位符替身索引的预测一律丢弃（保证二次脱敏幂等）
            if protected and any(idx in protected for idx in range(cs, ce)):
                continue
            orig_s = map_s[cs]
            orig_e = map_e[ce - 1]
            cleaned = _clean_entity_span(scan_src, orig_s, orig_e, ctype, score=cscore)
            if cleaned is None:
                continue
            rs, re_, rtype = cleaned
            mapped_spans.append((rs, re_, rtype, cscore))

        # 滑窗重叠去重：长度优先，其次高置信度，消除包含碎片
        mapped_spans.sort(key=lambda x: (-(x[1] - x[0]), -x[3], x[0]))
        kept: List[ScoredSpan] = []
        for s, e, t, sc in mapped_spans:
            overlapped = False
            for ks, ke, kt, _ in kept:
                if s < ke and e > ks:
                    # 同类型重叠/包含直接丢弃较短低分者；不同类型保留给引擎仲裁
                    if kt == t or (s >= ks and e <= ke):
                        overlapped = True
                        break
            if not overlapped:
                kept.append((s, e, t, sc))

        kept.sort(key=lambda x: (x[0], x[1]))
        return kept

    def find_scored_spans_batch(
        self,
        texts: Sequence[str],
        min_conf: float = 0.50,
        pack_limit: int = 460,
    ) -> Dict[str, List[ScoredSpan]]:
        """批量 NER 推理：把大量短单元格文本按 460 字打包拼接后单遍推理并回映到各条原文。"""
        out: Dict[str, List[ScoredSpan]] = {}
        if not texts or not self.session:
            return out

        short_items: List[str] = []
        long_items: List[str] = []
        seen: set[str] = set()
        for raw in texts:
            if raw in seen:
                continue
            seen.add(raw)
            if not _needs_ner(raw):
                out[raw] = []
            elif len(raw) > 200 or "\n" in raw or "\r" in raw:
                long_items.append(raw)
            else:
                short_items.append(raw)

        for lt in long_items:
            out[lt] = self.find_scored_spans(lt, min_conf=min_conf)

        if not short_items:
            return out

        def _run_pack(lines: List[str]) -> None:
            # 使用“。\n”作为显式句号分隔，避免 WordPiece 跳过纯换行导致相邻单元格语义粘连
            sep = "。\n"
            packed = sep.join(lines) + "。"
            bounds: List[Tuple[int, int, str]] = []
            pos = 0
            for item in lines:
                end = pos + len(item)
                bounds.append((pos, end, item))
                out[item] = []
                pos = end + 2  # len("。\n")
            packed_spans = self.find_scored_spans(packed, min_conf=min_conf, chunk_size=480, overlap=32)
            li = 0
            nb = len(bounds)
            for s, e, t, sc in packed_spans:
                while li < nb and bounds[li][1] <= s:
                    li += 1
                if li >= nb:
                    break
                ls, le, item = bounds[li]
                if s >= ls and e <= le:
                    cleaned = _clean_entity_span(item, s - ls, e - ls, t, score=sc)
                    if cleaned is not None:
                        cs, ce, ct = cleaned
                        out[item].append((cs, ce, ct, sc))

        cur_batch: List[str] = []
        cur_len = 0
        for item in short_items:
            need = len(item) + (2 if cur_batch else 2)
            if cur_batch and cur_len + need > pack_limit:
                _run_pack(cur_batch)
                cur_batch = [item]
                cur_len = len(item)
            else:
                cur_batch.append(item)
                cur_len += need
        if cur_batch:
            _run_pack(cur_batch)

        return out

    def find_spans(
        self,
        text: str,
        min_conf: float = 0.50,
        chunk_size: int = 480,
        overlap: int = 32,
    ) -> List[Span]:
        """兼容旧接口：返回去重后的 (start, end, type) 实体列表。"""
        return [(s, e, t) for s, e, t, _ in self.find_scored_spans(
            text, min_conf=min_conf, chunk_size=chunk_size, overlap=overlap
        )]
