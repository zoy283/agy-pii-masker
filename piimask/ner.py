"""轻量级中文 NER（命名实体识别）推理模块。

基于 ONNX Runtime + 量化 MiniBERT 模型，专用于捕捉自由叙述语境中的：
1. 裸姓名（PER -> NAME，如“张伟委托李四处理……”）
2. 自由机构名（ORG -> ORG，如“腾讯与大疆达成合作……”）
3. 地名/行政区（LOC -> PLACE，如“前往诸暨考察……”）

特点：
- 零 heavy 依赖（仅依赖 onnxruntime，无需 PyTorch / Transformers）
- 内置轻量字符级分词与精确偏移回溯（Offset Mapping）
- 自动滑动窗口分块（支持任意长篇大文档）
- 优雅降级：若未安装 onnxruntime 或缺少模型权重，自动回退到纯规则模式，绝不阻断主流程。
"""

from __future__ import annotations

import json
import math
import os
import re
from pathlib import Path
from typing import List, Optional, Sequence, Tuple

Span = Tuple[int, int, str]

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


def is_ner_available() -> bool:
    """检查 NER 深度学习引擎所需的环境和模型权重是否完备。"""
    return bool(_HAS_ORT and ONNX_FILE.exists() and VOCAB_FILE.exists())


class BertCharTokenizer:
    """专为中文 NER 设计的轻量级字符级分词器。

    精确记录每一个 token 在原字符串中的字符起止偏移 (start_char, end_char)，
    确保模型输出的标签能够 1:1 无损映射回原文档中的物理位置。
    """

    def __init__(self, vocab_path: str | Path) -> None:
        self.vocab: dict[str, int] = {}
        self.inv_vocab: dict[int, str] = {}
        with open(vocab_path, "r", encoding="utf-8") as f:
            for idx, line in enumerate(f):
                token = line.strip()
                self.vocab[token] = idx
                self.inv_vocab[idx] = token
        self.unk_id = self.vocab.get("[UNK]", 100)
        self.cls_id = self.vocab.get("[CLS]", 101)
        self.sep_id = self.vocab.get("[SEP]", 102)
        self.pad_id = self.vocab.get("[PAD]", 0)

    def encode(
        self, text: str, max_length: int = 512
    ) -> Tuple[List[int], List[int], List[int], List[Tuple[int, int]]]:
        """将单段文本分词，返回 (input_ids, attention_mask, token_type_ids, offsets)。

        offsets 中的元素为 (start, end)，特殊 token 如 [CLS] / [SEP] 对应 (-1, -1)。
        """
        token_ids = [self.cls_id]
        offsets: List[Tuple[int, int]] = [(-1, -1)]

        for i, ch in enumerate(text):
            if len(token_ids) >= max_length - 1:
                break
            # 统一转小写匹配词表
            ch_lower = ch.lower()
            if ch_lower in self.vocab:
                tid = self.vocab[ch_lower]
            elif ch in self.vocab:
                tid = self.vocab[ch]
            else:
                tid = self.unk_id
            token_ids.append(tid)
            offsets.append((i, i + 1))

        token_ids.append(self.sep_id)
        offsets.append((-1, -1))

        attn_mask = [1] * len(token_ids)
        token_type_ids = [0] * len(token_ids)
        return token_ids, attn_mask, token_type_ids, offsets


class NERDetector:
    """中文命名实体识别器（单例 / 懒加载）。"""

    _instance: Optional[NERDetector] = None

    def __init__(self, model_dir: Optional[Path] = None) -> None:
        self.model_dir = model_dir or DEFAULT_MODEL_DIR
        self.onnx_path = self.model_dir / "model_quantized.onnx"
        self.vocab_path = self.model_dir / "vocab.txt"
        self.config_path = self.model_dir / "config.json"

        self.session: Optional[ort.InferenceSession] = None
        self.tokenizer: Optional[BertCharTokenizer] = None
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
        self.label_map = {
            "PER": "NAME",
            "ORG": "ORG",
            "LOC": "PLACE",
        }

    @classmethod
    def get_instance(cls) -> Optional[NERDetector]:
        if not is_ner_available():
            return None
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
            # 配置 CPU 推理线程
            opts = ort.SessionOptions()
            opts.intra_op_num_threads = 2
            opts.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
            self.session = ort.InferenceSession(str(self.onnx_path), sess_options=opts)
            self.tokenizer = BertCharTokenizer(self.vocab_path)
            if self.config_path.exists():
                try:
                    with open(self.config_path, "r", encoding="utf-8") as f:
                        cfg = json.load(f)
                        id2lbl = cfg.get("id2label")
                        if id2lbl:
                            self.id2label = {int(k): v for k, v in id2lbl.items()}
                except Exception:
                    pass
            return True
        except Exception:
            self.session = None
            return False

    def _predict_chunk(
        self, chunk_text: str, offset_delta: int, min_conf: float = 0.50
    ) -> List[Span]:
        """对单个不超过 500 字的切片执行推理，返回全局绝对坐标的 (start, end, type)。"""
        if not self.session or not self.tokenizer:
            return []

        input_ids, attn_mask, token_type_ids, offsets = self.tokenizer.encode(chunk_text, max_length=512)
        if len(input_ids) <= 2:
            return []

        inp = {
            "input_ids": np.array([input_ids], dtype=np.int64),
            "attention_mask": np.array([attn_mask], dtype=np.int64),
            "token_type_ids": np.array([token_type_ids], dtype=np.int64),
        }

        logits = self.session.run(None, inp)[0][0]  # shape: [seq_len, num_classes]

        # Softmax 概率
        exp_logits = np.exp(logits - np.max(logits, axis=-1, keepdims=True))
        probs = exp_logits / np.sum(exp_logits, axis=-1, keepdims=True)

        # 转移平滑解码：修复小模型在连续实体内部出现的跨类别抖动（如 B-ORG 紧跟 I-PER）
        label2id = {v: k for k, v in self.id2label.items()}
        decoded_labels: List[Tuple[str, float]] = []
        cur_entity: Optional[str] = None

        for idx, off in enumerate(offsets):
            if off == (-1, -1):
                decoded_labels.append(("O", 1.0))
                continue
            p = probs[idx]
            best_id = int(np.argmax(p))
            lbl = self.id2label.get(best_id, "O")
            conf = float(p[best_id])

            if cur_entity and lbl != "O":
                legal_i = f"I-{cur_entity}"
                lid = label2id.get(legal_i)
                if lbl.startswith("I-") and lbl[2:] != cur_entity:
                    if lid is not None and (lid in np.argsort(p)[-2:] or p[lid] > 0.20):
                        lbl = legal_i
                        conf = float(p[lid])
                elif lbl == f"B-{cur_entity}":
                    lbl = legal_i
                    if lid is not None:
                        conf = float(p[lid])

            if lbl.startswith("B-"):
                cur_entity = lbl[2:]
            elif lbl.startswith("I-"):
                cur_entity = lbl[2:]
            elif lbl == "O":
                cur_entity = None
            decoded_labels.append((lbl, conf))

        spans: List[Span] = []
        cur_type: Optional[str] = None
        cur_start: int = -1
        cur_end: int = -1
        cur_confs: List[float] = []

        def flush():
            nonlocal cur_type, cur_start, cur_end, cur_confs
            if cur_type and cur_start != -1 and cur_end > cur_start:
                avg_conf = sum(cur_confs) / max(1, len(cur_confs))
                if avg_conf >= min_conf:
                    mapped_type = self.label_map.get(cur_type, cur_type)
                    val = chunk_text[cur_start:cur_end].strip()
                    if len(val) >= 2:
                        spans.append((cur_start + offset_delta, cur_end + offset_delta, mapped_type))
            cur_type = None
            cur_start = -1
            cur_end = -1
            cur_confs = []

        for idx, (lbl, conf) in enumerate(decoded_labels):
            off = offsets[idx]
            if off == (-1, -1):
                continue
            s, e = off

            if lbl.startswith("B-"):
                flush()
                tag = lbl[2:]
                if tag in self.label_map:
                    cur_type = tag
                    cur_start = s
                    cur_end = e
                    cur_confs = [conf]
            elif lbl.startswith("I-"):
                tag = lbl[2:]
                if cur_type == tag and cur_end == s:
                    cur_end = e
                    cur_confs.append(conf)
                else:
                    flush()
                    if tag in self.label_map:
                        cur_type = tag
                        cur_start = s
                        cur_end = e
                        cur_confs = [conf]
            else:
                flush()

        flush()
        return spans

    def find_spans(
        self,
        text: str,
        min_conf: float = 0.50,
        chunk_size: int = 400,
        overlap: int = 50,
    ) -> List[Span]:
        """对任意长度文本执行滑动窗口 NER 推理，返回去重后的 (start, end, type) 实体列表。

        自动保护已有占位符 [[TOKEN_1]]，避免 NER 模型识别其内容。
        """
        if not text or not self.session:
            return []

        # 预处理：将已有的 [[..._...]] 占位符用等长空格掩盖，防止模型识别
        token_pattern = re.compile(r"\[\[\s*[A-Za-z0-9_]+\s*\]\]")
        masked_chars = list(text)
        for m in token_pattern.finditer(text):
            st, en = m.span()
            masked_chars[st:en] = " " * (en - st)
        scan_text = "".join(masked_chars)

        n = len(scan_text)
        all_spans: List[Span] = []

        if n <= chunk_size:
            all_spans.extend(self._predict_chunk(scan_text, 0, min_conf=min_conf))
        else:
            step = chunk_size - overlap
            pos = 0
            while pos < n:
                chunk = scan_text[pos : pos + chunk_size]
                chunk_spans = self._predict_chunk(chunk, pos, min_conf=min_conf)
                all_spans.extend(chunk_spans)
                if pos + chunk_size >= n:
                    break
                pos += step

        # 去重与边界对齐
        seen = set()
        unique_spans: List[Span] = []
        for s, e, t in sorted(all_spans, key=lambda x: (x[0], x[1])):
            key = (s, e, t)
            if key not in seen:
                seen.add(key)
                unique_spans.append((s, e, t))

        return unique_spans
