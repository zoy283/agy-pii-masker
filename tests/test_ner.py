"""NER 模块功能与端到端脱敏/还原验收测试。"""

import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from piimask.ner import BertCharTokenizer, NERDetector, is_ner_available
from piimask.vault import Vault
from piimask.engine import Masker
from piimask import rules


class TestNER(unittest.TestCase):
    def setUp(self):
        self.assertTrue(is_ner_available(), "NER 模型或环境未就绪")
        self.detector = NERDetector.get_instance()
        self.assertIsNotNone(self.detector)

    def test_bare_names_recognition(self):
        """测试无前缀/无称谓的纯裸姓名识别。"""
        text = "在昨天的例会上，张伟当场提出反对，而李强则表示赞同。"
        spans = self.detector.find_spans(text)
        entities = [(text[s:e], t) for s, e, t in spans]
        names = [val for val, t in entities if t == "NAME"]
        self.assertIn("张伟", names)
        self.assertIn("李强", names)

    def test_free_org_recognition(self):
        """测试无标准'有限公司'后缀的自由机构/品牌识别。"""
        text = "阿里巴巴和腾讯在杭州签署了新的云计算战略合作意向书。"
        spans = self.detector.find_spans(text)
        entities = [(text[s:e], t) for s, e, t in spans]
        orgs = [val for val, t in entities if t == "ORG"]
        self.assertTrue(any("阿里巴巴" in org for org in orgs))
        self.assertTrue(any("腾讯" in org for org in orgs))

    def test_token_protection(self):
        """测试已存在的占位符不会被 NER 再次识别或拆散。"""
        text = "已完成脱敏：[[NAME_1]] 与 [[NAME_2]] 前往 [[PLACE_1]] 考察。"
        spans = self.detector.find_spans(text)
        # 不应命中已是 token 的片段
        for s, e, t in spans:
            val = text[s:e]
            self.assertFalse(val.startswith("[[") and val.endswith("]]"))

    def test_mask_and_restore_with_ner(self):
        """测试开启 --ner 时端到端脱敏与还原一致性。"""
        vault = Vault()
        # 纯规则无法识别“刘晓庆”和“王铁柱”（没有前缀标签词）
        raw = "会后刘晓庆与王铁柱一起离开了办公室。"
        
        # 1) 未开启 NER 时
        masker_no_ner = Masker(vault, use_ner=False)
        res_no_ner = masker_no_ner.mask_text(raw)
        self.assertEqual(res_no_ner.text, raw)  # 纯规则无法捕获，原样输出

        # 2) 开启 NER 时
        masker_with_ner = Masker(vault, use_ner=True)
        res_ner = masker_with_ner.mask_text(raw)
        masked_text = res_ner.text
        self.assertNotEqual(masked_text, raw)
        self.assertIn("[[NAME_", masked_text)

        # 3) 还原测试
        restored = masker_with_ner.restore_text(masked_text)
        self.assertEqual(restored, raw, "经 NER 脱敏的文本还原后应与原文完全一致")

    def test_secondary_audit(self):
        """测试二次审查（audit_ner_entities）能够发现未脱敏的裸实体。"""
        vault = Vault()
        masker = Masker(vault, use_ner=False, audit_ner=True)
        text = "客户手机 13800138000，经办人是张伟，另外李四也参与了审核。"
        # mask 只脱敏手机和带标签的张伟
        res = masker.mask_text(text)
        # 对脱敏产物执行二次审查
        alerts = masker.audit_ner_entities(res.text)
        # 裸实体李四应当被二次审查捕获
        alert_texts = [val for t, val in alerts]
        self.assertIn("李四", alert_texts)

    def test_parse_selection(self):
        """测试用户交互输入的单选、多选、连续、全选与跳过解析。"""
        from piimask.cli import parse_selection

        max_n = 10
        # 单选
        self.assertEqual(parse_selection("3", max_n), [3])
        # 多选（英文逗号、空格、中文逗号）
        self.assertEqual(parse_selection("1, 3, 5", max_n), [1, 3, 5])
        self.assertEqual(parse_selection("1 3 5", max_n), [1, 3, 5])
        self.assertEqual(parse_selection("1，3，5", max_n), [1, 3, 5])
        # 连续区间（横杠、波浪号）
        self.assertEqual(parse_selection("2-5", max_n), [2, 3, 4, 5])
        self.assertEqual(parse_selection("2~4", max_n), [2, 3, 4])
        # 混合选择
        self.assertEqual(parse_selection("1, 3-5, 8", max_n), [1, 3, 4, 5, 8])
        # 全选
        self.assertEqual(parse_selection("a", max_n), list(range(1, 11)))
        self.assertEqual(parse_selection("all", max_n), list(range(1, 11)))
        self.assertEqual(parse_selection("*", max_n), list(range(1, 11)))
        self.assertEqual(parse_selection("全选", max_n), list(range(1, 11)))
        # 跳过 / 不选
        self.assertEqual(parse_selection("", max_n), [])
        self.assertEqual(parse_selection("n", max_n), [])
        self.assertEqual(parse_selection("q", max_n), [])
        # 非法输入与越界
        self.assertIsNone(parse_selection("0", max_n))
        self.assertIsNone(parse_selection("11", max_n))
        self.assertIsNone(parse_selection("abc", max_n))

    def test_selective_literal_masking(self):
        """测试用户精选部分实体进行脱敏时，只脱选中的实体，未选中的不受影响。"""
        from piimask.rules import make_literal_finders

        vault = Vault()
        raw = "管理组和刘晓庆在腾讯北京总部进行了交流。"
        # 假设小模型发现了 [("ORG", "管理组"), ("NAME", "刘晓庆"), ("ORG", "腾讯")]
        # 用户只选了 [("NAME", "刘晓庆")]，没选管理组和腾讯
        selected = [("NAME", "刘晓庆")]
        finders = make_literal_finders(selected)

        masker = Masker(vault, extra_rules=finders, use_ner=False)
        res = masker.mask_text(raw)

        # 选中的被脱敏
        self.assertIn("[[NAME_1]]", res.text)
        self.assertNotIn("刘晓庆", res.text)
        # 未选中的完好保留
        self.assertIn("管理组", res.text)
        self.assertIn("腾讯", res.text)

        # 100% 完整还原测试
        restored = masker.restore_text(res.text)
        self.assertEqual(restored, raw)

    def test_wordpiece_english_no_hallucination(self):
        """测试 WordPiece 分词下纯英文技术文本与系统日志不产生 NER 幻觉误报。"""
        samples = [
            "admin@dev.local",
            "login failed from 192.168.1.1",
            "Python 3.12.4",
            "OpenAI API key",
        ]
        for text in samples:
            spans = self.detector.find_spans(text, min_conf=0.50)
            bad = [text[s:e] for s, e, t in spans if t in ("NAME", "ADDRESS", "PLACE")]
            self.assertEqual(bad, [], f"不应在英文日志 {text!r} 中误检 {bad}")

    def test_adjacent_entities_splitting(self):
        """测试紧邻同类人名实体（无顿号分隔）能够被正确拆分为独立实体。"""
        text = "出席人员有张伟李强王芳赵敏。"
        spans = self.detector.find_spans(text, min_conf=0.50)
        names = [text[s:e] for s, e, t in spans if t == "NAME"]
        self.assertEqual(names, ["张伟", "李强", "王芳", "赵敏"])

    def test_three_tier_arbitration_and_single_pass_audit(self):
        """测试三态置信度仲裁与单遍 audit_ner_entities（不重复调用 ONNX 推理）。"""
        from unittest.mock import patch

        vault = Vault()
        raw = "张伟与李四前往腾讯总部。"
        # 构造一个高置信和一个中置信返回
        fake_scored = [
            (0, 2, "NAME", 0.92),   # Tier 1 >= 0.78 自动脱敏
            (3, 5, "NAME", 0.65),   # Tier 2 [0.50, 0.78) 进入审查告警
            (7, 9, "ORG", 0.85),    # Tier 1 >= 0.78 自动脱敏
        ]
        masker = Masker(
            vault,
            use_ner=True,
            audit_ner=True,
            whitelist=set(),
            blacklist=set(),
            ner_auto_threshold=0.78,
            ner_review_threshold=0.50,
        )
        with patch.object(self.detector, "find_scored_spans", return_value=fake_scored) as m_scored, \
             patch.object(self.detector, "find_spans", side_effect=AssertionError("不应触发二次 find_spans 推理")):
            res = masker.mask_text(raw)
            self.assertIn("[[NAME_1]]", res.text)
            self.assertIn("[[ORG_1]]", res.text)
            self.assertNotIn("张伟", res.text)
            self.assertIn("李四", res.text)  # 中置信暂不自动脱敏
            alerts = masker.audit_ner_entities(res.text)
            self.assertEqual(alerts, [("NAME", "李四")])
            self.assertEqual(m_scored.call_count, 1)
            # 已被消费后再次调用审计应不再命中（无重复推理）
            self.assertEqual(masker.audit_ner_entities(res.text), [])

    def test_high_conf_split_chinese_name_not_dropped(self):
        """高置信度 NER 命中的姓氏开头 2~3 字中文人名，被 jieba 拆成多段非 nr 词性时应放行；单 token 词仍拦截。"""
        vault = Vault()
        masker = Masker(vault, use_ner=True, whitelist=set(), blacklist=set())
        res = masker.mask_text("郑义美")
        self.assertEqual(res.text, "[[NAME_1]]")
        self.assertEqual(masker.restore_text(res.text), "郑义美")

        from piimask.ner import _clean_entity_span

        self.assertEqual(_clean_entity_span("郑义美", 0, 3, "NAME", score=0.82), (0, 3, "NAME"))
        self.assertIsNone(_clean_entity_span("郑义美", 0, 3, "NAME", score=0.70))
        self.assertIsNone(_clean_entity_span("郑重", 0, 2, "NAME", score=0.95))
        self.assertIsNone(_clean_entity_span("黄金", 0, 2, "NAME", score=0.95))
        self.assertIsNone(_clean_entity_span("高明", 0, 2, "NAME", score=0.95))


if __name__ == "__main__":
    unittest.main()
