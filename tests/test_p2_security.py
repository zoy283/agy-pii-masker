"""P2-2 安全纵深加固测试：作用域隔离、DPAPI 静态加密、热映射续期、内存缓存清理。"""

from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from piimask import segmenter
from piimask.ner import NERDetector
from piimask.restore_service import restore_file_to_dir
from piimask.service import PrivacyService
from piimask.session import get_data_dir, resolve_desktop_data_dir
from piimask.vault import Vault


class TestP2Security(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_workspace_scope_isolation(self) -> None:
        root_data = self.base / "plugin_data"
        with patch.dict(os.environ, {"PII_MASKER_DATA_DIR": str(root_data), "PII_MASKER_WORKSPACE_SCOPE": ""}):
            self.assertEqual(get_data_dir(), root_data)

        with patch.dict(
            os.environ,
            {"PII_MASKER_DATA_DIR": str(root_data), "PII_MASKER_WORKSPACE_SCOPE": str(self.base / "projA")},
        ):
            dir_a = get_data_dir()
            dsk_a = resolve_desktop_data_dir()

        with patch.dict(
            os.environ,
            {"PII_MASKER_DATA_DIR": str(root_data), "PII_MASKER_WORKSPACE_SCOPE": str(self.base / "projB")},
        ):
            dir_b = get_data_dir()

        self.assertEqual(dir_a, dsk_a)
        self.assertNotEqual(dir_a, dir_b)
        self.assertNotEqual(dir_a, root_data)
        self.assertEqual(dir_a.parent.name, "scopes")
        self.assertEqual(dir_b.parent.name, "scopes")

    @unittest.skipUnless(sys.platform == "win32", "Windows DPAPI test")
    def test_windows_dpapi_vault_encryption_and_transparent_load(self) -> None:
        vp = self.base / "vault.json"
        v = Vault()
        tok = v.get_or_create("NAME", "欧阳绝密人物")
        v.get_or_create("PHONE", "13899998888")

        with patch.dict(os.environ, {"PII_MASKER_ENCRYPT_VAULT": "1"}):
            v.save(str(vp))

        raw_text = vp.read_text(encoding="utf-8")
        self.assertNotIn("欧阳绝密人物", raw_text)
        self.assertNotIn("13899998888", raw_text)
        envelope = json.loads(raw_text)
        self.assertEqual(envelope.get("encrypted"), "win32-dpapi")
        self.assertTrue(envelope.get("payload"))

        # 即使未设置环境变量，Vault.load 也能透明解密，并在再次保存时保持加密态
        with patch.dict(os.environ, {"PII_MASKER_ENCRYPT_VAULT": ""}):
            loaded = Vault.load_locked(vp)
            self.assertEqual(loaded.value_of(tok), "欧阳绝密人物")
            loaded.get_or_create("ORG", "加密测试科技有限公司")
            loaded.save(str(vp))

        raw_text2 = vp.read_text(encoding="utf-8")
        self.assertNotIn("加密测试科技有限公司", raw_text2)
        self.assertEqual(json.loads(raw_text2).get("encrypted"), "win32-dpapi")

    def test_restore_renews_last_used_against_ttl_prune(self) -> None:
        vp = self.base / "vault.json"
        restored_dir = self.base / "restored"
        old_ts = (datetime.now() - timedelta(days=60)).isoformat(timespec="seconds")

        v = Vault()
        hot_tok = v.get_or_create("NAME", "高频活跃人员")
        cold_tok = v.get_or_create("NAME", "沉睡过期人员")
        for e in v.entries:
            e["last_used"] = old_ts
        v.save(str(vp))

        masked_file = self.base / "report.txt"
        masked_file.write_text(f"负责人：{hot_tok}", encoding="utf-8")

        loaded = Vault.load_locked(vp)
        info = restore_file_to_dir(
            masked_file,
            loaded,
            restored_dir,
            overwrite=True,
            vault_path=vp,
        )
        self.assertEqual(info["restoredCount"], 1)

        reloaded = Vault.load_locked(vp)
        rm_entries, _ = reloaded.prune_stale(max_age_days=30)
        self.assertEqual(rm_entries, 1)
        self.assertIsNotNone(reloaded.value_of(hot_tok))
        self.assertIsNone(reloaded.value_of(cold_tok))

    def test_clear_memory_caches_and_mask_files_cleanup(self) -> None:
        segmenter.tokenize_with_offsets("这是一段包含张三和杭州测试科技有限公司的敏感文本")
        self.assertGreater(segmenter.tokenize_with_offsets.cache_info().currsize, 0)

        svc = PrivacyService(data_dir=self.base / "svc_data")
        src = self.base / "sample.txt"
        src.write_text("联系人：李四，手机13800138000", encoding="utf-8")
        svc.mask_files([src])

        self.assertEqual(segmenter.tokenize_with_offsets.cache_info().currsize, 0)
        self.assertEqual(NERDetector._infer_chunk_cached.cache_info().currsize, 0)


if __name__ == "__main__":
    unittest.main()
