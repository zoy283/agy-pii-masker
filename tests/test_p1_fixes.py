"""P1 阶段演进回归测试（对应 docs/roadmap.md P1-1 ~ P1-3）。"""

from __future__ import annotations

import base64
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from piimask import mcp_server
from piimask.blacklist import load_blacklist
from piimask.whitelist import add_word as wl_add, load_whitelist, remove_word as wl_remove


class TestP1Fixes(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    # ------------------------------------------------------------------
    # P1-1: wordlist 统一、whitelist 环境变量、MCP 黑名单与原子脱敏、UI 零 innerHTML
    # ------------------------------------------------------------------
    def test_p1_1_whitelist_env_and_mcp_blacklist_and_ui_security(self) -> None:
        wl_path = self.base / "wl.json"
        bl_path = self.base / "bl.json"
        data_dir = self.base / "mcp_data"
        data_dir.mkdir(parents=True)

        env = {
            "PII_MASKER_WHITELIST_PATH": str(wl_path),
            "PII_MASKER_BLACKLIST_PATH": str(bl_path),
            "PII_MASKER_DATA_DIR": str(data_dir),
        }
        with patch.dict(os.environ, env):
            self.assertTrue(wl_add("放行词A"))
            self.assertEqual(load_whitelist(), {"放行词A"})
            self.assertTrue(wl_remove("放行词A"))
            self.assertEqual(load_whitelist(), set())

            res_add = mcp_server._handle_tool_call("app_blacklist_add", {"word": "绝密代号Alpha"})
            self.assertFalse(res_add["isError"])
            self.assertEqual(res_add["structuredContent"]["blacklist"], ["绝密代号Alpha"])
            self.assertEqual(load_blacklist(), {"绝密代号Alpha"})

            state_res = mcp_server._handle_tool_call("app_get_state", {})
            self.assertEqual(state_res["structuredContent"]["blacklist"], ["绝密代号Alpha"])

            raw_bytes = "请核查 绝密代号Alpha 的进度。".encode("utf-8")
            up_res = mcp_server._handle_tool_call(
                "app_mask_upload",
                {
                    "filename": "note.txt",
                    "content_base64": base64.b64encode(raw_bytes).decode("ascii"),
                },
            )
            self.assertFalse(up_res["isError"])
            masked_path = Path(up_res["structuredContent"]["file"]["maskedPath"])
            masked_text = masked_path.read_text(encoding="utf-8")
            self.assertIn("[[CUSTOM_1]]", masked_text)
            self.assertNotIn("绝密代号Alpha", masked_text)

            res_rm = mcp_server._handle_tool_call("app_blacklist_remove", {"word": "绝密代号Alpha"})
            self.assertEqual(res_rm["structuredContent"]["blacklist"], [])

        ui_html = (ROOT / "ui" / "app.html").read_text(encoding="utf-8")
        self.assertNotIn("innerHTML", ui_html)
        self.assertIn("app_blacklist_add", ui_html)
        self.assertIn("app_blacklist_remove", ui_html)
        self.assertIn('id="blForm"', ui_html)


if __name__ == "__main__":
    unittest.main()
