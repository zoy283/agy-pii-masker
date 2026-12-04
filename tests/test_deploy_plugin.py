"""scripts/deploy_plugin.py 白名单部署与升级清理隔离测试。"""

from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.deploy_plugin import deploy_plugin, main as deploy_main


def _build_mock_source(base: Path) -> Path:
    src = base / "repo"
    (src / "agy_plugin" / "ui").mkdir(parents=True)
    (src / "agy_plugin" / "rules").mkdir(parents=True)
    (src / "piimask" / "handlers").mkdir(parents=True)
    (src / "vendor" / "models" / "ner").mkdir(parents=True)
    (src / "desktop" / "ui").mkdir(parents=True)
    (src / "docs").mkdir(parents=True)
    (src / "tests").mkdir(parents=True)
    (src / "scripts" / "dev").mkdir(parents=True)
    (src / "samples").mkdir(parents=True)
    (src / "out").mkdir(parents=True)

    (src / "agy_plugin" / "__init__.py").write_text('"""agy_plugin"""\n', encoding="utf-8")
    (src / "agy_plugin" / "plugin.json").write_text('{"name": "pii-masker"}\n', encoding="utf-8")
    (src / "agy_plugin" / "mcp_config.json").write_text(
        json.dumps(
            {
                "mcpServers": {
                    "pii-masker": {
                        "command": "${PLUGIN_ROOT}/agy_plugin/mcp_server.cmd",
                        "args": [],
                        "env": {
                            "PII_MASKER_APP_HTML": "${PLUGIN_ROOT}/agy_plugin/ui/app.html",
                            "PII_MASKER_DATA_DIR": "${PLUGIN_DATA}",
                        },
                    }
                }
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    (src / "agy_plugin" / "hooks.json").write_text(
        json.dumps(
            {
                "pii-masker": {
                    "PostInvocation": [
                        {"type": "command", "command": "agy_plugin\\post_invoc.cmd", "timeout": 30}
                    ]
                }
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    (src / "agy_plugin" / "mcp_server.py").write_text("# mcp\n", encoding="utf-8")
    (src / "agy_plugin" / "post_invoc.py").write_text("# hook\n", encoding="utf-8")
    (src / "agy_plugin" / "mcp_server.cmd").write_text("@echo off\r\n", encoding="utf-8")
    (src / "agy_plugin" / "post_invoc.cmd").write_text("@echo off\r\n", encoding="utf-8")
    (src / "agy_plugin" / "ui" / "app.html").write_text("<html></html>\n", encoding="utf-8")
    (src / "agy_plugin" / "rules" / "AGENTS.md").write_text("# rules\n", encoding="utf-8")

    (src / "piimask" / "__init__.py").write_text("# core\n", encoding="utf-8")
    (src / "piimask" / "wordlist.py").write_text("# wordlist\n", encoding="utf-8")
    (src / "piimask" / "handlers" / "__init__.py").write_text("# handlers\n", encoding="utf-8")
    (src / "vendor" / "models" / "ner" / "manifest.json").write_text("{}\n", encoding="utf-8")
    (src / "requirements.txt").write_text("python-docx>=1.1.0\n", encoding="utf-8")
    (src / "whitelist.json").write_text('["默认白名单"]\n', encoding="utf-8")
    (src / "blacklist.json").write_text('["默认黑名单"]\n', encoding="utf-8")

    # 非插件白名单内容，绝不应被同步到目标目录
    (src / "desktop" / "main.py").write_text("# desktop\n", encoding="utf-8")
    (src / "desktop" / "ui" / "index.html").write_text("<html>desktop</html>\n", encoding="utf-8")
    (src / "docs" / "roadmap.md").write_text("# docs\n", encoding="utf-8")
    (src / "tests" / "test_dummy.py").write_text("# test\n", encoding="utf-8")
    (src / "scripts" / "sync_plugin.ps1").write_text("# script\n", encoding="utf-8")
    (src / "samples" / "a.txt").write_text("sample\n", encoding="utf-8")
    (src / "out" / "b.txt").write_text("out\n", encoding="utf-8")
    (src / "start_desktop.bat").write_text("@echo off\r\n", encoding="utf-8")
    (src / "start_desktop.sh").write_text("#!/bin/sh\n", encoding="utf-8")
    (src / "requirements-desktop.txt").write_text("pywebview>=5.0\n", encoding="utf-8")
    (src / "pii-mask.cmd").write_text("@echo off\r\n", encoding="utf-8")
    (src / "install.bat").write_text("@echo off\r\n", encoding="utf-8")
    (src / "install.sh").write_text("#!/bin/sh\n", encoding="utf-8")
    return src


class TestDeployPlugin(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_windows_deploy_whitelist_and_manifest_expansion(self) -> None:
        src = _build_mock_source(self.base)
        target = self.base / "target_win"
        data_dir = self.base / "data_win"

        res = deploy_plugin(src, target, data_dir=data_dir, platform="windows")
        self.assertEqual(res["platform"], "windows")

        # 必须产物
        for rel in (
            "plugin.json",
            "mcp_config.json",
            "hooks.json",
            "rules/AGENTS.md",
            "requirements.txt",
            "whitelist.json",
            "blacklist.json",
            "agy_plugin/__init__.py",
            "agy_plugin/mcp_server.py",
            "agy_plugin/post_invoc.py",
            "agy_plugin/mcp_server.cmd",
            "agy_plugin/post_invoc.cmd",
            "agy_plugin/ui/app.html",
            "piimask/__init__.py",
            "piimask/wordlist.py",
            "vendor/models/ner/manifest.json",
        ):
            self.assertTrue((target / rel).is_file(), f"Missing expected deployed file: {rel}")

        # mcp_config.json 模板已彻底展开
        mcp_raw = (target / "mcp_config.json").read_text(encoding="utf-8")
        self.assertNotIn("${PLUGIN_ROOT}", mcp_raw)
        self.assertNotIn("${PLUGIN_DATA}", mcp_raw)
        mcp_cfg = json.loads(mcp_raw)
        srv = mcp_cfg["mcpServers"]["pii-masker"]
        self.assertEqual(srv["command"], f"{target.resolve().as_posix()}/agy_plugin/mcp_server.cmd")
        self.assertEqual(srv["env"]["PII_MASKER_APP_HTML"], f"{target.resolve().as_posix()}/agy_plugin/ui/app.html")
        self.assertEqual(srv["env"]["PII_MASKER_DATA_DIR"], data_dir.resolve().as_posix())

        hooks_cfg = json.loads((target / "hooks.json").read_text(encoding="utf-8"))
        self.assertEqual(hooks_cfg["pii-masker"]["PostInvocation"][0]["command"], "agy_plugin\\post_invoc.cmd")

        # 白名单隔离：禁止拷入的非插件目录与根目录入口文件
        for forbidden in (
            "desktop",
            "docs",
            "tests",
            "scripts",
            "samples",
            "out",
            "start_desktop.bat",
            "start_desktop.sh",
            "requirements-desktop.txt",
            "pii-mask.cmd",
            "install.bat",
            "install.sh",
        ):
            self.assertFalse((target / forbidden).exists(), f"Non-plugin item leaked to target: {forbidden}")

    def test_posix_deploy_generates_venv_python_manifests(self) -> None:
        src = _build_mock_source(self.base)
        target = self.base / "target_posix"
        data_dir = self.base / "data_posix"

        res = deploy_plugin(src, target, data_dir=data_dir, platform="posix")
        self.assertEqual(res["platform"], "posix")
        self.assertFalse((target / "agy_plugin" / "mcp_server.cmd").exists())
        self.assertFalse((target / "agy_plugin" / "post_invoc.cmd").exists())

        mcp_cfg = json.loads((target / "mcp_config.json").read_text(encoding="utf-8"))
        srv = mcp_cfg["mcpServers"]["pii-masker"]
        target_posix = target.resolve().as_posix()
        self.assertEqual(srv["command"], f"{target_posix}/.venv/bin/python")
        self.assertEqual(srv["args"], ["-u", f"{target_posix}/agy_plugin/mcp_server.py"])
        self.assertEqual(srv["env"]["PII_MASKER_APP_HTML"], f"{target_posix}/agy_plugin/ui/app.html")
        self.assertEqual(srv["env"]["PII_MASKER_DATA_DIR"], data_dir.resolve().as_posix())

        hooks_cfg = json.loads((target / "hooks.json").read_text(encoding="utf-8"))
        cmd = hooks_cfg["pii-masker"]["PostInvocation"][0]["command"]
        self.assertIn(f"{target_posix}/.venv/bin/python", cmd)
        self.assertIn(f"{target_posix}/agy_plugin/post_invoc.py", cmd)

    def test_preserves_user_lists_and_cleans_legacy_remnants(self) -> None:
        src = _build_mock_source(self.base)
        target = self.base / "target_upgrade"
        (target / "piimask").mkdir(parents=True)
        (target / "hooks").mkdir(parents=True)
        (target / "ui").mkdir(parents=True)
        (target / "desktop").mkdir(parents=True)
        (target / "docs").mkdir(parents=True)

        # 预置用户词表
        (target / "whitelist.json").write_text('["用户自定义白名单"]\n', encoding="utf-8")
        (target / "blacklist.json").write_text('["用户自定义黑名单"]\n', encoding="utf-8")
        (target / "places.json").write_text('["自定义街道"]\n', encoding="utf-8")

        # 预置历史版本遗留文件
        legacy_files = (
            "piimask/mcp_server.py",
            "piimask/handlers.py",
            "piimask/rules.py",
            "piimask/whitelist.py",
            "piimask/blacklist.py",
            "hooks/post_invoc.py",
            "ui/app.html",
            "mcp_server.cmd",
            "post_invoc.cmd",
            "desktop/main.py",
            "docs/roadmap.md",
            "start_desktop.bat",
            "requirements-desktop.txt",
            "pii-mask.cmd",
        )
        for rel in legacy_files:
            (target / rel).write_text("legacy\n", encoding="utf-8")

        deploy_plugin(src, target, data_dir=self.base / "data_upg", platform="windows")

        self.assertEqual(json.loads((target / "whitelist.json").read_text(encoding="utf-8")), ["用户自定义白名单"])
        self.assertEqual(json.loads((target / "blacklist.json").read_text(encoding="utf-8")), ["用户自定义黑名单"])
        self.assertEqual(json.loads((target / "places.json").read_text(encoding="utf-8")), ["自定义街道"])
        for rel in legacy_files:
            self.assertFalse((target / rel).exists(), f"Legacy file not cleaned: {rel}")
        for old_dir in ("hooks", "ui", "desktop", "docs"):
            self.assertFalse((target / old_dir).exists(), f"Legacy directory not cleaned: {old_dir}")

    def test_dry_run_makes_zero_writes_and_real_cmd_wrappers_are_valid(self) -> None:
        dry_target = self.base / "never_created_target"
        rc = deploy_main(["--source", str(ROOT), "--target", str(dry_target), "--platform", "windows", "--dry-run"])
        self.assertEqual(rc, 0)
        self.assertFalse(dry_target.exists())

        for cmd_name, py_name in (("mcp_server.cmd", "mcp_server.py"), ("post_invoc.cmd", "post_invoc.py")):
            text = (ROOT / "agy_plugin" / cmd_name).read_text(encoding="utf-8")
            self.assertIn('for %%I in ("%~dp0..") do set "ROOT=%%~fI"', text)
            self.assertIn(f"%~dp0{py_name}", text)


if __name__ == "__main__":
    unittest.main()
