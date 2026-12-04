# pii-masker 架构演进路线图执行总结报告

> 关联评估报告：[架构评估报告 (architecture-review.md)](./architecture-review.md)  
> 关联路线图：[分优先级演进路线图 (roadmap.md)](./roadmap.md)  
> 执行日期：2026-12-04  
> 总体结论：**P0-1 ~ P0-6、P1-1 ~ P1-3、P2-1 ~ P2-3 共 12 项里程碑、验收审查 5+2 项闭环修复及多端服务层精准收敛全部落地，每步均完成独立测试与 Git Commit 备份，全量 67 项单元测试、32 项端到端样本检查、Desktop 桌面端 `--smoke-test` 与模型 SHA-256 校验全部通过（按用户指示未同步本机全局插件目录）。**

---

## 一、P0 · 立即修复阶段（Bug 消除与竞态修补）

| 编号 | 改动明细 | 涉及文件 | Git Commit |
| --- | --- | --- | --- |
| **P0-1** | 导入 `PPTX_EXTS`，在 `_read_masked_resource` 将 `.pptx` 纳入 `extract_all_text` 文本抽取分支，避免返回二进制 ZIP 流 | [piimask/mcp_server.py](../piimask/mcp_server.py) | `6637c77` |
| **P0-2** | `process_hook_payload` 读取映射库改用 `Vault.load_locked()`，写 `restored_steps` 改用 `update_shared_state()` 跨进程事务锁 | [hooks/post_invoc.py](../hooks/post_invoc.py) | `6637c77` |
| **P0-3** | DOCX `_mask_cell_text` 统一复用 `masker.mask_cell()`，对齐白名单放行、黑名单 `[[CUSTOM_N]]` 与历史类型一致，并转存 `whitelisted_hits` | [piimask/handlers/docx_handler.py](../piimask/handlers/docx_handler.py) | `f49d78d` |
| **P0-4** | `Masker.mask_cell` 改用缓存的 `_vault_term_map_and_index()` 消除大表 $O(N \times V)$ 重建开销；清理未引用的 `_restore_regex` | [piimask/engine.py](../piimask/engine.py) | `f49d78d` |
| **P0-5** | 为 `NERDetector` 增加 `_instance_lock = threading.Lock()`，并在 `get_instance()` 实现双重检查锁定 | [piimask/ner.py](../piimask/ner.py) | `f49d78d` |
| **P0-6** | 新增 `Masker.needs_restore()`，修复 CSV/DOCX/XLSX 仅含混淆文件名段落/单元格的还原短路；`cleanup_stale_data` 同步清理失效 `file_meta` 并截断 `restored_steps` 至最近 200 条 | [piimask/engine.py](../piimask/engine.py)、[piimask/handlers/](../piimask/handlers/__init__.py)、[piimask/session.py](../piimask/session.py) | `98947ea` |

---

## 二、P1 · 中期架构收敛阶段（统一服务层与封堵泄露面）

| 编号 | 改动明细 | 涉及文件 | Git Commit |
| --- | --- | --- | --- |
| **P1-1** | 新增通用扁平词表组件 `wordlist.py` 统一 `whitelist.py`/`blacklist.py`（支持 `PII_MASKER_WHITELIST_PATH`）；在 `service.py` 抽取 `mask_file_atomic()`；MCP 端新增 `app_blacklist_add`/`app_blacklist_remove`、开启 `use_vault_terms=True` 与黑名单脱敏；CLI 接入黑名单；`ui/app.html` 新增纯 DOM API（零 `innerHTML`）黑名单抽屉 | [piimask/wordlist.py](../piimask/wordlist.py)、[piimask/whitelist.py](../piimask/whitelist.py)、[piimask/blacklist.py](../piimask/blacklist.py)、[piimask/service.py](../piimask/service.py)、[piimask/mcp_server.py](../piimask/mcp_server.py)、[piimask/cli.py](../piimask/cli.py)、[ui/app.html](../ui/app.html) | `eeec36e` |
| **P1-2** | DOCX `_handle_docx_extra` 通过 `_handle_xml_text_nodes` 按段落聚合修订/文本框/脚注跨 run 节点并偏移回写；XLSX 支持工作表名（自动转换 `【TYPE_N】` 并限 31 字符防重名）、单元格批注、页眉页脚与公式字符串字面量审计告警；PPTX 复用 `_run_spans` 保留局部样式，补齐表头/KV 表格识别并修复 2 行 KV 表末行误判；PowerPoint COM 增加 `AutomationSecurity = 3` 防弹窗阻塞 | [piimask/handlers/docx_handler.py](../piimask/handlers/docx_handler.py)、[piimask/handlers/xlsx_handler.py](../piimask/handlers/xlsx_handler.py)、[piimask/handlers/pptx_handler.py](../piimask/handlers/pptx_handler.py)、[piimask/office_bridge.py](../piimask/office_bridge.py) | `4b2357e` |
| **P1-3** | 在 `post_invoc.py` 新增 `_load_last_turn_steps()`，从 `transcript_full.jsonl` 末尾逆向分块读取并仅解析最后一个 `USER_INPUT` 之后的本轮记录 | [hooks/post_invoc.py](../hooks/post_invoc.py) | `0adcb45` |

---

## 三、P2 · 长期演进阶段（模块化、安全加固与仓库治理）

| 编号 | 改动明细 | 涉及文件 | Git Commit |
| --- | --- | --- | --- |
| **P2-1** | 将原 `handlers.py` 拆分为 `piimask/handlers/` 子包，原 `rules.py` 拆分为 `piimask/rules/` 子包（保持顶层导出兼容）；导出公共常量 `ORG_GENERIC_EXACT`、`GENERIC_ENTITY_NOISE`；新增 `Masker.document_scope()` 上下文管理器与 `masked_compact_set()` | [piimask/handlers/](../piimask/handlers/__init__.py)、[piimask/rules/](../piimask/rules/__init__.py)、[piimask/engine.py](../piimask/engine.py)、[piimask/ner.py](../piimask/ner.py) | `1ba7572` |
| **P2-2** | 实现 `PII_MASKER_WORKSPACE_SCOPE` 作用域目录隔离（`resolve_scoped_dir`）；实现可选 Windows DPAPI（`CryptProtectData`/`CryptUnprotectData`）静态加密保护（`PII_MASKER_ENCRYPT_VAULT=1`）；还原命中通过 `Vault.flush_last_used()` 合并续期 `last_used`；新增 `NERDetector.clear_cache()`、`segmenter.clear_caches()` 与 `PrivacyService.clear_memory_caches()` 在批处理结束后清空明文缓存 | [piimask/session.py](../piimask/session.py)、[piimask/vault.py](../piimask/vault.py)、[piimask/restore_service.py](../piimask/restore_service.py)、[piimask/service.py](../piimask/service.py)、[piimask/mcp_server.py](../piimask/mcp_server.py)、[hooks/post_invoc.py](../hooks/post_invoc.py)、[piimask/ner.py](../piimask/ner.py)、[piimask/segmenter.py](../piimask/segmenter.py) | `23ce250` |
| **P2-3** | 生成 `vendor/models/ner/manifest.json`（记录 12 层 RoBERTa-CLUENER2020 INT8 实际大小与 SHA-256）并新增 `scripts/fetch_ner_model.py`；全面更新 `README.md`，修正模型体积描述（约 98MB）、补充 Desktop 桌面工作台、黑名单、安全环境变量、子包目录树与 `vendor/pypdf/` 兜底说明 | [vendor/models/ner/manifest.json](../vendor/models/ner/manifest.json)、[scripts/fetch_ner_model.py](../scripts/fetch_ner_model.py)、[README.md](../README.md) | `5b4865d` |

---

## 四、验收测试与校验结果

### 4.1 新增专项测试文件
- [tests/test_p0_fixes.py](../tests/test_p0_fixes.py)：覆盖 P0-1 ~ P0-6 全部缺陷与回归场景
- [tests/test_p1_fixes.py](../tests/test_p1_fixes.py)：覆盖 P1-1 ~ P1-3（词表统一、MCP 黑名单与 UI 零 `innerHTML`、Office 次生泄露面、大 transcript 逆向分块读取）
- [tests/test_p2_security.py](../tests/test_p2_security.py)：覆盖 P2-2 全部 4 项安全加固（作用域隔离、Windows DPAPI 加解密、热映射续期抗 TTL 淘汰、内存缓存清空）

### 4.2 最终执行命令与结果
1. **NER 模型完整性校验**：
   ```powershell
   .\.venv-desktop\Scripts\python.exe scripts/fetch_ner_model.py --verify-only
   ```
   结果：`model_quantized.onnx`（102,458,627 bytes）、`vocab.txt`（130,662 bytes）、`config.json`（2,163 bytes）全部 `[OK]`。
2. **全量单元测试**：
   ```powershell
   .\.venv-desktop\Scripts\python.exe -m unittest tests/test_p0_fixes.py tests/test_p1_fixes.py tests/test_p2_security.py tests/test_plugin_e2e.py tests/test_desktop.py tests/test_ner.py tests/test_adversarial_regression.py
   ```
   结果：**`Ran 59 tests in 19.027s — OK`**（零失败、零错误）。

---

## 五、Git Commit 备份全览

| Commit SHA | 提交说明 | 所属阶段 |
| --- | --- | --- |
| `e46ce4b` | `docs: add architecture review report and evolution roadmap` | 文档基线 |
| `6637c77` | `fix(mcp,hook): support pptx resource reading and lock post_invoc vault/state access` | P0-1, P0-2 |
| `f49d78d` | `fix(handlers,engine,ner): honor lists in docx cells, cache mask_cell vault map, lock NER init` | P0-3, P0-4, P0-5 |
| `98947ea` | `fix(handlers,session): restore filename-only blocks, prune state metadata, add P0 tests` | P0-6 |
| `eeec36e` | `feat(service,mcp,ui): unify wordlist store, add blacklist and atomic masking to MCP/CLI` | P1-1 |
| `4b2357e` | `fix(handlers,office_bridge): close Office secondary leak vectors and preserve PPTX runs` | P1-2 |
| `0adcb45` | `perf(hook): read transcript_full.jsonl backwards from EOF for current turn` | P1-3 |
| `1ba7572` | `refactor(handlers,rules,engine): split monolithic modules into packages and decouple private APIs` | P2-1 |
| `23ce250` | `feat(security): add workspace vault scoping, optional DPAPI encryption, last_used renewal, and cache clearing` | P2-2 |
| `5b4865d` | `docs(readme,model): add NER model manifest/verifier and sync README with desktop, blacklist, and architecture` | P2-3 |
| `f862d80` | `docs: add roadmap execution summary report` | 执行总结 |
| `89ff343` | `fix(restore,security,scripts): close filename-only restore, renew hot mappings, clear caches, clean obsolete scripts` | 验收闭环 |
| `bcd0879` | `fix(handlers,office_bridge): extract secondary XML, rewrite xlsx formula refs, fast-fail encrypted OLE, add audit tests` | 验收闭环 |
| `bbe4338` | `refactor(service,mcp,hook): converge file masking, NER review, and guarded restore use cases` | 服务层收敛 |
| `5c021e2` | `docs: record service-layer convergence and 67-test verification in execution report` | 服务层收敛报告 |
| `66eb046` | `docs: add directory restructuring and simplification plan` | 目录重构方案 |
| `d2a6c2e` | `refactor(plugin): consolidate Antigravity plugin assets into agy_plugin/` | 目录重构阶段 1 |
| `e56fe1d` | `refactor(deploy): unify plugin packaging via whitelist scripts/deploy_plugin.py` | 目录重构阶段 2 |
| `7aec181` | `refactor(desktop,core): move PrivacyService and desktop state from piimask to desktop/service.py` | 目录重构阶段 3 |
| `cb9f5ed` | `refactor(core): merge whitelist.py and blacklist.py into piimask/wordlist.py` | 目录重构阶段 4 |
| `a63ddfb` | `chore(scripts): move ad-hoc debug and profiling scripts from tests/ to scripts/dev/` | 目录重构阶段 5 |

---

## 六、验收审查缺陷闭环与全链路再验证

在路线图主线完成后的逐项代码审查中，针对发现的 5 项实质缺陷与 2 项局部细节完成闭环修复（新增回归测试 [tests/test_audit_fixes.py](../tests/test_audit_fixes.py)）：

| 编号 | 闭环修复内容 | 涉及文件 | Git Commit |
| --- | --- | --- | --- |
| **A-1 (P0-6)** | `Vault.restore_filenames_counted()` 累加 `Masker.restore_stats["restored"]`；`file_needs_restore()` 新增 `include_body_filenames=True` 参数并在 MCP `app_restore_upload` 与 Desktop 手动还原启用（保持默认 `False` 对代码注释的零误触发防护），防止仅含混淆文件名文档被跳过或删档 | [piimask/vault.py](../piimask/vault.py)、[piimask/engine.py](../piimask/engine.py)、[piimask/restore_service.py](../piimask/restore_service.py)、[piimask/mcp_server.py](../piimask/mcp_server.py)、[piimask/service.py](../piimask/service.py) | `89ff343` |
| **A-2 (P1-2)** | 补全 `extract_xlsx_text`（工作表名、批注、页眉页脚）与 `extract_docx_text`（修订、文本框、批注、脚注/尾注）提取；XLSX 改名同步重写跨表公式与命名区域且采用 `_truncate_preserving_tokens()` 防截断 `【TYPE_N】`；DOCX XML 回写补齐 `xml:space="preserve"`；补全 XLSX 整列白名单记录与 CSV 表头 NER 告警整理 | [piimask/handlers/xlsx_handler.py](../piimask/handlers/xlsx_handler.py)、[piimask/handlers/docx_handler.py](../piimask/handlers/docx_handler.py)、[piimask/handlers/csv_handler.py](../piimask/handlers/csv_handler.py) | `bcd0879` |
| **A-3 (P1-2)** | 在 [piimask/office_bridge.py](../piimask/office_bridge.py) 新增纯标准库 OLE2 复合文档加密头预检（`EncryptionInfo`/`EncryptedPackage`、PowerPoint `CurrentUserAtom.headerToken=0xF3D1C4DF`、Word FIB `fEncrypted`、Excel BIFF `FILEPASS`），毫秒级拦截密码保护文件，同时保留 COM 冷启动超时瞬时重试语义 | [piimask/office_bridge.py](../piimask/office_bridge.py) | `bcd0879` |
| **A-4 (P2-2)** | `Vault.touch_file()` + `Vault.flush_last_used()` 同步支持 `vault.files` 文件名映射 `last_used` 续期；补齐 Hook 纯问答还原、Desktop 剪贴板还原及 CLI `cmd_restore` 续期，并为 CLI `cmd_mask` 补充原子替换；常驻进程 MCP (`_handle_mask_upload` / `_handle_resolve_ner_alerts`) 与 Desktop (`mask_text` / `resolve_ner_alerts`) 均在 `finally` 中清空 NER/分词缓存 | [piimask/vault.py](../piimask/vault.py)、[hooks/post_invoc.py](../hooks/post_invoc.py)、[piimask/service.py](../piimask/service.py)、[piimask/mcp_server.py](../piimask/mcp_server.py)、[piimask/cli.py](../piimask/cli.py) | `89ff343` |
| **A-5 (P2-1)** | 更新部署与安装脚本废弃文件清理列表，移除已拆包的旧 `piimask/handlers.py` 与 `piimask/rules.py`（未在本机执行同步） | [scripts/sync_plugin.ps1](../scripts/sync_plugin.ps1)、[scripts/install.ps1](../scripts/install.ps1)、[install.sh](../install.sh) | `89ff343` |
| **A-6 (P1-1+)** | **服务层精准收敛**：抽取无 UI 耦合的 `mask_managed_file()`、`apply_ner_review()`、`clear_memory_caches()`（[piimask/service.py](../piimask/service.py)）与 `restore_file_guarded()`（[piimask/restore_service.py](../piimask/restore_service.py)），收敛 Desktop / MCP Server / PostInvocation Hook 三端重复用例编排（CLI 保持独立语义不变） | [piimask/service.py](../piimask/service.py)、[piimask/restore_service.py](../piimask/restore_service.py)、[piimask/mcp_server.py](../piimask/mcp_server.py)、[hooks/post_invoc.py](../hooks/post_invoc.py)、[tests/test_audit_fixes.py](../tests/test_audit_fixes.py) | `bbe4338` |

### 6.1 最终全链路验证结果
1. **全量单元测试**：
   ```powershell
   .\.venv-desktop\Scripts\python.exe -m unittest tests/test_p0_fixes.py tests/test_p1_fixes.py tests/test_p2_security.py tests/test_audit_fixes.py tests/test_plugin_e2e.py tests/test_desktop.py tests/test_ner.py tests/test_adversarial_regression.py
   ```
   结果：**`Ran 67 tests in 20.794s — OK`**。
2. **CLI 端到端样本检查**：
   ```powershell
   .\.venv-desktop\Scripts\python.exe tests/run_checks.py
   ```
   结果：**`32/32 项通过`**（含真值零泄露、残留审计 0、全文/字节一致还原、幂等、11.1MB 性能与 15 项边界测试）。
3. **Desktop 桌面端 WebView2 冒烟测试**（临时隔离 `PII_MASKER_DATA_DIR`）：
   ```powershell
   .\.venv-desktop\Scripts\python.exe desktop\main.py --smoke-test
   ```
   结果：`{"ok": true, "hasScript": 0, "textOk": true, "badLinks": 0, "hasExtLink": true, "xss": false, "vaultEntries": 0}`（Exit 0）。
4. **NER 模型清单校验**：
   ```powershell
   .\.venv-desktop\Scripts\python.exe scripts/fetch_ner_model.py --verify-only
   ```
   结果：3 项模型文件全部 `[OK]`（Exit 0）。

> 注：工作区既有未提交修改 `start_desktop.bat` 在全流程中严格保持未触动；本机全局插件目录未执行同步。

---

## 七、目录结构重构与逻辑简化闭环（[directory-refactor-plan.md](./directory-refactor-plan.md)）

按评审批准后的方案分 6 个独立阶段完成代码与目录对称收敛，每个阶段均重新核对下一阶段清单并独立提交 Git：

| 阶段 | 核心变更内容 | 主要产物 / 变动范围 | Git Commit |
| --- | --- | --- | --- |
| **阶段 1** | 收拢 Antigravity 插件资产至 `agy_plugin/`（与 `desktop/` 对称），消除顶层单文件 `hooks/`、`ui/`、`rules/` 目录与根目录内部 `.cmd`/清单 | [agy_plugin/__init__.py](../agy_plugin/__init__.py)、[mcp_server.py](../agy_plugin/mcp_server.py)、[post_invoc.py](../agy_plugin/post_invoc.py)、[app.html](../agy_plugin/ui/app.html)、[plugin.json](../agy_plugin/plugin.json)、[mcp_config.json](../agy_plugin/mcp_config.json)、[hooks.json](../agy_plugin/hooks.json)、[AGENTS.md](../agy_plugin/rules/AGENTS.md)、`*.cmd` | `d2a6c2e` |
| **阶段 2** | 抽离纯标准库白名单部署内核 `deploy_plugin.py`，`sync_plugin.ps1` / `install.ps1` / `install.sh` 瘦身为调用包装；绝不拷入 `desktop/`、`docs/`、`tests/` 等非插件资产 | [scripts/deploy_plugin.py](../scripts/deploy_plugin.py)、[scripts/sync_plugin.ps1](../scripts/sync_plugin.ps1)、[scripts/install.ps1](../scripts/install.ps1)、[install.sh](../install.sh) | `e56fe1d` |
| **阶段 3** | 将 Desktop 专属 `PrivacyService` 与 `desktop_state.json` / `resolve_desktop_data_dir()` 从 `piimask/` 迁回 [desktop/service.py](../desktop/service.py)；公开 `apply_workspace_scope()` 并清理 `session.py` 4 个零引用旧桩 | [desktop/service.py](../desktop/service.py)、[piimask/service.py](../piimask/service.py)、[piimask/session.py](../piimask/session.py)、[desktop/main.py](../desktop/main.py)、[desktop/clipboard.py](../desktop/clipboard.py)、[desktop/watcher.py](../desktop/watcher.py) | `7aec181` |
| **阶段 4** | 合并 `whitelist.py` 与 `blacklist.py` 至 [piimask/wordlist.py](../piimask/wordlist.py) 并删除两份镜像薄壳 | [piimask/wordlist.py](../piimask/wordlist.py)、[piimask/engine.py](../piimask/engine.py)、[piimask/cli.py](../piimask/cli.py)、[piimask/service.py](../piimask/service.py)、[agy_plugin/mcp_server.py](../agy_plugin/mcp_server.py)、[desktop/service.py](../desktop/service.py) | `cb9f5ed` |
| **阶段 5** | 将 `tests/` 下 6 个研发期手工调试/基准脚本迁至 `scripts/dev/` 并修正上级三级 `ROOT` 路径 | [scripts/dev/](../scripts/dev/debug_spans.py) | `a63ddfb` |
| **阶段 6** | 迁移全部测试导入与路径断言，新增 [tests/test_deploy_plugin.py](../tests/test_deploy_plugin.py) 覆盖 Windows/POSIX 部署、白名单隔离、词表保护、升级残留清理与 `--dry-run`，并同步更新 [README.md](../README.md) | [tests/test_deploy_plugin.py](../tests/test_deploy_plugin.py)、[README.md](../README.md) 与 6 个测试文件 | 本阶段提交 |

### 7.1 重构后最终全链路验证结果（所有 `.py` 代码最终修改后执行）

1. **全量单元测试（含新增部署隔离测试）**：
   ```powershell
   .\.venv-desktop\Scripts\python.exe -m unittest tests/test_p0_fixes.py tests/test_p1_fixes.py tests/test_p2_security.py tests/test_audit_fixes.py tests/test_plugin_e2e.py tests/test_desktop.py tests/test_ner.py tests/test_adversarial_regression.py tests/test_deploy_plugin.py
   ```
   结果：**`Ran 71 tests in 22.983s — OK`**。
2. **CLI 端到端样本检查**：
   ```powershell
   .\.venv-desktop\Scripts\python.exe tests/run_checks.py
   ```
   结果：**`32/32 项通过`**（Exit 0）。
3. **Desktop 桌面端 WebView2 冒烟测试**（临时隔离 `PII_MASKER_DATA_DIR`，测完已清理）：
   ```powershell
   .\.venv-desktop\Scripts\python.exe -m desktop.main --smoke-test
   ```
   结果：`{"ok": true, "hasScript": 0, "textOk": true, "badLinks": 0, "hasExtLink": true, "xss": false, "vaultEntries": 0}`（Exit 0）。
4. **插件同步脚本 DryRun 实测**（指向 `$env:TEMP\piimask_deploy_dryrun`）：
   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File scripts\sync_plugin.ps1 -TargetDir "$env:TEMP\piimask_deploy_dryrun" -DryRun
   ```
   结果：`平台=windows, 同步文件=43, 保留配置=0, 清理残留=0`（Exit 0，且目标临时目录未被创建）。
5. **NER 模型清单校验**：
   ```powershell
   .\.venv-desktop\Scripts\python.exe scripts/fetch_ner_model.py --verify-only
   ```
   结果：3 项模型文件全部 `[OK]`（Exit 0）。
