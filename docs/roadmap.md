# pii-masker 分优先级演进路线图

> 关联评估报告：[架构评估报告 (architecture-review.md)](./architecture-review.md)  
> 制定日期：2026-12-04

---

## 阶段总览

| 阶段 | 目标定位 | 核心收益 |
| --- | --- | --- |
| **P0 · 立即修复** | 消除已定位的功能 Bug、并发竞态与隐藏性能退化 | 低改动成本，直接消灭线上乱码、漏脱、状态覆盖与多线程重复加载模型 |
| **P1 · 中期架构收敛** | 统一多端应用服务层并封堵 Office 剩余泄露面 | 消除 Desktop / MCP / CLI 三端能力漂移，提升长对话与复杂 Office 文档可靠性 |
| **P2 · 长期演进** | 模块解耦、安全纵深加固与模型/仓库分发治理 | 降低核心代码维护熵，缓解单点明文聚合与内存滞留风险，精简仓库分发体积 |

---

## P0 · 立即修复（Bug 消除与竞态修补）

### P0-1 修复 MCP 读取脱敏 `.pptx` 返回二进制乱码
- **目标**：让模型通过 `pii://masked/<name>.pptx` 读取脱敏演示文稿时获得抽取后的纯文本，而非原始 ZIP 二进制流。
- **涉及文件**：[piimask/mcp_server.py](../piimask/mcp_server.py)（[#L807-L814](../piimask/mcp_server.py#L807-L814)）
- **改动要点**：
  - 导入 `PPTX_EXTS`，在 `_read_masked_resource` 的格式分支中将其纳入 `extract_all_text` 抽取列表。
- **验收标准**：通过 MCP `resources/read` 读取脱敏后的 `.pptx` 资源，返回可读的幻灯片文本与备注内容且无异常控制字符；在 [tests/test_plugin_e2e.py](../tests/test_plugin_e2e.py) 补充 `.pptx` 端到端用例。

### P0-2 修复 `PostInvocation` 钩子的两处跨进程读写竞态
- **目标**：消除 `PostInvocation` 钩子与 MCP Server / Desktop 并发访问 `vault.json` 与 `state.json` 时的读取撕裂与覆盖写丢失。
- **涉及文件**：[hooks/post_invoc.py](../hooks/post_invoc.py)（[#L644](../hooks/post_invoc.py#L644)、[#L698-L704](../hooks/post_invoc.py#L698-L704)）
- **改动要点**：
  - 读取 `vault.json` 改用 `Vault.load_locked(str(vault_file))`；
  - 写入 `restored_steps[conversation_id]` 改用 `update_shared_state(...)` 事务保护。
- **验收标准**：多进程并发触发 Hook 与 `Vault.locked` / `update_shared_state` 时不抛 JSON 解析错误，且 `recent_restored` 与 `restored_steps` 均不丢失。

### P0-3 修复 DOCX 表格整格脱敏绕过黑白名单与 Vault 对齐
- **目标**：使 Word 表格命中表头整列或 KV 表单时的整格脱敏行为与 Excel/CSV 一致。
- **涉及文件**：[piimask/handlers.py](../piimask/handlers.py)（[#L454-L468](../piimask/handlers.py#L454-L468)）
- **改动要点**：
  - `_mask_cell_text` 改为复用 `masker.mask_cell(value, type_, res.stats)` 逻辑处理白名单放行、黑名单 `CUSTOM` 覆盖、`use_vault_terms` 类型对齐及 `register_document_term`，仅在结果变化时回写 run。
- **验收标准**：DOCX 表格整列命中白名单词条时保持原文；命中黑名单时生成 `[[CUSTOM_N]]`；与正文出现同实体时类型编号不分裂。

### P0-4 修复 `Masker.mask_cell` 缓存穿透并清理死代码
- **目标**：消除大 Excel 表格整列脱敏开启 `use_vault_terms=True` 时的 $O(N \times V)$ 词表重建开销。
- **涉及文件**：[piimask/engine.py](../piimask/engine.py)（[#L952](../piimask/engine.py#L952)、[#L998-L1014](../piimask/engine.py#L998-L1014)）
- **改动要点**：
  - `mask_cell` 中将 `self._vault_term_map()` 替换为 `self._vault_term_map_and_index()[0]`；
  - 确认无外部调用后移除已废弃的 `_restore_regex`。
- **验收标准**：大表脱敏性能回归测试耗时不随 Vault 条目数线性恶化，所有回归测试通过。

### P0-5 为 `NERDetector.get_instance()` 添加线程初始化锁
- **目标**：防止 Desktop 多线程并发首次触发 NER 时重复加载约 100 MB ONNX 会话。
- **涉及文件**：[piimask/ner.py](../piimask/ner.py)（[#L420-L430](../piimask/ner.py#L420-L430)）
- **改动要点**：
  - 引入模块级 `threading.Lock`，采用双重检查锁定保护 `NERDetector._instance` 初始化。
- **验收标准**：多线程并发调用 `NERDetector.get_instance()` 仅执行一次模型加载且返回同一实例。

### P0-6 修复仅含混淆文件名的还原短路与 `file_meta` TTL 清理
- **目标**：确保只提及混淆文件名（无 `[[TYPE_N]]`）的 DOCX/XLSX/CSV 文档能正常还原文件名，并防止 `state.json["file_meta"]` 无限膨胀。
- **涉及文件**：[piimask/handlers.py](../piimask/handlers.py)（[#L366](../piimask/handlers.py#L366)、[#L448-L451](../piimask/handlers.py#L448-L451)、[#L1013](../piimask/handlers.py#L1013)）、[piimask/session.py](../piimask/session.py)（[#L338-L359](../piimask/session.py#L338-L359)）
- **改动要点**：
  - DOCX/XLSX/CSV 还原分支短路判定同步检查 `vault.contains_masked_filename(...)`；DOCX 段落还原在未匹配 token 但包含混淆文件名时调用 `masker.restore_text`（或 `_run_spans` 精确回写）；
  - `cleanup_stale_data` 同步清理 `state.json["file_meta"]` 中已失效文件条目，并对 `restored_steps` 保留最近条目上限。
- **验收标准**：只含 `masked_file_1.docx` 引用而不含占位符的文档可被完整还原；清理后 `state.json` 不残留已删除的 `masked/` 文件元数据。

---

## P1 · 中期架构收敛（统一服务层与补齐泄露盲区）

### P1-1 收敛 `PrivacyService`，消除多端能力漂移
- **目标**：让 MCP Server、Desktop 与 CLI 共享同一套核心业务编排能力，消除黑名单、`use_vault_terms`、原子落盘与路径解析的分裂。
- **涉及文件**：[piimask/service.py](../piimask/service.py)、[piimask/mcp_server.py](../piimask/mcp_server.py)、[piimask/cli.py](../piimask/cli.py)、[piimask/whitelist.py](../piimask/whitelist.py)、[piimask/blacklist.py](../piimask/blacklist.py)
- **改动要点**：
  - 将 `whitelist.py` 与 `blacklist.py` 合并为通用的扁平词表存储组件（统一支持 `PII_MASKER_WHITELIST_PATH` / `PII_MASKER_BLACKLIST_PATH` 环境变量及默认路径解析）；
  - 从 `PrivacyService` 抽离无 UI 耦合的核心服务方法（或统一由 `PrivacyService` 提供流式/文件路径/内存字节脱敏与原子落盘能力），供 `mcp_server.py` 与 `cli.py` 直接调用；
  - 在 MCP 面板及工具中补齐黑名单增删与配置回显能力。
- **验收标准**：MCP 端与 Desktop 端在黑名单（`[[CUSTOM_N]]`）、历史熟词对齐、文件原子写入及 NER 复核行为上完全一致。

### P1-2 封堵 Office / COM 剩余次生泄露面
- **目标**：补齐 DOCX 扩展节点跨 run、XLSX 元数据、PPTX 格式保留及 `.ppt` 加密挂起风险。
- **涉及文件**：[piimask/handlers.py](../piimask/handlers.py)、[piimask/office_bridge.py](../piimask/office_bridge.py)
- **改动要点**：
  - **DOCX**：将 `_handle_docx_extra` 中的文本框（`w:txbxContent`）、修订插入（`w:ins`）、脚注/尾注从逐 `<w:t>` 扫描改为按 `<w:p>` 聚合文本并按 run 偏移回写，消除跨 run 切分漏脱；
  - **XLSX**：补充工作表名称（`ws.title`）、单元格批注（`cell.comment`）、页眉页脚（`oddHeader`/`oddFooter` 等）脱敏与还原，并审计公式字符串字面量风险；
  - **PPTX**：复用 `_run_spans` 偏移回写逻辑保留段内部分加粗/颜色样式，为 PPTX 表格补齐 `_looks_like_header` 与 KV 表单支持；
  - **Office Bridge**：在 Windows PowerPoint COM 脚本（[office_bridge.py#L145](../piimask/office_bridge.py#L145)）增加防弹窗/超时保护，避免加密 `.ppt` 阻塞至 25s。
- **验收标准**：构造跨 run 文本框姓名、含敏感词的 Excel Sheet 名/批注、多样式 PPTX 段落与加密 `.ppt` 测试用例并全部通过。

### P1-3 优化 `PostInvocation` 长对话性能
- **目标**：消除长对话场景下钩子每次全量反序列化 `transcript_full.jsonl` 导致的延时递增。
- **涉及文件**：[hooks/post_invoc.py](../hooks/post_invoc.py)（[#L306-L343](../hooks/post_invoc.py#L306-L343)）
- **改动要点**：
  - 采用文件尾部逆向分块读取方式定位最后一个 `USER_INPUT` 边界，仅解析最后一轮对话的 JSONL 行。
- **验收标准**：数千行规模的 `transcript_full.jsonl` 下 `process_hook_payload` 解析耗时稳定在亚百毫秒级，与历史轮次无关。

---

## P2 · 长期演进（模块化、安全纵深加固与仓库治理）

### P2-1 拆分巨石模块与消除跨模块私有耦合
- **目标**：降低核心引擎维护复杂度，建立清晰的模块边界与显式接口契约。
- **涉及文件**：[piimask/handlers.py](../piimask/handlers.py)、[piimask/rules.py](../piimask/rules.py)、[piimask/engine.py](../piimask/engine.py)、[ui/app.html](../ui/app.html)、[desktop/ui/index.html](../desktop/ui/index.html)
- **改动要点**：
  - 将 `handlers.py` 按格式拆分为子包 `piimask/handlers/`（`common.py`、`text.py`、`csv.py`、`docx.py`、`xlsx.py`、`pptx.py`、`pdf.py`），保持 `piimask.handlers` 顶层导出向后兼容；
  - 将 `rules.py` 按领域拆分（基础 PII / 财税证照票据 / 机构地址与公文），把 `_ORG_GENERIC_EXACT`、`_GENERIC_ENTITY_NOISE` 收敛为显式公共常量或策略对象；
  - 将 `Masker` 的文档级作用域改为 `with masker.document_scope():` 上下文管理器，替代外部直接读写 `_in_document_scope`；
  - 评估将双端前端共享的 Markdown 安全渲染器、NER 告警复核面板逻辑抽离为可复用的静态片段或同步构建脚本（保持零打包运行时特性）。
- **验收标准**：单文件代码量控制在合理范围，全量单元测试与端到端回归零破坏。

### P2-2 安全纵深加固（Vault 隔离、静态保护与内存缓存治理）
- **目标**：降低本机单一明文聚合风险，避免跨项目词表污染与常驻内存明文滞留。
- **涉及文件**：[piimask/session.py](../piimask/session.py)、[piimask/vault.py](../piimask/vault.py)、[piimask/ner.py](../piimask/ner.py)、[piimask/segmenter.py](../piimask/segmenter.py)
- **改动要点**：
  - **工作区/项目级 Vault 隔离选项**：支持按工作区路径或用户命名空间隔离 `vault.json` 与 `use_vault_terms` 回灌边界；
  - **静态保护选项**：支持通过系统凭据库（Windows DPAPI / macOS Keychain）对落盘 `vault.json` 进行透明加解密；
  - **热映射续期**：在还原命中一定阈值或惰性批量刷新时安全更新 `entry["last_used"]`，防止长期使用的热词条被 30 天 TTL 误删；
  - **内存明文滞留治理**：为 `NERDetector._infer_chunk_cached` 与 `segmenter` 的 LRU 缓存提供显式清理钩子，在单次批处理结束或空闲超时后清空缓存。
- **验收标准**：支持隔离模式下跨项目脱敏互不污染 `use_vault_terms`；空闲后常驻进程内存中不保留已处理文本块缓存。

### P2-3 模型体积治理、依赖统一与文档同步
- **目标**：减轻仓库分发负担并消除文档与代码现状不一致。
- **涉及文件**：[vendor/models/ner/](../vendor/models/ner/)、[vendor/pypdf/](../vendor/pypdf/)、[requirements.txt](../requirements.txt)、[README.md](../README.md)
- **改动要点**：
  - 将 97.7 MiB 的 `model_quantized.onnx` 迁出常规 Git 提交（改用 Git LFS 或安装脚本按 SHA-256 下载），同时评估提供真正的轻量级蒸馏模型（~13–20 MB）；
  - 明确 `pypdf` 依赖策略（保留 `requirements.txt` 声明并移除冗余 `vendor/pypdf/`，或明确离线 vendoring 边界）；
  - 更新 [README.md](../README.md)：修正模型实际体积说明、补充 `desktop/` 桌面伴侣端安装启动指引以及 `blacklist.json` 黑名单功能说明。
- **验收标准**：仓库体积与安装脚本体验与 README 描述 100% 一致。
