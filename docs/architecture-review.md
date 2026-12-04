# pii-masker 项目理解与架构评估报告

> 评估基线：`d:\AIWorkspace\pii-masker` 当前工作区代码库（评估日期：2026-12-04）  
> 配套文档：[演进路线图 (roadmap.md)](./roadmap.md)

---

## 一、项目理解：定位与整体架构

### 1.1 核心定位与安全不变量

`pii-masker` 是一套面向中文办公与合规场景（深度适配财税审计、地产工程、法务合同领域）的**本地可逆隐私脱敏系统**。其核心安全不变量为：

> **明文与映射库（`vault.json`）物理滞留本机 → 云端模型仅见 `[[TYPE_N]]` 占位符与 `masked_file_N.ext` 混淆文件名 → 产物回传后本地无感还原，且 0 明文回流云端。**

### 1.2 五层架构与多端交付形态

项目底层共享同一套脱敏/还原核心，向上分化出 **4 个交付形态**（注：`desktop/` 独立桌面伴侣端已完整落地，但尚未写入 [README.md](../README.md)）：

```text
┌───────────────────────────────────────────────────────────────────────────────┐
│ Layer 5 · 多端接入层                                                           │
│  [Antigravity MCP 面板]     [PostInvocation 钩子]   [Desktop 置顶工作台] [CLI]  │
│  mcp_server.py+ui/app.html  hooks/post_invoc.py     desktop/main.py     cli.py│
│                                                     +clipboard+watcher        │
├───────────────────────────────────────────────────────────────────────────────┤
│ Layer 4 · 应用服务编排层（当前存在分裂）                                         │
│  service.py (PrivacyService: 仅 Desktop 使用)   restore_service.py (MCP/Hook/ │
│                                                                    Desktop共用)│
├───────────────────────────────────────────────────────────────────────────────┤
│ Layer 3 · 格式适配与文档桥接层                                                 │
│  handlers.py (Text/CSV/DOCX/XLSX/PPTX/PDF)    office_bridge.py (WPS/COM/LO)   │
├───────────────────────────────────────────────────────────────────────────────┤
│ Layer 2 · 仲裁引擎与持久化状态层                                               │
│  engine.py (Masker 三态仲裁/派生联动/审计)   vault.py (双向表+跨进程锁)         │
│  session.py (数据目录/TTL清理)              whitelist.py / blacklist.py       │
├───────────────────────────────────────────────────────────────────────────────┤
│ Layer 1 · 识别引擎与语言学基础层                                               │
│  rules.py (27类正则+校验位)   ner.py (ONNX INT8 RoBERTa-CLUENER2020)           │
│  places.py + places_data.json (三级行政区划)   segmenter.py (jieba词边界/词性)  │
└───────────────────────────────────────────────────────────────────────────────┘
```

### 1.3 代码规模与测试覆盖指标

- **核心 Python 代码**：约 9,000 行（含引擎 `piimask/`、钩子 `hooks/` 与桌面端 `desktop/`，其中 [rules.py](../piimask/rules.py) 1,330 行、[handlers.py](../piimask/handlers.py) 1,298 行、[engine.py](../piimask/engine.py) 1,076 行、[mcp_server.py](../piimask/mcp_server.py) 890 行、[service.py](../piimask/service.py) 653 行、[ner.py](../piimask/ner.py) 643 行）。
- **前端双单文件 HTML**：约 3,460 行（[ui/app.html](../ui/app.html) 1,766 行、[desktop/ui/index.html](../desktop/ui/index.html) 1,693 行）。
- **测试套件**：约 3,300 行（覆盖 [test_adversarial_regression.py](../tests/test_adversarial_regression.py) 236 条对抗回归样本、[test_plugin_e2e.py](../tests/test_plugin_e2e.py) MCP/Hook 端到端集成测试、[test_desktop.py](../tests/test_desktop.py) 跨进程锁并发与真实 WebView XSS 冒烟测试、[run_checks.py](../tests/run_checks.py) 及 [test_ner.py](../tests/test_ner.py)）。

---

## 二、架构亮点（工程成熟度高的部分）

### 2.1 规则 + 本地 ONNX NER 混合三态仲裁引擎

参考 [engine.py](../piimask/engine.py) 与 [ner.py](../piimask/ner.py)：

- **单遍三态分流**：高置信度（`>= 0.78`）自动脱敏、中置信度（`0.50–0.78`）缓存到 `_pending_ner_alerts` 供人工二次确认，避免对同一文本重复执行 ONNX 推理。
- **幂等性保障**：NER 推理前通过 `_build_neutral_context` 将已有 `[[TYPE_N]]` 占位符替身为语法中性单字（数字类为 `0`，非数字类为 `某`），再映射回原字符偏移并丢弃覆盖占位符替身的预测，保障二次脱敏严格幂等。
- **精准边界协同**：`_calibrate_rule_and_ner_spans` 执行规则与高置信 NER 的双向左边界裁剪/合并，而非粗暴按长度通吃；配合文档级强定义实体预收集（`preseed_document_terms`）、分级简称派生（`_derive_entity_aliases`）、中文单字插空排版回映（`_compact_cjk_spaces` / `_is_cjk_spaced_line`）与 Excel 短格批量打包推理（`find_scored_spans_batch`），实战针对性极强。

### 2.2 零回流安全闭环与前端防御纪律

参考 [hooks/post_invoc.py](../hooks/post_invoc.py)、[mcp_server.py](../piimask/mcp_server.py) 与 [desktop/clipboard.py](../desktop/clipboard.py)：

- **特权隔离与零明文回流**：MCP 敏感工具均声明 `visibility: ["app"]`，对模型完全隐身；`PostInvocation` 钩子通过 `systemMessage: ""` + `metadata.user_markdown` 注入仅本地用户可见的对照视图，并使用哨兵机制保护 Markdown 链接与裸 URL，将指向工作区脱敏文件的 `file:///` 链接自动重定向至 `restored/` 纯明文副本，兼顾“用户点开即明文”与“工作区保持脱敏供多轮续改”。
- **前端纯 DOM 防御**：[ui/app.html](../ui/app.html) 与 [desktop/ui/index.html](../desktop/ui/index.html) 合计约 3,460 行均**零 `innerHTML` 调用**（纯 DOM API 构建）；Desktop 端还配置了严格 CSP（`default-src 'none'; connect-src 'none'`），并在 [desktop/main.py](../desktop/main.py) 的 `--smoke-test` 中执行真实 XSS 注入回归。
- **安全剪贴板监听**：`ClipboardMonitor` 使用 SHA-256 自写哈希队列防止循环触发，并在开启自动覆写时执行写回前二次哈希比对，避免用户复制新内容后被后台线程误覆盖。

### 2.3 Office 隐藏泄露面治理与跨进程基础件

参考 [handlers.py](../piimask/handlers.py)、[office_bridge.py](../piimask/office_bridge.py) 与 [vault.py](../piimask/vault.py)：

- **DOCX 深度覆盖**：除常规正文、表格与页眉页脚外，额外扫描并处理修订删除线（`w:delText`）、插入（`w:ins`）、文本框（`w:txbxContent`）、批注、脚注/尾注、修订作者与文档属性，并对内嵌图片发出人工核查告警。
- **旧版办公格式降级链**：`.wps/.et/.dps/.doc/.xls/.ppt` 采用“OOXML ZIP 快路径 → 本机 WPS/Office COM → Linux `pywpsrpc` → LibreOffice headless”四级策略。
- **跨进程同步原语**：`file_lock`（线程 `RLock` + 旁路 `.lock` OS 文件锁）+ `atomic_replace`（Windows `PermissionError` 重试）+ `Vault` 单调递增计数器（TTL 淘汰后不撞号）设计扎实。

---

## 三、架构评估：核心缺陷、已定位 Bug 与风险

### 3.1 架构级结构债务：服务层分裂与多端漂移（高优先级）

[service.py](../piimask/service.py) 中的 `PrivacyService` 原本定位为统一业务服务层，但实际**只有 Desktop 端接入**，[mcp_server.py](../piimask/mcp_server.py) 与 [cli.py](../piimask/cli.py) 均绕过它直接编排底层模块，已产生显著的能力分裂：

| 维度 | Desktop (`service.py`) | MCP 插件 (`mcp_server.py`) | CLI (`cli.py`) |
| --- | --- | --- | --- |
| 自定义黑名单 (`blacklist.json` → `[[CUSTOM_N]]`) | 支持 | **不支持**（未加载、无工具接口） | **不支持** |
| 历史熟词回灌 (`use_vault_terms`) | 开启 (`True`) | **关闭**（默认 `False`） | **关闭**（默认 `False`） |
| 文件大小上限 | 50 MiB | 20 MiB（Base64 JSON-RPC 传输） | 无限制 |
| 脱敏产物落盘原子性 | 临时文件 + `atomic_replace` | **直写目标路径**（[#L351](../piimask/mcp_server.py#L351)）；补脱敏用无重试 `os.replace`（[#L500](../piimask/mcp_server.py#L500)） | 直写目标路径 |
| 状态持久化与清理 | `desktop_state.json` | `state.json["file_meta"]`（但 [session.py#L338](../piimask/session.py#L338) 的 TTL 清理仍在清废弃的 `attached_files`，未清 `file_meta`） | 仅报告 JSON |

此外，[whitelist.py](../piimask/whitelist.py) 与 [blacklist.py](../piimask/blacklist.py) 代码重复率极高，且配置路径解析不对称（`blacklist.py` 支持 `PII_MASKER_BLACKLIST_PATH` 环境变量，`whitelist.py` 不支持，导致调用方各自重复解析环境变量）。

### 3.2 代码中已定位的明确 Bug 与并发竞态

1. **MCP 读取脱敏 `.pptx` 返回乱码**（[mcp_server.py#L807-L814](../piimask/mcp_server.py#L807-L814)）  
   `_read_masked_resource` 判断 `if ext in DOCX_EXTS or ext in XLSX_EXTS or ext in PDF_EXTS`，遗漏了 `PPTX_EXTS`，导致 `.pptx` 落入 `target.read_text(encoding="utf-8", errors="replace")`，直接把二进制 ZIP 流喂给模型。
2. **`PostInvocation` 钩子存在两处跨进程竞态**（[hooks/post_invoc.py#L644](../hooks/post_invoc.py#L644)、[#L698-L704](../hooks/post_invoc.py#L698-L704)）  
   读取映射库使用裸 `Vault.load()` 而非 `Vault.load_locked()`；写 `restored_steps` 时直接 `load_shared_state() → save_shared_state()` 而非 `update_shared_state()`，与 MCP Server 并发写入 `state.json` 时可能互相覆盖。
3. **DOCX 表格整格脱敏绕过黑白名单**（[handlers.py#L454-L468](../piimask/handlers.py#L454-L468)）  
   `_mask_cell_text` 直接调用 `masker.token_for()` 而非 `masker.mask_cell()`，导致 Word 表格命中表头整列脱敏或 KV 表单脱敏时，白名单放行、黑名单 `CUSTOM` 覆盖及 `use_vault_terms` 类型对齐全部失效。
4. **DOCX / XLSX / CSV 还原漏处理“仅含混淆文件名”的段落/单元格**（[handlers.py#L448-L451](../piimask/handlers.py#L448-L451)、[#L1013](../piimask/handlers.py#L1013)、[#L366](../piimask/handlers.py#L366)）  
   还原分支先用 `has_tokens()` / `iter_tokens()` 短路，且 DOCX 仅对 `m.group(0)` 调 `restore_text`，导致正文仅提及 `masked_file_1.docx`（无 `[[TYPE_N]]`）时文件名不会被还原。
5. **只读还原不续期 `last_used`，长周期映射可能被 TTL 误淘汰**（[engine.py#L1032](../piimask/engine.py#L1032)、[vault.py#L215](../piimask/vault.py#L215)）  
   `restore_text` 调用 `value_of_parts()` 不会更新 `entry["last_used"]`，且还原流程不回写 `vault.json`。长期反复引用还原、但超过 30 天未重新脱敏的词条会在启动清理时从 `vault.json` 中被静默淘汰，导致后续无法还原。
6. **`NERDetector.get_instance()` 非线程安全**（[ner.py#L420-L430](../piimask/ner.py#L420-L430)）  
   缺少初始化锁，在 Desktop 多线程（UI + `DownloadsWatcher` + `ClipboardMonitor`）并发首次触发时可能重复加载多份约 100 MB 模型实例。

### 3.3 隐私安全与文档覆盖盲区

1. **全局单一明文 `vault.json` 缺乏隔离与静态加密**（[session.py#L81-L109](../piimask/session.py#L81-L109)）  
   `get_session_dir(conversation_id)` 实际忽略了 `conversation_id`，所有会话及 Desktop 端共用同一份未加密明文 `vault.json`。虽方便跨轮/跨端还原，但带来两重风险：一是本机单点高价值 PII 明文聚合文件缺乏 OS Keyring/DPAPI 静态保护；二是开启 `use_vault_terms=True` 时，A 客户的实体词表会跨项目回灌到 B 客户的文档检测中。
2. **常驻进程内存中明文缓存无过期清理**（[ner.py#L461](../piimask/ner.py#L461)、[segmenter.py#L74](../piimask/segmenter.py#L74)）  
   `NERDetector._infer_chunk_cached` 的 `@lru_cache(maxsize=4096)` 及 `segmenter` 的 3 个 LRU 缓存在长生命周期进程（MCP Server / Desktop）中会无限期驻留历史文档明文片段。
3. **Office / PDF 尚未封堵的次生泄露面**（[handlers.py](../piimask/handlers.py)）  
   - **DOCX 扩展 XML 碎片漏脱**：`_handle_docx_extra`（[#L588-L595](../piimask/handlers.py#L588-L595)）对文本框、修订插入、脚注按单个 `<w:t>` 节点而非整段 `<w:p>` 处理，跨 run 切分会导致漏脱。
   - **XLSX 覆盖盲区**：未处理工作表标签名（`ws.title`）、单元格批注（`cell.comment`）、页眉页脚、图表标题及公式内字符串字面量。
   - **PPTX 排版破坏与表格识别弱**：`_handle_pptx_paragraph`（[#L1186-L1190](../piimask/handlers.py#L1186-L1190)）直接覆盖 `runs[0]` 并清空其余 runs，会破坏段内局部样式；PPTX 表格缺少表头校验与 KV 表单识别。
   - **旧版 `.ppt` COM 转换缺密码防挂起**（[office_bridge.py#L145](../piimask/office_bridge.py#L145)）：Word/Excel COM 传入了 `'__pii_dummy_pw__'` 防弹窗阻塞，PowerPoint COM 未做同类保护，加密 `.ppt` 会挂起至 25s 超时。
   - **`PostInvocation` 文件发现范围有限**：仅追踪 `write_file`/`edit_file` 与回复中显式 `file:///` 链接，终端脚本旁路生成且未在回复中附链接的文件不会自动还原。

### 3.4 性能瓶颈、模块耦合与仓库治理

1. **Excel 整列脱敏的隐藏 $O(N \times V)$ 退化**（[engine.py#L952](../piimask/engine.py#L952)）  
   `Masker.mask_cell` 在 `use_vault_terms=True` 时调用未缓存的 `self._vault_term_map()`（而非 `self._vault_term_map_and_index()[0]`），大表每格均全量重建一次 Vault 词表。
2. **`PostInvocation` 钩子随长对话线性劣化**（[hooks/post_invoc.py#L306-L331](../hooks/post_invoc.py#L306-L331)）  
   每次钩子触发都会冷启动 Python 并全量 `json.loads` 整份 `transcript_full.jsonl`；同时 `state.json["restored_steps"]` 只增不减。
3. **核心模块偏大且存在私有属性跨模块耦合**  
   - `rules.py`（1,330 行）、`handlers.py`（1,298 行）、`engine.py`（1,076 行）均为千行级单文件；`engine.py` 直接依赖私有变量 `rules._ORG_GENERIC_EXACT`、`ner._GENERIC_ENTITY_NOISE`；`handlers.py` 直接读写 `masker._in_document_scope` 和 `masker._masked_compact_set()`。
   - 两个前端单文件（`ui/app.html` 与 `desktop/ui/index.html`）功能逻辑高度重复且已出现能力分叉。
4. **仓库体积与文档漂移**  
   - [vendor/models/ner/model_quantized.onnx](../vendor/models/ner/model_quantized.onnx) 实际为 12 层 BERT-base（[config.json](../vendor/models/ner/config.json) 显示 `num_hidden_layers: 12, hidden_size: 768`），体积 **97.7 MiB** 直接提交在 Git 仓库中，与 [README.md#L13](../README.md#L13) 描述的“约 13MB”不符，也拖慢克隆与 `sync_plugin.ps1` 同步。
   - `vendor/pypdf/` 与 [requirements.txt](../requirements.txt) 中的 `pypdf>=5.0.0` 双重存在，易引发版本来源不确定性。
   - [README.md](../README.md) 尚未记录 `desktop/` 独立桌面端与 `blacklist.json`。

---

## 四、总体评价

`pii-masker` 是一款**实战导向非常强、领域打磨极深**的本地隐私保护工程：在中文复杂文档（尤其是财税/地产/法务表格、修订痕迹、插空标题、派生简称）的召回与防误脱平衡上远超常规正则脱敏工具，且 MCP 零回流闭环与桌面伴侣端的交互体验设计很有巧思。

当前项目正处于**“原型高速迭代向多端产品化演进的拐点”**——下一步投入产出比最高的工作不是继续堆叠识别规则，而是优先修补 P0 级并发与格式边界 Bug，收拢 `PrivacyService` 消除多端漂移，并逐步拆分核心巨石模块与加固静态/内存安全边界。
