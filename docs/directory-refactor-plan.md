# 目录结构重构与逻辑简化方案

> 本文档为经架构评审与需求确认后的正式落盘实施计划，用于指导后续分阶段目录收敛、职责解耦、白名单部署统一及测试清理工作。

---

## 一、背景与现状诊断

当前项目经历了 **CLI 工具 → Antigravity 插件 → 独立 Desktop 桌面端** 三阶段演进，核心业务逻辑已经完成收敛，但物理目录与职责边界仍保留着历史叠加痕迹，存在 **5 大结构痛点**：

1. **两端目录严重不对称，插件端资产散落 5 处**
   - 桌面端已独立收拢在 `desktop/`（`main.py`、`clipboard.py`、`watcher.py`、`ui/index.html`）。
   - Antigravity 插件端却分散在 5 处：
     - `piimask/mcp_server.py`（790 行 MCP JSON-RPC 协议层混在核心库 `piimask/` 内）；
     - `hooks/post_invoc.py` 独占顶层 `hooks/`（仅 1 个文件）；
     - `ui/app.html` 独占顶层 `ui/`（仅 1 个文件，与 `desktop/ui/` 层级不对等）；
     - `rules/AGENTS.md` 独占顶层 `rules/`（仅 1 个文件，且与 `piimask/rules/` **同名冲突**）；
     - 根目录散落 5 个仅限插件内部使用的清单与包装器：`plugin.json`、`mcp_config.json`、`hooks.json`、`mcp_server.cmd`、`post_invoc.cmd`。
2. **核心库反向承接了 Desktop 专属有状态逻辑**
   - `piimask/service.py`（827 行）前半段（`mask_file_atomic`、`clear_memory_caches`、`mask_managed_file`、`apply_ner_review`）是跨端共享的无状态用例，后半段的 `PrivacyService` 则 **100% 仅由 `desktop/` 使用**，强绑定了 `desktop_state.json`、`on_top`、`auto_overwrite`、`self._jobs`。
   - `piimask/session.py`（435 行）同样混入了 `_default_desktop_data_dir()`、`resolve_desktop_data_dir()` 及 `desktop_state.json` 读写事务；且文件底部还残留 4 个全仓库零引用的历史兼容桩函数（`get_session_dir`、`get_vault_path`、`load_state`、`save_state`）。
3. **部署与同步脚本三处重复，且漏排非插件目录**
   - `scripts/install.ps1`、`scripts/sync_plugin.ps1`、`install.sh` 各自维护一套黑名单排除列表、词表保护、废弃文件清理及 `mcp_config.json` 展开逻辑。
   - 三者均**漏排**了 `desktop/`、`docs/`、`scripts/`、`start_desktop.*`、`requirements-desktop.txt`、`pii-mask.cmd`，导致每次安装/同步都会将桌面端源码与文档整份拷入全局插件目录。
4. **词表模块存在两份镜像样板文件（已纳入可选 A）**
   - `piimask/whitelist.py`（58 行）和 `piimask/blacklist.py`（54 行）几乎只是完全对称的薄壳，仅转发至 `piimask/wordlist.py`（104 行）。
5. **`tests/` 目录混杂 6 个早期手工调试/基准脚本（已纳入可选 B）**
   - `bench_alt.py`、`debug_spans.py`、`diagnose_xlsx.py`、`inspect_cells.py`、`profile_rules.py`、`review_xlsx.py` 均为研发期一次性命令行工具，与自动化测试套件及 `run_checks.py` 验收脚本混放。

---

## 二、目标架构与目录对比

将仓库收敛为 **「1 个纯核心库 + 2 个完全对称的宿主端包（`agy_plugin/` 与 `desktop/`）+ 1 套统一白名单部署内核」**。

```mermaid
flowchart TB
    subgraph Core["piimask/（纯核心库 + 无状态用例 + 标准 CLI）"]
        Engine["engine.py / vault.py / rules/ / handlers/<br/>ner.py / segmenter.py / places.py / office_bridge.py"]
        Shared["service.py（无状态脱敏与 NER 复核）<br/>restore_service.py（轻量还原，不引 NER）<br/>session.py（共享目录与 state.json）<br/>wordlist.py（统一黑白名单接口）"]
        CLI["cli.py + __main__.py（python -m piimask）"]
    end

    subgraph Plugin["agy_plugin/（Antigravity 插件端）"]
        Manifests["plugin.json / mcp_config.json / hooks.json / rules/AGENTS.md"]
        PCode["mcp_server.py + mcp_server.cmd<br/>post_invoc.py + post_invoc.cmd<br/>ui/app.html"]
    end

    subgraph Desktop["desktop/（独立桌面工作台端）"]
        DSvc["service.py（PrivacyService + desktop_state.json）"]
        DCode["main.py / clipboard.py / watcher.py<br/>ui/index.html"]
    end

    subgraph Deploy["scripts/deploy_plugin.py（白名单部署内核）"]
        Target["~/.gemini/config/plugins/pii-masker/<br/>（根铺平 plugin.json / mcp_config.json / hooks.json / rules/，<br/>运行时文件位于 &lt;target&gt;/agy_plugin/；绝不拷入 desktop/ docs/ tests/）"]
    end

    PCode --> Shared
    DSvc --> Shared
    DCode --> DSvc
    Deploy -.组装部署.-> Plugin
    Deploy -.组装部署.-> Core
```

### 改造后目标目录结构树

```text
pii-masker/
├── install.bat / install.sh          # Antigravity 插件一键安装入口
├── start_desktop.bat / .sh           # 独立桌面置顶工作台启动入口
├── pii-mask.cmd                      # 独立命令行快捷入口
├── requirements.txt                  # 核心引擎与插件共享依赖
├── requirements-desktop.txt          # Desktop 桌面外壳附加依赖
├── README.md / LICENSE
├── piimask/                          # 纯核心库 + 无状态服务 + CLI
│   ├── __init__.py / __main__.py
│   ├── cli.py                        # 标准命令行入口（python -m piimask）
│   ├── engine.py / vault.py          # 三态仲裁脱敏引擎与映射库
│   ├── ner.py / segmenter.py         # 本地 ONNX NER 推理与中文分词
│   ├── places.py / places_data.json  # 三级行政区划词库
│   ├── office_bridge.py              # 旧版 Office / WPS 静默中转
│   ├── rules/                        # 按领域拆分的 27 类识别规则包
│   ├── handlers/                     # 按格式拆分的文件处理器包
│   ├── service.py                    # 纯无状态核心用例（mask_file_atomic / mask_managed_file / apply_ner_review）
│   ├── restore_service.py            # 轻量无状态还原用例（不引 NER，保障 Hook 冷启动速度）
│   ├── session.py                    # 共享插件数据目录、state.json 与工作区作用域管理
│   └── wordlist.py                   # 统一白名单/黑名单持久化与便捷接口（原 3 合 1）
├── agy_plugin/                       # Antigravity 插件端（与 desktop/ 对称）
│   ├── __init__.py
│   ├── plugin.json                   # 插件元数据清单（name 保持 "pii-masker"）
│   ├── mcp_config.json               # MCP 配置模板
│   ├── hooks.json                    # PostInvocation 钩子配置模板
│   ├── mcp_server.py / mcp_server.cmd
│   ├── post_invoc.py / post_invoc.cmd
│   ├── rules/AGENTS.md               # 云端模型占位符安全守则
│   └── ui/app.html                   # Antigravity 侧边面板纯 DOM 前端
├── desktop/                          # 独立桌面置顶工作台端（与 agy_plugin/ 对称）
│   ├── __init__.py
│   ├── main.py                       # pywebview 窗口入口与 DesktopBridge
│   ├── service.py                    # PrivacyService 与 desktop_state.json / 数据目录解析
│   ├── clipboard.py                  # CF_HDROP 文件写入与剪贴板还原监听
│   ├── watcher.py                    # Downloads 下载目录嗅探自动还原
│   └── ui/index.html                 # 桌面端纯 DOM 前端
├── scripts/
│   ├── deploy_plugin.py              # 统一白名单插件部署内核
│   ├── install.ps1                   # Windows 安装器薄外壳
│   ├── sync_plugin.ps1               # Windows 本地同步薄外壳
│   ├── fetch_ner_model.py            # NER 模型清单校验/拉取脚本
│   └── dev/                          # 研发期手工调试与性能剖析脚本（原 tests/ 迁出）
│       ├── bench_alt.py
│       ├── debug_spans.py
│       ├── diagnose_xlsx.py
│       ├── inspect_cells.py
│       ├── profile_rules.py
│       └── review_xlsx.py
├── vendor/
│   ├── models/ner/                   # 离线 INT8 中文 NER 模型与 manifest.json
│   └── pypdf/                        # 离线 PDF 解析兜底依赖
├── docs/                             # 架构评估、演进路线图与执行报告
└── tests/                            # 纯净自动化测试套件 + run_checks.py 验收集
```

### 改造前后关键维度对比

| 维度 | 现状 | 改造后 |
| --- | --- | --- |
| 根目录整洁度 | 15 个文件 + 10 个目录（含插件内部 `.cmd` 与清单） | 仅保留面向用户的入口脚本与基础清单 |
| Antigravity 插件端 | 散落在 `piimask/mcp_server.py`、`hooks/`、`ui/`、`rules/`、根目录 5 文件 | 全部收敛至 `agy_plugin/`（与 `desktop/` 完全对称） |
| 桌面端状态归属 | 寄生在 `piimask/service.py`（440 行）与 `piimask/session.py` | 全部内聚至 `desktop/service.py` |
| 核心库 `piimask/` | 15 个顶层 `.py` + 2 子包（混杂 MCP 与桌面状态） | 12 个顶层 `.py` + 2 子包，纯核心无宿主状态侵入 |
| 插件部署机制 | 3 份重复黑名单脚本（会误拷 `desktop/` 与 `docs/`） | 1 份 `scripts/deploy_plugin.py` 白名单组装，3 个壳脚本瘦身 |
| `tests/` 目录 | 8 个 `unittest` + 验收套件 + 6 个手工脚本 | 仅保留 9 个自动化 `unittest` 与 `run_checks.py` 验收套件 |

---

## 三、关键设计边界与不变项

1. **Antigravity 运行时安装协议兼容性（零迁移成本）**
   - 用户机上的已安装插件目录继续固定为 `~/.gemini/config/plugins/pii-masker`，`plugin.json` 中的 `"name"` 继续保持 `"pii-masker"`，持久化数据目录继续固定为 `~/.gemini/antigravity/plugin_data/pii-masker`。
   - 按照 Antigravity 插件加载规范，`<target>/` 根目录必须平铺 `plugin.json`、`mcp_config.json`、`hooks.json` 与 `rules/AGENTS.md`；而在 `<target>/agy_plugin/` 下存放 `mcp_server.py`、`post_invoc.py`、`ui/app.html` 等运行时文件，使部署目录与源码仓 `agy_plugin/` 深度严格一致（`Path(__file__).resolve().parent.parent` 在源码仓与部署目标目录均直指根目录）。
2. **源码根目录不再直接充当可加载插件**
   - 将 `plugin.json` 等移入 `agy_plugin/` 后，插件发布与本地更新统一走 `install.bat` / `install.sh` / `scripts/sync_plugin.ps1`（底层调用 `scripts/deploy_plugin.py`）。注：原先根目录 `mcp_config.json` 含 `${PLUGIN_ROOT}` 未展开占位符，Antigravity 本就无法直接加载未展开的源码根目录，因此不破坏任何现有真实工作流。
3. **刻意保持不动的设计边界（避免过度重构）**
   - **`piimask/cli.py` + `piimask/__main__.py` 保留在 `piimask/`**：维持 `python -m piimask` 与 `pii-mask.cmd` 标准 Python CLI 用法。
   - **`piimask/restore_service.py` 继续独立于 `piimask/service.py`**：保证 `agy_plugin/post_invoc.py` 每轮对话结束冷启动时零加载 `ner.py` / `onnxruntime` / `jieba`。
   - **`agy_plugin/ui/app.html` 与 `desktop/ui/index.html` 保持各自单文件零构建**：MCP `ui/update-model-context` 与 `pywebview.api` 协议不同，维持零构建安全策略。
   - **`vendor/models/ner/` 与 `vendor/pypdf/` 保持不动**。
   - **严格环境与约束保护**：执行阶段**不触发 `scripts/sync_plugin.ps1` 或 `scripts/install.ps1` 同步本机全局插件目录**，也**不修改工作区已有的 `M start_desktop.bat`**。

---

## 四、分阶段实施清单（含建议 Git Commit 划分）

> 每个阶段完成后单独执行精确路径 `git add` 与 `git commit` 备份。

### 阶段 1：收拢 Antigravity 插件端至 `agy_plugin/`
*建议 commit：`refactor(plugin): consolidate Antigravity plugin assets into agy_plugin/`*

- **[NEW] `agy_plugin/__init__.py`**：声明 `agy_plugin` 为标准 Python 包（便于 `from agy_plugin import mcp_server, post_invoc` 导入与测试）。
- **[MOVE & MODIFY] `piimask/mcp_server.py` → `agy_plugin/mcp_server.py`**：
  - `PLUGIN_ROOT = Path(__file__).resolve().parent.parent`（保持上两级不变）。
  - `DEFAULT_HTML_PATH = Path(__file__).resolve().parent / "ui" / "app.html"`。
- **[MOVE] `hooks/post_invoc.py` → `agy_plugin/post_invoc.py`**：迁入并删除顶层空目录 `hooks/`。
- **[MOVE] `ui/app.html` → `agy_plugin/ui/app.html`**：迁入并删除顶层空目录 `ui/`。
- **[MOVE] `plugin.json` → `agy_plugin/plugin.json`、`rules/AGENTS.md` → `agy_plugin/rules/AGENTS.md`**：迁入并删除顶层空目录 `rules/`（消除与 `piimask/rules/` 重名冲突）。
- **[MOVE & MODIFY] `mcp_config.json` → `agy_plugin/mcp_config.json`**：
  - `"command": "${PLUGIN_ROOT}/agy_plugin/mcp_server.cmd"`
  - `"PII_MASKER_APP_HTML": "${PLUGIN_ROOT}/agy_plugin/ui/app.html"`
- **[MOVE & MODIFY] `hooks.json` → `agy_plugin/hooks.json`**：
  - `"command": "agy_plugin\\post_invoc.cmd"`
- **[MOVE & MODIFY] `mcp_server.cmd` → `agy_plugin/mcp_server.cmd`、`post_invoc.cmd` → `agy_plugin/post_invoc.cmd`**：
  - 通过 `for %%I in ("%~dp0..") do set "ROOT=%%~fI"` 解析上级目录的 `.venv\Scripts\python.exe`（兼容带空格及中文的用户路径），再执行 `"%~dp0mcp_server.py"` 或 `"%~dp0post_invoc.py"`。

### 阶段 2：统一插件白名单部署内核（`scripts/deploy_plugin.py`）
*建议 commit：`refactor(deploy): unify plugin packaging via whitelist scripts/deploy_plugin.py`*

- **[NEW] `scripts/deploy_plugin.py`**（纯 Python 3.9+ 标准库）：
  - **源校验**：检查 `<source>/agy_plugin/plugin.json` 存在。
  - **白名单组装复制**（彻底杜绝将 `desktop/`、`docs/`、`tests/`、`scripts/`、`samples/`、`out/`、`start_desktop.*`、`requirements-desktop.txt`、`pii-mask.cmd`、`install.*` 拷入目标目录）：
    - `agy_plugin/plugin.json` → `<target>/plugin.json`
    - `agy_plugin/rules/` → `<target>/rules/`
    - `agy_plugin/__init__.py`、`agy_plugin/mcp_server.py`、`agy_plugin/post_invoc.py`、`agy_plugin/ui/`（Windows 平台额外包含 `agy_plugin/*.cmd`）→ `<target>/agy_plugin/`
    - `piimask/` → `<target>/piimask/`（忽略 `__pycache__`、`*.pyc`、`*.pyo`）
    - `vendor/` → `<target>/vendor/`（忽略 `__pycache__`、`*.pyc`、`*.pyo`）
    - `requirements.txt` → `<target>/requirements.txt`
  - **用户配置保护**：仅当目标不存在时才复制默认 `whitelist.json` / `blacklist.json`；严格保护已有 `whitelist.json`、`blacklist.json`、`places.json` 不覆盖不删除。
  - **跨平台清单展开/生成**：
    - `windows`：读取 `agy_plugin/mcp_config.json`，将 `${PLUGIN_ROOT}` / `${PLUGIN_DATA}` 展开为正斜杠绝对路径并写入 `<target>/mcp_config.json`；将 `agy_plugin/hooks.json` 写入 `<target>/hooks.json`。
    - `posix`：直接生成指向 `<target>/.venv/bin/python` 与 `<target>/agy_plugin/mcp_server.py`、`<target>/agy_plugin/post_invoc.py`、`<target>/agy_plugin/ui/app.html` 的 `<target>/mcp_config.json` 与 `<target>/hooks.json`。
  - **老版本升级残留清理**：安全移除旧布局文件与误同步目录：
    - 文件：`piimask/mcp_server.py`、`piimask/handlers.py`、`piimask/rules.py`、`piimask/whitelist.py`、`piimask/blacklist.py`、`pre_invoc.cmd`、`mcp_server.cmd`、`post_invoc.cmd`、`hooks/pre_invoc.py`、`hooks/pre_invoc.cmd`、`hooks/post_invoc.cmd`、`hook_debug.log`、`start_desktop.bat`、`start_desktop.sh`、`requirements-desktop.txt`、`pii-mask.cmd`、`install.bat`、`install.sh`、`desktop_state.json`、`REFACTOR_PLAN.md`
    - 目录：`hooks/`、`ui/`、`desktop/`、`docs/`、`scripts/`、`samples/`、`tests/`
  - **CLI 参数**：支持 `--source`、`--target`、`--data-dir`、`--platform {auto,windows,posix}`、`--dry-run`。
- **[MODIFY] `scripts/sync_plugin.ps1`、`scripts/install.ps1`、`install.sh`**：
  - 校验标识更新为 `agy_plugin/plugin.json`；
  - 删除三处重复的 `robocopy` / `os.walk`、旧文件清理与 `mcp_config.json` 展开逻辑，统一调用 `scripts/deploy_plugin.py`（保留各自平台探测 Python 3.9+、创建 `.venv` 与 `pip install` 职责）。

### 阶段 3：将 Desktop 专属状态服务从 `piimask/` 迁回 `desktop/service.py`
*建议 commit：`refactor(desktop,core): move PrivacyService and desktop state from piimask to desktop/service.py`*

- **[NEW] `desktop/service.py`**：
  - 承接原 `piimask/session.py` 中的 `_default_desktop_data_dir()`、`resolve_desktop_data_dir()`、`get_desktop_state_path()`、`load_desktop_state()`、`save_desktop_state()`、`update_desktop_state()`；
  - 承接原 `piimask/service.py` 中的 `PrivacyService` 及 `_upsert_state_list()`（继续委托 `piimask.service.{mask_managed_file, apply_ner_review, clear_memory_caches}`、`piimask.restore_service.{file_needs_restore, restore_file_guarded}` 等核心无状态能力）。
- **[MODIFY] `piimask/service.py`**：
  - 移除 `PrivacyService` 及桌面状态相关导入，纯粹保留跨端无状态用例（`mask_file_atomic`、`clear_memory_caches`、`mask_managed_file`、`apply_ner_review`），体积由 ~827 行精简至 ~370 行。
- **[MODIFY] `piimask/session.py`**：
  - 将 `_apply_workspace_scope()` 公开为 `apply_workspace_scope()` 供 `desktop/service.py` 复用；
  - 移出 Desktop 专属数据目录与 `desktop_state.json` 管理函数；
  - 删除底部 4 个全仓零引用的废弃历史桩函数（`get_session_dir`、`get_vault_path`、`load_state`、`save_state`），体积由 ~435 行精简至 ~270 行。
- **[MODIFY] `desktop/main.py`、`desktop/clipboard.py`、`desktop/watcher.py`**：
  - 将 `from piimask.service import PrivacyService` 统一改为 `from desktop.service import PrivacyService`。

### 阶段 4：合并 `whitelist.py` 与 `blacklist.py` 至 `piimask/wordlist.py`（可选 A）
*建议 commit：`refactor(core): merge whitelist.py and blacklist.py into piimask/wordlist.py`*

- **[MODIFY] `piimask/wordlist.py`**：
  - 在原有通用函数（`resolve_wordlist_path`、`load_wordlist`、`save_wordlist`、`add_wordlist_word`、`remove_wordlist_word`）基础上，直接提供：
    - 白名单：`get_default_whitelist_path`、`load_whitelist`、`save_whitelist`、`add_whitelist_word`、`remove_whitelist_word`
    - 黑名单：`get_default_blacklist_path`、`load_blacklist`、`save_blacklist`、`add_blacklist_word`、`remove_blacklist_word`
- **[DELETE] `piimask/whitelist.py`、`piimask/blacklist.py`**。
- **同步更新内部引用**：`piimask/engine.py`、`piimask/cli.py`、`piimask/service.py`、`agy_plugin/mcp_server.py`、`desktop/service.py`。

### 阶段 5：净化 `tests/` 目录（可选 B）
*建议 commit：`chore(scripts): move ad-hoc debug and profiling scripts from tests/ to scripts/dev/`*

- **[MOVE & MODIFY]** 将 `bench_alt.py`、`debug_spans.py`、`diagnose_xlsx.py`、`inspect_cells.py`、`profile_rules.py`、`review_xlsx.py` 迁移至 `scripts/dev/`。
- 将这 6 个脚本内的 `ROOT` 计算修正为上级三级目录（`os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))`），并更新 `debug_spans.py` 中的 CLI 用法提示字符串为 `scripts/dev/debug_spans.py`。

### 阶段 6：测试迁移、新增部署测试与文档同步
*建议 commit：`test,docs: update test imports, add deploy_plugin tests, and update docs`*

- **[MODIFY] 现有测试套件**：
  - `tests/test_plugin_e2e.py`、`tests/test_p0_fixes.py`、`tests/test_p1_fixes.py`、`tests/test_audit_fixes.py`：迁移 `agy_plugin.mcp_server`、`agy_plugin.post_invoc`、`agy_plugin/ui/app.html`、`desktop.service` 与 `piimask.wordlist` 引用。
  - `tests/test_desktop.py`、`tests/test_p2_security.py`：迁移 `desktop.service` 引用，且 `test_8_data_dir_resolution_priority` 中 `_default_desktop_data_dir` 的 patch 目标同步指向 `desktop.service._default_desktop_data_dir`（`is_agy_plugin_installed` 与 `DEFAULT_PLUGIN_DATA` 仍位于 `piimask.session`）。
- **[NEW] `tests/test_deploy_plugin.py`**：在纯隔离临时目录中完整覆盖（**绝不触碰本机真实全局插件目录**）：
  1. `windows` 平台部署输出校验（根目录含 `plugin.json`、`mcp_config.json`（模板已展开）、`hooks.json`、`rules/AGENTS.md`、`requirements.txt`；运行文件位于 `agy_plugin/`；核心与依赖位于 `piimask/` 与 `vendor/`）；
  2. `posix` 平台部署生成校验（`mcp_config.json` 与 `hooks.json` 指向 `.venv/bin/python` 及 `agy_plugin/mcp_server.py`、`agy_plugin/post_invoc.py`、`agy_plugin/ui/app.html`）；
  3. 严格白名单隔离校验（断言目标中**绝不出现** `desktop/`、`docs/`、`tests/`、`scripts/`、`samples/`、`out/`、`start_desktop.bat`、`requirements-desktop.txt`、`pii-mask.cmd`、`install.bat`、`install.sh`）；
  4. 用户配置保护校验（已存在的 `whitelist.json`、`blacklist.json`、`places.json` 保留原内容不被覆盖）；
  5. 升级清理校验（预置老版 `piimask/mcp_server.py`、`hooks/`、`ui/`、`mcp_server.cmd`、`post_invoc.cmd`、`desktop/`、`docs/` 后执行部署，确认全部被清除）；
  6. `--dry-run` 零磁盘写入校验。
- **[MODIFY] `README.md`、`docs/execution-report.md`**：更新目录树说明与目录收敛演进记录。

---

## 五、完整验证清单

所有阶段改动完成后，使用 `.\.venv-desktop\Scripts\python.exe` 在工作区执行以下全部验收（**不执行本地插件同步，不修改 `start_desktop.bat`**）：

1. **全量单元测试（原 67 项 + 新增 `test_deploy_plugin.py`）**：
   ```powershell
   .\.venv-desktop\Scripts\python.exe -m unittest tests/test_p0_fixes.py tests/test_p1_fixes.py tests/test_p2_security.py tests/test_audit_fixes.py tests/test_plugin_e2e.py tests/test_desktop.py tests/test_ner.py tests/test_adversarial_regression.py tests/test_deploy_plugin.py
   ```
   - 预期：全部用例通过（0 errors / 0 failures）。
2. **CLI 端到端样本验收**：
   ```powershell
   .\.venv-desktop\Scripts\python.exe tests/run_checks.py
   ```
   - 预期：`32/32 项通过`，Exit 0。
3. **Desktop WebView2 真实启动冒烟测试**（隔离临时 `PII_MASKER_DATA_DIR`，测完清理）：
   ```powershell
   $env:PII_MASKER_DATA_DIR = "$env:TEMP\piimask_smoke_check"
   .\.venv-desktop\Scripts\python.exe -m desktop.main --smoke-test
   ```
   - 预期：输出 `{"ok": true, "hasScript": 0, "textOk": true, "badLinks": 0, "hasExtLink": true, "xss": false, "vaultEntries": 0}`，Exit 0。
4. **插件同步脚本 DryRun 演练（指向临时目录）**：
   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File scripts\sync_plugin.ps1 -TargetDir "$env:TEMP\piimask_deploy_dryrun" -DryRun
   ```
   - 预期：正常输出 DryRun 计划并 Exit 0，且该临时目录未被创建。
5. **NER 模型清单完整性校验**：
   ```powershell
   .\.venv-desktop\Scripts\python.exe scripts/fetch_ner_model.py --verify-only
   ```
   - 预期：3 个模型文件全部 `[OK]`，Exit 0。

---

## 六、执行约束与回滚保障

1. **Git 备份规范**：每阶段独立提交，禁止使用 `git add -A` 或 `git add .`，一律显式列出变动路径，并使用 `git -c user.name="zoy283" -c user.email="zoy283@qq.com" commit -m "..."`（不修改全局/本地 git config）。
2. **禁止触碰项**：绝不暂存或修改 `start_desktop.bat` 现有工作区改动；绝不向本机 `%USERPROFILE%\.gemini\config\plugins\pii-masker` 执行真实写入。
3. **跨进程/Shell 兼容**：所有命令基于 Windows PowerShell 5.1 语法编写（使用 `;` 与 `$LASTEXITCODE`）。
