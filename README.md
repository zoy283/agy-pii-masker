# pii-masker · 隐私保护 (Antigravity Plugin & Desktop Workbench)

面向 **Antigravity** 与本地桌面的隐私保护工具（内置独立桌面工作台与 CLI），在本地将敏感信息替换为 `[[NAME_1]]`、`[[ORG_1]]` 等可逆占位符并混淆文件名，确保原始明文不出本机。

**工作流**：`拖入原件` → `本地脱敏与文件名混淆` → `云端模型分析脱敏后的文件` → `文件返回时本地无感还原`

## 核心特性

* **侧边栏一键脱敏**：拖入本地文档即可自动完成脱敏与文件名混淆（如 `masked_file_1.docx`），并将脱敏副本挂载给云端模型。

* **本地无感自动还原**：每轮对话结束后，将模型生成或修改的含占位符文件还原至本机 `restored/` 目录，自动在侧边栏展示还原记录。

* **规则 + 本地离线 NER 双引擎**：结合正则校验、表头整列脱敏与内置 12 层 INT8 量化中文 RoBERTa-CLUENER2020 NER 模型（约 98MB，完全离线运行，可通过 [manifest.json](vendor/models/ner/manifest.json) 与 `scripts/fetch_ner_model.py --verify-only` 校验完整性），自动捕捉自由文本中的裸姓名、机构与地名，并支持二次勾选确认。

* **独立桌面置顶工作台（Desktop）**：提供基于 `pywebview` 的轻量置顶小窗（`start_desktop.bat` / `start_desktop.sh`），支持拖入脱敏后直接写入系统文件剪贴板（`CF_HDROP`）粘贴、剪贴板含占位符文本自动还原、Downloads 下载目录自动嗅探还原与严格 CSP 安全防护。

* **灵活扩展与独立 CLI**：支持全局白名单（放行）、黑名单（强制脱敏为 `[[CUSTOM_N]]`）与扩展地名库，脱离 Antigravity 也可通过命令行批量扫描、脱敏与还原。

## 快速安装

**前置要求**：Python 3.9+（Desktop 桌面工作台要求 Python 3.10+）

* **Windows（Antigravity 插件）**：双击运行根目录的 `install.bat`
* **macOS / Linux（Antigravity 插件）**：在根目录执行 `bash install.sh`
* **独立桌面工作台（Desktop）**：Windows 双击 `start_desktop.bat`；macOS / Linux 执行 `bash start_desktop.sh`（自动创建 `.venv-desktop` 并安装 `requirements.txt` + `requirements-desktop.txt`）

脚本会自动完成插件部署、独立虚拟环境创建、依赖安装与路径配置（更新时自动保留已有的 `whitelist.json`、`blacklist.json` 与 `places.json`），完成后重启/刷新 Antigravity 中的 `pii-masker` 即可。

> **安全提醒**：`vault.json` 存有占位符与明文的映射关系（插件版位于 `~/.gemini/antigravity/plugin_data/pii-masker/vault.json`，CLI 版默认位于 `out/vault.json`），切勿提交至 Git 或上传云端。Windows 环境可配置 `PII_MASKER_ENCRYPT_VAULT=1` 启用 DPAPI 静态加密保护。

## 使用方式

### 1. Antigravity 插件（推荐）

1. 在对话中打开 **隐私保护 (pii-masker)** 侧边面板（工具 `open_pii_masker`）。
2. 拖入本地文件，插件自动脱敏并挂载到上下文；如有 NER 提示的疑似漏脱项，可一键勾选追加脱敏、忽略或加入白名单；也可在面板下方抽屉直接管理白名单与黑名单。
3. 正常向模型提问或生成文档，每轮回复结束后自动在本地展示明文对照并将产出文件还原至 `restored/`。

### 2. 独立桌面工作台（Desktop）

1. 运行 `start_desktop.bat`（Windows）或 `bash start_desktop.sh`（macOS / Linux）启动置顶小窗。
2. 拖入文件脱敏后自动将脱敏副本写入系统文件剪贴板（Windows `CF_HDROP`），可直接 `Ctrl+V` 粘贴到任意网页端 AI 对话框。
3. 后台监听剪贴板文本与系统 `Downloads` 下载目录：复制含占位符文本或从网页下载含占位符的结果文档时，自动静默还原并推送到阅读区或 `restored/` 目录。

### 3. 独立命令行（CLI）

```text
:: 仅扫描统计，不修改原文件
pii-mask.cmd scan samples

:: 脱敏（默认输出至 out\masked，映射库 out\vault.json）
pii-mask.cmd mask samples

:: 还原（默认读取 out\masked，输出至 out\restored）
pii-mask.cmd restore out\masked
```

支持通过 `-o <输出目录>` 与 `--vault <映射库路径>` 自定义路径；macOS / Linux 或直接使用 Python 时，将 `pii-mask.cmd` 替换为 `python3 -m piimask` 即可。

## 支持的文件格式

| 格式 | 处理方式 | 说明 |
| --- | --- | --- |
| `.txt` `.md` `.log` `.json` `.xml` `.yaml` `.sql` 等文本/代码 | 全文替换 | 自动识别常见编码并按原编码写回 |
| `.csv` `.tsv` | 表头整列 + 全文扫描 | 命中敏感表头时整列脱敏，其余按正文处理 |
| `.docx` | 正文 / 表格 / 页眉页脚 / 属性 / 批注 / 修订 / 文本框 / 脚注 | 表格支持按表头与键值对整列处理，保留原有排版样式 |
| `.xlsx` `.xlsm` | 单元格 / 表头整列 / 工作表名 / 批注 / 页眉页脚 / 属性 | 兼容数字格式，公式含疑似明文时额外输出告警 |
| `.pptx` | 幻灯片正文 / 组合形状 / 表格 / 备注 / 属性 | 按 run 偏移回写保留局部样式，支持表格与键值对识别 |
| `.wps` `.et` `.dps` / `.doc` `.xls` `.ppt` | 自动中转为现代 Office 格式后脱敏 | 自动调用本机 WPS、Office 或 LibreOffice 静默转换，还原统一输出 `.docx`/`.xlsx`/`.pptx` |
| `.pdf` | 提取文字层生成脱敏 `.txt` | 原 PDF 保持不变，模型仅读取脱敏后的纯文本 |

## 支持识别的隐私类型

| 类别 | 占位符示例 | 识别范围 |
| --- | --- | --- |
| 姓名 | `[[NAME_1]]` | 标签词、常见姓氏与复姓、少数民族姓名、表格姓名列及本地 NER 识别 |
| 身份证号 | `[[IDCARD_1]]` | 18 位及 15 位身份证号（含校验位核验与容错） |
| 统一社会信用代码 / 税号 | `[[USCC_1]]` / `[[TAXNO_1]]` | 18 位信用代码与 15 位老税号 |
| 税务机关 / 代码 | `[[TAXORG_1]]` / `[[TAXCODE_1]]` | 各级税务局/所/稽查局名称及编码 |
| 产权证号 / 许可证 / 营业执照 | `[[PROPERTY_1]]` / `[[LICENSE_1]]` | 不动产权证、房产/税源编号、许可证与备案号 |
| 发票代码 / 发票号码 | `[[INVOICECODE_1]]` / `[[INVOICENO_1]]` | 传统发票与全电发票 |
| 投资项目代码 / 项目名称 | `[[PROJCODE_1]]` / `[[PROJECT_1]]` | 全国项目编码、标签及表头整列 |
| 单位 / 企业名称 | `[[ORG_1]]` | 常见机构后缀、标签词及本地 NER 识别 |
| 地名 / 行政区划 / 地址 | `[[PLACE_1]]` / `[[ADDRESS_1]]` | 内置全国省市县三级词库、村镇街道规则及本地 NER 识别 |
| 公文文号 | `[[DOCNO_1]]` | 机关简称 + 年份 + 序号格式 |
| 银行卡 / 开户行 | `[[BANKCARD_1]]` / `[[BANKNAME_1]]` | 16–19 位银行卡号（含分组格式）与开户行名称 |
| 手机 / 固话 / 邮箱 / 社交账号 | `[[PHONE_1]]` / `[[TEL_1]]` / `[[EMAIL_1]]` / `[[SOCIAL_1]]` | 手机号、座机区号、电子邮箱、微信/QQ 号 |
| 车牌 / 护照 / IP | `[[PLATE_1]]` / `[[PASSPORT_1]]` / `[[IP_1]]` | 普通与新能源车牌、中国电子护照、IPv4 地址 |
| 密码 / 密钥 / 令牌 | `[[SECRET_1]]` | 密码字段、数据库连接凭据、API Key、JWT 及私钥块 |
| 自定义黑名单 | `[[CUSTOM_1]]` | 通过 `blacklist.json` 或面板黑名单强制脱敏的自定义词条（优先级高于白名单） |

## 自定义配置、安全环境变量与自动清理

* **白名单（`whitelist.json`）**：在插件/桌面端面板实时增删，命中词条将跳过脱敏。支持通过 `PII_MASKER_WHITELIST_PATH` 指定路径。
* **黑名单（`blacklist.json`）**：与白名单对称的扁平 JSON 字符串数组，命中词条将强制替换为 `[[CUSTOM_N]]`（冲突时黑名单优先于白名单）。支持通过 `PII_MASKER_BLACKLIST_PATH` 指定路径。
* **扩展地名库（`places.json`）**：新建 JSON 字符串数组（如 `["东华门街道", "中关村"]`）并放入对应目录即可与内置词库合并：
  * **插件模式**：Windows 放 `%USERPROFILE%\.gemini\config\plugins\pii-masker\places.json`，macOS / Linux 放 `~/.gemini/config/plugins/pii-masker/places.json`（重启插件生效）。
  * **CLI 模式**：放项目根目录 `places.json`。
* **安全隔离与加密环境变量**：
  * `PII_MASKER_WORKSPACE_SCOPE`：设置工作区路径或项目标识后，自动将 `vault.json` 与脱敏副本隔离至 `<data_dir>/scopes/<hash>/`，防止跨项目熟词混淆。
  * `PII_MASKER_ENCRYPT_VAULT=1`：在 Windows 下启用 DPAPI 对落盘 `vault.json` 透明加密保护。
* **自动无感清理**（服务启动时后台执行，支持环境变量 `PII_MASKER_MASKED_TTL_DAYS` / `PII_MASKER_VAULT_TTL_DAYS` 自定义天数，设 `0` 关闭）：
  * `masked/`：自动清理超过 **7 天** 未修改的脱敏副本（同步清理 `state.json` 中已失效的 `file_meta`）。
  * `vault.json`：自动淘汰超过 **30 天** 未使用的旧映射记录（还原命中的热词条会自动续期 `last_used`，编号单调递增不撞号）。
  * `restored/`：永久保留。

## 项目结构

```text
pii-masker/
├── install.bat / install.sh       # Antigravity 插件一键安装脚本
├── start_desktop.bat / .sh        # 独立桌面置顶工作台启动脚本
├── pii-mask.cmd                   # 独立命令行快捷入口
├── piimask/                       # 核心引擎、无状态服务与独立 CLI
│   ├── rules/                     # 按领域拆分的 27 类规则包（personal/org_place/finance_tax）
│   ├── handlers/                  # 按格式拆分的文件处理器包（text/csv/docx/xlsx/pptx/pdf）
│   ├── engine.py / ner.py         # 三态仲裁脱敏引擎与本地 ONNX NER 推理
│   ├── service.py / restore_service.py # 无状态脱敏/还原/NER 复核用例
│   ├── vault.py / session.py      # 可逆映射库（支持 DPAPI 加密与跨进程锁）与共享作用域管理
│   ├── wordlist.py                # 统一白名单/黑名单持久化与快捷接口
│   └── cli.py / __main__.py       # 独立 CLI（python -m piimask）
├── agy_plugin/                    # Antigravity 插件端（与 desktop/ 对称）
│   ├── plugin.json / mcp_config.json / hooks.json
│   ├── mcp_server.py / post_invoc.py  # MCP App 服务端与 PostInvocation 零回流钩子
│   ├── rules/AGENTS.md            # 云端模型占位符保护规范
│   └── ui/app.html                # Antigravity 侧边面板纯 DOM 前端
├── desktop/                       # 独立桌面工作台端（与 agy_plugin/ 对称）
│   ├── main.py / service.py       # pywebview 窗口与 PrivacyService（含 desktop_state.json）
│   ├── clipboard.py / watcher.py  # 系统文件剪贴板与 Downloads 自动还原监听
│   └── ui/index.html              # 桌面端纯 DOM 前端
├── docs/                          # 架构评估、演进路线图与目录重构方案
├── scripts/
│   ├── deploy_plugin.py           # 统一白名单插件部署内核
│   ├── install.ps1 / sync_plugin.ps1 # Windows 安装与同步薄外壳
│   ├── fetch_ner_model.py         # NER 模型清单校验/拉取脚本
│   └── dev/                       # 研发期手工调试与性能剖析脚本
├── vendor/
│   ├── models/ner/                # 离线量化中文 NER 模型（含 manifest.json SHA-256 清单）
│   └── pypdf/                     # 离线环境 PDF 解析兜底依赖（常规安装以 requirements.txt 为准）
└── tests/                         # 自动化单元测试、部署隔离测试与 run_checks.py 验收套件
```

## 开源许可与免责声明

本项目采用 [GPL-3.0](LICENSE) 开源许可证（具有强传染性：使用、修改或分发本项目代码的衍生项目也须以 GPL-3.0 或兼容协议开源）。

* 用户使用本项目所产生的任何后果，需自行承担风险。
* 开发者不对使用本项目产生的任何直接或间接损失负责。
