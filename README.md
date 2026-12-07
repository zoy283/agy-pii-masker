<div align="center" style="text-align: center;">

# pii-masker

**面向 Antigravity 与本地桌面的离线隐私脱敏与无感还原工具**

<p align="center">
  <a href="https://www.python.org/"><img src="https://img.shields.io/badge/Python-3.9%2B%20%28Desktop%203.10%2B%29-3776AB?logo=python&logoColor=white" alt="Python"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-GPL--3.0-blue.svg" alt="License"></a>
  <a href="vendor/models/ner/manifest.json"><img src="https://img.shields.io/badge/NER-Offline%20INT8%20ONNX-00A67E" alt="NER"></a>
  <img src="https://img.shields.io/badge/Platform-Windows%20%7C%20macOS%20%7C%20Linux-555555" alt="Platform">
</p>

`拖入原件` ➔ `本地脱敏 + 文件名混淆` ➔ `云端 AI 处理` ➔ `本地无感还原`

</div>

在文档离开本机前，将姓名、证号、企业、地址、密钥等敏感信息替换为 `[[NAME_1]]`、`[[ORG_1]]` 等可逆占位符并混淆文件名；云端模型仅接触脱敏副本，结果返回后在本机精确还原，原始明文全程不出本机。

## 快速开始

> **前置要求**：Python 3.9+（独立桌面工作台需 Python 3.10+）

| 使用形态 | 启动 / 安装命令 |
| --- | --- |
| **Antigravity 插件** | Windows 双击 `install.bat`；macOS / Linux 执行 `bash install.sh` |
| **独立桌面工作台** | Windows 双击 `start_desktop.bat`；macOS / Linux 执行 `bash start_desktop.sh` |
| **独立命令行（CLI）** | Windows 使用 `pii-mask.cmd`；跨平台使用 `python3 -m piimask` |

安装脚本会自动创建独立虚拟环境、部署插件并保留已有 `whitelist.json`、`blacklist.json` 与 `places.json`。

## 支持格式与识别范围

### 文件格式

| 格式 | 处理机制 |
| --- | --- |
| `.txt` `.md` `.log` `.json` `.xml` `.yaml` `.sql` 等 | 全文替换 |
| `.csv` `.tsv` | 表头整列 + 全文扫描 |
| `.docx` | 正文 / 表格 / 页眉页脚 / 批注 / 修订 / 文本框 / 脚注 / 属性 |
| `.xlsx` `.xlsm` | 单元格 / 表头整列 / 工作表名 / 批注 / 页眉页脚 / 属性 / `externalLinks` |
| `.pptx` | 幻灯片 / 组合形状 / 表格 / 备注 / 属性 |
| `.doc` `.xls` `.ppt` `.wps` `.et` `.dps` | 静默中转为现代 Office 格式后脱敏 |
| `.pdf` | 提取文字层生成脱敏 `.txt` |

### 27 类内置隐私类型

<table>
  <thead>
    <tr>
      <th width="25%">领域</th>
      <th>覆盖实体与占位符</th>
    </tr>
  </thead>
  <tbody>
    <tr>
      <td><strong>个人身份与联系</strong></td>
      <td>姓名 <code>NAME</code>、身份证号 <code>IDCARD</code>、护照号 <code>PASSPORT</code>、手机号 <code>PHONE</code>、固话 <code>TEL</code>、邮箱 <code>EMAIL</code>、微信/QQ <code>SOCIAL</code>、车牌号 <code>PLATE</code></td>
    </tr>
    <tr>
      <td><strong>机构与地理</strong></td>
      <td>单位/企业 <code>ORG</code>、地名/行政区划 <code>PLACE</code>（内置省市县词库）、详细地址 <code>ADDRESS</code></td>
    </tr>
    <tr>
      <td><strong>财税与政务</strong></td>
      <td>信用代码 <code>USCC</code>、税号 <code>TAXNO</code>、税务机关/代码 <code>TAXORG</code> / <code>TAXCODE</code>、发票代码/号码 <code>INVOICECODE</code> / <code>INVOICENO</code>、公文文号 <code>DOCNO</code>、产权证号 <code>PROPERTY</code>、许可证/执照 <code>LICENSE</code>、项目代码/名称 <code>PROJCODE</code> / <code>PROJECT</code></td>
    </tr>
    <tr>
      <td><strong>金融与凭据</strong></td>
      <td>银行卡号 <code>BANKCARD</code>、开户行 <code>BANKNAME</code>、IP 地址 <code>IP</code>、密码/API Key/JWT/私钥 <code>SECRET</code></td>
    </tr>
    <tr>
      <td><strong>自定义扩展</strong></td>
      <td>黑名单强制脱敏 <code>CUSTOM</code>（<code>blacklist.json</code>）、扩展地名库 <code>PLACE</code>（<code>places.json</code>，与内置省市县词库合并）</td>
    </tr>
  </tbody>
</table>

## 配置与环境变量

### 词表与地名扩展

- **白名单（`whitelist.json`）与黑名单（`blacklist.json`）**：扁平 JSON 字符串数组，可在插件或桌面端面板实时增删；冲突时黑名单优先。支持以下正则写法：
  - `re:^内部项目\d+$` 或 `regex:^内部项目\d+$`
  - `/secret-\w+/`（区分大小写）或 `/secret-\w+/i`（忽略大小写）
- **扩展地名库（`places.json`）**：扁平 JSON 字符串数组（如 `["中关村", "东华门街道"]`），放入 `~/.gemini/config/plugins/pii-masker/`（插件模式）或项目根目录（CLI 模式）即可与内置词库合并。

### 环境变量

| 变量名 | 默认值 | 说明 |
| --- | --- | --- |
| `PII_MASKER_WORKSPACE_SCOPE` | 空 | 设置工作区标识后，将 `vault.json` 与脱敏副本隔离至 `scopes/<hash>/` |
| `PII_MASKER_ENCRYPT_VAULT` | `0` | Windows 下设为 `1` 启用 DPAPI 对落盘 `vault.json` 透明加密 |
| `PII_MASKER_DATA_DIR` | 插件/用户数据目录 | 自定义数据根目录（存放 `vault.json`、`masked/`、`restored/`） |
| `PII_MASKER_WHITELIST_PATH` / `BLACKLIST_PATH` / `PLACES_PATH` | 全局插件目录 | 覆盖白名单、黑名单或扩展地名库路径 |
| `PII_MASKER_DOWNLOADS_DIR` | 系统 Downloads | 自定义桌面端自动还原监听目录 |
| `PII_MASKER_MASKED_TTL_DAYS` | `7` | 启动时自动清理过期脱敏副本的天数（`0` 关闭） |
| `PII_MASKER_VAULT_TTL_DAYS` | `30` | 自动淘汰未用映射的天数（还原命中热词条自动续期，`0` 关闭） |

> **安全提示**：`vault.json` 包含占位符与原文映射（插件版默认位于 `~/.gemini/antigravity/plugin_data/pii-masker/vault.json`，CLI 版默认位于 `out/vault.json`），**切勿提交至 Git 或上传云端**。`restored/` 目录永久保留不自动清理。

### 模型完整性校验

内置离线 NER 模型位于 `vendor/models/ner/`，可通过以下命令核验 SHA-256：

```bash
python3 scripts/fetch_ner_model.py --verify-only
```

## 项目结构

```text
agy-pii-masker/
├── piimask/                 # 核心脱敏引擎、27 类规则包、格式处理器包、映射库与 CLI
│   ├── rules/               # personal / org_place / finance_tax / common
│   ├── handlers/            # text / csv / docx / xlsx / pptx / pdf / common
│   ├── engine.py / ner.py   # 三态仲裁引擎与本地 ONNX NER 推理
│   ├── vault.py / wordlist.py / session.py
│   └── service.py / restore_service.py / office_bridge.py / cli.py
├── agy_plugin/              # Antigravity 插件端（MCP 服务、PostInvocation 钩子、侧边栏 UI）
├── desktop/                 # 独立桌面工作台（pywebview 窗口、文件剪贴板、Downloads 监听）
├── scripts/                 # 统一插件部署内核（deploy_plugin.py）、模型校验与调试脚本
├── vendor/models/ner/       # 离线 INT8 中文 NER 模型及 manifest.json
├── docs/                    # 架构评估、重构方案与执行报告
└── tests/                   # 单元测试、对抗回归测试与安全审计测试
```

## 开源许可与免责声明

本项目基于 [GPL-3.0](LICENSE) 许可证开源。使用本项目产生的任何直接或间接风险与后果由用户自行承担，重要文档上传前请结合二次审查提示核对结果。