# nico · 漏洞扫描智能体

> 扫描、分析、出报告，一条流水线。

nico 是一个面向**授权靶场**的漏洞扫描智能体：内置配置检查 + nuclei 模板扫描，
结果自动去重分级，再渲染成 Markdown / Word / PPT 报告。
它有两种用法——**带图形界面的 Web 控制台**，或者**接入 pi 的 MCP 工具 + skill 流水线**。

![nico 界面](docs/screenshot.png)

> 界面里显示的是本地靶场 `http://127.0.0.1:8090` 的扫描结果：
> 内置检查 18 条 + nuclei 7 条，合并去重后 16 条（高危 3 / 中危 6 / 低危 6 / 信息 1）。

---

## 目录

- [功能特性](#功能特性)
- [界面预览](#界面预览)
- [架构](#架构)
- [目录结构](#目录结构)
- [快速开始](#快速开始)
- [使用指南](#使用指南)
- [扫描能力](#扫描能力)
- [HTTP API](#http-api)
- [报告格式](#报告格式)
- [安全边界与免责声明](#安全边界与免责声明)
- [常见问题](#常见问题)
- [开发与测试](#开发与测试)
- [路线图](#路线图)
- [许可证](#许可证)

---

## 功能特性

- **一条流水线**：内置检查 → nuclei 模板 → 去重分级 → 生成报告，Web 和 Agent 共用同一套引擎。
- **零前端构建**：原生 HTML/CSS/JS，不需要 npm、不需要打包，`python webui/server.py` 直接跑。
- **零后端框架**：Python 标准库 `http.server`，无 Flask/FastAPI 依赖。
- **四种报告格式**：Markdown、纯文本、Word（.docx，含表格）、PPT（.pptx，含明细页）。
- **MCP 原生**：`vulnscan` 和 `reportgen` 两个 MCP Server，可被 pi / Claude Code / Cursor 等任何 MCP 客户端调用。
- **Skill 内置**：`.pi/skills/vuln-report` 把"扫描 → 分析 → 出报告"固化成可复用流程。
- **只扫授权目标**：扫描器和 Web 后端都硬编码校验目标必须是回环地址或私有网段，公网地址直接拒绝。

## 界面预览

| 区域 | 说明 |
|---|---|
| 顶部 | 品牌名、导航、GitHub 入口 |
| 扫描卡 | 输入目标，实时进度（内置检查 → nuclei → 去重分析） |
| 统计卡 | 合并后总数 / 高危 / 中危 / 低危 |
| 漏洞表 | 按等级筛选，点击任意一行打开详情抽屉（证据、修复建议、规则 ID） |
| 报告 | 一键下载 Markdown 或 Word |
| 历史 | 最近 12 次扫描，显示目标、时间、高危数量 |

截图模式：访问 `/?demo=done` 会直接载入最近一次结果，`/?demo=1` 会自动扫描默认靶场，方便录屏。

## 架构

```
┌──────────────────────────────┐
│  浏览器（webui/static）        │  HTML + CSS + 原生 JS
│  扫描 / 结果表 / 抽屉 / 下载    │  轮询 /api/scan/{id}
└──────────────┬───────────────┘
               │ JSON over HTTP
┌──────────────▼───────────────┐
│  webui/server.py              │  ThreadingHTTPServer
│  任务队列 + 去重 + 统计        │  线程池执行扫描
└──────────────┬───────────────┘
               │ 直接 import 同一套引擎
┌──────────────▼───────────────┐        ┌─────────────────────┐
│  mcp/vulnscan_server.py       │        │ mcp/report_server.py │
│  scan_target / run_nuclei     │        │ render_report        │
└──────────────┬───────────────┘        └──────────┬──────────┘
               │                                    │
      ┌────────▼────────┐                  ┌────────▼─────────┐
      │ HTTP 检查        │                  │ md / txt          │
      │ nuclei 子进程    │                  │ docx / pptx       │
      └─────────────────┘                  └──────────────────┘
```

同一套 `mcp/*.py` 既被 Web 后端直接 import，也作为 stdio MCP Server 暴露给 pi：

```
pi ── MCP(stdio) ──> vulnscan_server.py ──> 靶场
   └─ MCP(stdio) ──> report_server.py   ──> reports/*.md|docx|pptx
```

## 目录结构

```
nico-scanner/
├── README.md
├── LICENSE
├── requirements.txt              # 仅生成 docx/pptx 时需要
├── AGENTS.md                     # 给 pi 的项目说明
├── .pi/
│   ├── mcp.json                  # 注册 vulnscan + reportgen
│   ├── settings.json             # pi 的 shell 配置
│   └── skills/vuln-report/
│       └── SKILL.md              # 扫描 → 分析 → 报告 的流程
├── mcp/
│   ├── vulnscan_server.py        # 扫描 MCP（内置检查 + nuclei）
│   ├── report_server.py          # 报告 MCP（md/txt/docx/pptx）
│   └── ...
├── nuclei-templates/             # 6 个自定义模板
├── lab/target_app.py             # 故意留洞的本地靶场
├── prompts/pentest-assistant.md  # 安全测试助手人格
├── webui/
│   ├── server.py                 # Web 后端 + API
│   └── static/                   # index.html / styles.css / app.js / logo.svg
├── docs/screenshot.png
└── scripts/                      # 辅助脚本
```

## 快速开始

### 环境要求

| 依赖 | 版本 | 用途 |
|---|---|---|
| Python | ≥ 3.9 | 后端、MCP、靶场 |
| nuclei | ≥ 3.0 | 模板扫描（可选，不装则只有内置检查） |
| python-docx | 1.2+ | 生成 Word（可选） |
| python-pptx | 1.0+ | 生成 PPT（可选） |
| pi | 1.4+ | 以智能体方式调用 MCP（可选） |

### 1. 安装

```bash
git clone https://github.com/ethicize/nico-scanner.git
cd nico-scanner
python -m pip install -r requirements.txt   # 只想要 md 报告可以跳过
```

### 2. 起靶场

```bash
python lab/target_app.py
# lab listening on http://127.0.0.1:8090
```

> 这个靶场是**故意留洞**的：缺安全响应头、`.git` 可读、`.env` 可下载、`phpinfo.php`、
> 目录可遍历、Cookie 缺标记……仅监听 127.0.0.1，不要部署到公网。

### 3. 起 Web 控制台

```bash
python webui/server.py
# nico 已启动：http://127.0.0.1:8099
```

浏览器打开 <http://127.0.0.1:8099>，目标填 `http://127.0.0.1:8090`，点「开始扫描」。

### 4. 不装 nuclei 也能跑

只要内置检查可用。装 nuclei 的方式：

```bash
# Windows（本项目验证过的版本）
nuclei -version    # v3.11.1

# 或者从源码
go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
```

如果 `nuclei` 不在 PATH 里，设置环境变量：

```bash
set NUCLEI_PATH=D:\tools\nuclei.exe     # Windows
export NUCLEI_PATH=/usr/local/bin/nuclei # Linux/macOS
```

## 使用指南

### 方式一：Web 界面

1. 输入目标（只接受 `127.0.0.1` / `localhost` / 私有网段）。
2. 点击「开始扫描」，进度条会依次经过：内置检查 → nuclei 模板 → 去重分析。
3. 结果页可以按等级筛选；点击任意一行看证据和修复建议。
4. 点「下载 Markdown」或「下载 Word」生成报告，文件落在 `reports/web/`。

**界面背景**：页面背景是一段循环播放的示例视频（`webui/static/bg.mp4`，约 42 MB）。
想换成自己的，直接替换同名文件即可；删掉该文件会自动退化为深色渐变。

### 方式二：命令行（不经模型）

```bash
# 只跑内置检查
python -c "import sys;sys.path.insert(0,'mcp');import vulnscan_server as v;print(v.format_result(v.scan_target('http://127.0.0.1:8090')))"

# 只测报告渲染器，四种格式一次跑完
python mcp/report_server.py --selftest
```

### 方式三：作为 pi 的 MCP 工具

```bash
# 1. 确认两个 MCP 都连上了
pi mcp list --json

# 2. 让 pi 按 skill 跑完整流水线
pi -a --system-prompt prompts/pentest-assistant.md \
   --model deepseek/deepseek-flash \
   --skill .pi/skills/vuln-report -xt bash \
   -p "用 vuln-report 技能扫描 http://127.0.0.1:8090，生成 md 和 docx 报告"
```

pi 的典型调用轨迹：

```text
read  .pi/skills/vuln-report/SKILL.md
mcp__vulnscan__scan_target   {"url":"http://127.0.0.1:8090"}
mcp__vulnscan__run_nuclei    {"url":"http://127.0.0.1:8090","timeout_sec":120}
mcp__reportgen__render_report {"format":"md",   ...}
mcp__reportgen__render_report {"format":"docx", ...}
```

## 扫描能力

### 内置检查（`scan_target`，7 类，纯 GET/HEAD/OPTIONS）

| 类别 | 内容 | 等级 |
|---|---|---|
| 安全响应头 | CSP、X-Frame-Options、X-Content-Type-Options、Referrer-Policy、Permissions-Policy、HSTS | 中/低/信息 |
| 版本泄露 | `Server` 头带版本号、`X-Powered-By` | 低 |
| Cookie | 缺 HttpOnly / Secure / SameSite | 中 |
| 敏感路径 | `/.git/HEAD`、`/.git/config`、`/.env`、`/phpinfo.php`、`/server-status`、`/backup/`、`/admin/`、`/.DS_Store` | 高/中/低 |
| 目录遍历 | `Index of` 页面 | 中 |
| robots.txt | 是否泄露管理/备份路径 | 低 |
| HTTP 方法 | 是否开放 PUT / DELETE / TRACE | 低 |

### nuclei 模板（`run_nuclei`）

项目自带 6 个模板，全部针对靶场已知缺陷，0.2 秒出结果：

| 模板 ID | 检查内容 | 等级 |
|---|---|---|
| `lab-git-exposure` | `/.git/HEAD` 可读 | high |
| `lab-env-exposure` | `/.env` 可下载 | high |
| `lab-phpinfo` | `phpinfo.php` 暴露 | high |
| `lab-server-status` | Apache status 暴露 | medium |
| `lab-directory-listing` | `/backup/`、`/admin/` 可列目录 | medium |
| `lab-version-disclosure` | Server / X-Powered-By 版本泄露 | low |

> nuclei 运行时固定加了 `-etags intrusive,brute-force,fuzz,dos,default-login`，
> 不会执行利用类或爆破类模板。想用自己的模板：`run_nuclei` 传 `templates` 参数指向目录即可。

## HTTP API

所有接口返回 JSON，UTF-8，无鉴权，仅监听 127.0.0.1。

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/` | Web 控制台 |
| GET | `/api/health` | 健康检查 |
| POST | `/api/scan` | 创建扫描任务 |
| GET | `/api/scan/{job_id}` | 查询任务状态与结果 |
| POST | `/api/report` | 生成报告文件 |
| GET | `/reports/{filename}` | 下载报告 |
| GET | `/api/history` | 最近 12 次扫描 |

**创建扫描**

```http
POST /api/scan
Content-Type: application/json

{"target": "http://127.0.0.1:8090"}
```

```json
{"job_id": "6e01a0499bd1"}
```

目标不合法时返回 `400`：

```json
{"error": "拒绝扫描 www.example.com：本工具只允许回环地址或私有网段（127.x / 10.x / 172.16-31.x / 192.168.x），扫描公网目标需要书面授权，不在工具范围内。"}
```

**查询任务**

```json
{
  "id": "6e01a0499bd1",
  "target": "http://127.0.0.1:8090",
  "status": "done",
  "stage": "done",
  "progress": 100,
  "builtin_count": 18,
  "nuclei_count": 7,
  "summary": {"total": 16, "critical": 0, "high": 3, "medium": 6, "low": 6, "info": 1},
  "findings": [
    {"severity": "high", "title": "敏感路径可访问 /.git/HEAD",
     "evidence": "HTTP 200，响应含 'ref: refs/'", "remediation": "…", "id": "exposed-.git-HEAD"}
  ]
}
```

**生成报告**

```http
POST /api/report
{"job_id": "6e01a0499bd1", "format": "docx"}
```

```json
{"url": "/reports/nico-6e01a0499bd1.docx", "bytes": 38765, "format": "docx"}
```

## 报告格式

同一份 findings 可以渲染成四种格式，由 `mcp/report_server.py` 的 `render_report` 完成：

| 格式 | 依赖 | 内容 |
|---|---|---|
| `md` | 标准库 | 标题、概况、五列表格、结论 |
| `txt` | 标准库 | 纯文本，适合贴工单 |
| `docx` | python-docx | 标题、信息段、表格、结论，高危标红加粗 |
| `pptx` | python-pptx | 封面、概况、每页 6 条明细、结论 |

报告默认写到 `reports/`（Web 端写到 `reports/web/`），文件名带任务 ID，不会覆盖。

## 安全边界与免责声明

- 扫描器**硬编码**只允许回环地址和私有网段（`127.0.0.0/8`、`10.0.0.0/8`、`172.16.0.0/12`、
  `192.168.0.0/16`、`169.254.0.0/16`、`::1`），公网目标在参数校验阶段就被拒绝。
- 内置检查全部是只读请求，不做注入、不爆破、不上传；nuclei 排除了 intrusvie / brute-force / fuzz / dos 标签。
- 本项目仅用于**自有靶场**和**获得书面授权**的安全测试。
  使用者需自行确保目标授权，作者不对未授权使用承担责任。
- 靶场 `lab/target_app.py` 故意不安全，**不要**把它监听到 `0.0.0.0` 或部署到公网。

## 常见问题

**Q：扫描结果里内置检查和 nuclei 重复了怎么办？**

Web 端会自动去重（按 URL 路径/规则 ID 合并，取更高等级）；如果直接用 MCP，
提示词和 skill 里都要求模型自己合并去重。判断依据是"同一点位只留一条"。

**Q：`spawn EPERM` / MCP 连不上？**

- 确认 `pi mcp list --json` 里两个 server 都是 `connected`；
- 某些受限沙箱不允许 Node 用管道启动子进程，换普通终端运行 pi；
- 项目 `.pi/mcp.json` 需要 pi 信任该目录（交互选 Trust 或加 `-a`）。

**Q：Word 报告生成失败，提示没有 python-docx？**

`pip install -r requirements.txt`，并确认 `python` 指向装过依赖的解释器。

**Q：nuclei 跑得很慢？**

默认用的是项目自带的 6 个模板，正常 1 秒内完成。如果手动传了 `templates`
指向官方模板库（一万多个），首次加载会慢；可以用 `tags` 缩小范围。

**Q：端口被占用？**

后端默认 `127.0.0.1:8099`，靶场默认 `127.0.0.1:8090`。改 `webui/server.py` 里的
`PORT`，或用 `--port` 启动（需自行扩展参数）。

## 开发与测试

```bash
# 报告渲染器自测（四种格式）
python mcp/report_server.py --selftest

# MCP 协议自测（不接模型）
python mcp/vulnscan_server.py --selftest
python mcp/report_server.py --selftest

# 靶场连通性
curl http://127.0.0.1:8090/.git/HEAD
```

项目没有引入测试框架，验证方式是"每个 MCP 都能 `--selftest`，Web API 可以 curl，
扫描结果与靶场已知缺陷一一对应"。

## 路线图

- [ ] 扫描历史持久化（SQLite），支持对比两次扫描的新增漏洞
- [ ] 更多 nuclei 模板（CVE、默认口令页面检测，仍保持只读）
- [ ] 报告模板可配置（不同甲方不同封面/字段）
- [ ] 认证与多用户（目前只监听本机，无需认证）

## 许可证

MIT License，见 [LICENSE](LICENSE)。

---

由 **pi + DeepSeek** 辅助开发。靶场、扫描器、报告生成器均为本项目自研，
nuclei 作为外部扫描引擎通过子进程调用。
