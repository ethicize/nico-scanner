# AGENTS.md —— 漏洞扫描靶场项目

## 这是什么

一个可以跑起来的"pi + 自研 MCP 漏洞扫描器"最小工程：本地起一个故意留洞的靶场，
pi 通过 MCP 调用扫描器，拿到结构化结果后写成报告。

```
nico-scanner/
├── lab/target_app.py       本地靶场（127.0.0.1:8090，故意缺安全头/暴露 .git/.env/phpinfo）
├── mcp/vulnscan_server.py  MCP 服务器：scan_target / run_nuclei / list_checks
├── mcp/report_server.py    MCP 服务器：render_report（md/txt/docx/pptx）/ list_formats
├── .pi/skills/vuln-report/ 技能：扫描 → 分析去重 → 出报告
├── prompts/pentest-assistant.md  安全测试助手人格
├── .pi/mcp.json            把 vulnscan 和 reportgen 注册给 pi
├── nuclei-templates/       自己写的 6 个 nuclei 模板
├── reports/                生成的报告
└── docs/                   界面截图
```

## 常用命令

```powershell
# 1. 起靶场（单独开一个窗口）
python lab/target_app.py

# 2. 不需要模型，先验证扫描器本身
python -c "import sys;sys.path.insert(0,'mcp');import vulnscan_server as v;print(v.format_result(v.scan_target('http://127.0.0.1:8090')))"

# 3. 让 pi 按 skill 跑完整流水线（扫描 → 分析 → 出 md + docx）
pi -a --system-prompt prompts/pentest-assistant.md --model deepseek/deepseek-flash `
   --skill .pi/skills/vuln-report -xt bash `
   -p "用 vuln-report 技能扫描 http://127.0.0.1:8090，生成 md 和 docx 两种格式的报告"

# 4. 只测报告渲染器（四种格式一次跑完）
python mcp/report_server.py --selftest
```

## 约定

- 扫描器**硬编码只允许本机/私网**，这是安全边界，不要为了"方便"改成允许公网。
- nuclei 已排除 `intrusive,brute-force,fuzz,dos,default-login` 标签，别随便去掉。
- 靶场是故意不安全的，不要把它部署到 0.0.0.0 或公网。
