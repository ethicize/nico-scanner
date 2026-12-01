"""reportgen MCP Server —— 把扫描结果渲染成可交付的报告（md / txt / docx / pptx）。

设计
----
* 输入是**结构化数据**（目标、概况、发现列表），不是一段 markdown 文本：
  这样同一份结果可以渲染成四种格式，模型不用为每种格式重写内容。
* md / txt 纯标准库；docx / pptx 依赖 python-docx、python-pptx，
  没装时给出明确提示而不是崩掉。
* 默认输出到项目 `reports/`，文件名带时间戳，避免覆盖。

工具：
    render_report(format, title, target, findings, ...)  —— 生成报告文件
    list_formats()                                      —— 列出可用格式与依赖状态
"""
from __future__ import annotations

import json
import os
import sys
from datetime import datetime

SERVER_NAME = "reportgen"
SERVER_VERSION = "1.0.0"
PROTOCOL_VERSION = "2025-06-18"

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
SEV_CN = {"critical": "严重", "high": "高", "medium": "中", "low": "低", "info": "信息"}

try:
    from docx import Document
    from docx.enum.text import WD_ALIGN_PARAGRAPH
    from docx.shared import Pt, RGBColor
    DOCX_OK = True
except Exception:  # noqa: BLE001
    DOCX_OK = False

try:
    from pptx import Presentation
    from pptx.util import Inches, Pt as PPt
    PPTX_OK = True
except Exception:  # noqa: BLE001
    PPTX_OK = False


# --------------------------------------------------------------------------- #
# 数据整理
# --------------------------------------------------------------------------- #
def normalize(payload: dict) -> dict:
    findings = []
    for f in payload.get("findings") or []:
        if not isinstance(f, dict):
            continue
        sev = str(f.get("severity", "info")).lower()
        if sev not in SEV_ORDER:
            sev = "info"
        findings.append({
            "severity": sev,
            "title": str(f.get("title") or f.get("name") or "未命名问题"),
            "evidence": str(f.get("evidence") or f.get("matched_at") or ""),
            "remediation": str(f.get("remediation") or f.get("fix") or ""),
            "id": str(f.get("id") or f.get("template_id") or ""),
        })
    findings.sort(key=lambda x: SEV_ORDER[x["severity"]])

    counts = {s: 0 for s in SEV_ORDER}
    for f in findings:
        counts[f["severity"]] += 1

    return {
        "title": payload.get("title") or "漏洞扫描报告",
        "target": payload.get("target") or "-",
        "scanner": payload.get("scanner") or "vulnscan MCP",
        "generated_at": payload.get("generated_at") or datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "summary": payload.get("summary") or "",
        "conclusion": payload.get("conclusion") or "",
        "findings": findings,
        "counts": counts,
        "total": len(findings),
    }


def render_markdown(d: dict) -> str:
    lines = [f"# {d['title']}", "",
             f"- 目标：`{d['target']}`",
             f"- 扫描器：{d['scanner']}",
             f"- 生成时间：{d['generated_at']}",
             f"- 发现：**{d['total']}** 条（严重 {d['counts']['critical']} / 高 {d['counts']['high']} / "
             f"中 {d['counts']['medium']} / 低 {d['counts']['low']} / 信息 {d['counts']['info']}）", ""]
    if d["summary"]:
        lines += ["## 扫描概况", "", d["summary"], ""]
    lines += ["## 漏洞清单", "",
              "| # | 等级 | 问题 | 证据 | 修复建议 |",
              "|---|---|---|---|---|"]
    for i, f in enumerate(d["findings"], 1):
        ev = f["evidence"].replace("|", "\\|")
        rm = f["remediation"].replace("|", "\\|")
        lines.append(f"| {i} | {SEV_CN[f['severity']]} | {f['title']} | {ev} | {rm} |")
    if d["conclusion"]:
        lines += ["", "## 结论与建议", "", d["conclusion"]]
    lines += ["", "---", f"*本报告由 pi + reportgen MCP 生成于 {d['generated_at']}*", ""]
    return "\n".join(lines)


def render_text(d: dict) -> str:
    lines = [d["title"], "=" * 40, "",
             f"目标: {d['target']}",
             f"扫描器: {d['scanner']}",
             f"生成时间: {d['generated_at']}",
             f"发现: {d['total']} 条 (严重 {d['counts']['critical']} / 高 {d['counts']['high']} / "
             f"中 {d['counts']['medium']} / 低 {d['counts']['low']} / 信息 {d['counts']['info']})", ""]
    if d["summary"]:
        lines += ["[扫描概况]", d["summary"], ""]
    lines += ["[漏洞清单]", ""]
    for i, f in enumerate(d["findings"], 1):
        lines.append(f"{i}. [{SEV_CN[f['severity']]}] {f['title']}")
        if f["evidence"]:
            lines.append(f"   证据: {f['evidence']}")
        if f["remediation"]:
            lines.append(f"   建议: {f['remediation']}")
        lines.append("")
    if d["conclusion"]:
        lines += ["[结论与建议]", d["conclusion"], ""]
    lines += ["-" * 40, f"由 pi + reportgen MCP 生成于 {d['generated_at']}"]
    return "\n".join(lines)


def render_docx(d: dict, path: str) -> None:
    doc = Document()
    doc.styles["Normal"].font.name = "微软雅黑"
    doc.styles["Normal"].font.size = Pt(10.5)

    h = doc.add_heading(d["title"], level=0)
    h.alignment = WD_ALIGN_PARAGRAPH.CENTER

    info = doc.add_paragraph()
    info.add_run(f"目标：{d['target']}\n").bold = True
    info.add_run(f"扫描器：{d['scanner']}\n")
    info.add_run(f"生成时间：{d['generated_at']}\n")
    info.add_run(f"发现：{d['total']} 条（严重 {d['counts']['critical']} / 高 {d['counts']['high']} / "
                 f"中 {d['counts']['medium']} / 低 {d['counts']['low']} / 信息 {d['counts']['info']}）")

    if d["summary"]:
        doc.add_heading("扫描概况", level=1)
        doc.add_paragraph(d["summary"])

    doc.add_heading("漏洞清单", level=1)
    table = doc.add_table(rows=1, cols=5)
    table.style = "Light Grid Accent 1"
    for i, name in enumerate(["#", "等级", "问题", "证据", "修复建议"]):
        table.rows[0].cells[i].text = name
    for i, f in enumerate(d["findings"], 1):
        row = table.add_row().cells
        row[0].text = str(i)
        row[1].text = SEV_CN[f["severity"]]
        row[2].text = f["title"]
        row[3].text = f["evidence"]
        row[4].text = f["remediation"]
        if f["severity"] in ("critical", "high"):
            for run in row[1].paragraphs[0].runs:
                run.font.color.rgb = RGBColor(0xC0, 0x00, 0x00)
                run.bold = True

    if d["conclusion"]:
        doc.add_heading("结论与建议", level=1)
        doc.add_paragraph(d["conclusion"])

    doc.add_paragraph(f"\n本报告由 pi + reportgen MCP 生成于 {d['generated_at']}")
    doc.save(path)


def render_pptx(d: dict, path: str) -> None:
    prs = Presentation()

    # 封面
    slide = prs.slides.add_slide(prs.slide_layouts[0])
    slide.shapes.title.text = d["title"]
    slide.placeholders[1].text = f"目标：{d['target']}\n{d['generated_at']}"

    # 概况
    slide = prs.slides.add_slide(prs.slide_layouts[1])
    slide.shapes.title.text = "扫描概况"
    body = slide.placeholders[1].text_frame
    body.text = f"发现 {d['total']} 条"
    for f in d["findings"]:
        pass
    for sev in ("critical", "high", "medium", "low", "info"):
        p = body.add_paragraph()
        p.text = f"{SEV_CN[sev]}：{d['counts'][sev]} 条"
        p.font.size = PPt(16)
    if d["summary"]:
        p = body.add_paragraph()
        p.text = d["summary"][:200]

    # 明细，每页 6 条
    chunk = 6
    for start in range(0, len(d["findings"]), chunk):
        items = d["findings"][start:start + chunk]
        slide = prs.slides.add_slide(prs.slide_layouts[5])
        slide.shapes.title.text = f"漏洞明细 {start + 1}-{start + len(items)}"
        rows = len(items) + 1
        table = slide.shapes.add_table(rows, 3, Inches(0.4), Inches(1.4),
                                       Inches(9.2), Inches(0.4 * rows)).table
        for i, name in enumerate(["等级", "问题", "修复建议"]):
            table.cell(0, i).text = name
        for r, f in enumerate(items, 1):
            table.cell(r, 0).text = SEV_CN[f["severity"]]
            table.cell(r, 1).text = f["title"][:40]
            table.cell(r, 2).text = f["remediation"][:60]

    # 结尾
    slide = prs.slides.add_slide(prs.slide_layouts[0])
    slide.shapes.title.text = "结论与下一步"
    slide.placeholders[1].text = (d["conclusion"] or "按 P0/P1/P2 顺序修复，修复后复测。")[:400]

    prs.save(path)


# --------------------------------------------------------------------------- #
# 工具实现
# --------------------------------------------------------------------------- #
def default_path(fmt: str, target: str) -> str:
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    safe = "".join(ch for ch in target if ch.isalnum() or ch in "-._")[:40] or "target"
    return os.path.join("reports", f"vuln-report-{safe}-{stamp}.{fmt}")


def render_report(args: dict) -> dict:
    fmt = str(args.get("format", "md")).lower().lstrip(".")
    if fmt not in ("md", "markdown", "txt", "docx", "pptx"):
        raise ValueError("format 只支持 md / txt / docx / pptx")
    fmt = "md" if fmt == "markdown" else fmt

    data = normalize(args)
    path = args.get("output_path") or default_path(fmt, data["target"])
    path = os.path.abspath(path)
    os.makedirs(os.path.dirname(path), exist_ok=True)

    if fmt == "md":
        content = render_markdown(data)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(content)
        preview = content[:400]
    elif fmt == "txt":
        content = render_text(data)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(content)
        preview = content[:400]
    elif fmt == "docx":
        if not DOCX_OK:
            raise ValueError("当前 Python 没有 python-docx，无法生成 docx（可改用 md/txt，或安装 python-docx）")
        render_docx(data, path)
        preview = f"DOCX 已生成：{path}（{len(data['findings'])} 条发现，含表格）"
    else:
        if not PPTX_OK:
            raise ValueError("当前 Python 没有 python-pptx，无法生成 pptx")
        render_pptx(data, path)
        preview = f"PPTX 已生成：{path}（封面 + 概况 + {max(1, (len(data['findings']) + 5) // 6)} 页明细）"

    return {
        "path": path,
        "format": fmt,
        "bytes": os.path.getsize(path),
        "findings": data["total"],
        "preview": preview,
    }


TOOLS = [
    {
        "name": "render_report",
        "description": ("把结构化扫描结果渲染成报告文件。支持 md / txt / docx / pptx。"
                        "传入 target、summary、findings（severity/title/evidence/remediation），"
                        "返回生成的文件路径、大小和预览。"),
        "inputSchema": {
            "type": "object",
            "properties": {
                "format": {"type": "string", "enum": ["md", "txt", "docx", "pptx"],
                           "description": "报告格式，默认 md"},
                "title": {"type": "string", "description": "报告标题"},
                "target": {"type": "string", "description": "扫描目标"},
                "scanner": {"type": "string", "description": "扫描器说明，默认 vulnscan MCP"},
                "summary": {"type": "string", "description": "扫描概况（几段话）"},
                "conclusion": {"type": "string", "description": "结论与修复优先级建议"},
                "findings": {
                    "type": "array",
                    "description": "漏洞列表",
                    "items": {
                        "type": "object",
                        "properties": {
                            "severity": {"type": "string", "enum": ["critical", "high", "medium", "low", "info"]},
                            "title": {"type": "string"},
                            "evidence": {"type": "string"},
                            "remediation": {"type": "string"},
                            "id": {"type": "string"},
                        },
                        "required": ["severity", "title"],
                    },
                },
                "output_path": {"type": "string", "description": "输出路径，默认 reports/ 下带时间戳的文件"},
            },
            "required": ["format", "target", "findings"],
        },
        "annotations": {"readOnlyHint": False, "openWorldHint": False},
    },
    {
        "name": "list_formats",
        "description": "列出支持的报告格式与依赖状态。",
        "inputSchema": {"type": "object", "properties": {}},
        "annotations": {"readOnlyHint": True, "openWorldHint": False},
    },
]


class Server:
    def handle(self, msg: dict) -> dict | None:
        method = msg.get("method", "")
        mid = msg.get("id")
        params = msg.get("params") or {}
        if mid is None:
            return None
        if method == "initialize":
            result = {
                "protocolVersion": params.get("protocolVersion") or PROTOCOL_VERSION,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
                "instructions": "把扫描结果渲染成 md/txt/docx/pptx 报告，默认写到 reports/。",
            }
        elif method == "ping":
            result = {}
        elif method == "tools/list":
            result = {"tools": TOOLS}
        elif method == "tools/call":
            name = params.get("name", "")
            args = params.get("arguments") or {}
            try:
                if name == "render_report":
                    r = render_report(args)
                    text = (f"报告已生成\n路径: {r['path']}\n格式: {r['format']}\n"
                            f"大小: {r['bytes']} 字节\n条目: {r['findings']}\n\n预览:\n{r['preview']}")
                elif name == "list_formats":
                    text = (f"md: 可用（标准库）\ntxt: 可用（标准库）\n"
                            f"docx: {'可用' if DOCX_OK else '不可用（缺 python-docx）'}\n"
                            f"pptx: {'可用' if PPTX_OK else '不可用（缺 python-pptx）'}")
                else:
                    raise ValueError(f"未知工具：{name}")
                result = {"content": [{"type": "text", "text": text}], "isError": False}
            except Exception as exc:  # noqa: BLE001
                result = {"content": [{"type": "text", "text": f"工具执行失败：{exc}"}], "isError": True}
        else:
            return {"jsonrpc": "2.0", "id": mid,
                    "error": {"code": -32601, "message": f"Method not found: {method}"}}
        return {"jsonrpc": "2.0", "id": mid, "result": result}


def serve() -> int:
    srv = Server()
    out = sys.stdout.buffer
    for raw in sys.stdin.buffer:
        line = raw.strip()
        if not line:
            continue
        try:
            msg = json.loads(line.decode("utf-8"))
        except Exception as exc:  # noqa: BLE001
            print(f"[reportgen] bad json: {exc}", file=sys.stderr)
            continue
        reply = srv.handle(msg)
        if reply is not None:
            out.write((json.dumps(reply, ensure_ascii=False) + "\n").encode("utf-8"))
            out.flush()
    return 0


def selftest() -> int:
    sample = {
        "title": "测试报告", "target": "http://127.0.0.1:8090",
        "summary": "内置检查 18 条，nuclei 7 条。",
        "conclusion": "P0：修复 .env 泄露；P1：关闭目录浏览。",
        "findings": [
            {"severity": "high", "title": ".env 泄露", "evidence": "GET /.env 200", "remediation": "删除并轮换密钥"},
            {"severity": "medium", "title": "目录遍历", "evidence": "GET /backup/ 200", "remediation": "Options -Indexes"},
        ],
    }
    for fmt in ("md", "txt", "docx", "pptx"):
        try:
            r = render_report({**sample, "format": fmt, "output_path": f"reports/selftest.{fmt}"})
            print(fmt, "OK", r["bytes"], "bytes")
        except Exception as exc:  # noqa: BLE001
            print(fmt, "FAIL", exc)
    return 0


if __name__ == "__main__":
    if "--selftest" in sys.argv:
        raise SystemExit(selftest())
    raise SystemExit(serve())
