"""vulnscan MCP Server —— 给 pi 用的漏洞扫描工具（stdio / JSON-RPC 2.0）。

设计原则
--------
1. **只扫授权目标**：工具内部硬性校验目标必须是回环地址或私有网段，
   公网地址一律拒绝。这样即使模型被诱导，也扫不到别人的站。
2. **默认只读、不利用**：内置检查全部是 GET/HEAD/OPTIONS，只看响应头和
   公开路径，不做注入、爆破、上传。nuclei 也禁用 intrusive/brute-force/fuzz/dos 标签。
3. **结构化输出**：每条发现都带 id / 等级 / 证据 / 修复建议，方便模型直接写报告。

工具：
    scan_target(url)      —— 内置检查（安全头、信息泄露、敏感路径、Cookie、目录遍历…）
    run_nuclei(url, ...)  —— 调用本机 nuclei，把 JSONL 结果统一成同一种格式
    list_checks()         —— 列出内置检查项
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime

SERVER_NAME = "vulnscan"
SERVER_VERSION = "1.0.0"
PROTOCOL_VERSION = "2025-06-18"
UA = "pi-vulnscan/1.0 (authorized local testing)"

# --------------------------------------------------------------------------- #
# 目标校验：只允许本机 / 私有网段
# --------------------------------------------------------------------------- #
_PRIVATE_PREFIXES = ("10.", "192.168.", "127.", "169.254.")
_PRIVATE_172 = tuple(f"172.{i}." for i in range(16, 32))


def check_target(url: str) -> str:
    """返回规范化 URL；不是本机/私网就抛 ValueError。"""
    if not url.startswith(("http://", "https://")):
        raise ValueError("target 必须以 http:// 或 https:// 开头")
    host = urllib.parse.urlparse(url).hostname or ""
    host = host.lower().strip("[]")
    if host in ("localhost", "::1", "0.0.0.0"):
        return url
    if host.startswith(_PRIVATE_PREFIXES) or host.startswith(_PRIVATE_172):
        return url
    raise ValueError(
        f"拒绝扫描 {host}：本工具只允许回环地址或私有网段（127.x / 10.x / "
        "172.16-31.x / 192.168.x），扫描公网目标需要书面授权，不在工具范围内。"
    )


def _get(url: str, method: str = "GET", timeout: int = 8):
    req = urllib.request.Request(url, method=method, headers={"User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = r.read(65536).decode("utf-8", "replace") if method != "HEAD" else ""
            return r.status, dict(r.headers), body, r.geturl()
    except urllib.error.HTTPError as e:
        body = e.read(65536).decode("utf-8", "replace") if method != "HEAD" else ""
        return e.code, dict(e.headers), body, url
    except Exception as exc:  # noqa: BLE001
        return 0, {}, f"__ERROR__ {exc}", url


# --------------------------------------------------------------------------- #
# 内置检查
# --------------------------------------------------------------------------- #
SECURITY_HEADERS = {
    "Content-Security-Policy": ("medium", "缺少 CSP，XSS/注入类攻击缺少一层浏览器侧缓解"),
    "X-Frame-Options": ("medium", "缺少 X-Frame-Options，页面可能被 iframe 嵌套（点击劫持）"),
    "X-Content-Type-Options": ("low", "缺少 nosniff，浏览器可能 MIME 嗅探执行"),
    "Referrer-Policy": ("low", "缺少 Referrer-Policy，跨站跳转可能泄露 URL"),
    "Permissions-Policy": ("info", "缺少 Permissions-Policy，摄像头/麦克风等能力未限制"),
}

SENSITIVE_PATHS = [
    ("/.git/HEAD", "ref: refs/", "high", "Git 目录暴露，攻击者可还原源码与历史凭据"),
    ("/.git/config", "repositoryformatversion", "high", "Git 配置暴露，可能含远程仓库地址"),
    ("/.env", "=", "high", "环境变量文件暴露，常含数据库口令与密钥"),
    ("/phpinfo.php", "PHP Version", "high", "phpinfo 暴露，泄露路径、扩展、环境变量"),
    ("/server-status", "Apache Server Status", "medium", "Apache status 暴露，泄露请求与客户端 IP"),
    ("/backup/", "Index of", "medium", "备份目录可列目录，可能下载源码/数据"),
    ("/admin/", "Index of", "medium", "管理目录可列目录，暴露备份与用户数据"),
    ("/.DS_Store", "Bud1", "low", "macOS 元数据文件暴露，泄露目录结构"),
]


def scan_headers(url: str) -> list[dict]:
    out = []
    status, headers, _, _ = _get(url)
    if status == 0:
        return [{"id": "connect-failed", "severity": "info", "title": "无法连接目标",
                 "evidence": headers, "remediation": "确认靶场已启动、端口正确"}]
    low = {k.lower(): v for k, v in headers.items()}
    for name, (sev, why) in SECURITY_HEADERS.items():
        if name.lower() not in low:
            out.append({"id": f"missing-header-{name.lower()}", "severity": sev,
                        "title": f"缺少安全响应头 {name}", "evidence": why,
                        "remediation": f"在 Web 服务器或应用层统一添加 {name}"})
    if "strict-transport-security" not in low and url.startswith("https://"):
        out.append({"id": "missing-hsts", "severity": "medium", "title": "缺少 HSTS",
                    "evidence": "HTTPS 站点未返回 Strict-Transport-Security",
                    "remediation": "返回 Strict-Transport-Security: max-age=31536000; includeSubDomains"})
    server = low.get("server", "")
    if re.search(r"\d+\.\d+", server):
        out.append({"id": "server-banner", "severity": "low", "title": "Server 头泄露版本号",
                    "evidence": f"Server: {server}", "remediation": "隐藏或改写 Server 头，去掉版本信息"})
    if "x-powered-by" in low:
        out.append({"id": "x-powered-by", "severity": "low", "title": "X-Powered-By 泄露技术栈",
                    "evidence": f"X-Powered-By: {low['x-powered-by']}",
                    "remediation": "关闭 expose_php 或移除该响应头"})
    for cookie in headers.get("Set-Cookie", "").split(","):
        if not cookie.strip():
            continue
        missing = [flag for flag in ("HttpOnly", "Secure", "SameSite") if flag.lower() not in cookie.lower()]
        if missing:
            out.append({"id": "cookie-flags", "severity": "medium",
                        "title": f"Cookie 缺少 {', '.join(missing)}",
                        "evidence": cookie.strip()[:120],
                        "remediation": "为会话 Cookie 设置 HttpOnly、Secure、SameSite=Lax/Strict"})
            break
    return out


def scan_paths(base: str) -> list[dict]:
    out = []
    root = base.rstrip("/")
    for path, signature, sev, why in SENSITIVE_PATHS:
        status, headers, body, _ = _get(root + path)
        if status == 200 and signature.lower() in body.lower():
            out.append({"id": f"exposed-{path.strip('/').replace('/', '-')}", "severity": sev,
                        "title": f"敏感路径可访问 {path}", "evidence": f"HTTP 200，响应含 {signature!r}",
                        "remediation": why})
    # 目录遍历
    status, headers, body, _ = _get(root + "/backup/")
    if status == 200 and "index of" in body.lower() and 'href="' in body.lower():
        out.append({"id": "directory-listing", "severity": "medium", "title": "目录可遍历",
                    "evidence": "GET /backup/ 返回 Index of 页面",
                    "remediation": "关闭目录浏览（Options -Indexes）并移除备份文件"})
    # robots.txt 泄露管理路径
    status, headers, body, _ = _get(root + "/robots.txt")
    if status == 200 and "disallow" in body.lower():
        disallowed = re.findall(r"(?im)^\s*disallow:\s*(\S+)", body)
        if disallowed:
            out.append({"id": "robots-disclosure", "severity": "low", "title": "robots.txt 暴露敏感路径",
                        "evidence": "Disallow: " + ", ".join(disallowed[:6]),
                        "remediation": "不要在 robots.txt 中列出管理/备份路径"})
    # 允许的危险方法
    status, headers, _, _ = _get(root, method="OPTIONS")
    allow = headers.get("Allow", "")
    dangerous = [m for m in ("PUT", "DELETE", "TRACE") if m in allow.upper()]
    if dangerous:
        out.append({"id": "http-methods", "severity": "low", "title": "允许不必要的高危 HTTP 方法",
                    "evidence": f"Allow: {allow}", "remediation": "只开放 GET/HEAD/POST，关闭 PUT/DELETE/TRACE"})
    return out


def scan_target(url: str) -> dict:
    url = check_target(url)
    findings = scan_headers(url) + scan_paths(url)
    findings = [f for f in findings if f["id"] != "connect-failed"] or findings
    return {"target": url, "scanner": "builtin", "checked_at": datetime.now().isoformat(timespec="seconds"),
            "count": len(findings), "findings": findings}


# --------------------------------------------------------------------------- #
# nuclei 封装
# --------------------------------------------------------------------------- #
def find_nuclei() -> str | None:
    for candidate in (os.environ.get("NUCLEI_PATH"), r"D:\tools\nuclei.exe", "nuclei"):
        if candidate and (candidate == "nuclei" or os.path.exists(candidate)):
            return candidate
    return None


def run_nuclei(url: str, severities: str = "info,low,medium,high,critical",
               tags: str = "", timeout_sec: int = 120, templates: str = "") -> dict:
    url = check_target(url)
    exe = find_nuclei()
    if not exe:
        raise ValueError("找不到 nuclei，可设置环境变量 NUCLEI_PATH 指向 nuclei 可执行文件")

    project = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    template_dir = templates or os.path.join(project, "nuclei-templates")
    if not os.path.exists(template_dir):
        raise ValueError(f"模板目录不存在：{template_dir}")

    # -duc 关闭更新检查、-ni 关闭 interactsh 外连，避免扫描时卡在网络上
    cmd = [exe, "-u", url, "-jsonl", "-silent", "-nc", "-no-color",
           "-duc", "-ni", "-c", "10",
           "-etags", "intrusive,brute-force,fuzz,dos,default-login",
           "-severity", severities, "-timeout", "8", "-retries", "0",
           "-t", template_dir]
    if tags:
        cmd += ["-tags", tags]
    started = datetime.now()
    try:
        # stdin=DEVNULL 必须保留：MCP 服务器的 stdin 是 JSON-RPC 管道，nuclei 若继承到
        # 带数据的管道会把它当成输入目标列表并阻塞等 EOF，导致扫描必然超时且 0 结果。
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_sec,
                              stdin=subprocess.DEVNULL,
                              encoding="utf-8", errors="replace")
        out, err, timed_out = proc.stdout, proc.stderr, False
    except subprocess.TimeoutExpired as exc:
        out = (exc.stdout or "")
        err = (exc.stderr or "")
        if isinstance(out, bytes):
            out = out.decode("utf-8", "replace")
        if isinstance(err, bytes):
            err = err.decode("utf-8", "replace")
        timed_out = True

    findings, seen = [], set()
    for line in out.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        info = item.get("info", {})
        key = (item.get("template-id"), item.get("matched-at"))
        if key in seen:
            continue
        seen.add(key)
        findings.append({
            "id": item.get("template-id", "unknown"),
            "severity": (info.get("severity") or "info").lower(),
            "title": info.get("name") or item.get("template-id", ""),
            "evidence": item.get("matched-at") or item.get("host", ""),
            "remediation": "；".join(info.get("tags", [])[:4]) or "参考模板说明",
            "source": "nuclei",
        })

    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    findings.sort(key=lambda f: order.get(f["severity"], 9))
    return {
        "target": url,
        "scanner": "nuclei",
        "checked_at": started.isoformat(timespec="seconds"),
        "duration_sec": round((datetime.now() - started).total_seconds(), 1),
        "timed_out": timed_out,
        "count": len(findings),
        "findings": findings,
        "stderr_tail": err.strip().splitlines()[-3:] if err.strip() else [],
    }


# --------------------------------------------------------------------------- #
# 结果排版
# --------------------------------------------------------------------------- #
def format_result(result: dict, limit: int = 40) -> str:
    icon = {"critical": "严重", "high": "高", "medium": "中", "low": "低", "info": "信息"}
    lines = [f"目标：{result['target']}",
             f"扫描器：{result['scanner']}　发现：{result['count']} 条"
             + (f"　耗时：{result.get('duration_sec')}s" if result.get("duration_sec") else "")]
    if result.get("timed_out"):
        lines.append("注意：扫描超时，结果可能不完整。")
    if not result["findings"]:
        lines.append("没有发现匹配项。")
        return "\n".join(lines)
    for i, f in enumerate(result["findings"][:limit], 1):
        lines.append(f"{i}. [{icon.get(f['severity'], f['severity'])}] {f['title']}")
        lines.append(f"   id: {f['id']}")
        if f.get("evidence"):
            lines.append(f"   证据: {f['evidence']}")
        if f.get("remediation"):
            lines.append(f"   建议: {f['remediation']}")
    if result["count"] > limit:
        lines.append(f"…… 另有 {result['count'] - limit} 条未展开")
    return "\n".join(lines)


CHECKS = [
    ("security-headers", "检查 CSP / X-Frame-Options / HSTS 等安全响应头"),
    ("banner", "检查 Server / X-Powered-By 版本泄露"),
    ("cookies", "检查会话 Cookie 是否缺 HttpOnly / Secure / SameSite"),
    ("sensitive-paths", "探测 .git、.env、phpinfo、server-status、备份目录等"),
    ("directory-listing", "检查目录遍历"),
    ("robots", "检查 robots.txt 是否泄露管理路径"),
    ("http-methods", "检查是否开放 PUT / DELETE / TRACE"),
]


# --------------------------------------------------------------------------- #
# MCP 协议
# --------------------------------------------------------------------------- #
TOOLS = [
    {
        "name": "scan_target",
        "description": ("对授权靶场做一次非侵入式 Web 配置扫描：安全响应头、版本泄露、"
                        "Cookie 标记、敏感路径（.git/.env/phpinfo/backup）、目录遍历、"
                        "robots 泄露、危险 HTTP 方法。只允许 127.0.0.1 / 私有网段。"),
        "inputSchema": {
            "type": "object",
            "properties": {"url": {"type": "string", "description": "靶场地址，例如 http://127.0.0.1:8090"}},
            "required": ["url"],
        },
        "annotations": {"readOnlyHint": True, "openWorldHint": False},
    },
    {
        "name": "run_nuclei",
        "description": ("调用本机 nuclei 扫描靶场。默认用项目里的 nuclei-templates/（针对本地靶场写的小模板集，"
                        "几秒出结果）；也可以传 templates 指向其他模板目录。已禁用 intrusive/brute-force/fuzz/dos 类模板。"),
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "靶场地址"},
                "severities": {"type": "string", "description": "严重级别，逗号分隔，默认全选"},
                "tags": {"type": "string", "description": "模板标签过滤，默认不过滤"},
                "templates": {"type": "string", "description": "模板文件或目录，默认用项目的 nuclei-templates/"},
                "timeout_sec": {"type": "integer", "description": "超时秒数，默认 120", "minimum": 30, "maximum": 600},
            },
            "required": ["url"],
        },
        "annotations": {"readOnlyHint": True, "openWorldHint": False},
    },
    {
        "name": "list_checks",
        "description": "列出 scan_target 内置的检查项。",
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
                "instructions": "仅用于授权靶场的非侵入式漏洞扫描；拒绝公网目标。",
            }
        elif method == "ping":
            result = {}
        elif method == "tools/list":
            result = {"tools": TOOLS}
        elif method == "tools/call":
            name = params.get("name", "")
            args = params.get("arguments") or {}
            try:
                if name == "scan_target":
                    text = format_result(scan_target(args.get("url", "")))
                elif name == "run_nuclei":
                    text = format_result(run_nuclei(
                        args.get("url", ""),
                        severities=args.get("severities") or "info,low,medium,high,critical",
                        tags=args.get("tags") or "",
                        templates=args.get("templates") or "",
                        timeout_sec=int(args.get("timeout_sec") or 120),
                    ))
                elif name == "list_checks":
                    text = "\n".join(f"- {cid}: {desc}" for cid, desc in CHECKS)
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
            print(f"[vulnscan] bad json: {exc}", file=sys.stderr)
            continue
        reply = srv.handle(msg)
        if reply is not None:
            out.write((json.dumps(reply, ensure_ascii=False) + "\n").encode("utf-8"))
            out.flush()
    return 0


def selftest() -> int:
    srv = Server()
    msgs = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": PROTOCOL_VERSION}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "list_checks", "arguments": {}}},
    ]
    for m in msgs:
        print(json.dumps(srv.handle(m), ensure_ascii=False)[:300])
    return 0


if __name__ == "__main__":
    if "--selftest" in sys.argv:
        raise SystemExit(selftest())
    raise SystemExit(serve())
