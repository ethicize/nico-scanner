"""nico（nico）漏扫智能体 —— Web 后端。

只做三件事：
1. 接收扫描任务，后台线程调用 agent/mcp 里的同一套扫描引擎（内置检查 + nuclei）；
2. 把结果去重、统计，供前端轮询；
3. 调用 report_server 生成 md/docx 报告并下载。

不引入任何第三方依赖，标准库起一个 HTTP 服务即可：
    python webui/server.py            # http://127.0.0.1:8099
"""
from __future__ import annotations

import json
import mimetypes
import os
import re
import sys
import threading
import time
import urllib.parse
import uuid
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "mcp"))
try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:  # noqa: BLE001
    pass

import report_server  # noqa: E402
import vulnscan_server  # noqa: E402

STATIC = ROOT / "webui" / "static"
REPORT_DIR = ROOT / "reports" / "web"
REPORT_DIR.mkdir(parents=True, exist_ok=True)

HOST = "127.0.0.1"
PORT = 8099
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
JOBS: dict[str, dict] = {}
LOCK = threading.Lock()


# --------------------------------------------------------------------------- #
# 分析与去重
# --------------------------------------------------------------------------- #
def _path_of(evidence: str) -> str | None:
    if "http://" in evidence or "https://" in evidence:
        try:
            p = urllib.parse.urlparse(evidence)
            path = p.path or "/"
            return path.rstrip("/") or "/"
        except Exception:  # noqa: BLE001
            return None
    return None


_PATH_RE = re.compile(r"(/\.?[A-Za-z0-9._\-]{1,40}(?:/[A-Za-z0-9._\-]{1,40})*)")


def _key_of(f: dict) -> str:
    """给一条发现算去重键：优先取 URL/证据/标题里的路径，其次是规则 id。"""
    path = _path_of(f.get("evidence", ""))
    if not path:
        for text in (f.get("evidence", ""), f.get("title", "")):
            m = _PATH_RE.search(text)
            if m:
                path = m.group(1).rstrip("/") or "/"
                break
    if path:
        low = path.lower()
        if low.startswith("/.git"):
            return "/.git"
        if low in ("/admin", "/admin/"):
            return "/admin"
        return low
    return "id:" + str(f.get("id") or f.get("title", ""))


def dedup(findings: list[dict]) -> list[dict]:
    merged: dict[str, dict] = {}
    for f in findings:
        key = _key_of(f)
        old = merged.get(key)
        if old is None:
            merged[key] = dict(f)
            continue
        if SEV_ORDER.get(f.get("severity", "info"), 9) < SEV_ORDER.get(old.get("severity", "info"), 9):
            merged[key] = {**f, "evidence": f.get("evidence", "") + "；" + old.get("evidence", "")}
        else:
            old["evidence"] = old.get("evidence", "") + "；" + f.get("evidence", "")
    out = list(merged.values())
    out.sort(key=lambda x: SEV_ORDER.get(x.get("severity", "info"), 9))
    return out


def summarize(findings: list[dict]) -> dict:
    counts = {k: 0 for k in SEV_ORDER}
    for f in findings:
        counts[f.get("severity", "info")] = counts.get(f.get("severity", "info"), 0) + 1
    return {"total": len(findings), **counts}


def build_conclusion(findings: list[dict]) -> str:
    high = [f for f in findings if f["severity"] in ("critical", "high")]
    mid = [f for f in findings if f["severity"] == "medium"]
    low = [f for f in findings if f["severity"] in ("low", "info")]
    lines = []
    if high:
        lines.append("P0（立即处理）：" + "；".join(f["title"] for f in high[:4]))
    if mid:
        lines.append("P1（一周内）：" + "；".join(f["title"] for f in mid[:4]))
    if low:
        lines.append("P2（排期加固）：" + "；".join(f["title"] for f in low[:4]))
    lines.append("修复后请重新扫描同一目标复核，确认对应条目消失。")
    return "\n".join(lines)


# --------------------------------------------------------------------------- #
# 扫描任务
# --------------------------------------------------------------------------- #
def run_job(job_id: str, target: str) -> None:
    job = JOBS[job_id]
    try:
        def stage(name: str, progress: int) -> None:
            job["stage"] = name
            job["progress"] = progress

        stage("builtin", 15)
        builtin = vulnscan_server.scan_target(target)
        job["builtin_count"] = builtin["count"]

        stage("nuclei", 55)
        nuclei = vulnscan_server.run_nuclei(target, timeout_sec=120)
        job["nuclei_count"] = nuclei["count"]

        stage("analyze", 85)
        findings = dedup(builtin["findings"] + nuclei["findings"])
        job["findings"] = findings
        job["summary"] = summarize(findings)

        stage("done", 100)
        job["status"] = "done"
        job["finished"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    except Exception as exc:  # noqa: BLE001
        job["status"] = "error"
        job["error"] = str(exc)


# --------------------------------------------------------------------------- #
# HTTP
# --------------------------------------------------------------------------- #
class Handler(BaseHTTPRequestHandler):
    server_version = "nico/1.0"

    def log_message(self, fmt: str, *args) -> None:  # 安静
        sys.stderr.write("[web] %s - %s\n" % (self.address_string(), fmt % args))

    # ---------- helpers ----------
    def send_json(self, data: dict, code: int = 200) -> None:
        raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def send_file(self, path: Path, download: bool = False) -> None:
        if not path.exists() or not path.is_file():
            self.send_json({"error": "文件不存在"}, 404)
            return
        total = path.stat().st_size
        ctype = mimetypes.guess_type(path.name)[0] or "application/octet-stream"

        # Range 支持：视频拖动进度条、边下边播都靠它
        start, end, status = 0, total - 1, 200
        rng = self.headers.get("Range")
        if rng and rng.startswith("bytes="):
            part = rng[6:].split(",")[0].strip()
            s, _, e = part.partition("-")
            try:
                if s:
                    start = int(s)
                if e:
                    end = int(e)
            except ValueError:
                start, end = 0, total - 1
            if start >= total:
                self.send_response(416)
                self.send_header("Content-Range", f"bytes */{total}")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            end = min(end, total - 1)
            status = 206

        length = end - start + 1
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Accept-Ranges", "bytes")
        self.send_header("Content-Length", str(length))
        if status == 206:
            self.send_header("Content-Range", f"bytes {start}-{end}/{total}")
        if download:
            self.send_header("Content-Disposition",
                             f'attachment; filename="{urllib.parse.quote(path.name)}"')
        self.end_headers()
        if self.command == "HEAD":
            return
        with open(path, "rb") as fh:
            fh.seek(start)
            remaining = length
            while remaining > 0:
                chunk = fh.read(min(65536, remaining))
                if not chunk:
                    break
                self.wfile.write(chunk)
                remaining -= len(chunk)

    def read_json(self) -> dict:
        n = int(self.headers.get("Content-Length", 0))
        if not n:
            return {}
        try:
            return json.loads(self.rfile.read(n).decode("utf-8"))
        except Exception:  # noqa: BLE001
            return {}

    # ---------- routes ----------
    def do_GET(self) -> None:  # noqa: N802
        path = urllib.parse.urlparse(self.path).path
        if path in ("/", "/index.html"):
            self.send_file(STATIC / "index.html")
            return
        if path.startswith("/static/"):
            name = path[len("/static/"):]
            target = (STATIC / name).resolve()
            if STATIC.resolve() not in target.parents:
                self.send_json({"error": "forbidden"}, 403)
                return
            self.send_file(target)
            return
        if path.startswith("/reports/"):
            name = os.path.basename(path[len("/reports/"):])
            self.send_file(REPORT_DIR / name, download=True)
            return
        if path.startswith("/api/scan/"):
            job_id = path.rsplit("/", 1)[-1]
            job = JOBS.get(job_id)
            if not job:
                self.send_json({"error": "任务不存在"}, 404)
                return
            self.send_json(job)
            return
        if path == "/api/history":
            items = [{"id": j["id"], "target": j["target"], "status": j["status"],
                      "finished": j.get("finished"), "summary": j.get("summary")}
                     for j in list(JOBS.values())[-12:]][::-1]
            self.send_json({"items": items})
            return
        if path == "/api/health":
            self.send_json({"ok": True, "time": datetime.now().isoformat(timespec="seconds")})
            return
        self.send_json({"error": "not found"}, 404)

    def do_HEAD(self) -> None:  # noqa: N802
        """浏览器加载 <video> 时会先发 HEAD 探测，静态文件必须支持。"""
        path = urllib.parse.urlparse(self.path).path
        if path.startswith("/static/"):
            name = path[len("/static/"):]
            target = (STATIC / name).resolve()
            if STATIC.resolve() not in target.parents:
                self.send_response(403)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            self.send_file(target)
            return
        if path.startswith("/reports/"):
            name = os.path.basename(path[len("/reports/"):])
            self.send_file(REPORT_DIR / name, download=True)
            return
        self.send_response(405)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_POST(self) -> None:  # noqa: N802
        path = urllib.parse.urlparse(self.path).path
        body = self.read_json()

        if path == "/api/scan":
            target = str(body.get("target", "")).strip()
            try:
                vulnscan_server.check_target(target)
            except Exception as exc:  # noqa: BLE001
                self.send_json({"error": str(exc)}, 400)
                return
            job_id = uuid.uuid4().hex[:12]
            JOBS[job_id] = {
                "id": job_id, "target": target, "status": "running", "stage": "init",
                "progress": 0, "started": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "findings": [], "summary": {}, "builtin_count": 0, "nuclei_count": 0,
            }
            threading.Thread(target=run_job, args=(job_id, target), daemon=True).start()
            self.send_json({"job_id": job_id})
            return

        if path == "/api/report":
            job = JOBS.get(str(body.get("job_id", "")))
            if not job or job["status"] != "done":
                self.send_json({"error": "任务未完成"}, 400)
                return
            fmt = str(body.get("format", "md")).lower()
            title = f"{job['target']} 漏洞扫描报告"
            summary = (f"对 {job['target']} 执行非侵入式配置与暴露面扫描：内置检查 {job['builtin_count']} 条，"
                       f"nuclei 模板扫描 {job['nuclei_count']} 条，合并去重后 {job['summary']['total']} 条。"
                       f"本工具不覆盖 SQL 注入、XSS 等参数级漏洞。")
            out = REPORT_DIR / f"nico-{job['id']}.{fmt}"
            try:
                r = report_server.render_report({
                    "format": fmt, "title": title, "target": job["target"],
                    "scanner": "nico（内置检查 + nuclei 模板）",
                    "summary": summary, "conclusion": build_conclusion(job["findings"]),
                    "findings": job["findings"], "output_path": str(out),
                })
            except Exception as exc:  # noqa: BLE001
                self.send_json({"error": str(exc)}, 500)
                return
            self.send_json({"url": f"/reports/{Path(r['path']).name}", "bytes": r["bytes"], "format": fmt})
            return

        self.send_json({"error": "not found"}, 404)


def main() -> int:
    srv = ThreadingHTTPServer((HOST, PORT), Handler)
    print(f"nico 已启动：http://{HOST}:{PORT}")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
