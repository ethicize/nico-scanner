"""本地靶场：一个故意留有常见配置缺陷的迷你 Web 应用（仅监听 127.0.0.1）。

为什么自己搭：DVWA 要拉 Docker 镜像，国内网络经常拉不动；而本周要验证的是
"MCP 扫描工具能不能发现问题"，靶场只要覆盖足够的缺陷类型就行。这个靶场
模仿 DVWA 的登录页和 phpinfo/git 泄露等常见问题，所有缺陷都是有意留的。

启动：
    python lab/target_app.py            # http://127.0.0.1:8090
"""
from __future__ import annotations

import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = 8090

LOGIN_PAGE = """<!DOCTYPE html>
<html><head><title>DVWA-like Lab - Login</title></head>
<body>
<h1>Welcome to the Local Vulnerable Lab</h1>
<p>This host is intentionally misconfigured. Authorized testing only.</p>
<form method="post" action="/login.php">
  <input name="username" placeholder="Username">
  <input name="password" type="password" placeholder="Password">
  <button>Login</button>
</form>
<!-- debug: default credentials admin/password still enabled -->
</body></html>"""

PHPINFO = """<!DOCTYPE html><html><head><title>phpinfo()</title></head><body>
<h1>PHP Version 7.4.3</h1>
<table>
<tr><td>System</td><td>Linux lab 5.4.0</td></tr>
<tr><td>Server API</td><td>Apache 2.4.49</td></tr>
<tr><td>DOCUMENT_ROOT</td><td>/var/www/html</td></tr>
<tr><td>MYSQL_ROOT_PASSWORD</td><td>lab-only-not-a-real-secret</td></tr>
</table></body></html>"""

SERVER_STATUS = """<!DOCTYPE html><html><head><title>Apache Status</title></head><body>
<h1>Apache Server Status for 127.0.0.1</h1>
<dl><dt>Server Version: Apache/2.4.49 (Ubuntu)</dt>
<dt>Server MPM: prefork</dt><dt>Current Time: now</dt></dl>
</body></html>"""

ADMIN_INDEX = """<!DOCTYPE html><html><head><title>Index of /admin</title></head><body>
<h1>Index of /admin</h1>
<pre><a href="../">../</a>
<a href="backup.sql">backup.sql</a>
<a href="config.php.bak">config.php.bak</a>
<a href="users.csv">users.csv</a></pre>
</body></html>"""


class LabHandler(BaseHTTPRequestHandler):
    server_version = "Apache/2.4.49"
    sys_version = "(Ubuntu)"

    def _send(self, code: int, body: str, ctype: str = "text/html; charset=utf-8",
              extra: dict | None = None) -> None:
        raw = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        # 故意缺安全头；X-Powered-By 泄露技术栈
        self.send_header("X-Powered-By", "PHP/7.4.3")
        # 故意不带 HttpOnly / Secure / SameSite
        self.send_header("Set-Cookie", "PHPSESSID=lab1234567890; path=/")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:  # noqa: N802
        path = self.path.split("?")[0]
        routes = {
            "/": (200, LOGIN_PAGE),
            "/login.php": (200, LOGIN_PAGE),
            "/phpinfo.php": (200, PHPINFO),
            "/server-status": (200, SERVER_STATUS),
            "/admin/": (200, ADMIN_INDEX),
            "/admin": (301, ""),
            "/backup/": (200, ADMIN_INDEX),
            "/.git/HEAD": (200, "ref: refs/heads/main\n"),
            "/.git/config": (200, "[core]\n\trepositoryformatversion = 0\n[remote \"origin\"]\n"),
            "/.env": (200, "APP_ENV=local\nDB_PASSWORD=lab-only-not-a-real-secret\n"),
            "/robots.txt": (200, "User-agent: *\nDisallow: /admin/\nDisallow: /backup/\n",
                            ),
        }
        item = routes.get(path)
        if item is None:
            self._send(404, "<h1>404 Not Found</h1>")
            return
        code, body = item[0], item[1]
        if path == "/admin":
            self._send(301, "", extra={"Location": "/admin/"})
            return
        self._send(code, body)

    def do_HEAD(self) -> None:  # noqa: N802
        self.do_GET()

    def do_OPTIONS(self) -> None:  # noqa: N802
        self.send_response(200)
        self.send_header("Allow", "GET, HEAD, OPTIONS, PUT, DELETE")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, fmt: str, *args) -> None:  # 安静一点
        sys.stderr.write("[lab] %s - %s\n" % (self.address_string(), fmt % args))


def main() -> int:
    srv = ThreadingHTTPServer(("127.0.0.1", PORT), LabHandler)
    print(f"lab listening on http://127.0.0.1:{PORT} (authorized local testing only)")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
