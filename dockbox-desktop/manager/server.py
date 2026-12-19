import hashlib
import http.client
import json
import os
import secrets
import select
import socket
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

PORT = int(os.environ.get("PORT", "8080"))
DATA_DIR = Path(os.environ.get("DATA_DIR", "/data"))
CONFIG_PATH = DATA_DIR / "config.json"
DESKTOP_HOST = os.environ.get("DESKTOP_HOST", "desktop")
DESKTOP_PORT = int(os.environ.get("DESKTOP_PORT", "3000"))

AVAILABLE_APPS = [
    {"id": "firefox", "name": "Firefox", "category": "Browser", "size": "280 MB", "package": "firefox"},
    {"id": "chromium", "name": "Chromium", "category": "Browser", "size": "320 MB", "package": "chromium"},
    {"id": "vscode", "name": "VS Code", "category": "Dev", "size": "390 MB", "package": "code"},
    {"id": "git", "name": "Git", "category": "Dev", "size": "45 MB", "package": "git"},
    {"id": "python3", "name": "Python 3", "category": "Dev", "size": "60 MB", "package": "python3"},
    {"id": "libreoffice", "name": "LibreOffice", "category": "Office", "size": "620 MB", "package": "libreoffice"},
    {"id": "evince", "name": "Evince PDF", "category": "Office", "size": "35 MB", "package": "evince"},
    {"id": "vlc", "name": "VLC", "category": "Media", "size": "140 MB", "package": "vlc"},
    {"id": "mpv", "name": "mpv", "category": "Media", "size": "55 MB", "package": "mpv"},
    {"id": "gimp", "name": "GIMP", "category": "Graphics", "size": "210 MB", "package": "gimp"},
    {"id": "inkscape", "name": "Inkscape", "category": "Graphics", "size": "195 MB", "package": "inkscape"},
    {"id": "htop", "name": "htop", "category": "System", "size": "2 MB", "package": "htop"},
    {"id": "tmux", "name": "tmux", "category": "System", "size": "3 MB", "package": "tmux"},
    {"id": "curl", "name": "curl", "category": "System", "size": "4 MB", "package": "curl"},
]


def load_config() -> dict:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    if CONFIG_PATH.exists():
        try:
            cfg = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
            cfg.setdefault("theme", "light")
            cfg.setdefault("apps", ["firefox"])
            cfg.setdefault("ramLimitMb", 2048)
            return cfg
        except json.JSONDecodeError:
            pass
    return {
        "configured": False,
        "passwordSalt": "",
        "passwordHash": "",
        "apps": ["firefox"],
        "ramLimitMb": 2048,
        "theme": "light",
        "desktopState": "unconfigured",
    }


def save_config(cfg: dict) -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    CONFIG_PATH.write_text(json.dumps(cfg, indent=2), encoding="utf-8")


def hash_password(password: str, salt: str | None = None) -> tuple[str, str]:
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt.encode("utf-8"), 120_000
    ).hex()
    return salt, digest


HOP_HEADERS = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
    "host",
}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format, *args):
        return

    def _send_json(self, code: int, payload: dict) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self) -> dict:
        length = int(self.headers.get("Content-Length", "0"))
        if length == 0:
            return {}
        return json.loads(self.rfile.read(length).decode("utf-8"))

    def _tunnel_websocket(self, target_path: str) -> None:
        try:
            upstream = socket.create_connection((DESKTOP_HOST, DESKTOP_PORT), timeout=10)
        except OSError:
            self.send_response(502)
            self.end_headers()
            return

        req_lines = [f"{self.command} {target_path} HTTP/1.1"]
        for k, v in self.headers.items():
            if k.lower() == "host":
                req_lines.append(f"Host: {DESKTOP_HOST}:{DESKTOP_PORT}")
            else:
                req_lines.append(f"{k}: {v}")
        req_lines.append("")
        req_lines.append("")
        upstream.sendall("\r\n".join(req_lines).encode("latin-1"))

        client = self.connection
        sockets = [client, upstream]
        try:
            while True:
                readable, _, _ = select.select(sockets, [], [], 60)
                if not readable:
                    break
                for s in readable:
                    data = s.recv(65536)
                    if not data:
                        return
                    (upstream if s is client else client).sendall(data)
        except OSError:
            pass
        finally:
            try:
                upstream.close()
            except OSError:
                pass

    def _proxy_desktop(self) -> None:
        parsed = urlparse(self.path)
        sub_path = parsed.path[len("/desktop"):] or "/"
        if parsed.query:
            sub_path = f"{sub_path}?{parsed.query}"

        if self.headers.get("Upgrade", "").lower() == "websocket":
            self._tunnel_websocket(sub_path)
            return

        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length) if length > 0 else None
        headers = {k: v for k, v in self.headers.items() if k.lower() not in HOP_HEADERS}
        headers["Host"] = f"{DESKTOP_HOST}:{DESKTOP_PORT}"

        conn = http.client.HTTPConnection(DESKTOP_HOST, DESKTOP_PORT, timeout=30)
        try:
            conn.request(self.command, sub_path, body=body, headers=headers)
            resp = conn.getresponse()
            data = resp.read()
            self.send_response(resp.status, resp.reason)
            for k, v in resp.getheaders():
                lk = k.lower()
                if lk in HOP_HEADERS or lk == "content-length":
                    continue
                if lk == "x-frame-options":
                    continue
                if lk == "content-security-policy":
                    continue
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(data)
        except OSError:
            self._send_json(502, {"error": "Desktop container is starting or unreachable."})
        finally:
            conn.close()

    def _handle_api_or_static(self):
        parsed = urlparse(self.path)
        if parsed.path.startswith("/desktop"):
            self._proxy_desktop()
            return

        if parsed.path in ("/", "/index.html"):
            html = (Path(__file__).parent / "index.html").read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(html)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(html)
            return

        if parsed.path == "/api/status" and self.command == "GET":
            cfg = load_config()
            self._send_json(
                200,
                {
                    "configured": cfg["configured"],
                    "desktopState": cfg["desktopState"],
                    "apps": cfg["apps"],
                    "ramLimitMb": cfg["ramLimitMb"],
                    "theme": cfg.get("theme", "light"),
                    "availableApps": AVAILABLE_APPS,
                    "selkiesUrl": "/desktop/",
                },
            )
            return

        if self.command == "POST":
            body = self._read_json()
            cfg = load_config()

            if parsed.path == "/api/setup":
                password = str(body.get("password", "")).strip()
                if len(password) < 4:
                    self._send_json(400, {"error": "Password must be at least 4 characters."})
                    return
                apps = [a for a in body.get("apps", []) if any(x["id"] == a for x in AVAILABLE_APPS)]
                ram = int(body.get("ramLimitMb", 2048))
                if ram not in (1024, 2048, 4096, 6144):
                    ram = 2048
                theme = "dark" if body.get("theme") == "dark" else "light"
                salt, digest = hash_password(password)
                cfg.update(
                    {
                        "configured": True,
                        "passwordSalt": salt,
                        "passwordHash": digest,
                        "apps": apps,
                        "ramLimitMb": ram,
                        "theme": theme,
                        "desktopState": "running",
                    }
                )
                save_config(cfg)
                self._send_json(200, {"ok": True, "desktopState": "running"})
                return

            if parsed.path == "/api/settings":
                if "ramLimitMb" in body:
                    ram = int(body["ramLimitMb"])
                    if ram in (1024, 2048, 4096, 6144):
                        cfg["ramLimitMb"] = ram
                if "apps" in body:
                    cfg["apps"] = [a for a in body["apps"] if any(x["id"] == a for x in AVAILABLE_APPS)]
                if "theme" in body:
                    cfg["theme"] = "dark" if body["theme"] == "dark" else "light"
                save_config(cfg)
                self._send_json(200, {"ok": True})
                return

            if parsed.path == "/api/password":
                new_pw = str(body.get("password", "")).strip()
                if len(new_pw) < 4:
                    self._send_json(400, {"error": "Password must be at least 4 characters."})
                    return
                salt, digest = hash_password(new_pw)
                cfg["passwordSalt"] = salt
                cfg["passwordHash"] = digest
                save_config(cfg)
                self._send_json(200, {"ok": True})
                return

            if parsed.path == "/api/shutdown":
                cfg["desktopState"] = "stopped"
                save_config(cfg)
                self._send_json(200, {"ok": True, "desktopState": "stopped"})
                return

            if parsed.path == "/api/boot":
                if not cfg["configured"]:
                    self._send_json(400, {"error": "Complete setup first."})
                    return
                cfg["desktopState"] = "running"
                save_config(cfg)
                self._send_json(200, {"ok": True, "desktopState": "running"})
                return

        self._send_json(404, {"error": "Not found"})

    do_GET = _handle_api_or_static
    do_POST = _handle_api_or_static
    do_HEAD = _handle_api_or_static
    do_PUT = _handle_api_or_static
    do_DELETE = _handle_api_or_static
    do_OPTIONS = _handle_api_or_static


if __name__ == "__main__":
    server = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    print(f"dockbox-desktop manager listening on :{PORT}")
    server.serve_forever()
