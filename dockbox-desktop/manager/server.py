import http.client
import json
import os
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
DESKTOP_CONTAINER = os.environ.get("DESKTOP_CONTAINER", "dockbox-desktop_desktop_1")
DOCKER_SOCK = os.environ.get("DOCKER_SOCK", "/var/run/docker.sock")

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


class UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, socket_path: str, timeout: int = 20):
        super().__init__("localhost", timeout=timeout)
        self.socket_path = socket_path

    def connect(self):
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self.socket_path)
        self.sock = sock


def docker_action(action: str) -> tuple[bool, str]:
    if not os.path.exists(DOCKER_SOCK):
        return False, "Docker socket not mounted"
    path = f"/containers/{DESKTOP_CONTAINER}/{action}"
    if action == "stop":
        path += "?t=10"
    try:
        conn = UnixHTTPConnection(DOCKER_SOCK, timeout=20)
        conn.request("POST", path, headers={"Host": "localhost", "Content-Length": "0"})
        resp = conn.getresponse()
        resp.read()
        conn.close()
        return resp.status in (200, 204, 304), f"HTTP {resp.status}"
    except OSError as exc:
        return False, str(exc)


def load_config() -> dict:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    if CONFIG_PATH.exists():
        try:
            return json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            pass
    return {"desktopState": "unconfigured"}


def save_config(cfg: dict) -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    CONFIG_PATH.write_text(json.dumps(cfg, indent=2), encoding="utf-8")


def read_resources() -> dict:
    mem_total_kb = 0
    mem_avail_kb = 0
    try:
        for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
            if line.startswith("MemTotal:"):
                mem_total_kb = int(line.split()[1])
            elif line.startswith("MemAvailable:"):
                mem_avail_kb = int(line.split()[1])
    except OSError:
        pass
    used_mb = max(0, (mem_total_kb - mem_avail_kb) // 1024)
    total_mb = max(1, mem_total_kb // 1024)
    ram_pct = round((used_mb / total_mb) * 100) if mem_total_kb else 0

    load_1m = 0.0
    try:
        load_1m = float(Path("/proc/loadavg").read_text(encoding="utf-8").split()[0])
    except (OSError, ValueError, IndexError):
        pass
    cpus = os.cpu_count() or 1
    cpu_pct = min(100, round((load_1m / cpus) * 100))

    return {
        "ramUsedMb": used_mb,
        "ramTotalMb": total_mb,
        "ramPct": ram_pct,
        "cpuPct": cpu_pct,
        "load1m": round(load_1m, 2),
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
                if lk in HOP_HEADERS or lk in ("content-length", "x-frame-options", "content-security-policy"):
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

    def _handle(self):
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
            self._send_json(200, {"desktopState": cfg.get("desktopState", "unconfigured"), "selkiesUrl": "/desktop/"})
            return

        if parsed.path == "/api/resources" and self.command == "GET":
            self._send_json(200, read_resources())
            return

        if self.command == "POST":
            cfg = load_config()
            if parsed.path in ("/api/begin", "/api/boot"):
                ok, detail = docker_action("start")
                cfg["desktopState"] = "running"
                save_config(cfg)
                self._send_json(200, {"ok": True, "desktopState": "running", "containerStarted": ok, "detail": detail})
                return
            if parsed.path == "/api/shutdown":
                ok, detail = docker_action("stop")
                cfg["desktopState"] = "stopped"
                save_config(cfg)
                self._send_json(200, {"ok": True, "desktopState": "stopped", "containerStopped": ok, "detail": detail})
                return

        self._send_json(404, {"error": "Not found"})

    do_GET = _handle
    do_POST = _handle
    do_HEAD = _handle
    do_PUT = _handle
    do_DELETE = _handle
    do_OPTIONS = _handle


if __name__ == "__main__":
    server = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    print(f"dockbox-desktop manager listening on :{PORT}")
    server.serve_forever()
