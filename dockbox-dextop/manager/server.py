import hashlib
import json
import os
import secrets
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

PORT = int(os.environ.get("PORT", "8080"))
DATA_DIR = Path(os.environ.get("DATA_DIR", "/data"))
CONFIG_PATH = DATA_DIR / "config.json"
SELKIES_URL = os.environ.get("SELKIES_URL", "http://desktop:8080")

AVAILABLE_APPS = [
    {"id": "firefox", "name": "Firefox", "size": "280 MB", "package": "firefox"},
    {"id": "vscode", "name": "VS Code", "size": "390 MB", "package": "code"},
    {"id": "libreoffice", "name": "LibreOffice", "size": "620 MB", "package": "libreoffice"},
    {"id": "vlc", "name": "VLC", "size": "140 MB", "package": "vlc"},
    {"id": "gimp", "name": "GIMP", "size": "210 MB", "package": "gimp"},
    {"id": "htop", "name": "htop", "size": "2 MB", "package": "htop"},
]


def load_config() -> dict:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    if CONFIG_PATH.exists():
        try:
            return json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            pass
    return {
        "configured": False,
        "passwordSalt": "",
        "passwordHash": "",
        "apps": ["firefox"],
        "ramLimitMb": 4096,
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


class Handler(BaseHTTPRequestHandler):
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

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path in ("/", "/index.html"):
            html = (Path(__file__).parent / "index.html").read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(html)))
            self.end_headers()
            self.wfile.write(html)
            return

        if parsed.path == "/api/status":
            cfg = load_config()
            self._send_json(
                200,
                {
                    "configured": cfg["configured"],
                    "desktopState": cfg["desktopState"],
                    "apps": cfg["apps"],
                    "ramLimitMb": cfg["ramLimitMb"],
                    "availableApps": AVAILABLE_APPS,
                    "selkiesUrl": SELKIES_URL,
                },
            )
            return

        self._send_json(404, {"error": "Not found"})

    def do_POST(self):
        parsed = urlparse(self.path)
        body = self._read_json()
        cfg = load_config()

        if parsed.path == "/api/setup":
            password = str(body.get("password", "")).strip()
            if len(password) < 4:
                self._send_json(400, {"error": "Password must be at least 4 characters."})
                return
            apps = [a for a in body.get("apps", []) if any(x["id"] == a for x in AVAILABLE_APPS)]
            ram = int(body.get("ramLimitMb", 4096))
            if ram not in (2048, 4096, 6144, 8192):
                ram = 4096
            salt, digest = hash_password(password)
            cfg.update(
                {
                    "configured": True,
                    "passwordSalt": salt,
                    "passwordHash": digest,
                    "apps": apps,
                    "ramLimitMb": ram,
                    "desktopState": "running",
                }
            )
            save_config(cfg)
            self._send_json(200, {"ok": True, "desktopState": "running"})
            return

        if parsed.path == "/api/settings":
            if "ramLimitMb" in body:
                ram = int(body["ramLimitMb"])
                if ram in (2048, 4096, 6144, 8192):
                    cfg["ramLimitMb"] = ram
            if "apps" in body:
                cfg["apps"] = [a for a in body["apps"] if any(x["id"] == a for x in AVAILABLE_APPS)]
            new_pw = str(body.get("password", "")).strip()
            if new_pw:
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


if __name__ == "__main__":
    server = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    print(f"selkies-desktop manager listening on :{PORT}")
    server.serve_forever()
