import http.client
import json
import os
import socket
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

PORT = int(os.environ.get("PORT", "8080"))
DOCKER_SOCK = os.environ.get("DOCKER_SOCK", "/var/run/docker.sock")


class UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, socket_path: str, timeout: int = 10):
        super().__init__("localhost", timeout=timeout)
        self.socket_path = socket_path

    def connect(self):
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self.socket_path)
        self.sock = sock


def docker_get(path: str):
    if not os.path.exists(DOCKER_SOCK):
        return None
    try:
        conn = UnixHTTPConnection(DOCKER_SOCK, timeout=10)
        conn.request("GET", path, headers={"Host": "localhost"})
        resp = conn.getresponse()
        raw = resp.read()
        conn.close()
        if resp.status != 200:
            return None
        return json.loads(raw.decode("utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def subnet_of(ip: str) -> str:
    parts = ip.split(".")
    return ".".join(parts[:3]) + ".x" if len(parts) == 4 else ip


def resolve_name(ip: str) -> str:
    try:
        name, _, _ = socket.gethostbyaddr(ip)
        return name.split(".")[0]
    except OSError:
        return "NoName"


def scan_network() -> dict:
    nodes: list[dict] = []
    edges: list[dict] = []
    node_ids: set[str] = set()
    subnets: dict[str, str] = {}

    def add_node(node: dict):
        if node["id"] not in node_ids:
            node_ids.add(node["id"])
            nodes.append(node)

    # 1. Read ARP table for real LAN devices
    arp_path = Path("/proc/net/arp")
    if arp_path.exists():
        try:
            lines = arp_path.read_text(encoding="utf-8").splitlines()[1:]
        except OSError:
            lines = []
        for line in lines:
            cols = line.split()
            if len(cols) < 6:
                continue
            ip, _, flags, mac, _, dev = cols[:6]
            if flags == "0x0" or mac == "00:00:00:00:00:00":
                continue
            sub = subnet_of(ip)
            sub_id = f"subnet:{sub}"
            if sub not in subnets:
                subnets[sub] = sub_id
                add_node({
                    "id": sub_id,
                    "label": sub,
                    "type": "subnet",
                    "prefix": ".".join(ip.split(".")[:3]),
                    "meta": {"Prefix": ".".join(ip.split(".")[:3]), "Type": "LAN Subnet"},
                })
            host_id = f"host:{ip}"
            host_name = resolve_name(ip)
            add_node({
                "id": host_id,
                "label": f"{host_name}\n({dev})",
                "type": "host",
                "ip": ip,
                "mac": mac,
                "iface": dev,
                "subnet": sub,
                "meta": {"IP": ip, "MAC": mac, "Interface": dev, "Subnet": sub},
            })
            edges.append({"from": sub_id, "to": host_id, "dashed": False})

    # Link multiple LAN subnets as inter-subnet routes
    sub_list = list(subnets.values())
    for i in range(1, len(sub_list)):
        edges.append({"from": sub_list[i], "to": sub_list[0], "dashed": True})

    # 2. Read Docker networks and containers (read-only)
    primary_parent = sub_list[0] if sub_list else None
    containers = docker_get("/containers/json") or []
    net_seen: set[str] = set()

    if primary_parent is None:
        primary_parent = "subnet:host"
        add_node({
            "id": primary_parent,
            "label": "Local Host",
            "type": "subnet",
            "meta": {"Type": "Host"},
        })

    for c in containers:
        names = c.get("Names") or ["/container"]
        cname = names[0].lstrip("/")
        cid = f"container:{c.get('Id', cname)[:12]}"
        state = c.get("State", "unknown")
        image = c.get("Image", "")
        nets = (c.get("NetworkSettings") or {}).get("Networks") or {}
        add_node({
            "id": cid,
            "label": cname,
            "type": "container",
            "meta": {"Image": image, "State": state, "Networks": ", ".join(nets.keys()) or "none"},
        })
        for nname, ndata in nets.items():
            nid = f"net:{nname}"
            if nid not in net_seen:
                net_seen.add(nid)
                add_node({
                    "id": nid,
                    "label": nname,
                    "type": "network",
                    "meta": {"Type": "Docker Network", "Gateway": ndata.get("Gateway", "—")},
                })
                edges.append({"from": primary_parent, "to": nid, "dashed": False})
            edges.append({"from": nid, "to": cid, "dashed": False})

    return {
        "scannedAt": int(time.time()),
        "nodeCount": len(nodes),
        "edgeCount": len(edges),
        "nodes": nodes,
        "edges": edges,
    }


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
        if parsed.path == "/api/map":
            self._send_json(200, scan_network())
            return
        self._send_json(404, {"error": "Not found"})

    def do_POST(self):
        parsed = urlparse(self.path)
        if parsed.path == "/api/scan":
            self._send_json(200, scan_network())
            return
        self._send_json(404, {"error": "Not found"})


if __name__ == "__main__":
    server = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    print(f"dockbox-map listening on :{PORT}")
    server.serve_forever()
