import concurrent.futures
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

# Optional fast scan cache so repeated page loads are instant
_cache: dict = {"data": None, "ts": 0.0}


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
        return "Device"


def get_default_gateway() -> str | None:
    try:
        for line in Path("/proc/net/route").read_text(encoding="utf-8").splitlines()[1:]:
            cols = line.split()
            if len(cols) >= 3 and cols[1] == "00000000":
                gw_hex = cols[2]
                octets = [str(int(gw_hex[i:i + 2], 16)) for i in (6, 4, 2, 0)]
                return ".".join(octets)
    except OSError:
        pass
    return None


def get_dns_servers() -> list[str]:
    servers: list[str] = []
    try:
        for line in Path("/etc/resolv.conf").read_text(encoding="utf-8").splitlines():
            parts = line.strip().split()
            if len(parts) >= 2 and parts[0] == "nameserver":
                servers.append(parts[1])
    except OSError:
        pass
    return servers


def probe_ip(ip: str) -> dict | None:
    for port in (80, 443, 22, 53, 8080, 445):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.18)
        try:
            if s.connect_ex((ip, port)) == 0:
                s.close()
                return {"ip": ip, "port": port, "name": resolve_name(ip)}
        except OSError:
            pass
        finally:
            try:
                s.close()
            except OSError:
                pass
    return None


def detect_lan_prefix(containers: list[dict]) -> str | None:
    env_prefix = os.environ.get("LAN_PREFIX", "").strip()
    if env_prefix:
        return env_prefix
    # Quick probe of common home LAN gateways first so we don't accidentally pick Docker's 10.21.0.x bridge
    for candidate in ("192.168.0", "192.168.1", "10.0.0"):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.2)
        try:
            if s.connect_ex((f"{candidate}.1", 80)) == 0 or s.connect_ex((f"{candidate}.1", 53)) == 0 or s.connect_ex((f"{candidate}.1", 443)) == 0:
                s.close()
                return candidate
        except OSError:
            pass
        finally:
            try:
                s.close()
            except OSError:
                pass
    gw = get_default_gateway()
    if gw and not gw.startswith("172.") and not gw.startswith("10.21."):
        return ".".join(gw.split(".")[:3])
    return None


def scan_network(force: bool = False) -> dict:
    if not force and _cache["data"] and (time.time() - _cache["ts"]) < 30:
        return _cache["data"]

    nodes: list[dict] = []
    edges: list[dict] = []
    node_ids: set[str] = set()
    subnets: dict[str, str] = {}

    def add_node(node: dict):
        if node["id"] not in node_ids:
            node_ids.add(node["id"])
            nodes.append(node)

    def add_edge(src: str, dst: str, dashed: bool = False):
        if src in node_ids and dst in node_ids and src != dst:
            edges.append({"from": src, "to": dst, "dashed": dashed})

    containers = docker_get("/containers/json") or []
    lan_prefix = detect_lan_prefix(containers)
    gw_ip = get_default_gateway()
    dns_servers = get_dns_servers()

    # 1. Gateway node (top hub)
    gw_id = "gateway:main"
    add_node({
        "id": gw_id,
        "label": f"Gateway\n{gw_ip or 'router'}",
        "type": "subnet",
        "meta": {"IP": gw_ip or "unknown", "Role": "Default Gateway", "DNS": ", ".join(dns_servers) or "—"},
    })

    # 2. Primary LAN Subnet hub
    primary_sub = f"{lan_prefix}.x" if lan_prefix else (subnet_of(gw_ip) if gw_ip else "LAN")
    primary_sub_id = f"subnet:{primary_sub}"
    subnets[primary_sub] = primary_sub_id
    add_node({
        "id": primary_sub_id,
        "label": primary_sub,
        "type": "subnet",
        "meta": {"Prefix": lan_prefix or primary_sub, "Type": "LAN Subnet"},
    })
    add_edge(gw_id, primary_sub_id, dashed=False)

    # 3. DNS / AdGuard routing node (from resolv.conf or matching container)
    dns_id = None
    adguard_ctr_id = None
    for c in containers:
        cname = ((c.get("Names") or [""])[0]).lstrip("/").lower()
        img = (c.get("Image") or "").lower()
        if any(k in cname or k in img for k in ("adguard", "pihole", "unbound", "dns")):
            adguard_ctr_id = f"container:{c.get('Id', cname)[:12]}"
            break
    if dns_servers:
        dns_id = f"dns:{dns_servers[0]}"
        add_node({
            "id": dns_id,
            "label": f"DNS\n{dns_servers[0]}",
            "type": "network",
            "meta": {"Role": "DNS Resolver", "Servers": ", ".join(dns_servers)},
        })
        add_edge(gw_id, dns_id, dashed=True)

    # 4. Read ARP table for known LAN devices
    seen_ips: set[str] = set()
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
            seen_ips.add(ip)
            sub = subnet_of(ip)
            sub_id = f"subnet:{sub}"
            if sub not in subnets:
                subnets[sub] = sub_id
                add_node({"id": sub_id, "label": sub, "type": "subnet", "meta": {"Prefix": ".".join(ip.split(".")[:3]), "Type": "Subnet"}})
                add_edge(sub_id, primary_sub_id, dashed=True)
            host_id = f"host:{ip}"
            add_node({
                "id": host_id,
                "label": f"{resolve_name(ip)}\n({dev})",
                "type": "host",
                "meta": {"IP": ip, "MAC": mac, "Interface": dev, "Subnet": sub},
            })
            add_edge(sub_id, host_id, dashed=False)

    # 5. Fast parallel TCP probe across the LAN /24 when running inside a bridge
    if lan_prefix and len(seen_ips) < 3:
        targets = [f"{lan_prefix}.{i}" for i in range(1, 255) if f"{lan_prefix}.{i}" not in seen_ips]
        with concurrent.futures.ThreadPoolExecutor(max_workers=40) as ex:
            for found in ex.map(probe_ip, targets):
                if not found:
                    continue
                ip = found["ip"]
                host_id = f"host:{ip}"
                add_node({
                    "id": host_id,
                    "label": f"{found['name']}\n{ip}",
                    "type": "host",
                    "meta": {"IP": ip, "Open Port": str(found["port"]), "Subnet": primary_sub, "Source": "LAN Probe"},
                })
                add_edge(primary_sub_id, host_id, dashed=False)

    # 6. Docker networks and containers (including AdGuard / Tor / proxy routing)
    net_seen: set[str] = set()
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
                add_edge(primary_sub_id, nid, dashed=False)
            add_edge(nid, cid, dashed=False)

    if dns_id and adguard_ctr_id:
        add_edge(dns_id, adguard_ctr_id, dashed=True)

    result = {
        "scannedAt": int(time.time()),
        "nodeCount": len(nodes),
        "edgeCount": len(edges),
        "nodes": nodes,
        "edges": edges,
    }
    _cache["data"] = result
    _cache["ts"] = time.time()
    return result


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
            self._send_json(200, scan_network(force=False))
            return
        self._send_json(404, {"error": "Not found"})

    def do_POST(self):
        parsed = urlparse(self.path)
        if parsed.path == "/api/scan":
            self._send_json(200, scan_network(force=True))
            return
        self._send_json(404, {"error": "Not found"})


if __name__ == "__main__":
    server = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    print(f"dockbox-map listening on :{PORT}")
    server.serve_forever()
