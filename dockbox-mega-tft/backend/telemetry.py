import os
import platform
import shutil
import socket
import time
from typing import Dict

HOST_PROC = os.environ.get("HOST_PROC", "/proc")
THERMAL_PATHS = (
    os.environ.get("HOST_THERMAL", "/sys/class/thermal/thermal_zone0/temp"),
    "/host/sys/class/thermal/thermal_zone0/temp",
)

_prev_cpu_idle = 0
_prev_cpu_total = 0
MAX_VAL_LEN = 24


def _clip(value: str) -> str:
    return (value or "N/A").replace("\r", " ").replace("\n", " ").strip()[:MAX_VAL_LEN]


def _format_uptime(seconds: float) -> str:
    seconds = max(0, int(seconds))
    days, rem = divmod(seconds, 86400)
    hours, rem = divmod(rem, 3600)
    mins, secs = divmod(rem, 60)
    return _clip(f"{days}d {hours:02d}h {mins:02d}m {secs:02d}s")


def _get_ip() -> str:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(0.2)
            s.connect(("8.8.8.8", 80))
            return _clip(s.getsockname()[0])
    except OSError:
        try:
            return _clip(socket.gethostbyname(socket.gethostname()))
        except OSError:
            return "N/A"


def _read_temp() -> str:
    for path in THERMAL_PATHS:
        try:
            with open(path, "r", encoding="utf-8") as f:
                raw = float(f.read().strip())
                c = raw / 1000.0 if raw > 200 else raw
                return _clip(f"{c:.1f}C")
        except (OSError, ValueError):
            continue
    return "N/A"


def _read_os_name() -> str:
    for path in ("/etc/os-release", "/host/etc/os-release"):
        try:
            with open(path, "r", encoding="utf-8") as f:
                for line in f:
                    if line.startswith("PRETTY_NAME="):
                        return _clip(line.split("=", 1)[1].strip().strip('"'))
        except OSError:
            continue
    return _clip(f"{platform.system()} {platform.release()}")


def get_static_fields() -> Dict[str, str]:
    host = socket.gethostname()
    kern = platform.release()
    return {
        "TITLE": _clip("umbrelOS"),
        "OS": _read_os_name(),
        "HOST": _clip(host),
        "KERN": _clip(kern),
        "IP": _get_ip(),
    }


def _read_linux_dynamic() -> Dict[str, str]:
    global _prev_cpu_idle, _prev_cpu_total

    with open(os.path.join(HOST_PROC, "uptime"), "r", encoding="utf-8") as f:
        uptime_secs = float(f.read().split()[0])

    with open(os.path.join(HOST_PROC, "stat"), "r", encoding="utf-8") as f:
        vals = [int(x) for x in f.readline().split()[1:]]
    idle = vals[3] + (vals[4] if len(vals) > 4 else 0)
    total = sum(vals)
    d_idle = idle - _prev_cpu_idle
    d_total = total - _prev_cpu_total
    _prev_cpu_idle, _prev_cpu_total = idle, total
    cpu_pct = 100.0 * (1.0 - (d_idle / d_total)) if d_total > 0 else 0.0
    cpu_pct = max(0.0, min(100.0, cpu_pct))

    mem_total_kb = 1
    mem_avail_kb = 0
    with open(os.path.join(HOST_PROC, "meminfo"), "r", encoding="utf-8") as f:
        for line in f:
            if line.startswith("MemTotal:"):
                mem_total_kb = int(line.split()[1])
            elif line.startswith("MemAvailable:"):
                mem_avail_kb = int(line.split()[1])
    mem_used_kb = max(0, mem_total_kb - mem_avail_kb)
    ram_used_g = mem_used_kb / (1024 * 1024)
    ram_total_g = mem_total_kb / (1024 * 1024)
    ram_pct = 100.0 * mem_used_kb / mem_total_kb

    disk = shutil.disk_usage("/")
    disk_used_g = disk.used / (1024 ** 3)
    disk_total_g = disk.total / (1024 ** 3)
    disk_pct = 100.0 * disk.used / disk.total if disk.total else 0.0

    return {
        "UP": _format_uptime(uptime_secs),
        "CPU": _clip(f"{cpu_pct:.1f}%"),
        "RAM": _clip(f"{ram_used_g:.1f}G / {ram_total_g:.1f}G ({ram_pct:.0f}%)"),
        "DISK": _clip(f"{disk_used_g:.0f}G / {disk_total_g:.0f}G ({disk_pct:.0f}%)"),
        "TEMP": _read_temp(),
    }


def _read_psutil_dynamic() -> Dict[str, str]:
    import psutil

    uptime_secs = max(0.0, time.time() - psutil.boot_time())
    cpu_pct = psutil.cpu_percent(interval=None)
    vm = psutil.virtual_memory()
    ram_used_g = (vm.total - vm.available) / (1024 ** 3)
    ram_total_g = vm.total / (1024 ** 3)

    disk_path = os.path.abspath(os.sep)
    du = shutil.disk_usage(disk_path)
    disk_used_g = du.used / (1024 ** 3)
    disk_total_g = du.total / (1024 ** 3)
    disk_pct = 100.0 * du.used / du.total if du.total else 0.0

    return {
        "UP": _format_uptime(uptime_secs),
        "CPU": _clip(f"{cpu_pct:.1f}%"),
        "RAM": _clip(f"{ram_used_g:.1f}G / {ram_total_g:.1f}G ({vm.percent:.0f}%)"),
        "DISK": _clip(f"{disk_used_g:.0f}G / {disk_total_g:.0f}G ({disk_pct:.0f}%)"),
        "TEMP": _read_temp(),
    }


def get_dynamic_fields() -> Dict[str, str]:
    if os.path.isfile(os.path.join(HOST_PROC, "uptime")) and os.path.isfile(
        os.path.join(HOST_PROC, "meminfo")
    ):
        return _read_linux_dynamic()
    return _read_psutil_dynamic()
