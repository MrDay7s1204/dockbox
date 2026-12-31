import glob
import os
import threading
import time
from pathlib import Path
from typing import Dict, List, Optional

import serial
from serial.tools import list_ports
from fastapi import FastAPI
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from telemetry import get_dynamic_fields, get_static_fields

DEFAULT_PORT = os.environ.get("SERIAL_PORT", "/dev/ttyACM0")
DEFAULT_BAUD = int(os.environ.get("SERIAL_BAUD", "115200"))
RESET_GUARD_SECONDS = 2.0
RECONNECT_INTERVAL_SECONDS = 3.0


class ConnectRequest(BaseModel):
    port: str
    baud: int = 115200


class StreamingRequest(BaseModel):
    enabled: bool = True
    interval: float = Field(default=1.0, ge=0.5, le=5.0)


class SerialManager:
    """Single persistent pyserial connection with diff-only Neofetch updates."""

    def __init__(self, port: str, baud: int) -> None:
        self._lock = threading.Lock()
        self.port = port
        self.baud = baud
        self._ser: Optional[serial.Serial] = None
        self.connected = False
        self.last_error: Optional[str] = None

        self.streaming = True
        self.interval = 1.0

        self.static_fields: Dict[str, str] = get_static_fields()
        self.dynamic_fields: Dict[str, str] = get_dynamic_fields()
        self._sent_cache: Dict[str, str] = {}
        self.last_diff_count = 0
        self.last_tick_ts = int(time.time())
        self._static_sync_at = 0.0

        self._stop_event = threading.Event()
        self._thread = threading.Thread(target=self._worker, daemon=True)
        self._thread.start()

    def close(self) -> None:
        self._stop_event.set()
        with self._lock:
            self._close_locked()

    def _close_locked(self) -> None:
        if self._ser is not None:
            try:
                self._ser.close()
            except Exception:
                pass
            self._ser = None
        self.connected = False

    def switch_port(self, port: str, baud: int) -> None:
        with self._lock:
            self.port = port
            self.baud = baud
            self.last_error = None
            self._close_locked()
        self._try_open()

    def _write_raw(self, line: str) -> bool:
        with self._lock:
            if not self.connected or self._ser is None:
                return False
            try:
                self._ser.write((line + "\n").encode("ascii", errors="replace"))
                self._ser.flush()
                return True
            except (serial.SerialException, OSError) as exc:
                self.last_error = str(exc)
                self._close_locked()
                return False

    def force_redraw(self) -> Dict:
        self.static_fields = get_static_fields()
        self.dynamic_fields = get_dynamic_fields()
        self._sent_cache.clear()
        sent = 0
        if self.connected:
            if self._write_raw("RESET"):
                sent += 1
                # Wait for MCUFRIEND_kbv fillScreen() + logo draw to finish before sending fields.
                time.sleep(1.2)
            for k, v in self.static_fields.items():
                if self._write_raw(f"{k}:{v}"):
                    self._sent_cache[k] = v
                    sent += 1
                    time.sleep(0.08)
            for k, v in self.dynamic_fields.items():
                if self._write_raw(f"{k}:{v}"):
                    self._sent_cache[k] = v
                    sent += 1
                    time.sleep(0.08)
        self.last_diff_count = sent
        self.last_tick_ts = int(time.time())
        self._static_sync_at = time.monotonic() + 5.0
        return self.snapshot()

    def _try_open(self) -> bool:
        with self._lock:
            if self.connected and self._ser is not None and self._ser.is_open:
                return True
            try:
                ser = serial.Serial(
                    port=self.port,
                    baudrate=self.baud,
                    bytesize=serial.EIGHTBITS,
                    parity=serial.PARITY_NONE,
                    stopbits=serial.STOPBITS_ONE,
                    timeout=1,
                    write_timeout=1,
                )
                time.sleep(RESET_GUARD_SECONDS)
                self._ser = ser
                self.connected = True
                self.last_error = None
            except (serial.SerialException, OSError) as exc:
                self._ser = None
                self.connected = False
                self.last_error = str(exc)
                return False

        # Send RESET + static fields once per fresh connection.
        self.force_redraw()
        return True

    def _tick_once(self) -> None:
        fresh = get_dynamic_fields()
        self.dynamic_fields = fresh
        diff = 0
        if self.connected:
            # Periodically re-send static fields so the TFT self-heals if any line was dropped on reset.
            now = time.monotonic()
            if now >= self._static_sync_at:
                for k, v in self.static_fields.items():
                    if self._write_raw(f"{k}:{v}"):
                        self._sent_cache[k] = v
                        time.sleep(0.05)
                self._static_sync_at = now + 5.0

            for k, v in fresh.items():
                if self._sent_cache.get(k) != v:
                    if self._write_raw(f"{k}:{v}"):
                        self._sent_cache[k] = v
                        diff += 1
                        time.sleep(0.05)
        self.last_diff_count = diff
        self.last_tick_ts = int(time.time())

    def snapshot(self) -> Dict:
        return {
            "connected": self.connected,
            "port": self.port,
            "baud": self.baud,
            "streaming": self.streaming,
            "interval": self.interval,
            "last_error": self.last_error,
            "last_diff_count": self.last_diff_count,
            "timestamp": self.last_tick_ts,
            "static": self.static_fields,
            "dynamic": self.dynamic_fields,
        }

    def _worker(self) -> None:
        next_tick = time.monotonic()
        while not self._stop_event.is_set():
            if not self.connected:
                self._try_open()

            now = time.monotonic()
            if self.streaming and now >= next_tick:
                self._tick_once()
                next_tick = now + max(0.5, min(5.0, self.interval))

            sleep_for = min(0.25, max(0.05, next_tick - time.monotonic()))
            if not self.connected:
                sleep_for = RECONNECT_INTERVAL_SECONDS
            self._stop_event.wait(sleep_for)


def discover_ports() -> List[str]:
    ports: List[str] = []
    for pattern in ("/dev/ttyACM*", "/dev/ttyUSB*"):
        ports.extend(sorted(glob.glob(pattern)))
    for info in list_ports.comports():
        if info.device not in ports:
            ports.append(info.device)
    if not ports:
        ports.append(DEFAULT_PORT)
    return ports


app = FastAPI(title="Neofetch Display Controller", version="2.0.0")
serial_mgr = SerialManager(DEFAULT_PORT, DEFAULT_BAUD)
FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"


@app.on_event("shutdown")
def _shutdown() -> None:
    serial_mgr.close()


@app.get("/api/neofetch")
@app.get("/api/status")
def api_neofetch():
    return serial_mgr.snapshot()


@app.get("/api/ports")
def api_ports():
    return {"ports": discover_ports(), "active": serial_mgr.port}


@app.post("/api/connect")
def api_connect(req: ConnectRequest):
    serial_mgr.switch_port(req.port, req.baud)
    return serial_mgr.snapshot()


@app.post("/api/reset")
def api_reset():
    return serial_mgr.force_redraw()


@app.post("/api/streaming")
def api_streaming(req: StreamingRequest):
    serial_mgr.streaming = req.enabled
    serial_mgr.interval = max(0.5, min(5.0, req.interval))
    return serial_mgr.snapshot()


if FRONTEND_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(FRONTEND_DIR)), name="static")

    @app.get("/")
    def index():
        return FileResponse(str(FRONTEND_DIR / "index.html"))
