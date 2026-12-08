import platform
import socket
import getpass
from datetime import datetime, timezone
import psutil


def _safe_ip():
    try:
        # UDP socket route discovery; no application data is sent.
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.connect(("192.0.2.1", 80))  # documentation-only TEST-NET address
            return sock.getsockname()[0]
        finally:
            sock.close()
    except OSError:
        return "Unavailable"


def collect_system_information():
    try:
        disk = psutil.disk_usage("/")
        disk_info = {
            "total_gb": round(disk.total / (1024 ** 3), 2),
            "free_gb": round(disk.free / (1024 ** 3), 2)
        }
    except OSError:
        disk_info = {"total_gb": None, "free_gb": None}

    memory = psutil.virtual_memory()
    try:
        boot_time = datetime.fromtimestamp(psutil.boot_time(), timezone.utc).isoformat()
    except (OSError, ValueError):
        boot_time = "Unavailable"

    return {
        "hostname": socket.gethostname(),
        "username": getpass.getuser(),
        "operating_system": platform.system(),
        "os_release": platform.release(),
        "os_version": platform.version(),
        "architecture": platform.machine(),
        "processor": platform.processor() or "Unavailable",
        "local_ip": _safe_ip(),
        "total_ram_gb": round(memory.total / (1024 ** 3), 2),
        "available_ram_gb": round(memory.available / (1024 ** 3), 2),
        "disk": disk_info,
        "boot_time_utc": boot_time,
        "collected_at_utc": datetime.now(timezone.utc).isoformat()
    }
