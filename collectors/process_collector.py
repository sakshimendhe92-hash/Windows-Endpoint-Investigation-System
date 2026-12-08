import psutil
from datetime import datetime, timezone


def collect_processes():
    """Collect limited process metadata; command-line arguments are intentionally excluded."""
    results = []
    for proc in psutil.process_iter(["pid", "name", "username", "exe", "status", "create_time"]):
        try:
            info = proc.info
            created = info.get("create_time")
            results.append({
                "pid": info.get("pid"),
                "name": info.get("name") or "Unknown",
                "username": info.get("username") or "Unavailable",
                "executable": info.get("exe") or "Unavailable",
                "status": info.get("status") or "Unavailable",
                "created_at_utc": datetime.fromtimestamp(created, timezone.utc).isoformat() if created else "Unavailable"
            })
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
            continue
    return sorted(results, key=lambda item: (item["name"] or "").lower())
