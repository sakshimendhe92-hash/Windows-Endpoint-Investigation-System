import psutil


def collect_network_connections():
    """Read currently visible TCP/UDP socket metadata; no packet capture is performed."""
    results = []
    try:
        connections = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, OSError):
        return {"items": [], "error": "Permission denied or network connection data unavailable."}

    for conn in connections:
        try:
            laddr = f"{conn.laddr.ip}:{conn.laddr.port}" if conn.laddr else ""
            raddr = f"{conn.raddr.ip}:{conn.raddr.port}" if conn.raddr else ""
            results.append({
                "family": str(conn.family),
                "type": str(conn.type),
                "local_address": laddr,
                "remote_address": raddr,
                "status": conn.status or "N/A",
                "pid": conn.pid
            })
        except (AttributeError, OSError):
            continue
    return {"items": results, "error": None}
