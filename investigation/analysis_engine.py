"""Conservative, explainable rules for a read-only endpoint snapshot.

Severity indicates review priority only; it is not a compromise verdict.
"""


def _items(value):
    if isinstance(value, list):
        return value
    if isinstance(value, dict) and isinstance(value.get("items"), list):
        return value["items"]
    return []


def analyze_case(evidence):
    findings = []
    processes = _items(evidence.get("processes", []))
    event_data = evidence.get("windows_events", {})
    events = _items(event_data)

    for proc in processes:
        if not isinstance(proc, dict):
            continue
        path = str(proc.get("executable") or "")
        lower = path.lower().replace("/", "\\\\")
        if path and path != "Unavailable" and (
            "\\\\appdata\\\\local\\\\temp\\\\" in lower
            or "\\\\windows\\\\temp\\\\" in lower
        ):
            findings.append({
                "severity": "Low",
                "title": "Process executable located in a temporary directory",
                "details": f"{proc.get('name', 'Unknown process')} (PID {proc.get('pid', 'Unknown')}) has executable path: {path}",
                "source": "process_inventory",
                "confidence": "Low",
                "recommendation": "Validate the file publisher, hash, expected software context, and related event records."
            })

    for event in events:
        if not isinstance(event, dict):
            continue
        level = str(event.get("level") or "").lower()
        if level in ("critical", "error"):
            severity = "High" if level == "critical" else "Medium"
            findings.append({
                "severity": severity,
                "title": f"{level.title()} Windows event",
                "details": (
                    f"{event.get('log_name', 'Unknown log')} Event ID "
                    f"{event.get('event_id', 'Unknown')} from "
                    f"{event.get('provider', 'Unknown provider')}: "
                    f"{str(event.get('message') or '')[:350]}"
                ),
                "source": "windows_event_log",
                "confidence": "Context required",
                "recommendation": "Review surrounding events, event frequency, host context, and determine whether this event is relevant to the investigation."
            })

    if not findings:
        findings.append({
            "severity": "Informational",
            "title": "No rule-based review indicators found in this snapshot",
            "details": "The configured rules did not flag an item. This does not prove the endpoint is clean.",
            "source": "analysis_engine",
            "confidence": "Limited",
            "recommendation": "Review the collected evidence and expand analysis based on the investigation question."
        })

    severity_counts = {
        level: sum(1 for finding in findings if finding["severity"].lower() == level.lower())
        for level in ("High", "Medium", "Low", "Informational")
    }

    return {
        "engine": "WEIS explainable rules v2",
        "findings": findings,
        "summary": {
            "process_count": len(processes),
            "network_connection_count": len(_items(evidence.get("network_connections", {}))),
            "windows_event_count": len(events),
            "review_indicator_count": sum(severity_counts[level] for level in ("High", "Medium", "Low")),
            "severity_counts": severity_counts
        },
        "limitations": [
            "Severity is a review-priority label, not a confirmed threat classification.",
            "Rules are heuristic and may produce false positives or miss relevant activity.",
            "A Windows error or critical event requires context and is not proof of compromise.",
            "This snapshot is not a full forensic disk or memory acquisition."
        ]
    }
