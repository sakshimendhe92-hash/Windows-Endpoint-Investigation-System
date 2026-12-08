from pathlib import Path
import json
import hashlib
from datetime import datetime, timezone
from config import Config


def _ensure_dirs():
    Config.CASES_DIR.mkdir(parents=True, exist_ok=True)
    Config.REPORTS_DIR.mkdir(parents=True, exist_ok=True)


def _canonical_bytes(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def save_case(case):
    _ensure_dirs()
    payload = dict(case)
    digest = hashlib.sha256(_canonical_bytes(payload)).hexdigest()
    envelope = {
        "evidence": payload,
        "integrity": {
            "algorithm": "SHA-256",
            "sha256": digest,
            "hashed_at_utc": datetime.now(timezone.utc).isoformat(),
            "note": "Hash covers the evidence JSON payload before it is wrapped in this envelope."
        }
    }
    path = Config.CASES_DIR / f"{payload['case_id']}.json"
    path.write_text(json.dumps(envelope, indent=2, ensure_ascii=False), encoding="utf-8")
    return {"path": str(path), "sha256": digest}


def load_case(case_id):
    # Prevent path traversal: accept only conservative generated case IDs.
    if not case_id or any(ch not in "0123456789-abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ" for ch in case_id):
        return None
    path = Config.CASES_DIR / f"{case_id}.json"
    if not path.exists():
        return None
    try:
        envelope = json.loads(path.read_text(encoding="utf-8"))
        evidence = envelope["evidence"]
        expected = envelope["integrity"]["sha256"]
        actual = hashlib.sha256(_canonical_bytes(evidence)).hexdigest()
        evidence["integrity"] = {
            **envelope["integrity"],
            "verified": actual == expected,
            "calculated_sha256": actual
        }
        return evidence
    except (OSError, ValueError, KeyError, TypeError):
        return None


def list_cases():
    _ensure_dirs()
    cases = []
    for path in sorted(Config.CASES_DIR.glob("*.json"), reverse=True):
        try:
            envelope = json.loads(path.read_text(encoding="utf-8"))
            item = envelope["evidence"]
            cases.append({
                "case_id": item.get("case_id", path.stem),
                "collected_at_utc": item.get("collected_at_utc", ""),
                "hostname": item.get("system", {}).get("hostname", "Unknown"),
                "finding_count": len(item.get("analysis", {}).get("findings", []))
            })
        except (OSError, ValueError, KeyError, TypeError):
            continue
    return cases
