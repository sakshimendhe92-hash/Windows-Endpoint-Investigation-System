import os
import secrets
import re

from flask import Response
from flask import (
    Flask, render_template, redirect, url_for, flash,
    abort, send_file, request
)

from datetime import datetime, timezone
from pathlib import Path
import json
import uuid
import csv
import io

from config import Config
from collectors.system_collector import collect_system_information
from collectors.process_collector import collect_processes
from collectors.network_collector import collect_network_connections
from collectors.eventlog_collector import collect_windows_events
from investigation.evidence_manager import save_case, load_case, list_cases
from investigation.analysis_engine import analyze_case
from investigation.report_generator import generate_pdf_report


app = Flask(__name__)
app.config.from_object(Config)

# Maximum upload size: 1 MB
app.config["MAX_CONTENT_LENGTH"] = 1 * 1024 * 1024


# --------------------------------------------------
# ADMIN AUTHENTICATION
# --------------------------------------------------

@app.before_request
def require_admin_auth():

    # Health check and device upload use separate authentication.
    if request.endpoint in ("health", "endpoint_upload"):
        return None

    username = os.environ.get("WEIS_ADMIN_USER")
    password = os.environ.get("WEIS_ADMIN_PASSWORD")

    if not username or not password:
        return Response(
            "Admin authentication not configured",
            503
        )

    auth = request.authorization

    if (
        not auth
        or not secrets.compare_digest(
            auth.username or "", username
        )
        or not secrets.compare_digest(
            auth.password or "", password
        )
    ):
        return Response(
            "Authentication required",
            401,
            {
                "WWW-Authenticate": 'Basic realm="WEIS Admin"'
            }
        )


# --------------------------------------------------
# TEMPLATE FILTER
# --------------------------------------------------

@app.template_filter("pretty")
def pretty(value):

    if isinstance(value, (dict, list)):
        return json.dumps(
            value,
            indent=2,
            ensure_ascii=False
        )

    return value


# --------------------------------------------------
# COMPARISON HELPERS
# --------------------------------------------------

def get_records(data):

    """Convert supported collector output into a list of records."""

    if isinstance(data, list):
        return data

    if isinstance(data, dict):

        items = data.get("items")

        if isinstance(items, list):
            return items

        findings = data.get("findings")

        if isinstance(findings, list):
            return findings

    return []


def record_signature(record):

    """Create a stable signature for comparing evidence records."""

    try:

        return json.dumps(
            record,
            sort_keys=True,
            default=str,
            ensure_ascii=False
        )

    except (TypeError, ValueError):

        return str(record)


def compare_records(first, second):

    """Compare two record collections without modifying source evidence."""

    first_map = {
        record_signature(item): item
        for item in first
    }

    second_map = {
        record_signature(item): item
        for item in second
    }

    first_keys = set(first_map)
    second_keys = set(second_map)

    common_keys = first_keys & second_keys
    first_only_keys = first_keys - second_keys
    second_only_keys = second_keys - first_keys

    return {

        "first_count": len(first),

        "second_count": len(second),

        "common_count": len(common_keys),

        "first_only_count": len(first_only_keys),

        "second_only_count": len(second_only_keys),

        "common": [
            first_map[key]
            for key in sorted(common_keys)
        ],

        "first_only": [
            first_map[key]
            for key in sorted(first_only_keys)
        ],

        "second_only": [
            second_map[key]
            for key in sorted(second_only_keys)
        ]

    }


def compare_system_information(first, second):

    """Compare top-level system information fields."""

    if not isinstance(first, dict):
        first = {}

    if not isinstance(second, dict):
        second = {}

    keys = sorted(
        set(first.keys()) | set(second.keys())
    )

    differences = []

    for key in keys:

        value_a = first.get(key)
        value_b = second.get(key)

        if value_a != value_b:

            differences.append({

                "field": key,

                "case_a": value_a,

                "case_b": value_b

            })

    return {

        "first_count": len(first),

        "second_count": len(second),

        "difference_count": len(differences),

        "differences": differences

    }


# --------------------------------------------------
# DASHBOARD
# --------------------------------------------------

@app.route("/")
def dashboard():

    cases = list_cases()

    analytics = {

        "total_cases": len(cases),

        "total_findings": 0,

        "high": 0,

        "medium": 0,

        "low": 0,

        "informational": 0,

        "review": 0,

        "verified": 0,

        "failed": 0

    }

    for item in cases:

        case = load_case(item["case_id"])

        if not case:
            continue

        findings = case.get(
            "analysis", {}
        ).get("findings", [])

        analytics["total_findings"] += len(findings)

        for finding in findings:

            severity = str(
                finding.get(
                    "severity",
                    "Informational"
                )
            ).lower()

            if severity in (
                "high",
                "medium",
                "low",
                "informational",
                "review"
            ):

                analytics[severity] += 1

            else:

                analytics["informational"] += 1

        if case.get(
            "integrity", {}
        ).get("verified"):

            analytics["verified"] += 1

        else:

            analytics["failed"] += 1

    return render_template(
        "dashboard.html",
        cases=cases,
        analytics=analytics
    )


# --------------------------------------------------
# NEW INVESTIGATION
# --------------------------------------------------

@app.post("/investigate")
def investigate():

    """Run a read-only snapshot collection on this Windows endpoint."""

    case_id = (
        datetime.now().strftime("%Y%m%d-%H%M%S")
        + "-"
        + uuid.uuid4().hex[:6]
    )

    collected_at = datetime.now(
        timezone.utc
    ).isoformat()

    evidence = {

        "case_id": case_id,

        "collected_at_utc": collected_at,

        "collection_mode": "live_read_only_snapshot",

        "collector_notes": [

            "Collection is read-only; this application does not modify endpoint settings.",

            "Windows event log access may be limited by the current user's permissions.",

            "A suspicious indicator is a lead for review, not proof of compromise."

        ],

        "system": collect_system_information(),

        "processes": collect_processes(),

        "network_connections": collect_network_connections(),

        "windows_events": collect_windows_events(limit=150)

    }

    findings = analyze_case(evidence)

    evidence["analysis"] = findings

    save_case(evidence)

    flash(
        f"Investigation completed. Case ID: {case_id}",
        "success"
    )

    return redirect(
        url_for(
            "case_detail",
            case_id=case_id
        )
    )


# --------------------------------------------------
# CASE DETAIL
# --------------------------------------------------

@app.route("/cases/<case_id>")
def case_detail(case_id):

    case = load_case(case_id)

    if not case:
        abort(404)

    return render_template(
        "case_detail.html",
        case=case
    )


# --------------------------------------------------
# EVIDENCE INTEGRITY VERIFICATION
# --------------------------------------------------

@app.route("/verify/<case_id>")
def verify_integrity(case_id):

    case = load_case(case_id)

    if not case:
        abort(404)

    integrity = case.get("integrity", {})

    verified = bool(
        integrity.get("verified", False)
    )

    # Keep audit metadata separate from original evidence.
    try:

        Config.DATA_DIR.mkdir(
            parents=True,
            exist_ok=True
        )

        audit_path = (
            Config.DATA_DIR / "verification_history.jsonl"
        )

        record = {

            "case_id": case_id,

            "checked_at_utc": datetime.now(
                timezone.utc
            ).isoformat(),

            "status": (
                "VERIFIED"
                if verified
                else "FAILED"
            ),

            "algorithm": integrity.get(
                "algorithm",
                "Unknown"
            )

        }

        with audit_path.open(
            "a",
            encoding="utf-8"
        ) as audit_file:

            audit_file.write(
                json.dumps(
                    record,
                    ensure_ascii=False
                ) + "\n"
            )

    except OSError as error:

        app.logger.error(
            "Could not write verification history: %s",
            error
        )

    return render_template(
        "integrity.html",
        case=case,
        integrity=integrity,
        verified=verified
    )


# --------------------------------------------------
# TIMELINE
# --------------------------------------------------

@app.route("/timeline/<case_id>")
def timeline(case_id):

    case = load_case(case_id)

    if not case:
        abort(404)

    event_data = case.get(
        "windows_events", {}
    )

    events = get_records(event_data)

    ordered = sorted(
        events,
        key=lambda event: (
            event.get("time_created") or ""
            if isinstance(event, dict)
            else ""
        )
    )

    return render_template(
        "timeline.html",
        case=case,
        events=ordered
    )


# --------------------------------------------------
# CASE COMPARISON
# --------------------------------------------------

@app.route("/compare", methods=["GET"])
def compare_cases():

    cases = list_cases()

    case_a_id = request.args.get(
        "case_a", ""
    ).strip()

    case_b_id = request.args.get(
        "case_b", ""
    ).strip()

    comparison = None

    error = None

    if case_a_id or case_b_id:

        if not case_a_id or not case_b_id:

            error = (
                "Please select both investigation cases."
            )

        elif case_a_id == case_b_id:

            error = (
                "Please select two different investigation cases."
            )

        else:

            case_a = load_case(case_a_id)

            case_b = load_case(case_b_id)

            if not case_a or not case_b:

                error = (
                    "One or both selected cases could not be found."
                )

            else:

                process_comparison = compare_records(
                    get_records(
                        case_a.get("processes", [])
                    ),
                    get_records(
                        case_b.get("processes", [])
                    )
                )

                network_comparison = compare_records(
                    get_records(
                        case_a.get("network_connections", [])
                    ),
                    get_records(
                        case_b.get("network_connections", [])
                    )
                )

                event_comparison = compare_records(
                    get_records(
                        case_a.get("windows_events", {})
                    ),
                    get_records(
                        case_b.get("windows_events", {})
                    )
                )

                findings_comparison = compare_records(
                    get_records(
                        case_a.get("analysis", [])
                    ),
                    get_records(
                        case_b.get("analysis", [])
                    )
                )

                system_comparison = compare_system_information(
                    case_a.get("system", {}),
                    case_b.get("system", {})
                )

                comparison = {

                    "case_a": case_a,

                    "case_b": case_b,

                    "system": system_comparison,

                    "processes": process_comparison,

                    "network": network_comparison,

                    "events": event_comparison,

                    "findings": findings_comparison

                }

    return render_template(
        "compare.html",
        cases=cases,
        comparison=comparison,
        error=error,
        case_a_id=case_a_id,
        case_b_id=case_b_id
    )


# --------------------------------------------------
# PDF REPORT
# --------------------------------------------------

@app.route("/report/<case_id>")
def report(case_id):

    case = load_case(case_id)

    if not case:
        abort(404)

    path = generate_pdf_report(case)

    return send_file(
        path,
        as_attachment=True,
        download_name=f"investigation-{case_id}.pdf"
    )


# --------------------------------------------------
# JSON EXPORT
# --------------------------------------------------

@app.route("/export/json")
def export_all_json():

    payload = []

    for item in list_cases():

        case = load_case(item["case_id"])

        if case:
            payload.append(case)

    buffer = io.BytesIO(
        json.dumps(
            payload,
            indent=2,
            ensure_ascii=False
        ).encode("utf-8")
    )

    buffer.seek(0)

    return send_file(
        buffer,
        mimetype="application/json",
        as_attachment=True,
        download_name="weis-investigations.json"
    )


# --------------------------------------------------
# CSV EXPORT
# --------------------------------------------------

@app.route("/export/csv")
def export_findings_csv():

    output = io.StringIO()

    writer = csv.writer(output)

    writer.writerow([

        "case_id",

        "hostname",

        "collected_at_utc",

        "severity",

        "title",

        "source",

        "confidence",

        "details",

        "recommendation"

    ])

    for item in list_cases():

        case = load_case(item["case_id"])

        if not case:
            continue

        for finding in case.get(
            "analysis", {}
        ).get("findings", []):

            writer.writerow([

                case.get("case_id", ""),

                case.get(
                    "system", {}
                ).get("hostname", ""),

                case.get("collected_at_utc", ""),

                finding.get("severity", ""),

                finding.get("title", ""),

                finding.get("source", ""),

                finding.get("confidence", ""),

                finding.get("details", ""),

                finding.get("recommendation", "")

            ])

    data = io.BytesIO(
        output.getvalue().encode("utf-8-sig")
    )

    data.seek(0)

    return send_file(
        data,
        mimetype="text/csv",
        as_attachment=True,
        download_name="weis-findings.csv"
    )


# --------------------------------------------------
# VERIFICATION HISTORY
# --------------------------------------------------

@app.route("/verification-history")
def verification_history():

    """Display saved integrity verification audit records."""

    audit_path = (
        Path(Config.DATA_DIR)
        / "verification_history.jsonl"
    )

    records = []

    if audit_path.exists():

        try:

            raw_history = audit_path.read_text(
                encoding="utf-8"
            )

            # Normalize old literal backslash-n separators.
            raw_history = raw_history.replace(
                "\\n",
                "\n"
            )

            for line in raw_history.splitlines():

                line = line.strip()

                if not line:
                    continue

                try:

                    record = json.loads(line)

                    if isinstance(record, dict):
                        records.append(record)

                except (
                    json.JSONDecodeError,
                    TypeError
                ):

                    continue

        except OSError as error:

            app.logger.error(
                "Verification history read error: %s",
                error
            )

            flash(
                "Verification history could not be read.",
                "info"
            )

    records = records[-200:]

    app.logger.info(
        "Verification history loaded: %s records",
        len(records)
    )

    return render_template(
        "verification_history.html",
        records=list(reversed(records))
    )


# --------------------------------------------------
# HEALTH CHECK
# --------------------------------------------------

@app.route("/health")
def health():

    return {

        "status": "ok",

        "application": Config.APP_NAME

    }


# --------------------------------------------------
# AUTHORIZED ENDPOINT UPLOAD API
# --------------------------------------------------

@app.post("/api/endpoint-upload")
def endpoint_upload():

    # Verify device token
    token = os.environ.get(
        "WEIS_DEVICE_TOKEN",
        ""
    )

    supplied = request.headers.get(
        "X-WEIS-DEVICE-TOKEN",
        ""
    )

    if (
        not token
        or not secrets.compare_digest(
            supplied,
            token
        )
    ):

        abort(401)

    # Accept JSON only
    if not request.is_json:
        abort(400)

    evidence = request.get_json(silent=True)

    if not isinstance(evidence, dict):
        abort(400)

    # Validate required fields
    required = [

        "case_id",

        "collected_at_utc",

        "system",

        "processes",

        "network_connections"

    ]

    if any(
        key not in evidence
        for key in required
    ):

        abort(400)

    # Validate case ID
    case_id = evidence.get("case_id")

    if (
        not isinstance(case_id, str)
        or not re.fullmatch(
            r"[A-Za-z0-9_-]{1,80}",
            case_id
        )
    ):

        abort(400)

    # Validate timestamp
    timestamp = evidence.get(
        "collected_at_utc"
    )

    if (
        not isinstance(timestamp, str)
        or len(timestamp) > 50
    ):

        abort(400)

    try:

        datetime.fromisoformat(
            timestamp.replace(
                "Z",
                "+00:00"
            )
        )

    except ValueError:

        abort(400)

    # Validate system information
    if not isinstance(
        evidence["system"],
        dict
    ):

        abort(400)

    # Validate processes
    if not isinstance(
        evidence["processes"],
        (list, dict)
    ):

        abort(400)

    # Validate network connections
    if not isinstance(
        evidence["network_connections"],
        (list, dict)
    ):

        abort(400)

    # Validate optional Windows events
    if (
        "windows_events" in evidence
        and not isinstance(
            evidence["windows_events"],
            (list, dict)
        )
    ):

        abort(400)

    # Prevent overwriting an existing case
    if load_case(case_id):

        return {

            "status": "error",

            "message": "Case ID already exists"

        }, 409

    # Mark collection mode
    evidence["collection_mode"] = (
        "authorized_remote_read_only"
    )

    # Analyze submitted evidence
    evidence["analysis"] = analyze_case(
        evidence
    )

    # Save case
    save_case(evidence)

    app.logger.info(
        "Authorized endpoint upload received: %s",
        case_id
    )

    return {

        "status": "success",

        "case_id": case_id

    }, 201


# --------------------------------------------------
# REQUEST SIZE ERROR
# --------------------------------------------------

@app.errorhandler(413)
def request_too_large(error):

    return {

        "status": "error",

        "message": "Upload exceeds the 1 MB limit."

    }, 413


# --------------------------------------------------
# APPLICATION START
# --------------------------------------------------

if __name__ == "__main__":

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )