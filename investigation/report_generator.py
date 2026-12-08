from pathlib import Path
from reportlab.lib.pagesizes import A4
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.units import mm
from config import Config


def generate_pdf_report(case):
    Config.REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    path = Config.REPORTS_DIR / f"investigation-{case['case_id']}.pdf"
    styles = getSampleStyleSheet()
    story = [
        Paragraph("Windows Endpoint Investigation Report", styles["Title"]),
        Spacer(1, 5 * mm),
        Paragraph(f"Case ID: {case.get('case_id', '')}", styles["Normal"]),
        Paragraph(f"Collected (UTC): {case.get('collected_at_utc', '')}", styles["Normal"]),
        Spacer(1, 4 * mm),
        Paragraph("Endpoint Information", styles["Heading2"])
    ]
    sysinfo = case.get("system", {})
    rows = [["Field", "Value"]]
    for key in ("hostname", "username", "operating_system", "os_release", "architecture", "processor", "local_ip", "boot_time_utc"):
        rows.append([key.replace("_", " ").title(), str(sysinfo.get(key, "Unavailable"))[:180]])
    table = Table(rows, colWidths=[55 * mm, 115 * mm])
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#172554")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#eff6ff")])
    ]))
    story += [table, Spacer(1, 5 * mm), Paragraph("Analysis Findings", styles["Heading2"])]
    for finding in case.get("analysis", {}).get("findings", []):
        story.append(Paragraph(f"<b>{finding.get('severity')} — {finding.get('title')}</b>", styles["Normal"]))
        story.append(Paragraph(str(finding.get("details", "")).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"), styles["BodyText"]))
        story.append(Paragraph("Recommended review: " + str(finding.get("recommendation", "")), styles["BodyText"]))
        story.append(Spacer(1, 3 * mm))
    story += [Paragraph("Evidence Integrity", styles["Heading2"])]
    integrity = case.get("integrity", {})
    story.append(Paragraph(f"Algorithm: {integrity.get('algorithm', 'SHA-256')}", styles["Normal"]))
    story.append(Paragraph(f"Verified on load: {integrity.get('verified', 'Not available')}", styles["Normal"]))
    story.append(Paragraph(f"SHA-256: {integrity.get('sha256', 'Not available')}", styles["Code"]))
    story += [Spacer(1, 4 * mm), Paragraph("Limitations", styles["Heading2"])]
    for note in case.get("analysis", {}).get("limitations", []):
        story.append(Paragraph("• " + note, styles["BodyText"]))
    story.append(Spacer(1, 4 * mm))
    story.append(Paragraph("This report is an investigative aid. Review indicators are not proof of malicious activity.", styles["Italic"]))
    SimpleDocTemplate(str(path), pagesize=A4, rightMargin=18*mm, leftMargin=18*mm, topMargin=16*mm, bottomMargin=16*mm).build(story)
    return path
