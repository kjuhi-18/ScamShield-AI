from io import BytesIO
from xml.sax.saxutils import escape

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import StreamingResponse
from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle, Preformatted
from sqlalchemy.orm import Session

from backend.auth import get_current_user
from backend.database import get_db
from backend.models import ScanHistory, User

router = APIRouter(prefix="/reports", tags=["PDF Reports"])


def _safe(value):
    return escape(str(value if value is not None else "—")).replace("\n", "<br/>")


def _flatten(value, prefix="", depth=0):
    rows = []
    if depth > 4:
        return [(prefix or "Details", "[Nested content omitted]")]
    if isinstance(value, dict):
        for key, child in value.items():
            label = f"{prefix}.{key}" if prefix else str(key)
            rows.extend(_flatten(child, label, depth + 1))
    elif isinstance(value, list):
        for index, child in enumerate(value[:30]):
            rows.extend(_flatten(child, f"{prefix}[{index}]", depth + 1))
    else:
        text = str(value)
        rows.append((prefix or "Details", text[:1200]))
    return rows


@router.get("/scans/{scan_id}.pdf")
def download_scan_report(scan_id: int, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    query = db.query(ScanHistory).filter(ScanHistory.id == scan_id)
    if user.role != "admin":
        query = query.filter(ScanHistory.user_id == user.id)
    scan = query.first()
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan record not found")

    buffer = BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=A4, rightMargin=18*mm, leftMargin=18*mm, topMargin=18*mm, bottomMargin=18*mm)
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name="SmallWrap", parent=styles["BodyText"], fontSize=8, leading=11, wordWrap="CJK"))
    styles.add(ParagraphStyle(name="SectionTitle", parent=styles["Heading2"], textColor=colors.HexColor("#147d45"), spaceBefore=12, spaceAfter=6))
    story = [Paragraph("SCAMSHIELD AI", styles["Title"]), Paragraph("Security Scan Report", styles["Heading2"]), Spacer(1, 8)]
    metadata = [
        ["Scan ID", str(scan.id)], ["Scan type", scan.scan_type],
        ["Verdict", scan.prediction], ["Model", scan.model or "Not recorded"],
        ["Model score", f"{scan.score} ({scan.score_type})" if scan.score is not None else "Not available"],
        ["Threshold", str(scan.threshold) if scan.threshold is not None else "Not available"],
        ["Scanned at", scan.created_at.isoformat() if scan.created_at else "Not available"],
    ]
    table = Table([[Paragraph(f"<b>{_safe(k)}</b>", styles["BodyText"]), Paragraph(_safe(v), styles["BodyText"])] for k, v in metadata], colWidths=[42*mm, 125*mm])
    table.setStyle(TableStyle([("BACKGROUND", (0,0), (0,-1), colors.HexColor("#eef5f0")), ("GRID", (0,0), (-1,-1), .35, colors.HexColor("#cbd5ce")), ("VALIGN", (0,0), (-1,-1), "TOP"), ("PADDING", (0,0), (-1,-1), 7)]))
    story.extend([table, Paragraph("Scanned input", styles["SectionTitle"]), Paragraph(_safe(scan.input_text), styles["SmallWrap"])])
    if scan.report_data:
        story.append(Paragraph("Analysis details", styles["SectionTitle"]))
        detail_rows = _flatten(scan.report_data)
        detail_data = [[Paragraph(f"<b>{_safe(k)}</b>", styles["SmallWrap"]), Paragraph(_safe(v), styles["SmallWrap"])] for k, v in detail_rows[:100]]
        detail_table = Table(detail_data, colWidths=[48*mm, 119*mm], repeatRows=0)
        detail_table.setStyle(TableStyle([("GRID", (0,0), (-1,-1), .25, colors.HexColor("#d5ddd7")), ("VALIGN", (0,0), (-1,-1), "TOP"), ("PADDING", (0,0), (-1,-1), 5)]))
        story.append(detail_table)
    story.extend([Spacer(1, 12), Paragraph("This automated assessment is informational and does not guarantee that a URL or message is safe.", styles["Italic"])])
    doc.build(story)
    buffer.seek(0)
    filename = f"scamshield-scan-{scan.id}.pdf"
    return StreamingResponse(buffer, media_type="application/pdf", headers={"Content-Disposition": f'attachment; filename="{filename}"'})
