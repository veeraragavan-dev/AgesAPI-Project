import os
from datetime import datetime, timezone
from typing import Any, Dict, List
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from app.config import get_settings

SEV_COLORS = {
    "critical": colors.HexColor("#EF4444"),
    "high": colors.HexColor("#F97316"),
    "medium": colors.HexColor("#EAB308"),
    "low": colors.HexColor("#06B6D4"),
    "info": colors.HexColor("#64748B"),
}


def generate_scan_pdf_report(
    report_id: str,
    title: str,
    user: Dict[str, Any],
    api_doc: Dict[str, Any],
    scan: Dict[str, Any],
    vulnerabilities: List[Dict[str, Any]],
    ai_summary: str | None = None,
) -> str:
    settings = get_settings()
    os.makedirs(settings.reports_dir, exist_ok=True)
    file_path = os.path.abspath(os.path.join(settings.reports_dir, f"aegisapi_{report_id}.pdf"))

    doc = SimpleDocTemplate(
        file_path,
        pagesize=A4,
        rightMargin=1.8 * cm,
        leftMargin=1.8 * cm,
        topMargin=1.8 * cm,
        bottomMargin=1.8 * cm,
        title=title,
        author="AegisAPI Security Platform",
    )

    styles = getSampleStyleSheet()
    header_style = ParagraphStyle(
        "AegisHeader",
        parent=styles["Heading1"],
        fontSize=22,
        textColor=colors.HexColor("#0B1120"),
        spaceAfter=6,
    )
    sub_style = ParagraphStyle(
        "AegisSub",
        parent=styles["Normal"],
        fontSize=10,
        textColor=colors.HexColor("#475569"),
        spaceAfter=14,
    )
    section_style = ParagraphStyle(
        "AegisSection",
        parent=styles["Heading2"],
        fontSize=13,
        textColor=colors.HexColor("#0F172A"),
        spaceBefore=14,
        spaceAfter=6,
    )
    body_style = ParagraphStyle(
        "AegisBody",
        parent=styles["Normal"],
        fontSize=9,
        leading=13,
        textColor=colors.HexColor("#1E293B"),
    )
    finding_title_style = ParagraphStyle(
        "FindingTitle",
        parent=styles["Heading3"],
        fontSize=10,
        textColor=colors.HexColor("#0F172A"),
        spaceAfter=2,
    )

    elements: List[Any] = []

    # Banner
    banner_data = [[
        Paragraph(
            f"<font color='#10B981'><b>AEGIS</b></font><font color='#22D3EE'><b>API</b></font> "
            f"<font color='#E2E8F0' size='11'>| Security Assessment Report</font>",
            styles["Normal"],
        )
    ]]
    banner = Table(banner_data, colWidths=[17.4 * cm])
    banner.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#0B1120")),
                ("PADDING", (0, 0), (-1, -1), 12),
                ("ROUNDEDCORNERS", [4, 4, 4, 4]),
            ]
        )
    )
    elements.append(banner)
    elements.append(Spacer(1, 14))

    elements.append(Paragraph(escape(title), header_style))
    generated_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    elements.append(
        Paragraph(
            f"Prepared for: <b>{escape(user.get('name', 'Analyst'))}</b> ({escape(user.get('email', ''))}) "
            f"&nbsp;|&nbsp; Generated: {generated_str}",
            sub_style,
        )
    )

    # Scan Metadata Table
    elements.append(Paragraph("Scan Overview", section_style))
    meta_rows = [
        ["API Name", escape(str(api_doc.get("name", "N/A"))), "Security Grade", str(scan.get("security_grade", "N/A"))],
        ["Target URL", escape(str(scan.get("target_url", "N/A"))), "Risk Score", f"{scan.get('risk_score', 0)} / 100"],
        ["Environment", escape(str(api_doc.get("environment", "N/A"))), "Scan Status", str(scan.get("status", "completed")).title()],
        ["Total Findings", str(scan.get("total_findings", len(vulnerabilities))), "Checks Run", escape(", ".join(scan.get("checks_executed", [])) or "standard")],
    ]
    meta_table = Table(meta_rows, colWidths=[3.3 * cm, 7.2 * cm, 3.2 * cm, 3.7 * cm])
    meta_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#F1F5F9")),
                ("BACKGROUND", (2, 0), (2, -1), colors.HexColor("#F1F5F9")),
                ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                ("FONTNAME", (2, 0), (2, -1), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("PADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    elements.append(meta_table)

    # Severity Breakdown
    counts = scan.get("severity_counts", {})
    elements.append(Paragraph("Severity Distribution", section_style))
    sev_rows = [
        ["Critical", "High", "Medium", "Low", "Info"],
        [
            str(counts.get("critical", 0)),
            str(counts.get("high", 0)),
            str(counts.get("medium", 0)),
            str(counts.get("low", 0)),
            str(counts.get("info", 0)),
        ],
    ]
    sev_table = Table(sev_rows, colWidths=[3.48 * cm] * 5)
    sev_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, 0), SEV_COLORS["critical"]),
                ("BACKGROUND", (1, 0), (1, 0), SEV_COLORS["high"]),
                ("BACKGROUND", (2, 0), (2, 0), SEV_COLORS["medium"]),
                ("BACKGROUND", (3, 0), (3, 0), SEV_COLORS["low"]),
                ("BACKGROUND", (4, 0), (4, 0), SEV_COLORS["info"]),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTNAME", (0, 1), (-1, 1), "Helvetica-Bold"),
                ("FONTSIZE", (0, 1), (-1, 1), 13),
                ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("PADDING", (0, 0), (-1, -1), 7),
            ]
        )
    )
    elements.append(sev_table)

    # AI Executive Summary
    if ai_summary:
        elements.append(Paragraph("Executive AI Security Summary", section_style))
        clean_summary = escape(ai_summary).replace("\n", "<br/>")
        elements.append(Paragraph(clean_summary, body_style))

    # Detailed Findings
    elements.append(Paragraph(f"Detailed Findings ({len(vulnerabilities)})", section_style))
    if not vulnerabilities:
        elements.append(
            Paragraph(
                "No vulnerabilities or misconfigurations were detected during this non-destructive assessment.",
                body_style,
            )
        )
    else:
        for idx, v in enumerate(vulnerabilities, start=1):
            sev = str(v.get("severity", "info")).lower()
            color_hex = SEV_COLORS.get(sev, SEV_COLORS["info"]).hexval()
            elements.append(
                Paragraph(
                    f"<font color='{color_hex}'><b>[{sev.upper()}]</b></font> "
                    f"{idx}. {escape(str(v.get('title', 'Finding')))}",
                    finding_title_style,
                )
            )
            detail_rows = [
                ["Endpoint", f"{escape(str(v.get('method', 'GET')))} {escape(str(v.get('endpoint', '')))}"],
                ["Category / OWASP", f"{escape(str(v.get('category', '')))} | {escape(str(v.get('owasp_category', 'N/A')))} | {escape(str(v.get('cwe') or 'N/A'))}"],
                ["Status", str(v.get("status", "open")).replace("_", " ").title()],
                ["Description", escape(str(v.get("description", "")))],
                ["Evidence", escape(str(v.get("evidence", "None")))],
                ["Remediation", escape(str(v.get("remediation", "")))],
            ]
            t = Table(detail_rows, colWidths=[3.4 * cm, 14.0 * cm])
            t.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#F8FAFC")),
                        ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                        ("FONTSIZE", (0, 0), (-1, -1), 8),
                        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#CBD5E1")),
                        ("VALIGN", (0, 0), (-1, -1), "TOP"),
                        ("PADDING", (0, 0), (-1, -1), 5),
                    ]
                )
            )
            elements.append(t)
            elements.append(Spacer(1, 10))

    doc.build(elements)
    return file_path
