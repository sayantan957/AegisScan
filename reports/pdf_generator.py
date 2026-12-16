"""PDF security assessment report generator for AegisScan (ReportLab with WeasyPrint fallback)."""

from __future__ import annotations

import html
import io
from datetime import datetime, timezone
from xml.sax.saxutils import escape as xml_escape


def _safe_text(value: str | None) -> str:
    """Escape text for ReportLab Paragraph XML markup."""
    if not value:
        return "N/A"
    return xml_escape(str(value)).replace("\n", "<br/>")


def _generate_with_reportlab(scan, analyst_username: str) -> bytes:
    """Generate the structured PDF report using ReportLab."""
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import (
        PageBreak,
        Paragraph,
        SimpleDocTemplate,
        Spacer,
        Table,
        TableStyle,
    )

    severity_colors = {
        "Critical": colors.HexColor("#dc2626"),
        "High": colors.HexColor("#ea580c"),
        "Medium": colors.HexColor("#d97706"),
        "Low": colors.HexColor("#0284c7"),
        "Informational": colors.HexColor("#475569"),
    }
    severity_bg = {
        "Critical": colors.HexColor("#fee2e2"),
        "High": colors.HexColor("#ffedd5"),
        "Medium": colors.HexColor("#fef3c7"),
        "Low": colors.HexColor("#e0f2fe"),
        "Informational": colors.HexColor("#f1f5f9"),
    }

    def _draw_header_footer(canvas, doc, report_id: str, target_url: str) -> None:
        canvas.saveState()
        width, height = A4

        canvas.setStrokeColor(colors.HexColor("#0ea5e9"))
        canvas.setLineWidth(0.75)
        canvas.line(18 * mm, height - 16 * mm, width - 18 * mm, height - 16 * mm)

        canvas.setFont("Helvetica-Bold", 8)
        canvas.setFillColor(colors.HexColor("#0f172a"))
        canvas.drawString(18 * mm, height - 13 * mm, "AEGISSCAN SECURITY ASSESSMENT REPORT")

        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(colors.HexColor("#475569"))
        canvas.drawRightString(width - 18 * mm, height - 13 * mm, f"Report ID: {report_id}")

        canvas.setStrokeColor(colors.HexColor("#cbd5e1"))
        canvas.setLineWidth(0.5)
        canvas.line(18 * mm, 14 * mm, width - 18 * mm, 14 * mm)

        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(colors.HexColor("#64748b"))
        truncated_target = target_url if len(target_url) <= 55 else target_url[:52] + "..."
        canvas.drawString(18 * mm, 9.5 * mm, f"Target: {truncated_target}")
        canvas.drawRightString(width - 18 * mm, 9.5 * mm, f"Page {doc.page}")

        canvas.restoreState()

    buffer = io.BytesIO()
    report_id = f"AEGIS-RPT-{scan.id:05d}"

    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        leftMargin=18 * mm,
        rightMargin=18 * mm,
        topMargin=22 * mm,
        bottomMargin=20 * mm,
        title=f"AegisScan Report {report_id}",
        author="AegisScan Automated Vulnerability Scanner",
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "AegisTitle",
        parent=styles["Title"],
        fontName="Helvetica-Bold",
        fontSize=19,
        leading=24,
        textColor=colors.HexColor("#0f172a"),
        spaceAfter=6,
    )
    subtitle_style = ParagraphStyle(
        "AegisSubtitle",
        parent=styles["Normal"],
        fontName="Helvetica",
        fontSize=10.5,
        leading=14,
        textColor=colors.HexColor("#0284c7"),
        spaceAfter=12,
    )
    h2_style = ParagraphStyle(
        "AegisH2",
        parent=styles["Heading2"],
        fontName="Helvetica-Bold",
        fontSize=13,
        leading=17,
        textColor=colors.HexColor("#0f172a"),
        spaceBefore=12,
        spaceAfter=6,
    )
    h3_style = ParagraphStyle(
        "AegisH3",
        parent=styles["Heading3"],
        fontName="Helvetica-Bold",
        fontSize=10.5,
        leading=14,
        textColor=colors.HexColor("#1e293b"),
        spaceBefore=8,
        spaceAfter=4,
    )
    body_style = ParagraphStyle(
        "AegisBody",
        parent=styles["Normal"],
        fontName="Helvetica",
        fontSize=9.2,
        leading=13,
        textColor=colors.HexColor("#334155"),
        spaceAfter=4,
    )
    code_style = ParagraphStyle(
        "AegisCode",
        parent=styles["Code"],
        fontName="Courier",
        fontSize=8,
        leading=10.5,
        backColor=colors.HexColor("#f8fafc"),
        textColor=colors.HexColor("#0f172a"),
        leftIndent=6,
        rightIndent=6,
        spaceBefore=3,
        spaceAfter=6,
    )

    story = []

    story.append(
        Paragraph(
            "Automated Detection and Mitigation of Common Web Application Vulnerabilities",
            title_style,
        )
    )
    story.append(
        Paragraph(
            f"Authorized Defensive Security Assessment Report &bull; {report_id}",
            subtitle_style,
        )
    )

    started_str = (
        scan.started_at.strftime("%Y-%m-%d %H:%M:%S UTC") if scan.started_at else "N/A"
    )
    completed_str = (
        scan.completed_at.strftime("%Y-%m-%d %H:%M:%S UTC") if scan.completed_at else "N/A"
    )
    generated_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    meta_rows = [
        ["Report ID", report_id, "Assessment Status", scan.scan_status.upper()],
        ["Target URL", Paragraph(_safe_text(scan.target_url), body_style), "Analyst", _safe_text(analyst_username)],
        ["Scan Started", started_str, "Scan Completed", completed_str],
        ["Scan Duration", scan.duration_formatted, "Report Generated", generated_str],
        ["Pages Crawled", str(scan.pages_crawled), "Forms Inspected", str(scan.forms_found)],
        ["Security Checks Passed", str(scan.checks_passed), "Total Findings", str(scan.total_vulnerabilities)],
    ]
    meta_table = Table(meta_rows, colWidths=[36 * mm, 54 * mm, 36 * mm, 48 * mm])
    meta_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f1f5f9")),
                ("BACKGROUND", (2, 0), (2, -1), colors.HexColor("#f1f5f9")),
                ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                ("FONTNAME", (2, 0), (2, -1), "Helvetica-Bold"),
                ("FONTNAME", (1, 0), (1, -1), "Helvetica"),
                ("FONTNAME", (3, 0), (3, -1), "Helvetica"),
                ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                ("TEXTCOLOR", (0, 0), (-1, -1), colors.HexColor("#0f172a")),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    story.append(meta_table)
    story.append(Spacer(1, 10))

    story.append(Paragraph("1. Executive & Scan Summary", h2_style))
    risk_posture = "Low Risk / Hardened"
    if scan.critical_count > 0:
        risk_posture = "Critical Risk — Immediate Remediation Required"
    elif scan.high_count > 0:
        risk_posture = "High Risk — Prioritized Remediation Recommended"
    elif scan.medium_count > 0:
        risk_posture = "Moderate Risk — Security Hardening Recommended"
    elif scan.low_count > 0:
        risk_posture = "Low Risk — Minor Hardening Advisories"

    story.append(
        Paragraph(
            f"This report presents the automated defensive security assessment conducted against "
            f"<b>{_safe_text(scan.target_url)}</b>. The scanner crawled <b>{scan.pages_crawled}</b> "
            f"permitted page(s), analyzed <b>{scan.forms_found}</b> HTML form(s), verified "
            f"<b>{scan.checks_passed}</b> passing security control(s), and identified "
            f"<b>{scan.total_vulnerabilities}</b> finding(s). Overall assessed posture: "
            f"<b>{risk_posture}</b>.",
            body_style,
        )
    )
    story.append(
        Paragraph(
            "<i>Methodology Note:</i> Findings distinguish between Confirmed indicators, Potential Indicators, "
            "and Informational hardening advisories. No destructive exploitation or credential brute-force "
            "was performed; automated checks used safe non-destructive probes only.",
            body_style,
        )
    )

    story.append(Paragraph("2. Vulnerability Statistics & Severity Distribution", h2_style))
    total = max(scan.total_vulnerabilities, 1)
    sev_rows = [
        ["Severity Level", "Count", "Share (%)", "Recommended SLA / Priority"],
        ["Critical", str(scan.critical_count), f"{(scan.critical_count / total) * 100:.1f}%" if scan.total_vulnerabilities else "0.0%", "Immediate (24 hours)"],
        ["High", str(scan.high_count), f"{(scan.high_count / total) * 100:.1f}%" if scan.total_vulnerabilities else "0.0%", "Urgent (7 days)"],
        ["Medium", str(scan.medium_count), f"{(scan.medium_count / total) * 100:.1f}%" if scan.total_vulnerabilities else "0.0%", "Scheduled (30 days)"],
        ["Low", str(scan.low_count), f"{(scan.low_count / total) * 100:.1f}%" if scan.total_vulnerabilities else "0.0%", "Maintenance cycle"],
        ["Informational", str(scan.info_count), f"{(scan.info_count / total) * 100:.1f}%" if scan.total_vulnerabilities else "0.0%", "Defense-in-depth hardening"],
    ]
    sev_table = Table(sev_rows, colWidths=[42 * mm, 24 * mm, 30 * mm, 78 * mm])
    sev_style_cmds = [
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 8.5),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
        ("ALIGN", (1, 1), (2, -1), "CENTER"),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]
    for idx, sev_name in enumerate(["Critical", "High", "Medium", "Low", "Informational"], start=1):
        sev_style_cmds.append(("BACKGROUND", (0, idx), (0, idx), severity_bg[sev_name]))
        sev_style_cmds.append(("TEXTCOLOR", (0, idx), (0, idx), severity_colors[sev_name]))
        sev_style_cmds.append(("FONTNAME", (0, idx), (0, idx), "Helvetica-Bold"))
    sev_table.setStyle(TableStyle(sev_style_cmds))
    story.append(sev_table)
    story.append(Spacer(1, 10))

    if scan.passed_checks:
        story.append(Paragraph("3. Security Controls Verified (Passed Checks)", h2_style))
        passed_rows = [["Control / Check", "Observed Status", "Endpoint"]]
        for chk in scan.passed_checks[:20]:
            passed_rows.append([
                Paragraph(_safe_text(chk.get("name", "Security Check")), body_style),
                Paragraph(_safe_text(chk.get("detail", "Passed")), body_style),
                Paragraph(_safe_text(chk.get("url", scan.target_url)), body_style),
            ])
        passed_table = Table(passed_rows, colWidths=[56 * mm, 64 * mm, 54 * mm])
        passed_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#065f46")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 8),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("TOPPADDING", (0, 0), (-1, -1), 4),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ]
            )
        )
        story.append(passed_table)
        story.append(Spacer(1, 10))

    story.append(Paragraph("4. Detailed Vulnerability Findings & Mitigations", h2_style))
    vulns = list(scan.vulnerabilities)
    if not vulns:
        story.append(
            Paragraph(
                "No security vulnerabilities or missing control indicators were detected during this scan. "
                "Continue periodic security reviews and automated regression checks.",
                body_style,
            )
        )
    else:
        sev_order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Informational": 4}
        vulns.sort(key=lambda v: (sev_order.get(v.severity, 9), v.id))

        for index, vuln in enumerate(vulns, start=1):
            sev_color = severity_colors.get(vuln.severity, colors.HexColor("#334155"))
            story.append(
                Paragraph(
                    f"4.{index} {_safe_text(vuln.vulnerability_name)}",
                    h3_style,
                )
            )
            badge_rows = [
                [
                    Paragraph(f"<b>Severity:</b> <font color='{sev_color.hexval()}'>{_safe_text(vuln.severity)}</font>", body_style),
                    Paragraph(f"<b>Confidence:</b> {_safe_text(vuln.confidence)}", body_style),
                    Paragraph(f"<b>Category:</b> {_safe_text(vuln.category)}", body_style),
                ],
                [
                    Paragraph(f"<b>Affected URL:</b> {_safe_text(vuln.affected_url)}", body_style),
                    "",
                    "",
                ],
            ]
            finding_meta = Table(badge_rows, colWidths=[48 * mm, 52 * mm, 74 * mm])
            finding_meta.setStyle(
                TableStyle(
                    [
                        ("SPAN", (0, 1), (2, 1)),
                        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#f8fafc")),
                        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
                        ("TOPPADDING", (0, 0), (-1, -1), 4),
                        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                    ]
                )
            )
            story.append(finding_meta)
            story.append(Spacer(1, 4))
            story.append(Paragraph(f"<b>Description:</b> {_safe_text(vuln.description)}", body_style))
            story.append(Paragraph(f"<b>Potential Impact:</b> {_safe_text(vuln.impact)}", body_style))
            story.append(Paragraph("<b>Detection Evidence:</b>", body_style))
            story.append(Paragraph(_safe_text(vuln.evidence), code_style))
            story.append(Paragraph(f"<b>Recommended Mitigation:</b><br/>{_safe_text(vuln.mitigation)}", body_style))
            story.append(Spacer(1, 8))

    story.append(PageBreak())
    story.append(Paragraph("5. Security Recommendations & Final Assessment Summary", h2_style))
    recommendations = [
        "1. Adopt parameterized SQL queries or ORM parameter binding across every database interaction.",
        "2. Enforce context-aware HTML escaping in all templates and avoid rendering raw unescaped input.",
        "3. Enable server-side anti-CSRF tokens on every state-changing POST/PUT/DELETE form alongside SameSite cookies.",
        "4. Deploy defensive HTTP headers (CSP, X-Content-Type-Options, X-Frame-Options, HSTS, Referrer-Policy, Permissions-Policy).",
        "5. Disable debug mode and stack trace responses in production; log diagnostic exceptions internally only.",
        "6. Re-scan the target after applying fixes to verify mitigation effectiveness.",
    ]
    for rec in recommendations:
        story.append(Paragraph(_safe_text(rec), body_style))

    story.append(Spacer(1, 8))
    story.append(
        Paragraph(
            f"<b>Final Assessment Conclusion:</b> Target <i>{_safe_text(scan.target_url)}</i> completed "
            f"assessment with <b>{scan.critical_count} Critical</b>, <b>{scan.high_count} High</b>, "
            f"<b>{scan.medium_count} Medium</b>, <b>{scan.low_count} Low</b>, and "
            f"<b>{scan.info_count} Informational</b> findings. Mitigations listed in Section 4 should be "
            f"applied in priority order and validated via a follow-up scan.",
            body_style,
        )
    )

    doc.build(
        story,
        onFirstPage=lambda c, d: _draw_header_footer(c, d, report_id, scan.target_url),
        onLaterPages=lambda c, d: _draw_header_footer(c, d, report_id, scan.target_url),
    )
    return buffer.getvalue()


def _generate_with_weasyprint(scan, analyst_username: str) -> bytes:
    """Fallback PDF generator using WeasyPrint when ReportLab is unavailable."""
    import weasyprint

    def esc(value) -> str:
        return html.escape("N/A" if value is None or value == "" else str(value))

    report_id = f"AEGIS-RPT-{scan.id:05d}"
    sev_order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Informational": 4}
    vulns = sorted(list(scan.vulnerabilities), key=lambda v: (sev_order.get(v.severity, 9), v.id))

    findings_html = ""
    for idx, v in enumerate(vulns, start=1):
        findings_html += f"""
        <div class="finding">
          <h3>4.{idx} {esc(v.vulnerability_name)}</h3>
          <p><strong>Severity:</strong> {esc(v.severity)} | <strong>Confidence:</strong> {esc(v.confidence)} | <strong>Category:</strong> {esc(v.category)}</p>
          <p><strong>Affected URL:</strong> <code>{esc(v.affected_url)}</code></p>
          <p><strong>Description:</strong> {esc(v.description)}</p>
          <p><strong>Impact:</strong> {esc(v.impact)}</p>
          <pre>{esc(v.evidence)}</pre>
          <p><strong>Mitigation:</strong><br/>{esc(v.mitigation).replace(chr(10), '<br/>')}</p>
        </div>
        """

    passed_rows = "".join(
        f"<tr><td>{esc(c.get('name'))}</td><td>{esc(c.get('detail'))}</td><td>{esc(c.get('url'))}</td></tr>"
        for c in (scan.passed_checks or [])[:20]
    )

    html_doc = f"""<!doctype html>
<html><head><meta charset="utf-8"><style>
body {{ font-family: sans-serif; font-size: 11px; color: #0f172a; margin: 24px; }}
h1 {{ font-size: 18px; margin-bottom: 4px; }}
h2 {{ font-size: 14px; border-bottom: 1px solid #cbd5e1; padding-bottom: 4px; margin-top: 18px; }}
table {{ width: 100%; border-collapse: collapse; margin-top: 8px; }}
th, td {{ border: 1px solid #cbd5e1; padding: 6px; text-align: left; font-size: 10px; }}
th {{ background: #f1f5f9; }}
pre {{ background: #f8fafc; padding: 8px; border: 1px solid #cbd5e1; white-space: pre-wrap; font-size: 9.5px; }}
.finding {{ margin-bottom: 14px; padding-bottom: 10px; border-bottom: 1px solid #e2e8f0; }}
</style></head><body>
<h1>AegisScan Security Assessment Report ({esc(report_id)})</h1>
<p><strong>Target:</strong> {esc(scan.target_url)} | <strong>Analyst:</strong> {esc(analyst_username)} | <strong>Status:</strong> {esc(scan.scan_status.upper())}</p>
<p><strong>Pages Crawled:</strong> {scan.pages_crawled} | <strong>Forms:</strong> {scan.forms_found} | <strong>Passed Checks:</strong> {scan.checks_passed} | <strong>Findings:</strong> {scan.total_vulnerabilities}</p>
<h2>Severity Summary</h2>
<table><tr><th>Critical</th><th>High</th><th>Medium</th><th>Low</th><th>Informational</th></tr>
<tr><td>{scan.critical_count}</td><td>{scan.high_count}</td><td>{scan.medium_count}</td><td>{scan.low_count}</td><td>{scan.info_count}</td></tr></table>
<h2>Passed Security Controls</h2>
<table><tr><th>Control</th><th>Status</th><th>Endpoint</th></tr>{passed_rows or '<tr><td colspan="3">None recorded</td></tr>'}</table>
<h2>Detailed Findings</h2>
{findings_html or '<p>No vulnerabilities detected.</p>'}
</body></html>"""

    return weasyprint.HTML(string=html_doc).write_pdf()


def generate_scan_pdf_bytes(scan, analyst_username: str = "Analyst") -> bytes:
    """Generate a complete, formatted PDF security report for a Scan model instance.

    Uses ReportLab when installed and falls back to WeasyPrint if unavailable.
    """
    try:
        return _generate_with_reportlab(scan, analyst_username=analyst_username)
    except ImportError:
        return _generate_with_weasyprint(scan, analyst_username=analyst_username)
