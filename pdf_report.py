import os
from datetime import datetime
from reportlab.lib.pagesizes import A4
from reportlab.lib import colors
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import cm
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
    HRFlowable, PageBreak, KeepTogether
)
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from config import PDF_OUTPUT_DIR
import database as db
from vulnexplainer import explain

PAGE_W, PAGE_H = A4
MARGIN = 2 * cm

# ── Light-theme colour palette ─────────────────────────────────────────────
C_WHITE    = colors.white
C_TEXT     = colors.HexColor("#212529")
C_MUTED    = colors.HexColor("#6c757d")
C_ACCENT   = colors.HexColor("#0d6efd")
C_BORDER   = colors.HexColor("#dee2e6")
C_HEADER   = colors.HexColor("#f8f9fa")
C_STRIPE   = colors.HexColor("#f8f9fa")
C_INFOBOX  = colors.HexColor("#f0f4ff")

C_CRITICAL = colors.HexColor("#dc3545")
C_HIGH     = colors.HexColor("#fd7e14")
C_MEDIUM   = colors.HexColor("#ffc107")
C_LOW      = colors.HexColor("#28a745")

SEV_COLORS = {
    "CRITICAL": C_CRITICAL,
    "HIGH":     C_HIGH,
    "MEDIUM":   C_MEDIUM,
    "LOW":      C_LOW,
}
SEV_ES = {
    "CRITICAL": "CRÍTICA",
    "HIGH":     "ALTA",
    "MEDIUM":   "MEDIA",
    "LOW":      "BAJA",
}


def _S():
    return {
        "title": ParagraphStyle(
            "title", fontSize=24, leading=30, alignment=TA_CENTER,
            textColor=C_TEXT, fontName="Helvetica-Bold", spaceAfter=4,
        ),
        "subtitle": ParagraphStyle(
            "subtitle", fontSize=12, leading=16, alignment=TA_CENTER,
            textColor=C_MUTED, spaceAfter=18,
        ),
        "date": ParagraphStyle(
            "date", fontSize=9, alignment=TA_CENTER, textColor=C_MUTED,
        ),
        "h1": ParagraphStyle(
            "h1", fontSize=14, leading=18, textColor=C_ACCENT,
            fontName="Helvetica-Bold", spaceBefore=16, spaceAfter=6,
        ),
        "h2": ParagraphStyle(
            "h2", fontSize=11, leading=14, textColor=C_TEXT,
            fontName="Helvetica-Bold", spaceBefore=10, spaceAfter=4,
        ),
        "body": ParagraphStyle(
            "body", fontSize=9, leading=13, textColor=C_TEXT,
        ),
        "muted": ParagraphStyle(
            "muted", fontSize=8.5, leading=12, textColor=C_MUTED,
        ),
        "code": ParagraphStyle(
            "code", fontSize=8.5, leading=11, fontName="Courier",
            textColor=C_ACCENT,
        ),
        "infobox": ParagraphStyle(
            "infobox", fontSize=9, leading=13, textColor=C_TEXT,
            backColor=C_INFOBOX, leftIndent=8, rightIndent=8,
            borderPadding=(5, 8, 5, 8),
        ),
        "action": ParagraphStyle(
            "action", fontSize=9, leading=13, textColor=colors.HexColor("#155724"),
        ),
    }


def _hr():
    return HRFlowable(
        width="100%", thickness=0.75, color=C_BORDER,
        spaceBefore=4, spaceAfter=8,
    )


def _sev_badge(severity: str) -> Paragraph:
    col = SEV_COLORS.get(severity, C_MUTED)
    label = SEV_ES.get(severity, severity)
    txt_col = C_TEXT if severity == "MEDIUM" else C_WHITE
    return Paragraph(
        f"""<font color="{txt_col.hexval()}" size="8"><b>{label}</b></font>""",
        ParagraphStyle("badge", fontSize=8, alignment=TA_CENTER),
    )


def generate_report(scan_id: int = None) -> str:
    """Generate a PDF report for a scan or full summary."""
    if scan_id:
        return generate_scan_report(scan_id)
    return generate_full_report()


def generate_scan_report(scan_id: int) -> str:
    """Generate a PDF report for a specific scan."""
    scan = db.get_scan(scan_id)
    if not scan:
        raise ValueError(f"Scan {scan_id} not found")

    ports = db.get_ports(scan_id)
    vulns = db.get_vulnerabilities(scan_id=scan_id)

    target_label = scan.get("label") or scan["host"]
    safe_label = "".join(c for c in target_label if c.isalnum() or c in "-_").strip()
    date_str = scan["started_at"][:8].replace("-", "")
    filename = f"byteme_scan_{scan_id}_{safe_label}_{date_str}.pdf"
    filepath = os.path.join(PDF_OUTPUT_DIR, filename)

    doc = SimpleDocTemplate(
        filepath,
        pagesize=A4,
        leftMargin=MARGIN,
        rightMargin=MARGIN,
        topMargin=MARGIN,
        bottomMargin=MARGIN,
    )
    story = []
    s = _S()

    # ── Header ───────────────────────────────────────────────────────────
    story.append(Paragraph("ByteMe", s["title"]))
    story.append(Paragraph("Informe de Pentesting Continuo", s["subtitle"]))
    story.append(Paragraph(datetime.now().strftime("%d/%m/%Y"), s["date"]))
    story.append(_hr())

    # ── Executive Summary ───────────────────────────────────────────────
    story.append(Paragraph("Resumen Ejecutivo", s["h1"]))
    summary_data = [
        ["Objetivo:", scan["host"]],
        ["Etiqueta:", scan.get("label", "—")],
        ["Fecha:", scan["started_at"][:19].replace("T", " ")],
        ["Estado:", scan["status"].upper()],
        ["Puertos detectados:", str(len([p for p in ports if p["state"] == "open"]))],
        ["Vulnerabilidades:", str(len(vulns))],
    ]
    t = Table(summary_data, colWidths=(55, 320))
    t.setStyle(TableStyle([
        ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
        ("FONTNAME", (1, 0), (1, -1), "Helvetica"),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("TEXTCOLOR", (0, 0), (0, -1), C_MUTED),
        ("TEXTCOLOR", (1, 0), (1, -1), C_TEXT),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]))
    story.append(t)
    story.append(Spacer(1, 12))

    # ── Vulnerabilities ─────────────────────────────────────────────────
    if vulns:
        story.append(Paragraph("Vulnerabilidades Detectadas", s["h1"]))
        for v in vulns:
            sev = v.get("severity", "LOW")
            story.append(Paragraph(
                f"{v['cve_id']} — <b>CVSS {v.get('cvss_score', 0.0):.1f}</b>",
                s["h2"],
            ))
            story.append(_sev_badge(sev))
            story.append(Spacer(1, 4))
            if v.get("description"):
                story.append(Paragraph(v["description"][:500], s["body"]))
            expl = explain(v.get("description", ""))
            if expl.get("impact"):
                story.append(Paragraph(f"<b>Impacto:</b> {expl['impact']}", s["muted"]))
            if expl.get("action"):
                story.append(Paragraph(f"<b>Recomendación:</b> {expl['action']}", s["action"]))
            story.append(Spacer(1, 10))
    else:
        story.append(Paragraph("No se detectaron vulnerabilidades.", s["body"]))

    # ── Ports ────────────────────────────────────────────────────────────
    story.append(Paragraph("Puertos Detectados", s["h1"]))
    open_ports = [p for p in ports if p["state"] == "open"]
    if open_ports:
        port_data = [["Puerto", "Servicio", "Producto", "Versión"]]
        for p in open_ports:
            port_data.append([
                str(p["port"]),
                p.get("service", "—"),
                p.get("product", "—"),
                p.get("version", "—")[:20],
            ])
        pt = Table(port_data, colWidths=(50, 90, 120, 80))
        pt.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), C_HEADER),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("TEXTCOLOR", (0, 0), (-1, 0), C_TEXT),
            ("GRID", (0, 0), (-1, -1), 0.5, C_BORDER),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [C_WHITE, C_STRIPE]),
            ("ALIGN", (0, 0), (0, -1), "CENTER"),
        ]))
        story.append(pt)
    else:
        story.append(Paragraph("No se detectaron puertos abiertos.", s["body"]))

    # ── Footer ───────────────────────────────────────────────────────────
    story.append(Spacer(1, 20))
    story.append(_hr())
    story.append(Paragraph(
        f"Generado por ByteMe el {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        s["date"],
    ))

    doc.build(story)
    return filepath


def generate_full_report() -> str:
    """Generate a full summary report of all scans."""
    scans = db.get_scans(limit=50)
    targets = db.get_targets()
    vuln_summary = db.get_vuln_summary()

    filename = f"byteme_full_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf"
    filepath = os.path.join(PDF_OUTPUT_DIR, filename)

    doc = SimpleDocTemplate(
        filepath,
        pagesize=A4,
        leftMargin=MARGIN,
        rightMargin=MARGIN,
        topMargin=MARGIN,
        bottomMargin=MARGIN,
    )
    story = []
    s = _S()

    # ── Header ───────────────────────────────────────────────────────────
    story.append(Paragraph("ByteMe", s["title"]))
    story.append(Paragraph("Informe Completo de Pentesting", s["subtitle"]))
    story.append(Paragraph(datetime.now().strftime("%d/%m/%Y"), s["date"]))
    story.append(_hr())

    # ── Summary ──────────────────────────────────────────────────────────
    story.append(Paragraph("Resumen General", s["h1"]))
    summary_data = [
        ["Total Objetivos:", str(len(targets))],
        ["Total Escaneos:", str(len(scans))],
        ["Vulnerabilidades Críticas:", str(vuln_summary.get("CRITICAL", 0))],
        ["Vulnerabilidades Altas:", str(vuln_summary.get("HIGH", 0))],
        ["Vulnerabilidades Medias:", str(vuln_summary.get("MEDIUM", 0))],
        ["Vulnerabilidades Bajas:", str(vuln_summary.get("LOW", 0))],
    ]
    t = Table(summary_data, colWidths=(80, 295))
    t.setStyle(TableStyle([
        ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
        ("FONTNAME", (1, 0), (1, -1), "Helvetica"),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("TEXTCOLOR", (0, 0), (0, -1), C_MUTED),
        ("TEXTCOLOR", (1, 0), (1, -1), C_TEXT),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]))
    story.append(t)
    story.append(Spacer(1, 12))

    # ── Targets ─────────────────────────────────────────────────────────
    story.append(Paragraph("Objetivos", s["h1"]))
    if targets:
        target_data = [["#", "Host", "Etiqueta", "Añadido"]]
        for t in targets:
            target_data.append([
                str(t["id"]),
                t["host"],
                t.get("label", "—")[:30],
                t["created_at"][:10],
            ])
        tt = Table(target_data, colWidths=(20, 120, 140, 60))
        tt.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), C_HEADER),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("TEXTCOLOR", (0, 0), (-1, 0), C_TEXT),
            ("GRID", (0, 0), (-1, -1), 0.5, C_BORDER),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [C_WHITE, C_STRIPE]),
        ]))
        story.append(tt)
    else:
        story.append(Paragraph("No hay objetivos registrados.", s["body"]))

    # ── Footer ───────────────────────────────────────────────────────────
    story.append(Spacer(1, 20))
    story.append(_hr())
    story.append(Paragraph(
        f"Generado por ByteMe el {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        s["date"],
    ))

    doc.build(story)
    return filepath