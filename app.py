import os
import re
import threading
import logging
from urllib.parse import urlparse
from flask import (
    Flask, render_template, request, redirect, url_for,
    jsonify, send_file, flash
)
from config import FLASK_HOST, FLASK_PORT, SECRET_KEY, DB_PATH, PDF_OUTPUT_DIR
import database as db
import scanner
import scheduler as sched
from pdf_report import generate_report, generate_scan_report
from vulnexplainer import explain as vuln_explain, severity_label

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger(__name__)

app = Flask(__name__)
app.secret_key = SECRET_KEY

# Make the explainer available in all templates
app.jinja_env.globals["vuln_explain"] = vuln_explain
app.jinja_env.globals["severity_label"] = severity_label

db.init_db()
sched.start_scheduler()


def _parse_host(raw: str) -> str:
    """Extract scannable host from a URL, CIDR or bare hostname/IP.

    Examples:
      https://example.com/path  -> example.com
      http://192.168.1.1:8080   -> 192.168.1.1
      192.168.0.0/24            -> 192.168.0.0/24  (CIDR kept intact)
      scanme.nmap.org           -> scanme.nmap.org
    """
    raw = raw.strip()
    # If it looks like a CIDR range, leave it alone
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}/\d{1,2}$", raw):
        return raw
    # If it contains a scheme, parse as URL
    if "://" in raw:
        parsed = urlparse(raw)
        host = parsed.hostname or ""
        return host if host else raw
    # Strip any accidental trailing path (e.g. "example.com/page")
    return raw.split("/")[0].split("?")[0]


# ── Dashboard ─────────────────────────────────────────────────────────────────

@app.route("/")
def index():
    scans = db.get_scans(limit=10)
    vuln_summary = db.get_vuln_summary()
    ports_by_target = db.get_open_ports_by_target()
    alerts = db.get_critical_alerts()
    scheduler_status = sched.get_scheduler_status()
    return render_template(
        "index.html",
        scans=scans,
        vuln_summary=vuln_summary,
        ports_by_target=ports_by_target,
        alerts=alerts,
        scheduler_status=scheduler_status,
    )


# ── Targets ───────────────────────────────────────────────────────────────────

@app.route("/targets")
def targets():
    return render_template("targets.html", targets=db.get_targets())


@app.route("/targets/add", methods=["POST"])
def add_target():
    raw   = request.form.get("host", "").strip()
    label = request.form.get("label", "").strip()
    if not raw:
        flash("El campo host no puede estar vacío.", "danger")
        return redirect(url_for("targets"))
    host = _parse_host(raw)
    if not host:
        flash(f"No se pudo extraer un host válido de '{raw}'.", "danger")
        return redirect(url_for("targets"))
    # Auto-label from original URL if user didn't provide one
    if not label and raw != host:
        label = raw[:80]
    try:
        db.add_target(host, label)
        msg = f"Objetivo '{host}' añadido."
        if raw != host:
            msg += f" (extraído de '{raw}')"
        flash(msg, "success")
    except Exception as exc:
        flash(f"Error al añadir objetivo: {exc}", "danger")
    return redirect(url_for("targets"))


@app.route("/targets/delete/<int:target_id>", methods=["POST"])
def delete_target(target_id):
    target = db.get_target(target_id)
    if target:
        db.delete_target(target_id)
        flash(f"Objetivo '{target['host']}' eliminado.", "success")
    else:
        flash("Objetivo no encontrado.", "danger")
    return redirect(url_for("targets"))


# ── Scans ─────────────────────────────────────────────────────────────────────

@app.route("/scans")
def scans():
    return render_template("scans.html", scans=db.get_scans(limit=100))


@app.route("/scans/run/<int:target_id>", methods=["POST"])
def run_scan(target_id):
    target = db.get_target(target_id)
    if not target:
        flash("Objetivo no encontrado.", "danger")
        return redirect(url_for("targets"))

    def _bg():
        try:
            scanner.run_scan(target_id)
        except Exception as exc:
            logger.error("Background scan error: %s", exc)

    threading.Thread(target=_bg, daemon=True).start()
    flash(f"Escaneo lanzado para '{target['host']}'. Consulta el historial en unos minutos.", "info")
    return redirect(url_for("scans"))


@app.route("/scans/<int:scan_id>")
def scan_detail(scan_id):
    scan = db.get_scan(scan_id)
    if not scan:
        flash("Escaneo no encontrado.", "danger")
        return redirect(url_for("scans"))
    ports = db.get_ports(scan_id)
    vulns = db.get_vulnerabilities(scan_id=scan_id)
    return render_template("scan_detail.html", scan=scan, ports=ports, vulns=vulns)


@app.route("/scans/<int:scan_id>/pdf")
def download_scan_pdf(scan_id):
    scan = db.get_scan(scan_id)
    if not scan:
        flash("Escaneo no encontrado.", "danger")
        return redirect(url_for("scans"))
    try:
        path = generate_scan_report(scan_id)
        return send_file(path, as_attachment=True,
                         download_name=os.path.basename(path),
                         mimetype="application/pdf")
    except Exception as exc:
        logger.error("Scan PDF error: %s", exc)
        flash(f"Error al generar el PDF: {exc}", "danger")
        return redirect(url_for("scan_detail", scan_id=scan_id))


# ── Vulnerabilities ───────────────────────────────────────────────────────────

@app.route("/vulnerabilities")
def vulnerabilities():
    severity_filter = request.args.get("severity", "").upper() or None
    scan_id_str = request.args.get("scan_id", "")
    scan_filter = int(scan_id_str) if scan_id_str.isdigit() else None

    vulns = db.get_vulnerabilities(severity=severity_filter, scan_id=scan_filter)
    vuln_summary = db.get_vuln_summary()
    all_scans = db.get_scans(limit=200)
    done_scans = [s for s in all_scans if s["status"] == "done" and s["vuln_count"]]

    selected_scan = next((s for s in done_scans if s["id"] == scan_filter), None)

    return render_template(
        "vulnerabilities.html",
        vulns=vulns,
        vuln_summary=vuln_summary,
        severity_filter=severity_filter,
        scan_filter=scan_filter,
        done_scans=done_scans,
        selected_scan=selected_scan,
    )


# ── Report ────────────────────────────────────────────────────────────────────

@app.route("/report")
def report_preview():
    """Preview/download full report."""
    scan_id_str = request.args.get("scan_id", "")
    action = request.args.get("action", "preview")

    scan_id = int(scan_id_str) if scan_id_str.isdigit() else None

    if action == "download":
        try:
            path = generate_report(scan_id)
            return send_file(path, as_attachment=True,
                             download_name=os.path.basename(path),
                             mimetype="application/pdf")
        except Exception as exc:
            logger.error("PDF error: %s", exc)
            flash(f"Error al generar el PDF: {exc}", "danger")
            return redirect(url_for("report_preview"))

    # Preview mode
    scans = db.get_scans(limit=50)
    vuln_summary = db.get_vuln_summary()
    targets = db.get_targets()
    return render_template(
        "report.html",
        scans=scans,
        vuln_summary=vuln_summary,
        targets=targets,
    )


# ── Scheduler API ────────────────────────────────────────────────────────────

@app.route("/scheduler/toggle", methods=["POST"])
def scheduler_toggle():
    """Enable/disable auto-scan."""
    action = request.form.get("action", "")
    hours = int(request.form.get("hours", 24))

    if action == "enable":
        sched.enable_auto_scan(hours)
        flash(f"Escaneo automático habilitado cada {hours} horas.", "success")
    else:
        sched.disable_auto_scan()
        flash("Escaneo automático deshabilitado.", "info")

    return redirect(url_for("index"))


# ── Main ─────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    print(f"""
╔═══════════════════════════════════════════════════════════╗
║                    ByteMe v1.0                           ║
║              Plataforma de Pentesting Continuo          ║
╠═══════════════════════════════════════════════════════════╣
║  🚀 Arrancando en http://{FLASK_HOST}:{FLASK_PORT}               ║
║  📁 Base de datos: {DB_PATH}    ║
║  🗺️  Informes PDF: {PDF_OUTPUT_DIR}║
╚═══════════════════════════════════════════════════════════╝
    """)
    app.run(host=FLASK_HOST, port=FLASK_PORT, debug=FLASK_DEBUG)