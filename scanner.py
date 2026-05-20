import ctypes
import nmap
import logging
from config import NMAP_PATH
from database import (
    create_scan, finish_scan, save_port, get_scan, get_target
)
from nvd import lookup_cves_for_port
import database as db

logger = logging.getLogger(__name__)


def _is_admin() -> bool:
    """Return True if the current process has administrator privileges."""
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _get_severity(score: float) -> str:
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    return "LOW"


def run_scan(target_id: int) -> int:
    """Execute a full Nmap scan against a target and correlate CVEs.
    Returns the scan_id."""
    target = get_target(target_id)
    if not target:
        raise ValueError(f"Target {target_id} not found")

    host = target["host"]
    scan_id = create_scan(target_id)
    logger.info("Starting scan %d for %s", scan_id, host)

    try:
        nm = nmap.PortScanner(nmap_search_path=(NMAP_PATH,))
    except nmap.PortScannerError as exc:
        finish_scan(scan_id, status="error",
                    error_msg=f"Nmap not found at {NMAP_PATH}: {exc}")
        logger.error("Nmap not found: %s", exc)
        return scan_id

    admin = _is_admin()
    scan_type = "-sS" if admin else "-sT"
    arguments = f"{scan_type} -sV -sC -Pn --open -T4"
    logger.info("Scan type: %s (admin=%s)", scan_type, admin)

    try:
        nm.scan(
            hosts=host,
            arguments=arguments,
            sudo=admin,
        )
    except Exception as exc:
        finish_scan(scan_id, status="error", error_msg=str(exc))
        logger.error("Scan error for %s: %s", host, exc)
        return scan_id

    if not nm.all_hosts():
        finish_scan(scan_id, status="error",
                    error_msg=f"Host {host} did not respond or is unreachable")
        return scan_id

    raw_output = nm.get_nmap_last_output()

    for scanned_host in nm.all_hosts():
        host_data = nm[scanned_host]
        for proto in host_data.all_protocols():
            for port_num in sorted(host_data[proto].keys()):
                pdata = host_data[proto][port_num]
                state = pdata.get("state", "")
                service = pdata.get("name", "")
                product = pdata.get("product", "")
                version = pdata.get("version", "")
                extra_info = pdata.get("extrainfo", "")
                scripts = pdata.get("script", {})

                port_id = save_port(
                    scan_id=scan_id,
                    port=port_num,
                    protocol=proto,
                    state=state,
                    service=service,
                    product=product,
                    version=version,
                    extra_info=extra_info,
                    scripts=scripts,
                )

                if state == "open" and product:
                    _correlate_cves(scan_id, port_id, product, version)

    finish_scan(scan_id, status="done", raw_output=raw_output)
    logger.info("Scan %d finished for %s", scan_id, host)
    return scan_id


def _correlate_cves(scan_id: int, port_id: int, product: str, version: str):
    """Query NVD for CVEs matching the product/version and store results."""
    cves = lookup_cves_for_port(product, version)
    for cve in cves:
        score = cve.get("cvss_score", 0.0)
        db.save_vulnerability(
            scan_id=scan_id,
            port_id=port_id,
            cve_id=cve["cve_id"],
            description=cve.get("description", ""),
            cvss_score=score,
            cvss_version=cve.get("cvss_version", ""),
            severity=_get_severity(score),
            published_date=cve.get("published", ""),
            url=f"https://nvd.nist.gov/vuln/detail/{cve['cve_id']}",
        )