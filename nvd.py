import requests
import logging
import time
from config import NVD_API_URL, NVD_RESULTS_PER_PAGE, NVD_REQUEST_TIMEOUT

logger = logging.getLogger(__name__)

# NVD free tier: 5 requests per 30 seconds without API key
_RATE_LIMIT_DELAY = 6.5


def _extract_cvss(metrics: dict) -> tuple[float, str]:
    """Return (score, version_string) from the metrics block."""
    for version, key in [("3.1", "cvssMetricV31"), ("3.0", "cvssMetricV30"),
                         ("2.0", "cvssMetricV2")]:
        if key in metrics:
            data = metrics[key]
            entry = data[0] if isinstance(data, list) else data
            try:
                if version.startswith("3"):
                    score = entry["cvssData"]["baseScore"]
                else:
                    score = entry["cvssData"]["baseScore"]
                return float(score), version
            except (KeyError, TypeError, IndexError):
                continue
    return 0.0, "N/A"


def lookup_cves_for_port(product: str, version: str) -> list[dict]:
    """Search NVD for CVEs matching product (and optionally version).
    Returns a list of dicts with keys: cve_id, description, cvss_score,
    cvss_version, published."""
    if not product or len(product) < 3:
        return []

    keyword = f"{product} {version}".strip() if version else product

    params = {
        "keywordSearch": keyword,
        "resultsPerPage": NVD_RESULTS_PER_PAGE,
        "startIndex": 0,
    }

    try:
        time.sleep(_RATE_LIMIT_DELAY)
        resp = requests.get(
            NVD_API_URL,
            params=params,
            timeout=NVD_REQUEST_TIMEOUT,
            headers={"User-Agent": "ByteMe-TFG/1.0"},
        )
        resp.raise_for_status()
        data = resp.json()
    except requests.exceptions.Timeout:
        logger.warning("NVD API timeout for '%s'", keyword)
        return []
    except requests.exceptions.RequestException as exc:
        logger.warning("NVD API error for '%s': %s", keyword, exc)
        return []
    except ValueError:
        logger.warning("NVD API returned non-JSON for '%s'", keyword)
        return []

    results = []
    for item in data.get("vulnerabilities", []):
        cve_block = item.get("cve", {})
        cve_id = cve_block.get("id", "")
        if not cve_id:
            continue

        descriptions = cve_block.get("descriptions", [])
        description = next(
            (d["value"] for d in descriptions if d.get("lang") == "en"), ""
        )

        metrics = cve_block.get("metrics", {})
        cvss_score, cvss_version = _extract_cvss(metrics)

        published = cve_block.get("published", "")[:10]

        results.append({
            "cve_id": cve_id,
            "description": description[:500],
            "cvss_score": cvss_score,
            "cvss_version": cvss_version,
            "published": published,
        })

    return results


def lookup_cve_detail(cve_id: str) -> dict | None:
    """Fetch details for a single CVE by ID."""
    try:
        time.sleep(_RATE_LIMIT_DELAY)
        resp = requests.get(
            NVD_API_URL,
            params={"cveId": cve_id},
            timeout=NVD_REQUEST_TIMEOUT,
            headers={"User-Agent": "ByteMe-TFG/1.0"},
        )
        resp.raise_for_status()
        data = resp.json()
    except requests.exceptions.RequestException as exc:
        logger.warning("NVD detail fetch error for %s: %s", cve_id, exc)
        return None

    items = data.get("vulnerabilities", [])
    if not items:
        return None

    cve_block = items[0].get("cve", {})
    descriptions = cve_block.get("descriptions", [])
    description = next(
        (d["value"] for d in descriptions if d.get("lang") == "en"), ""
    )
    metrics = cve_block.get("metrics", {})
    cvss_score, cvss_version = _extract_cvss(metrics)

    return {
        "cve_id": cve_id,
        "description": description,
        "cvss_score": cvss_score,
        "cvss_version": cvss_version,
        "published": cve_block.get("published", "")[:10],
        "url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
    }