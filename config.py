import os

# ── Paths ─────────────────────────────────────────────────────────────────────
BASE_DIR       = os.path.dirname(os.path.abspath(__file__))
DB_PATH        = os.path.join(BASE_DIR, "byteme.db")
PDF_OUTPUT_DIR = os.path.join(BASE_DIR, "reports")
NMAP_PATH      = os.environ.get(
    "NMAP_PATH", r"C:\Program Files (x86)\Nmap\nmap.exe"
)

os.makedirs(PDF_OUTPUT_DIR, exist_ok=True)

# ── Flask ─────────────────────────────────────────────────────────────────────
FLASK_HOST  = "0.0.0.0"
FLASK_PORT  = 5000
FLASK_DEBUG = False
SECRET_KEY  = os.environ.get("BYTEME_SECRET", "byteme-dev-secret-change-in-prod")

# ── Scheduler ─────────────────────────────────────────────────────────────────
SCHEDULER_TIMEZONE = "Europe/Madrid"

# ── NVD API 2.0 ───────────────────────────────────────────────────────────────
NVD_API_URL          = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_RESULTS_PER_PAGE = 10
NVD_REQUEST_TIMEOUT  = 15
NVD_RATE_LIMIT_SECONDS = 6.5

# ── CVSS thresholds ───────────────────────────────────────────────────────────
CVSS_CRITICAL = 9.0
CVSS_HIGH     = 7.0
CVSS_MEDIUM   = 4.0
