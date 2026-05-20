import sqlite3
import json
import logging
from contextlib import contextmanager
from config import DB_PATH

logger = logging.getLogger(__name__)

# ── Connection helper ─────────────────────────────────────────────────────────

@contextmanager
def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


# ── Schema ────────────────────────────────────────────────────────────────────

def init_db():
    with get_db() as conn:
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS targets (
                id         INTEGER PRIMARY KEY AUTOINCREMENT,
                host       TEXT NOT NULL UNIQUE,
                label      TEXT,
                created_at TEXT DEFAULT (datetime('now'))
            );

            CREATE TABLE IF NOT EXISTS scans (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                target_id   INTEGER REFERENCES targets(id) ON DELETE CASCADE,
                started_at  TEXT DEFAULT (datetime('now')),
                finished_at TEXT,
                status      TEXT DEFAULT 'running',
                raw_output  TEXT,
                error_msg   TEXT
            );

            CREATE TABLE IF NOT EXISTS ports (
                id         INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id    INTEGER REFERENCES scans(id) ON DELETE CASCADE,
                port       INTEGER,
                protocol   TEXT,
                state      TEXT,
                service    TEXT,
                product    TEXT,
                version    TEXT,
                extra_info TEXT,
                scripts    TEXT
            );

            CREATE TABLE IF NOT EXISTS vulnerabilities (
                id            INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id       INTEGER REFERENCES scans(id) ON DELETE CASCADE,
                port_id       INTEGER REFERENCES ports(id) ON DELETE SET NULL,
                cve_id        TEXT,
                description   TEXT,
                cvss_score    REAL,
                cvss_version  TEXT,
                severity      TEXT,
                published_date TEXT,
                url           TEXT
            );

            CREATE TABLE IF NOT EXISTS settings (
                key   TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
        """)
    logger.info("Database initialised at %s", DB_PATH)


# ── Targets ───────────────────────────────────────────────────────────────────

def add_target(host: str, label: str = ""):
    with get_db() as conn:
        conn.execute(
            "INSERT INTO targets (host, label) VALUES (?, ?)",
            (host, label or None),
        )


def get_targets() -> list[dict]:
    with get_db() as conn:
        rows = conn.execute(
            "SELECT * FROM targets ORDER BY created_at DESC"
        ).fetchall()
    return [dict(r) for r in rows]


def get_target(target_id: int) -> dict | None:
    with get_db() as conn:
        row = conn.execute(
            "SELECT * FROM targets WHERE id = ?", (target_id,)
        ).fetchone()
    return dict(row) if row else None


def delete_target(target_id: int):
    with get_db() as conn:
        conn.execute("DELETE FROM targets WHERE id = ?", (target_id,))


# ── Scans ─────────────────────────────────────────────────────────────────────

def create_scan(target_id: int) -> int:
    with get_db() as conn:
        cur = conn.execute(
            "INSERT INTO scans (target_id) VALUES (?)", (target_id,)
        )
        return cur.lastrowid


def finish_scan(scan_id: int, status: str, raw_output: str = None,
                error_msg: str = None):
    with get_db() as conn:
        conn.execute(
            """UPDATE scans
               SET status = ?, finished_at = datetime('now'),
                   raw_output = ?, error_msg = ?
               WHERE id = ?""",
            (status, raw_output, error_msg, scan_id),
        )


def get_scan(scan_id: int) -> dict | None:
    with get_db() as conn:
        row = conn.execute(
            """SELECT s.*, t.host, t.label
               FROM scans s
               JOIN targets t ON t.id = s.target_id
               WHERE s.id = ?""",
            (scan_id,),
        ).fetchone()
    return dict(row) if row else None


def get_scans(limit: int = 50) -> list[dict]:
    with get_db() as conn:
        rows = conn.execute(
            """SELECT s.*, t.host, t.label,
                      (SELECT COUNT(*) FROM vulnerabilities v WHERE v.scan_id = s.id) AS vuln_count,
                      (SELECT COUNT(*) FROM ports p WHERE p.scan_id = s.id AND p.state = 'open') AS port_count
               FROM scans s
               JOIN targets t ON t.id = s.target_id
               ORDER BY s.started_at DESC
               LIMIT ?""",
            (limit,),
        ).fetchall()
    return [dict(r) for r in rows]


# ── Ports ─────────────────────────────────────────────────────────────────────

def save_port(scan_id: int, port: int, protocol: str, state: str,
              service: str, product: str, version: str,
              extra_info: str, scripts: dict) -> int:
    scripts_json = json.dumps(scripts) if scripts else None
    with get_db() as conn:
        cur = conn.execute(
            """INSERT INTO ports
               (scan_id, port, protocol, state, service, product, version, extra_info, scripts)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (scan_id, port, protocol, state, service, product,
             version, extra_info, scripts_json),
        )
        return cur.lastrowid


def get_ports(scan_id: int) -> list[dict]:
    with get_db() as conn:
        rows = conn.execute(
            "SELECT * FROM ports WHERE scan_id = ? ORDER BY port",
            (scan_id,),
        ).fetchall()
    return [dict(r) for r in rows]


def get_open_ports_by_target() -> dict:
    """Return {host: open_port_count} for all targets with at least one scan."""
    with get_db() as conn:
        rows = conn.execute(
            """SELECT t.host, t.label,
                      COUNT(p.id) AS open_count
               FROM targets t
               JOIN scans s ON s.target_id = t.id
               JOIN ports p ON p.scan_id = s.id AND p.state = 'open'
               GROUP BY t.id
               ORDER BY open_count DESC
               LIMIT 10""",
        ).fetchall()
    return {(r["label"] or r["host"]): r["open_count"] for r in rows}


# ── Vulnerabilities ───────────────────────────────────────────────────────────

def save_vulnerability(scan_id: int, port_id: int, cve_id: str,
                       description: str, cvss_score: float,
                       cvss_version: str, severity: str,
                       published_date: str, url: str):
    with get_db() as conn:
        conn.execute(
            """INSERT INTO vulnerabilities
               (scan_id, port_id, cve_id, description, cvss_score,
                cvss_version, severity, published_date, url)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (scan_id, port_id, cve_id, description, cvss_score,
             cvss_version, severity, published_date, url),
        )


def get_vulnerabilities(severity: str = None, scan_id: int = None) -> list[dict]:
    query = """
        SELECT v.*, t.host, s.started_at AS scan_date
        FROM vulnerabilities v
        JOIN scans s ON s.id = v.scan_id
        JOIN targets t ON t.id = s.target_id
        WHERE 1=1
    """
    params = []
    if severity:
        query += " AND v.severity = ?"
        params.append(severity)
    if scan_id:
        query += " AND v.scan_id = ?"
        params.append(scan_id)
    query += " ORDER BY v.cvss_score DESC, v.id DESC"

    with get_db() as conn:
        rows = conn.execute(query, params).fetchall()
    return [dict(r) for r in rows]


def get_vuln_summary() -> dict:
    with get_db() as conn:
        rows = conn.execute(
            """SELECT severity, COUNT(*) AS cnt
               FROM vulnerabilities GROUP BY severity"""
        ).fetchall()
    summary = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for r in rows:
        if r["severity"] in summary:
            summary[r["severity"]] = r["cnt"]
    return summary


def get_critical_alerts(limit: int = 5) -> list[dict]:
    with get_db() as conn:
        rows = conn.execute(
            """SELECT v.*, t.host, s.id AS scan_id
               FROM vulnerabilities v
               JOIN scans s ON s.id = v.scan_id
               JOIN targets t ON t.id = s.target_id
               WHERE v.severity IN ('CRITICAL', 'HIGH')
               ORDER BY v.cvss_score DESC, v.id DESC
               LIMIT ?""",
            (limit,),
        ).fetchall()
    return [dict(r) for r in rows]


# ── Settings ──────────────────────────────────────────────────────────────────

def get_setting(key: str) -> str | None:
    with get_db() as conn:
        row = conn.execute(
            "SELECT value FROM settings WHERE key = ?", (key,)
        ).fetchone()
    return row["value"] if row else None


def set_setting(key: str, value: str):
    with get_db() as conn:
        conn.execute(
            "INSERT INTO settings (key, value) VALUES (?, ?)"
            " ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (key, value),
        )
