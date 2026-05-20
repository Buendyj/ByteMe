import logging
from apscheduler.schedulers.background import BackgroundScheduler
from apscheduler.triggers.interval import IntervalTrigger
from config import SCHEDULER_TIMEZONE
import database as db
from scanner import run_scan

logger = logging.getLogger(__name__)

_scheduler = BackgroundScheduler(timezone=SCHEDULER_TIMEZONE)
_JOB_ID = "auto_scan_all_targets"


def _scan_all_targets():
    """Scheduled job: scan every active target."""
    targets = db.get_targets()
    logger.info("Scheduled scan: %d target(s)", len(targets))
    for target in targets:
        try:
            run_scan(target["id"])
        except Exception as exc:
            logger.error("Scheduled scan failed for %s: %s", target["host"], exc)


def start_scheduler():
    """Start the APScheduler background scheduler and restore saved interval."""
    if _scheduler.running:
        return

    _scheduler.start()
    logger.info("Scheduler started")

    auto_enabled = db.get_setting("auto_scan_enabled") == "1"
    if auto_enabled:
        hours = int(db.get_setting("scan_interval_hours") or 24)
        _schedule_job(hours)


def stop_scheduler():
    if _scheduler.running:
        _scheduler.shutdown(wait=False)


def _schedule_job(hours: int):
    if _scheduler.get_job(_JOB_ID):
        _scheduler.remove_job(_JOB_ID)
    _scheduler.add_job(
        _scan_all_targets,
        trigger=IntervalTrigger(hours=hours),
        id=_JOB_ID,
        replace_existing=True,
        name=f"Auto-scan every {hours}h",
    )
    logger.info("Scheduled auto-scan every %d hour(s)", hours)


def enable_auto_scan(hours: int):
    db.set_setting("auto_scan_enabled", "1")
    db.set_setting("scan_interval_hours", str(hours))
    _schedule_job(hours)


def disable_auto_scan():
    db.set_setting("auto_scan_enabled", "0")
    if _scheduler.get_job(_JOB_ID):
        _scheduler.remove_job(_JOB_ID)
    logger.info("Auto-scan disabled")


def get_scheduler_status() -> dict:
    job = _scheduler.get_job(_JOB_ID)
    return {
        "enabled": job is not None,
        "interval_hours": int(db.get_setting("scan_interval_hours") or 24),
        "next_run": str(job.next_run_time) if job else None,
    }