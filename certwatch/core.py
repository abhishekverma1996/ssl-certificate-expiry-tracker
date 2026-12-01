"""Core logic: status classification and date parsing."""
from datetime import datetime, timezone

CRIT = "CRIT"
WARN = "WARN"
OK = "OK"
EXPIRED = "EXPIRED"
ERROR = "ERROR"

STATUS_PRIORITY = {CRIT: 3, EXPIRED: 3, ERROR: 2, WARN: 1, OK: 0}


def classify(days_left, warn_days=30, crit_days=7):
    """Return a status string for the given days remaining."""
    if days_left is None:
        return ERROR
    if days_left < 0:
        return EXPIRED
    if days_left <= crit_days:
        return CRIT
    if days_left <= warn_days:
        return WARN
    return OK


def parse_not_after(value):
    """Parse the notAfter string returned by ssl.getpeercert().

    Example input: 'Dec  1 12:00:00 2026 GMT'
    """
    if value is None:
        raise ValueError("missing notAfter value")
    try:
        return datetime.strptime(value, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    except ValueError:
        return datetime.strptime(value, "%b %d %H:%M:%S %Y GMT").replace(tzinfo=timezone.utc)


def days_left(not_after_dt, now=None):
    now = now or datetime.now(timezone.utc)
    delta = not_after_dt - now
    return round(delta.total_seconds() / 86400.0, 1)
