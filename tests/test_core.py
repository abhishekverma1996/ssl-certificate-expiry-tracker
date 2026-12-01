from datetime import datetime, timedelta, timezone

from certwatch.core import days_left, parse_not_after, classify


def test_parse_known_format():
    dt = parse_not_after("Dec  1 12:00:00 2026 GMT")
    assert dt.year == 2026 and dt.month == 12 and dt.day == 1
    assert dt.tzinfo is not None


def test_parse_single_digit_day():
    dt = parse_not_after("Jan  5 08:30:00 2027 GMT")
    assert dt.day == 5


def test_days_left_positive():
    now = datetime(2026, 12, 1, tzinfo=timezone.utc)
    future = now + timedelta(days=10)
    assert days_left(future, now) == 10.0


def test_classify_boundaries():
    assert classify(None) == "ERROR"
    assert classify(-1) == "EXPIRED"
    assert classify(0) == "CRIT"
    assert classify(7) == "CRIT"
    assert classify(8) == "WARN"
    assert classify(30) == "WARN"
    assert classify(31) == "OK"


def test_classify_custom_thresholds():
    assert classify(5, warn_days=10, crit_days=3) == "WARN"
    assert classify(2, warn_days=10, crit_days=3) == "CRIT"
