"""Output formatting."""
import json

from .core import STATUS_PRIORITY


def apply_status(result, warn_days, crit_days):
    from .core import classify
    if result["status"] is None:
        result["status"] = classify(result["days_left"], warn_days, crit_days)
    return result


def render_table(results):
    header = ("name", "endpoint", "status", "days_left", "expires_on")
    rows = [header]
    for r in results:
        endpoint = r.get("endpoint", r.get("host", r.get("pem_path", "")))
        rows.append((
            r["name"],
            str(endpoint),
            r["status"],
            "-" if r["days_left"] is None else str(r["days_left"]),
            r.get("not_after") or "-",
        ))
    widths = [max(len(str(row[i])) for row in rows) for i in range(len(header))]
    lines = []
    for row in rows:
        lines.append("  ".join(str(cell).ljust(widths[i]) for i, cell in enumerate(row)))
    lines.insert(1, "  ".join("-" * w for w in widths))
    return "\n".join(lines)


def render_reminders(results, reminder_days):
    lines = []
    for r in results:
        if r["status"] in ("WARN", "CRIT", "EXPIRED") and r["days_left"] is not None:
            for threshold in sorted(reminder_days, reverse=True):
                if r["days_left"] <= threshold:
                    lines.append(
                        f"# {r['name']}: {r['status']} — {r['days_left']}d left "
                        f"(expires {r.get('not_after')}) [reminder <= {threshold}d]"
                    )
                    break
    return lines


def to_json(results):
    return json.dumps(results, indent=2)
