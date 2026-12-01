"""CLI entry point for certwatch."""
import argparse
import json
import sys

from . import report, scanner
from .core import STATUS_PRIORITY


def _load_config(path):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError) as exc:
        print(f"error: cannot load config '{path}': {exc}", file=sys.stderr)
        raise SystemExit(2)


def _run_scan(cfg):
    targets = cfg.get("targets", [])
    reminder_days = cfg.get("reminder_days", [30, 15, 7])
    results = []
    for t in targets:
        res = scanner.scan_target(t)
        res["endpoint"] = t.get("pem_path") or f"{t.get('host')}:{t.get('port')}"
        report.apply_status(res, t.get("warn_days", 30), t.get("crit_days", 7))
        results.append(res)
    return results, reminder_days


def cmd_scan(cfg, as_json):
    results, reminder_days = _run_scan(cfg)
    if as_json:
        print(report.to_json(results))
    else:
        print(report.render_table(results))
        reminders = report.render_reminders(results, reminder_days)
        if reminders:
            print("\nreminders:")
            print("\n".join(reminders))
    worst = max((STATUS_PRIORITY[r["status"]] for r in results), default=0)
    return 1 if worst > 0 else 0


def main(argv=None):
    parser = argparse.ArgumentParser(prog="certwatch", description="TLS certificate expiry tracker")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_scan = sub.add_parser("scan", help="scan targets for certificate expiry")
    p_scan.add_argument("-c", "--config", default="config.json")
    p_scan.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    cfg = _load_config(args.config)
    raise SystemExit(cmd_scan(cfg, args.json))


if __name__ == "__main__":
    main()
