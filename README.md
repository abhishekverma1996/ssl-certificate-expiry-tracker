# certwatch

> **TLS certificate & expiry tracker** — scan your endpoints (and local PEM
> files) for certificate expiry, get a clear status table, and fail your CI
> when a certificate is about to expire or is already past its date.

[![Python](https://img.shields.io/badge/python-3.9+-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-yellow.svg)](LICENSE)
[![CI](https://github.com/abhishekverma1996/certwatch/actions/workflows/ci.yml/badge.svg)](https://github.com/abhishekverma1996/certwatch/actions)

## Why

Expired TLS certificates are one of the most common "overnight outage" causes
in production: an internal service's cert lapses silently, and the first sign
is a flood of TLS handshake failures. Monitoring catch it only after the fact.

`certwatch` treats expiry as a **code-level concern**: you define your
endpoints in a config file, scan on a schedule (cron / CI), and get:

- a readable status table (`OK` / `WARN` / `CRIT` / `EXPIRED`)
- **reminders at 30 / 15 / 7 days** before expiry
- a **non-zero exit code** when any cert is warning/critical/expired
  (so a scheduled pipeline alerts you automatically)
- JSON output for downstream tooling

## Features

- TLS endpoint scanning (`host:port`) — works for any public or internal host
- Local **PEM file** scanning (via OpenSSL)
- Per-target thresholds (`warn_days`, `crit_days`)
- Pure Python stdlib for the TLS path; OpenSSL only for PEM mode
- `pytest` suite + GitHub Actions CI

## Quickstart

```bash
# 1. Install
pip install -e .

# 2. Configure
cp config.example.json config.json

# 3. Scan
certwatch scan -c config.json

# 4. Machine-readable
certwatch scan -c config.json --json
```

### Example output

```
name         endpoint            status   days_left  expires_on
-----------  ------------------  -------  --------  ----------------------
api-web      api.example.com:443 OK       87.2      2027-02-26 10:00:00
internal-db  db.internal:5432     WARN     21.5      2026-12-22 09:12:00
vpn-cert     /etc/vpn/server.pem  CRIT      5.3      2026-12-06 00:00:00
```

### Exit codes

| Exit | Meaning |
|---|---|
| 0 | all certificates OK |
| 1 | at least one WARN / CRIT / EXPIRED / ERROR |
| 2 | configuration error |

## Configuration

```json
{
  "targets": [
    { "name": "api-web", "host": "api.example.com", "port": 443, "warn_days": 30, "crit_days": 7 },
    { "name": "vpn-cert", "pem_path": "/etc/vpn/server.pem" }
  ],
  "reminder_days": [30, 15, 7]
}
```

## Project layout

```
.
├── certwatch/
│   ├── core.py       # status classification + date parsing
│   ├── scanner.py    # TLS + PEM scan implementations
│   ├── report.py     # table + reminders + JSON formatting
│   └── cli.py        # CLI entry point
├── tests/            # pytest suite
├── config.example.json
├── pyproject.toml
└── .github/workflows/ci.yml
```

## Author

**Abhishek Verma** — DevOps & SRE (Azure · Kubernetes · Terraform)
