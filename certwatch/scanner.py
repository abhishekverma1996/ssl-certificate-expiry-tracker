"""Scanners: TLS endpoints and local PEM files."""
import shutil
import socket
import ssl
import subprocess

from .core import days_left, parse_not_after

_TLS_CTX = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
_TLS_CTX.check_hostname = False
_TLS_CTX.verify_mode = ssl.CERT_NONE  # read any cert, even self-signed


def _not_after_from_pem(pem):
    """Parse notAfter from a PEM certificate body using openssl."""
    proc = subprocess.run(
        ["openssl", "x509", "-noout", "-enddate"],
        input=pem, capture_output=True, text=True, timeout=15,
    )
    if proc.returncode != 0:
        raise ValueError(proc.stderr.strip() or "openssl failed")
    line = next(l for l in proc.stdout.splitlines() if l.startswith("notAfter="))
    return parse_not_after(line.split("=", 1)[1].strip())


def scan_tls(name, host, port, timeout=8):
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with _TLS_CTX.wrap_socket(sock, server_hostname=host) as tls:
                der = tls.getpeercert(binary_form=True)
        if not der:
            return {"name": name, "status": "ERROR", "days_left": None,
                    "not_after": None, "error": "no certificate returned"}
        pem = ssl.DER_cert_to_PEM_cert(der)
        not_after_dt = _not_after_from_pem(pem)
        return {
            "name": name,
            "status": None,  # filled by caller after threshold applied
            "days_left": days_left(not_after_dt),
            "not_after": not_after_dt.strftime("%Y-%m-%d %H:%M:%S"),
            "error": None,
        }
    except Exception as exc:  # noqa: BLE001
        return {"name": name, "status": "ERROR", "days_left": None,
                "not_after": None, "error": f"{type(exc).__name__}: {exc}"}


def scan_pem(name, pem_path, timeout=15):
    if not shutil.which("openssl"):
        return {"name": name, "status": "ERROR", "days_left": None,
                "not_after": None, "error": "openssl not available (PEM mode)"}
    try:
        with open(pem_path, encoding="utf-8") as fh:
            pem = fh.read()
        not_after_dt = _not_after_from_pem(pem)
        return {
            "name": name,
            "status": None,
            "days_left": days_left(not_after_dt),
            "not_after": not_after_dt.strftime("%Y-%m-%d %H:%M:%S"),
            "error": None,
        }
    except Exception as exc:  # noqa: BLE001
        return {"name": name, "status": "ERROR", "days_left": None,
                "not_after": None, "error": f"{type(exc).__name__}: {exc}"}


def scan_target(target, timeout=8):
    if target.get("pem_path"):
        return scan_pem(target["name"], target["pem_path"])
    return scan_tls(target["name"], target["host"], int(target["port"]), timeout=timeout)
