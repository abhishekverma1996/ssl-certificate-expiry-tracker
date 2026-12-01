import os
import shutil
import socket
import ssl
import subprocess
import threading

import pytest

from certwatch.scanner import scan_pem, scan_tls

HAS_OPENSSL = shutil.which("openssl") is not None


def _make_cert(tmp_path, days):
    key = tmp_path / "key.pem"
    cert = tmp_path / "cert.pem"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
         "-keyout", str(key), "-out", str(cert), "-days", str(days),
         "-subj", "/CN=localhost"],
        check=True, capture_output=True,
    )
    return key, cert


@pytest.mark.skipif(not HAS_OPENSSL, reason="openssl not available")
def test_scan_pem_days(tmp_path):
    _, cert = _make_cert(tmp_path, 15)
    result = scan_pem("test", str(cert))
    assert result["error"] is None
    assert 10 <= result["days_left"] <= 15


@pytest.mark.skipif(not HAS_OPENSSL, reason="openssl not available")
def test_scan_tls_local_server(tmp_path):
    key, cert = _make_cert(tmp_path, 365)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(cert), str(key))
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    sock.listen(1)
    port = sock.getsockname()[1]

    def serve():
        try:
            conn, _ = sock.accept()
            with context.wrap_socket(conn, server_side=True):
                pass  # handshake then close
        except Exception:
            pass

    threading.Thread(target=serve, daemon=True).start()
    result = scan_tls("local", "127.0.0.1", port, timeout=5)
    assert result["error"] is None
    assert result["days_left"] > 300
    sock.close()
