#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Local self-hosted HTTPS test fixture & Test CA generator for Dainsleif experiments.

Strictly a plain mock HTTPS origin server (NOT a MITM proxy; does not forward or decrypt
third-party traffic). Generates:
  - Authorized Test Root CA (`lab/certs/authorized_ca.pem`, `.der`, `<8hex>.0`, SHA-256)
  - Authorized Leaf Server cert (`api.dainsleif.local`, `10.0.2.2`, `localhost`) -> port 8443
  - Untrusted Rogue Root CA + Leaf cert -> port 8444 (for negative fail-closed verification!)
"""

from __future__ import annotations

import argparse
import hashlib
import http.server
import json
import ssl
import subprocess
import threading
from pathlib import Path
from typing import Dict

REPO_ROOT = Path(__file__).resolve().parent.parent
CERTS_DIR = REPO_ROOT / "lab" / "certs"


def _run_openssl(args: list[str]) -> str:
    proc = subprocess.run(
        ["openssl", *args],
        check=True,
        capture_output=True,
        text=True,
    )
    return proc.stdout.strip()


def generate_test_pki(certs_dir: Path = CERTS_DIR) -> Dict[str, object]:
    certs_dir.mkdir(parents=True, exist_ok=True)
    summary: Dict[str, object] = {}

    for prefix, cn_ca, cn_leaf in (
        ("authorized", "Dainsleif Local Test Root CA", "api.dainsleif.local"),
        ("rogue", "Dainsleif Untrusted Rogue CA (Negative Test)", "api.dainsleif.local"),
    ):
        ca_key = certs_dir / f"{prefix}_ca.key"
        ca_pem = certs_dir / f"{prefix}_ca.pem"
        ca_der = certs_dir / f"{prefix}_ca.der"
        leaf_key = certs_dir / f"{prefix}_leaf.key"
        leaf_csr = certs_dir / f"{prefix}_leaf.csr"
        leaf_pem = certs_dir / f"{prefix}_leaf.pem"
        ext_file = certs_dir / f"{prefix}_ext.cnf"

        if not ca_pem.is_file() or not leaf_pem.is_file():
            _run_openssl(
                [
                    "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                    "-nodes", "-days", "365",
                    "-subj", f"/CN={cn_ca}/O=Dainsleif Lab",
                    "-addext", "basicConstraints=critical,CA:TRUE",
                    "-addext", "keyUsage=critical,keyCertSign,cRLSign",
                    "-keyout", str(ca_key),
                    "-out", str(ca_pem),
                ]
            )
            _run_openssl(["x509", "-in", str(ca_pem), "-outform", "DER", "-out", str(ca_der)])
            _run_openssl(
                [
                    "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                    "-nodes",
                    "-subj", f"/CN={cn_leaf}/O=Dainsleif Lab",
                    "-keyout", str(leaf_key),
                    "-out", str(leaf_csr),
                ]
            )
            ext_file.write_text(
                "basicConstraints=CA:FALSE\n"
                "keyUsage=digitalSignature,keyEncipherment\n"
                "extendedKeyUsage=serverAuth\n"
                "subjectAltName=DNS:api.dainsleif.local,DNS:staging.dainsleif.local,"
                "DNS:localhost,IP:127.0.0.1,IP:10.0.2.2\n",
                encoding="utf-8",
            )
            _run_openssl(
                [
                    "x509", "-req", "-in", str(leaf_csr),
                    "-CA", str(ca_pem), "-CAkey", str(ca_key), "-CAcreateserial",
                    "-out", str(leaf_pem), "-days", "365",
                    "-extfile", str(ext_file),
                ]
            )

        android_hash = _run_openssl(["x509", "-inform", "PEM", "-subject_hash_old", "-noout", "-in", str(ca_pem)])
        hash_file = certs_dir / f"{android_hash}.0"
        hash_file.write_bytes(ca_pem.read_bytes())

        der_bytes = ca_der.read_bytes()
        sha256_hex = hashlib.sha256(der_bytes).hexdigest()

        summary[prefix] = {
            "ca_pem": str(ca_pem),
            "ca_der": str(ca_der),
            "android_hash_filename": hash_file.name,
            "android_hash_path": str(hash_file),
            "sha256_der_hex": sha256_hex,
            "leaf_pem": str(leaf_pem),
            "leaf_key": str(leaf_key),
        }

    (certs_dir / "pki_summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return summary


def _make_handler(label: str):
    class LabOriginHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            body = json.dumps(
                {
                    "service": "dainsleif-local-test-origin",
                    "ca_profile": label,
                    "path": self.path,
                    "host": self.headers.get("Host", ""),
                },
                indent=2,
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, fmt: str, *args: object) -> None:
            print(f"[LabHTTPS:{label}] {self.address_string()} - {fmt % args}")

    return LabOriginHandler


def serve_both(certs_dir: Path, bind_host: str, auth_port: int, rogue_port: int) -> None:
    summary = generate_test_pki(certs_dir)
    print(json.dumps(summary, indent=2))

    servers = []
    for label, port in (("authorized", auth_port), ("rogue", rogue_port)):
        info = summary[label]
        httpd = http.server.ThreadingHTTPServer((bind_host, port), _make_handler(label))
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile=info["leaf_pem"], keyfile=info["leaf_key"])  # type: ignore[index]
        httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
        t = threading.Thread(target=httpd.serve_forever, daemon=True)
        t.start()
        servers.append(httpd)
        print(f"Serving {label} HTTPS test origin on https://{bind_host}:{port}/ (AVD: https://10.0.2.2:{port}/)")

    print("Press Ctrl+C to stop.")
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        for s in servers:
            s.shutdown()


def main() -> int:
    parser = argparse.ArgumentParser(description="Dainsleif local HTTPS test origin & Test CA generator")
    parser.add_argument("--generate-only", action="store_true", help="Only generate test PKI under lab/certs/")
    parser.add_argument("--bind", default="127.0.0.1")
    parser.add_argument("--auth-port", type=int, default=8443)
    parser.add_argument("--rogue-port", type=int, default=8444)
    args = parser.parse_args()

    if args.generate_only:
        summary = generate_test_pki(CERTS_DIR)
        print(json.dumps(summary, indent=2))
        return 0

    serve_both(CERTS_DIR, args.bind, args.auth_port, args.rogue_port)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
