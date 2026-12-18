#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Dainsleif Local ADB Live Monitor & Validate-Then-Inject CA WebUI Bridge.

Capabilities:
  1. `status`: Queries a connected Android device / AVD via adb for Layer 0 APEX/Legacy
     CA mount state, installed custom CAs, Companion config status, and target processes.
  2. `monitor`: Live terminal telemetry + filtered `adb logcat` stream watching Dainsleif,
     Zygisk, ShadowHook, ByteHook, LSPlant, and Conscrypt events in real time.
  3. `webui`: Starts a loopback-only HTTP server (`http://127.0.0.1:8787`) serving the exact
     Dainsleif Module WebUI (`webroot/index.html`), validating X.509 certificates locally via
     `openssl` before pushing/injecting onto the device via `adb` (supports Magisk `su`,
     KernelSU `su`, and `adb root` AVDs).
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import http.server
import importlib.util
import json
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Dict, List, Optional, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent
WEBROOT_HTML = REPO_ROOT / "packaging" / "ksu_module" / "webroot" / "index.html"
MODULE_CTL_PATH = "/data/adb/modules/dainsleif/ca_ctl.sh"
DATA_DIR = "/data/adb/dainsleif"
MAX_CERT_BYTES = 32 * 1024

_PATCHER_PATH = REPO_ROOT / "packaging" / "apk_patcher" / "dainsleif_patcher.py"
_SPEC = importlib.util.spec_from_file_location("dainsleif_patcher", _PATCHER_PATH)
assert _SPEC is not None and _SPEC.loader is not None
patcher = importlib.util.module_from_spec(_SPEC)
sys.modules["dainsleif_patcher"] = patcher
_SPEC.loader.exec_module(patcher)


def validate_x509_bytes_locally(raw_bytes: bytes) -> Dict[str, object]:
    """Cryptographically validates PEM or DER X.509 CA bytes locally using openssl."""
    if not raw_bytes:
        return {"valid": False, "error": "certificate payload is empty"}
    if len(raw_bytes) > MAX_CERT_BYTES:
        return {"valid": False, "error": f"certificate exceeds 32 KiB limit ({len(raw_bytes)} B)"}

    fmt = "PEM" if b"-----BEGIN CERTIFICATE-----" in raw_bytes else "DER"
    if fmt == "PEM" and b"-----END CERTIFICATE-----" not in raw_bytes:
        return {"valid": False, "error": "truncated PEM certificate (missing END CERTIFICATE)"}

    with tempfile.TemporaryDirectory() as td:
        cert_file = Path(td) / "candidate.cert"
        pem_out = Path(td) / "normalized.pem"
        der_out = Path(td) / "normalized.der"
        cert_file.write_bytes(raw_bytes)

        def run_ossl(args: List[str]) -> subprocess.CompletedProcess[str]:
            return subprocess.run(
                ["openssl", *args],
                capture_output=True,
                text=True,
                check=False,
            )

        check = run_ossl(["x509", "-inform", fmt, "-in", str(cert_file), "-noout", "-text"])
        if check.returncode != 0:
            err = (check.stderr or check.stdout or "invalid X.509 certificate").strip()
            return {"valid": False, "error": f"X.509 parse error ({fmt}): {err.splitlines()[0]}"}

        is_ca = "CA:TRUE" in check.stdout
        subject = run_ossl(["x509", "-inform", fmt, "-in", str(cert_file), "-noout", "-subject"]).stdout.strip()
        issuer = run_ossl(["x509", "-inform", fmt, "-in", str(cert_file), "-noout", "-issuer"]).stdout.strip()
        nb = run_ossl(["x509", "-inform", fmt, "-in", str(cert_file), "-noout", "-startdate"]).stdout.strip()
        na = run_ossl(["x509", "-inform", fmt, "-in", str(cert_file), "-noout", "-enddate"]).stdout.strip()
        h_old = run_ossl(["x509", "-inform", fmt, "-in", str(cert_file), "-noout", "-subject_hash_old"]).stdout.strip().lower()

        if not re.match(r"^[0-9a-f]{8}$", h_old):
            return {"valid": False, "error": "failed computing Android subject_hash_old"}

        if run_ossl(["x509", "-inform", fmt, "-in", str(cert_file), "-outform", "PEM", "-out", str(pem_out)]).returncode != 0:
            return {"valid": False, "error": "failed normalizing certificate to PEM"}
        if run_ossl(["x509", "-inform", fmt, "-in", str(cert_file), "-outform", "DER", "-out", str(der_out)]).returncode != 0:
            return {"valid": False, "error": "failed normalizing certificate to DER"}

        der_bytes = der_out.read_bytes()
        pem_bytes = pem_out.read_bytes()
        sha256_hex = hashlib.sha256(der_bytes).hexdigest()

        return {
            "valid": True,
            "format": fmt,
            "size_bytes": len(raw_bytes),
            "is_ca_basic_constraints": is_ca,
            "subject": re.sub(r"^subject=\s*", "", subject),
            "issuer": re.sub(r"^issuer=\s*", "", issuer),
            "not_before": re.sub(r"^notBefore=\s*", "", nb),
            "not_after": re.sub(r"^notAfter=\s*", "", na),
            "android_hash_filename": f"{h_old}.0",
            "sha256_der_hex": sha256_hex,
            "normalized_pem_b64": base64.b64encode(pem_bytes).decode("ascii"),
            "normalized_der_b64": base64.b64encode(der_bytes).decode("ascii"),
        }


class AdbDeviceBridge:
    """Executes root-privileged diagnostics & CA operations on an Android device via adb."""

    def __init__(self, serial: Optional[str] = None) -> None:
        self.adb = shutil.which("adb") or str(Path.home() / "Library/Android/sdk/platform-tools/adb")
        self.serial = serial

    def _base_cmd(self) -> List[str]:
        cmd = [self.adb]
        if self.serial:
            cmd.extend(["-s", self.serial])
        return cmd

    def run_adb(self, args: List[str], timeout: int = 15) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [*self._base_cmd(), *args],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )

    def detect_device_and_root(self) -> Dict[str, object]:
        devs = self.run_adb(["devices"])
        if devs.returncode != 0:
            return {"connected": False, "error": devs.stderr.strip() or "adb unavailable"}
        lines = [ln.strip() for ln in devs.stdout.splitlines()[1:] if ln.strip() and "\tdevice" in ln]
        if not lines:
            return {"connected": False, "error": "no online Android device / AVD detected via adb"}

        uid_res = self.run_adb(["shell", "id -u"])
        if uid_res.returncode == 0 and uid_res.stdout.strip() == "0":
            return {"connected": True, "root_mode": "adb_root", "devices": lines}

        su_res = self.run_adb(["shell", "su -c 'id -u'"])
        if su_res.returncode == 0 and su_res.stdout.strip() == "0":
            return {"connected": True, "root_mode": "su", "devices": lines}

        return {
            "connected": True,
            "root_mode": "none",
            "devices": lines,
            "error": "device connected but neither adb root nor su is available",
        }

    def run_root_shell(self, shell_cmd: str, timeout: int = 20) -> Tuple[int, str, str]:
        info = self.detect_device_and_root()
        if not info.get("connected"):
            return 1, "", str(info.get("error", "no device connected"))
        mode = info.get("root_mode")
        if mode == "adb_root":
            res = self.run_adb(["shell", shell_cmd], timeout=timeout)
        elif mode == "su":
            escaped = shell_cmd.replace("'", "'\"'\"'")
            res = self.run_adb(["shell", f"su -c '{escaped}'"], timeout=timeout)
        else:
            return 1, "", str(info.get("error", "root shell unavailable"))
        return res.returncode, res.stdout, res.stderr

    def get_status(self) -> Dict[str, object]:
        info = self.detect_device_and_root()
        if not info.get("connected") or info.get("root_mode") == "none":
            return {
                "layer0_mode": f"disconnected ({info.get('error', 'no root')})",
                "disabled": False,
                "apex_present": False,
                "apex_mounted": False,
                "config_present": False,
                "zygisk_present": False,
                "custom_cas": [],
                "companion_ders": [],
                "device_info": info,
            }

        # Use on-device ca_ctl.sh if module is installed; otherwise query /data/adb/dainsleif directly.
        rc, out, _ = self.run_root_shell(f'[ -f "{MODULE_CTL_PATH}" ] && sh "{MODULE_CTL_PATH}" status')
        if rc == 0 and out.strip().startswith("{"):
            data = json.loads(out.strip())
            data["device_info"] = info
            return data

        # Fallback direct query when running on an adb-root AVD without module flashed yet.
        probe = (
            f'mode="$(cat {DATA_DIR}/state/layer0_mode 2>/dev/null || echo none)"; '
            f'dis=false; [ -f {DATA_DIR}/disable ] && dis=true; '
            f'apex=false; [ -d /apex/com.android.conscrypt/cacerts ] && apex=true; '
            f'mounted=false; grep -q " /apex/com.android.conscrypt/cacerts .*tmpfs" /proc/self/mountinfo 2>/dev/null && mounted=true; '
            f'cfg=false; [ -f {DATA_DIR}/config.json ] && cfg=true; '
            f'printf \'{{"layer0_mode":"%s","disabled":%s,"apex_present":%s,"apex_mounted":%s,"config_present":%s,"zygisk_present":false,"custom_cas":[],"companion_ders":[]}}\' '
            f'"$mode" "$dis" "$apex" "$mounted" "$cfg"'
        )
        rc2, out2, err2 = self.run_root_shell(probe)
        if rc2 == 0 and out2.strip().startswith("{"):
            data = json.loads(out2.strip())
            data["device_info"] = info
            return data
        return {"layer0_mode": "error", "error": err2.strip() or "status probe failed", "custom_cas": []}

    def inject_validated_ca(self, raw_bytes: bytes, apply_live: bool = True) -> Dict[str, object]:
        val = validate_x509_bytes_locally(raw_bytes)
        if not val.get("valid"):
            return {"ok": False, "error": val.get("error", "validation failed")}

        hash_name = str(val["android_hash_filename"])
        sha256_hex = str(val["sha256_der_hex"])
        pem_b64 = str(val["normalized_pem_b64"])
        der_b64 = str(val["normalized_der_b64"])

        cmd = (
            f'mkdir -p {DATA_DIR}/cacerts {DATA_DIR}/certs {DATA_DIR}/state && '
            f'chmod 0700 {DATA_DIR} {DATA_DIR}/cacerts {DATA_DIR}/certs {DATA_DIR}/state && '
            f'printf "%s" "{pem_b64}" | base64 -d > "{DATA_DIR}/cacerts/{hash_name}" && '
            f'chmod 0644 "{DATA_DIR}/cacerts/{hash_name}" && chown 0:0 "{DATA_DIR}/cacerts/{hash_name}" && '
            f'printf "%s" "{der_b64}" | base64 -d > "{DATA_DIR}/certs/{sha256_hex}.der" && '
            f'chmod 0600 "{DATA_DIR}/certs/{sha256_hex}.der" && chown 0:0 "{DATA_DIR}/certs/{sha256_hex}.der"'
        )
        if apply_live:
            cmd += (
                ' && if [ -f /data/adb/modules/dainsleif/post-fs-data.sh ]; then '
                'sh /data/adb/modules/dainsleif/post-fs-data.sh && '
                'DAINSLEIF_SKIP_BOOT_WAIT=1 sh /data/adb/modules/dainsleif/service.sh; fi'
            )

        rc, _, err = self.run_root_shell(cmd)
        if rc != 0:
            return {"ok": False, "error": err.strip() or "adb root injection failed"}
        return {
            "ok": True,
            "android_hash_filename": hash_name,
            "sha256_der_hex": sha256_hex,
            "applied_live": apply_live,
        }

    def remove_ca(self, filename: str) -> Dict[str, object]:
        if not re.match(r"^[0-9a-f]{8}\.[0-9]$", filename):
            return {"ok": False, "error": "invalid Android CA hash filename"}
        rc, _, err = self.run_root_shell(f'rm -f "{DATA_DIR}/cacerts/{filename}"')
        return {"ok": rc == 0, "removed": filename, "error": err.strip() if rc != 0 else ""}

    def deploy_config(self, cfg_obj: Dict[str, object]) -> Dict[str, object]:
        try:
            patcher.validate_config_dict(cfg_obj)
        except Exception as exc:
            return {"ok": False, "error": str(exc)}
        payload = (json.dumps(cfg_obj, indent=2) + "\n").encode("utf-8")
        b64 = base64.b64encode(payload).decode("ascii")
        cmd = (
            f'mkdir -p {DATA_DIR} && chmod 0700 {DATA_DIR} && '
            f'printf "%s" "{b64}" | base64 -d > "{DATA_DIR}/config.json.tmp" && '
            f'chmod 0600 "{DATA_DIR}/config.json.tmp" && chown 0:0 "{DATA_DIR}/config.json.tmp" && '
            f'mv -f "{DATA_DIR}/config.json.tmp" "{DATA_DIR}/config.json"'
        )
        rc, _, err = self.run_root_shell(cmd)
        return {"ok": rc == 0, "error": err.strip() if rc != 0 else ""}

    def set_killswitch(self, disabled: bool) -> Dict[str, object]:
        cmd = (
            f'mkdir -p {DATA_DIR} && : > "{DATA_DIR}/disable" && chmod 0600 "{DATA_DIR}/disable"'
            if disabled
            else f'rm -f "{DATA_DIR}/disable"'
        )
        rc, _, err = self.run_root_shell(cmd)
        return {"ok": rc == 0, "disabled": disabled, "error": err.strip() if rc != 0 else ""}

    def fetch_logs(self, lines: int = 120) -> str:
        res = self.run_adb(
            ["logcat", "-d", "-t", str(lines), "-s", "Dainsleif:V", "Zygisk:I", "magiskd:I"],
            timeout=10,
        )
        if res.returncode != 0:
            return res.stderr.strip() or "adb logcat unavailable"
        return res.stdout


def run_live_monitor(bridge: AdbDeviceBridge, target_pkg: Optional[str]) -> int:
    print("=== Dainsleif Local ADB Live Monitor ===")
    status = bridge.get_status()
    print(json.dumps(status, indent=2))
    print("\nStreaming filtered logcat (Dainsleif / Zygisk / ShadowHook / Conscrypt)... Press Ctrl+C to stop.\n")

    cmd = [*bridge._base_cmd(), "logcat", "-v", "time", "-s", "Dainsleif:V", "Zygisk:I", "magiskd:I"]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)

    stop_ev = threading.Event()

    def periodic_probe() -> None:
        while not stop_ev.is_set():
            stop_ev.wait(10.0)
            if stop_ev.is_set():
                break
            st = bridge.get_status()
            extra = ""
            if target_pkg:
                rc, pids, _ = bridge.run_root_shell(f"pidof {target_pkg} 2>/dev/null || true")
                if rc == 0:
                    extra = f" | {target_pkg} PIDs={pids.strip() or 'not-running'}"
            print(
                f"[MONITOR] layer0={st.get('layer0_mode')} apex_mounted={st.get('apex_mounted')} "
                f"cas={len(st.get('custom_cas', []))} disabled={st.get('disabled')}{extra}"
            )

    t = threading.Thread(target=periodic_probe, daemon=True)
    t.start()
    try:
        assert proc.stdout is not None
        for line in proc.stdout:
            sys.stdout.write(line)
            sys.stdout.flush()
    except KeyboardInterrupt:
        pass
    finally:
        stop_ev.set()
        proc.terminate()
    return 0


def run_webui_server(bridge: AdbDeviceBridge, port: int) -> int:
    html_bytes = WEBROOT_HTML.read_bytes()

    class BridgeHandler(http.server.BaseHTTPRequestHandler):
        def _send_json(self, obj: Dict[str, object], status: int = 200) -> None:
            raw = json.dumps(obj).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(raw)

        def _read_json(self) -> Dict[str, object]:
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0 or length > 512 * 1024:
                return {}
            return json.loads(self.rfile.read(length).decode("utf-8"))

        def do_GET(self) -> None:
            if self.path in ("/", "/index.html"):
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(html_bytes)))
                self.end_headers()
                self.wfile.write(html_bytes)
                return
            if self.path == "/api/status":
                self._send_json(bridge.get_status())
                return
            if self.path == "/api/logs":
                self._send_json({"logs": bridge.fetch_logs()})
                return
            self.send_error(404)

        def do_POST(self) -> None:
            body = self._read_json()
            if self.path == "/api/validate":
                try:
                    raw = base64.b64decode(str(body.get("cert_base64", "")), validate=True)
                except Exception:
                    self._send_json({"valid": False, "error": "invalid base64 certificate payload"}, 400)
                    return
                res = validate_x509_bytes_locally(raw)
                res.pop("normalized_pem_b64", None)
                res.pop("normalized_der_b64", None)
                self._send_json(res)
                return

            if self.path == "/api/inject":
                try:
                    raw = base64.b64decode(str(body.get("cert_base64", "")), validate=True)
                except Exception:
                    self._send_json({"ok": False, "error": "invalid base64 certificate payload"}, 400)
                    return
                self._send_json(bridge.inject_validated_ca(raw, apply_live=bool(body.get("apply_live", True))))
                return

            if self.path == "/api/remove":
                self._send_json(bridge.remove_ca(str(body.get("filename", ""))))
                return

            if self.path == "/api/config":
                cfg = body.get("config")
                if not isinstance(cfg, dict):
                    self._send_json({"ok": False, "error": "missing config object"}, 400)
                    return
                self._send_json(bridge.deploy_config(cfg))
                return

            if self.path == "/api/killswitch":
                self._send_json(bridge.set_killswitch(bool(body.get("disabled", False))))
                return

            self.send_error(404)

        def log_message(self, fmt: str, *args: object) -> None:
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", port), BridgeHandler)
    print(f"Dainsleif Validate-Then-Inject CA Console running at http://127.0.0.1:{port}/")
    print("Bound strictly to 127.0.0.1. Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.shutdown()
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Dainsleif Local ADB Monitor & CA WebUI Bridge")
    parser.add_argument("-s", "--serial", help="Target adb device serial")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("status", help="Print JSON status snapshot of Dainsleif on connected Android device")

    p_mon = sub.add_parser("monitor", help="Stream live Dainsleif adb logcat & mount telemetry")
    p_mon.add_argument("--package", help="Optional target package name to track PIDs")

    p_ui = sub.add_parser("webui", help="Launch local Validate-Then-Inject CA & Policy WebUI over adb")
    p_ui.add_argument("--port", type=int, default=8787)

    args = parser.parse_args()
    bridge = AdbDeviceBridge(serial=args.serial)

    if args.command == "status":
        print(json.dumps(bridge.get_status(), indent=2))
        return 0
    if args.command == "monitor":
        return run_live_monitor(bridge, args.package)
    if args.command == "webui":
        return run_webui_server(bridge, args.port)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
