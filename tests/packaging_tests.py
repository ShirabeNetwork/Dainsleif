#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Unit tests for Dainsleif Non-Root APK Patcher CLI."""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
_PATCHER_PATH = REPO_ROOT / "packaging" / "apk_patcher" / "dainsleif_patcher.py"
_SPEC = importlib.util.spec_from_file_location("dainsleif_patcher", _PATCHER_PATH)
assert _SPEC is not None and _SPEC.loader is not None
patcher = importlib.util.module_from_spec(_SPEC)
sys.modules["dainsleif_patcher"] = patcher
_SPEC.loader.exec_module(patcher)

_ADB_MON_PATH = REPO_ROOT / "tools" / "dainsleif_adb_monitor.py"
_ADB_SPEC = importlib.util.spec_from_file_location("dainsleif_adb_monitor", _ADB_MON_PATH)
assert _ADB_SPEC is not None and _ADB_SPEC.loader is not None
adb_mon = importlib.util.module_from_spec(_ADB_SPEC)
sys.modules["dainsleif_adb_monitor"] = adb_mon
_ADB_SPEC.loader.exec_module(adb_mon)


def _make_pem_cert(der_payload: bytes) -> str:
    b64 = base64.b64encode(der_payload).decode("ascii")
    return f"-----BEGIN CERTIFICATE-----\n{b64}\n-----END CERTIFICATE-----\n"


def _create_dummy_apk(path: Path, extra_entries: dict[str, bytes] | None = None) -> None:
    manifest = (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android" '
        'package="com.example.shop">\n'
        '  <application android:label="ShopDemo" />\n'
        "</manifest>\n"
    ).encode("utf-8")
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("AndroidManifest.xml", manifest)
        zf.writestr("classes.dex", b"dex\n035\x00" + b"\x00" * 64)
        zf.writestr("META-INF/CERT.SF", b"stale signature")
        zf.writestr("META-INF/CERT.RSA", b"stale cert")
        if extra_entries:
            for name, content in extra_entries.items():
                zf.writestr(name, content)


class TestDainsleifApkPatcher(unittest.TestCase):
    def test_config_validation_rejects_global_trust_all_and_wildcards(self) -> None:
        valid_fp = hashlib.sha256(b"VALID-CA-DER").hexdigest()
        good = {
            "schema_version": 1,
            "enabled": True,
            "targets": [
                {
                    "package_name": "com.example.shop",
                    "allowed_domains": ["api.shop.test", "*.staging.shop.test"],
                    "trusted_cas": [{"label": "QA", "sha256_der_hex": valid_fp}],
                }
            ],
        }
        patcher.validate_config_dict(good)

        # Reject global trust_all
        bad_global = dict(good, trust_all=True)
        with self.assertRaises(patcher.ConfigValidationError):
            patcher.validate_config_dict(bad_global)

        # Reject wildcard package
        bad_pkg = json.loads(json.dumps(good))
        bad_pkg["targets"][0]["package_name"] = "com.example.*"
        with self.assertRaises(patcher.ConfigValidationError):
            patcher.validate_config_dict(bad_pkg)

        # Reject TLD wildcard domain
        bad_dom = json.loads(json.dumps(good))
        bad_dom["targets"][0]["allowed_domains"] = ["*.com"]
        with self.assertRaises(patcher.ConfigValidationError):
            patcher.validate_config_dict(bad_dom)

        # Reject empty trust anchors
        bad_anchors = json.loads(json.dumps(good))
        bad_anchors["targets"][0]["trusted_cas"] = []
        with self.assertRaises(patcher.ConfigValidationError):
            patcher.validate_config_dict(bad_anchors)

    def test_pem_and_der_loading_and_scoped_nsc_generation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            der_bytes = b"\x30\x82\x01\x00DAINSLEIF-TEST-CA-DER"
            expected_fp = hashlib.sha256(der_bytes).hexdigest()

            pem_path = Path(td) / "qa_root.pem"
            # Multi-line 64-char wrapped PEM matching standard OpenSSL output.
            raw_b64 = base64.b64encode(der_bytes * 4).decode("ascii")
            wrapped_b64 = "\n".join(raw_b64[i : i + 64] for i in range(0, len(raw_b64), 64))
            multiline_pem = f"-----BEGIN CERTIFICATE-----\n{wrapped_b64}\n-----END CERTIFICATE-----\n"
            multiline_path = Path(td) / "qa_multiline.pem"
            multiline_path.write_text(multiline_pem, encoding="utf-8")
            ml_info = patcher.load_ca_certificate_der(multiline_path, label="QARootML", index=1)
            self.assertEqual(ml_info.der_bytes, der_bytes * 4)

            pem_path.write_text(_make_pem_cert(der_bytes), encoding="utf-8")

            info = patcher.load_ca_certificate_der(pem_path, label="QARoot", index=0)
            self.assertEqual(info.der_bytes, der_bytes)
            self.assertEqual(info.sha256_der_hex, expected_fp)

            xml_text = patcher.generate_network_security_config_xml(
                allowed_domains=["api.shop.test", "*.staging.shop.test"],
                ca_raw_res_names=[info.raw_res_name],
            )
            root = ET.fromstring(xml_text)
            self.assertEqual(root.tag, "network-security-config")

            # Verify base-config ONLY trusts system (never blanket user/custom trust!).
            base_certs = [el.attrib.get("src") for el in root.findall("./base-config/trust-anchors/certificates")]
            self.assertEqual(base_certs, ["system"])

            # Verify domain-config scopes exact vs includeSubdomains accurately.
            domains = {
                el.text: el.attrib.get("includeSubdomains")
                for el in root.findall("./domain-config/domain")
            }
            self.assertEqual(
                domains,
                {"api.shop.test": "false", "staging.shop.test": "true"},
            )
            dom_certs = [el.attrib.get("src") for el in root.findall("./domain-config/trust-anchors/certificates")]
            self.assertIn("system", dom_certs)
            self.assertIn(f"@raw/{info.raw_res_name}", dom_certs)

    def test_commercial_packer_refused(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            packed_apk = tdp / "packed.apk"
            _create_dummy_apk(packed_apk, extra_entries={"lib/arm64-v8a/libjiagu_64.so": b"\x7fELF"})

            report = patcher.inspect_apk(packed_apk)
            self.assertFalse(report.is_supported_for_non_root_patch)
            self.assertTrue(any("Jiagu" in f for f in report.packer_findings))

            der_bytes = b"TEST-CA-DER"
            cert_path = tdp / "ca.der"
            cert_path.write_bytes(der_bytes)
            cert_info = patcher.load_ca_certificate_der(cert_path)
            cfg = {
                "schema_version": 1,
                "enabled": True,
                "targets": [
                    {
                        "package_name": "com.example.shop",
                        "allowed_domains": ["api.shop.test"],
                        "trusted_cas": [{"label": "QA", "sha256_der_hex": cert_info.sha256_der_hex}],
                    }
                ],
            }
            with self.assertRaises(patcher.CommercialPackerDetectedError):
                patcher.patch_apk(
                    input_apk=packed_apk,
                    output_apk=tdp / "out.apk",
                    package_name="com.example.shop",
                    config_dict=cfg,
                    ca_certs=[cert_info],
                )

    def test_full_apk_patch_layer0_embedded_and_16kb_so_alignment(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            in_apk = tdp / "app.apk"
            out_apk = tdp / "app-patched.apk"
            _create_dummy_apk(
                in_apk,
                extra_entries={"lib/arm64-v8a/libexisting.so": b"\x7fELF" + b"\x01" * 1024},
            )

            ca_der = b"\x30\x82\x00\x20EMBEDDED-CA-DER-PAYLOAD"
            ca_pem = tdp / "test_ca.pem"
            ca_pem.write_text(_make_pem_cert(ca_der), encoding="utf-8")
            cert_info = patcher.load_ca_certificate_der(ca_pem)

            core_so = tdp / "libdainsleif_core.so"
            emb_so = tdp / "libdainsleif_embedded.so"
            core_so.write_bytes(b"\x7fELF-CORE-ARM64" + b"\x00" * 2048)
            emb_so.write_bytes(b"\x7fELF-EMBEDDED-ARM64" + b"\x00" * 2048)

            # Multi-target config: verify least-privilege filter removes unrelated package!
            cfg = {
                "schema_version": 1,
                "enabled": True,
                "targets": [
                    {
                        "package_name": "com.example.shop",
                        "allowed_domains": ["api.shop.test"],
                        "trusted_cas": [{"label": "ShopQA", "sha256_der_hex": cert_info.sha256_der_hex}],
                        "allow_pin_relaxation": True,
                    },
                    {
                        "package_name": "com.other.secret",
                        "allowed_domains": ["secret.internal.test"],
                        "trusted_cas": [{"label": "Other", "sha256_der_hex": hashlib.sha256(b"X").hexdigest()}],
                    },
                ],
            }

            summary = patcher.patch_apk(
                input_apk=in_apk,
                output_apk=out_apk,
                package_name="com.example.shop",
                config_dict=cfg,
                ca_certs=[cert_info],
                native_libs_by_abi={"arm64-v8a": [core_so, emb_so]},
                embed_loader=True,
            )

            self.assertTrue(summary["layer0_nsc_injected"])
            self.assertTrue(summary["manifest_xml_patched"])
            self.assertTrue(summary["embedded_loader_included"])
            self.assertTrue(summary["all_so_16kb_aligned"])
            self.assertEqual(summary["embedded_abis"], ["arm64-v8a"])

            # Independently verify 16 KB alignment of EVERY .so in the output APK!
            self.assertEqual(patcher.verify_apk_16kb_so_alignment(out_apk), [])

            with zipfile.ZipFile(out_apk, "r") as zf:
                names = set(zf.namelist())
                # Stale signatures stripped
                self.assertNotIn("META-INF/CERT.SF", names)
                self.assertNotIn("META-INF/CERT.RSA", names)

                # Layer 0 NSC + raw CA injected & AndroidManifest updated
                self.assertIn("res/xml/dainsleif_network_security_config.xml", names)
                self.assertIn(f"res/raw/{cert_info.raw_res_name}.der", names)
                manifest_text = zf.read("AndroidManifest.xml").decode("utf-8")
                self.assertIn("@xml/dainsleif_network_security_config", manifest_text)
                self.assertIn('extractNativeLibs="false"', manifest_text)

                # Embedded config least-privilege filtered (only com.example.shop!)
                emb_cfg = json.loads(zf.read("assets/dainsleif/config.json").decode("utf-8"))
                self.assertEqual(emb_cfg["deployment_mode"], "non_root_embedded")
                self.assertEqual(len(emb_cfg["targets"]), 1)
                self.assertEqual(emb_cfg["targets"][0]["package_name"], "com.example.shop")

                # Embedded DER cert matches exact SHA-256
                emb_der = zf.read(f"assets/dainsleif/certs/{cert_info.sha256_der_hex}.der")
                self.assertEqual(emb_der, ca_der)

                # Native libs stored uncompressed
                for so_name in (
                    "lib/arm64-v8a/libexisting.so",
                    "lib/arm64-v8a/libdainsleif_core.so",
                    "lib/arm64-v8a/libdainsleif_embedded.so",
                ):
                    self.assertIn(so_name, names)
                    self.assertEqual(zf.getinfo(so_name).compress_type, zipfile.ZIP_STORED)

    def test_cli_end_to_end_generate_validate_inspect_patch(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            ca_pem = tdp / "ca.pem"
            ca_pem.write_text(_make_pem_cert(b"CLI-CA-DER"), encoding="utf-8")
            cfg_path = tdp / "config.json"
            in_apk = tdp / "in.apk"
            out_apk = tdp / "out.apk"
            _create_dummy_apk(in_apk)

            self.assertEqual(
                patcher.main(
                    [
                        "generate-config",
                        "--package",
                        "com.example.shop",
                        "--domain",
                        "api.shop.test",
                        "--ca-cert",
                        str(ca_pem),
                        "--allow-pin-relaxation",
                        "-o",
                        str(cfg_path),
                    ]
                ),
                0,
            )
            self.assertEqual(patcher.main(["validate-config", str(cfg_path)]), 0)
            self.assertEqual(patcher.main(["inspect-apk", str(in_apk)]), 0)
            self.assertEqual(
                patcher.main(
                    [
                        "patch-apk",
                        str(in_apk),
                        "-o",
                        str(out_apk),
                        "--package",
                        "com.example.shop",
                        "--config",
                        str(cfg_path),
                        "--ca-cert",
                        str(ca_pem),
                        "--embed-loader",
                    ]
                ),
                0,
            )
            self.assertTrue(out_apk.is_file())

    def test_adb_monitor_local_x509_validation_and_webroot_present(self) -> None:
        import subprocess

        # Verify both KSU and Magisk ship identical Validate-Then-Inject WebUI
        ksu_html = (REPO_ROOT / "packaging" / "ksu_module" / "webroot" / "index.html").read_text(encoding="utf-8")
        mag_html = (REPO_ROOT / "packaging" / "magisk_module" / "webroot" / "index.html").read_text(encoding="utf-8")
        self.assertEqual(ksu_html, mag_html)
        self.assertIn("1. Validate Certificate", ksu_html)
        self.assertIn("2. Confirm &amp; Inject CA", ksu_html)

        # Reject invalid / oversized certs
        self.assertFalse(adb_mon.validate_x509_bytes_locally(b"")["valid"])
        self.assertFalse(adb_mon.validate_x509_bytes_locally(b"NOT-A-CERT")["valid"])
        self.assertFalse(adb_mon.validate_x509_bytes_locally(b"A" * 40000)["valid"])

        # Validate real PEM + DER X.509 CA generated via openssl
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            pem = tdp / "ca.pem"
            der = tdp / "ca.der"
            key = tdp / "ca.key"
            subprocess.run(
                [
                    "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                    "-nodes", "-days", "30", "-subj", "/CN=DainsleifWebUITestCA",
                    "-addext", "basicConstraints=critical,CA:TRUE",
                    "-keyout", str(key), "-out", str(pem),
                ],
                check=True,
                capture_output=True,
            )
            subprocess.run(
                ["openssl", "x509", "-in", str(pem), "-outform", "DER", "-out", str(der)],
                check=True,
                capture_output=True,
            )

            res_pem = adb_mon.validate_x509_bytes_locally(pem.read_bytes())
            res_der = adb_mon.validate_x509_bytes_locally(der.read_bytes())
            self.assertTrue(res_pem["valid"])
            self.assertTrue(res_der["valid"])
            self.assertTrue(res_pem["is_ca_basic_constraints"])
            self.assertEqual(res_pem["sha256_der_hex"], res_der["sha256_der_hex"])
            self.assertEqual(res_pem["android_hash_filename"], res_der["android_hash_filename"])
            self.assertRegex(str(res_pem["android_hash_filename"]), r"^[0-9a-f]{8}\.0$")


if __name__ == "__main__":
    unittest.main()
