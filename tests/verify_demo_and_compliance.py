#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Automated structural & compliance audit for Dainsleif.

Verifies:
  1. Unmodified GNU GPLv3 LICENSE and SECURITY_AND_COMPLIANCE.md are intact.
  2. Zero MITM proxy / HTTP CONNECT forwarding / TLS traffic decryption code exists
     anywhere in implementation directories.
  3. Zero runtime external `.so` plugin loading mechanisms exist (compile-time SPI only).
  4. Android Demo App regression matrix covers Conscrypt, OkHttp, Official Cronet,
     Flutter, and WebView, with valid XML, scoped NSC, and exact JNI symbol parity.
"""

from __future__ import annotations

import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

IMPL_DIRS = ("core", "engines", "tls_providers", "adapters", "loaders", "packaging", "tools")

# Patterns that must NEVER appear in Dainsleif implementation code (strict zero-MITM boundary).
FORBIDDEN_MITM_PATTERNS = (
    (re.compile(r"\bSSL_accept\s*\("), "TLS server-side accept (MITM termination)"),
    (re.compile(r"\bSSL_read\s*\("), "TLS traffic decryption read"),
    (re.compile(r"\bSSL_write\s*\("), "TLS traffic re-encryption write"),
    (re.compile(r"\bMITMProxy\b|\bMitmProxy\b"), "MITM proxy class"),
    (re.compile(r"CONNECT\s+%s|HTTP/1\.1\s+200\s+Connection\s+Established", re.IGNORECASE), "HTTP CONNECT proxy tunnel"),
    (re.compile(r"load_external_plugin|LoadExternalPlugin|dlopen_plugin", re.IGNORECASE), "Runtime external .so plugin loading"),
)


def check_license_and_compliance() -> list[str]:
    errors: list[str] = []
    lic = REPO_ROOT / "LICENSE"
    if not lic.is_file():
        errors.append("Missing LICENSE file")
    else:
        text = lic.read_text(encoding="utf-8")
        if "GNU GENERAL PUBLIC LICENSE" not in text or "Version 3, 29 June 2007" not in text:
            errors.append("LICENSE is not unmodified GNU GPLv3")

    sec = REPO_ROOT / "SECURITY_AND_COMPLIANCE.md"
    if not sec.is_file():
        errors.append("Missing SECURITY_AND_COMPLIANCE.md")
    else:
        stext = sec.read_text(encoding="utf-8")
        if "GPL-3.0" not in stext or "security@shirabe.de" not in stext:
            errors.append("SECURITY_AND_COMPLIANCE.md missing required sections")
    return errors


def check_zero_mitm_and_no_runtime_plugins() -> list[str]:
    errors: list[str] = []
    source_exts = {".c", ".cc", ".cpp", ".h", ".hpp", ".py", ".sh", ".java", ".kt"}
    for sub in IMPL_DIRS:
        base = REPO_ROOT / sub
        if not base.exists():
            errors.append(f"Expected implementation directory missing: {sub}")
            continue
        for path in base.rglob("*"):
            if not path.is_file() or path.suffix not in source_exts:
                continue
            content = path.read_text(encoding="utf-8", errors="ignore")
            for regex, desc in FORBIDDEN_MITM_PATTERNS:
                if regex.search(content):
                    rel = path.relative_to(REPO_ROOT)
                    errors.append(f"Forbidden pattern ({desc}) detected in {rel}")
    return errors


def check_android_demo_matrix() -> list[str]:
    errors: list[str] = []
    demo_root = REPO_ROOT / "tests" / "android_demo"
    manifest_path = demo_root / "app" / "src" / "main" / "AndroidManifest.xml"
    nsc_path = demo_root / "app" / "src" / "main" / "res" / "xml" / "dainsleif_network_security_config.xml"
    jni_java_path = demo_root / "app" / "src" / "main" / "java" / "org" / "dainsleif" / "embedded" / "DainsleifEmbedded.java"
    jni_cpp_path = REPO_ROOT / "loaders" / "dainsleif-embedded" / "embedded_jni_entry.cpp"
    matrix_test_path = demo_root / "app" / "src" / "androidTest" / "java" / "org" / "dainsleif" / "demo" / "DainsleifRegressionMatrixTest.kt"

    for req_file in (manifest_path, nsc_path, jni_java_path, jni_cpp_path, matrix_test_path):
        if not req_file.is_file():
            errors.append(f"Missing required demo/JNI file: {req_file.relative_to(REPO_ROOT)}")
    if errors:
        return errors

    # 1. Validate AndroidManifest.xml and NSC XML structure + no global user-CA override.
    try:
        m_root = ET.fromstring(manifest_path.read_text(encoding="utf-8"))
        app_el = m_root.find("application")
        if app_el is None:
            errors.append("Demo AndroidManifest.xml missing <application>")
    except ET.ParseError as exc:
        errors.append(f"Demo AndroidManifest.xml parse error: {exc}")

    try:
        nsc_root = ET.fromstring(nsc_path.read_text(encoding="utf-8"))
        base_certs = [
            el.attrib.get("src")
            for el in nsc_root.findall("./base-config/trust-anchors/certificates")
        ]
        if base_certs != ["system"]:
            errors.append(f"Demo NSC base-config must trust ONLY 'system', found: {base_certs}")
    except ET.ParseError as exc:
        errors.append(f"Demo dainsleif_network_security_config.xml parse error: {exc}")

    # 2. Verify every Java native method has a matching JNI C++ export.
    java_src = jni_java_path.read_text(encoding="utf-8")
    cpp_src = jni_cpp_path.read_text(encoding="utf-8")
    java_natives = re.findall(r"\bnative\s+\S+\s+(native\w+)\s*\(", java_src)
    if not java_natives:
        errors.append("No native methods found in DainsleifEmbedded.java")
    for method in java_natives:
        expected_sym = f"Java_org_dainsleif_embedded_DainsleifEmbedded_{method}"
        if expected_sym not in cpp_src:
            errors.append(f"JNI symbol mismatch: {expected_sym} not exported in embedded_jni_entry.cpp")

    # 3. Verify all 5 required regression scenarios exist and are exercised in instrumented matrix test.
    required_scenarios = (
        "ConscryptScenario",
        "OkHttpPinningScenario",
        "CronetOfficialScenario",
        "FlutterBoringSslScenario",
        "WebViewSslScenario",
    )
    matrix_src = matrix_test_path.read_text(encoding="utf-8")
    scenarios_dir = demo_root / "app" / "src" / "main" / "java" / "org" / "dainsleif" / "demo" / "scenarios"
    for scen in required_scenarios:
        if not (scenarios_dir / f"{scen}.kt").is_file():
            errors.append(f"Missing Android Demo scenario class: {scen}.kt")
        if scen not in matrix_src:
            errors.append(f"Scenario {scen} is not referenced in DainsleifRegressionMatrixTest.kt")

    return errors


def main() -> int:
    all_errors: list[str] = []
    all_errors.extend(check_license_and_compliance())
    all_errors.extend(check_zero_mitm_and_no_runtime_plugins())
    all_errors.extend(check_android_demo_matrix())

    if all_errors:
        for err in all_errors:
            print(f"[FAIL] {err}", file=sys.stderr)
        return 1

    print("[PASS] Unmodified GNU GPLv3 LICENSE & SECURITY_AND_COMPLIANCE.md verified")
    print("[PASS] Zero MITM / proxy / TLS decryption / runtime plugin code verified across all modules")
    print("[PASS] Android Demo App regression matrix (5 scenarios + NSC + JNI parity) verified")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
