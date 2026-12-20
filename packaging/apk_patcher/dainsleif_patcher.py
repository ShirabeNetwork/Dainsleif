#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Dainsleif Non-Root APK Patcher CLI.

Layer 0 First:
  - Generates domain-scoped Android `network_security_config.xml` (never global trust-all).
  - Patches decoded/source `AndroidManifest.xml` to reference `@xml/dainsleif_network_security_config`.
  - Optionally embeds `libdainsleif_core.so` + `libdainsleif_embedded.so` (16 KB ZIP aligned
    for Android 15/16) together with least-privilege filtered `assets/dainsleif/config.json`
    and verified `assets/dainsleif/certs/<sha256>.der`.

Strict Non-Goals & Compliance:
  - Authorized and owned test applications only.
  - Explicitly refuses APKs containing known commercial packers / anti-tamper shells.
  - Strictly forbids global trust-all, wildcard packages, and TLD/bare wildcard domains.
  - Never implements MITM proxying, traffic forwarding, or TLS decryption.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import xml.etree.ElementTree as ET
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

SCHEMA_VERSION = 1
MAX_CONFIG_BYTES = 256 * 1024
MAX_TARGET_RULES = 64
MAX_DOMAINS_PER_RULE = 64
MAX_CERTS_PER_RULE = 32
MAX_CERT_DER_BYTES = 32 * 1024
ANDROID_PAGE_ALIGN_16KB = 16384
ANDROID_ZIPALIGN_EXTRA_ID = 0xD935

SUPPORTED_ABIS = ("arm64-v8a", "x86_64")

FORBIDDEN_GLOBAL_KEYS = (
    "trust_all",
    "trust_all_certificates",
    "global_unpin",
    "disable_ssl_verification",
)

# Known commercial packer / hardening stub markers (explicit Non-Goal in SECURITY_AND_COMPLIANCE.md).
COMMERCIAL_PACKER_MARKERS: Tuple[Tuple[str, str], ...] = (
    ("libjiagu.so", "Qihoo 360 Jiagu packer"),
    ("libjiagu_64.so", "Qihoo 360 Jiagu packer"),
    ("libDexHelper.so", "Bangcle / SecNeo packer"),
    ("libSecShell.so", "Bangcle SecShell packer"),
    ("libtup.so", "Tencent Legu packer"),
    ("libshella-", "Tencent Legu packer"),
    ("libsgmain.so", "Alibaba Security Guard / Jaq packer"),
    ("libmobisec.so", "Alibaba Mobisec packer"),
    ("libexec.so", "Ijiami packer"),
    ("libexecmain.so", "Ijiami packer"),
    ("libbaiduprotect.so", "Baidu Protect packer"),
    ("libnqshield.so", "NetQin Shield packer"),
    ("libpairipcore.so", "Google Play Integrity / Pairip anti-tamper"),
)

_PACKAGE_SEG_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*$")
_HOSTNAME_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


class DainsleifPatcherError(Exception):
    """Base error raised by Dainsleif APK Patcher."""


class ConfigValidationError(DainsleifPatcherError):
    """Raised when configuration violates Dainsleif security invariants."""


class CommercialPackerDetectedError(DainsleifPatcherError):
    """Raised when an APK matches an explicit Non-Goal commercial packer/anti-tamper shell."""


@dataclass
class CaCertificateInfo:
    label: str
    sha256_der_hex: str
    der_bytes: bytes
    raw_res_name: str


@dataclass
class ApkInspectionReport:
    apk_path: str
    entries_count: int
    abis: List[str] = field(default_factory=list)
    has_manifest: bool = False
    has_existing_nsc: bool = False
    has_dainsleif_config: bool = False
    packer_findings: List[str] = field(default_factory=list)
    unaligned_so_entries: List[str] = field(default_factory=list)

    @property
    def is_supported_for_non_root_patch(self) -> bool:
        return self.has_manifest and not self.packer_findings


def normalize_sha256_hex(raw: str) -> str:
    cleaned = raw.strip().lower().replace(":", "").replace(" ", "")
    if not _SHA256_HEX_RE.match(cleaned):
        return ""
    return cleaned


def is_valid_package_name(package_name: str) -> bool:
    if not package_name or len(package_name) < 3 or len(package_name) > 255:
        return False
    if "*" in package_name or "?" in package_name:
        return False
    segments = package_name.split(".")
    if len(segments) < 2:
        return False
    return all(bool(_PACKAGE_SEG_RE.match(seg)) for seg in segments)


def is_valid_domain_pattern(pattern: str) -> bool:
    if not pattern or len(pattern) > 253:
        return False
    if pattern in ("*", "*.*"):
        return False
    wildcard = False
    body = pattern
    if body.startswith("*."):
        wildcard = True
        body = body[2:]
    if "*" in body:
        return False
    labels = body.split(".")
    if not all(bool(_HOSTNAME_LABEL_RE.match(label)) for label in labels):
        return False
    if wildcard:
        return len(labels) >= 2
    return len(labels) >= 2 or body == "localhost"


def load_ca_certificate_der(cert_path: Path, label: Optional[str] = None, index: int = 0) -> CaCertificateInfo:
    """Loads an X.509 certificate in PEM or DER format and computes canonical SHA-256."""
    raw = cert_path.read_bytes()
    if not raw:
        raise ConfigValidationError(f"certificate file is empty: {cert_path}")

    der_bytes: bytes
    if b"-----BEGIN CERTIFICATE-----" in raw:
        text = raw.decode("ascii", errors="strict")
        m = re.search(
            r"-----BEGIN CERTIFICATE-----\s*([A-Za-z0-9+/=\s]+?)\s*-----END CERTIFICATE-----",
            text,
            re.DOTALL,
        )
        if not m:
            raise ConfigValidationError(f"malformed PEM certificate block in {cert_path}")
        try:
            b64_compact = "".join(m.group(1).split())
            der_bytes = base64.b64decode(b64_compact, validate=True)
        except Exception as exc:
            raise ConfigValidationError(f"invalid base64 in PEM certificate {cert_path}: {exc}") from exc
    else:
        der_bytes = raw

    if not der_bytes or len(der_bytes) > MAX_CERT_DER_BYTES:
        raise ConfigValidationError(
            f"certificate DER size invalid ({len(der_bytes)} bytes, max {MAX_CERT_DER_BYTES})"
        )

    digest = hashlib.sha256(der_bytes).hexdigest()
    safe_label = label or cert_path.stem
    raw_name = f"dainsleif_ca_{index}_{digest[:8]}"
    return CaCertificateInfo(
        label=safe_label,
        sha256_der_hex=digest,
        der_bytes=der_bytes,
        raw_res_name=raw_name,
    )


def validate_config_dict(cfg: Dict[str, object]) -> Dict[str, object]:
    """Validates a Dainsleif configuration dictionary against all core security invariants."""
    if not isinstance(cfg, dict):
        raise ConfigValidationError("config root must be a JSON object")

    for forbidden in FORBIDDEN_GLOBAL_KEYS:
        if cfg.get(forbidden) is True:
            raise ConfigValidationError(
                f"unconditional trust-all option '{forbidden}' is strictly forbidden"
            )

    schema_ver = cfg.get("schema_version", SCHEMA_VERSION)
    if not isinstance(schema_ver, int) or isinstance(schema_ver, bool) or schema_ver != SCHEMA_VERSION:
        raise ConfigValidationError(f"schema_version must equal {SCHEMA_VERSION}")

    enabled = cfg.get("enabled", True)
    if not isinstance(enabled, bool):
        raise ConfigValidationError("enabled must be a boolean")

    targets = cfg.get("targets", [])
    if not isinstance(targets, list):
        raise ConfigValidationError("targets must be a JSON array")
    if len(targets) > MAX_TARGET_RULES:
        raise ConfigValidationError(f"target count exceeds maximum ({MAX_TARGET_RULES})")

    for idx, rule in enumerate(targets):
        if not isinstance(rule, dict):
            raise ConfigValidationError(f"target[{idx}] must be an object")
        if rule.get("trust_all") is True:
            raise ConfigValidationError(f"target[{idx}] per-target trust_all is strictly forbidden")

        pkg = rule.get("package_name", "")
        if not isinstance(pkg, str) or not is_valid_package_name(pkg):
            raise ConfigValidationError(
                f"target[{idx}] has invalid or wildcard package_name: {pkg!r}"
            )

        domains = rule.get("allowed_domains", [])
        if not isinstance(domains, list) or not domains:
            raise ConfigValidationError(f"target[{idx}] must specify explicit allowed_domains")
        if len(domains) > MAX_DOMAINS_PER_RULE:
            raise ConfigValidationError(f"target[{idx}] exceeds max allowed_domains ({MAX_DOMAINS_PER_RULE})")
        for dom in domains:
            if not isinstance(dom, str) or not is_valid_domain_pattern(dom.lower()):
                raise ConfigValidationError(
                    f"target[{idx}] contains forbidden or invalid domain pattern: {dom!r}"
                )

        trusted_cas = rule.get("trusted_cas", [])
        allowed_spki = rule.get("allowed_spki_sha256", [])
        if not isinstance(trusted_cas, list) or not isinstance(allowed_spki, list):
            raise ConfigValidationError(f"target[{idx}] trusted_cas / allowed_spki_sha256 must be arrays")
        if not trusted_cas and not allowed_spki:
            raise ConfigValidationError(
                f"target[{idx}] must specify at least one trusted_ca or allowed_spki_sha256"
            )
        if len(trusted_cas) > MAX_CERTS_PER_RULE or len(allowed_spki) > MAX_CERTS_PER_RULE:
            raise ConfigValidationError(f"target[{idx}] exceeds max trust anchors ({MAX_CERTS_PER_RULE})")

        for ca in trusted_cas:
            if isinstance(ca, str):
                fp = normalize_sha256_hex(ca)
            elif isinstance(ca, dict):
                raw_fp = ca.get("sha256_der_hex") or ca.get("sha256") or ""
                fp = normalize_sha256_hex(raw_fp) if isinstance(raw_fp, str) else ""
            else:
                fp = ""
            if not fp:
                raise ConfigValidationError(f"target[{idx}] has invalid CA SHA-256 fingerprint")

        for spki in allowed_spki:
            if not isinstance(spki, str) or not normalize_sha256_hex(spki):
                raise ConfigValidationError(f"target[{idx}] has invalid SPKI SHA-256 fingerprint")

    encoded = json.dumps(cfg, separators=(",", ":")).encode("utf-8")
    if len(encoded) > MAX_CONFIG_BYTES:
        raise ConfigValidationError(f"serialized config exceeds {MAX_CONFIG_BYTES} bytes")

    return cfg


def filter_config_for_package(cfg: Dict[str, object], package_name: str) -> Dict[str, object]:
    """Least-privilege filter: embeds ONLY the rule matching the target APK package."""
    validate_config_dict(cfg)
    if not is_valid_package_name(package_name):
        raise ConfigValidationError(f"invalid package_name: {package_name!r}")

    targets = cfg.get("targets", [])
    matched = [t for t in targets if isinstance(t, dict) and t.get("package_name") == package_name]
    if not matched:
        raise ConfigValidationError(
            f"config does not contain an explicit target rule for package '{package_name}'"
        )

    filtered: Dict[str, object] = {
        "schema_version": SCHEMA_VERSION,
        "enabled": bool(cfg.get("enabled", True)),
        "deployment_mode": "non_root_embedded",
        "log_level": cfg.get("log_level", "info"),
        "targets": matched,
    }
    return validate_config_dict(filtered)


def generate_network_security_config_xml(
    allowed_domains: Sequence[str],
    ca_raw_res_names: Sequence[str],
    include_system_certs: bool = True,
    cleartext_permitted: bool = False,
) -> str:
    """Generates a strictly domain-scoped Android Layer 0 network_security_config.xml.

    NEVER generates a global `<base-config>` trust override for arbitrary user certificates.
    """
    if not allowed_domains:
        raise ConfigValidationError("allowed_domains must be non-empty for network_security_config.xml")
    if not ca_raw_res_names:
        raise ConfigValidationError("at least one custom CA raw resource is required")

    domain_entries: List[Tuple[str, bool]] = []
    seen = set()
    for raw_dom in allowed_domains:
        dom = raw_dom.strip().lower()
        if not is_valid_domain_pattern(dom):
            raise ConfigValidationError(f"forbidden domain pattern for NSC: {raw_dom!r}")
        if dom.startswith("*."):
            entry = (dom[2:], True)
        else:
            entry = (dom, False)
        if entry not in seen:
            seen.add(entry)
            domain_entries.append(entry)

    lines = [
        '<?xml version="1.0" encoding="utf-8"?>',
        "<!-- Generated by Dainsleif Non-Root Patcher (Layer 0, domain-scoped, authorized testing only) -->",
        "<network-security-config>",
        '    <base-config cleartextTrafficPermitted="false">',
        "        <trust-anchors>",
        '            <certificates src="system" />',
        "        </trust-anchors>",
        "    </base-config>",
        f'    <domain-config cleartextTrafficPermitted="{"true" if cleartext_permitted else "false"}">',
    ]
    for host, include_sub in domain_entries:
        sub_str = "true" if include_sub else "false"
        lines.append(f'        <domain includeSubdomains="{sub_str}">{host}</domain>')
    lines.append("        <trust-anchors>")
    if include_system_certs:
        lines.append('            <certificates src="system" />')
    for res_name in ca_raw_res_names:
        if not re.match(r"^[a-z][a-z0-9_]*$", res_name):
            raise ConfigValidationError(f"invalid Android raw resource name: {res_name!r}")
        lines.append(f'            <certificates src="@raw/{res_name}" />')
    lines.extend(
        [
            "        </trust-anchors>",
            "    </domain-config>",
            "</network-security-config>",
            "",
        ]
    )
    return "\n".join(lines)


def patch_android_manifest_xml(
    manifest_xml: str,
    nsc_resource: str = "@xml/dainsleif_network_security_config",
    set_extract_native_libs_false: bool = False,
) -> str:
    """Injects `android:networkSecurityConfig` into a decoded/source AndroidManifest.xml."""
    android_ns = "http://schemas.android.com/apk/res/android"
    ET.register_namespace("android", android_ns)
    try:
        root = ET.fromstring(manifest_xml)
    except ET.ParseError as exc:
        raise DainsleifPatcherError(f"failed to parse AndroidManifest.xml: {exc}") from exc

    app_el = root.find("application")
    if app_el is None:
        raise DainsleifPatcherError("AndroidManifest.xml does not contain an <application> element")

    app_el.set(f"{{{android_ns}}}networkSecurityConfig", nsc_resource)
    if set_extract_native_libs_false:
        app_el.set(f"{{{android_ns}}}extractNativeLibs", "false")

    xml_bytes = ET.tostring(root, encoding="utf-8", xml_declaration=True)
    return xml_bytes.decode("utf-8") + "\n"


def generate_embedded_java_shim(package_name: str = "org.dainsleif.embedded") -> str:
    """Generates the optional Java JNI bootstrap shim for Non-Root embedded mode."""
    return f"""// SPDX-License-Identifier: GPL-3.0-or-later
// Generated by Dainsleif Non-Root Patcher — Optional JNI bootstrap helper.
package {package_name};

public final class DainsleifEmbedded {{
    private static volatile boolean sLoaded = false;

    private DainsleifEmbedded() {{}}

    public static synchronized void load() {{
        if (sLoaded) {{
            return;
        }}
        System.loadLibrary("dainsleif_core");
        System.loadLibrary("dainsleif_embedded");
        sLoaded = true;
    }}

    public static native int nativeInitFromJson(
            String packageName, String configJson, boolean hasNetworkSecurityConfig);

    public static native int nativeInitFromDir(
            String packageName, String configDir, boolean hasNetworkSecurityConfig);

    public static native void nativeDisable();

    public static native void nativeRollback();

    public static native int nativeGetState();

    public static native String nativeGetDiagnosticsJson();
}}
"""


def _read_zip_data_offsets(apk_path: Path) -> Dict[str, Tuple[int, int]]:
    """Returns {entry_name: (compress_type, data_start_offset)} by parsing ZIP local headers."""
    offsets: Dict[str, Tuple[int, int]] = {}
    with zipfile.ZipFile(apk_path, "r") as zf, apk_path.open("rb") as raw_fp:
        for info in zf.infolist():
            raw_fp.seek(info.header_offset)
            lh = raw_fp.read(30)
            if len(lh) != 30 or lh[:4] != b"PK\x03\x04":
                raise DainsleifPatcherError(f"corrupt ZIP local header for {info.filename}")
            fname_len, extra_len = struct.unpack("<HH", lh[26:30])
            data_offset = info.header_offset + 30 + fname_len + extra_len
            offsets[info.filename] = (info.compress_type, data_offset)
    return offsets


def verify_apk_16kb_so_alignment(apk_path: Path) -> List[str]:
    """Returns a list of `lib/<abi>/*.so` entries that fail 16 KB uncompressed alignment."""
    bad: List[str] = []
    offsets = _read_zip_data_offsets(apk_path)
    for name, (ctype, data_off) in offsets.items():
        if name.startswith("lib/") and name.endswith(".so"):
            if ctype != zipfile.ZIP_STORED or (data_off % ANDROID_PAGE_ALIGN_16KB) != 0:
                bad.append(f"{name} (compress={ctype}, offset=0x{data_off:x})")
    return bad


def inspect_apk(apk_path: Path) -> ApkInspectionReport:
    """Inspects an APK for ABIs, commercial packers (Non-Goal), NSC, and 16 KB alignment."""
    if not apk_path.is_file():
        raise DainsleifPatcherError(f"APK file not found: {apk_path}")

    abis_found = set()
    packers: List[str] = []
    has_manifest = False
    has_nsc = False
    has_dainsleif_cfg = False

    with zipfile.ZipFile(apk_path, "r") as zf:
        names = zf.namelist()
        for name in names:
            if name == "AndroidManifest.xml":
                has_manifest = True
            if "network_security_config" in name:
                has_nsc = True
            if name == "assets/dainsleif/config.json":
                has_dainsleif_cfg = True
            if name.startswith("lib/") and name.endswith(".so"):
                parts = name.split("/")
                if len(parts) == 3:
                    abis_found.add(parts[1])
            base = name.rsplit("/", 1)[-1]
            for marker, desc in COMMERCIAL_PACKER_MARKERS:
                if base == marker or base.startswith(marker):
                    finding = f"{desc} ({name})"
                    if finding not in packers:
                        packers.append(finding)

    unaligned = verify_apk_16kb_so_alignment(apk_path)
    return ApkInspectionReport(
        apk_path=str(apk_path),
        entries_count=len(names),
        abis=sorted(abis_found),
        has_manifest=has_manifest,
        has_existing_nsc=has_nsc,
        has_dainsleif_config=has_dainsleif_cfg,
        packer_findings=packers,
        unaligned_so_entries=unaligned,
    )


def _write_aligned_zip_entry(
    zf: zipfile.ZipFile,
    arcname: str,
    data: bytes,
    compress_type: int,
    align_bytes: int = 0,
) -> None:
    """Writes a ZIP entry, padding its local extra field so raw data starts on `align_bytes`."""
    zinfo = zipfile.ZipInfo(filename=arcname, date_time=(2026, 1, 1, 0, 0, 0))
    zinfo.compress_type = compress_type
    zinfo.external_attr = 0o644 << 16

    if align_bytes > 0 and compress_type == zipfile.ZIP_STORED:
        cur_pos = zf.fp.tell()
        name_bytes = arcname.encode("utf-8")
        base_end = cur_pos + 30 + len(name_bytes)
        rem = base_end % align_bytes
        if rem != 0:
            pad = align_bytes - rem
            if pad < 4:
                pad += align_bytes
            zinfo.extra = struct.pack("<HH", ANDROID_ZIPALIGN_EXTRA_ID, pad - 4) + (b"\x00" * (pad - 4))

    zf.writestr(zinfo, data, compress_type=compress_type)


def patch_apk(
    input_apk: Path,
    output_apk: Path,
    package_name: str,
    config_dict: Dict[str, object],
    ca_certs: Sequence[CaCertificateInfo],
    native_libs_by_abi: Optional[Dict[str, Sequence[Path]]] = None,
    embed_loader: bool = False,
    patch_plaintext_manifest: bool = True,
    sign_keystore: Optional[Path] = None,
    keystore_pass: Optional[str] = None,
) -> Dict[str, object]:
    """Patches an authorized test APK with Layer 0 NSC + optional embedded Dainsleif loader.

    Preserves 16 KB ZIP uncompressed alignment for all `lib/<abi>/*.so` entries.
    Strips stale `META-INF/*.SF`/`*.RSA`/`*.DSA`/`*.EC` signatures since repackaged APKs
    must be re-signed with the developer's own test key (`apksigner`).
    """
    report = inspect_apk(input_apk)
    if report.packer_findings:
        raise CommercialPackerDetectedError(
            "Refusing to patch APK protected by commercial packer / anti-tamper "
            "(explicit Non-Goal): " + "; ".join(report.packer_findings)
        )
    if not report.has_manifest:
        raise DainsleifPatcherError(f"input archive is missing AndroidManifest.xml: {input_apk}")

    filtered_cfg = filter_config_for_package(config_dict, package_name)
    target_rule = filtered_cfg["targets"][0]  # type: ignore[index]
    allowed_domains = target_rule["allowed_domains"]  # type: ignore[index]

    # Verify supplied CA blobs match declared SHA-256 fingerprints in target config.
    declared_fps = set()
    for ca_entry in target_rule.get("trusted_cas", []):
        if isinstance(ca_entry, str):
            declared_fps.add(normalize_sha256_hex(ca_entry))
        elif isinstance(ca_entry, dict):
            declared_fps.add(
                normalize_sha256_hex(ca_entry.get("sha256_der_hex") or ca_entry.get("sha256") or "")
            )

    if not ca_certs:
        raise ConfigValidationError("at least one CA certificate file must be supplied for Layer 0 NSC")

    for cert in ca_certs:
        if cert.sha256_der_hex not in declared_fps:
            raise ConfigValidationError(
                f"supplied CA '{cert.label}' ({cert.sha256_der_hex}) is not listed in target trusted_cas"
            )

    nsc_xml = generate_network_security_config_xml(
        allowed_domains=allowed_domains,
        ca_raw_res_names=[c.raw_res_name for c in ca_certs],
    )
    cfg_json_bytes = (json.dumps(filtered_cfg, indent=2) + "\n").encode("utf-8")

    # Collect entries to inject / replace.
    injected_entries: Dict[str, Tuple[bytes, int, int]] = {
        "res/xml/dainsleif_network_security_config.xml": (
            nsc_xml.encode("utf-8"),
            zipfile.ZIP_DEFLATED,
            0,
        ),
    }
    for cert in ca_certs:
        injected_entries[f"res/raw/{cert.raw_res_name}.der"] = (
            cert.der_bytes,
            zipfile.ZIP_DEFLATED,
            0,
        )

    embedded_abis: List[str] = []
    if embed_loader:
        injected_entries["assets/dainsleif/config.json"] = (
            cfg_json_bytes,
            zipfile.ZIP_DEFLATED,
            0,
        )
        for cert in ca_certs:
            injected_entries[f"assets/dainsleif/certs/{cert.sha256_der_hex}.der"] = (
                cert.der_bytes,
                zipfile.ZIP_DEFLATED,
                0,
            )
        if native_libs_by_abi:
            for abi, lib_paths in native_libs_by_abi.items():
                if abi not in SUPPORTED_ABIS:
                    raise DainsleifPatcherError(
                        f"unsupported ABI '{abi}'; Dainsleif MVP supports {SUPPORTED_ABIS}"
                    )
                for lp in lib_paths:
                    if not lp.is_file():
                        raise DainsleifPatcherError(f"native library not found: {lp}")
                    injected_entries[f"lib/{abi}/{lp.name}"] = (
                        lp.read_bytes(),
                        zipfile.ZIP_STORED,
                        ANDROID_PAGE_ALIGN_16KB,
                    )
                if lib_paths:
                    embedded_abis.append(abi)

    output_apk.parent.mkdir(parents=True, exist_ok=True)
    manifest_patched = False

    with zipfile.ZipFile(input_apk, "r") as zin, zipfile.ZipFile(output_apk, "w") as zout:
        for info in zin.infolist():
            name = info.filename
            # Strip old APK v1 signature files; repackaged APK must be re-signed by the tester.
            if name.startswith("META-INF/") and name.endswith((".SF", ".RSA", ".DSA", ".EC", "MANIFEST.MF")):
                continue
            if name in injected_entries:
                continue

            raw = zin.read(name)
            if name == "AndroidManifest.xml" and patch_plaintext_manifest:
                # Plaintext XML manifest (e.g., decoded or fixture APK) is patched directly.
                # Binary AXML (magic 0x00080003) requires apktool decode/build step.
                if raw.lstrip().startswith(b"<"):
                    patched_manifest = patch_android_manifest_xml(
                        raw.decode("utf-8"),
                        set_extract_native_libs_false=embed_loader,
                    )
                    raw = patched_manifest.encode("utf-8")
                    manifest_patched = True

            if name.startswith("lib/") and name.endswith(".so"):
                _write_aligned_zip_entry(
                    zout, name, raw, zipfile.ZIP_STORED, align_bytes=ANDROID_PAGE_ALIGN_16KB
                )
            else:
                _write_aligned_zip_entry(zout, name, raw, info.compress_type, align_bytes=0)

        for arcname, (payload, ctype, align) in sorted(injected_entries.items()):
            _write_aligned_zip_entry(zout, arcname, payload, ctype, align_bytes=align)

    unaligned_after = verify_apk_16kb_so_alignment(output_apk)
    if unaligned_after:
        raise DainsleifPatcherError(
            f"internal alignment error: unaligned .so entries in output APK: {unaligned_after}"
        )

    signed = False
    if sign_keystore is not None:
        apksigner = shutil.which("apksigner")
        if not apksigner:
            raise DainsleifPatcherError("apksigner not found on PATH; cannot sign output APK")
        cmd = [
            apksigner,
            "sign",
            "--ks",
            str(sign_keystore),
            "--ks-pass",
            f"pass:{keystore_pass or ''}",
            str(output_apk),
        ]
        subprocess.run(cmd, check=True)
        signed = True

    return {
        "input_apk": str(input_apk),
        "output_apk": str(output_apk),
        "package_name": package_name,
        "layer0_nsc_injected": True,
        "manifest_xml_patched": manifest_patched,
        "embedded_loader_included": embed_loader,
        "embedded_abis": sorted(embedded_abis),
        "trusted_ca_count": len(ca_certs),
        "all_so_16kb_aligned": True,
        "signed": signed,
    }


def _cmd_validate_config(args: argparse.Namespace) -> int:
    raw = Path(args.config).read_text(encoding="utf-8")
    cfg = json.loads(raw)
    validate_config_dict(cfg)
    print(f"OK: {args.config} satisfies all Dainsleif security invariants.")
    return 0


def _cmd_generate_config(args: argparse.Namespace) -> int:
    certs = [load_ca_certificate_der(Path(p), index=i) for i, p in enumerate(args.ca_cert)]
    cfg = {
        "schema_version": SCHEMA_VERSION,
        "enabled": True,
        "deployment_mode": args.deployment_mode,
        "log_level": args.log_level,
        "targets": [
            {
                "package_name": args.package,
                "allowed_domains": list(args.domain),
                "trusted_cas": [
                    {"label": c.label, "sha256_der_hex": c.sha256_der_hex} for c in certs
                ],
                "allowed_spki_sha256": [],
                "allow_pin_relaxation": bool(args.allow_pin_relaxation),
                "enable_native_tls_hooks": True,
                "enable_art_hooks": True,
                "enable_tier2_adapters": bool(args.enable_tier2),
            }
        ],
    }
    validate_config_dict(cfg)
    out_text = json.dumps(cfg, indent=2) + "\n"
    if args.output:
        Path(args.output).write_text(out_text, encoding="utf-8")
        print(f"Wrote validated config to {args.output}")
    else:
        sys.stdout.write(out_text)
    return 0


def _cmd_generate_nsc(args: argparse.Namespace) -> int:
    cfg = validate_config_dict(json.loads(Path(args.config).read_text(encoding="utf-8")))
    filtered = filter_config_for_package(cfg, args.package)
    domains = filtered["targets"][0]["allowed_domains"]  # type: ignore[index]
    certs = [load_ca_certificate_der(Path(p), index=i) for i, p in enumerate(args.ca_cert)]
    xml = generate_network_security_config_xml(domains, [c.raw_res_name for c in certs])
    if args.output:
        Path(args.output).write_text(xml, encoding="utf-8")
        print(f"Wrote Layer 0 network_security_config.xml to {args.output}")
    else:
        sys.stdout.write(xml)
    return 0


def _cmd_inspect_apk(args: argparse.Namespace) -> int:
    rep = inspect_apk(Path(args.apk))
    print(
        json.dumps(
            {
                "apk_path": rep.apk_path,
                "entries_count": rep.entries_count,
                "abis": rep.abis,
                "has_manifest": rep.has_manifest,
                "has_existing_nsc": rep.has_existing_nsc,
                "has_dainsleif_config": rep.has_dainsleif_config,
                "packer_findings": rep.packer_findings,
                "unaligned_so_entries": rep.unaligned_so_entries,
                "supported_for_non_root_patch": rep.is_supported_for_non_root_patch,
            },
            indent=2,
        )
    )
    return 0


def _cmd_patch_apk(args: argparse.Namespace) -> int:
    cfg = json.loads(Path(args.config).read_text(encoding="utf-8"))
    certs = [load_ca_certificate_der(Path(p), index=i) for i, p in enumerate(args.ca_cert)]

    native_libs: Dict[str, List[Path]] = {}
    for spec in args.native_lib or []:
        if "=" not in spec:
            raise DainsleifPatcherError("--native-lib must use format <abi>=<path/to/lib.so>")
        abi, lib_path = spec.split("=", 1)
        native_libs.setdefault(abi, []).append(Path(lib_path))

    result = patch_apk(
        input_apk=Path(args.input_apk),
        output_apk=Path(args.output_apk),
        package_name=args.package,
        config_dict=cfg,
        ca_certs=certs,
        native_libs_by_abi=native_libs if native_libs else None,
        embed_loader=bool(args.embed_loader),
        sign_keystore=Path(args.sign_keystore) if args.sign_keystore else None,
        keystore_pass=args.ks_pass,
    )
    print(json.dumps(result, indent=2))
    return 0


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dainsleif-patcher",
        description="Dainsleif Non-Root Layer 0 & Embedded APK Patcher (authorized testing only)",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_val = sub.add_parser("validate-config", help="Validate a Dainsleif config.json file")
    p_val.add_argument("config", help="Path to config.json")
    p_val.set_defaults(func=_cmd_validate_config)

    p_gen = sub.add_parser("generate-config", help="Generate a validated Dainsleif config.json")
    p_gen.add_argument("--package", required=True, help="Explicit Android package name")
    p_gen.add_argument("--domain", action="append", required=True, help="Explicit allowed domain")
    p_gen.add_argument("--ca-cert", action="append", required=True, help="CA certificate (PEM or DER)")
    p_gen.add_argument("--deployment-mode", default="non_root_embedded")
    p_gen.add_argument("--log-level", default="info")
    p_gen.add_argument("--allow-pin-relaxation", action="store_true")
    p_gen.add_argument("--enable-tier2", action="store_true")
    p_gen.add_argument("-o", "--output", help="Output config JSON file path")
    p_gen.set_defaults(func=_cmd_generate_config)

    p_nsc = sub.add_parser("generate-nsc", help="Generate domain-scoped network_security_config.xml")
    p_nsc.add_argument("--config", required=True, help="Path to validated config.json")
    p_nsc.add_argument("--package", required=True, help="Target package name")
    p_nsc.add_argument("--ca-cert", action="append", required=True, help="CA certificate (PEM or DER)")
    p_nsc.add_argument("-o", "--output", help="Output XML file path")
    p_nsc.set_defaults(func=_cmd_generate_nsc)

    p_insp = sub.add_parser("inspect-apk", help="Inspect an APK for ABIs, packers, and 16 KB alignment")
    p_insp.add_argument("apk", help="Path to input APK")
    p_insp.set_defaults(func=_cmd_inspect_apk)

    p_patch = sub.add_parser("patch-apk", help="Patch an authorized test APK (Layer 0 + optional embedded)")
    p_patch.add_argument("input_apk", help="Input APK path")
    p_patch.add_argument("-o", "--output-apk", required=True, help="Output patched APK path")
    p_patch.add_argument("--package", required=True, help="Explicit target package name")
    p_patch.add_argument("--config", required=True, help="Path to Dainsleif config.json")
    p_patch.add_argument("--ca-cert", action="append", required=True, help="CA certificate (PEM or DER)")
    p_patch.add_argument("--embed-loader", action="store_true", help="Embed controlled config & dainsleif-embedded libs")
    p_patch.add_argument(
        "--native-lib",
        action="append",
        help="Optional native .so to embed (repeatable): <abi>=<path>, e.g. arm64-v8a=libdainsleif_core.so",
    )
    p_patch.add_argument("--sign-keystore", help="Optional keystore path to sign via apksigner")
    p_patch.add_argument("--ks-pass", help="Optional keystore password")
    p_patch.set_defaults(func=_cmd_patch_apk)

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except DainsleifPatcherError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
