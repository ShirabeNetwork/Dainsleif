# SPDX-License-Identifier: GPL-3.0-or-later
"""Dainsleif Non-Root APK Patcher package."""

from .dainsleif_patcher import (
    CommercialPackerDetectedError,
    ConfigValidationError,
    DainsleifPatcherError,
    generate_embedded_java_shim,
    generate_network_security_config_xml,
    inspect_apk,
    load_ca_certificate_der,
    patch_android_manifest_xml,
    patch_apk,
    validate_config_dict,
    verify_apk_16kb_so_alignment,
)

__all__ = [
    "CommercialPackerDetectedError",
    "ConfigValidationError",
    "DainsleifPatcherError",
    "generate_embedded_java_shim",
    "generate_network_security_config_xml",
    "inspect_apk",
    "load_ca_certificate_der",
    "patch_android_manifest_xml",
    "patch_apk",
    "validate_config_dict",
    "verify_apk_16kb_so_alignment",
]
