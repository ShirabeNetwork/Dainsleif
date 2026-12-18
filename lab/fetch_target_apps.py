#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Downloads essential open-source / official target APKs for Dainsleif experiments.

All selected applications are open-source or dedicated TLS-testing apps intended for
testing against your own self-hosted test HTTPS endpoints (see lab/test_https_server.py).
Downloaded APKs are placed under lab/apks/ (gitignored) and inspected via dainsleif_patcher.py.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Dict, List, Optional, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent
APKS_DIR = REPO_ROOT / "lab" / "apks"

_PATCHER_PATH = REPO_ROOT / "packaging" / "apk_patcher" / "dainsleif_patcher.py"
_SPEC = importlib.util.spec_from_file_location("dainsleif_patcher", _PATCHER_PATH)
assert _SPEC is not None and _SPEC.loader is not None
patcher = importlib.util.module_from_spec(_SPEC)
sys.modules["dainsleif_patcher"] = patcher
_SPEC.loader.exec_module(patcher)

USER_AGENT = "Dainsleif-Lab-Fetcher/0.1"


def _http_get_json(url: str) -> object:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _download_file(url: str, dest: Path) -> int:
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(dest.suffix + ".part")
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=120) as resp, tmp.open("wb") as out:
        total = 0
        while True:
            chunk = resp.read(65536)
            if not chunk:
                break
            out.write(chunk)
            total += len(chunk)
    tmp.replace(dest)
    return total


def _pick_github_asset(
    repo: str,
    patterns: List[str],
    allow_prerelease: bool = False,
) -> Tuple[str, str, str]:
    """Returns (tag_name, asset_name, download_url) from latest GitHub release."""
    url = f"https://api.github.com/repos/{repo}/releases" + ("" if allow_prerelease else "/latest")
    data = _http_get_json(url)
    releases = data if isinstance(data, list) else [data]
    for rel in releases:
        if not isinstance(rel, dict):
            continue
        if rel.get("draft"):
            continue
        if not allow_prerelease and rel.get("prerelease"):
            continue
        tag = str(rel.get("tag_name", "unknown"))
        assets = rel.get("assets", [])
        for pat in patterns:
            rx = re.compile(pat, re.IGNORECASE)
            for asset in assets:
                name = str(asset.get("name", ""))
                dl = str(asset.get("browser_download_url", ""))
                if dl and rx.search(name):
                    return tag, name, dl
    raise RuntimeError(f"No matching APK asset found in GitHub repo {repo} for patterns {patterns}")


def _pick_fdroid_apk(package_id: str) -> Tuple[str, str, str]:
    """Resolves latest APK download URL via F-Droid API."""
    api_url = f"https://f-droid.org/api/v1/packages/{package_id}"
    data = _http_get_json(api_url)
    if not isinstance(data, dict):
        raise RuntimeError(f"Unexpected F-Droid API response for {package_id}")
    code = data.get("suggestedVersionCode")
    if not code:
        pkgs = data.get("packages", [])
        if not pkgs:
            raise RuntimeError(f"No packages listed on F-Droid for {package_id}")
        code = pkgs[0]["versionCode"]
    apk_name = f"{package_id}_{code}.apk"
    dl_url = f"https://f-droid.org/repo/{apk_name}"
    return str(code), apk_name, dl_url


# Essential open-source target apps covering each Dainsleif experiment tier.
TARGETS: List[Dict[str, object]] = [
    {
        "id": "ssl_pinning_demo",
        "title": "HTTP Toolkit Android SSL Pinning Demo",
        "covers": ["Layer 0", "Conscrypt/Java HTTPS", "OkHttp CertificatePinner", "NSC"],
        "tier": "Tier 1",
        "source": "github",
        "repo": "httptoolkit/android-ssl-pinning-demo",
        "patterns": [r"\.apk$"],
        "package_hint": "tech.httptoolkit.pinning_demo",
    },
    {
        "id": "termux",
        "title": "Termux (Native OpenSSL curl / openssl s_client)",
        "covers": ["Tier 1 OpenSSL Foundation (libssl.so)"],
        "tier": "Tier 1",
        "source": "github",
        "repo": "termux/termux-app",
        "patterns": [r"arm64-v8a.*\.apk$", r"universal.*\.apk$", r"\.apk$"],
        "package_hint": "com.termux",
    },
    {
        "id": "immich_flutter",
        "title": "Immich Mobile (Flutter libflutter.so BoringSSL ARM64)",
        "covers": ["Tier 2 Flutter (libflutter.so BoringSSL)"],
        "tier": "Tier 2",
        "source": "github",
        "repo": "immich-app/immich",
        "patterns": [r"arm64-v8a\.apk$", r"app-release\.apk$", r"universal\.apk$", r"\.apk$"],
        "package_hint": "app.alextran.immich",
    },
    {
        "id": "privacy_browser_webview",
        "title": "Privacy Browser (System WebView / isolatedProcess)",
        "covers": ["Tier 2 WebView (onReceivedSslError & isolatedProcess)"],
        "tier": "Tier 2",
        "source": "fdroid",
        "package_id": "com.stoutner.privacybrowser.standard",
        "package_hint": "com.stoutner.privacybrowser.standard",
    },
    {
        "id": "rocketchat_rn",
        "title": "Rocket.Chat Mobile (React Native / OkHttp)",
        "covers": ["Tier 1 React Native (OkHttp / Conscrypt)"],
        "tier": "Tier 1",
        "source": "github",
        "repo": "RocketChat/Rocket.Chat.ReactNative",
        "patterns": [r"arm64-v8a.*\.apk$", r"foss.*\.apk$", r"universal.*\.apk$", r"\.apk$"],
        "package_hint": "chat.rocket.android",
    },
]


def fetch_targets(selected_ids: Optional[List[str]] = None, force: bool = False) -> Dict[str, object]:
    APKS_DIR.mkdir(parents=True, exist_ok=True)
    manifest: Dict[str, object] = {"targets": []}

    for target in TARGETS:
        tid = str(target["id"])
        if selected_ids and tid not in selected_ids:
            continue

        entry: Dict[str, object] = {
            "id": tid,
            "title": target["title"],
            "tier": target["tier"],
            "covers": target["covers"],
            "package_hint": target["package_hint"],
        }
        try:
            if target["source"] == "github":
                tag, asset_name, dl_url = _pick_github_asset(
                    str(target["repo"]),
                    list(target["patterns"]),  # type: ignore[arg-type]
                )
            elif target["source"] == "fdroid":
                tag, asset_name, dl_url = _pick_fdroid_apk(str(target["package_id"]))
            else:
                raise RuntimeError(f"Unsupported source: {target['source']}")

            dest = APKS_DIR / f"{tid}__{asset_name}"
            if force or not dest.is_file() or dest.stat().st_size == 0:
                print(f"[FETCH] {tid} ({tag}): {dl_url}")
                size_bytes = _download_file(dl_url, dest)
            else:
                size_bytes = dest.stat().st_size
                print(f"[CACHED] {tid} ({tag}): {dest.name} ({size_bytes} bytes)")

            rep = patcher.inspect_apk(dest)
            entry.update(
                {
                    "status": "ready",
                    "version": tag,
                    "filename": dest.name,
                    "path": str(dest),
                    "size_bytes": size_bytes,
                    "download_url": dl_url,
                    "abis": rep.abis,
                    "has_existing_nsc": rep.has_existing_nsc,
                    "packer_findings": rep.packer_findings,
                    "supported_for_non_root_patch": rep.is_supported_for_non_root_patch,
                }
            )
            print(
                f"  -> OK ({size_bytes / (1024 * 1024):.1f} MiB, ABIs={rep.abis}, "
                f"packers={rep.packer_findings})"
            )
        except Exception as exc:
            entry.update({"status": "failed", "error": str(exc)})
            print(f"[WARN] {tid} failed: {exc}", file=sys.stderr)

        manifest["targets"].append(entry)  # type: ignore[union-attr]

    manifest_path = APKS_DIR / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(f"\nSaved lab target inventory to {manifest_path}")
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser(description="Fetch essential open-source target APKs for Dainsleif lab")
    parser.add_argument("--only", nargs="*", help="Only fetch specific target IDs")
    parser.add_argument("--force", action="store_true", help="Re-download existing APKs")
    args = parser.parse_args()
    res = fetch_targets(selected_ids=args.only, force=args.force)
    ready = sum(1 for t in res["targets"] if t.get("status") == "ready")  # type: ignore[union-attr]
    total = len(res["targets"])  # type: ignore[arg-type]
    print(f"Summary: {ready}/{total} target APKs ready in {APKS_DIR}")
    return 0 if ready > 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
