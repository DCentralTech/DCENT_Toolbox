# SPDX-License-Identifier: GPL-3.0-only
"""Select the AM2 starter from a previously authenticated pristine SD release."""
from hashlib import sha256
import re


AIR = frozenset(("am2-s17p", "am2-s17plus", "am2-t17", "am2-t17plus", "am2-s17e",
                 "am2-t17e", "am2-s19", "am2-s19a", "am2-s19plus", "am2-t19", "am2-s19pro"))

# W1-D09/D35/D36/D56/D61/D62 native AM2 inventory. Only the running image
# can determine whether a verified cut has retired its route's gap.
NATIVE_GAP_TARGETS = frozenset(("am2-s17p", "am2-s17plus", "am2-t17", "am2-t17plus",
                                "am2-s19", "am2-s19a", "am2-s19plus", "am2-t19", "am2-s19pro"))


def crash_gap_notice(target):
    if target in NATIVE_GAP_TARGETS:
        return ("A mining software crash can leave the hashboards powered. If the running image "
                "reports a crash-cut gap, review the device, revision, route and image before "
                "confirming --accept-crash-cut-gap. Pool provisioning cannot grant this consent.")
    return None


def starter_digest(checked, target, version, channel):
    """Return the signed starter digest for admitted v2 media, or None for legacy media."""
    if target not in AIR and target != "am2-s19j":
        return None
    manifest = checked.get("runtime_manifest", {})
    if not isinstance(manifest, dict):
        raise ValueError("Malformed AM2 runtime manifest")
    release = str(version).split("+", 1)[0].split("-", 1)[0] == "0.11.0"
    if manifest.get("manifest_profile") != "dcentos-runtime-image/v2":
        if release:
            raise ValueError("0.11.0 AM2 SD requires a signed v2 starter")
        return None
    if target == "am2-s19j":
        raise ValueError("generic XIL SD requires independent PSU topology and a qualified A7 successor")
    if (not release or checked.get("release_authentication_verified") is not True
            or checked.get("independent_boot_and_root_verified") is not True
            or (manifest.get("board_target"), manifest.get("version"), manifest.get("channel"))
            != (target, version, channel) or manifest.get("hardware_recipe", "board-default") != "board-default"):
        raise ValueError("A7 first-boot release binding differs")
    for role in ("first_boot_config_sha256", "settings_default_sha256"):
        value = manifest.get(role)
        if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value):
            raise ValueError("A7 first-boot configuration role differs")
    return manifest["first_boot_config_sha256"]


def verify_starter_bytes(content: bytes, expected_digest: str | None) -> bool:
    """Verify exact A7 starter bytes against a signed digest, or return False for legacy media."""
    if expected_digest is None:
        return False
    if not isinstance(content, bytes) or sha256(content).hexdigest() != expected_digest:
        raise ValueError("A7 first-boot starter digest differs")
    return True
