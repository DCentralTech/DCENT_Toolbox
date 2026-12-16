# SPDX-License-Identifier: GPL-3.0-only
"""Family and generation policy at the authenticated native first-boot boundary."""
from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import re

from .native_sd_mining_default import a7_generation
from .am2_sd_operating_policy import AIR as AIR_TARGETS, starter_digest as air_starter_digest

# WP-36 supplies independently reviewed entries for an exact signed release and recipe.
A7_FIRST_BOOT_CONTRACTS = {}


@dataclass(frozen=True)
class NativeStarter:
    target: str
    version: str
    channel: str
    recipe: str

    @property
    def registry_key(self):
        return self.version, self.target, self.channel, self.recipe


def _verified_identity(checked, target, version, channel):
    manifest = checked.get("runtime_manifest", {})
    if manifest.get("manifest_profile") != "dcentos-runtime-image/v2":
        return None
    from .am1_mining_default import POOL_START_TARGETS

    recipe = manifest.get("hardware_recipe", "board-default")
    family_ok = ((target in AIR_TARGETS or target in POOL_START_TARGETS) and recipe == "board-default"
                 or target == "am2-s19j" and recipe == "am2-s19j-xil25-loki")
    if (not family_ok or not a7_generation(version)
            or checked.get("release_authentication_verified") is not True
            or checked.get("independent_boot_and_root_verified") is not True
            or (manifest.get("board_target"), manifest.get("version"), manifest.get("channel")) != (target, version, channel)
            or not isinstance(manifest.get("settings_default_sha256"), str)
            or not re.fullmatch(r"[0-9a-f]{64}", manifest["settings_default_sha256"])):
        raise ValueError("A7 first-boot release binding differs")
    return NativeStarter(target, version, channel, recipe)


def media_starter_digest(checked, target, version, channel):
    """Apply the same AM2 eligibility at install planning and before reading/writing DATA."""
    manifest = checked.get("runtime_manifest", {})
    if (target == "am2-s19j" and isinstance(manifest, dict)
            and manifest.get("hardware_recipe") == "am2-s19j-xil25-loki"):
        identity = _verified_identity(checked, target, version, channel)
        registered = A7_FIRST_BOOT_CONTRACTS.get(identity.registry_key) if identity else None
        if registered is not None:
            digest = manifest.get("first_boot_config_sha256")
            roles = [registered.get(role) for role in ("factory_default", "pool_consumer")]
            if any(not isinstance(pin, dict) or type(pin.get("bytes")) is not int or pin["bytes"] <= 0
                   or not isinstance(pin.get("sha256"), str) or not re.fullmatch(r"[0-9a-f]{64}", pin["sha256"])
                   for pin in roles):
                raise ValueError("Incomplete qualified S19j registration")
            if (not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest)
                    or digest != manifest.get("settings_default_sha256")
                    or digest != registered["factory_default"]["sha256"]):
                raise ValueError("Qualified S19j starter and reset bindings differ")
            return digest
    return air_starter_digest(checked, target, version, channel)


def verified_starter(checked, target, version, channel, default):
    """Return the validated public intake identity for use by the private serializer."""
    identity = _verified_identity(checked, target, version, channel)
    if identity is None:
        return None
    manifest = checked["runtime_manifest"]
    if sha256(default).hexdigest() != manifest.get("first_boot_config_sha256"):
        raise ValueError("A7 first-boot starter digest differs")
    return identity
