# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""ESP32 firmware binary and DCENT_axe package validators."""

from __future__ import annotations

import json
import os
import re
import struct
from dataclasses import dataclass
import hashlib
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from dcent_toolbox.core.install_package import _decode_pubkey_bytes


# ESP32 image magic byte
ESP_IMAGE_MAGIC = 0xE9

# Known ESP32 chip IDs
ESP32_CHIP_IDS = {
    0x0000: "ESP32",
    0x0002: "ESP32-S2",
    0x0005: "ESP32-C3",
    0x0009: "ESP32-S3",
    0x000C: "ESP32-C2",
    0x000D: "ESP32-C6",
    0x0010: "ESP32-H2",
}

# Size limits
MIN_FIRMWARE_SIZE = 64 * 1024        # 64 KB
MAX_APP_SIZE = 3 * 1024 * 1024       # 3 MB fallback when no partition table/manifest slotSize is known
MAX_MERGED_SIZE = 16 * 1024 * 1024   # 16 MB (merged full-flash images from espflash --merge)

# Known ESP32 flash sizes. Generic merged images are padded to exact flash
# size; DCENT_axe factory bundles are shorter and use factoryFlashMap instead.
KNOWN_FLASH_SIZES = {
    4 * 1024 * 1024,    # 4 MB
    8 * 1024 * 1024,    # 8 MB
    16 * 1024 * 1024,   # 16 MB
    32 * 1024 * 1024,   # 32 MB
}

SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")

SUPPORTED_DCENTAXE_BOARD_TARGETS: dict[str, str] = {
    "bitaxe-max": "max",
    "bitaxe-ultra": "ultra",
    "bitaxe-supra": "supra",
    "bitaxe-gamma": "gamma",
    "bitaxe-hex-ultra": "hexultra",
    "bitaxe-hex-supra": "suprahex",
    "bitaxe-gamma-duo": "gammaduo",
    "bitaxe-gt": "gammaturbo",
    "bitaxe-touch": "touch",
    "bitaxe-gt-touch": "gt_touch",
    "nerdnos": "nerdnos",
    "nerdaxe": "nerdaxe",
    "nerdaxe-gamma": "nerdaxegamma",
    "nerdqaxe": "nerdqaxe",
    "nerdqaxe-plus": "nerdqaxeplus",
    "nerdqaxe-pp": "nerdqaxepp",
    "nerdoctaxe-plus": "nerdoctaxeplus",
    "nerdoctaxe-gamma": "nerdoctaxegamma",
    "nerdqx": "nerdqx",
    "nerdhaxe-gamma": "nerdhaxegamma",
    "nerdeko": "nerdeko",
}
DCENTAXE_SIGNATURE_ALGORITHM = "ed25519"
SUPPORTED_DCENTAXE_FAMILIES = frozenset({"bitaxe", "nerdaxe", "nerdqaxe", "esp32-s3"})


@dataclass(frozen=True)
class DCENTAxeManifest:
    """Validated DCENT_axe package manifest fields used before OTA upload."""

    manifest_path: Path
    data: dict[str, Any]
    board_target: str
    device_model: str
    version: str
    slot_size: int
    update_payload: dict[str, Any]
    factory_payload: dict[str, Any]


@dataclass(frozen=True)
class DCENTAxePackageProof:
    """Offline proof that a DCENT_axe release bundle is self-consistent."""

    manifest: DCENTAxeManifest
    factory_flash_map_verified: bool
    ota_signature_verified: bool | None
    bundle_signature_verified: bool | None
    public_key_source: str


def is_merged_image(size: int) -> bool:
    """Detect if a firmware file is a merged full-flash image (from espflash --merge).

    Merged images are padded to the exact flash chip size (4/8/16/32 MB).
    App-only images are typically 1-3 MB with odd sizes.
    """
    return size in KNOWN_FLASH_SIZES


def candidate_dcentaxe_manifest_path(firmware_path: str | Path) -> Path | None:
    """Return the companion DCENT_axe package manifest path for a known payload."""
    firmware_path = Path(firmware_path)
    name = firmware_path.name
    for suffix in ("-update.bin", "-factory.bin"):
        if name.endswith(suffix):
            return firmware_path.with_name(name.replace(suffix, "-manifest.json"))
    return None


def _has_dcentaxe_factory_manifest(path: Path) -> bool:
    manifest_path = candidate_dcentaxe_manifest_path(path)
    return (
        path.name.endswith("-factory.bin")
        and manifest_path is not None
        and manifest_path.exists()
    )


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _payload_by_name(raw: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {
        str(entry.get("name")): entry
        for entry in raw.get("payloads", [])
        if isinstance(entry, dict) and entry.get("name")
    }


def _resolve_payload_bytes(
    manifest_path: Path,
    payloads: dict[str, dict[str, Any]],
    name: str,
) -> tuple[bytes, dict[str, Any]]:
    if name not in payloads:
        raise ValueError(f"Manifest missing {name} payload")
    payload = payloads[name]
    rel = payload.get("path")
    if not isinstance(rel, str) or not rel.strip():
        raise ValueError(f"Manifest payload {name!r} is missing path")
    base = manifest_path.parent.resolve()
    payload_path = (base / rel).resolve()
    try:
        if not payload_path.is_relative_to(base):
            raise ValueError(f"Manifest payload {name!r} escapes manifest directory")
    except AttributeError:  # pragma: no cover - Python <3.9 compatibility fallback
        import os as _os

        if _os.path.commonpath([str(base), str(payload_path)]) != str(base):
            raise ValueError(f"Manifest payload {name!r} escapes manifest directory")
    if not payload_path.is_file():
        raise ValueError(f"Manifest payload {name!r} file not found: {payload_path.name}")
    data = payload_path.read_bytes()
    expected_size = payload.get("size")
    if expected_size != len(data):
        raise ValueError(f"Manifest payload {name!r} size does not match local file")
    expected_sha = str(payload.get("sha256", "")).lower()
    if expected_sha != _sha256_bytes(data):
        raise ValueError(f"Manifest payload {name!r} sha256 does not match local file")
    return data, payload


def _canonical_ota_message(raw: dict[str, Any], update_size: int, update_sha: str) -> bytes:
    return (
        "schema=2\n"
        f"board_target={raw['boardTarget']}\n"
        f"device_model={str(raw['deviceModel']).lower()}\n"
        f"version={raw['version']}\n"
        f"size={update_size}\n"
        f"sha256={update_sha}\n"
    ).encode("ascii")


def _canonical_bundle_message(
    raw: dict[str, Any],
    update_size: int,
    update_sha: str,
    factory_size: int,
    factory_sha: str,
) -> bytes:
    return (
        "schema=2\n"
        f"board_target={raw['boardTarget']}\n"
        f"device_model={str(raw['deviceModel']).lower()}\n"
        f"version={raw['version']}\n"
        f"update_size={update_size}\n"
        f"update_sha256={update_sha}\n"
        f"factory_size={factory_size}\n"
        f"factory_sha256={factory_sha}\n"
    ).encode("ascii")


# TODO(operator): bake the AUTHORITATIVE ESP OTA Ed25519 PUBLIC key here so
# official signed DCENT_axe ESP packages verify out-of-the-box with NO env
# config — mirroring core.install_package.DEFAULT_RELEASE_PUBKEY_HEX (the
# NAND/sysupgrade release trust anchor).
#
# This is INTENTIONALLY EMPTY. Unlike the NAND release key, the ESP OTA signing
# key is held ONLY in CI secrets (`secrets.DCENT_OTA_PUBLIC_KEY_HEX`, derived
# from `DCENT_OTA_PRIVATE_KEY_PEM`) and is compiled into the firmware at build
# time via `option_env!("DCENT_OTA_PUBLIC_KEY_HEX")`
# (dcentos-esp/dcentaxe/src/ota_signature.rs). No authoritative value
# is committed anywhere in this repo, so we DO NOT guess one — baking the wrong
# key (e.g. the NAND release key 26985575… from install_package.py) would
# conflate two distinct trust domains and let a NAND-signed artifact pass the
# ESP gate. The customer-facing gate is still FAIL-CLOSED; until an operator
# fills this in, the ESP happy path requires `DCENT_OTA_PUBLIC_KEY_HEX` /
# `DCENT_OTA_PUBLIC_KEY_FILE` to be set. Setting this to the real ESP OTA public
# key makes official signed ESP packages verify with zero config; an explicit
# empty string keeps the env/arg override mandatory (mirrors the
# DEFAULT_RELEASE_PUBKEY_HEX "empty disables" semantics).
DEFAULT_ESP_OTA_PUBKEY_HEX = ""


def get_default_esp_ota_pubkey_hex() -> str:
    """Return the baked-in default ESP OTA pubkey hex ("" if not configured)."""
    return DEFAULT_ESP_OTA_PUBKEY_HEX.strip().lower()


def _resolve_esp_ota_public_key_hex(public_key_hex: str | None = None) -> tuple[str, str]:
    """Return (public_key_hex, source), or ("", "") if no key is configured.

    Resolution order (mirrors core.install_package.get_trusted_release_pubkey):
      1. explicit ``public_key_hex`` argument                  — override
      2. ``DCENT_OTA_PUBLIC_KEY_HEX`` env (raw hex)            — override
      3. ``DCENT_OTA_PUBLIC_KEY_FILE`` env (hex file)          — override
      4. :data:`DEFAULT_ESP_OTA_PUBKEY_HEX` baked-in pin       — default
    """
    if public_key_hex and public_key_hex.strip():
        return public_key_hex.strip().lower(), "argument"
    env_hex = os.environ.get("DCENT_OTA_PUBLIC_KEY_HEX", "").strip()
    if env_hex:
        return env_hex.lower(), "DCENT_OTA_PUBLIC_KEY_HEX"
    env_file = (
        os.environ.get("DCENT_OTA_PUBLIC_KEY_FILE", "").strip()
        or os.environ.get("DCENT_OTA_PUBLIC_KEY_HEX_FILE", "").strip()
    )
    if env_file:
        source_var = (
            "DCENT_OTA_PUBLIC_KEY_FILE"
            if os.environ.get("DCENT_OTA_PUBLIC_KEY_FILE", "").strip()
            else "DCENT_OTA_PUBLIC_KEY_HEX_FILE"
        )
        try:
            data = Path(env_file).read_bytes()
        except OSError:
            return "", ""
        raw = _decode_pubkey_bytes(data)
        if raw is not None:
            return raw.hex(), source_var
    baked = get_default_esp_ota_pubkey_hex()
    if baked:
        return baked, "baked_default"
    return "", ""


def _verify_ed25519_signature(
    public_key_hex: str,
    message: bytes,
    signature_hex: str,
    label: str,
) -> None:
    public_key_hex = public_key_hex.strip().lower()
    signature_hex = signature_hex.strip().lower()
    if not SHA256_HEX_RE.match(public_key_hex):
        raise ValueError("ESP OTA public key must be 64 hex characters")
    if not re.fullmatch(r"[0-9a-fA-F]{128}", signature_hex):
        raise ValueError(f"{label} signature must be 128 hex characters")
    try:
        key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key_hex))
        key.verify(bytes.fromhex(signature_hex), message)
    except (ValueError, InvalidSignature) as exc:
        raise ValueError(f"{label} signature verification failed") from exc


def _verify_factory_flash_map(
    raw: dict[str, Any],
    manifest_path: Path,
    payloads: dict[str, dict[str, Any]],
    *,
    require_factory_flash_map: bool,
) -> bool:
    flash_map = raw.get("factoryFlashMap")
    if flash_map is None and not require_factory_flash_map:
        return False
    if not isinstance(flash_map, list) or not flash_map:
        raise ValueError("Manifest missing factoryFlashMap")

    factory_data, _factory_payload = _resolve_payload_bytes(manifest_path, payloads, "factory")
    update_data, update_payload = _resolve_payload_bytes(manifest_path, payloads, "update")
    factory_sha = _sha256_bytes(factory_data)
    update_sha = _sha256_bytes(update_data)
    if str(raw.get("factorySha256", "")).lower() != factory_sha:
        raise ValueError("Manifest factorySha256 does not match local factory payload")

    entries = {str(entry.get("name")): entry for entry in flash_map if isinstance(entry, dict)}
    expected_offsets = {
        "bootloader": 0x0,
        "partition-table": 0x8000,
        "ota-data-initial": 0xF000,
        "update": 0x20000,
    }
    for name, expected_offset in expected_offsets.items():
        entry = entries.get(name)
        if not isinstance(entry, dict):
            raise ValueError(f"factoryFlashMap missing {name}")
        offset = entry.get("offset")
        size = entry.get("size")
        digest = str(entry.get("sha256", "")).lower()
        if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
            raise ValueError(f"{name} flash offset must be a non-negative integer")
        if offset != expected_offset:
            raise ValueError(f"{name} flash offset mismatch")
        if isinstance(size, bool) or not isinstance(size, int) or size <= 0:
            raise ValueError(f"{name} flash size must be positive")
        if not SHA256_HEX_RE.match(digest):
            raise ValueError(f"{name} flash sha256 must be 64 hex characters")
        end = offset + size
        if end > len(factory_data):
            raise ValueError(f"{name} flash slice exceeds factory image")
        slice_data = factory_data[offset:end]
        if _sha256_bytes(slice_data) != digest:
            raise ValueError(f"{name} factory slice sha256 mismatch")
        if name == "update":
            if size != int(update_payload["size"]):
                raise ValueError("update flash-map size does not match update payload")
            if digest != update_sha:
                raise ValueError("update flash-map sha256 does not match update payload")
            if slice_data != update_data:
                raise ValueError("update payload bytes do not match factory image")
    return True


def validate_dcentaxe_manifest(
    manifest_path: str | Path,
    *,
    selected_payload_path: str | Path | None = None,
    required_payload_name: str | None = None,
    expected_board_target: str | None = None,
    expected_device_model: str | None = None,
    require_payload_files: bool = True,
) -> tuple[bool, str, DCENTAxeManifest | None]:
    """Validate a DCENT_axe package manifest before OTA/web update upload."""
    manifest_path = Path(manifest_path)
    selected_payload_path = Path(selected_payload_path) if selected_payload_path else None

    if not manifest_path.exists():
        return False, f"Manifest not found: {manifest_path}", None
    if not manifest_path.is_file():
        return False, f"Manifest path is not a file: {manifest_path}", None

    try:
        raw = json.loads(manifest_path.read_text(encoding="utf-8"))
    except Exception as exc:
        return False, f"Invalid manifest JSON: {exc}", None

    if not isinstance(raw, dict):
        return False, "Manifest JSON must be an object", None
    if raw.get("product") != "DCENT_axe" or raw.get("family") not in SUPPORTED_DCENTAXE_FAMILIES:
        return False, "Manifest is not a DCENT_axe ESP package", None
    if raw.get("packageType") != "esp32-factory-and-ota-bundle":
        return False, "Manifest packageType is not supported for Bitaxe OTA", None

    board_target = raw.get("boardTarget")
    if not isinstance(board_target, str) or not board_target.strip():
        return False, "Manifest is missing boardTarget", None
    board_target_text = board_target.strip()
    board_target = board_target_text.lower()
    if board_target_text != board_target:
        return False, "Manifest boardTarget must be lowercase canonical", None
    expected_device_for_board = SUPPORTED_DCENTAXE_BOARD_TARGETS.get(board_target)
    if expected_device_for_board is None:
        supported = ", ".join(SUPPORTED_DCENTAXE_BOARD_TARGETS)
        return False, f"Manifest boardTarget is not supported by DCENT_OS-for-ESP routes: {board_target} (supported: {supported})", None
    if expected_board_target and board_target != expected_board_target:
        return False, "Manifest boardTarget does not match target device", None

    device_model = raw.get("deviceModel", "")
    if not isinstance(device_model, str) or not device_model.strip():
        return False, "Manifest is missing deviceModel", None
    device_model_text = device_model.strip()
    device_model = device_model_text.lower()
    if device_model_text != device_model:
        return False, "Manifest deviceModel must be lowercase canonical", None
    if expected_device_model and str(device_model).lower() != expected_device_model.lower():
        return False, "Manifest deviceModel does not match target device", None
    if device_model != expected_device_for_board:
        return False, "Manifest deviceModel does not match boardTarget", None

    version = raw.get("version")
    if not isinstance(version, str) or not version.strip():
        return False, "Manifest is missing version", None

    ota = raw.get("ota")
    if not isinstance(ota, dict):
        return False, "Manifest is missing ota metadata", None
    slot_size = ota.get("slotSize")
    if isinstance(slot_size, bool) or not isinstance(slot_size, int) or slot_size <= 0:
        return False, "Manifest ota.slotSize must be a positive integer", None
    if ota.get("updateFitsSlot") is not True:
        return False, "Manifest ota.updateFitsSlot must be true", None

    payloads = raw.get("payloads")
    if not isinstance(payloads, list):
        return False, "Manifest payloads must be a list", None

    payload_by_name: dict[str, dict[str, Any]] = {}
    payload_by_path: dict[str, dict[str, Any]] = {}
    for payload in payloads:
        if not isinstance(payload, dict):
            return False, "Manifest payload entries must be objects", None
        name = payload.get("name")
        path = payload.get("path")
        if not isinstance(name, str) or not name.strip():
            return False, "Manifest payload is missing name", None
        if not isinstance(path, str) or not path.strip():
            return False, f"Manifest payload {name!r} is missing path", None
        payload_by_name[name] = payload
        payload_by_path[Path(path).name] = payload

        sha256 = payload.get("sha256")
        if sha256 is not None and not (isinstance(sha256, str) and SHA256_HEX_RE.match(sha256)):
            return False, f"Manifest payload {name!r} has invalid sha256 shape", None

    missing = [name for name in ("factory", "update", "manifest") if name not in payload_by_name]
    if missing:
        return False, f"Manifest is missing required payload(s): {', '.join(missing)}", None

    factory_payload = payload_by_name["factory"]
    update_payload = payload_by_name["update"]
    for name, payload in (("factory", factory_payload), ("update", update_payload)):
        size = payload.get("size")
        if isinstance(size, bool) or not isinstance(size, int) or size <= 0:
            return False, f"Manifest payload {name!r} has invalid size", None
        if not isinstance(payload.get("sha256"), str):
            return False, f"Manifest payload {name!r} is missing sha256", None

    if update_payload["size"] > slot_size:
        return False, "Manifest update payload size exceeds ota.slotSize", None

    manifest_payload = payload_by_name["manifest"]
    if Path(str(manifest_payload.get("path"))).name != manifest_path.name:
        return False, "Manifest payload path does not match manifest filename", None

    if selected_payload_path:
        selected_payload = payload_by_path.get(selected_payload_path.name)
        if not selected_payload:
            return False, "Selected firmware is not listed in manifest payloads", None
        if required_payload_name and selected_payload.get("name") != required_payload_name:
            return False, f"Selected firmware is not the manifest {required_payload_name} payload", None

    if required_payload_name and required_payload_name not in payload_by_name:
        return False, f"Manifest is missing required {required_payload_name} payload", None

    if require_payload_files:
        for name in ("factory", "update"):
            payload = payload_by_name[name]
            payload_path = manifest_path.parent / str(payload["path"])
            if not payload_path.is_file():
                return False, f"Manifest payload {name!r} file not found: {payload_path.name}", None
            expected_size = payload.get("size")
            if isinstance(expected_size, int) and payload_path.stat().st_size != expected_size:
                return False, f"Manifest payload {name!r} size does not match local file", None
            expected_sha256 = payload.get("sha256")
            actual_sha256 = hashlib.sha256(payload_path.read_bytes()).hexdigest()
            if expected_sha256 != actual_sha256:
                return False, f"Manifest payload {name!r} sha256 does not match local file", None

    manifest = DCENTAxeManifest(
        manifest_path=manifest_path,
        data=raw,
        board_target=board_target,
        device_model=str(device_model),
        version=version,
        slot_size=slot_size,
        update_payload=update_payload,
        factory_payload=factory_payload,
    )
    return True, f"Valid DCENT_axe manifest for {board_target} v{version}", manifest


def validate_dcentaxe_package_proof(
    manifest_path: str | Path,
    *,
    selected_payload_path: str | Path | None = None,
    required_payload_name: str | None = None,
    expected_board_target: str | None = None,
    expected_device_model: str | None = None,
    require_payload_files: bool = True,
    require_factory_flash_map: bool = True,
    require_signatures: bool = False,
    public_key_hex: str | None = None,
) -> tuple[bool, str, DCENTAxePackageProof | None]:
    """Verify current DCENT_OS-for-ESP package proof metadata.

    This is stricter than :func:`validate_dcentaxe_manifest`: it validates the
    manifest-described factory flash map and, when a public key is configured
    or signatures are required, verifies the Ed25519 OTA and bundle messages.
    """
    manifest_path = Path(manifest_path)
    valid, msg, manifest = validate_dcentaxe_manifest(
        manifest_path,
        selected_payload_path=selected_payload_path,
        required_payload_name=required_payload_name,
        expected_board_target=expected_board_target,
        expected_device_model=expected_device_model,
        require_payload_files=require_payload_files,
    )
    if not valid or manifest is None:
        return False, msg, None

    payloads = _payload_by_name(manifest.data)
    try:
        flash_map_verified = _verify_factory_flash_map(
            manifest.data,
            manifest_path,
            payloads,
            require_factory_flash_map=require_factory_flash_map,
        )

        ota_signature = str(manifest.data.get("otaSignature") or "")
        bundle_signature = str(manifest.data.get("signature") or "")
        if require_signatures:
            if not ota_signature:
                raise ValueError("Manifest missing otaSignature")
            if not bundle_signature:
                raise ValueError("Manifest missing bundle signature")
        if bool(ota_signature) != bool(bundle_signature):
            raise ValueError("Manifest OTA/bundle signature metadata is missing required pairing")
        if require_signatures or ota_signature:
            if manifest.data.get("otaSignatureAlgorithm") != DCENTAXE_SIGNATURE_ALGORITHM:
                raise ValueError(
                    f"Manifest otaSignatureAlgorithm must be {DCENTAXE_SIGNATURE_ALGORITHM}"
                )
            if not manifest.data.get("otaKeyId"):
                raise ValueError("Signed OTA manifest missing otaKeyId")
        if require_signatures or bundle_signature:
            if manifest.data.get("signatureAlgorithm") != DCENTAXE_SIGNATURE_ALGORITHM:
                raise ValueError(
                    f"Manifest signatureAlgorithm must be {DCENTAXE_SIGNATURE_ALGORITHM}"
                )
            if not manifest.data.get("keyId"):
                raise ValueError("Signed bundle manifest missing keyId")

        public_key, public_key_source = _resolve_esp_ota_public_key_hex(public_key_hex)
        ota_verified: bool | None = None
        bundle_verified: bool | None = None
        if ota_signature or bundle_signature:
            if not public_key:
                if require_signatures:
                    raise ValueError(
                        "Signed DCENT_axe manifest requires DCENT_OTA_PUBLIC_KEY_HEX "
                        "— the image is signed, but the verification key is not "
                        "configured on this computer, so the toolbox refuses to "
                        "flash it (fail-closed). What to do next: set "
                        "DCENT_OTA_PUBLIC_KEY_HEX (or DCENT_OTA_PUBLIC_KEY_FILE) "
                        "to the published DCENT_axe OTA public key, then retry."
                    )
            else:
                factory_data, _factory_payload = _resolve_payload_bytes(
                    manifest_path, payloads, "factory"
                )
                update_data, _update_payload = _resolve_payload_bytes(
                    manifest_path, payloads, "update"
                )
                update_sha = _sha256_bytes(update_data)
                factory_sha = _sha256_bytes(factory_data)
                _verify_ed25519_signature(
                    public_key,
                    _canonical_ota_message(manifest.data, len(update_data), update_sha),
                    ota_signature,
                    "OTA",
                )
                ota_verified = True
                _verify_ed25519_signature(
                    public_key,
                    _canonical_bundle_message(
                        manifest.data,
                        len(update_data),
                        update_sha,
                        len(factory_data),
                        factory_sha,
                    ),
                    bundle_signature,
                    "bundle",
                )
                bundle_verified = True
        proof = DCENTAxePackageProof(
            manifest=manifest,
            factory_flash_map_verified=flash_map_verified,
            ota_signature_verified=ota_verified,
            bundle_signature_verified=bundle_verified,
            public_key_source=public_key_source,
        )
    except (OSError, ValueError) as exc:
        return False, str(exc), None

    suffix = "factoryFlashMap verified" if flash_map_verified else "no factoryFlashMap present"
    if proof.ota_signature_verified and proof.bundle_signature_verified:
        suffix += f"; signatures verified via {proof.public_key_source}"
    elif manifest.data.get("otaSignature") or manifest.data.get("signature"):
        suffix += "; signatures present but public key not configured"
    return True, f"{msg}; {suffix}", proof


# Loud, non-suppressible warning the CALLER must print whenever the
# `--accept-unsigned-esp-lab-only` override is engaged. The override only
# rescues the *no discoverable manifest* (raw/stock bin) case; a manifest that
# is present but invalid/tampered ALWAYS fails closed.
ESP_UNSIGNED_LAB_ONLY_WARNING = (
    "UNSIGNED/UNVERIFIED ESP IMAGE — LAB ONLY: this ESP application image has no "
    "verified companion signed DCENT_axe manifest. Signature provenance is NOT "
    "proven; a renamed, modified, or third-party image cannot be told apart from "
    "an official one. Proceed only on a bench unit you physically control."
)


@dataclass(frozen=True)
class EspFlashManifestGate:
    """Decision returned by :func:`validate_dcentaxe_esp_flash`.

    ``ok`` — proceed (verified signed manifest, OR an explicit lab override).
    ``lab_override_used`` — proceeding only because
    ``accept_unsigned_esp_lab_only`` was set; the caller MUST print
    :data:`ESP_UNSIGNED_LAB_ONLY_WARNING` (non-suppressible) and confirm.
    """

    ok: bool
    detail: str
    manifest_verified: bool
    lab_override_used: bool
    manifest_path: Path | None = None
    manifest: DCENTAxeManifest | None = None


def discover_dcentaxe_manifest_for_image(firmware_path: str | Path) -> Path | None:
    """Discover a companion DCENT_axe manifest for an ESP application image.

    CONTENT-triggered (not purely filename-suffix driven), which is what closes
    the rename-to-bypass fail-open:

      1. The canonical suffix candidate (``-factory.bin`` / ``-update.bin`` ->
         ``-manifest.json``) when it exists.
      2. A directory scan for any ``*-manifest.json`` whose ``payloads`` list
         references THIS image by basename. So a co-located signed bundle is
         still found even if the image was renamed, while an image renamed AWAY
         from every manifest resolves to ``None`` and the caller fails closed.
    """
    firmware_path = Path(firmware_path)
    candidate = candidate_dcentaxe_manifest_path(firmware_path)
    if candidate is not None and candidate.exists():
        return candidate

    parent = firmware_path.parent
    target_name = firmware_path.name
    try:
        manifests = sorted(parent.glob("*-manifest.json"))
    except OSError:
        return None
    for manifest_path in manifests:
        try:
            raw = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if not isinstance(raw, dict):
            continue
        for entry in raw.get("payloads", []) or []:
            if not isinstance(entry, dict):
                continue
            entry_path = entry.get("path")
            if isinstance(entry_path, str) and Path(entry_path).name == target_name:
                return manifest_path
    return None


def validate_dcentaxe_esp_flash(
    firmware_path: str | Path,
    *,
    required_payload_name: str,
    accept_unsigned_esp_lab_only: bool = False,
    expected_board_target: str | None = None,
    expected_device_model: str | None = None,
) -> EspFlashManifestGate:
    """Single fail-closed gate for flashing a DCENT_axe ESP application image.

    Shared by the USB-serial CLI (``dcent flash --serial``), the OTA CLI
    (``dcent ota update``), the OTA transport, and the TUI axe wrappers so all
    enforce the SAME signed-companion-manifest requirement.

    SECURITY CONTRACT (closes the rename-to-bypass fail-open): any ESP
    application image (classified upstream by the 0xE9 ESP magic byte /
    esp32_bin inspection — NOT by filename suffix) REQUIRES a discoverable +
    Ed25519-verified companion signed DCENT_axe manifest. Because discovery is
    content-triggered (see :func:`discover_dcentaxe_manifest_for_image`) and the
    signature binds board/model/size/sha256, renaming the official image does
    NOT bypass the check.

    ``required_payload_name`` is ``"factory"`` for first-flash/USB and
    ``"update"`` for OTA.

    When no verified signed manifest is found the gate REFUSES, UNLESS
    ``accept_unsigned_esp_lab_only`` is set — then it returns ``ok=True,
    lab_override_used=True`` and the CALLER MUST print
    :data:`ESP_UNSIGNED_LAB_ONLY_WARNING` and confirm. The override ONLY rescues
    the no-discoverable-manifest (generic raw/stock AxeOS bin) case; a manifest
    that is present but invalid/tampered always fails closed.
    """
    firmware_path = Path(firmware_path)
    manifest_path = discover_dcentaxe_manifest_for_image(firmware_path)
    if manifest_path is None:
        if accept_unsigned_esp_lab_only:
            return EspFlashManifestGate(
                ok=True,
                detail=ESP_UNSIGNED_LAB_ONLY_WARNING,
                manifest_verified=False,
                lab_override_used=True,
            )
        return EspFlashManifestGate(
            ok=False,
            detail=(
                "DCENT_axe ESP image requires companion signed manifest "
                f"({firmware_path.stem}-manifest.json) with a verified Ed25519 "
                "signature; refusing to flash an unsigned/unverified ESP image. "
                "Re-run with --accept-unsigned-esp-lab-only to override on a "
                "bench unit you control."
            ),
            manifest_verified=False,
            lab_override_used=False,
        )

    valid, msg, proof = validate_dcentaxe_package_proof(
        manifest_path,
        selected_payload_path=firmware_path,
        required_payload_name=required_payload_name,
        expected_board_target=expected_board_target,
        expected_device_model=expected_device_model,
        require_payload_files=True,
        require_factory_flash_map=True,
        require_signatures=True,
    )
    if not valid or proof is None:
        # A PRESENT-but-invalid manifest is a tamper/misconfig signal (bad
        # signature, sha/size mismatch, or no public key configured), NOT a raw
        # stock bin — so the lab override does NOT rescue it; it always fails
        # closed. The no-key case is resolved by setting DCENT_OTA_PUBLIC_KEY_HEX
        # or baking DEFAULT_ESP_OTA_PUBKEY_HEX.
        return EspFlashManifestGate(
            ok=False,
            detail=f"Invalid DCENT_axe {required_payload_name} manifest: {msg}",
            manifest_verified=False,
            lab_override_used=False,
            manifest_path=manifest_path,
        )

    manifest = proof.manifest
    return EspFlashManifestGate(
        ok=True,
        detail=f"{msg}; boardTarget={manifest.board_target}; deviceModel={manifest.device_model}",
        manifest_verified=True,
        lab_override_used=False,
        manifest_path=manifest_path,
        manifest=manifest,
    )


def resolve_esp_app_max_size(
    path: str | Path,
    *,
    ota_slot_size: int | None = None,
) -> int:
    """Resolve the dynamic maximum ESP32 app image size.

    Priority:
      1. Explicit ``ota_slot_size`` (e.g. queried from live device partition table).
      2. Companion ``*-manifest.json`` ``ota.slotSize`` (supports 4 MB/6 MB slots on
         16 MB N16R8 boards instead of hardcoding 3 MB).
      3. Fallback :data:`MAX_APP_SIZE` (3 MB) when no partition metadata is available.
    """
    if (
        ota_slot_size is not None
        and not isinstance(ota_slot_size, bool)
        and isinstance(ota_slot_size, int)
        and MIN_FIRMWARE_SIZE <= ota_slot_size <= MAX_MERGED_SIZE
    ):
        return ota_slot_size
    manifest_path = discover_dcentaxe_manifest_for_image(path)
    if manifest_path is not None and manifest_path.is_file():
        try:
            raw = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            raw = None
        if isinstance(raw, dict):
            ota = raw.get("ota")
            if isinstance(ota, dict):
                slot_size = ota.get("slotSize")
                if (
                    not isinstance(slot_size, bool)
                    and isinstance(slot_size, int)
                    and MIN_FIRMWARE_SIZE <= slot_size <= MAX_MERGED_SIZE
                ):
                    return slot_size
    return MAX_APP_SIZE


def validate_esp32_binary(
    path: str | Path,
    *,
    ota_slot_size: int | None = None,
) -> tuple[bool, str]:
    """Validate an ESP32 firmware binary file.

    Supports both app-only images (.bin bounded by dynamic OTA partition size)
    and merged full-flash images (from espflash save-image --merge, at 4/8/16/32 MB).

    Returns:
        (valid, message) — True + info string if valid, False + error string if not.
    """
    path = Path(path)

    if not path.exists():
        return False, f"File not found: {path}"

    if not path.is_file():
        return False, f"Not a file: {path}"

    size = path.stat().st_size
    merged = is_merged_image(size)
    dcentaxe_factory = _has_dcentaxe_factory_manifest(path)

    if size < MIN_FIRMWARE_SIZE:
        return False, f"File too small: {size} bytes (min {MIN_FIRMWARE_SIZE})"

    max_size = (
        MAX_MERGED_SIZE
        if (merged or dcentaxe_factory)
        else resolve_esp_app_max_size(path, ota_slot_size=ota_slot_size)
    )
    if size > max_size:
        return False, f"File too large: {size} bytes (max {max_size})"

    try:
        with open(path, "rb") as f:
            header = f.read(24)
    except OSError as e:
        return False, f"Cannot read file: {e}"

    if len(header) < 24:
        return False, f"File too short to contain ESP32 header ({len(header)} bytes)"

    # Byte 0: magic
    magic = header[0]
    if magic != ESP_IMAGE_MAGIC:
        return False, f"Invalid magic byte: 0x{magic:02X} (expected 0x{ESP_IMAGE_MAGIC:02X})"

    # Byte 1: segment count
    segment_count = header[1]
    if segment_count < 1 or segment_count > 16:
        return False, f"Invalid segment count: {segment_count} (expected 1-16)"

    # Bytes 12-13: chip ID (for ESP-IDF v2+ images)
    # The chip ID location depends on image format version.
    # In ESP-IDF bootloader images, chip_id is at offset 12 (2 bytes, little-endian).
    chip_id = struct.unpack_from("<H", header, 12)[0]

    chip_name = ESP32_CHIP_IDS.get(chip_id, f"unknown (0x{chip_id:04X})")

    if dcentaxe_factory:
        img_type = "DCENT_axe factory flash image"
    else:
        img_type = "merged flash image" if merged else "app image"
    size_str = f"{size // (1024*1024)}MB" if merged else f"{size} bytes"

    # We accept ESP32-S3 (BitAxe) but also allow others with a warning
    if chip_id == 0x0009:
        return True, f"Valid ESP32-S3 {img_type}: {size_str}, {segment_count} segments"
    elif chip_id in ESP32_CHIP_IDS:
        return True, f"Valid {chip_name} {img_type}: {size_str}, {segment_count} segments (note: not ESP32-S3)"
    else:
        # Unknown chip ID — might be a different image format, warn but don't reject
        return True, f"Firmware appears valid: {size_str}, {segment_count} segments, chip ID 0x{chip_id:04X}"
