# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Read-only device trust-anchor observation and OTA lineage detection (WP-36).

Distinguishes the three cryptographic key identifiers explicitly so they are
never conflated:
  1. Raw 32-byte Ed25519 public key hex (``131d0f08...`` vs ``26985575...``).
  2. SPKI DER SHA-256 digest.
  3. Exact PEM file bytes SHA-256 digest (``sha256sum /etc/dcentos/release_ed25519.pub``).

Device sysupgrade verifies OTA packages against ``/etc/dcentos/release_ed25519.pub``.
A device anchored on the historical June 2026 key (``26985575``) cannot OTA-admit
a Drop-1 / 0.11.0 package signed by ``131d0f08`` without an SD/first-install
reinstall. Generic ``--accept-risk`` NEVER waives a lineage mismatch, and even
with the named severe override ``--accept-lineage-mismatch``, verification
output remains factual (the installed device anchor is unchanged).
"""

from __future__ import annotations

import base64
import hashlib
import re
from dataclasses import dataclass
from typing import Any, Awaitable, Callable

from dcent_toolbox.core.release_trust import (
    CURRENT_RELEASE_PUBKEY_DER_SHA256,
    CURRENT_RELEASE_PUBKEY_HEX,
    CURRENT_RELEASE_PUBKEY_PEM_SHA256,
    DEVICE_ANCHOR_PUBKEY_HEXES,
    HISTORICAL_XIL_PUBKEY_DER_SHA256,
    HISTORICAL_XIL_PUBKEY_HEX,
    HISTORICAL_XIL_PUBKEY_PEM_SHA256,
)

DEVICE_ANCHOR_PATH = "/etc/dcentos/release_ed25519.pub"
ACCEPT_LINEAGE_MISMATCH_FLAG = "--accept-lineage-mismatch"

LINEAGE_CURRENT = "dcent-drop1-0110"
LINEAGE_LEGACY_2698 = "historical-xil-202606"
LINEAGE_FOREIGN = "foreign"
LINEAGE_MALFORMED = "malformed"
LINEAGE_MISSING = "missing"
LINEAGE_UNKNOWN = "unknown"

# ASN.1 SubjectPublicKeyInfo prefix for a 32-byte Ed25519 public key (RFC 8410).
_ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_PEM_BLOCK_RE = re.compile(
    rb"-----BEGIN PUBLIC KEY-----\r?\n([A-Za-z0-9+/=\r\n]+)-----END PUBLIC KEY-----\r?\n?"
)

_REINSTALL_GUIDANCE_2698_TO_131D = (
    "This device is anchored on the historical June 2026 Xilinx key (26985575) and its "
    "installed sysupgrade cannot verify Drop-1 / v0.11.0 OTA packages signed by the "
    "current RK-BETA-1 key (131d0f08). Follow UPGRADE-0.9-TO-0.11.md / RECOVERY.md to "
    "back up your configuration and reinstall via signed SD/first-install media."
)

_REINSTALL_GUIDANCE_131D_TO_2698 = (
    "This device is anchored on the current RK-BETA-1 key (131d0f08), while the selected "
    "package is signed by the verify-only historical June 2026 key (26985575). On-device "
    "sysupgrade will reject a 26985575-signed package. Use an official 131d0f08-signed "
    "v0.11.0 release package instead."
)

_REINSTALL_GUIDANCE_GENERIC = (
    "The device's /etc/dcentos/release_ed25519.pub trust anchor does not match the "
    "authenticated package signer. Verify device provenance and use signed SD/first-install "
    "recovery media (RECOVERY.md) rather than forcing an incompatible OTA."
)


def ed25519_spki_der_from_raw_hex(raw_hex: str) -> bytes:
    """Build canonical RFC 8410 SPKI DER bytes for a 32-byte Ed25519 public key."""
    norm = raw_hex.strip().lower()
    if not _HEX64_RE.fullmatch(norm):
        raise ValueError(f"invalid 32-byte Ed25519 public key hex: {raw_hex!r}")
    return _ED25519_SPKI_PREFIX + bytes.fromhex(norm)


def ed25519_pem_from_raw_hex(raw_hex: str) -> bytes:
    """Build canonical PEM bytes (LF newline) for a 32-byte Ed25519 public key."""
    der = ed25519_spki_der_from_raw_hex(raw_hex)
    b64 = base64.b64encode(der).decode("ascii")
    return f"-----BEGIN PUBLIC KEY-----\n{b64}\n-----END PUBLIC KEY-----\n".encode("ascii")


def lineage_for_pubkey_hex(pubkey_hex: str | None) -> str:
    """Map a 32-byte raw Ed25519 hex key to its registered DCENT_OS lineage."""
    if not isinstance(pubkey_hex, str) or not _HEX64_RE.fullmatch(pubkey_hex.strip().lower()):
        return LINEAGE_UNKNOWN
    norm = pubkey_hex.strip().lower()
    if norm == CURRENT_RELEASE_PUBKEY_HEX:
        return LINEAGE_CURRENT
    if norm == HISTORICAL_XIL_PUBKEY_HEX:
        return LINEAGE_LEGACY_2698
    return LINEAGE_FOREIGN


def _decode_anchor_bytes(raw_bytes: bytes) -> tuple[str | None, str | None, str | None]:
    """Return ``(pubkey_hex, der_sha256, error)`` from raw PEM or raw-hex anchor bytes."""
    stripped = raw_bytes.strip()
    if not stripped:
        return None, None, "empty device anchor file"
    pem_match = _PEM_BLOCK_RE.fullmatch(stripped)
    if pem_match:
        b64_body = re.sub(rb"\s+", b"", pem_match.group(1))
        try:
            der = base64.b64decode(b64_body, validate=True)
        except (ValueError, base64.binascii.Error) as exc:
            return None, None, f"malformed PEM base64 in device anchor: {exc}"
        if len(der) != len(_ED25519_SPKI_PREFIX) + 32 or not der.startswith(_ED25519_SPKI_PREFIX):
            return None, None, "device anchor PEM is not an Ed25519 SubjectPublicKeyInfo public key"
        raw_key = der[len(_ED25519_SPKI_PREFIX):]
        return raw_key.hex(), hashlib.sha256(der).hexdigest(), None
    try:
        as_text = stripped.decode("ascii").lower()
    except UnicodeDecodeError:
        return None, None, "device anchor is neither valid PEM nor lowercase hex"
    if _HEX64_RE.fullmatch(as_text):
        der = ed25519_spki_der_from_raw_hex(as_text)
        return as_text, hashlib.sha256(der).hexdigest(), None
    return None, None, "unrecognized device anchor format"


@dataclass(frozen=True)
class AnchorObservation:
    """Read-only observation of a target device's ``/etc/dcentos/release_ed25519.pub``."""

    present: bool
    lineage: str
    recognized: bool
    pem_sha256: str | None = None
    der_sha256: str | None = None
    pubkey_hex: str | None = None
    anchor_path: str = DEVICE_ANCHOR_PATH
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "anchor_path": self.anchor_path,
            "present": self.present,
            "lineage": self.lineage,
            "recognized": self.recognized,
            "pem_sha256": self.pem_sha256,
            "der_sha256": self.der_sha256,
            "pubkey_hex": self.pubkey_hex,
            "error": self.error,
        }


def classify_device_anchor(
    pem_bytes: bytes | str | None = None,
    *,
    pem_sha256: str | None = None,
    anchor_path: str = DEVICE_ANCHOR_PATH,
) -> AnchorObservation:
    """Classify an observed device anchor by exact PEM SHA-256 and parsed key bytes.

    Never infers lineage from firmware version strings or filenames.
    """
    if pem_bytes is not None:
        raw = pem_bytes.encode("utf-8") if isinstance(pem_bytes, str) else bytes(pem_bytes)
        if not raw.strip():
            return AnchorObservation(
                present=False,
                lineage=LINEAGE_MISSING,
                recognized=False,
                anchor_path=anchor_path,
                error="device trust anchor file is missing or empty",
            )
        observed_pem_sha = hashlib.sha256(raw).hexdigest()
        pubkey_hex, der_sha, parse_err = _decode_anchor_bytes(raw)
        if parse_err is not None or pubkey_hex is None:
            return AnchorObservation(
                present=True,
                lineage=LINEAGE_MALFORMED,
                recognized=False,
                pem_sha256=observed_pem_sha,
                anchor_path=anchor_path,
                error=parse_err or "malformed device trust anchor",
            )
        lineage = lineage_for_pubkey_hex(pubkey_hex)
        return AnchorObservation(
            present=True,
            lineage=lineage,
            recognized=lineage in (LINEAGE_CURRENT, LINEAGE_LEGACY_2698),
            pem_sha256=observed_pem_sha,
            der_sha256=der_sha,
            pubkey_hex=pubkey_hex,
            anchor_path=anchor_path,
        )

    if pem_sha256 is not None:
        norm = pem_sha256.strip().lower()
        if not norm:
            return AnchorObservation(
                present=False,
                lineage=LINEAGE_MISSING,
                recognized=False,
                anchor_path=anchor_path,
                error="device trust anchor SHA-256 is empty",
            )
        if not _HEX64_RE.fullmatch(norm):
            return AnchorObservation(
                present=True,
                lineage=LINEAGE_MALFORMED,
                recognized=False,
                pem_sha256=norm,
                anchor_path=anchor_path,
                error=f"malformed device anchor SHA-256: {pem_sha256!r}",
            )
        if norm == CURRENT_RELEASE_PUBKEY_PEM_SHA256:
            return AnchorObservation(
                present=True,
                lineage=LINEAGE_CURRENT,
                recognized=True,
                pem_sha256=norm,
                der_sha256=CURRENT_RELEASE_PUBKEY_DER_SHA256,
                pubkey_hex=CURRENT_RELEASE_PUBKEY_HEX,
                anchor_path=anchor_path,
            )
        if norm == HISTORICAL_XIL_PUBKEY_PEM_SHA256:
            return AnchorObservation(
                present=True,
                lineage=LINEAGE_LEGACY_2698,
                recognized=True,
                pem_sha256=norm,
                der_sha256=HISTORICAL_XIL_PUBKEY_DER_SHA256,
                pubkey_hex=HISTORICAL_XIL_PUBKEY_HEX,
                anchor_path=anchor_path,
            )
        return AnchorObservation(
            present=True,
            lineage=LINEAGE_FOREIGN,
            recognized=False,
            pem_sha256=norm,
            anchor_path=anchor_path,
            error="observed PEM SHA-256 does not match any registered DCENT_OS device anchor",
        )

    return AnchorObservation(
        present=False,
        lineage=LINEAGE_MISSING,
        recognized=False,
        anchor_path=anchor_path,
        error="device trust anchor not observed",
    )


@dataclass(frozen=True)
class LineageAssessment:
    """Comparison of an observed device trust anchor against an authenticated package signer."""

    compatible: bool
    device_will_admit: bool
    status: str
    device_observation: AnchorObservation
    package_signer_hex: str | None
    package_lineage: str
    warning: str
    reinstall_guidance: str
    requires_named_override: bool
    override_flag: str = ACCEPT_LINEAGE_MISMATCH_FLAG
    override_accepted: bool = False
    can_proceed: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "compatible": self.compatible,
            "device_will_admit": self.device_will_admit,
            "status": self.status,
            "device_observation": self.device_observation.to_dict(),
            "package_signer_hex": self.package_signer_hex,
            "package_lineage": self.package_lineage,
            "warning": self.warning,
            "reinstall_guidance": self.reinstall_guidance,
            "requires_named_override": self.requires_named_override,
            "override_flag": self.override_flag,
            "override_accepted": self.override_accepted,
            "can_proceed": self.can_proceed,
        }


def assess_upgrade_lineage(
    device_anchor: AnchorObservation,
    *,
    package_signer_hex: str | None,
    package_signature_valid: bool = True,
    accept_lineage_mismatch: bool = False,
) -> LineageAssessment:
    """Assess whether an observed device anchor can admit a package signer.

    Invariants:
    - Invalid package signatures are NEVER satisfied by ``accept_lineage_mismatch``.
    - A matched ``131d0f08`` anchor + ``131d0f08`` signer is compatible without override.
    - Any mismatch (``2698`` device vs ``131d`` package, ``131d`` device vs ``2698``
      package, foreign/missing/malformed anchor) reports ``compatible=False``,
      ``device_will_admit=False``, explicit reinstall guidance, and requires the
      named severe override ``--accept-lineage-mismatch`` to proceed (while keeping
      factual ``compatible=False`` and ``device_will_admit=False``!).
    """
    norm_signer = (
        package_signer_hex.strip().lower()
        if isinstance(package_signer_hex, str) and _HEX64_RE.fullmatch(package_signer_hex.strip().lower())
        else None
    )
    pkg_lineage = lineage_for_pubkey_hex(norm_signer)

    if not package_signature_valid or norm_signer is None:
        return LineageAssessment(
            compatible=False,
            device_will_admit=False,
            status="unverified_package",
            device_observation=device_anchor,
            package_signer_hex=norm_signer,
            package_lineage=pkg_lineage,
            warning=(
                "Package signature did not verify against any trusted DCENT_OS release key; "
                "lineage override cannot validate an invalid signature."
            ),
            reinstall_guidance="Re-download an officially signed release package and verify its .sig companion.",
            requires_named_override=False,
            override_accepted=False,
            can_proceed=False,
        )

    if not device_anchor.present or device_anchor.lineage == LINEAGE_MISSING:
        return LineageAssessment(
            compatible=False,
            device_will_admit=False,
            status="missing_device_anchor",
            device_observation=device_anchor,
            package_signer_hex=norm_signer,
            package_lineage=pkg_lineage,
            warning=(
                f"Device trust anchor {device_anchor.anchor_path} is missing or unreadable; "
                "cannot confirm on-device sysupgrade admission."
            ),
            reinstall_guidance=_REINSTALL_GUIDANCE_GENERIC,
            requires_named_override=True,
            override_accepted=bool(accept_lineage_mismatch),
            can_proceed=bool(accept_lineage_mismatch),
        )

    if device_anchor.lineage == LINEAGE_MALFORMED:
        return LineageAssessment(
            compatible=False,
            device_will_admit=False,
            status="malformed_device_anchor",
            device_observation=device_anchor,
            package_signer_hex=norm_signer,
            package_lineage=pkg_lineage,
            warning=(
                f"Device trust anchor {device_anchor.anchor_path} is malformed "
                f"({device_anchor.error}); on-device sysupgrade cannot verify OTA signatures."
            ),
            reinstall_guidance=_REINSTALL_GUIDANCE_GENERIC,
            requires_named_override=True,
            override_accepted=bool(accept_lineage_mismatch),
            can_proceed=bool(accept_lineage_mismatch),
        )

    if device_anchor.lineage == LINEAGE_FOREIGN or device_anchor.pubkey_hex is None:
        return LineageAssessment(
            compatible=False,
            device_will_admit=False,
            status="foreign_device_anchor",
            device_observation=device_anchor,
            package_signer_hex=norm_signer,
            package_lineage=pkg_lineage,
            warning=(
                f"Device anchor (pem_sha256={device_anchor.pem_sha256}) is not a registered "
                f"DCENT_OS release key and does not match package signer {norm_signer[:8]}."
            ),
            reinstall_guidance=_REINSTALL_GUIDANCE_GENERIC,
            requires_named_override=True,
            override_accepted=bool(accept_lineage_mismatch),
            can_proceed=bool(accept_lineage_mismatch),
        )

    if device_anchor.pubkey_hex == norm_signer:
        in_device_anchors = norm_signer in DEVICE_ANCHOR_PUBKEY_HEXES
        if in_device_anchors:
            return LineageAssessment(
                compatible=True,
                device_will_admit=True,
                status="matched",
                device_observation=device_anchor,
                package_signer_hex=norm_signer,
                package_lineage=pkg_lineage,
                warning="",
                reinstall_guidance="",
                requires_named_override=False,
                override_accepted=False,
                can_proceed=True,
            )
        # Both device and package use the historical 2698 verify-only legacy key.
        return LineageAssessment(
            compatible=True,
            device_will_admit=True,
            status="matched_legacy_2698",
            device_observation=device_anchor,
            package_signer_hex=norm_signer,
            package_lineage=pkg_lineage,
            warning=(
                "Both the device anchor and package belong to the historical June 2026 "
                "(26985575) verify-only legacy lineage. Moving to DCENT_OS v0.11.0 (131d0f08) "
                "requires an SD/first-install reinstall."
            ),
            reinstall_guidance=_REINSTALL_GUIDANCE_2698_TO_131D,
            requires_named_override=False,
            override_accepted=False,
            can_proceed=True,
        )

    if device_anchor.lineage == LINEAGE_LEGACY_2698 and pkg_lineage == LINEAGE_CURRENT:
        return LineageAssessment(
            compatible=False,
            device_will_admit=False,
            status="legacy_device_current_package",
            device_observation=device_anchor,
            package_signer_hex=norm_signer,
            package_lineage=pkg_lineage,
            warning=(
                "Lineage mismatch: device carries historical June 2026 anchor 26985575 "
                f"(pem_sha256={device_anchor.pem_sha256}) but package is signed by current "
                f"RK-BETA-1 key {norm_signer[:8]}. On-device sysupgrade will refuse this OTA."
            ),
            reinstall_guidance=_REINSTALL_GUIDANCE_2698_TO_131D,
            requires_named_override=True,
            override_accepted=bool(accept_lineage_mismatch),
            can_proceed=bool(accept_lineage_mismatch),
        )

    if device_anchor.lineage == LINEAGE_CURRENT and pkg_lineage == LINEAGE_LEGACY_2698:
        return LineageAssessment(
            compatible=False,
            device_will_admit=False,
            status="current_device_legacy_package",
            device_observation=device_anchor,
            package_signer_hex=norm_signer,
            package_lineage=pkg_lineage,
            warning=(
                "Lineage mismatch: device carries current RK-BETA-1 anchor 131d0f08 "
                f"(pem_sha256={device_anchor.pem_sha256}) but package is signed by legacy "
                f"verify-only key {norm_signer[:8]}. On-device sysupgrade will refuse this OTA."
            ),
            reinstall_guidance=_REINSTALL_GUIDANCE_131D_TO_2698,
            requires_named_override=True,
            override_accepted=bool(accept_lineage_mismatch),
            can_proceed=bool(accept_lineage_mismatch),
        )

    return LineageAssessment(
        compatible=False,
        device_will_admit=False,
        status="incompatible_lineage",
        device_observation=device_anchor,
        package_signer_hex=norm_signer,
        package_lineage=pkg_lineage,
        warning=(
            f"Lineage mismatch: device anchor {device_anchor.pubkey_hex[:8]} differs from "
            f"package signer {norm_signer[:8]}."
        ),
        reinstall_guidance=_REINSTALL_GUIDANCE_GENERIC,
        requires_named_override=True,
        override_accepted=bool(accept_lineage_mismatch),
        can_proceed=bool(accept_lineage_mismatch),
    )


async def observe_device_anchor_over_ssh(
    ip: str,
    user: str,
    password: str,
    *,
    ssh_fn: Callable[..., Awaitable[str | None]] | None = None,
    timeout: float = 5.0,
) -> AnchorObservation:
    """Read ``/etc/dcentos/release_ed25519.pub`` read-only from a target over SSH."""
    if ssh_fn is None:
        from dcent_toolbox.transport.ssh import ssh_command as _ssh_command
        ssh_fn = _ssh_command
    pem_text = await ssh_fn(ip, user, password, f"cat {DEVICE_ANCHOR_PATH} 2>/dev/null", timeout=timeout)
    if pem_text and pem_text.strip():
        return classify_device_anchor(pem_text.encode("utf-8"))
    sha_out = await ssh_fn(
        ip, user, password,
        f"sha256sum {DEVICE_ANCHOR_PATH} 2>/dev/null | awk '{{print $1}}'",
        timeout=timeout,
    )
    if sha_out and sha_out.strip():
        return classify_device_anchor(pem_sha256=sha_out.strip().split()[0])
    return classify_device_anchor(None)
