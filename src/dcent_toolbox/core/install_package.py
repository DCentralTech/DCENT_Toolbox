# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Firmware package loading and validation.

Supports three input formats:
  1. .dcent package (tar.gz with manifest.json + optional Ed25519 signature)
  2. Loose directory with rootfs.squashfs + optional kernel.bin/fpga.bin
  3. Single rootfs.squashfs file

Package format (.dcent):
    dcentos-v0.3.0-s9.dcent (tar.gz)
    ├── manifest.json          # version, model, checksums, optional "signature" field
    ├── rootfs.squashfs        # 12-16 MB
    ├── kernel.bin             # optional (BraiinsOS 4.4 kernel)
    └── fpga.bin               # optional (s9io bitstream)

Signature verification:
    manifest.json may contain an Ed25519 "signature" field (hex-encoded).
    The signature covers the SHA256 of the concatenation of all file checksums
    (sorted by key), signed by D-Central's release key. Unsigned packages still
    load as local artifacts, but supported destructive persistent install routes
    refuse them unless an explicit lab-only unsigned override is present.

SEC-2 (2026-06-02) — pinned release public key:
    The trusted D-Central release Ed25519 public key is PINNED in this
    module (:data:`DEFAULT_RELEASE_PUBKEY_HEX`) so package signature
    verification proves provenance out-of-the-box, with no env setup. The
    key-resolution order is:
      1. ``DCENT_RELEASE_PUBKEY_HEX`` env (raw hex)         — override
      2. ``DCENT_RELEASE_PUBKEY_FILE`` env (hex or PEM)     — override
      3. :data:`DEFAULT_RELEASE_PUBKEY_HEX` baked-in pin    — default
    A package may bundle a *self-certifying* ``release_ed25519.pub`` and a
    ``MANIFEST.sig`` signed by that key. When a trusted key is in effect we
    REJECT any package whose embedded key differs from it (a tampered
    package cannot certify itself). The unsigned-lab override paths
    (``DCENT_ALLOW_UNSIGNED_INSTALL`` / ``DCENT_ALLOW_UNSIGNED_SYSUPGRADE``,
    enforced in the planner) are unaffected — they govern whether an
    *unsigned* package may proceed, which is orthogonal to the pin.
"""

from __future__ import annotations

import hashlib
import io
import os
import tarfile
from dataclasses import dataclass, field
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives import serialization

from dcent_toolbox.core.artifact_contract import (
    ArtifactInspectionError,
    MAX_MANIFEST_BYTES,
    NonInstallableArtifactError,
    SYSUPGRADE_AUTHORITY_PROFILE,
    SYSUPGRADE_UNSIGNED_LAB_PROFILE,
    inspect_archive_contract_bytes,
    inspect_directory_contract,
    install_rejection,
    parse_manifest_json,
)
from dcent_toolbox.core.image_posture import release_image_posture


# ---------------------------------------------------------------------------
# SEC-2: pinned D-Central release public key
# ---------------------------------------------------------------------------
#
# Raw 32-byte Ed25519 public key, hex-encoded (64 hex chars). This is the
# trust anchor used by default when no DCENT_RELEASE_PUBKEY_* override is
# set, so a freshly-installed toolbox verifies official package signatures
# without any operator configuration.
#
# Beta public-release Ed25519 key. An empty string disables the baked-in
# default (env override then becomes mandatory for signed packages).
DEFAULT_RELEASE_PUBKEY_HEX = (
    "26985575eae77d56c490ceeb9054af012eab5ae59119cd20eaa70dd7e722df83"
)


def get_pinned_release_pubkey_hex() -> str:
    """Return the baked-in pinned release pubkey hex ("" if disabled)."""
    return DEFAULT_RELEASE_PUBKEY_HEX.strip().lower()


# SEC-PIN-1: the historical RFC/test-vector placeholder must never occupy the
# production trust slot. A release image must NOT confer production "signed"
# trust from it — anyone holding the placeholder private key could otherwise
# sign a package that clears the NAND-flash signature gates without the lab
# override. We track the placeholder explicitly so (a) `dcent audit self` FAILS
# if it ever reappears in the trust slot and (b) the release path refuses it.
PLACEHOLDER_RELEASE_PUBKEY_HEX = (
    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
)


def is_placeholder_release_pubkey(pubkey_hex: str) -> bool:
    """True if *pubkey_hex* is the shipped placeholder/dev pin (SEC-PIN-1)."""
    return (pubkey_hex or "").strip().lower() == PLACEHOLDER_RELEASE_PUBKEY_HEX


# Squashfs little-endian magic "hsqs" — used by S9 / am2 builds. We only
# accept LE because all Bitmain NAND targets are little-endian; a big-endian
# squashfs would carry b"sqsh" instead and is not a target we build for.
SQUASHFS_MAGIC = b"hsqs"

# uImage magic: 0x27051956 big-endian — used by am3-aml builds where the
# rootfs is a uImage-wrapped gzip CPIO ramdisk (per lab unit live RE: Bitmain
# Amlogic boots its rootfs as a uImage at mtd5 offset 0x05100000).
# Both formats are accepted; the toolbox post-detect routes the chosen
# format to the platform's actual install path.
UIMAGE_MAGIC = b"\x27\x05\x19\x56"

# Maximum reasonable sizes — per-board-family limits.
# S9 / am2 builds use squashfs rootfs (compressed) with a ~16 MB kernel
# (Bitmain stock is small). am3-aml builds use uImage CPIO rootfs (which
# embeds the kernel internally) with a ~24 MB rootfs and a ~20 MB kernel
# (Amlogic kernel is bigger than Zynq's). Pick the larger envelope and
# rely on the actual board-target install path to enforce real flash-
# partition size limits at write time.
MAX_ROOTFS_SIZE = 40 * 1024 * 1024   # 40 MB; matches AM3 rootfs-window policy (0x02800000)
MAX_KERNEL_SIZE = 24 * 1024 * 1024   # 24 MB (was 8 MB; Amlogic kernel is up to ~18 MB)
MAX_FPGA_SIZE = 4 * 1024 * 1024      # 4 MB (S9/am2 only — Amlogic has no FPGA)
MAX_SIGNATURE_SIZE = 4 * 1024
MAX_EMBEDDED_PUBKEY_SIZE = 8 * 1024
# The source archive is retained as an immutable install identity so planning,
# restore-proof binding, and the target writer all operate on identical bytes.
# This envelope covers every bounded payload plus tar metadata and compression
# overhead without permitting an unbounded local read.
MAX_INSTALL_ARCHIVE_SIZE = 96 * 1024 * 1024


def _decode_pubkey_bytes(data: bytes) -> bytes | None:
    """Decode 32 raw Ed25519 pubkey bytes from hex-text or PEM input.

    Accepts either an ASCII hex string (64 hex chars → 32 bytes) or a PEM
    SubjectPublicKeyInfo block wrapping an Ed25519 key. Returns the 32 raw
    bytes, or None if neither form decodes.
    """
    stripped = data.strip()
    try:
        raw = bytes.fromhex(stripped.decode("ascii"))
        if len(raw) == 32:
            return raw
    except (UnicodeDecodeError, ValueError):
        pass

    try:
        pubkey = serialization.load_pem_public_key(data)
        if isinstance(pubkey, Ed25519PublicKey):
            return pubkey.public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            )
    except Exception:
        return None

    return None


def _load_release_pubkey_bytes() -> bytes | None:
    """Load the trusted D-Central release public key.

    Resolution order (SEC-2): inline-hex env override → file env override →
    baked-in pinned default. Returns 32 raw Ed25519 bytes, or None if no
    trusted key could be resolved (e.g. a malformed env value and an empty
    baked-in pin).
    """
    pubkey_hex = os.environ.get("DCENT_RELEASE_PUBKEY_HEX", "").strip()
    if pubkey_hex:
        try:
            raw = bytes.fromhex(pubkey_hex)
        except ValueError:
            # An explicit but malformed override is a hard miss — do NOT
            # silently fall through to the pin, or a typo'd override would
            # mask itself. Returning None surfaces "no usable key".
            return None
        # Valid-hex-but-wrong-length is also a hard miss (matches the pinned
        # path below). Without this, a 24- or 33-byte override would slip
        # through and only blow up later as a confusing "signature INVALID"
        # from Ed25519PublicKey.from_public_bytes — surface "no usable key"
        # here instead.
        if len(raw) != 32:
            return None
        return raw

    pubkey_file = os.environ.get("DCENT_RELEASE_PUBKEY_FILE", "").strip()
    if pubkey_file:
        try:
            data = Path(pubkey_file).read_bytes()
        except OSError:
            return None
        return _decode_pubkey_bytes(data)

    # No env override → fall back to the baked-in pinned key (SEC-2).
    pinned = get_pinned_release_pubkey_hex()
    if pinned:
        # SEC-PIN-1: in a release image the placeholder/dev pin must NOT confer
        # production "signed" trust. Treat it as "no key configured" so signed
        # packages report UNVERIFIABLE and the executor's explicit lab override
        # is required before any NAND write. Since WS-A4 (2026-09-01) RELEASE
        # is the DEFAULT image posture (core/image_posture.py mirrors
        # scripts/lib/release_posture.sh), so the placeholder confers no trust
        # unless an explicit DEV/LAB opt-out (DCENT_DEV_IMAGE=1 /
        # DCENT_RELEASE_IMAGE=0) keeps the dev/bench convenience pin and the
        # verify path stays exercised end-to-end. An explicit env override
        # always wins (handled above), so a real production key set via env is
        # unaffected.
        if is_placeholder_release_pubkey(pinned) and release_image_posture():
            return None
        try:
            raw = bytes.fromhex(pinned)
            if len(raw) == 32:
                return raw
        except ValueError:
            return None
    return None


def _embedded_release_key_mismatch(
    embedded_pubkey: bytes | None,
    trusted_pubkey: bytes,
) -> str | None:
    """Reject a package-supplied key that differs from the authority pin."""

    if not embedded_pubkey:
        return None
    normalized = (
        embedded_pubkey
        if len(embedded_pubkey) == 32
        else _decode_pubkey_bytes(embedded_pubkey)
    )
    if normalized is None:
        return (
            "Package signature INVALID: embedded release key is malformed "
            "(not a 32-byte Ed25519 key)"
        )
    if normalized != trusted_pubkey:
        return (
            "Package signature INVALID: embedded release key does not "
            "match the pinned D-Central release key (self-certifying "
            "package rejected)"
        )
    return None


def verify_detached_release_signature(
    *,
    manifest_bytes: bytes,
    signature: bytes,
    embedded_pubkey: bytes | None,
) -> str | None:
    """Verify a detached signature against the configured D-Central pin.

    This is shared by install-package loading and local package inspection. A
    signature made by a key supplied only inside the package is not provenance.
    """

    trusted_pubkey = _load_release_pubkey_bytes()
    if not trusted_pubkey:
        return "Package signature UNVERIFIABLE: no release public key configured"

    mismatch = _embedded_release_key_mismatch(embedded_pubkey, trusted_pubkey)
    if mismatch:
        return mismatch

    try:
        Ed25519PublicKey.from_public_bytes(trusted_pubkey).verify(
            signature,
            manifest_bytes,
        )
    except Exception as exc:
        return f"Package signature INVALID: {exc}"
    return None


@dataclass
class PackageManifest:
    """Metadata from manifest.json."""
    schema: int = 0
    manifest_profile: str = ""
    product: str = ""
    version: str = ""
    status: str = ""
    model: str = ""
    build_date: str = ""
    package_type: str = ""
    maturity: str = ""
    installable: bool | None = None
    board_family: str = ""
    board: str = ""
    board_target: str = ""
    target_side_sysupgrade: bool | None = None
    toolbox_install_mode: str = ""
    toolbox_target_side_sysupgrade: bool | None = None
    # Optional PSU-configuration declaration (am2/XIL only today). Surfaced
    # by the am2-s19jpro sysupgrade package so the XIL install gate G5 can
    # confirm the operator's --psu-config={loki,override} matches the baked
    # /etc/dcentrald/xil_override.toml. "" / absent means the manifest did
    # not declare (G5 then applies its legacy 'loki' default).
    psu_config_mode: str = ""
    checksums: dict[str, str] = field(default_factory=dict)
    payload_paths: dict[str, str] = field(default_factory=dict)
    signature: str = ""  # Ed25519 hex signature over sorted checksums


@dataclass
class InstallPackage:
    """Validated firmware package ready for installation."""
    rootfs: bytes
    kernel: bytes | None = None
    fpga: bytes | None = None
    manifest: PackageManifest = field(default_factory=PackageManifest)
    manifest_bytes: bytes = b""
    manifest_sig: bytes | None = None
    # SEC-2: raw bytes of a self-certifying release pubkey bundled inside
    # the package (e.g. `release_ed25519.pub`), if any. When set, it MUST
    # match the trusted pinned/override key or the package is rejected.
    embedded_pubkey: bytes | None = None
    source_path: str = ""
    source_archive_bytes: bytes | None = field(default=None, repr=False)
    source_archive_sha256: str = ""
    # Set only by the archive loader after the exact unsigned-lab/v1 contract
    # has passed structural and payload verification. Callers cannot infer this
    # authority-sensitive state from a profile string alone.
    unsigned_lab_contract_validated: bool = False

    def verified_source_archive_bytes(self) -> bytes:
        """Return the immutable tar snapshot after revalidating its identity."""

        payload = self.source_archive_bytes
        if payload is None or not isinstance(payload, bytes) or not payload:
            raise ValueError("install package does not retain source archive bytes")
        if len(payload) > MAX_INSTALL_ARCHIVE_SIZE:
            raise ValueError("retained install package archive exceeds the size limit")
        actual = hashlib.sha256(payload).hexdigest()
        if not self.source_archive_sha256 or actual != self.source_archive_sha256:
            raise ValueError("retained install package archive identity mismatch")
        return payload

    @property
    def is_unsigned_lab_planning_package(self) -> bool:
        """Whether the exact verified lab contract may use the explicit override."""

        return (
            self.unsigned_lab_contract_validated
            and self.manifest.manifest_profile == SYSUPGRADE_UNSIGNED_LAB_PROFILE
            and self.manifest.product == "DCENT_OS"
            and self.manifest.package_type == "sysupgrade"
            and self.manifest.installable is True
            and self.manifest.maturity == "experimental"
            and self.manifest.status == "lab_unsigned"
            and self.signature_status == "unsigned"
            and self.manifest_sig is None
            and self.embedded_pubkey is None
        )

    @property
    def self_update_denied(self) -> bool:
        """Whether the manifest contract explicitly denies the self-update route.

        AM1-A Drop-1 route scoping (owner adjudication
        internal development notes
        Option A, ratified 2026-09-15): an am1-s9 package whose payload exceeds
        the live-sysupgrade window may still serve the stock FIRST-INSTALL
        route, but its MANIFEST carries ``toolbox.install_mode=
        first_install_only`` (with ``update_command`` null) — the typed,
        machine-checkable self-update denial. First-install consumers ACCEPT
        such a package; every self-update/update consumer (the planner's
        already-DCENT_OS sysupgrade route, the OTA rail) must REFUSE it.
        """

        return self.manifest.toolbox_install_mode == "first_install_only"

    @property
    def rootfs_sha256(self) -> str:
        return hashlib.sha256(self.rootfs).hexdigest()

    @property
    def kernel_sha256(self) -> str | None:
        if self.kernel is None:
            return None
        return hashlib.sha256(self.kernel).hexdigest()

    @property
    def fpga_sha256(self) -> str | None:
        if self.fpga is None:
            return None
        return hashlib.sha256(self.fpga).hexdigest()

    @staticmethod
    def load(path: str | Path) -> InstallPackage:
        """Load a firmware package from file or directory.

        Supports:
          - .dcent / .tar.gz file (tar archive with manifest)
          - Directory with rootfs.squashfs
          - Single .squashfs file
        """
        path = Path(path)

        if path.is_symlink():
            raise ValueError(f"Package input must not be a symlink: {path}")
        if path.is_dir():
            return _load_from_directory(path)
        # Content wins over a misleading raw suffix. A tar named .squashfs or
        # .img must retain its manifest contract and can never enter raw mode.
        elif path.is_file() and tarfile.is_tarfile(path):
            return _load_from_tar(path)
        elif path.suffix.lower() in (".dcent", ".gz", ".tgz", ".tar"):
            return _load_from_tar(path)
        elif path.suffix.lower() in (".squashfs", ".img"):
            return _load_single_rootfs(path)
        else:
            return _load_single_rootfs(path)

    def validate(self) -> list[str]:
        """Validate package contents. Returns list of error strings (empty = OK)."""
        errors = []

        if self.manifest.package_type and self.manifest.package_type != "sysupgrade":
            errors.append(
                "Install package type must be sysupgrade; "
                f"found {self.manifest.package_type}"
            )
        if self.manifest.installable is False:
            errors.append("Install package manifest explicitly declares installable false")
        if self.has_manifest and self.manifest.product != "DCENT_OS":
            errors.append(
                "Install package manifest product must be DCENT_OS; "
                f"found {self.manifest.product or '<missing>'}"
            )
        if (
            self.has_manifest
            and self.manifest.product == "DCENT_OS"
            and not self.manifest.package_type
        ):
            errors.append("DCENT_OS install manifest is missing package_type")
        if (
            self.has_manifest
            and self.manifest.product == "DCENT_OS"
            and self.manifest.package_type == "sysupgrade"
        ):
            is_unsigned_lab = (
                self.manifest.manifest_profile == SYSUPGRADE_UNSIGNED_LAB_PROFILE
            )
            if self.manifest.schema != 1:
                errors.append("DCENT_OS sysupgrade manifest must use schema 1")
            if self.manifest.manifest_profile not in {
                SYSUPGRADE_AUTHORITY_PROFILE,
                SYSUPGRADE_UNSIGNED_LAB_PROFILE,
            }:
                errors.append(
                    "DCENT_OS sysupgrade manifest lacks the supported authority profile"
                )
            if self.manifest.installable is not True:
                errors.append(
                    "DCENT_OS sysupgrade manifest must explicitly declare installable true"
                )
            if is_unsigned_lab and self.manifest.maturity != "experimental":
                errors.append(
                    "DCENT_OS unsigned-lab sysupgrade maturity must be experimental"
                )
            elif not is_unsigned_lab and self.manifest.maturity != "experimental":
                errors.append(
                    "DCENT_OS authority-v1 sysupgrade maturity must be experimental"
                )
            if not self.manifest.board_target:
                errors.append("DCENT_OS sysupgrade manifest is missing board_target")
            if not self.manifest.board:
                errors.append("DCENT_OS sysupgrade manifest is missing board")
            elif self.manifest.board != self.manifest.board_target:
                errors.append(
                    "DCENT_OS sysupgrade manifest board and board_target must match exactly"
                )
            if not self.manifest.version:
                errors.append("DCENT_OS sysupgrade manifest is missing version")
            if is_unsigned_lab:
                if self.manifest.status != "lab_unsigned":
                    errors.append(
                        "DCENT_OS unsigned-lab sysupgrade requires status=lab_unsigned"
                    )
                if self.is_signed or self.embedded_pubkey is not None:
                    errors.append(
                        "DCENT_OS unsigned-lab sysupgrade forbids signature/key material"
                    )
            elif self.manifest.manifest_profile == SYSUPGRADE_AUTHORITY_PROFILE:
                if self.manifest_sig is None or self.embedded_pubkey is None:
                    errors.append(
                        "DCENT_OS authority-v1 sysupgrade requires detached "
                        "MANIFEST.sig and embedded release key material"
                    )

        # Check rootfs magic. Two valid formats:
        #   SQUASHFS_MAGIC (b"hsqs") — S9 / am2 builds (squashfs rootfs).
        #   UIMAGE_MAGIC (0x27051956) — am3-aml builds (uImage-wrapped CPIO
        #   rootfs flashed to mtd5; matches Bitmain Amlogic boot expectation).
        if len(self.rootfs) < 4:
            errors.append(f"Rootfs too small: {len(self.rootfs)} bytes")
        elif self.rootfs[:4] != SQUASHFS_MAGIC and self.rootfs[:4] != UIMAGE_MAGIC:
            errors.append(
                f"Invalid rootfs magic: {self.rootfs[:4].hex()} "
                f"(expected {SQUASHFS_MAGIC.hex()} squashfs or "
                f"{UIMAGE_MAGIC.hex()} uImage)"
            )

        # Check sizes
        if len(self.rootfs) > MAX_ROOTFS_SIZE:
            errors.append(f"Rootfs too large: {len(self.rootfs)} bytes (max {MAX_ROOTFS_SIZE})")
        if self.kernel is not None and len(self.kernel) > MAX_KERNEL_SIZE:
            errors.append(f"Kernel too large: {len(self.kernel)} bytes (max {MAX_KERNEL_SIZE})")
        if self.fpga is not None and len(self.fpga) > MAX_FPGA_SIZE:
            errors.append(f"FPGA too large: {len(self.fpga)} bytes (max {MAX_FPGA_SIZE})")

        # Verify checksums from manifest
        if self.manifest.checksums:
            rootfs_sum = self.manifest.checksums.get("rootfs")
            if rootfs_sum and rootfs_sum != self.rootfs_sha256:
                errors.append(f"Rootfs SHA256 mismatch: manifest={rootfs_sum}, actual={self.rootfs_sha256}")
            kernel_sum = self.manifest.checksums.get("kernel")
            if kernel_sum and self.kernel and kernel_sum != self.kernel_sha256:
                errors.append(f"Kernel SHA256 mismatch: manifest={kernel_sum}, actual={self.kernel_sha256}")

        # Verify Ed25519 package signature (warning if unsigned, error if bad sig)
        sig_result = self._verify_signature()
        if sig_result:
            errors.append(sig_result)

        return errors

    @property
    def is_signed(self) -> bool:
        """Whether this package has an Ed25519 signature."""
        return bool(self.manifest.signature or self.manifest_sig)

    @property
    def signature_status(self) -> str:
        """Return 'signed', 'unsigned', 'invalid', or 'unverifiable'."""
        if not self.is_signed:
            return "unsigned"
        result = self._verify_signature()
        if result is None:
            return "signed"
        if result.startswith("Package signature UNVERIFIABLE"):
            return "unverifiable"
        return "invalid"

    def _embedded_key_mismatch(self, trusted_pubkey: bytes) -> str | None:
        """SEC-2: reject a self-certifying embedded key that isn't the pin.

        If the package bundles its own release pubkey (e.g.
        ``release_ed25519.pub``), it must equal the trusted pinned/override
        key. A package that ships its own key and signs with it is
        self-certifying — accepting it would defeat the whole point of a
        pinned trust anchor. Returns an error string on mismatch, else None.
        """
        return _embedded_release_key_mismatch(self.embedded_pubkey, trusted_pubkey)

    def _verify_signature(self) -> str | None:
        """Verify Ed25519 signature. Returns error string or None if OK/unsigned."""
        if not self.is_signed:
            return None  # Unsigned — allowed (community builds)

        if self.manifest_sig is not None:
            return verify_detached_release_signature(
                manifest_bytes=self.manifest_bytes,
                signature=self.manifest_sig,
                embedded_pubkey=self.embedded_pubkey,
            )

        pubkey_bytes = _load_release_pubkey_bytes()
        if not pubkey_bytes:
            return "Package signature UNVERIFIABLE: no release public key configured"

        # SEC-2: a self-certifying embedded key that isn't the trusted key
        # is rejected up-front, before we even check the signature math.
        mismatch = self._embedded_key_mismatch(pubkey_bytes)
        if mismatch:
            return mismatch

        try:
            sig_bytes = bytes.fromhex(self.manifest.signature)
            pubkey = Ed25519PublicKey.from_public_bytes(pubkey_bytes)

            # Inline `signature`: accept EITHER the board-bound canonical message
            # (preferred — binds board_target/board_family so a cross-board
            # relabel of the otherwise-unsigned manifest fields is detected) OR
            # the LEGACY checksums-only message (backward compatible with
            # already-signed packages). Strictly additive: every package the
            # legacy message accepted is still accepted; board-bound-signed
            # packages are newly accepted. `board_identity_signed` reports which
            # message verified so the installer's cross-board brick guard can
            # decide whether to trust board_target as authoritative.
            try:
                pubkey.verify(sig_bytes, self._inline_board_bound_payload())
                return None  # Valid, board identity bound
            except Exception:
                pass
            pubkey.verify(sig_bytes, self._inline_legacy_payload())
            return None  # Valid via legacy message (board identity NOT bound)

        except Exception as e:
            return f"Package signature INVALID: {e}"

    def _inline_legacy_payload(self) -> bytes:
        """Legacy inline signed message: sha256 over the sorted checksums only.

        Kept for backward compatibility with packages signed before board
        identity was bound. Does NOT cover board_target/board_family, so a
        relabel of those fields is undetectable against this message — hence
        ``board_identity_signed`` is False when only this message verifies.
        """
        checksum_msg = "\n".join(
            f"{k}={v}" for k, v in sorted(self.manifest.checksums.items())
        ).encode("utf-8")
        return hashlib.sha256(checksum_msg).digest()

    def _inline_board_bound_payload(self) -> bytes:
        """Board-bound inline signed message: binds identity + checksums.

        sha256 over board_target/board_family/package_type/version followed by
        the sorted checksums. A signature over this message cannot be relabeled
        onto a different board without invalidating it.
        """
        m = self.manifest
        header = "\n".join(
            [
                f"board_target={m.board_target}",
                f"board_family={m.board_family}",
                f"package_type={m.package_type}",
                f"version={m.version}",
            ]
        )
        checksum_part = "\n".join(f"{k}={v}" for k, v in sorted(m.checksums.items()))
        return hashlib.sha256(f"{header}\n{checksum_part}".encode("utf-8")).digest()

    @property
    def board_identity_signed(self) -> bool:
        """Whether board_target/board_family are cryptographically bound.

        True for a detached MANIFEST.sig (signs the full manifest, incl. board
        fields) and for an inline signature over the board-bound canonical
        message. False for a legacy checksums-only inline signature and for an
        unsigned package — in that case a signed-looking package's board_target
        is attacker-malleable (a valid package can be relabeled onto a different
        board without breaking the signature), so the cross-board brick guard
        must not treat board_target as cryptographically authoritative. This
        property is side-effect free.
        """
        if not self.is_signed:
            return False
        pubkey_bytes = _load_release_pubkey_bytes()
        if not pubkey_bytes:
            return False
        if self._embedded_key_mismatch(pubkey_bytes):
            return False
        try:
            pubkey = Ed25519PublicKey.from_public_bytes(pubkey_bytes)
            if self.manifest_sig is not None:
                pubkey.verify(self.manifest_sig, self.manifest_bytes)
                return True
            sig_bytes = bytes.fromhex(self.manifest.signature)
            pubkey.verify(sig_bytes, self._inline_board_bound_payload())
            return True
        except Exception:
            return False

    @property
    def has_manifest(self) -> bool:
        return bool(self.manifest_bytes)


def _manifest_from_json(mdata: dict, manifest_bytes: bytes = b"") -> PackageManifest:
    def first_present(*keys: str):
        for key in keys:
            if key in mdata and mdata[key] not in (None, ""):
                return mdata[key]
        return None

    def bool_or_none(value) -> bool | None:
        if isinstance(value, bool):
            return value
        if isinstance(value, str):
            lowered = value.strip().lower()
            if lowered in {"true", "1", "yes"}:
                return True
            if lowered in {"false", "0", "no"}:
                return False
        return None

    toolbox = mdata.get("toolbox")
    if not isinstance(toolbox, dict):
        toolbox = {}

    checksums = dict(mdata.get("checksums", {}))
    payload_paths: dict[str, str] = {}
    payloads = mdata.get("payloads", {})
    if isinstance(payloads, dict):
        root_node = payloads.get("rootfs") or payloads.get("root") or {}
        kernel_node = payloads.get("kernel") or {}
        # The authority profile names the role "bitstream" and binds it to
        # fpga_bitstream.bit.  Keep "fpga" as a legacy inspection alias, but
        # normalize both spellings to the InstallPackage.fpga capability.
        fpga_node = payloads.get("bitstream") or payloads.get("fpga") or {}
        if isinstance(root_node, dict) and root_node.get("sha256") and "rootfs" not in checksums:
            checksums["rootfs"] = str(root_node["sha256"])
        if isinstance(kernel_node, dict) and kernel_node.get("sha256") and "kernel" not in checksums:
            checksums["kernel"] = str(kernel_node["sha256"])
        if isinstance(fpga_node, dict) and fpga_node.get("sha256") and "fpga" not in checksums:
            checksums["fpga"] = str(fpga_node["sha256"])
        if isinstance(root_node, dict) and root_node.get("path"):
            payload_paths["rootfs"] = str(root_node["path"])
        if isinstance(kernel_node, dict) and kernel_node.get("path"):
            payload_paths["kernel"] = str(kernel_node["path"])
        if isinstance(fpga_node, dict) and fpga_node.get("path"):
            payload_paths["fpga"] = str(fpga_node["path"])
    elif isinstance(payloads, list):
        for payload in payloads:
            if not isinstance(payload, dict):
                continue
            name = str(payload.get("name", "")).lower()
            path = str(payload.get("path", ""))
            key = None
            if name in {"rootfs", "root"} or path.endswith(("rootfs.squashfs", "rootfs.img", "/root")):
                key = "rootfs"
            elif name == "kernel" or path.endswith(("kernel.bin", "/kernel")):
                key = "kernel"
            elif name in {"bitstream", "fpga"} or path.endswith(
                ("fpga_bitstream.bit", "fpga.bin")
            ):
                key = "fpga"
            if not key:
                continue
            if payload.get("sha256") and key not in checksums:
                checksums[key] = str(payload["sha256"])
            if path:
                payload_paths[key] = path

    return PackageManifest(
        schema=int(first_present("schema", "schemaVersion", "schema_version") or 0),
        manifest_profile=str(first_present("manifest_profile", "manifestProfile") or ""),
        product=str(first_present("product") or ""),
        version=str(first_present("version") or ""),
        status=str(first_present("status") or ""),
        model=str(first_present("model", "deviceModel") or ""),
        build_date=str(first_present("build_date", "created_at_utc", "createdAtUtc") or ""),
        package_type=str(first_present("package_type", "packageType") or ""),
        maturity=str(first_present("artifact_maturity", "artifactMaturity", "maturity") or ""),
        installable=bool_or_none(first_present("installable")),
        board_family=str(first_present("board_family", "family") or ""),
        board=str(first_present("board") or ""),
        board_target=str(first_present("board_target", "boardTarget") or ""),
        target_side_sysupgrade=bool_or_none(first_present("target_side_sysupgrade", "targetSideSysupgrade")),
        psu_config_mode=str(first_present("psu_config_mode", "psuConfigMode") or ""),
        toolbox_install_mode=str(toolbox.get("install_mode") or toolbox.get("installMode") or ""),
        toolbox_target_side_sysupgrade=bool_or_none(
            toolbox.get("target_side_sysupgrade", toolbox.get("targetSideSysupgrade"))
        ),
        checksums=checksums,
        payload_paths=payload_paths,
        signature=mdata.get("signature", "") or "",
    )


def _read_tar_member_bounded(
    archive: tarfile.TarFile,
    member: tarfile.TarInfo,
    *,
    maximum: int,
    label: str,
) -> bytes:
    if member.size < 0 or member.size > maximum:
        raise ValueError(
            f"{label} has invalid size {member.size} bytes (max {maximum})"
        )
    stream = archive.extractfile(member)
    if stream is None:
        raise ValueError(f"Cannot read {label} from package")
    payload = stream.read(maximum + 1)
    if len(payload) != member.size or len(payload) > maximum:
        raise ValueError(f"{label} length does not match its tar header")
    return payload


def _verify_sysupgrade_tar_payloads(
    archive_bytes: bytes,
    manifest_data: dict[str, object],
) -> None:
    """Bind every typed sysupgrade declaration to one regular tar member."""

    payloads = manifest_data.get("payloads")
    if not isinstance(payloads, dict):
        raise NonInstallableArtifactError("sysupgrade payloads must be an object")
    limits = {
        "kernel": MAX_KERNEL_SIZE,
        "rootfs": MAX_ROOTFS_SIZE,
        "metadata": MAX_MANIFEST_BYTES,
        "bitstream": MAX_FPGA_SIZE,
        "verification_key": MAX_EMBEDDED_PUBKEY_SIZE,
    }
    with tarfile.open(fileobj=io.BytesIO(archive_bytes), mode="r:*") as archive:
        members_by_name: dict[str, list[tarfile.TarInfo]] = {}
        for member in archive:
            members_by_name.setdefault(member.name.rstrip("/"), []).append(member)
        declared_paths = {
            str(declaration.get("path"))
            for declaration in payloads.values()
            if isinstance(declaration, dict)
        }
        for member_name, members in members_by_name.items():
            if (
                Path(member_name).name.lower() in {"fpga.bin", "fpga_bitstream.bit"}
                and member_name not in declared_paths
                and any(member.isfile() for member in members)
            ):
                raise NonInstallableArtifactError(
                    "strict sysupgrade profile contains an undeclared FPGA/bitstream payload"
                )
        for kind, declaration in payloads.items():
            if not isinstance(declaration, dict) or kind not in limits:
                raise NonInstallableArtifactError(
                    f"sysupgrade payload {kind!r} is not supported"
                )
            declared_path = declaration.get("path")
            matches = members_by_name.get(str(declared_path), [])
            if len(matches) != 1 or not matches[0].isfile():
                raise NonInstallableArtifactError(
                    f"sysupgrade payload {kind!r} must resolve to one regular archive member"
                )
            payload = _read_tar_member_bounded(
                archive,
                matches[0],
                maximum=limits[kind],
                label=f"sysupgrade {kind}",
            )
            if len(payload) != declaration.get("size"):
                raise NonInstallableArtifactError(
                    f"sysupgrade payload {kind!r} size does not match MANIFEST.json"
                )
            if hashlib.sha256(payload).hexdigest() != str(declaration.get("sha256", "")).lower():
                raise NonInstallableArtifactError(
                    f"sysupgrade payload {kind!r} sha256 does not match MANIFEST.json"
                )


def _load_from_tar(path: Path) -> InstallPackage:
    """Load a bounded install package from a tar archive."""

    archive_bytes = _read_file_bounded(
        path,
        maximum=MAX_INSTALL_ARCHIVE_SIZE,
        label="install package archive",
    )
    # Artifact intent is checked independently of payload layout. This rejects
    # offline-analysis and SD-card artifacts before a rootfs filename can make
    # them resemble an install package.
    contract = inspect_archive_contract_bytes(archive_bytes)
    if contract is None:
        raise NonInstallableArtifactError(
            "tar install packages require an authoritative MANIFEST.json; "
            "manifestless vendor archives belong to raw flash, not dcent install"
        )
    rejection = install_rejection(contract)
    if rejection and not contract.is_unsigned_lab_planning_contract:
        raise NonInstallableArtifactError(rejection)

    manifest = PackageManifest()
    manifest_data: dict[str, object] = {}
    manifest_bytes = b""
    manifest_sig = None
    embedded_pubkey = None
    canonical_prefix = f"sysupgrade-{contract.board_target}"
    strict_sysupgrade_profile = contract.manifest_profile in {
        SYSUPGRADE_AUTHORITY_PROFILE,
        SYSUPGRADE_UNSIGNED_LAB_PROFILE,
    }
    canonical_manifest_path = f"{canonical_prefix}/MANIFEST.json"
    canonical_signature_path = f"{canonical_prefix}/MANIFEST.sig"
    canonical_key_path = f"{canonical_prefix}/release_ed25519.pub"

    # Pass one reads only small authority metadata. Payload members are not
    # buffered while their role and size limit are still unknown.
    with tarfile.open(fileobj=io.BytesIO(archive_bytes), mode="r:*") as archive:
        for member in archive:
            if not member.isfile():
                continue
            member_path = member.name.rstrip("/")
            name = Path(member.name).name.lower()
            if name == "manifest.json":
                if strict_sysupgrade_profile and member_path != canonical_manifest_path:
                    raise NonInstallableArtifactError(
                        "sysupgrade MANIFEST.json must be the canonical archive member "
                        f"{canonical_manifest_path!r}"
                    )
                if manifest_bytes:
                    raise ValueError("Duplicate manifest.json in package")
                data = _read_tar_member_bounded(
                    archive,
                    member,
                    maximum=MAX_MANIFEST_BYTES,
                    label=member.name,
                )
                try:
                    mdata = parse_manifest_json(data, manifest_name="manifest.json")
                except ArtifactInspectionError as exc:
                    raise ValueError(f"Invalid manifest.json: {exc}") from exc
                manifest = _manifest_from_json(mdata, data)
                manifest_data = mdata
                manifest_bytes = data
            elif name == "manifest.sig":
                if strict_sysupgrade_profile and member_path != canonical_signature_path:
                    raise NonInstallableArtifactError(
                        "sysupgrade MANIFEST.sig must be the canonical archive member "
                        f"{canonical_signature_path!r}"
                    )
                if manifest_sig is not None:
                    raise ValueError("Duplicate MANIFEST.sig in package")
                manifest_sig = _read_tar_member_bounded(
                    archive,
                    member,
                    maximum=MAX_SIGNATURE_SIZE,
                    label=member.name,
                )
            elif name in ("release_ed25519.pub", "release.pub"):
                if strict_sysupgrade_profile and member_path != canonical_key_path:
                    raise NonInstallableArtifactError(
                        "sysupgrade release public key must be the canonical archive "
                        f"member {canonical_key_path!r}"
                    )
                if embedded_pubkey is not None:
                    raise ValueError("Duplicate embedded release public key in package")
                embedded_pubkey = _read_tar_member_bounded(
                    archive,
                    member,
                    maximum=MAX_EMBEDDED_PUBKEY_SIZE,
                    label=member.name,
                )

    if contract.is_unsigned_lab_planning_contract and (
        manifest_sig is not None or embedded_pubkey is not None
    ):
        raise NonInstallableArtifactError(
            "unsigned-lab profile forbids MANIFEST.sig and release public key material"
        )
    if contract.manifest_profile == SYSUPGRADE_AUTHORITY_PROFILE and (
        manifest_sig is None or embedded_pubkey is None
    ):
        raise NonInstallableArtifactError(
            "authority-v1 requires MANIFEST.sig and an embedded release public key"
        )
    if contract.manifest_profile in {
        SYSUPGRADE_AUTHORITY_PROFILE,
        SYSUPGRADE_UNSIGNED_LAB_PROFILE,
    }:
        _verify_sysupgrade_tar_payloads(archive_bytes, manifest_data)

    selected: dict[str, bytes] = {}
    declared = manifest.payload_paths
    standard_names = {
        "rootfs.squashfs": "rootfs",
        "rootfs.img": "rootfs",
        "root": "rootfs",
        "kernel.bin": "kernel",
        "kernel": "kernel",
        "fpga.bin": "fpga",
        "fpga_bitstream.bit": "fpga",
    }
    limits = {
        "rootfs": MAX_ROOTFS_SIZE,
        "kernel": MAX_KERNEL_SIZE,
        "fpga": MAX_FPGA_SIZE,
    }

    # Pass two reads only the three recognized install payload roles, with the
    # role-specific bound checked against the tar header before allocation.
    with tarfile.open(fileobj=io.BytesIO(archive_bytes), mode="r:*") as archive:
        for member in archive:
            if not member.isfile():
                continue
            role = next(
                (
                    candidate
                    for candidate, declared_path in declared.items()
                    if candidate in limits and member.name == declared_path
                ),
                None,
            )
            basename = Path(member.name).name.lower()
            fallback_role = standard_names.get(basename)
            if (
                role is None
                and not strict_sysupgrade_profile
                and fallback_role not in declared
            ):
                role = fallback_role
            if role is None:
                continue
            if role in selected:
                raise ValueError(f"Duplicate {role} in package: {member.name}")
            selected[role] = _read_tar_member_bounded(
                archive,
                member,
                maximum=limits[role],
                label=member.name,
            )

    for role, declared_path in declared.items():
        if role in limits and role not in selected:
            raise ValueError(
                f"Manifest-declared {role} is missing from package: {declared_path}"
            )

    rootfs = selected.get("rootfs")
    if rootfs is None:
        raise ValueError(f"No rootfs.squashfs found in {path}")

    return InstallPackage(
        rootfs=rootfs,
        kernel=selected.get("kernel"),
        fpga=selected.get("fpga"),
        manifest=manifest,
        manifest_bytes=manifest_bytes,
        manifest_sig=manifest_sig,
        embedded_pubkey=embedded_pubkey,
        source_path=str(path),
        source_archive_bytes=archive_bytes,
        source_archive_sha256=hashlib.sha256(archive_bytes).hexdigest(),
        unsigned_lab_contract_validated=contract.is_unsigned_lab_planning_contract,
    )


def _resolve_directory_member(
    directory: Path,
    relative_name: str,
    *,
    label: str,
    required: bool,
) -> Path | None:
    relative = Path(relative_name)
    if (
        not relative_name
        or relative.is_absolute()
        or any(part in ("", ".", "..") for part in relative.parts)
    ):
        raise ValueError(f"Unsafe {label} path in manifest: {relative_name!r}")

    candidate = directory / relative
    current = directory
    for part in relative.parts:
        current = current / part
        if current.is_symlink():
            raise ValueError(f"{label} path must not contain symlinks: {relative_name}")

    if not candidate.exists():
        if required:
            raise ValueError(f"Manifest-declared {label} is missing: {relative_name}")
        return None
    if not candidate.is_file():
        raise ValueError(f"{label} must be a regular file: {relative_name}")

    root = directory.resolve(strict=True)
    resolved = candidate.resolve(strict=True)
    try:
        resolved.relative_to(root)
    except ValueError as exc:
        raise ValueError(f"{label} escapes package directory: {relative_name}") from exc
    return candidate


def _select_directory_member(
    directory: Path,
    *,
    declared: str,
    defaults: tuple[str, ...],
    label: str,
    required: bool = False,
) -> Path | None:
    if declared:
        return _resolve_directory_member(
            directory,
            declared,
            label=label,
            required=True,
        )

    candidates: list[Path] = []
    # Default spellings can name the same entry on case-insensitive hosts.
    # Deduplicate by filesystem identity while preserving a hard failure for
    # genuinely distinct case-sensitive files.
    seen: set[tuple[int, int]] = set()
    for name in defaults:
        candidate = _resolve_directory_member(
            directory,
            name,
            label=label,
            required=False,
        )
        if candidate is None:
            continue
        stat = candidate.stat()
        file_identity = (stat.st_dev, stat.st_ino)
        if file_identity in seen:
            continue
        seen.add(file_identity)
        candidates.append(candidate)
    if len(candidates) > 1:
        names = ", ".join(candidate.name for candidate in candidates)
        raise ValueError(f"Duplicate {label} files in package directory: {names}")
    if not candidates:
        if required:
            raise ValueError(f"No {label} found in {directory}")
        return None
    return candidates[0]


def _read_file_bounded(path: Path, *, maximum: int, label: str) -> bytes:
    size = path.stat().st_size
    if size < 0 or size > maximum:
        raise ValueError(f"{label} has invalid size {size} bytes (max {maximum})")
    with path.open("rb") as stream:
        payload = stream.read(maximum + 1)
    if len(payload) != size or len(payload) > maximum:
        raise ValueError(f"{label} length changed while reading")
    return payload


def _load_from_directory(path: Path) -> InstallPackage:
    """Load a root-confined, bounded loose install package."""

    contract = inspect_directory_contract(path)
    rejection = install_rejection(contract)
    if rejection:
        raise NonInstallableArtifactError(rejection)

    manifest = PackageManifest()
    manifest_bytes = b""
    manifest_sig = None
    manifest_path = _select_directory_member(
        path,
        declared="",
        defaults=("manifest.json", "MANIFEST.json"),
        label="manifest",
    )
    if manifest_path is not None:
        manifest_bytes = _read_file_bounded(
            manifest_path,
            maximum=MAX_MANIFEST_BYTES,
            label="manifest",
        )
        try:
            mdata = parse_manifest_json(manifest_bytes, manifest_name="manifest")
        except ArtifactInspectionError as exc:
            raise ValueError(f"Invalid manifest JSON: {exc}") from exc
        manifest = _manifest_from_json(mdata, manifest_bytes)

    rootfs_path = _select_directory_member(
        path,
        declared=manifest.payload_paths.get("rootfs", ""),
        defaults=("rootfs.squashfs", "rootfs.img", "root"),
        label="rootfs",
        required=True,
    )
    assert rootfs_path is not None
    rootfs = _read_file_bounded(rootfs_path, maximum=MAX_ROOTFS_SIZE, label="rootfs")

    kernel_path = _select_directory_member(
        path,
        declared=manifest.payload_paths.get("kernel", ""),
        defaults=("kernel.bin", "kernel"),
        label="kernel",
    )
    kernel = (
        _read_file_bounded(kernel_path, maximum=MAX_KERNEL_SIZE, label="kernel")
        if kernel_path is not None
        else None
    )
    fpga_path = _select_directory_member(
        path,
        declared=manifest.payload_paths.get("fpga", ""),
        defaults=("fpga.bin",),
        label="fpga",
    )
    fpga = (
        _read_file_bounded(fpga_path, maximum=MAX_FPGA_SIZE, label="fpga")
        if fpga_path is not None
        else None
    )

    sig_path = _select_directory_member(
        path,
        declared="",
        defaults=("MANIFEST.sig",),
        label="manifest signature",
    )
    if sig_path is not None:
        manifest_sig = _read_file_bounded(
            sig_path,
            maximum=MAX_SIGNATURE_SIZE,
            label="manifest signature",
        )

    pubkey_path = _select_directory_member(
        path,
        declared="",
        defaults=("release_ed25519.pub", "release.pub"),
        label="embedded release public key",
    )
    embedded_pubkey = (
        _read_file_bounded(
            pubkey_path,
            maximum=MAX_EMBEDDED_PUBKEY_SIZE,
            label="embedded release public key",
        )
        if pubkey_path is not None
        else None
    )

    return InstallPackage(
        rootfs=rootfs,
        kernel=kernel,
        fpga=fpga,
        manifest=manifest,
        manifest_bytes=manifest_bytes,
        manifest_sig=manifest_sig,
        embedded_pubkey=embedded_pubkey,
        source_path=str(path),
    )


def _load_single_rootfs(path: Path) -> InstallPackage:
    """Load a single rootfs file."""
    if not path.exists():
        raise FileNotFoundError(f"File not found: {path}")
    if not path.is_file():
        raise ValueError(f"Rootfs input must be a regular file: {path}")
    rootfs = _read_file_bounded(path, maximum=MAX_ROOTFS_SIZE, label="rootfs")
    return InstallPackage(rootfs=rootfs, source_path=str(path))


def _read_optional(path: Path) -> bytes | None:
    """Read a file if it exists, else return None."""
    if path.exists():
        return path.read_bytes()
    return None
