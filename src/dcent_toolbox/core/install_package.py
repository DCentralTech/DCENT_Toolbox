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
import json
import os
import tarfile
from dataclasses import dataclass, field
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives import serialization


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
# Amlogic boots its rootfs as a uImage at mtd5 offset 0x05700000).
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
        # is required before any NAND write. Dev/bench builds (no
        # DCENT_RELEASE_IMAGE) keep the convenience pin so the verify path stays
        # exercised end-to-end. An explicit env override always wins (handled
        # above), so a real production key set via env is unaffected.
        if os.environ.get("DCENT_RELEASE_IMAGE") and is_placeholder_release_pubkey(pinned):
            return None
        try:
            raw = bytes.fromhex(pinned)
            if len(raw) == 32:
                return raw
        except ValueError:
            return None
    return None


@dataclass
class PackageManifest:
    """Metadata from manifest.json."""
    schema: int = 0
    version: str = ""
    model: str = ""
    build_date: str = ""
    package_type: str = ""
    board_family: str = ""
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

        if path.is_dir():
            return _load_from_directory(path)
        elif path.suffix in (".dcent", ".gz", ".tgz"):
            return _load_from_tar(path)
        elif path.suffix in (".squashfs", ".img"):
            return _load_single_rootfs(path)
        else:
            # Try as tar first, fall back to raw rootfs
            try:
                return _load_from_tar(path)
            except (tarfile.TarError, ValueError, OSError):
                return _load_single_rootfs(path)

    def validate(self) -> list[str]:
        """Validate package contents. Returns list of error strings (empty = OK)."""
        errors = []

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
        embedded = self.embedded_pubkey
        if not embedded:
            return None
        # Normalize: tolerate a PEM/hex-text embedded key as well as raw 32B.
        normalized = embedded if len(embedded) == 32 else _decode_pubkey_bytes(embedded)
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

    def _verify_signature(self) -> str | None:
        """Verify Ed25519 signature. Returns error string or None if OK/unsigned."""
        if not self.is_signed:
            return None  # Unsigned — allowed (community builds)

        pubkey_bytes = _load_release_pubkey_bytes()
        if not pubkey_bytes:
            return "Package signature UNVERIFIABLE: no release public key configured"

        # SEC-2: a self-certifying embedded key that isn't the trusted key
        # is rejected up-front, before we even check the signature math.
        mismatch = self._embedded_key_mismatch(pubkey_bytes)
        if mismatch:
            return mismatch

        try:
            sig_bytes = self.manifest_sig or bytes.fromhex(self.manifest.signature)
            pubkey = Ed25519PublicKey.from_public_bytes(pubkey_bytes)

            if self.manifest_sig is not None:
                # Detached MANIFEST.sig signs the full manifest bytes, which
                # include board_target/board_family — board identity is bound.
                pubkey.verify(sig_bytes, self.manifest_bytes)
                return None  # Valid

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
        fpga_node = payloads.get("fpga") or {}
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
            elif name == "fpga" or path.endswith("fpga.bin"):
                key = "fpga"
            if not key:
                continue
            if payload.get("sha256") and key not in checksums:
                checksums[key] = str(payload["sha256"])
            if path:
                payload_paths[key] = path

    return PackageManifest(
        schema=int(first_present("schema", "schemaVersion", "schema_version") or 0),
        version=str(first_present("version") or ""),
        model=str(first_present("model", "deviceModel") or ""),
        build_date=str(first_present("build_date", "created_at_utc", "createdAtUtc") or ""),
        package_type=str(first_present("package_type", "packageType") or ""),
        board_family=str(first_present("board_family", "family") or ""),
        board_target=str(first_present("board_target", "boardTarget", "board") or ""),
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


def _load_from_tar(path: Path) -> InstallPackage:
    """Load from .dcent or .tar.gz archive."""
    rootfs = None
    kernel = None
    fpga = None
    manifest = PackageManifest()
    manifest_bytes = b""
    manifest_sig = None
    embedded_pubkey = None

    # Two-pass read: tar utilities don't guarantee member ordering, so a
    # manifest-declared payload path (e.g. "images/rootfs.squashfs") may appear
    # BEFORE manifest.json. Buffer every file member first, parse the manifest,
    # THEN resolve payloads against the parsed manifest.payload_paths — only
    # falling back to name-based matching for "standard" archives.
    members: list[tuple[str, bytes]] = []  # (full member.name, file data)
    with tarfile.open(str(path), "r:*") as tar:
        for member in tar.getmembers():
            if not member.isfile():
                continue
            f = tar.extractfile(member)
            if f is None:
                continue
            data = f.read()
            name = Path(member.name).name.lower()

            if name == "manifest.json":
                try:
                    mdata = json.loads(data)
                    manifest = _manifest_from_json(mdata, data)
                    manifest_bytes = data
                except json.JSONDecodeError:
                    pass
                continue
            if name in ("manifest.sig",):
                manifest_sig = data
                continue
            if name in ("release_ed25519.pub", "release.pub"):
                embedded_pubkey = data
                continue
            members.append((member.name, data))

    for member_name, data in members:
        name = Path(member_name).name.lower()
        if manifest.payload_paths.get("rootfs") and member_name == manifest.payload_paths["rootfs"]:
            if rootfs is not None:
                raise ValueError(f"Duplicate rootfs in package: {member_name}")
            rootfs = data
        elif manifest.payload_paths.get("kernel") and member_name == manifest.payload_paths["kernel"]:
            if kernel is not None:
                raise ValueError(f"Duplicate kernel in package: {member_name}")
            kernel = data
        elif manifest.payload_paths.get("fpga") and member_name == manifest.payload_paths["fpga"]:
            fpga = data
        elif name in ("rootfs.squashfs", "rootfs.img", "root"):
            if rootfs is not None:
                raise ValueError(f"Duplicate rootfs in package: {member_name}")
            rootfs = data
        elif name in ("kernel.bin", "kernel"):
            if kernel is not None:
                raise ValueError(f"Duplicate kernel in package: {member_name}")
            kernel = data
        elif name == "fpga.bin":
            fpga = data

    if rootfs is None:
        raise ValueError(f"No rootfs.squashfs found in {path}")

    return InstallPackage(
        rootfs=rootfs, kernel=kernel, fpga=fpga,
        manifest=manifest, manifest_bytes=manifest_bytes, manifest_sig=manifest_sig,
        embedded_pubkey=embedded_pubkey,
        source_path=str(path),
    )


def _load_from_directory(path: Path) -> InstallPackage:
    """Load from a directory containing firmware files."""
    manifest = PackageManifest()
    manifest_bytes = b""
    manifest_sig = None
    manifest_path = path / "manifest.json"
    if not manifest_path.exists():
        manifest_path = path / "MANIFEST.json"
    if manifest_path.exists():
        try:
            manifest_bytes = manifest_path.read_bytes()
            mdata = json.loads(manifest_bytes)
            manifest = _manifest_from_json(mdata, manifest_bytes)
        except (json.JSONDecodeError, OSError):
            pass

    rootfs_path = None
    rootfs_candidates = []
    if manifest.payload_paths.get("rootfs"):
        rootfs_candidates.append(path / manifest.payload_paths["rootfs"])
    rootfs_candidates.extend([
        path / "rootfs.squashfs",
        path / "rootfs.img",
        path / "root",
    ])
    for candidate in rootfs_candidates:
        if candidate.is_file():
            rootfs_path = candidate
            break

    if rootfs_path is None:
        raise ValueError(f"No rootfs.squashfs found in {path}")

    rootfs = rootfs_path.read_bytes()
    kernel = None
    kernel_candidates = []
    if manifest.payload_paths.get("kernel"):
        kernel_candidates.append(path / manifest.payload_paths["kernel"])
    kernel_candidates.extend([path / "kernel.bin", path / "kernel"])
    for candidate in kernel_candidates:
        if candidate.is_file():
            kernel = candidate.read_bytes()
            break
    fpga = None
    fpga_candidates = []
    if manifest.payload_paths.get("fpga"):
        fpga_candidates.append(path / manifest.payload_paths["fpga"])
    fpga_candidates.append(path / "fpga.bin")
    for candidate in fpga_candidates:
        if candidate.is_file():
            fpga = candidate.read_bytes()
            break

    sig_path = path / "MANIFEST.sig"
    if sig_path.exists():
        manifest_sig = sig_path.read_bytes()

    embedded_pubkey = None
    for pub_name in ("release_ed25519.pub", "release.pub"):
        pub_path = path / pub_name
        if pub_path.is_file():
            embedded_pubkey = pub_path.read_bytes()
            break

    return InstallPackage(
        rootfs=rootfs, kernel=kernel, fpga=fpga,
        manifest=manifest, manifest_bytes=manifest_bytes, manifest_sig=manifest_sig,
        embedded_pubkey=embedded_pubkey,
        source_path=str(path),
    )


def _load_single_rootfs(path: Path) -> InstallPackage:
    """Load a single rootfs file."""
    if not path.exists():
        raise FileNotFoundError(f"File not found: {path}")
    rootfs = path.read_bytes()
    return InstallPackage(rootfs=rootfs, source_path=str(path))


def _read_optional(path: Path) -> bytes | None:
    """Read a file if it exists, else return None."""
    if path.exists():
        return path.read_bytes()
    return None
