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

E2 (2026-11-02) — Braiins Systems publisher key (OpenPGP, RSA-4096):
    ``verify_detached_release_signature`` also admits a second publisher,
    ``publisher="braiins"``: detached ASCII-armored OpenPGP signatures over
    VENDOR archives (the Braiins OS ``.tar.gz`` + ``.asc`` release scheme),
    verified against the fingerprint-pinned Braiins Systems Release Key
    (:data:`BRAIINS_RELEASE_KEY_FINGERPRINT`) whose armor bytes are embedded
    at :data:`BRAIINS_RELEASE_KEY_ARMOR`. Key resolution mirrors SEC-2:
    ``DCENT_BRAIINS_PUBKEY_FILE`` env (armor file) → embedded pin, and the
    resolved key must PARSE to the pinned fingerprint or it is a hard miss —
    the fingerprint is the trust anchor, so no override can substitute
    different trust material. Vendor artifacts never contribute key
    material (``embedded_pubkey`` must be None on this path). The evidence
    basis and the pinned archive/signature/verdict triples live in
    internal development notes
    and are pinned here as :data:`BRAIINS_2610_VERIFIED_RELEASES`. The
    default ``publisher="dcent"`` Ed25519 path is byte-for-byte unchanged.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import io
import os
import tarfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .cv1835_release_candidate import ServicePayload
    from .cv1835_service_route import TrialIdentity

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed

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
from dcent_toolbox.core.native_sd_image import read_regular_snapshot
from dcent_toolbox.core.published_sysupgrade import (
    published_sysupgrade_target,
    select_published_sysupgrade_pair,
)
from dcent_toolbox.core.release_trust import (
    DEFAULT_RELEASE_PUBKEY_HEX as _GENERATED_RELEASE_PUBKEY_HEX,
    DEFAULT_RELEASE_PUBKEY_HEXES as _GENERATED_RELEASE_PUBKEY_HEXES,
)


# ---------------------------------------------------------------------------
# SEC-2 / WP-12: pinned D-Central release public key(s)
# ---------------------------------------------------------------------------
#
# Generated from dcentos/scripts/release_key_registry.json via
# dcent_toolbox.core.release_trust. Kept as module attributes read at call
# time so callers and tests stay decoupled from import-time capture.
DEFAULT_RELEASE_PUBKEY_HEX: str = _GENERATED_RELEASE_PUBKEY_HEX

# Bounded ordered try-list (current first, historical verify-only second under
# D1/D2). Env overrides remain single-key (narrowing trust deliberately).
DEFAULT_RELEASE_PUBKEY_HEXES: tuple[str, ...] = _GENERATED_RELEASE_PUBKEY_HEXES


def get_pinned_release_pubkey_hex() -> str:
    """Return the baked-in pinned release pubkey hex ("" if disabled)."""
    return DEFAULT_RELEASE_PUBKEY_HEX.strip().lower()


def get_pinned_release_pubkey_hexes() -> tuple[str, ...]:
    """The bounded ordered baked-in try-list (current first)."""
    return tuple(hex_value.strip().lower() for hex_value in DEFAULT_RELEASE_PUBKEY_HEXES)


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


# ---------------------------------------------------------------------------
# E2 (2026-11-02) — pinned Braiins Systems publisher key (OpenPGP, RSA-4096)
# ---------------------------------------------------------------------------
#
# Detached-signature verification of VENDOR releases (Braiins OS .tar.gz +
# .asc companions from feeds.braiins-os.com), as evidenced in
# internal development notes
# The trust anchor is the FINGERPRINT (not the armor bytes): any correctly
# parsed key whose primary fingerprint equals the pin is the publisher key,
# and no resolution path can substitute different trust material. Key
# provenance (E2 §2): served by Braiins's own download-page link
# https://feeds.braiins-os.com/braiins-os.gpg.pub (sha256 below) and
# independently served by keyserver.ubuntu.com under the exact same
# fingerprint; issuer of both held 26.10 release signatures (E2 §1/§3).

# Primary-key fingerprint, normalized lowercase hex (display form:
# "210C 54F2 DED0 F605 F54A 0A8F 51B0 9A57 616D 9548").
BRAIINS_RELEASE_KEY_FINGERPRINT = (
    "210c54f2ded0f605f54a0a8f51b09a57616d9548"
)

# sha256 of the exact official armor bytes pinned below (E2 §2) so the
# embedded copy is anchored to the fetched evidence byte-for-byte.
BRAIINS_RELEASE_KEY_SHA256 = (
    "9ea8e26662c1ffdd1de98a48b811fa59e246a4b7e0df34a9b67d330f722112ce"
)

# The official armored public key exactly as fetched over HTTPS from
# feeds.braiins-os.com (Braiins's download-page key link), 2026-11-02.
# rsa4096 2018-09-21 [SC], UIDs <release@braiins.com>/<release@braiins.cz>.
BRAIINS_RELEASE_KEY_ARMOR = b"""\
-----BEGIN PGP PUBLIC KEY BLOCK-----
Version: GnuPG v2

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
=/cWs
-----END PGP PUBLIC KEY BLOCK-----
"""


@dataclass(frozen=True)
class BraiinsPinnedRelease:
    """One E2-verified Braiins release (archive + detached signature pins).

    The durable record of E2_SIGNATURE_VERIFICATION.md §4: the archive
    sha256, the signature-file sha256, the signing key fingerprint and the
    gpg-evidenced verdict for a held vendor release. Consumers that admit
    these exact bytes can require registry equality BEFORE any re-fetch, so
    a future re-download is compared against the pinned evidence.
    """

    filename: str
    archive_sha256: str
    signature_sha256: str
    key_fingerprint: str
    verdict: str


# The two held 26.10 transitional tarballs, both VERIFIED 2026-11-02 by the
# pinned publisher key over the exact held bytes (E2 §4 verdict table).
BRAIINS_2610_VERIFIED_RELEASES = (
    BraiinsPinnedRelease(
        filename=(
            "braiins-os_zynq-bm3-am2_ssh_2026-10-19-0-46be68fe-26.10-plus.tar.gz"
        ),
        archive_sha256=(
            "2379992809674bde8bfefa7331f1c90e3607e9f60b2a48dd5a5000fbaf30ebf0"
        ),
        signature_sha256=(
            "920ea8c8b2e7a9356a5bc53b4d1703b66fc3216d337321d48c7f8a263ad527e6"
        ),
        key_fingerprint=BRAIINS_RELEASE_KEY_FINGERPRINT,
        verdict="VERIFIED",
    ),
    BraiinsPinnedRelease(
        filename=(
            "braiins-os_cvitek-bm1-am2_ssh_2026-10-19-0-46be68fe-26.10-plus.tar.gz"
        ),
        archive_sha256=(
            "7897051e0c9cba48000928357f8221a22d0c38dd357c7fe1520c14f715b90617"
        ),
        signature_sha256=(
            "94f4b0bb9c52b8edf0bc2c10039ca61486f85c9c0b64efdab600f7161973b009"
        ),
        key_fingerprint=BRAIINS_RELEASE_KEY_FINGERPRINT,
        verdict="VERIFIED",
    ),
)


def get_braiins_pinned_fingerprint() -> str:
    """Return the pinned Braiins publisher fingerprint (lowercase hex)."""
    return BRAIINS_RELEASE_KEY_FINGERPRINT.strip().lower()


# Minimal RFC 4880 decoding needed to verify an OpenPGP v4 RSA detached
# signature against a fingerprint-pinned key. Scope is deliberately narrow:
# ASCII armor (+CRC24), old/new-format definite-length packet framing, v4
# public-key packets (RSA), v4 signature packets of sigclass 0x00 (binary
# document) with RSA + SHA-2 digests. Everything else raises — a vendor
# release outside this shape is refused, not interpreted.

_OPENPGP_HASH_ALGOS = {
    8: ("sha256", hashes.SHA256),
    9: ("sha384", hashes.SHA384),
    10: ("sha512", hashes.SHA512),
}
_OPENPGP_HASH_ALGOS_BY_NAME = {
    name: cls for name, cls in _OPENPGP_HASH_ALGOS.values()
}


def _openpgp_crc24(data: bytes) -> bytes:
    crc = 0xB704CE
    for octet in data:
        crc ^= octet << 16
        for _ in range(8):
            crc <<= 1
            if crc & 0x1000000:
                crc ^= 0x1864CFB
    return crc.to_bytes(3, "big")


def _openpgp_unarmor(text: bytes, marker: str) -> bytes:
    """Decode an ASCII-armored OpenPGP block, verifying its CRC24."""

    try:
        lines = text.decode("ascii").splitlines()
    except UnicodeDecodeError as exc:
        raise ValueError(f"armor is not ASCII: {exc}") from exc
    begin = f"-----BEGIN {marker}-----"
    end = f"-----END {marker}-----"
    body: list[str] = []
    in_body = False
    seen_begin = False
    crc_b64: str | None = None
    for line in lines:
        if line.startswith("-----BEGIN "):
            if line == begin:
                seen_begin = True
            continue
        if line.startswith("-----END "):
            if line == end:
                break
            continue
        if not seen_begin:
            continue
        if not in_body:
            if line == "":
                in_body = True
            continue  # armor headers (Version:, Comment:) before the blank line
        if line.startswith("="):
            crc_b64 = line[1:]
            continue
        body.append(line)
    if not seen_begin:
        raise ValueError(f"armor is missing a {begin!r} block")
    try:
        raw = base64.b64decode("".join(body), validate=True)
    except (ValueError, binascii.Error) as exc:
        raise ValueError(f"armor base64 is invalid: {exc}") from exc
    if not raw:
        raise ValueError("armor decodes to zero bytes")
    if crc_b64 is not None:
        try:
            expected = base64.b64decode(crc_b64, validate=True)
        except (ValueError, binascii.Error) as exc:
            raise ValueError(f"armor CRC line is invalid: {exc}") from exc
        if expected != _openpgp_crc24(raw):
            raise ValueError("armor CRC24 mismatch")
    return raw


def _openpgp_first_packet(blob: bytes, tag: int) -> bytes:
    """Return the body of the first packet with *tag* (RFC 4880 §4)."""

    offset = 0
    while offset < len(blob):
        first = blob[offset]
        if not first & 0x80:
            raise ValueError("invalid packet header (bit 7 clear)")
        body_start = offset + 1
        if first & 0x40:  # new format: 5-bit tag, variable-length encoding
            packet_tag = first & 0x3F
            length_octet = blob[body_start]
            body_start += 1
            if length_octet < 192:
                length = length_octet
            elif length_octet <= 223:
                length = ((length_octet - 192) << 8) + blob[body_start] + 192
                body_start += 1
            elif length_octet == 255:
                length = int.from_bytes(blob[body_start : body_start + 4], "big")
                body_start += 4
            else:
                raise ValueError("partial-body lengths are unsupported")
        else:  # old format: 4-bit tag, explicit length type
            packet_tag = (first >> 2) & 0xF
            length_type = first & 0x3
            if length_type == 0:
                length = blob[body_start]
                body_start += 1
            elif length_type == 1:
                length = int.from_bytes(blob[body_start : body_start + 2], "big")
                body_start += 2
            elif length_type == 2:
                length = int.from_bytes(blob[body_start : body_start + 4], "big")
                body_start += 4
            else:
                raise ValueError("indeterminate packet lengths are unsupported")
        body_end = body_start + length
        if body_end > len(blob):
            raise ValueError("packet body exceeds the armored data")
        if packet_tag == tag:
            return blob[body_start:body_end]
        offset = body_end
    raise ValueError(f"no packet with tag {tag} in armored data")


def _openpgp_read_mpi(body: bytes, offset: int) -> tuple[int, int]:
    """Read one RFC 4880 MPI at *offset*; return (value, next_offset)."""

    if offset + 2 > len(body):
        raise ValueError("truncated MPI length")
    bits = int.from_bytes(body[offset : offset + 2], "big")
    if bits == 0:
        raise ValueError("zero-length MPI")
    nbytes = (bits + 7) // 8
    end = offset + 2 + nbytes
    if end > len(body):
        raise ValueError("truncated MPI body")
    return int.from_bytes(body[offset + 2 : end], "big"), end


def _openpgp_parse_pubkey_rsa(body: bytes) -> tuple[int, int, str]:
    """Parse a v4 RSA public-key packet body into (n, e, fingerprint)."""

    if len(body) < 6:
        raise ValueError("public-key packet too short")
    if body[0] != 4:
        raise ValueError(f"unsupported public-key packet version {body[0]}")
    if body[5] != 1:
        raise ValueError(f"unsupported public-key algorithm {body[5]} (want RSA)")
    n, offset = _openpgp_read_mpi(body, 6)
    e, offset = _openpgp_read_mpi(body, offset)
    if n.bit_length() < 2048:
        raise ValueError("RSA publisher key smaller than 2048 bits")
    # RFC 4880 §12.2: v4 fingerprint = SHA-1(0x99 || u16be(len) || body).
    fingerprint = hashlib.sha1(
        b"\x99" + len(body).to_bytes(2, "big") + body
    ).hexdigest()
    return n, e, fingerprint


def _openpgp_parse_detached_signature_rsa(body: bytes) -> dict[str, object]:
    """Parse a v4 sigclass-0x00 RSA signature packet body (detached)."""

    if len(body) < 6:
        raise ValueError("signature packet too short")
    if body[0] != 4:
        raise ValueError(f"unsupported signature packet version {body[0]}")
    if body[1] != 0x00:
        raise ValueError(f"unsupported signature class {body[1]:#04x} (want 0x00)")
    if body[2] != 1:
        raise ValueError(f"unsupported signature algorithm {body[2]} (want RSA)")
    hash_code = body[3]
    if hash_code not in _OPENPGP_HASH_ALGOS:
        raise ValueError(f"refused digest algorithm {hash_code} (SHA-1 refused)")
    hash_name, _hash_cls = _OPENPGP_HASH_ALGOS[hash_code]
    hashed_len = int.from_bytes(body[4:6], "big")
    hashed_end = 6 + hashed_len
    if hashed_end > len(body):
        raise ValueError("hashed subpacket area exceeds the packet")
    hashed = body[6:hashed_end]
    unhashed_len = int.from_bytes(body[hashed_end : hashed_end + 2], "big")
    unhashed_end = hashed_end + 2 + unhashed_len
    if unhashed_end > len(body):
        raise ValueError("unhashed subpacket area exceeds the packet")
    unhashed = body[hashed_end + 2 : unhashed_end]
    digest_prefix = body[unhashed_end : unhashed_end + 2]

    issuer_fpr: str | None = None
    issuer_keyid: str | None = None
    for area in (hashed, unhashed):
        pos = 0
        while pos < len(area):
            first = area[pos]
            pos += 1
            if first < 192:
                sub_len = first
            elif first < 255:
                if pos >= len(area):
                    raise ValueError("truncated subpacket length")
                sub_len = ((first - 192) << 8) + area[pos] + 192
                pos += 1
            else:
                sub_len = int.from_bytes(area[pos : pos + 4], "big")
                pos += 4
            if pos + sub_len > len(area) or sub_len < 1:
                raise ValueError("subpacket length exceeds its area")
            sub_type = area[pos] & 0x7F
            content = area[pos + 1 : pos + sub_len]
            if sub_type == 33 and len(content) == 21 and content[0] == 4:
                issuer_fpr = content[1:].hex()
            elif sub_type == 16 and len(content) == 8:
                issuer_keyid = content.hex()
            pos += sub_len

    signature_int, _ = _openpgp_read_mpi(body, unhashed_end + 2)
    return {
        "hash_name": hash_name,
        "hashed_portion": body[:hashed_end],  # version..hashed subpackets
        "digest_prefix": digest_prefix,
        "signature_int": signature_int,
        "issuer_fpr": issuer_fpr,
        "issuer_keyid": issuer_keyid,
    }


def load_braiins_publisher_key() -> tuple[int, int, str] | None:
    """Resolve the Braiins publisher key to (n, e, fingerprint), or None.

    Resolution order (mirrors the SEC-2 key model): the
    ``DCENT_BRAIINS_PUBKEY_FILE`` env override (armored OpenPGP key file) →
    the embedded armor pin. In BOTH cases the parsed primary-key fingerprint
    MUST equal :data:`BRAIINS_RELEASE_KEY_FINGERPRINT` — the fingerprint is
    the trust anchor, so an override may only re-supply armor bytes of the
    SAME key, never different trust material. An explicit-but-unusable
    override (unreadable, malformed, or wrong fingerprint) is a hard miss
    (None), mirroring the malformed-override hard-miss of
    :func:`_load_release_pubkey_bytes`; there is no silent fallback.
    """

    armor = None
    key_file = os.environ.get("DCENT_BRAIINS_PUBKEY_FILE", "").strip()
    if key_file:
        try:
            armor = Path(key_file).read_bytes()
        except OSError:
            return None
    else:
        armor = BRAIINS_RELEASE_KEY_ARMOR
    try:
        blob = _openpgp_unarmor(armor, "PGP PUBLIC KEY BLOCK")
        key_body = _openpgp_first_packet(blob, 6)
        n, e, fingerprint = _openpgp_parse_pubkey_rsa(key_body)
    except ValueError:
        return None
    if fingerprint != get_braiins_pinned_fingerprint():
        return None
    return n, e, fingerprint


def verify_braiins_detached_signature(
    *,
    archive_bytes: bytes,
    signature: bytes,
) -> str | None:
    """Verify an armored detached OpenPGP signature over *archive_bytes*.

    The signature must be an ASCII-armored v4 RSA detached signature
    (sigclass 0x00) issued by the fingerprint-pinned Braiins publisher key
    (the ``.tar.gz`` + ``.asc`` release scheme of feeds.braiins-os.com).
    Returns None when the signature is cryptographically good over the exact
    *archive_bytes* by that key; any problem returns a human-readable error
    string (same contract as :func:`verify_detached_release_signature`).
    """

    resolved = load_braiins_publisher_key()
    if resolved is None:
        return (
            "Braiins release signature UNVERIFIABLE: publisher key not "
            "resolvable against the pinned fingerprint "
            f"{get_braiins_pinned_fingerprint()}"
        )
    n, e, fingerprint = resolved

    try:
        sig_body = _openpgp_first_packet(
            _openpgp_unarmor(signature, "PGP SIGNATURE"), 2
        )
        parsed = _openpgp_parse_detached_signature_rsa(sig_body)
    except ValueError as exc:
        return f"Braiins release signature INVALID: malformed ({exc})"

    issuer_fpr = parsed["issuer_fpr"]
    issuer_keyid = parsed["issuer_keyid"]
    if issuer_fpr is not None:
        if issuer_fpr != fingerprint:
            return (
                "Braiins release signature INVALID: issued by a different key "
                f"(issuer fingerprint {issuer_fpr}, pinned {fingerprint})"
            )
    elif issuer_keyid is not None:
        if issuer_keyid != fingerprint[-16:]:
            return (
                "Braiins release signature INVALID: issued by a different key "
                f"(issuer key ID {issuer_keyid} is not the pinned key)"
            )
    else:
        return (
            "Braiins release signature INVALID: signature names no issuer "
            "identifier (neither issuer fingerprint nor key ID)"
        )

    hash_name = str(parsed["hash_name"])
    hash_cls = _OPENPGP_HASH_ALGOS_BY_NAME[hash_name]
    hashed_portion = parsed["hashed_portion"]
    digest = hashlib.new(hash_name)
    digest.update(archive_bytes)
    digest.update(hashed_portion)
    # RFC 4880 §5.2.4 v4 trailer: 0x04 0xFF + u32be(len(hashed portion)).
    digest.update(b"\x04\xff" + len(hashed_portion).to_bytes(4, "big"))
    digest_bytes = digest.digest()
    if digest_bytes[:2] != parsed["digest_prefix"]:
        return (
            "Braiins release signature INVALID: digest prefix mismatch "
            "(signed bytes differ from the archive being verified)"
        )

    try:
        rsa.RSAPublicNumbers(e, n).public_key().verify(
            int(parsed["signature_int"]).to_bytes((n.bit_length() + 7) // 8, "big"),
            digest_bytes,
            padding.PKCS1v15(),
            Prehashed(hash_cls()),
        )
    except Exception as exc:
        return f"Braiins release signature INVALID: RSA verification failed ({exc})"
    return None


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

    # No env override → fall back to the baked-in pinned key LIST (A2):
    # the single-pin resolver above handled the env arms (deliberately
    # single-key); the baked default is the ordered try-list.
    for pinned in get_pinned_release_pubkey_hexes():
        if not pinned:
            continue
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
            continue
        try:
            raw = bytes.fromhex(pinned)
            if len(raw) == 32:
                return raw
        except ValueError:
            continue
    return None


def _load_release_pubkey_bytes_list() -> list[bytes] | None:
    """All configured trusted keys as raw bytes (ordered; None if unusable).

    Env overrides stay SINGLE-key (an override narrows trust deliberately);
    the baked default resolves as the full bounded try-list (A2).
    """
    pubkey_hex = os.environ.get("DCENT_RELEASE_PUBKEY_HEX", "").strip()
    if pubkey_hex:
        single = _load_release_pubkey_bytes()
        return None if single is None else [single]
    pubkey_file = os.environ.get("DCENT_RELEASE_PUBKEY_FILE", "").strip()
    if pubkey_file:
        single = _load_release_pubkey_bytes()
        return None if single is None else [single]
    candidates: list[bytes] = []
    for pinned in get_pinned_release_pubkey_hexes():
        if not pinned:
            continue
        if is_placeholder_release_pubkey(pinned) and release_image_posture():
            continue
        try:
            raw = bytes.fromhex(pinned)
        except ValueError:
            continue
        if len(raw) == 32:
            candidates.append(raw)
    return candidates or None


def _embedded_release_key_mismatch_list(
    embedded_pubkey: bytes | None,
    trusted: list[bytes] | None,
) -> str | None:
    """Reject a package-supplied key matching NONE of the trusted keys."""
    if not embedded_pubkey or not trusted:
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
    if normalized in trusted:
        return None
    return (
        "Package signature INVALID: embedded release key does not "
        "match any pinned D-Central release key (self-certifying "
        "package rejected)"
    )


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
    publisher: str = "dcent",
) -> str | None:
    """Verify a detached signature against the configured publisher pin.

    This is shared by install-package loading and local package inspection. A
    signature made by a key supplied only inside the package is not provenance.

    ``publisher`` selects the trust anchor (E2, 2026-11-02):

    * ``"dcent"`` (default, unchanged): the SEC-2 Ed25519 pin. ``signature``
      is the raw Ed25519 detached signature over ``manifest_bytes``.
    * ``"braiins"``: the OpenPGP Braiins Systems publisher fingerprint pin
      (Braiins OS ``.tar.gz`` + ``.asc`` vendor releases). ``manifest_bytes``
      is then the exact archive bytes and ``signature`` the ASCII-armored
      detached ``.asc``. Vendor artifacts never contribute trust material,
      so a non-None ``embedded_pubkey`` is refused on this path.
    """

    if publisher != "dcent":
        if publisher != "braiins":
            return (
                "Package signature UNVERIFIABLE: unknown publisher "
                f"{publisher!r} (supported: dcent, braiins)"
            )
        if embedded_pubkey is not None:
            return (
                "Package signature INVALID: Braiins release verification "
                "refuses package-supplied key material (a vendor artifact "
                "cannot certify itself)"
            )
        return verify_braiins_detached_signature(
            archive_bytes=manifest_bytes,
            signature=signature,
        )

    trusted_pubkey = _load_release_pubkey_bytes()
    if not trusted_pubkey:
        return "Package signature UNVERIFIABLE: no release public key configured"

    # A2 try-list: the configured pins (env single-key override OR the
    # baked bounded list) in order — first success wins; a signature from
    # ANY listed key verifies (the rotation overlap window). The embedded
    # key must match ONE of the listed keys (self-certification check).
    trusted_candidates = _load_release_pubkey_bytes_list()
    mismatch = _embedded_release_key_mismatch_list(embedded_pubkey, trusted_candidates)
    if mismatch:
        return mismatch

    last_error: str = "no trusted key parsed"
    for candidate in trusted_candidates or [trusted_pubkey]:
        mismatch_one = _embedded_release_key_mismatch(embedded_pubkey, candidate)
        if mismatch_one:
            last_error = mismatch_one
            continue
        try:
            Ed25519PublicKey.from_public_bytes(candidate).verify(
                signature,
                manifest_bytes,
            )
            return None
        except Exception as exc:
            last_error = f"Package signature INVALID: {exc}"
    return last_error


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
    def load(path: str | Path, *, release_board_target: str | None = None,
             cv_service_identity: TrialIdentity | None = None,
             cv_service_channel: str | None = None) -> InstallPackage | ServicePayload:
        """Load a firmware package from file or directory.

        Supports:
          - .dcent / .tar.gz file (tar archive with manifest)
          - Directory with rootfs.squashfs
          - Single .squashfs file
          - Published archive and detached signature, or release folder with an explicit board target
        """
        path = Path(path)

        if cv_service_identity is not None or cv_service_channel is not None:
            from .cv1835_release_candidate import MAX_SERVICE_ARCHIVE, verify_trial_archive

            if release_board_target is not None or cv_service_identity is None or cv_service_channel is None:
                raise NonInstallableArtifactError("CV service requires its exact observed identity and preview channel")
            raw = read_regular_snapshot(path, MAX_SERVICE_ARCHIVE, label="CV service archive")
            return verify_trial_archive(raw, cv_service_identity, cv_service_channel)

        if release_board_target is not None:
            path = select_published_sysupgrade_pair(path, release_board_target)
            return _load_from_tar(path, published_bytes=read_published_sysupgrade_pair(path))
        if path.is_symlink():
            raise ValueError(f"Package input must not be a symlink: {path}")
        if published_sysupgrade_target(path.name):
            return _load_from_tar(path, published_bytes=read_published_sysupgrade_pair(path))
        if path.is_dir():
            marker = path / "usr/libexec/dcent/cv1835-entry"
            if marker.is_file() or marker.is_symlink():
                raise NonInstallableArtifactError("CV service packages require their dedicated userspace route")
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

        from dcent_toolbox.preflight.secure_boot_blob import blocked_blob_digest

        for component in ("rootfs", "kernel", "fpga"):
            payload = getattr(self, component)
            if payload is not None and blocked_blob_digest(payload):
                errors.append(f"DCENT-2026-010: retained {component} matches the eFuse blob blocklist")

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

        trusted_candidates = _load_release_pubkey_bytes_list()
        if not trusted_candidates:
            return "Package signature UNVERIFIABLE: no release public key configured"

        # SEC-2: a self-certifying embedded key that isn't any trusted key
        # is rejected up-front, before checking signature math.
        mismatch = _embedded_release_key_mismatch_list(self.embedded_pubkey, trusted_candidates)
        if mismatch:
            return mismatch

        try:
            sig_bytes = bytes.fromhex(self.manifest.signature)
        except Exception as e:
            return f"Package signature INVALID: {e}"

        last_error = "Package signature INVALID: no trusted key verified inline signature"
        for candidate in trusted_candidates:
            mismatch_one = self._embedded_key_mismatch(candidate)
            if mismatch_one:
                last_error = mismatch_one
                continue
            try:
                pubkey = Ed25519PublicKey.from_public_bytes(candidate)
                try:
                    pubkey.verify(sig_bytes, self._inline_board_bound_payload())
                    return None  # Valid, board identity bound
                except Exception:
                    pass
                pubkey.verify(sig_bytes, self._inline_legacy_payload())
                return None  # Valid via legacy message (board identity NOT bound)
            except Exception as e:
                last_error = f"Package signature INVALID: {e}"
        return last_error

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
        trusted_candidates = _load_release_pubkey_bytes_list()
        if not trusted_candidates:
            return False
        if _embedded_release_key_mismatch_list(self.embedded_pubkey, trusted_candidates):
            return False
        sig_bytes: bytes | None = None
        if self.manifest_sig is None:
            try:
                sig_bytes = bytes.fromhex(self.manifest.signature)
            except Exception:
                return False
        for candidate in trusted_candidates:
            if self._embedded_key_mismatch(candidate):
                continue
            try:
                pubkey = Ed25519PublicKey.from_public_bytes(candidate)
                if self.manifest_sig is not None:
                    pubkey.verify(self.manifest_sig, self.manifest_bytes)
                    return True
                assert sig_bytes is not None
                pubkey.verify(sig_bytes, self._inline_board_bound_payload())
                return True
            except Exception:
                continue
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


def read_published_sysupgrade_pair(path: Path) -> bytes:
    """Authenticate a published archive and its paired raw detached signature."""
    if not published_sysupgrade_target(path.name):
        raise ValueError("unexpected published sysupgrade filename")
    signature_path = path.with_suffix(".tar.sig")
    try:
        signature = read_regular_snapshot(signature_path, 64, label="published sysupgrade signature")
    except FileNotFoundError as exc:
        raise ValueError(f"Published sysupgrade signature is missing. Place the original "
                         f"{signature_path.name} beside {path.name} and retry.") from exc
    except (OSError, ValueError) as exc:
        raise ValueError(f"Published sysupgrade pair cannot be read: {exc}") from exc
    if len(signature) != 64:
        raise ValueError("Published sysupgrade signature must be a raw Ed25519 signature")
    try:
        raw = read_regular_snapshot(path, MAX_INSTALL_ARCHIVE_SIZE, label="published sysupgrade archive")
    except (OSError, ValueError) as exc:
        raise ValueError(f"Published sysupgrade pair cannot be read: {exc}") from exc
    error = verify_detached_release_signature(manifest_bytes=raw, signature=signature, embedded_pubkey=None)
    if error:
        refusal = ValueError(f"Published sysupgrade archive failed detached verification: {error}")
        refusal.archive_sha256 = hashlib.sha256(raw).hexdigest()
        raise refusal
    return raw


def _load_from_tar(path: Path, *, published_bytes: bytes | None = None) -> InstallPackage:
    """Load a bounded install package from a tar archive."""

    archive_bytes = published_bytes if published_bytes is not None else _read_file_bounded(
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
    if published_bytes is not None and contract.board_target != published_sysupgrade_target(path.name):
        refusal = NonInstallableArtifactError(
            f"published sysupgrade filename differs from its signed board_target: "
            f"expected {published_sysupgrade_target(path.name)}, observed {contract.board_target}"
        )
        refusal.archive_sha256 = hashlib.sha256(archive_bytes).hexdigest()
        raise refusal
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
            if Path(member.name).as_posix() == "usr/libexec/dcent/cv1835-entry":
                raise NonInstallableArtifactError("CV service packages require their dedicated userspace route")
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
            if Path(member.name).as_posix() == "usr/libexec/dcent/cv1835-entry":
                raise NonInstallableArtifactError("CV service packages require their dedicated userspace route")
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
