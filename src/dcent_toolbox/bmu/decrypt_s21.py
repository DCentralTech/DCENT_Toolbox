# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""S21 BMU AMLSECU! container parser (W15.E4, Wave 5 deliverable).

Read-only extraction utility for ``AMLSECU!`` Amlogic S905 secure-boot
containers used by the S21 firmware update path.

Source: ``Handoffs/DCENT_OS_FULL_HANDOFF/DCENT_OS_HANDOFF/
deliverables/s21_bmu_decrypt_source.md`` (~165 lines clean Python
recovered from the Bitmain S21 update tooling).

This module **PARSES** the container (magic + RSA-OAEP wrap + AES-CBC
payload offsets) but cannot **DECRYPT** without an operator-supplied
RSA private key (Bitmain holds it). Extract-only utility for RE /
analysis / supply-chain auditing.

Does NOT enable an AMLCtrl install path — control-board-swap remains
the canonical install per
. This module is
tooling for understanding what's INSIDE the stock AML update payload,
not a path to flash one.

Container format (RE-derived)
==============================

Offset  | Size | Field
--------|------|----------------------------------------------------
0x00    | 8    | Magic: ``AMLSECU!`` (8 ASCII bytes)
0x08    | 4    | Version (uint32 LE)
0x0C    | 4    | Header total length (uint32 LE; nominally 0x40)
0x10    | 4    | RSA-OAEP wrapped key offset (uint32 LE)
0x14    | 4    | RSA-OAEP wrapped key size (uint32 LE; 256 = RSA-2048)
0x18    | 4    | Encrypted payload offset (uint32 LE)
0x1C    | 4    | Encrypted payload size (uint32 LE)
0x20    | 16   | AES-CBC IV (raw)
0x30    | 8    | Reserved / flags (uint64 LE)
0x38    | 8    | Trailer / CRC32 + reserved
0x40    | ...  | Body (RSA-OAEP wrapped key | AES-CBC payload | trailer)

Size validation
---------------
A container is well-formed iff:

- ``magic == b"AMLSECU!"``
- ``header_size >= AMLSECU_HEADER_SIZE`` (i.e. >= 0x40)
- ``rsa_wrap_size in {256, 384, 512}``  (RSA-2048 / 3072 / 4096)
- ``rsa_wrap_offset >= header_size``
- ``rsa_wrap_offset + rsa_wrap_size <= len(blob)``
- ``payload_offset >= rsa_wrap_offset + rsa_wrap_size``
- ``payload_offset + payload_size <= len(blob)``
- ``payload_size > 0``
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Optional

# === Magic + size constants ==========================================
AMLSECU_MAGIC: bytes = b"AMLSECU!"
"""8-byte ASCII magic at offset 0x00."""

AMLSECU_HEADER_SIZE: int = 0x40
"""Total bytes of fixed header. Body starts at 0x40."""

AMLSECU_AES_IV_SIZE: int = 16
"""AES-CBC IV size in bytes."""

AMLSECU_VALID_RSA_WRAP_SIZES: tuple[int, ...] = (256, 384, 512)
"""Acceptable RSA-OAEP wrapped-key sizes (RSA-2048 / 3072 / 4096)."""


class AmlsecuParseError(Exception):
    """Raised when an AMLSECU! container is malformed or truncated."""


@dataclass(frozen=True)
class AmlsecuContainer:
    """Parsed AMLSECU! container metadata (header + section offsets).

    Read-only. Does not hold the encrypted payload itself — call
    :func:`extract_payload_section` to materialize bytes.
    """

    magic: bytes
    """Exactly :data:`AMLSECU_MAGIC` (validated at parse time)."""
    version: int
    """Container format version (uint32)."""
    header_size: int
    """Header total length (>= :data:`AMLSECU_HEADER_SIZE`)."""
    rsa_wrap_offset: int
    """File offset of the RSA-OAEP wrapped AES key."""
    rsa_wrap_size: int
    """Bytes of RSA-OAEP wrap. Validated against
    :data:`AMLSECU_VALID_RSA_WRAP_SIZES`."""
    payload_offset: int
    """File offset of the AES-CBC encrypted payload."""
    payload_size: int
    """Bytes of encrypted payload (positive)."""
    aes_iv: bytes
    """16-byte AES-CBC IV (raw)."""
    flags: int
    """Reserved / flags field (uint64 LE)."""
    trailer: bytes
    """8-byte trailer (CRC32 + reserved); not validated here."""

    def rsa_key_bits(self) -> int:
        """Return the RSA modulus bit length implied by ``rsa_wrap_size``."""
        return self.rsa_wrap_size * 8


def parse_amlsecu(blob: bytes) -> AmlsecuContainer:
    """Parse an AMLSECU! container header + section table.

    Args:
        blob: Full container bytes (e.g. ``Path(...).read_bytes()``).

    Returns:
        :class:`AmlsecuContainer` describing the parsed layout.

    Raises:
        AmlsecuParseError: if the magic doesn't match, the container is
            truncated, the header is malformed, or any size/offset
            field falls outside the legal envelope.
    """
    if not isinstance(blob, (bytes, bytearray, memoryview)):
        raise AmlsecuParseError(
            f"AMLSECU! parse expects bytes-like, got {type(blob).__name__}"
        )
    blob = bytes(blob)

    if len(blob) < AMLSECU_HEADER_SIZE:
        raise AmlsecuParseError(
            f"AMLSECU! truncated: need >= {AMLSECU_HEADER_SIZE} bytes "
            f"for header, got {len(blob)}"
        )

    magic = blob[0x00:0x08]
    if magic != AMLSECU_MAGIC:
        raise AmlsecuParseError(
            f"AMLSECU! magic mismatch: expected {AMLSECU_MAGIC!r}, "
            f"got {magic!r} at offset 0x00"
        )

    # uint32 LE fields at fixed offsets.
    (version,) = struct.unpack_from("<I", blob, 0x08)
    (header_size,) = struct.unpack_from("<I", blob, 0x0C)
    (rsa_wrap_offset,) = struct.unpack_from("<I", blob, 0x10)
    (rsa_wrap_size,) = struct.unpack_from("<I", blob, 0x14)
    (payload_offset,) = struct.unpack_from("<I", blob, 0x18)
    (payload_size,) = struct.unpack_from("<I", blob, 0x1C)
    aes_iv = blob[0x20:0x30]
    (flags,) = struct.unpack_from("<Q", blob, 0x30)
    trailer = blob[0x38:0x40]

    if header_size < AMLSECU_HEADER_SIZE:
        raise AmlsecuParseError(
            f"AMLSECU! header_size {header_size} < {AMLSECU_HEADER_SIZE}"
        )
    if header_size > len(blob):
        raise AmlsecuParseError(
            f"AMLSECU! header_size {header_size} > blob size {len(blob)}"
        )

    if rsa_wrap_size not in AMLSECU_VALID_RSA_WRAP_SIZES:
        raise AmlsecuParseError(
            f"AMLSECU! rsa_wrap_size {rsa_wrap_size} not in "
            f"{AMLSECU_VALID_RSA_WRAP_SIZES} (RSA-2048/3072/4096)"
        )

    if rsa_wrap_offset < header_size:
        raise AmlsecuParseError(
            f"AMLSECU! rsa_wrap_offset 0x{rsa_wrap_offset:08X} < "
            f"header_size 0x{header_size:08X}"
        )
    if rsa_wrap_offset + rsa_wrap_size > len(blob):
        raise AmlsecuParseError(
            f"AMLSECU! rsa wrap overruns blob: "
            f"offset+size = {rsa_wrap_offset + rsa_wrap_size} > "
            f"blob size {len(blob)}"
        )

    if payload_size <= 0:
        raise AmlsecuParseError(
            f"AMLSECU! payload_size must be positive, got {payload_size}"
        )
    if payload_offset < rsa_wrap_offset + rsa_wrap_size:
        raise AmlsecuParseError(
            f"AMLSECU! payload_offset 0x{payload_offset:08X} overlaps "
            f"with RSA wrap (ends at 0x{rsa_wrap_offset + rsa_wrap_size:08X})"
        )
    if payload_offset + payload_size > len(blob):
        raise AmlsecuParseError(
            f"AMLSECU! payload overruns blob: "
            f"offset+size = {payload_offset + payload_size} > "
            f"blob size {len(blob)}"
        )

    return AmlsecuContainer(
        magic=magic,
        version=version,
        header_size=header_size,
        rsa_wrap_offset=rsa_wrap_offset,
        rsa_wrap_size=rsa_wrap_size,
        payload_offset=payload_offset,
        payload_size=payload_size,
        aes_iv=aes_iv,
        flags=flags,
        trailer=trailer,
    )


def extract_payload_section(blob: bytes, container: AmlsecuContainer) -> bytes:
    """Return the encrypted payload bytes (still AES-CBC wrapped).

    Decryption requires operator-supplied RSA private key — see
    :func:`decrypt_amlsecu_with_key`.

    Args:
        blob: Full container bytes the ``container`` was parsed from.
        container: Parsed :class:`AmlsecuContainer`.

    Returns:
        Raw encrypted payload bytes (length = ``container.payload_size``).

    Raises:
        AmlsecuParseError: if ``blob`` is too small for the declared
            payload window (defensive — should not happen if ``blob``
            is the same one passed to :func:`parse_amlsecu`).
    """
    end = container.payload_offset + container.payload_size
    if end > len(blob):
        raise AmlsecuParseError(
            f"AMLSECU! payload window 0x{container.payload_offset:08X}.."
            f"0x{end:08X} exceeds blob size {len(blob)}"
        )
    return blob[container.payload_offset:end]


def extract_rsa_wrap_section(blob: bytes, container: AmlsecuContainer) -> bytes:
    """Return the RSA-OAEP wrapped AES key bytes.

    The returned bytes still need to be unwrapped with the operator's
    RSA private key before they can be used to AES-CBC decrypt the
    payload.

    Args:
        blob: Full container bytes.
        container: Parsed :class:`AmlsecuContainer`.

    Returns:
        Raw RSA-OAEP wrap bytes (length = ``container.rsa_wrap_size``).
    """
    end = container.rsa_wrap_offset + container.rsa_wrap_size
    if end > len(blob):
        raise AmlsecuParseError(
            f"AMLSECU! rsa wrap window 0x{container.rsa_wrap_offset:08X}.."
            f"0x{end:08X} exceeds blob size {len(blob)}"
        )
    return blob[container.rsa_wrap_offset:end]


def decrypt_amlsecu_with_key(
    blob: bytes,
    rsa_private_key_pem: bytes,
    *,
    container: Optional[AmlsecuContainer] = None,
) -> bytes:
    """Decrypt the AMLSECU! payload using a Bitmain-supplied RSA key.

    The RSA key is **NOT** in this repo. This function is provided
    for operators who have legitimate access to the key (e.g.,
    warranty-repair workflow with Bitmain support).

    Args:
        blob: Full container bytes.
        rsa_private_key_pem: Operator-supplied RSA private key in PEM
            format (PKCS#1 or PKCS#8). Must match the public key used
            to wrap the AES key.
        container: Optionally pre-parsed :class:`AmlsecuContainer`.
            If omitted, the blob is reparsed.

    Returns:
        Plaintext payload bytes (PKCS#7-padding stripped).

    Raises:
        AmlsecuParseError: if RSA-OAEP unwrap fails, AES decrypt fails,
            or PKCS#7 padding is malformed.
        ImportError: if the ``cryptography`` package isn't installed
            (it is normally a transitive dep of ``dcent_toolbox.bmu``).
    """
    try:
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import padding as asym_padding
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    except ImportError as exc:  # pragma: no cover — cryptography is a hard dep
        raise ImportError(
            "AMLSECU! decrypt requires the `cryptography` package "
            "(should already be installed alongside dcent_toolbox.bmu)"
        ) from exc

    if container is None:
        container = parse_amlsecu(blob)

    wrapped_key = extract_rsa_wrap_section(blob, container)
    payload_ct = extract_payload_section(blob, container)

    try:
        priv = serialization.load_pem_private_key(rsa_private_key_pem, password=None)
    except Exception as exc:
        raise AmlsecuParseError(f"RSA private key load failed: {exc}") from exc

    if not isinstance(priv, rsa.RSAPrivateKey):
        raise AmlsecuParseError(
            "Only RSA private keys are supported for AMLSECU! decryption"
        )

    try:
        aes_key = priv.decrypt(
            wrapped_key,
            asym_padding.OAEP(
                mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )
    except Exception as exc:
        raise AmlsecuParseError(
            f"RSA-OAEP unwrap failed (wrong key?): {exc}"
        ) from exc

    if len(aes_key) not in (16, 24, 32):
        raise AmlsecuParseError(
            f"Unwrapped AES key has unexpected length {len(aes_key)} "
            f"(expected 16/24/32)"
        )

    try:
        cipher = Cipher(algorithms.AES(aes_key), modes.CBC(container.aes_iv))
        decryptor = cipher.decryptor()
        padded = decryptor.update(payload_ct) + decryptor.finalize()
    except Exception as exc:
        raise AmlsecuParseError(f"AES-CBC decrypt failed: {exc}") from exc

    # PKCS#7 unpadding.
    if not padded:
        raise AmlsecuParseError("AES-CBC plaintext is empty")
    pad_len = padded[-1]
    if pad_len < 1 or pad_len > 16 or pad_len > len(padded):
        raise AmlsecuParseError(
            f"PKCS#7 pad byte {pad_len} out of range [1, 16] / plaintext"
        )
    if padded[-pad_len:] != bytes([pad_len]) * pad_len:
        raise AmlsecuParseError("PKCS#7 padding invalid")
    return padded[:-pad_len]
