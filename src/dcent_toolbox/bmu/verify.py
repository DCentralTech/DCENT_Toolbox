# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""BMU / firmware signature verification — read-only, dual-scheme.

==============================================================
Dual-scheme architecture (Wave 11, 2026-05-09)
==============================================================
Two firmware-signing schemes are supported by a single auto-detecting
``verify_bmu`` entry point:

1. **Bitmain BMU two-layer RSA-2048** (Wave 10, stock S19j Pro and the
   BMU container family):

   - **Layer 1 — root of trust:** ``bitmain.pub`` (RSA-2048 PKCS#1
     v1.5 SHA256), shipped at ``/etc/bitmain.pub``, verifies
     ``miner.pem.sig`` over the per-image ``miner.pem`` extracted from
     the BMU.
   - **Layer 2 — payload verification:** the extracted ``miner.pem``
     verifies signatures over ``minerfs.gz`` / ``boot.emmc`` /
     ``sig.bin``.

   Per :mod:`dcent_toolbox.bmu` module docstring, the live stock flow
   uses the closed-source ``FileParser`` binary; DCENT_OS does not ship
   it and does not use BMU upload as an install path.

2. **VNish 4× ECDSA P-256 raw r||s** (Wave 11, NEW — VNish S19j Pro
   v1.2.6 SD-card firmware):

   Each ``.SIG`` file is exactly 256 bytes = 4 concatenated raw P-256
   signatures (each 32B big-endian r || 32B big-endian s, NOT ASN.1
   DER). Per
   ``DCENT_OS_DEVELOPMENT_KITRE2/MASTER_DOCS/MINER_BINARY_ANALYSIS.md``
   §4 + ``SECURITY_ANALYSIS.md`` §"SIG Files Analysis", four firmware
   components are signed: ``UPDATE~1.SIG`` / ``UIMAGE.SIG`` /
   ``MINERB~1.SIG`` / ``DEVICE~1.SIG``. The 4 sigs implement a k-of-4
   threshold (default ``k=3``) against 4 vendor pubkeys baked into
   the SPL.

   **Status:** scheme detection lands now; pubkey extraction is
   blocked on RE Round 3 (see
   :mod:`dcent_toolbox.bmu.vnish_keys` for the placeholder + sentinel
   :data:`vnish_keys.VNISH_PUBKEYS_AVAILABLE`). When the scheme is
   detected and pubkeys are not yet populated, the verifier raises
   :class:`NotImplementedError` rather than silently passing.

Auto-detection rules
--------------------
- Input file starts with the BMU magic ``0xABABABAB`` LE → RSA-2048
  BMU path (existing Wave 10 behaviour, bit-perfect).
- Input file is exactly 256 bytes AND every (r, s) pair is in
  ``[1, n-1]`` for the P-256 curve order n → ECDSA P-256 4× path.
- Operator can force either scheme via ``dcent verify-bmu --scheme {rsa2048,ecdsa_p256_4x,auto}``.

What this module does
=====================
Within those constraints, the realistic offline verification is:

1. **Container-embedded check (always available, RSA path):** every
   signed partition (0x2601 magic) carries an RSA-2048 PEM public key
   inside its 24-byte preamble. This module checks that each embedded
   PEM is well-formed RSA-2048 PKCS#1.

2. **Layer 1 check (when ``miner.pem`` and ``miner.pem.sig`` are
   provided alongside the BMU):** verify the signature over
   ``miner.pem`` using the bundled :data:`BITMAIN_ROOT_PUBKEY_PEM`.

3. **Layer 2 check (when payload + sig files are provided):** verify
   each payload signature using the supplied ``miner.pem``.

4. **VNish ECDSA P-256 4× check (when scheme detected and a payload
   file is supplied via ``--payload``):** load the 256B ``.SIG`` file,
   split into 4 r||s pairs, count how many verify against the
   :data:`vnish_keys.VNISH_PUBKEYS` set, return PASS iff
   ``count >= k`` (default ``k=3``). Until R3 closes this branch
   raises :class:`NotImplementedError`.

The output :class:`VerificationReport` reports exactly which checks
were possible and the verdict for each — no signature flags
"PASS" unless an actual signature was checked.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Literal, Optional, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed, encode_dss_signature

from dcent_toolbox.bmu.parser import (
    BMU_MAGIC,
    SINGLE_BMU_HEADER_LEN,
    SINGLE_BMU_MAGIC,
    BmuContainer,
    BmuPartition,
    BmuSingleContainer,
    BmuSingleHeader,
    city_hash64_bitmain,
    parse_bmu,
    parse_single_bmu,
)
from dcent_toolbox.bmu.vnish_keys import (
    DEFAULT_SIGNATURE_COUNT,
    DEFAULT_THRESHOLD_K,
    ECDSA_P256_RAW_SIG_LEN,
    VNISH_PUBKEYS,
    VNISH_PUBKEYS_AVAILABLE,
    VNISH_SIG_FILE_LEN,
    assert_vnish_pubkeys_loaded,
)

# === Scheme literals =================================================
SchemeName = Literal["rsa2048", "ecdsa_p256_4x", "single_bmu", "auto"]

# === P-256 curve order (secp256r1 / NIST P-256 / prime256v1) =========
# Per ``MINER_BINARY_ANALYSIS.md`` §4 the validation requires
# ``0 < r < n`` and ``0 < s < n`` for each (r, s) pair.
_P256_ORDER_N = int(
    "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551",
    16,
)

# === Bitmain root pub key (filesystem root of trust) ================
# Source: dev-kit bms19j_pro_porting_plan.md §4.6 (extracted from
# stock S19j Pro firmware /etc/bitmain.pub). RSA-2048, exponent 65537.
BITMAIN_ROOT_PUBKEY_PEM = b"""\
-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAurlEiJtIo3NXtYnEHzmh
+iCik/j9PwuZEPIXcxI8Pt6da4Lw5EvsvQLgYU9MmRvIZx14I+9pGb3GRonTg1G5
sojeK306Ipmo0GJP95ESyl7Jz6etKq6dP3nt8BH1LSA6RFgwaZpFiYhugMMquEOM
+mlQQu6EhqX9cTF3HAl0314h39pm15JT/cBOnkIpaFCtVUxbwq24oQ0sln4w3BT0
yTDp3B282E5K6czPY3AWj6Lc4K5Fb5J8YagQ66z02/7Msf2BFbzFxTlUQim4da1P
az0Szgodt5kOy5MWooMpFHPKjd5JGPyVGBhLTTaXfOw4eaMBJ5YZ6DsJERUhhvab
UwIDAQAB
-----END PUBLIC KEY-----
"""

# === S21-Hyd (FR-1.1) generation keys ================================
# Source: S21x_FIRMWARE_UPDATE_FLOW.md §"Public Keys" (extracted from
# stock S21 Hyd firmware /etc/bitmain.pub + /etc/bitmain-adv.pub).
# RSA-2048, exponent 65537. ``bitmain.pub`` is the standard-firmware root
# of trust (verifies the embedded miner.pem inside a single BMU);
# ``bitmain-adv.pub`` signs pool/root advanced-update packages.
BITMAIN_S21_HYD_ROOT_PUBKEY_PEM = b"""\
-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAz6xBmfPvBp8WV7ZksjUI
ureOSSANX7GFOwwxrRVSM7oLdQpxmlers01jSZNIA6x1AFKmMcSfLj3flK7axIVg
o25M47ujAOUkE6G3TSkckw7CX+LYH2ccc/BrIbry+Mf3UYPcklDSDRRtZrTnVRPS
SgF+UTVu0xNI1QAThtlGyfUtPfanmfu9d2YhYIXghbnbdOEm620pOleoU/9/wTnk
J68poRgbhNCDXfHeSjzl8UxM2ZY7iWbsdpQD7RWw/yfXyPYjw+9vEK323ByNapyN
P7eI4+4EeTYb3IFCjoQCz98paRbuDj4agdv+fGAPuhMa0x/JtchJ6cSQIs1ORXUb
XwIDAQAB
-----END PUBLIC KEY-----
"""

BITMAIN_S21_HYD_ADV_PUBKEY_PEM = b"""\
-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA4nK2btpK1JYkkB9t4Krs
NUuxTdGxABFkEP8dWAaf6F+wjZGi8EjVI3ISWEaijXQ0KdY1jP4ijyeEVNIP4mm+
Xt55rTQIuaV2r7U7tko8ZJqlRiS88Ls5ZFs6LYzeledAdL9IPQK4iNFah04JQU9t
P/cPsSZ62C7QhFEGT19DrKcjJ9HP8/424JRt+6suIjkiQPdeFkHoxTVwF+QGiQ04
uUbg2WS+aTVTyJv0pAMPxe1URo9ang3J4X75wOqJl4/9X+W/UDknz5g67zyBzBtU
/6RQQBzZWXgsMp70Gwc55kpUX9TfvEA0sdURD+fms8fVGbzOn23P/A8InVr7Vxbr
SQIDAQAB
-----END PUBLIC KEY-----
"""

# === Per-generation root-key store ==================================
# A single BMU's embedded miner.pem is signed by exactly one Bitmain
# generation root key. Different generations ship different roots, so the
# verifier tries the whole store (or an operator-pinned subset) and
# accepts the miner.pem when ANY known root validates its signature. The
# ``key_id`` that matched is surfaced in the report.
#
# NOTE: ``bitmain-adv.pub`` signs pool/root *advanced* packages, NOT the
# embedded miner.pem — it is included for completeness/inspection but is
# not expected to validate a standard-firmware miner.pem.
BITMAIN_ROOT_PUBKEYS: dict[str, bytes] = {
    "s19j-pro": BITMAIN_ROOT_PUBKEY_PEM,
    "s21-hyd": BITMAIN_S21_HYD_ROOT_PUBKEY_PEM,
    "s21-hyd-adv": BITMAIN_S21_HYD_ADV_PUBKEY_PEM,
}
"""Generation ``key_id`` → root public-key PEM bytes."""

# Roots that sign the embedded miner.pem (standard-firmware root of
# trust). The ``-adv`` key signs advanced packages, not miner.pem, so it
# is excluded from the default single-BMU trust set.
_SINGLE_BMU_ROOT_KEY_IDS = ("s21-hyd", "s19j-pro")

# Stock BBCtrl public key from the pinned June 2021 S19j recovery archive.
BITMAIN_BBCTRL_ROOT_ID = "bitmain-bbctrl-20210622"
BITMAIN_BBCTRL_ROOT_PUBKEY_PEM = b"""-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAsEfWXyujbEaMTvT/YCvs
o484ADFndcYWLcfhwJ0EcHhXnS5CbHrPJNytZLiLNGKegynYDeSR67ypWd0EFq8b
f+VKPJN4wMJbbe8WW8ppo6o0B13AdsodqRYQJKLJzn4W2wtrrUlUpo6m5Ncm8wLW
GX2fgvopd+Ln9fSXhqLVuvGPJ3wQOvmu7ty1sqNSoA1jmTMz1OblUKr9GGM9fpxb
fl8IjIF0/u0no2w8qOz3NBhIpZu9hwlZWLMGltqrGcKWTJ15FuS+YIORN8zS4JMJ
OZYqlT/nXvmWmFX1uYAJdJP6BIrcVaUI/ka/Oa0STsqaNsWywM8BgwlkMA5SMkc0
eQIDAQAB
-----END PUBLIC KEY-----
"""
_BBCTRL_BHB42_SUBTYPE = "BBCtrl_BHB42XXX"


def _verdict(name: str, ok: bool, detail: str = "") -> dict:
    return {"name": name, "ok": ok, "detail": detail}


@dataclass(frozen=True)
class PayloadVerification:
    """Result of one signed-partition / payload verification."""

    name: str
    """Partition variant or payload filename."""
    embedded_pubkey_well_formed: bool
    """True if the embedded 0x2601 RSA-2048 PEM parses as PKCS#1 RSA-2048."""
    embedded_pubkey_bits: Optional[int] = None
    """Bit length of the embedded RSA modulus (None if not parseable)."""
    embedded_pubkey_exponent: Optional[int] = None
    """Public exponent (typically 65537)."""
    payload_signature_verified: Optional[bool] = None
    """True/False if a payload signature was provided + verified.
    None if no .sig file was supplied (i.e. FileParser-gated)."""
    detail: str = ""


@dataclass(frozen=True)
class EcdsaP256VerificationDetail:
    """Result of a 4× ECDSA P-256 verification against a payload.

    Wave 11 addition. ``valid_count`` is the number of (sig_i, key_j)
    pairs that verified out of ``DEFAULT_SIGNATURE_COUNT * len(pubkeys)``
    total pairs tried. ``passed`` is ``valid_count >= threshold_k``.
    """

    payload_name: str
    """File name or identifier of the signed component."""
    sig_file_path: Optional[Path]
    """Path of the 256-byte .SIG file that was verified, if known."""
    threshold_k: int
    """Minimum number of valid (sig, key) matches required to pass."""
    pubkey_count: int
    """Number of authorized pubkeys checked. Must equal 4 in production."""
    valid_count: int
    """Total number of (sig_i, key_j) pairs that verified."""
    passed: bool
    """True iff ``valid_count >= threshold_k``."""
    detail: str = ""


@dataclass(frozen=True)
class SingleBmuComponentVerification:
    """Per-component result of an inner single-BMU verify chain."""

    index: int
    name: str
    type_id: int
    size: int
    signature_verified: Optional[bool]
    """True/False if the per-file ``.sig`` was checked against miner.pem.
    None only if the component data/sig could not be read."""
    detail: str = ""


@dataclass(frozen=True)
class SingleBmuVerification:
    """Result of verifying an inner single-BMU (magic 0x26) chain.

    Mirrors FileParser ``sub_12C40`` + the ``bmu.py`` oracle:
    root → miner.pem → per-component → trailing master signature.
    """

    file_size: int
    firmware_version: str
    file_count: int
    size_check_ok: bool
    """On-disk size equals the header's implied size."""
    file_count_check_ok: bool
    """content-bitmap popcount equals file_count."""
    miner_pem_well_formed: bool
    """The embedded miner.pem parses as RSA-2048 PKCS#1."""
    miner_pem_verified: Optional[bool]
    """miner.pem signature verified against a known root key (None if no
    root key could be loaded)."""
    root_key_id: Optional[str]
    """Which root ``key_id`` validated miner.pem (None if none matched)."""
    components: List[SingleBmuComponentVerification] = field(default_factory=list)
    master_signature_verified: Optional[bool] = None
    """Trailing 256-byte master signature verified against miner.pem."""
    # --- miner-type gate (optional; fail-closed when requested) -------
    miner_type_expected: Optional[str] = None
    miner_type_header_hash: int = 0
    miner_type_expected_hash: Optional[int] = None
    miner_type_match: Optional[bool] = None
    """None if no --miner-type was supplied; True/False otherwise."""
    miner_type_sku_recognized: Optional[bool] = None
    miner_type_chip: Optional[str] = None
    detail: str = ""

    def chain_ok(self) -> bool:
        """True only if EVERY checked step passed (fail-closed)."""
        if not (self.size_check_ok and self.file_count_check_ok):
            return False
        if not self.miner_pem_well_formed:
            return False
        if self.miner_pem_verified is not True:
            return False
        if self.master_signature_verified is not True:
            return False
        if any(c.signature_verified is not True for c in self.components):
            return False
        if self.miner_type_match is False:
            return False
        return True


@dataclass(frozen=True)
class VerificationReport:
    """Full BMU / firmware verification output. Read-only inspection."""

    bmu_path: Path
    scheme: SchemeName = "rsa2048"
    """Which signing scheme this report describes. Wave 11 addition."""
    layer1_root_pubkey_loaded: bool = False
    """RSA path: True if the bundled bitmain.pub parsed."""
    layer1_miner_pem_supplied: bool = False
    """RSA path: True if a miner.pem was provided alongside the BMU."""
    layer1_miner_pem_signature_supplied: bool = False
    """RSA path: True if miner.pem.sig was provided."""
    layer1_verified: Optional[bool] = None
    """RSA path: True/False if layer 1 check could be run. None if either
    miner.pem or miner.pem.sig was not supplied."""
    layer1_detail: str = ""
    payload_verifications: List[PayloadVerification] = field(default_factory=list)
    """RSA path: one entry per signed partition in the BMU."""
    ecdsa_verifications: List[EcdsaP256VerificationDetail] = field(default_factory=list)
    """ECDSA path: one entry per signed component checked."""
    single_bmu: Optional[SingleBmuVerification] = None
    """single_bmu path: the inner 0x26 verify-chain result."""

    def overall_status(self) -> str:
        """Single-line summary suitable for CLI output.

        RSA-2048 path values:
        - ``"PASS_LAYER1"`` if layer 1 verified True
        - ``"PASS_EMBEDDED_ONLY"`` if all embedded PEMs are well-formed but
          no signature files were supplied
        - ``"FAIL_LAYER1"`` if layer 1 was checked and failed
        - ``"FAIL_PARSE"`` if any embedded PEM is not RSA-2048

        ECDSA P-256 4× path values:
        - ``"PASS_ECDSA_THRESHOLD"`` if every checked component passed.
        - ``"FAIL_ECDSA_THRESHOLD"`` if any checked component fell below
          its threshold k.
        - ``"PASS_ECDSA_DETECTED_ONLY"`` if the scheme was detected but
          no payload was supplied for verification.
        """
        if self.scheme == "single_bmu":
            sb = self.single_bmu
            if sb is None:
                return "FAIL_SINGLE_BMU"
            if sb.miner_type_match is False:
                # Cross-model firmware — fail closed, explicitly.
                return "FAIL_MINER_TYPE"
            return "PASS_SINGLE_BMU" if sb.chain_ok() else "FAIL_SINGLE_BMU"
        if self.scheme == "ecdsa_p256_4x":
            if not self.ecdsa_verifications:
                return "PASS_ECDSA_DETECTED_ONLY"
            if all(v.passed for v in self.ecdsa_verifications):
                return "PASS_ECDSA_THRESHOLD"
            return "FAIL_ECDSA_THRESHOLD"
        if self.layer1_verified is False:
            return "FAIL_LAYER1"
        if any(not pv.embedded_pubkey_well_formed for pv in self.payload_verifications):
            return "FAIL_PARSE"
        if self.layer1_verified is True:
            return "PASS_LAYER1"
        return "PASS_EMBEDDED_ONLY"


def _check_embedded_pem(pem_bytes: bytes) -> tuple[bool, Optional[int], Optional[int], str]:
    """Return (ok, key_bits, exponent, detail) for an embedded PEM."""
    try:
        key = serialization.load_pem_public_key(pem_bytes)
    except Exception as exc:  # pragma: no cover — exercised via parse_bmu
        return False, None, None, f"PEM load failed: {exc}"
    if not isinstance(key, rsa.RSAPublicKey):
        return False, None, None, f"not RSA: {type(key).__name__}"
    nums = key.public_numbers()
    bits = nums.n.bit_length()
    if bits < 2040 or bits > 2056:
        return False, bits, nums.e, f"unexpected key size {bits} bits"
    return True, bits, nums.e, "ok"


def _verify_signature(
    pubkey: rsa.RSAPublicKey,
    payload: bytes,
    signature: bytes,
    *,
    hash_alg: hashes.HashAlgorithm,
) -> tuple[bool, str]:
    try:
        pubkey.verify(
            signature,
            payload,
            padding.PKCS1v15(),
            hash_alg,
        )
        return True, "ok"
    except InvalidSignature:
        return False, "InvalidSignature"
    except Exception as exc:  # pragma: no cover
        return False, f"verify error: {exc}"


def _is_p256_scalar_in_range(value: int) -> bool:
    """Return True iff ``0 < value < n`` for the P-256 curve order ``n``."""
    return 0 < value < _P256_ORDER_N


def _split_4x_ecdsa_p256(sig_blob: bytes) -> List[Tuple[int, int]]:
    """Split a 256-byte VNish .SIG blob into 4 ``(r, s)`` integer pairs.

    Each chunk is 64 bytes: 32B big-endian r || 32B big-endian s.

    Raises:
        ValueError: if ``sig_blob`` is not exactly 256 bytes or any of
            the 4 (r, s) pairs falls outside the P-256 curve order.
    """
    if len(sig_blob) != VNISH_SIG_FILE_LEN:
        raise ValueError(
            f"VNish ECDSA P-256 4× sig blob must be {VNISH_SIG_FILE_LEN} bytes, "
            f"got {len(sig_blob)}"
        )
    pairs: List[Tuple[int, int]] = []
    for i in range(DEFAULT_SIGNATURE_COUNT):
        chunk = sig_blob[i * ECDSA_P256_RAW_SIG_LEN:(i + 1) * ECDSA_P256_RAW_SIG_LEN]
        r = int.from_bytes(chunk[0:32], "big")
        s = int.from_bytes(chunk[32:64], "big")
        if not _is_p256_scalar_in_range(r) or not _is_p256_scalar_in_range(s):
            raise ValueError(
                f"VNish ECDSA P-256 sig {i}: (r, s) outside curve order range "
                f"(r ok={_is_p256_scalar_in_range(r)}, s ok={_is_p256_scalar_in_range(s)})"
            )
        pairs.append((r, s))
    return pairs


def _detect_signature_scheme(blob: bytes) -> Literal["rsa2048", "ecdsa_p256_4x"]:
    """Auto-detect which signature scheme a binary blob conforms to.

    Detection order (fail-closed):

    1. **BMU magic** ``0xABABABAB`` little-endian at offset 0 →
       ``"rsa2048"`` (Wave 10 BMU container).
    2. **Exactly 256 bytes AND all 4 (r, s) pairs valid for P-256** →
       ``"ecdsa_p256_4x"`` (Wave 11 VNish .SIG file).
    3. Otherwise raises :class:`ValueError`.

    Args:
        blob: First few-hundred bytes of the file under inspection
            (or the whole file if it's a 256B .SIG).

    Returns:
        Scheme name (excluding ``"auto"``).
    """
    if len(blob) >= 4:
        magic = int.from_bytes(blob[0:4], "little")
        if magic == BMU_MAGIC:
            return "rsa2048"
    if len(blob) == VNISH_SIG_FILE_LEN:
        try:
            _split_4x_ecdsa_p256(blob)
            return "ecdsa_p256_4x"
        except ValueError:
            pass
    raise ValueError(
        "Cannot detect signature scheme: input is neither a BMU container "
        f"(magic 0x{BMU_MAGIC:08X}) nor a 256-byte 4×ECDSA-P-256 .SIG blob. "
        "Supply --scheme rsa2048 or --scheme ecdsa_p256_4x to force a path."
    )


def _verify_ecdsa_p256_4x(
    payload_hash: bytes,
    sig_blob: bytes,
    pubkeys: List[bytes],
    k: int,
) -> Tuple[bool, int]:
    """Verify a 256-byte VNish 4× ECDSA P-256 signature blob.

    Each of the 4 raw r||s signatures is converted to ASN.1 DER (via
    :func:`cryptography.hazmat.primitives.asymmetric.utils.encode_dss_signature`)
    and verified against every pubkey in ``pubkeys`` using
    :class:`~cryptography.hazmat.primitives.asymmetric.ec.ECDSA` with a
    :class:`~cryptography.hazmat.primitives.asymmetric.utils.Prehashed`
    digest.

    A match is counted whenever a (sig_i, key_j) pair verifies. The
    function returns ``(passed, valid_count)`` where ``passed`` is
    ``valid_count >= k``.

    Args:
        payload_hash: Pre-computed SHA-256 digest of the signed payload
            (32 bytes).
        sig_blob: Exactly 256-byte 4×ECDSA-P-256 raw blob.
        pubkeys: List of PEM-encoded P-256 SubjectPublicKeyInfo bytes
            (must be length 4 in production).
        k: Threshold — minimum number of valid matches required to
           return ``passed=True``.

    Returns:
        ``(passed, valid_count)``.

    Raises:
        ValueError: if the blob isn't exactly 256B or any (r, s) pair
            is outside the P-256 curve order.
        :class:`cryptography.exceptions.InvalidKey` (or similar): if a
            pubkey fails to load.
    """
    if len(payload_hash) != 32:
        raise ValueError(
            f"ECDSA P-256 verification expects 32-byte SHA-256 digest, "
            f"got {len(payload_hash)} bytes"
        )

    sig_pairs = _split_4x_ecdsa_p256(sig_blob)

    loaded_pubkeys = []
    for idx, pem in enumerate(pubkeys):
        key = serialization.load_pem_public_key(pem)
        if not isinstance(key, ec.EllipticCurvePublicKey):
            raise ValueError(
                f"VNish pubkey #{idx} is not an EC public key: {type(key).__name__}"
            )
        if not isinstance(key.curve, ec.SECP256R1):
            raise ValueError(
                f"VNish pubkey #{idx} is not P-256 (got {key.curve.name})"
            )
        loaded_pubkeys.append(key)

    valid_count = 0
    for r, s in sig_pairs:
        der_sig = encode_dss_signature(r, s)
        for key in loaded_pubkeys:
            try:
                key.verify(
                    der_sig,
                    payload_hash,
                    ec.ECDSA(ec_utils_Prehashed_SHA256()),
                )
                valid_count += 1
                # Don't break — VNish allows the same key to sign multiple
                # of the 4 slots? Per RE2 §4.1 "All 4 signatures in each
                # file are different", so a given (sig_i) should match at
                # most one key. We continue conservatively and count all
                # successful pairs.
            except (InvalidSignature, ValueError, TypeError):
                continue
    return (valid_count >= k, valid_count)


def ec_utils_Prehashed_SHA256():
    """Wrapper that returns a freshly-built ``Prehashed(SHA256())`` instance.

    Kept as a function (rather than a module-level constant) so test
    code can monkey-patch / mock it without touching the cryptography
    library.
    """
    from cryptography.hazmat.primitives.asymmetric.utils import Prehashed

    return Prehashed(hashes.SHA256())


def _verify_bmu_rsa2048(
    bmu_path: Path,
    *,
    miner_pem_path: Optional[Path] = None,
    miner_pem_sig_path: Optional[Path] = None,
    payload_signatures: Optional[dict[str, tuple[Path, Path]]] = None,
) -> VerificationReport:
    """Verify a BMU container's signature chain.

    Args:
        bmu_path: BMU container to verify.
        miner_pem_path: Optional path to ``miner.pem`` extracted from the
            BMU by FileParser (or by an equivalent offline extractor).
            When supplied along with ``miner_pem_sig_path``, layer 1 is
            checked against :data:`BITMAIN_ROOT_PUBKEY_PEM`.
        miner_pem_sig_path: Optional path to ``miner.pem.sig``.
        payload_signatures: Optional mapping of partition variant name
            to ``(payload_path, signature_path)`` tuples. When supplied
            and ``miner_pem_path`` is also supplied, layer 2 verifies
            each payload signature against ``miner.pem``.

    Returns:
        A :class:`VerificationReport` describing every check that was
        performed. Checks that could not be performed (because input
        files were not supplied) report ``None`` rather than ``True``.

    Notes:
        - This function does NOT decrypt encrypted payloads.
        - This function does NOT call ``FileParser``. The full Bitmain
          flow extracts ``miner.pem`` from inside the BMU using
          ``FileParser -s``; that binary is not shipped in DCENT_OS.
    """
    container = parse_bmu(bmu_path)
    bmu_path = Path(bmu_path)

    # === Layer 1: bitmain.pub root of trust ========================
    try:
        root_key = serialization.load_pem_public_key(BITMAIN_ROOT_PUBKEY_PEM)
        if not isinstance(root_key, rsa.RSAPublicKey):
            raise ValueError("bundled root key is not RSA")
        layer1_root_loaded = True
    except Exception:
        root_key = None
        layer1_root_loaded = False

    layer1_pem_supplied = miner_pem_path is not None and Path(miner_pem_path).is_file()
    layer1_sig_supplied = miner_pem_sig_path is not None and Path(miner_pem_sig_path).is_file()

    layer1_verified: Optional[bool] = None
    layer1_detail = ""
    miner_key: Optional[rsa.RSAPublicKey] = None

    if layer1_pem_supplied:
        try:
            miner_pem_bytes = Path(miner_pem_path).read_bytes()
            loaded = serialization.load_pem_public_key(miner_pem_bytes)
            if isinstance(loaded, rsa.RSAPublicKey):
                miner_key = loaded
        except Exception as exc:
            layer1_detail = f"miner.pem load failed: {exc}"

    if layer1_pem_supplied and layer1_sig_supplied and root_key is not None:
        try:
            miner_pem_bytes = Path(miner_pem_path).read_bytes()
            sig_bytes = Path(miner_pem_sig_path).read_bytes()
            ok, detail = _verify_signature(
                root_key, miner_pem_bytes, sig_bytes, hash_alg=hashes.SHA256()
            )
            layer1_verified = ok
            layer1_detail = detail
        except Exception as exc:
            layer1_verified = False
            layer1_detail = f"layer1 verify exception: {exc}"

    # === Layer 2 / embedded PEM well-formed checks =================
    payload_verifications: List[PayloadVerification] = []
    payload_sigs = payload_signatures or {}

    for part in container.partitions:
        if not part.is_signed or part.signed_header is None:
            continue
        embedded_pem = part.signed_header.embedded_pubkey_pem
        ok, bits, exp, detail = _check_embedded_pem(embedded_pem)

        # If a payload .sig was supplied for this partition + we have a
        # miner.pem, run the layer 2 verification.
        payload_sig_ok: Optional[bool] = None
        if part.variant_name in payload_sigs and miner_key is not None:
            payload_path, sig_path = payload_sigs[part.variant_name]
            try:
                payload_bytes = Path(payload_path).read_bytes()
                sig_bytes = Path(sig_path).read_bytes()
                payload_sig_ok, detail2 = _verify_signature(
                    miner_key, payload_bytes, sig_bytes, hash_alg=hashes.SHA256()
                )
                if detail2 != "ok":
                    detail = f"{detail}; layer2: {detail2}"
            except Exception as exc:
                payload_sig_ok = False
                detail = f"{detail}; layer2 exception: {exc}"

        payload_verifications.append(
            PayloadVerification(
                name=part.variant_name or f"partition_{part.index}",
                embedded_pubkey_well_formed=ok,
                embedded_pubkey_bits=bits,
                embedded_pubkey_exponent=exp,
                payload_signature_verified=payload_sig_ok,
                detail=detail,
            )
        )

    return VerificationReport(
        bmu_path=bmu_path,
        scheme="rsa2048",
        layer1_root_pubkey_loaded=layer1_root_loaded,
        layer1_miner_pem_supplied=layer1_pem_supplied,
        layer1_miner_pem_signature_supplied=layer1_sig_supplied,
        layer1_verified=layer1_verified,
        layer1_detail=layer1_detail,
        payload_verifications=payload_verifications,
    )


def _verify_vnish_ecdsa_p256_4x(
    sig_path: Path,
    *,
    payload_path: Optional[Path] = None,
    threshold_k: int = DEFAULT_THRESHOLD_K,
    pubkeys_override: Optional[List[bytes]] = None,
) -> VerificationReport:
    """Verify a VNish 4× ECDSA P-256 .SIG file (256 bytes).

    NOTE: This function exists for scheme-detection completeness and
    always raises :class:`NotImplementedError` via
    :func:`vnish_keys.assert_vnish_pubkeys_loaded` when called without
    ``pubkeys_override``. Wave 5 Q7 (W15.E2, 2026-05-10) confirmed
    VNish v1.2.7 uses RSA-4096 exclusively — no ECDSA P-256 keys exist
    (vnish_ecdsa_pubkey_extraction.md §1 + §9, HIGH confidence).
    ``VNISH_PUBKEYS_AVAILABLE`` stays False; do not enable without new
    RE evidence. The canonical VNish path is RSA-4096
    (master-public.pem → sign-public.pem). The verifier stays
    dual-scheme: RSA-2048 for stock Bitmain BMU (W10), RSA-4096 for
    VNish OTA (W11.6 + W15.E2).

    Args:
        sig_path: Path to the 256-byte .SIG file.
        payload_path: Optional path to the signed payload (UIMAGE,
            update.image.gz, MINER.BTM, devicetree.dtb). When supplied,
            its SHA-256 digest is computed and verified against the
            4 ECDSA signatures.
        threshold_k: Minimum number of valid (sig, key) pairs required.
            Default :data:`vnish_keys.DEFAULT_THRESHOLD_K` = 3.
        pubkeys_override: Test/lab override — supply 4 PEM-encoded
            P-256 SPKI bytes directly, bypassing the
            :data:`vnish_keys.VNISH_PUBKEYS_AVAILABLE` sentinel.
            Production callers should leave this ``None`` and let
            :func:`vnish_keys.assert_vnish_pubkeys_loaded` raise
            :class:`NotImplementedError` until R3 closes.

    Returns:
        A :class:`VerificationReport` with ``scheme="ecdsa_p256_4x"``.
    """
    sig_path = Path(sig_path)
    if not sig_path.is_file():
        raise FileNotFoundError(f"VNish .SIG file not found: {sig_path}")

    sig_blob = sig_path.read_bytes()

    # Resolve pubkey set: explicit override or the production store.
    if pubkeys_override is not None:
        pubkeys = pubkeys_override
    else:
        assert_vnish_pubkeys_loaded()
        pubkeys = list(VNISH_PUBKEYS)

    ecdsa_results: List[EcdsaP256VerificationDetail] = []

    if payload_path is None:
        # Scheme detected, no payload given — surface that clearly.
        ecdsa_results = []
        return VerificationReport(
            bmu_path=sig_path,
            scheme="ecdsa_p256_4x",
            ecdsa_verifications=ecdsa_results,
        )

    payload_bytes = Path(payload_path).read_bytes()
    digest = hashes.Hash(hashes.SHA256())
    digest.update(payload_bytes)
    payload_hash = digest.finalize()

    try:
        passed, valid_count = _verify_ecdsa_p256_4x(
            payload_hash, sig_blob, pubkeys, threshold_k
        )
        detail = (
            f"{valid_count}/{DEFAULT_SIGNATURE_COUNT * len(pubkeys)} pairs valid; "
            f"threshold k={threshold_k}"
        )
    except ValueError as exc:
        passed = False
        valid_count = 0
        detail = f"split error: {exc}"

    ecdsa_results.append(
        EcdsaP256VerificationDetail(
            payload_name=Path(payload_path).name,
            sig_file_path=sig_path,
            threshold_k=threshold_k,
            pubkey_count=len(pubkeys),
            valid_count=valid_count,
            passed=passed,
            detail=detail,
        )
    )

    return VerificationReport(
        bmu_path=sig_path,
        scheme="ecdsa_p256_4x",
        ecdsa_verifications=ecdsa_results,
    )


# === Single-BMU (magic 0x26) verification ===========================
_SB_SIG_LEN = 256


def verify_miner_type(
    bmu: "BmuSingleContainer | BmuSingleHeader | int",
    expected_type_string: str,
) -> Tuple[bool, int, int]:
    """Return ``(match, expected_hash, header_hash)`` for a miner-type gate.

    Computes :func:`~dcent_toolbox.bmu.parser.city_hash64_bitmain` of
    ``expected_type_string`` — the FileParser device hash family, which
    equals stock CityHash64 up to 32 bytes and the reversed Bitmain
    long-form branches beyond (2026-10-12 ghidra-quad lane) — and
    compares it to the ``miner_type_hash`` stored in the single-BMU
    header. A mismatch means the BMU is built for a DIFFERENT model —
    callers MUST fail closed on ``match=False``.

    ``bmu`` may be a :class:`BmuSingleContainer`, a :class:`BmuSingleHeader`,
    or the raw 64-bit header hash.
    """
    if isinstance(bmu, BmuSingleContainer):
        header_hash = bmu.header.miner_type_hash
    elif isinstance(bmu, BmuSingleHeader):
        header_hash = bmu.miner_type_hash
    elif isinstance(bmu, int):
        header_hash = bmu
    else:  # pragma: no cover — defensive
        raise TypeError(f"verify_miner_type: unsupported bmu type {type(bmu).__name__}")
    expected_hash = city_hash64_bitmain(expected_type_string.encode("utf-8"))
    return (expected_hash == header_hash, expected_hash, header_hash)


def _resolve_miner_type_sku(model: str) -> Tuple[Optional[bool], Optional[str]]:
    """Best-effort cross-check of a miner-type string against DCENT's
    SKU→chip catalog. Returns ``(recognized, chip)``; ``recognized`` is
    ``None`` if the catalog could not be consulted."""
    try:
        from dcent_toolbox.core.board_catalog import lookup_by_model
    except Exception:  # pragma: no cover — catalog optional
        return None, None
    try:
        descriptor = lookup_by_model(model)
    except Exception:  # pragma: no cover — defensive
        return None, None
    if descriptor is None:
        return False, None
    chip = None
    asics = getattr(descriptor, "asic_chips", None)
    if asics:
        chip = ", ".join(sorted(asics)) if not isinstance(asics, str) else asics
    return True, chip


def _sha256_file_region(f, offset: int, size: int) -> bytes:
    """Stream-hash ``size`` bytes of the open file ``f`` from ``offset``."""
    f.seek(offset)
    h = hashlib.sha256()
    remaining = size
    while remaining > 0:
        chunk = f.read(min(1 << 20, remaining))
        if not chunk:
            break
        h.update(chunk)
        remaining -= len(chunk)
    return h.digest()


def _resolve_root_key_pems(
    root_keys: Optional[dict],
    root_key_ids: Optional[List[str]],
) -> List[Tuple[str, bytes]]:
    """Resolve the ordered (key_id, pem) list to try for miner.pem."""
    store = root_keys if root_keys is not None else BITMAIN_ROOT_PUBKEYS
    if root_key_ids is not None:
        ids = [k for k in root_key_ids if k in store]
    elif root_keys is not None:
        ids = list(store.keys())
    else:
        ids = list(_SINGLE_BMU_ROOT_KEY_IDS)
    return [(kid, store[kid]) for kid in ids]


def _verify_single_bmu(
    bmu_path: Path,
    *,
    root_keys: Optional[dict] = None,
    root_key_ids: Optional[List[str]] = None,
    miner_type: Optional[str] = None,
) -> VerificationReport:
    """Verify an inner single-BMU (magic ``0x26``) signature chain.

    Implements FileParser ``sub_12C40`` / the ``bmu.py`` oracle:

    1. Verify the embedded ``miner.pem`` signature against a generation
       root key (``bitmain.pub``).
    2. SHA-256 each component + verify its per-file ``.sig`` with
       ``miner.pem``.
    3. Verify the trailing 256-byte master signature over
       ``SHA256(header) || SHA256(component_i) || SHA256(sig_i)`` with
       ``miner.pem``.

    Read-only — no decryption, no network, no device contact.
    """
    container = parse_single_bmu(bmu_path)
    header = container.header
    bmu_path = Path(bmu_path)

    size_ok = container.size_matches()
    fc_ok = container.file_count_matches()

    # --- miner.pem well-formed + load ------------------------------
    miner_key: Optional[rsa.RSAPublicKey] = None
    miner_pem_wf, _bits, _exp, _pdetail = _check_embedded_pem(header.miner_pem)
    if miner_pem_wf:
        try:
            loaded = serialization.load_pem_public_key(header.miner_pem)
            if isinstance(loaded, rsa.RSAPublicKey):
                miner_key = loaded
        except Exception:  # pragma: no cover — guarded by _check_embedded_pem
            miner_key = None

    # --- Layer 1: root key verifies miner.pem.sig ------------------
    root_key_id: Optional[str] = None
    miner_pem_verified: Optional[bool] = None
    any_root_loaded = False
    candidates = _resolve_root_key_pems(root_keys, root_key_ids)
    if root_keys is None and root_key_ids is None and miner_type == _BBCTRL_BHB42_SUBTYPE:
        candidates.append((BITMAIN_BBCTRL_ROOT_ID, BITMAIN_BBCTRL_ROOT_PUBKEY_PEM))
    for kid, pem in candidates:
        try:
            rk = serialization.load_pem_public_key(pem)
        except Exception:  # pragma: no cover
            continue
        if not isinstance(rk, rsa.RSAPublicKey):
            continue
        any_root_loaded = True
        ok, _ = _verify_signature(
            rk, header.miner_pem, header.pem_signature, hash_alg=hashes.SHA256()
        )
        if ok:
            miner_pem_verified = True
            root_key_id = kid
            break
    if miner_pem_verified is None and any_root_loaded:
        miner_pem_verified = False

    # --- Layer 2: per-component signatures + master hash inputs -----
    components: List[SingleBmuComponentVerification] = []
    master_verified: Optional[bool] = None
    check = bytearray()
    check += hashlib.sha256(header.raw_header).digest()
    comp_data_digests: List[bytes] = []
    sig_digests: List[bytes] = []

    with bmu_path.open("rb") as f:
        for fd in header.files:
            sig_verified: Optional[bool] = None
            cdetail = ""
            data_end = fd.data_offset + fd.size
            sig_end = fd.sig_offset + _SB_SIG_LEN
            if data_end > container.file_size or sig_end > container.file_size:
                cdetail = "component data/sig extends past end of file"
                comp_data_digests.append(b"\x00" * 32)
                sig_digests.append(b"\x00" * 32)
            else:
                data_digest = _sha256_file_region(f, fd.data_offset, fd.size)
                f.seek(fd.sig_offset)
                sig = f.read(_SB_SIG_LEN)
                comp_data_digests.append(data_digest)
                sig_digests.append(hashlib.sha256(sig).digest())
                if miner_key is not None:
                    try:
                        miner_key.verify(
                            sig,
                            data_digest,
                            padding.PKCS1v15(),
                            Prehashed(hashes.SHA256()),
                        )
                        sig_verified = True
                        cdetail = "ok"
                    except InvalidSignature:
                        sig_verified = False
                        cdetail = "InvalidSignature"
                    except Exception as exc:  # pragma: no cover
                        sig_verified = False
                        cdetail = f"verify error: {exc}"
            components.append(
                SingleBmuComponentVerification(
                    index=fd.index,
                    name=fd.name,
                    type_id=fd.type_id,
                    size=fd.size,
                    signature_verified=sig_verified,
                    detail=cdetail,
                )
            )

        # Master signature = SHA256(header) || comp hashes || sig hashes,
        # signed by miner.pem; stored as the last 256 bytes of the file.
        for d in comp_data_digests:
            check += d
        for d in sig_digests:
            check += d
        if container.file_size >= _SB_SIG_LEN and miner_key is not None:
            f.seek(container.file_size - _SB_SIG_LEN)
            master_sig = f.read(_SB_SIG_LEN)
            if len(master_sig) == _SB_SIG_LEN:
                try:
                    miner_key.verify(
                        master_sig,
                        bytes(check),
                        padding.PKCS1v15(),
                        hashes.SHA256(),
                    )
                    master_verified = True
                except InvalidSignature:
                    master_verified = False
                except Exception:  # pragma: no cover
                    master_verified = False

    # --- Optional miner-type gate (fail-closed) --------------------
    mt_expected = None
    mt_expected_hash: Optional[int] = None
    mt_match: Optional[bool] = None
    mt_sku_recognized: Optional[bool] = None
    mt_chip: Optional[str] = None
    if miner_type is not None:
        mt_expected = miner_type
        match, expected_hash, _ = verify_miner_type(header, miner_type)
        mt_expected_hash = expected_hash
        mt_match = match
        mt_sku_recognized, mt_chip = _resolve_miner_type_sku(miner_type)

    detail = ""
    if not size_ok:
        detail = "size check FAILED"
    elif not fc_ok:
        detail = "file-count/bitmap check FAILED"

    single = SingleBmuVerification(
        file_size=container.file_size,
        firmware_version=header.firmware_version,
        file_count=header.file_count,
        size_check_ok=size_ok,
        file_count_check_ok=fc_ok,
        miner_pem_well_formed=miner_pem_wf,
        miner_pem_verified=miner_pem_verified,
        root_key_id=root_key_id,
        components=components,
        master_signature_verified=master_verified,
        miner_type_expected=mt_expected,
        miner_type_header_hash=header.miner_type_hash,
        miner_type_expected_hash=mt_expected_hash,
        miner_type_match=mt_match,
        miner_type_sku_recognized=mt_sku_recognized,
        miner_type_chip=mt_chip,
        detail=detail,
    )
    return VerificationReport(
        bmu_path=bmu_path,
        scheme="single_bmu",
        layer1_root_pubkey_loaded=any_root_loaded,
        single_bmu=single,
    )


def verify_bmu(
    bmu_path: Path,
    *,
    miner_pem_path: Optional[Path] = None,
    miner_pem_sig_path: Optional[Path] = None,
    payload_signatures: Optional[dict[str, tuple[Path, Path]]] = None,
    scheme: SchemeName = "auto",
    payload_path: Optional[Path] = None,
    threshold_k: int = DEFAULT_THRESHOLD_K,
    pubkeys_override: Optional[List[bytes]] = None,
    miner_type: Optional[str] = None,
    root_keys: Optional[dict] = None,
    root_key_ids: Optional[List[str]] = None,
) -> VerificationReport:
    """Verify a BMU container OR a VNish .SIG file (auto-detect).

    Wave 11 dispatcher. The legacy Wave 10 RSA-2048 path is preserved
    bit-perfectly; the ECDSA P-256 4× path is permanently disabled
    per Wave 5 Q7 (W15.E1, 2026-05-10) — VNish v1.2.7 uses RSA-4096
    exclusively (see :mod:`dcent_toolbox.bmu.vnish_keys`). The
    detector still routes 256-byte blobs to the ECDSA branch, where
    :func:`vnish_keys.assert_vnish_pubkeys_loaded` raises immediately
    rather than silently approving.

    Args:
        bmu_path: BMU container OR VNish .SIG file to verify.
        miner_pem_path: RSA path only — see :func:`_verify_bmu_rsa2048`.
        miner_pem_sig_path: RSA path only — see :func:`_verify_bmu_rsa2048`.
        payload_signatures: RSA path only — see :func:`_verify_bmu_rsa2048`.
        scheme: ``"auto"`` (default), ``"rsa2048"``, or
            ``"ecdsa_p256_4x"``. ``"auto"`` calls
            :func:`_detect_signature_scheme`.
        payload_path: ECDSA path only — payload file whose SHA-256
            digest the .SIG signs. If omitted, the report only confirms
            the scheme was detected.
        threshold_k: ECDSA path only — k-of-4 threshold (default 3).
        pubkeys_override: ECDSA path only — explicit pubkey list for
            testing.
        miner_type: single_bmu path only — expected miner-type string
            (e.g. ``"Antminer S19 Pro"``). When supplied, a CityHash64
            mismatch against the header fails closed
            (``overall="FAIL_MINER_TYPE"``). ``BBCtrl_BHB42XXX`` also
            enables the stock BBCtrl recovery root when no root override
            was supplied.
        root_keys: single_bmu path only — override the generation
            root-key store (``{key_id: pem_bytes}``).
        root_key_ids: single_bmu path only — restrict which store keys
            are tried, in order.

    Returns:
        A :class:`VerificationReport` describing every check that
        was run.

    Auto-detection also routes a file whose first byte is ``0x26`` and
    whose size is ≥ 2048 bytes to the inner single-BMU verify chain.
    """
    bmu_path = Path(bmu_path)
    if not bmu_path.is_file():
        raise FileNotFoundError(f"file not found: {bmu_path}")

    resolved_scheme: SchemeName
    if scheme == "auto":
        # Read enough of the file to disambiguate. BMU header needs 4B;
        # VNish .SIG is always exactly 256B, so just slurp it (small).
        size = bmu_path.stat().st_size
        with bmu_path.open("rb") as f:
            head = f.read(min(size, max(VNISH_SIG_FILE_LEN, 4)))
        if size >= SINGLE_BMU_HEADER_LEN and len(head) >= 1 and head[0] == SINGLE_BMU_MAGIC:
            resolved_scheme = "single_bmu"
        else:
            resolved_scheme = _detect_signature_scheme(head)
    else:
        resolved_scheme = scheme  # type: ignore[assignment]

    if resolved_scheme == "single_bmu":
        return _verify_single_bmu(
            bmu_path,
            root_keys=root_keys,
            root_key_ids=root_key_ids,
            miner_type=miner_type,
        )
    if resolved_scheme == "rsa2048":
        return _verify_bmu_rsa2048(
            bmu_path,
            miner_pem_path=miner_pem_path,
            miner_pem_sig_path=miner_pem_sig_path,
            payload_signatures=payload_signatures,
        )
    if resolved_scheme == "ecdsa_p256_4x":
        return _verify_vnish_ecdsa_p256_4x(
            bmu_path,
            payload_path=payload_path,
            threshold_k=threshold_k,
            pubkeys_override=pubkeys_override,
        )
    raise ValueError(f"unknown scheme: {resolved_scheme!r}")
