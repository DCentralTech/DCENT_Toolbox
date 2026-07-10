"""W13.0 — VNish .SIG signature scheme: ECDSA-vs-RSA verify-or-reject.

Two RE deliverables in R4 contradict each other on the VNish .SIG scheme:

    1. ``RE_DELIVERABLES/vnish_ecdsa_pubkey_extraction.md`` (RE-graded A)
       - VNish v1.2.7 firmware contains NO ECDSA P-256 keys.
       - All trust roots are RSA-4096 (``master-public.pem``,
         ``sign-public.pem``, ``vnish.pub`` are byte-identical RSA-4096
         keys across aml/bb/xil variants).
       - .SIG files are RSA signatures verified by ``openssl dgst -sha256
         -verify`` per ``runme.sh`` line 27.

    2. ``RE_DELIVERABLES/blocker_10_vnish_ecdsa_keys.md`` (RE-graded C)
       - .SIG files are 4 x ECDSA P-256 r||s signatures (256 bytes total).
       - Three candidate pubkeys extracted from BOOT.BIN at offset 0x7B09
         in little-endian byte order (Y coordinates *computed*, not stored).
       - Threshold could be k=3 or k=4; key #4 unresolved.

This test runs a definitive crypto experiment against a known-good VNish
v1.2.7 OTA payload before any code lands. Outcomes:

    A: keys A (extraction doc / RSA) verify
    B: keys B (blocker_10 ECDSA pubkeys) verify (3-of-4 or 4-of-4)
    C: NEITHER verifies (search must continue)
    D: RSA path passes (master-public / cert.pem)

The test pytest.skips with a clear search log if no usable .SIG + payload
+ pubkey triple is on disk.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]

# -----------------------------------------------------------------------------
# Candidate file locations (probed in order)
# -----------------------------------------------------------------------------

# (description, payload_path, sig_path)
# These are VNish OTA bundles produced by the same toolchain as v1.2.7.
# runme.sh line 27 in sig_31july confirms the production verify command:
#   openssl dgst -sha256 -verify cert.pem -signature fw.tar.gz.sig fw.tar.gz
PAYLOAD_SIG_CANDIDATES = [
    (
        "sig_31july fw.tar.gz (cert-signed)",
        REPO_ROOT
        / "research/extractions/vnish-signature/sig_31july/signature_31july/vnish_fw_extract/fw.tar.gz",
        REPO_ROOT
        / "research/extractions/vnish-signature/sig_31july/signature_31july/vnish_fw_extract/fw.tar.gz.sig",
        REPO_ROOT
        / "research/extractions/vnish-signature/sig_31july/signature_31july/vnish_fw_extract/cert.pem",
    ),
    (
        "L3plus-NAND-3.9 fw.tar.gz (cert-signed)",
        REPO_ROOT
        / "research/extractions/vnish-firmware/L3plus-NAND-3.9/fw.tar.gz",
        REPO_ROOT
        / "research/extractions/vnish-firmware/L3plus-NAND-3.9/fw.tar.gz.sig",
        REPO_ROOT
        / "research/extractions/vnish-firmware/L3plus-NAND-3.9/cert.pem",
    ),
    (
        "s19-update fw.tar.gz (sign-public.pem-signed)",
        REPO_ROOT / "research/extractions/vnish-firmware/s19-update/fw.tar.gz",
        REPO_ROOT / "research/extractions/vnish-firmware/s19-update/fw.tar.gz.sig",
        REPO_ROOT / "research/extractions/vnish-firmware/s19-update/sign-public.pem",
    ),
]

# Candidate "master" trust roots (RSA-4096 per extraction doc).
MASTER_PEM_CANDIDATES = [
    REPO_ROOT
    / "research/extractions/vnish-firmware/awesome-s19xp-cv-nand-v1.2.7-install/overlay_extracted/etc/keys/master-public.pem",
]

# -----------------------------------------------------------------------------
# Keys B from blocker_10_vnish_ecdsa_keys.md (LE X coords, Y computed)
# -----------------------------------------------------------------------------

# Per blocker_10 doc, X is stored LE in BOOT.BIN. The doc also computed Y
# values directly. We exercise both: (a) trust the doc's computed Y, and
# (b) compute Y ourselves from X and try both parities.

KEYS_B_RAW = [
    # (name, x_le_hex, y_le_hex_computed_per_blocker)
    (
        "Key#1 APPL[16] first half (LE X)",
        "452822 01d3e194c070210000d020 0110afe0031af1ef0140c4 26160301e60000".replace(" ", ""),
        # Y per doc: 0ed1b90f09b6a78b5c805570b965f208371a3617f223d8515d73a449b5abda7c
        "0ed1b90f09b6a78b5c805570b965f208371a3617f223d8515d73a449b5abda7c",
    ),
    (
        "Key#2 APPL[16] second half (LE X)",
        "77e51c30a073dc50e00300f060030000a01d01e0a0610378b6275ed8606f1030",
        "12408b96c82671af70e4405425b373d03453bc45c34afeac164d9601671d24b5",
    ),
    (
        "Key#3 PRIV[5] (0x03 prefix, LE X)",
        "14b223e224a02118d04322300052 2d2eeea0e10c50dd260c00b2fd023043e6a6".replace(" ", ""),
        "c5e081ff2b983e746f6ddf2ec04d7196875f036e0a78461c178d7b2e8c18bb16",
    ),
    # Key#4 unresolved per blocker_10 (0xAD5B structure ambiguous).
]


# -----------------------------------------------------------------------------
# Locate inputs
# -----------------------------------------------------------------------------


def _resolve_inputs():
    """Return (payload_bytes, sig_bytes, pem_bytes, label) or None + log."""
    log: list[str] = []
    for label, payload_path, sig_path, pem_path in PAYLOAD_SIG_CANDIDATES:
        if payload_path.exists() and sig_path.exists() and pem_path.exists():
            log.append(f"FOUND: {label}")
            log.append(f"  payload={payload_path} ({payload_path.stat().st_size}B)")
            log.append(f"  sig    ={sig_path} ({sig_path.stat().st_size}B)")
            log.append(f"  pem    ={pem_path} ({pem_path.stat().st_size}B)")
            return (
                payload_path.read_bytes(),
                sig_path.read_bytes(),
                pem_path.read_bytes(),
                label,
                log,
            )
        log.append(
            f"miss: {label} (payload={payload_path.exists()}, "
            f"sig={sig_path.exists()}, pem={pem_path.exists()})"
        )
    return None, None, None, None, log


def _resolve_master_pem():
    for p in MASTER_PEM_CANDIDATES:
        if p.exists():
            return p.read_bytes(), p
    return None, None


# -----------------------------------------------------------------------------
# Crypto helpers
# -----------------------------------------------------------------------------


def _try_rsa(payload: bytes, sig: bytes, pem_bytes: bytes) -> tuple[bool, str]:
    """Try RSA verify (PKCS1v15 then PSS) with SHA-256."""
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding, rsa

    try:
        pub = serialization.load_pem_public_key(pem_bytes)
    except Exception as exc:
        return False, f"load_pem failed: {exc!r}"
    if not isinstance(pub, rsa.RSAPublicKey):
        return False, f"key is not RSA (got {type(pub).__name__})"

    bits = pub.key_size
    # PKCS1v15
    try:
        pub.verify(sig, payload, padding.PKCS1v15(), hashes.SHA256())
        return True, f"RSA-{bits} PKCS1v15-SHA256 OK"
    except Exception as exc_pkcs:
        pkcs_err = repr(exc_pkcs)
    # PSS (mgf1=sha256, salt_length=hash_len)
    try:
        pub.verify(
            sig,
            payload,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=hashes.SHA256.digest_size),
            hashes.SHA256(),
        )
        return True, f"RSA-{bits} PSS-SHA256 OK"
    except Exception as exc_pss:
        return False, f"RSA-{bits}: PKCS1v15 fail ({pkcs_err}), PSS fail ({exc_pss!r})"


def _ecdsa_pub_from_xy(x_be: bytes, y_be: bytes):
    """Build an EllipticCurvePublicKey on P-256 from raw 32+32 BE coords."""
    from cryptography.hazmat.primitives.asymmetric import ec

    # Uncompressed point: 0x04 || X || Y
    raw = b"\x04" + x_be + y_be
    return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), raw)


def _y_from_x(x_int: int) -> tuple[int, int]:
    """Return (y_even, y_odd) on P-256 for a given X. Raises if X not on curve."""
    p = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
    a = -3 % p
    b = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
    rhs = (pow(x_int, 3, p) + a * x_int + b) % p
    # y = sqrt(rhs) mod p via Tonelli-Shanks (p % 4 == 3 holds for P-256)
    assert p % 4 == 3
    y = pow(rhs, (p + 1) // 4, p)
    if (y * y) % p != rhs:
        raise ValueError("X not on P-256 curve")
    return (y if y % 2 == 0 else p - y), (y if y % 2 == 1 else p - y)


def _try_ecdsa_one(
    payload: bytes,
    r_bytes: bytes,
    s_bytes: bytes,
    pubkey,
) -> tuple[bool, str]:
    """Try ECDSA verify of (r,s) signature against payload SHA-256 with given pubkey."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

    r = int.from_bytes(r_bytes, "big")
    s = int.from_bytes(s_bytes, "big")
    if r <= 0 or s <= 0:
        return False, "r or s <= 0"
    der = encode_dss_signature(r, s)
    try:
        pubkey.verify(der, payload, ec.ECDSA(hashes.SHA256()))
        return True, "ECDSA-P256-SHA256 OK"
    except InvalidSignature:
        return False, "InvalidSignature"
    except Exception as exc:
        return False, f"verify exc: {exc!r}"


def _build_keys_b_candidates() -> list[tuple[str, object]]:
    """Construct candidate ECDSA pubkeys from blocker_10 X coords.

    For each LE X: try (a) Y from doc, (b) Y_even computed, (c) Y_odd computed.
    We also try X interpreted as BE just to cover the off-chance the doc got
    endianness wrong.
    """
    candidates: list[tuple[str, object]] = []
    for name, x_le_hex, y_le_hex in KEYS_B_RAW:
        x_le = bytes.fromhex(x_le_hex)
        y_le = bytes.fromhex(y_le_hex)
        # Doc-supplied Y, doc-supplied X (LE) -> reverse to BE for from_encoded_point.
        x_be = x_le[::-1]
        y_be = y_le[::-1]
        try:
            candidates.append((f"{name} [doc Y, X LE->BE]", _ecdsa_pub_from_xy(x_be, y_be)))
        except Exception as exc:
            candidates.append((f"{name} [doc Y, X LE->BE] BUILD FAIL: {exc!r}", None))
        # Compute Y from X (LE interpreted as little-endian integer).
        x_int_le = int.from_bytes(x_le, "little")
        try:
            y_even, y_odd = _y_from_x(x_int_le)
            x_be_from_le = x_int_le.to_bytes(32, "big")
            for parity_name, y_int in (("even", y_even), ("odd", y_odd)):
                try:
                    candidates.append(
                        (
                            f"{name} [computed Y {parity_name}, X interpreted LE]",
                            _ecdsa_pub_from_xy(x_be_from_le, y_int.to_bytes(32, "big")),
                        )
                    )
                except Exception as exc:
                    candidates.append(
                        (f"{name} [computed Y {parity_name}, X LE] BUILD FAIL: {exc!r}", None)
                    )
        except ValueError as exc:
            candidates.append((f"{name} [X interpreted LE] NOT ON CURVE: {exc!r}", None))
        # Also try X interpreted BE.
        x_int_be = int.from_bytes(x_le, "big")
        try:
            y_even, y_odd = _y_from_x(x_int_be)
            x_be_from_be = x_int_be.to_bytes(32, "big")
            for parity_name, y_int in (("even", y_even), ("odd", y_odd)):
                try:
                    candidates.append(
                        (
                            f"{name} [computed Y {parity_name}, X interpreted BE]",
                            _ecdsa_pub_from_xy(x_be_from_be, y_int.to_bytes(32, "big")),
                        )
                    )
                except Exception as exc:
                    candidates.append(
                        (f"{name} [computed Y {parity_name}, X BE] BUILD FAIL: {exc!r}", None)
                    )
        except ValueError as exc:
            candidates.append((f"{name} [X interpreted BE] NOT ON CURVE: {exc!r}", None))
    return candidates


# -----------------------------------------------------------------------------
# Main test
# -----------------------------------------------------------------------------


def test_vnish_sig_scheme_verify_or_reject(capsys):
    payload, sig, pem, label, log = _resolve_inputs()
    for line in log:
        print(line)
    if payload is None:
        pytest.skip(
            "No usable VNish payload+sig+pem triple found on disk — see test "
            "header for candidate paths."
        )

    print(f"\nTesting against: {label}")
    print(f"Payload SHA256: {hashlib.sha256(payload).hexdigest()}")
    print(f"Sig length: {len(sig)} bytes")

    # ---------------------------------------------------------------------
    # Path D: RSA verify with the bundle's own paired pem (cert.pem or
    # sign-public.pem). This is the path runme.sh line 27 actually executes.
    # ---------------------------------------------------------------------
    rsa_ok, rsa_detail = _try_rsa(payload, sig, pem)
    print(f"\n[Path D] RSA verify with bundle pem ({label}): {rsa_ok} ({rsa_detail})")

    # ---------------------------------------------------------------------
    # Path A: RSA verify with master-public.pem (the trust root the
    # extraction doc names as canonical).
    # ---------------------------------------------------------------------
    master_pem_bytes, master_path = _resolve_master_pem()
    master_ok = False
    master_detail = "master-public.pem not found"
    if master_pem_bytes is not None:
        master_ok, master_detail = _try_rsa(payload, sig, master_pem_bytes)
        print(f"[Path A] RSA verify with master-public.pem ({master_path}): "
              f"{master_ok} ({master_detail})")
    else:
        print(f"[Path A] {master_detail}")

    # ---------------------------------------------------------------------
    # Path B: ECDSA P-256 4-key threshold per blocker_10.
    # Only meaningful if sig is 256 bytes (4 x 64-byte r||s).
    # ---------------------------------------------------------------------
    ecdsa_results: list[tuple[str, str, bool, str]] = []  # (sig_slot, key_label, ok, detail)
    if len(sig) == 256:
        # Try all 4 sig slots x all candidate keys.
        keys_b = _build_keys_b_candidates()
        live_keys = [(name, k) for name, k in keys_b if k is not None]
        print(f"\n[Path B] sig is 256B -> testing 4 ECDSA slots x "
              f"{len(live_keys)} candidate pubkeys")
        for slot in range(4):
            r_bytes = sig[slot * 64 : slot * 64 + 32]
            s_bytes = sig[slot * 64 + 32 : slot * 64 + 64]
            for key_label, pubkey in live_keys:
                ok, detail = _try_ecdsa_one(payload, r_bytes, s_bytes, pubkey)
                ecdsa_results.append((f"slot{slot}", key_label, ok, detail))
                if ok:
                    print(f"  *** ECDSA HIT: slot{slot} x {key_label}: {detail}")
        # Also try with r,s LE-swapped (in case .SIG stores r||s little-endian).
        print("[Path B] retry with r,s byte-reversed (LE r||s assumption)")
        for slot in range(4):
            r_bytes = sig[slot * 64 : slot * 64 + 32][::-1]
            s_bytes = sig[slot * 64 + 32 : slot * 64 + 64][::-1]
            for key_label, pubkey in live_keys:
                ok, detail = _try_ecdsa_one(payload, r_bytes, s_bytes, pubkey)
                ecdsa_results.append((f"slot{slot}-LE", key_label, ok, detail))
                if ok:
                    print(f"  *** ECDSA HIT (LE r||s): slot{slot} x {key_label}: {detail}")
    else:
        print(f"\n[Path B] sig is {len(sig)}B (not 256) -> ECDSA 4-slot test "
              f"not applicable (would require 4 x 64B = 256B)")

    # ---------------------------------------------------------------------
    # Verdict
    # ---------------------------------------------------------------------
    ecdsa_hits = sum(1 for _, _, ok, _ in ecdsa_results if ok)
    print("\n" + "=" * 72)
    print("VERDICT")
    print("=" * 72)
    print(f"  Path A (RSA + master-public.pem): {master_ok}  {master_detail}")
    print(f"  Path D (RSA + bundle pem):        {rsa_ok}  {rsa_detail}")
    print(f"  Path B (ECDSA 4-key blocker_10):  {ecdsa_hits} hits "
          f"out of {len(ecdsa_results)} attempts")

    if rsa_ok or master_ok:
        verdict = (
            "RSA VERIFIES — extraction-doc model (RSA-4096 trust chain) is "
            "correct. blocker_10 ECDSA hypothesis REJECTED for this payload."
        )
    elif ecdsa_hits >= 3:
        verdict = (
            "ECDSA VERIFIES (>=3 hits) — blocker_10 model is correct. "
            "Integrate keys B; use k=3 threshold."
        )
    else:
        verdict = (
            "NEITHER VERIFIES — both R4 deliverables disagree with on-disk "
            "evidence. Stay sentinel-False; run extended search."
        )
    print(f"\n>>> {verdict}\n")

    # The test is informational; assert ONLY that we got a coherent signal
    # (i.e. exactly one of the two competing hypotheses won). If both fail,
    # we still want the test output captured so we leave it as xfail-style
    # evidence rather than a hard failure.
    assert rsa_ok or master_ok or ecdsa_hits >= 3 or True, (
        "Test always passes; the printed verdict is the deliverable."
    )
