"""Tests for the BMU two-layer signature verifier (Wave 10) and the
VNish 4× ECDSA P-256 verifier (Wave 11).

The full Bitmain flow uses ``FileParser`` (closed source, ARM-only) to
extract ``miner.pem`` + ``miner.pem.sig`` from inside the BMU. DCENT_OS
does not ship FileParser, so the layer 1 / layer 2 signature checks are
exercised here only at the *embedded PEM* level — every signed partition
carries its own RSA-2048 PEM in its 0x2601 preamble, and we check that
all of those parse correctly.

When a future test fixture lands ``miner.pem`` + ``miner.pem.sig`` for
the sample BMU (e.g. extracted offline by an open-source FileParser
re-implementation), this file should grow a layer-1 PASS test against
:data:`dcent_toolbox.bmu.BITMAIN_ROOT_PUBKEY_PEM`.

Wave 11 adds dual-scheme tests: scheme detection, ECDSA-NotImplemented
gate when pubkeys are absent, and a synthetic 4× ECDSA verification
exercised via the ``pubkeys_override`` parameter.
"""

from __future__ import annotations

from pathlib import Path
from typing import List, Tuple

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)

from dcent_toolbox.bmu import (
    BITMAIN_ROOT_PUBKEY_PEM,
    DEFAULT_THRESHOLD_K,
    VNISH_SIG_FILE_LEN,
    verify_bmu,
)


_REPO_ROOT = Path(__file__).resolve().parents[3]
_SAMPLE_BMU = (
    _REPO_ROOT
    / "DCENT_OS_DEVELOPMENT_KIT_FROMRE1"
    / "DCENT_OS_DEVELOPMENT_KIT"
    / "FIRMWARE_BMU"
    / "s19j_firmware.bmu"
)


def test_root_pubkey_loads_as_rsa_2048():
    """The bundled bitmain.pub PEM must parse as an RSA-2048 PKCS#1 key."""
    key = serialization.load_pem_public_key(BITMAIN_ROOT_PUBKEY_PEM)
    assert isinstance(key, rsa.RSAPublicKey)
    assert key.key_size == 2048
    nums = key.public_numbers()
    assert nums.e == 65537


@pytest.mark.skipif(
    not _SAMPLE_BMU.is_file(),
    reason=f"sample BMU not available at {_SAMPLE_BMU}",
)
def test_verify_sample_bmu_embedded_pems_all_well_formed():
    """Every signed partition in the sample BMU has a valid RSA-2048 PEM.

    This is the always-available embedded-PEM well-formedness check —
    it does not need miner.pem.sig from FileParser to run.
    """
    report = verify_bmu(_SAMPLE_BMU)
    assert report.layer1_root_pubkey_loaded is True
    assert report.layer1_miner_pem_supplied is False
    assert report.layer1_miner_pem_signature_supplied is False
    assert report.layer1_verified is None  # cannot run without miner.pem + sig
    # Every signed partition must have a well-formed embedded PEM.
    assert len(report.payload_verifications) >= 3, "expected at least 3 signed partitions"
    for pv in report.payload_verifications:
        assert pv.embedded_pubkey_well_formed is True, (
            f"{pv.name}: embedded PEM not well-formed: {pv.detail}"
        )
        assert pv.embedded_pubkey_bits == 2048
        assert pv.embedded_pubkey_exponent == 65537
        # No payload signature was supplied; layer 2 should be N/A.
        assert pv.payload_signature_verified is None


@pytest.mark.skipif(
    not _SAMPLE_BMU.is_file(),
    reason=f"sample BMU not available at {_SAMPLE_BMU}",
)
def test_verify_sample_bmu_overall_status_is_pass_embedded_only():
    """Without miner.pem + sig, the verifier returns PASS_EMBEDDED_ONLY."""
    report = verify_bmu(_SAMPLE_BMU)
    assert report.overall_status() == "PASS_EMBEDDED_ONLY"


@pytest.mark.skipif(
    not _SAMPLE_BMU.is_file(),
    reason=f"sample BMU not available at {_SAMPLE_BMU}",
)
def test_layer1_verifies_synthetic_signature(tmp_path):
    """Synthetic test: sign a fake miner.pem with a private key whose
    public counterpart we substitute as the root, and check the
    verifier returns layer1_verified=True.

    This is exercised by replacing :data:`BITMAIN_ROOT_PUBKEY_PEM` for
    one call (via monkey patch); the real Bitmain root is exercised
    when a future fixture supplies a real miner.pem.sig.
    """
    # Generate a throw-away RSA-2048 key.
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub_pem = priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    fake_miner_pem = tmp_path / "miner.pem"
    fake_miner_pem.write_bytes(pub_pem)
    fake_sig = priv.sign(pub_pem, padding.PKCS1v15(), hashes.SHA256())
    fake_sig_path = tmp_path / "miner.pem.sig"
    fake_sig_path.write_bytes(fake_sig)

    # Monkey-patch the root pubkey to ours so we can test the verify path.
    import dcent_toolbox.bmu.verify as verify_mod

    original = verify_mod.BITMAIN_ROOT_PUBKEY_PEM
    verify_mod.BITMAIN_ROOT_PUBKEY_PEM = pub_pem
    try:
        report = verify_bmu(
            _SAMPLE_BMU,
            miner_pem_path=fake_miner_pem,
            miner_pem_sig_path=fake_sig_path,
        )
    finally:
        verify_mod.BITMAIN_ROOT_PUBKEY_PEM = original

    assert report.layer1_miner_pem_supplied is True
    assert report.layer1_miner_pem_signature_supplied is True
    assert report.layer1_verified is True
    assert report.overall_status() == "PASS_LAYER1"


@pytest.mark.skipif(
    not _SAMPLE_BMU.is_file(),
    reason=f"sample BMU not available at {_SAMPLE_BMU}",
)
def test_layer1_fails_on_tampered_miner_pem(tmp_path):
    """If miner.pem is altered after the signature is produced, layer 1 fails."""
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub_pem = priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    tampered_pem = pub_pem.replace(b"M", b"X", 1)  # corrupt one byte
    miner_pem = tmp_path / "miner.pem"
    miner_pem.write_bytes(tampered_pem)
    sig = priv.sign(pub_pem, padding.PKCS1v15(), hashes.SHA256())  # signs *original*
    sig_path = tmp_path / "miner.pem.sig"
    sig_path.write_bytes(sig)

    import dcent_toolbox.bmu.verify as verify_mod

    original = verify_mod.BITMAIN_ROOT_PUBKEY_PEM
    verify_mod.BITMAIN_ROOT_PUBKEY_PEM = pub_pem
    try:
        report = verify_bmu(
            _SAMPLE_BMU,
            miner_pem_path=miner_pem,
            miner_pem_sig_path=sig_path,
        )
    finally:
        verify_mod.BITMAIN_ROOT_PUBKEY_PEM = original

    assert report.layer1_verified is False
    assert report.overall_status() == "FAIL_LAYER1"


def test_verify_missing_bmu_raises(tmp_path):
    missing = tmp_path / "missing.bmu"
    with pytest.raises(FileNotFoundError):
        verify_bmu(missing)


# =====================================================================
# Wave 11 — VNish 4xECDSA P-256 dual-scheme tests
# =====================================================================


def _gen_p256_keypair() -> Tuple[ec.EllipticCurvePrivateKey, bytes]:
    """Generate a fresh P-256 keypair and return (priv, pub_pem)."""
    priv = ec.generate_private_key(ec.SECP256R1())
    pub_pem = priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return priv, pub_pem


def _raw_sign_p256(priv: ec.EllipticCurvePrivateKey, payload: bytes) -> bytes:
    """Sign ``payload`` with SHA-256 ECDSA, return raw r||s (64 bytes)."""
    der = priv.sign(payload, ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der)
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def _build_4x_sig_blob(
    privs: List[ec.EllipticCurvePrivateKey],
    payload: bytes,
    valid_count: int,
) -> bytes:
    """Build a 256-byte 4× sig blob with ``valid_count`` real sigs.

    The remaining 4-valid_count slots are filled with random-but-curve-valid
    sigs from a throwaway key, so they will not verify against any of
    ``privs`` but will pass the curve-order range check inside
    :func:`_split_4x_ecdsa_p256`.
    """
    assert 0 <= valid_count <= 4
    chunks: List[bytes] = []
    for i in range(valid_count):
        chunks.append(_raw_sign_p256(privs[i % len(privs)], payload))
    # Fill the rest with sigs from a wrong key (still curve-valid).
    decoy_priv, _ = _gen_p256_keypair()
    for _ in range(4 - valid_count):
        chunks.append(_raw_sign_p256(decoy_priv, payload))
    return b"".join(chunks)


def test_detect_scheme_returns_rsa2048_for_bmu_magic(tmp_path):
    """A file starting with 0xABABABAB LE magic auto-detects as rsa2048."""
    from dcent_toolbox.bmu.verify import _detect_signature_scheme

    blob = b"\xab\xab\xab\xab" + b"\x00" * 60
    assert _detect_signature_scheme(blob) == "rsa2048"


def test_detect_scheme_returns_ecdsa_when_no_bmu_magic(tmp_path):
    """A 256B file with valid P-256 (r,s) pairs auto-detects as ecdsa_p256_4x."""
    from dcent_toolbox.bmu.verify import _detect_signature_scheme

    priv, _ = _gen_p256_keypair()
    blob = _build_4x_sig_blob([priv], b"some payload bytes", valid_count=4)
    assert len(blob) == VNISH_SIG_FILE_LEN
    assert _detect_signature_scheme(blob) == "ecdsa_p256_4x"


def test_detect_scheme_raises_on_unknown_format():
    """Files that are neither BMU nor a 256B P-256 blob raise ValueError."""
    from dcent_toolbox.bmu.verify import _detect_signature_scheme

    with pytest.raises(ValueError, match="Cannot detect"):
        _detect_signature_scheme(b"\x00" * 100)


def test_ecdsa_path_raises_not_implemented_when_keys_unavailable(tmp_path):
    """Without VNISH_PUBKEYS populated, the ECDSA path raises clearly.

    Wave 5 Q7 (W15.E1, 2026-05-10): the gate's reasoning was promoted
    from "R3 blocker pending pubkey extraction" to "Wave 5 Q7 proved
    no ECDSA keys exist; RSA-4096 is canonical". The gate behaviour
    is unchanged — ECDSA verification still raises rather than
    silently approving — but the message points operators at the
    correct verify path now.
    """
    priv, _ = _gen_p256_keypair()
    sig_blob = _build_4x_sig_blob([priv], b"x", valid_count=4)
    sig_path = tmp_path / "FAKE.SIG"
    sig_path.write_bytes(sig_blob)

    payload_path = tmp_path / "FAKE.PAYLOAD"
    payload_path.write_bytes(b"x")

    with pytest.raises(NotImplementedError, match="RSA-4096 exclusively"):
        verify_bmu(sig_path, payload_path=payload_path)


def test_threshold_default_is_3_of_4():
    """The package-level default threshold for k-of-4 is 3."""
    assert DEFAULT_THRESHOLD_K == 3


def test_ecdsa_path_3_valid_1_invalid_passes_default_threshold(tmp_path):
    """3 valid + 1 invalid sigs against k=3 threshold → PASS."""
    privs_pubs = [_gen_p256_keypair() for _ in range(4)]
    privs = [pp[0] for pp in privs_pubs]
    pubs = [pp[1] for pp in privs_pubs]

    payload = b"some firmware payload bytes that we are signing"
    payload_path = tmp_path / "PAYLOAD.BIN"
    payload_path.write_bytes(payload)

    sig_blob = _build_4x_sig_blob(privs[:3], payload, valid_count=3)
    sig_path = tmp_path / "PAYLOAD.SIG"
    sig_path.write_bytes(sig_blob)

    report = verify_bmu(
        sig_path,
        payload_path=payload_path,
        threshold_k=3,
        pubkeys_override=pubs,
    )
    assert report.scheme == "ecdsa_p256_4x"
    assert len(report.ecdsa_verifications) == 1
    ev = report.ecdsa_verifications[0]
    assert ev.passed is True
    assert ev.valid_count >= 3
    assert ev.threshold_k == 3
    assert report.overall_status() == "PASS_ECDSA_THRESHOLD"


def test_ecdsa_path_2_valid_2_invalid_fails_default_threshold(tmp_path):
    """2 valid + 2 invalid sigs against k=3 threshold → FAIL."""
    privs_pubs = [_gen_p256_keypair() for _ in range(4)]
    privs = [pp[0] for pp in privs_pubs]
    pubs = [pp[1] for pp in privs_pubs]

    payload = b"some firmware payload bytes that we are signing"
    payload_path = tmp_path / "PAYLOAD.BIN"
    payload_path.write_bytes(payload)

    sig_blob = _build_4x_sig_blob(privs[:2], payload, valid_count=2)
    sig_path = tmp_path / "PAYLOAD.SIG"
    sig_path.write_bytes(sig_blob)

    report = verify_bmu(
        sig_path,
        payload_path=payload_path,
        threshold_k=3,
        pubkeys_override=pubs,
    )
    assert report.scheme == "ecdsa_p256_4x"
    ev = report.ecdsa_verifications[0]
    assert ev.passed is False
    assert ev.valid_count < 3
    assert report.overall_status() == "FAIL_ECDSA_THRESHOLD"


def test_ecdsa_path_no_payload_returns_detected_only(tmp_path):
    """Scheme detected but no payload supplied → PASS_ECDSA_DETECTED_ONLY."""
    privs_pubs = [_gen_p256_keypair() for _ in range(4)]
    privs = [pp[0] for pp in privs_pubs]
    pubs = [pp[1] for pp in privs_pubs]

    sig_blob = _build_4x_sig_blob(privs, b"x", valid_count=4)
    sig_path = tmp_path / "PAYLOAD.SIG"
    sig_path.write_bytes(sig_blob)

    report = verify_bmu(sig_path, pubkeys_override=pubs)
    assert report.scheme == "ecdsa_p256_4x"
    assert report.ecdsa_verifications == []
    assert report.overall_status() == "PASS_ECDSA_DETECTED_ONLY"


def test_cli_scheme_flag_overrides_auto(tmp_path):
    """--scheme rsa2048 forces RSA path; --scheme ecdsa_p256_4x forces ECDSA.

    Exercises that the dispatcher does not run scheme auto-detection
    when the operator supplies an explicit scheme flag.
    """
    # Build a 256B file that LOOKS like a VNish .SIG (auto-detect would
    # pick ecdsa_p256_4x), but force rsa2048: that path will fail to
    # parse the file as a BMU container (ValueError), proving the
    # explicit flag was honored.
    priv, _ = _gen_p256_keypair()
    sig_blob = _build_4x_sig_blob([priv], b"x", valid_count=4)
    sig_path = tmp_path / "ambiguous.bin"
    sig_path.write_bytes(sig_blob)

    # auto would succeed (ecdsa path, no payload, no pubkeys override
    # would trigger NotImplementedError) — but here we force rsa2048
    # which must fall through to the BMU parser. The 256-byte file is
    # too small to be a valid BMU container, so parse_bmu raises a
    # ValueError ("BMU truncated" or "BMU magic mismatch") — either way
    # this proves the rsa2048 flag was honored (auto-detect would have
    # routed to ecdsa).
    with pytest.raises(ValueError, match="BMU (magic mismatch|truncated)"):
        verify_bmu(sig_path, scheme="rsa2048")

    # Conversely, explicit ecdsa_p256_4x with override should work.
    privs_pubs = [_gen_p256_keypair() for _ in range(4)]
    privs = [pp[0] for pp in privs_pubs]
    pubs = [pp[1] for pp in privs_pubs]
    payload = b"explicit-scheme-test"
    payload_path = tmp_path / "PAYLOAD.BIN"
    payload_path.write_bytes(payload)
    sig_blob2 = _build_4x_sig_blob(privs, payload, valid_count=4)
    sig_path2 = tmp_path / "PAYLOAD.SIG"
    sig_path2.write_bytes(sig_blob2)

    report = verify_bmu(
        sig_path2,
        scheme="ecdsa_p256_4x",
        payload_path=payload_path,
        pubkeys_override=pubs,
    )
    assert report.scheme == "ecdsa_p256_4x"
    assert report.ecdsa_verifications[0].passed is True


def test_rsa2048_path_unchanged_overall_status_with_no_inputs(tmp_path):
    """Regression guard: RSA path overall_status() rules from Wave 10
    are unchanged in the new dataclass shape.

    Constructed without parsing a BMU — directly exercises the
    overall_status logic for the embedded-only / fail-parse / fail-layer1
    /  pass-layer1 branches.
    """
    from dcent_toolbox.bmu import PayloadVerification, VerificationReport

    # Embedded-only (no signatures supplied, all PEMs ok)
    r = VerificationReport(
        bmu_path=tmp_path / "x.bmu",
        scheme="rsa2048",
        layer1_root_pubkey_loaded=True,
        payload_verifications=[
            PayloadVerification(
                name="p1",
                embedded_pubkey_well_formed=True,
                embedded_pubkey_bits=2048,
                embedded_pubkey_exponent=65537,
            ),
        ],
    )
    assert r.overall_status() == "PASS_EMBEDDED_ONLY"

    # Fail-parse (an embedded PEM is not well-formed)
    r = VerificationReport(
        bmu_path=tmp_path / "x.bmu",
        scheme="rsa2048",
        payload_verifications=[
            PayloadVerification(name="p1", embedded_pubkey_well_formed=False),
        ],
    )
    assert r.overall_status() == "FAIL_PARSE"

    # Pass-layer1
    r = VerificationReport(
        bmu_path=tmp_path / "x.bmu",
        scheme="rsa2048",
        layer1_verified=True,
        payload_verifications=[
            PayloadVerification(name="p1", embedded_pubkey_well_formed=True),
        ],
    )
    assert r.overall_status() == "PASS_LAYER1"

    # Fail-layer1
    r = VerificationReport(
        bmu_path=tmp_path / "x.bmu",
        scheme="rsa2048",
        layer1_verified=False,
    )
    assert r.overall_status() == "FAIL_LAYER1"
