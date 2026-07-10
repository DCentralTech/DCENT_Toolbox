"""Regression test for the CRACKED VNish Unlocker2 payload decryption.

This pins the proven AES-256-CBC IV/salt/password derivation reverse-engineered
from the real in-repo ``signature.exe`` on 2026-06-02. It decrypts the genuine
binary (no mocks) and asserts that the output is a VALID tar.gz whose members
include the ``runme.sh`` signature-bypass patcher.

If the 56 MB ``signature.exe`` is not present (e.g. CI without the firmware
archive), every test here SKIPS cleanly so the suite stays green without it.

LOAD-BEARING: ``zynq_unlock_state.unlocker2_iv_derivation_closed()`` is allowed
to return True ONLY because this test passes against the real binary. If the
binary is reachable and this fails, the gate must be flipped back to False.

D-Central Technologies, 2026.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import tarfile
from pathlib import Path

import pytest

from dcent_toolbox.exploits import unlocker2_decrypt as u2
from dcent_toolbox.locked_install.zynq_unlock_state import (
    unlocker2_iv_derivation_closed,
)


def _find_signature_exe() -> Path | None:
    """Locate the real signature.exe in the knowledge-base, if present.

    Walks up from this test file to the repo root and checks the canonical
    extraction path. Returns None if the binary is absent (→ tests skip).
    """
    canonical = (
        "research/extractions/vnish-signature/"
        "sig_31july/signature_31july/signature.exe"
    )
    here = Path(__file__).resolve()
    for parent in here.parents:
        candidate = parent / canonical
        if candidate.is_file():
            return candidate
    return None


_SIG_EXE = _find_signature_exe()
_SKIP_REASON = (
    "real signature.exe not present "
    "(research/extractions/vnish-signature/.../signature.exe)"
)

# The base64-decoded inner tar.gz is byte-stable; pin its SHA256 as the
# strongest proof that we reproduced the exact VNish payload.
EXPECTED_INNER_TARGZ_SHA256 = (
    "bee3710a0b241854852f80ff8d246f71c6f47a4822218693b6eeaf80fea16b96"
)


def test_proven_params_are_wired():
    """The module-level constants must encode the cracked construction."""
    assert u2.PASSWORD == hashlib.sha256(b"error").digest()
    assert u2.SALT == bytes.fromhex("0105060406090108")
    assert u2.ITERATIONS == 1000
    # Sequential key32 + iv16 from the same PBKDF2-SHA1 stream.
    key, iv = u2._derive_key_iv()
    assert len(key) == 32 and len(iv) == 16
    dk = hashlib.pbkdf2_hmac("sha1", u2.PASSWORD, u2.SALT, u2.ITERATIONS, dklen=48)
    assert key == dk[:32] and iv == dk[32:48]


@pytest.mark.skipif(_SIG_EXE is None, reason=_SKIP_REASON)
def test_extract_payload_size():
    """The embedded base64 blob extracts to the expected ciphertext size."""
    ct = u2.extract_payload_from_exe(_SIG_EXE)
    assert len(ct) == 8560
    assert len(ct) % 16 == 0  # AES block multiple


@pytest.mark.skipif(_SIG_EXE is None, reason=_SKIP_REASON)
def test_real_binary_decrypts_to_valid_targz_with_runme():
    """End-to-end: decrypt the REAL signature.exe → valid tar.gz w/ runme.sh."""
    ct = u2.extract_payload_from_exe(_SIG_EXE)
    targz = u2.decrypt_payload(ct)

    # Must have decrypted (not None) and be real gzip.
    assert targz is not None, "decryption returned None on the real binary"
    assert targz[:4] == b"\x1f\x8b\x08\x00", (
        f"missing gzip magic; got {targz[:4].hex()}"
    )
    assert hashlib.sha256(targz).hexdigest() == EXPECTED_INNER_TARGZ_SHA256

    # gunzip must succeed.
    raw = gzip.decompress(targz)
    assert len(raw) > 0

    # Parse the tar and confirm the patcher member is present.
    with tarfile.open(fileobj=io.BytesIO(targz), mode="r:gz") as tar:
        names = tar.getnames()
        assert "runme.sh" in names, f"runme.sh missing from {names}"
        assert "ubi_info" in names

        runme = tar.extractfile("runme.sh")
        assert runme is not None
        body = runme.read().decode("utf-8", "replace")
        # The patcher targets the stock RSA verification chain.
        assert "cert.pem" in body
        assert "/etc/bitmain-pub.pem" in body or "fw.tar.gz" in body


@pytest.mark.skipif(_SIG_EXE is None, reason=_SKIP_REASON)
def test_full_pipeline_analysis_reports_runme():
    """The public decrypt_unlocker2() pipeline reports the tar members."""
    result = u2.decrypt_unlocker2(exe_path=_SIG_EXE)
    assert result is not None
    assert result["magic"] == "1f8b0800"
    member_names = [f["name"] for f in result["files"]]
    assert "runme.sh" in member_names


@pytest.mark.skipif(_SIG_EXE is None, reason=_SKIP_REASON)
def test_gate_matches_real_crack():
    """The unlock-state gate may be True only because the real crack works.

    Guards against the gate drifting away from the empirical truth: if the
    binary is present, a True gate must be backed by a real successful
    decryption.
    """
    ct = u2.extract_payload_from_exe(_SIG_EXE)
    targz = u2.decrypt_payload(ct)
    crack_works = targz is not None and targz[:3] == b"\x1f\x8b\x08"
    assert unlocker2_iv_derivation_closed() == crack_works
