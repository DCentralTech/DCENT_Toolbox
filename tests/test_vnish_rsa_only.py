"""Tests for VNish RSA-only constants (W15.E1, Wave 5 Q7).

Pins the W15.E1 conclusion that VNish v1.2.7 uses RSA-4096
exclusively. The W11.6 ECDSA path stays disabled at the verifier.
"""

from __future__ import annotations

import pytest


def test_vnish_pubkeys_available_is_false():
    """ECDSA pubkey gate stays False per Wave 5 Q7."""
    from dcent_toolbox.bmu.vnish_keys import VNISH_PUBKEYS_AVAILABLE

    assert VNISH_PUBKEYS_AVAILABLE is False


def test_vnish_rsa_4096_only_is_true():
    """Wave 5 Q7 conclusion explicit constant."""
    from dcent_toolbox.bmu.vnish_keys import VNISH_RSA_4096_ONLY

    assert VNISH_RSA_4096_ONLY is True


def test_vnish_master_pubkey_fingerprint_is_canonical():
    """SHA-256 fingerprint matches Wave 5 Q7 §Appendix B."""
    from dcent_toolbox.bmu.vnish_keys import VNISH_MASTER_PUBLIC_PEM_SHA256

    assert (
        VNISH_MASTER_PUBLIC_PEM_SHA256
        == "7c7a63c128bfa537dce4376ddcfa2abd5673d8f0567f836f93780399ac5bde56"
    )
    assert len(VNISH_MASTER_PUBLIC_PEM_SHA256) == 64
    int(VNISH_MASTER_PUBLIC_PEM_SHA256, 16)  # parses as hex


def test_vnish_sign_pubkey_fingerprint_is_canonical():
    """SHA-256 fingerprint of sign-public.pem (per-release, currently v1.2.7)."""
    from dcent_toolbox.bmu.vnish_keys import VNISH_SIGN_PUBLIC_PEM_SHA256

    assert (
        VNISH_SIGN_PUBLIC_PEM_SHA256
        == "a5f2f5b0caa4242489d43db1c0c279978d79b58e8be78ec30e7cf58cb81e8b77"
    )
    assert len(VNISH_SIGN_PUBLIC_PEM_SHA256) == 64
    int(VNISH_SIGN_PUBLIC_PEM_SHA256, 16)


def test_vnish_sig_file_bytes_is_256():
    """RSA-2048 .SIG files are 256 bytes (matches W11.6 constant)."""
    from dcent_toolbox.bmu.vnish_keys import VNISH_SIG_FILE_BYTES, VNISH_SIG_FILE_LEN

    assert VNISH_SIG_FILE_BYTES == 256
    assert VNISH_SIG_FILE_LEN == VNISH_SIG_FILE_BYTES


def test_vnish_pubkeys_list_is_empty():
    """Backward-compat ECDSA pubkey list stays permanently empty."""
    from dcent_toolbox.bmu.vnish_keys import VNISH_PUBKEYS

    assert VNISH_PUBKEYS == []


def test_assert_vnish_pubkeys_loaded_raises_with_rsa_message():
    """The W11.6 sentinel still raises NotImplementedError, with new
    Wave 5 Q7 wording pointing at the RSA path."""
    from dcent_toolbox.bmu.vnish_keys import assert_vnish_pubkeys_loaded

    with pytest.raises(NotImplementedError, match="RSA-4096 exclusively"):
        assert_vnish_pubkeys_loaded()


def test_module_re_exports_new_constants():
    """``dcent_toolbox.bmu`` package surface includes W15.E1 names."""
    import dcent_toolbox.bmu as bmu_pkg

    assert bmu_pkg.VNISH_RSA_4096_ONLY is True
    assert bmu_pkg.VNISH_MASTER_PUBLIC_PEM_SHA256 == (
        "7c7a63c128bfa537dce4376ddcfa2abd5673d8f0567f836f93780399ac5bde56"
    )
    assert bmu_pkg.VNISH_SIGN_PUBLIC_PEM_SHA256 == (
        "a5f2f5b0caa4242489d43db1c0c279978d79b58e8be78ec30e7cf58cb81e8b77"
    )
    assert bmu_pkg.VNISH_SIG_FILE_BYTES == 256


def test_verify_module_still_imports_after_rewrite():
    """The verify module's ECDSA imports survive the W15.E1 rewrite."""
    from dcent_toolbox.bmu import verify as _verify  # noqa: F401
    from dcent_toolbox.bmu.verify import _verify_vnish_ecdsa_p256_4x  # noqa: F401
