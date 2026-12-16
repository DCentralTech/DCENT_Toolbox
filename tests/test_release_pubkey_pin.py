"""SEC-2 (2026-06-02) — pinned D-Central release public key.

The toolbox bakes in a trusted Ed25519 release pubkey so package signature
verification proves provenance out-of-the-box. The env overrides
(DCENT_RELEASE_PUBKEY_HEX / _FILE) still win, and a self-certifying package
whose embedded key mismatches the pin is rejected. The unsigned-lab override
paths (enforced in the planner) are orthogonal and unaffected.
"""

from __future__ import annotations

import os

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives import serialization

from dcent_toolbox.core import install_package as ip
from dcent_toolbox.core.install_package import (
    DEFAULT_RELEASE_PUBKEY_HEX,
    InstallPackage,
    PackageManifest,
    _load_release_pubkey_bytes,
    get_pinned_release_pubkey_hex,
)

SQUASHFS_MAGIC = b"hsqs"


@pytest.fixture(autouse=True)
def _clear_pubkey_env(monkeypatch):
    """Each test controls the pubkey and image-posture env explicitly."""
    monkeypatch.delenv("DCENT_RELEASE_PUBKEY_HEX", raising=False)
    monkeypatch.delenv("DCENT_RELEASE_PUBKEY_FILE", raising=False)
    monkeypatch.delenv("DCENT_RELEASE_IMAGE", raising=False)
    monkeypatch.delenv("DCENT_DEV_IMAGE", raising=False)
    yield


def _raw_pub(priv: Ed25519PrivateKey) -> bytes:
    return priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


# ---------------------------------------------------------------------------
# The baked-in pin
# ---------------------------------------------------------------------------


def test_default_pin_is_a_wellformed_32byte_key():
    pinned = get_pinned_release_pubkey_hex()
    assert pinned == DEFAULT_RELEASE_PUBKEY_HEX.strip().lower()
    raw = bytes.fromhex(pinned)
    assert len(raw) == 32
    # Must construct a valid Ed25519 public key.
    Ed25519PublicKey.from_public_bytes(raw)


def test_load_falls_back_to_pin_when_no_env():
    loaded = _load_release_pubkey_bytes()
    assert loaded == bytes.fromhex(get_pinned_release_pubkey_hex())


def test_hex_env_override_beats_pin(monkeypatch):
    priv = Ed25519PrivateKey.generate()
    raw = _raw_pub(priv)
    monkeypatch.setenv("DCENT_RELEASE_PUBKEY_HEX", raw.hex())
    assert _load_release_pubkey_bytes() == raw


def test_file_env_override_beats_pin_hex(monkeypatch, tmp_path):
    priv = Ed25519PrivateKey.generate()
    raw = _raw_pub(priv)
    f = tmp_path / "key.hex"
    f.write_text(raw.hex())
    monkeypatch.setenv("DCENT_RELEASE_PUBKEY_FILE", str(f))
    assert _load_release_pubkey_bytes() == raw


def test_file_env_override_beats_pin_pem(monkeypatch, tmp_path):
    priv = Ed25519PrivateKey.generate()
    raw = _raw_pub(priv)
    pem = priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    f = tmp_path / "key.pem"
    f.write_bytes(pem)
    monkeypatch.setenv("DCENT_RELEASE_PUBKEY_FILE", str(f))
    assert _load_release_pubkey_bytes() == raw


def test_malformed_hex_override_does_not_silently_fall_back(monkeypatch):
    monkeypatch.setenv("DCENT_RELEASE_PUBKEY_HEX", "not-hex-zzzz")
    # A typo'd explicit override must NOT mask itself by falling through
    # to the pin — it surfaces as "no usable key".
    assert _load_release_pubkey_bytes() is None


def test_empty_pin_disables_default(monkeypatch):
    monkeypatch.setattr(ip, "DEFAULT_RELEASE_PUBKEY_HEX", "")
    monkeypatch.setattr(ip, "DEFAULT_RELEASE_PUBKEY_HEXES", ())
    assert _load_release_pubkey_bytes() is None


# ---------------------------------------------------------------------------
# SEC-PIN-1 — the shipped default is a PLACEHOLDER, not a production key
# ---------------------------------------------------------------------------


def test_placeholder_detector():
    assert ip.is_placeholder_release_pubkey(ip.PLACEHOLDER_RELEASE_PUBKEY_HEX)
    assert ip.is_placeholder_release_pubkey(ip.PLACEHOLDER_RELEASE_PUBKEY_HEX.upper())
    assert not ip.is_placeholder_release_pubkey("11" * 32)
    assert not ip.is_placeholder_release_pubkey("")
    assert not ip.is_placeholder_release_pubkey(get_pinned_release_pubkey_hex())
    assert (
        get_pinned_release_pubkey_hex()
        == "131d0f0830b9a4118fe2bfb0670babef628a9611aa186d05db081ce0d1599bec"
    )
    assert ip.get_pinned_release_pubkey_hexes() == (
        "131d0f0830b9a4118fe2bfb0670babef628a9611aa186d05db081ce0d1599bec",
        "26985575eae77d56c490ceeb9054af012eab5ae59119cd20eaa70dd7e722df83",
    )


def test_placeholder_pin_not_trusted_in_release_image(monkeypatch):
    # SEC-PIN-1: in a release image, the placeholder default must NOT confer
    # production trust — _load_release_pubkey_bytes returns None so signed pkgs
    # become unverifiable and the executor's explicit lab override is required.
    monkeypatch.setattr(ip, "DEFAULT_RELEASE_PUBKEY_HEX", ip.PLACEHOLDER_RELEASE_PUBKEY_HEX)
    monkeypatch.setattr(ip, "DEFAULT_RELEASE_PUBKEY_HEXES", (ip.PLACEHOLDER_RELEASE_PUBKEY_HEX,))
    monkeypatch.setenv("DCENT_RELEASE_IMAGE", "1")
    assert _load_release_pubkey_bytes() is None


def test_placeholder_pin_not_trusted_on_default_release_posture(monkeypatch):
    # WS-A4 (2026-09-01): RELEASE is the DEFAULT image posture, so with no
    # posture env at all the placeholder default must NOT confer production
    # trust — _load_release_pubkey_bytes returns None so signed pkgs become
    # unverifiable and the executor's explicit lab override is required.
    # (Previously this "unset" case kept the convenience pin; the default
    # flip makes the refusal the default — additive strengthening.)
    monkeypatch.setattr(ip, "DEFAULT_RELEASE_PUBKEY_HEX", ip.PLACEHOLDER_RELEASE_PUBKEY_HEX)
    monkeypatch.setattr(ip, "DEFAULT_RELEASE_PUBKEY_HEXES", (ip.PLACEHOLDER_RELEASE_PUBKEY_HEX,))
    assert _load_release_pubkey_bytes() is None


def test_placeholder_pin_still_usable_outside_release_image(monkeypatch):
    # WS-A4 re-anchor: the dev/bench convenience pin now requires the
    # EXPLICIT DEV/LAB opt-out (DCENT_DEV_IMAGE=1) instead of the old
    # unset-means-dev default. Same assertion, re-anchored to the new
    # contract; nothing weakened.
    monkeypatch.setattr(ip, "DEFAULT_RELEASE_PUBKEY_HEX", ip.PLACEHOLDER_RELEASE_PUBKEY_HEX)
    monkeypatch.setattr(ip, "DEFAULT_RELEASE_PUBKEY_HEXES", (ip.PLACEHOLDER_RELEASE_PUBKEY_HEX,))
    monkeypatch.setenv("DCENT_DEV_IMAGE", "1")
    assert _load_release_pubkey_bytes() == bytes.fromhex(get_pinned_release_pubkey_hex())


def test_beta_pin_trusted_in_release_image(monkeypatch):
    monkeypatch.setenv("DCENT_RELEASE_IMAGE", "1")
    assert _load_release_pubkey_bytes() == bytes.fromhex(get_pinned_release_pubkey_hex())


def test_env_override_wins_even_in_release_image(monkeypatch):
    # A real production key via env override is honored regardless of the
    # release-image placeholder guard.
    monkeypatch.setenv("DCENT_RELEASE_IMAGE", "1")
    priv = Ed25519PrivateKey.generate()
    raw = _raw_pub(priv)
    monkeypatch.setenv("DCENT_RELEASE_PUBKEY_HEX", raw.hex())
    assert _load_release_pubkey_bytes() == raw


def test_non_placeholder_pin_trusted_in_release_image(monkeypatch):
    # A REAL (non-placeholder) baked-in pin DOES confer trust in a release image.
    priv = Ed25519PrivateKey.generate()
    raw = _raw_pub(priv)
    monkeypatch.setattr(ip, "DEFAULT_RELEASE_PUBKEY_HEX", raw.hex())
    monkeypatch.setattr(ip, "DEFAULT_RELEASE_PUBKEY_HEXES", (raw.hex(),))
    monkeypatch.setenv("DCENT_RELEASE_IMAGE", "1")
    assert _load_release_pubkey_bytes() == raw


# ---------------------------------------------------------------------------
# End-to-end signature verification against the pin
# ---------------------------------------------------------------------------


def _signed_package_for(priv: Ed25519PrivateKey, *, embedded_pubkey=None):
    """Build a package signed with `priv` over a manifest_bytes payload."""
    manifest_bytes = b'{"version":"1.0.0"}'
    sig = priv.sign(manifest_bytes)
    return InstallPackage(
        rootfs=SQUASHFS_MAGIC + b"\x00" * 32,
        manifest=PackageManifest(version="1.0.0"),
        manifest_bytes=manifest_bytes,
        manifest_sig=sig,
        embedded_pubkey=embedded_pubkey,
    )


def test_signature_valid_when_signed_by_pinned_key(monkeypatch):
    priv = Ed25519PrivateKey.generate()
    raw = _raw_pub(priv)
    # Make the pin BE this key so verification succeeds.
    monkeypatch.setattr(ip, "DEFAULT_RELEASE_PUBKEY_HEX", raw.hex())
    monkeypatch.setattr(ip, "DEFAULT_RELEASE_PUBKEY_HEXES", (raw.hex(),))
    pkg = _signed_package_for(priv)
    assert pkg.is_signed
    assert pkg.signature_status == "signed"
    assert pkg._verify_signature() is None


def test_signature_invalid_when_signed_by_other_key(monkeypatch):
    pin_priv = Ed25519PrivateKey.generate()
    monkeypatch.setattr(ip, "DEFAULT_RELEASE_PUBKEY_HEX", _raw_pub(pin_priv).hex())
    monkeypatch.setattr(ip, "DEFAULT_RELEASE_PUBKEY_HEXES", (_raw_pub(pin_priv).hex(),))
    # Sign with a DIFFERENT key — should fail against the pin.
    rogue = Ed25519PrivateKey.generate()
    pkg = _signed_package_for(rogue)
    assert pkg.signature_status == "invalid"


def test_unverifiable_when_no_key_resolvable(monkeypatch):
    monkeypatch.setattr(ip, "DEFAULT_RELEASE_PUBKEY_HEX", "")
    monkeypatch.setattr(ip, "DEFAULT_RELEASE_PUBKEY_HEXES", ())
    priv = Ed25519PrivateKey.generate()
    pkg = _signed_package_for(priv)
    assert pkg.signature_status == "unverifiable"


# ---------------------------------------------------------------------------
# Self-certifying embedded-key rejection
# ---------------------------------------------------------------------------


def test_self_certifying_mismatched_embedded_key_rejected(monkeypatch):
    """A package that ships its own key and signs with it is rejected when
    the embedded key isn't the trusted pin."""
    pin_priv = Ed25519PrivateKey.generate()
    monkeypatch.setattr(ip, "DEFAULT_RELEASE_PUBKEY_HEX", _raw_pub(pin_priv).hex())
    monkeypatch.setattr(ip, "DEFAULT_RELEASE_PUBKEY_HEXES", (_raw_pub(pin_priv).hex(),))

    rogue = Ed25519PrivateKey.generate()
    # The package bundles the rogue key AND signs with it — self-cert.
    pkg = _signed_package_for(rogue, embedded_pubkey=_raw_pub(rogue))

    status = pkg.signature_status
    assert status == "invalid"
    err = pkg._verify_signature()
    assert err is not None
    assert "embedded release key does not match" in err


def test_self_certifying_matching_embedded_key_accepted(monkeypatch):
    """If the embedded key equals the pin, the package verifies normally."""
    priv = Ed25519PrivateKey.generate()
    raw = _raw_pub(priv)
    monkeypatch.setattr(ip, "DEFAULT_RELEASE_PUBKEY_HEX", raw.hex())
    monkeypatch.setattr(ip, "DEFAULT_RELEASE_PUBKEY_HEXES", (raw.hex(),))
    pkg = _signed_package_for(priv, embedded_pubkey=raw)
    assert pkg._verify_signature() is None
    assert pkg.signature_status == "signed"


def test_malformed_embedded_key_rejected(monkeypatch):
    priv = Ed25519PrivateKey.generate()
    monkeypatch.setattr(ip, "DEFAULT_RELEASE_PUBKEY_HEX", _raw_pub(priv).hex())
    monkeypatch.setattr(ip, "DEFAULT_RELEASE_PUBKEY_HEXES", (_raw_pub(priv).hex(),))
    pkg = _signed_package_for(priv, embedded_pubkey=b"\x01\x02\x03")  # not 32B/PEM
    err = pkg._verify_signature()
    assert err is not None
    assert "malformed" in err.lower()


def test_unsigned_package_unaffected_by_pin(monkeypatch):
    """Unsigned packages stay 'unsigned' — the pin governs signed pkgs only;
    the unsigned-lab override (planner-side) is the orthogonal gate."""
    pkg = InstallPackage(
        rootfs=SQUASHFS_MAGIC + b"\x00" * 32,
        manifest=PackageManifest(version="1.0.0"),
    )
    assert not pkg.is_signed
    assert pkg.signature_status == "unsigned"
    assert pkg._verify_signature() is None


# ---------------------------------------------------------------------------
# Loader captures the embedded release pubkey (tar + directory)
# ---------------------------------------------------------------------------


def _write_tar_package(path, *, manifest_bytes, sig, embedded_pub_hex):
    import io as _io
    import json as _json
    import tarfile as _tar

    rootfs = SQUASHFS_MAGIC + b"\x00" * 32
    with _tar.open(str(path), "w:gz") as tf:
        def _add(name, data):
            info = _tar.TarInfo(name=name)
            info.size = len(data)
            tf.addfile(info, _io.BytesIO(data))

        _add("manifest.json", manifest_bytes)
        _add("manifest.sig", sig)
        _add("rootfs.squashfs", rootfs)
        if embedded_pub_hex is not None:
            _add("release_ed25519.pub", embedded_pub_hex.encode("ascii"))


def test_tar_loader_captures_embedded_pubkey_and_rejects_mismatch(monkeypatch, tmp_path):
    from dcent_toolbox.core.install_package import InstallPackage as IP

    pin_priv = Ed25519PrivateKey.generate()
    monkeypatch.setattr(ip, "DEFAULT_RELEASE_PUBKEY_HEX", _raw_pub(pin_priv).hex())
    monkeypatch.setattr(ip, "DEFAULT_RELEASE_PUBKEY_HEXES", (_raw_pub(pin_priv).hex(),))

    rogue = Ed25519PrivateKey.generate()
    manifest_bytes = b'{"version":"9.9.9"}'
    sig = rogue.sign(manifest_bytes)

    pkg_path = tmp_path / "rogue.dcent"
    _write_tar_package(
        pkg_path,
        manifest_bytes=manifest_bytes,
        sig=sig,
        embedded_pub_hex=_raw_pub(rogue).hex(),
    )

    loaded = IP.load(pkg_path)
    assert loaded.embedded_pubkey is not None
    # The self-certifying rogue key mismatches the pin → invalid.
    assert loaded.signature_status == "invalid"
    assert "embedded release key does not match" in (loaded._verify_signature() or "")


def test_tar_loader_accepts_matching_embedded_pubkey(monkeypatch, tmp_path):
    from dcent_toolbox.core.install_package import InstallPackage as IP

    priv = Ed25519PrivateKey.generate()
    monkeypatch.setattr(ip, "DEFAULT_RELEASE_PUBKEY_HEX", _raw_pub(priv).hex())
    monkeypatch.setattr(ip, "DEFAULT_RELEASE_PUBKEY_HEXES", (_raw_pub(priv).hex(),))

    manifest_bytes = b'{"version":"1.0.0"}'
    sig = priv.sign(manifest_bytes)

    pkg_path = tmp_path / "good.dcent"
    _write_tar_package(
        pkg_path,
        manifest_bytes=manifest_bytes,
        sig=sig,
        embedded_pub_hex=_raw_pub(priv).hex(),
    )

    loaded = IP.load(pkg_path)
    assert loaded.signature_status == "signed"
