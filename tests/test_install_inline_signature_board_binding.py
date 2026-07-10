"""SEC: inline-signature board-identity binding (cross-board relabel brick guard).

The legacy inline `signature` format signs only the payload checksums, NOT
`board_target`/`board_family`. A relabel of those (otherwise-unsigned) fields
keeps the checksums intact, so the signature still verifies — and the installer's
cross-board brick guard reads the relabeled board_target as authoritative, flashing
a genuine-but-wrong-board rootfs onto a mismatched board (brick).

The fix makes the inline verifier PREFER a board-bound canonical message (which
binds board_target/board_family) while remaining backward-compatible with legacy
checksums-only signatures, and exposes `InstallPackage.board_identity_signed` so
the installer can tell whether board identity is cryptographically bound.

These tests pin:
  1. A board-bound inline signature verifies AND is board-bound.
  2. A legacy checksums-only inline signature still verifies (backward compat)
     but is reported NOT board-bound.
  3. Relabeling a legacy-signed package still verifies (the documented residual)
     but is flagged board-unbound — so the guard can refuse to trust board_target.
  4. Relabeling a board-bound-signed package is caught as INVALID.
  5. Unsigned packages are never board-bound.
  6. A detached MANIFEST.sig (signs the full manifest incl. board fields) is
     board-bound, and relabeling the manifest bytes invalidates it.
"""

from __future__ import annotations

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from dcent_toolbox.core.install_package import InstallPackage, PackageManifest


def _make_pkg(board_target: str = "am1-s9", board_family: str = "antminer-zynq") -> InstallPackage:
    manifest = PackageManifest(
        version="1.0.0",
        package_type="sysupgrade",
        board_family=board_family,
        board_target=board_target,
        checksums={"rootfs": "aa" * 32, "kernel": "bb" * 32},
    )
    # Valid squashfs magic so unrelated shape checks stay quiet.
    return InstallPackage(rootfs=b"hsqs" + b"\x00" * 60, manifest=manifest)


def _pin_release_key(monkeypatch, priv: Ed25519PrivateKey) -> None:
    pub_raw = priv.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    monkeypatch.setenv("DCENT_RELEASE_PUBKEY_HEX", pub_raw.hex())


def test_board_bound_inline_signature_is_signed_and_bound(monkeypatch):
    priv = Ed25519PrivateKey.generate()
    _pin_release_key(monkeypatch, priv)
    pkg = _make_pkg()
    pkg.manifest.signature = priv.sign(pkg._inline_board_bound_payload()).hex()

    assert pkg.signature_status == "signed"
    assert pkg.board_identity_signed is True


def test_legacy_inline_signature_is_signed_but_not_bound(monkeypatch):
    priv = Ed25519PrivateKey.generate()
    _pin_release_key(monkeypatch, priv)
    pkg = _make_pkg()
    pkg.manifest.signature = priv.sign(pkg._inline_legacy_payload()).hex()

    # Backward compatibility: a legacy checksums-only signature still verifies.
    assert pkg.signature_status == "signed"
    # ...but board identity is NOT cryptographically bound.
    assert pkg.board_identity_signed is False


def test_relabel_of_legacy_signed_package_verifies_but_is_flagged_unbound(monkeypatch):
    # The residual the fix documents: a legacy-signed package CAN be relabeled to
    # a different board (checksums unchanged -> legacy signature still verifies),
    # BUT board_identity_signed exposes that board_target is not authoritative so
    # the installer's brick guard can refuse to trust it.
    priv = Ed25519PrivateKey.generate()
    _pin_release_key(monkeypatch, priv)
    pkg = _make_pkg(board_target="am1-s9", board_family="antminer-zynq")
    pkg.manifest.signature = priv.sign(pkg._inline_legacy_payload()).hex()

    # Attacker relabels the (unsigned) board fields onto a victim's board.
    pkg.manifest.board_target = "am3-s21xp"
    pkg.manifest.board_family = "antminer-amlogic"

    assert pkg.signature_status == "signed", "legacy checksums-only sig still verifies (residual)"
    assert pkg.board_identity_signed is False, "relabeled board identity must NOT be trusted"


def test_relabel_of_board_bound_signed_package_is_invalid(monkeypatch):
    # A board-bound signature cannot be relabeled: changing board_target changes
    # the signed message -> board-bound verify fails, and the legacy message was
    # never signed -> INVALID overall.
    priv = Ed25519PrivateKey.generate()
    _pin_release_key(monkeypatch, priv)
    pkg = _make_pkg(board_target="am1-s9")
    pkg.manifest.signature = priv.sign(pkg._inline_board_bound_payload()).hex()
    assert pkg.signature_status == "signed"

    pkg.manifest.board_target = "am3-s21xp"  # relabel
    assert pkg.signature_status == "invalid"
    assert pkg.board_identity_signed is False


def test_unsigned_package_is_not_board_bound(monkeypatch):
    priv = Ed25519PrivateKey.generate()
    _pin_release_key(monkeypatch, priv)
    pkg = _make_pkg()
    assert pkg.signature_status == "unsigned"
    assert pkg.board_identity_signed is False


def test_detached_manifest_sig_is_board_bound_and_relabel_invalidates(monkeypatch):
    priv = Ed25519PrivateKey.generate()
    _pin_release_key(monkeypatch, priv)
    pkg = _make_pkg(board_target="am1-s9")
    # Detached signature is over the full manifest bytes (which include the
    # board fields), so it is board-bound.
    pkg.manifest_bytes = b'{"board_target":"am1-s9","version":"1.0.0"}'
    pkg.manifest_sig = priv.sign(pkg.manifest_bytes)
    assert pkg.signature_status == "signed"
    assert pkg.board_identity_signed is True

    # Tampering the signed manifest bytes invalidates the detached signature.
    pkg.manifest_bytes = b'{"board_target":"am3-s21xp","version":"1.0.0"}'
    assert pkg.signature_status == "invalid"
    assert pkg.board_identity_signed is False
