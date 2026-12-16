# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
# ===========================================================================
# E2 (2026-11-02) — Braiins publisher detached-signature verification.
#
# Repo-gate consumption of
# internal development notes
# (INSTALL_ROUTE_DESIGN.md §6 E2, right column): install_package now admits
# the Braiins Systems publisher key (fingerprint-pinned OpenPGP/RSA-4096) in
# verify_detached_release_signature(publisher="braiins").
#
# These tests pin, in three layers:
#   1. The pins themselves — the fingerprint literal, the embedded armor's
#      sha256 (the E2 §2 official-fetch pin) and the E2 §4 verdict triples
#      (archive sha256 + signature sha256 + fingerprint + VERIFIED) as
#      INDEPENDENT literals, deliberately not derived from module constants.
#   2. The crypto path, always on — synthetic Braiins-shaped fixtures (RSA-4096
#      v4 key packet + UID + v4 sigclass-0x00 SHA-512 detached signature, the
#      exact packet shape gpg listed for the held .asc files): verify-accept,
#      wrong-issuer-key refusal, fingerprint hard-miss, tampered bytes, tampered
#      signature, corrupted armor CRC, SHA-1 refusal, env-override resolution.
#      (The recipe is cross-validated against real gpg output in E2 §3 and
#      against gpg-generated ground truth during development.)
#   3. The held E2 bytes (skip when /tmp retention is gone) — the two held
#      26.10 tarballs + fetched .asc files re-verify through the repo gate,
#      reproducing the pinned VERIFIED verdicts, and the crossed pair refuses.
#
# Nothing here contacts a miner, writes a device, or fetches the network; the
# held-byte tests only READ the /tmp retention copies recorded in E2 §5.
# ===========================================================================

from __future__ import annotations

import base64
import hashlib
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed

from dcent_toolbox.core import install_package as ip
from dcent_toolbox.core.install_package import (
    BRAIINS_2610_VERIFIED_RELEASES,
    BRAIINS_RELEASE_KEY_ARMOR,
    BRAIINS_RELEASE_KEY_FINGERPRINT,
    BRAIINS_RELEASE_KEY_SHA256,
    get_braiins_pinned_fingerprint,
    verify_detached_release_signature,
)

# ── Independent E2 literals (E2_SIGNATURE_VERIFICATION.md §1/§2/§4) ─────────

E2_PUBLISHER_FINGERPRINT = "210c54f2ded0f605f54a0a8f51b09a57616d9548"
E2_PUBLISHER_KEY_SHA256 = (
    "9ea8e26662c1ffdd1de98a48b811fa59e246a4b7e0df34a9b67d330f722112ce"
)

E2_ZYNQ_TRIPLE = (
    "braiins-os_zynq-bm3-am2_ssh_2026-10-19-0-46be68fe-26.10-plus.tar.gz",
    "2379992809674bde8bfefa7331f1c90e3607e9f60b2a48dd5a5000fbaf30ebf0",
    "920ea8c8b2e7a9356a5bc53b4d1703b66fc3216d337321d48c7f8a263ad527e6",
)
E2_CVITEK_TRIPLE = (
    "braiins-os_cvitek-bm1-am2_ssh_2026-10-19-0-46be68fe-26.10-plus.tar.gz",
    "7897051e0c9cba48000928357f8221a22d0c38dd357c7fe1520c14f715b90617",
    "94f4b0bb9c52b8edf0bc2c10039ca61486f85c9c0b64efdab600f7161973b009",
)

_HELD_DIR = Path("/tmp/braiins-e2")
_FETCH_DIR = Path("/tmp/braiins-e2-fetch")
_HELD_TRIPLES = (E2_ZYNQ_TRIPLE, E2_CVITEK_TRIPLE)
_HELD_ALL_PRESENT = all(
    (_HELD_DIR / filename).is_file() and (_FETCH_DIR / f"{filename}.asc").is_file()
    for filename, _archive_sha, _sig_sha in _HELD_TRIPLES
)


@pytest.fixture(autouse=True)
def _clear_braiins_pubkey_env(monkeypatch):
    """Each test controls the Braiins key-resolution env explicitly."""
    monkeypatch.delenv("DCENT_BRAIINS_PUBKEY_FILE", raising=False)
    monkeypatch.delenv("DCENT_RELEASE_PUBKEY_HEX", raising=False)
    monkeypatch.delenv("DCENT_RELEASE_PUBKEY_FILE", raising=False)
    yield


# ── Layer 1: the pins themselves ────────────────────────────────────────────


def test_publisher_fingerprint_pin_is_the_e2_literal():
    assert BRAIINS_RELEASE_KEY_FINGERPRINT == E2_PUBLISHER_FINGERPRINT
    assert get_braiins_pinned_fingerprint() == E2_PUBLISHER_FINGERPRINT


def test_embedded_publisher_armor_is_the_e2_fetched_key():
    # The embedded armor must hash to the E2 §2 official-fetch pin — the
    # module cannot silently carry different key bytes than the evidence.
    assert hashlib.sha256(BRAIINS_RELEASE_KEY_ARMOR).hexdigest() == (
        E2_PUBLISHER_KEY_SHA256
    )
    assert BRAIINS_RELEASE_KEY_SHA256 == E2_PUBLISHER_KEY_SHA256
    # And it must parse to the pinned fingerprint (a well-formed v4 RSA key).
    resolved = ip.load_braiins_publisher_key()
    assert resolved is not None
    _n, _e, fingerprint = resolved
    assert fingerprint == E2_PUBLISHER_FINGERPRINT


def test_e2_verdict_triples_are_pinned_verbatim():
    assert len(BRAIINS_2610_VERIFIED_RELEASES) == 2
    rows = {
        release.filename: release
        for release in BRAIINS_2610_VERIFIED_RELEASES
    }
    for filename, archive_sha, sig_sha in (E2_ZYNQ_TRIPLE, E2_CVITEK_TRIPLE):
        row = rows[filename]
        assert row.archive_sha256 == archive_sha
        assert row.signature_sha256 == sig_sha
        assert row.key_fingerprint == E2_PUBLISHER_FINGERPRINT
        assert row.verdict == "VERIFIED"
    # The two releases are distinct evidence, never one row reused.
    assert len({row.archive_sha256 for row in BRAIINS_2610_VERIFIED_RELEASES}) == 2
    assert len({row.signature_sha256 for row in BRAIINS_2610_VERIFIED_RELEASES}) == 2


# ── Layer 2: synthetic Braiins-shaped fixtures (always run) ─────────────────
#
# A minimal pure-Python OpenPGP v4 builder mirroring the exact packet shape
# gpg listed for the held artifacts (E2 §1): RSA-4096 v4 public-key packet +
# UID packet; detached signature packet with sigclass 0x00, hashed issuer-fpr
# (type 33) + creation-time (type 2) subpackets, unhashed issuer key ID
# (type 16), armored with CRC24.


def _crc24(data: bytes) -> int:
    crc = 0xB704CE
    for octet in data:
        crc ^= octet << 16
        for _ in range(8):
            crc <<= 1
            if crc & 0x1000000:
                crc ^= 0x1864CFB
    return crc & 0xFFFFFF


def _mpi(value: int) -> bytes:
    nbytes = (value.bit_length() + 7) // 8
    return value.bit_length().to_bytes(2, "big") + value.to_bytes(nbytes, "big")


def _b64armor(raw: bytes, marker: str) -> bytes:
    body = base64.b64encode(raw).decode("ascii")
    lines = [body[i : i + 64] for i in range(0, len(body), 64)] or [""]
    crc = base64.b64encode(_crc24(raw).to_bytes(3, "big")).decode("ascii")
    return (
        f"-----BEGIN {marker}-----\n\n"
        + "\n".join(lines)
        + f"\n={crc}\n-----END {marker}-----\n"
    ).encode("ascii")


def _old_packet(tag: int, body: bytes) -> bytes:
    return bytes([0x80 | (tag << 2) | 1]) + len(body).to_bytes(2, "big") + body


def _new_packet(tag: int, body: bytes) -> bytes:
    if len(body) < 192:
        return bytes([0xC0 | tag, len(body)]) + body
    adjusted = len(body) - 192
    return bytes([0xC0 | tag, (adjusted >> 8) + 192, adjusted & 0xFF]) + body


_SYNTH_HASH_ALGOS = {10: ("sha512", hashes.SHA512), 2: ("sha1", hashes.SHA1)}


class _SyntheticBraiinsPublisher:
    """An RSA-4096 key + detached-signature builder in the Braiins shape."""

    def __init__(self) -> None:
        self.created = 1793110479  # matches the held .asc creation stamps
        self.private_key = rsa.generate_private_key(
            public_exponent=65537, key_size=4096
        )
        numbers = self.private_key.public_key().public_numbers()
        self.key_body = (
            b"\x04"
            + self.created.to_bytes(4, "big")
            + b"\x01"
            + _mpi(numbers.n)
            + _mpi(numbers.e)
        )
        self.fingerprint = hashlib.sha1(
            b"\x99" + len(self.key_body).to_bytes(2, "big") + self.key_body
        ).hexdigest()
        uid = (
            "Braiins Systems Release Key (Key used for signing software made "
            "by Braiins Systems) <release@braiins.com>"
        ).encode("utf-8")
        self.key_armor = _b64armor(
            _old_packet(6, self.key_body) + _old_packet(13, uid),
            "PGP PUBLIC KEY BLOCK",
        )

    def sign(
        self,
        data: bytes,
        *,
        hash_code: int = 10,
        include_issuer_fpr: bool = True,
        include_issuer_keyid: bool = True,
    ) -> bytes:
        hash_name, hash_cls = _SYNTH_HASH_ALGOS[hash_code]
        hashed = b""
        if include_issuer_fpr:
            hashed += bytes([22, 33]) + b"\x04" + bytes.fromhex(self.fingerprint)
        hashed += bytes([5, 2]) + self.created.to_bytes(4, "big")
        unhashed = (
            bytes([9, 16]) + bytes.fromhex(self.fingerprint[-16:])
            if include_issuer_keyid
            else b""
        )
        hashed_portion = (
            b"\x04\x00\x01" + bytes([hash_code]) + len(hashed).to_bytes(2, "big") + hashed
        )
        digest = hashlib.new(hash_name)
        digest.update(data)
        digest.update(hashed_portion)
        digest.update(b"\x04\xff" + len(hashed_portion).to_bytes(4, "big"))
        digest_bytes = digest.digest()
        signature = self.private_key.sign(
            digest_bytes, padding.PKCS1v15(), Prehashed(hash_cls())
        )
        body = (
            hashed_portion
            + len(unhashed).to_bytes(2, "big")
            + unhashed
            + digest_bytes[:2]
            + _mpi(int.from_bytes(signature, "big"))
        )
        return _b64armor(_new_packet(2, body), "PGP SIGNATURE")


@pytest.fixture(scope="module")
def synth() -> _SyntheticBraiinsPublisher:
    return _SyntheticBraiinsPublisher()


def _pin_synthetic(monkeypatch, publisher: _SyntheticBraiinsPublisher) -> None:
    """Make the module pin BE the synthetic key (mirrors the SEC-2 tests)."""
    monkeypatch.setattr(ip, "BRAIINS_RELEASE_KEY_ARMOR", publisher.key_armor)
    monkeypatch.setattr(
        ip, "BRAIINS_RELEASE_KEY_FINGERPRINT", publisher.fingerprint
    )


def test_synthetic_braiins_shaped_signature_accepts(monkeypatch, synth):
    _pin_synthetic(monkeypatch, synth)
    data = b"synthetic-26.10-payload-" + b"x" * 1024
    assert (
        verify_detached_release_signature(
            publisher="braiins",
            manifest_bytes=data,
            signature=synth.sign(data),
            embedded_pubkey=None,
        )
        is None
    )


def test_signature_by_a_different_key_refused(synth):
    # The REAL pin stays in force; a signature issued by another key must be
    # refused by the issuer-fingerprint check before any RSA math.
    data = b"rogue-release"
    err = verify_detached_release_signature(
        publisher="braiins",
        manifest_bytes=data,
        signature=synth.sign(data),
        embedded_pubkey=None,
    )
    assert err is not None
    assert "issued by a different key" in err
    assert synth.fingerprint in err
    assert E2_PUBLISHER_FINGERPRINT in err


def test_resolved_key_must_parse_to_the_pinned_fingerprint(monkeypatch, synth):
    # Armor of the synthetic key behind the REAL fingerprint pin → the
    # fingerprint gate hard-misses: UNVERIFIABLE, never a silent fallback.
    monkeypatch.setattr(ip, "BRAIINS_RELEASE_KEY_ARMOR", synth.key_armor)
    assert ip.load_braiins_publisher_key() is None
    data = b"payload"
    err = verify_detached_release_signature(
        publisher="braiins",
        manifest_bytes=data,
        signature=synth.sign(data),
        embedded_pubkey=None,
    )
    assert err is not None
    assert err.startswith("Braiins release signature UNVERIFIABLE")


def test_tampered_archive_bytes_refused(monkeypatch, synth):
    _pin_synthetic(monkeypatch, synth)
    signature = synth.sign(b"original archive bytes")
    err = verify_detached_release_signature(
        publisher="braiins",
        manifest_bytes=b"tampered archive bytes",
        signature=signature,
        embedded_pubkey=None,
    )
    assert err is not None
    assert "digest prefix mismatch" in err


def test_tampered_signature_bytes_refused(monkeypatch, synth):
    _pin_synthetic(monkeypatch, synth)
    data = b"archive"
    armor = synth.sign(data).decode("ascii")
    # Corrupt one base64 character in the MPI region, then RE-BUILD the armor
    # (fresh CRC) so the refusal comes from the crypto check, not the CRC.
    raw = base64.b64decode(
        "".join(
            line for line in armor.splitlines()
            if line and not line.startswith(("=", "-"))
        )
    )
    corrupted = bytearray(raw)
    corrupted[-40] ^= 0x01
    rebuilt = _b64armor(bytes(corrupted), "PGP SIGNATURE")
    err = verify_detached_release_signature(
        publisher="braiins",
        manifest_bytes=data,
        signature=rebuilt,
        embedded_pubkey=None,
    )
    assert err is not None
    assert "INVALID" in err


def test_corrupted_armor_crc_refused(monkeypatch, synth):
    _pin_synthetic(monkeypatch, synth)
    data = b"archive"
    lines = synth.sign(data).decode("ascii").splitlines()
    # Flip a base64 body character WITHOUT fixing the =CRC line.
    body_index = next(
        i for i, line in enumerate(lines) if line and not line.startswith(("=", "-"))
    )
    lines[body_index] = (
        "A" if lines[body_index][0] != "A" else "B"
    ) + lines[body_index][1:]
    err = verify_detached_release_signature(
        publisher="braiins",
        manifest_bytes=data,
        signature="\n".join(lines).encode("ascii"),
        embedded_pubkey=None,
    )
    assert err is not None
    assert "CRC24 mismatch" in err


def test_sha1_digest_signature_refused(monkeypatch, synth):
    _pin_synthetic(monkeypatch, synth)
    data = b"archive"
    err = verify_detached_release_signature(
        publisher="braiins",
        manifest_bytes=data,
        signature=synth.sign(data, hash_code=2),
        embedded_pubkey=None,
    )
    assert err is not None
    assert "refused digest algorithm 2" in err


def test_signature_without_issuer_fpr_still_binds_via_key_id(monkeypatch, synth):
    # Key ID (type 16) fallback: same key, no hashed issuer-fpr subpacket.
    _pin_synthetic(monkeypatch, synth)
    data = b"archive"
    assert (
        verify_detached_release_signature(
            publisher="braiins",
            manifest_bytes=data,
            signature=synth.sign(data, include_issuer_fpr=False),
            embedded_pubkey=None,
        )
        is None
    )


def test_signature_naming_no_issuer_refused(monkeypatch, synth):
    _pin_synthetic(monkeypatch, synth)
    data = b"archive"
    err = verify_detached_release_signature(
        publisher="braiins",
        manifest_bytes=data,
        signature=synth.sign(data, include_issuer_fpr=False, include_issuer_keyid=False),
        embedded_pubkey=None,
    )
    assert err is not None
    assert "names no issuer identifier" in err


def test_non_armored_signature_refused():
    err = verify_detached_release_signature(
        publisher="braiins",
        manifest_bytes=b"archive",
        signature=b"-----BEGIN PGP SIGNATURE-----\nnot-base64!!!\n",
        embedded_pubkey=None,
    )
    assert err is not None
    assert "INVALID" in err


def test_unknown_publisher_refused():
    err = verify_detached_release_signature(
        publisher="acme",
        manifest_bytes=b"",
        signature=b"",
        embedded_pubkey=None,
    )
    assert err is not None
    assert "unknown publisher" in err


def test_braiins_path_refuses_package_supplied_key_material(monkeypatch, synth):
    _pin_synthetic(monkeypatch, synth)
    data = b"archive"
    err = verify_detached_release_signature(
        publisher="braiins",
        manifest_bytes=data,
        signature=synth.sign(data),
        embedded_pubkey=b"vendor-supplied key bytes",
    )
    assert err is not None
    assert "refuses package-supplied key material" in err


def test_env_override_re_supplying_the_pinned_key_works(monkeypatch, synth, tmp_path):
    _pin_synthetic(monkeypatch, synth)
    key_file = tmp_path / "braiins.pub.asc"
    key_file.write_bytes(synth.key_armor)
    monkeypatch.setenv("DCENT_BRAIINS_PUBKEY_FILE", str(key_file))
    data = b"archive"
    assert (
        verify_detached_release_signature(
            publisher="braiins",
            manifest_bytes=data,
            signature=synth.sign(data),
            embedded_pubkey=None,
        )
        is None
    )


def test_env_override_with_a_wrong_key_hard_misses(monkeypatch, synth):
    # Explicit override whose key does not parse to the pin: hard miss, no
    # silent fallback to the embedded armor (mirrors the SEC-2 override rule).
    monkeypatch.setenv("DCENT_BRAIINS_PUBKEY_FILE", "/nonexistent/braiins.pub")
    assert ip.load_braiins_publisher_key() is None
    data = b"archive"
    err = verify_detached_release_signature(
        publisher="braiins",
        manifest_bytes=data,
        signature=synth.sign(data),
        embedded_pubkey=None,
    )
    assert err is not None
    assert err.startswith("Braiins release signature UNVERIFIABLE")


def test_default_dcent_publisher_path_is_unchanged(monkeypatch):
    # Dispatch guard: publisher="dcent" (the default) still Ed25519-verifies
    # against the SEC-2 pin exactly as test_release_pubkey_pin pins.
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey,
    )

    private = Ed25519PrivateKey.generate()
    raw = private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    # A2: the resolver consumes the bounded try-list; patch the list
    # surface (the single hex remains for env-override symmetry).
    monkeypatch.setattr(ip, "DEFAULT_RELEASE_PUBKEY_HEX", raw.hex())
    monkeypatch.setattr(ip, "DEFAULT_RELEASE_PUBKEY_HEXES", (raw.hex(),))
    manifest = b'{"version":"1.0.0"}'
    assert (
        verify_detached_release_signature(
            manifest_bytes=manifest,
            signature=private.sign(manifest),
            embedded_pubkey=None,
        )
        is None
    )


# ── Layer 3: the held E2 bytes (skip when /tmp retention is gone) ────────────


@pytest.mark.skipif(
    not _HELD_ALL_PRESENT,
    reason="held E2 retention copies absent (/tmp/braiins-e2, /tmp/braiins-e2-fetch)",
)
@pytest.mark.parametrize(
    "filename,archive_sha256,signature_sha256",
    _HELD_TRIPLES,
    ids=["zynq-bm3-am2", "cvitek-bm1-am2"],
)
def test_held_e2_triple_verifies_through_the_repo_gate(
    filename, archive_sha256, signature_sha256
):
    archive_path = _HELD_DIR / filename
    signature_path = _FETCH_DIR / f"{filename}.asc"
    archive_bytes = archive_path.read_bytes()
    signature_bytes = signature_path.read_bytes()
    # Custody: the held bytes still hash to the E2 §0/§1 pins.
    assert hashlib.sha256(archive_bytes).hexdigest() == archive_sha256
    assert hashlib.sha256(signature_bytes).hexdigest() == signature_sha256
    # And the repo gate reproduces the E2 §4 VERIFIED verdict (good RSA
    # signature by the pinned publisher key over the exact held bytes).
    assert (
        verify_detached_release_signature(
            publisher="braiins",
            manifest_bytes=archive_bytes,
            signature=signature_bytes,
            embedded_pubkey=None,
        )
        is None
    )


@pytest.mark.skipif(
    not _HELD_ALL_PRESENT,
    reason="held E2 retention copies absent (/tmp/braiins-e2, /tmp/braiins-e2-fetch)",
)
def test_held_e2_crossed_signature_pair_refused():
    # A REAL vendor signature over the WRONG real archive (the two held
    # tarballs swapped) must refuse — good signature, mismatched bytes.
    zynq_bytes = (_HELD_DIR / E2_ZYNQ_TRIPLE[0]).read_bytes()
    cvitek_sig = (_FETCH_DIR / f"{E2_CVITEK_TRIPLE[0]}.asc").read_bytes()
    err = verify_detached_release_signature(
        publisher="braiins",
        manifest_bytes=zynq_bytes,
        signature=cvitek_sig,
        embedded_pubkey=None,
    )
    assert err is not None
    assert "digest prefix mismatch" in err
