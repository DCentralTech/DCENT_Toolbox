# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Tests for the inner single-BMU (magic 0x26) parse + verify chain.

W1-B (HashSource → DCENT integration). Covers:

- ``city_hash64`` correctness (miner-type hash), incl. the verified
  pin for ``"Antminer S19 Pro"``.
- ``parse_single_bmu`` structural decode of a synthetic 0x26 BMU.
- The full FileParser ``sub_12C40`` verify chain (root → miner.pem →
  per-component → trailing master signature) via ``verify_bmu`` /
  ``_verify_single_bmu``, including tamper-detection (fail closed).
- ``verify_miner_type`` + the ``--miner-type`` CLI gate (cross-model
  mismatch fails closed).
- The per-generation root-key store (S21-Hyd keys load).

There is no real signed 0x26 sample committed to the repo, so these
tests BUILD a byte-faithful synthetic BMU (matching the ``bmu.py``
oracle's ``unpack_single`` layout) and sign it with freshly generated
RSA-2048 keys, then verify end-to-end.
"""

from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from dcent_toolbox.bmu import (
    BITMAIN_ROOT_PUBKEYS,
    SINGLE_BMU_HEADER_LEN,
    SINGLE_BMU_MAGIC,
    city_hash64,
    is_single_bmu,
    parse_single_bmu,
    verify as bmu_verify,
    verify_bmu,
    verify_miner_type,
)
from dcent_toolbox.bmu.parser import BmuSignedHeader
from dcent_toolbox.bmu.verify import (
    BITMAIN_S21_HYD_ADV_PUBKEY_PEM,
    BITMAIN_S21_HYD_ROOT_PUBKEY_PEM,
)

# --- Module-scoped RSA keypairs (generation is slow; do it once) ------
_ROOT_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
_MINER_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
_ROOT_PUB_PEM = _ROOT_KEY.public_key().public_bytes(
    serialization.Encoding.PEM,
    serialization.PublicFormat.SubjectPublicKeyInfo,
)
_MINER_PUB_PEM = _MINER_KEY.public_key().public_bytes(
    serialization.Encoding.PEM,
    serialization.PublicFormat.SubjectPublicKeyInfo,
)
_TEST_ROOT_STORE = {"test-root": _ROOT_PUB_PEM}

DEFAULT_MINER_TYPE = "Antminer S19 Pro"


def _rsa_sign(key: rsa.RSAPrivateKey, data: bytes) -> bytes:
    return key.sign(data, padding.PKCS1v15(), hashes.SHA256())


def build_single_bmu(
    tmp_path: Path,
    *,
    miner_type: str = DEFAULT_MINER_TYPE,
    components: list[tuple[int, bytes]] | None = None,
    tamper_component: int | None = None,
    tamper_master: bool = False,
    wrong_pem_sig: bool = False,
    fw_version: str = "20260707",
    name: str = "fw.bmu",
) -> Path:
    """Build a byte-faithful synthetic single BMU (magic 0x26), signed.

    ``components`` is a list of ``(type_id, data)`` tuples. Defaults to a
    2-component package (BOOT.bin + uImage). ``tamper_*`` flags corrupt a
    component's data or the master signature after signing, to exercise
    fail-closed paths.
    """
    if components is None:
        components = [(0, b"BOOTDATA" * 40), (2, b"UIMAGE__" * 130)]
    file_count = len(components)

    header = bytearray(SINGLE_BMU_HEADER_LEN)
    header[0] = SINGLE_BMU_MAGIC
    # miner_type_hash @2 (8B little-endian)
    header[2:10] = city_hash64(miner_type.encode("utf-8")).to_bytes(8, "little")
    # content_bitmap @11 (2B BE) — set one bit per component type_id so
    # popcount == file_count.
    bitmap = 0
    for type_id, _ in components:
        bitmap |= 1 << type_id
    assert bin(bitmap).count("1") == file_count, "test components must have distinct types"
    header[11:13] = struct.pack(">H", bitmap)
    # firmware_version @13 (8B)
    header[13:21] = fw_version.encode("ascii")[:8].ljust(8, b"\x00")
    # pem_length @22 (2B BE) + miner_pem @24
    pem_len = len(_MINER_PUB_PEM)
    header[22:24] = struct.pack(">H", pem_len)
    header[24:24 + pem_len] = _MINER_PUB_PEM
    # pem_signature @1048 (256B) — root signs the embedded miner.pem
    pem_sig = _rsa_sign(_ROOT_KEY, _MINER_PUB_PEM)
    if wrong_pem_sig:
        pem_sig = _rsa_sign(_MINER_KEY, _MINER_PUB_PEM)  # signed by the wrong key
    header[1048:1048 + 256] = pem_sig
    # file_count @1304, exact-size @1305 (zero, per oracle), descriptors @1309
    header[1304] = file_count
    header[1305:1309] = b"\x00\x00\x00\x00"
    for i, (type_id, data) in enumerate(components):
        base = 1309 + i * 5
        header[base] = type_id
        header[base + 1:base + 5] = struct.pack(">I", len(data))
    # comment @1360
    header[1360:1360 + 16] = b"dcent-test-bmu\x00\x00"

    # --- data section, per-file sigs, master sig ---
    data_section = bytearray()
    comp_datas = []
    for _, data in components:
        comp_datas.append(bytes(data))
        data_section += data

    # per-file signatures (miner.pem signs each component's raw data)
    file_sigs = [_rsa_sign(_MINER_KEY, d) for d in comp_datas]

    # master input = sha256(header) || comp hashes || sig hashes
    check = bytearray(hashlib.sha256(bytes(header)).digest())
    for d in comp_datas:
        check += hashlib.sha256(d).digest()
    for s in file_sigs:
        check += hashlib.sha256(s).digest()
    master_sig = _rsa_sign(_MINER_KEY, bytes(check))
    if tamper_master:
        master_sig = bytes([master_sig[0] ^ 0xFF]) + master_sig[1:]

    blob = bytearray(header) + data_section
    for s in file_sigs:
        blob += s
    blob += master_sig

    if tamper_component is not None:
        # Flip a byte inside the first component's on-disk data (offset
        # right after the 2048 header). Breaks that component's per-file
        # sig AND the master hash.
        off = SINGLE_BMU_HEADER_LEN
        blob[off] ^= 0xFF

    out = tmp_path / name
    out.write_bytes(bytes(blob))
    return out


# ============================ CityHash64 =============================

def test_cityhash64_pin_s19_pro():
    """The verified CityHash64 vector for the S19 Pro miner-type string.

    NOTE: the campaign plan pinned 0x883b7c5d69fe738b, but that value is
    factually wrong — Google CityHash64 / farmhash Fingerprint64 both
    produce 0xc14f7df2028d992b for 'Antminer S19 Pro' (independently
    confirmed against the ``cityhash`` and ``pyfarmhash`` reference
    libraries). This test pins the CORRECT, reference-verified value.
    """
    assert city_hash64(b"Antminer S19 Pro") == 0xC14F7DF2028D992B
    # str input is accepted for convenience and matches the bytes form.
    assert city_hash64("Antminer S19 Pro") == 0xC14F7DF2028D992B


def test_cityhash64_length_range_vectors():
    """A handful of fixed vectors across CityHash64 length branches.

    These are the reference-library outputs captured during
    implementation; they lock the len<=16 / 17-32 / 33-64 / >64 paths.
    """
    assert city_hash64(b"") == 0x9AE16A3B2F90404F  # k2
    assert city_hash64(b"a") == 0xB3454265B6DF75E3
    assert city_hash64(b"Antminer S21 Hyd") == 0x237F7BB8799474E5


def test_cityhash64_distinct_models_distinct_hashes():
    models = [
        "Antminer S19 Pro",
        "Antminer S19j Pro",
        "Antminer S21 Hyd",
        "Antminer S21 Pro",
    ]
    hashes_ = {city_hash64(m.encode()) for m in models}
    assert len(hashes_) == len(models)


# ========================= parse_single_bmu ==========================

def test_parse_single_bmu_structural(tmp_path):
    path = build_single_bmu(tmp_path)
    assert is_single_bmu(path)
    container = parse_single_bmu(path)
    h = container.header
    assert h.magic == SINGLE_BMU_MAGIC
    assert h.file_count == 2
    assert h.content_popcount == 2
    assert container.file_count_matches()
    assert container.size_matches()
    assert h.firmware_version == "20260707"
    assert h.miner_type_hash == city_hash64(DEFAULT_MINER_TYPE.encode())
    assert h.miner_pem.startswith(b"-----BEGIN PUBLIC KEY-----")
    assert len(h.pem_signature) == 256
    # descriptors map to canonical filenames and correct absolute offsets
    assert [f.name for f in h.files] == ["BOOT.bin", "uImage"]
    assert h.files[0].data_offset == SINGLE_BMU_HEADER_LEN
    assert h.files[1].data_offset == SINGLE_BMU_HEADER_LEN + h.files[0].size


def test_parse_single_bmu_rejects_wrong_magic(tmp_path):
    p = tmp_path / "notbmu.bin"
    p.write_bytes(b"\x00" * 4096)
    assert not is_single_bmu(p)
    with pytest.raises(ValueError):
        parse_single_bmu(p)


def test_parse_single_bmu_rejects_truncated(tmp_path):
    p = tmp_path / "short.bmu"
    p.write_bytes(bytes([SINGLE_BMU_MAGIC]) + b"\x00" * 100)
    with pytest.raises(ValueError):
        parse_single_bmu(p)


# ===================== verify chain (end-to-end) =====================

def test_verify_single_bmu_full_chain_pass(tmp_path):
    path = build_single_bmu(tmp_path)
    report = verify_bmu(path, root_keys=_TEST_ROOT_STORE)
    assert report.scheme == "single_bmu"
    assert report.overall_status() == "PASS_SINGLE_BMU"
    sb = report.single_bmu
    assert sb.miner_pem_verified is True
    assert sb.root_key_id == "test-root"
    assert sb.master_signature_verified is True
    assert all(c.signature_verified is True for c in sb.components)
    assert sb.chain_ok()


def test_stock_bbctrl_root_requires_explicit_family(tmp_path, monkeypatch):
    subtype = "BBCtrl_BHB42XXX"
    path = build_single_bmu(tmp_path, miner_type=subtype)
    monkeypatch.setattr(bmu_verify, "BITMAIN_BBCTRL_ROOT_PUBKEY_PEM", _ROOT_PUB_PEM)

    result = verify_bmu(path, miner_type=subtype)
    assert result.overall_status() == "PASS_SINGLE_BMU"
    assert result.single_bmu.root_key_id == bmu_verify.BITMAIN_BBCTRL_ROOT_ID

    assert verify_bmu(path).single_bmu.root_key_id is None
    assert verify_bmu(path, miner_type="BBCtrl_BHB42621").overall_status() == "FAIL_MINER_TYPE"
    assert verify_bmu(path, miner_type=subtype, root_key_ids=["s19j-pro"]).single_bmu.root_key_id is None


def test_verify_auto_detects_single_bmu(tmp_path):
    """A 0x26/>=2048 file auto-routes to the single-BMU scheme."""
    path = build_single_bmu(tmp_path)
    report = verify_bmu(path, scheme="auto", root_keys=_TEST_ROOT_STORE)
    assert report.scheme == "single_bmu"


def test_verify_single_bmu_tampered_component_fails(tmp_path):
    path = build_single_bmu(tmp_path, tamper_component=0)
    report = verify_bmu(path, root_keys=_TEST_ROOT_STORE)
    assert report.overall_status() == "FAIL_SINGLE_BMU"
    sb = report.single_bmu
    # miner.pem still verifies (header PEM untouched) but the first
    # component sig + the master signature break.
    assert sb.miner_pem_verified is True
    assert sb.components[0].signature_verified is False
    assert sb.master_signature_verified is False
    assert not sb.chain_ok()


def test_verify_single_bmu_tampered_master_fails(tmp_path):
    path = build_single_bmu(tmp_path, tamper_master=True)
    report = verify_bmu(path, root_keys=_TEST_ROOT_STORE)
    assert report.overall_status() == "FAIL_SINGLE_BMU"
    assert report.single_bmu.master_signature_verified is False


def test_verify_single_bmu_wrong_root_key_fails(tmp_path):
    """miner.pem signed by the wrong key → layer-1 fails closed."""
    path = build_single_bmu(tmp_path, wrong_pem_sig=True)
    report = verify_bmu(path, root_keys=_TEST_ROOT_STORE)
    assert report.single_bmu.miner_pem_verified is False
    assert report.overall_status() == "FAIL_SINGLE_BMU"


def test_verify_single_bmu_unknown_root_not_passed(tmp_path):
    """With only the production store (which doesn't hold the test root),
    miner.pem cannot verify → fail closed, no silent pass."""
    path = build_single_bmu(tmp_path)
    report = verify_bmu(path)  # default production root store
    assert report.single_bmu.miner_pem_verified is False
    assert report.single_bmu.root_key_id is None
    assert report.overall_status() == "FAIL_SINGLE_BMU"


# ========================= miner-type gate ===========================

def test_verify_miner_type_match_and_mismatch(tmp_path):
    container = parse_single_bmu(build_single_bmu(tmp_path))
    match, expected, header = verify_miner_type(container, "Antminer S19 Pro")
    assert match is True
    assert expected == header == 0xC14F7DF2028D992B
    bad, bad_expected, _ = verify_miner_type(container, "Antminer S21 Hyd")
    assert bad is False
    assert bad_expected != header


def test_verify_single_bmu_miner_type_match_passes(tmp_path):
    path = build_single_bmu(tmp_path)
    report = verify_bmu(
        path, root_keys=_TEST_ROOT_STORE, miner_type="Antminer S19 Pro"
    )
    assert report.single_bmu.miner_type_match is True
    assert report.overall_status() == "PASS_SINGLE_BMU"


def test_verify_single_bmu_miner_type_mismatch_fails_closed(tmp_path):
    """Cross-model miner-type → FAIL_MINER_TYPE even if the crypto chain
    is otherwise valid."""
    path = build_single_bmu(tmp_path)
    report = verify_bmu(
        path, root_keys=_TEST_ROOT_STORE, miner_type="Antminer S21 Hyd"
    )
    assert report.single_bmu.miner_type_match is False
    assert report.overall_status() == "FAIL_MINER_TYPE"
    assert not report.single_bmu.chain_ok()


# ===================== root-key store contents =======================

def test_root_key_store_has_generations():
    assert "s19j-pro" in BITMAIN_ROOT_PUBKEYS
    assert "s21-hyd" in BITMAIN_ROOT_PUBKEYS
    assert "s21-hyd-adv" in BITMAIN_ROOT_PUBKEYS


def test_s21_hyd_keys_load_as_rsa2048():
    for pem in (BITMAIN_S21_HYD_ROOT_PUBKEY_PEM, BITMAIN_S21_HYD_ADV_PUBKEY_PEM):
        key = serialization.load_pem_public_key(pem)
        assert isinstance(key, rsa.RSAPublicKey)
        assert key.key_size == 2048
        assert key.public_numbers().e == 65537


# ============== corrected BmuSignedHeader field model ===============

def test_bmu_signed_header_corrected_fields():
    """The 0x2601 preamble now decodes the correct single-BMU field
    names alongside the legacy ones (same underlying bytes)."""
    buf = bytearray(64)
    buf[0:2] = struct.pack(">H", 0x2601)
    buf[2:10] = (0x0102030405060708).to_bytes(8, "little")  # miner_type_hash
    buf[11:13] = struct.pack(">H", 0xFE00)  # content_bitmap
    buf[13:21] = b"20260707"
    buf[22:24] = struct.pack(">H", 451)  # pem_length
    buf[24:48] = b"-----BEGIN PUBLIC KEY---"  # not a full PEM; fine here
    sh = BmuSignedHeader.from_bytes(bytes(buf))
    assert sh is not None
    # corrected fields
    assert sh.miner_type_hash == 0x0102030405060708
    assert sh.content_bitmap == 0xFE00
    assert sh.firmware_version == "20260707"
    assert sh.pem_length == 451
    # legacy fields still present (same 8 bytes as miner_type_hash)
    assert sh.aes_iv == (0x0102030405060708).to_bytes(8, "little")
    assert sh.magic == 0x2601


# =============================== CLI =================================

def _run_verify_json(path: Path, capsys, **extra):
    import argparse

    from dcent_toolbox.cli.commands.bmu import run_verify

    args = argparse.Namespace(
        bmu_path=str(path),
        scheme="auto",
        miner_pem=None,
        miner_pem_sig=None,
        payload=None,
        threshold=3,
        miner_type=extra.get("miner_type"),
        output_format="json",
    )
    exit_code = None
    try:
        run_verify(args)
    except SystemExit as exc:
        exit_code = exc.code
    out = capsys.readouterr().out
    return json.loads(out), exit_code


def test_cli_single_bmu_json_pass(tmp_path, capsys, monkeypatch):
    # Point the default store at the test root so the CLI (which doesn't
    # take a root_keys kwarg) can verify.
    monkeypatch.setattr(
        "dcent_toolbox.bmu.verify._SINGLE_BMU_ROOT_KEY_IDS", ("test-root",)
    )
    monkeypatch.setitem(BITMAIN_ROOT_PUBKEYS, "test-root", _ROOT_PUB_PEM)
    path = build_single_bmu(tmp_path)
    payload, exit_code = _run_verify_json(path, capsys, miner_type="Antminer S19 Pro")
    assert payload["scheme"] == "single_bmu"
    assert payload["overall"] == "PASS_SINGLE_BMU"
    assert payload["single_bmu"]["miner_type_match"] is True
    assert exit_code in (None, 0)


def test_cli_single_bmu_miner_type_mismatch_exits_nonzero(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(
        "dcent_toolbox.bmu.verify._SINGLE_BMU_ROOT_KEY_IDS", ("test-root",)
    )
    monkeypatch.setitem(BITMAIN_ROOT_PUBKEYS, "test-root", _ROOT_PUB_PEM)
    path = build_single_bmu(tmp_path)
    payload, exit_code = _run_verify_json(path, capsys, miner_type="Antminer S21 Hyd")
    assert payload["overall"] == "FAIL_MINER_TYPE"
    assert payload["single_bmu"]["miner_type_match"] is False
    assert exit_code == 4  # fail closed


def test_cli_single_bmu_surfaces_derived_identity(tmp_path, capsys, monkeypatch):
    """verify-bmu JSON carries the derived identity alongside the envelope
    metadata (2026-10-12 toolbox-oracle lane): a resolved header hash gets
    the identity row; an off-table hash gets status=unknown — never a guess.

    The legacy human-form 'Antminer S19 Pro' identity (2021-era) is NOT in
    the resolved table (which covers the 2021+ subtype/merge grammar), so
    it must surface as unknown; 'zynq7007_HHB70XXX' resolves.
    """
    monkeypatch.setattr(
        "dcent_toolbox.bmu.verify._SINGLE_BMU_ROOT_KEY_IDS", ("test-root",)
    )
    monkeypatch.setitem(BITMAIN_ROOT_PUBKEYS, "test-root", _ROOT_PUB_PEM)

    legacy = build_single_bmu(tmp_path, name="legacy.bmu")
    payload, _ = _run_verify_json(legacy, capsys, miner_type=DEFAULT_MINER_TYPE)
    identity_desc = payload["single_bmu"]["miner_type_identity"]
    assert identity_desc["status"] == "unknown"

    resolved_path = build_single_bmu(
        tmp_path, miner_type="zynq7007_HHB70XXX", name="resolved.bmu"
    )
    payload, _ = _run_verify_json(resolved_path, capsys, miner_type="zynq7007_HHB70XXX")
    identity_desc = payload["single_bmu"]["miner_type_identity"]
    assert identity_desc["status"] == "resolved"
    assert identity_desc["identity"] == "zynq7007_HHB70XXX"
