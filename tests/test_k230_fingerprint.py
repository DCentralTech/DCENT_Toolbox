# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Offline tests for bounded K230 NAND fingerprint admission."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from dcent_toolbox.core import k230_fingerprint as fp
from dcent_toolbox.core.k230_aup import parse_k230_aup
from dcent_toolbox.transport.k230_kburn import K230Kburn, KBurnMockDevice


def _hash_path(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        while chunk := source.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def _synthetic_profile(data_a: bytes, data_b: bytes) -> fp.K230FingerprintProfile:
    windows = (
        fp.K230FingerprintWindow("stage_a", 0x0000, len(data_a)),
        fp.K230FingerprintWindow("stage_b", 0x4000, len(data_b)),
    )
    return fp.K230FingerprintProfile(
        model="test-model",
        display_name="Test K230",
        profile_revision="test-r1",
        capacity=0x10000,
        block_sizes=(0x800,),
        erase_sizes=(0x2000,),
        windows=windows,
        accepted_revisions=(
            fp.K230FingerprintRevision(
                key="stock-r1",
                donor_sha256="1" * 64,
                donor_description="synthetic unit-test donor",
                window_sha256=(
                    ("stage_a", hashlib.sha256(data_a).hexdigest()),
                    ("stage_b", hashlib.sha256(data_b).hexdigest()),
                ),
            ),
        ),
    )


def _transport(data_a: bytes, data_b: bytes, **kwargs):
    geometry = {
        "capacity": 0x10000,
        "block_size": 0x800,
        "erase_size": 0x2000,
    }
    geometry.update(kwargs)
    dev = KBurnMockDevice(
        mode="loader",
        nand_ranges={0x0000: data_a, 0x4000: data_b},
        **geometry,
    )
    transport = K230Kburn(dev=dev)
    transport.open()
    return transport, dev


def test_builtin_profiles_are_bounded_and_model_specific():
    nano3 = fp.plan_fingerprint("nano3")
    nano3s = fp.plan_fingerprint("nano3s")
    assert nano3["geometry"]["capacity"] == 0x08000000
    assert nano3s["geometry"]["capacity"] == 0x10000000
    assert nano3["bytes_to_read"] <= fp.MAX_FINGERPRINT_TOTAL_BYTES
    assert nano3s["bytes_to_read"] <= fp.MAX_FINGERPRINT_TOTAL_BYTES
    assert nano3["device_contact"] == "none"
    assert nano3["persistent_media_mutated"] is False
    assert {row["name"] for row in nano3["windows"]}.isdisjoint(
        {"rootfs", "app", "data", "uboot_env"}
    )


def test_builtin_hash_pins_match_held_donors_when_available():
    workspace = Path(__file__).resolve().parents[3]
    stock = workspace / "research/firmware-archive/avalon-k230/stock"
    nano3_path = stock / "heater_nano3_master_image.img"
    nano3s_path = stock / "nano3s-udisk-extract/USB_UP.AUP"
    if not nano3_path.is_file() or not nano3s_path.is_file():
        pytest.skip("held K230 donor corpus is not part of the public toolbox export")

    nano3 = fp.K230_FINGERPRINT_PROFILES["nano3"]
    nano3_revision = nano3.accepted_revisions[0]
    assert _hash_path(nano3_path) == nano3_revision.donor_sha256
    with nano3_path.open("rb") as source:
        for window in nano3.windows:
            source.seek(window.offset)
            data = source.read(window.size)
            assert hashlib.sha256(data).hexdigest() == nano3_revision.hashes()[window.name]

    aup_bytes = nano3s_path.read_bytes()
    nano3s_package = parse_k230_aup(aup_bytes)
    payloads = nano3s_package.payloads(aup_bytes)
    nano3s = fp.K230_FINGERPRINT_PROFILES["nano3s"]
    nano3s_revision = nano3s.accepted_revisions[0]
    assert hashlib.sha256(aup_bytes).hexdigest() == nano3s_revision.donor_sha256
    for window in nano3s.windows:
        data = payloads[window.name][: window.size]
        assert hashlib.sha256(data).hexdigest() == nano3s_revision.hashes()[window.name]


def test_plan_unknown_model_fails_before_any_device_object(monkeypatch):
    contacted = False

    class ForbiddenTransport:
        def __init__(self):
            nonlocal contacted
            contacted = True

    monkeypatch.setattr(fp, "K230Kburn", ForbiddenTransport)
    with pytest.raises(fp.K230FingerprintError, match="no evidenced"):
        fp.plan_fingerprint("mini3")
    assert contacted is False


def test_fingerprint_accepts_exact_model_bound_revision(monkeypatch):
    data_a = b"A" * 0x800
    data_b = b"B" * 0x800
    monkeypatch.setitem(
        fp.K230_FINGERPRINT_PROFILES,
        "test-model",
        _synthetic_profile(data_a, data_b),
    )
    transport, dev = _transport(data_a, data_b)
    result = fp.fingerprint_device(transport, "test-model")
    assert result.accepted is True
    assert result.verdict == "accepted_stock_revision"
    assert result.accepted_revision == "stock-r1"
    assert result.bytes_read == 0x1000
    assert len(result.fingerprint_sha256) == 64
    assert dev.nand_reads == [(0x0000, 0x800), (0x4000, 0x800)]
    assert dev.erases == []
    assert dev.nand_writes == []
    payload = result.to_dict()
    assert payload["read_only"] is True
    assert payload["persistent_media_mutated"] is False


def test_fingerprint_unknown_bytes_are_reported_not_accepted(monkeypatch):
    data_a = b"A" * 0x800
    data_b = b"B" * 0x800
    monkeypatch.setitem(
        fp.K230_FINGERPRINT_PROFILES,
        "test-model",
        _synthetic_profile(data_a, data_b),
    )
    transport, dev = _transport(data_a, b"C" * 0x800)
    result = fp.fingerprint_device(transport, "test-model")
    assert result.accepted is False
    assert result.verdict == "unknown_nand_fingerprint"
    assert result.accepted_revision is None
    assert dev.erases == []
    assert dev.nand_writes == []


def test_geometry_mismatch_refuses_before_first_nand_read(monkeypatch):
    data_a = b"A" * 0x800
    data_b = b"B" * 0x800
    monkeypatch.setitem(
        fp.K230_FINGERPRINT_PROFILES,
        "test-model",
        _synthetic_profile(data_a, data_b),
    )
    transport, dev = _transport(data_a, data_b, capacity=0x20000)
    with pytest.raises(fp.K230FingerprintError, match="geometry mismatch"):
        fp.fingerprint_device(transport, "test-model")
    assert dev.nand_reads == []


def test_profile_total_cap_is_enforced(monkeypatch):
    windows = tuple(
        fp.K230FingerprintWindow(f"w{index}", index * 0x10000, 0x10000) for index in range(5)
    )
    oversized = fp.K230FingerprintProfile(
        model="oversized",
        display_name="Oversized",
        profile_revision="bad",
        capacity=0x100000,
        block_sizes=(0x800,),
        erase_sizes=(0x20000,),
        windows=windows,
        accepted_revisions=(
            fp.K230FingerprintRevision(
                key="oversized",
                donor_sha256="a" * 64,
                donor_description="oversized fixture",
                window_sha256=tuple((window.name, "b" * 64) for window in windows),
            ),
        ),
    )
    monkeypatch.setitem(fp.K230_FINGERPRINT_PROFILES, "oversized", oversized)
    with pytest.raises(fp.K230FingerprintError, match="total read cap"):
        fp.plan_fingerprint("oversized")


def test_profile_revision_must_cover_every_window(monkeypatch):
    data = b"A" * 0x800
    profile = _synthetic_profile(data, data)
    bad_revision = fp.K230FingerprintRevision(
        key="incomplete",
        donor_sha256="2" * 64,
        donor_description="bad fixture",
        window_sha256=(("stage_a", hashlib.sha256(data).hexdigest()),),
    )
    malformed = fp.K230FingerprintProfile(
        model=profile.model,
        display_name=profile.display_name,
        profile_revision=profile.profile_revision,
        capacity=profile.capacity,
        block_sizes=profile.block_sizes,
        erase_sizes=profile.erase_sizes,
        windows=profile.windows,
        accepted_revisions=(bad_revision,),
    )
    monkeypatch.setitem(fp.K230_FINGERPRINT_PROFILES, "test-model", malformed)
    with pytest.raises(fp.K230FingerprintError, match="cover"):
        fp.plan_fingerprint("test-model")
