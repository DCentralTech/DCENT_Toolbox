# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import ast
from dataclasses import replace
import hashlib
import inspect
import os
from pathlib import Path

import pytest

import dcent_toolbox.core.rar7z_held_corpus_census as subject
from dcent_toolbox.core.rar7z_held_corpus_census import (
    HeldArchiveReceipt,
    Rar7zCensusError,
    inspect_held_archive,
)


WORKSPACE_ROOT = Path(__file__).resolve().parents[3]

EXPECTED_PARENTS = {
    "f4b64da0ba280d5396c9ad4603ffd9fdd331c5d8aa2dcf6e471a0bedc862ae22": (
        161_490_236,
        58,
        213_474_252,
        "rar",
    ),
    "c24d29f8f8bbc4bf2745a68a532169606832b9e75c981ee2687e24ba8986cd64": (
        8_932_112,
        13,
        27_360_124,
        "rar",
    ),
    "8c8586df33cbabed29abc5140e6049895adee4283ebb8b7ffe2159abaf90d698": (
        32_585_570,
        2,
        52_530_176,
        "rar",
    ),
    "9575054e091e49ce1299b3f950c70fe48db02500e0c90f4984f39f5707919900": (
        41_799_262,
        6,
        83_006_646,
        "rar",
    ),
    "8affdb955d0b6eb5f3eee2cc1a948f8d5ea14d39f2246ed72267d83afe4b7025": (
        46_005_431,
        9,
        50_581_221,
        "7z",
    ),
    "79acf9b81e7b303dbc54a1563eef154a275c7d89385a1500600d193c30b00cd8": (
        128_057_686,
        1,
        3_904_897_024,
        "7z",
    ),
    "84daacecba846fffc8292dd4950b865cd965b5dc5cfd0aa253475f64012e4710": (
        80_442_725,
        11,
        104_832_015,
        "rar",
    ),
    "4e595bbc2fe1faf9d3702ad86616924eaebeaa220d604d0e848357349fb40aea": (
        80_445_944,
        11,
        104_832_015,
        "rar",
    ),
    "a1523ca0d827e549eabf43fdcf7c7b8a92dc1dbccb18c3c0118077dfa7f3dcdf": (
        2_441_590,
        4,
        5_157_981,
        "rar",
    ),
    "e88d40c3d8e72c8a890de976785c6a98043ec8e5a7fdeab68862add21bd896b7": (
        129_375_910,
        1,
        129_521_112,
        "rar",
    ),
    "f20252120b5d4c8ec0af10e094961e31e365dc98b6e16bbcac363277127b3104": (
        27_230_888,
        70,
        60_188_253,
        "rar",
    ),
    "072204df89563b5525b8555a0836f736420d0e64cd6d43ca263dea224dbd362e": (
        1_690_096_211,
        197,
        1_723_458_324,
        "rar",
    ),
    "76943ddf7a5db730700c0d75e17cdbe905362a9fe47b3a84e60c4abf54c759fa": (
        110_665_969,
        31,
        127_676_142,
        "rar",
    ),
    "e28bd4ed823a119a27b3047435cbc071aca02d52af2716a73faf5926ca27c2ce": (
        41_803_655,
        6,
        83_011_123,
        "rar",
    ),
}


def _profile(sha256: str):
    return next(profile for profile in subject._PROFILES if profile.sha256 == sha256)


def _member(sha256: str, suffix: str):
    profile = _profile(sha256)
    return next(member for member in profile.members if member.path.endswith(suffix))


def test_embedded_census_has_exact_parent_path_and_member_aggregates() -> None:
    observed = {
        profile.sha256: (
            profile.size_bytes,
            len(profile.members),
            sum(member.size_bytes for member in profile.members),
            profile.archive_format,
        )
        for profile in subject._PROFILES
    }
    assert observed == EXPECTED_PARENTS
    assert sum(len(profile.members) for profile in subject._PROFILES) == 420
    assert sum(len(profile.corpus_paths) for profile in subject._PROFILES) == 20
    assert len(subject._PATH_TO_HASH) == 20
    assert len(subject._PROFILE_BY_HASH) == 14


@pytest.mark.parametrize(
    ("parent", "suffix", "size", "crc32", "sha256", "method"),
    [
        (
            "79acf9b81e7b303dbc54a1563eef154a275c7d89385a1500600d193c30b00cd8",
            "S9-20160607-recovery-sd.img",
            3_904_897_024,
            "6586a263",
            "f2472535d46f6f9e28a2e68dff57300779b3fa9b3f766903c4429220b7b29496",
            "LZMA2:24",
        ),
        (
            "072204df89563b5525b8555a0836f736420d0e64cd6d43ca263dea224dbd362e",
            "vnishfarm-s19plus-xil-nand-v1.2.6-rc5-install.tar.gz",
            13_029_668,
            "1f3be91c",
            "ae1a6498702419e25269b250890d9780ae6e3f688ecdbbd5002ead7efa7fd99b",
            "v6:m0:32M",
        ),
        (
            "072204df89563b5525b8555a0836f736420d0e64cd6d43ca263dea224dbd362e",
            "vnishfarm-s21plus-aml-nand-v1.2.6-rc5-install.tar.gz",
            18_314_597,
            "3e369de1",
            "80447c9ef058f602f5816f46a2290b20e5ba99aac92077774d484295f108a7cd",
            "v6:m3:32M",
        ),
        (
            "76943ddf7a5db730700c0d75e17cdbe905362a9fe47b3a84e60c4abf54c759fa",
            "CVITEK_T21\\ramboot.itb",
            4_666_990,
            "110256ab",
            "931307d04c2c99e8215c502b6b8a19355fc4f7372a34c9e6164a2ccc9f2cfbf7",
            "v6:m3:32M",
        ),
        (
            "f4b64da0ba280d5396c9ad4603ffd9fdd331c5d8aa2dcf6e471a0bedc862ae22",
            "Whatsminer-ALL-Models_1.6.0.1_h616-after20231213.img",
            82_381_840,
            "641b1193",
            "f6a0f3f95c90aa20b091172f424a7ba43bf6e0e023b904689e95630b2b18c170",
            "v6:m3:32M",
        ),
        (
            "8c8586df33cbabed29abc5140e6049895adee4283ebb8b7ffe2159abaf90d698",
            "inno-t2tz-stock.swu",
            45_727_744,
            "554748a6",
            "38fe838b81108cf89666611d26eddce2976c86fa04875e4ed374c3b5e9ef89e3",
            "v6:m3:32M",
        ),
    ],
)
def test_high_value_member_provenance_pins(
    parent: str,
    suffix: str,
    size: int,
    crc32: str,
    sha256: str,
    method: str,
) -> None:
    member = _member(parent, suffix)
    assert (
        member.size_bytes,
        member.crc32,
        member.sha256,
        member.compression_method,
        member.encrypted,
    ) == (size, crc32, sha256, method, False)


def test_direct_construction_and_replace_cannot_claim_evidence_or_authority() -> None:
    receipt = HeldArchiveReceipt(
        requested_path="untrusted.rar",
        corpus_relative_path="untrusted.rar",
        archive_size_bytes=1,
        archive_sha256="0" * 64,
        archive_format="rar",
        format_version="rar5",
        corpus_paths=(),
        members=(),
        declared_member_bytes=0,
    )
    assert not receipt.parent_identity_verified
    assert not receipt.member_ledger_verified
    assert receipt.evidence_method == "unverified-construction"
    assert not any(
        (
            receipt.archive_decoder_used,
            receipt.extraction_performed,
            receipt.authenticity_proven,
            receipt.device_contact_authorized,
            receipt.member_materialization_authorized,
            receipt.install_authorized,
            receipt.recovery_authorized,
            receipt.runtime_support_verified,
        )
    )
    rebuilt = replace(receipt, archive_sha256="f" * 64)
    assert not rebuilt.parent_identity_verified
    assert not rebuilt.member_ledger_verified
    with pytest.raises(TypeError):
        HeldArchiveReceipt(  # type: ignore[call-arg]
            "x", "x", 1, "0" * 64, "rar", "rar5", (), (), 0, True
        )


def test_unknown_or_size_drifted_archive_fails_before_receipt(tmp_path: Path) -> None:
    profile = _profile("a1523ca0d827e549eabf43fdcf7c7b8a92dc1dbccb18c3c0118077dfa7f3dcdf")
    known = tmp_path / profile.corpus_paths[0]
    known.parent.mkdir(parents=True)
    known.write_bytes(b"Rar!\x1a\x07\x01\x00" + b"x" * 32)
    with pytest.raises(Rar7zCensusError, match="size differs"):
        inspect_held_archive(known, corpus_root=tmp_path)

    unknown = tmp_path / "research/firmware-archive/unknown.rar"
    unknown.write_bytes(b"Rar!\x1a\x07\x01\x00")
    with pytest.raises(Rar7zCensusError, match="not in the exact held"):
        inspect_held_archive(unknown, corpus_root=tmp_path)


def test_hard_link_alias_is_refused_before_hashing(tmp_path: Path) -> None:
    profile = _profile("a1523ca0d827e549eabf43fdcf7c7b8a92dc1dbccb18c3c0118077dfa7f3dcdf")
    known = tmp_path / profile.corpus_paths[0]
    known.parent.mkdir(parents=True)
    known.write_bytes(b"Rar!\x1a\x07\x01\x00")
    alias = tmp_path / "alias.rar"
    try:
        os.link(known, alias)
    except OSError:
        pytest.skip("hard links unavailable")
    with pytest.raises(Rar7zCensusError, match="single-link"):
        inspect_held_archive(known, corpus_root=tmp_path)


def test_exact_parent_reader_is_bounded_and_rejects_early_eof_or_growth() -> None:
    exact_reader = inspect.getclosurevars(inspect_held_archive).nonlocals["hash_exact_parent"]

    early_calls: list[int] = []

    def early_reader(_descriptor: int, requested: int) -> bytes:
        early_calls.append(requested)
        return b"x" * 3 if len(early_calls) == 1 else b""

    with pytest.raises(Rar7zCensusError, match="ended before the exact held size"):
        exact_reader(7, 4, reader=early_reader)
    assert early_calls == [4, 1]

    expected_size = subject.READ_CHUNK_BYTES + 1
    delivered = 0
    growth_calls: list[int] = []

    def growing_reader(_descriptor: int, requested: int) -> bytes:
        nonlocal delivered
        growth_calls.append(requested)
        if delivered < expected_size:
            chunk = b"x" * min(requested, expected_size - delivered)
            delivered += len(chunk)
            return chunk
        return b"!"  # The file grew only when the one-byte EOF probe ran.

    with pytest.raises(Rar7zCensusError, match="grew beyond the exact held size"):
        exact_reader(7, expected_size, reader=growing_reader)
    assert delivered == expected_size
    assert growth_calls == [subject.READ_CHUNK_BYTES, 1, 1]


def test_public_profile_deep_mutation_cannot_forge_a_verified_receipt(tmp_path: Path) -> None:
    expected_hash = "a1523ca0d827e549eabf43fdcf7c7b8a92dc1dbccb18c3c0118077dfa7f3dcdf"
    profile = _profile(expected_hash)
    source = tmp_path / profile.corpus_paths[0]
    source.parent.mkdir(parents=True)
    forged_bytes = b"Rar!\x1a\x07\x01\x00forged-parent"
    source.write_bytes(forged_bytes)
    forged_member = subject.ArchiveMemberPin(
        path="forged.bin",
        size_bytes=1,
        crc32="00000000",
        sha256="f" * 64,
        compression_method="forged",
    )
    originals = (profile.size_bytes, profile.sha256, profile.members)
    try:
        object.__setattr__(profile, "size_bytes", len(forged_bytes))
        object.__setattr__(profile, "sha256", hashlib.sha256(forged_bytes).hexdigest())
        object.__setattr__(profile, "members", (forged_member,))
        with pytest.raises(Rar7zCensusError, match="size differs"):
            inspect_held_archive(source, corpus_root=tmp_path)
    finally:
        object.__setattr__(profile, "size_bytes", originals[0])
        object.__setattr__(profile, "sha256", originals[1])
        object.__setattr__(profile, "members", originals[2])


def test_prior_verified_receipt_member_mutation_cannot_poison_future_receipts() -> None:
    profile = _profile("a1523ca0d827e549eabf43fdcf7c7b8a92dc1dbccb18c3c0118077dfa7f3dcdf")
    held = WORKSPACE_ROOT / profile.corpus_paths[0]
    if not held.is_file():
        pytest.skip("exact held RAR corpus parent is unavailable")
    genuine = inspect_held_archive(held, corpus_root=WORKSPACE_ROOT)
    original_sha256 = genuine.members[0].sha256
    try:
        object.__setattr__(genuine.members[0], "sha256", "f" * 64)
        future = inspect_held_archive(held, corpus_root=WORKSPACE_ROOT)
        assert future.members[0].sha256 == original_sha256
        assert future.members[0] is not genuine.members[0]
        assert future.members[0] is not profile.members[0]
        assert profile.members[0].sha256 == original_sha256
    finally:
        object.__setattr__(genuine.members[0], "sha256", original_sha256)


def test_public_global_shadowing_cannot_change_closed_inspector(monkeypatch) -> None:
    baseline = inspect_held_archive
    profile = _profile("a1523ca0d827e549eabf43fdcf7c7b8a92dc1dbccb18c3c0118077dfa7f3dcdf")
    held = WORKSPACE_ROOT / profile.corpus_paths[0]
    monkeypatch.setattr(subject, "_PROFILES", ())
    monkeypatch.setattr(subject, "_PROFILE_BY_HASH", {})
    monkeypatch.setattr(subject, "_PATH_TO_HASH", {})
    monkeypatch.setattr(subject, "MAX_PARENT_BYTES", 1)
    monkeypatch.setattr(subject, "READ_CHUNK_BYTES", 0)
    monkeypatch.setattr(subject, "_RAR4_MAGIC", b"forged")
    monkeypatch.setattr(subject, "_RAR5_MAGIC", b"forged")
    monkeypatch.setattr(subject, "_SEVEN_Z_MAGIC", b"forged")
    monkeypatch.setattr(subject, "_is_reparse_point", lambda _value: False)
    monkeypatch.setattr(
        subject, "hash_exact_parent", lambda *_args, **_kwargs: ("forged", b""), raising=False
    )
    monkeypatch.setattr(subject, "ArchiveMemberPin", object)
    monkeypatch.setattr(subject, "_ArchiveProfile", object)
    monkeypatch.setattr(subject, "HeldArchiveReceipt", object)
    assert inspect_held_archive is baseline
    assert tuple(inspect.signature(baseline).parameters) == ("path", "corpus_root")
    if held.is_file():
        receipt = baseline(held, corpus_root=WORKSPACE_ROOT)
        assert receipt.archive_sha256 == profile.sha256
        assert receipt.parent_identity_verified


def test_source_has_no_decoder_process_network_or_write_surface() -> None:
    source_path = Path(subject.__file__)
    tree = ast.parse(source_path.read_text(encoding="utf-8"))
    forbidden_imports = {
        "subprocess",
        "socket",
        "requests",
        "urllib",
        "rarfile",
        "py7zr",
        "libarchive",
        "tarfile",
        "zipfile",
    }
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".", 1)[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".", 1)[0])
    assert not imported & forbidden_imports

    forbidden_calls = {
        "write",
        "write_bytes",
        "write_text",
        "unlink",
        "remove",
        "rename",
        "system",
        "popen",
        "exec",
        "eval",
    }
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            name = ""
            if isinstance(node.func, ast.Name):
                name = node.func.id
            elif isinstance(node.func, ast.Attribute):
                name = node.func.attr
            assert name.lower() not in forbidden_calls


HELD_AVAILABLE = all(
    (WORKSPACE_ROOT / profile.corpus_paths[0]).is_file() for profile in subject._PROFILES
)


@pytest.mark.skipif(not HELD_AVAILABLE, reason="exact held RAR/7z corpus is unavailable")
def test_exact_held_primary_parent_receipts() -> None:
    observed_versions: dict[str, int] = {}
    for profile in subject._PROFILES:
        source = WORKSPACE_ROOT / profile.corpus_paths[0]
        receipt = inspect_held_archive(source, corpus_root=WORKSPACE_ROOT)
        assert receipt.archive_sha256 == profile.sha256
        assert receipt.archive_size_bytes == profile.size_bytes
        assert receipt.members == profile.members
        assert receipt.declared_member_bytes == sum(member.size_bytes for member in profile.members)
        assert receipt.parent_identity_verified
        assert receipt.member_ledger_verified
        assert receipt.evidence_method.endswith("offline-7zip-26.00-member-ledger")
        assert not any(
            (
                receipt.archive_decoder_used,
                receipt.extraction_performed,
                receipt.authenticity_proven,
                receipt.device_contact_authorized,
                receipt.member_materialization_authorized,
                receipt.install_authorized,
                receipt.recovery_authorized,
                receipt.runtime_support_verified,
            )
        )
        observed_versions[receipt.format_version] = (
            observed_versions.get(receipt.format_version, 0) + 1
        )
    assert observed_versions == {"rar4": 5, "rar5": 7, "7z": 2}
