# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import ast
import dis
import hashlib
import json
import os
import stat
import struct
from dataclasses import asdict, fields, is_dataclass, replace
from pathlib import Path
from types import CodeType, SimpleNamespace

import pytest

import dcent_toolbox.core.held_s21_plus_generation_android_boot_evidence as evidence_module
from dcent_toolbox.bmu.decrypt_s21 import AmlsecuParseError, parse_amlsecu
from dcent_toolbox.core.held_s21_plus_generation_android_boot_evidence import (
    MAX_COMPONENT_BYTES,
    HeldS21AndroidBootEvidenceError,
    HeldS21AndroidBootEvidenceReceipt,
    S21_ANDROID_BOOT_PROFILES,
    decode_legacy_android_boot_component,
    inspect_held_s21_plus_generation_android_boot_evidence,
)


_REPO_ROOT = Path(__file__).resolve().parents[3]
_HELD_CORPUS = _REPO_ROOT / "Latest Bitmain FW"

_EXPECTED = {
    "held-fr-s21-plus": {
        "path": "FR-1.15(250422-S21+).bmu",
        "outer_size": 16_376_832,
        "outer_sha": "d2a511bacb9ae8817706bd4ce9a2298b084f9d82b29495288e28b03cfa95a548",
        "component_size": 16_374_272,
        "component_sha": "240e0c72a523dd3c88dc9a41354236bfa6ecc35b4f84a9e2324743c90ef315ea",
        "ramdisk_size": 10_309_632,
        "stamp": "2025042215395616",
        "stamp_word": 0x005C00E3,
        "header_sha": "92a4a9258428741d824ec41b4443f4b1c49f235a89e12a262f41fc421b860d0f",
        "kernel_sha": "74ab5acfb91f42b0caef98ee0605cf2d45ff17f1865d08bfe7514919401270a9",
        "ramdisk_sha": "363d31f2934c1565559b697f656328865a8f2cbad347807d039d7fc30ebe42df",
        "second_sha": "c3476b8f17ed92c1253c686cd27869f69381fb7bed85f70a55c7f251bd4cfb16",
        "trailer_sha": "6ee26be7cd4af5415fed9f3b8e312dd9ecb8e3688624bae5f1cf6f31582d01ba",
        "v0_candidate": "406022efd1918671c2ed2ad9328fd5ba6f0b87ca",
    },
    "held-fr-s21-plus-plus": {
        "path": "FR-1.6(260630-S21++).bmu",
        "outer_size": 17_071_104,
        "outer_sha": "c0ab12a69d15de5cc4f1743d6aca946806f0a209e88ca660954e0440d02abfeb",
        "component_size": 17_068_544,
        "component_sha": "054853ab1fa68ad323ffff9c16f5617e9b1f61b279b7c2cc1d96c965f801f065",
        "ramdisk_size": 11_003_904,
        "stamp": "2026063014570652",
        "stamp_word": 0x005C0175,
        "header_sha": "a040b00f8c2cf01a46141370d27596b0d9289b7e02568b4cb6101325258062f3",
        "kernel_sha": "9747ae3aa258d54c2d264a27bce32943817409019da8f014d8ab980c033db0cd",
        "ramdisk_sha": "07b0979f1ae799ad12f13e12d155de3d78af08d74758bcd528ee6c78a423cfa8",
        "second_sha": "ae5ac1bce4244066cc07cd21ec5a8e27248f15e0e5887daec587167797b9ac0a",
        "trailer_sha": "71e96ab8001cebb46aee78adb1d8fca0afc57f7c507964a3a8d8dab5eff2af99",
        "v0_candidate": "2b4dc17ff9b422c8e716d2e895042d6e60aadf2a",
    },
    "held-fr-s21-pro-plus": {
        "path": "FR-1.79(260630-S21-Pro+).bmu",
        "outer_size": 16_806_912,
        "outer_sha": "8a524711e24bccca82166d5c064a182f84cdd9a3976b5693a660ce0aa9c9c168",
        "component_size": 16_804_352,
        "component_sha": "a5499bc1a7cbebab042f49ed138d0b0fbdb951e117993e9cd4242b6cb9697200",
        "ramdisk_size": 10_739_712,
        "stamp": "2026063017101232",
        "stamp_word": 0x005C0171,
        "header_sha": "083da00d07b290f820e362d796a016e054fdb01dcd4f507abbb0ae08a27f8e98",
        "kernel_sha": "dbecbd2438af468b18a7a258cd9b771247ae8996da60e5725f2c1df8e229dca6",
        "ramdisk_sha": "c43914cfda270940fbd606e40cff0137c38fd735b803b8becb1a603c22f477d5",
        "second_sha": "5c5ef70428c59c2ec2f86750f527059a59d9f6ca90ad448f88153be19961e010",
        "trailer_sha": "79c826594d36eba1201325b2ca2d1ee687843551770ab2c7649b9c4aefc6a434",
        "v0_candidate": "a3af21dcc4f1cf7dfde56abe2d40e1d8eedc8098",
    },
    "held-fr-s21-pro-reference": {
        "path": "FR-1.115(260709-S21-Pro).bmu",
        "outer_size": 16_808_960,
        "outer_sha": "cd5e09b883b857513910e9d3e7826cb3df12a825a487f6b92d9e975f207f8d6b",
        "component_size": 16_806_400,
        "component_sha": "92277ee42ac02018be8a3082ba042486f0c7bb0246044b9f09bd0824e09f1e7f",
        "ramdisk_size": 10_741_760,
        "stamp": "2026070910074612",
        "stamp_word": 0x005C016F,
        "header_sha": "17d0cbd3a8834786dc9b87dc9dd4011d522568321ed6cc3c3e343e1c2fda631f",
        "kernel_sha": "78750a9cb49e4d4b5acbc550b865587d41287418d78c6c79a07109a7b53f7a98",
        "ramdisk_sha": "95cc04fa608ae979f4a2ad06a360742c8818925136cc095a144a7cef3de5f904",
        "second_sha": "bb440dcc8d2f132352e2c06a7b6c01c4665cebb0ebff9451191d67338dbf8e3c",
        "trailer_sha": "57d82ea0156c85e43d399eeca8dfd2e7fd6f0e95a3320252043e4057877e3177",
        "v0_candidate": "c33606f4a0f40ff27a583618b8cc79dbeb38f72f",
    },
}


def _fixture(raw_header_u32_0x28: int = 0, raw_header_u32_0x2c: int = 0) -> bytes:
    page = 2_048
    kernel = b"K" * 31
    ramdisk = b"R" * 47
    second = b"S" * 19
    kernel_offset = page
    ramdisk_offset = kernel_offset + page
    second_offset = ramdisk_offset + page
    geometry_end = second_offset + page
    image = bytearray(geometry_end + 512)
    image[:8] = b"ANDROID!"
    struct.pack_into(
        "<10I",
        image,
        8,
        len(kernel),
        0x01080000,
        len(ramdisk),
        0x01000000,
        len(second),
        0x00F00000,
        0x100,
        page,
        raw_header_u32_0x28,
        raw_header_u32_0x2c,
    )
    image[64 : 64 + len(b"init=/sbin/init")] = b"init=/sbin/init"
    image[0x400:0x408] = b"AMLSECU!"
    struct.pack_into("<II", image, 0x408, 0x905, 3)
    image[0x410:0x420] = b"2026081712345678"
    struct.pack_into("<6I", image, 0x420, page, 123, len(kernel), page, len(kernel), 0)
    image[kernel_offset : kernel_offset + len(kernel)] = kernel
    image[ramdisk_offset : ramdisk_offset + len(ramdisk)] = ramdisk
    image[second_offset : second_offset + len(second)] = second
    image[geometry_end:] = b"T" * 512
    return bytes(image)


def _independent_layout(component: bytes) -> dict[str, object]:
    values = struct.unpack_from("<10I", component, 8)
    kernel_size, _, ramdisk_size, _, second_size, _, _, page, _, _ = values
    align = lambda value: ((value + page - 1) // page) * page
    kernel_offset = page
    ramdisk_offset = kernel_offset + align(kernel_size)
    second_offset = ramdisk_offset + align(ramdisk_size)
    geometry_end = second_offset + align(second_size)
    ranges = (
        ("kernel", kernel_offset, kernel_size),
        ("ramdisk", ramdisk_offset, ramdisk_size),
        ("second", second_offset, second_size),
        ("trailer", geometry_end, len(component) - geometry_end),
    )
    candidate = hashlib.sha1()
    # AOSP legacy boot-image v0 hashes exactly kernel+LE32 size,
    # ramdisk+LE32 size, and second-stage+LE32 size.  Header words 0x28/0x2c
    # are dialect-dependent raw values and are not a synthetic DT segment.
    for _, offset, size in ranges[:3]:
        candidate.update(component[offset : offset + size])
        candidate.update(struct.pack("<I", size))
    return {
        "values": values,
        "ranges": ranges,
        "hashes": {
            name: hashlib.sha256(component[offset : offset + size]).hexdigest()
            for name, offset, size in ranges
        },
        "candidate": candidate.hexdigest(),
        "geometry_end": geometry_end,
    }


def _assert_all_authority_false(value: object) -> None:
    if is_dataclass(value):
        for item in fields(value):
            child = getattr(value, item.name)
            if item.name.endswith("authority"):
                assert child is False, item.name
            _assert_all_authority_false(child)
    elif isinstance(value, (tuple, list)):
        for child in value:
            _assert_all_authority_false(child)


def test_pure_decoder_is_bounded_and_keeps_the_amlsecu_grammars_separate():
    fixture = _fixture()
    layout = decode_legacy_android_boot_component(fixture)
    assert layout.component_size_bytes == len(fixture)
    assert layout.cmdline == "init=/sbin/init"
    assert layout.raw_stamp_offset == 0x400
    assert layout.raw_stamp_u32_0x408 == 0x905
    assert layout.raw_stamp_u32_0x40c == 3
    assert layout.raw_stamp_ascii16 == "2026081712345678"
    assert layout.raw_stamp_words_0x420 == (2_048, 123, 31, 2_048, 31, 0)
    assert layout.raw_header_u32_0x28 == 0
    assert layout.raw_header_u32_0x2c == 0
    assert layout.trailer_size_bytes == 512
    assert layout.conventional_v0_id_matches_raw_field is False
    assert layout.offset_zero_amlsecu_rsa_aes_grammar_applicable is False
    assert layout.authenticity_verified is False
    assert layout.decryption_authority is False
    assert layout.execution_authority is False
    with pytest.raises(AmlsecuParseError, match="magic mismatch"):
        parse_amlsecu(fixture)


def test_nonzero_raw_header_words_do_not_create_a_synthetic_dt_segment():
    fixture = _fixture(0x11223344, 0x55667788)
    layout = decode_legacy_android_boot_component(fixture)
    independent = _independent_layout(fixture)
    assert (layout.raw_header_u32_0x28, layout.raw_header_u32_0x2c) == (
        0x11223344,
        0x55667788,
    )
    assert tuple(segment.name for segment in layout.segments) == (
        "kernel",
        "ramdisk",
        "second",
        "trailer",
    )
    assert layout.geometry_end_offset == independent["geometry_end"]
    assert layout.trailer_size_bytes == 512
    assert layout.conventional_v0_id_sha1_candidate == independent["candidate"]


def test_pure_decoder_rejects_type_truncation_magic_geometry_and_resource_abuse():
    fixture = bytearray(_fixture())
    with pytest.raises(HeldS21AndroidBootEvidenceError, match="bytes-like"):
        decode_legacy_android_boot_component("ANDROID!")  # type: ignore[arg-type]
    with pytest.raises(HeldS21AndroidBootEvidenceError, match="smaller"):
        decode_legacy_android_boot_component(b"ANDROID!")
    with pytest.raises(HeldS21AndroidBootEvidenceError, match="contiguous"):
        decode_legacy_android_boot_component(memoryview(_fixture())[::2])
    damaged = bytearray(fixture)
    damaged[:8] = b"AMLSECU!"
    with pytest.raises(HeldS21AndroidBootEvidenceError, match="magic mismatch"):
        decode_legacy_android_boot_component(damaged)
    damaged = bytearray(fixture)
    struct.pack_into("<I", damaged, 36, 1_000)
    with pytest.raises(HeldS21AndroidBootEvidenceError, match="page size"):
        decode_legacy_android_boot_component(damaged)
    damaged = bytearray(fixture)
    struct.pack_into("<I", damaged, 16, len(damaged))
    with pytest.raises(HeldS21AndroidBootEvidenceError, match="geometry exceeds"):
        decode_legacy_android_boot_component(damaged)
    with pytest.raises(HeldS21AndroidBootEvidenceError, match="32 MiB"):
        decode_legacy_android_boot_component(bytearray(MAX_COMPONENT_BYTES + 1))


def test_exact_reader_rejects_early_eof_overreturn_and_growth(tmp_path):
    path = tmp_path / "four.bin"
    path.write_bytes(b"ABCD")

    early_calls = []

    def early_read(_descriptor: int, requested: int) -> bytes:
        early_calls.append(requested)
        return b"AB" if len(early_calls) == 1 else b""

    with pytest.raises(HeldS21AndroidBootEvidenceError, match="EOF before"):
        evidence_module._snapshot_exact_regular_file(path, 4, os_read=early_read)
    assert early_calls == [4, 2]

    with pytest.raises(HeldS21AndroidBootEvidenceError, match="beyond pinned"):
        evidence_module._snapshot_exact_regular_file(
            path, 4, os_read=lambda _descriptor, _requested: b"ABCDE"
        )

    actual_reads = 0

    def growing_read(descriptor: int, requested: int) -> bytes:
        nonlocal actual_reads
        actual_reads += 1
        if actual_reads == 1:
            return os.read(descriptor, requested)
        return b"X"

    with pytest.raises(HeldS21AndroidBootEvidenceError, match="grew beyond"):
        evidence_module._snapshot_exact_regular_file(path, 4, os_read=growing_read)
    assert actual_reads == 2


@pytest.mark.parametrize(
    ("changed_field", "changed_value", "message"),
    (
        ("st_nlink", 2, "regular single-link"),
        ("st_mode", stat.S_IFDIR, "regular single-link"),
        ("st_ctime_ns", None, "metadata changed"),
    ),
)
def test_exact_reader_rechecks_final_link_mode_and_ctime_metadata(
    tmp_path, changed_field, changed_value, message
):
    path = tmp_path / "stable.bin"
    path.write_bytes(b"ABCD")
    actual = path.stat()
    baseline = {
        "st_mode": actual.st_mode,
        "st_nlink": 1,
        "st_size": 4,
        "st_dev": actual.st_dev,
        "st_ino": actual.st_ino,
        "st_mtime_ns": actual.st_mtime_ns,
        "st_ctime_ns": actual.st_ctime_ns,
    }
    after = dict(baseline)
    after[changed_field] = (
        actual.st_ctime_ns + 1 if changed_field == "st_ctime_ns" else changed_value
    )
    snapshots = iter((SimpleNamespace(**baseline), SimpleNamespace(**after)))
    with pytest.raises(HeldS21AndroidBootEvidenceError, match=message):
        evidence_module._snapshot_exact_regular_file(
            path, 4, os_fstat=lambda _descriptor: next(snapshots)
        )


def test_direct_and_replace_construction_never_mint_verified_receipts():
    direct = HeldS21AndroidBootEvidenceReceipt(
        source_root_label="forged",
        profiles=(),
        proof_scope="forged",
    )
    assert direct.receipt_verified is False
    _assert_all_authority_false(direct)


@pytest.mark.skipif(not _HELD_CORPUS.is_dir(), reason="operator-held BMU corpus not present")
def test_exact_held_four_profile_kat_independently_recomputes_every_range():
    receipt = inspect_held_s21_plus_generation_android_boot_evidence(_HELD_CORPUS)
    assert receipt.receipt_verified is True
    assert receipt.source_root_label == "Latest Bitmain FW"
    assert receipt.proof_scope == "offline-exact-held-artifact-geometry-only"
    assert len(receipt.profiles) == 4
    _assert_all_authority_false(receipt)

    for profile in receipt.profiles:
        expected = _EXPECTED[profile.profile_id]
        parent = (_HELD_CORPUS / str(expected["path"])).read_bytes()
        assert len(parent) == expected["outer_size"]
        assert hashlib.sha256(parent).hexdigest() == expected["outer_sha"]
        component = parent[2_048 : 2_048 + int(expected["component_size"])]
        assert 2_048 + len(component) + 512 == len(parent)
        assert component[:8] == b"ANDROID!"
        assert component[0x400:0x408] == b"AMLSECU!"
        assert struct.unpack_from("<II", component, 0x408) == (0x905, 3)
        assert struct.unpack_from("<6I", component, 0x420) == (
            2_048,
            expected["stamp_word"],
            6_031_360,
            2_048,
            6_031_360,
            0,
        )
        with pytest.raises(AmlsecuParseError, match="magic mismatch"):
            parse_amlsecu(component)
        assert hashlib.sha256(component).hexdigest() == expected["component_sha"]
        independent = _independent_layout(component)
        values = independent["values"]
        assert isinstance(values, tuple)
        assert values == (
            6_031_360,
            0x01080000,
            expected["ramdisk_size"],
            0x01000000,
            30_720,
            0x00F00000,
            0x100,
            2_048,
            0,
            0,
        )
        hashes = independent["hashes"]
        assert isinstance(hashes, dict)
        assert hashes == {
            "kernel": expected["kernel_sha"],
            "ramdisk": expected["ramdisk_sha"],
            "second": expected["second_sha"],
            "trailer": expected["trailer_sha"],
        }
        assert profile.layout.header_page_sha256 == expected["header_sha"]
        assert profile.layout.raw_stamp_ascii16 == expected["stamp"]
        assert profile.layout.geometry_end_offset == len(component) - 512
        assert profile.layout.trailer_size_bytes == 512
        assert profile.layout.conventional_v0_id_sha1_candidate == independent["candidate"]
        assert independent["candidate"] == expected["v0_candidate"]
        raw_id = component[576:608]
        assert raw_id[20:] == bytes(12)
        assert raw_id[:20].hex() != independent["candidate"]
        assert profile.layout.conventional_v0_id_matches_raw_field is False
        assert profile.marketing_label_provenance == "held-filename-only"
        assert profile.controller_association == "unresolved"
        assert profile.hashboard_association == "unresolved"
        assert profile.payload_transformation == "unresolved"
        assert profile.receipt_verified is True

    canonical = json.dumps(asdict(receipt), sort_keys=True, separators=(",", ":"))
    assert len(canonical.encode("ascii")) == 10_172
    assert hashlib.sha256(canonical.encode("ascii")).hexdigest() == (
        "cba88c2b03624cc4442a6e3b6d3897bac60598d774bd26023a82542c38460742"
    )


@pytest.mark.skipif(not _HELD_CORPUS.is_dir(), reason="operator-held BMU corpus not present")
def test_public_pins_global_shadows_and_prior_receipts_cannot_poison_admission(
    monkeypatch, tmp_path
):
    first = inspect_held_s21_plus_generation_android_boot_evidence(_HELD_CORPUS)
    public_profile = S21_ANDROID_BOOT_PROFILES[0]
    original_public_sha = public_profile.outer_sha256
    object.__setattr__(public_profile, "outer_sha256", "f" * 64)
    object.__setattr__(first.profiles[0], "component_sha256", "f" * 64)
    object.__setattr__(first.profiles[0].layout.segments[0], "sha256", "f" * 64)

    class Forged:
        pass

    monkeypatch.setattr(evidence_module, "_PRIVATE_PROFILE_PRIMITIVES", (("forged",),))
    monkeypatch.setattr(evidence_module, "S21_ANDROID_BOOT_PROFILES", ())
    monkeypatch.setattr(evidence_module, "ANDROID_MAGIC", b"FORGED!!")
    monkeypatch.setattr(evidence_module, "RAW_STAMP_MAGIC", b"FORGED!!")
    monkeypatch.setattr(evidence_module, "HeldS21AndroidBootProfileReceipt", Forged)
    monkeypatch.setattr(evidence_module, "HeldS21AndroidBootEvidenceReceipt", Forged)
    monkeypatch.setattr(evidence_module, "LegacyAndroidBootLayout", Forged)
    monkeypatch.setattr(evidence_module, "AndroidBootSegmentDigest", Forged)
    monkeypatch.setattr(evidence_module, "HeldS21AndroidBootProfile", Forged)
    monkeypatch.setattr(evidence_module, "HeldS21AndroidBootEvidenceError", Forged)
    monkeypatch.setattr(evidence_module, "Path", Forged)
    monkeypatch.setattr(evidence_module, "hashlib", None)
    monkeypatch.setattr(evidence_module, "os", None)
    monkeypatch.setattr(evidence_module, "stat", None)
    monkeypatch.setattr(evidence_module, "struct", None)
    monkeypatch.setattr(evidence_module, "_align", lambda *_args: 0)
    monkeypatch.setattr(evidence_module, "_safe_ascii", lambda *_args: "forged")
    monkeypatch.setattr(evidence_module, "_is_reparse_or_symlink", lambda _path: False)
    monkeypatch.setattr(
        evidence_module,
        "decode_legacy_android_boot_component",
        lambda _blob: Forged(),
    )
    monkeypatch.setattr(
        evidence_module,
        "_snapshot_exact_regular_file",
        lambda _path, _size: b"forged",
    )
    monkeypatch.setattr(evidence_module, "_reject_reparse_components", lambda _path: None)
    builtin_shadows = {
        "any": lambda *_args: False,
        "bool": lambda *_args: False,
        "bytearray": Forged,
        "bytes": Forged,
        "getattr": lambda *_args: 0,
        "int": lambda *_args: 0,
        "isinstance": lambda *_args: False,
        "len": lambda *_args: 0,
        "list": lambda *_args: [],
        "memoryview": Forged,
        "min": lambda *_args: 0,
        "ord": lambda *_args: 0,
        "reversed": lambda *_args: (),
        "str": lambda *_args: "forged",
        "tuple": lambda *_args: ("forged",),
        "TypeError": Forged,
        "UnicodeDecodeError": Forged,
    }
    for name, value in builtin_shadows.items():
        monkeypatch.setattr(evidence_module, name, value, raising=False)
    try:
        second = inspect_held_s21_plus_generation_android_boot_evidence(_HELD_CORPUS)
        decoded = decode_legacy_android_boot_component(_fixture())
        fresh_public = evidence_module._public_profiles()
        tampered_root = tmp_path / "tampered-held"
        tampered_root.mkdir()
        first_expected = _EXPECTED["held-fr-s21-plus"]
        tampered = bytearray((_HELD_CORPUS / first_expected["path"]).read_bytes())
        tampered[123] ^= 1
        (tampered_root / first_expected["path"]).write_bytes(tampered)
        with pytest.raises(HeldS21AndroidBootEvidenceError, match="outer SHA-256"):
            inspect_held_s21_plus_generation_android_boot_evidence(tampered_root)
    finally:
        object.__setattr__(public_profile, "outer_sha256", original_public_sha)

    assert second.receipt_verified is True
    assert second.profiles[0].component_sha256 == _EXPECTED["held-fr-s21-plus"]["component_sha"]
    assert (
        second.profiles[0].layout.segments[0].sha256
        == (_EXPECTED["held-fr-s21-plus"]["kernel_sha"])
    )
    assert decoded.component_size_bytes == len(_fixture())
    assert fresh_public[0].outer_sha256 == original_public_sha
    assert type(second) is not Forged
    assert type(second.profiles[0]) is not Forged
    assert type(second.profiles[0].layout) is not Forged

    assert replace(second).receipt_verified is False
    assert replace(second.profiles[0]).receipt_verified is False
    _assert_all_authority_false(replace(second))


@pytest.mark.skipif(not _HELD_CORPUS.is_dir(), reason="operator-held BMU corpus not present")
def test_corpus_root_symlink_or_reparse_is_refused(tmp_path):
    alias = tmp_path / "held-alias"
    try:
        os.symlink(_HELD_CORPUS, alias, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("directory symlink creation unavailable")
    with pytest.raises(HeldS21AndroidBootEvidenceError, match="symlink/reparse"):
        inspect_held_s21_plus_generation_android_boot_evidence(alias)


def test_module_ast_has_only_read_only_local_evidence_surfaces():
    source_path = Path(evidence_module.__file__).resolve()
    tree = ast.parse(source_path.read_text(encoding="utf-8"))
    imported = set()
    calls = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                calls.add(node.func.id)
            elif isinstance(node.func, ast.Attribute):
                calls.add(node.func.attr)

    assert imported <= {
        "__future__",
        "dataclasses",
        "hashlib",
        "os",
        "pathlib",
        "stat",
        "struct",
        "typing",
    }
    assert imported.isdisjoint(
        {"asyncio", "ctypes", "httpx", "requests", "shutil", "socket", "subprocess", "urllib"}
    )
    assert calls.isdisjoint(
        {
            "chmod",
            "connect",
            "exec",
            "eval",
            "mkdir",
            "open",
            "popen",
            "remove",
            "rename",
            "replace",
            "rmdir",
            "run",
            "system",
            "unlink",
            "write",
            "write_bytes",
            "write_text",
        }
    )
    assert "O_WRONLY" not in source_path.read_text(encoding="utf-8")
    assert "O_RDWR" not in source_path.read_text(encoding="utf-8")
    assert "O_CREAT" not in source_path.read_text(encoding="utf-8")


def test_sensitive_runtime_code_has_no_module_global_lookups():
    functions = (
        evidence_module._public_profiles,
        evidence_module._align,
        evidence_module._safe_ascii,
        decode_legacy_android_boot_component,
        evidence_module._is_reparse_or_symlink,
        evidence_module._reject_reparse_components,
        evidence_module._snapshot_exact_regular_file,
        evidence_module._make_inspector,
        inspect_held_s21_plus_generation_android_boot_evidence,
    )

    def code_tree(code):
        yield code
        for constant in code.co_consts:
            if isinstance(constant, CodeType):
                yield from code_tree(constant)

    observed = {
        (function.__name__, code.co_name, instruction.opname, instruction.argval)
        for function in functions
        for code in code_tree(function.__code__)
        for instruction in dis.get_instructions(code)
        if instruction.opname in {"LOAD_GLOBAL", "LOAD_NAME"}
    }
    assert observed == set()
