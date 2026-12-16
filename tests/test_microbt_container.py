"""Tests for ``dcent_toolbox.parsers.microbt_container``.

These tests exercise the full container-parser surface against the four
canonical WhatsMiner specimens in
research/firmware-archive/whatsminer/stock/:

  * ``upgrade-whatsminer-bt1000-20190404.18.1.bin`` (Gen-1, H3+Zynq)
  * ``upgrade-whatsminer-h6-20190404.18.bin`` (Gen-1, H6 aarch64)
  * ``Whatsminer-M2x-all-20220919.15.bin`` (Gen-2 fat, h3/h6os/h616)
  * ``Whatsminer-all-20251209.16.bin`` (Gen-3 single-SoC, encrypted)

Plus the wave-5 W5-B addition — the third-party ASICDip ALL-Models
fat-mixed container in
research/extractions/asicdip/whatsminer-m2x-m6x-1.6.0.1/:

  * ``Whatsminer-ALL-Models_1.6.0.1.bin`` (Gen-3 fat-mixed, 7 entries)
  * ``_inner_payloads_index.json`` (the live spec used for the W5-B
    parser tests; falls back to JSON-only verification when the binary
    isn't checked out)

If the firmware-archive isn't checked out on the running host (e.g. a
fresh clone without the binary blobs), every test ``pytest.skip``s
cleanly so the suite stays green.

The firmware files are read-only — tests extract into ``tmp_path``.

Citations all point to for
the four canonical specimens, and to memory rule
+ Phase B finding 14.4 for
the W5-B fat-mixed additions.
"""

from __future__ import annotations

import io
import json
import tarfile
from pathlib import Path

import pytest

from dcent_toolbox.parsers import microbt_container as wm


# ----- Sample-file discovery ----------------------------------------------


def _firmware_dir() -> Path:
    """Locate research/firmware-archive/whatsminer/stock by
    walking upward from this test file. Returns the first match;
    raises ``FileNotFoundError`` on miss so the test layer can skip."""
    here = Path(__file__).resolve()
    for parent in here.parents:
        candidate = parent / "knowledge-base" / "firmware-archive" / "whatsminer" / "stock"
        if candidate.is_dir():
            return candidate
    raise FileNotFoundError(
        "research/firmware-archive/whatsminer/stock not found in any "
        "parent of this test file"
    )


SAMPLE_NAMES = {
    "gen1_bt1000": "upgrade-whatsminer-bt1000-20190404.18.1.bin",
    "gen1_h6":     "upgrade-whatsminer-h6-20190404.18.bin",
    "gen2_fat":    "Whatsminer-M2x-all-20220919.15.bin",
    "gen3":        "Whatsminer-all-20251209.16.bin",
}


def _sample(key: str) -> Path:
    """Return the path to a sample firmware file or skip the test."""
    try:
        directory = _firmware_dir()
    except FileNotFoundError:
        pytest.skip("WhatsMiner firmware-archive not present on this host")
    path = directory / SAMPLE_NAMES[key]
    if not path.is_file():
        pytest.skip(f"WhatsMiner sample missing: {path}")
    return path


# ----- identify() ---------------------------------------------------------


def test_identify_correctly_classifies_all_4_generations() -> None:
    """``identify_path`` distinguishes all three generations.

    BIBLE §6 (decision tree). Gen-1 magic ``fe 0a 79 8c`` -> GEN1.
    Gen-2/Gen-3 share outer magic ``3f 0a 64 ae`` and split on the LE
    u32 at +0x14 (3 -> GEN2_FAT, 4 -> GEN3_SINGLE_SOC)."""
    assert wm.identify_path(_sample("gen1_bt1000")) == wm.Generation.GEN1
    assert wm.identify_path(_sample("gen1_h6")) == wm.Generation.GEN1
    assert wm.identify_path(_sample("gen2_fat")) == wm.Generation.GEN2_FAT
    assert wm.identify_path(_sample("gen3")) == wm.Generation.GEN3_SINGLE_SOC


def test_identify_rejects_random_bytes_as_unknown() -> None:
    assert wm.identify(b"") == wm.Generation.UNKNOWN
    assert wm.identify(b"\x00\x01\x02\x03" + b"\x00" * 252) == wm.Generation.UNKNOWN
    # IMAGEWTY (Allwinner LiveSuite) is a sibling format, not a stock
    # WhatsMiner upgrade .bin — the parser must not claim it. BIBLE §6.
    assert wm.identify(b"IMAGEWTY" + b"\x00" * 248) == wm.Generation.UNKNOWN
    # Outer Gen-2 magic but unknown entry_count -> UNKNOWN (defensive).
    bad = bytearray(0x18)
    bad[0:4] = wm.MAGIC_GEN2
    bad[0x14:0x18] = (99).to_bytes(4, "little")
    assert wm.identify(bytes(bad)) == wm.Generation.UNKNOWN


# ----- Gen-1 header + extract -----------------------------------------------


def test_gen1_full_extract_to_tar_for_bt1000_and_h6(tmp_path: Path) -> None:
    """End-to-end Gen-1 extraction.

    Verifies (BIBLE §2.1, §2.2, §2.5):

    * Header parses with magic + 2019-04-04 build_unix.
    * ``extract_payloads`` writes a single tar to ``output_dir``.
    * The resulting tar untars and contains a ``securezone.h{3,6}`` ELF
      and a top-level ``package_type`` text file (BIBLE §2.3, §2.5).
    """
    # BIBLE §2.3: BT1000 ships dual-target "ALLWINNER_H3\nZYNQ"; H6
    # ships "ALLWINNER_H6" only. Test asserts that the expected SoC
    # token is *present* in the package_type string (substring match)
    # so we don't have to second-guess line endings.
    cases = [
        ("gen1_bt1000", "ALLWINNER_H3", "securezone.h3"),
        ("gen1_h6",     "ALLWINNER_H6", "securezone.h6"),
    ]
    for sample_key, expected_platform, expected_securezone_basename in cases:
        sample_path = _sample(sample_key)
        out_dir = tmp_path / sample_key
        results = wm.extract_payloads(sample_path, out_dir)

        assert len(results) == 1
        result = results[0]
        assert result.encrypted is False
        assert result.inner_header is None
        assert result.output_path.exists()
        assert result.output_path.suffix == ".tar"
        # Build timestamp lives in 2019-04-04. We don't pin to a single
        # second because the two specimens differ (BT1000 = 10:53:05,
        # H6 = 10:24:39 UTC — see BIBLE §2.4).
        # 2019-04-04 00:00 UTC = 1554336000; 2019-04-05 00:00 UTC = 1554422400.
        assert 1554336000 <= (result.build_unix or 0) < 1554422400, (
            f"Build timestamp {result.build_unix} outside 2019-04-04 UTC window"
        )

        # Untar and assert structure.
        with tarfile.open(result.output_path) as tf:
            names = tf.getnames()
        assert len(names) >= 100, f"Expected hundreds of tar members, got {len(names)}"
        assert "package_type" in names, "package_type text file missing from Gen-1 tar"
        # securezone ELF must exist somewhere in the tree.
        assert any(n.endswith(expected_securezone_basename) for n in names), (
            f"{expected_securezone_basename} not found in extracted tar"
        )

        # And the platform string read by extract_payloads contains
        # the expected SoC token. BT1000 reports both H3 and ZYNQ
        # separated by a newline (BIBLE §2.3 dual-target).
        assert expected_platform in result.soc_tag, (
            f"Detected platform {result.soc_tag!r} missing token "
            f"{expected_platform!r}"
        )


def test_gen1_header_fields_are_consistent_with_file_size() -> None:
    """Gen-1 header ``payload_len`` always equals ``file_size - 32``
    (BIBLE §2.1)."""
    for key in ("gen1_bt1000", "gen1_h6"):
        path = _sample(key)
        size = path.stat().st_size
        with open(path, "rb") as fh:
            header = wm.parse_header(fh.read(wm.GEN1_HEADER_SIZE))
        assert isinstance(header, wm.Gen1Header)
        assert header.magic == wm.MAGIC_GEN1
        assert header.payload_len == size - wm.GEN1_HEADER_SIZE


def test_decrypt_gen1_one_liner_round_trip() -> None:
    """The 4-line BIBLE §2.2 reference implementation must agree with
    our ``decrypt_gen1`` helper."""
    path = _sample("gen1_h6")
    raw = path.read_bytes()
    plain = wm.decrypt_gen1(raw[wm.GEN1_HEADER_SIZE:])
    # Tar magic in plaintext: GNU/POSIX tar files start with the file
    # name in the first member's header; the "ustar\x00" magic is at
    # +257. Cheaper sanity check: the gunzipped body parses as a tar.
    tarfile.open(fileobj=io.BytesIO(plain)).close()


# ----- Gen-2 fat bundle -----------------------------------------------------


def test_gen2_extracts_3_subpayloads_from_m2x_with_correct_soc_tags_and_2022_09_19_timestamps(
    tmp_path: Path,
) -> None:
    """Gen-2 fat bundle: 3 sub-images with h3 / h6os / h616 SoC tags
    and Unix-epoch build timestamps inside the 2022-09-19 UTC day.

    BIBLE §3.1, §3.2, §5 (build_ts at inner +0x0C, NOT a CRC32).
    """
    sample = _sample("gen2_fat")
    out_dir = tmp_path / "gen2_fat"

    # Outer parse first.
    with open(sample, "rb") as fh:
        head = fh.read(wm.GEN2_OUTER_HEADER_SIZE)
    outer = wm.parse_header(head)
    assert isinstance(outer, wm.Gen2OuterHeader)
    assert outer.magic == wm.MAGIC_GEN2
    assert outer.entry_count == 3
    # 2022-09-19 00:00 UTC = 1663545600; 2022-09-20 00:00 UTC = 1663632000.
    assert 1663545600 <= outer.build_unix < 1663632000, (
        f"Outer build_ts {outer.build_unix} outside 2022-09-19 UTC window"
    )

    # Family code is consistently "1920" across all 3 entries (BIBLE §3.2).
    soc_tags = [e.soc_tag for e in outer.entries]
    family_codes = {e.family_code for e in outer.entries}
    assert soc_tags == ["h3", "h6os", "h616"], f"Got SoC tags {soc_tags}"
    assert family_codes == {"1920"}, f"Got family codes {family_codes}"

    # Now extract.
    results = wm.extract_payloads(sample, out_dir)
    assert len(results) == 3
    extracted_tags = [r.soc_tag for r in results]
    assert extracted_tags == ["h3", "h6os", "h616"]

    for r in results:
        assert r.encrypted is True, "Gen-2a payloads remain opaque encrypted data"
        assert r.inner_header is not None
        assert r.output_path.exists()
        # On-disk size matches what the parser said it would write.
        assert r.output_path.stat().st_size == r.payload_size
        assert r.payload_size > 0
        # Inner header magics (BIBLE §5).
        assert r.inner_header.magic1 == wm.INNER_MAGIC1
        assert r.inner_header.magic2 == wm.INNER_MAGIC2
        # Per-sub-image build_ts is also inside the 2022-09-19 day
        # (BIBLE §5 correction over older "this is a CRC32" claim).
        assert 1663545600 <= r.inner_header.build_unix < 1663632000, (
            f"Sub-image {r.soc_tag} build_ts {r.inner_header.build_unix} "
            "outside 2022-09-19 UTC window"
        )
        # Variant byte is 0 in Gen-2a (BIBLE §5 inner header table).
        assert r.inner_header.variant == 0, (
            f"Sub-image {r.soc_tag} variant=0x{r.inner_header.variant:x}, "
            "expected 0 in Gen-2 fat bundle"
        )


def test_gen2_complete_payload_regions_are_not_aes_block_aligned() -> None:
    """The exact 2022 payload geometry forbids whole-region raw AES-ECB.

    Repeated blocks remain useful evidence for an ECB-like subregion, but each
    complete payload size has a non-zero modulo-16 residue. Any future decryptor
    therefore needs an evidence-backed boundary/trailer contract first.
    """

    sample = _sample("gen2_fat")
    with sample.open("rb") as stream:
        outer = wm.parse_header(stream.read(wm.GEN2_OUTER_HEADER_SIZE))
        assert isinstance(outer, wm.Gen2OuterHeader)
        observed: dict[str, tuple[int, int, int]] = {}
        for entry in outer.entries:
            stream.seek(entry.file_offset)
            inner = wm.parse_inner_header(stream.read(wm.INNER_HEADER_SIZE))
            payload_size = entry.subimage_size - wm.INNER_HEADER_SIZE
            observed[entry.soc_tag] = (
                payload_size,
                payload_size % 16,
                inner.enc_size,
            )

    assert observed == {
        "h3": (5_865_828, 4, 5_865_828),
        "h6os": (6_801_636, 4, 6_801_636),
        "h616": (6_407_884, 12, 6_407_884),
    }
    assert all(remainder != 0 for _, remainder, _ in observed.values())


def test_decrypt_gen2_socpayload_returns_none_without_key(tmp_path: Path) -> None:
    """Without a key, ``decrypt_gen2_socpayload`` must not crash and
    must return ``None`` for ciphertext payloads (lets callers branch
    cleanly without ``try/except``)."""
    results = wm.extract_payloads(_sample("gen2_fat"), tmp_path / "g2")
    for r in results:
        ciphertext = r.output_path.read_bytes()
        assert wm.decrypt_gen2_socpayload(ciphertext, r.soc_tag) is None


def test_decrypt_gen2_socpayload_with_key_raises_not_implemented() -> None:
    """Passing a key today is a contract pin: the AES path is BIBLE
    open question §11.2."""
    with pytest.raises(NotImplementedError):
        wm.decrypt_gen2_socpayload(b"\x00" * 64, "h616", key=b"\x00" * 32)


# ----- Gen-3 single-SoC -----------------------------------------------------


def test_gen3_header_parse_for_2025_dec_h616(tmp_path: Path) -> None:
    """Gen-3 outer header for the 2025-12-09 build.

    Verifies (BIBLE §4.1, §4.2, §5):

    * Outer magic + entry_count == 4.
    * struct_version field at +0x18 reads 0x30 (a Gen-3-only marker
      that occupies the bytes Gen-2 uses for ASCII family code).
    * Outer build_unix is inside 2025-12-09 UTC (1733702400..1733788800).
    * After extraction, partitions 0+2 are kernel/FIT (variant 0x10)
      and partitions 1+3 are LUKS rootfs (variant 0x18).
    * Partitions 2+3 carry the M60S model code 0x3C45B000 in their
      inner header.
    """
    sample = _sample("gen3")
    with open(sample, "rb") as fh:
        head = fh.read(wm.GEN2_OUTER_HEADER_SIZE)

    outer = wm.parse_header(head)
    assert isinstance(outer, wm.Gen3OuterHeader)
    assert outer.magic == wm.MAGIC_GEN2
    assert outer.entry_count == 4
    assert outer.struct_version == 0x30
    # 2025-12-09 00:00 UTC = 1765238400 ; 2025-12-10 00:00 UTC = 1765324800.
    assert 1765238400 <= outer.build_unix < 1765324800, (
        f"Outer build_ts {outer.build_unix} outside 2025-12-09 UTC window"
    )

    # All four entries must point at h616 (single-SoC build).
    assert all(e.soc_tag == "h616" for e in outer.entries), (
        f"Gen-3 single-SoC build with non-h616 entries: "
        f"{[e.soc_tag for e in outer.entries]}"
    )

    # Now extract just to verify the inner-header variant + model_code
    # bookkeeping. (Payloads are encrypted ciphertext, so we only
    # assert the parsed inner-header fields.)
    out_dir = tmp_path / "gen3"
    results = wm.extract_payloads(sample, out_dir)
    assert len(results) == 4
    expected_variants = [
        wm.INNER_VARIANT_KERNEL,
        wm.INNER_VARIANT_ROOTFS,
        wm.INNER_VARIANT_KERNEL,
        wm.INNER_VARIANT_ROOTFS,
    ]
    for idx, (r, expected_variant) in enumerate(zip(results, expected_variants)):
        assert r.encrypted is True
        assert r.inner_header is not None
        assert r.inner_header.variant == expected_variant, (
            f"entry[{idx}] variant=0x{r.inner_header.variant:x}, "
            f"expected 0x{expected_variant:x}"
        )
        # All four inner build_ts inside 2025-12-09 UTC.
        assert 1765238400 <= r.inner_header.build_unix < 1765324800

    # Per BIBLE §4.2 table: entries 0+1 are "base" (model_code 0),
    # entries 2+3 are M60S (model_code 0x3C45B000).
    assert results[0].inner_header.model_code == 0
    assert results[1].inner_header.model_code == 0
    assert results[2].inner_header.model_code == wm.MODEL_CODE_M60S
    assert results[3].inner_header.model_code == wm.MODEL_CODE_M60S


# ----- asdict() (JSON-safe view of dataclasses) ----------------------------


def test_asdict_round_trip_for_all_dataclasses() -> None:
    """``asdict`` produces JSON-serialisable output: bytes -> hex,
    Path -> str, Enum -> .value."""
    h = wm.Gen1Header(
        magic=wm.MAGIC_GEN1,
        build_unix=1554336000,
        payload_len=1234,
        checksum=b"\x01\x02\x03\x04",
        reserved_or_aux=b"\x00" * 16,
    )
    blob = json.dumps(wm.asdict(h))  # must not raise
    parsed = json.loads(blob)
    assert parsed["magic"] == wm.MAGIC_GEN1.hex()
    assert parsed["build_unix"] == 1554336000
    assert parsed["checksum"] == "01020304"


# ----- Gen-3 fat-mixed (ASICDip ALL-Models, W5-B) ---------------------------
#
# Live spec: research/extractions/asicdip/
#  whatsminer-m2x-m6x-1.6.0.1/_inner_payloads_index.json`` (7 entries).
# Memory rule:.
# Five of the seven entries share the first-block IOC anchor
# ``775084c1cc367bccacc0530425c3aaf1``. The legacy classifier labels these
# ``gen2_ecb``, but the label is an evidence class only: it does not establish
# a whole-region AES mode, key width, trailer boundary, checksum, or shared key.

ASICDIP_DIR_REL = Path(
    "research/extractions/asicdip/whatsminer-m2x-m6x-1.6.0.1"
)
ASICDIP_BIN_NAME = "Whatsminer-ALL-Models_1.6.0.1.bin"
ASICDIP_SPEC_NAME = "_inner_payloads_index.json"


def _asicdip_dir() -> Path:
    """Locate the ASICDip extraction dir by walking upward.

    Mirrors ``_firmware_dir`` for the wave-5 fat-mixed test surface.
    Raises ``FileNotFoundError`` on miss so the test layer can skip.
    """
    here = Path(__file__).resolve()
    for parent in here.parents:
        candidate = parent / ASICDIP_DIR_REL
        if candidate.is_dir():
            return candidate
    raise FileNotFoundError(
        f"{ASICDIP_DIR_REL} not found in any parent of this test file"
    )


def _asicdip_bin() -> Path:
    """Return the ASICDip ALL-Models 78MB blob or skip the test."""
    try:
        directory = _asicdip_dir()
    except FileNotFoundError:
        pytest.skip("ASICDip extraction dir not present on this host")
    path = directory / ASICDIP_BIN_NAME
    if not path.is_file():
        pytest.skip(f"ASICDip blob missing: {path}")
    return path


def _asicdip_spec() -> list[dict]:
    """Return the parsed ``_inner_payloads_index.json`` spec rows.

    The spec is small (~3 KB) and ships in the repo even when the 78 MB
    binary isn't pulled, so this only skips if the extraction dir is
    entirely missing.
    """
    try:
        directory = _asicdip_dir()
    except FileNotFoundError:
        pytest.skip("ASICDip extraction dir not present on this host")
    spec_path = directory / ASICDIP_SPEC_NAME
    if not spec_path.is_file():
        pytest.skip(f"ASICDip spec JSON missing: {spec_path}")
    return json.loads(spec_path.read_text(encoding="utf-8"))


# Per-entry expected encryption_class derived from
# ``_inner_payloads_index.json``: entries 0/1/4/5/6 (family "0" h3/h6os
# + family "1920" h3/h6os/h616) carry the Gen-2 first-block IOC; entry
# 3 (family "1011200000") has a model code without that IOC; entry 2
# (family "0" h616) is the open-question row without either discriminator.
# The output strings remain legacy API vocabulary, not cipher-mode proof.
EXPECTED_ENC_CLASS = {
    0: "gen2_ecb",
    1: "gen2_ecb",
    2: "unknown",
    3: "gen3_chained",
    4: "gen2_ecb",
    5: "gen2_ecb",
    6: "gen2_ecb",
}

GEN2_ECB_FIRST16_IOC = "775084c1cc367bccacc0530425c3aaf1"


def test_identify_asicdip_all_models_returns_gen3_fat_mixed() -> None:
    """ASICDip ALL-Models 78MB blob identifies as ``GEN3_FAT_MIXED``.

    Decision tree update for wave 5: outer magic ``3f 0a 64 ae`` +
    entry_count == 7 + struct_version == 0x30 -> ``GEN3_FAT_MIXED``.
    Older builds (entry_count 3 or 4) still resolve to GEN2_FAT /
    GEN3_SINGLE_SOC respectively (regression-protected by the four
    pre-existing tests above).
    """
    sample = _asicdip_bin()
    assert wm.identify_path(sample) == wm.Generation.GEN3_FAT_MIXED


def test_parse_gen3_fat_mixed_yields_seven_entries() -> None:
    """``parse_gen3_fat_mixed`` produces exactly 7 typed entries with
    the outer-header fields the spec calls out."""
    sample = _asicdip_bin()
    data = sample.read_bytes()
    header = wm.parse_gen3_fat_mixed(data)
    assert isinstance(header, wm.Gen3FatMixedHeader)
    assert header.magic == wm.MAGIC_GEN2
    assert header.entry_count == 7
    assert header.struct_version == 0x30
    assert len(header.entries) == 7
    # 2023-09-11 04:22:29 UTC = 1694406149 (the older "0"/"1920" family
    # builds); the two h616 chained entries report 1702328400
    # (2023-12-11 21:00:00 UTC). The outer header pins to the older
    # build per ``_inner_payloads_index.json``.
    assert header.build_unix == 1694406149


def test_gen2_ecb_entries_share_ioc_first16() -> None:
    """Legacy ``gen2_ecb`` labels pin only the first-block IOC.

    This deliberately does not infer a whole-region mode or shared key.
    """
    sample = _asicdip_bin()
    data = sample.read_bytes()
    header = wm.parse_gen3_fat_mixed(data)
    gen2_ecb_indices = {
        e.index for e in header.entries if e.encryption_class == "gen2_ecb"
    }
    # Per the spec, entries 0/1/4/5/6 share the legacy IOC label.
    assert gen2_ecb_indices == {0, 1, 4, 5, 6}, (
        f"Expected {{0,1,4,5,6}} gen2_ecb entries, got {gen2_ecb_indices}"
    )
    for e in header.entries:
        if e.encryption_class == "gen2_ecb":
            assert e.first16_ciphertext_hex == GEN2_ECB_FIRST16_IOC, (
                f"entry[{e.index}] flagged gen2_ecb but first16 = "
                f"{e.first16_ciphertext_hex}, expected {GEN2_ECB_FIRST16_IOC}"
            )
    # And the parser exposes the anchor as a module-level constant for
    # downstream callers (avoids string-duplication).
    assert wm.GEN2_ECB_FIRST16_IOC_HEX == GEN2_ECB_FIRST16_IOC


def test_gen3_chained_entries_have_model_codes() -> None:
    """Entry 3 carries the M60S-class model_code 1011200000 and is
    given the legacy ``gen3_chained`` label; entry 2 has no model code and
    becomes ``unknown``. Neither label proves an exact cipher mode."""
    sample = _asicdip_bin()
    data = sample.read_bytes()
    header = wm.parse_gen3_fat_mixed(data)
    by_idx = {e.index: e for e in header.entries}
    # Entry 3: family "1011200000" h616 with model_code set and no Gen-2 IOC.
    assert by_idx[3].inner_model == 1011200000
    assert by_idx[3].encryption_class == "gen3_chained"
    assert by_idx[3].first16_ciphertext_hex != GEN2_ECB_FIRST16_IOC
    # Entry 2: different first16 and model_code = 0 -> classifier falls
    # through to "unknown" (no IOC anchor + no model_code).
    assert by_idx[2].inner_model == 0
    assert by_idx[2].encryption_class == "unknown"
    assert by_idx[2].first16_ciphertext_hex != GEN2_ECB_FIRST16_IOC


def test_gen3_fat_mixed_entry_offsets_match_spec() -> None:
    """Every entry's file_offset, sub_size, raw_size, enc_size, and
    build_unix must match the live ``_inner_payloads_index.json`` spec
    row-for-row. This is the regression guard for the parser shape
    against the human-curated extraction index."""
    spec_rows = _asicdip_spec()
    assert len(spec_rows) == 7, f"Spec has {len(spec_rows)} rows, expected 7"
    sample = _asicdip_bin()
    data = sample.read_bytes()
    header = wm.parse_gen3_fat_mixed(data)
    parsed_by_idx = {e.index: e for e in header.entries}
    for row in spec_rows:
        i = row["i"]
        e = parsed_by_idx[i]
        assert e.family_code == row["family"], (
            f"entry[{i}] family parsed={e.family_code!r} "
            f"spec={row['family']!r}"
        )
        assert e.soc == row["soc"], (
            f"entry[{i}] soc parsed={e.soc!r} spec={row['soc']!r}"
        )
        assert e.file_offset == row["file_off"], (
            f"entry[{i}] file_offset parsed={e.file_offset} "
            f"spec={row['file_off']}"
        )
        assert e.sub_size == row["sub_size"], (
            f"entry[{i}] sub_size parsed={e.sub_size} "
            f"spec={row['sub_size']}"
        )
        assert e.inner_variant == row["inner_variant"]
        assert e.inner_model == row["inner_model"]
        assert e.raw_size == row["raw_size"]
        assert e.enc_size == row["enc_size"]
        assert e.build_unix == row["build_unix"]
        assert e.payload_size == row["payload_size"]
        # Entropy probe: spec rounds to 3 decimals; allow ±0.01
        # tolerance because entropy of the same 16 KiB window can
        # differ by rounding-to-3-decimals between Python's float
        # implementation and whatever produced the index.
        assert abs(e.entropy_16k - row["entropy_16k"]) < 0.01, (
            f"entry[{i}] entropy parsed={e.entropy_16k} "
            f"spec={row['entropy_16k']}"
        )
    # Spot-check the first and last entry offsets called out in the
    # W5-B prompt (regression guard against any off-by-one drift).
    assert parsed_by_idx[0].file_offset == 6812
    assert parsed_by_idx[6].file_offset == 67751936


def test_decrypt_gen2_fixed_key_no_key_raises() -> None:
    """``decrypt_gen2_fixed_key`` is a placeholder until master-key
    recovery; calling it without a key must raise the typed
    ``EncryptedPayloadError`` so callers can branch on exception type
    instead of parsing strings.

    Also asserts the exception is a ``NotImplementedError`` subclass
    (per the W5-B import-infra spec) and a ``ContainerError`` subclass
    (so it stays inside the parser-domain taxonomy).
    """
    with pytest.raises(wm.EncryptedPayloadError) as ei:
        wm.decrypt_gen2_fixed_key(b"x" * 32, master_key=None)
    assert isinstance(ei.value, NotImplementedError)
    assert isinstance(ei.value, wm.ContainerError)
    # Even passing a key today still raises (we refuse to ship a
    # half-wired decrypt path that could mis-decrypt).
    with pytest.raises(wm.EncryptedPayloadError):
        wm.decrypt_gen2_fixed_key(b"x" * 64, master_key=b"\x00" * 32)


def test_pre_existing_entry_count_paths_still_route_correctly() -> None:
    """Meta-check: the ``identify`` decision tree still routes
    entry_count 3 -> GEN2_FAT and entry_count 4 -> GEN3_SINGLE_SOC,
    independent of struct_version.

    Wave 5 added a third branch (entry_count 7 + struct_version 0x30
    -> GEN3_FAT_MIXED). This synthesis test asserts that adding the new
    branch did not regress the earlier two branches even with
    struct_version forced to 0x30 in the input.
    """
    # entry_count = 3, struct_version = 0x30 -> still GEN2_FAT
    buf = bytearray(0x1C)
    buf[0:4] = wm.MAGIC_GEN2
    buf[0x14:0x18] = (3).to_bytes(4, "little")
    buf[0x18:0x1C] = (0x30).to_bytes(4, "little")
    assert wm.identify(bytes(buf)) == wm.Generation.GEN2_FAT
    # entry_count = 4, struct_version = 0x30 -> still GEN3_SINGLE_SOC
    buf[0x14:0x18] = (4).to_bytes(4, "little")
    assert wm.identify(bytes(buf)) == wm.Generation.GEN3_SINGLE_SOC
    # entry_count = 7 but struct_version = 0 -> UNKNOWN (defensive)
    buf[0x14:0x18] = (7).to_bytes(4, "little")
    buf[0x18:0x1C] = (0).to_bytes(4, "little")
    assert wm.identify(bytes(buf)) == wm.Generation.UNKNOWN
    # entry_count = 7 + struct_version = 0x30 -> GEN3_FAT_MIXED
    buf[0x18:0x1C] = (0x30).to_bytes(4, "little")
    assert wm.identify(bytes(buf)) == wm.Generation.GEN3_FAT_MIXED


# ----- Decoded inner-header laws (WHATSMINER-M60-DESK-LANE §1.1, 2026-11-06) -
#
# Four laws formalized from read-only arithmetic over held bytes, verified
# on 8 independent inner headers (4 x 2025 Gen-3 OTA + 3 x 2022 Gen-2 fat,
# both HELD-BYTES, plus the pinned NeedUpgradeAgain recovery header — the
# raw 184 header bytes are embedded in the repo module
# ``microbt_h616_recovery_payload``, so the tail-law test below runs even
# when the off-host corpora are absent).
#
# Corpus-gated tests follow the house held-file-absent skip pattern
# (``_sample`` above): on a checkout without the firmware-archive they
# SKIP cleanly; on a host with the corpus they verify against real bytes.


def _iter_held_inner_headers(key: str):
    """Yield ``(entry, inner_header_bytes, encrypted_payload_bytes)`` for
    every entry of a held Gen-2/Gen-3 specimen (skips if absent)."""
    sample = _sample(key)
    data = sample.read_bytes()
    outer = wm.parse_header(data[: wm.GEN2_OUTER_HEADER_SIZE])
    assert isinstance(outer, (wm.Gen2OuterHeader, wm.Gen3OuterHeader))
    for entry in outer.entries:
        header = data[entry.file_offset : entry.file_offset + wm.INNER_HEADER_SIZE]
        payload = data[
            entry.file_offset + wm.INNER_HEADER_SIZE : entry.file_offset + entry.subimage_size
        ]
        yield entry, header, payload


# Law 1 — tail law: tail(+0xB4, LE u32) == ~CRC32(header[0:0xB4]).


def test_tail_law_holds_on_all_held_2025_gen3_and_2022_gen2_headers() -> None:
    """``verify_inner_tail`` matches + the 0xFFFFFFFF residue on all seven
    file-held inner headers (4 x Gen-3 2025 + 3 x Gen-2 2022)."""
    for key in ("gen3", "gen2_fat"):
        for entry, header, _payload in _iter_held_inner_headers(key):
            verdict = wm.verify_inner_tail(header)
            assert verdict.matches, (
                f"{key} entry {entry.soc_tag}: stored tail "
                f"{verdict.stored_tail:08x} != computed {verdict.computed_tail:08x}"
            )
            assert verdict.residue_ok
            assert verdict.whole_header_crc32 == wm.INNER_TAIL_WHOLE_CRC_RESIDUE


def test_tail_law_holds_on_pinned_recovery_header_hex() -> None:
    """Always-on (no corpus needed): the pinned NeedUpgradeAgain h616
    recovery header — complete raw bytes embedded in the repo module —
    satisfies the tail law with stored tail 0x49969da6 (bytes a69d9649)
    and the forced whole-header residue 0xffffffff."""
    from dcent_toolbox.core.microbt_h616_recovery_payload import (
        H616_NEED_UPGRADE_AGAIN_ARTIFACT,
    )

    header = bytes.fromhex(H616_NEED_UPGRADE_AGAIN_ARTIFACT.raw_header_hex)
    assert len(header) == wm.INNER_HEADER_SIZE
    verdict = wm.verify_inner_tail(header)
    assert verdict.matches
    assert verdict.stored_tail == 0x49969DA6
    assert verdict.residue_ok
    assert wm.compute_inner_tail(header) == 0x49969DA6


def test_tail_verify_detects_a_corrupted_header() -> None:
    """A single flipped byte inside the checksummed span must fail the
    tail law (the check is a real integrity check, not a tautology)."""
    from dcent_toolbox.core.microbt_h616_recovery_payload import (
        H616_NEED_UPGRADE_AGAIN_ARTIFACT,
    )

    header = bytearray(bytes.fromhex(H616_NEED_UPGRADE_AGAIN_ARTIFACT.raw_header_hex))
    header[0] ^= 0x01  # corrupt the checksummed span, tail unchanged
    verdict = wm.verify_inner_tail(bytes(header))
    assert verdict.matches is False
    assert verdict.residue_ok is False


def test_tail_helpers_raise_on_short_buffers() -> None:
    with pytest.raises(wm.TruncatedContainerError):
        wm.compute_inner_tail(b"\x00" * (wm.INNER_TAIL_OFFSET - 1))
    with pytest.raises(wm.TruncatedContainerError):
        wm.whole_inner_header_crc32(b"\x00" * (wm.INNER_HEADER_SIZE - 1))
    with pytest.raises(wm.TruncatedContainerError):
        wm.verify_inner_tail(b"\x00" * 100)


def test_tail_law_forces_the_whole_header_residue_arithmetically() -> None:
    """The residue explanation: crc32(data || ~crc32(data)) == 0xFFFFFFFF
    for any ``data`` under the zlib convention — so the construction, not
    coincidence, produces the corpus-observed constant."""
    import zlib

    blob = bytes(range(180))
    tail = (~zlib.crc32(blob)) & 0xFFFFFFFF
    assert zlib.crc32(blob + tail.to_bytes(4, "little")) & 0xFFFFFFFF == 0xFFFFFFFF


# Law 2 — payload-hash law: payload_hash16 == MD5(encrypted payload).


def test_md5_law_holds_on_all_held_entries() -> None:
    """``payload_hash16 == MD5(encrypted payload)`` on all seven file-held
    entries — cross-rail (OTA + fat bundle) and cross-generation."""
    import hashlib

    for key in ("gen3", "gen2_fat"):
        for entry, header, payload in _iter_held_inner_headers(key):
            inner = wm.parse_inner_header(header)
            assert wm.verify_inner_payload_md5(inner, payload), (
                f"{key} entry {entry.soc_tag}: +0x24 is not MD5(payload)"
            )
            # The record's "SHA-256[0:16]" label stays REFUTED:
            sha16 = hashlib.sha256(payload).digest()[:16]
            assert sha16 != inner.payload_hash16


def test_md5_law_rejects_a_modified_payload() -> None:
    """Integrity behaviour: one flipped payload byte breaks the MD5 match
    (and the scope stays integrity-only — never authentication)."""
    from dcent_toolbox.core.microbt_h616_recovery_payload import (
        H616_NEED_UPGRADE_AGAIN_ARTIFACT,
    )

    header = bytes.fromhex(H616_NEED_UPGRADE_AGAIN_ARTIFACT.raw_header_hex)
    inner = wm.parse_inner_header(header)
    payload = bytearray(b"\x00" * 64)
    import hashlib

    payload_digest = hashlib.md5(bytes(payload)).digest()
    synthetic = wm.InnerHeader(
        magic1=inner.magic1,
        magic2=inner.magic2,
        variant=inner.variant,
        build_unix=inner.build_unix,
        model_code=inner.model_code,
        raw_size=inner.raw_size,
        enc_size=len(payload),
        payload_hash16=payload_digest,
        version_flag=inner.version_flag,
        aux=inner.aux,
    )
    assert wm.verify_inner_payload_md5(synthetic, bytes(payload))
    payload[0] ^= 0x01
    assert not wm.verify_inner_payload_md5(synthetic, bytes(payload))


# Law 3 — geometry law: subimage_size == 0xB8 + enc_size (diff = 0).


def test_geometry_law_holds_exactly_on_all_held_entries() -> None:
    for key in ("gen3", "gen2_fat"):
        for entry, header, _payload in _iter_held_inner_headers(key):
            inner = wm.parse_inner_header(header)
            assert entry.subimage_size - (
                wm.INNER_HEADER_SIZE + inner.enc_size
            ) == 0, f"{key} entry {entry.soc_tag}: geometry diff != 0"
            assert wm.verify_subimage_geometry(entry.subimage_size, inner.enc_size)


def test_geometry_law_rejects_off_by_one() -> None:
    assert wm.verify_subimage_geometry(wm.INNER_HEADER_SIZE + 100, 100)
    assert not wm.verify_subimage_geometry(wm.INNER_HEADER_SIZE + 101, 100)
    assert not wm.verify_subimage_geometry(wm.INNER_HEADER_SIZE + 99, 100)


# Law 4 — Gen-3 outer-slot grammar (struct-version word / model-code ASCII / h616).


def test_gen3_outer_slots_grammar_on_held_2025_container() -> None:
    """Slots 0/1 open with the LE u32 struct-version word 0x30 (legacy
    family decode "0"); slots 2/3 carry ASCII "1011200000" (M60S); all
    four carry "h616" at +0x10 and every grammar_matches flag is True."""
    sample = _sample("gen3")
    with open(sample, "rb") as fh:
        head = fh.read(wm.ENTRY_TABLE_OFFSET + 4 * wm.ENTRY_STRIDE)
    slots = wm.parse_gen3_outer_slots(head)
    assert len(slots) == 4
    assert [s.family_ascii for s in slots] == [
        "0",
        "0",
        wm.GEN3_SLOT_MODEL_CODE_ASCII,
        wm.GEN3_SLOT_MODEL_CODE_ASCII,
    ]
    assert slots[0].family_word == wm.GEN3_SLOT_STRUCT_VERSION_WORD
    assert slots[1].family_word == wm.GEN3_SLOT_STRUCT_VERSION_WORD
    assert all(s.soc_tag == "h616" for s in slots)
    assert all(s.grammar_matches for s in slots)
    # The slot record agrees field-for-field with the legacy entry parse.
    outer = wm.parse_header(head[: wm.GEN2_OUTER_HEADER_SIZE])
    assert isinstance(outer, wm.Gen3OuterHeader)
    for slot, entry in zip(slots, outer.entries):
        assert slot.file_offset == entry.file_offset
        assert slot.subimage_size == entry.subimage_size
        assert slot.variant_or_type == entry.variant_or_type
        assert slot.family_ascii == entry.family_code


def test_gen3_outer_slots_refuses_non_gen3_shapes() -> None:
    with pytest.raises(wm.UnknownContainerError):
        wm.parse_gen3_outer_slots(b"\x00" * 0x1A9C)  # no magic at all
    # Gen-2 fat shape (entry_count 3) must be refused — the grammar is
    # only pinned for the Gen-3 single-SoC table. (Skips with the corpus
    # absent, per the held-file-absent pattern.)
    gen2 = _sample("gen2_fat")
    with open(gen2, "rb") as fh:
        head = fh.read(wm.ENTRY_TABLE_OFFSET + 4 * wm.ENTRY_STRIDE)
    with pytest.raises(wm.UnknownContainerError):
        wm.parse_gen3_outer_slots(head)


def test_gen3_outer_slots_flags_a_grammar_violation() -> None:
    """A mutated family word must flip the per-slot grammar_matches flag
    (the conformance flag is live, not decorative)."""
    sample = _sample("gen3")
    with open(sample, "rb") as fh:
        head = bytearray(fh.read(wm.ENTRY_TABLE_OFFSET + 4 * wm.ENTRY_STRIDE))
    # Corrupt slot 0's family word (0x30 -> 0x31).
    head[wm.ENTRY_TABLE_OFFSET] = 0x31
    slots = wm.parse_gen3_outer_slots(bytes(head))
    assert slots[0].grammar_matches is False
    assert slots[1].grammar_matches is True
    assert slots[2].grammar_matches is True
    assert slots[3].grammar_matches is True
