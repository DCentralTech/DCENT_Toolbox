# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Tests for the BMU miner-type identity module (naming law + table).

2026-10-12 toolbox-oracle lane. Covers:

- the **naming law** — every resolved identity row satisfies
  ``CityHash64(identity) == miner_type_hash``;
- the four frontier preimage resolutions from the E15 security doc §2,
- derivation helpers (stock ``/etc/subtype`` form, merge partition form);
- lookup helpers (resolved / unresolved / unknown header hashes);
- ``identities_for_merge`` on a synthetic merge container, including the
  shortened A/B bootloader-copy exception;
- corpus cross-check (gated): when the held corpus artifacts are present
  (canonical checkout or ``DCENT_TOOLBOX_CORPUS_ROOT`` mirror), every
  table row's artifact SHA-256 pin and its single-BMU header hash
  (u64 LE @2) are re-verified byte-for-byte against the table.
"""

from __future__ import annotations

import hashlib
import os
import struct
from pathlib import Path

import pytest

from dcent_toolbox.bmu.identity import (
    RESOLVED_MINER_TYPE_IDENTITIES,
    UNRESOLVED_MINER_TYPE_HASHES,
    derive_merge_inner_identity,
    derive_stock_subtype_identity,
    describe_header_hash,
    identity_for_header_hash,
    identity_for_single_bmu,
    identities_for_merge,
    merge_inner_identity_matches,
    resolved_identity_strings,
    unresolved_reason_for_hash,
    verify_identity,
)
from dcent_toolbox.bmu.parser import (
    BMU_MAGIC,
    BmuContainer,
    BmuGlobalHeader,
    BmuPartition,
    BmuSignedHeader,
    SINGLE_BMU_HEADER_LEN,
    SINGLE_BMU_MAGIC,
    city_hash64,
    parse_single_bmu,
)

_REPO_ROOT = Path(__file__).resolve().parents[3]
_CORPUS_ENV = "DCENT_TOOLBOX_CORPUS_ROOT"


def _corpus_root() -> Path:
    configured = os.environ.get(_CORPUS_ENV)
    return Path(configured).expanduser() if configured else _REPO_ROOT


def _corpus_artifact(row) -> Path:
    return _corpus_root() / row.artifact


# ====================== naming law over the table =====================

def test_every_table_row_satisfies_the_naming_law():
    """CityHash64(identity) == miner_type_hash for ALL resolved rows.

    This is the derivation law claimed in the security doc §3; the table
    is the evidence, and this pins it. The four frontier rows were
    additionally oracle-confirmed against the devices' own FileParser
    binaries (see test_bmu_oracle.py).
    """
    assert len(RESOLVED_MINER_TYPE_IDENTITIES) >= 18
    for row in RESOLVED_MINER_TYPE_IDENTITIES:
        assert city_hash64(row.identity.encode("utf-8")) == row.miner_type_hash, (
            f"naming law violated for {row.identity!r}"
        )


def test_table_hashes_are_unique_per_identity():
    """One identity == one hash; distinct identities do not collide.

    One identity MAY legitimately appear in more than one row (a shared
    family identity carried by both a frontier artifact and a stock
    artifact — see test_shared_hhb70_family_identity).
    """
    by_identity: dict[str, list[int]] = {}
    for row in RESOLVED_MINER_TYPE_IDENTITIES:
        by_identity.setdefault(row.identity, []).append(row.miner_type_hash)
    for identity, hashes in by_identity.items():
        assert len(set(hashes)) == 1, f"inconsistent hash rows for {identity!r}"
    distinct_hashes = {row.miner_type_hash for row in RESOLVED_MINER_TYPE_IDENTITIES}
    assert len(distinct_hashes) == len(by_identity)


def test_frontier_four_preimages_pinned():
    """The frontier resolutions (security doc §2 + the 2026-11-01 S23 decode
    push) as named pins."""
    pinned = {
        "zynq7007_HHB70XXX": 0x7AC599F8D7CEF945,
        "CVCtrl_HHB68XXX": 0x5F097591F7C413E4,
        "AMLCtrl_A3HB707XX": 0x09D01FBDA379D0B2,
        "AMLCtrl_A3HB7060X": 0x55F1D49CEF9C579D,
        # 2026-11-01 decode push (58.6B-candidate sweep; S23_DECODE_PUSH.md section 1)
        "AMLCtrl_H6HB83XXX": 0x97605662F4CB290B,
        "AMLCtrl_H1HB83XXX": 0x630BD9942133E403,
    }
    frontier = [r for r in RESOLVED_MINER_TYPE_IDENTITIES if r.kind == "frontier"]
    assert {r.identity for r in frontier} == set(pinned)
    for row in frontier:
        assert row.miner_type_hash == pinned[row.identity]
        assert verify_identity(row.identity, row.miner_type_hash)


def test_table_kind_classes_present():
    kinds = {row.kind for row in RESOLVED_MINER_TYPE_IDENTITIES}
    assert kinds == {"frontier", "stock_subtype", "aml_stock", "merge_inner"}


def test_shared_hhb70_family_identity():
    """U3S21EXPH (frontier) and S21-XP-Hyd stock share HHB70XXX — the doc
    §3 consequence that one identity covers two product names."""
    rows = [r for r in RESOLVED_MINER_TYPE_IDENTITIES if r.identity == "zynq7007_HHB70XXX"]
    assert {r.kind for r in rows} == {"frontier", "stock_subtype"}


# ===================== derivation helpers =============================

def test_derive_stock_subtype_identity_strips_crlf():
    assert derive_stock_subtype_identity("zynq7007_HHB70XXX\n") == "zynq7007_HHB70XXX"
    assert derive_stock_subtype_identity("zynq7007_NBS1902\r\n") == "zynq7007_NBS1902"
    assert derive_stock_subtype_identity("CVCtrl_HHB68XXX") == "CVCtrl_HHB68XXX"


def test_derive_merge_inner_identity_is_exact_partition_name():
    assert derive_merge_inner_identity("AMLCtrl_BHB56XXX") == "AMLCtrl_BHB56XXX"
    assert derive_merge_inner_identity("  zynq7007_BHB56XXX ") == "zynq7007_BHB56XXX"


def test_merge_inner_identity_matches_law():
    assert merge_inner_identity_matches("AMLCtrl_BHB56XXX", city_hash64(b"AMLCtrl_BHB56XXX"))
    assert not merge_inner_identity_matches("AMLCtrl_BHB56XXX", 0x1234)


def test_verify_identity_law():
    assert verify_identity("CVCtrl_HHB68XXX", 0x5F097591F7C413E4)
    assert not verify_identity("CVCtrl_HHB68XXX", 0x5F097591F7C413E5)


# ===================== lookup helpers ================================

def test_identity_for_header_hash_roundtrip():
    for row in RESOLVED_MINER_TYPE_IDENTITIES:
        found = identity_for_header_hash(row.miner_type_hash)
        assert found is not None
        assert found.identity == row.identity
    assert identity_for_header_hash(0xDEADBEEFDEADBEEF) is None


def test_describe_header_hash_statuses():
    row = RESOLVED_MINER_TYPE_IDENTITIES[0]
    resolved = describe_header_hash(row.miner_type_hash)
    assert resolved["status"] == "resolved"
    assert resolved["identity"] == row.identity
    # Shared family identities (hash in >1 row) resolve deterministically
    # to the LAST row — the stock_subtype artifact label, which names the
    # sharing explicitly. Pin that contract.
    if sum(1 for r in RESOLVED_MINER_TYPE_IDENTITIES if r.miner_type_hash == row.miner_type_hash) > 1:
        last = [r for r in RESOLVED_MINER_TYPE_IDENTITIES if r.miner_type_hash == row.miner_type_hash][-1]
        assert resolved["kind"] == last.kind
    else:
        assert resolved["kind"] == row.kind

    s21imm = 0x654F3A027F1C9D23
    unresolved = describe_header_hash(s21imm)
    assert unresolved["status"] == "unresolved"
    assert "S21Imm" in unresolved["detail"]

    assert describe_header_hash(0x1122334455667788)["status"] == "unknown"


def test_s21imm_aml_unresolved_documented():
    """The S21Imm-AML stock single remains open (doc §4): pinned here so a
    future resolution flips this row visibly."""
    assert 0x654F3A027F1C9D23 in UNRESOLVED_MINER_TYPE_HASHES
    assert identity_for_header_hash(0x654F3A027F1C9D23) is None
    assert unresolved_reason_for_hash(0x654F3A027F1C9D23) is not None
    assert unresolved_reason_for_hash(0x1) is None


def test_2025_fr_singles_unresolved_documented():
    """The two 2025/2026 FR-single preimages banked by the firmware-
    acquisition lane (F5, 2026-10-14; applied by the registry-proposals
    lane 2026-10-15) stay UNRESOLVED — pinned here so a future resolution
    (the S23-runbook §4 candidate space) flips these rows visibly instead
    of silently overwriting the banking."""
    # S21 XP Imm. (fw 20251031) — chip/topology-inconclusive ANDROID! body (F6).
    assert 0x54344A43AA187DDB in UNRESOLVED_MINER_TYPE_HASHES
    assert identity_for_header_hash(0x54344A43AA187DDB) is None
    assert unresolved_reason_for_hash(0x54344A43AA187DDB) is not None
    # S21j XP Hyd. == S21 XP+ Hyd. byte-identical rebadged pair (fw 20260525, F4).
    assert 0x24FF59AA8BC10D03 in UNRESOLVED_MINER_TYPE_HASHES
    assert identity_for_header_hash(0x24FF59AA8BC10D03) is None
    assert unresolved_reason_for_hash(0x24FF59AA8BC10D03) is not None


def test_resolved_identity_strings_sorted_dedup():
    strings = resolved_identity_strings()
    assert strings == sorted(set(strings))
    assert "zynq7007_HHB70XXX" in strings


# ===================== identity_for_single_bmu ========================

def _synthetic_single_bmu(path: Path, miner_type: str) -> Path:
    """Minimal parseable single BMU — only the header fields the identity
    lookup reads (magic, hash, one file descriptor) matter here."""
    header = bytearray(SINGLE_BMU_HEADER_LEN)
    header[0] = SINGLE_BMU_MAGIC
    header[2:10] = city_hash64(miner_type.encode("utf-8")).to_bytes(8, "little")
    header[11:13] = struct.pack(">H", 0x0001)
    header[13:21] = b"20261012"
    header[1304] = 1
    header[1309] = 0
    header[1310:1314] = struct.pack(">I", 4)
    data = b"DCEX"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(bytes(header) + data)
    return path


def test_identity_for_single_bmu_resolved_and_unknown(tmp_path):
    path = _synthetic_single_bmu(tmp_path / "synth.bmu", "zynq7007_HHB70XXX")
    container = parse_single_bmu(path)
    row = identity_for_single_bmu(container)
    assert row is not None
    assert row.identity == "zynq7007_HHB70XXX"

    unknown = _synthetic_single_bmu(tmp_path / "sub" / "u.bmu", "not-a-known-identity")
    assert identity_for_single_bmu(parse_single_bmu(unknown)) is None


# ===================== identities_for_merge ===========================

def _signed_part(index: int, variant: str, identity: str) -> BmuPartition:
    return BmuPartition(
        index=index,
        variant_name=variant,
        hw_version="A",
        bmu_offset=0x4000 + index * 0x1000,
        part_size=2048,
        filename="update.bmu",
        is_signed=True,
        signed_header=BmuSignedHeader.from_bytes(
            b"\x26\x01"
            + city_hash64(identity.encode("utf-8")).to_bytes(8, "little")
            + b"\x00" * 54
        ),
    )


def _merge_container(parts) -> BmuContainer:
    header = BmuGlobalHeader(
        magic=BMU_MAGIC,
        version=1,
        header_len=64,
        part_count=len(parts),
        reserved10=0,
        data_start=0x4000,
        timestamp=0,
        body_flags=0,
        filename="synthetic",
    )
    return BmuContainer(path=Path("<synthetic>"), file_size=1 << 20, header=header, partitions=list(parts))


def test_identities_for_merge_all_named_rows_match():
    parts = [
        _signed_part(0, "AMLCtrl_BHB56XXX", "AMLCtrl_BHB56XXX"),
        _signed_part(1, "zynq7007_BHB56XXX", "zynq7007_BHB56XXX"),
        _signed_part(2, "CVCtrl_BHB56XXX", "CVCtrl_BHB56XXX"),
    ]
    rows = identities_for_merge(_merge_container(parts))
    assert len(rows) == 3
    assert all(r["match"] for r in rows)
    for r, part in zip(rows, parts):
        assert r["partition"] == part.variant_name
        assert r["identity"] == part.variant_name
        assert r["header_hash"] == part.signed_header.miner_type_hash


def test_identities_for_merge_short_name_copy_rows_do_not_match():
    """Shortened A/B bootloader-copy partition names (bare ``zynq7007``)
    legitimately report match=False — their payload is byte-identical to
    the family-named first copy (doc §3 naming-law sweep)."""
    parts = [
        _signed_part(0, "AMLCtrl_BHB56XXX", "AMLCtrl_BHB56XXX"),
        _signed_part(1, "zynq7007", "AMLCtrl_BHB56XXX"),  # A/B copy of #0
    ]
    rows = identities_for_merge(_merge_container(parts))
    assert rows[0]["match"] is True
    assert rows[1]["match"] is False
    # The caller's content-equality check: same header hash as sibling.
    assert rows[1]["header_hash"] == rows[0]["header_hash"]


def test_identities_for_merge_skips_unsigned_and_empty():
    parts = [
        BmuPartition(index=0, variant_name="placeholder", hw_version="A",
                     bmu_offset=0, part_size=0, filename="update.bmu"),
        BmuPartition(index=1, variant_name="unsigned-row", hw_version="A",
                     bmu_offset=0x4000, part_size=0, filename="update.bmu"),
    ]
    assert identities_for_merge(_merge_container(parts)) == []


# ===================== corpus cross-check (gated) =====================

_CORPUS_PRESENT = any(
    _corpus_artifact(row).is_file() for row in RESOLVED_MINER_TYPE_IDENTITIES
)

_requires_corpus = pytest.mark.skipif(
    not _CORPUS_PRESENT,
    reason=(
        "held Bitmain corpus not present under the repo root "
        f"(set {_CORPUS_ENV} to a corpus mirror to enable)"
    ),
)


@_requires_corpus
@pytest.mark.parametrize(
    "row", RESOLVED_MINER_TYPE_IDENTITIES, ids=lambda r: r.identity
)
def test_corpus_artifact_pins_table_row(row):
    """Every present artifact: SHA-256 pin + header hash == table row.

    Re-verifies the evidence trail byte-for-byte: the artifact exists,
    its SHA-256 equals the provenance pin, and its single-BMU header
    hash (u64 LE @2) equals CityHash64(row.identity) == row hash.
    """
    path = _corpus_artifact(row)
    assert hashlib.sha256(path.read_bytes()).hexdigest() == row.artifact_sha256
    with path.open("rb") as f:
        head = f.read(10)
    assert head[0] == SINGLE_BMU_MAGIC
    assert struct.unpack("<Q", head[2:10])[0] == row.miner_type_hash
