# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""BMU miner-type identity strings, derivation law, and resolved preimage table.

Clean-room RE result (desk-only). Every stock Bitmain single-BMU image and
every merge inner obeys the **naming law**::

    header.miner_type_hash (u64 LE @2)  ==  CityHash64( identity string )

where the identity string is derived, not guessed:

* **stock single image** — the device's own ``/etc/subtype`` value (the
  factory subtype, e.g. ``zynq7007_NBS1902`` for S19 2021-11, or a
  wildcard family form like ``zynq7007_HHB70XXX``);
* **merge inner image** — the exact partition (variant) name of the
  enclosing merge container (``<carrier>_<machine-family>``, e.g.
  ``AMLCtrl_BHB56XXX``).

The law and the resolved preimage table below were established in the E15
harvest lane — see
research/security/2026-10-11-e15-miner-type-hash-preimages-re.md
(§2 frontier resolutions, §3 naming law, §4 S21-generation AML table) — and
re-verified independently when this module landed (2026-10-12 toolbox-oracle
lane: oracle-executed FileParser binaries under ``qemu-arm`` plus a fresh
corpus sweep). Identity strings and hashes are interoperability facts,
quoted as evidence; nothing vendor-derived is bundled here.

Scope
=====
Read-only data + pure helpers. This module does not execute anything, does
not touch the network, and does not decrypt payloads.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional

from dcent_toolbox.bmu.parser import (
    BmuContainer,
    BmuSingleContainer,
    city_hash64_bitmain,
)

# === Identity derivation law ========================================


def derive_stock_subtype_identity(subtype_value: str) -> str:
    """Derive the identity string for a **stock single** BMU image.

    The derivation law: the identity IS the device's ``/etc/subtype``
    value, byte-exact modulo the trailing newline the stock file carries.

    >>> derive_stock_subtype_identity("zynq7007_HHB70XXX\\n")
    'zynq7007_HHB70XXX'
    """
    return subtype_value.strip("\r\n")


def derive_merge_inner_identity(partition_name: str) -> str:
    """Derive the identity string for a **merge inner** single-BMU image.

    The derivation law: the identity IS the exact partition (variant)
    name of the enclosing merge container (``<carrier>_<machine-family>``).

    >>> derive_merge_inner_identity("AMLCtrl_BHB56XXX")
    'AMLCtrl_BHB56XXX'
    """
    return partition_name.strip()


def merge_inner_identity_matches(partition_name: str, header_hash: int) -> bool:
    """True if ``CityHash64(partition_name)`` equals the inner header hash.

    This is the merge-half of the naming law. A mismatch means either the
    partition name is a shortened A/B bootloader copy (see
    :func:`identities_for_merge` for the container-level check) or the
    header genuinely does not follow the law.

    Hashing uses :func:`city_hash64_bitmain` — the device (FileParser)
    hash family, which equals stock CityHash64 for identities of at
    most 32 bytes and the reversed Bitmain long-form branches for
    longer ones (2026-10-12 ghidra-quad lane; see the parser module
    commentary). Every identity in the resolved table is <= 18 bytes,
    so this changes nothing for known rows while keeping long-form
    candidate checks honest.
    """
    return (
        city_hash64_bitmain(derive_merge_inner_identity(partition_name).encode("utf-8"))
        == header_hash
    )


# === Resolved preimage table ========================================
#
# Evidence trail per row: the corpus artifact (path relative to the
# knowledge base + SHA-256) whose single-BMU header (u64 LE @2) equals
# CityHash64(identity), plus the security-doc section that first resolved
# it. Sources:
#   * acquisition-20260915 SHA-256 sums are pinned in the archive's own
#     SHA256SUMS.txt and in the security doc §1.
#   * asicminingsupplies-backup rows were re-verified by direct header
#     read in the toolbox-oracle lane (2026-10-12).


@dataclass(frozen=True)
class MinerTypeIdentity:
    """One resolved miner-type identity (preimage) row."""

    identity: str
    """Byte-exact identity string (the CityHash64 preimage)."""
    miner_type_hash: int
    """CityHash64(identity) — equals the single-BMU header hash (LE @2)."""
    model: str
    """Human-facing model label (evidence context only)."""
    kind: str
    """Row class: ``frontier``, ``stock_subtype``, ``aml_stock``, ``merge_inner``."""
    artifact: str
    """Corpus artifact path (knowledge-base relative) carrying this hash."""
    artifact_sha256: str
    """SHA-256 of the corpus artifact (provenance pin)."""
    source: str
    """Security-doc section that resolved the row."""


RESOLVED_MINER_TYPE_IDENTITIES: List[MinerTypeIdentity] = [
    # --- frontier four (doc §2) -------------------------------------
    MinerTypeIdentity(
        identity="zynq7007_HHB70XXX",
        miner_type_hash=0x7AC599F8D7CEF945,
        model="Antminer U3S21EXPH / S21 XP Hyd (2024-10)",
        kind="frontier",
        artifact="research/firmware-archive/acquisition-20260915/u3s21exph/FR-1.76(260202-U3S21EXPH).bmu",
        artifact_sha256="861b0b221638b6218635934f1bdbcfd390ea97dde8436d8c14e626d492d8a7f5",
        source="2026-10-11-e15-miner-type-hash-preimages-re.md §2",
    ),
    MinerTypeIdentity(
        identity="CVCtrl_HHB68XXX",
        miner_type_hash=0x5F097591F7C413E4,
        model="Antminer U3S19XP+H (S21 Hyd CV family)",
        kind="frontier",
        artifact="research/firmware-archive/acquisition-20260915/u3s19xp-plus-h/FR-1.4(251215-U3S19XP+H).bmu",
        artifact_sha256="4418fec8163c073f083405aac68d4a675c5cd9a26123e1fc479ed3acc3784eae",
        source="2026-10-11-e15-miner-type-hash-preimages-re.md §2",
    ),
    MinerTypeIdentity(
        identity="AMLCtrl_A3HB707XX",
        miner_type_hash=0x09D01FBDA379D0B2,
        model="Antminer S21++ (2026, air-cooled 707 family)",
        kind="frontier",
        artifact="research/firmware-archive/acquisition-20260915/s21pp/FR-1.6(260630-S21++).bmu",
        artifact_sha256="c0ab12a69d15de5cc4f1743d6aca946806f0a209e88ca660954e0440d02abfeb",
        source="2026-10-11-e15-miner-type-hash-preimages-re.md §2",
    ),
    MinerTypeIdentity(
        identity="AMLCtrl_A3HB7060X",
        miner_type_hash=0x55F1D49CEF9C579D,
        model="Antminer S21 Pro+ (S21 Pro board family A3HB706xx)",
        kind="frontier",
        artifact="research/firmware-archive/acquisition-20260915/s21pro-plus/FR-1.88(260814-S21-Pro+).bmu",
        artifact_sha256="e60fbd13e9c40e2a649a2667ef1ac3aaf98c2e96d8a4213671590fafe3a474ed",
        source="2026-10-11-e15-miner-type-hash-preimages-re.md §2",
    ),
    # --- S23-generation frontier (2026-11-01 decode push) -----------
    # Both preimages resolved by a 58,653,017,507-candidate sweep proving
    # city_hash64_bitmain against 18 resolved pairs (C port 474/474); the
    # winning insight applied the documented subtype formula
    # (machine-minus-3 + XXX) to the public hashboard H6HB83602.
    MinerTypeIdentity(
        identity="AMLCtrl_H6HB83XXX",
        miner_type_hash=0x97605662F4CB290B,
        model="Antminer S23 Hyd (2026, H6HB836xx hashboard family)",
        kind="frontier",
        artifact="research/firmware-archive/acquisition-20261018/s23-hydro/FR-1.29(260819-S23 Hyd.).bmu",
        artifact_sha256="68423441fc33b5b21e74aa190c64d5d5d5b93be134e9a1b7495c071bcf37fdea",
        source="2026-11-01-rea-frontier S23_DECODE_PUSH.md §1",
    ),
    MinerTypeIdentity(
        identity="AMLCtrl_H1HB83XXX",
        miner_type_hash=0x630BD9942133E403,
        model="Antminer U3S23H (2026, H1HB836xx hashboard family)",
        kind="frontier",
        artifact="research/firmware-archive/acquisition-20261018/u3s23h/FR-1.38(260817-U3S23H).bmu",
        artifact_sha256="96167bab69098e80d942be1a8e3d9d336b2156bdb0a2eae26407219e5eb1326f",
        source="2026-11-01-rea-frontier S23_DECODE_PUSH.md §1",
    ),
    # The separate S23e U2H stock image has a readable Zynq ramdisk.
    # Its own /etc/subtype hashes to the header. This identifies the package.
    MinerTypeIdentity(
        identity="zynq7007_U2HB83XXX",
        miner_type_hash=0xADB0ADFC765B66EB,
        model="Antminer S23e U2H (U2HB83601/U2HB83602 hashboards)",
        kind="stock_subtype",
        artifact="research/firmware-archive/acquisition-20261117/s23e-u2h/FR-1.8(260921-S23e-U2H).bmu",
        artifact_sha256="ae5c7ba7ad9fc676ed3440ce1e10db314fa9627c1d917e7d4fd3f229652458d1",
        source="2026-11-17-firmware-continuation/s23e-u2h.md",
    ),
    # --- stock S21-generation AML singles (doc §4) ------------------
    MinerTypeIdentity(
        identity="AMLCtrl_BHB68XXX",
        miner_type_hash=0xDF50CF3A2902E0E8,
        model="Antminer S21 (AML control board, 2024-10)",
        kind="aml_stock",
        artifact=(
            "research/firmware-archive/asicminingsupplies-backup/Bitmain/Antminer/SHA-256/"
            "Antminer-S21/Antminer-S21-AML-release-202410111634.bmu"
        ),
        artifact_sha256="c09a1904b958495ceaa6261e84235f61e295d01e88e079b83508c9f5b0644435",
        source="2026-10-11-e15-miner-type-hash-preimages-re.md §4",
    ),
    MinerTypeIdentity(
        identity="AMLCtrl_A3HB70XXX",
        miner_type_hash=0xD8154E422CF62711,
        model="Antminer S21 Pro (AML control board, 2024-08)",
        kind="aml_stock",
        artifact=(
            "research/firmware-archive/asicminingsupplies-backup/Bitmain/Antminer/SHA-256/"
            "Antminer-S21-Pro/Antminer-S21-Pro-AML-release-202408281552.bmu"
        ),
        artifact_sha256="c5f45da59d0ef1c58eda8f53595f9a2559a2d3c5d178bc36425e04fcf0899e49",
        source="2026-10-11-e15-miner-type-hash-preimages-re.md §4",
    ),
    MinerTypeIdentity(
        identity="AMLCtrl_A3HB705XX",
        miner_type_hash=0x7EB915D3617C9CA0,
        model="Antminer S21 XP (AML control board, 2024-11)",
        kind="aml_stock",
        artifact=(
            "research/firmware-archive/asicminingsupplies-backup/Bitmain/Antminer/SHA-256/"
            "Antminer-S21-XP/Antminer-S21-XP-AML-release-202411051642.bmu"
        ),
        artifact_sha256="dc05255115674f2c5dfa147fbd1dc8f7c7e11f34c972ee7cd863a0208d821849",
        source="2026-10-11-e15-miner-type-hash-preimages-re.md §4",
    ),
    # --- stock subtype rows (doc §3 examples; re-verified 2026-10-12
    #     by pairing extractions/<model>/components/minerfs…/etc/subtype
    #     with the archive single .bmu header hashes) -----------------
    MinerTypeIdentity(
        identity="zynq7007_NBS1902",
        miner_type_hash=0xF7B866DD118C65BD,
        model="Antminer S19 (2021-11)",
        kind="stock_subtype",
        artifact=(
            "research/firmware-archive/asicminingsupplies-backup/Bitmain/Antminer/SHA-256/"
            "Antminer-S19-merged/Antminer-S19-release-202111161922.bmu"
        ),
        artifact_sha256="6b5325ff974fdd98c40bfdc5e22fd4c6d41c066d9ac78d4b21e500032dd41365",
        source="2026-10-11-e15-miner-type-hash-preimages-re.md §3",
    ),
    MinerTypeIdentity(
        identity="zynq7007_NBP1901",
        miner_type_hash=0x986762BBB59972D8,
        model="Antminer S19 Pro (2021-11)",
        kind="stock_subtype",
        artifact=(
            "research/firmware-archive/asicminingsupplies-backup/Bitmain/Antminer/SHA-256/"
            "Antminer-S19-merged/Antminer-S19-Pro-release-202111161920.bmu"
        ),
        artifact_sha256="1cb8b7264d85a14e9aa9f8047c59862e74c57129b9031285f54a14c91bdda006",
        source="2026-10-11-e15-miner-type-hash-preimages-re.md §3",
    ),
    MinerTypeIdentity(
        identity="zynq7007_NBT1903",
        miner_type_hash=0xB4B9C55F5720205C,
        model="Antminer T19 (2023-03)",
        kind="stock_subtype",
        artifact=(
            "research/firmware-archive/asicminingsupplies-backup/Bitmain/Antminer/SHA-256/"
            "Antminer-T19/Antminer-T19-release-202303201213.bmu"
        ),
        artifact_sha256="1579c7491d101553a47637404dc8199d8c65c610e4a770e7ea8827acb4c2c4f7",
        source="2026-10-11-e15-miner-type-hash-preimages-re.md §3",
    ),
    MinerTypeIdentity(
        identity="zynq7007_HHB68XXX",
        miner_type_hash=0x645637509676415B,
        # Identity-sharing extended 2026-10-15 (firmware-acquisition F5,
        # applied registry-proposals lane): the 2025 S19 XP+ Hyd. FR single
        # (FR-1.27(251009-S19 XP+ Hyd.).bmu, header hash re-verified from
        # the held archive) rides THIS miner-type identity — Bitmain
        # services the 2025 update under the 2024 S21 Hyd identity.
        model="Antminer S21 Hyd (2024-05; 2025 S19 XP+ Hyd. image rides this identity)",
        kind="stock_subtype",
        artifact=(
            "research/firmware-archive/asicminingsupplies-backup/Bitmain/Antminer/SHA-256/"
            "Antminer-S21-Hydro/Antminer-S21-Hyd.-release-202405191051.bmu"
        ),
        artifact_sha256="66ee4e64a55c80ff026ec80b97c8ea4ae085f61845cecb9278b072dd276a1e69",
        source="2026-10-11-e15-miner-type-hash-preimages-re.md §3",
    ),
    MinerTypeIdentity(
        identity="zynq7007_HHB70XXX",
        miner_type_hash=0x7AC599F8D7CEF945,
        # Identity-sharing extended 2026-10-15 (F5): the 2026 S21e XP
        # Hyd. FR single (FR-1.56(260227-S21e XP Hyd.).bmu) also rides this
        # identity (per the acquisition decode; archive sha256-pinned in the
        # acquisition MANIFEST).
        model="Antminer S21 XP Hyd (2024-10; shares identity with U3S21EXPH and the 2026 S21e XP Hyd.)",
        kind="stock_subtype",
        artifact=(
            "research/firmware-archive/asicminingsupplies-backup/Bitmain/Antminer/SHA-256/"
            "Antminer-S21-XP-Hydro/Antminer-S21-XP-Hyd.-release-202410111643.bmu"
        ),
        artifact_sha256="383d57370af32ad207f4fe2d1bb01876ac75fad3bf013907f21455bc1cab645a",
        source="2026-10-11-e15-miner-type-hash-preimages-re.md §3",
    ),
    MinerTypeIdentity(
        identity="zynq7007_HHB426X2",
        miner_type_hash=0x87F69B0F58D00B6A,
        model="Antminer S19 Pro Hydro (2024-02)",
        kind="stock_subtype",
        artifact=(
            "research/firmware-archive/asicminingsupplies-backup/Bitmain/Antminer/SHA-256/"
            "Antminer-S19Pro-Hydro/Antminer-S19Pro-Hydro-release-202402021734.bmu"
        ),
        artifact_sha256="2d156e9ed226d716cbcc5a78d582f712ce8082e69bc05d3e0c33b2ac748d1977",
        source="2026-10-11-e15-miner-type-hash-preimages-re.md §3",
    ),
    MinerTypeIdentity(
        identity="zynq7007_HHB42XXX",
        miner_type_hash=0x10438F5907D89EB6,
        model="Antminer S19 Pro+ Hydro (2023-03)",
        kind="stock_subtype",
        artifact=(
            "research/firmware-archive/asicminingsupplies-backup/Bitmain/Antminer/SHA-256/"
            "Antminer-S19Pro+-Hydro/Antminer-S19Pro+-Hydro-release-202303081530.bmu"
        ),
        artifact_sha256="99a15af6b0f73b1a8bd8126b1dc85fc82e4ad4e9f915bdc21ed23d9c79086bd5",
        source="2026-10-11-e15-miner-type-hash-preimages-re.md §3",
    ),
    MinerTypeIdentity(
        identity="zynq7007_HHB56XXX",
        miner_type_hash=0x23A1979D981CF5C2,
        model="Antminer S19e XP Hyd (2024-06) / T19 Pro Hyd (2024-04) — shared family identity",
        kind="stock_subtype",
        artifact=(
            "research/firmware-archive/asicminingsupplies-backup/Bitmain/Antminer/SHA-256/"
            "Antminer-S19e-XP-Hyd/Antminer-S19e-XP-Hyd.-release-202406241812.bmu"
        ),
        artifact_sha256="bd930de795375aa442b9d26abc28ccbf5452ef8c8251fc55a03562ba9cd83c59",
        source="2026-10-11-e15-miner-type-hash-preimages-re.md §3",
    ),
    # --- merge inner rows (doc §3; BHB56 trio shared across
    #     S19 XP / S19j XP / S19k Pro 2024 merges) --------------------
    MinerTypeIdentity(
        identity="AMLCtrl_BHB56XXX",
        miner_type_hash=0xB0909B8BD8F36BFB,
        model="Merge inner: S19 XP / S19j XP / S19k Pro (AML)",
        kind="merge_inner",
        artifact="research/extractions/asicminingsupplies/s19k-pro-merge-20240409/merge-split/00_Antminer_S19k_Pro_AMLCtrl_BHB56XXX.bmu",
        artifact_sha256="fb14eda438e5d48deed684d1d501068cc71aad46ef21b4b31b5f56f631be767f",
        source="2026-10-11-e15-miner-type-hash-preimages-re.md §3",
    ),
    MinerTypeIdentity(
        identity="CVCtrl_BHB56XXX",
        miner_type_hash=0x0429C2DC209A8D70,
        model="Merge inner: S19 XP / S19j XP / S19k Pro (CV)",
        kind="merge_inner",
        artifact="research/extractions/asicminingsupplies/s19k-pro-merge-20240409/merge-split/02_Antminer_S19k_Pro_CVCtrl_BHB56XXX.bmu",
        artifact_sha256="11cd15833122028698c82d99807fe3f1ccd6ace5f14178fb8318b8235456cfaf",
        source="2026-10-11-e15-miner-type-hash-preimages-re.md §3",
    ),
    MinerTypeIdentity(
        identity="zynq7007_BHB56XXX",
        miner_type_hash=0x059D00A7D35BEB11,
        model="Merge inner: S19 XP / S19j XP / S19k Pro (Zynq)",
        kind="merge_inner",
        artifact="research/extractions/asicminingsupplies/s19k-pro-merge-20240409/merge-split/01_Antminer_S19k_Pro_zynq7007_BHB56XXX.bmu",
        artifact_sha256="d5a4d3773dcb547b995cf1bcfac68ebb86f653a674b43c3237b2a5abec21de46",
        source="2026-10-11-e15-miner-type-hash-preimages-re.md §3",
    ),
]

#: The known-UNRESOLVED header hashes. The S21Imm-AML stock single (doc
#: §4): 16,530,008 structured candidates were exhausted in the E15 lane
#: (house hash, valid <= 32 B); 42,452 device-oracle-hashed candidates in
#: the toolbox-oracle lane; and 24,041,746 candidates through the reversed
#: device hash family (2026-10-12 ghidra-quad lane) — the identity uses a
#: form outside the string-grammar space. Resolving it needs a readable
#: S21Imm-AML environment or an AMLSECU body decode (the image body is a
#: single opaque datafile component).
#:
#: Two 2025/2026-generation FR singles were BANKED here 2026-10-15
#: (firmware-acquisition F5, applied by the registry-proposals lane; header
#: hashes re-verified from the sha-pinned archives — see
#: internal development notes rows [s21xpimm]
#: and [s21jxph]). They are candidates for the resolved table once decoded
#: (the S23-runbook §4 candidate space); no candidate sweep has been run
#: for them yet.
UNRESOLVED_MINER_TYPE_HASHES: Dict[int, str] = {
    0x654F3A027F1C9D23: (
        "Antminer-S21Imm-AML-release-202408061155.bmu — preimage unresolved "
        "(16,530,008 house-hash + 42,452 oracle + 24,041,746 corrected-hash "
        "candidates exhausted; see doc §4)"
    ),
    0x54344A43AA187DDB: (
        "FR-1.38(251031-S21XP-Imm).bmu — preimage unresolved (banked "
        "2026-10-15, firmware-acquisition F5; the encrypted ANDROID!-carrier "
        "body is chip/topology-inconclusive per F6). Header hash re-verified "
        "from the archive (sha256 861bb50f..52a0)"
    ),
    0x24FF59AA8BC10D03: (
        "FR-1.31(260525-S21j XP Hyd.).bmu == FR-1.31(260525-S21 XP+ Hyd.).bmu "
        "(byte-identical rebadged pair, firmware-acquisition F4) — preimage "
        "unresolved (banked 2026-10-15, F5; header hash re-verified from the "
        "re-downloaded archive, sha256 eddcfde7..1a0d)"
    ),
}

_IDENTITY_BY_HASH: Dict[int, MinerTypeIdentity] = {
    row.miner_type_hash: row for row in RESOLVED_MINER_TYPE_IDENTITIES
}


# === Lookup helpers =================================================


def identity_for_header_hash(header_hash: int) -> Optional[MinerTypeIdentity]:
    """Reverse-lookup a resolved identity row by its 64-bit header hash.

    Returns ``None`` for unknown hashes (the caller should not guess).
    """
    return _IDENTITY_BY_HASH.get(header_hash)


def resolved_identity_strings() -> List[str]:
    """All resolved identity strings (sorted, deduplicated)."""
    return sorted({row.identity for row in RESOLVED_MINER_TYPE_IDENTITIES})


def verify_identity(identity: str, header_hash: int) -> bool:
    """True if the device hash of ``identity`` equals ``header_hash``.

    The naming law, hashed with :func:`city_hash64_bitmain` (the
    FileParser device family — identical to stock CityHash64 up to
    32 bytes, the reversed Bitmain branches beyond; oracle-verified
    P4 61/62 + P5 29/29, 2026-10-12 ghidra-quad lane). Long-form
    identity candidates are therefore checked with the hash the
    device actually gates on, not the stock library.
    """
    return city_hash64_bitmain(identity.encode("utf-8")) == header_hash


def identities_for_merge(container: BmuContainer) -> List[Dict[str, object]]:
    """Apply the merge-half derivation law to a parsed merge container.

    For every partition with a signed (0x2601) header, derive the identity
    from the partition (variant) name and check it against the inner
    single-BMU header hash. Returns one dict per such partition::

        {"index": int, "partition": str, "identity": str,
         "header_hash": int, "expected_hash": int, "match": bool}

    Note: trailing A/B bootloader copies carry shortened partition names
    (e.g. bare ``zynq7007``) while their payload — and therefore their
    header hash — is byte-identical to the family-named first copy; those
    rows report ``match=False`` legitimately. Content-equality with a
    matching sibling is the caller's check (see the toolbox tests).
    """
    rows: List[Dict[str, object]] = []
    for part in container.partitions:
        if part.part_size == 0 or part.signed_header is None:
            continue
        identity = derive_merge_inner_identity(part.variant_name)
        header_hash = part.signed_header.miner_type_hash
        expected = city_hash64_bitmain(identity.encode("utf-8"))
        rows.append(
            {
                "index": part.index,
                "partition": part.variant_name,
                "identity": identity,
                "header_hash": header_hash,
                "expected_hash": expected,
                "match": expected == header_hash,
            }
        )
    return rows


def identity_for_single_bmu(bmu: BmuSingleContainer) -> Optional[MinerTypeIdentity]:
    """Reverse-lookup a parsed single BMU in the resolved table.

    Returns the table row whose hash equals the header's
    ``miner_type_hash``, or ``None`` when the header hash is not in the
    table (unknown or one of :data:`UNRESOLVED_MINER_TYPE_HASHES`).
    """
    return _IDENTITY_BY_HASH.get(bmu.header.miner_type_hash)


def unresolved_reason_for_hash(header_hash: int) -> Optional[str]:
    """If ``header_hash`` is a known-UNRESOLVED hash, return why."""
    return UNRESOLVED_MINER_TYPE_HASHES.get(header_hash)


def describe_header_hash(header_hash: int) -> Dict[str, object]:
    """Best-effort human/JSON description of a single-BMU header hash.

    Distinguishes resolved (identity row present), unresolved (documented
    open), and unknown (not studied) hashes.
    """
    row = _IDENTITY_BY_HASH.get(header_hash)
    if row is not None:
        return {
            "status": "resolved",
            "identity": row.identity,
            "model": row.model,
            "kind": row.kind,
            "source": row.source,
        }
    reason = UNRESOLVED_MINER_TYPE_HASHES.get(header_hash)
    if reason is not None:
        return {"status": "unresolved", "detail": reason}
    return {"status": "unknown"}


__all__ = [
    "MinerTypeIdentity",
    "RESOLVED_MINER_TYPE_IDENTITIES",
    "UNRESOLVED_MINER_TYPE_HASHES",
    "derive_stock_subtype_identity",
    "derive_merge_inner_identity",
    "merge_inner_identity_matches",
    "identity_for_header_hash",
    "resolved_identity_strings",
    "verify_identity",
    "identities_for_merge",
    "identity_for_single_bmu",
    "unresolved_reason_for_hash",
    "describe_header_hash",
]
