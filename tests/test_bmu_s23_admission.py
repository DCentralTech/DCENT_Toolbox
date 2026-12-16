# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""End-to-end dry-run proof of the S23 admission harness.

These tests prove the admission pipeline end-to-end against SYNTHETIC
fixtures that follow the
corpus-manifest synthetic-fixture conventions (real parser, real hash
law, real gates) — green by construction, no live artifact, no qemu
execution needed (the oracle step degrades honestly on synthetic bytes).
Actual acquired S23 replays are covered separately in
``test_bmu_amlsecu_layout.py``; they do not borrow the synthetic identities.

Binding laws exercised here:
- the runbook MD5 contract refuses unpinned artifacts BEFORE parsing;
- the walk resolves carrier / identity / body-class from bytes only;
- the emitted registration diff is a DRAFT: the harness writes nothing
  except the operator-chosen draft path, ever.
"""

from __future__ import annotations

import hashlib
import json
import struct
import zlib
from pathlib import Path

import pytest

from dcent_toolbox.bmu.parser import (
    BMU_MAGIC,
    PARTITION_TABLE_OFFSET,
    PARTITION_TABLE_STRIDE,
    SINGLE_BMU_HEADER_LEN,
    SINGLE_BMU_MAGIC,
    city_hash64_bitmain,
)
from dcent_toolbox.bmu.s23_admission import (
    AcquisitionContractViolation,
    CARRIER_BY_PREFIX,
    S23AcquisitionTarget,
    admit,
    contract_target_for,
    main,
    read_android_header_facts,
    render_registration_diff_draft,
    s23_identity_candidate_space,
    walk_file,
)


# === Synthetic fixture builders (corpus-manifest conventions) =========


def _single_bmu_blob(
    components: list,
    *,
    identity: str = "AMLCtrl_H7HB70XXX",
    version: bytes = b"20260819",
) -> bytes:
    """Single-BMU image whose header obeys the real layout laws.

    Byte 1 is 0x01 so a nested copy presents the real signed-partition
    magic ``26 01`` (frontier §3.1: every observed single FR image starts
    ``26 01``); the parser itself only checks byte 0.
    """
    header = bytearray(SINGLE_BMU_HEADER_LEN)
    header[0] = SINGLE_BMU_MAGIC
    header[1] = 0x01
    header[2:10] = city_hash64_bitmain(identity.encode("utf-8")).to_bytes(
        8, "little"
    )
    bitmap = 0
    for type_id, _data in components:
        bitmap |= 1 << type_id
    header[11:13] = struct.pack(">H", bitmap)
    header[13:21] = version
    header[1304] = len(components)
    for index, (type_id, data) in enumerate(components):
        base = 1309 + index * 5
        header[base] = type_id
        header[base + 1 : base + 5] = struct.pack(">I", len(data))
    header[1360:1360 + 18] = b"s23-dryrun-fixture"

    payload = bytearray(header)
    for _type_id, data in components:
        payload.extend(data)
    for _index, _component in enumerate(components):
        payload.extend(bytes([0x40]) * 256)
    payload.extend(b"M" * 256)
    return bytes(payload)


_ZYNQ_SEVEN = [
    (0, b"BOOT" * 8),
    (1, b"DTB" * 5),
    (2, b"KERNEL" * 9),
    (3, b"ROOTFS" * 7),
    (4, b"UPDATE" * 6),
    (5, b"CRL" * 4),
    (6, b"BTM" * 3),
]


def _merge_bmu_blob(partitions: list, *, model: str = "Antminer S23 Hyd.") -> bytes:
    """Merge container (0xABABABAB) with one partition per entry.

    ``partitions``: list of ``(variant_name, nested_single_bytes)``.
    """
    data_start = 0x4000
    sizes = [len(nested) for _v, nested in partitions]
    total = data_start + sum(sizes)
    blob = bytearray(total)
    struct.pack_into("<I", blob, 0x00, BMU_MAGIC)
    struct.pack_into("<I", blob, 0x04, 0)
    struct.pack_into("<I", blob, 0x08, 0x24)
    struct.pack_into("<I", blob, 0x0C, len(partitions))
    struct.pack_into("<I", blob, 0x10, PARTITION_TABLE_STRIDE)
    struct.pack_into("<I", blob, 0x14, data_start)
    struct.pack_into("<I", blob, 0x18, 0)
    offset = data_start
    for index, (variant, nested) in enumerate(partitions):
        record = PARTITION_TABLE_OFFSET + index * PARTITION_TABLE_STRIDE
        blob[record] = len(b"update.bmu")
        blob[record + 0x04 : record + 0x04 + len(b"update.bmu")] = b"update.bmu"
        variant_bytes = variant.encode("ascii")
        model_bytes = model.encode("ascii")
        blob[record + 0x64 : record + 0x64 + len(variant_bytes)] = variant_bytes
        blob[record + 0x84 : record + 0x84 + len(model_bytes)] = model_bytes
        struct.pack_into("<I", blob, record + 0xA4, offset)
        struct.pack_into("<I", blob, record + 0xA8, len(nested))
        blob[offset : offset + len(nested)] = nested
        offset += len(nested)
    checksum = zlib.crc32(blob) & 0xFFFFFFFF
    struct.pack_into("<I", blob, 0x18, checksum)
    return bytes(blob)


def _android_boot_blob(
    *,
    kernel_size: int = 4096,
    ramdisk_size: int = 8192,
    second_size: int = 2048,
    kernel_addr: int = 0x01080000,
    ramdisk_addr: int = 0x01000000,
    page: int = 2048,
) -> bytes:
    """Synthetic ANDROID! v0 boot image carrying the AXG-class signature."""
    header = bytearray(page)
    header[0:8] = b"ANDROID!"
    struct.pack_into("<8I", header, 8, kernel_size, kernel_addr, ramdisk_size, ramdisk_addr, second_size, 0x0F000000, 0x00000100, page)
    # The AMLSECU raw stamp window (present in the held S21-generation
    # dialect; harmless for the lenient reader).
    header[0x400:0x408] = b"AMLSECU!"
    header[0x410:0x420] = b"2026081912345678"

    def _segment(size: int, fill: bytes) -> bytes:
        pad = (-size) % page
        return fill * (size // len(fill)) + b"\x00" * (size % len(fill)) + b"\x00" * pad

    return bytes(header) + _segment(kernel_size, b"K") + _segment(ramdisk_size, b"R") + _segment(second_size, b"S")


def _fixture_contract(path: Path, *, model: str = "ANTMINER S23 Hyd.", build: str = "20260819") -> S23AcquisitionTarget:
    """Contract row pinned to the synthetic fixture's OWN bytes.

    The production contract's md5s are unforgeable by design; tests pin
    a contract to their synthetic blob through the same gate.
    """
    blob = path.read_bytes()
    return S23AcquisitionTarget(
        model=model,
        filename=path.name,
        expected_bytes=len(blob),
        expected_md5=hashlib.md5(blob).hexdigest(),
        build_date=build,
        archives_id="synthetic-dryrun",
    )


# === 1. The contract gate =============================================


def test_contract_gate_refuses_tampered_file_before_parsing(tmp_path):
    """Wrong MD5 = STOP before any parse (runbook §2/§8)."""
    blob = _single_bmu_blob(_ZYNQ_SEVEN)
    path = tmp_path / "FR-0.1(260819-SYNTH).bmu"
    path.write_bytes(blob)
    contract = _fixture_contract(path)
    tampered = S23AcquisitionTarget(
        model=contract.model,
        filename=contract.filename,
        expected_bytes=contract.expected_bytes,
        expected_md5="0" * 32,
        build_date=contract.build_date,
        archives_id=contract.archives_id,
    )
    with pytest.raises(AcquisitionContractViolation, match="never parse a non-pinned artifact"):
        walk_file(path, tampered, workdir=tmp_path / "work")
    assert not (tmp_path / "work").exists()  # nothing was parsed or written


def test_contract_gate_refuses_wrong_size(tmp_path):
    path = tmp_path / "FR-0.1(260819-SYNTH).bmu"
    path.write_bytes(_single_bmu_blob(_ZYNQ_SEVEN))
    contract = _fixture_contract(path)
    wrong_size = S23AcquisitionTarget(
        model=contract.model,
        filename=contract.filename,
        expected_bytes=contract.expected_bytes + 1,
        expected_md5=contract.expected_md5,
        build_date=contract.build_date,
        archives_id=contract.archives_id,
    )
    with pytest.raises(AcquisitionContractViolation, match="size"):
        walk_file(path, wrong_size)


def test_production_contract_pins_the_two_runbook_files():
    """The real contract is exactly the runbook's two MD5s."""
    from dcent_toolbox.bmu.s23_admission import S23_ACQUISITION_CONTRACT

    assert [(t.filename, t.expected_md5, t.expected_bytes) for t in S23_ACQUISITION_CONTRACT] == [
        ("FR-1.29(260819-S23 Hyd.).bmu", "df3250902c09b4abf0422a5431a1678a", 17_218_560),
        ("FR-1.38(260817-U3S23H).bmu", "8f24f8d8b9a756bf5107e787d587fff2", 17_421_312),
    ]
    # The candidate space is the runbook §4 list verbatim.
    space = s23_identity_candidate_space()
    assert "AMLCtrl_H7HB70XXX" in space
    assert "zynq7007_U3S23H" in space
    assert "Antminer S23 Hyd." in space


# === 2. Single-image walks (the three body classes) ===================


def test_single_zynq_generation_walk(tmp_path):
    path = tmp_path / "FR-0.1(260819-SYNTH).bmu"
    path.write_bytes(_single_bmu_blob(_ZYNQ_SEVEN, identity="zynq7007_H7HB70XXX"))
    verdicts = walk_file(path, _fixture_contract(path), workdir=tmp_path / "work")
    assert len(verdicts) == 1
    v = verdicts[0]
    assert v.source == "top-level"
    assert v.body.body_class == "zynq-generation"
    assert v.size_law.startswith("PASS")
    assert v.file_count_law.startswith("PASS")
    assert v.firmware_version_join.startswith(
        "PASS — header firmware_version equals the expected build date (20260819"
    )
    assert list(v.identity.candidate_matches) == ["zynq7007_H7HB70XXX"]
    # Oracle: qemu-arm exists on this host, but the synthetic minerfs is
    # not a real ext2 — the derivation must degrade HONESTLY, never guess.
    assert v.oracle["status"] == "degraded"
    assert "parser-env derivation failed" in v.oracle["reason"]
    assert v.string_sweep.encrypted_body_scan_inconclusive is False
    # Signature chain (runbook §3 verify-bmu step): synthetic fixture —
    # fake PEM/sigs — recorded as failed, honestly, without blocking.
    assert v.signature_chain["scheme"] == "single_bmu"
    assert v.signature_chain["overall"] == "FAIL_SINGLE_BMU"
    assert v.signature_chain["chain_ok"] is False


def test_single_aml_android_walk(tmp_path):
    android = _android_boot_blob()
    path = tmp_path / "FR-0.1(260819-SYNTH).bmu"
    path.write_bytes(_single_bmu_blob([(9, android)], identity="AMLCtrl_H7HB70XXX"))
    verdicts = walk_file(path, _fixture_contract(path), workdir=tmp_path / "work")
    v = verdicts[0]
    assert v.body.body_class == "aml-android-boot"
    facts = v.body.android_facts
    assert facts.page_size == 2048
    assert facts.kernel_load_address == 0x01080000
    assert facts.ramdisk_load_address == 0x01000000
    assert facts.axg_class is True
    assert v.body.entropy_first_mib is not None and v.body.entropy_first_mib > 0
    # This old fixture has only the marker/timestamp, no record table.
    # Preserve the structural failure without turning it into a trusted layout.
    assert v.body.amlsecu_observation["status"] == "invalid"
    assert "record count" in v.body.amlsecu_observation["detail"]
    assert "BLOCKED" in v.body.partition_map_status
    # Honesty law: string absence in an encrypted body is inconclusive.
    assert v.string_sweep.encrypted_body_scan_inconclusive is True
    assert v.oracle["status"] == "degraded-by-design"
    assert list(v.identity.candidate_matches) == ["AMLCtrl_H7HB70XXX"]


def test_android_header_facts_rejects_non_axg_addresses():
    facts = read_android_header_facts(
        _android_boot_blob(kernel_addr=0x02000000, ramdisk_addr=0x02000000)
    )
    assert facts.axg_class is False  # recorded, not forced into the AXG class


def test_resolved_s23_identity_lands_its_carrier(tmp_path):
    """Round-4 S23-CLOSURE drift regression.

    A blob carrying the REAL resolved S23 identity (registered preimage
    AMLCtrl_H6HB83XXX, bmu/identity.py) must land its carrier: the resolved
    stems must be in the candidate space so the identity MATCHES, and the
    table identity must contribute a carrier source even if the candidate
    space ever lags the registered preimages again.
    """
    space = s23_identity_candidate_space()
    assert "AMLCtrl_H6HB83XXX" in space
    assert "AMLCtrl_H1HB83XXX" in space
    path = tmp_path / "FR-0.1(260819-SYNTH).bmu"
    path.write_bytes(_single_bmu_blob(_ZYNQ_SEVEN, identity="AMLCtrl_H6HB83XXX"))
    verdicts = walk_file(path, _fixture_contract(path), workdir=tmp_path / "work")
    v = verdicts[0]
    assert list(v.identity.candidate_matches) == ["AMLCtrl_H6HB83XXX"]
    assert v.identity.table_identity == "AMLCtrl_H6HB83XXX"
    assert v.carrier_sources().count("AMLCtrl_H6HB83XXX") >= 1
    verdict = admit(
        [(path, _fixture_contract(path))],
        workdir=tmp_path / "work2",
        generated="2026-11-04T12:00:00",
    )
    assert verdict.carriers_observed() == ["amlogic"]


def test_unknown_identity_is_recorded_not_guessed(tmp_path):
    path = tmp_path / "FR-0.1(260819-SYNTH).bmu"
    path.write_bytes(_single_bmu_blob(_ZYNQ_SEVEN, identity="BRANDNEW_CARRIER_X9"))
    verdicts = walk_file(path, _fixture_contract(path), workdir=tmp_path / "work")
    ident = verdicts[0].identity
    assert ident.candidate_matches == ()
    assert ident.table_status in ("unknown", "unresolved")
    assert "not from guesses" in ident.join_note


def test_bm1373_first_party_confirmation_sweep(tmp_path):
    """A readable env naming BM1373 is quoted verbatim (runbook §6.3)."""
    minerfs = b"/usr/bin/get_asic_name\x00" + b"case BM1373: new chip\x00" * 3
    components = [list(c) for c in _ZYNQ_SEVEN]
    components[3][1] = minerfs
    path = tmp_path / "FR-0.1(260819-SYNTH).bmu"
    path.write_bytes(_single_bmu_blob([tuple(c) for c in components]))
    verdicts = walk_file(path, _fixture_contract(path), workdir=tmp_path / "work")
    sweep = verdicts[0].string_sweep
    assert sweep.bm_series_hits == {"BM1373": 3}
    assert sweep.get_asic_name_present is True


# === 3. Merge-container walk (partition prefixes settle the carrier) ==


def test_merge_two_carrier_partitions_walk(tmp_path):
    aml_nested = _single_bmu_blob([(9, b"\x00" * 512)], identity="AMLCtrl_H7HB70XXX")
    cv_nested = _single_bmu_blob([(9, b"\x00" * 512)], identity="CVCtrl_H7HB70XXX")
    path = tmp_path / "FR-0.2(260819-SYNTH-MERGE).bmu"
    path.write_bytes(
        _merge_bmu_blob(
            [
                ("AMLCtrl_H7HB70XXX", aml_nested),
                ("CVCtrl_H7HB70XXX", cv_nested),
            ]
        )
    )
    verdicts = walk_file(path, _fixture_contract(path), workdir=tmp_path / "work")
    assert [v.source for v in verdicts] == [
        "merge-partition:AMLCtrl_H7HB70XXX",
        "merge-partition:CVCtrl_H7HB70XXX",
    ]
    for v in verdicts:
        # merge-identity law: identity == exact partition name — PASS
        assert "merge-identity law" in v.firmware_version_join
        assert "PASS (CityHash64(partition)" in v.firmware_version_join
    aggregate = admit(
        [(path, _fixture_contract(path))],
        workdir=tmp_path / "work",
        generated="2026-10-13T00:00:00",
    )
    assert aggregate.carriers_observed() == ["amlogic", "cvitek"]


def test_merge_partition_prefix_settles_carrier_even_on_identity_mismatch(tmp_path):
    """A/B shortened-copy precedent: the PREFIX is the platform answer.

    The trailing partition carries the shortened name ``AMLCtrl`` while
    its payload (a content-equal copy) still hashes the family-named
    identity — a legitimate law mismatch that must NOT lose the carrier.
    """
    family_nested = _single_bmu_blob(
        [(9, b"\x00" * 512)], identity="AMLCtrl_H7HB70XXX"
    )
    path = tmp_path / "FR-0.2(260819-SYNTH-MERGE).bmu"
    path.write_bytes(
        _merge_bmu_blob(
            [
                ("AMLCtrl_H7HB70XXX", family_nested),
                ("AMLCtrl", family_nested),
            ]
        )
    )
    aggregate = admit(
        [(path, _fixture_contract(path))],
        workdir=tmp_path / "work",
        generated="2026-10-13T00:00:00",
    )
    assert aggregate.carriers_observed() == ["amlogic"]
    mismatched = [
        v for v in aggregate.files if v.source == "merge-partition:AMLCtrl"
    ]
    assert len(mismatched) == 1
    assert "MISMATCH" in mismatched[0].firmware_version_join


# === 4. The generated registration draft ==============================


def _dry_run_verdict(tmp_path):
    aml_android = _single_bmu_blob(
        [(9, _android_boot_blob())], identity="AMLCtrl_H7HB70XXX", version=b"20260819"
    )
    s23 = tmp_path / "FR-1.29(260819-S23 Hyd.).bmu"
    s23.write_bytes(aml_android)
    u3_nested = _single_bmu_blob([(9, b"\x00" * 512)], identity="CVCtrl_U3S23H")
    u3 = tmp_path / "FR-1.38(260817-U3S23H).bmu"
    u3.write_bytes(_merge_bmu_blob([("CVCtrl_U3S23H", u3_nested)], model="Antminer U3S23H"))
    return admit(
        [
            (s23, _fixture_contract(s23)),
            (u3, _fixture_contract(u3, model="ANTMINER U3S23H", build="20260817")),
        ],
        workdir=tmp_path / "work",
        generated="2026-10-13T12:00:00",
    )


def test_draft_covers_both_files_both_carriers_and_every_law(tmp_path):
    verdict = _dry_run_verdict(tmp_path)
    assert verdict.carriers_observed() == ["amlogic", "cvitek"]
    draft = render_registration_diff_draft(verdict)
    assert draft.startswith("# S23 REGISTRATION DIFF DRAFT — GENERATED ARTIFACT — *NOT APPLIED*")
    assert "Generated: 2026-10-13T12:00:00" in draft
    # Integrity table pins both files with their contract md5s + sha256s.
    assert "df325090" not in draft  # synthetic contract, not the real pin
    for fv in verdict.files:
        if fv.integrity:
            assert fv.integrity.md5 in draft
            assert fv.integrity.sha256 in draft
    # Carrier outcomes: one block per observed carrier + product.
    assert "#### Outcome: amlogic carrier — S23 Hyd." in draft
    assert "#### Outcome: cvitek carrier — U3S23H" in draft
    assert '"amlogic-s23"' in draft
    assert '"cv1835-u3s23h"' in draft
    assert "S23Hyd|amlogic-s23|aarch64|RUNTIME-DISCOVERED|0|0|amlogic|single-image|NOT-IMPLEMENTED" in draft
    assert "U3S23H|cv1835-u3s23h|aarch64|RUNTIME-DISCOVERED|0|0|cvitek|evidence-only|NOT-IMPLEMENTED" in draft
    # The 69-row playbook pin checklist + C1 + projections.
    assert "## Pin-movement checklist" in draft
    assert "board_desc.rs" in draft and "test_skus_conf_valid.sh" in draft
    assert "vendor_origin.py" in draft and "_PRETTY_OVERRIDES" in draft
    assert "`artifact_producers.json` stays byte-identical" in draft
    # Signature-chain verdict rides in the per-image facts.
    assert "signature chain (verify-bmu)" in draft
    assert "## Projections to regenerate" in draft
    assert "catalog-completeness-sweep.md" in draft
    # Atlas consequence lines name the atlas rows.
    assert "amlogic-bhb68-s21" in draft
    assert "cvitek-cv1835-cvctrl" in draft
    # Chip honesty: stays RUNTIME-DISCOVERED, BM1373 named as presumption.
    assert "BM1373 public-presumption UNVERIFIED" in draft


def test_draft_is_deterministic(tmp_path):
    a = render_registration_diff_draft(_dry_run_verdict(tmp_path))
    b = render_registration_diff_draft(_dry_run_verdict(tmp_path))
    assert a == b


def test_draft_refuses_to_register_when_no_carrier_lands(tmp_path):
    path = tmp_path / "FR-0.1(260819-SYNTH).bmu"
    path.write_bytes(_single_bmu_blob([(9, b"\x00" * 512)], identity="BRANDNEW_X1"))
    verdict = admit(
        [(path, _fixture_contract(path))],
        workdir=tmp_path / "work",
        generated="2026-10-13T12:00:00",
    )
    assert verdict.carriers_observed() == []
    draft = render_registration_diff_draft(verdict)
    assert "do NOT register yet" in draft
    assert "#### Outcome:" not in draft


def test_harness_never_writes_registration_files(tmp_path):
    """NO REGISTRATION WITHOUT EVIDENCE, enforced behaviorally: the only
    tree the harness touches is the scratch workdir (and the draft only
    when the operator passes an explicit path via main())."""
    verdict = _dry_run_verdict(tmp_path)
    render_registration_diff_draft(verdict)
    workdir = tmp_path / "work"
    allowed_root = workdir.resolve()
    for p in tmp_path.rglob("*"):
        if p.resolve() != allowed_root and allowed_root not in p.resolve().parents:
            # Files created outside the workdir must be exactly the two
            # synthetic fixtures this test itself wrote.
            assert p.name.startswith("FR-")
    assert not list(tmp_path.rglob("*.rs"))
    assert not list(tmp_path.rglob("skus.conf"))


# === 5. CLI surface ====================================================


def test_cli_refuses_unknown_filename(tmp_path, capsys):
    path = tmp_path / "some-other-file.bmu"
    path.write_bytes(b"\x00" * 32)
    assert main([str(path)]) == 2
    assert "not in the S23 acquisition contract" in capsys.readouterr().err


def test_cli_contract_gate_is_real_end_to_end(tmp_path, capsys):
    """A synthetic file wearing the REAL contract filename is refused —
    the production MD5s are unforgeable by construction. The file is
    padded to the exact contract size so the MD5 gate (not the size
    gate) is the one that fires."""
    path = tmp_path / "FR-1.29(260819-S23 Hyd.).bmu"
    blob = _single_bmu_blob([(9, b"\x00" * 512)])
    from dcent_toolbox.bmu.s23_admission import S23_ACQUISITION_CONTRACT

    real = S23_ACQUISITION_CONTRACT[0]
    path.write_bytes(blob + b"\x00" * (real.expected_bytes - len(blob)))
    assert path.stat().st_size == real.expected_bytes
    assert contract_target_for(path) is not None
    # stale workdir from an earlier run would mask the no-touch proof
    import shutil as _shutil

    _shutil.rmtree(tmp_path / "w", ignore_errors=True)
    assert main([str(path), "--workdir", str(tmp_path / "w")]) == 10
    err = capsys.readouterr().err
    assert "CONTRACT VIOLATION — STOP" in err
    assert "df3250902c09b4abf0422a5431a1678a" in err
    assert not (tmp_path / "w").exists()


def test_cli_json_verdict_shape(tmp_path, capsys):
    """Positive CLI path via the library seam: verdict JSON is valid and
    declares zero registration authority."""
    from dcent_toolbox.bmu.s23_admission import S23_ACQUISITION_CONTRACT

    aml_android = _single_bmu_blob(
        [(9, _android_boot_blob())], identity="AMLCtrl_H7HB70XXX"
    )
    path = tmp_path / "FR-1.29(260819-S23 Hyd.).bmu"
    path.write_bytes(aml_android)
    real = S23_ACQUISITION_CONTRACT[0]
    seam = S23AcquisitionTarget(
        model=real.model,
        filename=real.filename,
        expected_bytes=len(aml_android),
        expected_md5=hashlib.md5(aml_android).hexdigest(),
        build_date=real.build_date,
        archives_id=real.archives_id,
    )
    verdict = admit(
        [(path, seam)],
        workdir=tmp_path / "work",
        generated="2026-10-13T12:00:00",
    )
    data = json.loads(json.dumps(verdict.to_dict()))
    assert data["kind"] == "s23_admission_verdict"
    assert data["registration_authority"] is False
    assert data["device_contact"] == "none"
    assert data["carriers_observed"] == ["amlogic"]
    file0 = data["files"][0]
    assert file0["model"] == "ANTMINER S23 Hyd."
    assert file0["body"]["body_class"] == "aml-android-boot"
    assert file0["body"]["android"]["axg_class"] is True
    assert file0["oracle"]["status"] == "degraded-by-design"


def test_carrier_table_names_only_known_board_families():
    """The draft's Rust snippets only name enum variants that exist."""
    assert set(CARRIER_BY_PREFIX) == {"AMLCtrl_", "CVCtrl_", "zynq7007_"}
    for meta in CARRIER_BY_PREFIX.values():
        assert meta["board_desc_family"] in {
            "BoardFamily::Amlogic",
            "BoardFamily::Cvitek",
            "BoardFamily::Zynq",
        }
        assert meta["enablement"] in {
            "AMLOGIC_RUNTIME_ONLY_ENABLEMENT",
            "CV1835_EVIDENCE_ONLY_ENABLEMENT",
            "ZYNQ_RUNTIME_ONLY_ENABLEMENT",
        }
