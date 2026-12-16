# ===========================================================================
# Braiins OS 26.10 twelve-partition Zynq geometry — RECOGNITION tests
# (braiins-geom-s23, desk-only).
#
# The recognition module (core/braiins_2610_layout.py) is the admission seam:
# it recognizes the exact declared twelve-row map WITHOUT authorizing any
# install (install_route_status is always DESIGN_ONLY). These tests pin:
#   - exact-12 recognition with the correct never-write set (mtd7 stock1,
#     mtd8 antminer_configs) and both env regions,
#   - distinct layouts stay distinct (10-row S9 BraiinsOS / 10-row AM2
#     dual-UBI / 8-row stock8 pre-install are NOT the 26.10 map),
#   - the stock8 PRE-install hash twin-pin (7aca7b8a…),
#   - the DESIGN_ONLY refusal record naming the missing evidence classes,
#   - round-trip with the PARTITION_MAP.md §2-declared absolute offsets,
#   - the refusal-message wiring (a real 26.10 unit refused by the S9 stock
#     path is NAMED and pointed at the design doc — still refused).
#
# All /proc/mtd fixtures are synthetic projections of installer text
# (PARTITION_MAP.md §2); no live unit was contacted.
# ===========================================================================

import hashlib
import json

import pytest

from dcent_toolbox.core import braiins_2610_layout as b2610
from dcent_toolbox.core.braiins_2610_layout import (
    Braiins2610LayoutError,
    is_braiins_2610_map,
    parse_proc_mtd,
    recognize_braiins_2610,
    synthetic_proc_mtd,
)
from dcent_toolbox.core.stock_installer import (
    StockPartitionMapError,
    validate_s9_braiins_partition_map,
)

# Independent literal of the declared twelve-row map (PARTITION_MAP.md §2 —
# same projection as tests/test_stock_installer_verify.BRAIINS_26_10_12ROW_MTD;
# deliberately not derived from the module constants).
BRAIINS_26_10_12ROW_MTD = (
    'dev:    size   erasesize  name\n'
    'mtd0: 00800000 00020000 "boot"\n'
    'mtd1: 00c00000 00020000 "boot-failover"\n'
    'mtd2: 00200000 00020000 "fpga1"\n'
    'mtd3: 00200000 00020000 "fpga2"\n'
    'mtd4: 00080000 00020000 "uboot_env"\n'
    'mtd5: 00080000 00020000 "miner_cfg"\n'
    'mtd6: 00f00000 00020000 "uboot"\n'
    'mtd7: 02000000 00020000 "stock1"\n'
    'mtd8: 00800000 00020000 "antminer_configs"\n'
    'mtd9: 02000000 00020000 "stock2"\n'
    'mtd10: 05400000 00020000 "system"\n'
    'mtd11: 03c00000 00020000 "overlay"\n'
)

S9_BRAIINS_10ROW_MTD = (
    'dev:    size   erasesize  name\n'
    'mtd0: 00080000 00020000 "boot"\n'
    'mtd1: 00280000 00020000 "uboot"\n'
    'mtd2: 00200000 00020000 "fpga1"\n'
    'mtd3: 00200000 00020000 "fpga2"\n'
    'mtd4: 00080000 00020000 "uboot_env"\n'
    'mtd5: 00080000 00020000 "miner_cfg"\n'
    'mtd6: 01600000 00020000 "recovery"\n'
    'mtd7: 05f00000 00020000 "firmware1"\n'
    'mtd8: 05f00000 00020000 "firmware2"\n'
    'mtd9: 02400000 00020000 "factory"\n'
)

AM2_DUAL_UBI_10ROW_MTD = (
    'dev:    size   erasesize  name\n'
    'mtd0: 00800000 00020000 "boot"\n'
    'mtd1: 00c00000 00020000 "boot-failover"\n'
    'mtd2: 00200000 00020000 "fpga1"\n'
    'mtd3: 00200000 00020000 "fpga2"\n'
    'mtd4: 00080000 00020000 "uboot_env"\n'
    'mtd5: 00080000 00020000 "miner_cfg"\n'
    'mtd6: 05700000 00020000 "recovery"\n'
    'mtd7: 03900000 00020000 "firmware1"\n'
    'mtd8: 03900000 00020000 "firmware2"\n'
    'mtd9: 01e00000 00020000 "factory"\n'
)


def _stock8_preinstall_mtd() -> str:
    """The 8-row stock map synthesized exactly like am2_stock_recovery does."""
    from dcent_toolbox.core.am2_stock_recovery import PARTITIONS

    rows = "".join(
        f'mtd{i}: {size:08x} 00020000 "{name}"\n'
        for i, (name, size) in enumerate(PARTITIONS)
    )
    return "dev:    size   erasesize  name\n" + rows


# ── exact-12 recognition ────────────────────────────────────────────────────


def test_exact_12_row_map_is_recognized_with_correct_never_write_set():
    layout = recognize_braiins_2610(BRAIINS_26_10_12ROW_MTD)

    assert layout.layout_id == b2610.LAYOUT_ID
    assert len(layout.rows) == 12
    assert [p.name for p in layout.rows] == [
        "boot", "boot-failover", "fpga1", "fpga2", "uboot_env", "miner_cfg",
        "uboot", "stock1", "antminer_configs", "stock2", "system", "overlay",
    ]
    # Never-write set is EXACTLY mtd7 stock1 + mtd8 antminer_configs.
    assert [(p.mtd_name, p.name, p.device) for p in layout.never_write] == [
        ("mtd7", "stock1", "/dev/mtd7"),
        ("mtd8", "antminer_configs", "/dev/mtd8"),
    ]
    assert b2610.NEVER_WRITE_DEVICES == ("/dev/mtd7", "/dev/mtd8")


def test_exact_12_row_map_recognition_covers_both_env_regions():
    layout = recognize_braiins_2610(BRAIINS_26_10_12ROW_MTD)
    regions = {r.name: r for r in layout.env_regions}

    assert set(regions) == {"uboot_env", "miner_cfg"}
    uboot_env = regions["uboot_env"]
    assert (uboot_env.mtd_index, uboot_env.device) == (4, "/dev/mtd4")
    assert uboot_env.primary_offset == 0x1800000
    assert uboot_env.redundant_offset == 0x1820000
    assert uboot_env.copy_size == 0x20000  # 128 KiB per copy (BOS_ENV_SIZE)
    miner_cfg = regions["miner_cfg"]
    assert (miner_cfg.mtd_index, miner_cfg.device) == (5, "/dev/mtd5")
    assert miner_cfg.primary_offset == 0x1880000
    assert miner_cfg.redundant_offset == 0x18A0000
    assert miner_cfg.copy_size == 0x20000


def test_synthetic_proc_mtd_round_trips_through_recognition():
    # The canonical text synthesized from the constants IS the recognized map
    # and is byte-equal to the independent §2 literal.
    synthetic = synthetic_proc_mtd()
    assert synthetic == BRAIINS_26_10_12ROW_MTD
    layout = recognize_braiins_2610(synthetic)
    assert layout.layout_id == b2610.LAYOUT_ID
    assert layout.proc_mtd_sha256 == hashlib.sha256(
        synthetic.encode("ascii")
    ).hexdigest()


# ── distinct layouts stay distinct ──────────────────────────────────────────


def test_10_row_s9_braiins_map_is_not_recognized_as_2610():
    with pytest.raises(Braiins2610LayoutError) as excinfo:
        recognize_braiins_2610(S9_BRAIINS_10ROW_MTD)
    assert "not the declared Braiins 26.10 twelve-partition layout" in str(excinfo.value)
    assert is_braiins_2610_map(S9_BRAIINS_10ROW_MTD) is False


def test_10_row_am2_dual_ubi_map_is_not_recognized_as_2610():
    with pytest.raises(Braiins2610LayoutError):
        recognize_braiins_2610(AM2_DUAL_UBI_10ROW_MTD)
    assert is_braiins_2610_map(AM2_DUAL_UBI_10ROW_MTD) is False


def test_stock8_preinstall_map_is_not_recognized_as_post_install_2610():
    stock8 = _stock8_preinstall_mtd()
    with pytest.raises(Braiins2610LayoutError):
        recognize_braiins_2610(stock8)
    assert is_braiins_2610_map(stock8) is False


@pytest.mark.parametrize(
    "mtd_text",
    [
        pytest.param(
            "\n".join(BRAIINS_26_10_12ROW_MTD.splitlines()[:-1]) + "\n",
            id="11-rows-missing-overlay"),
        pytest.param(
            BRAIINS_26_10_12ROW_MTD.rstrip("\n")
            + '\nmtd12: 00800000 00020000 "extra"\n',
            id="13-rows-one-extra"),
        pytest.param(
            BRAIINS_26_10_12ROW_MTD.replace("02000000", "01f00000", 1),
            id="wrong-stock1-size"),
        pytest.param(
            BRAIINS_26_10_12ROW_MTD.replace("00020000", "00040000"),
            id="wrong-erasesize-every-row"),
        pytest.param("", id="empty"),
        pytest.param("not a partition map\n", id="garbage"),
        pytest.param('mtd0: 00080000 00020000 boot\n', id="unquoted-name"),
    ],
)
def test_off_by_one_drift_and_garbage_are_refused(mtd_text):
    with pytest.raises(Braiins2610LayoutError):
        recognize_braiins_2610(mtd_text)
    assert is_braiins_2610_map(mtd_text) is False


def test_parse_proc_mtd_uses_the_shared_strict_row_grammar():
    rows = parse_proc_mtd(BRAIINS_26_10_12ROW_MTD)
    assert rows[0] == (0, "boot", 0x00800000, 0x20000)
    assert rows[7] == (7, "stock1", 0x02000000, 0x20000)
    assert rows[11] == (11, "overlay", 0x03C00000, 0x20000)
    with pytest.raises(ValueError):
        parse_proc_mtd("mtd0: 00080000 00020000 \"boot\" extra\n")


# ── stock8 PRE-install hash twin-pin ─────────────────────────────────────────


def test_stock8_preinstall_hash_twin_pin():
    from dcent_toolbox.core import am2_stock_recovery

    # The module's PRE-install constant, our stock8 model's gate hash, and the
    # synthesized stock8 /proc/mtd bytes all agree — the 26.10 transitional
    # installer and our stock8 executor pin the same PRE-install state.
    expected = "7aca7b8ac3114fd261b219c9b454025bd2e28fc786280f4eb146f27550facb93"
    assert b2610.STOCK8_PREINSTALL_PROC_MTD_SHA256 == expected
    assert am2_stock_recovery.PROC_MTD_SHA256 == expected
    assert hashlib.sha256(am2_stock_recovery.PROC_MTD).hexdigest() == expected
    assert hashlib.sha256(
        _stock8_preinstall_mtd().encode("ascii")
    ).hexdigest() == expected


def test_recognition_record_carries_the_preinstall_state():
    record = recognize_braiins_2610(BRAIINS_26_10_12ROW_MTD).to_record()
    assert record["preinstall_state"] == {
        "layout_id": "am2-stock-8part",
        "proc_mtd_sha256": b2610.STOCK8_PREINSTALL_PROC_MTD_SHA256,
    }


# ── DESIGN_ONLY refusal record ──────────────────────────────────────────────


def test_recognition_record_is_design_only_and_names_evidence_classes():
    layout = recognize_braiins_2610(BRAIINS_26_10_12ROW_MTD)

    assert layout.install_route_status == "DESIGN_ONLY"
    assert layout.install_route_status == b2610.INSTALL_ROUTE_STATUS
    assert list(layout.missing_evidence_classes) == list(
        b2610.MISSING_EVIDENCE_CLASSES
    )
    assert b2610.MISSING_EVIDENCE_CLASSES == (
        "live_proc_mtd_from_2610_unit",
        "detached_signature_verification",
        "antminer_configs_migration_rehearsal",
        "bootloader_rollback_recovery_proof",
    )
    # The refusal names every missing evidence class and the design doc.
    for evidence_class in layout.missing_evidence_classes:
        assert evidence_class in layout.refusal
    assert "DESIGN_ONLY" in layout.refusal
    assert b2610.DESIGN_DOC in layout.refusal
    assert "never-write" in layout.refusal


def test_recognition_record_serializes_with_observed_map():
    record = recognize_braiins_2610(BRAIINS_26_10_12ROW_MTD).to_record()

    assert record["schema"] == b2610.SCHEMA
    assert record["install_route_status"] == "DESIGN_ONLY"
    assert record["layout_id"] == b2610.LAYOUT_ID
    assert len(record["observed_map"]) == 12
    assert record["observed_map"][7] == {
        "mtd": "mtd7", "device": "/dev/mtd7", "name": "stock1",
        "size": 32 * 1024**2, "erasesize": 0x20000,
        "base": 0x2800000, "end": 0x4800000,
    }
    assert [row["name"] for row in record["never_write"]] == [
        "stock1", "antminer_configs",
    ]
    assert [region["name"] for region in record["env_regions"]] == [
        "uboot_env", "miner_cfg",
    ]
    # JSON-serializable end to end.
    json.dumps(record)


# ── round-trip with the PARTITION_MAP.md §2-declared offsets ────────────────


def test_declared_offsets_round_trip_partition_map_section_2():
    """Every recognized row carries the exact §2 anchored absolute extent."""
    layout = recognize_braiins_2610(BRAIINS_26_10_12ROW_MTD)
    declared = [
        ("boot", 0x0000000, 0x0800000),
        ("boot-failover", 0x0800000, 0x1400000),
        ("fpga1", 0x1400000, 0x1600000),
        ("fpga2", 0x1600000, 0x1800000),
        ("uboot_env", 0x1800000, 0x1880000),
        ("miner_cfg", 0x1880000, 0x1900000),
        ("uboot", 0x1900000, 0x2800000),
        ("stock1", 0x2800000, 0x4800000),
        ("antminer_configs", 0x4800000, 0x5000000),
        ("stock2", 0x5000000, 0x7000000),
        ("system", 0x7000000, 0xC400000),
        ("overlay", 0xC400000, 0x10000000),
    ]
    observed = [(p.name, p.base, p.end) for p in layout.rows]
    assert observed == declared


def test_declared_layout_is_contiguous_and_totals_the_256mib_chip():
    layout = recognize_braiins_2610(BRAIINS_26_10_12ROW_MTD)

    assert layout.rows[0].base == 0
    for previous, current in zip(layout.rows, layout.rows[1:]):
        assert current.base == previous.end  # contiguous, no gaps
    assert layout.rows[-1].end == 0x10000000 == b2610.BRAIINS_2610_NAND_SIZE
    assert sum(p.size for p in layout.rows) == 256 * 1024**2
    assert all(p.erasesize == 0x20000 for p in layout.rows)
    assert b2610.BRAIINS_2610_PARTITION_BASES[0][1] == 0


# ── refusal-message wiring (recognition named, still refused) ────────────────


def test_s9_stock_gate_names_the_recognized_2610_layout_in_its_refusal():
    """A real 26.10 unit refused by the S9 stock path gets the recognized
    layout named and a pointer to the design doc — and is STILL refused."""
    with pytest.raises(StockPartitionMapError) as excinfo:
        validate_s9_braiins_partition_map(BRAIINS_26_10_12ROW_MTD)

    message = str(excinfo.value)
    # Recognition seam: the refusal names the layout and the design doc.
    assert b2610.LAYOUT_ID in message
    assert "DESIGN_ONLY" in message
    assert "INSTALL_ROUTE_DESIGN.md" in message
    # The refusal itself is unchanged in substance: fail-closed, named regions.
    assert "12 rows" in message
    assert "mtd7='stock1'" in message
    assert "mtd8='antminer_configs'" in message
    assert "not the S9 BraiinsOS 10-partition layout" in message


def test_s9_stock_gate_does_not_claim_2610_recognition_for_other_maps():
    """Only the exact twelve-row map gets the recognized-layout pointer — the
    AM2 dual-UBI refusal (and any other geometry) must not name it."""
    with pytest.raises(StockPartitionMapError) as excinfo:
        validate_s9_braiins_partition_map(AM2_DUAL_UBI_10ROW_MTD)
    message = str(excinfo.value)
    assert b2610.LAYOUT_ID not in message
    assert "INSTALL_ROUTE_DESIGN.md" not in message


def test_stage1_stock_phase2_refusal_points_at_the_design_doc():
    """The on-miner STOCK_PHASE2 belt names the design doc in its refusal."""
    from dcent_toolbox.core.s9_carrier_staging import CarrierWorkspace
    from dcent_toolbox.core.stage1_builder import InstallMethod, build_stage1
    from dcent_toolbox.core.uboot_env import S9_FIRST_INSTALL_RECOVERY_FIT_SHA256, S9_PARTITION_RECOVERY

    script = build_stage1(
        method=InstallMethod.STOCK_PHASE2,
        rootfs_sha256="a" * 64,
        kernel_sha256="b" * 64,
        env_sha256="c" * 64,
        install_intent_sha256="d" * 64,
        has_kernel=True,
        has_uboot_env=True,
        has_install_intent=True,
        board_family="am1",
        env_source={"fixture": "original"},
        env_updates={"dcent_s9_first_install_recovery": S9_PARTITION_RECOVERY,
                     "dcent_s9_recovery_fit_expected_sha256": S9_FIRST_INSTALL_RECOVERY_FIT_SHA256},
        nand_tool_sha256="e" * 64,
        carrier_workspace=CarrierWorkspace("a" * 32, 13, 100, 101, 102, 103,
                                           "01234567-89ab-cdef-0123-456789abcdef"),
    )
    assert "INSTALL_ROUTE_DESIGN.md" in script
    assert "stock1" in script
    assert "antminer_configs" in script
    assert "Braiins recovery to revert to stock" in script
