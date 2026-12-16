"""CV1835 persistent-overlay install rail — desk tests (wave 1).

Proves: per-cell admission (registered cell plans; unregistered facts
rows refuse; unknown keys refuse), the plan law (backup before write,
readback after, p3-only, execution denied), and the offline twin
(merge lands with the S78 entry, backup roundtrip restores stock
byte-exactly, injected read/write corruption trips the guards).
"""

from __future__ import annotations

import gzip
import hashlib

import pytest

from dcent_toolbox.core.cv1835_overlay_install import (
    CV1835_INSTALL_TARGETS,
    MINERFS_PARTITION_CAPACITY_BYTES,
    Cv1835InstallPlanError,
    plan_cv1835_overlay_install,
    rehearse_cv1835_overlay_install,
)
from dcent_toolbox.core.cv_overlay_package import MINERFS_STARTUP_ENTRY


def _newc_entry(name: bytes, mode: int, body: bytes, inode: int) -> bytes:
    fields = (inode, mode, 0, 0, 1, 0, len(body), 0, 0, 0, 0, len(name) + 1, 0)
    record = bytearray(b"070701")
    record.extend(b"".join(f"{v:08x}".encode() for v in fields))
    record.extend(name + b"\0")
    record.extend(b"\0" * (-len(record) % 4))
    record.extend(body)
    record.extend(b"\0" * (-len(record) % 4))
    return bytes(record)


def _stock_minerfs_gz() -> bytes:
    """A synthetic stock p3 image: one gzip member with a stock /init."""
    archive = bytearray()
    archive.extend(_newc_entry(b"init", 0o100755, b"#!/bin/sh\nstock-init\n", 1))
    archive.extend(_newc_entry(b"etc", 0o040755, b"", 2))
    archive.extend(_newc_entry(b"TRAILER!!!", 0, b"", 3))
    archive.extend(b"\0" * (-len(archive) % 512))
    member = gzip.compress(bytes(archive), compresslevel=9, mtime=0)
    # pad to a plausible on-device length inside the 32 MiB window
    return member + b"\0" * (4096 - len(member) % 4096)


def _device_with(image: bytes) -> bytearray:
    device = bytearray(MINERFS_PARTITION_CAPACITY_BYTES)
    device[: len(image)] = image
    return device


def test_registered_cell_plans_and_execution_stays_denied():
    stock = _stock_minerfs_gz()
    plan = plan_cv1835_overlay_install("cv1835-s19jpro", stock)
    assert plan.facts.board_target == "cv1835-s19jpro"
    assert plan.manifest["authorizes_execution"] is False
    assert plan.manifest["authorizes_device_write"] is False
    assert plan.manifest["device_write_performed"] is False
    assert "promotion gate" in plan.manifest["install_denied_reason"]
    kinds = [step.kind for step in plan.steps]
    # The safety order is load-bearing: verify BEFORE any write, write
    # BEFORE readback, backup BEFORE write.
    assert kinds.index("verify_sha256") < kinds.index("backup") < kinds.index("write") < kinds.index("readback")
    # p3 only — no step touches another partition node.
    assert {step.device for step in plan.steps} == {"/dev/mmcblk0p3"}
    # Stock first member is preserved byte-exactly by the merged image.
    assert plan.manifest["first_member_preserved_exactly"] is True


def test_unregistered_facts_rows_refuse_planning():
    stock = _stock_minerfs_gz()
    for key, facts in CV1835_INSTALL_TARGETS.items():
        if facts.board_target:
            continue
        with pytest.raises(Cv1835InstallPlanError, match="evidence-only facts row"):
            plan_cv1835_overlay_install(key, stock)


def test_s19kpro_cell_plans_since_its_row_landed():
    # CV rail wave 2 (2026-11-05): cv1835-s19kpro is registered — the
    # ground-truth donor model's cell now plans like s19jpro's.
    stock = _stock_minerfs_gz()
    plan = plan_cv1835_overlay_install("cv1835-s19kpro", stock)
    assert plan.facts.board_target == "cv1835-s19kpro"
    assert plan.manifest["authorizes_execution"] is False


def test_wave_2b_cells_plan_since_their_rows_landed():
    # CV rail wave 2b: all five CV cells now author (execution still denied).
    stock = _stock_minerfs_gz()
    for key in ("cv1835-s19xp", "cv1835-t21", "cv1835-s21plus-hydro"):
        plan = plan_cv1835_overlay_install(key, stock)
        assert plan.facts.board_target == key, key
        assert plan.manifest["authorizes_execution"] is False, key


def test_unknown_target_refuses_without_alias():
    with pytest.raises(Cv1835InstallPlanError, match="never a silent alias"):
        plan_cv1835_overlay_install("cv1835-s19j", _stock_minerfs_gz())


def test_rehearsal_merge_lands_and_revert_restores_stock():
    stock = _stock_minerfs_gz()
    plan = plan_cv1835_overlay_install("cv1835-s19jpro", stock)
    merged = _merged_from_plan(plan)
    device = _device_with(stock)
    result = rehearse_cv1835_overlay_install(plan, device, merged)
    assert result["install_completed"] is True
    assert result["merged_landed"] is True
    assert result["startup_entry_present_in_written"] is True
    assert result["revert_completed"] is True
    assert bytes(device)[: len(stock)] == stock  # byte-exact restore
    assert result["authorizes_execution"] is False


@pytest.mark.parametrize("compact", [True, False])
def test_revert_removes_appended_startup_and_restores_entire_partition(compact):
    from dcent_toolbox.core.cv1835_overlay_install import _startup_entry_present
    from dcent_toolbox.core.cv_overlay_package import build_cv_minerfs_startup_payload

    stock = _stock_minerfs_gz()
    if compact:
        stock = gzip.compress(gzip.decompress(stock), mtime=0)
    plan = plan_cv1835_overlay_install("cv1835-s19jpro", stock)
    merged = build_cv_minerfs_startup_payload(stock, capacity_bytes=plan.facts.capacity_bytes).image
    device = _device_with(stock)
    # A captured partition contains more than the compact held gzip. Preserve
    # even bytes outside both write spans rather than inventing an erased tail.
    device[-64:] = bytes(range(64))
    before = bytes(device)

    result = rehearse_cv1835_overlay_install(plan, device, merged)

    assert result["install_completed"] and result["merged_landed"]
    assert result["revert_completed"]
    assert bytes(device) == before
    assert not _startup_entry_present(bytes(device))
    assert result["backup_image_bytes"] == len(before)
    assert result["backup_image_sha256"] == hashlib.sha256(before).hexdigest()
    assert result["startup_entry_present_after_revert"] is False


def test_plan_requires_full_partition_backup_and_verified_revert():
    plan = plan_cv1835_overlay_install("cv1835-s19jpro", _stock_minerfs_gz())
    assert plan.manifest["backup_scope"] == "full-partition-window"
    assert plan.manifest["backup_image_bytes"] == plan.facts.capacity_bytes
    kinds = [step.kind for step in plan.revert_steps]
    assert kinds.index("verify_sha256") < kinds.index("write") < kinds.index("readback")
    assert next(s for s in plan.revert_steps if s.kind == "verify_sha256").bytes_ref == "installed_image_sha256"
    assert next(s for s in plan.revert_steps if s.kind == "readback").bytes_ref == "backup_image_sha256"
    assert plan.manifest["backup_path_is_template"] is True
    assert "{backup_image_sha256}" in plan.manifest["backup_path"]


def test_revert_refuses_changed_partition_suffix_before_restoring():
    stock = _stock_minerfs_gz()
    plan = plan_cv1835_overlay_install("cv1835-s19jpro", stock)
    merged = _merged_from_plan(plan)
    device = _device_with(stock)

    result = rehearse_cv1835_overlay_install(
        plan, device, merged, inject_revert_read_corruption=True,
    )

    assert result["install_completed"] and result["merged_landed"]
    assert not result["revert_completed"]
    assert "pre-revert full-window verify failed" in result["revert_error"]
    assert result["guards_tripped_as_intended"]
    assert bytes(device[:len(merged)]) == merged  # no partial restore occurred
    assert device[-1] == 0xFF  # the changed suffix remains available for diagnosis


def test_rehearsal_read_corruption_aborts_before_write():
    stock = _stock_minerfs_gz()
    plan = plan_cv1835_overlay_install("cv1835-s19jpro", stock)
    merged = _merged_from_plan(plan)
    device = _device_with(stock)
    result = rehearse_cv1835_overlay_install(
        plan, device, merged, inject_read_corruption=True
    )
    assert result["install_completed"] is False
    assert "pre-write verify failed" in result["install_error"]
    # The abort happened before the write: the device still holds stock.
    assert bytes(device)[: len(stock)] == stock
    assert result["guards_tripped_as_intended"] is True


def test_rehearsal_write_corruption_trips_the_readback():
    stock = _stock_minerfs_gz()
    plan = plan_cv1835_overlay_install("cv1835-s19jpro", stock)
    merged = _merged_from_plan(plan)
    device = _device_with(stock)
    result = rehearse_cv1835_overlay_install(
        plan, device, merged, inject_write_corruption=True
    )
    assert result["install_completed"] is False
    assert "readback mismatch" in result["install_error"]
    assert result["merged_landed"] is False
    assert result["guards_tripped_as_intended"] is True


def test_capacity_is_the_stock_gpt_law():
    assert MINERFS_PARTITION_CAPACITY_BYTES == 32 * 1024 * 1024


class TestU3S19XPPlusHStockRailCell:
    """The table's first Bitmain-stock-rail cell (2026-11-06, the lane
    3b9343bdd deferred): the five VNish-era cells cite held competitor
    overlay packages; this cell's evidence is Bitmain's own stock chain
    (held FR-1.4 BOOT.bin → the registered admission reference). The
    CVITEK-DONOR-RE promotion gate is untouched — the cell lands at the
    authoring tier exactly like its five siblings and install stays
    denied. These tests pin the stock-rail shape so a future edit cannot
    quietly turn it back into a VNish-shaped row."""

    KEY = "cv1835-u3s19xpplush"

    def test_the_cell_exists_with_the_exact_stock_rail_shape(self):
        facts = CV1835_INSTALL_TARGETS[self.KEY]
        # Registered target — the row plans, exactly like the five VNish
        # cells (this model's SUPPORT_MATRIX/skus row landed 2026-10-15).
        assert facts.board_target == self.KEY
        assert facts.authoring_admitted is True
        # The evidence is Bitmain's own stock chain, not a competitor
        # package: the held FR-1.4 BMU (with its sha) is cited, the
        # registered admission reference it was pinned from is cited,
        # and the evidence names the compile-time discriminator.
        evidence = facts.held_cv_evidence
        assert "FR-1.4(251215-U3S19XP+H).bmu" in evidence
        assert "4418fec8" in evidence
        assert "f400d1d3" in evidence
        assert "Antminer HHB68XXX" in evidence
        assert "Bitmain stock rail" in evidence
        # No VNish/awesome artifact may back this cell — the plain
        # U3S19XPH sibling is the competitor-served model, never this one.
        assert "vnish" not in evidence.lower()
        assert "awesome" not in evidence.lower()
        # The vendor cell names Bitmain's own rail, not a competitor cell.
        assert facts.vendor_cell == "U3S19XP+H / CV controller (Bitmain stock rail)"
        # The stock GPT law is the uniform 32 MiB p3 window — no
        # per-model capacity drift may creep in with the new cell.
        assert facts.capacity_bytes == MINERFS_PARTITION_CAPACITY_BYTES

    def test_the_cited_reference_is_the_registered_admission_row(self):
        # The stock-rail cell's attribution anchor lives in the admission
        # module; the citation must stay welded to the registered row
        # (sha prefix, first-member length, and the compile_time line-2
        # discriminator mapping — the seam that attributes HHB68XXX
        # units to this model, never a cross-model reference).
        from dcent_toolbox.core.cv1835_overlay_admission import (
            CV1835_STOCK_P3_FIRST_MEMBER_BYTES,
            CV1835_STOCK_P3_REFERENCES,
            _COMPILE_TIME_MODELS,
        )

        reference = CV1835_STOCK_P3_REFERENCES[self.KEY]
        assert reference.startswith("f400d1d3")
        assert "8,074,161" in CV1835_INSTALL_TARGETS[self.KEY].held_cv_evidence
        assert CV1835_STOCK_P3_FIRST_MEMBER_BYTES[self.KEY] == 8_074_161
        assert _COMPILE_TIME_MODELS["Antminer HHB68XXX"] == self.KEY

    def test_exactly_one_stock_rail_cell_among_the_vnish_cells(self):
        stock_rail_keys = [
            key
            for key, facts in CV1835_INSTALL_TARGETS.items()
            if "(Bitmain stock rail)" in facts.vendor_cell
        ]
        assert stock_rail_keys == [self.KEY]
        # The five VNish-era cells keep their overlay-package evidence —
        # the table's two evidence classes stay distinguishable.
        vnish_cells = [
            key
            for key, facts in CV1835_INSTALL_TARGETS.items()
            if key != self.KEY
        ]
        assert len(vnish_cells) == 5
        for key in vnish_cells:
            evidence = CV1835_INSTALL_TARGETS[key].held_cv_evidence.lower()
            assert "vnish" in evidence or "awesome" in evidence, key

    def test_the_stock_rail_cell_plans_and_execution_stays_denied(self):
        stock = _stock_minerfs_gz()
        plan = plan_cv1835_overlay_install(self.KEY, stock)
        assert plan.facts.board_target == self.KEY
        assert plan.manifest["authorizes_execution"] is False
        assert plan.manifest["authorizes_device_write"] is False
        assert plan.manifest["device_write_performed"] is False
        assert "promotion gate" in plan.manifest["install_denied_reason"]
        # The manifest carries the stock-rail facts verbatim — a plan for
        # this cell can never masquerade as a VNish-evidence plan.
        assert plan.manifest["vendor_cell"] == (
            "U3S19XP+H / CV controller (Bitmain stock rail)"
        )
        assert "FR-1.4(251215-U3S19XP+H).bmu" in plan.manifest["held_cv_evidence"]
        # The stock-rail cell obeys the same safety order as its siblings.
        kinds = [step.kind for step in plan.steps]
        assert kinds.index("verify_sha256") < kinds.index("backup") < kinds.index("write") < kinds.index("readback")

    def test_the_stock_rail_cell_rehearses_end_to_end(self):
        stock = _stock_minerfs_gz()
        plan = plan_cv1835_overlay_install(self.KEY, stock)
        merged = _merged_from_plan(plan)
        device = _device_with(stock)
        result = rehearse_cv1835_overlay_install(plan, device, merged)
        assert result["install_completed"] is True
        assert result["merged_landed"] is True
        assert result["startup_entry_present_in_written"] is True
        assert result["revert_completed"] is True
        assert bytes(device)[: len(stock)] == stock
        assert result["authorizes_execution"] is False


def _merged_from_plan(plan) -> bytes:
    """Rebuild the merged image from the manifest law (first member +
    startup member + 0xff terminator) to hand the twin an exact image."""
    from dcent_toolbox.core.cv_overlay_package import _startup_newc

    first = plan.manifest["first_member_bytes"]
    stock = None
    # The plan does not carry the stock bytes; rebuild from the rehearsal
    # device contract instead: tests always pair a fresh plan with the
    # same stock fixture, so recompute deterministically.
    stock = _stock_minerfs_gz()
    assert hashlib.sha256(stock).hexdigest() == plan.manifest["stock_image_sha256"]
    member = gzip.compress(_startup_newc(), compresslevel=9, mtime=0)
    member = member[:9] + b"\xff" + member[10:]
    append_offset = (first + 3) & ~3
    return stock[:first] + b"\0" * (append_offset - first) + member + b"\xff"
