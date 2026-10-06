# SPDX-License-Identifier: GPL-3.0-only
"""I05 stock-revert transaction fault-injection suite (desk only, no hardware).

Proves, against the pure-Python flash/env model
(``tests/revert_flash_model.py`` + ``tests/revert_bootenv_model.py``):

* the per-family windows are never relabeled (Classic 7-MTD mtd5 5 MiB /
  mtd6 185 MiB nvdata vs the S19k 6-MTD geometry vs the BB 12-MTD map);
* wrong-image / mixed-identity / unknown-layout rejections happen BEFORE the
  first mutation (zero adapter mutations on every refusal);
* the revert restores the exact factory window bytes (sparse-block equality
  is exact byte-equality) and leaves every preserved partition byte-identical;
* the env flip is fw_setenv-semantics only and survives the full F04
  ``PowerLossAt`` matrix (BeforeCopyA, MidCopyA, BetweenCopies, MidCopyB,
  AfterCommit) with reads never torn and deterministic replay recovery;
* every interruption point (power loss, SSH drop mid-write, partial env
  flip, verification mismatch) recovers via ``resume_revert`` or the
  explicit restore path, and a failed revert stays explicit.

All NAND is ordinary memory. Nothing here contacts a miner.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from dcent_toolbox.core import stock_revert_transaction as tx
from tests.revert_bootenv_model import (
    ENV_COPY_BYTES,
    InMemoryBootenv,
    PowerLoss,
    PowerLossAt,
)
from tests.revert_flash_model import (
    ERASE,
    ERASED,
    FAMILIES,
    ModelFaultError,
    build_installed_unit,
)

MAC = "02:00:00:00:00:79"
STOCK_ENV = (("bootcmd", "run stock_boot"), ("upgrade_stage", "0"))
THIRD_PARTY_ENV = (("bootcmd", "run braiins_boot"), ("upgrade_stage", "2"))
FINGERPRINT = "stock_bitmain_cgminer"

FAMILY_SHORT = {"classic-aml-7mtd": "classic", "s19k-aml-6mtd": "s19k",
                "am3-bb-12mtd": "bb"}


def classic_unit():
    return build_installed_unit(
        FAMILIES["classic"], board_target="am3-s19jpro-aml",
        model="Antminer S19j Pro", compatible=["bitmain,amlogic-s19jpro"],
        mac=MAC, stock_env_entries=STOCK_ENV, third_party_env_entries=THIRD_PARTY_ENV,
        expected_stock_fingerprint=FINGERPRINT,
    )


def s19k_unit():
    return build_installed_unit(
        FAMILIES["s19k"], board_target="am3-s19k", model="Antminer S19k Pro",
        compatible=["bitmain,amlogic-s19k"], mac=MAC, stock_env_entries=STOCK_ENV,
        third_party_env_entries=THIRD_PARTY_ENV, expected_stock_fingerprint=FINGERPRINT,
    )


def bb_unit():
    return build_installed_unit(
        FAMILIES["bb"], board_target="am3-bb-s19jpro", model="Antminer S19j Pro BB",
        compatible=["ti,am335x-bone-black", "ti,am33xx"], mac=MAC,
        stock_env_entries=STOCK_ENV, third_party_env_entries=THIRD_PARTY_ENV,
        expected_stock_fingerprint=FINGERPRINT,
    )


def sparse_equal(a, b) -> bool:
    return a.equals(b)


def before_images(workspace: Path) -> dict:
    return {int(path.name[3:]): tx.SparseImage.load(path)
            for path in sorted((workspace / "before").iterdir())
            if path.name.startswith("mtd")}


def test_image_is_sparse_and_sha_is_logical():
    image = tx.SparseImage.from_bytes(b"\x00" * ERASE + ERASED + b"\x01" * ERASE)
    assert image.blocks == {0: b"\x00" * ERASE, 2: b"\x01" * ERASE}
    raw = image.read()
    assert len(raw) == 3 * ERASE
    assert hashlib.sha256(raw).hexdigest() == image.logical_sha256()
    with pytest.raises(tx.RevertTransactionError):
        tx.SparseImage(size=3 * ERASE + 1, erase_block=ERASE, blocks={})


def test_store_and_load_round_trips(tmp_path):
    image = tx.SparseImage.from_bytes(b"\x00" * ERASE + ERASED + b"\x01" * ERASE)
    image.store(tmp_path / "img")
    loaded = tx.SparseImage.load(tmp_path / "img")
    assert sparse_equal(image, loaded)
    (tmp_path / "img" / "b00000002.bin").write_bytes(b"\x02" * ERASE)
    with pytest.raises(tx.RevertTransactionError):
        tx.SparseImage.load(tmp_path / "img")


# --------------------------------------------------------------------------
# Family layouts: never relabel
# --------------------------------------------------------------------------


def test_classic_layout_is_the_held_seven_row_map():
    family = FAMILIES["classic"]
    names = [row.name for row in family.rows]
    sizes = [row.size for row in family.rows]
    assert names == ["bootloader", "tpl", "misc", "recovery", "boot",
                     "config", "nvdata"]
    assert sizes == [0x00200000, 0x00800000, 0x00200000, 0x01000000, 0x02000000,
                     0x00500000, 0x0B900000]
    assert family.windows == ((5, "config"), (6, "nvdata"))
    assert sizes[5] == 5 * 1024 * 1024 and sizes[6] == 185 * 1024 * 1024


def test_s19k_layout_is_the_six_row_geometry_and_is_not_renamed_classic():
    classic, s19k = FAMILIES["classic"], FAMILIES["s19k"]
    assert len(s19k.rows) == 6
    assert [row.name for row in s19k.rows] == [
        "bootloader", "tpl", "stock_system", "stock_config", "overlay", "system"]
    assert s19k.rows[5].size == 0x09900000
    assert s19k.windows == ((5, "system"),)
    # Never relabel: different row counts, names, sizes, windows.
    assert len(classic.rows) != len(s19k.rows)
    assert classic.windows != s19k.windows
    assert classic.rows[5].size != s19k.rows[5].size
    assert not classic.matches_rows(tuple((r.name, r.size) for r in s19k.rows))
    assert not s19k.matches_rows(tuple((r.name, r.size) for r in classic.rows))


def test_bb_layout_is_the_twelve_row_map_with_fw_setenv_env_row():
    bb = FAMILIES["bb"]
    assert len(bb.rows) == 12
    assert bb.rows[5].name == "bootenv" and bb.rows[5].size == 0x20000
    assert bb.rows[11].name == "nvdata" and bb.rows[11].size == 0x6000000
    assert bb.env_row_index == 5
    assert bb.windows == ((11, "nvdata"),)


def test_resolve_family_uses_observed_rows_and_refuses_unknown():
    assert tx.resolve_family(
        tuple((r.name, r.size) for r in FAMILIES["classic"].rows)
    ).key == "classic-aml-7mtd"
    assert tx.resolve_family(
        tuple((r.name, r.size) for r in FAMILIES["s19k"].rows)
    ).key == "s19k-aml-6mtd"
    # A repartitioned third-party runtime layout matches nothing and refuses.
    braiins_repartition = tuple(
        (f"braiins{index}", 0x20000 * (index + 1)) for index in range(10)
    )
    with pytest.raises(tx.RevertTransactionError, match="match no pinned"):
        tx.resolve_family(braiins_repartition)
    # A one-byte size drift on any row refuses (mechanical match, no fuzz).
    drifted = [(r.name, r.size) for r in FAMILIES["classic"].rows]
    drifted[3] = ("recovery", drifted[3][1] + 1)
    with pytest.raises(tx.RevertTransactionError):
        tx.resolve_family(tuple(drifted))


# --------------------------------------------------------------------------
# Gates: wrong-image / mixed-identity refusals BEFORE the first mutation
# --------------------------------------------------------------------------


def test_prepare_refuses_wrong_unit_identity_before_any_mutation(tmp_path):
    adapter, source = classic_unit()
    # A genuinely valid backup — but for a DIFFERENT unit (its own manifest
    # digest is consistent). The identity gate must refuse before mutation.
    other_unit = {**source.unit, "mac": "02:00:00:00:00:aa"}
    foreign = tx.build_stock_restore_source(
        family_key=source.family_key, unit=other_unit, images=source.images,
        stock_env=source.stock_env,
        expected_stock_fingerprint=source.expected_stock_fingerprint,
    )
    assert foreign.verified() is foreign  # manifest is internally consistent
    with pytest.raises(tx.RevertTransactionError, match="MAC differs"):
        tx.prepare_revert(adapter, foreign, tmp_path / "ws")
    assert adapter.mutations == []


def test_prepare_refuses_wrong_board_target_before_any_mutation(tmp_path):
    adapter, source = classic_unit()
    adapter.unit = {**adapter.unit, "board_target": "am1-s9"}
    with pytest.raises(tx.RevertTransactionError, match="board_target"):
        tx.prepare_revert(adapter, source, tmp_path / "ws")
    assert adapter.mutations == []


def test_prepare_refuses_wrong_image_digest_before_any_mutation(tmp_path):
    adapter, source = classic_unit()
    # Swap one window image while keeping the original manifest digest: the
    # wrong-image refusal must fire before any mutation.
    part = 5
    swapped = dict(source.images)
    swapped[part] = tx.SparseImage(size=source.images[part].size,
                                   erase_block=ERASE, blocks={0: b"\x11" * ERASE})
    forged = tx.StockRestoreSource(
        family_key=source.family_key, unit=source.unit, images=swapped,
        stock_env=source.stock_env,
        expected_stock_fingerprint=source.expected_stock_fingerprint,
        manifest_sha256=source.manifest_sha256,
    )
    with pytest.raises(tx.RevertTransactionError, match="wrong-image"):
        tx.prepare_revert(adapter, forged, tmp_path / "ws")
    assert adapter.mutations == []


def test_prepare_refuses_cross_family_source_before_any_mutation(tmp_path):
    adapter, _classic_source = classic_unit()
    _s19k_adapter, s19k_source = s19k_unit()
    # A valid S19k backup offered to a Classic unit: never relabel layouts.
    with pytest.raises(tx.RevertTransactionError, match="never relabel"):
        tx.prepare_revert(adapter, s19k_source, tmp_path / "ws")
    assert adapter.mutations == []


def test_prepare_refuses_window_set_beyond_the_family_windows(tmp_path):
    adapter, source = classic_unit()
    extra = dict(source.images)
    extra[3] = tx.SparseImage(size=adapter.nand.size(3), erase_block=ERASE, blocks={})
    padded = tx.build_stock_restore_source(
        family_key=source.family_key, unit=source.unit, images=extra,
        stock_env=source.stock_env,
        expected_stock_fingerprint=source.expected_stock_fingerprint,
    )
    with pytest.raises(tx.RevertTransactionError, match="exactly the family"):
        tx.prepare_revert(adapter, padded, tmp_path / "ws")
    assert adapter.mutations == []


def test_execute_refuses_tampered_preserved_partition_before_writing(tmp_path):
    adapter, source = classic_unit()
    workspace = tmp_path / "ws"
    tx.prepare_revert(adapter, source, workspace)
    # Foreign tampering on a preserved partition between prepare and execute.
    adapter.nand.blocks[(3, 0)] = b"\xab" * ERASE
    with pytest.raises(tx.RevertTransactionError, match="preserved partition mtd3"):
        tx.execute_revert(adapter, workspace, confirmed=True)
    assert adapter.mutations == []  # refusal fired during the read-only recheck


# --------------------------------------------------------------------------
# Happy path: exact windows, preserved bytes, env LAST, honest confirm
# --------------------------------------------------------------------------


@pytest.mark.parametrize("build,windows", [
    (classic_unit, (5, 6)),
    (s19k_unit, (5,)),
    (bb_unit, (11,)),
], ids=["classic", "s19k", "bb"])
def test_revert_restores_exact_windows_and_preserves_everything_else(
        tmp_path, build, windows):
    adapter, source = build()
    family = adapter.family
    env_row = family.env_row_index
    workspace = tmp_path / "ws"
    tx.prepare_revert(adapter, source, workspace)
    factory = before_images(workspace)
    preserved = [part for part in range(len(adapter.nand.rows))
                 if part not in windows and part != env_row]

    outcome = tx.execute_revert(adapter, workspace, confirmed=True)
    assert outcome["state"] == "stock_restored_boot_pending"
    assert outcome["proof_ladder_state"] == tx.PROOF_BOOT_PENDING
    assert outcome["reboot_performed"] is False

    # Windows are byte-identical to the FACTORY backup (the restore source),
    # not to the before-images (which hold the third-party state at prepare).
    for part in windows:
        assert sparse_equal(adapter.nand.capture(part), source.images[part]), part
    # Every preserved partition is byte-identical to the factory bytes.
    for part in preserved:
        assert sparse_equal(adapter.nand.capture(part), factory[part]), part
    # Env holds EXACTLY the stock entries (value-exact via fw_setenv).
    assert adapter.fw_printenv() == dict(STOCK_ENV)

    # Mutations: exactly the windows, then the env flip LAST.
    kinds = [kind for kind, _payload in adapter.mutations]
    assert kinds == ["replace_window"] * len(windows) + ["fw_setenv"]

    # Operator reboot + fresh fingerprint observation -> rollback_committed.
    adapter.reboot()
    confirm = tx.confirm_stock_boot(adapter, workspace,
                                    observed_fingerprint=FINGERPRINT)
    assert confirm["state"] == "stock_boot_observed"
    assert confirm["proof_ladder_state"] == tx.PROOF_ROLLBACK_COMMITTED


def test_confirm_rejects_wrong_fingerprint_and_stays_honest(tmp_path):
    adapter, source = classic_unit()
    workspace = tmp_path / "ws"
    tx.prepare_revert(adapter, source, workspace)
    tx.execute_revert(adapter, workspace, confirmed=True)
    adapter.reboot()
    confirm = tx.confirm_stock_boot(adapter, workspace, observed_fingerprint="braiins")
    assert confirm["state"] == "stock_boot_not_confirmed"
    assert confirm["proof_ladder_state"] == tx.PROOF_BOOT_PENDING
    assert "not the expected stock fingerprint" in confirm["error"]
    # A mere reboot is never rollback proof.
    assert confirm["proof_ladder_state"] != tx.PROOF_ROLLBACK_COMMITTED


def test_execute_without_confirmation_refuses_before_write(tmp_path):
    adapter, source = classic_unit()
    workspace = tmp_path / "ws"
    tx.prepare_revert(adapter, source, workspace)
    outcome = tx.execute_revert(adapter, workspace, confirmed=False)
    assert outcome["state"] == "refused_before_write"
    assert adapter.mutations == []
    # A later confirmed run still works (a refusal is not a dead end).
    outcome = tx.execute_revert(adapter, workspace, confirmed=True)
    assert outcome["state"] == "stock_restored_boot_pending"


def test_prepare_records_boot_discovery_and_never_mutates(tmp_path):
    adapter, source = classic_unit()
    report = tx.prepare_revert(adapter, source, tmp_path / "ws")
    assert report["state"] == "prepared"
    assert report["boot_observation"]["running_firmware"] == "third-party"
    assert report["boot_observation"]["env"] == dict(THIRD_PARTY_ENV)
    assert report["mutations_performed"] == 0
    assert adapter.mutations == []


# --------------------------------------------------------------------------
# F04 PowerLossAt matrix: partial env flip is atomic-appearing + recoverable
# --------------------------------------------------------------------------


POWER_LOSS_POINTS = [
    PowerLossAt.BEFORE_COPY_A,
    PowerLossAt.mid_copy_a(1),
    PowerLossAt.mid_copy_a(2),
    PowerLossAt.BETWEEN_COPIES,
    PowerLossAt.mid_copy_b(1),
    PowerLossAt.mid_copy_b(2),
    PowerLossAt.AFTER_COMMIT,
]
NEW_ENV = dict(STOCK_ENV)
OLD_ENV = dict(THIRD_PARTY_ENV)


def test_bootenv_read_after_any_power_loss_point_is_never_torn():
    for point in POWER_LOSS_POINTS:
        env = InMemoryBootenv(THIRD_PARTY_ENV)
        env.power_loss = point
        with pytest.raises(PowerLoss):
            env.write_env_script(list(STOCK_ENV))
        entries, _winner, _flag = env.read_state()  # at least one copy valid
        # The read is exactly the old env or exactly the new env — never torn.
        assert entries in (OLD_ENV, NEW_ENV)
        if point == PowerLossAt.BEFORE_COPY_A or (
                isinstance(point, tuple) and point[0] == "mid_copy_a"):
            assert entries == OLD_ENV  # old env still wins
        else:
            assert entries == NEW_ENV  # the committed copy A wins
        # Deterministic replay lands on the new env at every point.
        env.replay_script(list(STOCK_ENV))
        assert env.read_env() == NEW_ENV


@pytest.mark.parametrize("point", POWER_LOSS_POINTS,
                         ids=[str(point) for point in POWER_LOSS_POINTS])
def test_executor_recovers_from_partial_env_flip(tmp_path, point):
    adapter, source = classic_unit()
    workspace = tmp_path / "ws"
    tx.prepare_revert(adapter, source, workspace)
    adapter.env_power_loss = point
    with pytest.raises(PowerLoss):
        tx.execute_revert(adapter, workspace, confirmed=True)
    # Mid-flip read was never torn:
    assert adapter.fw_printenv() in (OLD_ENV, NEW_ENV)
    # Windows were already written and verified before the env flip.
    assert adapter.nand.capture(5).logical_sha256() == source.images[5].logical_sha256()
    # Resume replays the absolute script and settles the transaction.
    outcome = tx.resume_revert(adapter, workspace, confirmed=True)
    assert outcome["state"] == "stock_restored_boot_pending"
    assert adapter.fw_printenv() == NEW_ENV


# --------------------------------------------------------------------------
# Window write interruptions: power loss + SSH drop mid-write
# --------------------------------------------------------------------------


@pytest.mark.parametrize("part,after_blocks", [(5, 1), (5, 7), (6, 3), (6, 900)])
def test_resume_completes_after_power_loss_mid_window(tmp_path, part, after_blocks):
    adapter, source = classic_unit()
    workspace = tmp_path / "ws"
    tx.prepare_revert(adapter, source, workspace)
    adapter.power_loss_in_window = (part, after_blocks)
    with pytest.raises(PowerLoss):
        tx.execute_revert(adapter, workspace, confirmed=True)
    assert adapter.mutations  # the interrupted window write was attempted
    outcome = tx.resume_revert(adapter, workspace, confirmed=True)
    assert outcome["state"] == "stock_restored_boot_pending"
    # Both windows end byte-identical to the factory backup.
    assert sparse_equal(adapter.nand.capture(5), source.images[5])
    assert sparse_equal(adapter.nand.capture(6), source.images[6])
    assert adapter.fw_printenv() == NEW_ENV


def test_resume_completes_after_ssh_drop_mid_window(tmp_path):
    adapter, source = classic_unit()
    workspace = tmp_path / "ws"
    tx.prepare_revert(adapter, source, workspace)
    adapter.drop_in_window = (6, 5)
    with pytest.raises(ConnectionError):
        tx.execute_revert(adapter, workspace, confirmed=True)
    outcome = tx.resume_revert(adapter, workspace, confirmed=True)
    assert outcome["state"] == "stock_restored_boot_pending"
    assert sparse_equal(adapter.nand.capture(6), source.images[6])
    assert adapter.fw_printenv() == NEW_ENV


def test_resume_after_interruption_between_windows(tmp_path):
    adapter, source = classic_unit()
    workspace = tmp_path / "ws"
    tx.prepare_revert(adapter, source, workspace)
    adapter.power_loss_in_window = (6, 1)  # fires on the SECOND window
    with pytest.raises(PowerLoss):
        tx.execute_revert(adapter, workspace, confirmed=True)
    states = tx.Journal(workspace).states()
    assert "window_mtd5_write_verified" in states
    assert states[-1] == "window_mtd6_write_started"
    outcome = tx.resume_revert(adapter, workspace, confirmed=True)
    assert outcome["state"] == "stock_restored_boot_pending"
    # The verified window was NOT rewritten: mtd5 once, mtd6 twice.
    writes = [payload for kind, payload in adapter.mutations
              if kind == "replace_window"]
    assert writes.count(5) == 1 and writes.count(6) == 2


def test_resume_without_confirmation_still_writes_nothing(tmp_path):
    adapter, source = classic_unit()
    workspace = tmp_path / "ws"
    tx.prepare_revert(adapter, source, workspace)
    adapter.power_loss_in_window = (5, 1)
    with pytest.raises(PowerLoss):
        tx.execute_revert(adapter, workspace, confirmed=True)
    before = len(adapter.mutations)
    outcome = tx.resume_revert(adapter, workspace, confirmed=False)
    assert outcome["state"] == "refused_before_write"
    assert len(adapter.mutations) == before


def test_resume_on_settled_transaction_is_a_noop(tmp_path):
    adapter, source = classic_unit()
    workspace = tmp_path / "ws"
    tx.prepare_revert(adapter, source, workspace)
    tx.execute_revert(adapter, workspace, confirmed=True)
    outcome = tx.resume_revert(adapter, workspace, confirmed=True)
    assert outcome["state"] == "stock_restored_boot_pending"
    assert outcome["mutations_performed"] == 0
    assert "nothing to resume" in outcome["note"]


def test_resume_refuses_foreign_tampering_of_a_verified_window(tmp_path):
    adapter, source = classic_unit()
    workspace = tmp_path / "ws"
    tx.prepare_revert(adapter, source, workspace)
    adapter.power_loss_in_window = (6, 1)
    with pytest.raises(PowerLoss):
        tx.execute_revert(adapter, workspace, confirmed=True)
    # Tamper with the window that had ALREADY been written and verified.
    adapter.nand.blocks[(5, 0)] = b"\xde" * ERASE
    with pytest.raises(tx.RevertTransactionError, match="mtd5 does not match"):
        tx.resume_revert(adapter, workspace, confirmed=True)


# --------------------------------------------------------------------------
# Verification mismatch: stop, restore, keep the failure explicit
# --------------------------------------------------------------------------


def test_verification_mismatch_stops_and_restores_factory_state(tmp_path):
    adapter, source = classic_unit()
    workspace = tmp_path / "ws"
    tx.prepare_revert(adapter, source, workspace)
    factory = before_images(workspace)
    # mtd5 verifies, then mtd6's media silently diverges on one erased block.
    adapter.corrupt_after_write = (6, 40, 0xFF)
    outcome = tx.execute_revert(adapter, workspace, confirmed=True)
    assert outcome["state"] == "restored_factory_state_after_fault"
    assert outcome["proof_ladder_state"] == tx.PROOF_RESTORED_AFTER_FAULT
    assert "revert attempt failed" in outcome["note"]
    assert "mtd6" in outcome["error"]
    # Factory windows and env are back, byte/value exact.
    assert sparse_equal(adapter.nand.capture(5), factory[5])
    assert sparse_equal(adapter.nand.capture(6), factory[6])
    assert adapter.fw_printenv() == OLD_ENV
    states = tx.Journal(workspace).states()
    assert "attempt_failed" in states
    assert "restored_factory_state_after_fault" in states
    # The failed revert never pretended to succeed.
    assert "stock_restored_boot_pending" not in states


def test_settled_restore_is_explicit_on_resume_and_restore_is_idempotent(tmp_path):
    adapter, source = classic_unit()
    workspace = tmp_path / "ws"
    tx.prepare_revert(adapter, source, workspace)
    adapter.corrupt_after_write = (6, 0, 0x01)
    outcome = tx.execute_revert(adapter, workspace, confirmed=True)
    assert outcome["state"] == "restored_factory_state_after_fault"
    again = tx.resume_revert(adapter, workspace, confirmed=True)
    assert again["state"] == "restored_factory_state_after_fault"
    assert again["mutations_performed"] == 0
    # An explicit on-demand restore drive still lands on factory bytes.
    repeat = tx.restore_factory_state(adapter, workspace)
    assert repeat["state"] == "restored_factory_state_after_fault"
    assert adapter.fw_printenv() == OLD_ENV


def test_resume_finishes_an_interrupted_rollback_as_a_rollback(tmp_path):
    adapter, source = classic_unit()
    workspace = tmp_path / "ws"
    tx.prepare_revert(adapter, source, workspace)
    # 1) A verification mismatch settles the transaction back on factory.
    adapter.corrupt_after_write = (6, 0, 0x01)
    assert tx.execute_revert(adapter, workspace, confirmed=True)[
        "state"] == "restored_factory_state_after_fault"
    # 2) A second explicit restore drive is interrupted by a power cut
    #    mid-write; the PowerLoss propagates (no graceful rollback handler).
    adapter.power_loss_in_window = (6, 2)
    with pytest.raises(PowerLoss):
        tx.restore_factory_state(adapter, workspace)
    assert tx.Journal(workspace).states()[-1] == "restore_mtd6_write_started"
    # 3) Resume recognizes an interrupted ROLLBACK and finishes it as one.
    finished = tx.resume_revert(adapter, workspace, confirmed=True)
    assert finished["state"] == "restored_factory_state_after_fault"
    assert tx.Journal(workspace).states()[-1] == "restored_factory_state_after_fault"


# --------------------------------------------------------------------------
# fw_setenv-only discipline
# --------------------------------------------------------------------------


def test_model_refuses_raw_writes_on_env_partition_bb(tmp_path):
    adapter, _source = bb_unit()
    nand = adapter.nand
    with pytest.raises(ModelFaultError, match="fw_setenv only"):
        nand.raw_write(5, 0, b"\x00" * ERASE)
    with pytest.raises(ModelFaultError, match="fw_setenv only"):
        nand.erase_block(5, 0)
    assert ("write_refused", 5, 0) in nand.raw_ops
    assert ("erase_refused", 5, 0) in nand.raw_ops
    # And the executor's window writer refuses the env row outright.
    with pytest.raises(ModelFaultError, match="fw_setenv only"):
        adapter.replace_window(5, tx.SparseImage(size=0x20000, erase_block=ERASE,
                                                 blocks={}))


@pytest.mark.parametrize("build", [classic_unit, s19k_unit])
def test_model_refuses_raw_writes_on_external_env_device(build):
    adapter, _source = build()
    with pytest.raises(ModelFaultError, match="fw_setenv only"):
        adapter.nand.raw_write_external_env(b"\x00" * ERASE)


@pytest.mark.parametrize("build", [classic_unit, s19k_unit, bb_unit])
def test_executor_env_mutations_go_through_fw_setenv_only(tmp_path, build):
    adapter, source = build()
    workspace = tmp_path / "ws"
    tx.prepare_revert(adapter, source, workspace)
    tx.execute_revert(adapter, workspace, confirmed=True)
    # No raw op ever targeted an env row.
    for op in adapter.nand.raw_ops:
        if op[0] in ("write", "erase"):
            assert op[1] != adapter.family.env_row_index
    # The adapter's only env mutation API is the fw_setenv seam.
    env_calls = [payload for kind, payload in adapter.mutations if kind == "fw_setenv"]
    assert env_calls and all(entries for entries in env_calls)
    # Window writes only ever targeted family windows.
    for kind, payload in adapter.mutations:
        if kind == "replace_window":
            assert payload in {part for part, _name in adapter.family.windows}


def test_core_module_has_no_raw_writer_or_shell_surface():
    source = Path(tx.__file__).read_text(encoding="utf-8")
    assert "import subprocess" not in source
    assert "os.system" not in source
    assert "popen" not in source.lower()


# --------------------------------------------------------------------------
# Bootenv model invariants (2-slot redundant env)
# --------------------------------------------------------------------------


def test_bootenv_slots_are_redundant_and_last_good_copy_wins():
    env = InMemoryBootenv(STOCK_ENV)
    entries, winner, _flag = env.read_state()
    assert entries == dict(STOCK_ENV) and winner == 0
    # A save converges both copies to the new content.
    env.write_env_script([("upgrade_stage", "3")])
    assert env.read_env() == {"bootcmd": "run stock_boot", "upgrade_stage": "3"}
    assert not env.copy_raw(0).startswith(b"\xff\xff\xff\xff")
    assert not env.copy_raw(1).startswith(b"\xff\xff\xff\xff")
    assert len(env.copy_raw(0)) == ENV_COPY_BYTES == 0x20000


def test_bootenv_malformed_scripts_refuse():
    env = InMemoryBootenv(STOCK_ENV)
    with pytest.raises(Exception):
        env.write_env_script([("bootcmd", "run x\x00y")])
    with pytest.raises(Exception):
        env.write_env_script([("", "value")])


def test_bootenv_torn_copy_cannot_win():
    env = InMemoryBootenv(STOCK_ENV)
    env.power_loss = PowerLossAt.mid_copy_a(1)
    with pytest.raises(PowerLoss):
        env.write_env_script([("upgrade_stage", "9")])
    # Copy 1 was torn mid-write (erased CRC area): copy 0 stays authoritative.
    assert env.read_state()[1] == 0
