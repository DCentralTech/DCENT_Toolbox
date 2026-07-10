"""Tests for the NAND Backup Wizard.

The wizard is intentionally test-friendly via four injection seams
(``fingerprint_async``, ``ssh_auth_async``, ``backup_async``,
``disk_check``) so these tests never need a real Textual harness, a
real SSH stack, or a real miner.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

import pytest

from dcent_toolbox.tui.tools import ToolResult
from dcent_toolbox.tui.widgets.nand_backup_wizard import (
    BackupLevelInfo,
    LEVELS,
    LEVEL_AMLOGIC_ROOTFS_WINDOW,
    LEVEL_CONFIG_ONLY,
    LEVEL_CV1835_EMMC_SNAPSHOT,
    LEVEL_FULL_NAND,
    NandBackupWizard,
    STEP_CONFIRM,
    STEP_EXECUTE,
    STEP_FINGERPRINT,
    STEP_LEVEL,
    STEP_ORDER,
    STEP_PREFLIGHT,
    STEP_TARGET,
    WizardOutcome,
    available_levels_for_family,
    build_manifest,
    check_local_disk_space,
    default_output_dir,
    sha256_path,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _ok_disk(_dir: Path, _need: int) -> tuple[bool, int, int]:
    return True, 10 * 1024 * 1024 * 1024, 1


def _no_disk(_dir: Path, _need: int) -> tuple[bool, int, int]:
    return False, 0, 100 * 1024 * 1024


async def _fp_zynq(target: str, password: Optional[str]) -> dict:
    return {
        "ip": target,
        "board_type": "zynq",
        "board_variant": "C55",
        "soc": "Zynq-7010",
        "architecture": "armv7l",
        "kernel": "4.4.0-xilinx",
        "miner_model": "S9",
        "boot_source": "nand",
        "storage_type": "nand",
        "overall_feasibility": "easy",
    }


async def _fp_amlogic(target: str, password: Optional[str]) -> dict:
    return {
        "ip": target,
        "board_type": "amlogic",
        "board_variant": "C76",
        "soc": "A113D",
        "architecture": "aarch64",
        "miner_model": "S21",
        "storage_type": "emmc",
        "boot_source": "emmc",
        "overall_feasibility": "moderate",
    }


async def _fp_cvitek(target: str, password: Optional[str]) -> dict:
    return {
        "ip": target,
        "board_type": "cvitek",
        "board_variant": "C88",
        "soc": "CV1835",
        "architecture": "aarch64",
        "miner_model": "S19j Pro",
        "storage_type": "emmc",
        "boot_source": "emmc",
        "overall_feasibility": "hard",
    }


async def _fp_empty(target: str, password: Optional[str]) -> dict:
    return {}


async def _ssh_ok(target: str, password: Optional[str]) -> bool:
    return True


async def _ssh_fail(target: str, password: Optional[str]) -> bool:
    return False


class _BackupRecorder:
    """Captures backup_async calls and returns scripted results."""

    def __init__(self, result: Optional[dict] = None):
        self.calls: list[dict] = []
        self.result: dict = result or {
            "ok": True,
            "partitions": [
                {
                    "name": "boot",
                    "path": "/tmp/boot.bin",
                    "size_bytes": 32 * 1024 * 1024,
                    "sha256": "a" * 64,
                    "ok": True,
                },
                {
                    "name": "rootfs",
                    "path": "/tmp/rootfs.bin",
                    "size_bytes": 144 * 1024 * 1024,
                    "sha256": "b" * 64,
                    "ok": True,
                },
            ],
            "error": "",
        }

    async def __call__(self, **kwargs) -> dict:
        on_log = kwargs.get("on_log")
        if callable(on_log):
            on_log(f"[{kwargs.get('target')}] starting {kwargs.get('level')}")
        self.calls.append({k: v for k, v in kwargs.items() if k != "on_log"})
        return self.result


# ---------------------------------------------------------------------------
# Pure helpers
# ---------------------------------------------------------------------------


def test_default_output_dir_includes_host_and_timestamp():
    ts = datetime(2026, 5, 15, 12, 34, 56, tzinfo=timezone.utc)
    p = default_output_dir("192.168.1.50", ts=ts)
    assert "192.168.1.50" in str(p)
    assert "20260515T123456Z" in str(p)
    # ~/.dcent/backups/<...>/
    assert ".dcent" in p.parts
    assert "backups" in p.parts


def test_available_levels_for_zynq_returns_config_and_full_nand():
    levels = available_levels_for_family("zynq")
    keys = {lvl.key for lvl in levels}
    assert LEVEL_CONFIG_ONLY in keys
    assert LEVEL_FULL_NAND in keys
    assert LEVEL_AMLOGIC_ROOTFS_WINDOW not in keys
    assert LEVEL_CV1835_EMMC_SNAPSHOT not in keys


def test_available_levels_for_amlogic_returns_rootfs_window():
    levels = available_levels_for_family("amlogic")
    keys = {lvl.key for lvl in levels}
    assert LEVEL_CONFIG_ONLY in keys
    assert LEVEL_AMLOGIC_ROOTFS_WINDOW in keys
    assert LEVEL_FULL_NAND not in keys


def test_available_levels_for_cvitek_returns_emmc_placeholder():
    levels = available_levels_for_family("cvitek")
    keys = {lvl.key for lvl in levels}
    assert LEVEL_CONFIG_ONLY in keys
    assert LEVEL_CV1835_EMMC_SNAPSHOT in keys


def test_available_levels_for_bbb_returns_full_nand():
    levels = available_levels_for_family("bbb")
    keys = {lvl.key for lvl in levels}
    assert LEVEL_FULL_NAND in keys


def test_available_levels_for_unknown_only_config():
    levels = available_levels_for_family("")
    assert [lvl.key for lvl in levels] == [LEVEL_CONFIG_ONLY]
    levels = available_levels_for_family("unknown")
    assert [lvl.key for lvl in levels] == [LEVEL_CONFIG_ONLY]


def test_check_local_disk_space_passes_when_plenty_free(tmp_path):
    ok, free, required = check_local_disk_space(tmp_path, 1024)
    assert ok is True
    assert required >= 1024
    assert free >= required


def test_check_local_disk_space_walks_up_to_existing_parent(tmp_path):
    deep = tmp_path / "does" / "not" / "exist" / "yet"
    ok, free, required = check_local_disk_space(deep, 1024)
    # tmp_path almost certainly has more than 1.5 KiB free
    assert ok is True


def test_build_manifest_schema_contract():
    started = datetime(2026, 5, 15, tzinfo=timezone.utc)
    finished = datetime(2026, 5, 15, 0, 1, tzinfo=timezone.utc)
    manifest = build_manifest(
        target="10.0.0.1",
        firmware_family="zynq",
        level=LEVEL_FULL_NAND,
        output_dir=Path("/tmp/x"),
        partitions=[
            {"name": "boot", "sha256": "a" * 64, "size_bytes": 1000, "ok": True},
            {"name": "rootfs", "sha256": "b" * 64, "size_bytes": 2000, "ok": True},
        ],
        operator_ack=True,
        started_at=started,
        finished_at=finished,
    )
    # All schema keys are present.
    for key in (
        "schema_version",
        "kind",
        "wizard",
        "target_ip",
        "firmware_family",
        "level",
        "output_dir",
        "started_at",
        "finished_at",
        "partitions",
        "total_size_bytes",
        "total_sha256",
        "operator_acknowledged",
        "notes",
    ):
        assert key in manifest, f"manifest missing key {key!r}"
    assert manifest["total_size_bytes"] == 3000
    assert manifest["operator_acknowledged"] is True
    assert len(manifest["total_sha256"]) == 64
    # The aggregate sha256 must be reproducible from per-partition shas.
    expected = hashlib.sha256()
    for p in sorted(manifest["partitions"], key=lambda x: x["name"]):
        expected.update(p["name"].encode("utf-8"))
        expected.update(b":")
        expected.update(p["sha256"].encode("utf-8"))
        expected.update(b"\n")
    assert manifest["total_sha256"] == expected.hexdigest()


def test_sha256_path_handles_missing(tmp_path):
    assert sha256_path(tmp_path / "nope") == ""


def test_sha256_path_real_file(tmp_path):
    p = tmp_path / "x.bin"
    p.write_bytes(b"hello world")
    assert sha256_path(p) == hashlib.sha256(b"hello world").hexdigest()


# ---------------------------------------------------------------------------
# Wizard state machine (target → fingerprint → level → preflight → confirm)
# ---------------------------------------------------------------------------


def _make_wizard(
    target: str = "10.0.0.1",
    *,
    fingerprint_async=_fp_zynq,
    ssh_auth_async=_ssh_ok,
    backup_async=None,
    disk_check=_ok_disk,
    output_dir: Optional[Path] = None,
):
    recorder = backup_async or _BackupRecorder()
    return NandBackupWizard(
        target=target,
        output_dir=output_dir,
        fingerprint_async=fingerprint_async,
        ssh_auth_async=ssh_auth_async,
        backup_async=recorder,
        disk_check=disk_check,
    ), recorder


def test_wizard_starts_on_target_step():
    w, _ = _make_wizard()
    assert w.step_key == STEP_TARGET
    assert w.step_idx == 0


def test_wizard_can_advance_target_when_target_set():
    w, _ = _make_wizard()
    assert w.can_advance() is True


def test_wizard_cannot_advance_target_when_empty():
    w, _ = _make_wizard(target="")
    assert w.can_advance() is False


def test_wizard_step_order_is_six():
    assert len(STEP_ORDER) == 6
    assert STEP_ORDER == (
        STEP_TARGET,
        STEP_FINGERPRINT,
        STEP_LEVEL,
        STEP_PREFLIGHT,
        STEP_CONFIRM,
        STEP_EXECUTE,
    )


@pytest.mark.asyncio
async def test_wizard_fingerprint_step_populates_state():
    w, _ = _make_wizard()
    w.set_step_for_test(STEP_FINGERPRINT)
    await w._do_fingerprint()
    assert w.state["fingerprint"] is not None
    assert w.state["fingerprint"]["board_type"] == "zynq"
    assert w.can_advance() is True


@pytest.mark.asyncio
async def test_wizard_fingerprint_empty_means_blocked():
    w, _ = _make_wizard(fingerprint_async=_fp_empty)
    w.set_step_for_test(STEP_FINGERPRINT)
    await w._do_fingerprint()
    # Empty fingerprint dict still populates state — but error is set.
    assert w.state["fingerprint_error"]


@pytest.mark.asyncio
async def test_wizard_fingerprint_error_path():
    async def _boom(target, password):
        raise RuntimeError("SSH dead")

    w, _ = _make_wizard(fingerprint_async=_boom)
    w.set_step_for_test(STEP_FINGERPRINT)
    await w._do_fingerprint()
    assert w.state["fingerprint"] is None
    assert "SSH dead" in (w.state["fingerprint_error"] or "")


def test_wizard_level_step_filters_by_family():
    w, _ = _make_wizard()
    w.state["fingerprint"] = {"board_type": "zynq"}
    w.set_step_for_test(STEP_LEVEL)
    w._on_step_entered()
    keys = [lvl.key for lvl in w.state["available_levels"]]
    assert LEVEL_FULL_NAND in keys
    assert LEVEL_AMLOGIC_ROOTFS_WINDOW not in keys
    # Default selection is first available (config-only).
    assert w.state["level"] == LEVEL_CONFIG_ONLY


def test_wizard_level_step_amlogic_default_is_first_available():
    w, _ = _make_wizard()
    w.state["fingerprint"] = {"board_type": "amlogic"}
    w.set_step_for_test(STEP_LEVEL)
    w._on_step_entered()
    keys = [lvl.key for lvl in w.state["available_levels"]]
    assert LEVEL_AMLOGIC_ROOTFS_WINDOW in keys
    # Default is config-only (first available).
    assert w.state["level"] == LEVEL_CONFIG_ONLY


def test_wizard_level_step_cv1835_default_skips_placeholder():
    w, _ = _make_wizard()
    w.state["fingerprint"] = {"board_type": "cvitek"}
    w.set_step_for_test(STEP_LEVEL)
    w._on_step_entered()
    # The placeholder cv1835-emmc-snapshot must not be the default —
    # config-only is the only "ready" level for cvitek.
    assert w.state["level"] == LEVEL_CONFIG_ONLY
    chosen = LEVELS[w.state["level"]]
    assert chosen.available is True


def test_wizard_select_next_cycles_levels():
    w, _ = _make_wizard()
    w.state["fingerprint"] = {"board_type": "zynq"}
    w.set_step_for_test(STEP_LEVEL)
    w._on_step_entered()
    first = w.state["level"]
    w.action_select_next()
    assert w.state["level"] != first


def test_wizard_cannot_advance_level_if_placeholder():
    w, _ = _make_wizard()
    w.state["fingerprint"] = {"board_type": "cvitek"}
    w.set_step_for_test(STEP_LEVEL)
    w._on_step_entered()
    # Force-select the placeholder explicitly.
    levels = w.state["available_levels"]
    for i, lvl in enumerate(levels):
        if lvl.key == LEVEL_CV1835_EMMC_SNAPSHOT:
            w.state["level_index"] = i
            w.state["level"] = lvl.key
            break
    assert w.can_advance() is False


@pytest.mark.asyncio
async def test_wizard_preflight_passes_when_disk_and_ssh_ok():
    w, _ = _make_wizard()
    w.state["fingerprint"] = {"board_type": "zynq"}
    w.state["level"] = LEVEL_FULL_NAND
    w.state["output_dir"] = Path("/tmp/dcent-test-1")
    pf = await w._do_preflight()
    assert pf["ok"] is True
    names = [c["name"] for c in pf["checks"]]
    assert "local_disk_space" in names
    assert "ssh_auth" in names
    assert "target_storage_accessible" in names


@pytest.mark.asyncio
async def test_wizard_preflight_fails_on_disk_full():
    w, _ = _make_wizard(disk_check=_no_disk)
    w.state["fingerprint"] = {"board_type": "zynq"}
    w.state["level"] = LEVEL_FULL_NAND
    w.state["output_dir"] = Path("/tmp/dcent-test-2")
    pf = await w._do_preflight()
    assert pf["ok"] is False
    disk_check = next(c for c in pf["checks"] if c["name"] == "local_disk_space")
    assert disk_check["ok"] is False


@pytest.mark.asyncio
async def test_wizard_preflight_fails_on_ssh_auth():
    w, _ = _make_wizard(ssh_auth_async=_ssh_fail)
    w.state["fingerprint"] = {"board_type": "zynq"}
    w.state["level"] = LEVEL_CONFIG_ONLY
    w.state["output_dir"] = Path("/tmp/dcent-test-3")
    pf = await w._do_preflight()
    assert pf["ok"] is False
    ssh = next(c for c in pf["checks"] if c["name"] == "ssh_auth")
    assert ssh["ok"] is False


@pytest.mark.asyncio
async def test_wizard_preflight_fails_on_wrong_family_for_full_nand():
    w, _ = _make_wizard()
    w.state["fingerprint"] = {"board_type": "amlogic"}
    w.state["level"] = LEVEL_FULL_NAND
    w.state["output_dir"] = Path("/tmp/dcent-test-4")
    pf = await w._do_preflight()
    access = next(
        c for c in pf["checks"] if c["name"] == "target_storage_accessible"
    )
    assert access["ok"] is False


def test_wizard_authorise_requires_ok_preflight(monkeypatch):
    """The authorise gate must check the preflight_result.ok.

    ``action_authorise`` advances to the execute step when the gate
    passes, which triggers a Textual worker we don't want to spin up
    in unit tests — monkeypatch the auto-fire so we can isolate the
    gate decision.
    """
    w, _ = _make_wizard()
    w.set_step_for_test(STEP_CONFIRM)
    # Stub out the auto-advance side effect (kicks off the @work task).
    monkeypatch.setattr(w, "_run_execute", lambda: None)
    monkeypatch.setattr(w, "_on_step_entered", lambda: None)
    # No preflight result yet.
    w.action_authorise()
    assert w.state["operator_ack"] is False
    # Failed preflight.
    w.state["preflight_result"] = {"ok": False, "checks": [], "error": "nope"}
    w.action_authorise()
    assert w.state["operator_ack"] is False
    # Passing preflight unlocks authorise.
    w.state["preflight_result"] = {"ok": True, "checks": [], "error": ""}
    w.action_authorise()
    assert w.state["operator_ack"] is True


# ---------------------------------------------------------------------------
# H1 canonicalization — production action_authorise() pushes the
# canonical ProofLadderConfirm modal, AND a lab unit evidence-gap double-Y
# precondition fires BEFORE the modal is shown (load-bearing; ADDED for
# parity with ssh_enabler_wizard — strengthens, never weakens).
# ---------------------------------------------------------------------------


class _FakeApp:
    """Captures ``push_screen(modal, callback)`` so we can drive the
    production ``action_authorise`` flow without a live Textual harness.
    """

    def __init__(self) -> None:
        self.pushed: list = []

    def push_screen(self, screen, callback=None):  # noqa: D401
        self.pushed.append((screen, callback))


def _confirm_ready_wizard(target: str):
    w, rec = _make_wizard(target=target)
    w.set_step_for_test(STEP_CONFIRM)
    w.state["fingerprint"] = {"board_type": "zynq"}
    w.state["level"] = LEVEL_FULL_NAND
    w.state["preflight_result"] = {"ok": True, "checks": [], "error": ""}
    return w, rec


def test_action_authorise_pushes_proof_ladder_confirm(monkeypatch):
    """Non-evidence-gap host with passing preflight: a single Y opens
    the canonical modal — NOT the old inline auto-advance. operator_ack
    only flips from the modal callback on a positive result.
    """
    from dcent_toolbox.tui.widgets.confirm import ProofLadderConfirm

    w, _ = _confirm_ready_wizard("10.0.0.1")
    app = _FakeApp()
    monkeypatch.setattr(type(w), "app", property(lambda self: app))
    monkeypatch.setattr(w, "_run_execute", lambda: None)
    monkeypatch.setattr(w, "_on_step_entered", lambda: None)

    w.action_authorise()

    assert len(app.pushed) == 1
    modal, callback = app.pushed[0]
    assert isinstance(modal, ProofLadderConfirm)
    assert w.state["operator_ack"] is False
    assert w.step_key == STEP_CONFIRM

    # Cancel → stays unauthorised.
    callback(None)
    assert w.state["operator_ack"] is False
    assert w.step_key == STEP_CONFIRM

    # Authorise → operator_ack flips and the wizard advances.
    callback(
        ToolResult(
            ok=True,
            proof_ladder_state="local_artifact_only",
            proof_scope="management_reachable_only",
            summary="ok",
            targets=["10.0.0.1"],
        )
    )
    assert w.state["operator_ack"] is True
    assert w.step_key != STEP_CONFIRM


def test_action_authorise_preflight_gate_still_blocks_before_modal(
    monkeypatch,
):
    """The pre-existing preflight-ok preconditions are preserved: no
    preflight / failed preflight → no modal, not authorised.
    """
    w, _ = _make_wizard(target="10.0.0.1")
    w.set_step_for_test(STEP_CONFIRM)
    app = _FakeApp()
    monkeypatch.setattr(type(w), "app", property(lambda self: app))

    # No preflight result.
    w.action_authorise()
    assert app.pushed == []
    assert w.state["operator_ack"] is False

    # Failed preflight.
    w.state["preflight_result"] = {"ok": False, "checks": [], "error": "x"}
    w.action_authorise()
    assert app.pushed == []
    assert w.state["operator_ack"] is False


def test_action_authorise_78_double_y_precondition_blocks_modal(
    monkeypatch,
):
    """LOAD-BEARING: on the lab unit evidence-gap host the FIRST production
    Y must NOT push the modal even with a passing preflight — only the
    second Y (after double_y_count reaches 2) opens the canonical
    ProofLadderConfirm. Non-bypassable by the modal path.
    """
    w, _ = _confirm_ready_wizard("192.168.1.78")
    app = _FakeApp()
    monkeypatch.setattr(type(w), "app", property(lambda self: app))

    w.action_authorise()  # first Y — precondition only
    assert app.pushed == [], "first Y must NOT open the modal on lab unit"
    assert w.state["double_y_count"] == 1
    assert w.state["operator_ack"] is False
    assert w.step_key == STEP_CONFIRM

    w.action_authorise()  # second Y — precondition met, modal opens
    assert len(app.pushed) == 1
    assert w.state["double_y_count"] == 2
    assert w.state["operator_ack"] is False  # modal callback not fired


def test_action_authorise_78_modal_carries_evidence_gap_warning(
    monkeypatch,
):
    """The pushed ProofLadderConfirm for lab unit also raises its own
    evidence-gap banner — defence-in-depth on top of the wizard's
    double-Y precondition.
    """
    w, _ = _confirm_ready_wizard("192.168.1.78")
    app = _FakeApp()
    monkeypatch.setattr(type(w), "app", property(lambda self: app))

    w.action_authorise()  # first Y
    w.action_authorise()  # second Y → modal
    modal, _cb = app.pushed[0]
    assert modal.has_evidence_gap_warning is True


def test_action_authorise_no_app_fallback_but_78_still_gated(monkeypatch):
    """No live App (pure-state path): the fallback still enforces the
    lab unit double-Y precondition before the direct authorise→advance.
    """
    w, _ = _confirm_ready_wizard("192.168.1.78")
    monkeypatch.setattr(w, "_run_execute", lambda: None)
    monkeypatch.setattr(w, "_on_step_entered", lambda: None)

    w.action_authorise()  # first Y — precondition only
    assert w.state["operator_ack"] is False
    assert w.state["double_y_count"] == 1
    assert w.step_key == STEP_CONFIRM

    w.action_authorise()  # second Y — precondition met, fallback fires
    assert w.state["operator_ack"] is True
    assert w.step_key != STEP_CONFIRM


def test_action_back_resets_double_y_count():
    """Stepping back from Confirm clears the lab unit double-Y counter so a
    back→forward path never carries a stale partial count.
    """
    w, _ = _make_wizard(target="192.168.1.78")
    w.set_step_for_test(STEP_CONFIRM)
    w.state["double_y_count"] = 1
    w.state["operator_ack"] = True
    w.action_back()
    assert w.state["double_y_count"] == 0
    assert w.state["operator_ack"] is False


# ---------------------------------------------------------------------------
# Execute step + manifest emission
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_wizard_execute_writes_manifest_for_config_only(tmp_path):
    recorder = _BackupRecorder({
        "ok": True,
        "partitions": [
            {
                "name": "config",
                "path": str(tmp_path / "config_backup.tar.gz"),
                "size_bytes": 1024,
                "sha256": "c" * 64,
                "ok": True,
            },
        ],
        "error": "",
    })
    w, _ = _make_wizard(
        backup_async=recorder,
        output_dir=tmp_path / "out",
    )
    w.state["fingerprint"] = {"board_type": "zynq"}
    w.state["level"] = LEVEL_CONFIG_ONLY
    w.state["operator_ack"] = True
    result = await w._do_execute(on_log=lambda _: None)
    w.state["execute_result"] = result
    w.state["finished_at"] = datetime.now(timezone.utc)
    manifest_path = w._write_manifest(result)
    assert manifest_path.exists()
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["target_ip"] == "10.0.0.1"
    assert manifest["level"] == LEVEL_CONFIG_ONLY
    assert manifest["operator_acknowledged"] is True
    assert len(manifest["partitions"]) == 1


@pytest.mark.asyncio
async def test_wizard_execute_config_only_calls_executor():
    recorder = _BackupRecorder()
    w, _ = _make_wizard(backup_async=recorder)
    w.state["fingerprint"] = {"board_type": "zynq"}
    w.state["level"] = LEVEL_CONFIG_ONLY
    await w._do_execute(on_log=lambda _: None)
    assert len(recorder.calls) == 1
    assert recorder.calls[0]["level"] == LEVEL_CONFIG_ONLY
    assert recorder.calls[0]["target"] == "10.0.0.1"


@pytest.mark.asyncio
async def test_wizard_execute_full_nand_calls_executor():
    recorder = _BackupRecorder()
    w, _ = _make_wizard(backup_async=recorder)
    w.state["fingerprint"] = {"board_type": "zynq"}
    w.state["level"] = LEVEL_FULL_NAND
    await w._do_execute(on_log=lambda _: None)
    assert recorder.calls[0]["level"] == LEVEL_FULL_NAND


@pytest.mark.asyncio
async def test_wizard_execute_amlogic_calls_executor():
    recorder = _BackupRecorder({
        "ok": True,
        "partitions": [
            {
                "name": "amlogic_rootfs_window",
                "path": "/tmp/x.uimage",
                "size_bytes": 0x2800000,
                "sha256": "d" * 64,
                "ok": True,
            },
        ],
        "error": "",
    })
    w, _ = _make_wizard(backup_async=recorder)
    w.state["fingerprint"] = {"board_type": "amlogic"}
    w.state["level"] = LEVEL_AMLOGIC_ROOTFS_WINDOW
    await w._do_execute(on_log=lambda _: None)
    assert recorder.calls[0]["level"] == LEVEL_AMLOGIC_ROOTFS_WINDOW


@pytest.mark.asyncio
async def test_wizard_execute_cv1835_placeholder_does_not_crash():
    async def _stub(**kwargs):
        return {
            "ok": False,
            "partitions": [{
                "name": "cv1835_emmc",
                "path": "",
                "sha256": "",
                "size_bytes": 0,
                "ok": False,
                "note": "not-yet-implemented",
            }],
            "error": "cv1835-emmc-snapshot not yet implemented",
        }
    w, _ = _make_wizard(backup_async=_stub)
    w.state["fingerprint"] = {"board_type": "cvitek"}
    w.state["level"] = LEVEL_CV1835_EMMC_SNAPSHOT
    result = await w._do_execute(on_log=lambda _: None)
    assert result["ok"] is False
    assert "not yet implemented" in (result.get("error") or "")


@pytest.mark.asyncio
async def test_wizard_partial_backup_still_writes_manifest(tmp_path):
    """Some partitions read, some failed — manifest must still be emitted."""

    async def _partial(**kwargs):
        return {
            "ok": False,
            "partitions": [
                {"name": "boot", "sha256": "a" * 64, "size_bytes": 100, "ok": True},
                {"name": "rootfs", "sha256": "", "size_bytes": 0, "ok": False},
                {"name": "upgrade", "sha256": "c" * 64, "size_bytes": 200, "ok": True},
            ],
            "error": "rootfs nanddump failed",
        }

    w, _ = _make_wizard(
        backup_async=_partial,
        output_dir=tmp_path / "out",
    )
    w.state["fingerprint"] = {"board_type": "zynq"}
    w.state["level"] = LEVEL_FULL_NAND
    w.state["operator_ack"] = True
    result = await w._do_execute(on_log=lambda _: None)
    w.state["execute_result"] = result
    w.state["finished_at"] = datetime.now(timezone.utc)
    manifest_path = w._write_manifest(result)
    assert manifest_path.exists()
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert len(manifest["partitions"]) == 3
    ok_count = sum(1 for p in manifest["partitions"] if p["ok"])
    assert ok_count == 2
    assert "rootfs nanddump failed" in manifest["notes"]


@pytest.mark.asyncio
async def test_wizard_execute_exception_caught_and_reported():
    async def _boom(**kwargs):
        raise RuntimeError("ssh exploded mid-dump")

    w, _ = _make_wizard(backup_async=_boom)
    w.state["fingerprint"] = {"board_type": "zynq"}
    w.state["level"] = LEVEL_FULL_NAND
    result = await w._do_execute(on_log=lambda _: None)
    assert result["ok"] is False
    assert "ssh exploded" in result["error"]


# ---------------------------------------------------------------------------
# Cancel / back semantics
# ---------------------------------------------------------------------------


def test_wizard_back_invalidates_authorise():
    w, _ = _make_wizard()
    w.state["operator_ack"] = True
    w.set_step_for_test(STEP_CONFIRM)
    w.action_back()
    assert w.state["operator_ack"] is False


def test_wizard_back_does_nothing_on_first_step():
    w, _ = _make_wizard()
    assert w.step_key == STEP_TARGET
    w.action_back()
    assert w.step_key == STEP_TARGET


# ---------------------------------------------------------------------------
# default_backup_executor smoke (mocking firmware_backup helpers)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_default_executor_config_only_routes_to_backup_full_config(
    tmp_path, monkeypatch
):
    from dcent_toolbox.tui.widgets import nand_backup_wizard as wiz_mod

    captured = {}

    async def _fake_backup_full_config(miner, output_dir, password=None):
        captured["miner"] = miner
        captured["output_dir"] = output_dir
        # Touch the expected file so the wrapper picks up size+sha.
        archive = output_dir / f"config_backup_{miner.ip.replace('.', '_')}.tar.gz"
        archive.parent.mkdir(parents=True, exist_ok=True)
        archive.write_bytes(b"PK\x03\x04test")
        return True

    monkeypatch.setattr(
        "dcent_toolbox.exploits.firmware_backup.backup_full_config",
        _fake_backup_full_config,
    )

    class _M:
        ip = "10.0.0.99"

    result = await wiz_mod.default_backup_executor(
        target="10.0.0.99",
        level=LEVEL_CONFIG_ONLY,
        output_dir=tmp_path / "cfg",
        password=None,
        miner=_M(),
    )
    assert result["ok"] is True
    assert captured["output_dir"] == tmp_path / "cfg"
    assert result["partitions"][0]["name"] == "config"
    assert result["partitions"][0]["ok"] is True
    assert result["partitions"][0]["size_bytes"] > 0


@pytest.mark.asyncio
async def test_default_executor_full_nand_iterates_mtds(tmp_path, monkeypatch):
    from dcent_toolbox.tui.widgets import nand_backup_wizard as wiz_mod

    async def _fake_list(miner, password=None):
        return [
            {"dev": "/dev/mtd0", "name": "boot", "size": 32, "erasesize": 16},
            {"dev": "/dev/mtd1", "name": "rootfs", "size": 144, "erasesize": 16},
        ]

    async def _fake_backup(miner, dev, outfile, password=None):
        outfile.parent.mkdir(parents=True, exist_ok=True)
        outfile.write_bytes(b"DUMP-" + dev.encode("ascii"))
        return True

    monkeypatch.setattr(
        "dcent_toolbox.exploits.firmware_backup.list_mtd_partitions",
        _fake_list,
    )
    monkeypatch.setattr(
        "dcent_toolbox.exploits.firmware_backup.backup_nand_partition",
        _fake_backup,
    )

    class _M:
        ip = "10.0.0.42"

    result = await wiz_mod.default_backup_executor(
        target="10.0.0.42",
        level=LEVEL_FULL_NAND,
        output_dir=tmp_path / "nand",
        password=None,
        miner=_M(),
    )
    assert result["ok"] is True
    assert len(result["partitions"]) == 2
    names = {p["name"] for p in result["partitions"]}
    assert names == {"boot", "rootfs"}


@pytest.mark.asyncio
async def test_default_executor_unknown_level_returns_error(tmp_path):
    from dcent_toolbox.tui.widgets import nand_backup_wizard as wiz_mod

    class _M:
        ip = "10.0.0.1"

    result = await wiz_mod.default_backup_executor(
        target="10.0.0.1",
        level="not-a-level",
        output_dir=tmp_path,
        password=None,
        miner=_M(),
    )
    assert result["ok"] is False
    assert "unknown backup level" in result["error"]


# ---------------------------------------------------------------------------
# Registry entry sanity
# ---------------------------------------------------------------------------


def test_nand_backup_wizard_listed_in_registry():
    from dcent_toolbox.tui.tools import list_tools

    specs = {s.name: s for s in list_tools()}
    assert "nand-backup-wizard" in specs
    spec = specs["nand-backup-wizard"]
    assert spec.risk == "read"
    assert spec.requires_target is True
    assert spec.category == "diagnostics"


# ---------------------------------------------------------------------------
# Outcome dataclass sanity
# ---------------------------------------------------------------------------


def test_wizard_outcome_defaults_cancelled():
    o = WizardOutcome()
    assert o.cancelled is True
    assert o.success is False
    assert o.manifest_path is None


def test_render_steps_render_without_crashing():
    """Smoke: every step body renders for an empty state."""
    w, _ = _make_wizard(target="")
    for key in STEP_ORDER:
        w.set_step_for_test(key)
        body = w._render_body()
        assert isinstance(body, str)
        assert body  # non-empty
        hint = w._render_hint()
        assert isinstance(hint, str)
