# SPDX-License-Identifier: GPL-3.0-only
"""C2 first-light CLI: one-command beta journey behind ONE consent gate.

Desk acceptance for the C2 tool-journey lane
(internal development notes):

* ``dcent firstlight`` composes the existing beta_journey stages
  (enroll -> detect -> fetch -> backup -> install -> reconnect ->
  observe) behind a single enrollment/consent interaction — and proves
  NO target contact happens without that consent (the fake device's
  ``opens`` counter stays at zero);
* stage composition and the single enrollment (one journey_id across a
  fresh run and both --resume runs, across the operator-reboot split);
* fail-closed: a refused stage fails the whole run with the exact
  remedy, and a wrong-artifact refusal happens before any further
  contact;
* ``dcent revert`` runs the real journey restore (AM2 stock8 executor)
  with its own one consent, and refuses bare-IP invocations with the
  documented executor gap (no contact, no faked success).

Everything is offline: the same simulated-device fixture family as
tests/test_beta_journey.py stands in for the miner; no sockets exist.
"""
from __future__ import annotations

import argparse
import io
import json
from pathlib import Path
import tarfile

import pytest

from dcent_toolbox.cli.commands import firstlight as fl
from dcent_toolbox.cli.commands import revert as revert_cmd
from dcent_toolbox.core import beta_journey as journey
from dcent_toolbox.core import am2_stock_restore as restore
from tests.test_am2_stock8_executor import setup  # noqa: F401 -- signed-capsule fixture
from tests.test_am2_stock_recovery import backup  # noqa: F401 -- shared NAND source
from tests.test_beta_journey import (  # noqa: F401 -- fixtures reused across modules
    TARGET,
    JourneySimulatedDevice,
    known_hosts,
)

HOST = "192.0.2.10"


@pytest.fixture
def sim(setup, backup):  # noqa: F811
    _, _, _, files = setup
    return JourneySimulatedDevice(backup), files


@pytest.fixture
def inputs(setup):  # noqa: F811
    return setup[0]


def _firstlight_args(tmp_path, inputs, known_hosts_path, **over):
    return argparse.Namespace(
        command="firstlight",
        output_format=over.pop("output_format", "json"),
        target=over.pop("target", TARGET),
        workspace=str(tmp_path / "journey"),
        host=over.pop("host", HOST),
        capsule=over.pop("capsule", str(inputs.capsule)),
        recovery_image=over.pop("recovery_image", str(inputs.recovery_image)),
        install_config=over.pop("install_config", str(inputs.config)),
        known_hosts=str(known_hosts_path),
        username="root",
        identity_file=None,
        password=None,
        resume=over.pop("resume", False),
        allow_host_change=over.pop("allow_host_change", False),
        yes=over.pop("yes", True),
        verbose=False,
        quiet=False,
    )


def _run_firstlight(monkeypatch, capsys, device, args):
    monkeypatch.setattr(fl, "build_transport", lambda ns, record=None: device)
    opens_before = device.opens
    rc = fl.run(args)
    out = capsys.readouterr().out
    payload = json.loads(out) if args.output_format == "json" else out
    return rc, payload, opens_before


def _revert_args(workspace, known_hosts_path, **over):
    return argparse.Namespace(
        command="revert",
        output_format=over.pop("output_format", "json"),
        ip=over.pop("ip", HOST),
        workspace=str(workspace) if workspace else None,
        known_hosts=str(known_hosts_path) if known_hosts_path else None,
        username="root",
        identity_file=None,
        password=None,
        yes=over.pop("yes", True),
        verbose=False,
        quiet=False,
    )


def _run_revert(monkeypatch, capsys, device, args):
    monkeypatch.setattr(revert_cmd, "build_transport", lambda ns, record=None: device)
    opens_before = device.opens
    rc = revert_cmd.run(args)
    out = capsys.readouterr().out
    payload = json.loads(out) if args.output_format == "json" else out
    return rc, payload, opens_before


def _reboot_operator(device, files):
    """Simulate the operator power-cycling the miner into the recovery image.

    The toolbox never reboots the miner; this is the physical action the
    stopped run asks for (same materialization as the journey desk test).
    """
    device.phase = "recovery"
    device.files["/usr/sbin/dcent-stock-stage2"] = files["stock8-stage2.sh"]
    migration_key = next(key for key in device.files if key.endswith("/migration.container"))
    with tarfile.open(fileobj=io.BytesIO(device.files[migration_key][1048576:])) as archive:
        device.files["/tmp/dcent-stock-recovery/inputs/request"] = archive.extractfile(
            "request"
        ).read()


def _complete_firstlight(monkeypatch, capsys, device, files, tmp_path, inputs, hosts):
    """Drive the whole journey through the CLI, including the reboot split."""
    args = _firstlight_args(tmp_path, inputs, hosts)
    rc, payload, _ = _run_firstlight(monkeypatch, capsys, device, args)
    assert rc == 0 and payload["state"] == "stopped_for_reboot"
    _reboot_operator(device, files)
    args2 = _firstlight_args(tmp_path, inputs, hosts, resume=True)
    _run_firstlight(monkeypatch, capsys, device, args2)  # observe_not_native rc 1
    device.phase = "native"
    args3 = _firstlight_args(tmp_path, inputs, hosts, resume=True)
    rc, payload, _ = _run_firstlight(monkeypatch, capsys, device, args3)
    assert rc == 0 and payload["state"] == "ok"
    return Path(args.workspace)


# ── Argument parsing ─────────────────────────────────────────────────────────


def test_firstlight_registers_and_parses_minimum_arguments():
    import argparse as _argparse

    from dcent_toolbox.cli.commands import register_all

    parser = _argparse.ArgumentParser(prog="dcent")
    subparsers = parser.add_subparsers(dest="command")
    register_all(subparsers)
    args = parser.parse_args(
        [
            "firstlight", TARGET,
            "--workspace", "w", "--host", HOST, "--capsule", "c",
            "--recovery-image", "r", "--install-config", "i",
            "--known-hosts", "k", "--yes",
        ]
    )
    assert args.target == TARGET
    assert args.workspace == "w" and args.host == HOST
    assert args.recovery_image == "r" and args.install_config == "i"
    assert args.known_hosts == "k" and args.yes is True
    assert args.func is fl.run
    assert parser.parse_args(["firstlight", "--workspace", "w", "--resume"]).resume is True


def test_revert_registers_and_parses_bare_ip_and_workspace():
    import argparse as _argparse

    from dcent_toolbox.cli.commands import register_all

    parser = _argparse.ArgumentParser(prog="dcent")
    subparsers = parser.add_subparsers(dest="command")
    register_all(subparsers)
    args = parser.parse_args(
        ["revert", HOST, "--workspace", "w", "--known-hosts", "k", "--yes"]
    )
    assert args.ip == HOST and args.workspace == "w" and args.yes is True
    assert args.func is revert_cmd.run


# ── The single consent: no contact before it ─────────────────────────────────


def test_json_without_yes_confirms_required_and_contacts_nothing(
    monkeypatch, capsys, sim, inputs, tmp_path, known_hosts  # noqa: F811
):
    device, _ = sim
    args = _firstlight_args(tmp_path, inputs, known_hosts, yes=False, output_format="json")
    rc, payload, _ = _run_firstlight(monkeypatch, capsys, device, args)
    assert rc == 0
    assert payload["state"] == "confirmation_required"
    assert payload["proof_scope"] == "not_target_contacted"
    assert payload["device_contact"] == "none"
    assert payload["consent"] == "not_granted"
    assert payload["steps"]["detect"] == "not_run"
    assert device.opens == 0
    # Enrollment itself is offline: the plan was recorded, no miner contact.
    record = journey.load_journey(Path(args.workspace))
    assert record["steps"]["enroll"]["state"] == "ok"
    assert set(record["steps"]) == {"enroll"}


def test_interactive_decline_contacts_nothing(
    monkeypatch, capsys, sim, inputs, tmp_path, known_hosts  # noqa: F811
):
    device, _ = sim
    monkeypatch.setattr("builtins.input", lambda prompt="": "n")
    args = _firstlight_args(tmp_path, inputs, known_hosts, yes=False, output_format="table")
    rc, _, _ = _run_firstlight(monkeypatch, capsys, device, args)
    assert rc == 0
    assert device.opens == 0
    record = journey.load_journey(Path(args.workspace))
    assert set(record["steps"]) == {"enroll"}


def test_resume_without_retained_record_refuses_before_contact(
    monkeypatch, capsys, sim, inputs, tmp_path, known_hosts  # noqa: F811
):
    device, _ = sim
    (tmp_path / "journey").mkdir()
    args = _firstlight_args(tmp_path, inputs, known_hosts, resume=True)
    rc, payload, _ = _run_firstlight(monkeypatch, capsys, device, args)
    assert rc == 1
    assert payload["state"] == "refused"
    assert payload["error"]["mode"] == "out_of_order"
    assert payload["device_contact"] == "none"
    assert device.opens == 0


def test_unknown_model_refuses_enrollment_before_contact(
    monkeypatch, capsys, sim, inputs, tmp_path, known_hosts  # noqa: F811
):
    device, _ = sim
    args = _firstlight_args(tmp_path, inputs, known_hosts, target="s21-xp")
    rc, payload, _ = _run_firstlight(monkeypatch, capsys, device, args)
    assert rc == 1
    assert payload["state"] == "refused"
    assert payload["error"]["mode"] == "unknown_model"
    assert "--image list" in payload["error"]["remedy"]
    assert device.opens == 0
    assert not (tmp_path / "journey" / "beta-journey.json").exists()


def test_missing_enrollment_inputs_refuse_before_contact(
    monkeypatch, capsys, sim, inputs, tmp_path, known_hosts  # noqa: F811
):
    device, _ = sim
    args = _firstlight_args(tmp_path, inputs, known_hosts, capsule=None)
    rc, payload, _ = _run_firstlight(monkeypatch, capsys, device, args)
    assert rc == 1
    assert payload["state"] == "refused"
    assert payload["error"]["mode"] == "missing_input"
    assert "--capsule" in payload["error"]["message"]
    assert device.opens == 0
    assert not (tmp_path / "journey" / "beta-journey.json").exists()


# ── Stage composition: one enrollment, one journey, operator reboot split ────


def test_full_firstlight_composition_across_the_operator_reboot(
    monkeypatch, capsys, sim, inputs, tmp_path, known_hosts  # noqa: F811
):
    device, files = sim

    # Run 1: consented end-to-end until the toolbox's honest stop — install
    # is committed but the operator reboot has not happened yet.
    args = _firstlight_args(tmp_path, inputs, known_hosts)
    rc, payload, _ = _run_firstlight(monkeypatch, capsys, device, args)
    assert rc == 0
    assert payload["state"] == "stopped_for_reboot"
    assert payload["consent"] == "granted_via_yes"
    assert payload["proof_scope"] == "execution_attempted_only"
    assert payload["steps"] == {
        "detect": "ok", "fetch": "ok", "backup": "ok", "install": "ok",
        "reconnect": "not_run", "observe": "not_run",
    }
    assert payload["device_contact"] == "ssh_root_pinned"
    assert device.opens > 0
    assert "power-cycle" in payload["next_action"].lower()
    assert "--resume" in payload["next_action"]
    record = journey.load_journey(Path(args.workspace))
    assert record["steps"]["install"]["transaction_state"] == "kernel_committed"
    assert record["steps"]["install"]["reboot_performed"] is False
    journey_id = payload["journey_id"]
    assert journey_id == record["journey_id"]

    # The operator power-cycles the miner into the recovery image.
    _reboot_operator(device, files)

    # Run 2 (--resume): reconnect commits; observe honestly reports the
    # native runtime is not up yet and the run fails closed with the remedy.
    args2 = _firstlight_args(tmp_path, inputs, known_hosts, resume=True)
    rc, payload2, _ = _run_firstlight(monkeypatch, capsys, device, args2)
    assert rc == 1
    assert payload2["state"] == "refused"
    assert payload2["error"]["mode"] == "observe_not_native"
    assert payload2["journey_id"] == journey_id  # same enrollment, no re-enroll
    record = journey.load_journey(Path(args2.workspace))
    assert record["steps"]["reconnect"]["state"] == "ok"
    assert record["steps"]["reconnect"]["reboot_performed"] is False

    # The recovery image finishes booting the native DCENT_OS runtime.
    device.phase = "native"

    # Run 3 (--resume): observation completes the first-light journey.
    args3 = _firstlight_args(tmp_path, inputs, known_hosts, resume=True)
    rc, payload3, _ = _run_firstlight(monkeypatch, capsys, device, args3)
    assert rc == 0
    assert payload3["state"] == "ok"
    assert payload3["steps"] == {
        "detect": "ok", "fetch": "ok", "backup": "ok", "install": "ok",
        "reconnect": "ok", "observe": "ok",
    }
    assert payload3["journey_id"] == journey_id  # still the ONE enrollment
    record = journey.load_journey(Path(args3.workspace))
    assert record["steps"]["observe"]["mining_proof_status"] == "proven"
    assert record["steps"]["observe"]["native_version"].startswith("DCENT_OS")
    # The revert path is surfaced as the trial exit.
    assert "dcent revert" in payload3["next_action"]


def test_completed_journey_resume_is_idempotent_without_contact(
    monkeypatch, capsys, sim, inputs, tmp_path, known_hosts  # noqa: F811
):
    device, files = sim
    workspace = _complete_firstlight(
        monkeypatch, capsys, device, files, tmp_path, inputs, known_hosts
    )
    args = _firstlight_args(tmp_path, inputs, known_hosts, resume=True)
    rc, payload, opens_before = _run_firstlight(monkeypatch, capsys, device, args)
    assert rc == 0
    assert payload["state"] == "already_complete"
    assert device.opens == opens_before
    assert "dcent revert" in payload["next_action"]
    assert workspace.name


# ── Fail-closed: a refused stage fails the run, exactly ──────────────────────


def _pin_file(tmp_path, filename, digest, boards):
    path = tmp_path / "local-pins.json"
    path.write_text(json.dumps({"pins": [{
        "filename": filename, "sha256": digest, "board_targets": list(boards)}]}))
    return path


def _repack_capsule(members: dict) -> bytes:
    """Rebuild a capsule .tar.gz from raw members (same shape as the real one)."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def test_wrong_pinned_capsule_refuses_before_any_backup_contact(
    monkeypatch, capsys, sim, inputs, tmp_path, known_hosts  # noqa: F811
):
    device, _ = sim
    pin = _pin_file(tmp_path, inputs.capsule.name, "0" * 64, [TARGET])
    monkeypatch.setenv("DCENT_ARTIFACT_PIN_FILE", str(pin))
    args = _firstlight_args(tmp_path, inputs, known_hosts)
    rc, payload, _ = _run_firstlight(monkeypatch, capsys, device, args)
    assert rc == 1
    assert payload["state"] == "refused"
    assert payload["error"]["mode"] == "capsule_pin_mismatch"
    assert "do not install" in payload["error"]["remedy"]
    # Consent was granted, detect ran, and the wrong image stopped the
    # journey BEFORE the backup contact: no install, no write of any kind.
    assert [stage["stage"] for stage in payload["stages"]] == ["detect"]
    assert device.opens == 1
    record = journey.load_journey(Path(args.workspace))
    assert "fetch" not in record["steps"] and "backup" not in record["steps"]
    assert "install" not in record["steps"]


def test_impostor_signature_capsule_is_refused_at_stage_before_any_write(
    monkeypatch, capsys, sim, inputs, tmp_path, known_hosts  # noqa: F811
):
    """Stage admission composes into the one-consent run: a capsule signed
    by the wrong key passes fetch (no pin) and backup, then the install
    stage's Ed25519 admission refuses BEFORE the confirmed transaction."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from dcent_toolbox.core import am2_xil_first_install as contract

    device, _ = sim
    members, _, _ = contract._read_capsule_members(inputs.capsule)
    impostor = Ed25519PrivateKey.generate()
    members["MANIFEST.sig"] = impostor.sign(members["manifest.json"])
    inputs.capsule.write_bytes(_repack_capsule(members))
    args = _firstlight_args(tmp_path, inputs, known_hosts)
    rc, payload, _ = _run_firstlight(monkeypatch, capsys, device, args)
    assert rc == 1
    assert payload["state"] == "refused"
    assert payload["error"]["mode"] == "capsule_stage_refused"
    assert "signature" in payload["error"]["message"].lower()
    # The read-only stages recorded their evidence; the mutating install
    # stage never planned and the executor never staged or ran a script.
    assert [stage["stage"] for stage in payload["stages"]] == ["detect", "fetch", "backup"]
    record = journey.load_journey(Path(args.workspace))
    assert "install" not in record["steps"]
    assert not any("dcent-stock-stage" in call for call in device.calls)


# ── dcent revert: real journey restore, honest executor gap ──────────────────


def test_revert_without_workspace_documents_the_executor_gap(
    monkeypatch, capsys, sim, inputs, tmp_path, known_hosts  # noqa: F811
):
    device, _ = sim
    args = _revert_args(None, None)
    rc, payload, _ = _run_revert(monkeypatch, capsys, device, args)
    assert rc == 1
    assert payload["state"] == "refused"
    assert payload["error"]["mode"] == "no_restore_executor"
    assert payload["device_contact"] == "none"
    assert payload["proof_scope"] == "not_target_contacted"
    # The documented gap names the real, standing alternatives.
    assert "recovery stock" in payload["error"]["remedy"]
    assert "--revert-to-stock" in payload["error"]["remedy"]
    assert "--workspace" in payload["error"]["remedy"]
    assert device.opens == 0


def test_revert_json_without_yes_confirms_required_and_contacts_nothing(
    monkeypatch, capsys, sim, inputs, tmp_path, known_hosts  # noqa: F811
):
    device, files = sim
    workspace = _complete_firstlight(
        monkeypatch, capsys, device, files, tmp_path, inputs, known_hosts
    )
    args = _revert_args(workspace, known_hosts, yes=False)
    rc, payload, opens_before = _run_revert(monkeypatch, capsys, device, args)
    assert rc == 0
    assert payload["state"] == "confirmation_required"
    assert payload["proof_scope"] == "not_target_contacted"
    assert payload["consent"] == "not_granted"
    assert device.opens == opens_before


def test_revert_restores_stock_from_the_journey_backup(
    monkeypatch, capsys, sim, inputs, tmp_path, known_hosts  # noqa: F811
):
    device, files = sim
    workspace = _complete_firstlight(
        monkeypatch, capsys, device, files, tmp_path, inputs, known_hosts
    )
    record = journey.load_journey(workspace)
    # The trial is over: the operator power-cycles into recovery and the
    # restore plan is established through the same simulated-restore seam
    # the journey desk test uses.
    device.phase = "recovery"
    plan_windows = [
        {"name": window.name, "bytes": window.size,
         "sha256": restore._sha(restore.read_window(Path(record["paths"]["backup"]), window))}
        for window in restore.WINDOWS
    ]
    plan = {
        "schema": "dcent-toolbox.am2-stock8-restore-plan.v1",
        "windows": plan_windows,
        "environment": "bootcmd=original\n",
        "backup_sha256": record["steps"]["install"]["backup_sha256"],
    }
    monkeypatch.setattr(restore, "build_stock_restore_plan", lambda *args: plan)
    args = _revert_args(workspace, known_hosts)
    rc, payload, _ = _run_revert(monkeypatch, capsys, device, args)
    assert rc == 0
    assert payload["state"] == "ok"
    assert payload["steps"]["restore"] == "ok"
    assert payload["device_contact"] == "ssh_root_pinned"
    record = journey.load_journey(workspace)
    assert record["steps"]["restore"]["restore_state"] == "stock_restored"
    assert record["steps"]["restore"]["verified_windows"] == len(restore.WINDOWS)
    assert record["steps"]["restore"]["reboot_performed"] is False


# ── RedInstall merge conditions (F1 evidence-gap front gate, F3 custody) ──────

EVIDENCE_GAP_HOST = "203.0.113.78"


def test_evidence_gap_target_refuses_firstlight_before_contact(
    tmp_path, inputs, known_hosts, monkeypatch, capsys, sim  # noqa: F811 -- shadows the module fixture import
):
    device, _ = sim
    args = _firstlight_args(tmp_path, inputs, known_hosts, host=EVIDENCE_GAP_HOST)
    rc, payload, opens_before = _run_firstlight(monkeypatch, capsys, device, args)
    assert rc == 1
    assert payload["state"] == "refused"
    assert payload["error"]["mode"] == "evidence_gap_target_blocked"
    assert payload["device_contact"] == "none"
    assert payload["consent"] == "not_granted"
    assert opens_before == 0


def test_evidence_gap_target_refuses_revert_before_contact(
    tmp_path, known_hosts, monkeypatch, capsys, sim  # noqa: F811 -- shadows the module fixture import
):
    device, _ = sim
    args = _revert_args(None, known_hosts, ip=EVIDENCE_GAP_HOST)
    rc, payload, opens_before = _run_revert(monkeypatch, capsys, device, args)
    assert rc == 1
    assert payload["state"] == "refused"
    assert payload["error"]["mode"] == "evidence_gap_target_blocked"
    assert opens_before == 0


def test_resume_host_mismatch_refuses_and_allow_host_change_proceeds_to_gate(
    tmp_path, inputs, known_hosts, monkeypatch, capsys, sim  # noqa: F811 -- shadows the module fixture import
):
    device, _ = sim
    args = _firstlight_args(tmp_path, inputs, known_hosts, yes=False)
    rc, payload, _ = _run_firstlight(monkeypatch, capsys, device, args)
    assert rc == 0
    assert payload["state"] == "confirmation_required"

    # Different address, no override: refuse offline (custody, RedInstall F3).
    mismatch = _firstlight_args(
        tmp_path, inputs, known_hosts, resume=True, host="10.9.9.9"
    )
    rc, payload, opens_before = _run_firstlight(monkeypatch, capsys, device, mismatch)
    assert rc == 1
    assert payload["state"] == "refused"
    assert payload["error"]["mode"] == "resume_host_mismatch"
    assert opens_before == 0

    # With the explicit override the run continues (still gated by consent).
    override = _firstlight_args(
        tmp_path, inputs, known_hosts,
        resume=True, host="10.9.9.9", yes=False, allow_host_change=True,
    )
    rc, payload, opens_before = _run_firstlight(monkeypatch, capsys, device, override)
    assert rc == 0
    assert payload["state"] == "confirmation_required"
    assert opens_before == 0


# ── RedInstall F1 completion: the XIL25 protected-target gate ─────────────────

XIL25_IP = "203.0.113.25"
XIL25_MAC = fl.XIL25_PROTECTED_MAC


def test_xil25_protected_ip_refuses_firstlight_before_contact(
    tmp_path, inputs, known_hosts, monkeypatch, capsys, sim  # noqa: F811 -- shadows the module fixture import
):
    device, _ = sim
    args = _firstlight_args(tmp_path, inputs, known_hosts, host=XIL25_IP)
    rc, payload, opens_before = _run_firstlight(monkeypatch, capsys, device, args)
    assert rc == 1
    assert payload["state"] == "refused"
    assert payload["error"]["mode"] == "xil25_protected_target"
    assert "--confirm-non-fan-install" in payload["error"]["remedy"]
    assert payload["device_contact"] == "none"
    assert opens_before == 0


def test_xil25_protected_ip_refuses_revert_before_contact(
    tmp_path, known_hosts, monkeypatch, capsys, sim  # noqa: F811 -- shadows the module fixture import
):
    device, _ = sim
    args = _revert_args(None, known_hosts, ip=XIL25_IP)
    rc, payload, opens_before = _run_revert(monkeypatch, capsys, device, args)
    assert rc == 1
    assert payload["state"] == "refused"
    assert payload["error"]["mode"] == "xil25_protected_target"
    assert opens_before == 0


def test_xil25_protected_mac_refused_after_detect_whatever_the_address(
    tmp_path, inputs, known_hosts, monkeypatch, capsys, sim  # noqa: F811 -- shadows the module fixture import
):
    device, _ = sim
    # The protected unit answers on a DIFFERENT address than lab unit: the IP gate
    # cannot see it, detect binds its MAC, and the run refuses right there.
    device.files["/sys/class/net/eth0/address"] = XIL25_MAC.encode() + b"\n"
    args = _firstlight_args(tmp_path, inputs, known_hosts, host="10.9.9.9")
    rc, payload, _ = _run_firstlight(monkeypatch, capsys, device, args)
    assert rc == 1
    assert payload["state"] == "refused"
    assert payload["error"]["mode"] == "xil25_protected_target"
    assert XIL25_MAC in payload["error"]["message"]
    # The refusal lands immediately after the detect contact — never later.
    assert [stage["stage"] for stage in payload["stages"]] == ["detect"]


def test_xil25_rerun_after_refusal_still_refuses_from_record(
    tmp_path, inputs, known_hosts, monkeypatch, capsys, sim  # noqa: F811
):
    device, _ = sim
    # Blind-critic F1 follow-up: the refused first run persists detect ok
    # with the protected MAC; the plain command re-run (auto-resume of the
    # same workspace) must refuse from the record itself, before any new
    # stage or contact.
    device.files["/sys/class/net/eth0/address"] = XIL25_MAC.encode() + b"\n"
    args = _firstlight_args(tmp_path, inputs, known_hosts, host="10.9.9.9")
    rc, payload, _ = _run_firstlight(monkeypatch, capsys, device, args)
    assert rc == 1
    assert payload["error"]["mode"] == "xil25_protected_target"
    rc2, payload2, opens_before = _run_firstlight(monkeypatch, capsys, device, args)
    assert rc2 == 1
    assert payload2["state"] == "refused"
    assert payload2["error"]["mode"] == "xil25_protected_target"
    assert payload2["stages"] == []
    # Refusal happens before any transport open on the re-run.
    assert device.opens == opens_before


# ── RedInstall F2: the revert RAM-recovery prerequisite ───────────────────────


def test_revert_on_native_boot_names_ram_recovery_prerequisite(
    monkeypatch, capsys, sim, inputs, tmp_path, known_hosts  # noqa: F811
):
    device, files = sim
    workspace = _complete_firstlight(
        monkeypatch, capsys, device, files, tmp_path, inputs, known_hosts
    )
    record = journey.load_journey(workspace)
    plan_windows = [
        {"name": window.name, "bytes": window.size,
         "sha256": restore._sha(restore.read_window(Path(record["paths"]["backup"]), window))}
        for window in restore.WINDOWS
    ]
    plan = {
        "schema": "dcent-toolbox.am2-stock8-restore-plan.v1", "windows": plan_windows,
        "environment": "bootcmd=original\n",
        "backup_sha256": record["steps"]["install"]["backup_sha256"],
    }
    monkeypatch.setattr(restore, "build_stock_restore_plan", lambda *args: plan)
    # The unit is still running its NATIVE runtime (no RAM recovery boot):
    # the restore must refuse naming the prerequisite, not a generic mismatch.
    # A natively-running unit legitimately reports the repartitioned map —
    # the fixture serves it the same way the recovery phase does.
    from dcent_toolbox.core.am2_first_install_executor import EXPECTED_PARTITIONS

    device.files["/proc/mtd"] = ('dev:    size   erasesize  name\n' + "".join(
        f'mtd{i}: {size:08x} 00020000 "{name}"\n'
        for i, (name, size) in enumerate(EXPECTED_PARTITIONS))).encode()
    device.files["/proc/cmdline"] = b"console=ttyPS0 ubi.mtd=7,8 root=ubi0:rootfs rw\n"
    args = _revert_args(workspace, known_hosts)
    rc, payload, _ = _run_revert(monkeypatch, capsys, device, args)
    assert rc == 1
    assert payload["state"] == "refused"
    assert payload["error"]["mode"] == "restore_recovery_boot_required"
    assert "recovery image" in payload["error"]["remedy"]
    assert "root=/dev/ram0" in payload["error"]["remedy"]
    # Nothing was restored.
    assert journey.load_journey(workspace)["steps"].get("restore") is None


# ── RedInstall F3: observe-stage same-unit (MAC) re-check on resume ───────────


def test_resume_observe_mac_mismatch_refuses_across_units(
    tmp_path, inputs, known_hosts, monkeypatch, capsys, sim  # noqa: F811 -- shadows the module fixture import
):
    device, files = sim
    args = _firstlight_args(tmp_path, inputs, known_hosts)
    rc, payload, _ = _run_firstlight(monkeypatch, capsys, device, args)
    assert rc == 0 and payload["state"] == "stopped_for_reboot"
    _reboot_operator(device, files)
    args2 = _firstlight_args(tmp_path, inputs, known_hosts, resume=True)
    rc, payload, _ = _run_firstlight(monkeypatch, capsys, device, args2)
    assert rc == 1 and payload["error"]["mode"] == "observe_not_native"
    # The runtime is up now — but a DIFFERENT unit answers the address. The
    # observe stage must refuse instead of recording unit B's facts into
    # unit A's journey (journey_id stays bound to one exact unit).
    device.phase = "native"
    device.files["/sys/class/net/eth0/address"] = b"02:00:00:00:00:99\n"
    args3 = _firstlight_args(tmp_path, inputs, known_hosts, resume=True)
    rc, payload, _ = _run_firstlight(monkeypatch, capsys, device, args3)
    assert rc == 1
    assert payload["state"] == "refused"
    assert payload["error"]["mode"] == "mac_mismatch"
    assert payload["steps"]["observe"] == "not_run"
    retained = journey.load_journey(Path(args.workspace))
    assert "observe" not in retained["steps"]
    assert retained["steps"]["reconnect"]["state"] == "ok"


# ── E2 Drop-1/S9: the am1-s9 firstlight leg through the CLI ───────────────────

from tests.test_am1_s9_journey import (  # noqa: E402
    FakeAm1S9Transport,
    signed_am1_package,
    unsigned_am1_package,
)


def _am1_args(tmp_path, firmware, **over):
    return argparse.Namespace(
        command="firstlight",
        output_format=over.pop("output_format", "json"),
        target=over.pop("target", "am1-s9"),
        workspace=str(tmp_path / "am1-journey"),
        host=over.pop("host", HOST),
        capsule=None,
        recovery_image=None,
        install_config=None,
        known_hosts=None,
        firmware=str(firmware),
        password=over.pop("password", None),
        braiins_package=None,
        username="root",
        identity_file=None,
        resume=over.pop("resume", False),
        allow_host_change=over.pop("allow_host_change", False),
        yes=over.pop("yes", True),
        verbose=False,
        quiet=False,
    )


def _run_am1(monkeypatch, capsys, device, args):
    monkeypatch.setattr(fl, "build_transport", lambda ns, record=None: device)
    opens_before = device.opens
    rc = fl.run(args)
    out = capsys.readouterr().out
    payload = json.loads(out) if args.output_format == "json" else out
    return rc, payload, opens_before


def test_am1_s9_firstlight_composition_across_the_backend_reboot(
    tmp_path, monkeypatch, capsys
):
    firmware = signed_am1_package(tmp_path, monkeypatch)
    device = FakeAm1S9Transport()
    args = _am1_args(tmp_path, firmware)
    rc, payload, _ = _run_am1(monkeypatch, capsys, device, args)
    assert rc == 0
    assert payload["state"] == "stopped_for_reboot"
    assert payload["steps"] == {
        "detect": "ok", "fetch": "ok", "install": "ok",
        "reconnect": "not_run", "observe": "not_run",
    }
    assert payload["device_contact"] == "ssh_stock_installer"
    assert [stage["stage"] for stage in payload["stages"]] == ["detect", "fetch", "install"]
    assert len(device.install_calls) == 1
    journey_id = payload["journey_id"]

    # The standing installer rebooted the unit; the first boot settles.
    device.phase = "native"
    args2 = _am1_args(tmp_path, firmware, resume=True)
    rc, payload, _ = _run_am1(monkeypatch, capsys, device, args2)
    assert rc == 0
    assert payload["state"] == "ok"
    assert payload["steps"]["observe"] == "ok"
    assert payload["journey_id"] == journey_id  # ONE enrollment across both runs
    assert "dcent recovery stock" in payload["next_action"]


def test_am1_s9_json_without_yes_confirms_required_and_contacts_nothing(
    tmp_path, monkeypatch, capsys
):
    firmware = signed_am1_package(tmp_path, monkeypatch)
    device = FakeAm1S9Transport()
    args = _am1_args(tmp_path, firmware, yes=False)
    rc, payload, opens_before = _run_am1(monkeypatch, capsys, device, args)
    assert rc == 0
    assert payload["state"] == "confirmation_required"
    assert payload["device_contact"] == "none"
    assert payload["consent"] == "not_granted"
    assert device.opens == opens_before == 0
    assert not device.install_calls
    # The retained record holds only the offline enrollment.
    record = journey.load_journey(Path(args.workspace))
    assert set(record["steps"]) == {"enroll"}


def test_am1_s9_unsigned_package_refused_at_stage_before_any_install(
    tmp_path, monkeypatch, capsys
):
    firmware = unsigned_am1_package(tmp_path)
    device = FakeAm1S9Transport()
    args = _am1_args(tmp_path, firmware)
    rc, payload, _ = _run_am1(monkeypatch, capsys, device, args)
    assert rc == 1
    assert payload["state"] == "refused"
    assert payload["error"]["mode"] == "capsule_stage_refused"
    assert "signed" in payload["error"]["remedy"]
    assert [stage["stage"] for stage in payload["stages"]] == ["detect"]
    assert not device.install_calls  # the transaction never started


def test_am1_s9_revert_workspace_names_the_standing_alternative(
    tmp_path, monkeypatch, capsys
):
    firmware = signed_am1_package(tmp_path, monkeypatch)
    device = FakeAm1S9Transport()
    args = _am1_args(tmp_path, firmware)
    _run_am1(monkeypatch, capsys, device, args)
    device.phase = "native"
    args2 = _am1_args(tmp_path, firmware, resume=True)
    _run_am1(monkeypatch, capsys, device, args2)
    workspace = Path(args.workspace)
    # The AM2 journey-restore executor cannot serve this leg: honest refusal
    # naming the standing am1-s9 saved-stock transaction.
    revert_args = _revert_args(workspace, None)
    device_opens = device.opens
    rc, payload, _ = _run_revert(monkeypatch, capsys, device, revert_args)
    assert rc == 1
    assert payload["state"] == "refused"
    assert payload["error"]["mode"] == "no_restore_executor"
    assert "dcent recovery stock" in payload["error"]["remedy"]
    assert device.opens == device_opens
