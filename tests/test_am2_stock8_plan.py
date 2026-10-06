# SPDX-License-Identifier: GPL-3.0-only
"""Stock8 planning joins real capsule admission without transport authority."""
import argparse
from dataclasses import replace
import io
import json
import tarfile

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from dcent_toolbox.cli.commands import am2_first_install as cli
from dcent_toolbox.core import am2_first_install_executor as dual
from dcent_toolbox.core import am2_stock8_executor as ex
from dcent_toolbox.core import am2_xil_first_install as contract
from tests.test_am2_stock8_executor import setup  # noqa: F401 -- real signed capsule fixture


@pytest.fixture
def backup(tmp_path):
    """Planner tests need no NAND fixture; executor must refuse before backup."""
    destination = tmp_path / "unused-backup"
    destination.mkdir()
    return destination


def _stages(plan):
    return {stage.name: stage for stage in plan.stages}


def _no_authority(plan):
    assert plan.plan_only and not plan.authorizes_execution
    assert not plan.persistent_write_authorized
    assert plan.device_contact == plan.network_contact == "none"
    assert plan.execution_state == "plan_only"


def _read_members(path):
    with tarfile.open(path, "r:gz") as archive:
        return {item.name: archive.extractfile(item).read() for item in archive.getmembers()}


def _write_members(path, members):
    with tarfile.open(path, "w:gz") as archive:
        for name, raw in members.items():
            item = tarfile.TarInfo(name)
            item.size = len(raw)
            archive.addfile(item, io.BytesIO(raw))


def _resigned_variant(inputs, tmp_path, monkeypatch, variant):
    """Use an ephemeral test authority; leave production signature checks real."""
    members = _read_members(inputs.capsule)
    manifest = json.loads(members.pop(contract.MANIFEST_MEMBER))
    members.pop(contract.SIGNATURE_MEMBER)
    if variant == "missing-transition":
        members.pop(ex.MEMBERS["transition.itb"])
    elif variant == "noncanonical-stage1":
        members[contract.STAGE1_MEMBER] += b"\n# different executor\n"
    elif variant == "transition-binding":
        name = ex.MEMBERS["stock8-template.json"]
        template = json.loads(members[name])
        template["transition_sha256"] = "0" * 64
        members[name] = json.dumps(template).encode()
    elif variant == "wrong-target":
        manifest["board_target"] = "am2-s19pro"
    elif variant == "wrong-source":
        manifest["accepted_source_layouts"] = [contract.SOURCE_STOCK_3PART]
    else:
        raise AssertionError(variant)
    manifest["checksums"] = {name: ex._sha(raw) for name, raw in members.items()}
    authority = Ed25519PrivateKey.generate()
    public = authority.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw,
    )
    monkeypatch.setenv("DCENT_RELEASE_PUBKEY_HEX", public.hex())
    encoded = json.dumps(manifest, sort_keys=True).encode()
    members[contract.MANIFEST_MEMBER] = encoded
    members[contract.SIGNATURE_MEMBER] = authority.sign(encoded)
    path = tmp_path / (variant + ".tar.gz")
    _write_members(path, members)
    return path


def test_stock8_without_capsule_reports_implemented_but_incomplete():
    plan = contract.plan_am2_first_install("am2-s19jpro-zynq", ex.SOURCE)
    stages = _stages(plan)
    assert plan.live_executor == "stock8_ram_recovery_posix_ssh_v1"
    assert stages["witnessed capstone"].state == "executor_inputs_incomplete"
    assert stages["dry-run"].state == "blocked_by_capsule"
    assert stages["full-NAND backup + readback"].plan_command == "dcent am2-first-install backup-stock8 --help"
    assert "--recovery-boot --action install --yes" in stages["witnessed capstone"].gate
    assert "restore-stock8" in stages["witnessed capstone"].gate
    assert any("original serial/MAC" in blocker for blocker in plan.blockers)
    assert not any("no stock single-slot" in blocker for blocker in plan.blockers)
    _no_authority(plan)


def test_valid_stock8_plan_matches_executor_admission_but_not_unit_authority(setup, tmp_path):
    inputs, transport, session, _ = setup
    members, digest = ex.executable_stock8_members(inputs.capsule, inputs.board_target)
    before = set(tmp_path.rglob("*"))
    plan = contract.plan_am2_first_install(inputs.board_target, inputs.source_layout, inputs.capsule)
    assert set(tmp_path.rglob("*")) == before
    stages = _stages(plan)
    assert plan.capsule["capsule_sha256"] == digest and "transition.itb" in members
    assert stages["capsule contract"].state == "satisfied"
    assert stages["dry-run"].state == "ready_for_operator"
    assert stages["witnessed capstone"].state == "ready_for_qualified_tester"
    _no_authority(plan)
    with pytest.raises(ValueError, match="confirmation"):
        ex.execute_am2_stock8_first_install(inputs, transport, session)
    with pytest.raises(ValueError, match="recovery image"):
        ex.execute_am2_stock8_first_install(
            replace(inputs, recovery_image=tmp_path / "missing.img"),
            transport, session, confirm=True,
        )
    assert transport.opens == 0 and not session.exists()


@pytest.mark.parametrize("variant", [
    "missing-transition", "noncanonical-stage1", "transition-binding",
    "wrong-target", "wrong-source",
])
def test_signed_contract_is_not_stock8_executor_admission(setup, tmp_path, monkeypatch, variant):
    inputs, transport, session, _ = setup
    candidate = _resigned_variant(inputs, tmp_path, monkeypatch, variant)
    assert contract.inspect_am2_first_install_capsule(candidate).verdict == "capsule_ready"
    plan = contract.plan_am2_first_install(inputs.board_target, ex.SOURCE, candidate)
    stages = _stages(plan)
    assert plan.capsule["verdict"] == "capsule_ready"
    for name in ("capsule contract", "dry-run", "witnessed capstone"):
        assert stages[name].state == "executor_inputs_incomplete"
    assert any("executable capsule inputs:" in blocker for blocker in plan.blockers)
    _no_authority(plan)
    with pytest.raises(ValueError):
        ex.execute_am2_stock8_first_install(
            replace(inputs, capsule=candidate), transport, session, confirm=True,
        )
    assert transport.opens == 0 and not transport.calls and not session.exists()


def test_unsigned_stock8_capsule_remains_refused_before_contact(setup, tmp_path):
    inputs, transport, session, _ = setup
    members = _read_members(inputs.capsule)
    members[contract.SIGNATURE_MEMBER] = bytes(64)
    candidate = tmp_path / "untrusted.tar.gz"
    _write_members(candidate, members)
    plan = contract.plan_am2_first_install(inputs.board_target, ex.SOURCE, candidate)
    assert plan.capsule["verdict"] != "capsule_ready"
    assert _stages(plan)["dry-run"].state == "blocked_by_capsule"
    assert _stages(plan)["witnessed capstone"].state == "executor_inputs_incomplete"
    _no_authority(plan)
    with pytest.raises(ValueError):
        ex.execute_am2_stock8_first_install(
            replace(inputs, capsule=candidate), transport, session, confirm=True,
        )
    assert transport.opens == 0 and not session.exists()


def test_stock8_plan_binds_executable_digest_to_initial_report(setup, monkeypatch):
    inputs, _, _, _ = setup
    original = ex.executable_stock8_members

    def changed_admission(*args):
        members, _ = original(*args)
        return members, "0" * 64

    monkeypatch.setattr(ex, "executable_stock8_members", changed_admission)
    plan = contract.plan_am2_first_install(inputs.board_target, ex.SOURCE, inputs.capsule)
    assert _stages(plan)["dry-run"].state == "executor_inputs_incomplete"
    assert any("capsule changed between" in blocker for blocker in plan.blockers)
    _no_authority(plan)


@pytest.mark.parametrize("source", [
    contract.SOURCE_STOCK_3PART, contract.LAYOUT_VNISH_LEGACY_RAMFS,
    contract.LAYOUT_VNISH_XIL_ROOTFS,
])
def test_other_single_slot_plans_do_not_reuse_stock8_admission(source, monkeypatch):
    def forbidden(*args):
        raise AssertionError("stock8 admission called for another layout")

    monkeypatch.setattr(ex, "executable_stock8_members", forbidden)
    plan = contract.plan_am2_first_install("am2-s19jpro-zynq", source)
    assert plan.live_executor == "not_built"
    assert _stages(plan)["witnessed capstone"].state == "operator_gated_executor_not_built"
    _no_authority(plan)


def test_actual_cli_plan_routes_stock8_admission_without_transport(setup, tmp_path, monkeypatch, capsys):
    inputs, _, _, _ = setup

    def forbidden(*args, **kwargs):
        raise AssertionError("offline planner constructed a transport")

    monkeypatch.setattr(dual, "ParamikoAm2TargetTransport", forbidden)
    parser = argparse.ArgumentParser()
    cli.register(parser.add_subparsers())
    args = parser.parse_args([
        "am2-first-install", "plan", "--board-target", inputs.board_target,
        "--source", ex.SOURCE, "--capsule", str(inputs.capsule),
    ])
    args.output_format = "json"
    before = set(tmp_path.rglob("*"))
    assert cli.run(args) == 0
    assert set(tmp_path.rglob("*")) == before
    result = json.loads(capsys.readouterr().out)
    assert result["live_executor"] == "stock8_ram_recovery_posix_ssh_v1"
    assert not result["authorizes_execution"] and result["device_contact"] == "none"
    assert result["capsule"]["capsule_sha256"] == ex._file_sha(inputs.capsule)
