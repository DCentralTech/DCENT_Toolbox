# SPDX-License-Identifier: GPL-3.0-only
"""Source-binding HOST controls, with explicit authenticated-boundary doubles.

No capsule signatures, key generation, target transport, writer, or boot is
exercised. Actual production journal serialization uses private tmp_path files.
"""
import hashlib
import json
from dataclasses import replace
from types import SimpleNamespace

import pytest

from dcent_toolbox.cli.commands import am2_install_entry as command
from dcent_toolbox.core import am2_install_journey as journey
from dcent_toolbox.core.am2_xil_first_install import Am2FirstInstallCapsuleReport

BRAIINS = "braiins-dual-ubi-mtd7-mtd8"
LUX = "luxos-dual-ubi-mtd7-mtd8"
STOCK = journey.SOURCE_STOCK_8PART
ORDERS = [(BRAIINS, LUX), (LUX, BRAIINS)]
TARGET = "am2-s19jpro-zynq"
MAC = "02:00:00:00:00:01"


def report_for(capsule, sources):
    return Am2FirstInstallCapsuleReport(
        verdict="capsule_ready", capsule_path=str(capsule),
        capsule_sha256=hashlib.sha256(capsule.read_bytes()).hexdigest(),
        board_target=TARGET, accepted_source_layouts=sources,
    )


class NoIO:
    """Only injected observations/owners can act; actual I/O is a test failure."""
    target_host = "192.0.2.10"

    def __init__(self):
        self.events = []

    def open(self):
        self.events.append("open")

    def close(self):
        self.events.append("close")

    def run(self, *args, **kwargs):
        pytest.fail("source-binding control attempted a target command")

    def read_file(self, *args, **kwargs):
        pytest.fail("source-binding control attempted target file I/O")


@pytest.fixture
def local(tmp_path, monkeypatch):
    capsule = tmp_path / "capsule.data"
    capsule.write_bytes(b"authenticated-boundary double, not a signed capsule")
    config = tmp_path / "config.toml"
    config.write_bytes(b"[mining]\nenabled=false\n")
    recovery = tmp_path / "recovery.data"
    recovery.write_bytes(b"local validation double")
    monkeypatch.setattr(journey, "_validate_config_and_recovery", lambda *a: "f" * 64)
    monkeypatch.setattr(journey, "validate_first_install_config", lambda p: p.read_bytes())
    return SimpleNamespace(capsule=capsule, config=config, recovery=recovery,
        artifacts=tmp_path / "backup", session=tmp_path / "session.json", peer=NoIO())


def scope_double(monkeypatch, local, sources):
    report = report_for(local.capsule, sources)
    monkeypatch.setattr(journey, "capsule_scope", lambda p: (report, {"expected": b"runtime double"}))
    return report


@pytest.mark.parametrize("sources", ORDERS + [(BRAIINS,), (LUX,), (STOCK,)])
def test_scope_authenticates_every_declared_source_without_order_selection(local, monkeypatch, sources):
    report = report_for(local.capsule, sources)
    monkeypatch.setattr(journey, "inspect_am2_first_install_capsule", lambda p: report)
    calls = []

    def dual(path, target, source):
        assert path == local.capsule and target == TARGET
        calls.append(source)
        return {"rootfs": b"common signed member double"}, report.capsule_sha256

    def stock(path, target):
        return dual(path, target, STOCK)

    monkeypatch.setattr(journey, "executable_capsule_members", dual)
    monkeypatch.setattr(journey, "executable_stock8_members", stock)
    decoded = []
    monkeypatch.setattr(journey.runtime, "squashfs_files", lambda body: decoded.append(body) or {"decoded": body})
    actual, files = journey.capsule_scope(local.capsule)
    assert actual is report and files == {"decoded": b"common signed member double"}
    assert calls == sorted(sources)
    assert decoded == [b"common signed member double"]


@pytest.mark.parametrize("sources", [(), (BRAIINS, STOCK), (LUX, "unknown-source")])
def test_incompatible_or_empty_scope_refuses_before_any_member_owner(local, monkeypatch, sources):
    monkeypatch.setattr(journey, "inspect_am2_first_install_capsule", lambda p: report_for(p, sources))
    monkeypatch.setattr(journey, "executable_capsule_members", lambda *a: pytest.fail("invalid scope reached owner"))
    monkeypatch.setattr(journey, "executable_stock8_members", lambda *a: pytest.fail("mixed scope reached stock owner"))
    with pytest.raises(journey.Am2FirstInstallError, match="authenticated"):
        journey.capsule_scope(local.capsule)
    assert not local.peer.events


@pytest.mark.parametrize("fault", ["verdict", "digest", "members"])
def test_scope_refuses_authentication_or_common_member_disagreement(local, monkeypatch, fault):
    report = report_for(local.capsule, ORDERS[0])
    if fault == "verdict":
        report = replace(report, verdict="capsule_refused")
    monkeypatch.setattr(journey, "inspect_am2_first_install_capsule", lambda p: report)

    def members(path, target, source):
        body = b"changed" if fault == "members" and source == LUX else b"same"
        digest = "0" * 64 if fault == "digest" and source == LUX else report.capsule_sha256
        return {"rootfs": body}, digest

    monkeypatch.setattr(journey, "executable_capsule_members", members)
    monkeypatch.setattr(journey.runtime, "squashfs_files", lambda *a: pytest.fail("refused scope was decoded"))
    with pytest.raises(journey.Am2FirstInstallError):
        journey.capsule_scope(local.capsule)


def install_doubles(monkeypatch, local, source, *, prepared_source=None, session_source=None):
    original = {"board_target": TARGET, "source_layout": source, "mac": MAC, "boot_id": "old-boot",
        "model": "Antminer X19 Miner Control Board", "compatible": ["xlnx,zynq-7000"],
        "firmware": "braiinsos" if source == BRAIINS else "luxos", "configured_sku_target": TARGET,
        "identity_scope": "controller_and_vendor_configured_sku", "proc_mtd_sha256": "a" * 64,
        "environment": {"miner_hwid": "fixture-unit", "nandboot": "vendor-boot"},
        "firmware_fingerprint": "fixture-source-release"}
    calls = []
    monkeypatch.setattr(journey, "observe_install_source", lambda *a, **k: dict(original))
    monkeypatch.setattr(journey, "capture_dual_ubi_backup", lambda *a: calls.append(("backup", a[2]["source_layout"])) or {})
    monkeypatch.setattr(journey, "prepare_install_entry", lambda **k: SimpleNamespace(
        board_target=TARGET, source_layout=source if prepared_source is None else prepared_source, mac=MAC))
    monkeypatch.setattr(journey, "stage_dual_ubi_restore_source", lambda p, observed, m:
        calls.append(("restore", observed["source_layout"])) or p / "restore.json")

    def executor(inputs, peer, path, **kwargs):
        calls.append(("execute", inputs.source_layout))
        session = {"state": "committed", "source_layout": source if session_source is None else session_source}
        path.write_text(json.dumps(session))
        return session

    monkeypatch.setattr(journey, "execute_am2_first_install", executor)
    monkeypatch.setattr(journey, "_reboot_and_wait", lambda *a, **k: pytest.fail("commit-only control rebooted"))
    return original, calls


def execute(local):
    return journey.execute_install_journey(capsule=local.capsule, artifact_dir=local.artifacts,
        recovery_image=local.recovery, recovery_sha256=None, config=local.config,
        transport=local.peer, session_path=local.session, confirm=True, stop_after_commit=True)


@pytest.mark.parametrize("sources,source", [
    ((BRAIINS, LUX), BRAIINS), ((BRAIINS, LUX), LUX),
    ((LUX, BRAIINS), BRAIINS), ((LUX, BRAIINS), LUX),
    ((BRAIINS,), BRAIINS), ((LUX,), LUX),
])
def test_execution_uses_observed_source_for_restore_owner_and_journal(local, monkeypatch, sources, source):
    scope_double(monkeypatch, local, sources)
    original, calls = install_doubles(monkeypatch, local, source)
    result = execute(local)
    stored = json.loads(local.session.with_name(local.session.name + ".journey.json").read_text())
    assert result["state"] == stored["state"] == "committed_boot_pending"
    assert stored["original"] == original
    assert stored["selected_source_layout"] == source
    assert stored["predeployment_observation"] == original
    assert calls == [("backup", source), ("restore", source), ("execute", source)]
    assert local.peer.events == ["open", "close", "open", "close"]


def test_unsupported_observed_source_cannot_reach_backup_or_transaction(local, monkeypatch):
    scope_double(monkeypatch, local, ORDERS[0])
    _, calls = install_doubles(monkeypatch, local, "unsupported-source")
    with pytest.raises(journey.Am2FirstInstallError, match="observed source"):
        execute(local)
    assert calls == [] and not local.session.exists()
    assert local.peer.events == ["open", "close"]


@pytest.mark.parametrize("fault", ["prepared", "transaction"])
@pytest.mark.parametrize("source,other", [(BRAIINS, LUX), (LUX, BRAIINS)])
def test_other_accepted_source_cannot_replace_captured_source(local, monkeypatch, fault, source, other):
    scope_double(monkeypatch, local, ORDERS[0])
    _, calls = install_doubles(monkeypatch, local, source,
        prepared_source=other if fault == "prepared" else source,
        session_source=other if fault == "transaction" else source)
    with pytest.raises(journey.Am2FirstInstallError, match="changed before deployment|transaction source"):
        execute(local)
    stored = json.loads(local.session.with_name(local.session.name + ".journey.json").read_text())
    assert stored["state"] == "interrupted" and stored["selected_source_layout"] == source
    assert stored["original"]["source_layout"] == source
    assert calls == ([("backup", source)] if fault == "prepared" else
        [("backup", source), ("restore", source), ("execute", source)])
    assert local.peer.events == (["open", "close"] if fault == "prepared" else
        ["open", "close", "open", "close"])


@pytest.mark.parametrize("source,other", [(BRAIINS, LUX), (LUX, BRAIINS)])
def test_live_source_drift_after_backup_refuses_restore_and_executor(local, monkeypatch, source, other):
    scope_double(monkeypatch, local, ORDERS[0])
    original, calls = install_doubles(monkeypatch, local, source)
    observations = [dict(original), {**original, "source_layout": other}]
    monkeypatch.setattr(journey, "observe_install_source", lambda *a, **k: observations.pop(0))
    with pytest.raises(journey.Am2FirstInstallError, match="observed source/unit changed"):
        execute(local)
    assert calls == [("backup", source)] and observations == []
    stored = json.loads(local.session.with_name(local.session.name + ".journey.json").read_text())
    assert stored["state"] == "interrupted" and stored["original"]["source_layout"] == source
    assert not local.session.exists()
    assert local.peer.events == ["open", "close", "open", "close"]



def test_extra_observer_metadata_is_retained_without_changing_stable_source_projection(local, monkeypatch):
    scope_double(monkeypatch, local, ORDERS[0])
    original, calls = install_doubles(monkeypatch, local, LUX)
    later = {**original, "observation_duration_seconds": 1.25}
    observations = [dict(original), later]
    monkeypatch.setattr(journey, "observe_install_source", lambda *a, **k: observations.pop(0))
    result = execute(local)
    assert result["state"] == "committed_boot_pending"
    assert result["original"] == original and result["predeployment_observation"] == later
    assert calls == [("backup", LUX), ("restore", LUX), ("execute", LUX)]
    assert local.peer.events == ["open", "close", "open", "close"]


@pytest.mark.parametrize("field,value", [("boot_id", "different-boot"), ("proc_mtd_sha256", "b" * 64)])
def test_predeployment_stable_context_drift_refuses_before_restore(local, monkeypatch, field, value):
    scope_double(monkeypatch, local, ORDERS[0])
    original, calls = install_doubles(monkeypatch, local, BRAIINS)
    observations = [dict(original), {**original, field: value}]
    monkeypatch.setattr(journey, "observe_install_source", lambda *a, **k: observations.pop(0))
    with pytest.raises(journey.Am2FirstInstallError, match="observed source/unit changed"):
        execute(local)
    assert calls == [("backup", BRAIINS)]
    assert local.peer.events == ["open", "close", "open", "close"]


def test_predeployment_observer_failure_closes_without_restore_or_executor(local, monkeypatch):
    scope_double(monkeypatch, local, ORDERS[0])
    original, calls = install_doubles(monkeypatch, local, BRAIINS)
    def observing(*args, **kwargs):
        if len(local.peer.events) > 2:
            raise OSError("injected read failure")
        return dict(original)
    monkeypatch.setattr(journey, "observe_install_source", observing)
    with pytest.raises(OSError, match="injected read failure"):
        execute(local)
    assert calls == [("backup", BRAIINS)]
    assert local.peer.events == ["open", "close", "open", "close"]


def retained(local, source, *, selected=True):
    state = {"schema": journey.SCHEMA, "state": "new_boot_observed", "reboots": 1,
        "capsule_sha256": hashlib.sha256(local.capsule.read_bytes()).hexdigest(),
        "config_sha256": hashlib.sha256(local.config.read_bytes()).hexdigest(),
        "original": {"board_target": TARGET, "source_layout": source, "mac": MAC, "boot_id": "old-boot"}}
    if selected:
        state["selected_source_layout"] = source
    session = {"board_target": TARGET, "source_layout": source, "mac": MAC,
        "capsule_sha256": state["capsule_sha256"], "target_host": local.peer.target_host}
    return state, session


def write_retained(local, state, session):
    local.session.write_text(json.dumps(session))
    local.session.with_name(local.session.name + ".journey.json").write_text(json.dumps(state))


def resume(local):
    return journey.resume_install_journey(capsule=local.capsule, config=local.config,
        transport=local.peer, session_path=local.session, confirm=True)


@pytest.mark.parametrize("sources,source", [
    ((BRAIINS, LUX), BRAIINS), ((BRAIINS, LUX), LUX),
    ((LUX, BRAIINS), BRAIINS), ((LUX, BRAIINS), LUX),
    ((BRAIINS,), BRAIINS), ((LUX,), LUX),
])
def test_resume_retains_exact_original_source_without_repeating_write(local, monkeypatch, sources, source):
    scope_double(monkeypatch, local, sources)
    state, session = retained(local, source, selected=len(sources) > 1)
    write_retained(local, state, session)
    verified = []
    monkeypatch.setattr(journey, "use_recovery_client_key", lambda *a: None)
    monkeypatch.setattr(journey, "_unit", lambda *a: "new-boot")
    monkeypatch.setattr(journey, "verify_installed_idle", lambda p, original, *a:
        verified.append(original["source_layout"]) or {"state": "installed_idle_verified"})
    monkeypatch.setattr(journey, "execute_am2_first_install", lambda *a, **k: pytest.fail("resume repeated write"))
    result = resume(local)
    assert verified == [source] and result["original"]["source_layout"] == source
    assert result["state"] == "installed_idle_verified"
    assert local.peer.events == ["open", "close", "open", "close"]


@pytest.mark.parametrize("fault", ["transaction", "selected", "unsupported", "missing_transaction_source"])
def test_resume_source_drift_refuses_before_contact_even_when_other_source_is_accepted(local, monkeypatch, fault):
    scope_double(monkeypatch, local, ORDERS[0])
    state, session = retained(local, BRAIINS)
    if fault == "transaction":
        session["source_layout"] = LUX
    elif fault == "selected":
        state["selected_source_layout"] = LUX
    elif fault == "unsupported":
        state["original"]["source_layout"] = "unsupported"
        state["selected_source_layout"] = session["source_layout"] = "unsupported"
    else:
        del session["source_layout"]
    write_retained(local, state, session)
    with pytest.raises(journey.Am2FirstInstallError, match="unit/source differ"):
        resume(local)
    assert local.peer.events == []


@pytest.mark.parametrize("sources", ORDERS + [(BRAIINS,), (LUX,)])
def test_local_plan_does_not_select_first_candidate_for_unobserved_multi_source(local, monkeypatch, capsys, sources):
    report = report_for(local.capsule, sources)
    monkeypatch.setattr(command, "capsule_scope", lambda p: (report, {}))
    monkeypatch.setattr(command, "_validate_config_and_recovery", lambda *a: "f" * 64)
    monkeypatch.setattr(command, "ParamikoAm2TargetTransport", lambda *a, **k: pytest.fail("local plan contacted target"))
    hosts = local.capsule.parent / "known_hosts"
    hosts.write_text("public fixture, unused by no-contact plan\n")
    args = SimpleNamespace(targets=[local.peer.target_host], artifact_dir=str(local.artifacts),
        recovery_image=str(local.recovery), install_config=str(local.config), known_hosts=str(hosts),
        first_install_capsule=str(local.capsule), dry_run=True, yes=False)
    command.run_am2_capsule_install(args, None, "json")
    output = json.loads(capsys.readouterr().out)
    assert output["success"] is True and output["state"] == "dry_run_ready"
    plan = output["plans"][0]
    assert plan["source_layout"] == (sources[0] if len(sources) == 1 else "not_observed")
    assert plan["accepted_source_layouts"] == list(sources)
    assert plan["mac"] == "not_observed" and plan["reboot_performed"] is False
