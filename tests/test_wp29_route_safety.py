"""Offline regressions at destructive route entry points."""

import argparse
import asyncio
import hashlib
import io
import json
import tarfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest

from dcent_toolbox.cli.commands import install, ota
from dcent_toolbox.core import installer
from dcent_toolbox.core.miner import Miner, FirmwareType
from dcent_toolbox.preflight import secure_boot_blob


def test_conflicting_origin_requires_separate_acknowledgement(monkeypatch):
    miner = Miner(ip="192.0.2.10", firmware=FirmwareType.VNISH)
    session = SimpleNamespace(
        user="root", upload_bytes=AsyncMock(), close=Mock(),
        exec_command=AsyncMock(return_value=(0, "FW_TYPE=stock\nSOC=zynq\nGATHER_DONE\n")),
    )
    monkeypatch.setattr(installer, "_check_ssh_port", AsyncMock(return_value=True))
    monkeypatch.setattr(installer, "_try_ssh_connect", AsyncMock(return_value=session))

    def plan(**kwargs):
        return asyncio.run(installer.create_install_plan(miner, package=None, **kwargs))

    for kwargs in ({}, {"accept_risk": True}, {"assume_origin": "stock"}):
        blocked = plan(**kwargs)
        assert any("--assume-origin" in error for error in blocked.blockers)
        assert blocked.method is None
        assert blocked.to_dict()["origin_acknowledged"] is False
    reviewed = plan(assume_origin="stock", accept_risk=True)
    assert reviewed.origin_observations == {"detector": "vnish", "gather": "stock"}
    assert all("--assume-origin" not in error for error in reviewed.blockers)
    assert reviewed.is_blocked  # no artifact or identified board

    # Weak stock observations require a declaration. The DCENT self-update
    # is independent of the stock-origin prompt.
    # Model package-verification success at its own boundary with inert bytes.
    from dcent_toolbox.core.install_package import PackageManifest
    from dcent_toolbox.unlocks import s9_stock95_host
    from dcent_toolbox.core import braiins_installer

    class VerifiedFixture(installer.InstallPackage):
        @property
        def signature_status(self):
            return "signed"

    monkeypatch.setattr(s9_stock95_host, "verify_stock95_package", Mock(return_value=None))
    monkeypatch.setattr(braiins_installer, "find_bundled_package", lambda: None)
    # The independent stock-rail classifier has its own hardware/version tests.
    # Supply its prequalified outcome so this control varies origin alone.
    monkeypatch.setattr(installer, "_install_rail_result_for_plan",
                        lambda plan: SimpleNamespace(verdict="FLASHABLE", target_rail=""))
    for origin, count, route in (
        (FirmwareType.STOCK_BITMAIN, 3, "stock-am1-s9-stock_phase1"),
        (FirmwareType.DCENTOS, 10, "dcentos-am1-s9-stock95-capsule"),
    ):
        miner.firmware = origin
        miner.model = "Antminer S9"
        miner.origin_observations = {"http": origin.value}
        gather = (
            f"FW_TYPE={origin.value}\nFW_VER=0.10.0\nGATHER_DONE\nKERNEL_VER=4.4-xilinx\n"
            f"SOC=zynq\nMODEL=Antminer S9\nHWID=am1\nMTD_COUNT={count}\n"
            "ARCH=armv7l\nMAC=02:00:00:00:00:09\nHAS_FLASH_ERASE=yes\nHAS_NANDWRITE=yes\n"
            "UIO_COUNT=0\nHAS_UBIFORMAT=yes\nHAS_UBIUPDATEVOL=yes\nHAS_NANDDUMP=yes\n"
            "HAS_SHA256SUM=yes\nTMP_FREE_KB=180000\nRAM_MB=512\nNAND_BLOCK0=ok\n"
        )
        capsule = origin == FirmwareType.DCENTOS
        if capsule:
            gather += ("HAS_UBI=yes\nACTIVE_SLOT=1\nUBI_MTD_NUM=7\nUBI_VOLS=3\n"
                       "UBI_VOL_NAME=kernel\nUBI_VOL_NAME=rootfs\nUBI_VOL_NAME=rootfs_data\n")
        session.exec_command.return_value = (0, gather)
        package = VerifiedFixture(rootfs=b"hsqs" + bytes(4096), manifest=PackageManifest(
            package_type="sysupgrade", version="0.11.0", board_target="am1-s9", board_family="am1",
            model="Antminer S9"),
            manifest_bytes=b'{"storage_profile":"stock95"}' if capsule else b"")
        control = asyncio.run(installer.create_install_plan(miner, package, accept_risk=True))
        if not capsule:
            assert control.method is None and any("--assume-origin" in msg for msg in control.blockers)
            session.upload_bytes.reset_mock()
            declined = asyncio.run(installer.execute_install(miner, control, package))
            assert not declined.success
            session.upload_bytes.assert_not_awaited()
            control = asyncio.run(installer.create_install_plan(miner, package, assume_origin="stock", accept_risk=True))
        assert control.origin_agreement == "agree"
        assert not control.blockers, control.blockers
        assert control.route_id == route and control.method is not None, control.to_dict()
        assert control.assumed_origin == (None if capsule else "stock")
        miner.origin_observations["http"] = "vnish"
        accepted = asyncio.run(installer.create_install_plan(
            miner, package, assume_origin=origin.value, accept_risk=True,
        ))
        assert not accepted.blockers, accepted.blockers
        assert accepted.route_id == route and accepted.to_dict()["origin_acknowledged"] is True
        # A change on the real target must also be caught when the caller
        # retained its original in-memory Miner and unmodified plan.
        with monkeypatch.context() as patch:
            from dcent_toolbox.core import detector, preflight
            patch.setattr(detector, "detect_firmware", AsyncMock(return_value=miner))
            unchanged = preflight.parse_miner_state(gather)
            patch.setattr(preflight, "gather_miner_state", AsyncMock(return_value=unchanged))
            assert not asyncio.run(installer._origin_execution_error(accepted, miner, package, ""))
            changed = preflight.parse_miner_state(gather + "ORIGIN_MARKER=/usr/bin/dashd:vnish\n")
            patch.setattr(preflight, "gather_miner_state", AsyncMock(return_value=changed))
            for drive in (installer.execute_install, installer.resume_install):
                refused = asyncio.run(drive(miner, accepted, package))
                assert not refused.success and "changed since origin confirmation" in refused.error
        miner.origin_observations["http"] = "luxos"
        for drive in (installer.execute_install, installer.resume_install):
            refused = asyncio.run(drive(miner, accepted, package))
            assert not refused.success and "changed since origin confirmation" in refused.error


def test_revert_stops_before_trigger_on_conflicting_surfaces(monkeypatch):
    miner = Miner(ip="192.0.2.11", firmware=FirmwareType.LUXOS)
    miner.origin_observations = {"http": "stock", "ssh": "luxos"}
    monkeypatch.setattr(install, "detect_firmware", AsyncMock(return_value=miner))
    trigger = AsyncMock(return_value=(False, "fixture"))
    monkeypatch.setattr(install, "_run_revert_ssh_command", trigger)
    monkeypatch.setattr(install, "_wait_for_stock_bitmain", AsyncMock(return_value=None))
    result = asyncio.run(install._revert_to_stock_one(miner, password=""))
    assert result["revert_state"] == "origin_confirmation_required"
    trigger.assert_not_awaited()


@pytest.mark.parametrize("entry", ["directory", "tar", "release", "fleet", "scheduled"])
def test_renamed_blocklisted_content_stops_before_contact(entry, tmp_path, monkeypatch, capsys):
    data = bytes(range(256)) * 4
    monkeypatch.setattr(secure_boot_blob, "_BLOCKLIST_FULL", (hashlib.sha256(data).hexdigest(),))
    source = tmp_path / "package"
    source.mkdir()
    (source / "renamed.bin").write_bytes(data)
    archive = tmp_path / "selected.tar"
    with tarfile.open(archive, "w") as tf:
        member = tarfile.TarInfo("renamed.bin")
        member.size = len(data)
        tf.addfile(member, io.BytesIO(data))
    package = SimpleNamespace(source_path=str(archive if entry != "directory" else source),
                              source_archive_bytes=archive.read_bytes() if entry != "directory" else None)
    if entry == "scheduled":
        from dcent_toolbox.core import detector
        from dcent_toolbox.core.upgrade import executor, scheduler

        probe = AsyncMock()
        planner = AsyncMock(return_value=SimpleNamespace(is_blocked=True, planner_outcome="blocked", blockers=[]))
        monkeypatch.setattr(detector, "detect_firmware", probe)
        monkeypatch.setattr(executor, "create_install_plan", planner)
        store = Mock()
        target = scheduler.UpgradeTarget("192.0.2.20")
        job = scheduler.UpgradeJob("job", str(archive), "00:00", "23:59")
        state = asyncio.run(executor.run_upgrade_target(target, job, store=store, package=package))
        assert state == scheduler.UpgradeState.FAILED
        assert "DCENT-2026-010" in store.update_target.call_args.kwargs["error"]
        probe.assert_not_awaited()
        planner.assert_not_awaited()
    elif entry == "fleet":
        monkeypatch.setattr(ota, "get_targets", lambda _: [Miner(ip="192.0.2.20")])
        monkeypatch.setattr(installer.InstallPackage, "load", lambda *a, **kw: package)
        # On base this boundary is reached without any IOC decision.
        package.validate = Mock(return_value=[])
        package.signature_status = "unsigned"
        from dcent_toolbox.core.install_package import PackageManifest
        package.manifest = PackageManifest()
        args = argparse.Namespace(package=str(archive), output_format="json", accept_vendor_warnings=True)
        ota.run_update_fleet(args)
        assert "DCENT-2026-010" in capsys.readouterr().out
        package.validate.assert_not_called()
    else:
        lookup = Mock(return_value=[])
        monkeypatch.setattr(install, "get_targets", lookup)
        monkeypatch.setattr(install, "_load_validated_install_package", lambda *a, **kw: (package, False))
        args = argparse.Namespace(
            firmware=str(archive if entry == "tar" else source), output_format="json",
            release_board_target="am1-s9" if entry == "release" else None, accept_vendor_warnings=True,
        )
        install.run(args)
        envelope = json.loads(capsys.readouterr().out)
        assert "DCENT-2026-010" in str(envelope.get("errors"))
        lookup.assert_not_called()


def test_retained_component_refused_after_source_replacement(monkeypatch, tmp_path, capsys):
    retained = b"x" * 1024
    monkeypatch.setattr(secure_boot_blob, "_BLOCKLIST_FULL", (hashlib.sha256(retained).hexdigest(),))
    path = tmp_path / "rootfs.img"
    path.write_bytes(b"benign replacement")
    package = installer.InstallPackage(rootfs=retained, source_path=str(path))
    monkeypatch.setattr(install, "_load_validated_install_package", lambda *args, **kwargs: (package, False))
    targets = Mock(return_value=[])
    monkeypatch.setattr(install, "get_targets", targets)
    install.run(argparse.Namespace(firmware=str(path), output_format="json", accept_vendor_warnings=True))
    assert "DCENT-2026-010" in capsys.readouterr().out
    targets.assert_not_called()


def test_acknowledged_install_report_produces_redacted_support_bundle(tmp_path):
    from dcent_toolbox.cli.commands import support

    plan = {
        "ip": "192.0.2.91", "board_target": "am1-s9", "source_firmware": "stock",
        "identity": {"model": "S9", "mac": "02:00:00:00:00:01"},
        "package": {"version": "0.11.0"}, "planner": {"route_id": "example"},
        "risk_acknowledged": True, "checks": [{"severity": "warning", "label": "fixture",
                                               "detail": "excluded marker"}],
    }
    report = install._install_json_envelope(mode="dry_run", success=True, plans=[plan])
    summary = json.loads(report)["summary"]
    assert "support bundle" in summary.get("support_command", "")
    assert summary["issue_url"].startswith("https://github.com/")
    evidence = tmp_path / "report.json"
    evidence.write_text(report)
    manifest = tmp_path / "manifest.json"
    digest = hashlib.sha256(b"backup fixture").hexdigest()
    manifest.write_text(json.dumps({"miner_ip": plan["ip"], "board_target": "am1-s9", "backup_sha256": digest}))
    output = tmp_path / "support.tar.gz"
    parser = argparse.ArgumentParser()
    support.register(parser.add_subparsers())
    args = parser.parse_args(["support", "bundle", "--evidence", str(evidence), "--backup-manifest",
                              str(manifest), "-o", str(output)])
    assert args.func(args) == 0
    with tarfile.open(output) as tf:
        assert tf.getnames() == ["install-evidence.json"]
        data = tf.extractfile(tf.getmembers()[0]).read()
    assert all(marker not in data for marker in (b"excluded marker", b"192.0.2.91", b"02:00:00:00:00:01"))
    saved = json.loads(data)["plans"][0]
    assert saved["model"] == "S9" and saved["reported_backup_sha256"] == digest
    assert args.func(args) == 2  # existing output is protected


def test_wizard_forwards_only_explicit_risk_and_origin(monkeypatch):
    from dcent_toolbox.tui.tools import run_tool
    from tests.test_tool_bridge_wrappers import install_handler_mock

    seen = install_handler_mock(monkeypatch, "dcent_toolbox.cli.commands.install", "run",
                                rows=[], state="dry_run_ready", scope="not_target_contacted")
    for opts, expected in (({"yes": True}, False), ({"accept_risk": "true"}, False),
                           ({"accept_risk": True, "assume_origin": "stock"}, True)):
        asyncio.run(run_tool("install", ["192.0.2.10"], opts, plan_only=True))
        ns = seen["namespace"]
        assert getattr(ns, "accept_risk", False) is expected
        assert getattr(ns, "assume_origin", None) == opts.get("assume_origin")


def test_reviewed_risk_cannot_move_to_a_changed_route(monkeypatch, capsys):
    from tests.test_install_accept_risk import _args, _wire

    calls = _wire(monkeypatch)
    install.run(_args(accept_risk=True, reviewed_risks={"192.168.1.60": {"route_id": "previous"}}))
    receipt = json.loads(capsys.readouterr().out)
    assert calls["execute"] == []
    assert "Review a new plan" in str(receipt["plans"][0]["blockers"])


@pytest.mark.parametrize("target", ["am3-s21pro", "am3-aml-s21pro"])
def test_s21_pro_catalog_selection_requires_separate_risk_and_backup(target, monkeypatch):
    from dcent_toolbox.core.wizard_identity import admit_wizard_artifacts
    from dcent_toolbox.tui.widgets.install_wizard import InstallWizard, PlanStep

    ip = "192.0.2.37"
    # Model the catalog's non-S19-lane stamp. A stale nonblocking stamp
    # must still lead through independent risk and restore checks.
    shared = {"board_target": target, "status": "ready", "first_install": {"status": "unsupported"},
              "artifact": {"expected_filenames": ["s21pro-fixture.tar"]}}
    artifact = SimpleNamespace(path=Path("s21pro-fixture.tar"), kind="sysupgrade", signed=True)
    assert admit_wizard_artifacts([artifact], shared)["admitted"] == [artifact]
    wizard = InstallWizard(targets=[ip], artifacts=[artifact])
    monkeypatch.setattr(wizard, "_current_step", lambda: PlanStep)
    advance = Mock()
    monkeypatch.setattr(wizard, "action_advance", advance)
    warning = {"acknowledgement_required": True, "acknowledged": False}
    wizard.state.update(shared_profiles={ip: shared}, chosen_artifact_path=artifact.path,
                        plan_result=SimpleNamespace(ok=True, rows=[{"ip": ip, "risk_warning": warning}]))
    wizard.action_authorise()
    assert not wizard.state["authorised"]
    advance.assert_not_called()
    plan = installer.InstallPlan(miner=Miner(ip=ip, model="S21 Pro"), board_target=target, source_firmware="stock",
                                 method=installer.InstallMethod.AMLOGIC_ROOTFS_WINDOW)
    assert "restore_verified" in installer.require_restore_verified_for_write(plan)

def test_rc4_executable_fingerprint_survives_stock_and_vnish_labels(monkeypatch):
    from dcent_toolbox.core import detector
    digest = "117135d085c2d68f83e12893aa8fb3a48bf609c65fe3c5c44f8498f78d4e24e6"
    fingerprint = "/opt/dirty-os/dirty-mining-session@" + digest
    miner = Miner(ip="192.0.2.19", firmware=FirmwareType.STOCK_BITMAIN)
    monkeypatch.setattr(detector, "get_credentials", lambda **kw: [("fixture", "")])
    monkeypatch.setattr(detector, "ssh_command", AsyncMock(return_value=f"DIRTY_EXEC_SHA256={digest}\nFW=vnish\n"))
    asyncio.run(detector._detect_via_ssh(miner))
    observed = miner.to_dict().get("origin_observations", {})
    assert observed.get(fingerprint) == "dirtyos" and observed["ssh"] == "vnish"
    assert miner.firmware.value == "dirtyos"
    from dcent_toolbox.core.preflight import parse_miner_state
    state = parse_miner_state(f"DIRTY_EXEC_SHA256={digest}\nFW_TYPE=stock\nGATHER_DONE\n")
    assert state.origin_markers[fingerprint] == "dirtyos" and state.firmware_type == "stock"
    assert not parse_miner_state("DIRTY_EXEC_SHA256=unmatched\nFW_TYPE=stock\n").origin_markers
    from dcent_toolbox.core.vendor_origin import destructive_origin_error
    assert fingerprint in destructive_origin_error({"gather": "stock", **state.origin_markers}, "stock", None, True)
    assert not destructive_origin_error({"gather": "stock", **state.origin_markers}, "stock", "stock", True)

    fixture = json.loads((Path(__file__).parent / "fixtures/wp29_origin_markers.json").read_text())
    for profile_digest in fixture["dirty_rc4"]["profiles"].values():
        state = parse_miner_state(f"DIRTY_EXEC_SHA256={profile_digest}\nFW_TYPE=stock\nGATHER_DONE\n")
        assert state.origin_markers == {fixture["dirty_rc4"]["member"] + "@" + profile_digest: "dirtyos"}
    for sample in fixture["awesome_s19k"]:
        digest = sample["fw_info_sha256"]
        reply = f"FW_INFO_SHA256={digest}\nFW=stock\n"
        monkeypatch.setattr(detector, "ssh_command", AsyncMock(return_value=reply))
        miner = Miner(ip="192.0.2.19", firmware=FirmwareType.VNISH, origin_observations={"http": "vnish"})
        asyncio.run(detector._detect_via_ssh(miner))
        parsed = parse_miner_state(reply + "FW_TYPE=vnish\nGATHER_DONE\n")
        if sample["fw_name"] == "Awesome":
            assert miner.firmware.value == "awesome"
            assert parsed.origin_markers == {"/etc/fw-info@" + digest: "awesome"}
            assert miner.origin_observations["http"] == "vnish" and miner.origin_observations["ssh"] == "stock"
            assert "--assume-origin" in destructive_origin_error(parsed.origin_markers, "vnish", None, True)
        else:
            assert miner.firmware.value == "stock" and not parsed.origin_markers

def test_compromised_source_consent_is_bound_to_observed_target(tmp_path):
    from tests.test_install_preflight import _build_report_with_findings
    report = _build_report_with_findings(["CRITICAL"], ["DCENT-2026-001"])
    report.ip = "192.0.2.50"
    blocked, reasons, _ = install._live_audit_decision(report, True)
    assert blocked and "--accept-compromised-source" in reasons[0]
    for scopes, expected in ((["192.0.2.51"], True), ([report.ip], False)):
        blocked, reasons, warnings = install._live_audit_decision(report, True, device=report.ip, accepted_scopes=scopes)
        assert blocked is expected and "Independently verify" in (reasons or warnings)[0]
    efuse = _build_report_with_findings(["CRITICAL"], ["DCENT-2026-010"])
    assert install._ioc_preflight_decision(efuse, True, compromised_scope=report.ip, accepted_scopes=[report.ip])[0]
    blocked, reasons, _ = install._ioc_preflight_decision(report, True, signed_official=True,
                                                         compromised_scope=report.ip, accepted_scopes=[report.ip])
    assert blocked and "Stop signing and distribution" in reasons[0]

    # A harmless marker comment exercises the actual heuristic scanner.
    script = tmp_path / "etc/init.d/S90fixture"
    script.parent.mkdir(parents=True)
    script.write_text("# monitor-ipsig\n")
    package = SimpleNamespace(signature_status="unsigned", rootfs=b"fixture")
    errors, _ = install._artifact_ioc_preflight(tmp_path, package, False)
    review = next(e for e in errors if "DCENT-2026-012" in e)
    scope = review.split("--accept-compromised-source ")[1].rstrip(".")
    assert len(scope) == 64
    errors, warnings = install._artifact_ioc_preflight(tmp_path, package, False, [scope])
    assert not errors and any("Independently verify" in w for w in warnings)
    package.rootfs = b"changed"
    assert install._artifact_ioc_preflight(tmp_path, package, False, [scope])[0]
    package.rootfs = b"fixture"
    script.write_text("# monitor-ipsig revision 2\n")
    assert install._artifact_ioc_preflight(tmp_path, package, False, [scope])[0]



def test_native_crash_cut_consent_requires_exact_running_subject(monkeypatch, capsys):
    from rich.console import Console
    install._handle_route_explain_only(argparse.Namespace(route="stock-am1-s9-stock_phase1"), Console(), "json")
    review = json.loads(capsys.readouterr().out)["route"].get("mining_consent_review")
    assert review and review["flag"] == "--accept-crash-cut-gap" and not review["acknowledged"]
    from dcent_toolbox.core import crash_cut_consent as consent

    state = dict(schema="dcentos.crash-cut-gap/v1", device_id="unit01", board_target="am2-s17p",
                 revision="1.1", route="native", owner="bm1397", image_sha256="1" * 64,
                 risk_version="1", evidence_class="experimental", gap=True, challenge="fixture-nonce")
    monkeypatch.setattr(consent, "http_get_json", AsyncMock(return_value=state))
    posts = AsyncMock()
    monkeypatch.setattr(consent, "http_post", posts)
    show = Mock()
    def decide(accepted=(), revoked=(), revision="1.1", device="192.0.2.91", plan_only=False):
        return asyncio.run(consent.native_rail_decision(device, accepted, revoked, plan_only=plan_only,
                           confirmed_revision=revision, owner_password=lambda _: "fixture", show=show))
    scope = decide(plan_only=True)["scope"]
    assert scope and consent.WARNING in show.call_args.args[0]
    for field, replacement in (("device_id", "unit02"), ("revision", "1.2"), ("route", "firstlight"),
                               ("owner", "another"), ("image_sha256", "2" * 64), ("risk_version", "2")):
        with monkeypatch.context() as patch:
            patch.setitem(state, field, replacement)
            assert not decide([scope])["submitted"]
    assert not decide(["--accept-risk"])["submitted"]
    assert not decide([scope], revision="1.2")["submitted"]
    assert not decide([scope], device="192.0.2.92")["submitted"]
    posts.assert_not_awaited()
    for action, expected in ((consent.FLAG, True), ("--revoke-crash-cut-gap", False)):
        binding = {key: state[key] for key in consent.BINDING_FIELDS}
        posts.side_effect = [SimpleNamespace(status_code=200, json=lambda: {"token": "fixture"}),
                             SimpleNamespace(status_code=200, json=lambda: {"binding": binding, "accepted": expected})]
        out = decide([scope] if expected else (), () if expected else [scope])
        assert out["submitted"] and out["acknowledged"] is expected
        assert posts.call_args.kwargs["json_data"] == {"action": action, "binding": binding, "challenge": state["challenge"]}

    from dcent_toolbox.tui.install.mining_consent import review_mining_consent
    screen = SimpleNamespace(app=SimpleNamespace(push_screen_wait=AsyncMock()), notify=Mock())

    async def wizard_tool(name, devices, args, *, plan_only, on_log=None):
        assert name == "fleet-rail" and devices == ["192.0.2.91"]
        if plan_only:
            assert not args
            on_log(consent.WARNING + "\n" + scope)
            return SimpleNamespace(ok=True, rows=[{"scope": scope, "flag": consent.FLAG}])
        assert args == {"accept_crash_cut_gap": scope, "pcb_revision": "1.1"}
        return SimpleNamespace(ok=True, summary="Device confirmed the scoped choice.")

    tool = AsyncMock(side_effect=wizard_tool)
    for decision in (None, {"decision": "--accept-risk"}, {"decision": consent.FLAG, "pcb_revision": "1.1"}):
        screen.app.push_screen_wait.return_value = decision
        asyncio.run(review_mining_consent(screen, "192.0.2.91", tool))
    assert [call.kwargs["plan_only"] for call in tool.await_args_list] == [True, True, True, False]
    assert consent.WARNING in screen.app.push_screen_wait.await_args.args[0]._tool_title
