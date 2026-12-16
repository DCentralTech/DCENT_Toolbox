"""Offline entry-point regression. A successful package check alone cannot enable an ESP writer."""
import json
from argparse import Namespace
from hashlib import sha256
from types import SimpleNamespace
from unittest.mock import AsyncMock

from dcent_toolbox.cli.commands import fleet
from dcent_toolbox.core.firmware_validator import EspFlashManifestGate
from dcent_toolbox.core.flash_readiness import build_flash_readiness


def test_ds4432u_install_requires_scoped_acknowledgement(tmp_path, monkeypatch, capsys):
    rows = {r.board_target: r for r in build_flash_readiness()}
    assert "--accept-ds4432u-risk" in " ".join(rows["bitaxe-max"].blockers)
    assert "--accept-ds4432u-risk" not in " ".join(rows["bitaxe-gamma"].blockers)
    image = tmp_path / "update.bin"
    image.write_bytes(b"fixture update")
    digest = sha256(image.read_bytes()).hexdigest()
    manifest = SimpleNamespace(board_target="bitaxe-ultra", update_payload={"sha256": digest})
    gate = EspFlashManifestGate(True, "verified", True, False, manifest=manifest)
    monkeypatch.setattr(fleet, "validate_dcentaxe_esp_flash", lambda *a, **kw: gate)
    device = fleet.FleetDevice(ip="192.0.2.8", hostname="fixture")
    device.board_target, device.board_version = "bitaxe-ultra", "204"
    discover = AsyncMock(return_value=[device])
    writer = AsyncMock(return_value=(True, "accepted"))
    monkeypatch.setattr(fleet, "discover_fleet", discover)
    monkeypatch.setattr("dcent_toolbox.transport.ota.ota_update", writer)
    args = Namespace(firmware=str(image), range="192.0.2.0/24", yes=True, accept_risk=True,
                     output_format="json", dry_run=True)
    fleet.run_update(args)
    plan = json.loads(capsys.readouterr().out)["results"][0]
    assert "DS4432U" in plan["risk_warning"] and not plan["risk_acknowledged"]
    discover.assert_not_awaited()
    args.plan_device = ["192.0.2.8=204", "192.0.2.9=205"]
    fleet.run_update(args)
    planned = json.loads(capsys.readouterr().out)["results"]
    assert [r["board_version"] for r in planned] == ["204", "205"]
    assert planned[0]["risk_scope"] != planned[1]["risk_scope"]
    assert "@ota-update@" in planned[0]["risk_scope"]
    assert all(r["identity_source"] == "operator-supplied" for r in planned)
    discover.assert_not_awaited()
    args.dry_run = False
    fleet.run_update(args)
    row = json.loads(capsys.readouterr().out)["results"][0]
    assert not row["success"] and not row["risk_acknowledged"]
    writer.assert_not_awaited()
    scope = row["risk_scope"]
    assert scope == planned[0]["risk_scope"]
    for invalid in (scope.replace("192.0.2.8", "192.0.2.9"), scope.replace(digest, "0" * 64),
                    scope.replace("204", "205", 1), scope.replace("ota-update", "usb-factory")):
        args.accept_ds4432u_risk = [invalid]
        fleet.run_update(args)
        assert not json.loads(capsys.readouterr().out)["results"][0]["risk_acknowledged"]
        writer.assert_not_awaited()
    args.accept_ds4432u_risk = [scope]
    fleet.run_update(args)
    row = json.loads(capsys.readouterr().out)["results"][0]
    assert row["success"] and row["risk_acknowledged"]
    assert writer.await_args.kwargs["accept_ds4432u_risk"] == (scope,)
    device.board_version = "207"
    args.accept_ds4432u_risk = []
    fleet.run_update(args)
    uncertain = json.loads(capsys.readouterr().out)["results"][0]
    assert not uncertain["success"] and not uncertain["risk_acknowledged"]
    assert writer.await_count == 1
    device.verified_tps_revision = "207"
    fleet.run_update(args)
    assert json.loads(capsys.readouterr().out)["results"][0]["success"]
    assert writer.await_count == 2

    # The electrical acknowledgement only reaches a writer after the package gate.
    refused = EspFlashManifestGate(False, "fixture signature mismatch", False, False)
    monkeypatch.setattr(fleet, "validate_dcentaxe_esp_flash", lambda *a, **kw: refused)
    args.accept_ds4432u_risk = [scope]
    fleet.run_update(args)
    row = json.loads(capsys.readouterr().out)["results"][0]
    assert not row["success"] and "signature mismatch" in row["detail"]
    assert writer.await_count == 2

    from dcent_toolbox.cli.commands.flash import _validate_usb_serial_dcentaxe_manifest
    from dcent_toolbox.transport.esptool_flash import usb_flash
    from dcent_toolbox.core import firmware_validator
    import asyncio
    inspection = SimpleNamespace(kind="esp32_bin", image_type="factory")
    manifest.factory_payload = {"sha256": digest}
    monkeypatch.setattr(firmware_validator, "validate_dcentaxe_esp_flash", lambda *a, **kw: gate)
    factory = dict(device="COM7", payload_digest=digest)
    allow, detail, _ = _validate_usb_serial_dcentaxe_manifest(image, inspection, **factory)
    assert not allow and "--accept-ds4432u-risk" in detail
    usb_scope = f"ds-install-v2@COM7@bitaxe-ultra@unknown@usb-factory@{digest}"
    allow, _, _ = _validate_usb_serial_dcentaxe_manifest(image, inspection, **factory,
                                                          accept_ds4432u_risk=[usb_scope])
    assert allow
    monkeypatch.setattr(firmware_validator, "validate_dcentaxe_esp_flash", lambda *a, **kw: refused)
    assert not _validate_usb_serial_dcentaxe_manifest(image, inspection, **factory,
                                                       accept_ds4432u_risk=[usb_scope])[0]
    image.write_bytes(b"substituted after plan")
    ok, detail = asyncio.run(usb_flash("COM7", str(image), expected_digest=digest))
    assert not ok and "changed after validation" in detail

    # Exercise both install dispatch paths and the build-flash admission.
    from rich.console import Console
    from dcent_toolbox.cli.commands import install, ota as ota_cli, build_flash, flash
    import io
    console = Console(file=io.StringIO())
    forwarded = []
    monkeypatch.setattr(ota_cli, "run_update", forwarded.append)
    monkeypatch.setattr(install, "_is_bitaxe_target_ip", lambda ip: (True, "fixture"))
    for route in ("dcentos-esp-bitaxe-ultra-ota-usb", ""):
        selected = Namespace(targets=[device.ip], route=route, firmware=str(image),
                             accept_ds4432u_risk=[scope], output_format="table")
        assert install._maybe_dispatch_bitaxe_to_ota(selected, console)
        assert forwarded[-1].accept_ds4432u_risk == [scope] and forwarded[-1].targets == [device.ip]
    image.write_bytes(b"fixture update")
    monkeypatch.setattr(firmware_validator, "validate_dcentaxe_esp_flash", lambda *a, **kw: gate)
    monkeypatch.setattr(flash, "_inspect_firmware_local", lambda path: SimpleNamespace(
        kind="esp32_bin", image_type="factory", is_esp32_serial_image=True))
    build_args = dict(accept_unsigned=False, accept_elf_dev=False, yes=True, device="COM7", payload_digest=digest)
    assert not build_flash._gate_esp_flash(console, image, **build_args)
    assert build_flash._gate_esp_flash(console, image, accept_ds4432u_risk=[usb_scope], **build_args)

    from dcent_toolbox.transport import esptool_flash, ota
    usb_writer = AsyncMock(return_value=(True, "fixture"))
    monkeypatch.setattr(esptool_flash, "_write_usb_image", usb_writer)
    assert not asyncio.run(usb_flash("COM7", str(image)))[0]
    assert not asyncio.run(usb_flash("COM8", str(image), accept_ds4432u_risk=[usb_scope]))[0]
    usb_writer.assert_not_awaited()
    assert asyncio.run(usb_flash("COM7", str(image), accept_ds4432u_risk=[usb_scope]))[0]
    usb_writer.assert_awaited_once()
    from dcent_toolbox.tui.tools.wrappers import axe
    gui = asyncio.run(axe._run_axe_flash_usb(targets=[], args={"port": "COM7", "firmware": str(image),
                      "accept_ds4432u_risk": usb_scope}, plan_only=False, on_log=None))
    assert gui.ok and usb_writer.await_count == 2
    monkeypatch.setattr(ota, "validate_esp32_binary", lambda path: (True, "fixture"))
    monkeypatch.setattr(ota, "validate_dcentaxe_esp_flash", lambda *a, **kw: gate)
    monkeypatch.setattr(ota, "_load_signed_manifest_headers", lambda *a, **kw: {})
    reads = AsyncMock(side_effect=[{}, {"boardTarget":"bitaxe-ultra", "boardVersion":"207"}])
    monkeypatch.setattr(ota, "http_get_json", reads)
    result = asyncio.run(ota.ota_update_detailed(device.ip, image, accept_ds4432u_risk=(scope,)))
    assert not result.accepted and "--accept-ds4432u-risk" in result.message
    assert reads.await_count == 2


def test_running_ds_owner_consent_is_separate_from_install(monkeypatch, capsys):
    import asyncio
    from dcent_toolbox.transport import http
    from dcent_toolbox.core.board_catalog import lookup_esp_board_version
    from dcent_toolbox.tui.tools.wrappers import fleet as tui_fleet

    assert lookup_esp_board_version("204").support_status == "experimental"
    assert lookup_esp_board_version("207").support_status == "supported"
    scope = "ds-mining-v1@02:00:00:00:00:01@bitaxe-ultra@204@esp-pool-single@" + "a" * 64
    info = {"boardVersion": "204", "ds4432uScope": scope, "ds4432uChallenge": "fixture",
            "ds4432uRisk": "Unverified voltage and cutoff", "ds4432uAccepted": False}
    monkeypatch.setattr(fleet, "http_get_json", AsyncMock(return_value=info))
    session = AsyncMock(return_value="fixture")
    write = AsyncMock(return_value=SimpleNamespace(status_code=202))
    monkeypatch.setattr(http, "issue_bearer_session", session)
    monkeypatch.setattr(fleet, "http_post", write)
    warnings = []

    def run(accept=(), revoke=(), plan=False, revision="204"):
        def owner(_):
            assert warnings[-1].endswith(scope) and info["ds4432uRisk"] in warnings[-1]
            return "fixture"
        return asyncio.run(fleet.device_rail_decision("192.0.2.1", accept, revoke, plan_only=plan,
                           confirmed_revision=revision, owner_password=owner, show=warnings.append))

    for stale in ("--accept-crash-cut-gap", "all", scope.replace("ds-mining-v1", "ds-install-v2"),
                  scope.replace("00:01", "00:02"), scope.replace("204", "205"),
                  scope.replace("pool-single", "solo-single"), scope.replace("a" * 64, "b" * 64)):
        assert not run([stale])["submitted"]
    assert not run([scope], revision="205")["submitted"]
    assert not run([scope], plan=True)["submitted"]
    assert not run([scope], [scope])["submitted"]
    session.assert_not_awaited()
    write.assert_not_awaited()
    assert run([scope])["submitted"]
    headers = write.await_args.kwargs["headers"]
    assert headers["X-DCENT-Rail-Action"] == "--accept-ds4432u-risk"
    assert headers["X-DCENT-Rail-Scope"] == scope and headers["X-DCENT-PCB-Revision"] == "204"
    assert headers["X-DCENT-Rail-Challenge"] == "fixture"
    assert run(revoke=[scope])["submitted"]
    assert write.await_args.kwargs["headers"]["X-DCENT-Rail-Action"] == "--revoke-ds4432u-risk"
    result = asyncio.run(tui_fleet._run_fleet_rail(targets=["192.0.2.1"], args={}, plan_only=True,
                                                   on_log=warnings.append))
    assert result.ok and result.rows[0]["scope"] == scope and result.device_contact == "read"
    assert write.await_count == 2

    from argparse import ArgumentParser
    parser = ArgumentParser()
    fleet.register(parser.add_subparsers())
    plan = parser.parse_args(["fleet", "rail", "--device", "192.0.2.1", "--plan",
                              "--accept-ds4432u-risk", scope, "--pcb-revision", "192.0.2.1=204"])
    plan.func(plan)
    output = capsys.readouterr()
    assert info["ds4432uRisk"] in output.err
    assert json.loads(output.out)["results"][0]["scope"] == scope
    assert write.await_count == 2
