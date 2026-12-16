"""Tests for the BitAxe autoroute on `dcent install` (W13-C, 2026-05-05).

Covers the Bitaxe/DCENT_OS ESP detection probe and the install->ota dispatch path
described in `_maybe_dispatch_bitaxe_to_ota`. The autoroute exists so
operators who type `dcent install <bitaxe_ip>` get the right firmware
flow (OTA HTTP upload) instead of the SSH/NAND flow that has no
applicability to ESP devices.

Detection contract:
  - Probe: GET http://<ip>/api/system/info
  - Positive: response is JSON, contains `ASICModel`, AND >=1 hint key
              from {freeHeap, flashSize, version, boardVersion}.
  - Network error / non-JSON / ambiguous shape: returns False, fall
    through to the regular install flow (never blocks).
"""

from __future__ import annotations

import argparse
from pathlib import Path
from unittest.mock import patch

import pytest

from dcent_toolbox.cli.commands import install as install_command
from dcent_toolbox.cli.help_content import TOPIC_REGISTRY


def test_install_help_surfaces_dcentos_esp_autoroute():
    """`dcent install --help` must name the ESP autoroute, not only SSH/NAND."""
    parser = argparse.ArgumentParser(prog="dcent")
    subparsers = parser.add_subparsers(dest="command")
    install_command.register(subparsers)

    help_text = subparsers.choices["install"].format_help()

    assert "DCENT_OS-for-ESP" in help_text
    assert "Bitaxe-class miners" in help_text
    assert "ESP update/factory .bin" in help_text


def test_install_topic_separates_antminer_ssh_from_esp_ota_usb():
    """Topic help must not regress to Antminer-only / SSH-only install copy."""
    topic = TOPIC_REGISTRY["install"]
    text = "\n".join([topic.title, topic.summary, topic.workflow_example])

    assert "Antminer SSH NAND" in text
    assert "DCENT_OS-for-ESP OTA/USB" in text
    assert "Max, Ultra, Supra, Gamma, Hex Ultra, Hex Supra" in text
    assert "companion signed manifest" in text
    assert "DCENT_OTA_PUBLIC_KEY_HEX" in text
    assert "dcentaxe-bitaxe-gamma-0.3.0-update.bin --dry-run" in text
    assert "dcentaxe-bitaxe-gamma-0.3.0-factory.bin --dry-run" in text
    assert "Important: `install` runs over an ALREADY-OPEN SSH session" not in text


# ---------------------------------------------------------------------------
# Probe-level tests (`_probe_bitaxe`)
# ---------------------------------------------------------------------------


def test_probe_bitaxe_positive_response_returns_true(monkeypatch):
    """A well-formed ESP-Miner /api/system/info response is detected."""
    sample = {
        "ASICModel": "BM1366",
        "freeHeap": 153112,
        "flashSize": 16777216,
        "version": "v2.4.5",
        "boardVersion": "402",
        "hostname": "bitaxe",
        "dcentaxe": {
            "runtimeBoardTarget": "bitaxe-ultra",
            "runtimeDeviceModel": "ultra",
        },
    }

    async def fake_get_json(url, *_args, **_kwargs):
        assert "/api/system/info" in url
        return sample

    monkeypatch.setattr(install_command, "http_get_json", fake_get_json)

    import asyncio

    result = asyncio.run(install_command._probe_bitaxe("192.168.1.50", timeout=1.0))
    is_bitaxe, evidence = result
    assert is_bitaxe is True
    assert "BM1366" in evidence
    assert "dcentos-esp-compatible" in evidence
    assert result.board_target == "bitaxe-ultra"
    assert result.device_model == "ultra"


def test_probe_bitaxe_legacy_gt_identity_is_not_public_gamma(monkeypatch):
    sample = {
        "ASICModel": "BM1370",
        "freeHeap": 153112,
        "flashSize": 16777216,
        "version": "v2.4.5",
        "boardTarget": "bitaxe-gt",
        "deviceModel": "GT",
    }

    async def fake_get_json(url, *_args, **_kwargs):
        assert "/api/system/info" in url
        return sample

    monkeypatch.setattr(install_command, "http_get_json", fake_get_json)

    import asyncio

    result = asyncio.run(install_command._probe_bitaxe("192.168.1.50", timeout=1.0))

    assert result.is_bitaxe is True
    assert result.board_target == "bitaxe-gt"
    assert result.device_model == "gammaturbo"


def test_probe_bitaxe_no_response_returns_false(monkeypatch):
    """Network error / no JSON response => returns False with reason."""

    async def fake_get_json(url, *_args, **_kwargs):
        return None

    monkeypatch.setattr(install_command, "http_get_json", fake_get_json)

    import asyncio

    is_bitaxe, evidence = asyncio.run(
        install_command._probe_bitaxe("192.168.1.50", timeout=1.0)
    )
    assert is_bitaxe is False
    assert "no-json" in evidence


def test_probe_bitaxe_ambiguous_payload_returns_false(monkeypatch):
    """Response containing only `ASICModel` without hint keys is rejected.

    An attacker or unrelated dashboard could expose a bare ASICModel
    field. The probe requires at least one ESP-Miner hint key to make
    the detection load-bearing.
    """

    async def fake_get_json(url, *_args, **_kwargs):
        return {"ASICModel": "FakeChip"}

    monkeypatch.setattr(install_command, "http_get_json", fake_get_json)

    import asyncio

    is_bitaxe, evidence = asyncio.run(
        install_command._probe_bitaxe("192.168.1.50", timeout=1.0)
    )
    assert is_bitaxe is False
    assert "asicmodel-only-no-hints" in evidence


def test_probe_bitaxe_rejects_dcentos_axeos_compat_payload(monkeypatch):
    """A DCENT_OS unit exposes an AxeOS-compatible /api/system/info.

    DCENT_OS (dcentrald) carries `ASICModel` + `version` for pyasic /
    ESP-Miner ecosystem compatibility, so it would otherwise false-positive
    as a BitAxe and route a 23 MB DCENT_OS sysupgrade to the 3 MB BitAxe OTA
    path (the BUG 12 live failure on the S9 at .100). The probe must reject
    it via DCENT_OS-only markers (`firmware=="DCENTos"`, `dcentSwarm`,
    `deviceModel=="Antminer"`) BEFORE the BitAxe verdict.
    """
    # Real dcentrald /api/system/info shape (rest.rs::get_system_info).
    dcentos_info = {
        "firmware": "DCENTos",
        "version": "0.5.0",
        "model": "Antminer (BM1387)",
        "deviceModel": "Antminer S9",
        "ASICModel": "BM1387",
        "axeOSVersion": "0.5.0",
        "api_version": "1.0.0",
        "boardVersion": "9",
        "dcentSwarm": {"color": "gray", "members": []},
    }

    async def fake_get_json(url, *_args, **_kwargs):
        assert "/api/system/info" in url
        return dcentos_info

    monkeypatch.setattr(install_command, "http_get_json", fake_get_json)

    import asyncio

    is_bitaxe, evidence = asyncio.run(
        install_command._probe_bitaxe("203.0.113.100", timeout=1.0)
    )
    assert is_bitaxe is False
    assert "dcentos-not-bitaxe" in evidence


def test_looks_like_dcentos_info_marker_matrix():
    """Each DCENT_OS marker independently identifies a DCENT_OS payload,
    while a real ESP-Miner payload (with ASICModel + version) is NOT matched.
    """
    fn = install_command._looks_like_dcentos_info
    # Each marker on its own is sufficient.
    assert fn({"firmware": "DCENTos"}) is True
    assert fn({"dcentSwarm": {"color": "gray"}}) is True
    assert fn({"deviceModel": "Antminer"}) is True
    assert fn({"model": "Antminer (BM1368)"}) is True
    assert fn({"axeOSVersion": "0.5.0", "api_version": "1.0.0"}) is True
    # A genuine BitAxe / ESP-Miner payload has none of the markers.
    esp_miner = {
        "ASICModel": "BM1366",
        "version": "v2.4.5",
        "freeHeap": 153112,
        "flashSize": 16777216,
        "boardVersion": "402",
        "hostname": "bitaxe",
    }
    assert fn(esp_miner) is False


# ---------------------------------------------------------------------------
# Dispatcher-level tests (`_maybe_dispatch_bitaxe_to_ota`)
# ---------------------------------------------------------------------------


def _make_install_args(target: str = "192.168.1.50", firmware: str = "esp-miner.bin"):
    """Build an argparse.Namespace shaped like `dcent install` args."""
    return argparse.Namespace(
        targets=[target],
        firmware=firmware,
        runtime_binary=None,
        runtime_only=False,
        runtime_config=None,
        artifact_dir=None,
        source="auto",
        skip_backup=False,
        revert_to_stock=False,
        skip_confirm=False,
        revert_timeout=300,
        revert_poll_interval=5.0,
        dry_run=True,  # so OTA can dry-run without real network calls
        install_concurrency=1,
        braiins_package=None,
        accept_degraded_hardware=False,
        accept_vendor_warnings=False,
        password=None,
        output_format="json",
    )


def test_dispatcher_routes_to_ota_when_bitaxe_detected(monkeypatch, capsys):
    """Confirmed BitAxe target => `dcent ota update` is invoked."""
    captured = {"called": False, "args": None}

    def fake_run_update(ota_args):
        captured["called"] = True
        captured["args"] = ota_args

    # Monkeypatch ota.run_update to assert it's called and capture args.
    from dcent_toolbox.cli.commands import ota as ota_command
    monkeypatch.setattr(ota_command, "run_update", fake_run_update)

    # Probe always returns positive.
    monkeypatch.setattr(
        install_command,
        "_is_bitaxe_target_ip",
        lambda ip, timeout=3.0: (
            True,
            "dcentos-esp-compatible: ASICModel=BM1366, hints=['version']",
        ),
    )

    from rich.console import Console
    args = _make_install_args()
    dispatched = install_command._maybe_dispatch_bitaxe_to_ota(args, Console())
    assert dispatched is True
    assert captured["called"] is True
    assert captured["args"] is not None
    assert captured["args"].targets == ["192.168.1.50"]
    assert captured["args"].firmware == "esp-miner.bin"
    # dry_run preserved end-to-end so dispatch is non-destructive in tests
    assert captured["args"].dry_run is True


def test_unpinned_bitaxe_autoroute_rejects_mismatched_manifest(monkeypatch, capsys):
    monkeypatch.setattr(
        "dcent_toolbox.core.firmware_validator.validate_esp32_binary",
        lambda path: (True, "Valid ESP32-S3 app image"),
    )
    monkeypatch.setattr(
        install_command,
        "_is_bitaxe_target_ip",
        lambda ip, timeout=3.0: install_command.BitaxeProbeResult(
            True,
            "dcentos-esp-compatible: ASICModel=BM1366, boardTarget=bitaxe-ultra, deviceModel=ultra",
            board_target="bitaxe-ultra",
            device_model="ultra",
        ),
    )

    from rich.console import Console
    fixture = (
        Path(__file__).parent
        / "fixtures"
        / "dcentaxe_package"
        / "dcentaxe-bitaxe-gamma-0.3.0-update.bin"
    )
    args = _make_install_args(firmware=str(fixture))
    args.output_format = "table"

    dispatched = install_command._maybe_dispatch_bitaxe_to_ota(args, Console())

    assert dispatched is True
    output = capsys.readouterr().out
    assert "boardTarget does not match" in output
    assert "bitaxe-ultra" in output


def test_unpinned_bitaxe_autoroute_blocks_internal_gt_target(monkeypatch, capsys):
    captured = {"called": False}

    def fake_run_update(_ota_args):
        captured["called"] = True

    from dcent_toolbox.cli.commands import ota as ota_command
    monkeypatch.setattr(ota_command, "run_update", fake_run_update)
    monkeypatch.setattr(
        install_command,
        "_is_bitaxe_target_ip",
        lambda ip, timeout=3.0: install_command.BitaxeProbeResult(
            True,
            "dcentos-esp-compatible: ASICModel=BM1370, boardTarget=bitaxe-gt, deviceModel=gt",
            board_target="bitaxe-gt",
            device_model="gt",
        ),
    )

    from rich.console import Console
    args = _make_install_args()
    args.output_format = "table"

    dispatched = install_command._maybe_dispatch_bitaxe_to_ota(args, Console())

    assert dispatched is True
    assert captured["called"] is False
    output = capsys.readouterr().out
    assert "not a public install target" in " ".join(output.split())
    assert "bitaxe-gt" in output


def test_explicit_dcentos_esp_route_dispatches_without_probe(monkeypatch):
    """Pinned ESP route is executable and does not require an HTTP probe first."""
    captured = {"called": False, "args": None}

    def fake_run_update(ota_args):
        captured["called"] = True
        captured["args"] = ota_args

    from dcent_toolbox.cli.commands import ota as ota_command
    monkeypatch.setattr(ota_command, "run_update", fake_run_update)

    def fail_probe(_ip, timeout=3.0):
        raise AssertionError("explicit ESP route should not probe before dispatch")

    monkeypatch.setattr(install_command, "_is_bitaxe_target_ip", fail_probe)

    from rich.console import Console
    args = _make_install_args(firmware="dcentaxe-bitaxe-gamma-0.3.0-update.bin")
    args.route = "dcentos-esp-bitaxe-gamma-ota-usb"
    args.wait = True

    dispatched = install_command._maybe_dispatch_bitaxe_to_ota(args, Console())

    assert dispatched is True
    assert captured["called"] is True
    assert captured["args"].targets == ["192.168.1.50"]
    assert captured["args"].firmware == "dcentaxe-bitaxe-gamma-0.3.0-update.bin"
    assert captured["args"].route_id == "dcentos-esp-bitaxe-gamma-ota-usb"
    assert captured["args"].expected_board_target == "bitaxe-gamma"
    assert captured["args"].expected_device_model == "gamma"
    assert captured["args"].wait is True


def test_explicit_dcentos_esp_route_rejects_mismatched_manifest(monkeypatch, capsys):
    monkeypatch.setattr(
        "dcent_toolbox.core.firmware_validator.validate_esp32_binary",
        lambda path: (True, "Valid ESP32-S3 app image"),
    )

    from rich.console import Console
    fixture = (
        Path(__file__).parent
        / "fixtures"
        / "dcentaxe_package"
        / "dcentaxe-bitaxe-gamma-0.3.0-update.bin"
    )
    args = _make_install_args(firmware=str(fixture))
    args.route = "dcentos-esp-bitaxe-hex-supra-ota-usb"
    args.output_format = "table"

    dispatched = install_command._maybe_dispatch_bitaxe_to_ota(args, Console())

    assert dispatched is True
    output = capsys.readouterr().out
    assert "boardTarget does not match" in output


def test_explicit_non_esp_route_disables_bitaxe_autoroute(monkeypatch):
    """Route pinning must not be overwritten by a positive Bitaxe probe."""
    captured = {"called": False}

    def fake_run_update(_ota_args):
        captured["called"] = True

    from dcent_toolbox.cli.commands import ota as ota_command
    monkeypatch.setattr(ota_command, "run_update", fake_run_update)
    monkeypatch.setattr(
        install_command,
        "_is_bitaxe_target_ip",
        lambda ip, timeout=3.0: (
            True,
            "dcentos-esp-compatible: ASICModel=BM1366, hints=['version']",
        ),
    )

    from rich.console import Console
    args = _make_install_args()
    args.route = "braiinsos-am1-s9-ubi_replace"

    dispatched = install_command._maybe_dispatch_bitaxe_to_ota(args, Console())

    assert dispatched is False
    assert captured["called"] is False


def test_explicit_dcentos_esp_route_requires_firmware(monkeypatch, capsys):
    """Pinned ESP route errors locally instead of falling through to SSH/NAND."""
    captured = {"called": False}

    def fake_run_update(_ota_args):
        captured["called"] = True

    from dcent_toolbox.cli.commands import ota as ota_command
    monkeypatch.setattr(ota_command, "run_update", fake_run_update)

    from rich.console import Console
    args = _make_install_args(firmware=None)
    args.route = "dcentos-esp-bitaxe-gamma-ota-usb"
    args.output_format = "json"

    dispatched = install_command._maybe_dispatch_bitaxe_to_ota(args, Console())
    output = capsys.readouterr().out

    assert dispatched is True
    assert captured["called"] is False
    assert "esp_route_requires_firmware" in output
    assert "dcentos-esp-bitaxe-gamma-ota-usb" in output


def test_dispatcher_falls_through_on_non_bitaxe_response(monkeypatch):
    """Probe returns False (e.g. SSH-only Antminer) => no dispatch."""
    captured = {"called": False}

    def fake_run_update(ota_args):
        captured["called"] = True

    from dcent_toolbox.cli.commands import ota as ota_command
    monkeypatch.setattr(ota_command, "run_update", fake_run_update)
    monkeypatch.setattr(
        install_command,
        "_is_bitaxe_target_ip",
        lambda ip, timeout=3.0: (False, "no-json-response"),
    )

    from rich.console import Console
    args = _make_install_args()
    dispatched = install_command._maybe_dispatch_bitaxe_to_ota(args, Console())
    assert dispatched is False
    assert captured["called"] is False


def test_dispatcher_falls_through_on_network_error(monkeypatch):
    """Probe error (timeout / unreachable) => no dispatch (fail-open).

    Network ambiguity must never block the regular install flow. Real
    Antminer targets with port 80 closed should still go through the
    SSH-based install pipeline.
    """
    captured = {"called": False}

    def fake_run_update(ota_args):
        captured["called"] = True

    from dcent_toolbox.cli.commands import ota as ota_command
    monkeypatch.setattr(ota_command, "run_update", fake_run_update)
    monkeypatch.setattr(
        install_command,
        "_is_bitaxe_target_ip",
        lambda ip, timeout=3.0: (False, "probe-error: Connection refused"),
    )

    from rich.console import Console
    args = _make_install_args()
    dispatched = install_command._maybe_dispatch_bitaxe_to_ota(args, Console())
    assert dispatched is False
    assert captured["called"] is False


def test_dispatcher_skips_multi_target_batches(monkeypatch):
    """Batch installs (CIDR, multi-IP) keep the regular install flow.

    The autoroute is per-target. Multi-IP install batches go through
    the existing batch UI; the operator can use `dcent ota update`
    explicitly for BitAxe-only batches.
    """
    captured = {"probed": False}

    def fake_probe(ip, timeout=3.0):
        captured["probed"] = True
        return (True, "esp-miner: ...")

    monkeypatch.setattr(install_command, "_is_bitaxe_target_ip", fake_probe)

    from rich.console import Console
    args = _make_install_args()
    args.targets = ["192.168.1.50", "192.168.1.51"]
    dispatched = install_command._maybe_dispatch_bitaxe_to_ota(args, Console())
    assert dispatched is False
    # Multi-target shortcut: probe is never called.
    assert captured["probed"] is False


def test_dispatcher_skips_when_firmware_missing(monkeypatch):
    """No --firmware => no dispatch (OTA also requires firmware)."""
    captured = {"probed": False}

    def fake_probe(ip, timeout=3.0):
        captured["probed"] = True
        return (True, "esp-miner: ...")

    monkeypatch.setattr(install_command, "_is_bitaxe_target_ip", fake_probe)

    from rich.console import Console
    args = _make_install_args()
    args.firmware = None
    dispatched = install_command._maybe_dispatch_bitaxe_to_ota(args, Console())
    assert dispatched is False
    assert captured["probed"] is False
