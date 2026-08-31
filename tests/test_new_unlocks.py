"""Tests for new unlock modules — no network required."""

import asyncio
import json
import httpx

from dcent_toolbox.unlocks.config_backup import ConfigBackup
from dcent_toolbox.unlocks.password_crack import RECOVERY_CREDENTIALS


def test_config_backup_serialization():
    """Test ConfigBackup JSON round-trip."""
    backup = ConfigBackup(
        ip="192.168.1.100",
        firmware="stock",
        timestamp="2026-03-13T12:00:00",
        files={
            "/config/bmminer.conf": '{"pools": []}',
            "/config/network.conf": "dhcp",
        },
        system_info={"hostname": "antminer"},
    )

    json_str = backup.to_json()
    restored = ConfigBackup.from_json(json_str)

    assert restored.ip == "192.168.1.100"
    assert restored.firmware == "stock"
    assert len(restored.files) == 2
    assert "/config/bmminer.conf" in restored.files
    assert restored.system_info["hostname"] == "antminer"


def test_config_backup_to_dict():
    backup = ConfigBackup(
        ip="10.0.0.1",
        firmware="braiinsos",
        timestamp="2026-03-13T12:00:00",
        files={"/etc/bosminer.toml": "content"},
    )
    d = backup.to_dict()
    assert d["ip"] == "10.0.0.1"
    assert d["firmware"] == "braiinsos"


def test_recovery_credentials_not_empty():
    assert len(RECOVERY_CREDENTIALS) >= 10


def test_recovery_credentials_includes_defaults():
    users_and_passes = {(u, p) for u, p in RECOVERY_CREDENTIALS}
    assert ("root", "root") in users_and_passes
    assert ("root", "") in users_and_passes
    assert ("root", "admin") in users_and_passes
    assert ("admin", "admin") in users_and_passes


def test_hostname_injection_import():
    """Verify hostname injection module imports cleanly."""
    from dcent_toolbox.unlocks.hostname_injection import (
        hostname_injection,
        enable_ssh_via_hostname,
        enable_api_via_hostname,
        check_vulnerable,
    )
    assert callable(hostname_injection)
    assert callable(enable_ssh_via_hostname)
    assert callable(enable_api_via_hostname)
    assert callable(check_vulnerable)


def test_hostname_injection_timeout_is_unknown_not_success(monkeypatch):
    """Timeouts are not command execution proof."""
    from dcent_toolbox.unlocks import hostname_injection as module

    class TimeoutClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, exc_type, exc, tb):
            return False

        async def post(self, *args, **kwargs):
            raise httpx.TimeoutException("timed out")

    monkeypatch.setattr(module.httpx, "AsyncClient", TimeoutClient)

    async def run_case():
        return await module.hostname_injection(
            "192.0.2.10",
            "echo test",
            timeout=0.01,
        )

    success, message = asyncio.run(run_case())

    assert success is False
    assert "outcome unknown" in message


def test_firmware_backup_import():
    """Verify firmware backup module imports cleanly."""
    from dcent_toolbox.unlocks.firmware_backup import (
        backup_nand_partition,
        list_mtd_partitions,
        backup_full_config,
    )
    assert callable(backup_nand_partition)
    assert callable(list_mtd_partitions)
    assert callable(backup_full_config)


def test_vnish_probe_import():
    """Verify VNish probe module imports cleanly."""
    from dcent_toolbox.unlocks.vnish_probe import (
        probe_vnish,
        VNishProbeResult,
    )
    assert callable(probe_vnish)

    result = VNishProbeResult(ip="192.168.1.1")
    d = result.to_dict()
    assert d["ip"] == "192.168.1.1"
    assert "api" in d
    assert "eeprom" in d


def test_deep_diag_import():
    """Verify deep diagnostics module imports cleanly."""
    from dcent_toolbox.diagnostics.deep_diag import (
        run_deep_diagnostics,
        DeepDiagResult,
    )
    assert callable(run_deep_diagnostics)

    result = DeepDiagResult(ip="192.168.1.1")
    assert result.health_score == 100  # No failures = 100

    result.failures.append("test failure")
    assert result.health_score < 100


def test_deep_diag_health_scoring():
    from dcent_toolbox.diagnostics.deep_diag import DeepDiagResult

    r = DeepDiagResult(ip="test")
    assert r.health_score == 100

    r.dead_fans = 1
    assert r.health_score == 80

    r.failures = ["a", "b"]
    assert r.health_score == 50

    r.kernel_errors = 20
    assert r.health_score < 50


# ---------------------------------------------------------------------------
# S5-4: validate_tuning fail-closed on unverified / unrecognised board families.
# SAFETY_LIMITS had no BHB68/A3HB7 S21 row -> "BHB68" prefix-matched "BHB6"=S19;
# an unknown family fell through to the wide DEFAULT_LIMITS. Bench voltage scale
# unknown, so fail closed rather than blind-add a (guessed) voltage row.
# ---------------------------------------------------------------------------

from dcent_toolbox.unlocks.eeprom_writer import validate_tuning  # noqa: E402


def test_validate_tuning_bhb68_s21_fails_closed():
    # "BHB68".startswith("BHB6")=S19 (1100-1500 cV). A voltage BHB6 would ALLOW
    # must still be refused because the S21 voltage scale is unverified.
    ok, msg = validate_tuning("BHB68xxx", voltage_cv=1300, frequency_mhz=500)
    assert ok is False
    assert "fail-closed" in msg


def test_validate_tuning_a3hb7_s21_fails_closed():
    ok, msg = validate_tuning("A3HB7xxx", voltage_cv=1300)
    assert ok is False
    assert "fail-closed" in msg


def test_validate_tuning_unknown_family_fails_closed():
    # No prefix match -> must NOT fall through to the wide DEFAULT_LIMITS.
    ok, msg = validate_tuning("ZZZ999", voltage_cv=1000)
    assert ok is False
    assert "fail-closed" in msg


def test_validate_tuning_known_family_still_ok():
    # A recognised family validates normally (no false trip).
    ok, _ = validate_tuning("BHB6xxx", voltage_cv=1300, frequency_mhz=400)
    assert ok is True
    # An out-of-range value on a known family still FAILs on the real limit.
    bad_ok, _ = validate_tuning("BHB6xxx", voltage_cv=1600)
    assert bad_ok is False


def test_validate_tuning_longest_prefix_still_wins():
    # Regression: BHB56 (S19k, 250-500 cV) must still beat BHB5 (S17).
    ok, _ = validate_tuning("BHB56xxx", voltage_cv=400)
    assert ok is True
    over, _ = validate_tuning("BHB56xxx", voltage_cv=1300)  # ok for BHB5, over for BHB56
    assert over is False
