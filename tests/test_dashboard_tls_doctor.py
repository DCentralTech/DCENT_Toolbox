"""Doctor uses the certificate inspector without making unmocked connections."""
import asyncio
from unittest.mock import patch, AsyncMock

import pytest

from dcent_toolbox.core.dashboard_tls import normalize_pin
from dcent_toolbox.core.doctor import CheckStatus, DoctorCheckResult, _check_dashboard_tls, run_doctor


def test_doctor_pin_is_passed_to_transport_and_first_observation_is_untrusted():
    for pin in (None, "a" * 64):
        evidence = {"certificate_sha256": "a" * 64, "pin_verified": pin is not None,
                    "api_matches_certificate": True, "port": 443}
        with patch("dcent_toolbox.core.dashboard_tls.inspect_dashboard_tls", return_value=evidence) as inspect:
            result = asyncio.run(_check_dashboard_tls("fixture.local", 20, pin))
        inspect.assert_called_once_with("fixture.local", expected_pin=pin, timeout=5.0)
        assert result.evidence == evidence
        assert result.status == (CheckStatus.WARNING if pin is None else CheckStatus.PASS)
    with patch("dcent_toolbox.core.dashboard_tls.inspect_dashboard_tls", side_effect=ValueError("pin mismatch")):
        result = asyncio.run(_check_dashboard_tls("fixture.local", 20, "a" * 64))
    assert result.status == CheckStatus.FAIL
    assert "pin mismatch" in result.summary


def test_pin_input_accepts_only_full_sha256():
    assert normalize_pin(":".join(["AB"] * 32)) == "ab" * 32
    for value in ("", "ab", "a" * 63, "g" * 64, "a" * 65):
        with pytest.raises(ValueError):
            normalize_pin(value)


def test_explicit_pin_runs_before_esp_classification_and_failure_stops_other_probes():
    esp = DoctorCheckResult(name="esp_probe", status=CheckStatus.INFO,
                            evidence={"is_bitaxe": True, "device_model": "test"})
    for status in (CheckStatus.PASS, CheckStatus.FAIL):
        check = DoctorCheckResult(name="dashboard_tls", status=status, summary="fixture pin")
        with patch("dcent_toolbox.core.doctor._check_dashboard_tls", new=AsyncMock(return_value=check)) as tls, \
                patch("dcent_toolbox.core.doctor._check_esp_probe", new=AsyncMock(return_value=esp)) as probe, \
                patch("dcent_toolbox.core.doctor._check_preflight", new=AsyncMock()) as ssh:
            report = asyncio.run(run_doctor("fixture.local", tls_pin="a" * 64))
        tls.assert_awaited_once_with("fixture.local", 20.0, "a" * 64)
        assert any(item.name == "dashboard_tls" and item.status == status for item in report.checks)
        if status == CheckStatus.FAIL:
            probe.assert_not_awaited()
            assert len(report.checks) == 1
        else:
            probe.assert_awaited_once()
            assert report.firmware == "bitaxe"
        ssh.assert_not_awaited()
