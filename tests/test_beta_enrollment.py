"""Persisted risk accepts beta wording, never supplies operation/hardware proof."""
from argparse import Namespace
import argparse
import json

import pytest

from dcent_toolbox.core import beta_enrollment as beta


@pytest.fixture(autouse=True)
def private_enrollment(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))


def test_risk_once_persists_and_revoke_removes_enrollment():
    assert beta.status() is False
    with pytest.raises(ValueError, match="accept-risk"):
        beta.enroll(accept_risk=False)
    assert not beta.enrollment_path().exists()
    assert beta.enroll(accept_risk=True) is True
    before = beta.enrollment_path().read_bytes()
    assert beta.enroll(accept_risk=False) is False
    assert beta.enrollment_path().read_bytes() == before
    beta.revoke()
    assert beta.status() is False


@pytest.mark.parametrize("defect", ["policy", "schema", "extra_authority", "time", "truncated"])
def test_stale_or_forged_scope_does_not_enroll(defect):
    beta.enroll(accept_risk=True)
    path = beta.enrollment_path()
    document = json.loads(path.read_bytes())
    if defect == "policy": document["policy_sha256"] = "0" * 64
    if defect == "schema": document["schema"] = "future"
    if defect == "extra_authority": document["skip_signatures"] = True
    if defect == "time": document["accepted_at"] = True
    path.write_text("{" if defect == "truncated" else json.dumps(document))
    assert beta.status() is False


def test_enrollment_never_sets_current_consent_recovery_or_safety_overrides():
    beta.enroll(accept_risk=True)
    args = Namespace(accept_am2_persistent_beta=False, accept_vnish_aml_rootfs_window=False,
                     accept_lab_only_external_media=False, yes=False, i_have_recovery=False,
                     accept_unsigned_package_lab_only=False, accept_breaker_risk=False,
                     accept_partial_yield_lab_only=False, accept_evidence_gap_target=False,
                     confirm_non_fan_install=False, upload=False)
    beta.apply_enrollment(args)
    assert args.accept_am2_persistent_beta is True
    assert args.accept_vnish_aml_rootfs_window is True
    assert args.accept_lab_only_external_media is True
    assert all(value is False for name, value in vars(args).items() if name not in
               {"accept_am2_persistent_beta", "accept_vnish_aml_rootfs_window", "accept_lab_only_external_media"})


def test_real_cli_enrollment_and_status_are_local(capsys):
    from dcent_toolbox.cli.app import main
    main(["beta", "enroll", "--accept-risk", "--json"])
    result = json.loads(capsys.readouterr().out)
    assert result["state"] == "enrolled"
    assert result["network_contact"] == "none"
    main(["beta", "status", "--json"])
    assert json.loads(capsys.readouterr().out)["state"] == "enrolled"


@pytest.mark.parametrize("command,changed", [
    (["install", "192.0.2.1"], {"accept_am2_persistent_beta", "accept_vnish_aml_rootfs_window"}),
    (["sdcard", "install"], {"accept_lab_only_external_media"}),
])
def test_enrollment_changes_only_risk_fields_in_actual_command_parsers(command, changed):
    from dcent_toolbox.cli.commands import install, sdcard
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers()
    install.register(commands)
    sdcard.register(commands)
    args = parser.parse_args(command)
    original = vars(args).copy()
    beta.apply_enrollment(args)
    assert vars(args) == original
    beta.enroll(accept_risk=True)
    beta.apply_enrollment(args)
    assert {name for name, value in vars(args).items() if original[name] != value} == changed
    assert all(getattr(args, name) is True for name in changed)
    # Exact parser defaults for every other option, including operation
    # confirmation, physical recovery, unsigned input and safety exceptions,
    # remain unchanged. This also covers future options without a fake roster.
    assert {name: value for name, value in vars(args).items() if name not in changed} == {
        name: value for name, value in original.items() if name not in changed}


def test_enrolled_normal_capsule_cli_reaches_journey_without_legacy_risk_flags_and_revoke_refuses(
    tmp_path, monkeypatch, capsys,
):
    from dcent_toolbox.cli.app import main
    from dcent_toolbox.cli.commands import am2_install_entry

    hosts = tmp_path / "known_hosts"
    hosts.write_bytes(b"explicit pinned-host fixture\n")
    calls = []
    transport = object()
    monkeypatch.setattr(am2_install_entry, "ParamikoAm2TargetTransport",
                        lambda *args, **kwargs: calls.append("transport") or transport)

    def journey(**inputs):
        # This boundary fixture exercises the real parser, enrollment record
        # and ordinary entry dispatch. Signed bytes/backup/readback are covered
        # by the actual journey process suite, with no network contact here.
        assert inputs["transport"] is transport and inputs["confirm"] is True
        assert inputs["confirm_non_fan_install"] is False
        assert inputs["stop_after_commit"] is False
        calls.append("journey")
        return {"state": "installed_idle_verified", "reboots": 1}

    monkeypatch.setattr(am2_install_entry, "execute_install_journey", journey)
    command = ["install", "192.0.2.1", "--first-install-capsule", "capsule.tar.gz",
               "--artifact-dir", str(tmp_path / "capture"), "--recovery-image", "recovery.img",
               "--recovery-sha256", "a" * 64, "--install-config", "idle.toml",
               "--known-hosts", str(hosts), "--yes", "--json"]
    main(["beta", "enroll", "--accept-risk", "--json"])
    assert json.loads(capsys.readouterr().out)["state"] == "enrolled"
    main(command)
    result = json.loads(capsys.readouterr().out)
    assert result["state"] == "installed_idle_verified"
    assert calls == ["transport", "journey"]

    main(["beta", "revoke", "--json"])
    assert json.loads(capsys.readouterr().out)["state"] == "not_enrolled"
    with pytest.raises(SystemExit) as failure:
        main(command)
    assert failure.value.code == 1
    result = json.loads(capsys.readouterr().out)
    assert "beta enroll" in result["errors"][0]["message"]
    assert calls == ["transport", "journey"]
