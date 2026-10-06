# SPDX-License-Identifier: GPL-3.0-only
import argparse
import json

import pytest

from dcent_toolbox.cli.commands import firstlight_census as command
from dcent_toolbox.core import beta_enrollment
from tests.test_firstlight_executor import Target


def arguments(tmp_path, *extra):
    parser = argparse.ArgumentParser()
    command.register(parser.add_subparsers())
    result = parser.parse_args(["firstlight-census", "192.0.2.10", "--known-hosts", str(tmp_path / "known_hosts"),
                               "--workspace", str(tmp_path / "trial"), *extra])
    result.output_format = "json"
    return result


@pytest.fixture
def enrolled(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    beta_enrollment.enroll(accept_risk=True)
    target = Target()
    monkeypatch.setattr(command, "FirstlightSshTransport", lambda *args, **kwargs: target)
    return target


WORK = ["--pool-url", "stratum+tcp://tester.invalid:3333", "--worker", "private.worker"]


def test_cli_is_registered_and_enrollment_does_not_replace_operation_consent(tmp_path, enrolled, capsys):
    from dcent_toolbox.cli.commands import COMMANDS
    assert command in COMMANDS
    with pytest.raises(SystemExit) as result:
        command.run(arguments(tmp_path, *WORK))
    assert result.value.code == 1 and enrolled.opens == 0
    assert "--yes" in json.loads(capsys.readouterr().out)["error"]


def test_success_never_uploads_without_explicit_destination_and_opt_in(tmp_path, enrolled, monkeypatch, capsys):
    import httpx
    monkeypatch.setattr(httpx, "Client", lambda **kwargs: pytest.fail("implicit upload"))
    command.run(arguments(tmp_path, *WORK, "--yes"))
    result = json.loads(capsys.readouterr().out)
    assert result["state"] == "restored_idle" and result["upload"] == "not_requested"
    assert enrolled.closed


@pytest.mark.parametrize("flags", [["--upload"], ["--upload-url", "https://collector.invalid/submit"],
                                   ["--upload", "--upload-url", "http://collector.invalid/submit"],
                                   ["--upload", "--upload-url", "https://user:secret@collector.invalid/"]])
def test_upload_misconfiguration_refuses_before_connection(tmp_path, enrolled, capsys, flags):
    with pytest.raises(SystemExit): command.run(arguments(tmp_path, *WORK, "--yes", *flags))
    assert enrolled.opens == 0
    assert json.loads(capsys.readouterr().out)["state"] == "failed"


def test_opted_in_upload_sends_only_redacted_completed_bundle(tmp_path, enrolled, monkeypatch, capsys):
    import httpx
    captured = {}
    def receive(request):
        captured["url"] = str(request.url)
        captured["body"] = request.content
        return httpx.Response(200, request=request)
    client_type = httpx.Client
    def client(**options):
        assert options["follow_redirects"] is False and options["trust_env"] is False
        return client_type(transport=httpx.MockTransport(receive), **options)
    monkeypatch.setattr(httpx, "Client", client)
    command.run(arguments(tmp_path, *WORK, "--yes", "--upload", "--upload-url", "https://collector.invalid/submit"))
    assert captured["url"] == "https://collector.invalid/submit"
    payload = json.loads(captured["body"])
    assert payload["state"] == "restored_idle"
    assert all(secret not in captured["body"].decode() for secret in ("private.worker", enrolled.session, "192.0.2.10"))
    assert json.loads(capsys.readouterr().out)["upload"] == "completed"


def test_restore_cannot_accept_work_inputs_or_upload(tmp_path, enrolled, capsys):
    with pytest.raises(SystemExit):
        command.run(arguments(tmp_path, "--restore", "--yes", *WORK))
    assert enrolled.opens == 0
    assert "forbids work" in json.loads(capsys.readouterr().out)["error"]


def test_revoked_enrollment_blocks_new_work_but_not_bound_idle_restore(tmp_path, enrolled, capsys):
    # Leave a real host recovery record through the ordinary failed-restore
    # executor, then revoke risk enrollment before its deliberate retry.
    enrolled.restore_refused = True
    with pytest.raises(SystemExit):
        command.run(arguments(tmp_path, *WORK, "--yes"))
    capsys.readouterr()
    beta_enrollment.revoke()
    before = enrolled.opens
    with pytest.raises(SystemExit):
        command.run(arguments(tmp_path, *WORK, "--yes"))
    assert enrolled.opens == before
    assert "Enroll once" in json.loads(capsys.readouterr().out)["error"]
    enrolled.restore_refused = False
    enrolled.calls.clear()
    command.run(arguments(tmp_path, "--restore", "--yes"))
    result = json.loads(capsys.readouterr().out)
    assert result["state"] == "restored_idle" and result["work_acceptance"] == "not_inferred"
    assert not any(" firstlight-work " in value or " firstlight-census " in value for value, _ in enrolled.calls)
