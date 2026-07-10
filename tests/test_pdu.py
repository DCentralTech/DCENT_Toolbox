"""Offline tests for ``dcent pdu`` Smart-PDU / Home-Assistant outlet control.

Everything here is offline: ``httpx.AsyncClient`` is replaced by a fake
that records the request shape and returns a scripted response or raises a
scripted transport error. NO socket is ever opened and NO live PDU is
contacted.

Coverage:
* Each driver (Shelly Gen1 + Gen2, Tasmota, Synaccess/SynLink, Home
  Assistant) on / off / cycle / status — verifying the exact request
  shape (method, URL, headers, body) the driver emits.
* Secret redaction (``redact`` / ``redact_url`` / header masking) so HA
  tokens + vendor passwords never appear in logs or structured output.
* The ``--yes`` gate + ``--dry-run`` default for the destructive write
  paths (off / cycle), including the JSON/CSV fail-closed
  ``confirmation_required`` envelope.
* Fail-closed on transport error: an unreachable PDU is reported as
  ``unreachable`` with ``power_state=unknown`` — never assumed on/off.
* Config load from ``~/.dcent/pdu.yaml`` (via DCENT_HOME) + unknown-vendor
  + unknown-outlet handling.
"""

from __future__ import annotations

import argparse
import asyncio
import json
from typing import Any, Optional

import httpx
import pytest

from dcent_toolbox.core import pdu as pdu_core
from dcent_toolbox.core.pdu import (
    PDU_STATUS_AUTH_DENIED,
    PDU_STATUS_SUCCESS,
    PDU_STATUS_UNREACHABLE,
    PDU_STATUS_UNSUPPORTED,
    POWER_OFF,
    POWER_ON,
    POWER_UNKNOWN,
    HomeAssistantDriver,
    PduConfig,
    ShellyDriver,
    SynaccessDriver,
    TasmotaDriver,
    UnknownVendorError,
    get_driver,
    load_pdu_configs,
    redact,
    redact_url,
)
from dcent_toolbox.cli.commands import pdu as pdu_cli


# ===========================================================================
# Fake httpx client — records every request, returns scripted responses.
# ===========================================================================


class _FakeResponse:
    def __init__(self, status_code: int, *, json_body: Any = None, text: str = ""):
        self.status_code = status_code
        self._json = json_body
        self.text = text

    def json(self):
        if self._json is None:
            raise ValueError("no json")
        return self._json


class _FakeClient:
    """Stand-in for ``httpx.AsyncClient`` used as an async context manager.

    Returns ``responses`` in order (or repeats the last), or raises
    ``raises`` for every request. Records each request for assertions.
    """

    def __init__(self, *, responses=None, raises=None, **kwargs):
        self.kwargs = kwargs
        self._responses = list(responses or [])
        self._raises = raises
        self.requests: list[dict[str, Any]] = []

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    async def request(self, method, url, *, headers=None, json=None, auth=None, **kwargs):
        self.requests.append(
            {"method": method, "url": url, "headers": headers, "json": json, "auth": auth}
        )
        if self._raises is not None:
            raise self._raises
        if not self._responses:
            return _FakeResponse(200, json_body={})
        if len(self._responses) == 1:
            return self._responses[0]
        return self._responses.pop(0)


def _run(coro):
    return asyncio.run(coro)


# ===========================================================================
# Redaction
# ===========================================================================


def test_redact_masks_short_and_long_secrets():
    assert redact(None) == "<unset>"
    assert redact("") == "<unset>"
    assert redact("ab") == "**"
    assert redact("abcd") == "****"
    out = redact("supersecrettoken1234")
    assert out.endswith("1234")
    assert out.startswith("*")
    assert "supersecret" not in out


def test_redact_url_masks_query_secrets_and_userinfo():
    url = "http://admin:hunter2@192.168.1.5/cm?cmnd=Power%20ON&password=hunter2"
    r = redact_url(url)
    assert "hunter2" not in r
    assert "192.168.1.5" in r
    # userinfo password and query password both masked
    assert "admin" in r  # username kept for disambiguation
    assert "password=%2A%2A%2A" in r or "password=***" in r


def test_redact_url_non_parseable_fallback_masks_userinfo():
    # urlsplit handles this fine, but assert the secret is gone regardless.
    r = redact_url("http://user:topsecret@host/x")
    assert "topsecret" not in r


def test_to_redacted_dict_never_leaks_token_or_password():
    cfg = PduConfig(
        name="ha1", vendor="home-assistant", host="10.0.0.1:8123",
        outlet="switch.x", token="llt_aaaaaaaaaaaa9999", password="secretpw",
    )
    d = cfg.to_redacted_dict()
    assert "llt_aaaaaaaaaaaa9999" not in json.dumps(d)
    assert "secretpw" not in json.dumps(d)
    assert d["token"].endswith("9999")
    assert d["password"] == "****" or d["password"].endswith(d["password"][-1])


# ===========================================================================
# Shelly Gen1
# ===========================================================================


def _shelly_g1(outlet="0", **kw):
    return ShellyDriver(PduConfig(name="s1", vendor="shelly", host="192.168.1.50", outlet=outlet, **kw))


def test_shelly_gen1_on_request_shape():
    drv = _shelly_g1()
    client = _FakeClient(responses=[_FakeResponse(200, json_body={"ison": True})])
    res = _run(drv.on(client))
    assert res.status == PDU_STATUS_SUCCESS
    assert res.power_state == POWER_ON
    req = client.requests[0]
    assert req["method"] == "GET"
    assert req["url"] == "http://192.168.1.50/relay/0?turn=on"


def test_shelly_gen1_off_request_shape():
    drv = _shelly_g1(outlet="1")
    client = _FakeClient(responses=[_FakeResponse(200)])
    res = _run(drv.off(client))
    assert res.status == PDU_STATUS_SUCCESS
    assert res.power_state == POWER_OFF
    assert client.requests[0]["url"] == "http://192.168.1.50/relay/1?turn=off"


def test_shelly_gen1_cycle_does_off_then_on():
    drv = _shelly_g1()
    client = _FakeClient(responses=[_FakeResponse(200), _FakeResponse(200)])
    res = _run(drv.cycle(client))
    assert res.status == PDU_STATUS_SUCCESS
    assert res.power_state == POWER_UNKNOWN
    assert "not read back" in res.detail
    urls = [r["url"] for r in client.requests]
    assert urls == [
        "http://192.168.1.50/relay/0?turn=off",
        "http://192.168.1.50/relay/0?turn=on",
    ]


def test_shelly_gen1_status_parses_ison():
    drv = _shelly_g1()
    client = _FakeClient(responses=[_FakeResponse(200, json_body={"ison": False})])
    res = _run(drv.status(client))
    assert res.status == PDU_STATUS_SUCCESS
    assert res.power_state == POWER_OFF
    assert client.requests[0]["url"] == "http://192.168.1.50/relay/0"


def test_shelly_cycle_aborts_if_off_leg_fails():
    drv = _shelly_g1()
    client = _FakeClient(raises=httpx.ConnectError("boom"))
    res = _run(drv.cycle(client))
    assert res.status == PDU_STATUS_UNREACHABLE
    assert res.power_state == POWER_UNKNOWN
    # only the off-leg was attempted
    assert len(client.requests) == 1


# ===========================================================================
# Shelly Gen2 (RPC)
# ===========================================================================


def test_shelly_gen2_uses_rpc_switch_set():
    drv = ShellyDriver(PduConfig(
        name="s2", vendor="shelly", host="192.168.1.51", outlet="0", generation=2,
    ))
    client = _FakeClient(responses=[_FakeResponse(200, json_body={"output": True})])
    res = _run(drv.on(client))
    assert res.status == PDU_STATUS_SUCCESS
    assert client.requests[0]["url"] == "http://192.168.1.51/rpc/Switch.Set?id=0&on=true"


def test_shelly_gen2_status_parses_output_field():
    drv = ShellyDriver(PduConfig(
        name="s2", vendor="shelly", host="192.168.1.51", outlet="0", generation=2,
    ))
    client = _FakeClient(responses=[_FakeResponse(200, json_body={"output": True})])
    res = _run(drv.status(client))
    assert res.power_state == POWER_ON
    assert client.requests[0]["url"] == "http://192.168.1.51/rpc/Switch.GetStatus?id=0"


def test_shelly_digest_auth_set_when_creds_present():
    drv = _shelly_g1(username="admin", password="pw")
    client = _FakeClient(responses=[_FakeResponse(200)])
    _run(drv.on(client))
    assert isinstance(client.requests[0]["auth"], httpx.DigestAuth)


# ===========================================================================
# Tasmota
# ===========================================================================


def _tasmota(outlet="0", **kw):
    return TasmotaDriver(PduConfig(name="t1", vendor="tasmota", host="192.168.1.60", outlet=outlet, **kw))


def test_tasmota_on_request_shape_power_bare():
    drv = _tasmota()
    client = _FakeClient(responses=[_FakeResponse(200, json_body={"POWER": "ON"})])
    res = _run(drv.on(client))
    assert res.status == PDU_STATUS_SUCCESS
    assert res.power_state == POWER_ON
    url = client.requests[0]["url"]
    assert url.startswith("http://192.168.1.60/cm?")
    assert "cmnd=Power+ON" in url


def test_tasmota_multi_outlet_uses_power_n():
    drv = _tasmota(outlet="2")
    client = _FakeClient(responses=[_FakeResponse(200, json_body={"POWER2": "OFF"})])
    res = _run(drv.off(client))
    assert res.power_state == POWER_OFF
    assert "cmnd=Power2+OFF" in client.requests[0]["url"]


def test_tasmota_status_no_arg_query():
    drv = _tasmota()
    client = _FakeClient(responses=[_FakeResponse(200, json_body={"POWER": "ON"})])
    res = _run(drv.status(client))
    assert res.power_state == POWER_ON
    assert "cmnd=Power" in client.requests[0]["url"]


def test_tasmota_web_auth_creds_redacted_in_shape():
    drv = _tasmota(username="admin", password="hunter2")
    client = _FakeClient(responses=[_FakeResponse(200, json_body={"POWER": "ON"})])
    res = _run(drv.on(client))
    # password is in the real URL, but request_shape's url must be redacted
    shape_url = res.request_shape["url"]
    assert "hunter2" not in shape_url


def test_tasmota_cycle_off_then_on():
    drv = _tasmota()
    client = _FakeClient(responses=[_FakeResponse(200, json_body={"POWER": "OFF"}),
                                    _FakeResponse(200, json_body={"POWER": "ON"})])
    res = _run(drv.cycle(client))
    assert res.status == PDU_STATUS_SUCCESS
    assert res.power_state == POWER_UNKNOWN
    assert "not read back" in res.detail
    assert "cmnd=Power+OFF" in client.requests[0]["url"]
    assert "cmnd=Power+ON" in client.requests[1]["url"]


# ===========================================================================
# Synaccess / SynLink
# ===========================================================================


def _syn(outlet="1", **kw):
    return SynaccessDriver(PduConfig(
        name="np1", vendor="synaccess", host="192.168.1.70", outlet=outlet,
        username="admin", password="admin", **kw,
    ))


def test_synaccess_on_uses_a3_command():
    drv = _syn(outlet="2")
    client = _FakeClient(responses=[_FakeResponse(200, text="$A0")])
    res = _run(drv.on(client))
    assert res.status == PDU_STATUS_SUCCESS
    assert res.power_state == POWER_ON
    url = client.requests[0]["url"]
    assert url.startswith("http://192.168.1.70/cmd.cgi?")
    assert "%24A3%202%201" in url  # "$A3 2 1" url-quoted
    assert isinstance(client.requests[0]["auth"], httpx.BasicAuth)


def test_synaccess_off_uses_a3_zero():
    drv = _syn(outlet="1")
    client = _FakeClient(responses=[_FakeResponse(200, text="$A0")])
    res = _run(drv.off(client))
    assert res.power_state == POWER_OFF
    assert "%24A3%201%200" in client.requests[0]["url"]


def test_synaccess_cycle_uses_a4_reboot():
    drv = _syn(outlet="3")
    client = _FakeClient(responses=[_FakeResponse(200, text="$A0")])
    res = _run(drv.cycle(client))
    assert res.status == PDU_STATUS_SUCCESS
    assert res.power_state == POWER_UNKNOWN
    assert "%24A4%203" in client.requests[0]["url"]


def test_synaccess_status_parses_bitmap():
    # $A5 returns a bitmap "$A0,1011" -> outlet 1 on, 2 off, 3 on, 4 on
    drv = _syn(outlet="2")
    client = _FakeClient(responses=[_FakeResponse(200, text="$A0,1011")])
    res = _run(drv.status(client))
    assert res.power_state == POWER_OFF
    drv3 = _syn(outlet="3")
    client3 = _FakeClient(responses=[_FakeResponse(200, text="$A0,1011")])
    assert _run(drv3.status(client3)).power_state == POWER_ON


def test_synlink_alias_resolves_to_synaccess_driver():
    cfg = PduConfig(name="x", vendor="synlink", host="h", outlet="1")
    assert isinstance(get_driver(cfg), SynaccessDriver)


# ===========================================================================
# Home Assistant
# ===========================================================================


def _ha(token="llt_secrettoken12345", **kw):
    return HomeAssistantDriver(PduConfig(
        name="ha1", vendor="home-assistant", host="10.0.0.1:8123",
        outlet="switch.miner_study", token=token, **kw,
    ))


def test_home_assistant_off_posts_service_with_bearer():
    drv = _ha()
    client = _FakeClient(responses=[_FakeResponse(200, json_body=[])])
    res = _run(drv.off(client))
    assert res.status == PDU_STATUS_SUCCESS
    assert res.power_state == POWER_OFF
    req = client.requests[0]
    assert req["method"] == "POST"
    assert req["url"] == "http://10.0.0.1:8123/api/services/switch/turn_off"
    assert req["json"] == {"entity_id": "switch.miner_study"}
    assert req["headers"]["Authorization"] == "Bearer llt_secrettoken12345"


def test_home_assistant_on_posts_turn_on():
    drv = _ha()
    client = _FakeClient(responses=[_FakeResponse(200, json_body=[])])
    res = _run(drv.on(client))
    assert res.power_state == POWER_ON
    assert client.requests[0]["url"].endswith("/api/services/switch/turn_on")


def test_home_assistant_status_reads_state():
    drv = _ha()
    client = _FakeClient(responses=[_FakeResponse(200, json_body={"state": "on"})])
    res = _run(drv.status(client))
    assert res.power_state == POWER_ON
    assert client.requests[0]["url"] == "http://10.0.0.1:8123/api/states/switch.miner_study"


def test_home_assistant_token_redacted_in_request_shape():
    drv = _ha()
    client = _FakeClient(responses=[_FakeResponse(200, json_body=[])])
    res = _run(drv.off(client))
    shape = json.dumps(res.request_shape)
    assert "llt_secrettoken12345" not in shape
    # the masked header keeps the Bearer scheme
    assert "Bearer" in shape


def test_home_assistant_missing_token_is_auth_denied_no_request():
    drv = _ha(token=None)
    client = _FakeClient(responses=[_FakeResponse(200)])
    res = _run(drv.off(client))
    assert res.status == PDU_STATUS_AUTH_DENIED
    assert client.requests == []  # fail-closed: never contacted unauthenticated


def test_home_assistant_cycle_off_then_on():
    drv = _ha()
    client = _FakeClient(responses=[_FakeResponse(200, json_body=[]), _FakeResponse(200, json_body=[])])
    res = _run(drv.cycle(client))
    assert res.status == PDU_STATUS_SUCCESS
    assert res.power_state == POWER_UNKNOWN
    assert "not read back" in res.detail
    assert client.requests[0]["url"].endswith("turn_off")
    assert client.requests[1]["url"].endswith("turn_on")


# ===========================================================================
# Status-code classification + fail-closed
# ===========================================================================


def test_auth_denied_status_code():
    drv = _shelly_g1()
    client = _FakeClient(responses=[_FakeResponse(401)])
    res = _run(drv.on(client))
    assert res.status == PDU_STATUS_AUTH_DENIED


def test_unsupported_status_code_404():
    drv = _shelly_g1()
    client = _FakeClient(responses=[_FakeResponse(404)])
    res = _run(drv.on(client))
    assert res.status == PDU_STATUS_UNSUPPORTED


def test_transport_error_is_unreachable_not_assumed_state():
    drv = _shelly_g1()
    client = _FakeClient(raises=httpx.ConnectTimeout("nope"))
    res = _run(drv.off(client))
    assert res.status == PDU_STATUS_UNREACHABLE
    assert res.power_state == POWER_UNKNOWN
    assert not res.success


def test_unknown_vendor_raises():
    cfg = PduConfig(name="x", vendor="acme-widget", host="h")
    with pytest.raises(UnknownVendorError):
        get_driver(cfg)


# ===========================================================================
# Config load from ~/.dcent/pdu.yaml
# ===========================================================================


def _write_pdu_yaml(tmp_path, text):
    home = tmp_path / "home"
    (home / ".dcent").mkdir(parents=True)
    (home / ".dcent" / "pdu.yaml").write_text(text, encoding="utf-8")
    return home


def test_load_pdu_configs_missing_file_returns_empty(tmp_path, monkeypatch):
    monkeypatch.setenv("DCENT_HOME", str(tmp_path / "nope"))
    assert load_pdu_configs() == {}


def test_load_pdu_configs_parses_entries(tmp_path, monkeypatch):
    home = _write_pdu_yaml(tmp_path, (
        "pdus:\n"
        "  - name: rack-a-1\n"
        "    vendor: shelly\n"
        "    host: 192.168.1.50\n"
        "    outlet: \"0\"\n"
        "  - name: study-heater\n"
        "    vendor: home-assistant\n"
        "    host: 192.168.1.10:8123\n"
        "    outlet: switch.miner_study\n"
        "    token: llt_xyz\n"
    ))
    monkeypatch.setenv("DCENT_HOME", str(home))
    configs = load_pdu_configs()
    assert set(configs) == {"rack-a-1", "study-heater"}
    assert configs["rack-a-1"].vendor == "shelly"
    assert configs["study-heater"].outlet == "switch.miner_study"
    assert configs["study-heater"].token == "llt_xyz"


def test_load_pdu_configs_rejects_entry_missing_required(tmp_path, monkeypatch):
    home = _write_pdu_yaml(tmp_path, "pdus:\n  - name: bad\n    vendor: shelly\n")
    monkeypatch.setenv("DCENT_HOME", str(home))
    with pytest.raises(ValueError):
        load_pdu_configs()


# ===========================================================================
# CLI: dry-run default, --yes gate, fail-closed structured envelope
# ===========================================================================


def _ns(**kw):
    base = dict(
        output_format="json", dry_run=False, yes=False, timeout=10.0,
        outlets=["rack-a-1"], pdu_action="off",
    )
    base.update(kw)
    return argparse.Namespace(**base)


@pytest.fixture
def configured_pdu(tmp_path, monkeypatch):
    home = _write_pdu_yaml(tmp_path, (
        "pdus:\n"
        "  - name: rack-a-1\n"
        "    vendor: shelly\n"
        "    host: 192.168.1.50\n"
        "    outlet: \"0\"\n"
    ))
    monkeypatch.setenv("DCENT_HOME", str(home))
    return home


def test_cli_off_dry_run_does_not_contact(configured_pdu, monkeypatch, capsys):
    # Even if httpx were called it would explode — assert it is NOT.
    def _boom(*a, **k):
        raise AssertionError("dry-run must not construct an httpx client")

    monkeypatch.setattr(pdu_cli.httpx, "AsyncClient", _boom)
    pdu_cli.run_off(_ns(dry_run=True))
    out = json.loads(capsys.readouterr().out)
    row = out["results"][0]
    assert row["pdu_state"] == pdu_cli.PDU_STATE_DRY_RUN_READY
    assert row["proof_scope"] == pdu_cli.PDU_PROOF_NOT_TARGET_CONTACTED
    assert "CUT AC" in row["detail"]


def test_cli_off_json_without_yes_is_confirmation_required(configured_pdu, monkeypatch, capsys):
    def _boom(*a, **k):
        raise AssertionError("confirmation_required must not construct an httpx client")

    monkeypatch.setattr(pdu_cli.httpx, "AsyncClient", _boom)
    pdu_cli.run_off(_ns(dry_run=False, yes=False))
    out = json.loads(capsys.readouterr().out)
    row = out["results"][0]
    assert row["pdu_state"] == pdu_cli.PDU_STATE_CONFIRMATION_REQUIRED
    assert row["proof_scope"] == pdu_cli.PDU_PROOF_CONFIRMATION_REQUIRED
    assert row["success"] is False


def test_cli_off_with_yes_executes_and_reports_accepted(configured_pdu, monkeypatch, capsys):
    fake = _FakeClient(responses=[_FakeResponse(200, json_body={"ison": False})])
    monkeypatch.setattr(pdu_cli.httpx, "AsyncClient", lambda **kw: fake)
    pdu_cli.run_off(_ns(dry_run=False, yes=True))
    out = json.loads(capsys.readouterr().out)
    row = out["results"][0]
    assert row["pdu_state"] == pdu_cli.PDU_STATE_COMMAND_ACCEPTED
    assert row["proof_scope"] == pdu_cli.PDU_PROOF_OUTLET_COMMAND_ACCEPTED
    assert row["verification_state"] == pdu_cli.VERIFICATION_STATE_NOT_ATTEMPTED
    assert row["proof_ladder_state"] == "execution_attempted_only"
    assert "NOT read back" in row["detail"]


def test_cli_cycle_with_yes_reports_unknown_power_state(configured_pdu, monkeypatch, capsys):
    fake = _FakeClient(responses=[
        _FakeResponse(200, json_body={"ison": False}),
        _FakeResponse(200, json_body={"ison": True}),
    ])
    monkeypatch.setattr(pdu_cli.httpx, "AsyncClient", lambda **kw: fake)

    pdu_cli.run_cycle(_ns(pdu_action="cycle", dry_run=False, yes=True))

    out = json.loads(capsys.readouterr().out)
    row = out["results"][0]
    assert row["pdu_state"] == pdu_cli.PDU_STATE_COMMAND_ACCEPTED
    assert row["proof_scope"] == pdu_cli.PDU_PROOF_OUTLET_COMMAND_ACCEPTED
    assert row["verification_state"] == pdu_cli.VERIFICATION_STATE_NOT_ATTEMPTED
    assert row["power_state"] == POWER_UNKNOWN
    assert "not read back" in row["detail"]


def test_cli_status_is_read_only_no_yes_needed(configured_pdu, monkeypatch, capsys):
    fake = _FakeClient(responses=[_FakeResponse(200, json_body={"ison": True})])
    monkeypatch.setattr(pdu_cli.httpx, "AsyncClient", lambda **kw: fake)
    pdu_cli.run_status(_ns(pdu_action="status", dry_run=False, yes=False))
    out = json.loads(capsys.readouterr().out)
    row = out["results"][0]
    assert row["pdu_state"] == pdu_cli.PDU_STATE_COMMAND_ACCEPTED
    assert row["power_state"] == POWER_ON
    assert row["proof_scope"] == pdu_cli.PDU_PROOF_OUTLET_OBSERVED_STATE


def test_cli_unknown_outlet_is_config_error(configured_pdu, monkeypatch, capsys):
    def _boom(*a, **k):
        raise AssertionError("unknown outlet must not contact a PDU")

    monkeypatch.setattr(pdu_cli.httpx, "AsyncClient", _boom)
    pdu_cli.run_off(_ns(dry_run=True, outlets=["does-not-exist"]))
    out = json.loads(capsys.readouterr().out)
    row = out["results"][0]
    assert row["pdu_state"] == pdu_cli.PDU_STATE_CONFIG_ERROR
    assert "No outlet named" in row["detail"]


def test_cli_off_transport_error_fails_closed(configured_pdu, monkeypatch, capsys):
    fake = _FakeClient(raises=httpx.ConnectError("down"))
    monkeypatch.setattr(pdu_cli.httpx, "AsyncClient", lambda **kw: fake)
    pdu_cli.run_off(_ns(dry_run=False, yes=True))
    out = json.loads(capsys.readouterr().out)
    row = out["results"][0]
    assert row["pdu_state"] == pdu_cli.PDU_STATE_UNREACHABLE
    assert row["power_state"] == POWER_UNKNOWN
    assert row["success"] is False


def test_cli_list_redacts_secrets(tmp_path, monkeypatch, capsys):
    home = _write_pdu_yaml(tmp_path, (
        "pdus:\n"
        "  - name: ha1\n"
        "    vendor: home-assistant\n"
        "    host: 10.0.0.1:8123\n"
        "    outlet: switch.x\n"
        "    token: llt_supersecret9999\n"
    ))
    monkeypatch.setenv("DCENT_HOME", str(home))
    pdu_cli.run_list(argparse.Namespace(output_format="json"))
    out = capsys.readouterr().out
    assert "llt_supersecret9999" not in out
    parsed = json.loads(out)
    assert parsed["pdus"][0]["token"].endswith("9999")


def test_cli_register_adds_pdu_parser():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers()
    pdu_cli.register(sub)
    assert "pdu" in sub.choices
    # subcommands present
    pdu_parser = sub.choices["pdu"]
    actions = [a for a in pdu_parser._actions if isinstance(a, argparse._SubParsersAction)]
    assert actions
    names = set(actions[0].choices)
    assert {"on", "off", "cycle", "status", "list"} <= names
