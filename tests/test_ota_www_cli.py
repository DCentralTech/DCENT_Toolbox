"""W5 follow-up — `dcent ota www` AxeOS web-UI OTA CLI path tests.

These pin the CLI surface that wraps the already-built+tested
:meth:`BitAxeBackend.update_web_ui_ota` (`/api/system/OTAWWW`). The backend
is injected through the ``args._backend`` seam so NO live miner and NO
socket are ever touched.

Contract proven here:

  1. Default-dry-run / ``--yes`` discipline: a dry-run plans without
     contacting the backend; JSON/CSV without ``--yes`` returns
     ``confirmation_required`` and never calls the backend.
  2. The (state, message) proof-ladder tuple from the backend is surfaced
     verbatim in the row's ``ota_state``; ``upload_accepted`` maps to the
     canonical ladder, every other backend state maps to ``failed``.
  3. Local artifact validation fails closed (missing / empty www.bin) with
     no backend contact.
  4. The owner password is threaded onto the Miner for the auth path.
"""

from __future__ import annotations

import argparse
import asyncio
import csv
import io
import json

import pytest

from dcent_toolbox.cli.commands import ota
from dcent_toolbox.core.miner import Miner


# ---------------------------------------------------------------------------
# Fake backend — records the call, returns a scripted (state, message).
# ---------------------------------------------------------------------------


class _FakeBackend:
    def __init__(self, *, state="upload_accepted", message="upload accepted", raises=None):
        self.state = state
        self.message = message
        self.raises = raises
        self.calls: list[dict] = []

    async def update_web_ui_ota(self, miner, www_path, *, timeout=120.0):
        self.calls.append(
            {
                "ip": miner.ip,
                "www_path": www_path,
                "timeout": timeout,
                "owner_password": getattr(miner, "owner_password", ""),
            }
        )
        if self.raises is not None:
            raise self.raises
        return (self.state, self.message)


def _args(www_path, miners, **overrides):
    ns = argparse.Namespace(
        targets=[m.ip for m in miners],
        web_ui=str(www_path),
        password=None,
        dry_run=False,
        timeout=120,
        output_format="json",
        _backend=None,
    )
    for k, v in overrides.items():
        setattr(ns, k, v)
    return ns


def _patch_targets(monkeypatch, miners):
    monkeypatch.setattr(ota, "get_targets", lambda args: list(miners))


def _good_www(tmp_path):
    p = tmp_path / "www.bin"
    p.write_bytes(b"WWWPACKED" * 64)
    return p


def _capture_json(capsys):
    out = capsys.readouterr().out
    # The result envelope is the LAST json object on stdout.
    last = out.rstrip().splitlines()
    # Find the json blob (it starts with '{').
    blob_lines = []
    started = False
    for line in last:
        if line.lstrip().startswith("{"):
            started = True
        if started:
            blob_lines.append(line)
    return json.loads("\n".join(blob_lines))


# ---------------------------------------------------------------------------
# Dry-run — never contacts the backend
# ---------------------------------------------------------------------------


def test_www_dry_run_plans_without_backend(monkeypatch, capsys, tmp_path):
    miners = [Miner(ip="192.168.1.42")]
    _patch_targets(monkeypatch, miners)
    backend = _FakeBackend()
    args = _args(_good_www(tmp_path), miners, dry_run=True, _backend=backend)

    ota.run_www(args)

    payload = _capture_json(capsys)
    rows = payload["results"]
    assert rows[0]["ota_state"] == "dry_run_ready"
    assert rows[0]["confirmation_state"] == "not_required_dry_run"
    assert backend.calls == []  # no device contact


# ---------------------------------------------------------------------------
# Confirmation gate — JSON without --yes never executes
# ---------------------------------------------------------------------------


def test_www_json_without_yes_is_confirmation_required(monkeypatch, capsys, tmp_path):
    miners = [Miner(ip="192.168.1.42")]
    _patch_targets(monkeypatch, miners)
    backend = _FakeBackend()
    # no `yes` attribute set → not confirmed.
    args = _args(_good_www(tmp_path), miners, _backend=backend)

    ota.run_www(args)

    payload = _capture_json(capsys)
    rows = payload["results"]
    assert rows[0]["ota_state"] == "confirmation_required"
    assert rows[0]["confirmation_state"] == "required"
    assert rows[0]["success"] is False
    assert backend.calls == []  # fail-closed: no upload attempted


# ---------------------------------------------------------------------------
# Execute (--yes) — surfaces the backend (state, message) tuple
# ---------------------------------------------------------------------------


def test_www_yes_upload_accepted(monkeypatch, capsys, tmp_path):
    miners = [Miner(ip="192.168.1.42")]
    _patch_targets(monkeypatch, miners)
    backend = _FakeBackend(state="upload_accepted", message="Web UI (4096 bytes) upload accepted")
    args = _args(_good_www(tmp_path), miners, yes=True, _backend=backend)

    ota.run_www(args)

    payload = _capture_json(capsys)
    row = payload["results"][0]
    assert row["success"] is True
    assert row["ota_state"] == "upload_accepted"
    assert row["proof_ladder_state"] == "upload_accepted"
    assert len(backend.calls) == 1
    assert backend.calls[0]["www_path"].endswith("www.bin")


def test_www_yes_rejected_maps_to_failed_ladder(monkeypatch, capsys, tmp_path):
    miners = [Miner(ip="192.168.1.42")]
    _patch_targets(monkeypatch, miners)
    backend = _FakeBackend(state="rejected", message="HTTP 413 - Payload Too Large")
    args = _args(_good_www(tmp_path), miners, yes=True, _backend=backend)

    ota.run_www(args)

    row = _capture_json(capsys)["results"][0]
    assert row["success"] is False
    assert row["ota_state"] == "rejected"
    # rejected is NOT forward progress on the canonical ladder.
    assert row["proof_ladder_state"] == "failed"


def test_www_yes_unknown_after_upload_fails_closed(monkeypatch, capsys, tmp_path):
    miners = [Miner(ip="192.168.1.42")]
    _patch_targets(monkeypatch, miners)
    backend = _FakeBackend(state="unknown_after_upload", message="connection lost")
    args = _args(_good_www(tmp_path), miners, yes=True, _backend=backend)

    ota.run_www(args)

    row = _capture_json(capsys)["results"][0]
    assert row["success"] is False
    assert row["ota_state"] == "unknown_after_upload"
    assert row["proof_ladder_state"] == "failed"


def test_www_backend_exception_is_failed_before_upload(monkeypatch, capsys, tmp_path):
    miners = [Miner(ip="192.168.1.42")]
    _patch_targets(monkeypatch, miners)
    backend = _FakeBackend(raises=RuntimeError("boom"))
    args = _args(_good_www(tmp_path), miners, yes=True, _backend=backend)

    ota.run_www(args)

    row = _capture_json(capsys)["results"][0]
    assert row["success"] is False
    assert row["ota_state"] == "failed_before_upload"
    assert row["proof_ladder_state"] == "failed"


def test_www_password_threaded_onto_miner(monkeypatch, capsys, tmp_path):
    miners = [Miner(ip="192.168.1.42")]
    _patch_targets(monkeypatch, miners)
    backend = _FakeBackend()
    args = _args(_good_www(tmp_path), miners, yes=True, password="hunter2", _backend=backend)

    ota.run_www(args)

    assert backend.calls[0]["owner_password"] == "hunter2"


# ---------------------------------------------------------------------------
# Local artifact validation — fail-closed, no backend contact
# ---------------------------------------------------------------------------


def test_www_missing_file_no_contact(monkeypatch, capsys, tmp_path):
    miners = [Miner(ip="192.168.1.42")]
    _patch_targets(monkeypatch, miners)
    backend = _FakeBackend()
    args = _args(tmp_path / "does_not_exist.bin", miners, yes=True, output_format="table", _backend=backend)

    ota.run_www(args)

    assert backend.calls == []
    assert "not found" in capsys.readouterr().out.lower()


def test_www_empty_file_no_contact(monkeypatch, capsys, tmp_path):
    miners = [Miner(ip="192.168.1.42")]
    _patch_targets(monkeypatch, miners)
    empty = tmp_path / "www.bin"
    empty.write_bytes(b"")
    backend = _FakeBackend()
    args = _args(empty, miners, yes=True, output_format="table", _backend=backend)

    ota.run_www(args)

    assert backend.calls == []
    assert "empty" in capsys.readouterr().out.lower()


def test_www_no_targets_emits_empty_json(monkeypatch, capsys, tmp_path):
    _patch_targets(monkeypatch, [])
    args = _args(_good_www(tmp_path), [], output_format="json")

    ota.run_www(args)

    payload = json.loads(capsys.readouterr().out.strip())
    assert payload == {"results": []}


# ---------------------------------------------------------------------------
# CSV path — a global --csv yields CSV, not a silent table
# ---------------------------------------------------------------------------


def test_www_csv_yes_yields_csv(monkeypatch, capsys, tmp_path):
    miners = [Miner(ip="192.168.1.42")]
    _patch_targets(monkeypatch, miners)
    backend = _FakeBackend(state="upload_accepted", message="ok")
    args = _args(_good_www(tmp_path), miners, yes=True, output_format="csv", _backend=backend)

    ota.run_www(args)

    out = capsys.readouterr().out.strip()
    reader = csv.DictReader(io.StringIO(out))
    rows = list(reader)
    assert rows[0]["ota_state"] == "upload_accepted"
    assert rows[0]["proof_ladder_state"] == "upload_accepted"


# ---------------------------------------------------------------------------
# register() wires the subcommand + flags
# ---------------------------------------------------------------------------


def test_register_adds_www_subcommand():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd")
    ota.register(sub)
    ns = parser.parse_args(["ota", "www", "192.168.1.42", "--web-ui", "www.bin"])
    assert ns.func is ota.run_www
    assert ns.web_ui == "www.bin"


def test_register_www_requires_web_ui():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd")
    ota.register(sub)
    with pytest.raises(SystemExit):
        parser.parse_args(["ota", "www", "192.168.1.42"])
