"""W9-D G1 — Tests for ``dcent receipts``.

All tests mock ``httpx.get`` (pack path — no miner contact) and
``subprocess.run`` (the Rust-binary wrapper path — no binary needed),
so nothing here touches a device or executes the real CLI.
"""

from __future__ import annotations

import argparse
import json

import httpx as _httpx
import pytest

from dcent_toolbox.cli.commands import receipts as rx_cmd


class _MockResp:
    def __init__(self, payload=None, status_code=200, text=None):
        self._payload = payload
        self.status_code = status_code
        self.text = text if text is not None else json.dumps(payload)

    def json(self):
        if self._payload is None:
            raise ValueError("no json")
        return self._payload


def _pack_args(miner_ip="192.168.1.50", out="/tmp/pack.json", fmt="json", **kw):
    return argparse.Namespace(
        receipts_cmd="pack",
        miner_ip=miner_ip,
        port=8080,
        out=out,
        pubkey_out=kw.get("pubkey_out"),
        timeout=5.0,
        output_format=fmt,
    )


# ---------------------------------------------------------------------------
# pack (standalone tester path)
# ---------------------------------------------------------------------------


def test_pack_fetches_consent_then_pack_and_writes_file(monkeypatch, tmp_path, capsys):
    """Happy path: consent probe → export-pack GET → file written; the
    device receipt PUBLIC key is surfaced, never key material."""
    urls = []

    def fake_get(url, timeout=None):
        urls.append(url)
        if url.endswith("/api/telemetry/consent"):
            return _MockResp({
                "profile": "dcent.telemetry.consent/v1",
                "collect_enabled": True,
                "transmit_enabled": False,
                "route_exposed": False,
                "error": "",
                "device_receipt_pubkey": "ab" * 32,
            })
        return _MockResp({"payload": {"kind": "device"}, "sig": "cd" * 64},
                         text='{"payload": {"kind": "device"}, "sig": "' + "cd" * 64 + '"}')

    monkeypatch.setattr(rx_cmd.httpx, "get", fake_get)
    out = tmp_path / "my-evidence-pack.json"
    pub = tmp_path / "device-receipt.pub.hex"
    args = _pack_args(out=str(out), pubkey_out=str(pub))
    with pytest.raises(SystemExit) as exc:
        rx_cmd.run(args)
    assert exc.value.code == 0
    assert urls[0].endswith("/api/telemetry/consent")
    assert urls[1].endswith("/api/telemetry/export-pack")
    body = json.loads(out.read_text(encoding="utf-8"))
    assert body["payload"]["kind"] == "device"
    assert pub.read_text(encoding="utf-8").strip() == "ab" * 32
    result = json.loads(capsys.readouterr().out)
    assert result["device_contact"] == "get_only"
    assert result["device_receipt_pubkey"] == "ab" * 32
    assert result["pack_path"] == str(out)


def test_pack_refuses_when_collect_consent_off(monkeypatch, tmp_path, capsys):
    """Collect-consent OFF → clear refusal; the opt-in is local, never
    pushed; no export-pack request is even attempted."""
    urls = []

    def fake_get(url, timeout=None):
        urls.append(url)
        return _MockResp({"collect_enabled": False, "error": ""})

    monkeypatch.setattr(rx_cmd.httpx, "get", fake_get)
    args = _pack_args(out=str(tmp_path / "x.json"))
    with pytest.raises(SystemExit) as exc:
        rx_cmd.run(args)
    assert exc.value.code == 2
    assert len(urls) == 1, "no export-pack request without consent"
    result = json.loads(capsys.readouterr().out)
    assert "collect-consent is OFF" in result["error"]


def test_pack_reports_feature_absent_on_404(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(
        rx_cmd.httpx, "get",
        lambda url, timeout=None: _MockResp(status_code=404),
    )
    args = _pack_args(out=str(tmp_path / "x.json"))
    with pytest.raises(SystemExit) as exc:
        rx_cmd.run(args)
    assert exc.value.code == 2
    assert "predates" in json.loads(capsys.readouterr().out)["error"]


def test_pack_surfaces_strict_parse_refusal_state(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(
        rx_cmd.httpx, "get",
        lambda url, timeout=None: _MockResp({
            "collect_enabled": False, "error": "unknown telemetry class",
        }),
    )
    args = _pack_args(out=str(tmp_path / "x.json"))
    with pytest.raises(SystemExit) as exc:
        rx_cmd.run(args)
    assert exc.value.code == 2


def test_pack_handles_unreachable_miner(monkeypatch, tmp_path, capsys):
    def fake_get(url, timeout=None):
        raise _httpx.ConnectError("connection refused")

    monkeypatch.setattr(rx_cmd.httpx, "get", fake_get)
    args = _pack_args(out=str(tmp_path / "x.json"))
    with pytest.raises(SystemExit) as exc:
        rx_cmd.run(args)
    assert exc.value.code == 2


# ---------------------------------------------------------------------------
# pull / export / pubkey (Rust binary wrapper path)
# ---------------------------------------------------------------------------


def _wrap_args(sub, **kw):
    base = {
        "receipts_cmd": sub,
        "bin": kw.get("bin"),
        "root": kw.get("root", "/ctrl/root"),
        "inventory": kw.get("inventory"),
        "subnet": kw.get("subnet"),
        "device": kw.get("device", []),
        "operator_key": kw.get("operator_key", "/protected/store/seed"),
        "sku": kw.get("sku", []),
        "out": kw.get("out"),
        "output_format": kw.get("fmt", "table"),
    }
    return argparse.Namespace(**base)


def test_wrapper_builds_pull_argv_and_streams_output(monkeypatch, capsys):
    calls = {}

    def fake_run(argv, capture_output, text, timeout):
        calls["argv"] = argv
        return argparse.Namespace(returncode=0, stdout="pulled dev-1: 3 new row(s)\n", stderr="")

    monkeypatch.setattr(rx_cmd.subprocess, "run", fake_run)
    monkeypatch.setattr(rx_cmd.shutil, "which", lambda name: f"/usr/bin/{name}")
    with pytest.raises(SystemExit) as exc:
        rx_cmd.run(_wrap_args("pull", subnet="192.168.1.0/24", device=["dev-1", "dev-2"]))
    assert exc.value.code == 0
    argv = calls["argv"]
    assert argv[0] == "/usr/bin/dcent-fleet-receipts"
    assert argv[1] == "pull"
    assert argv[2:4] == ["--root", "/ctrl/root"]
    assert argv[4:6] == ["--subnet", "192.168.1.0/24"]
    assert argv[6:8] == ["--device", "dev-1"]
    assert argv[8:10] == ["--device", "dev-2"]
    assert "pulled dev-1" in capsys.readouterr().out


def test_wrapper_builds_export_argv(monkeypatch):
    calls = {}

    def fake_run(argv, capture_output, text, timeout):
        calls["argv"] = argv
        return argparse.Namespace(returncode=0, stdout="evidence pack written\n", stderr="")

    monkeypatch.setattr(rx_cmd.subprocess, "run", fake_run)
    monkeypatch.setattr(rx_cmd.shutil, "which", lambda name: f"/usr/bin/{name}")
    with pytest.raises(SystemExit) as exc:
        rx_cmd.run(_wrap_args("export", sku=["am1-s9"], out="/tmp/pack.json"))
    assert exc.value.code == 0
    argv = calls["argv"]
    assert argv[1] == "export"
    assert argv[4:6] == ["--operator-key", "/protected/store/seed"]
    assert argv[6:8] == ["--sku", "am1-s9"]
    assert argv[8:10] == ["--out", "/tmp/pack.json"]


def test_wrapper_pubkey_ignores_root(monkeypatch):
    calls = {}

    def fake_run(argv, capture_output, text, timeout):
        calls["argv"] = argv
        return argparse.Namespace(returncode=0, stdout="ff" * 32 + "\n", stderr="")

    monkeypatch.setattr(rx_cmd.subprocess, "run", fake_run)
    monkeypatch.setattr(rx_cmd.shutil, "which", lambda name: f"/opt/{name}")
    with pytest.raises(SystemExit) as exc:
        rx_cmd.run(_wrap_args("pubkey"))
    assert exc.value.code == 0
    assert calls["argv"] == [
        "/opt/dcent-fleet-receipts", "pubkey",
        "--operator-key", "/protected/store/seed",
    ]


def test_wrapper_propagates_nonzero_exit(monkeypatch):
    monkeypatch.setattr(
        rx_cmd.subprocess, "run",
        lambda argv, capture_output, text, timeout: argparse.Namespace(
            returncode=1, stdout="", stderr="journal replay refused: tampered"),
    )
    monkeypatch.setattr(rx_cmd.shutil, "which", lambda name: f"/usr/bin/{name}")
    with pytest.raises(SystemExit) as exc:
        rx_cmd.run(_wrap_args("pull"))
    assert exc.value.code == 1


def test_wrapper_missing_binary_explains_build(monkeypatch, capsys):
    monkeypatch.setattr(rx_cmd.shutil, "which", lambda name: None)
    monkeypatch.delenv(rx_cmd._RECEIPTS_BIN_ENV, raising=False)
    with pytest.raises(SystemExit) as exc:
        rx_cmd.run(_wrap_args("pull"))
    assert exc.value.code == 2
    captured = capsys.readouterr()
    assert "cargo build" in captured.err + captured.out


def test_wrapper_honors_env_bin(monkeypatch, tmp_path):
    calls = {}
    fake_bin = tmp_path / "dfr"
    fake_bin.write_text("", encoding="utf-8")

    def fake_run(argv, capture_output, text, timeout):
        calls["argv"] = argv
        return argparse.Namespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(rx_cmd.subprocess, "run", fake_run)
    monkeypatch.setattr(rx_cmd.shutil, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setenv(rx_cmd._RECEIPTS_BIN_ENV, str(fake_bin))
    with pytest.raises(SystemExit):
        rx_cmd.run(_wrap_args("pull"))
    assert calls["argv"][0] == str(fake_bin)
