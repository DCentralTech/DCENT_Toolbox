"""Real signed Toolbox feeds, production CLI and bounded fetch; no miner I/O."""
import argparse
import asyncio
import copy
import json
from pathlib import Path
import subprocess
import sys

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from dcent_toolbox.core import self_update as update, channel_feed as wire
from dcent_toolbox.cli.commands import self_update as cli

KEY = Ed25519PrivateKey.from_private_bytes(bytes([73]) * 32)  # throwaway test key
PUBLIC = KEY.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def payload(version="2.6.0"):
    return {"schema": 1, "product": "DCENT_TOOLBOX", "release_channel": "beta", "source_commit": "a" * 40,
        "targets": [{"platform_target": target, "version": version, "minimum_version": "2.0.0",
                     "release_channel": "beta", "artifact_kind": kind, "sha256": "b" * 64,
                     "url": f"https://releases.example.invalid/{target}.bin", "size": 4096}
                    for target, kind in update.PLATFORMS.items()]}


def signed(document=None, *, text=None):
    text = text if text is not None else json.dumps(payload() if document is None else document, separators=(",", ":"))
    return json.dumps({"profile": wire.PROFILE, "payload": text,
                      "signature": KEY.sign(text.encode()).hex()}).encode()


@pytest.mark.parametrize("target", update.PLATFORMS)
def test_real_signature_selects_only_exact_platform_and_never_downloads(target):
    result = update.check(signed(), PUBLIC, "beta", target, "2.5.0")
    assert result["status"] == "update_available"
    assert result["update"]["platform_target"] == target
    assert result["update"]["artifact_kind"] == update.PLATFORMS[target]
    assert result["automatic_install"] is False
    with pytest.raises(wire.FeedError):
        wire.verify(signed(), PUBLIC, "beta")  # firmware product isolation


def test_shared_rust_fixture_is_verified_with_its_independent_public_key():
    fixtures = Path(__file__).resolve().parents[2] / "dcent-schema/tests/fixtures"
    raw = (fixtures / "toolbox_channel_feed.json").read_bytes()
    key = bytes.fromhex((fixtures / "toolbox_channel_feed_public_key.txt").read_text().strip())
    assert update.check(raw, key, "beta", "macos-arm64", "2.5.0")["status"] == "update_available"


def test_platform_absent_never_selects_a_different_host():
    doc = payload(); doc["targets"] = doc["targets"][1:]
    result = update.check(signed(doc), PUBLIC, "beta", "windows-x86_64", "2.5.0")
    assert result["status"] == "platform_unavailable" and result["update"] is None


def test_full_cli_registration_help_and_unsigned_exit_code(tmp_path):
    import os
    project = Path(__file__).resolve().parents[1]
    env = dict(os.environ, PYTHONPATH=str(project / "src"), NO_COLOR="1", DCENT_NO_BANNER="1")
    result = subprocess.run([sys.executable, "-m", "dcent_toolbox", "self-update", "--help"],
                            env=env, cwd=tmp_path, capture_output=True, text=True, timeout=30)
    assert result.returncode == 0 and "--check" in result.stdout
    # No source key or URL means a build with no policy must refuse before I/O,
    # including Linux's unsupported platform. This is the real process exit.
    result = subprocess.run([sys.executable, "-m", "dcent_toolbox", "self-update", "--check"],
                            env=env, cwd=tmp_path, capture_output=True, text=True, timeout=30)
    assert result.returncode == 2 and "refused" in result.stderr


@pytest.mark.parametrize("field,value", [
    ("platform_target", "windows-arm64"), ("platform_target", "am1-s9"),
    ("platform_target", "windows-x86_64-extra"), ("artifact_kind", "macos-pkg"),
    ("artifact_kind", "sysupgrade-tar"), ("size", True), ("size", 0), ("size", 2 * 1024**3 + 1),
    ("sha256", "B" * 64), ("version", "v2.6.0"), ("minimum_version", "3.0.0"),
    ("version", "2.6.0-01"), ("version", None), ("url", "http://example.invalid/toolbox"),
    ("url", "https://u:p@example.invalid/x"), ("url", "https://example.invalid/x?secret=1"),
    ("release_channel", "stable"), ("unknown", True),
])
def test_correct_signature_cannot_admit_malformed_or_foreign_target(field, value):
    doc = payload()
    doc["targets"][0][field] = value
    with pytest.raises(wire.FeedError):
        update.check(signed(doc), PUBLIC, "beta", "windows-x86_64", "2.5.0")


def test_unsigned_wrong_key_tamper_duplicates_wrong_product_and_channel_refuse():
    bad = [json.dumps(payload()).encode(), b"{}", b"x" * (wire.MAX_FEED_BYTES + 1)]
    envelope = json.loads(signed()); envelope["payload"] += " "
    bad.append(json.dumps(envelope).encode())
    bad.append(signed(text=json.dumps(payload()).replace('"schema": 1', '"schema": 1, "schema": 1')))
    doc = payload(); doc["targets"][1] = copy.deepcopy(doc["targets"][0]); bad.append(signed(doc))
    doc = payload(); doc["product"] = "DCENT_OS"; bad.append(signed(doc))
    for raw in bad:
        with pytest.raises(wire.FeedError):
            update.check(raw, PUBLIC, "beta", "windows-x86_64", "2.5.0")
    for key, channel in ((bytes(32), "beta"), (PUBLIC, "stable"), (PUBLIC, "unsupported")):
        with pytest.raises(wire.FeedError):
            update.check(signed(), key, channel, "windows-x86_64", "2.5.0")


@pytest.mark.parametrize("current,status", [("2.6.0", "up_to_date"), ("2.6.0+local", "up_to_date"),
    ("3.0.0", "up_to_date"), ("1.0.0", "minimum_version_not_met"), ("2.6.0-beta.1", "update_available")])
def test_versions_do_not_downgrade_or_ignore_minimum(current, status):
    result = update.check(signed(), PUBLIC, "beta", "windows-x86_64", current)
    assert result["status"] == status
    assert (result["update"] is not None) == (status == "update_available")


@pytest.mark.parametrize("system,machine,target", [("win32", "AMD64", "windows-x86_64"),
    ("darwin", "arm64", "macos-arm64"), ("darwin", "x86_64", "macos-x86_64"),
    ("win32", "ARM64", None), ("linux", "x86_64", None), ("darwin", "arm64-extra", None)])
def test_actual_platform_selector_has_no_foreign_arch_alias(monkeypatch, system, machine, target):
    monkeypatch.setattr(update.sys, "platform", system)
    monkeypatch.setattr(update.platform, "machine", lambda: machine)
    if target is None:
        with pytest.raises(wire.FeedError): update.platform_target()
    else:
        assert update.platform_target() == target


def test_cli_runs_real_parser_refuses_unsigned_and_requires_complete_explicit_trust(tmp_path, monkeypatch, capsys):
    parser = argparse.ArgumentParser()
    cli.register(parser.add_subparsers())
    source, key = tmp_path / "feed.json", tmp_path / "key.hex"
    key.write_text(PUBLIC.hex()); source.write_bytes(signed(payload("2.7.0")))
    monkeypatch.setattr(update, "platform_target", lambda: "windows-x86_64")
    args = parser.parse_args(["self-update", "--check", "--feed-file", str(source), "--public-key", str(key), "--channel", "beta"])
    assert args.func(args) == 0
    assert "Verified Toolbox 2.7.0" in capsys.readouterr().out
    source.write_bytes(json.dumps(payload()).encode())
    assert args.func(args) == 2
    assert "refused" in capsys.readouterr().err
    args.public_key = None
    assert args.func(args) == 2
    args.public_key = key
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    assert args.func(args) == 2
    with pytest.raises(SystemExit): parser.parse_args(["self-update", "--install"])


def test_absent_packaged_policy_and_ambient_values_never_fetch(monkeypatch):
    monkeypatch.setenv("DCENT_CHANNEL_PUBLIC_KEY_FILE", "anything")
    monkeypatch.setenv("DCENT_UPDATE_FEED_BASE_URL", "https://example.invalid")
    monkeypatch.setattr(update, "platform_target", lambda: "windows-x86_64")
    assert cli.run(argparse.Namespace(feed_file=None, feed_url=None, public_key=None, channel=None)) == 2


@pytest.mark.parametrize("position", ["global", "command"])
def test_top_level_cli_json_flag_returns_the_verified_structured_result(tmp_path, monkeypatch, capsys, position):
    from dcent_toolbox.cli.app import main
    source, key = tmp_path / "feed.json", tmp_path / "key.hex"
    source.write_bytes(signed(payload("2.7.0")))
    key.write_bytes(PUBLIC.hex().encode())
    monkeypatch.setattr(update, "platform_target", lambda: "windows-x86_64")
    arguments = ["self-update", "--check", "--feed-file", str(source),
                 "--public-key", str(key), "--channel", "beta"]
    main((["--json"] + arguments) if position == "global" else (arguments + ["--json"]))
    result = json.loads(capsys.readouterr().out)
    assert result["status"] == "update_available"
    assert result["update"]["platform_target"] == "windows-x86_64"
    assert result["automatic_install"] is False


def test_packaged_policy_requires_exact_platform_and_key():
    policy = {"schema": 1, "product": "DCENT_TOOLBOX", "platform_target": "windows-x86_64",
              "release_channel": "beta", "public_key": PUBLIC.hex(), "feed_url": "https://example.invalid/feed.json"}
    assert update.validate_policy(policy, "windows-x86_64") == policy
    with pytest.raises(wire.FeedError): update.validate_policy(policy, "macos-arm64")
    for field, value in (("public_key", ""), ("release_channel", "unsupported"), ("feed_url", "http://example.invalid")):
        changed = dict(policy, **{field: value})
        with pytest.raises(wire.FeedError): update.validate_policy(changed, "windows-x86_64")


def test_bounded_https_fetch_refuses_redirect_compression_large_body_and_timeout(monkeypatch):
    requests = []
    async def handler(request):
        requests.append(request)
        return httpx.Response(200, content=signed())
    assert asyncio.run(update.fetch("https://example.invalid/feed", _transport=httpx.MockTransport(handler))) == signed()
    assert len(requests) == 1 and requests[0].headers["accept-encoding"] == "identity"
    for response in (httpx.Response(302, headers={"location": "http://elsewhere.invalid"}),
                     httpx.Response(200, headers={"content-length": str(wire.MAX_FEED_BYTES + 1)}),
                     httpx.Response(200, content=b"x" * (wire.MAX_FEED_BYTES + 1)),
                     httpx.Response(200, headers={"content-encoding": "other"}, content=b"x")):
        with pytest.raises(wire.FeedError):
            asyncio.run(update.fetch("https://example.invalid/feed", _transport=httpx.MockTransport(lambda req: response)))
    monkeypatch.setattr(update, "FETCH_TIMEOUT_SECONDS", 0.01)
    async def slow(request):
        await asyncio.sleep(1)
    with pytest.raises(wire.FeedError):
        asyncio.run(update.fetch("https://example.invalid/feed", _transport=httpx.MockTransport(slow)))
