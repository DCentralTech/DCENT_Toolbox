"""Real Ed25519 channel discovery and catalog consumption, without networking."""
import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from dcent_toolbox.core import artifact_catalog as catalog
from dcent_toolbox.core import channel_feed as feed

FIXTURES = Path(__file__).resolve().parents[2] / "dcent-schema/tests/fixtures"
RAW = (FIXTURES / "channel_feed.json").read_bytes()
KEY = bytes.fromhex((FIXTURES / "channel_feed_public_key.txt").read_text().strip())


def signed(change):
    envelope = json.loads(RAW)
    payload = json.loads(envelope["payload"])
    change(payload)
    envelope["payload"] = json.dumps(payload, separators=(",", ":"))
    envelope["signature"] = Ed25519PrivateKey.from_private_bytes(bytes([17]) * 32).sign(envelope["payload"].encode()).hex()
    return json.dumps(envelope).encode()


def test_shared_actual_signed_fixture_and_catalog(tmp_path):
    payload = feed.verify(RAW, KEY, "beta")
    assert [row["board_target"] for row in payload["targets"]] == ["am1-s9", "am2-s17e"]
    source, key = tmp_path / "feed.json", tmp_path / "public.txt"
    source.write_bytes(RAW)
    key.write_text(KEY.hex())
    pins = catalog.load_channel_pins(source, key, "beta")
    assert pins[0].url == payload["targets"][0]["url"]
    assert pins[0].sha256 == payload["targets"][0]["sha256"]
    assert pins[0].version == "0.10.0"
    assert pins[1].board_targets == ("am2-s17e",)
    assert pins[1].artifact_kind == "native-sd-image"
    assert pins[1].install_route == "sd_trial_boot_only"


@pytest.mark.parametrize("field,value", [
    ("url", "http://releases.example.invalid/a.tar"),
    ("url", "https://user:password@example.invalid/a.tar"),
    ("url", "https://example.invalid/a.tar?key=secret"),
    ("url", "https://example.invalid/a.tar#other"),
    ("size", True), ("size", "1048576"), ("size", 0),
    ("sha256", "A" * 64), ("version", "v1.0.0"), ("version", "1.0.0-01"),
    ("minimum_version", "1.0.0"), ("minimum_version", None),
    ("release_channel", "unsupported"), ("release_channel", []),
    ("hardware_recipe", "am2-s19j-xil25-loki"), ("artifact_kind", "flash"),
    ("install_route", "force"), ("unknown", True),
])
def test_correct_signature_cannot_admit_invalid_metadata(field, value):
    raw = signed(lambda payload: payload["targets"][0].__setitem__(field, value))
    with pytest.raises(feed.FeedError):
        feed.verify(raw, KEY, "beta")


def test_signature_channel_duplicate_utf8_and_size_refusals():
    with pytest.raises(feed.FeedError):
        feed.verify(RAW, bytes([5]) * 32, "beta")
    with pytest.raises(feed.FeedError):
        feed.verify(RAW, KEY, "stable")
    with pytest.raises(feed.FeedError):
        feed.verify(RAW.decode().encode("utf-16"), KEY, "beta")
    envelope = json.loads(RAW)
    envelope["payload"] += " "
    with pytest.raises(feed.FeedError):
        feed.verify(json.dumps(envelope).encode(), KEY, "beta")
    envelope = json.loads(RAW)
    envelope["payload"] = envelope["payload"].replace('"schema": 1', '"schema": 1, "schema": 1')
    envelope["signature"] = Ed25519PrivateKey.from_private_bytes(bytes([17]) * 32).sign(envelope["payload"].encode()).hex()
    with pytest.raises(feed.FeedError):
        feed.verify(json.dumps(envelope).encode(), KEY, "beta")
    with pytest.raises(feed.FeedError):
        feed.verify(b"x" * (feed.MAX_FEED_BYTES + 1), KEY, "beta")


def test_catalog_explicit_trust_has_no_unsigned_or_historical_fallback(tmp_path, monkeypatch):
    source, key = tmp_path / "feed.json", tmp_path / "public.txt"
    source.write_bytes(RAW)
    key.write_text(KEY.hex())
    monkeypatch.setenv("DCENT_CHANNEL_FEED_FILE", str(source))
    monkeypatch.setenv("DCENT_CHANNEL_PUBLIC_KEY_FILE", str(key))
    monkeypatch.setenv("DCENT_CHANNEL", "beta")
    assert catalog.pinned_package_for(board_target="am1-s9").url_status == "signed_channel_feed"
    assert catalog.pinned_package_for(board_target="am2-s17") is None
    assert catalog.pinned_package_for(board_target="am2-s17e-alias") is None
    source.write_bytes(b"unsigned")
    with pytest.raises(feed.FeedError):
        catalog.pinned_package_for(board_target="am1-s9")
    monkeypatch.delenv("DCENT_CHANNEL_PUBLIC_KEY_FILE")
    with pytest.raises(feed.FeedError):
        catalog.all_pins()


def test_semver_precedence_ignores_build_metadata_and_orders_prerelease():
    assert feed.version("1.0.0+build.1") == feed.version("1.0.0+build.2")
    assert feed.version("1.0.0-beta.9") < feed.version("1.0.0-beta.10") < feed.version("1.0.0")


def test_current_signed_primary_reaches_actual_fetch_plan_without_install_authority(tmp_path, monkeypatch):
    from dcent_toolbox.core.artifact_locator import locate_signed_artifact_from_mapping, expected_filenames_for_board
    from dcent_toolbox.core.artifact_fetch import plan_artifact_fetch
    source,key=tmp_path/"feed.json",tmp_path/"public.txt"
    raw=signed(lambda value:value["targets"][0].update(url="https://releases.example.invalid/dcentos-sysupgrade-118.tar"))
    source.write_bytes(raw); key.write_text(KEY.hex())
    monkeypatch.setenv("DCENT_CHANNEL_FEED_FILE",str(source))
    monkeypatch.setenv("DCENT_CHANNEL_PUBLIC_KEY_FILE",str(key))
    monkeypatch.setenv("DCENT_CHANNEL","beta")
    located=locate_signed_artifact_from_mapping({"board_target":"am1-s9"},search_roots=[tmp_path/"empty-packages"])
    planned=plan_artifact_fetch(located)
    assert planned.url == "https://releases.example.invalid/dcentos-sysupgrade-118.tar"
    assert planned.expected_sha256 == feed.verify(raw,KEY,"beta")["targets"][0]["sha256"]
    assert planned.destructive is False
    assert "dcentos-sysupgrade-118.tar" not in expected_filenames_for_board("am1-s9i")
    assert "dcentos-sd.img" not in expected_filenames_for_board("am2-s17e")
