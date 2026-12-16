"""Unit tests for `dcent diag bundle` redaction + bundle-build.

Tests are pure-Python; no SSH or network. We synthesize a log line that
contains every category the redactor must catch and assert that:

  - the original sensitive substring is absent from the output, and
  - a recognizable redaction sentinel is present.

We also exercise the tarball builder end-to-end against a fixture
artifact dict and assert the resulting archive contains the expected
files with redacted contents.
"""

from __future__ import annotations

import io
import json
import re
import tarfile
from pathlib import Path

import pytest

from dcent_toolbox.cli.commands import diag as diag_cmd


# ---------------------------------------------------------------------------
# Wallet redaction
# ---------------------------------------------------------------------------

# Known wallet shapes from `dcentrald-common::wallet_mask` test vectors.
_BECH32 = "bc1q04lzwddzgmtjex6jlsv2fwhe4se4jxje6rhzp6"
_BECH32M_TR = "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr"
_P2PKH = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"
_P2SH = "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy"
_HEX64 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
_HEX40 = "0123456789abcdef0123456789abcdef01234567"
_HEX32 = "0123456789abcdef0123456789abcdef"


@pytest.mark.parametrize("addr", [_BECH32, _BECH32M_TR, _P2PKH, _P2SH])
def test_redact_wallet_addresses(addr: str) -> None:
    line = f"INFO submitting share worker={addr} diff=4096"
    out = diag_cmd.redact_text(line)
    assert addr not in out, f"raw address leaked: {out!r}"
    assert "<wallet:redacted>" in out


@pytest.mark.parametrize("h", [_HEX64, _HEX40, _HEX32])
def test_redact_hex_addresses(h: str) -> None:
    line = f"submit txid={h} height=850000"
    out = diag_cmd.redact_text(line)
    assert h not in out
    assert "<wallet:redacted>" in out
    # Surrounding non-sensitive context is preserved.
    assert "height=850000" in out


def test_short_hex_not_masked() -> None:
    # 16-char hex (e.g. session id) — must not be masked.
    line = "session=0123456789abcdef step=2"
    out = diag_cmd.redact_text(line)
    assert out == line


# ---------------------------------------------------------------------------
# IPv4 redaction (public-routable only)
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "private_ip",
    ["192.168.1.100", "203.0.113.36", "172.16.5.4", "127.0.0.1", "169.254.1.1"],
)
def test_lan_ipv4_preserved(private_ip: str) -> None:
    out = diag_cmd.redact_text(f"connecting to {private_ip}:8080")
    assert private_ip in out
    assert "<ip:redacted>" not in out


@pytest.mark.parametrize(
    "public_ip",
    ["8.8.8.8", "1.1.1.1", "104.16.123.45"],
)
def test_public_ipv4_redacted(public_ip: str) -> None:
    out = diag_cmd.redact_text(f"resolved pool to {public_ip}")
    assert public_ip not in out
    assert "<ip:redacted>" in out


# ---------------------------------------------------------------------------
# MAC redaction
# ---------------------------------------------------------------------------

def test_mac_redacted_keeping_last_two_octets() -> None:
    line = "eth0 link/ether aa:bb:cc:dd:ee:ff brd ff:ff:ff:ff:ff:ff"
    out = diag_cmd.redact_text(line)
    # First MAC is masked but its last two octets survive (uppercased).
    assert "aa:bb:cc:dd" not in out
    assert "<mac:redacted-EE:FF>" in out


def test_mac_dash_separator_redacted() -> None:
    line = "wlan0 mac=AA-BB-CC-DD-EE-FF"
    out = diag_cmd.redact_text(line)
    assert "AA-BB-CC-DD" not in out
    assert "<mac:redacted-EE:FF>" in out


# ---------------------------------------------------------------------------
# M-tbx-2: colonless 12-hex MAC (the lab unit MAC-gated NAND shape)
# ---------------------------------------------------------------------------

# The real lab unit MAC, emitted colonless by dcentrald's MAC-gated NAND path.
_COLONLESS_MAC = "aabbccddeeff"


@pytest.mark.parametrize(
    "line",
    [
        "link/ether aabbccddeeff",
        "mac=aabbccddeeff",
        "eth0 hwaddr aabbccddeeff brd ffffffffffff",
        "bssid: aabbccddeeff signal -40",
        "hw addr=aabbccddeeff",
    ],
)
def test_colonless_mac_redacted_keeping_last_two_octets(line: str) -> None:
    out = diag_cmd.redact_text(line)
    assert _COLONLESS_MAC not in out, f"colonless MAC leaked: {out!r}"
    # Last two octets preserved (uppercased), like the colon-MAC pass.
    assert "F6:AB" in out
    assert "<mac:redacted-F6:AB>" in out


def test_colonless_mac_anchor_keyword_preserved() -> None:
    # The keyword anchor must survive so the line still reads as an address.
    out = diag_cmd.redact_text("mac=aabbccddeeff")
    assert out.startswith("mac=")


def test_bare_12_hex_without_anchor_not_over_redacted() -> None:
    # A 12-hex token with NO mac/ether/hwaddr/bssid anchor (e.g. a
    # session-id-like value) must NOT be masked — the daemon intentionally
    # passes short hex through.
    line = "session=aabbccddeeff step=2"
    out = diag_cmd.redact_text(line)
    assert out == line, f"over-redacted a bare 12-hex token: {out!r}"


def test_colonless_mac_anchor_not_matched_inside_longer_word() -> None:
    # A keyword that is only the TAIL of a longer word ("formac=...") must not
    # anchor the colonless-MAC pass — the `(?<![A-Za-z])` guard requires the
    # keyword to start at a non-letter boundary.
    line = "formac=0123456789ab step=2"
    out = diag_cmd.redact_text(line)
    assert out == line, f"over-redacted via mid-word anchor: {out!r}"


# ---------------------------------------------------------------------------
# Pool URL redaction
# ---------------------------------------------------------------------------

def test_pool_url_redacted_port_kept() -> None:
    line = "pool=stratum+tcp://solo.ckpool.org:3333 worker=a"
    out = diag_cmd.redact_text(line)
    assert "solo.ckpool.org" not in out
    assert "<pool:hostname-redacted>:3333" in out


def test_https_url_redacted() -> None:
    line = "checking https://api.example.com:8443/v1/info ok"
    out = diag_cmd.redact_text(line)
    assert "api.example.com" not in out


# ---------------------------------------------------------------------------
# Bearer / argon2 redaction
# ---------------------------------------------------------------------------

def test_authorization_header_redacted() -> None:
    line = "GET /api/status Authorization: Bearer abcdef.123456.zyxwvut"
    out = diag_cmd.redact_text(line)
    assert "abcdef.123456.zyxwvut" not in out
    assert "<bearer:redacted>" in out


def test_argon2id_phc_redacted() -> None:
    phc = "$argon2id$v=19$m=65536,t=2,p=1$c2FsdHkxMjM$abcdef0123456789abcdef0123456789"
    line = f"stored={phc}"
    out = diag_cmd.redact_text(line)
    assert phc not in out
    assert "<bearer:redacted>" in out


# ---------------------------------------------------------------------------
# SEC-3 (2026-06-02): broadened key=value secret matcher
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "line,secret",
    [
        ("api_key=sk_live_0xDEADBEEFnotahexshape", "sk_live_0xDEADBEEFnotahexshape"),
        ("API-KEY: zzzz-not-a-known-shape-9000", "zzzz-not-a-known-shape-9000"),
        ("token=ghp_abcDEF123notarecognizedshape", "ghp_abcDEF123notarecognizedshape"),
        ("pool_password=hunter2", "hunter2"),
        ("passphrase = correct-horse-battery", "correct-horse-battery"),
        ("client_secret => mylittlesecretvalue", "mylittlesecretvalue"),
        ("payout=somerandompayoutid123", "somerandompayoutid123"),
        ("payout_address: customlabel-not-bech32", "customlabel-not-bech32"),
    ],
)
def test_named_secret_kv_redacted_regardless_of_value_shape(line, secret):
    out = diag_cmd.redact_text(line)
    assert secret not in out, f"secret leaked: {out!r}"
    assert "<secret:redacted>" in out


def test_secret_kv_keeps_key_name_for_debugging():
    out = diag_cmd.redact_text("api_key=supersecret")
    # The key name stays visible so the support engineer knows WHAT was set.
    assert out.startswith("api_key")
    assert "supersecret" not in out


def test_secret_kv_quoted_value_redacted():
    out = diag_cmd.redact_text('password = "p@ss w0rd with spaces"')
    assert "p@ss w0rd with spaces" not in out
    assert "<secret:redacted>" in out


def test_secret_kv_does_not_eat_rest_of_structured_line():
    out = diag_cmd.redact_text("token=abc123, retries=3, ok=true")
    assert "abc123" not in out
    # Subsequent non-secret fields must survive.
    assert "retries=3" in out
    assert "ok=true" in out


def test_secret_kv_does_not_match_innocuous_keys():
    # A non-secret key like `username` / `host` is not in the secret set.
    line = "username=root host=192.168.1.50 fan_pwm=30"
    out = diag_cmd.redact_text(line)
    assert "username=root" in out
    assert "fan_pwm=30" in out


# ---------------------------------------------------------------------------
# dcentrald.toml field-level sanitization
# ---------------------------------------------------------------------------

def test_dcentrald_toml_strips_pool_fields() -> None:
    raw = (
        "[pool]\n"
        f"url = \"stratum+tcp://solo.ckpool.org:3333\"\n"
        f"worker = \"{_BECH32}.rig01\"\n"
        "password = \"x\"\n"
        "[fan]\n"
        "max_pwm = 30\n"
    )
    sanitized = diag_cmd._sanitize_dcentrald_toml(raw)
    assert _BECH32 not in sanitized
    assert "solo.ckpool.org" not in sanitized
    assert "<config:redacted>" in sanitized
    # Non-sensitive fields preserved.
    assert "max_pwm = 30" in sanitized


# ---------------------------------------------------------------------------
# Bundle build end-to-end (no SSH)
# ---------------------------------------------------------------------------

def _read_member(tar: tarfile.TarFile, name: str) -> str:
    f = tar.extractfile(name)
    assert f is not None, f"missing member {name!r}"
    return f.read().decode("utf-8")


def test_build_bundle_redacts_every_artifact(tmp_path: Path) -> None:
    artifacts = {
        "dcentrald.log": (
            f"INFO pool authorized worker={_BECH32} target={_HEX64}\n"
            "INFO connected to 8.8.8.8:443\n"
            "INFO LAN peer 203.0.113.139\n"
        ),
        "journalctl.txt": f"submit txid={_HEX40} ok",
        "dmesg.txt":      "eth0 link/ether aa:bb:cc:dd:ee:ff",
        "dcentrald.toml": (
            "[pool]\n"
            f"url = \"stratum+tcp://solo.ckpool.org:3333\"\n"
            f"worker = \"{_BECH32}\"\n"
            "password = \"x\"\n"
        ),
        "uio.txt":        "/sys/class/uio/uio0/name: bitmain-axi",
        "cpuinfo.txt":    "model name : ARMv7",
        "df.txt":         "rootfs 200M used",
        "free.txt":       "Mem: 512",
        "i2c-clients.txt": "i2c-0\n0-0050\ni2c-1\n1-0055",
        "ip-addr.txt":    "inet 203.0.113.139/24",
        "ip-link.txt":    "link/ether aa:bb:cc:dd:ee:ff",
        "uptime.txt":     "12:34:56 up 10 min",
        "hostname.txt":   "miner139\n",
    }

    output = tmp_path / "bundle.tar.gz"
    written = diag_cmd.build_bundle(
        artifacts=artifacts,
        output_path=output,
        redact=True,
        target_ip="203.0.113.139",
        hostname_hint="miner139",
    )
    assert written.exists()

    with tarfile.open(written, "r:gz") as tar:
        names = set(tar.getnames())
        assert "MANIFEST.json" in names
        # Every populated artifact should be present.
        for name in artifacts:
            assert name in names, f"missing {name} from bundle"

        assert _read_member(tar, "i2c-clients.txt").strip().splitlines() == [
            "i2c-0", "0-0050", "i2c-1", "1-0055"]
        assert names.isdisjoint({"i2cdetect-0.txt", "i2cdetect-1.txt"})

        # Wallet must not appear anywhere in the archive.
        for name in artifacts:
            body = _read_member(tar, name)
            assert _BECH32 not in body, (
                f"wallet leaked in {name}: {body[:200]!r}"
            )
            assert _HEX64 not in body, f"hex64 leaked in {name}"
            assert "8.8.8.8" not in body or name == "MANIFEST.json"

        # Manifest declares redacted=True and lists artifacts.
        manifest = json.loads(_read_member(tar, "MANIFEST.json"))
        assert manifest["redacted"] is True
        assert manifest["dcent_diag_bundle_version"] == 1
        assert "dcentrald.log" in manifest["artifacts_present"]


def test_build_bundle_no_redact_keeps_raw(tmp_path: Path) -> None:
    artifacts = {
        "dcentrald.log": f"worker={_BECH32}\n",
    }
    out = tmp_path / "lab.tar.gz"
    diag_cmd.build_bundle(
        artifacts=artifacts,
        output_path=out,
        redact=False,
        target_ip="203.0.113.139",
        hostname_hint="lab",
    )
    with tarfile.open(out, "r:gz") as tar:
        body = _read_member(tar, "dcentrald.log")
        assert _BECH32 in body  # unredacted, lab only
        manifest = json.loads(_read_member(tar, "MANIFEST.json"))
        assert manifest["redacted"] is False


def test_build_bundle_skips_empty_artifacts(tmp_path: Path) -> None:
    artifacts = {
        "dcentrald.log": "alive\n",
        "journalctl.txt": "",  # not present on this miner
        "dmesg.txt": "   \n",  # whitespace-only, treated as empty
    }
    out = tmp_path / "sparse.tar.gz"
    diag_cmd.build_bundle(
        artifacts=artifacts,
        output_path=out,
        redact=True,
        target_ip="192.168.1.50",
        hostname_hint=None,
    )
    with tarfile.open(out, "r:gz") as tar:
        names = set(tar.getnames())
        assert "dcentrald.log" in names
        assert "journalctl.txt" not in names
        assert "dmesg.txt" not in names


# ---------------------------------------------------------------------------
# Acceptance test: synthesized log with every category at once
# ---------------------------------------------------------------------------

def test_synthesized_log_is_fully_redacted() -> None:
    """Mirror the spec acceptance test: assert redaction works on a log
    with every sensitive category at once."""
    raw = (
        f"2026-05-07T12:00:00Z INFO pool=stratum+tcp://us-east.stratum.slushpool.com:3333 "
        f"worker={_BECH32} payout={_P2PKH} txid={_HEX64}\n"
        "2026-05-07T12:00:01Z INFO peer=104.16.123.45 lan=192.168.1.100\n"
        "2026-05-07T12:00:02Z INFO eth0 mac=aa:bb:cc:dd:ee:ff\n"
        "2026-05-07T12:00:03Z DEBUG Authorization: Bearer secrettoken123abc\n"
    )
    out = diag_cmd.redact_text(raw)

    # Every sensitive substring is gone.
    for needle in (
        _BECH32, _P2PKH, _HEX64,
        "us-east.stratum.slushpool.com",
        "104.16.123.45",
        "aa:bb:cc:dd",
        "secrettoken123abc",
    ):
        assert needle not in out, f"leaked {needle!r}: {out!r}"

    # Sentinels show up.
    for sentinel in (
        "<wallet:redacted>",
        "<pool:hostname-redacted>:3333",
        "<ip:redacted>",
        "<mac:redacted-EE:FF>",
        "<bearer:redacted>",
    ):
        assert sentinel in out, f"sentinel missing: {sentinel}"

    # Innocuous LAN IP preserved.
    assert "192.168.1.100" in out
