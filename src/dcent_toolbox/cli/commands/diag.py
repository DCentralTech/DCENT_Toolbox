# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""diag command - support-safe log archive with redaction.

Goal: produce a tarball of logs and lightweight system state from a
miner that is SAFE to share with D-Central support without leaking the
operator's wallet, pool credentials, SSH bearers, public IPs, or LAN
MAC addresses.

This closes the "telemetry-by-support-ticket leaks wallets" gap (SEC
Lead coverage gap #3 in the engineering review). Operators historically have
copy-pasted raw `journalctl` output into GitHub issues, which leaks
their full Bitcoin payout address — a privacy and security issue
identical to leaking a credit-card number, since the address links
public earnings to the operator.

What `dcent diag bundle --redact <ip>` does:

  1. SSH to the target as root.
  2. Fetch a fixed set of low-impact, read-only artifacts:
     - /var/log/dcentrald.log
     - journalctl -n 1000           (best-effort — Buildroot may not have it)
     - dmesg
     - /etc/dcentrald.toml          (sanitized — pool URL/wallet stripped)
     - /sys/class/uio/uio*/name
     - /proc/cpuinfo
     - df -h
     - free -m
     - kernel I²C client inventory (sysfs directory names)
     - ip -4 addr  /  ip link       (no MAC raw bytes)
     - uptime
  3. Run a redaction pass on every text artifact.
  4. Pack the redacted artifacts into:
        dcent-diag-bundle-<hostname>-<YYYYMMDD-HHMMSS>.tar.gz

The redaction pass mirrors the semantics of the daemon's
`dcentrald-common::wallet_mask::mask_in_string` (bech32 / base58 /
fixed-length hex), and adds a few PC-side categories the daemon doesn't
need:

  - Wallet addresses (bech32, base58 P2PKH/P2SH, hex 32/40/64) -> <wallet:redacted>
  - SSH session bearers and Argon2id hashes                    -> <bearer:redacted>
  - Argon2id PHC strings ($argon2id$...)                       -> <bearer:redacted>
  - Public-routable IPv4 (outside RFC 1918 / loopback / link-local) -> <ip:redacted>
  - MAC addresses (last 4 hex preserved for hb identification) -> <mac:redacted-XX:XX>
  - Stratum / pool URLs (stratum*://host:port, http(s)://...)  -> <pool:hostname-redacted>:port

See `tests/test_diag_command.py` for synthesized log / address / IP /
MAC fixtures and assertions that the redaction is irreversible from the
output.

Lab-only escape hatch: `--no-redact` produces an unredacted bundle
**only after** an audible warning. This must never be the default in
any documentation, install script, or troubleshooting flow.

Honest scope: this command only proves an archive was produced. It is
not proof of miner health, mining state, pool acceptance, firmware
identity, or anything else. It is a *log capture utility*. Use
`dcent diagnose`, `dcent info`, or `dcent detect` for those.
"""

from __future__ import annotations

import argparse
import asyncio
import csv
import datetime as _dt
import io
import ipaddress
import json
import re
import socket
import sys
import tarfile
from dataclasses import dataclass
from pathlib import Path

from rich.console import Console

from dcent_toolbox.core.hardware_probe import I2C_INVENTORY
from dcent_toolbox.cli.common import get_targets
from dcent_toolbox.transport.ssh import ssh_command


# ---------------------------------------------------------------------------
# Proof-ladder vocabulary (matches the rest of the toolbox)
# ---------------------------------------------------------------------------

DIAG_BUNDLE_STATE_DRY_RUN_READY = "dry_run_ready"
DIAG_BUNDLE_STATE_BUNDLE_WRITTEN = "bundle_written"
DIAG_BUNDLE_STATE_TARGET_UNREACHABLE = "target_unreachable"
DIAG_BUNDLE_STATE_FAILED = "failed"

DIAG_BUNDLE_PROOF_NOT_TARGET_CONTACTED = "not_target_contacted"
DIAG_BUNDLE_PROOF_LOCAL_ARTIFACT_REDACTED = "local_artifact_redacted"
DIAG_BUNDLE_PROOF_LOCAL_ARTIFACT_UNREDACTED_LAB_ONLY = (
    "local_artifact_unredacted_lab_only"
)
DIAG_BUNDLE_PROOF_TARGET_UNREACHABLE = "target_unreachable"

# Stable CSV column order for `dcent diag bundle --csv`. Shared across the
# empty / dry-run / main paths so the `--csv` global alias yields real CSV
# (not a silently-swallowed Rich table or JSON masquerade — the PB-10 footgun).
# Rows from different paths populate different subsets; missing keys render as
# the empty string via DictWriter(extrasaction='ignore', restval='').
_BUNDLE_CSV_FIELDS = (
    "ip",
    "diag_state",
    "proof_scope",
    "redacted",
    "bundle_path",
    "artifacts_present",
    "detail",
)


def _emit_bundle_csv(rows: list[dict]) -> None:
    """Write bundle result rows as CSV to stdout with a stable header.

    Always emits the header row (even for an empty result set) so the output
    is real, parseable CSV rather than a silent no-op.
    """
    writer = csv.DictWriter(
        sys.stdout,
        fieldnames=_BUNDLE_CSV_FIELDS,
        extrasaction="ignore",
        restval="",
        lineterminator="\n",
    )
    writer.writeheader()
    for row in rows:
        writer.writerow(row)


# ---------------------------------------------------------------------------
# Redaction primitives (regex-based; no external deps)
# ---------------------------------------------------------------------------
#
# The daemon's authoritative implementation is `mask_in_string` in
# `dcentrald-common::wallet_mask`. That implementation is byte-level and
# strict about word boundaries. Mirroring it exactly in Python would
# require duplicating ~300 lines of bytewise scanning; instead we use
# anchored regexes that produce the same set of matches against the
# shapes that actually appear in `dcentrald.log` and journal output.
#
# All patterns use \b boundaries on both sides so we never mask wallet-
# shaped substrings that are part of a longer identifier (matches the
# daemon's behavior exactly).

# Bech32 / bech32m: HRP in {bc, tb, bcrt, bsv, ltc, tltc} + '1' + 6..84
# data chars from the bech32 charset. Matches BIP-173 (14..=90 total).
_BECH32 = re.compile(
    r"\b(?:bc|tb|bcrt|bsv|ltc|tltc)1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{11,87}\b"
)

# Base58 P2PKH / P2SH: leading {1, 2, 3, m, n} + 24..34 base58 chars.
_BASE58 = re.compile(
    r"\b[123mn][1-9A-HJ-NP-Za-km-z]{24,34}\b"
)

# Hex addresses we mask: exactly 32, 40, or 64 hex chars surrounded by
# word boundaries. This matches the daemon's "load-bearing crypto shapes"
# (hash160, x-only pubkey, txid). Shorter hex (session ids, error
# codes) is intentionally not masked.
_HEX_64 = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])")
_HEX_40 = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{40}(?![0-9a-fA-F])")
_HEX_32 = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{32}(?![0-9a-fA-F])")

# Argon2id PHC strings — full record (parameters + salt + hash) so we
# don't accidentally leak the salt that hashes session bearers.
_ARGON2 = re.compile(r"\$argon2id\$[A-Za-z0-9+/=$,.\-]+")

# SSH bearer / authorization / cookie style headers commonly present in
# captured /api/* output. Match the header name + the rest of the line
# up to (but not including) the next newline so we never leave a token
# orphaned after the sentinel. Also match a `Bearer <token>` standalone
# pattern that doesn't appear as a header field.
_BEARER_HDR = re.compile(
    r"(?im)\b(?:authorization|x-auth-token|cookie|set-cookie)\s*[:=].*?$"
)
_BEARER_INLINE = re.compile(
    r"(?i)\bbearer\s+[A-Za-z0-9._\-+/=]+"
)

# IPv4 — we mask only public-routable addresses. Private (RFC 1918),
# loopback, link-local, multicast, and 0.0.0.0 are kept so the operator
# and support engineer can tell which LAN device the log refers to.
_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

# MAC: 6 hex octets separated by ':' or '-'. Case-insensitive.
_MAC = re.compile(
    r"\b([0-9A-Fa-f]{2})[:\-]"
    r"([0-9A-Fa-f]{2})[:\-]"
    r"([0-9A-Fa-f]{2})[:\-]"
    r"([0-9A-Fa-f]{2})[:\-]"
    r"([0-9A-Fa-f]{2})[:\-]"
    r"([0-9A-Fa-f]{2})\b"
)

# Colonless MAC (12 contiguous hex, no separators). This is the shape
# dcentrald's MAC-gated NAND path emits (e.g. the real lab unit MAC
# `aabbccddeeff`), and it is too short (12 chars) for the 32/40/64-char hex
# wallet passes — so an un-anchored pass would either miss it (PII leak) or
# over-mask the daemon's intentional <32-hex session-id passthrough.
# NARROW it with a keyword anchor (mac/ether/hwaddr/bssid/hw addr) so it only
# fires on values that are clearly a hardware address. Python `re` has no
# `\K`, so we capture the anchor and re-emit it in the replacement function.
# `(?<![A-Za-z])` keeps the keyword from matching inside a longer word
# (e.g. the trailing "mac" of "stomach") while still allowing a leading
# `/` (link/ether), space, or `=`.
_MAC_COLONLESS = re.compile(
    r"(?i)(?<![A-Za-z])"
    r"(?P<anchor>(?:mac|ether|hwaddr|bssid|hw ?addr)[\s:=]+)"
    r"(?P<mac>[0-9a-f]{12})\b"
)

# Pool URLs: stratum+tcp://host:port, stratum2+tcp://host:port, http(s)://host[:port][/path].
# Optional userinfo (`worker:password@`) is captured with the host so pool
# credentials embedded in the URL never survive redaction (U01 acceptance:
# "pool URLs with creds" must not leak the worker name or password).
_POOL = re.compile(
    r"(?P<scheme>stratum2?\+tcp|stratum|https?)://"
    r"(?:(?P<userinfo>[^\s/@:/]+:[^\s/@]*)@)?"
    r"(?P<host>[A-Za-z0-9.\-]+)"
    r"(?::(?P<port>\d{1,5}))?"
    r"(?P<path>/[^\s]*)?"
)

# Private key material: PEM blocks (OpenSSH / PKCS#8 / PKCS#1 / EC / encrypted).
# The base64 body is as sensitive as the wallet; a bare 64-hex pass cannot
# catch it (base64 alphabet, arbitrary length), so match the delimited block.
_PRIVATE_KEY_BLOCK = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY( BLOCK)?-----.*?-----END [A-Z0-9 ]*PRIVATE KEY( BLOCK)?-----",
    re.S,
)

# SEC-3 (2026-06-02): generic key=value / key: value secret matcher.
# The wallet/bearer/argon2/pool/hex patterns above catch known SHAPES, but
# a log line like `api_key=sk_live_abc123` or `payout: bc1...` (or any
# custom-named secret) slips through if the value isn't a recognized shape.
# This catches a curated set of sensitive KEY NAMES followed by an inline
# value and redacts the value while keeping the key visible for debugging.
# The key name may be quoted, prefixed (e.g. `pool_password`, `x-api-key`,
# `payout_address`), and the assignment may use `=`, `:`, or `=>`.
#
# Value capture stops at the first unescaped quote (for quoted values) or
# at whitespace / comma / line end (for bare values), so we never eat the
# rest of a structured line.
_SECRET_KV = re.compile(
    r"""(?ix)                                  # case-insensitive, verbose
    (?P<key>                                   # --- the sensitive key name ---
        ["']?                                  #   optional opening quote
        [A-Za-z0-9_.\-]*                       #   optional prefix (pool_, x-, …)
        (?:pass(?:word|wd|phrase)?|token|api[_\-]?key|secret|payout|address)
        [A-Za-z0-9_.\-]*                       #   optional suffix (_hex, 2, …)
        ["']?                                  #   optional closing quote
    )
    (?P<sep>\s*(?:=>|[:=])\s*)                  # separator (= : =>)
    (?P<val>                                    # --- the value ---
        "[^"\n]*"                              #   "double-quoted"
      | '[^'\n]*'                              #   'single-quoted'
      | [^\s,;\n]+                             #   bare token
    )
    """
)

# Key names that are addresses/identifiers but NOT secret values — we still
# want their values masked because `address`/`payout` can be a wallet, but
# we avoid masking obvious non-secret bookkeeping like `mac_address` lines
# that the dedicated MAC pass already handles. (Kept minimal on purpose;
# the MAC/IP passes run after this and re-handle those shapes if present.)


def _redact_secret_kv(match: re.Match) -> str:
    return f"{match.group('key')}{match.group('sep')}<secret:redacted>"


def _mask_wallet(addr: str) -> str:
    """Return `<first6>...<last4>` for any input >=12 chars; else passthrough.

    Mirrors `dcentrald_common::wallet_mask::mask_wallet`.
    """
    if len(addr) < 12:
        return addr
    return f"{addr[:6]}…{addr[-4:]}"


def _is_public_ipv4(s: str) -> bool:
    try:
        ip = ipaddress.IPv4Address(s)
    except (ipaddress.AddressValueError, ValueError):
        return False
    if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast:
        return False
    if ip.is_unspecified or ip.is_reserved:
        return False
    return True


def _redact_ipv4(match: re.Match) -> str:
    s = match.group(0)
    if _is_public_ipv4(s):
        return "<ip:redacted>"
    return s


def _redact_mac(match: re.Match) -> str:
    # Preserve last 4 hex chars (last two octets) — useful for telling
    # which hashboard the log line refers to without leaking the OUI or
    # the unit's full LAN identity.
    last_two = f"{match.group(5)}:{match.group(6)}".upper()
    return f"<mac:redacted-{last_two}>"


def _redact_mac_colonless(match: re.Match) -> str:
    # Keep the anchor (e.g. "mac=" / "link/ether ") so the line still reads
    # as a hardware-address line, and preserve the last two octets like the
    # colon-separated MAC pass does.
    mac = match.group("mac")
    last_two = f"{mac[-4:-2]}:{mac[-2:]}".upper()
    return f"{match.group('anchor')}<mac:redacted-{last_two}>"


def _redact_pool(match: re.Match) -> str:
    port = match.group("port")
    if port:
        return f"<pool:hostname-redacted>:{port}"
    return "<pool:hostname-redacted>"


def _redact_private_key_block(match: re.Match) -> str:
    return "<key:redacted>"


def _redact_wallet_match(match: re.Match) -> str:
    # Replace with the explicit sentinel rather than the masked-prefix
    # form so support engineers can grep for `<wallet:redacted>` and
    # know nothing leaked.
    _ = _mask_wallet(match.group(0))  # call exists for parity / future use
    return "<wallet:redacted>"


def redact_text(text: str) -> str:
    """Run every redaction pass on a chunk of text.

    Order matters:
      1. Private key blocks (PEM BEGIN/END — must run before the hex/base64
         passes can mangle the base64 body and orphan the sentinel)
      2. Argon2 next (otherwise its hex tail looks like a wallet hex)
      3. Bearer headers (may contain bech32-shaped tokens)
      4. Named-secret key=value pairs (SEC-3 — pass/token/api_key/secret/
         payout/address) so a value of any shape is masked by key name
      5. Pool URLs (may contain dotted hostnames that look like IPs and
         `worker:password@` userinfo that must never survive)
      6. Wallets (bech32 / base58 / hex 32/40/64)
      7. IPs (only public-routable masked; LAN preserved)
      8. MACs last (mostly orthogonal to the above) — both the
         colon/dash-separated shape and the keyword-anchored colonless
         12-hex shape (e.g. `mac=aabbccddeeff`).
    """
    text = _PRIVATE_KEY_BLOCK.sub(_redact_private_key_block, text)
    text = _ARGON2.sub("<bearer:redacted>", text)
    text = _BEARER_HDR.sub("<bearer:redacted>", text)
    text = _BEARER_INLINE.sub("<bearer:redacted>", text)
    text = _SECRET_KV.sub(_redact_secret_kv, text)
    text = _POOL.sub(_redact_pool, text)
    text = _BECH32.sub(_redact_wallet_match, text)
    text = _BASE58.sub(_redact_wallet_match, text)
    text = _HEX_64.sub("<wallet:redacted>", text)
    text = _HEX_40.sub("<wallet:redacted>", text)
    text = _HEX_32.sub("<wallet:redacted>", text)
    text = _IPV4.sub(_redact_ipv4, text)
    text = _MAC.sub(_redact_mac, text)
    text = _MAC_COLONLESS.sub(_redact_mac_colonless, text)
    return text


# ---------------------------------------------------------------------------
# Artifact catalog
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class _Artifact:
    name: str           # filename inside the tarball
    command: str        # remote shell command to run
    optional: bool = True

# Ordered for human readability inside the tarball.
_ARTIFACTS: tuple[_Artifact, ...] = (
    _Artifact("dcentrald.log",  "cat /var/log/dcentrald.log 2>/dev/null || tail -n 5000 /tmp/dcentrald.log 2>/dev/null"),
    _Artifact("journalctl.txt", "journalctl -n 1000 --no-pager 2>/dev/null"),
    _Artifact("dmesg.txt",      "dmesg 2>/dev/null"),
    _Artifact("dcentrald.toml", "cat /etc/dcentrald.toml 2>/dev/null || cat /data/dcentrald.toml 2>/dev/null"),
    _Artifact("uio.txt",        "for f in /sys/class/uio/uio*/name; do echo \"$f: $(cat $f 2>/dev/null)\"; done 2>/dev/null"),
    _Artifact("cpuinfo.txt",    "cat /proc/cpuinfo 2>/dev/null"),
    _Artifact("df.txt",         "df -h 2>/dev/null"),
    _Artifact("free.txt",       "free -m 2>/dev/null"),
    _Artifact("i2c-clients.txt", I2C_INVENTORY),
    _Artifact("ip-addr.txt",    "ip -4 addr 2>/dev/null"),
    _Artifact("ip-link.txt",    "ip link 2>/dev/null"),
    _Artifact("uptime.txt",     "uptime 2>/dev/null"),
    _Artifact("hostname.txt",   "hostname 2>/dev/null"),
)


# ---------------------------------------------------------------------------
# Bundle build
# ---------------------------------------------------------------------------

def _safe_hostname(raw: str | None, fallback_ip: str) -> str:
    """Return a filesystem-safe hostname, falling back to the IP."""
    if not raw:
        return fallback_ip.replace(".", "-")
    cleaned = re.sub(r"[^A-Za-z0-9._\-]", "-", raw.strip())
    return cleaned or fallback_ip.replace(".", "-")


async def _gather_artifacts(
    ip: str, user: str, password: str, timeout: float,
) -> dict[str, str]:
    """SSH to the target and fetch every artifact. Empty string on miss."""
    out: dict[str, str] = {}
    for art in _ARTIFACTS:
        text = await ssh_command(ip, user, password, art.command, timeout=timeout)
        out[art.name] = text or ""
    return out


def _sanitize_dcentrald_toml(text: str) -> str:
    """Strip wallet/url/password fields from dcentrald.toml before redaction.

    The general redactor catches wallets and URLs anywhere in text, but
    the TOML config has well-known fields (`url = "..."`, `worker =
    "..."`, `password = "..."`) where we want a known-good replacement
    rather than relying on regex inference.
    """
    sanitized_lines = []
    for line in text.splitlines():
        stripped = line.lstrip()
        # Replace known sensitive keys with explicit sentinels.
        m = re.match(
            r"(?P<lead>\s*)(?P<key>(?:url|worker|user|username|password|wallet))\s*=.*$",
            stripped,
            re.IGNORECASE,
        )
        if m:
            indent = line[: len(line) - len(stripped)]
            sanitized_lines.append(
                f"{indent}{m.group('key')} = \"<config:redacted>\""
            )
            continue
        sanitized_lines.append(line)
    return "\n".join(sanitized_lines)


def build_bundle(
    *,
    artifacts: dict[str, str],
    output_path: Path,
    redact: bool,
    target_ip: str,
    hostname_hint: str | None,
    support_backup_digests: tuple[str, ...] | None = None,
) -> Path:
    """Build the tarball. Returns the path written.

    `artifacts` is a dict of filename -> raw text content. If
    `redact=True` (default), every artifact is redacted before being
    packed; the dcentrald.toml goes through the field-level sanitizer
    first.
    """
    output_path = output_path.resolve()
    output_path.parent.mkdir(parents=True, exist_ok=True)

    manifest = {
        "dcent_diag_bundle_version": 1,
        "generated_at_utc": _dt.datetime.now(_dt.timezone.utc).isoformat() + "Z",
        "target_ip_lan": (
            target_ip if not _is_public_ipv4(target_ip) else "<ip:redacted>"
        ),
        "hostname_hint": _safe_hostname(hostname_hint, target_ip),
        "redacted": bool(redact),
        "redaction_rules": [
            "key:pem-private-key-blocks",
            "wallet:bech32+base58+hex(32,40,64)",
            "bearer:argon2id+auth-headers",
            "secret-kv:pass|token|api_key|secret|payout|address",
            "ip:public-routable-ipv4-only",
            "mac:last-octets-preserved",
            "pool:hostname-and-embedded-userinfo-stripped-port-kept",
        ],
        "artifacts_present": sorted(
            name for name, body in artifacts.items() if body.strip()
        ),
    }

    if support_backup_digests is not None:
        try:
            from dcent_toolbox.core.nano3s_install_warning import backup_digest
        except ImportError:
            def backup_digest(value: str) -> str:
                if not re.fullmatch(r"[a-fA-F0-9]{64}", value):
                    raise ValueError("expected a SHA-256 digest of a backup file")
                return value.lower()
        manifest["operator_backup_sha256"] = [backup_digest(value) for value in support_backup_digests]
        manifest["target_ip_lan"] = "<redacted>"
        manifest["hostname_hint"] = "<redacted>"
        artifacts = dict(artifacts)
        for name, content in artifacts.items():
            for identity in (hostname_hint, target_ip):
                if identity:
                    content = content.replace(identity, "<redacted>")
            artifacts[name] = content

    with tarfile.open(output_path, "w:gz") as tar:
        # Manifest first (human-readable order)
        manifest_bytes = json.dumps(manifest, indent=2).encode("utf-8")
        info = tarfile.TarInfo(name="MANIFEST.json")
        info.size = len(manifest_bytes)
        info.mode = 0o644
        tar.addfile(info, io.BytesIO(manifest_bytes))

        for art in _ARTIFACTS:
            body = artifacts.get(art.name, "")
            if not body.strip():
                continue
            if art.name == "dcentrald.toml":
                body = _sanitize_dcentrald_toml(body)
            if redact:
                body = redact_text(body)
            data = body.encode("utf-8", errors="replace")
            info = tarfile.TarInfo(name=art.name)
            info.size = len(data)
            info.mode = 0o644
            tar.addfile(info, io.BytesIO(data))

    return output_path


# ---------------------------------------------------------------------------
# CLI plumbing
# ---------------------------------------------------------------------------

def register(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "diag",
        help="Support-safe diagnostic bundle (redacted log archive)",
        description=(
            "Build a tarball of logs and lightweight system state for "
            "sharing with D-Central support. Wallets, SSH bearers, "
            "Argon2id hashes, public IPs, MACs (last 4 hex preserved), "
            "and pool hostnames are redacted by default. "
            "This is the SUPPORTED way to share logs with D-Central "
            "support. Never paste raw `journalctl` or `cat dcentrald.log` "
            "output into GitHub issues, the forum, or chat — those leak "
            "your wallet address."
        ),
    )
    sub = p.add_subparsers(dest="diag_subcommand")

    pb = sub.add_parser(
        "bundle",
        help="Build a redacted diagnostic bundle from a target",
        description=(
            "SSH into <ip>, pull a fixed set of read-only logs and "
            "system state, redact wallets / bearers / public IPs / MACs / "
            "pool URLs, and write the result to a .tar.gz. Use --no-redact "
            "(lab only, loud warning) to produce an unredacted bundle."
        ),
    )
    pb.add_argument("targets", nargs="+", help="Target IP, CIDR, or CSV")
    pb.add_argument(
        "--output", "-o", default=None,
        help="Output path (default: dcent-diag-bundle-<host>-<date>.tar.gz in CWD)",
    )
    pb.add_argument(
        "--redact", dest="redact", action="store_true", default=True,
        help="Apply redaction (DEFAULT — recommended for support tickets)",
    )
    pb.add_argument(
        "--no-redact", dest="redact", action="store_false",
        help=(
            "LAB ONLY: skip redaction. Bundle will contain the operator's "
            "wallet, pool credentials, public IPs, and MACs in cleartext. "
            "NEVER share an unredacted bundle outside a controlled lab."
        ),
    )
    pb.add_argument(
        "--user", "-u", default="root",
        help="SSH username (default: root)",
    )
    pb.add_argument(
        "--ssh-timeout", type=float, default=15.0,
        help="Per-command SSH timeout in seconds (default: 15)",
    )
    pb.add_argument(
        "--dry-run", "--plan", action="store_true",
        help="Print plan; do not contact the miner",
    )

    pb.set_defaults(func=run_bundle)
    p.set_defaults(func=run_help)


def run_help(args: argparse.Namespace) -> None:
    Console().print(
        "[yellow]Usage:[/yellow] dcent diag bundle --redact <ip>\n"
        "Run `dcent diag bundle --help` for full options."
    )


def _default_output_path(target_ip: str, hostname_hint: str | None) -> Path:
    host = _safe_hostname(hostname_hint, target_ip)
    stamp = _dt.datetime.now(_dt.timezone.utc).strftime("%Y%m%d-%H%M%S")
    return Path.cwd() / f"dcent-diag-bundle-{host}-{stamp}.tar.gz"


def run_bundle(args: argparse.Namespace) -> None:
    console = Console()
    miners = get_targets(args)
    fmt = getattr(args, "output_format", "table")
    structured = fmt in ("json", "csv")
    dry_run = getattr(args, "dry_run", False)
    redact = bool(getattr(args, "redact", True))

    if not miners:
        if fmt == "csv":
            _emit_bundle_csv([])
            return
        if structured:
            print(json.dumps({"results": []}, indent=2))
            return
        console.print("[red]No targets specified[/red]")
        return

    # Loud warning for unredacted bundles. This is the only way to
    # produce raw artifacts; we make it impossible to miss.
    if not redact and not structured:
        console.print(
            "[bold red]"
            "WARNING: --no-redact will pack your wallet, pool "
            "credentials, public IPs, and MACs in cleartext. "
            "Never share an unredacted bundle outside a controlled lab."
            "[/bold red]"
        )

    if dry_run:
        rows = []
        for miner in miners:
            rows.append({
                "ip": miner.ip,
                "diag_state": DIAG_BUNDLE_STATE_DRY_RUN_READY,
                "proof_scope": DIAG_BUNDLE_PROOF_NOT_TARGET_CONTACTED,
                "redacted": redact,
                "detail": (
                    "Bundle plan only; no SSH, no file fetch, no archive "
                    "written. On execute: pulls dcentrald.log + journalctl "
                    "+ dmesg + dcentrald.toml + uio names + cpuinfo + df + "
                    "free + kernel I2C inventory + ip addr + ip link + uptime + "
                    "hostname; redacts in-process; writes a single .tar.gz."
                ),
            })
        if fmt == "json":
            print(json.dumps({"results": rows}, indent=2))
            return
        if fmt == "csv":
            _emit_bundle_csv(rows)
            return
        for row in rows:
            console.print(
                f"  {row['ip']}: [yellow]{row['diag_state']}[/yellow] "
                f"redacted={row['redacted']}"
            )
        return

    password = getattr(args, "password", None) or ""
    user = getattr(args, "user", "root")
    timeout = float(getattr(args, "ssh_timeout", 15.0))
    output_arg = getattr(args, "output", None)

    rows = []
    for miner in miners:
        try:
            artifacts = asyncio.run(_gather_artifacts(
                miner.ip, user, password, timeout,
            ))
            host = artifacts.get("hostname.txt", "").strip().splitlines()
            host_hint = host[0] if host else None
            if output_arg and len(miners) == 1:
                output_path = Path(output_arg)
            elif output_arg:
                # Multiple targets with --output: treat it as a directory.
                output_path = Path(output_arg) / _default_output_path(
                    miner.ip, host_hint,
                ).name
            else:
                output_path = _default_output_path(miner.ip, host_hint)

            written = build_bundle(
                artifacts=artifacts,
                output_path=output_path,
                redact=redact,
                target_ip=miner.ip,
                hostname_hint=host_hint,
                support_backup_digests=(tuple(args.backup_sha256)
                                       if getattr(args, "support_action", None) == "bundle" else None),
            )
            present = sum(1 for v in artifacts.values() if v.strip())
            rows.append({
                "ip": miner.ip,
                "diag_state": DIAG_BUNDLE_STATE_BUNDLE_WRITTEN,
                "proof_scope": (
                    DIAG_BUNDLE_PROOF_LOCAL_ARTIFACT_REDACTED if redact
                    else DIAG_BUNDLE_PROOF_LOCAL_ARTIFACT_UNREDACTED_LAB_ONLY
                ),
                "redacted": redact,
                "bundle_path": str(written),
                "artifacts_present": present,
                "detail": (
                    f"Wrote {written.name} ({present} artifacts captured). "
                    f"{'Redacted (safe to share with support)' if redact else 'UNREDACTED — LAB ONLY'}."
                ),
            })
        except (OSError, socket.error) as e:
            rows.append({
                "ip": miner.ip,
                "diag_state": DIAG_BUNDLE_STATE_TARGET_UNREACHABLE,
                "proof_scope": DIAG_BUNDLE_PROOF_TARGET_UNREACHABLE,
                "redacted": redact,
                "detail": f"Target unreachable: {e}",
            })
        except Exception as e:  # pragma: no cover - defensive
            rows.append({
                "ip": miner.ip,
                "diag_state": DIAG_BUNDLE_STATE_FAILED,
                "proof_scope": DIAG_BUNDLE_PROOF_TARGET_UNREACHABLE,
                "redacted": redact,
                "detail": f"Bundle failed: {e}",
            })

    if fmt == "json":
        print(json.dumps({"results": rows}, indent=2))
        return
    if fmt == "csv":
        _emit_bundle_csv(rows)
        return
    for row in rows:
        state = row["diag_state"]
        if state == DIAG_BUNDLE_STATE_BUNDLE_WRITTEN:
            tag = "[green]OK[/green]"
        elif state == DIAG_BUNDLE_STATE_DRY_RUN_READY:
            tag = "[yellow]plan[/yellow]"
        else:
            tag = "[red]FAIL[/red]"
        console.print(f"  {row['ip']}: {tag} - {row['detail']}")


def run(args: argparse.Namespace) -> None:
    """Top-level dispatch — argparse with sub-subparsers leaves run() as
    a fallback; the actual work is in `run_bundle`."""
    sub = getattr(args, "diag_subcommand", None)
    if sub is None:
        run_help(args)
