# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Cross-firmware configuration migration — carry a miner's config onto DCENT_OS.

The one lifecycle stage that was genuinely absent: ``config_backup`` only wrote
a firmware's own bytes back verbatim, so "I'm switching to DCENT_OS — keep my
pools (and tuning intent)" had no path. This is the pure translator for it.

:func:`migrate_config` takes the *text* of a source firmware's config (stock
Bitmain ``cgminer.conf`` / ``bmminer.conf`` JSON, VNish ``config.json``,
BraiinsOS ``bosminer.toml``, LuxOS groups TOML or ePIC UMC OS ``config.toml``) and returns a
:class:`MigrationResult` — the pools (the universal, always-worth-carrying part)
plus best-effort tuning intent and honest warnings for anything that could not
be faithfully translated. It reuses the existing BraiinsOS TOML pool parser
(no duplicate format logic) and is 100% pure / fixture-testable — no device
contact. :func:`to_dcentos_config` renders the DCENT_OS-shaped envelope the
install/config flow consumes.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import List, Optional

from dcent_toolbox.core.miner import POOL_PASSWORD_REDACTION_MARKER, PoolConfig

try:
    import tomllib
except ImportError:
    import tomli as tomllib


POOL_SOURCE_FIRMWARES = ("stock", "vnish", "braiinsos", "luxos", "epic", "dcentos")

VALID_POST_INSTALL_POSTURES = ("mining", "idle")

# Redaction placeholders emitted by stock/VNish/Braiins/LuxOS/ePIC/DCENT APIs
# when exporting sanitized configs. Any password matching one of these markers
# triggers an explicit redacted-password migration warning so the operator
# supplies real credentials before expecting accepted shares.
_REDACTED_PASSWORD_MARKERS: frozenset[str] = frozenset({
    POOL_PASSWORD_REDACTION_MARKER.lower(),
    "***",
    "****",
    "******",
    "********",
    "redacted",
    "<redacted>",
    "[redacted]",
    "hidden",
    "<hidden>",
    "••••",
    "••••••••",
})


def is_redacted_password(value: str) -> bool:
    """Return True if ``value`` looks like a redacted/masked pool or Wi-Fi password."""
    cleaned = (value or "").strip()
    if not cleaned:
        return False
    if cleaned.lower() in _REDACTED_PASSWORD_MARKERS:
        return True
    if len(cleaned) >= 3 and set(cleaned) <= {"*", "•", "●"}:
        return True
    return False


@dataclass
class NetworkConfig:
    """Preserved miner network identity for bidirectional config migration."""

    mode: str = "dhcp"                 # "dhcp" | "static"
    ip_address: str = ""
    netmask: str = ""
    gateway: str = ""
    dns_servers: List[str] = field(default_factory=list)
    hostname: str = ""
    wifi_ssid: str = ""
    wifi_password_redacted: bool = False

    @property
    def is_populated(self) -> bool:
        return bool(
            self.ip_address
            or self.gateway
            or self.dns_servers
            or self.hostname
            or self.wifi_ssid
            or self.mode == "static"
        )

    def to_dict(self) -> dict:
        return {
            "mode": self.mode,
            "ip_address": self.ip_address,
            "netmask": self.netmask,
            "gateway": self.gateway,
            "dns_servers": list(self.dns_servers),
            "hostname": self.hostname,
            "wifi_ssid": self.wifi_ssid,
            "wifi_password_redacted": self.wifi_password_redacted,
        }


@dataclass
class MigrationResult:
    """The outcome of translating a source config toward DCENT_OS."""

    pools: List[PoolConfig] = field(default_factory=list)
    tuning: dict = field(default_factory=dict)
    network: Optional[NetworkConfig] = None
    source_format: str = ""       # "json" | "toml" | ""
    source_firmware: str = ""
    warnings: List[str] = field(default_factory=list)
    missing_password_slots: list[int] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        """True when at least the pools were migrated (the minimum useful result)."""
        return bool(self.pools)

    @property
    def redacted_password_slots(self) -> list[int]:
        return [
            slot for slot, pool in enumerate(self.pools, start=1)
            if is_redacted_password(pool.password)
        ]

    @property
    def has_redacted_passwords(self) -> bool:
        return bool(
            self.redacted_password_slots
            or (self.network is not None and self.network.wifi_password_redacted)
        )

    @property
    def pool_password_warnings(self) -> list[str]:
        warnings = [
            f"Pool slot {slot}: source did not supply a password. Confirm it before mining."
            for slot in self.missing_password_slots
        ] + [
            f"Pool slot {slot}: password is redacted. Supply the original password before mining."
            for slot in self.redacted_password_slots
        ]
        if self.network is not None and self.network.wifi_password_redacted:
            warnings.append(
                "Wi-Fi password is redacted in the source config. Re-enter Wi-Fi credentials before reboot."
            )
        return warnings

    def to_dict(self) -> dict:
        payload = {
            "pools": [p.to_dict() for p in self.pools],
            "tuning": dict(self.tuning),
            "source_format": self.source_format,
            "source_firmware": self.source_firmware,
            "warnings": list(self.warnings),
            "has_redacted_passwords": self.has_redacted_passwords,
        }
        if self.network is not None and self.network.is_populated:
            payload["network"] = self.network.to_dict()
        return payload


# ── pool extraction ─────────────────────────────────────────────────────────
_URL_KEYS = ("url", "URL", "Url")
_USER_KEYS = ("user", "User", "worker", "username", "u")
_PASS_KEYS = ("pass", "password", "Pass", "Password", "p")


def _first(d: dict, keys) -> str:
    for k in keys:
        if k in d and d[k] is not None:
            return str(d[k])
    return ""


def _find_pool_lists(node, depth: int = 0) -> list:
    """Yield every list that looks like a pool list, anywhere in a JSON tree.

    Handles the common shapes: top-level ``{"pools": [...]}``,
    ``{"miner": {"pools": [...]}}``, ``{"conf": {"pools": [...]}}``. Bounded
    recursion so a hostile/huge config can't run away.
    """
    found = []
    if depth > 6:
        return found
    if isinstance(node, dict):
        for key, value in node.items():
            if key.lower() == "pools" and isinstance(value, list):
                found.append(value)
            else:
                found.extend(_find_pool_lists(value, depth + 1))
    elif isinstance(node, list):
        for item in node:
            found.extend(_find_pool_lists(item, depth + 1))
    return found


def _pools_from_json(text: str) -> tuple:
    warnings: List[str] = []
    try:
        data = json.loads(text)
    except (json.JSONDecodeError, TypeError) as exc:
        return [], [f"config is not valid JSON: {exc}"], []
    pools: List[PoolConfig] = []
    missing_password_slots = []
    seen = set()
    for pool_list in _find_pool_lists(data):
        for entry in pool_list:
            if not isinstance(entry, dict):
                continue
            url = _first(entry, _URL_KEYS).strip()
            if not url:
                continue
            key = (url, _first(entry, _USER_KEYS))
            if key in seen:
                continue
            seen.add(key)
            if not any(entry.get(name) is not None for name in _PASS_KEYS):
                missing_password_slots.append(len(pools) + 1)
            pools.append(PoolConfig(
                url=url,
                worker=_first(entry, _USER_KEYS).strip(),
                password=_first(entry, _PASS_KEYS),
            ))
    if not pools:
        warnings.append("no pools found in the JSON config")
    return pools, warnings, missing_password_slots


def _pools_from_toml(text: str) -> tuple:
    """Read Braiins and LuxOS pool tables with TOML string semantics."""
    try:
        config = tomllib.loads(text)
    except (tomllib.TOMLDecodeError, TypeError, RecursionError):
        return [], ["pool config is not valid TOML"], []
    groups = config.get("group", [])
    if isinstance(groups, dict):
        groups = [groups]
    if not isinstance(groups, list):
        return [], ["TOML pool groups must be tables"], []

    pools = []
    missing_password_slots = []
    for group in groups:
        entries = group.get("pool", []) if isinstance(group, dict) else None
        if not isinstance(entries, list):
            return [], ["TOML pools must be defined as tables inside a group"], []
        for entry in entries:
            if not isinstance(entry, dict) or type(entry.get("enabled", True)) is not bool:
                return [], ["TOML pool entries need a table and an optional boolean enabled field"], []
            if not entry.get("enabled", True):
                continue
            url, user, password = entry.get("url", ""), entry.get("user", ""), entry.get("password", "x")
            if not all(isinstance(value, str) for value in (url, user, password)):
                return [], ["Enabled TOML pool entries need string URL, user and password fields"], []
            if url:
                if "password" not in entry:
                    missing_password_slots.append(len(pools) + 1)
                pools.append(PoolConfig(url=url, worker=user, password=password))
    warnings = [] if pools else ["no [[group.pool]] entries found in the TOML config"]
    return pools, warnings, missing_password_slots


def _pools_from_epic_toml(text: str) -> tuple:
    """Translate UMC OS's plaintext Bitcoin failover entries in file order."""
    try:
        config = tomllib.loads(text)
    except (tomllib.TOMLDecodeError, TypeError, RecursionError):
        return [], ["ePIC config is not valid TOML"]
    if config.get("coin", "btc") != "btc":
        return [], ["ePIC pool migration requires a Bitcoin config"]
    if config.get("encrypted_config"):
        return [], ["Use a plaintext ePIC pool config to migrate credentials"]
    entries = config.get("stratum_configs")
    if not isinstance(entries, list) or not 1 <= len(entries) <= 3:
        return [], ["ePIC config needs one to three stratum_configs entries"]
    pools = []
    seen = set()
    for entry in entries:
        if not isinstance(entry, dict):
            return [], ["Each ePIC stratum_configs entry must be a pool table"]
        url, login, password = (entry.get(key) for key in ("pool", "login", "password"))
        if not all(isinstance(value, str) for value in (url, login, password)) or not url.strip():
            return [], ["Each ePIC pool needs a URL and string login/password fields"]
        identity = (url, login, password)
        if identity not in seen:
            pools.append(PoolConfig(url=url, worker=login, password=password))
            seen.add(identity)
    warnings = []
    if config.get("unique_worker_id") is True:
        warnings.append("Imported the base ePIC login without its device-derived suffix")
    if config.get("hashrate_splits"):
        warnings.append("Imported ePIC pools in failover order without hashrate splits")
    return pools, warnings


# ── best-effort tuning intent ───────────────────────────────────────────────
_POWER_TARGET_RE = re.compile(r"power_target\s*=\s*(\d+)", re.IGNORECASE)
_FREQ_RE = re.compile(r"\bfrequency\s*=\s*(\d+)", re.IGNORECASE)


def _tuning_from_toml(text: str) -> tuple:
    """Extract the tuning intent BraiinsOS/LuxOS TOML commonly carries."""
    tuning: dict = {}
    warnings: List[str] = []
    m = _POWER_TARGET_RE.search(text)
    if m:
        tuning["power_target_w"] = int(m.group(1))
    f = _FREQ_RE.search(text)
    if f:
        tuning["frequency_mhz"] = int(f.group(1))
    if not tuning:
        warnings.append("no recognizable tuning intent (power_target/frequency) in the config")
    return tuning, warnings


def _detect_format(text: str) -> str:
    stripped = text.lstrip()
    if stripped.startswith("{") or stripped.startswith("["):
        # '[' could be TOML, but a JSON array is rare for miner configs; try JSON.
        try:
            json.loads(text)
            return "json"
        except (json.JSONDecodeError, TypeError):
            return "toml"
    if "[[group" in text or "=" in text:
        return "toml"
    return ""


_FIRMWARE_FORMAT = {
    "stock": "json",
    "stock_bitmain": "json",
    "vnish": "json",
    "braiinsos": "toml",
    "luxos": "toml",
    "epic": "toml",
    "dcentos": "json",
}


def _extract_network_from_mapping(data: dict) -> Optional[NetworkConfig]:
    """Extract optional network settings from JSON/TOML miner configs."""
    if not isinstance(data, dict):
        return None
    net = data.get("network") if isinstance(data.get("network"), dict) else data
    if not isinstance(net, dict):
        return None

    ip_addr = _first(net, ("ip_address", "ipaddress", "ip", "static_ip")).strip()
    netmask = _first(net, ("netmask", "subnet_mask", "mask")).strip()
    gateway = _first(net, ("gateway", "default_gateway")).strip()
    hostname = _first(net, ("hostname", "host_name")).strip()
    wifi_ssid = _first(net, ("wifi_ssid", "ssid")).strip()
    wifi_pass = _first(net, ("wifi_password", "wifi_pass", "psk"))

    raw_dns = net.get("dns_servers", net.get("dns", net.get("dnsservers")))
    dns_servers: list[str] = []
    if isinstance(raw_dns, str) and raw_dns.strip():
        dns_servers = [tok.strip() for tok in re.split(r"[\s,;]+", raw_dns.strip()) if tok.strip()]
    elif isinstance(raw_dns, list):
        dns_servers = [str(item).strip() for item in raw_dns if str(item).strip()]

    raw_mode = _first(net, ("mode", "nettype", "protocol")).strip().lower()
    if raw_mode in ("static", "manual") or (ip_addr and raw_mode != "dhcp"):
        mode = "static"
    else:
        mode = "dhcp"

    cfg = NetworkConfig(
        mode=mode,
        ip_address=ip_addr,
        netmask=netmask,
        gateway=gateway,
        dns_servers=dns_servers,
        hostname=hostname,
        wifi_ssid=wifi_ssid,
        wifi_password_redacted=is_redacted_password(wifi_pass),
    )
    return cfg if cfg.is_populated else None


def _extract_network(config_text: str, fmt: str) -> Optional[NetworkConfig]:
    try:
        if fmt == "json":
            parsed = json.loads(config_text)
        elif fmt == "toml":
            parsed = tomllib.loads(config_text)
        else:
            return None
    except Exception:  # noqa: BLE001
        return None
    return _extract_network_from_mapping(parsed) if isinstance(parsed, dict) else None


def migrate_config(config_text: str, source_firmware: str = "") -> MigrationResult:
    """Translate a source firmware's config text toward DCENT_OS.

    ``source_firmware`` (including "epic" for ePIC UMC OS and "dcentos" for
    bidirectional export) selects the parser; if omitted, the format is
    auto-detected from the content. Always returns a result — an unparseable
    config yields empty pools + a warning rather than raising.
    """
    fw = (source_firmware or "").strip().lower()
    fmt = _FIRMWARE_FORMAT.get(fw) or _detect_format(config_text)

    warnings: List[str] = []
    missing_password_slots: list[int] = []
    tuning: dict = {}
    network: Optional[NetworkConfig] = None
    if fw == "epic":
        pools, warnings = _pools_from_epic_toml(config_text)
        network = _extract_network(config_text, "toml")
    elif fmt == "json":
        pools, w, missing_password_slots = _pools_from_json(config_text)
        warnings += w
        network = _extract_network(config_text, "json")
    elif fmt == "toml":
        pools, w, missing_password_slots = _pools_from_toml(config_text)
        warnings += w
        tuning, tw = _tuning_from_toml(config_text)
        warnings += tw
        network = _extract_network(config_text, "toml")
    else:
        pools = []
        warnings.append("could not determine config format (expected JSON or TOML)")

    if not pools:
        warnings.append("no pools migrated — verify the source config or firmware type")
    result = MigrationResult(
        pools=pools, tuning=tuning, network=network, source_format=fmt,
        source_firmware=fw, warnings=warnings, missing_password_slots=missing_password_slots,
    )
    result.warnings.extend(result.pool_password_warnings)
    return result


def to_dcentos_config(
    result: MigrationResult,
    *,
    post_install_posture: str = "mining",
    include_posture: bool = True,
    include_network: bool = True,
) -> dict:
    """Render the DCENT_OS-shaped config envelope from a migration result.

    Per Amendment A7, ``post_install_posture`` defaults to ``"mining"`` (start
    hashing as soon as pools are configured). Operators running staged fleet
    rollouts may explicitly request ``post_install_posture="idle"``.
    """
    if post_install_posture not in VALID_POST_INSTALL_POSTURES:
        raise ValueError(
            f"Invalid post_install_posture {post_install_posture!r}; expected one of {VALID_POST_INSTALL_POSTURES}"
        )
    envelope: dict = {
        "schema_version": 1,
        "kind": "dcentos_migrated_config",
        "pools": [
            {"url": p.url, "user": p.worker, "password": p.password}
            for p in result.pools
        ],
        "tuning": dict(result.tuning),
        "provenance": {
            "migrated_from": result.source_firmware or "auto-detected",
            "source_format": result.source_format,
            "warnings": list(result.warnings),
            "has_redacted_passwords": result.has_redacted_passwords,
            "redacted_password_slots": list(result.redacted_password_slots),
        },
    }
    if include_posture:
        envelope["post_install_posture"] = post_install_posture
    if include_network and result.network is not None and result.network.is_populated:
        envelope["network"] = result.network.to_dict()
    return envelope


def from_dcentos_config(dcentos_config: str | dict) -> MigrationResult:
    """Parse a DCENT_OS migrated config JSON/dict back into a :class:`MigrationResult`."""
    if isinstance(dcentos_config, dict):
        text = json.dumps(dcentos_config)
    else:
        text = dcentos_config
    result = migrate_config(text, source_firmware="dcentos")
    try:
        parsed = json.loads(text)
    except (json.JSONDecodeError, TypeError):
        return result
    if isinstance(parsed, dict) and isinstance(parsed.get("tuning"), dict):
        result.tuning = dict(parsed["tuning"])
    return result


def export_bidirectional_config(
    result: MigrationResult,
    target_firmware: str,
    *,
    post_install_posture: str = "mining",
) -> str:
    """Render pools + network config to DCENT_OS or back to Stock/VNish/BraiinsOS/LuxOS.

    Preserves both Stratum pool order and static/DHCP network settings in both
    directions (never silently discards static IP/gateway/DNS when switching
    between DCENT_OS and stock/competitor firmwares).
    """
    target = (target_firmware or "").strip().lower()
    if target == "dcentos":
        return json.dumps(
            to_dcentos_config(result, post_install_posture=post_install_posture),
            indent=2,
        )
    if target in ("stock", "stock_bitmain", "vnish"):
        payload: dict = {
            "pools": [
                {"url": p.url, "user": p.worker, "pass": p.password}
                for p in result.pools
            ],
        }
        if result.network is not None and result.network.is_populated:
            payload["network"] = {
                "nettype": "Static" if result.network.mode == "static" else "DHCP",
                "ipaddress": result.network.ip_address,
                "netmask": result.network.netmask,
                "gateway": result.network.gateway,
                "dnsservers": ",".join(result.network.dns_servers),
                "hostname": result.network.hostname,
            }
        return json.dumps(payload, indent=2)
    if target in ("braiinsos", "luxos"):
        lines = ["[[group]]", 'name = "Default"', 'quota = 1', ""]
        for pool in result.pools:
            url_q = json.dumps(pool.url)
            user_q = json.dumps(pool.worker)
            pass_q = json.dumps(pool.password)
            lines.extend([
                "[[group.pool]]",
                f"url = {url_q}",
                f"user = {user_q}",
                f"password = {pass_q}",
                "enabled = true",
                "",
            ])
        if result.network is not None and result.network.is_populated:
            lines.append("[network]")
            lines.append(f"mode = {json.dumps(result.network.mode)}")
            if result.network.ip_address:
                lines.append(f"ip_address = {json.dumps(result.network.ip_address)}")
            if result.network.netmask:
                lines.append(f"netmask = {json.dumps(result.network.netmask)}")
            if result.network.gateway:
                lines.append(f"gateway = {json.dumps(result.network.gateway)}")
            if result.network.dns_servers:
                dns_vals = ", ".join(json.dumps(d) for d in result.network.dns_servers)
                lines.append(f"dns_servers = [{dns_vals}]")
            if result.network.hostname:
                lines.append(f"hostname = {json.dumps(result.network.hostname)}")
        return "\n".join(lines).rstrip() + "\n"
    raise ValueError(
        f"Unsupported bidirectional export target {target_firmware!r}; "
        "expected one of dcentos, stock, vnish, braiinsos, luxos"
    )


def migrate_config_file(path: str, source_firmware: str = "") -> MigrationResult:
    """Read a config file and migrate it (convenience for the CLI)."""
    firmware = (source_firmware or "").strip().lower()
    toml_source = _FIRMWARE_FORMAT.get(firmware) == "toml"
    try:
        with open(path, "r", encoding="utf-8", errors="strict" if toml_source else "replace") as fh:
            return migrate_config(fh.read(), source_firmware=source_firmware)
    except UnicodeDecodeError:
        label = "ePIC" if firmware == "epic" else "TOML"
        return MigrationResult(source_format="toml", source_firmware=firmware,
                               warnings=[f"{label} pool config needs valid UTF-8 credentials"])
