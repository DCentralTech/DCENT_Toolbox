# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Capability-driven device profile for the North Star install flow.

A discovered miner is not a model name.  The same Antminer SKU can sit on
Xilinx, BeagleBone, Amlogic, or CVitek silicon, and those boards do not share
boot media, flash geometry, or install authority.  This module turns
independently observed facts into a structured capability profile that
install / detect / Homer consume.

It is deliberately conservative:

* model-name lookup never silently picks the first catalog row
* generation-level ``representative_models`` lists are not an install classifier
* S19k Pro stays BM1366 NoPic and is never equated with S21
* umbrella ``BHB56xx`` is not positive identity
* no I/O, no device contact — the caller supplies observations

Status vocabulary matches the product gauntlet (never invent Production):

* ``beta`` — public-beta network/SD path exists
* ``experimental`` — lab / experimental / flag-gated
* ``recovery-only`` — UART / USB-OTG / specialist recovery
* ``detected-but-unsupported`` — identified, no safe install path
* ``ambiguous`` — more than one control-board family still fits
* ``incomplete`` — not enough observations to identify the board
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Mapping, Optional

from dcent_toolbox.core.board_catalog import (
    BOARD_FAMILY_ALIASES,
    BoardDescriptor,
    iter_boards,
    lookup_board,
    resolve_asic_for_target,
    resolve_board_family,
)
from dcent_toolbox.core.install_methods import (
    InstallMethod,
    MethodClass,
    classifications_for,
    human_board_label,
    recommended_method,
)
from dcent_toolbox.core.install_ux import HomerPlan, build_homer_plan
from dcent_toolbox.core.s21_variant_identity import S21_VARIANT_TARGETS


__all__ = [
    "STATUS_BETA",
    "STATUS_EXPERIMENTAL",
    "STATUS_RECOVERY_ONLY",
    "STATUS_DETECTED_UNSUPPORTED",
    "STATUS_AMBIGUOUS",
    "STATUS_INCOMPLETE",
    "DeviceObservation",
    "DeviceCapabilityProfile",
    "observations_from_mapping",
    "observations_from_miner",
    "soc_from_evidence",
    "family_and_soc_from_evidence",
    "hardware_identity_from_miner",
    "apply_unique_platform_identity",
    "build_capability_profile",
    "load_observations_from_path",
]


STATUS_BETA = "beta"
STATUS_EXPERIMENTAL = "experimental"
STATUS_RECOVERY_ONLY = "recovery-only"
STATUS_DETECTED_UNSUPPORTED = "detected-but-unsupported"
STATUS_AMBIGUOUS = "ambiguous"
STATUS_INCOMPLETE = "incomplete"

_GAUNTLET_STATUSES = frozenset(
    {
        STATUS_BETA,
        STATUS_EXPERIMENTAL,
        STATUS_RECOVERY_ONLY,
        STATUS_DETECTED_UNSUPPORTED,
        STATUS_AMBIGUOUS,
        STATUS_INCOMPLETE,
    }
)

# Collapsed SKU tokens that are the SAME miner line spelled two ways in the
# catalog (amlogic-s19k vs marketing "S19k Pro"; amlogic-s19j vs "S19j Pro").
# Do NOT collapse S21 Pro → S21: those are distinct install targets.
_SKU_EQUIV: dict[str, str] = {
    "s19k": "s19k",
    "s19kpro": "s19k",
    "s19j": "s19j",
    "s19jpro": "s19j",
}

_FAMILY_PREFIXES = (
    "am3-bb-",
    "amlogic-",
    "cv1835-",
    "bcb100-",
    "bitaxe-",
    "am1-",
    "am2-",
    "am3-",
)

_FAMILY_ALIASES = {
    "am1": "am1",
    "am2": "am2",
    "am3bb": "am3-bb",
    "am335x": "am3-bb",
    "beaglebone": "am3-bb",
    "amlogic": "amlogic",
    "a113d": "amlogic",
    "am3aml": "amlogic",
    "mesonaxg": "amlogic",
    "cv1835": "cv1835",
    "cvitek": "cv1835",
    "bcb100": "bcb100",
    "stm32mp157": "bcb100",
    "stm32mp15": "bcb100",
    "esp32s3": "esp32-s3",
    "bitaxe": "esp32-s3",
}

_STOCK_FIRMWARES = frozenset({"stock", "stock_bitmain", "stock-bitmain"})
_CUSTOM_FIRMWARES = frozenset(
    {"braiinsos", "vnish", "luxos", "dcentos", "dcent_os", "epic_umcos"}
)


def _token(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "", (value or "").strip().lower())


def _model_token(value: str) -> str:
    cleaned = re.sub(r"(?i)^antminer\s+", "", value or "").strip()
    cleaned = cleaned.replace("+", " plus ")
    return _token(cleaned)


def _target_sku_token(board_target: str) -> str:
    t = (board_target or "").strip().lower()
    t = t.replace("-xil-", "-").replace("-zynq-", "-")
    if t.endswith("-xil"):
        t = t[:-4]
    if t.endswith("-zynq"):
        t = t[:-5]
    for prefix in _FAMILY_PREFIXES:
        if t.startswith(prefix):
            t = t[len(prefix) :]
            break
    return _token(t)


def _normalize_family(value: str) -> str:
    raw = (value or "").strip().lower()
    if not raw or raw in {"unknown", "none", "n/a"}:
        return ""
    aliased = BOARD_FAMILY_ALIASES.get(raw, raw)
    aliased = resolve_board_family(aliased)
    token = _token(aliased)
    if token in _FAMILY_ALIASES:
        return _FAMILY_ALIASES[token]
    if aliased in {"am1", "am2", "am3-bb", "amlogic", "cv1835", "bcb100", "esp32-s3"}:
        return aliased
    return ""


def _family_from_soc(soc: str) -> str:
    token = _token(soc)
    if not token:
        return ""
    if token in _FAMILY_ALIASES:
        return _FAMILY_ALIASES[token]
    # Held stock CGI kernels: S9 is 3.14.0-xilinx; S17/S19 AM2 is 4.x-xilinx.
    if "xilinx314" in token:
        return "am1"
    if token.startswith("xilinx4") or token == "4xxilinx":
        return "am2"
    if any(part in token for part in ("a113d", "amlogic", "amlogicaxg", "mesonaxg")):
        return "amlogic"
    if "cv1835" in token or "cvitek" in token:
        return "cv1835"
    if "am335" in token or "cortexa8" in token:
        return "am3-bb"
    if "stm32mp" in token:
        return "bcb100"
    if any(part in token for part in ("xc7z010", "zynq7010")):
        return "am1"
    if any(part in token for part in ("xc7z020", "zynq7020")):
        return "am2"
    return ""


def _family_from_controller(controller: str) -> str:
    token = _token(controller)
    if not token:
        return ""
    if token in _FAMILY_ALIASES:
        return _FAMILY_ALIASES[token]
    if any(part in token for part in ("a113d", "amlogic", "ctrlc76", "ctrlc81", "ctrlc83", "cbe")):
        return "amlogic"
    if any(part in token for part in ("cv1835", "cvitek", "ctrlc88")):
        return "cv1835"
    if any(part in token for part in ("am335", "beaglebone", "bbctrl")):
        return "am3-bb"
    if "bcb100" in token or "stm32mp" in token:
        return "bcb100"
    if token in {"c5", "ctrlc5", "c43", "ctrlc43"} or "zynq7010" in token:
        return "am1"
    if token in {"c55", "ctrlc55", "c71", "ctrlc71"} or "zynq7020" in token:
        return "am2"
    return ""


def _sku_rank(model_token: str, target_sku: str) -> int:
    if not model_token or not target_sku:
        return 0
    if model_token == target_sku:
        return 2
    if _SKU_EQUIV.get(model_token, model_token) == _SKU_EQUIV.get(target_sku, target_sku):
        return 1
    return 0


# Registered image identities must precede controller-only aliases.
_REGISTERED_S19K_TARGETS = frozenset({"am3-s19k", "am3-s19kpro"})


_S19K_TARGET_ALIASES = frozenset(
    {
        "amlogic-s19k",
        "am3-s19k",
        "am3-s19kpro",
        "am3-aml-s19kpro",
        "am3-aml-s19k",
    }
)


def _canonicalize_known_target(target: str) -> str:
    """Return a catalog board_target, or empty if ``target`` is a marketing name.

    Exact registered S19k image ids retain their separate policy keys.
    Controller-only/legacy S19k labels still remap to ``amlogic-s19k``;
    a marketing string such as ``Antminer S19k Pro`` is not an identity.
    """

    t = (target or "").strip()
    if not t or t.lower() in {"unknown", "none", "n/a"}:
        return ""
    if t.lower() in _REGISTERED_S19K_TARGETS:
        return t.lower()
    from dcent_toolbox.core.controlboard_install_selector import _TARGET_ALIASES

    aliased = _TARGET_ALIASES.get(t.lower(), t)
    key = aliased.lower()
    if key == "cv1835-s19kpro":
        return aliased
    if key in _S19K_TARGET_ALIASES:
        aliased = "amlogic-s19k"
    if lookup_board(aliased) is not None:
        return aliased
    return ""


def _identity_descriptor(board_target: str) -> Optional[BoardDescriptor]:
    """Controller metadata only; never substitute a route or policy key."""
    catalog_target = (
        "amlogic-s19k" if board_target in _REGISTERED_S19K_TARGETS else board_target
    )
    return lookup_board(catalog_target)


def _normalize_board_target(target: str) -> str:
    return _canonicalize_known_target(target)


def _first_str(raw: Mapping[str, Any], *keys: str) -> str:
    for key in keys:
        value = raw.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
        if isinstance(value, list):
            cleaned = [item.strip() for item in value if isinstance(item, str) and item.strip()]
            if len(cleaned) == 1:
                return cleaned[0]
    return ""


def _optional_bool(raw: Mapping[str, Any], *keys: str) -> Optional[bool]:
    for key in keys:
        if key not in raw:
            continue
        value = raw[key]
        if isinstance(value, bool):
            return value
    return None


def _ports_from_raw(raw: Mapping[str, Any]) -> tuple[int, ...]:
    value = raw.get("ports", raw.get("ports_open", ()))
    if isinstance(value, str):
        parts = [part.strip() for part in value.replace(";", ",").split(",") if part.strip()]
        out: list[int] = []
        for part in parts:
            try:
                out.append(int(part))
            except ValueError:
                continue
        return tuple(out)
    if isinstance(value, (list, tuple)):
        out = []
        for item in value:
            try:
                out.append(int(item))
            except (TypeError, ValueError):
                continue
        return tuple(out)
    return ()


@dataclass(frozen=True)
class DeviceObservation:
    """Independently observed facts about one miner. Missing fields stay empty."""

    ip: str = ""
    make: str = ""
    model: str = ""
    firmware: str = ""
    firmware_version: str = ""
    board_family: str = ""
    board_target: str = ""
    soc: str = ""
    controller: str = ""
    pcb: str = ""
    sku: str = ""
    ssh_user: str = ""
    ssh_authenticated: Optional[bool] = None
    ssh_port_open: Optional[bool] = None
    http_available: Optional[bool] = None
    api_available: Optional[bool] = None
    network_reachable: bool = True
    ports: tuple[int, ...] = ()
    detection_methods: tuple[str, ...] = ()
    evidence: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "ip": self.ip,
            "make": self.make,
            "model": self.model,
            "firmware": self.firmware,
            "firmware_version": self.firmware_version,
            "board_family": self.board_family,
            "board_target": self.board_target,
            "soc": self.soc,
            "controller": self.controller,
            "pcb": self.pcb,
            "sku": self.sku,
            "ssh_user": self.ssh_user,
            "ssh_authenticated": self.ssh_authenticated,
            "ssh_port_open": self.ssh_port_open,
            "http_available": self.http_available,
            "api_available": self.api_available,
            "network_reachable": self.network_reachable,
            "ports": list(self.ports),
            "detection_methods": list(self.detection_methods),
            "evidence": list(self.evidence),
        }


@dataclass(frozen=True)
class DeviceCapabilityProfile:
    """Install-facing capability profile produced from observations."""

    status: str
    confidence: str
    headline: str
    make: str = ""
    model: str = ""
    asic: str = ""
    board_family: str = ""
    board_target: str = ""
    firmware: str = ""
    firmware_version: str = ""
    detection_methods: tuple[str, ...] = ()
    authentication: dict[str, Any] = field(default_factory=dict)
    access_prep: dict[str, Any] = field(default_factory=dict)
    install: dict[str, Any] = field(default_factory=dict)
    recovery: dict[str, Any] = field(default_factory=dict)
    compatible_dcentos_targets: tuple[str, ...] = ()
    candidate_board_targets: tuple[str, ...] = ()
    candidate_board_families: tuple[str, ...] = ()
    safe_operations: tuple[str, ...] = ()
    experimental_operations: tuple[str, ...] = ()
    required_next_observations: tuple[str, ...] = ()
    next_action: dict[str, str] = field(default_factory=dict)
    blockers: tuple[str, ...] = ()
    evidence: tuple[str, ...] = ()
    customer_writable: Optional[bool] = None
    flash_allowed: Optional[bool] = None
    homer: Optional[HomerPlan] = None

    @property
    def next_action_display(self) -> str:
        command = (self.next_action or {}).get("command") or ""
        guidance = (self.next_action or {}).get("guidance") or ""
        if command and guidance:
            return f"{guidance} Run: {command}"
        return command or guidance

    def to_dict(self) -> dict[str, Any]:
        payload = {
            "status": self.status,
            "confidence": self.confidence,
            "headline": self.headline,
            "identity": {
                "make": self.make,
                "model": self.model,
                "asic": self.asic,
                "board_family": self.board_family,
                "board_target": self.board_target,
                "firmware": self.firmware,
                "firmware_version": self.firmware_version,
            },
            "detection_methods": list(self.detection_methods),
            "authentication": dict(self.authentication),
            "access_prep": dict(self.access_prep),
            "install": dict(self.install),
            "recovery": dict(self.recovery),
            "compatible_dcentos_targets": list(self.compatible_dcentos_targets),
            "candidate_board_targets": list(self.candidate_board_targets),
            "candidate_board_families": list(self.candidate_board_families),
            "safe_operations": list(self.safe_operations),
            "experimental_operations": list(self.experimental_operations),
            "required_next_observations": list(self.required_next_observations),
            "next_action": dict(self.next_action),
            "blockers": list(self.blockers),
            "evidence": list(self.evidence),
            "customer_writable": self.customer_writable,
            "flash_allowed": self.flash_allowed,
        }
        if self.homer is not None:
            payload["homer"] = self.homer.to_dict()
        return payload


def observations_from_mapping(raw: Mapping[str, Any]) -> DeviceObservation:
    """Accept a flat facts object or the control-board-route observation lists."""

    if not isinstance(raw, Mapping):
        raise ValueError("facts must be a JSON object")
    ports = _ports_from_raw(raw)
    ssh_port = _optional_bool(raw, "ssh_port_open", "has_ssh")
    if ssh_port is None and ports:
        ssh_port = 22 in ports
    http_avail = _optional_bool(raw, "http_available", "has_http")
    if http_avail is None and ports:
        http_avail = 80 in ports or 8080 in ports
    api_avail = _optional_bool(raw, "api_available", "has_api")
    if api_avail is None and ports:
        api_avail = 4028 in ports
    methods_raw = raw.get("detection_methods", [])
    evidence_raw = raw.get("evidence", raw.get("evidence_refs", []))
    if not isinstance(methods_raw, (list, tuple)):
        methods_raw = []
    if not isinstance(evidence_raw, (list, tuple)):
        evidence_raw = []
    methods = tuple(
        item.strip()
        for item in methods_raw
        if isinstance(item, str) and item.strip()
    )
    evidence = tuple(
        item.strip()
        for item in evidence_raw
        if isinstance(item, str) and item.strip()
    )
    reachable = raw.get("network_reachable", True)
    if not isinstance(reachable, bool):
        reachable = True
    ev_family, ev_soc = family_and_soc_from_evidence(evidence)
    board_family = _first_str(raw, "board_family", "board_family_observations")
    soc = _first_str(raw, "soc", "soc_observations")
    if not board_family:
        board_family = ev_family
    if not soc:
        soc = ev_soc
    return DeviceObservation(
        ip=_first_str(raw, "ip", "target", "miner_ip"),
        make=_first_str(raw, "make"),
        model=_first_str(raw, "model", "miner_model", "miner_model_observations"),
        firmware=_first_str(
            raw, "firmware", "source_firmware", "source_firmware_observations"
        ),
        firmware_version=_first_str(raw, "firmware_version"),
        board_family=board_family,
        board_target=_first_str(
            raw, "board_target", "board_target_observations"
        ),
        soc=soc,
        controller=_first_str(raw, "controller", "controller_observations"),
        pcb=_first_str(raw, "pcb", "pcb_observations"),
        sku=_first_str(raw, "sku", "control_board_sku"),
        ssh_user=_first_str(raw, "ssh_user"),
        ssh_authenticated=_optional_bool(
            raw, "ssh_authenticated", "root_ssh"
        ),
        ssh_port_open=ssh_port,
        http_available=http_avail,
        api_available=api_avail,
        network_reachable=reachable,
        ports=ports,
        detection_methods=methods,
        evidence=evidence,
    )


_HARDWARE_FAMILY_EVIDENCE_PREFIXES = (
    "ssh:soc=",
    "ssh:am335x",
    "ssh:hwrevision=",
    "http:/cgi-bin/get_system_info.cgi:am335x",
    "http:/cgi-bin/get_system_info.cgi:xilinx-3.14",
    "http:/cgi-bin/get_system_info.cgi:xilinx-4",
)


def _append_unique(items: list[str], value: str) -> None:
    if value and value not in items:
        items.append(value)


def _platform_make_value(miner: Any) -> str:
    make = getattr(miner, "make", None)
    return str(getattr(make, "value", make) or "").strip().lower()


def _platform_firmware_value(miner: Any) -> str:
    firmware = getattr(miner, "firmware", None)
    return str(getattr(firmware, "value", firmware) or "").strip().lower()


def _has_hardware_family_evidence(miner: Any) -> bool:
    """True when family came from SoC/SSH/HTTP/Bitaxe evidence, not a model guess."""

    if _platform_make_value(miner) == "bitaxe" or _platform_firmware_value(miner) == "bitaxe":
        return True
    platform = getattr(miner, "platform", None)
    for item in tuple(getattr(platform, "evidence", ()) or ()):
        text = str(item)
        if any(text.startswith(prefix) for prefix in _HARDWARE_FAMILY_EVIDENCE_PREFIXES):
            return True
    return False


def soc_from_evidence(evidence: Any) -> str:
    """Return the SSH/HTTP SoC token from platform evidence, or empty."""

    for item in evidence or ():
        text = str(item)
        if text.startswith("ssh:soc="):
            return text.split("=", 1)[1].strip()
        lower = text.lower()
        if "get_system_info.cgi:xilinx-3.14" in lower:
            return "xilinx-3.14"
        if "get_system_info.cgi:xilinx-4" in lower:
            return "xilinx-4"
        if "get_system_info.cgi:am335x" in lower:
            return "am335x"
    return ""


def family_and_soc_from_evidence(evidence: Any) -> tuple[str, str]:
    """Family + SoC from SSH/HTTP evidence only. Generic xilinx/zynq stay empty."""

    soc = soc_from_evidence(evidence)
    family = _family_from_soc(soc) if soc else ""
    if family:
        return family, soc
    for item in evidence or ():
        text = str(item)
        lower = text.lower()
        if text.startswith("ssh:am335x") or "get_system_info.cgi:am335x" in lower:
            return "am3-bb", soc or "am335x"
        if text.startswith("ssh:hwrevision="):
            hw = text.split("=", 1)[1].strip().lower()
            if "beagleboard" in hw or "beaglebone" in hw:
                return "am3-bb", soc
            if "antminer-xilinx" in hw or "xilinx-umcos" in hw:
                return "am2", soc
    return "", soc


def hardware_identity_from_miner(miner: Any) -> tuple[str, str]:
    """Return ``(board_family, soc)`` from SSH/HTTP hardware evidence only.

    Detector writes ``ssh:soc=amlogic`` / ``ssh:soc=zynq`` and stock CGI
    ``get_system_info.cgi:xilinx-3.14`` / ``:xilinx-4``. Generic ``zynq`` /
    ``xilinx`` fit both AM1 and AM2 and must not unique-pick a family.
    """

    platform = getattr(miner, "platform", None)
    evidence = tuple(getattr(platform, "evidence", ()) or ())
    return family_and_soc_from_evidence(evidence)


def apply_unique_platform_identity(miner: Any) -> None:
    """Write catalog identity onto ``miner.platform`` only when unique.

    Marketing model strings are never ``board_target``. Substring family
    guesses (``s19j`` → amlogic, ``s19`` → am2) are dropped unless hardware
    evidence already justifies the family. Unique S9 / Bitaxe catalog ids
    are written back so detect JSON matches the capability ladder.
    """

    platform = getattr(miner, "platform", None)
    if platform is None:
        return

    evidence = getattr(platform, "evidence", None)
    if not isinstance(evidence, list):
        evidence = list(evidence or [])
        platform.evidence = evidence

    raw_target = str(getattr(platform, "board_target", "") or "").strip()
    canon = _canonicalize_known_target(raw_target)
    if canon:
        platform.board_target = canon
    else:
        if raw_target.lower() not in {"", "unknown", "none", "n/a"}:
            _append_unique(evidence, "identity:dropped-marketing-board-target")
        platform.board_target = ""

    family = str(getattr(platform, "board_family", "") or "").strip()
    if family.lower() in {"", "unknown"}:
        platform.board_family = ""
        family = ""
    hw_family, _hw_soc = hardware_identity_from_miner(miner)
    if not canon:
        if hw_family:
            platform.board_family = hw_family
        elif family:
            if not _has_hardware_family_evidence(miner):
                platform.board_family = ""
                _append_unique(evidence, "identity:dropped-model-family-guess")
            else:
                platform.board_family = ""
                _append_unique(evidence, "identity:dropped-nonunique-soc-family")

    if _platform_make_value(miner) == "bitaxe" or _platform_firmware_value(miner) == "bitaxe":
        if str(getattr(platform, "board_family", "") or "") in {"", "unknown"}:
            platform.board_family = "esp32-bitaxe"

    if _canonicalize_known_target(str(getattr(platform, "board_target", "") or "")):
        descriptor = _identity_descriptor(platform.board_target)
        if descriptor is not None and str(getattr(platform, "board_family", "") or "") in {
            "",
            "unknown",
        }:
            platform.board_family = descriptor.board_family
        return

    profile = build_capability_profile(observations_from_miner(miner))
    if profile.status in {STATUS_AMBIGUOUS, STATUS_INCOMPLETE}:
        return
    if not _canonicalize_known_target(profile.board_target):
        return
    platform.board_target = profile.board_target
    if profile.board_family:
        platform.board_family = profile.board_family
    _append_unique(evidence, "identity:unique-catalog")


def observations_from_miner(miner: Any) -> DeviceObservation:
    """Project the live ``Miner`` dataclass into observations (no extra I/O).

    Non-catalog ``platform.board_target`` values (marketing names) are not
    control-board observations. Family without a catalog target is kept
    only when SSH/HTTP SoC evidence unique-justifies it (``amlogic``,
    ``am335x``, ``zynq7020``). Generic ``ssh:soc=zynq`` stays family-empty
    so AM1/AM2 are not guessed. ``apply_unique_platform_identity`` is the
    writer that drops model-substring guesses on the miner itself.
    """

    platform = getattr(miner, "platform", None)
    ports = tuple(int(p) for p in (getattr(miner, "ports_open", None) or ()))
    firmware = getattr(miner, "firmware", None)
    firmware_value = getattr(firmware, "value", firmware) or ""
    make = getattr(miner, "make", None)
    creds = getattr(miner, "credentials", None)
    methods: list[str] = []
    if 80 in ports or 8080 in ports:
        methods.append("http")
    if 4028 in ports:
        methods.append("cgminer-api")
    if 22 in ports:
        methods.append("ssh-port")
    if 443 in ports or 4433 in ports:
        methods.append("tls-or-btminer")
    raw_model = str(getattr(miner, "model", "") or "")
    raw_target = str(getattr(platform, "board_target", "") or "")
    catalog_target = _canonicalize_known_target(raw_target)
    if not catalog_target and raw_target and raw_target.lower() not in {
        "", "unknown", "none", "n/a",
    }:
        if not raw_model:
            raw_model = raw_target
        methods.append("ignored-marketing-board-target")
    hw_family, soc = hardware_identity_from_miner(miner)
    raw_family = str(getattr(platform, "board_family", "") or "")
    if raw_family.lower() in {"", "unknown", "none", "n/a"}:
        raw_family = ""
    if catalog_target:
        if not raw_family:
            raw_family = hw_family
    elif hw_family:
        raw_family = hw_family
    else:
        raw_family = ""
    if soc and "ssh-soc" not in methods:
        methods.append("ssh-soc")
    return DeviceObservation(
        ip=str(getattr(miner, "ip", "") or ""),
        make=str(getattr(make, "value", make) or ""),
        model=raw_model,
        firmware=str(firmware_value or ""),
        firmware_version=str(getattr(miner, "firmware_version", "") or ""),
        board_family=raw_family,
        board_target=catalog_target,
        soc=soc,
        ssh_user="" if creds is None else str(creds[0] if creds else ""),
        ssh_authenticated=None if creds is None else True,
        ssh_port_open=22 in ports if ports else None,
        http_available=(80 in ports or 8080 in ports) if ports else None,
        api_available=4028 in ports if ports else None,
        network_reachable=True,
        ports=ports,
        detection_methods=tuple(methods),
        evidence=tuple(getattr(platform, "evidence", ()) or ()),
    )


def load_observations_from_path(path: str) -> DeviceObservation:
    """Read a local facts JSON file. Caller-owned I/O for the CLI."""

    import json
    from pathlib import Path

    text = Path(path).read_text(encoding="utf-8")
    data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError("facts file must contain a JSON object")
    return observations_from_mapping(data)


def _sku_family_hint(sku: str, *, model: str = "", family: str = "") -> tuple[str, tuple[str, ...]]:
    """Return (forced_family, blockers) from a control-board SKU."""

    from dcent_toolbox.core.s19k_honesty import classify_bhb56_sku

    decision = classify_bhb56_sku(sku)
    if decision.get("refused"):
        return "", (str(decision.get("reason") or "control-board SKU refused"),)
    if decision.get("allowed"):
        model_tok = _model_token(model)
        if model_tok.startswith("s21") or model_tok.startswith("t21"):
            return "", (
                "Allowlisted BHB5690x is S19k Pro (BM1366 NoPic), not an S21/T21 SKU.",
            )
        if family == "cv1835":
            return "", (
                "Allowlisted BHB5690x is Amlogic-AXG S19k Pro, not a CVitek board.",
            )
        return "amlogic", ()
    return "", ()


def _candidate_rows(
    model: str,
    family: str,
) -> tuple[tuple[BoardDescriptor, int], ...]:
    needle = _model_token(model)
    if not needle:
        return ()
    rows: list[tuple[BoardDescriptor, int]] = []
    for descriptor in iter_boards():
        # These diagnostic-only variants require independent controller evidence.
        if descriptor.board_target in S21_VARIANT_TARGETS and family != "amlogic":
            continue
        if family and descriptor.board_family != family:
            continue
        rank = _sku_rank(needle, _target_sku_token(descriptor.board_target))
        if rank:
            rows.append((descriptor, rank))
    return tuple(rows)


def _pick_unique_target(
    rows: tuple[tuple[BoardDescriptor, int], ...],
) -> tuple[Optional[BoardDescriptor], tuple[str, ...], tuple[str, ...]]:
    targets = tuple(dict.fromkeys(desc.board_target for desc, _rank in rows))
    families = tuple(dict.fromkeys(desc.board_family for desc, _rank in rows))
    if len(families) != 1:
        return None, targets, families
    family_rows = rows
    best = max((rank for _desc, rank in family_rows), default=0)
    ranked = tuple(desc for desc, rank in family_rows if rank == best)
    if len(ranked) == 1:
        return ranked[0], targets, families
    installable = tuple(desc for desc in ranked if desc.installable)
    if len(installable) == 1:
        return installable[0], targets, families
    return None, targets, families


def _status_from_methods(
    board_target: str,
    *,
    s19k: bool,
) -> str:
    if s19k:
        return STATUS_EXPERIMENTAL
    options = classifications_for(board_target)
    net = options[InstallMethod.NETWORK_OTA]
    sd = options[InstallMethod.SD_CARD]
    uart = options[InstallMethod.UART_RESCUE]
    usb = options[InstallMethod.USB_OTG]
    if net.klass is MethodClass.PUBLIC_BETA_SUPPORTED:
        return STATUS_BETA
    if sd.klass is MethodClass.PUBLIC_BETA_SUPPORTED:
        return STATUS_BETA
    if net.klass is MethodClass.PUBLIC_BETA_EXPERIMENTAL:
        return STATUS_EXPERIMENTAL
    if sd.klass is MethodClass.PUBLIC_BETA_EXPERIMENTAL:
        return STATUS_EXPERIMENTAL
    if net.klass is MethodClass.HIDDEN_BEHIND_FLAG:
        return STATUS_EXPERIMENTAL
    if uart.klass is MethodClass.DEVELOPER_PREVIEW or usb.klass in (
        MethodClass.DEVELOPER_PREVIEW,
        MethodClass.PUBLIC_BETA_EXPERIMENTAL,
    ):
        return STATUS_RECOVERY_ONLY
    return STATUS_DETECTED_UNSUPPORTED


def _access_prep(
    obs: DeviceObservation,
    *,
    board_family: str,
    board_target: str,
    firmware: str,
) -> dict[str, Any]:
    fw = (firmware or "").strip().lower()
    ip = obs.ip or "<miner-ip>"
    authenticated = obs.ssh_authenticated is True
    access_unknown = (
        obs.ssh_authenticated is None and obs.ssh_port_open is None
    )
    if authenticated:
        return {
            "needed": False,
            "strategy": "none",
            "command": "",
            "reason": "Authenticated SSH is already available.",
        }
    if access_unknown:
        return {
            "needed": None,
            "strategy": "unknown",
            "command": f"dcent doctor {ip}" if obs.ip else "dcent doctor <miner-ip>",
            "reason": "SSH access has not been observed yet.",
        }
    if board_target in {"amlogic-s19k", *_REGISTERED_S19K_TARGETS} and fw in _STOCK_FIRMWARES:
        return {
            "needed": True,
            "strategy": "s19k-aml-access-evidence-gap",
            "command": "dcent board-advisor --board-target am3-s19k",
            "reason": (
                "No S19k A113D USB-OTG recovery executor is admitted. The held "
                "S19k-named recovery media is a Zynq control-board image, and "
                "the exact AML factory media has not yielded a validated "
                "downgrade/write contract. Keep access preparation fail-closed."
            ),
        }
    if board_family == "amlogic" and fw in _STOCK_FIRMWARES:
        return {
            "needed": True,
            "strategy": "amlogic-usb-otg",
            "command": (
                f"dcent amlogic-unlock {ip} --board-type amlogic "
                "--model <exact-model> --dry-run --json"
            ),
            "reason": (
                "Stock Amlogic boards are not web-unlocked by the generic "
                "SSH-enable cascade. Use the Amlogic USB-OTG path when the "
                "board window supports it."
            ),
        }
    if board_family in {"am1", "am2"} and fw in _STOCK_FIRMWARES:
        return {
            "needed": True,
            "strategy": "stock-ssh-enable",
            "command": f"dcent unlock {ip} --plan",
            "reason": "Stock Xilinx boards need the supported SSH-enable cascade before a network install.",
        }
    if board_family == "am3-bb" and (obs.ssh_user or "").lower() in {"debian", "miner"}:
        return {
            "needed": True,
            "strategy": "bb-root-privesc",
            "command": f"dcent install {ip} --auto-unlock --dry-run",
            "reason": "BeagleBone units often need the documented root privilege escalation after a miner:miner foothold.",
        }
    if obs.ssh_port_open is True:
        return {
            "needed": True,
            "strategy": "credential-walk",
            "command": f"dcent password {ip}",
            "reason": "SSH is open but no working credential has been confirmed.",
        }
    if fw in _STOCK_FIRMWARES:
        return {
            "needed": True,
            "strategy": "stock-ssh-enable",
            "command": f"dcent unlock {ip} --plan",
            "reason": "SSH is not confirmed. Plan the supported unlock before any write.",
        }
    if fw in _CUSTOM_FIRMWARES:
        return {
            "needed": True,
            "strategy": "credential-walk",
            "command": f"dcent password {ip}",
            "reason": "Custom firmware is present but SSH access is not confirmed.",
        }
    return {
        "needed": True,
        "strategy": "unknown",
        "command": f"dcent doctor {ip}" if obs.ip else "dcent doctor <miner-ip>",
        "reason": "Not enough access evidence to choose a preparation method.",
    }


def _recovery_methods(board_target: str) -> dict[str, Any]:
    options = classifications_for(board_target)
    return {
        method.value: {
            "classification": options[method].klass.value,
            "confidence_label": options[method].confidence_label,
            "reason": options[method].reason,
        }
        for method in (InstallMethod.SD_CARD, InstallMethod.USB_OTG, InstallMethod.UART_RESCUE)
    }


def _asic_for(descriptor: Optional[BoardDescriptor], board_target: str, s19k: bool) -> str:
    if s19k:
        from dcent_toolbox.core.s19k_honesty import S19K_ASIC

        return S19K_ASIC
    if descriptor is not None and len(descriptor.asic_chips) == 1:
        return descriptor.asic_chips[0]
    return resolve_asic_for_target(board_target) or ""


def build_capability_profile(obs: DeviceObservation) -> DeviceCapabilityProfile:
    """Resolve observations into a fail-closed capability profile."""

    from dcent_toolbox.core.s19k_honesty import (
        is_s19k_board_target,
        is_s19k_model_token,
        s19k_honesty_flags,
    )

    blockers: list[str] = []
    evidence = list(obs.evidence)
    methods = list(obs.detection_methods)

    family = _normalize_family(obs.board_family)
    soc_family = _family_from_soc(obs.soc)
    controller_family = _family_from_controller(obs.controller)
    sku_family, sku_blockers = _sku_family_hint(
        obs.sku, model=obs.model, family=family
    )
    blockers.extend(sku_blockers)

    for label, inferred in (
        ("soc", soc_family),
        ("controller", controller_family),
        ("sku", sku_family),
    ):
        if family and inferred and family != inferred:
            blockers.append(
                f"observed {label} implies board family {inferred}, "
                f"which conflicts with {family}"
            )
        if not family and inferred:
            family = inferred
            evidence.append(f"board_family_from_{label}:{inferred}")

    board_target = _normalize_board_target(obs.board_target)
    if obs.board_target and not board_target:
        evidence.append(f"ignored-non-catalog-board-target:{obs.board_target}")
        methods.append("ignored-marketing-board-target")
    if board_target and obs.model and _sku_rank(
        _model_token(obs.model), _target_sku_token(board_target)
    ) == 0:
        blockers.append(
            f"model {obs.model!r} does not match board_target {board_target}"
        )

    descriptor: Optional[BoardDescriptor] = None
    candidate_targets: tuple[str, ...] = ()
    candidate_families: tuple[str, ...] = ()

    if blockers:
        rows = _candidate_rows(obs.model, "")
        _desc, candidate_targets, candidate_families = _pick_unique_target(rows)
        board_target = ""
        descriptor = None
        methods.append("identity-blocked")
    elif board_target:
        descriptor = _identity_descriptor(board_target)
        if descriptor is not None:
            if family and descriptor.board_family != family:
                blockers.append(
                    f"board_target {board_target} is family "
                    f"{descriptor.board_family}, not {family}"
                )
                board_target = ""
                descriptor = None
            else:
                family = descriptor.board_family
        if board_target:
            candidate_targets = (board_target,)
            if family:
                candidate_families = (family,)
            methods.append("explicit-board-target")
    else:
        rows = _candidate_rows(obs.model, family)
        descriptor, candidate_targets, candidate_families = _pick_unique_target(rows)
        if descriptor is not None:
            board_target = descriptor.board_target
            family = descriptor.board_family
            methods.append("sku-token-match")
            evidence.append(f"resolved_board_target:{board_target}")

    s19k = is_s19k_board_target(board_target) or is_s19k_model_token(obs.model)
    if blockers:
        board_target = ""
        descriptor = None
        s19k = is_s19k_model_token(obs.model)

    firmware = (obs.firmware or "").strip().lower()
    model = obs.model or (
        human_board_label(board_target).split("·")[0].strip() if board_target else ""
    )
    asic = _asic_for(descriptor, board_target, s19k)

    required: list[str] = []
    status = STATUS_INCOMPLETE
    confidence = "low"
    homer: Optional[HomerPlan] = None
    customer_writable: Optional[bool] = None
    flash_allowed: Optional[bool] = None

    if blockers:
        status = (
            STATUS_AMBIGUOUS
            if len(candidate_families) > 1
            else STATUS_INCOMPLETE
        )
        confidence = "low"
        required.append("reconcile conflicting control-board observations")
    elif board_target:
        status = _status_from_methods(board_target, s19k=s19k)
        confidence = "high"
        homer = build_homer_plan(
            board_target,
            network_reachable=obs.network_reachable,
            firmware=firmware,
        )
        if s19k:
            flags = s19k_honesty_flags(
                board_target=board_target,
                board_family=family,
                firmware=firmware,
            )
            customer_writable = flags.customer_writable
            flash_allowed = flags.flash_allowed
    elif candidate_families and len(candidate_families) > 1:
        status = STATUS_AMBIGUOUS
        confidence = "low"
        required.extend(
            (
                "board_family (am1 / am2 / am3-bb / amlogic / cv1835)",
                "SoC (zynq7010 / zynq7020 / am335x / a113d / cv1835)",
                "or an exact board_target",
            )
        )
    elif obs.model or family:
        status = STATUS_INCOMPLETE
        confidence = "low"
        required.append("exact board_target or a unique family + model pair")
    else:
        status = STATUS_INCOMPLETE
        required.append("miner model or board_target")

    rec = (
        recommended_method(board_target, network_reachable=obs.network_reachable)
        if board_target
        else None
    )
    rec_cls = classifications_for(board_target)[rec] if board_target and rec else None
    if board_target:
        access = _access_prep(
            obs,
            board_family=family,
            board_target=board_target,
            firmware=firmware,
        )
    else:
        access = {
            "needed": None,
            "strategy": "unknown",
            "command": f"dcent fingerprint {obs.ip}" if obs.ip else "dcent fingerprint <miner-ip>",
            "reason": "Control board is not unique yet — do not run an unlock or install.",
        }

    install = {
        "recommended_method": rec.value if rec is not None else None,
        "recommended_method_display": rec.display if rec is not None else "",
        "recommended_confidence": rec_cls.confidence_label if rec_cls is not None else "",
        "classification": rec_cls.klass.value if rec_cls is not None else "",
        "reason": rec_cls.reason if rec_cls is not None else "",
    }
    recovery = _recovery_methods(board_target) if board_target else {}

    ip = obs.ip or "<miner-ip>"
    if status == STATUS_AMBIGUOUS:
        next_action = {
            "kind": "observe",
            "command": f"dcent fingerprint {ip}" if obs.ip else "dcent fingerprint <miner-ip>",
            "guidance": (
                "The miner model is not enough. Identify the control board "
                "before any install command."
            ),
        }
        headline = (
            f"Found: {model or 'a miner'}. The control board is not unique — "
            "the Toolbox will not guess."
        )
    elif status == STATUS_INCOMPLETE:
        next_action = {
            "kind": "observe",
            "command": f"dcent doctor {ip}" if obs.ip else "dcent doctor <miner-ip>",
            "guidance": "Collect the missing identity facts before planning an install.",
        }
        headline = "Not enough information to identify this miner yet."
    elif status == STATUS_DETECTED_UNSUPPORTED:
        next_action = {
            "kind": "inspect",
            "command": f"dcent detect {ip}" if obs.ip else "dcent detect <miner-ip>",
            "guidance": "This exact miner + control board has no safe DCENT_OS install path yet.",
        }
        headline = (
            f"Found: {human_board_label(board_target)}. DCENT_OS install is "
            "not supported for it yet."
        )
    elif access.get("needed") is True and access.get("strategy") not in {"none", "unknown"}:
        next_action = {
            "kind": "unlock-plan",
            "command": str(access["command"]),
            "guidance": str(access["reason"]),
        }
        headline = (
            homer.headline if homer is not None else f"Found: {human_board_label(board_target)}."
        )
    else:
        next_action = {
            "kind": "install-plan",
            "command": f"dcent install {ip} --plan",
            "guidance": "Review the plan. Nothing is written until you confirm.",
        }
        headline = (
            homer.headline if homer is not None else f"Found: {human_board_label(board_target)}."
        )

    if s19k and homer is not None:
        if homer.headline:
            headline = homer.headline
        track = str((homer.s19k_honesty or {}).get("track") or "")
        named = (
            (homer.next_action or "")
            .replace("<miner-ip>", ip)
            .replace("<your-miner-ip>", ip)
        )
        if track in {"track1_braiins", "track2_stock"} and named.startswith("dcent "):
            next_action = {
                "kind": "install-plan",
                "command": named,
                "guidance": (
                    "Review the named S19k lab plan. flash_allowed=false; "
                    "nothing is written until you confirm."
                ),
            }

    compatible: tuple[str, ...] = ()
    if board_target and not blockers:
        compatible = (board_target,)
        if s19k and board_target == "amlogic-s19k":
            compatible = ("amlogic-s19k", "am3-s19k")

    safe = (
        "detect",
        "fingerprint",
        "doctor",
        "install --simple",
        "install --plan",
    )
    experimental = []
    if access["strategy"] in {"stock-ssh-enable", "bb-root-privesc"}:
        experimental.append("unlock --plan")
    if access["strategy"] == "amlogic-usb-otg":
        experimental.append("amlogic-unlock --dry-run")
    if status == STATUS_EXPERIMENTAL:
        experimental.append("runtime-only")

    authentication = {
        "ssh_port_open": obs.ssh_port_open,
        "ssh_authenticated": obs.ssh_authenticated,
        "ssh_user": obs.ssh_user,
        "http_available": obs.http_available,
        "api_available": obs.api_available,
        "ports": list(obs.ports),
    }

    if status not in _GAUNTLET_STATUSES:
        status = STATUS_INCOMPLETE

    return DeviceCapabilityProfile(
        status=status,
        confidence=confidence,
        headline=headline,
        make=obs.make,
        model=model,
        asic=asic,
        board_family=family,
        board_target=board_target,
        firmware=firmware,
        firmware_version=obs.firmware_version,
        detection_methods=tuple(dict.fromkeys(methods)),
        authentication=authentication,
        access_prep=access,
        install=install,
        recovery=recovery,
        compatible_dcentos_targets=tuple(dict.fromkeys(t for t in compatible if t)),
        candidate_board_targets=candidate_targets,
        candidate_board_families=candidate_families,
        safe_operations=safe,
        experimental_operations=tuple(dict.fromkeys(experimental)),
        required_next_observations=tuple(required),
        next_action=next_action,
        blockers=tuple(blockers),
        evidence=tuple(dict.fromkeys(evidence)),
        customer_writable=customer_writable,
        flash_allowed=flash_allowed,
        homer=homer,
    )
