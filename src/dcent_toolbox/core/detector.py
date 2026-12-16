# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Firmware detection engine — identify what firmware a miner is running."""

from __future__ import annotations

import asyncio
import json
import re
from typing import Any

from dcent_toolbox.core.miner import (
    Miner,
    FirmwareType,
    MinerMake,
    platform_family_for_firmware,
)
from dcent_toolbox.backends.avalon import parse_avalon_version_fields
from dcent_toolbox.backends.avalon_web import is_sdk_nano3s_version
from dcent_toolbox.core.credentials import get_credentials
from dcent_toolbox.transport.http import http_get, http_get_json
from dcent_toolbox.transport.cgminer_api import cgminer_command, get_version
from dcent_toolbox.transport.ssh import ssh_command
from dcent_toolbox.utils.network import check_port


def _version_record(data: dict | None) -> dict:
    """Pull the first VERSION record out of a CGMiner-style API reply."""
    if not data:
        return {}
    ver = data.get("VERSION", [{}])
    if isinstance(ver, list) and ver:
        first = ver[0]
        return first if isinstance(first, dict) else {}
    if isinstance(ver, dict):
        return ver
    return {}


def _is_avalon_version_record(v: dict) -> bool:
    """True when a CGMiner VERSION record positively identifies a Canaan/Avalon.

    Avalon (Canaan) cgminer answers ``version`` on 4028 with a ``PROD`` field
    that begins with "AvalonMiner" (e.g. ``PROD=AvalonMiner 1246``). pyasic and
    the Canaan A10 API manual both key family detection off this. Older/3rd-party
    firmwares may instead carry the make in ``MODEL``/``HWTYPE``/``Type`` — accept
    a leading "avalon" token there too. This is the POSITIVE Avalon signal; it
    must be checked BEFORE the generic CGMiner/BMMiner branches so an Avalon is
    not mislabeled Bitmain.
    """
    if not isinstance(v, dict):
        return False
    for key in ("PROD", "MODEL", "HWTYPE", "Type"):
        value = v.get(key)
        if isinstance(value, str) and value.strip().lower().startswith("avalon"):
            return True
    return False


def _is_bitmain_version_record(v: dict) -> bool:
    """True only on a POSITIVE Bitmain signal in a CGMiner VERSION record.

    A bare ``CGMiner``/``API`` field is NOT a Bitmain signal — Canaan/Avalon,
    LuxOS, BraiinsOS and assorted clones all answer ``version`` with a
    ``CGMiner`` field. Bitmain's stock BMMiner identifies via a ``BMMiner`` key;
    its ``Type`` reads "Antminer ...". Treat those as the Bitmain signal so the
    make is only set to BITMAIN when something actually says Bitmain.
    """
    if not isinstance(v, dict):
        return False
    if "BMMiner" in v:
        return True
    type_str = str(v.get("Type", "")).lower()
    return "antminer" in type_str


async def _btminer_get_version(ip: str, timeout: float = 5.0) -> dict | None:
    """Probe a WhatsMiner via its BTMiner ``{"cmd": "get_version"}`` shape.

    WhatsMiner (MicroBT) speaks a ``{"cmd": ...}`` JSON shape on 4028, NOT the
    CGMiner ``{"command": ...}`` shape — so the shared ``get_version`` read
    never identifies it. This minimal probe opens a short-lived TCP connection,
    sends the BTMiner read command, and returns the parsed reply (or None). It
    is read-only and unauthenticated (the BTMiner read RPCs need no token).
    """
    msg = {"cmd": "get_version"}
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, 4028),
            timeout=timeout,
        )
    except (OSError, asyncio.TimeoutError):
        return None

    try:
        writer.write(json.dumps(msg).encode())
        await writer.drain()

        data = b""
        try:
            while len(data) < 1_048_576:
                chunk = await asyncio.wait_for(reader.read(4096), timeout=timeout)
                if not chunk:
                    break
                data += chunk
        except asyncio.TimeoutError:
            pass

        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass

        text = data.decode("utf-8", errors="replace").rstrip("\x00")
        return json.loads(text) if text else None
    except (json.JSONDecodeError, OSError):
        try:
            writer.close()
        except Exception:
            pass
        return None


def _is_btminer_version_payload(data: dict | None) -> bool:
    """True when a ``{"cmd":"get_version"}`` reply looks like BTMiner/WhatsMiner.

    BTMiner answers with ``{"STATUS":"S"/"E", "Msg": {...}}``. A successful
    read carries an api/fw version + platform/miner_type in ``Msg``. We accept
    the reply as a positive WhatsMiner signal when it carries that BTMiner
    envelope shape (a CGMiner ``{"command":...}`` reply never does).
    """
    if not isinstance(data, dict):
        return False
    msg = data.get("Msg")
    if isinstance(msg, dict):
        for key in ("fw_ver", "api_ver", "platform", "miner_type", "model"):
            if key in msg:
                return True
    # Some firmwares answer get_version with a flat dict carrying these keys.
    if isinstance(msg, str) and ("whatsminer" in msg.lower() or "btminer" in msg.lower()):
        return True
    for key in ("fw_ver", "api_ver"):
        if key in data:
            return True
    return False


def _add_unique(items: list[str], value: str) -> None:
    if value and value not in items:
        items.append(value)


def _raise_confidence(current: str, new_value: str) -> str:
    order = {"low": 0, "medium": 1, "high": 2}
    return new_value if order.get(new_value, 0) > order.get(current, 0) else current


def _sync_platform_basics(miner: Miner) -> None:
    """Populate non-destructive platform hints from current miner state.

    Does not copy the marketing model into ``board_target`` and does not
    guess ``amlogic`` / ``am2`` / ``am1`` from an S19j / S21 / S19 / S9
    substring. Unique catalog identity is applied separately.
    """
    profile = miner.platform

    _add_unique(profile.capabilities, "detect")

    if miner.has_http:
        _add_unique(profile.transports, "http")
    if miner.has_ssh:
        _add_unique(profile.transports, "ssh")
    if miner.has_api:
        _add_unique(profile.transports, "cgminer-rpc")
    if 8080 in miner.ports_open:
        _add_unique(profile.transports, "http-alt")

    profile.firmware_family = platform_family_for_firmware(miner.firmware)

    if miner.firmware_version and not profile.firmware_variant:
        profile.firmware_variant = miner.firmware_version

    # Marketing model is not a control board. Unique catalog ids (S9,
    # some Bitaxe SKUs) are written by the shared capability ladder.
    from dcent_toolbox.core.device_capabilities import apply_unique_platform_identity

    apply_unique_platform_identity(miner)

    # Attach the hash ASIC. A device-reported ASICModel (captured during the
    # AxeOS probe into profile.asic) is device truth and wins. Otherwise resolve
    # it from the board catalog — but ONLY for a canonical single-chip target
    # (never guess which chip of a multi-chip generation, which is what would
    # mislabel a BM1370 unit as BM1368).
    if not profile.asic:
        from dcent_toolbox.core.board_catalog import resolve_asic_for_target

        chip = resolve_asic_for_target(profile.board_target)
        if chip:
            profile.asic = chip
    else:
        # A device reported its ASIC AND the catalog knows the target's chip:
        # a disagreement is a real identity red flag (mislabelled / spoofed).
        from dcent_toolbox.core.board_catalog import resolve_asic_for_target

        expected = resolve_asic_for_target(profile.board_target)
        if expected and expected.upper() not in profile.asic.upper():
            _add_unique(
                profile.evidence,
                f"asic-conflict:reported={profile.asic},catalog={expected}",
            )


_SOC_MODEL_LABELS = frozenset(
    {
        "amlogic",
        "zynq",
        "xilinx",
        "am335x",
        "am335",
        "beaglebone",
        "cv1835",
        "cvitek",
        "meson",
        "axg",
        "unknown",
    }
)


def _is_soc_label_not_sku(value: str) -> bool:
    """True when a string is a SoC/DT label, not a miner SKU.

    Live Braiins Amlogic S19k Pro reports ``DT_MODEL=Amlogic``. That must
    not become ``miner.model`` or Identify cannot unique-pick amlogic-s19k.
    """

    raw = (value or "").strip()
    if not raw:
        return True
    token = re.sub(r"[^a-z0-9]+", "", raw.lower())
    if token in _SOC_MODEL_LABELS:
        return True
    if any(part in token for part in ("s19", "s21", "s9", "t17", "t19", "t21", "avalon")):
        return False
    if any(part in token for part in ("amlogic", "zynq", "xilinx", "meson", "beagle", "cvitek")):
        return True
    return False


def sku_from_devdetails_payload(data: Any) -> str:
    """Return a unique SKU from a 4028 ``devdetails`` reply, or empty."""

    if not isinstance(data, dict):
        return ""
    rows = data.get("DEVDETAILS")
    if not isinstance(rows, list):
        return ""
    found: list[str] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        model = str(row.get("Model") or row.get("model") or "").strip()
        if model and not _is_soc_label_not_sku(model):
            found.append(model)
    uniq = list(dict.fromkeys(found))
    return uniq[0] if len(uniq) == 1 else ""


async def _apply_devdetails_sku(miner: Miner) -> None:
    """Fill miner.model from 4028 DEVDETAILS when it is still a SoC label."""

    if not miner.has_api:
        return
    if miner.model and not _is_soc_label_not_sku(miner.model):
        return
    data = await cgminer_command(miner.ip, "devdetails")
    sku = sku_from_devdetails_payload(data)
    if not sku:
        return
    miner.model = sku
    _add_unique(miner.platform.evidence, f"api:devdetails:model={sku}")


def _guess_detection_evidence(miner: Miner) -> str:
    """Describe a port-pattern fallback without overstating detection certainty."""
    if miner.has_http and not miner.has_ssh and not miner.has_api:
        return "guess:http-only-stock"

    ports = ",".join(str(port) for port in sorted(miner.ports_open))
    return f"guess:ports={ports}" if ports else "guess:no-ports"


def _is_stock_bitmain_digest_challenge(resp) -> bool:
    headers = getattr(resp, "headers", {}) or {}
    www_auth = str(headers.get("www-authenticate", "")).lower()
    server = str(headers.get("server", "")).lower()
    return (
        "digest" in www_auth
        and "antminer configuration" in www_auth
        and server.startswith("lighttpd")
    )


def _is_vnish_info_payload(data: dict | None) -> bool:
    if not data:
        return False
    for key in ("fw_name", "firmware", "firmware_name", "platform"):
        value = data.get(key)
        if isinstance(value, str) and "vnish" in value.lower():
            return True
    return False


def _is_dcentos_info_payload(data: dict | None) -> bool:
    """True when an `/api/system/info` payload is a DCENT_OS daemon.

    DCENT_OS (``dcentrald``) exposes an AxeOS-compatible ``/api/system/info``
    on purpose — it carries ``ASICModel``, ``axeOSVersion``, ``deviceModel``,
    and ``version`` so pyasic / ESP-Miner-ecosystem tooling can read it. That
    by-design compatibility means a DCENT_OS unit looks like a BitAxe to a
    naive AxeOS probe. DCENT_OS carries DISTINGUISHING markers a real
    ESP-Miner board never emits, so classify on those, not on ``ASICModel``:

      * ``firmware == "DCENTos"`` — the literal dcentrald banner.
      * a ``dcentSwarm`` object — emitted only by dcentrald.
      * ``deviceModel == "Antminer"`` / a "Antminer ..." model — ESP-Miner
        reports a BitAxe board name, never an Antminer.
      * ``api_version`` paired with ``axeOSVersion`` — the dcentrald shape.
    """
    if not isinstance(data, dict):
        return False
    firmware = str(data.get("firmware", "")).strip().lower()
    if firmware == "dcentos":
        return True
    if isinstance(data.get("dcentSwarm"), dict):
        return True
    device_model = str(data.get("deviceModel", "")).strip().lower()
    model = str(data.get("model", "")).strip().lower()
    if device_model == "antminer" or model.startswith("antminer"):
        return True
    if "axeOSVersion" in data and "api_version" in data:
        return True
    return False


def _is_esp_miner_info_payload(data: dict | None) -> bool:
    """True when `/api/system/info` belongs to a Bitaxe/Nerdaxe/NerdQaxe/DCENT_axe ESP32 device.

    Must be evaluated AFTER `_is_dcentos_info_payload` and BEFORE root HTML
    fingerprinting so a running DCENT_axe ESP32 unit (whose HTML contains
    "DCENT"/"dcentral") is NEVER misclassified as Antminer `FirmwareType.DCENTOS`
    + `MinerMake.BITMAIN`.
    """
    if not isinstance(data, dict) or _is_dcentos_info_payload(data):
        return False
    if isinstance(data.get("dcentaxe"), dict):
        return True
    firmware = str(data.get("firmware", "")).strip().lower()
    if firmware in ("dcent_axe", "dcentaxe", "axeos", "esp-miner"):
        return True
    if "ASICModel" in data and any(
        key in data
        for key in (
            "axeOSVersion",
            "boardVersion",
            "deviceModel",
            "idfVersion",
            "hostname",
            "stratumURL",
            "coreVoltage",
            "frequency",
            "version",
        )
    ):
        return True
    return False


def _record_platform_detection(
    miner: Miner,
    *,
    evidence: str,
    confidence: str,
    transports: list[str] | None = None,
    capabilities: list[str] | None = None,
) -> None:
    """Merge evidence and capability hints into the miner platform profile."""
    profile = miner.platform
    # Reaching here means a positive miner signal fired (digest challenge,
    # BMMiner/CGMiner API, a known firmware string, or an authenticated SSH
    # probe). Mark the host as a confirmed miner so discovery can filter
    # out bare-open-port non-miners.
    miner.confirmed_miner = True
    _sync_platform_basics(miner)

    for transport in transports or []:
        _add_unique(profile.transports, transport)
    for capability in capabilities or []:
        _add_unique(profile.capabilities, capability)

    _add_unique(profile.evidence, evidence)
    profile.detection_confidence = _raise_confidence(profile.detection_confidence, confidence)

    if miner.firmware_version and not profile.firmware_variant:
        profile.firmware_variant = miner.firmware_version


def _xilinx_4_kernel(kernel: str) -> bool:
    """Held S17/S19 AM2 kernels: ``4.6.0-xilinx`` and ``4.x.x-xilinx``."""

    text = (kernel or "").lower()
    if "xilinx" not in text:
        return False
    return bool(re.search(r"(?:^|[\s-])4[\.x]", text))


def _apply_bitmain_bb_http_hints(miner: Miner, data: dict) -> None:
    """Recognize SoC from stock Bitmain ``get_system_info.cgi`` JSON.

    AM335x tokens stay BeagleBone. Held Xilinx kernels are version-split:
    S9 ``3.14.0-xilinx`` is AM1; S17/S19 ``4.6.0-xilinx`` / ``4.x.x-xilinx``
    is AM2. Bare ``xilinx`` is recorded but is not a unique family.
    """
    kernel = str(data.get("system_kernel_version", "")).lower()
    filesystem = str(data.get("system_filesystem_version", "")).lower()
    model = str(data.get("minertype", "")).lower()
    combined = " ".join([kernel, filesystem, model])

    if any(token in combined for token in ("am33", "am335", "beaglebone")):
        miner.platform.board_family = "am3-bb"
        miner.platform.board_target = "am3-bb-s19jpro" if "s19j" in model else "am3-bb"
        _add_unique(miner.platform.evidence, "http:/cgi-bin/get_system_info.cgi:am335x")
        _add_unique(miner.platform.transports, "ssh-dropbear-legacy")
        _add_unique(miner.platform.capabilities, "bb-exec-transfer")
        return

    if "xilinx" not in kernel:
        return
    if "3.14" in kernel:
        miner.platform.board_family = "am1"
        _add_unique(miner.platform.evidence, "http:/cgi-bin/get_system_info.cgi:xilinx-3.14")
        return
    if _xilinx_4_kernel(kernel):
        miner.platform.board_family = "am2"
        _add_unique(miner.platform.evidence, "http:/cgi-bin/get_system_info.cgi:xilinx-4")
        return
    _add_unique(miner.platform.evidence, "http:/cgi-bin/get_system_info.cgi:xilinx")


def _apply_bitmain_bb_ssh_hints(miner: Miner, output: str) -> None:
    """Recognize BeagleBone/AM335x units from the authenticated SSH probe."""
    lower = output.lower()
    if not any(token in lower for token in ("soc=am335", "am33xx", "am335x", "beaglebone", "s19j_io_board")):
        return

    model = miner.model.lower()
    miner.platform.board_family = "am3-bb"
    miner.platform.board_target = "am3-bb-s19jpro" if "s19j" in model or "s19j" in lower else "am3-bb"
    _add_unique(miner.platform.evidence, "ssh:am335x")
    _add_unique(miner.platform.transports, "ssh-dropbear-legacy")
    _add_unique(miner.platform.capabilities, "bb-exec-transfer")


def _apply_amlogic_axg_ssh_hints(miner: Miner, output: str) -> None:
    """Tag Amlogic-AXG (A113D / ``axg_s400``) BHB56xx control-board units.

    The BHB56xx AXG control board is shared across the S19 XP / S19K(Pro) / S21
    Antminer lines — the ``am3-aml`` install class the vendor-SD-recovery route
    targets. This is ADDITIVE and read-only: it appends an ``amlogic-axg:bhb56xx``
    evidence tag and an ``am3aml-route-detect`` capability ONLY when the unit is
    already classified ``amlogic`` and the model / SSH output corroborates a
    BHB56xx AXG SKU. It never changes firmware / make / board_family /
    board_target classification. ``core.am3aml_install`` reads these hints (or the
    declared identity directly) for its fail-closed board-ID gate.
    """
    if miner.platform.board_family != "amlogic":
        return
    haystack = f"{output} {miner.model}".lower()
    axg_tokens = (
        "s19k",
        "s19 xp",
        "s19xp",
        "s19j xp",
        "s19jxp",
        "s21",
        "axg_s400",
        "bhb56",
        "a113",
    )
    if not any(token in haystack for token in axg_tokens):
        return
    _add_unique(miner.platform.evidence, "amlogic-axg:bhb56xx")
    _add_unique(miner.platform.capabilities, "am3aml-route-detect")


async def detect_firmware(miner: Miner, password: str | None = None) -> Miner:
    """Detect what firmware a miner is running.

    Probes HTTP, API, and SSH in order. Populates miner fields in-place.
    """
    ip = miner.ip
    if password:
        miner.owner_password = password

    # Check ports. 8080 = alt-HTTP; 443 = WhatsMiner WebUI / TLS;
    # 4433 = WhatsMiner BTMiner V3 RPC.
    ports_to_check = [80, 22, 4028, 8080, 443, 4433]
    open_ports = []
    for port in ports_to_check:
        if await check_port(ip, port):
            open_ports.append(port)
    miner.ports_open = open_ports
    _sync_platform_basics(miner)

    miner.firmware = FirmwareType.UNKNOWN
    miner.origin_observations.clear()

    # Try HTTP identification
    if miner.has_http:
        await _detect_via_http(miner, password)

    # Try CGMiner / BTMiner API (port 4028 + WhatsMiner V3 4433)
    if miner.has_api or 4433 in miner.ports_open:
        await _detect_via_api(miner)

    # Try SSH identification
    if miner.has_ssh:
        await _detect_via_ssh(miner, password)

    # Braiins Amlogic DT_MODEL is often just "Amlogic". Recover the SKU
    # from 4028 DEVDETAILS (live lab unit: Model=Antminer S19k Pro).
    if miner.has_api:
        await _apply_devdetails_sku(miner)
        from dcent_toolbox.core.device_capabilities import apply_unique_platform_identity

        apply_unique_platform_identity(miner)

    # Fallback: guess from port pattern
    if miner.firmware == FirmwareType.UNKNOWN:
        miner.observe_firmware("port-pattern", _guess_firmware(miner))
        if miner.firmware != FirmwareType.UNKNOWN:
            if miner.firmware == FirmwareType.STOCK_BITMAIN and miner.make == MinerMake.UNKNOWN:
                miner.make = MinerMake.BITMAIN
            _record_platform_detection(
                miner,
                evidence=_guess_detection_evidence(miner),
                confidence="low",
            )

    _sync_platform_basics(miner)

    return miner


async def _detect_via_http(miner: Miner, password: str | None = None) -> None:
    """Detect firmware via HTTP fingerprinting."""
    ip = miner.ip

    # Try stock Bitmain CGI with digest auth
    passwords = [password] if password else ["root", "admin"]
    for pwd in passwords:
        data = await http_get_json(
            f"http://{ip}/cgi-bin/get_system_info.cgi",
            username="root", password=pwd,
            timeout=5.0, digest_auth=True,
        )
        if data:
            miner.model = data.get("minertype", "")
            miner.firmware_version = data.get("system_filesystem_version", "")
            miner.observe_firmware("http", FirmwareType.STOCK_BITMAIN)
            miner.make = MinerMake.BITMAIN
            miner.credentials = ("root", pwd)
            miner.http_credentials = ("root", pwd)
            _apply_bitmain_bb_http_hints(miner, data)
            _record_platform_detection(
                miner,
                evidence="http:/cgi-bin/get_system_info.cgi",
                confidence="high",
                transports=["http-cgi"],
                capabilities=["auth-http"],
            )
            from dcent_toolbox.core.device_capabilities import (
                apply_unique_platform_identity,
            )

            apply_unique_platform_identity(miner)
            return

    # Stock Bitmain often exposes only the HTTP digest challenge before auth.
    # Check this before loose root-page fingerprints so stock pages that happen
    # to contain third-party strings do not get misclassified as VNish.
    resp = await http_get(f"http://{ip}/cgi-bin/get_system_info.cgi", timeout=5.0)
    if resp and _is_stock_bitmain_digest_challenge(resp):
        miner.observe_firmware("http", FirmwareType.STOCK_BITMAIN)
        miner.make = MinerMake.BITMAIN
        _record_platform_detection(
            miner,
            evidence="http:/cgi-bin/get_system_info.cgi:digest-challenge",
            confidence="high",
            transports=["http-cgi"],
            capabilities=["auth-http"],
        )
        return

    # DCENT_OS exposes an AxeOS-compatible /api/system/info (ASICModel +
    # axeOSVersion for pyasic compatibility). Probe it BEFORE the looser
    # BitAxe/AxeOS root-page fingerprint so a DCENT_OS unit is classified as
    # DCENT_OS — its distinguishing markers (firmware=="DCENTos", dcentSwarm,
    # deviceModel=="Antminer") are absent on a real ESP-Miner board. Without
    # this, `dcent install` would route a 23 MB DCENT_OS sysupgrade to the
    # 3 MB BitAxe OTA path.
    info = await http_get_json(f"http://{ip}/api/system/info", timeout=5.0)
    if _is_dcentos_info_payload(info):
        miner.observe_firmware("http", FirmwareType.DCENTOS)
        miner.make = MinerMake.BITMAIN
        if isinstance(info, dict):
            miner.firmware_version = str(
                info.get("version") or info.get("axeOSVersion") or miner.firmware_version
            )
            miner.model = str(info.get("model") or info.get("deviceModel") or miner.model)
            miner.hostname = str(info.get("hostname") or miner.hostname)
            miner.mac = str(info.get("mac") or info.get("macAddr") or miner.mac)
            # Capture the device-reported hash ASIC (AxeOS /api/system/info
            # carries ASICModel) — previously fetched and discarded.
            reported_asic = str(info.get("ASICModel") or "").strip()
            if reported_asic:
                miner.platform.asic = reported_asic
        _record_platform_detection(
            miner,
            evidence="http:/api/system/info:dcentos",
            confidence="high",
            transports=["http-rest"],
        )
        return

    # Classify Bitaxe / Nerdaxe / NerdQaxe / DCENT_axe ESP32 devices directly
    # from `/api/system/info` BEFORE root HTML fallback. A running DCENT_axe
    # ESP32 dashboard HTML mentions "D-Central"/"DCENT", which would otherwise
    # match the root-HTML DCENT_OS branch and misclassify the ESP32 miner as
    # `FirmwareType.DCENTOS` + `MinerMake.BITMAIN`.
    if _is_esp_miner_info_payload(info):
        miner.observe_firmware("http", FirmwareType.BITAXE)
        miner.make = MinerMake.BITAXE
        if isinstance(info, dict):
            dcentaxe_meta = info.get("dcentaxe") if isinstance(info.get("dcentaxe"), dict) else {}
            miner.firmware_version = str(
                info.get("version") or info.get("axeOSVersion") or miner.firmware_version
            )
            esp_model = str(
                dcentaxe_meta.get("runtimeDeviceModel")
                or dcentaxe_meta.get("buildDeviceModel")
                or info.get("deviceModel")
                or info.get("model")
                or miner.model
            ).strip()
            if esp_model:
                miner.model = esp_model
            esp_board_target = str(
                dcentaxe_meta.get("runtimeBoardTarget")
                or dcentaxe_meta.get("buildBoardTarget")
                or info.get("boardTarget")
                or info.get("board_target")
                or ""
            ).strip().lower()
            miner.platform.board_family = "esp32-s3"
            if esp_board_target:
                miner.platform.board_target = esp_board_target
            miner.hostname = str(info.get("hostname") or miner.hostname)
            miner.mac = str(info.get("macAddr") or info.get("mac") or miner.mac)
            reported_asic = str(info.get("ASICModel") or "").strip()
            if reported_asic:
                miner.platform.asic = reported_asic
        evidence_tag = (
            "http:/api/system/info:dcentaxe"
            if isinstance(info, dict)
            and (
                isinstance(info.get("dcentaxe"), dict)
                or "dcent" in str(info.get("firmware", "")).lower()
                or "dcent" in str(info.get("version", "")).lower()
            )
            else "http:/api/system/info:esp-miner"
        )
        _record_platform_detection(
            miner,
            evidence=evidence_tag,
            confidence="high",
            transports=["http-rest", "ota"],
            capabilities=["auth-http"],
        )
        return

    # VNish exposes a structured API info endpoint. Prefer this over
    # substring matching on the root page.
    data = await http_get_json(f"http://{ip}/api/v1/info", timeout=5.0)
    if _is_vnish_info_payload(data):
        miner.observe_firmware("http", FirmwareType.VNISH)
        miner.make = MinerMake.BITMAIN
        miner.firmware_version = str(data.get("fw_version") or data.get("version") or miner.firmware_version)
        _record_platform_detection(
            miner,
            evidence="http:/api/v1/info",
            confidence="high",
            transports=["http-rest"],
        )
        return

    # Try BraiinsOS Luci.
    # make=BITMAIN is correct here: BraiinsOS, LuxOS, and VNish all run
    # exclusively on Bitmain (Antminer) hardware, so the make is always BITMAIN
    # even when the firmware is third-party.
    resp = await http_get(f"http://{ip}/cgi-bin/luci/", timeout=5.0)
    if resp and resp.status_code == 200 and "braiins" in resp.text.lower():
        miner.observe_firmware("http", FirmwareType.BRAIINSOS)
        miner.make = MinerMake.BITMAIN
        _record_platform_detection(
            miner,
            evidence="http:/cgi-bin/luci/",
            confidence="high",
            transports=["http-luci"],
        )
        return

    # Try root page fingerprinting
    resp = await http_get(f"http://{ip}/", timeout=5.0)
    if resp and resp.status_code == 200:
        text = resp.text.lower()
        if "vnish" in text:
            miner.observe_firmware("http", FirmwareType.VNISH)
            miner.make = MinerMake.BITMAIN
            _record_platform_detection(
                miner,
                evidence="http:/",
                confidence="medium",
                transports=["http-rest"],
            )
        elif "luxos" in text or "luxminer" in text:
            miner.observe_firmware("http", FirmwareType.LUXOS)
            miner.make = MinerMake.BITMAIN
            _record_platform_detection(
                miner,
                evidence="http:/",
                confidence="medium",
                transports=["http-rest"],
            )
        elif "dcentos" in text or "dcentral" in text:
            miner.observe_firmware("http", FirmwareType.DCENTOS)
            miner.make = MinerMake.BITMAIN
            _record_platform_detection(
                miner,
                evidence="http:/",
                confidence="medium",
                transports=["http-rest"],
            )
        elif "axeos" in text or "bitaxe" in text:
            miner.observe_firmware("http", FirmwareType.BITAXE)
            miner.make = MinerMake.BITAXE
            _record_platform_detection(
                miner,
                evidence="http:/",
                confidence="high",
                transports=["http-rest", "ota"],
                capabilities=["auth-http"],
            )
        elif "avalon" in text or "canaan" in text:
            # Canaan / Avalon web UI (LuCI-based). Positive vendor signal —
            # set make=CANAAN, never fall through to the Bitmain branch.
            miner.observe_firmware("http", FirmwareType.STOCK_CANAAN)
            miner.make = MinerMake.CANAAN
            _record_platform_detection(
                miner,
                evidence="http:/",
                confidence="medium",
                transports=["http-rest", "cgminer-rpc"],
            )
        elif "antminer" in text:
            miner.observe_firmware("http", FirmwareType.STOCK_BITMAIN)
            miner.make = MinerMake.BITMAIN
            _record_platform_detection(
                miner,
                evidence="http:/",
                confidence="medium",
            )
        elif "whatsminer" in text or "microbt" in text:
            miner.observe_firmware("http", FirmwareType.STOCK_WHATSMINER)
            miner.make = MinerMake.MICROBT
            _record_platform_detection(
                miner,
                evidence="http:/",
                confidence="medium",
                transports=["json-rpc"],
            )


async def _detect_via_api(miner: Miner) -> None:
    """Detect firmware via the on-port-4028 mining API.

    Vendor disambiguation order (most-specific positive signal first):

    1. **Canaan / Avalon** — CGMiner ``version`` reply whose ``PROD`` (or
       ``MODEL``/``HWTYPE``/``Type``) begins with "AvalonMiner". make=CANAAN,
       firmware=STOCK_CANAAN.
    2. **Bitmain** — a POSITIVE Bitmain signal only: a ``BMMiner`` field, or a
       ``Type`` containing "Antminer". make=BITMAIN.
    3. **Generic CGMiner** (BraiinsOS / LuxOS / clones) — a ``CGMiner`` field
       with NO Bitmain/Avalon signal. The exact firmware is left to the
       authenticated HTTP/SSH probes; make stays UNKNOWN so a non-Bitmain
       CGMiner box is never silently labeled Bitmain.
    4. **WhatsMiner / MicroBT** — if nothing above matched, probe the BTMiner
       ``{"cmd": "get_version"}`` shape (CGMiner's ``{"command": ...}`` shape
       does not identify WhatsMiner). make=MICROBT, firmware=STOCK_WHATSMINER.

    CRITICAL: make=BITMAIN is set ONLY on a positive Bitmain signal (step 2),
    never as the default for any host that answers on 4028.
    """
    data = await get_version(miner.ip)
    v = _version_record(data)

    if v:
        if isinstance(v, dict):
            miner.model = v.get("Type", miner.model) or v.get("MODEL", miner.model)

        if _is_avalon_version_record(v):
            # Canaan / Avalon — positive PROD/MODEL "AvalonMiner" signal.
            miner.observe_firmware("api", FirmwareType.STOCK_CANAAN)
            miner.make = MinerMake.CANAAN
            prod = str(v.get("PROD") or v.get("MODEL") or "")
            if prod:
                miner.model = prod
            sdk = is_sdk_nano3s_version(v)
            if sdk:
                miner.avalon_management_backend = "sdk-nano3s"
            elif getattr(miner, "avalon_management_backend", None) == "sdk-nano3s":
                miner.avalon_management_backend = ""
            miner.firmware_version = str(
                parse_avalon_version_fields(v).version or v.get("CGMiner")
                or miner.firmware_version
            )
            _record_platform_detection(
                miner,
                evidence="api:VERSION-AvalonMiner",
                confidence="high",
                transports=["cgminer-rpc", "https-sdk"] if sdk else ["cgminer-rpc"],
            )
            return

        if _is_bitmain_version_record(v):
            # POSITIVE Bitmain signal (BMMiner field or "Antminer" Type).
            miner.observe_firmware("api", FirmwareType.STOCK_BITMAIN)
            miner.make = MinerMake.BITMAIN
            miner.firmware_version = str(
                v.get("BMMiner") or v.get("Miner") or miner.firmware_version
            )
            _record_platform_detection(
                miner,
                evidence="api:VERSION-BMMiner",
                confidence="high",
                transports=["cgminer-rpc"],
            )
            return

        if "CGMiner" in v:
            # A bare CGMiner responder — BraiinsOS / LuxOS / a clone. This is a
            # confirmed mining API (so record it), but it is NOT a positive
            # Bitmain signal: leave firmware UNKNOWN and let the authenticated
            # HTTP/SSH probes pin the exact firmware. Never default to BITMAIN.
            miner.firmware_version = str(
                v.get("CGMiner") or v.get("Miner") or miner.firmware_version
            )
            _record_platform_detection(
                miner,
                evidence="api:VERSION-CGMiner",
                confidence="medium",
                transports=["cgminer-rpc"],
            )
            return

    # No CGMiner-shape identification — try the WhatsMiner BTMiner shape.
    if miner.firmware == FirmwareType.UNKNOWN:
        btminer = await _btminer_get_version(miner.ip)
        if _is_btminer_version_payload(btminer):
            miner.observe_firmware("api", FirmwareType.STOCK_WHATSMINER)
            miner.make = MinerMake.MICROBT
            msg = btminer.get("Msg") if isinstance(btminer, dict) else None
            if isinstance(msg, dict):
                miner.model = msg.get("model") or msg.get("miner_type") or miner.model
                miner.firmware_version = str(
                    msg.get("fw_ver") or msg.get("api_ver") or miner.firmware_version
                )
            _record_platform_detection(
                miner,
                evidence="api:btminer-get_version",
                confidence="high",
                transports=["json-rpc"],
            )

    # WhatsMiner BTMiner V3 (fw > 202412) speaks length-prefixed JSON on 4433,
    # not the 4028 shapes above. Probe it when the port is open; a positive V3
    # reply pins STOCK_WHATSMINER + the V3 transport tag so get_backend() routes
    # to the length-prefixed V3 backend. Read-only, unauthenticated.
    if 4433 in miner.ports_open and miner.firmware in (
        FirmwareType.UNKNOWN,
        FirmwareType.STOCK_WHATSMINER,
    ):
        from dcent_toolbox.backends.whatsminer_v3 import (
            WHATSMINER_V3_TRANSPORT,
            is_v3_device_info_reply,
            probe_v3_device_info,
            v3_extract_fw_ver,
            v3_extract_model,
        )

        v3_reply = await probe_v3_device_info(miner.ip)
        if is_v3_device_info_reply(v3_reply):
            miner.observe_firmware("api", FirmwareType.STOCK_WHATSMINER)
            miner.make = MinerMake.MICROBT
            v3_msg = v3_reply.get("msg") if isinstance(v3_reply, dict) else None
            fw = v3_extract_fw_ver(v3_msg)
            if fw:
                miner.firmware_version = fw
            model = v3_extract_model(v3_msg)
            if model:
                miner.model = model
            _record_platform_detection(
                miner,
                evidence="api:btminer-v3-get.device.info",
                confidence="high",
                transports=["json-rpc", WHATSMINER_V3_TRANSPORT],
            )


async def _detect_via_ssh(miner: Miner, password: str | None = None) -> None:
    """Detect firmware via SSH command."""
    creds = get_credentials(password=password)

    from dcent_toolbox.core.preflight import AWESOME_FW_INFO_SHA256, FORK_ORIGIN_PROBE, DIRTY_RC4_EXECUTABLES

    detect_cmd = FORK_ORIGIN_PROBE + (
        'if [ -f /etc/bos_version ]; then echo "FW=braiinsos"; cat /etc/bos_version | head -1; '
        'elif [ -f /etc/dcentos-version ]; then echo "FW=dcentos"; cat /etc/dcentos-version; '
        # ePIC UMC OS. `/etc/issue` is byte-identical ("ASIC RESISTANCE IS
        # FUTILE\n", 26 B) across all three carrier rootfs trees and both held
        # releases (v1.20.4, v1.22.0), and the string appears in ZERO other held
        # firmware tree (VNish, stock Bitmain, LuxOS, S19j, S21 all measured 0),
        # so it partitions the corpus rather than merely matching. `bms-miner`
        # is their daemon and is the live-process corroboration. Checked before
        # the process-name branches because ePIC runs none of luxminer/dashd/
        # bmminer and would otherwise land in FW=unknown.
        #
        # NOTE `/etc/os-release` is NOT usable here: on every held ePIC tree it
        # is plain unbranded Buildroot.
        'elif grep -q "ASIC RESISTANCE IS FUTILE" /etc/issue 2>/dev/null '
        '|| pidof bms-miner >/dev/null 2>&1; then echo "FW=epic_umcos"; '
        'elif pidof luxminer >/dev/null 2>&1 || [ -f /config/luxminer.toml ]; then echo "FW=luxos"; '
        'elif pidof dashd >/dev/null 2>&1; then echo "FW=vnish"; '
        'elif [ -d /var/avalon ] || ls /etc/*avalon* >/dev/null 2>&1 || grep -qi avalon /etc/issue 2>/dev/null; then echo "FW=stock_canaan"; '
        'elif pidof bmminer >/dev/null 2>&1; then echo "FW=stock"; '
        'else echo "FW=unknown"; fi; '
        'echo "ARCH=$(uname -m 2>/dev/null || echo unknown)"; '
        'if grep -qiE "AM33XX|AM335|BeagleBone" /proc/cpuinfo 2>/dev/null || [ -e /dev/ttyO1 ]; then echo "SOC=am335x"; '
        'elif tr "\\000" "\\n" < /proc/device-tree/compatible 2>/dev/null | grep -qi amlogic; then echo "SOC=amlogic"; '
        'elif grep -qi zynq /proc/cpuinfo 2>/dev/null; then echo "SOC=zynq"; '
        'else echo "SOC=unknown"; fi; '
        'if [ -r /proc/device-tree/model ]; then printf "DT_MODEL="; tr "\\000" "\\n" < /proc/device-tree/model 2>/dev/null | head -1; fi; '
        # Emitted LAST so it can only ever FILL an unclassified board_family,
        # never overrule the SOC= or DT_MODEL= evidence parsed above. ePIC UMC
        # OS ships this file naming its own carrier
        # ("antminer-xilinx-umcos-bms-nand" / "antminer-beagleboard-…"); it is
        # absent on their Amlogic tree, which the SOC= probe already covers.
        # Harmless on other firmwares, which simply do not have the file.
        'if [ -r /etc/hwrevision ]; then printf "HWREVISION="; head -1 /etc/hwrevision; fi'
    )

    for user, passwd in creds:
        output = await ssh_command(miner.ip, user, passwd, detect_cmd, timeout=5.0)
        if output and "FW=" in output:
            miner.credentials = (user, passwd)
            miner.ssh_credentials = (user, passwd)
            output_lower = output.lower()
            _record_platform_detection(
                miner,
                evidence=f"ssh:{user}@{miner.ip}",
                confidence="high",
                transports=["ssh"],
                capabilities=["auth-ssh"],
            )
            for line in output.strip().split("\n"):
                if line.startswith("DIRTY_EXEC_SHA256="):
                    digest = line.partition("=")[2].strip()
                    if digest in DIRTY_RC4_EXECUTABLES:
                        miner.origin_observations["/opt/dirty-os/dirty-mining-session@" + digest] = "dirtyos"
                if line == "FW_INFO_SHA256=" + AWESOME_FW_INFO_SHA256:
                    miner.origin_observations["/etc/fw-info@" + AWESOME_FW_INFO_SHA256] = "awesome"
                if line.startswith("FW="):
                    fw_str = line.split("=", 1)[1].strip()
                    fw_map = {
                        "braiinsos": FirmwareType.BRAIINSOS,
                        "dcentos": FirmwareType.DCENTOS,
                        "vnish": FirmwareType.VNISH,
                        "luxos": FirmwareType.LUXOS,
                        "stock_canaan": FirmwareType.STOCK_CANAAN,
                        "stock": FirmwareType.STOCK_BITMAIN,
                        "epic_umcos": FirmwareType.EPIC_UMCOS,
                    }
                    miner.observe_firmware("ssh", fw_map.get(fw_str, FirmwareType.UNKNOWN))
                    # Only label make=BITMAIN for Bitmain/Bitmain-firmware
                    # families. A Canaan/Avalon SSH host must not be tagged
                    # Bitmain (the SSH probe runs cgminer on Avalon too).
                    if miner.firmware == FirmwareType.STOCK_CANAAN:
                        miner.make = MinerMake.CANAAN
                    elif miner.firmware != FirmwareType.UNKNOWN:
                        miner.make = MinerMake.BITMAIN
                elif line.startswith("SOC="):
                    # Authoritative SSH SoC evidence sets board_family. Zynq is
                    # AM2 for modern S17/S19-class control boards, except
                    # S9/T9/R4-class DT_MODEL evidence is AM1. am335x is
                    # handled by the BB hint below (runs last, wins for
                    # am3-bb). Only fill when unclassified. Model-substring
                    # family guesses are not applied.
                    soc = line.split("=", 1)[1].strip().lower()
                    if miner.platform.board_family in ("", "unknown"):
                        if soc == "zynq":
                            # Generic zynq is {am1, am2}. Do not unique-pick
                            # AM2; S9/T9/R4 AM1 comes from DT_MODEL below.
                            if any(
                                token in output_lower
                                for token in (
                                    "antminer s9",
                                    "antminer t9",
                                    "antminer r4",
                                    "am1-s9",
                                )
                            ):
                                miner.platform.board_family = "am1"
                        elif soc == "amlogic":
                            miner.platform.board_family = "amlogic"
                        elif soc in ("am335x", "am335", "am33xx"):
                            miner.platform.board_family = "am3-bb"
                        elif soc in ("cv1835", "cvitek"):
                            miner.platform.board_family = "cv1835"
                        if soc and soc not in {"unknown", "none", "n/a", ""}:
                            _add_unique(miner.platform.evidence, f"ssh:soc={soc}")
                elif line.startswith("DT_MODEL="):
                    dt_model = line.split("=", 1)[1].strip()
                    if dt_model:
                        _add_unique(
                            miner.platform.evidence, f"ssh:dt_model={dt_model[:80]}"
                        )
                        if not _is_soc_label_not_sku(dt_model):
                            miner.model = dt_model
                        dt_lower = dt_model.lower()
                        if any(token in dt_lower for token in ("antminer s9", "antminer t9", "antminer r4")):
                            miner.platform.board_family = "am1"
                            if "s9" in dt_lower:
                                miner.platform.board_target = "am1-s9"
                elif line.startswith("HWREVISION="):
                    # Additive carrier evidence, never a contradiction: only
                    # fills board_family when nothing authoritative classified
                    # it. Measured byte-exact on both held ePIC releases.
                    hwrev = line.split("=", 1)[1].strip().lower()
                    if hwrev:
                        _add_unique(miner.platform.evidence, f"ssh:hwrevision={hwrev.split()[0]}")
                        if miner.platform.board_family in ("", "unknown"):
                            if "beagleboard" in hwrev or "beaglebone" in hwrev:
                                miner.platform.board_family = "am3-bb"
                            elif "antminer-xilinx" in hwrev or "xilinx-umcos" in hwrev:
                                miner.platform.board_family = "am2"
                elif miner.firmware == FirmwareType.BRAIINSOS and "=" not in line:
                    miner.firmware_version = line.strip()
                    miner.platform.firmware_variant = miner.firmware_version
            exact = set(miner.origin_observations.values()) & {"dirtyos", "awesome"}
            if exact:
                # Keep the original SSH/HTTP responses in the receipt. Two
                # distinct fork markers cannot establish one exact identity.
                miner.firmware = FirmwareType(next(iter(exact))) if len(exact) == 1 else FirmwareType.UNKNOWN
            _apply_bitmain_bb_ssh_hints(miner, output)
            _apply_amlogic_axg_ssh_hints(miner, output)
            from dcent_toolbox.core.device_capabilities import (
                apply_unique_platform_identity,
            )

            apply_unique_platform_identity(miner)
            break


def _guess_firmware(miner: Miner) -> FirmwareType:
    """Port-pattern fallback when active detection didn't identify anything.

    Returns UNKNOWN for everything that didn't positively fingerprint.
    A bare open port is NOT a miner: routers, NAS boxes, printers and IP
    cameras all listen on 80/22. The old behaviour ("http-only ==> locked
    stock Bitmain") mislabelled every web device on the LAN as an
    Antminer. Real locked stock S9s are already caught at high confidence
    by the digest-challenge probe in :func:`_detect_via_http`, so this
    fallback no longer needs to guess STOCK_BITMAIN.
    """
    return FirmwareType.UNKNOWN
