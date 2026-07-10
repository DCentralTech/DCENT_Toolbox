"""Tests for detector metadata and detect-focused output."""

import asyncio
import io

from rich.console import Console

from dcent_toolbox.cli.output import format_detect_csv, format_detect_table
from dcent_toolbox.core.detector import detect_firmware
from dcent_toolbox.core.miner import FirmwareType, Miner, MinerMake


class FakeResponse:
    def __init__(self, status_code: int = 200, text: str = "", headers: dict | None = None):
        self.status_code = status_code
        self.text = text
        self.headers = headers or {}


def test_http_only_host_with_no_miner_signal_stays_unconfirmed(monkeypatch):
    """A host with only port 80 open and NO miner signature must NOT be
    classified as a miner.

    Regression pin for the operator-reported false positive: routers / NAS
    / printers listen on 80 and were being mislabelled as "locked stock
    Bitmain". The fix makes the port-pattern fallback return UNKNOWN; only
    a positive fingerprint sets ``confirmed_miner``.
    """
    async def _check_port(_ip: str, port: int) -> bool:
        return port == 80

    async def _none(*_args, **_kwargs):
        return None

    monkeypatch.setattr("dcent_toolbox.core.detector.check_port", _check_port)
    monkeypatch.setattr("dcent_toolbox.core.detector.http_get_json", _none)
    monkeypatch.setattr("dcent_toolbox.core.detector.http_get", _none)
    monkeypatch.setattr("dcent_toolbox.core.detector.get_version", _none)
    monkeypatch.setattr("dcent_toolbox.core.detector.ssh_command", _none)

    miner = asyncio.run(detect_firmware(Miner(ip="192.168.1.50")))

    assert miner.firmware == FirmwareType.UNKNOWN
    assert miner.confirmed_miner is False


def test_detect_firmware_api_populates_version_and_board_target(monkeypatch):
    async def _check_port(_ip: str, port: int) -> bool:
        return port == 4028

    async def _none(*_args, **_kwargs):
        return None

    async def _version(_ip: str):
        return {"VERSION": [{"BMMiner": "2.1.0", "Type": "Antminer S9"}]}

    monkeypatch.setattr("dcent_toolbox.core.detector.check_port", _check_port)
    monkeypatch.setattr("dcent_toolbox.core.detector.http_get_json", _none)
    monkeypatch.setattr("dcent_toolbox.core.detector.http_get", _none)
    monkeypatch.setattr("dcent_toolbox.core.detector.get_version", _version)
    monkeypatch.setattr("dcent_toolbox.core.detector.ssh_command", _none)

    miner = asyncio.run(detect_firmware(Miner(ip="192.168.1.60")))

    assert miner.firmware == FirmwareType.STOCK_BITMAIN
    assert miner.firmware_version == "2.1.0"
    assert miner.platform.firmware_variant == "2.1.0"
    assert miner.platform.board_family == "am1"
    assert miner.platform.board_target == "Antminer S9"


def test_detect_firmware_http_identifies_stock_bitmain_beaglebone(monkeypatch):
    async def _check_port(_ip: str, port: int) -> bool:
        return port == 80

    async def _http_get_json(url: str, **_kwargs):
        if url.endswith("/cgi-bin/get_system_info.cgi"):
            return {
                "minertype": "Antminer S19j Pro",
                "system_filesystem_version": "Dec 26 2022",
                "system_kernel_version": "Linux 3.8.13+ #36 SMP armv7l GNU/Linux am33xx",
            }
        return None

    async def _none(*_args, **_kwargs):
        return None

    monkeypatch.setattr("dcent_toolbox.core.detector.check_port", _check_port)
    monkeypatch.setattr("dcent_toolbox.core.detector.http_get_json", _http_get_json)
    monkeypatch.setattr("dcent_toolbox.core.detector.http_get", _none)
    monkeypatch.setattr("dcent_toolbox.core.detector.get_version", _none)
    monkeypatch.setattr("dcent_toolbox.core.detector.ssh_command", _none)

    miner = asyncio.run(detect_firmware(Miner(ip="192.168.1.79")))

    assert miner.firmware == FirmwareType.STOCK_BITMAIN
    assert miner.platform.board_family == "am3-bb"
    assert miner.platform.board_target == "am3-bb-s19jpro"
    assert "bb-exec-transfer" in miner.platform.capabilities
    assert "http:/cgi-bin/get_system_info.cgi:am335x" in miner.platform.evidence


def test_detect_firmware_http_classifies_dcentos_axeos_compat_info(monkeypatch):
    """A DCENT_OS unit exposes an AxeOS-compatible /api/system/info.

    BUG 12: DCENT_OS (dcentrald) serves ASICModel + axeOSVersion + version on
    /api/system/info for pyasic / ESP-Miner ecosystem compatibility, so it
    collides with the BitAxe/AxeOS fingerprint. The detector must classify it
    as DCENTOS (not BITAXE) via DCENT_OS-only markers (firmware=="DCENTos",
    dcentSwarm, deviceModel=="Antminer"). Regression pin for the live S9 at
    .100 that mis-routed a 23 MB sysupgrade to the 3 MB BitAxe OTA path.
    """
    async def _check_port(_ip: str, port: int) -> bool:
        return port == 80

    async def _http_get_json(url: str, **_kwargs):
        # The stock-Bitmain CGI digest path returns nothing for DCENT_OS.
        if url.endswith("/cgi-bin/get_system_info.cgi"):
            return None
        if url.endswith("/api/system/info"):
            # Real dcentrald rest.rs::get_system_info shape.
            return {
                "firmware": "DCENTos",
                "version": "0.5.0",
                "model": "Antminer (BM1387)",
                "deviceModel": "Antminer S9",
                "ASICModel": "BM1387",
                "axeOSVersion": "0.5.0",
                "api_version": "1.0.0",
                "boardVersion": "9",
                "hostname": "dcentos-s9",
                "mac": "aa:bb:cc:dd:ee:ff",
                "dcentSwarm": {"color": "gray", "members": []},
            }
        return None

    async def _none(*_args, **_kwargs):
        return None

    monkeypatch.setattr("dcent_toolbox.core.detector.check_port", _check_port)
    monkeypatch.setattr("dcent_toolbox.core.detector.http_get_json", _http_get_json)
    monkeypatch.setattr("dcent_toolbox.core.detector.http_get", _none)
    monkeypatch.setattr("dcent_toolbox.core.detector.get_version", _none)
    monkeypatch.setattr("dcent_toolbox.core.detector.ssh_command", _none)

    miner = asyncio.run(detect_firmware(Miner(ip="192.168.1.100")))

    assert miner.firmware == FirmwareType.DCENTOS
    assert miner.firmware != FirmwareType.BITAXE
    assert miner.make == MinerMake.BITMAIN
    assert miner.firmware_version == "0.5.0"
    assert miner.hostname == "dcentos-s9"
    assert "http:/api/system/info:dcentos" in miner.platform.evidence


def test_detect_firmware_ssh_identifies_luxos_s19jpro_beaglebone(monkeypatch):
    async def _check_port(_ip: str, port: int) -> bool:
        return port == 22

    async def _none(*_args, **_kwargs):
        return None

    async def _ssh_command(*_args, **_kwargs):
        return "\n".join([
            "FW=luxos",
            "ARCH=armv7l",
            "SOC=am335x",
            "DT_MODEL=BeagleBone_Black_v2.1 on S19J_IO_BOARD_V2_0",
        ])

    monkeypatch.setattr("dcent_toolbox.core.detector.check_port", _check_port)
    monkeypatch.setattr("dcent_toolbox.core.detector.http_get_json", _none)
    monkeypatch.setattr("dcent_toolbox.core.detector.http_get", _none)
    monkeypatch.setattr("dcent_toolbox.core.detector.get_version", _none)
    monkeypatch.setattr("dcent_toolbox.core.detector.ssh_command", _ssh_command)

    miner = Miner(ip="192.168.1.79")
    miner.model = "Antminer S19j Pro"
    miner = asyncio.run(detect_firmware(miner))

    assert miner.firmware == FirmwareType.LUXOS
    assert miner.platform.board_family == "am3-bb"
    assert miner.platform.board_target == "am3-bb-s19jpro"
    assert "bb-exec-transfer" in miner.platform.capabilities
    assert "ssh:am335x" in miner.platform.evidence


def test_detect_firmware_merges_ssh_evidence_after_http_detection(monkeypatch):
    async def _check_port(_ip: str, port: int) -> bool:
        return port in (80, 22)

    async def _http_get_json(url: str, **_kwargs):
        if url.endswith("/cgi-bin/get_system_info.cgi"):
            return {"minertype": "Antminer S9", "system_filesystem_version": "http-fw"}
        return None

    async def _http_get(*_args, **_kwargs):
        return None

    async def _api_version(*_args, **_kwargs):
        return None

    async def _ssh_command(*_args, **_kwargs):
        return "FW=stock\n"

    monkeypatch.setattr("dcent_toolbox.core.detector.check_port", _check_port)
    monkeypatch.setattr("dcent_toolbox.core.detector.http_get_json", _http_get_json)
    monkeypatch.setattr("dcent_toolbox.core.detector.http_get", _http_get)
    monkeypatch.setattr("dcent_toolbox.core.detector.get_version", _api_version)
    monkeypatch.setattr("dcent_toolbox.core.detector.ssh_command", _ssh_command)

    miner = asyncio.run(detect_firmware(Miner(ip="192.168.1.61")))

    assert "auth-ssh" in miner.platform.capabilities
    assert any(evidence.startswith("ssh:") for evidence in miner.platform.evidence)


def test_stock_bitmain_digest_challenge_beats_loose_root_vnish_marker(monkeypatch):
    async def _check_port(_ip: str, port: int) -> bool:
        return port == 80

    async def _http_get_json(*_args, **_kwargs):
        return None

    async def _http_get(url: str, **_kwargs):
        if url.endswith("/cgi-bin/get_system_info.cgi"):
            return FakeResponse(
                status_code=401,
                headers={
                    "www-authenticate": 'Digest realm="antMiner Configuration"',
                    "server": "lighttpd/1.4.32",
                },
            )
        if url.endswith("/"):
            return FakeResponse(status_code=200, text="legacy page with vnish string")
        return None

    async def _none(*_args, **_kwargs):
        return None

    monkeypatch.setattr("dcent_toolbox.core.detector.check_port", _check_port)
    monkeypatch.setattr("dcent_toolbox.core.detector.http_get_json", _http_get_json)
    monkeypatch.setattr("dcent_toolbox.core.detector.http_get", _http_get)
    monkeypatch.setattr("dcent_toolbox.core.detector.get_version", _none)
    monkeypatch.setattr("dcent_toolbox.core.detector.ssh_command", _none)

    miner = asyncio.run(detect_firmware(Miner(ip="192.168.1.62")))

    assert miner.firmware == FirmwareType.STOCK_BITMAIN
    assert miner.platform.detection_confidence == "high"
    assert "http:/cgi-bin/get_system_info.cgi:digest-challenge" in miner.platform.evidence


def test_vnish_api_info_detects_before_root_fallback(monkeypatch):
    async def _check_port(_ip: str, port: int) -> bool:
        return port == 80

    async def _http_get_json(url: str, **_kwargs):
        if url.endswith("/api/v1/info"):
            return {"fw_name": "Vnish", "fw_version": "1.2.3"}
        return None

    async def _http_get(*_args, **_kwargs):
        return None

    async def _none(*_args, **_kwargs):
        return None

    monkeypatch.setattr("dcent_toolbox.core.detector.check_port", _check_port)
    monkeypatch.setattr("dcent_toolbox.core.detector.http_get_json", _http_get_json)
    monkeypatch.setattr("dcent_toolbox.core.detector.http_get", _http_get)
    monkeypatch.setattr("dcent_toolbox.core.detector.get_version", _none)
    monkeypatch.setattr("dcent_toolbox.core.detector.ssh_command", _none)

    miner = asyncio.run(detect_firmware(Miner(ip="192.168.1.63")))

    assert miner.firmware == FirmwareType.VNISH
    assert miner.firmware_version == "1.2.3"
    assert "http:/api/v1/info" in miner.platform.evidence


def test_format_detect_csv_includes_platform_fields():
    miner = Miner(
        ip="192.168.1.70",
        make=MinerMake.BITMAIN,
        model="Antminer S9",
        firmware=FirmwareType.STOCK_BITMAIN,
        firmware_version="1.2.3",
        ports_open=[80, 4028],
    )
    miner.platform.board_family = "am1"
    miner.platform.board_target = "am1-s9"
    miner.platform.detection_confidence = "high"
    miner.platform.transports = ["http-cgi", "cgminer-rpc"]
    miner.platform.capabilities = ["detect", "auth-http"]
    miner.platform.evidence = ["http:/cgi-bin/get_system_info.cgi"]

    csv_text = format_detect_csv([miner])

    assert "detection_confidence" in csv_text
    assert "board_family" in csv_text
    assert "http-cgi;cgminer-rpc" in csv_text
    assert "http:/cgi-bin/get_system_info.cgi" in csv_text


# ---------------------------------------------------------------------------
# Multi-vendor detection — Avalon/Canaan + WhatsMiner branches and the
# no-false-Bitmain invariant (synthesis PB-7).
# ---------------------------------------------------------------------------


def _none_factory():
    async def _none(*_args, **_kwargs):
        return None
    return _none


def test_detect_avalon_via_api_sets_canaan_not_bitmain(monkeypatch):
    """A 4028 responder whose VERSION PROD is 'AvalonMiner ...' must be
    classified make=CANAAN / firmware=STOCK_CANAAN — never Bitmain."""
    async def _check_port(_ip: str, port: int) -> bool:
        return port == 4028

    async def _version(_ip: str, **_kwargs):
        return {"VERSION": [{"PROD": "AvalonMiner 1246", "CGMiner": "4.11.1", "MODEL": "1246"}]}

    monkeypatch.setattr("dcent_toolbox.core.detector.check_port", _check_port)
    monkeypatch.setattr("dcent_toolbox.core.detector.http_get_json", _none_factory())
    monkeypatch.setattr("dcent_toolbox.core.detector.http_get", _none_factory())
    monkeypatch.setattr("dcent_toolbox.core.detector.get_version", _version)
    monkeypatch.setattr("dcent_toolbox.core.detector.ssh_command", _none_factory())

    miner = asyncio.run(detect_firmware(Miner(ip="192.168.1.90")))

    assert miner.firmware == FirmwareType.STOCK_CANAAN
    assert miner.make == MinerMake.CANAAN
    assert miner.make != MinerMake.BITMAIN
    assert miner.confirmed_miner is True
    assert "api:VERSION-AvalonMiner" in miner.platform.evidence


def test_detect_bitmain_via_api_only_on_positive_signal(monkeypatch):
    """A genuine Bitmain BMMiner reply still sets make=BITMAIN."""
    async def _check_port(_ip: str, port: int) -> bool:
        return port == 4028

    async def _version(_ip: str, **_kwargs):
        return {"VERSION": [{"BMMiner": "2.1.0", "Type": "Antminer S19j Pro"}]}

    monkeypatch.setattr("dcent_toolbox.core.detector.check_port", _check_port)
    monkeypatch.setattr("dcent_toolbox.core.detector.http_get_json", _none_factory())
    monkeypatch.setattr("dcent_toolbox.core.detector.http_get", _none_factory())
    monkeypatch.setattr("dcent_toolbox.core.detector.get_version", _version)
    monkeypatch.setattr("dcent_toolbox.core.detector.ssh_command", _none_factory())

    miner = asyncio.run(detect_firmware(Miner(ip="192.168.1.91")))

    assert miner.firmware == FirmwareType.STOCK_BITMAIN
    assert miner.make == MinerMake.BITMAIN


def test_detect_bare_cgminer_does_not_force_bitmain_make(monkeypatch):
    """A bare CGMiner responder with NO Bitmain/Avalon signal (e.g. a
    LuxOS/BraiinsOS/clone box answering only `version`) must NOT be labeled
    make=BITMAIN. The make stays UNKNOWN for the authenticated probe to pin."""
    async def _check_port(_ip: str, port: int) -> bool:
        return port == 4028

    async def _version(_ip: str, **_kwargs):
        return {"VERSION": [{"CGMiner": "4.11.1", "API": "3.7"}]}

    monkeypatch.setattr("dcent_toolbox.core.detector.check_port", _check_port)
    monkeypatch.setattr("dcent_toolbox.core.detector.http_get_json", _none_factory())
    monkeypatch.setattr("dcent_toolbox.core.detector.http_get", _none_factory())
    monkeypatch.setattr("dcent_toolbox.core.detector.get_version", _version)
    monkeypatch.setattr("dcent_toolbox.core.detector.ssh_command", _none_factory())

    miner = asyncio.run(detect_firmware(Miner(ip="192.168.1.92")))

    # Confirmed mining API, but the make is NOT falsely set to Bitmain.
    assert miner.confirmed_miner is True
    assert miner.make != MinerMake.BITMAIN
    assert miner.make == MinerMake.UNKNOWN


def test_detect_whatsminer_via_btminer_get_version(monkeypatch):
    """A host that answers the BTMiner {"cmd":"get_version"} shape (and NOT
    the CGMiner shape) is classified make=MICROBT / firmware=STOCK_WHATSMINER."""
    async def _check_port(_ip: str, port: int) -> bool:
        return port == 4028

    async def _btminer(_ip: str, timeout: float = 5.0):
        return {
            "STATUS": "S",
            "Msg": {
                "api_ver": "2.0.4",
                "fw_ver": "20220906.22.REL",
                "model": "M60S",
                "platform": "H6",
            },
        }

    monkeypatch.setattr("dcent_toolbox.core.detector.check_port", _check_port)
    monkeypatch.setattr("dcent_toolbox.core.detector.http_get_json", _none_factory())
    monkeypatch.setattr("dcent_toolbox.core.detector.http_get", _none_factory())
    monkeypatch.setattr("dcent_toolbox.core.detector.get_version", _none_factory())
    monkeypatch.setattr("dcent_toolbox.core.detector._btminer_get_version", _btminer)
    monkeypatch.setattr("dcent_toolbox.core.detector.ssh_command", _none_factory())

    miner = asyncio.run(detect_firmware(Miner(ip="192.168.1.93")))

    assert miner.firmware == FirmwareType.STOCK_WHATSMINER
    assert miner.make == MinerMake.MICROBT
    assert miner.make != MinerMake.BITMAIN
    assert miner.model == "M60S"
    assert miner.firmware_version == "20220906.22.REL"
    assert "api:btminer-get_version" in miner.platform.evidence


def test_detect_whatsminer_via_http_root_page(monkeypatch):
    async def _check_port(_ip: str, port: int) -> bool:
        return port == 80

    async def _http_get(url: str, **_kwargs):
        if url.endswith("/"):
            return FakeResponse(status_code=200, text="<title>WhatsMiner Dashboard</title>")
        return None

    monkeypatch.setattr("dcent_toolbox.core.detector.check_port", _check_port)
    monkeypatch.setattr("dcent_toolbox.core.detector.http_get_json", _none_factory())
    monkeypatch.setattr("dcent_toolbox.core.detector.http_get", _http_get)
    monkeypatch.setattr("dcent_toolbox.core.detector.get_version", _none_factory())
    monkeypatch.setattr("dcent_toolbox.core.detector.ssh_command", _none_factory())

    miner = asyncio.run(detect_firmware(Miner(ip="192.168.1.94")))

    assert miner.firmware == FirmwareType.STOCK_WHATSMINER
    assert miner.make == MinerMake.MICROBT


def test_detect_avalon_via_http_root_page(monkeypatch):
    async def _check_port(_ip: str, port: int) -> bool:
        return port == 80

    async def _http_get(url: str, **_kwargs):
        if url.endswith("/"):
            return FakeResponse(status_code=200, text="<title>AvalonMiner Control Panel</title>")
        return None

    monkeypatch.setattr("dcent_toolbox.core.detector.check_port", _check_port)
    monkeypatch.setattr("dcent_toolbox.core.detector.http_get_json", _none_factory())
    monkeypatch.setattr("dcent_toolbox.core.detector.http_get", _http_get)
    monkeypatch.setattr("dcent_toolbox.core.detector.get_version", _none_factory())
    monkeypatch.setattr("dcent_toolbox.core.detector.ssh_command", _none_factory())

    miner = asyncio.run(detect_firmware(Miner(ip="192.168.1.95")))

    assert miner.firmware == FirmwareType.STOCK_CANAAN
    assert miner.make == MinerMake.CANAAN
    assert miner.make != MinerMake.BITMAIN


def test_detect_avalon_via_ssh(monkeypatch):
    async def _check_port(_ip: str, port: int) -> bool:
        return port == 22

    async def _ssh_command(*_args, **_kwargs):
        return "\n".join(["FW=stock_canaan", "ARCH=aarch64", "SOC=unknown"])

    monkeypatch.setattr("dcent_toolbox.core.detector.check_port", _check_port)
    monkeypatch.setattr("dcent_toolbox.core.detector.http_get_json", _none_factory())
    monkeypatch.setattr("dcent_toolbox.core.detector.http_get", _none_factory())
    monkeypatch.setattr("dcent_toolbox.core.detector.get_version", _none_factory())
    monkeypatch.setattr("dcent_toolbox.core.detector.ssh_command", _ssh_command)

    miner = asyncio.run(detect_firmware(Miner(ip="192.168.1.96")))

    assert miner.firmware == FirmwareType.STOCK_CANAAN
    assert miner.make == MinerMake.CANAAN
    assert miner.make != MinerMake.BITMAIN


def test_detect_braiinsos_s9_zynq_dt_model_is_am1(monkeypatch):
    async def _check_port(_ip: str, port: int) -> bool:
        return port == 22

    async def _ssh_command(*_args, **_kwargs):
        return "\n".join([
            "FW=braiinsos",
            "2022-09-27-0-26ba61b9-22.08.1-plus",
            "ARCH=armv7l",
            "SOC=zynq",
            "DT_MODEL=AntMiner S9 Miner Control Board",
        ])

    monkeypatch.setattr("dcent_toolbox.core.detector.check_port", _check_port)
    monkeypatch.setattr("dcent_toolbox.core.detector.http_get_json", _none_factory())
    monkeypatch.setattr("dcent_toolbox.core.detector.http_get", _none_factory())
    monkeypatch.setattr("dcent_toolbox.core.detector.get_version", _none_factory())
    monkeypatch.setattr("dcent_toolbox.core.detector.ssh_command", _ssh_command)

    miner = asyncio.run(detect_firmware(Miner(ip="192.168.1.135")))

    assert miner.firmware == FirmwareType.BRAIINSOS
    assert miner.model == "AntMiner S9 Miner Control Board"
    assert miner.firmware_version == "2022-09-27-0-26ba61b9-22.08.1-plus"
    assert miner.platform.board_family == "am1"
    assert miner.platform.board_target == "am1-s9"


def test_detect_probes_whatsminer_v3_port_4433(monkeypatch):
    """When only 4433 (WhatsMiner V3 RPC) is open, the API detector still
    runs and identifies the WhatsMiner via the BTMiner probe."""
    seen_ports = []

    async def _check_port(_ip: str, port: int) -> bool:
        seen_ports.append(port)
        return port == 4433

    async def _btminer(_ip: str, timeout: float = 5.0):
        return {"STATUS": "S", "Msg": {"fw_ver": "v3", "model": "M66S"}}

    monkeypatch.setattr("dcent_toolbox.core.detector.check_port", _check_port)
    monkeypatch.setattr("dcent_toolbox.core.detector.http_get_json", _none_factory())
    monkeypatch.setattr("dcent_toolbox.core.detector.http_get", _none_factory())
    monkeypatch.setattr("dcent_toolbox.core.detector.get_version", _none_factory())
    monkeypatch.setattr("dcent_toolbox.core.detector._btminer_get_version", _btminer)
    monkeypatch.setattr("dcent_toolbox.core.detector.ssh_command", _none_factory())

    miner = asyncio.run(detect_firmware(Miner(ip="192.168.1.97")))

    assert 4433 in seen_ports  # the new V3 port is probed
    assert 443 in seen_ports
    assert miner.firmware == FirmwareType.STOCK_WHATSMINER
    assert miner.make == MinerMake.MICROBT


def test_format_detect_table_shows_detection_columns():
    miner = Miner(
        ip="192.168.1.80",
        model="Antminer S9",
        firmware=FirmwareType.STOCK_BITMAIN,
        firmware_version="1.2.3",
    )
    miner.platform.board_family = "am1"
    miner.platform.board_target = "am1-s9"
    miner.platform.detection_confidence = "high"
    miner.platform.transports = ["http-cgi", "ssh"]

    output = io.StringIO()
    console = Console(file=output, force_terminal=False, color_system=None, width=140)
    format_detect_table([miner], console)
    rendered = output.getvalue()

    assert "Confidence" in rendered
    assert "Board/Target" in rendered
    assert "Transports" in rendered
    assert "am1/am1-s9" in rendered
