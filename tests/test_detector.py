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
    assert miner.platform.board_target == "am1-s9"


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

    miner = asyncio.run(detect_firmware(Miner(ip="203.0.113.79")))

    assert miner.firmware == FirmwareType.STOCK_BITMAIN
    assert miner.platform.board_family == "am3-bb"
    assert miner.platform.board_target == "am3-bb-s19jpro"
    assert "bb-exec-transfer" in miner.platform.capabilities
    assert "http:/cgi-bin/get_system_info.cgi:am335x" in miner.platform.evidence


def test_detect_firmware_http_s19j_xilinx4_is_am2_not_s19k(monkeypatch):
    async def _check_port(_ip: str, port: int) -> bool:
        return port == 80

    async def _http_get_json(url: str, **_kwargs):
        if url.endswith("/cgi-bin/get_system_info.cgi"):
            return {
                "minertype": "Antminer S19j Pro",
                "system_filesystem_version": "2019-06-01",
                "system_kernel_version": (
                    "Linux 4.6.0-xilinx-gff8137b-dirty #25 SMP PREEMPT "
                    "Fri Nov 23 15:30:52 CST 2018"
                ),
            }
        return None

    async def _none(*_args, **_kwargs):
        return None

    monkeypatch.setattr("dcent_toolbox.core.detector.check_port", _check_port)
    monkeypatch.setattr("dcent_toolbox.core.detector.http_get_json", _http_get_json)
    monkeypatch.setattr("dcent_toolbox.core.detector.http_get", _none)
    monkeypatch.setattr("dcent_toolbox.core.detector.get_version", _none)
    monkeypatch.setattr("dcent_toolbox.core.detector.ssh_command", _none)

    miner = asyncio.run(detect_firmware(Miner(ip="203.0.113.25")))
    assert miner.firmware == FirmwareType.STOCK_BITMAIN
    assert miner.platform.board_family == "am2"
    assert miner.platform.board_target == "am2-s19jpro-zynq"
    assert "s19k" not in miner.platform.board_target
    assert "http:/cgi-bin/get_system_info.cgi:xilinx-4" in miner.platform.evidence


def test_detect_firmware_http_s9_xilinx314_is_am1(monkeypatch):
    async def _check_port(_ip: str, port: int) -> bool:
        return port == 80

    async def _http_get_json(url: str, **_kwargs):
        if url.endswith("/cgi-bin/get_system_info.cgi"):
            return {
                "minertype": "Antminer S9",
                "system_filesystem_version": "2017-05-16",
                "system_kernel_version": (
                    "Linux 3.14.0-xilinx-ge8a2f71-dirty #82 SMP PREEMPT "
                    "Tue May 16 19:49:53 CST 2017"
                ),
            }
        return None

    async def _none(*_args, **_kwargs):
        return None

    monkeypatch.setattr("dcent_toolbox.core.detector.check_port", _check_port)
    monkeypatch.setattr("dcent_toolbox.core.detector.http_get_json", _http_get_json)
    monkeypatch.setattr("dcent_toolbox.core.detector.http_get", _none)
    monkeypatch.setattr("dcent_toolbox.core.detector.get_version", _none)
    monkeypatch.setattr("dcent_toolbox.core.detector.ssh_command", _none)

    miner = asyncio.run(detect_firmware(Miner(ip="203.0.113.36")))
    assert miner.platform.board_family == "am1"
    assert miner.platform.board_target == "am1-s9"
    assert "http:/cgi-bin/get_system_info.cgi:xilinx-3.14" in miner.platform.evidence


def test_sku_from_devdetails_live_s19k_shape():
    from dcent_toolbox.core.detector import sku_from_devdetails_payload

    payload = {
        "DEVDETAILS": [
            {"Model": "Antminer S19k Pro", "Chips": 77, "ID": 2},
            {"Model": "Antminer S19k Pro", "Chips": 77, "ID": 3},
        ]
    }
    assert sku_from_devdetails_payload(payload) == "Antminer S19k Pro"
    mixed = {
        "DEVDETAILS": [
            {"Model": "Antminer S19k Pro"},
            {"Model": "Antminer S21"},
        ]
    }
    assert sku_from_devdetails_payload(mixed) == ""
    assert sku_from_devdetails_payload({"DEVDETAILS": [{"Model": "Amlogic"}]}) == ""


def test_detect_braiins_dt_amlogic_recovers_s19k_from_devdetails(monkeypatch):
    """Live lab unit: DT_MODEL=Amlogic must not wipe SKU; 4028 Model wins."""

    async def _check_port(_ip: str, port: int) -> bool:
        return port in (22, 80, 4028)

    async def _none(*_args, **_kwargs):
        return None

    async def _ssh_command(*_args, **_kwargs):
        return "\n".join([
            "FW=braiinsos",
            "2026-02-13-0-db69f9bc-26.01-plus",
            "ARCH=aarch64",
            "SOC=amlogic",
            "DT_MODEL=Amlogic",
        ])

    async def _cgminer(ip, command, parameter=None, port=4028, timeout=5.0):
        if command == "devdetails":
            return {
                "DEVDETAILS": [
                    {"Model": "Antminer S19k Pro", "Chips": 77, "ID": 2},
                    {"Model": "Antminer S19k Pro", "Chips": 77, "ID": 3},
                ]
            }
        return {"VERSION": [{"BOSer": "boser-buildroot 0.1.0-db69f9bc"}]}

    monkeypatch.setattr("dcent_toolbox.core.detector._btminer_get_version", _none)
    monkeypatch.setattr("dcent_toolbox.core.detector.check_port", _check_port)
    monkeypatch.setattr("dcent_toolbox.core.detector.http_get_json", _none)
    monkeypatch.setattr("dcent_toolbox.core.detector.http_get", _none)
    monkeypatch.setattr("dcent_toolbox.core.detector.get_version", _none)
    monkeypatch.setattr("dcent_toolbox.core.detector.ssh_command", _ssh_command)
    monkeypatch.setattr("dcent_toolbox.core.detector.cgminer_command", _cgminer)

    miner = asyncio.run(detect_firmware(Miner(ip="192.0.2.88")))
    assert miner.firmware == FirmwareType.BRAIINSOS
    assert miner.model == "Antminer S19k Pro"
    assert miner.platform.board_family == "amlogic"
    assert miner.platform.board_target == "amlogic-s19k"
    assert "s21" not in miner.platform.board_target
    assert any(e.startswith("ssh:dt_model=Amlogic") for e in miner.platform.evidence)
    assert any("devdetails:model=Antminer S19k Pro" in e for e in miner.platform.evidence)


def test_detect_firmware_http_s19k_generic_xilinx_is_not_am2(monkeypatch):
    async def _check_port(_ip: str, port: int) -> bool:
        return port == 80

    async def _http_get_json(url: str, **_kwargs):
        if url.endswith("/cgi-bin/get_system_info.cgi"):
            return {
                "minertype": "Antminer S19k Pro",
                "system_kernel_version": "Linux xilinx",
            }
        return None

    async def _none(*_args, **_kwargs):
        return None

    monkeypatch.setattr("dcent_toolbox.core.detector.check_port", _check_port)
    monkeypatch.setattr("dcent_toolbox.core.detector.http_get_json", _http_get_json)
    monkeypatch.setattr("dcent_toolbox.core.detector.http_get", _none)
    monkeypatch.setattr("dcent_toolbox.core.detector.get_version", _none)
    monkeypatch.setattr("dcent_toolbox.core.detector.ssh_command", _none)

    miner = asyncio.run(detect_firmware(Miner(ip="203.0.113.78")))
    assert miner.platform.board_target == ""
    assert miner.platform.board_family in ("", "unknown")
    assert "s21" not in miner.platform.board_target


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

    miner = asyncio.run(detect_firmware(Miner(ip="203.0.113.100")))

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

    miner = Miner(ip="203.0.113.79")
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

    monkeypatch.setattr("dcent_toolbox.core.detector.cgminer_command", _none_factory())
    monkeypatch.setattr("dcent_toolbox.core.detector.check_port", _check_port)
    monkeypatch.setattr("dcent_toolbox.core.detector.http_get_json", _none_factory())
    monkeypatch.setattr("dcent_toolbox.core.detector.http_get", _none_factory())
    monkeypatch.setattr("dcent_toolbox.core.detector.get_version", _version)
    monkeypatch.setattr("dcent_toolbox.core.detector.ssh_command", _none_factory())

    miner = asyncio.run(detect_firmware(Miner(ip="192.0.2.92")))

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

    miner = asyncio.run(detect_firmware(Miner(ip="203.0.113.135")))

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

    monkeypatch.setattr("dcent_toolbox.backends.whatsminer_v3.probe_v3_device_info", _none_factory())
    monkeypatch.setattr("dcent_toolbox.core.detector.check_port", _check_port)
    monkeypatch.setattr("dcent_toolbox.core.detector.http_get_json", _none_factory())
    monkeypatch.setattr("dcent_toolbox.core.detector.http_get", _none_factory())
    monkeypatch.setattr("dcent_toolbox.core.detector.get_version", _none_factory())
    monkeypatch.setattr("dcent_toolbox.core.detector._btminer_get_version", _btminer)
    monkeypatch.setattr("dcent_toolbox.core.detector.ssh_command", _none_factory())

    miner = asyncio.run(detect_firmware(Miner(ip="192.0.2.97")))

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


# ---------------------------------------------------------------------------
# ePIC UMC OS — DETECT_ONLY (hardware-enablement campaign rank 6)
# ---------------------------------------------------------------------------
#
# Fingerprints below are measured byte-exact from the held corpus at
# research/extractions/epic-umcos/{v1.20.4,v1.22.0}/fs-{xilinx,
# beagleboard,amlogic}/etc/. `/etc/issue` is 26 bytes,
# "ASIC RESISTANCE IS FUTILE\n", identical on all three carriers in both
# releases, and matches ZERO files in every other held firmware tree
# (vnish-firmware, antminer-stock, am3-bb-luxos-79, s19j, s21 all measured 0).
# `/etc/hwrevision` is present on the Xilinx (65 B) and BeagleBoard (75 B)
# trees and ABSENT on Amlogic.


def _epic_ssh_env(monkeypatch, ssh_output: str):
    async def _check_port(_ip: str, port: int) -> bool:
        return port == 22

    async def _none(*_args, **_kwargs):
        return None

    async def _ssh_command(*_args, **_kwargs):
        return ssh_output

    monkeypatch.setattr("dcent_toolbox.core.detector.check_port", _check_port)
    monkeypatch.setattr("dcent_toolbox.core.detector.http_get_json", _none)
    monkeypatch.setattr("dcent_toolbox.core.detector.http_get", _none)
    monkeypatch.setattr("dcent_toolbox.core.detector.get_version", _none)
    monkeypatch.setattr("dcent_toolbox.core.detector.ssh_command", _ssh_command)


def test_detect_firmware_ssh_identifies_epic_umcos_on_xilinx(monkeypatch):
    """An ePIC Xilinx unit is IDENTIFIED, not left UNKNOWN."""
    _epic_ssh_env(monkeypatch, "\n".join([
        "FW=epic_umcos",
        "ARCH=armv7l",
        "SOC=zynq",
        "HWREVISION=antminer-xilinx-umcos-bms-nand antminer-xilinx-umcos-bms-nand-r1",
    ]))

    miner = asyncio.run(detect_firmware(Miner(ip="192.168.1.70")))

    assert miner.firmware == FirmwareType.EPIC_UMCOS
    # ePIC ships on Bitmain control boards; their own hwrevision says
    # "antminer-…".
    assert miner.make == MinerMake.BITMAIN
    assert miner.platform.board_family == "am2"
    assert "ssh:hwrevision=antminer-xilinx-umcos-bms-nand" in miner.platform.evidence


def test_detect_firmware_ssh_identifies_epic_umcos_on_beagleboard(monkeypatch):
    _epic_ssh_env(monkeypatch, "\n".join([
        "FW=epic_umcos",
        "ARCH=armv7l",
        "SOC=am335x",
        "HWREVISION=antminer-beagleboard-umcos-bms-nand antminer-beagleboard-umcos-bms-nand-r1",
    ]))

    miner = asyncio.run(detect_firmware(Miner(ip="192.168.1.71")))

    assert miner.firmware == FirmwareType.EPIC_UMCOS
    assert miner.platform.board_family == "am3-bb"


def test_detect_firmware_epic_umcos_amlogic_has_no_hwrevision_line(monkeypatch):
    """Their Amlogic tree ships no /etc/hwrevision — the SoC probe carries it."""
    _epic_ssh_env(monkeypatch, "\n".join([
        "FW=epic_umcos",
        "ARCH=aarch64",
        "SOC=amlogic",
    ]))

    miner = asyncio.run(detect_firmware(Miner(ip="192.168.1.72")))

    assert miner.firmware == FirmwareType.EPIC_UMCOS
    assert miner.platform.board_family == "amlogic"
    assert not any(e.startswith("ssh:hwrevision=") for e in miner.platform.evidence)


def test_hwrevision_never_overrules_authoritative_soc_evidence(monkeypatch):
    """HWREVISION is additive evidence that may only FILL, never contradict.

    A unit whose DT_MODEL proves an S9 (am1) must stay am1 even if an
    hwrevision string names a different carrier. Mutation guard: dropping the
    ``board_family in ("", "unknown")`` condition fails this.
    """
    _epic_ssh_env(monkeypatch, "\n".join([
        "FW=epic_umcos",
        "SOC=zynq",
        "DT_MODEL=Antminer S9",
        "HWREVISION=antminer-beagleboard-umcos-bms-nand",
    ]))

    miner = asyncio.run(detect_firmware(Miner(ip="192.168.1.73")))

    assert miner.platform.board_family == "am1"


def test_detect_s19k_ssh_amlogic_writes_catalog_id_not_s21(monkeypatch):
    _epic_ssh_env(monkeypatch, "\n".join([
        "FW=stock",
        "ARCH=aarch64",
        "SOC=amlogic",
    ]))
    miner = asyncio.run(detect_firmware(Miner(
        ip="203.0.113.78",
        model="Antminer S19k Pro",
    )))
    assert miner.platform.board_family == "amlogic"
    assert miner.platform.board_target == "amlogic-s19k"
    assert "s21" not in miner.platform.board_target
    assert "ssh:soc=amlogic" in miner.platform.evidence


def test_detect_s19j_ssh_generic_zynq_is_not_am2(monkeypatch):
    _epic_ssh_env(monkeypatch, "\n".join([
        "FW=stock",
        "ARCH=armv7l",
        "SOC=zynq",
    ]))
    miner = asyncio.run(detect_firmware(Miner(
        ip="203.0.113.25",
        model="Antminer S19j Pro",
    )))
    assert miner.platform.board_target == ""
    assert miner.platform.board_family in ("", "unknown")
    assert "ssh:soc=zynq" in miner.platform.evidence


def test_epic_umcos_is_detect_only_and_has_no_install_route():
    """LOAD-BEARING (campaign amendment B-3).

    Detection must never confer install authority. ePIC's NAND geometry is
    their own — a RAM initramfs FIT on Xilinx, one rewritten region, no A/B —
    and no ePIC unit's /proc/mtd has ever been read, so a migration route is a
    brick vector. Install authority comes from the explicit
    ``iter_install_support_facts()`` allowlist keyed on ``source_firmware``;
    with no fact for this value the planner has no route and refuses.

    If someone adds an ePIC install fact, this test fails and they must come
    read the reasoning first.
    """
    from dcent_toolbox.core.installer import iter_install_support_facts

    epic_facts = [
        fact for fact in iter_install_support_facts()
        if fact.source_firmware == FirmwareType.EPIC_UMCOS.value
    ]
    assert epic_facts == [], (
        "ePIC UMC OS is DETECT_ONLY: no install support fact may exist until a "
        "real /proc/mtd partition map has been read off a live ePIC unit"
    )


def test_epic_umcos_has_a_distinct_platform_family_label():
    """It must not collapse into 'unknown' or borrow another vendor's label."""
    from dcent_toolbox.core.miner import platform_family_for_firmware

    family = platform_family_for_firmware(FirmwareType.EPIC_UMCOS)
    assert family == "epic-umcos"
    for other in (
        FirmwareType.VNISH,
        FirmwareType.BRAIINSOS,
        FirmwareType.LUXOS,
        FirmwareType.STOCK_BITMAIN,
        FirmwareType.UNKNOWN,
    ):
        assert platform_family_for_firmware(other) != family
