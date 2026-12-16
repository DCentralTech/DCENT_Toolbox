# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Pre-flight validation for install operations.

Gathers miner state in a single SSH round-trip and produces a list of
blockers/warnings/info findings. The install command uses this to decide
whether to proceed, warn, or abort.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

try:
    from dcent_toolbox.core.cv1835_service_route import explicit_cv_target
except ImportError:  # pragma: no cover - standalone before B5 merges
    def explicit_cv_target(_value: str) -> str:
        return ""
from dcent_toolbox.core.hardware_probe import PASSIVE_PROBE_IDENTITY, READ_AT24_HEADERS
from dcent_toolbox.core.s21_variant_identity import (
    S21_VARIANT_TARGETS,
    exact_s21_variant_target,
)


class Severity(str, Enum):
    BLOCKER = "blocker"
    WARNING = "warning"
    INFO = "info"


class DeploymentState(str, Enum):
    SAFE_TO_DEPLOY = "safe_to_deploy"
    RUNTIME_ONLY = "runtime_only"
    BLOCKED = "blocked"


@dataclass
class PreflightCheck:
    """Single pre-flight finding."""
    severity: Severity
    label: str
    detail: str = ""
    override_flag: str = ""
    override_acknowledged: bool = False


@dataclass
class MinerState:
    """Raw state gathered from a miner via SSH."""
    arch: str = ""
    kernel_version: str = ""
    hostname: str = ""
    firmware_type: str = ""  # braiinsos, vnish, stock, dcentos, luxos, epic_umcos, stock_canaan, unknown
    firmware_version: str = ""
    model: str = ""
    mac: str = ""
    hwid: str = ""
    soc: str = ""
    mtd_count: int = 0
    mtd_lines: list[str] = field(default_factory=list)
    has_ubi: bool = False
    ubi_volumes: int = 0
    ubi_volume_names: list[str] = field(default_factory=list)
    ubi_rootfs_vol_id: str = ""
    ubi_rootfs_name: str = ""
    ubi_rootfs_data_bytes: int = 0
    ubi_rootfs_usable_eb_size: int = 0
    ubi_rootfs_reserved_ebs: int = 0
    uio_count: int = 0
    tmp_free_kb: int = 0
    ram_mb: int = 0
    bad_peb_count: int = 0
    total_pebs: int = 0
    has_flash_erase: bool = False
    has_nandwrite: bool = False
    has_ubiupdatevol: bool = False
    has_ubiformat: bool = False
    has_nanddump: bool = False
    has_sha256sum: bool = False
    nand_block0_ok: bool = True
    active_firmware_slot: str = ""  # "1" or "2" or ""
    ubi_mtd_num: str = ""  # MTD number where UBI is attached
    dcentos_version: str = ""
    # --- DCENT_OS on-disk authoritative identity (2026-05-17) ---
    # When a unit is already running DCENT_OS, the authoritative identity
    # lives on the rootfs itself in /etc/dcentos/* (written at install
    # time by the package). dcentrald normally serves this over its API,
    # but if the daemon is down (e.g. first-boot crash-loop) the API is
    # unreachable while the on-disk files are still intact and TRUE. These
    # fields capture that on-disk identity so a daemon-down DCENT_OS unit
    # remains correctly identifiable for re-deploy. They are ONLY trusted
    # when this is a genuine DCENT_OS rootfs (`firmware_type == "dcentos"`
    # i.e. /etc/dcentos-version present) read over an authenticated SSH
    # session, and ONLY as a fallback — a normal model/hwid classification
    # (or a live API answer) still wins. Empty string = file absent/empty.
    origin_markers: dict[str, str] = field(default_factory=dict)
    dcentos_disk_board_target: str = ""
    dcentos_disk_board_family: str = ""
    dcentos_disk_platform: str = ""
    dcentos_disk_psu_config: str = ""
    # --- Hardware identity probes (added 2026-04-29 corruption-prevention) ---
    # New gathers query only dsPIC slots. Legacy transcripts may also
    # contain the old short reads at 0x55-0x57.
    # Maps "0xXX" → raw byte string ("0x86", "0xff", or "" if NACK/silent).
    dspic_probe: dict[str, str] = field(default_factory=dict)
    # am2 dsPIC bus-ACK status (from i2cdetect single-address scan).
    # Maps "0x20" → "ack" | "nack" | "unknown". An ALIVE dsPIC ACKs its
    # address even when the SHORT-FORM read (dspic_probe) returns 0xff —
    # that 0xff is the known short-form read-artifact, not a dead chip.
    dspic_ack: dict[str, str] = field(default_factory=dict)
    # am2 dsPIC FRAMED GET_VERSION reply bytes (i2ctransfer). First reply
    # byte is the FW byte: 0x86 = corruption/bootloader (BLOCK), 0x89/0x82/
    # 0x8a = production. Empty string = NACK / inconclusive / tool absent.
    dspic_framed: dict[str, str] = field(default_factory=dict)
    # Hex preview at 0x50/0x51/0x52 on EEPROM-equipped boards.
    eeprom_probe: dict[str, str] = field(default_factory=dict)
    # A1b-L3-1: "yes"/"no" — whether i2c userspace tools (i2cdump) were present on
    # the target. Distinguishes "EEPROM not probed (tools absent)" from
    # "probed-and-clean" so the corruption gate can't fail open silently.
    has_i2c_tools: str = ""
    # Bus where each EEPROM was successfully read.
    # Map "0x50" → "0" (am2 i2c-0) or "1" (am3-aml i2c-1).
    eeprom_bus: dict[str, str] = field(default_factory=dict)
    # Legacy vendor observation. New probes use the passive TOML model.
    bosminer_detected_model: str = ""
    # /etc/bosminer.toml model field — set when running BraiinsOS+ image.
    bosminer_toml_model: str = ""
    # Stock Bitmain web-updater proof ladder. These fields are read-only facts
    # used to distinguish "upload CGI exists" from "installer has root-grade
    # flash authority".
    stock_daemonc_link: str = ""
    stock_update_daemon_present: bool = False
    stock_update_daemon_running: bool = False
    stock_update_daemon_port_22322: bool = False
    stock_updateporc_mode: str = ""
    stock_updateporc_executable_by_user: bool = False
    # Phase v2-2A (2026-05-15) — VNish-on-Amlogic firmware-state marker.
    # Canonical detection mirrors the W15.D HAL
    # (`dcentrald-hal::platform::amlogic::vnish_state::AmlFirmwareState`):
    # BOTH `/usr/bin/cgminer` AND `/etc/init.d/S11board` must be present.
    # Either marker alone is treated as inconclusive (False) to avoid a
    # false-positive firmware-state classification, exactly as the Rust
    # `detect_at` does. This is the gate signal for the
    # `amlogic-vnish-rootfs_window_lab` install route.
    vnish_cgminer_detected: bool = False
    # Explicit negative evidence from the gather (absent on legacy transcripts).
    hardware_probe_skip: str = ""
    hardware_profile: str = ""
    eeprom_status: dict[str, str] = field(default_factory=dict)
    cv1835_child_identity: bool = False


# Original Dirty OS RC4 installer cf4ca6e3…, five per-profile hashes of
# rootfs opt/dirty-os/dirty-mining-session. B11-03, dirty-components.json.
DIRTY_RC4_EXECUTABLES = frozenset({
    "05b633888eb094828fcb310ae6bdca208811d1b901d017ee2af1491a6545bb0e",
    "117135d085c2d68f83e12893aa8fb3a48bf609c65fe3c5c44f8498f78d4e24e6",
    "4e05b62cb4cb60bd5174045f2616f2cdafb7da88946c94fc4eb42824b02cdf69",
    "c489aae127334e0f8702c304b425393d35448ed837ba22a4a0dae933e4e70211",
    "e6795798d29e8caadfc1339abfc25df4d8a0f653066edc9614e036a20a0fd997",
})
# S19k Pro AML NAND 1.2.6, /etc/fw-info declares fw_name=Awesome and
# build_name=awesome. The otherwise similar VNish RC5 metadata differs.
AWESOME_FW_INFO_SHA256 = "03c3f8267f14d9fddacd0f2cd974c8111582a75792e5941f620edf6a1fea3150"
FORK_ORIGIN_PROBE = (
    'if [ -f /etc/fw-info ] && [ ! -L /etc/fw-info ]; then '
    'echo "FW_INFO_SHA256=$(sha256sum /etc/fw-info 2>/dev/null | cut -d" " -f1)"; fi; '
    'if [ -f /opt/dirty-os/dirty-mining-session ] && [ ! -L /opt/dirty-os/dirty-mining-session ]; then '
    'echo "DIRTY_EXEC_SHA256=$(sha256sum /opt/dirty-os/dirty-mining-session 2>/dev/null | cut -d" " -f1)"; fi; '
)

# The single SSH command that gathers all state at once
GATHER_STATE_CMD = FORK_ORIGIN_PROBE + r'''
echo "KERNEL_VER=$(uname -r)"
echo "HOSTNAME=$(hostname)"
echo "ARCH=$(uname -m)"

# MAC address
MAC=$(cat /sys/class/net/eth0/address 2>/dev/null || echo "")
echo "MAC=$MAC"

# Preserve independent marker observations even when an earlier FW_TYPE branch wins.
[ ! -f /etc/bos_version ] || echo "ORIGIN_MARKER=/etc/bos_version:braiinsos"
[ ! -f /etc/anthill_version ] || echo "ORIGIN_MARKER=/etc/anthill_version:vnish"
[ ! -x /usr/bin/dashd ] || echo "ORIGIN_MARKER=/usr/bin/dashd:vnish"
[ ! -d /var/avalon ] || echo "ORIGIN_MARKER=/var/avalon:stock_canaan"

# Detect firmware
if [ -f /etc/dcentos-version ]; then
    echo "FW_TYPE=dcentos"
    echo "FW_VER=$(cat /etc/dcentos-version)"
elif [ -f /etc/bos_version ]; then
    echo "FW_TYPE=braiinsos"
    echo "FW_VER=$(cat /etc/bos_version | head -1)"
elif pidof luxminer >/dev/null 2>&1 || [ -f /config/luxminer.toml ]; then
    echo "FW_TYPE=luxos"
    echo "FW_VER=$(cat /etc/luxos_version 2>/dev/null || echo luxos)"
# ePIC UMC OS (lane C9 origin-matrix unification, 2026-10-11): the same
# corpus-partitioning markers the detector SSH probe uses
# (core/detector.py _detect_via_ssh) — /etc/issue "ASIC RESISTANCE IS
# FUTILE" (byte-identical across all three ePIC carrier rootfs trees and
# both held releases, absent from every other held firmware tree) plus the
# bms-miner daemon. READ-ONLY. Naming the origin changes NO install
# authority: no InstallSupportFact carries source_firmware=epic_umcos, so
# the planner refuses exactly as it did when this gathered FW_TYPE=unknown
# — but now the refusal names the firmware instead of "unknown".
elif grep -q "ASIC RESISTANCE IS FUTILE" /etc/issue 2>/dev/null \
    || pidof bms-miner >/dev/null 2>&1; then
    echo "FW_TYPE=epic_umcos"
    echo "FW_VER=epic-umcos"
elif pidof dashd >/dev/null 2>&1; then
    echo "FW_TYPE=vnish"
    echo "FW_VER=$(cat /etc/anthill_version 2>/dev/null || echo unknown)"
# Stock Canaan/Avalon (same markers/order as the detector probe). Must
# precede the stock branch: Avalon stock runs cgminer, which would
# otherwise mislabel a Canaan unit as stock Bitmain.
elif [ -d /var/avalon ] || ls /etc/*avalon* >/dev/null 2>&1 || grep -qi avalon /etc/issue 2>/dev/null; then
    echo "FW_TYPE=stock_canaan"
    echo "FW_VER=$(cat /etc/avalon_version 2>/dev/null || echo avalon)"
elif pidof bmminer >/dev/null 2>&1 || pidof cgminer >/dev/null 2>&1; then
    echo "FW_TYPE=stock"
    echo "FW_VER=stock"
elif [ -f /etc/anthill_version ] || [ -x /usr/bin/dashd ] || [ -x /usr/bin/monitor-ipsig ]; then
    echo "FW_TYPE=vnish"
    echo "FW_VER=$(cat /etc/anthill_version 2>/dev/null || echo unknown)"
else
    echo "FW_TYPE=unknown"
    echo "FW_VER=unknown"
fi

echo "UIO_COUNT=$(find /sys/class/uio -maxdepth 1 -name "uio*" 2>/dev/null | wc -l)"

# NAND layout
echo "MTD_COUNT=$(grep -c '^mtd' /proc/mtd 2>/dev/null || echo 0)"
grep '^mtd' /proc/mtd 2>/dev/null | while read line; do
    echo "MTD_LINE=$line"
done

# UBI
if [ -d /sys/class/ubi/ubi0 ]; then
    echo "HAS_UBI=yes"
    echo "UBI_VOLS=$(cat /sys/class/ubi/ubi0/volumes_count 2>/dev/null || echo 0)"
    echo "UBI_MTD_NUM=$(cat /sys/class/ubi/ubi0/mtd_num 2>/dev/null || echo "")"
    echo "BAD_PEBS=$(cat /sys/class/ubi/ubi0/bad_peb_count 2>/dev/null || echo 0)"
    echo "TOTAL_PEBS=$(cat /sys/class/ubi/ubi0/total_eraseblocks 2>/dev/null || echo 0)"
    for vol in /sys/class/ubi/ubi0_*; do
        if [ -d "$vol" ]; then
            vol_name="$(cat "$vol/name" 2>/dev/null)"
            echo "UBI_VOL_NAME=$vol_name"
            if [ "$vol_name" = "rootfs" ]; then
                echo "UBI_ROOTFS_VOL_ID=${vol##*_}"
                echo "UBI_ROOTFS_NAME=$vol_name"
                echo "UBI_ROOTFS_DATA_BYTES=$(cat "$vol/data_bytes" 2>/dev/null || echo 0)"
                echo "UBI_ROOTFS_USABLE_EB_SIZE=$(cat "$vol/usable_eb_size" 2>/dev/null || echo 0)"
                echo "UBI_ROOTFS_RESERVED_EBS=$(cat "$vol/reserved_ebs" 2>/dev/null || echo 0)"
            fi
        fi
    done
else
    echo "HAS_UBI=no"
fi

# Tools — include /usr/sbin in PATH for stock firmware (non-login shell misses it)
export PATH="$PATH:/usr/sbin:/sbin"
command -v flash_erase >/dev/null 2>&1 && echo "HAS_FLASH_ERASE=yes" || echo "HAS_FLASH_ERASE=no"
command -v nandwrite >/dev/null 2>&1 && echo "HAS_NANDWRITE=yes" || echo "HAS_NANDWRITE=no"
command -v ubiupdatevol >/dev/null 2>&1 && echo "HAS_UBIUPDATEVOL=yes" || echo "HAS_UBIUPDATEVOL=no"
command -v ubiformat >/dev/null 2>&1 && echo "HAS_UBIFORMAT=yes" || echo "HAS_UBIFORMAT=no"
command -v nanddump >/dev/null 2>&1 && echo "HAS_NANDDUMP=yes" || echo "HAS_NANDDUMP=no"
command -v sha256sum >/dev/null 2>&1 && echo "HAS_SHA256SUM=yes" || echo "HAS_SHA256SUM=no"

# Stock Bitmain updater authority probe. This is intentionally read-only:
# it does not start update-daemon, call daemonc, upload BMU payloads, or touch
# flash. The live stock S19j/S19K Amlogic path has a public web CGI, but the
# real flasher is /usr/sbin/updateporc.sh behind update-daemon.
if [ -e /usr/sbin/daemonc ] || [ -e /usr/sbin/update-daemon ] || [ -e /usr/sbin/updateporc.sh ]; then
    echo "STOCK_DAEMONC_LINK=$(readlink /usr/sbin/daemonc 2>/dev/null || echo "")"
    [ -x /usr/sbin/update-daemon ] && echo "STOCK_UPDATE_DAEMON_PRESENT=yes" || echo "STOCK_UPDATE_DAEMON_PRESENT=no"
    pidof update-daemon >/dev/null 2>&1 && echo "STOCK_UPDATE_DAEMON_RUNNING=yes" || echo "STOCK_UPDATE_DAEMON_RUNNING=no"
    if netstat -lnt 2>/dev/null | grep -q ':22322 '; then
        echo "STOCK_UPDATE_DAEMON_PORT_22322=yes"
    else
        echo "STOCK_UPDATE_DAEMON_PORT_22322=no"
    fi
    if [ -e /usr/sbin/updateporc.sh ]; then
        MODE=$(ls -l /usr/sbin/updateporc.sh 2>/dev/null | awk '{print $1 ":" $3 ":" $4}')
        echo "STOCK_UPDATEPORC_MODE=$MODE"
        [ -x /usr/sbin/updateporc.sh ] && echo "STOCK_UPDATEPORC_EXEC_BY_USER=yes" || echo "STOCK_UPDATEPORC_EXEC_BY_USER=no"
    fi
fi

# Space
echo "TMP_FREE_KB=$(df /tmp 2>/dev/null | tail -1 | awk '{print $4}')"
echo "RAM_MB=$(awk '/MemTotal/{print int($2/1024)}' /proc/meminfo)"

# NAND block 0 health (only test if nanddump is available)
if command -v nanddump >/dev/null 2>&1 && [ -c /dev/mtd0 ]; then
    if nanddump /dev/mtd0 -l 1 -s 0 >/dev/null 2>&1; then
        echo "NAND_BLOCK0=ok"
    elif dd if=/dev/mtd0 of=/dev/null bs=1 count=1 >/dev/null 2>&1; then
        echo "NAND_BLOCK0=ok"
    else
        echo "NAND_BLOCK0=unknown"
    fi
else
    echo "NAND_BLOCK0=unknown"
fi

# Active firmware slot (from U-Boot env if fw_printenv available)
if command -v fw_printenv >/dev/null 2>&1; then
    FW_SLOT=$(fw_printenv firmware 2>/dev/null | cut -d= -f2)
    echo "ACTIVE_SLOT=$FW_SLOT"
fi

''' + PASSIVE_PROBE_IDENTITY + r'''
if [ "$PROFILE" = s19j-zynq ]; then
    # --- Hardware identity probes (corruption-prevention preflight, 2026-04-29) ---
    # Probe the dsPIC FW byte. fw=0x86 requires --accept-degraded-hardware;
    # 0x82/0x89/0x8A = production; 0xff = silent/locked.
    #
    # IMPORTANT (2026-05-21, lab unit live finding): the bare `i2cget -y 0 $ADDR`
    # read below is a SHORT-FORM register-less read. The am2 BM1362-family
    # dsPIC at 0x20/0x21/0x22 speaks a FRAMED MSSP protocol — it does NOT
    # answer a bare register read, so a short-form read returns 0xff even on
    # an ALIVE chip. This is the KNOWN short-form READ-ARTIFACT (per the lab unit
    # RE: the framed GET_VERSION returns fw=0x86/0x89, while the short-form
    # returns 0xff). So we ALSO emit two stronger signals the host-side
    # classifier uses to tell DEAD from ALIVE on a short-form 0xff:
    #   DSPIC_ACK=<addr>=ack|nack   — does the address ACK on the bus at all?
    #   DSPIC_FRAMED=<addr>=<bytes> — framed/short GET_VERSION reply bytes.
    # Framed GET_VERSION writes the query preamble and then reads the reply.
    # am2 dsPIC slot addresses only — S9 PIC16F1704 (0x55-0x57) and the
    # framed query do not mix.
    for ADDR in 0x20 0x21 0x22; do
        RAW=$(i2cget -y 0 $ADDR 2>&1 | head -1)
        case "$RAW" in
            0x*) echo "DSPIC_PROBE=$ADDR=$RAW" ;;
            *)   echo "DSPIC_PROBE=$ADDR=" ;;
        esac
    done

    # am2 dsPIC ACK + framed GET_VERSION probe. Only the three am2 dsPIC
    # voltage-controller slots (0x20/0x21/0x22). NACK-tolerant: missing tools
    # or no-ACK both emit a clean negative the parser treats as "unknown" /
    # "no ACK" — never a false ALIVE.
    if command -v i2cdetect >/dev/null 2>&1; then
        for ADDR in 0x20 0x21 0x22; do
            # i2cdetect -y -r 0 N N restricts the scan to a single address.
            # A live slave shows its hex addr (e.g. "20"); "--" = no slave;
            # "UU" = kernel-driver-bound (still present). Treat 20/UU as ACK.
            NUM=$(echo "$ADDR" | sed "s/^0x//")
            CELL=""
            if MATRIX=$(i2cdetect -y -r 0 "$ADDR" "$ADDR" 2>/dev/null); then
                CELL=$(printf '%s\n' "$MATRIX" | sed -n 's/^20://p' | tr -d '[:space:]')
            fi
            case "$CELL" in
                "$NUM"|UU) echo "DSPIC_ACK=$ADDR=ack" ;;
                --)            echo "DSPIC_ACK=$ADDR=nack" ;;
                *)             echo "DSPIC_ACK=$ADDR=unknown" ;;
            esac
        done
    fi
    if command -v i2ctransfer >/dev/null 2>&1; then
        for ADDR in 0x20 0x21 0x22; do
            # FRAMED GET_VERSION: write the query preamble, sleep for the dsPIC
            # MSSP turnaround (~400 ms observed on lab unit), then read 5 bytes.
            # The first reply byte is the FW byte (0x86 corrupt / 0x89 prod).
            # 2>&1 captures the i2c error text so the parser can tell a clean
            # NACK ("Error: ...") from a real byte reply.
            if i2ctransfer -y 0 w3@$ADDR 0x55 0xaa 0x17 >/dev/null 2>&1; then
                sleep 1
                FRAMED=$(i2ctransfer -y 0 r5@$ADDR 2>&1 | head -1)
                case "$FRAMED" in
                    0x*) echo "DSPIC_FRAMED=$ADDR=$FRAMED" ;;
                    *)   echo "DSPIC_FRAMED=$ADDR=" ;;
                esac
            else
                echo "DSPIC_FRAMED=$ADDR="
            fi
        done
    fi

fi
''' + READ_AT24_HEADERS + r'''

# --- VNish-on-Amlogic firmware-state probe (Phase v2-2A, 2026-05-15) ---
# Canonical detection mirrors the W15.D HAL
# (dcentrald-hal::platform::amlogic::vnish_state::AmlFirmwareState::detect_at):
# BOTH /usr/bin/cgminer AND /etc/init.d/S11board must exist. Either marker
# alone is inconclusive. This is the gate signal for the
# amlogic-vnish-rootfs_window_lab install route. Read-only stat — no exec.
if [ -f /usr/bin/cgminer ] && [ -f /etc/init.d/S11board ]; then
    echo "VNISH_CGMINER_DETECTED=yes"
else
    echo "VNISH_CGMINER_DETECTED=no"
fi

echo "GATHER_DONE"
'''


def parse_miner_state(ssh_output: str) -> MinerState:
    """Parse the output of GATHER_STATE_CMD into a MinerState."""
    state = MinerState()

    for line in ssh_output.splitlines():
        line = line.strip()
        if "=" not in line:
            continue

        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip()

        if key == "CV1835_CHILD_IDENTITY" and value == "yes":
            state.cv1835_child_identity = True
        elif key == "KERNEL_VER":
            state.kernel_version = value
        elif key == "ARCH":
            state.arch = value
        elif key == "HOSTNAME":
            state.hostname = value
        elif key == "DIRTY_EXEC_SHA256" and value in DIRTY_RC4_EXECUTABLES:
            state.origin_markers["/opt/dirty-os/dirty-mining-session@" + value] = "dirtyos"
        elif key == "FW_INFO_SHA256" and value == AWESOME_FW_INFO_SHA256:
            state.origin_markers["/etc/fw-info@" + value] = "awesome"
        elif key == "ORIGIN_MARKER":
            marker, _, origin = value.partition(":")
            if origin in {"braiinsos", "vnish", "stock_canaan"}:
                state.origin_markers[marker] = origin
        elif key == "FW_TYPE":
            state.firmware_type = value
        elif key == "FW_VER":
            state.firmware_version = value
            # The DCENT_OS firmware version doubles as the on-disk
            # /etc/dcentos-version contents (the GATHER script emits it
            # as FW_VER when FW_TYPE=dcentos). Keep it on the dedicated
            # field too so the on-disk identity fallback can assert this
            # is a genuine DCENT_OS rootfs.
            if state.firmware_type == "dcentos":
                state.dcentos_version = value
        elif key == "DCENTOS_DISK_BOARD_TARGET":
            state.dcentos_disk_board_target = value
        elif key == "DCENTOS_DISK_BOARD_FAMILY":
            state.dcentos_disk_board_family = value
        elif key == "DCENTOS_DISK_PLATFORM":
            state.dcentos_disk_platform = value
        elif key == "DCENTOS_DISK_PSU_CONFIG":
            state.dcentos_disk_psu_config = value
        elif key == "SOC":
            state.soc = value
        elif key == "MAC":
            state.mac = value
        elif key == "HWID":
            state.hwid = value
        elif key == "MODEL":
            state.model = value
        elif key == "UIO_COUNT":
            state.uio_count = _int(value)
        elif key == "MTD_COUNT":
            state.mtd_count = _int(value)
        elif key == "MTD_LINE":
            state.mtd_lines.append(value)
        elif key == "HAS_UBI":
            state.has_ubi = value == "yes"
        elif key == "UBI_VOLS":
            state.ubi_volumes = _int(value)
        elif key == "UBI_VOL_NAME":
            state.ubi_volume_names.append(value)
        elif key == "UBI_ROOTFS_VOL_ID":
            state.ubi_rootfs_vol_id = value
        elif key == "UBI_ROOTFS_NAME":
            state.ubi_rootfs_name = value
        elif key == "UBI_ROOTFS_DATA_BYTES":
            state.ubi_rootfs_data_bytes = _int(value)
        elif key == "UBI_ROOTFS_USABLE_EB_SIZE":
            state.ubi_rootfs_usable_eb_size = _int(value)
        elif key == "UBI_ROOTFS_RESERVED_EBS":
            state.ubi_rootfs_reserved_ebs = _int(value)
        elif key == "BAD_PEBS":
            state.bad_peb_count = _int(value)
        elif key == "TOTAL_PEBS":
            state.total_pebs = _int(value)
        elif key == "HAS_FLASH_ERASE":
            state.has_flash_erase = value == "yes"
        elif key == "HAS_NANDWRITE":
            state.has_nandwrite = value == "yes"
        elif key == "HAS_UBIUPDATEVOL":
            state.has_ubiupdatevol = value == "yes"
        elif key == "HAS_UBIFORMAT":
            state.has_ubiformat = value == "yes"
        elif key == "HAS_NANDDUMP":
            state.has_nanddump = value == "yes"
        elif key == "HAS_SHA256SUM":
            state.has_sha256sum = value == "yes"
        elif key == "UBI_MTD_NUM":
            state.ubi_mtd_num = value
        elif key == "TMP_FREE_KB":
            state.tmp_free_kb = _int(value)
        elif key == "RAM_MB":
            state.ram_mb = _int(value)
        elif key == "NAND_BLOCK0":
            state.nand_block0_ok = value != "bad"
        elif key == "ACTIVE_SLOT":
            state.active_firmware_slot = value
        elif key == "HARDWARE_PROFILE":
            state.hardware_profile = value
        elif key == "EEPROM_STATUS":
            addr, _, status = value.partition("=")
            state.eeprom_status[addr] = status
        elif key == "HARDWARE_PROBE_SKIP":
            state.hardware_probe_skip = value
        elif key == "DSPIC_PROBE":
            # value form: "0x21=0x86" or "0x21="
            addr, _, byte = value.partition("=")
            if addr:
                state.dspic_probe[addr] = byte
        elif key == "DSPIC_ACK":
            # value form: "0x20=ack" / "0x20=nack" / "0x20=unknown"
            addr, _, ack = value.partition("=")
            if addr:
                state.dspic_ack[addr] = ack
        elif key == "DSPIC_FRAMED":
            # value form: "0x20=0x86 0x0c 0x18 ..." or "0x20=" (NACK)
            addr, _, framed = value.partition("=")
            if addr:
                state.dspic_framed[addr] = framed
        elif key == "HAS_I2C_TOOLS":
            # A1b-L3-1: "yes"/"no" — were i2c userspace tools present on target.
            state.has_i2c_tools = value
        elif key == "EEPROM_PROBE":
            # value form: "0x50=hex hex hex ..." or "0x50="
            addr, _, hex_payload = value.partition("=")
            if addr:
                state.eeprom_probe[addr] = hex_payload
        elif key == "EEPROM_BUS":
            # value form: "0x50=0" or "0x50=1" — the i2c bus where the
            # EEPROM responded. Helps cross-check that the platform's
            # canonical bus is what's actually populated (am2 expects
            # bus 0; am3-aml expects bus 1).
            addr, _, bus_id = value.partition("=")
            if addr:
                state.eeprom_bus[addr] = bus_id
        elif key == "BOSMINER_DETECTED_MODEL":
            # bosminer model -d output: "Antminer S19K Pro NoPic" etc.
            state.bosminer_detected_model = value
        elif key == "BOSMINER_TOML_MODEL":
            state.bosminer_toml_model = value
        elif key == "STOCK_DAEMONC_LINK":
            state.stock_daemonc_link = value
        elif key == "STOCK_UPDATE_DAEMON_PRESENT":
            state.stock_update_daemon_present = value == "yes"
        elif key == "STOCK_UPDATE_DAEMON_RUNNING":
            state.stock_update_daemon_running = value == "yes"
        elif key == "STOCK_UPDATE_DAEMON_PORT_22322":
            state.stock_update_daemon_port_22322 = value == "yes"
        elif key == "STOCK_UPDATEPORC_MODE":
            state.stock_updateporc_mode = value
        elif key == "STOCK_UPDATEPORC_EXEC_BY_USER":
            state.stock_updateporc_executable_by_user = value == "yes"
        elif key == "VNISH_CGMINER_DETECTED":
            state.vnish_cgminer_detected = value == "yes"

    return state


async def gather_state_via_node_fallback(
    ip: str,
    user: str,
    pwd: str,
    timeout: float = 30.0,
) -> str | None:
    """Run the GATHER probe over the tested Node transport (legacy-dropbear).

    Mirrors the paramiko branch but UPLOADs the ~200-line GATHER script via
    :class:`NodeSSHSession.upload_bytes` then runs ``sh /tmp/...`` — passing
    the huge multiline script inline to one-shot Node breaks on the argv,
    which is exactly why ``gather_miner_state``'s last-resort
    ``ssh_command`` path can't cover legacy dropbear that paramiko also
    can't auth (XIL lab unit dropbear_2020.81 / lab unit dropbear_2025.88).
    Reuses the exit-code-fidelity-checked NodeSSHSession.

    Returns the raw GATHER stdout on success, or ``None`` if the Node
    transport, the probe, the upload, or a non-zero remote exit code fails.
    FAIL-CLOSED: any failure path returns ``None`` (never a fabricated
    or partial state) so callers stay ``unknown``.

    This is the single proven implementation shared by both
    ``gather_miner_state`` (preflight) and ``create_install_plan``'s GATHER
    except chain (installer) — do not fork it.
    """
    try:
        from dcent_toolbox.transport.ssh_session import NodeSSHSession

        nsession = NodeSSHSession(ip, user, pwd, timeout=min(timeout, 20.0))
        try:
            await nsession.connect()
            await nsession.upload_bytes(
                GATHER_STATE_CMD.encode("utf-8"),
                "/tmp/dcent_gather.sh",
                mode=0o755,
            )
            exit_code, output = await nsession.exec_command(
                "sh /tmp/dcent_gather.sh; rm -f /tmp/dcent_gather.sh",
                timeout=timeout,
            )
            if exit_code != 0:
                return None
            return output
        finally:
            nsession.close()
    except Exception:
        return None


async def gather_miner_state(
    miner: Any,
    password: str | None = None,
    timeout: float = 30.0,
) -> MinerState | None:
    """Gather and parse MinerState over SSH using the shared probe script."""
    from dcent_toolbox.core.credentials import get_credentials
    from dcent_toolbox.transport.ssh import ssh_command

    try:
        from dcent_toolbox.transport.ssh_session import HAS_PARAMIKO, SSHSession
    except Exception:
        HAS_PARAMIKO = False
        SSHSession = None

    ip = getattr(miner, "ip", "")
    firmware = getattr(miner, "firmware", None)
    for user, pwd in get_credentials(firmware, password=password):
        output = None
        if HAS_PARAMIKO and SSHSession is not None:
            session = SSHSession(ip, user, pwd, timeout=min(timeout, 15.0))
            try:
                await session.connect()
                await session.upload_bytes(
                    GATHER_STATE_CMD.encode("utf-8"),
                    "/tmp/dcent_gather.sh",
                    mode=0o755,
                )
                exit_code, output = await session.exec_command(
                    "sh /tmp/dcent_gather.sh; rm -f /tmp/dcent_gather.sh",
                    timeout=timeout,
                )
                if exit_code != 0:
                    output = None
            except Exception:
                output = None
            finally:
                session.close()

        if output is None:
            # Legacy-dropbear fallback (e.g. XIL lab unit dropbear_2020.81 /
            # lab unit dropbear_2025.88 that paramiko cannot auth). Shared,
            # exit-code-fidelity-checked Node-upload GATHER — the SAME
            # routine `create_install_plan`'s GATHER except chain reuses.
            output = await gather_state_via_node_fallback(
                ip, user, pwd, timeout=timeout
            )

        if output is None:
            # Last resort: inline over the 3-layer cascade (works for
            # paramiko-absent hosts + small scripts; may fail for the huge
            # GATHER over one-shot Node — that's what the block above covers).
            output = await ssh_command(ip, user, pwd, GATHER_STATE_CMD, timeout=timeout)

        if output and "GATHER_DONE" in output:
            if hasattr(miner, "credentials"):
                miner.credentials = (user, pwd)
            return parse_miner_state(output)

    return None


def _mtd_partition_names(state: MinerState) -> list[str]:
    names: list[str] = []
    for line in state.mtd_lines:
        _, _, tail = line.partition('"')
        name, _, _ = tail.partition('"')
        if name:
            names.append(name.lower())
    return names


def _is_canonical_bitmain_amlogic_stock_layout(state: MinerState) -> bool:
    if state.mtd_count != 7:
        return False
    names = _mtd_partition_names(state)
    return names[:7] == [
        "bootloader",
        "tpl",
        "misc",
        "recovery",
        "boot",
        "config",
        "nvdata",
    ]


def _resolve_model_string(state: MinerState) -> str:
    """Best-effort model string for board classification.

    BraiinsOS+ units do NOT populate ``/config/CONF_MINER_TYPE`` (the
    ``state.model`` source) — on a BraiinsOS S19j Pro the GATHER script
    leaves ``model`` empty, so the family/target classifiers below would
    fall through their model checks and mis-bucket the unit as ``am1``
    via the generic ``uio_count <= 16`` Zynq heuristic (live-observed on
    lab unit, 2026-05-16). BraiinsOS DOES expose an authoritative model
    string via ``bosminer model -d`` (``bosminer_detected_model``) and
    ``/etc/bosminer.toml`` (``bosminer_toml_model``) — both already
    captured by GATHER_STATE and already documented elsewhere as "far
    more reliable than raw bytes for variant disambiguation"
    (`check_hardware_identity`, `sku_psu_compat._extract_sku_from_state`).

    Resolution order mirrors the established
    `sku_psu_compat._extract_sku_from_state` precedence:
      1. ``state.model`` (explicit ``/config/CONF_MINER_TYPE``) — kept
         FIRST so this is purely additive: every target that already
         classified off ``state.model`` is byte-for-byte unaffected.
      2. ``state.bosminer_detected_model`` (BraiinsOS auto-decode).
      3. ``state.bosminer_toml_model``.
    """
    for raw in (
        state.model,
        state.bosminer_detected_model,
        state.bosminer_toml_model,
    ):
        if raw and raw.strip():
            return raw.strip().lower()
    return ""


# Known DCENT_OS board-family tokens. The on-disk /etc/dcentos/board_family
# fallback is only honoured when it matches one of these — anything else is
# treated as garbage and ignored (fail-closed, never fabricate identity).
_KNOWN_DCENTOS_BOARD_FAMILIES = frozenset(
    {
        "am1",
        "am2",
        "amlogic",
        "am3-bb",
        "cv1835",
        "bcb100",
        "whatsminer-h616",
        "innosilicon-armv7",
    }
)

# Plausible on-disk board_target shape: short, alnum + dash only. Used to
# reject obviously-corrupt /etc/dcentos/board_target content before it is
# allowed to stand in for the (failed) model/hwid classification.
_DCENTOS_DISK_TARGET_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,47}$")


def _dcentos_disk_identity_trusted(state: MinerState) -> bool:
    """True only for a genuine DCENT_OS rootfs read over SSH.

    The on-disk /etc/dcentos/* identity is authoritative ONLY when this
    is unambiguously a DCENT_OS rootfs: the GATHER script set
    ``firmware_type == "dcentos"`` (i.e. /etc/dcentos-version is present)
    AND it captured non-empty version content. If SSH failed entirely the
    GATHER output never arrives and these fields stay empty, so this
    returns False and the classifiers stay ``unknown`` (fail-closed — we
    never invent an identity for an unreachable or non-DCENT_OS unit).
    """
    return state.firmware_type == "dcentos" and bool(state.dcentos_version.strip())


def _dcentos_disk_board_family(state: MinerState) -> str:
    """Validated on-disk board family, or "" when absent/garbage/untrusted."""
    if not _dcentos_disk_identity_trusted(state):
        return ""
    fam = state.dcentos_disk_board_family.strip().lower()
    return fam if fam in _KNOWN_DCENTOS_BOARD_FAMILIES else ""


def _dcentos_disk_board_target(state: MinerState) -> str:
    """Validated on-disk board target, or "" when absent/garbage/untrusted."""
    if not _dcentos_disk_identity_trusted(state):
        return ""
    tgt = state.dcentos_disk_board_target.strip().lower()
    return tgt if _DCENTOS_DISK_TARGET_RE.match(tgt) else ""


def _classify_board_family_heuristic(state: MinerState) -> str:
    """Model/HWID/SoC heuristic board-family classification.

    This is the long-standing classifier. It stays fully authoritative:
    every positive match here wins over the on-disk DCENT_OS fallback
    (so a healthy unit — or one whose identity the API/config already
    exposes via CONF_MINER_TYPE — is byte-for-byte unaffected). The
    on-disk fallback in :func:`detect_board_family` only fills in when
    this returns an inconclusive ``unknown`` / ``zynq-unknown``.
    """
    arch = state.arch.lower()
    soc = state.soc.lower()
    model = _resolve_model_string(state)
    hwid = state.hwid.lower()
    has_zynq_observation = (
        state.uio_count > 0
        or "zynq" in soc
        or "xilinx" in soc
        or soc in {"0x2", "0x3"}
        or "zynq" in hwid
        or "xilinx" in hwid
        or "am1" in hwid
        or "am2" in hwid
    )

    # Phase 1F (2026-05-15) — BCB100 (STM32MP157, Braiins replacement
    # control board for S19-family Antminers). Must check BEFORE the
    # generic boards because STM32MP15 sysfs paths can otherwise be
    # mistaken for a generic ARM platform.
    if state.cv1835_child_identity:
        return "cv1835"

    if any(token in soc or token in hwid for token in ("stm32mp", "bcb100", "stm32-mp15")):
        return "bcb100"

    if any(token in soc or token in model or token in hwid for token in ("cv1835", "cvitek", "cvit", "cvctrl")):
        return "cv1835"

    if (
        "am33" in soc
        or "am335" in soc
        or "beaglebone" in soc
        or "beaglebone" in model
        or "am3-bb" in hwid
        or "am335" in hwid
    ):
        return "am3-bb"

    if "aarch64" in arch or "amlogic" in soc or "amlogic" in model:
        return "amlogic"

    if "am2" in hwid or (
        has_zynq_observation
        and (
            any(token in model for token in ("s17", "t17", "s19", "t19", "s21 hyd"))
            or _am2_target_from_exact_model(model)
        )
    ):
        return "am2"

    if "am1" in hwid or (
        has_zynq_observation
        and any(token in model for token in ("s9", "t9", "r4", "s11", "s15", "t15"))
    ):
        return "am1"

    if state.uio_count >= 19:
        return "am2"

    if (
        state.uio_count > 0
        or "zynq" in soc
        or "xilinx" in soc
        or soc in {"0x2", "0x3"}
    ):
        # A UIO count or generic Zynq marker proves the controller class, not
        # its AM1/AM2 generation. Modern AM2 firmware has been observed with
        # 12 UIO devices, so the former ``<=16 => am1`` fallback could route a
        # model-unknown AM2 board through an AM1 writer. Keep it unresolved
        # until model/HWID or an explicit DCENT_OS identity corroborates it.
        return "zynq-unknown"

    return "unknown"


# Heuristic results that mean "I could not positively identify this
# board" — these are the ONLY results the DCENT_OS on-disk fallback is
# allowed to replace. Any positive classification stands.
_INCONCLUSIVE_BOARD_FAMILIES = frozenset({"", "unknown", "zynq-unknown"})


def detect_board_family(state: MinerState) -> str:
    """Best-effort board family classification for install safety.

    Precedence (a live dcentrald API answer / healthy classification
    always wins; on-disk identity is a fallback ONLY):

    1. The model/HWID/SoC heuristic (:func:`_classify_board_family_heuristic`).
       Unchanged, fully authoritative — when dcentrald is up its API /
       the on-device config populate model/hwid and this resolves
       normally.
    2. ONLY when (1) is inconclusive AND this is a genuine DCENT_OS
       rootfs read over an authenticated SSH session: the authoritative
       on-disk ``/etc/dcentos/board_family`` (validated against a known
       allowlist). This is exactly the daemon-down DCENT_OS case — the
       API is unreachable but the on-disk identity is intact and TRUE.
    3. Otherwise the inconclusive heuristic result stands (fail-closed —
       SSH-down / files absent / garbage never fabricates an identity).
    """
    heuristic = _classify_board_family_heuristic(state)
    if heuristic not in _INCONCLUSIVE_BOARD_FAMILIES:
        return heuristic

    disk_family = _dcentos_disk_board_family(state)
    if disk_family:
        return disk_family

    return heuristic


def _looks_like_s9se(text: str) -> bool:
    """True for S9 SE / am1-s9se markers. Compact so 'S9 SE' and 's9-se' match."""
    compact = (text or "").lower().replace(" ", "").replace("-", "").replace("_", "")
    return "s9se" in compact


def _looks_like_s9k(text: str) -> bool:
    """True only for explicit S9k markers; never infer it from generic S9."""

    compact = re.sub(r"[^a-z0-9]", "", text.lower())
    return "s9k" in compact


def explicit_am2_board_target(value: str) -> str:
    """Preserve a complete AM2 identity; its spelling grants no capability.

    A future or unknown exact target must remain distinct from a known base
    model, especially during package matching. Do not use substring matching
    here: ``am2-s19pro-hydro`` is not the air-cooled ``am2-s19pro``.
    """
    target = (value or "").strip().lower()
    return target if re.fullmatch(r"am2-[a-z0-9]+(?:-[a-z0-9]+)*", target) else ""


def exact_t15_identity(value: str) -> bool:
    """Recognize complete T15 names/target, never a future product substring.

    This string join grants no install capability. S15 and T15 have distinct
    signed media contracts despite sharing the BM1391 family.
    """
    name = re.sub(r"[\s_-]+", " ", (value or "").strip().lower())
    return name in {"am1 t15", "t15", "antminer t15", "bitmain t15", "bitmain antminer t15"}


def _am2_target_from_exact_model(model: str) -> str:
    """Join a complete model to matrix identity after AM2 was observed.

    Whole-SKU equality preserves long-tail and hydro variants without a new
    handwritten model inventory or any assumption about storage geometry.
    """
    from dcent_toolbox.core.dcentos_install_matrix import (
        EnablementMatrixError, load_enablement_matrix,
    )

    value = re.sub(r"^antminer\s+", "", model.strip().lower())
    value = re.sub(r"\bhyd\.?$", "hydro", value)
    token = re.sub(r"[^a-z0-9]", "", value.replace("+", "plus"))
    if not token:
        return ""
    try:
        matches = [
            row.board_target for row in load_enablement_matrix()
            if row.board_target.startswith("am2-")
            and re.sub(r"[^a-z0-9]", "", row.board_target[4:]) == token
        ]
    except EnablementMatrixError:
        return ""
    return matches[0] if len(matches) == 1 else ""


def _classify_board_target_heuristic(state: MinerState) -> str:
    """Model/HWID exact-target heuristic classification.

    The long-standing classifier; stays fully authoritative. Every
    positive match wins over the on-disk DCENT_OS fallback in
    :func:`detect_board_target`, so a healthy / API-up unit (and any
    unit whose CONF_MINER_TYPE the config exposes) is byte-for-byte
    unaffected. The on-disk fallback only fills in when this returns
    ``unknown``.
    """
    board_family = detect_board_family(state)
    # Same model resolution as detect_board_family — additive
    # (state.model first), so explicit-CONF_MINER_TYPE targets are
    # unaffected; BraiinsOS units (empty CONF_MINER_TYPE) now resolve
    # via the authoritative `bosminer model -d` string.
    model = _resolve_model_string(state)
    hwid = state.hwid.lower()

    if board_family == "am2":
        for value in (hwid, model):
            explicit = explicit_am2_board_target(value)
            if explicit:
                return explicit
        exact_model = _am2_target_from_exact_model(model)
        if exact_model:
            return exact_model
        # These variants have different chip populations (and the e models
        # use BM1396). Resolve them before the generic S17 substring below.
        for token, target in (
            (r"s17\s*e", "am2-s17e"),
            (r"t17\s*e", "am2-t17e"),
            (r"s17\s*(?:plus|\+)", "am2-s17plus"),
            (r"t17\s*(?:plus|\+)", "am2-t17plus"),
            (r"t17", "am2-t17"),
        ):
            if re.search(r"\b" + token + r"(?=$|[^a-z0-9])", model):
                return target

    if board_family == "am1" and (
        "am1-s9d" in hwid or "s9dual" in hwid or "s9dual" in model or "s9d" in model
    ):
        return "am1-s9d"
    if board_family == "am1" and ("am1-s9i" in hwid or "s9i" in model):
        return "am1-s9i"
    if board_family == "am1" and ("am1-s9j" in hwid or "s9j" in model):
        return "am1-s9j"
    if board_family == "am1" and (
        "am1-t9plus" in hwid or "t9plus" in hwid or "t9+" in model or "t9plus" in model
    ):
        return "am1-t9plus"
    # S9 SE (Ctrl_C43 / BM1393) must win before the generic S9 / "am1-s9"
    # substring. "Antminer S9 SE" contains "s9"; "am1-s9se" contains "am1-s9".
    if _looks_like_s9se(hwid) or _looks_like_s9se(model):
        return "am1-s9se"
    if _looks_like_s9k(hwid) or _looks_like_s9k(model):
        return "am1-s9k"
    if "am1-s9" in hwid or (board_family == "am1" and "s9" in model):
        return "am1-s9"
    if "am2-s17" in hwid or (
        board_family == "am2" and ("am2-s17" in model or "s17" in model)
    ):
        return "am2-s17"
    # Universal Deployment mission (2026-06-10): S11 / S15 (am1-class Zynq,
    # BM1390P/BM1391) classify to their OWN named targets so the planner emits
    # a clear evidence-gap signpost (what the route rides + what it needs)
    # instead of the generic `unknown` fall-through. No live S11/S15 unit has
    # ever reached the bench; the backing facts are pure signposts with NO
    # reachable destructive write path (mirrors the CV1835 sibling + WhatsMiner
    # pattern). Checked here, after s9/s17 and before the s19/s21 tokens, so the
    # specific s11/s15/t15 tokens win and cannot be swallowed.
    if "am1-s11" in hwid or (
        board_family == "am1" and ("s11" in hwid or "s11" in model)
    ):
        return "am1-s11"
    if board_family == "am1" and (exact_t15_identity(hwid) or exact_t15_identity(model)):
        return "am1-t15"
    if "am1-s15" in hwid or (
        board_family == "am1"
        and ("s15" in hwid or "s15" in model)
    ):
        return "am1-s15"
    # W19-followup-2: Disambiguate am2 sub-variants (S19j Pro Zynq BM1362,
    # S19 Pro Zynq BM1398). Check S19j BEFORE S19 so the "s19" prefix does
    # not swallow S19j strings. The `-zynq` suffix on `am2-s19jpro-zynq`
    # avoids collisions with `am3-bb-s19jpro` (BeagleBone) and
    # `amlogic-s19j` (Amlogic) — the toolbox has 3 distinct S19j Pro
    # targets across 3 SoC families.
    if board_family == "am2" and ("s19j" in model or "s19j" in hwid):
        return "am2-s19jpro-zynq"
    if board_family == "am2" and (
        "s19 pro" in model
        or "s19pro" in model
        or "am2-s19pro" in hwid
    ):
        return "am2-s19pro"
    # Base S19 / S19 Standard (am2 Zynq, BM1397/BM1398) — distinct from the
    # PROVEN S19 Pro (lab unit) and from S19j Pro, both matched above. With no
    # dedicated base-S19 unit on the bench it classifies to its own named
    # target so the planner emits an explicit evidence-gap signpost (rides the
    # am2-s19pro family code path; needs one cold-boot run of the existing am2
    # image) instead of the generic `unknown`. No reachable destructive path.
    if board_family == "am2" and ("s19" in model or "s19" in hwid):
        return "am2-s19"
    if board_family == "am1":
        return "unknown"
    if board_family == "am2":
        return "unknown"
    if board_family == "amlogic":
        # Preserve exact denied product identities before broad SKU/layout matches.
        variants = {exact_s21_variant_target(value) for value in (model, hwid)}
        variants.discard("")
        if variants:
            # An exact AML key cannot override independently observed non-AML SoC.
            soc_family = _classify_board_family_heuristic(MinerState(soc=state.soc))
            if soc_family not in {"unknown", "amlogic"}:
                return "unknown"
            # AArch64 alone is not an Amlogic controller observation.
            if "amlogic" not in state.soc.lower() and hwid.strip() not in S21_VARIANT_TARGETS:
                return "unknown"
            return next(iter(variants)) if len(variants) == 1 else "unknown"
        # Phase 2K (SE-F1, 2026-05-15): the BM1370 SKU disambiguation
        # MUST run BEFORE the canonical-7-partition short-circuit. A
        # real stock-Bitmain S21 Pro / S21 XP (and a VNish unit, which
        # preserves the canonical 7-partition layout) has
        # `_is_canonical_bitmain_amlogic_stock_layout(state) is True`,
        # so returning `amlogic-stock` first made the s21pro/s21xp
        # branch unreachable for exactly the units that carry BM1370.
        # That re-opened the silent BM1370→BM1368 cross-flash hole
        # Phase 2B set out to close: an `amlogic-stock` board_target
        # falls into the BM1368-tuned `stock-amlogic-stock-
        # rootfs_window_lab` planner branch with no product_family
        # gate. A 7-partition BM1370 unit must report
        # `amlogic-s21pro` / `amlogic-s21xp` and fall through to the
        # BM1370 evidence-gap fact instead. The toolbox planner
        # discriminates the install fact by both this board_target and
        # the detected product_family hint.
        #
        # TD-003 (2026-07-01): S19 XP / S19j XP are BM1366 NoPic
        # in-development carriers. They also present the canonical
        # Bitmain Amlogic stock layout, so they must be named before the
        # `amlogic-stock` fallback or they can silently reach the generic
        # rootfs-window lab writer.
        #
        # 2026-08-09: S19j Pro+ is BM1362/BHB42612 and now has its own
        # exact package/install lane. It must be checked before the broad
        # S19j Pro branch below.
        # VR-05 (round-5, 2026-11-05): S19j Pro-A — exact hardware revision
        # of the S19j Pro (held VNish jpro-a fw-info: "Antminer S19j Pro A" /
        # "s19jpro-a"; kernel/DTB byte-identical to jpro). Must be named
        # BEFORE the broad s19j branch below or the unit silently
        # misclassifies to amlogic-s19j.
        if (
            "s19jpro-a" in hwid
            or "s19jproa" in hwid
            or "s19j pro a" in model
            or "s19jpro-a" in model
            or "s19jproa" in model
        ):
            return "am3-s19jproa"
        if (
            "s19jproplus" in hwid
            or "s19jpro+" in hwid
            or "s19j pro+" in model
            or "s19j pro plus" in model
            or "s19jproplus" in model
            or "s19jpro+" in model
        ):
            return "amlogic-s19jproplus"
        if (
            "s19jxp" in hwid
            or "s19j xp" in model
            or "s19j xp" in hwid
            or "s19jxp" in model
        ):
            return "amlogic-s19jxp"
        if (
            "s19xp" in hwid
            or "s19 xp" in model
            or "s19 xp" in hwid
            or "s19xp" in model
        ):
            return "amlogic-s19xp"
        if "s19k" in hwid or "s19k" in model:
            return "amlogic-s19k"
        if "s21xp" in hwid or "s21 xp" in model or "s21 xp" in hwid or "s21xp" in model:
            return "amlogic-s21xp"
        if "s21pro" in hwid or "s21 pro" in model or "s21 pro" in hwid or "s21pro" in model:
            return "amlogic-s21pro"
        if "t21" in hwid or "t21" in model:
            return "amlogic-t21"
        if (
            "aarch64" in state.arch.lower()
            and _is_canonical_bitmain_amlogic_stock_layout(state)
        ):
            return "amlogic-stock"
        if "s21" in hwid or "s21" in model:
            return "amlogic-s21"
        if "s19j" in hwid or "s19j" in model:
            return "amlogic-s19j"
        return "unknown"
    if board_family == "cv1835":
        if "s19j" in hwid or "s19j" in model:
            return "cv1835-s19jpro"
        if "s19k" in hwid or "s19k" in model:
            return "cv1835-s19kpro"
        if "s19xp" in hwid or "s19 xp" in model or "s19 xp" in hwid:
            return "cv1835-s19xp"
        # Phase 2K (QA-F003, 2026-05-15): the S19i CV sub-SKU must
        # classify to its own `cv1835-s19i` carrier instead of silently
        # returning `unknown` (the gap QA-F003 flagged — the classifier
        # output `s19i` had no install fact and no canonical target).
        # Checked AFTER s19j/s19k/s19xp so those more-specific tokens
        # win first.
        if "s19i" in hwid or "s19i" in model:
            return "cv1835-s19i"
        # Phase 2K (Completeness-C03, 2026-05-15): the W12.6 PIC1704
        # sealed-trait CV1835 variant is `T19`. Checked BEFORE `t21`
        # (distinct SKU; both have registered facts).
        if "t19" in hwid or "t19" in model:
            return "cv1835-t19"
        if "t21" in hwid or "t21" in model:
            return "cv1835-t21"
        if "s21" in hwid or "s21" in model:
            return "cv1835-s21"
        return "unknown"
    if board_family == "am3-bb":
        if "s19j" in hwid or "s19j" in model:
            return "am3-bb-s19jpro"
        return "am3-bb"
    if board_family == "bcb100":
        # Phase 1F (2026-05-15) — Braiins BCB100 STM32MP157 lab board.
        # Today the only target is S19j Pro carrier; expand here as
        # additional S19-family carriers are characterised.
        if "s19j" in hwid or "s19j" in model:
            return "bcb100-s19jpro"
        if "s19" in hwid or "s19" in model:
            return "bcb100-s19"
        return "bcb100"
    return "unknown"


def detect_board_target(state: MinerState) -> str:
    """Best-effort exact board target classification for package gating.

    Precedence (a live dcentrald API answer / healthy classification
    always wins; on-disk identity is a fallback ONLY):

    1. The model/HWID heuristic (:func:`_classify_board_target_heuristic`).
       Unchanged, fully authoritative — when dcentrald is up its API /
       the on-device config populate model/hwid and this resolves
       normally, so this branch is byte-for-byte the prior behaviour.
    2. ONLY when (1) returns ``unknown`` AND this is a genuine DCENT_OS
       rootfs read over an authenticated SSH session: the authoritative
       on-disk ``/etc/dcentos/board_target`` (shape-validated). This is
       exactly the daemon-down DCENT_OS redeploy case — the dcentrald
       API on :8080 is unreachable but the on-disk identity written at
       install time is intact and TRUE, so the unit is correctly
       identified (e.g. ``am2-s19j``) instead of ``unknown``. It is an
       identity READ only; no install safety gate, package-signature /
       Gate-8a check, F-1 fw_setenv mechanism, A/B logic, or
       corruption-prevention guarantee is affected — those all still
       apply to the now-correctly-identified unit.
    3. Otherwise ``unknown`` stands (fail-closed — SSH-down / files
       absent / garbage never fabricates an identity, so a genuinely
       unidentifiable unit still does NOT pass).
    """
    # Compare each explicit source before marketing strings or disk fallback can
    # collapse a genuine same-family mismatch. The target alone grants no writer.
    disk_target = _dcentos_disk_board_target(state)
    identity_fields = {value.strip().lower() for value in (
        state.hwid, state.model, state.bosminer_detected_model,
        state.bosminer_toml_model, disk_target,
    ) if value.strip()}
    observed = {value for value in identity_fields if value.startswith("cv1835-")}
    if observed:
        # A CV product supplied by one source must not hide a conflicting
        # controller-qualified key supplied by another source.
        foreign = tuple(family + "-" for family in _KNOWN_DCENTOS_BOARD_FAMILIES
                        if family != "cv1835") + ("am3-",)
        if (len(observed) != 1 or any(value.startswith(foreign) for value in identity_fields)
                or _dcentos_disk_board_family(state) not in ("", "cv1835")
                or state.hardware_probe_skip == "conflict" or detect_board_family(state) != "cv1835"
                or (disk_target and disk_target not in observed)):
            return "unknown"
        return explicit_cv_target(observed.pop()) or "unknown"
    if state.cv1835_child_identity and disk_target:
        return "unknown"
    heuristic = _classify_board_target_heuristic(state)
    if heuristic != "unknown":
        return heuristic

    disk_target = _dcentos_disk_board_target(state)
    if disk_target:
        return disk_target

    return "unknown"


def deployment_state_for_target(state: MinerState) -> tuple[DeploymentState, str]:
    """Return the allowed deployment mode and safest next step."""
    board_family = detect_board_family(state)
    board_target = detect_board_target(state)

    if board_family == "am1" and board_target == "am1-s9":
        return (
            DeploymentState.SAFE_TO_DEPLOY,
            "Validated AM1/S9 target. The planner can select the proven install path for the current firmware state.",
        )
    if board_family == "am2":
        return (
            DeploymentState.RUNTIME_ONLY,
            "Persistent install is blocked. Use runtime-only or lab SD boot validation until AM2 recovery/rollback is proven.",
        )
    if board_family == "amlogic":
        return (
            DeploymentState.RUNTIME_ONLY,
            "Persistent install is blocked. Use runtime-only validation until Amlogic recovery and flash semantics are proven.",
        )
    if board_family == "am3-bb":
        return (
            DeploymentState.RUNTIME_ONLY,
            "AM3-BB/AM335x target detected. Use the SD-card bring-up payload; NAND install/revert remains disabled pending live /proc/mtd evidence.",
        )
    if board_family == "cv1835":
        return (
            DeploymentState.BLOCKED,
            "CV1835/CVITEK target detected. Runtime and persistent deployment are NOT IMPLEMENTED: no admitted artifact, runtime constructor, install route, updater, or recovery transaction exists, and no override unlocks one.",
        )
    if board_family == "zynq-unknown":
        return (
            DeploymentState.BLOCKED,
            "Unknown Zynq board. Positive board identification is required before any persistent install.",
        )
    return (
        DeploymentState.BLOCKED,
        "Unknown platform. No persistent or runtime deployment contract is defined.",
    )


def _ubi_rootfs_capacity_bytes(state: MinerState) -> int:
    """Return the live UBI rootfs volume capacity when sysfs exposes it."""
    if state.ubi_rootfs_data_bytes > 0:
        return state.ubi_rootfs_data_bytes
    if state.ubi_rootfs_usable_eb_size > 0 and state.ubi_rootfs_reserved_ebs > 0:
        return state.ubi_rootfs_usable_eb_size * state.ubi_rootfs_reserved_ebs
    return 0


def _format_bytes(size: int) -> str:
    return f"{size:,} bytes ({size / (1024 * 1024):.2f} MiB)"


def run_preflight_checks(state: MinerState, rootfs_size: int) -> list[PreflightCheck]:
    """Run all pre-flight checks against gathered miner state.

    Args:
        state: Parsed miner state from SSH.
        rootfs_size: Size of rootfs.squashfs in bytes.

    Returns:
        List of PreflightCheck findings (blockers, warnings, info).
    """
    checks: list[PreflightCheck] = []

    # 1. Model / SoC / board-family check
    soc = state.soc.lower()
    board_family = detect_board_family(state)
    if board_family == "amlogic" or "amlogic" in soc or "cvit" in soc:
        checks.append(PreflightCheck(
            Severity.BLOCKER, "Persistent install blocked",
            f"{state.soc or state.arch} — use the runtime-only validation path for Amlogic until flash/recovery is proven",
        ))
    elif board_family == "am3-bb":
        checks.append(PreflightCheck(
            Severity.BLOCKER, "Persistent install blocked",
            f"{state.model or state.soc or state.arch} - use the AM3-BB SD-card bring-up payload; NAND install/revert requires live recovery proof",
        ))
    elif board_family == "am2":
        checks.append(PreflightCheck(
            Severity.BLOCKER, "Persistent install blocked",
            f"{state.model or state.hwid or state.soc} — use SD boot or runtime-only validation for AM2 until recovery/rollback is proven",
        ))
    elif board_family == "zynq-unknown":
        checks.append(PreflightCheck(
            Severity.BLOCKER, "Unknown Zynq board",
            f"Could not positively identify an AM1/S9 target (model={state.model or 'unknown'}, hwid={state.hwid or 'unknown'}, uio={state.uio_count})",
        ))
    elif board_family == "am1":
        checks.append(PreflightCheck(
            Severity.INFO,
            "Board family",
            "AM1 / validated Zynq path "
            f"({state.model or state.bosminer_detected_model or state.bosminer_toml_model or state.soc or 'zynq'})",
        ))
    else:
        checks.append(PreflightCheck(
            Severity.BLOCKER, "Unknown platform",
            f"Unrecognized install target: arch={state.arch or 'unknown'}, soc={state.soc or 'unknown'}, model={state.model or 'unknown'}",
        ))

    # 2. NAND block 0 health
    if not state.nand_block0_ok:
        checks.append(PreflightCheck(
            Severity.BLOCKER, "NAND block 0 bad",
            "Boot block damaged — miner may not boot after flash",
        ))

    # 3. /tmp space
    needed_kb = (rootfs_size // 1024) + 2048  # rootfs + 2MB headroom
    if state.tmp_free_kb > 0 and state.tmp_free_kb < needed_kb:
        checks.append(PreflightCheck(
            Severity.BLOCKER, "Insufficient /tmp space",
            f"Need {needed_kb}KB, have {state.tmp_free_kb}KB",
        ))
    elif state.tmp_free_kb > 0:
        checks.append(PreflightCheck(
            Severity.INFO, "/tmp space",
            f"{state.tmp_free_kb}KB free (need {needed_kb}KB)",
        ))

    # 4. Required NAND tools
    board_target = detect_board_target(state)
    ubi_replace_only_tools_ok = (
        state.firmware_type == "braiinsos"
        and board_family == "am1"
        and board_target == "am1-s9"
        and state.has_ubi
        and state.has_ubiupdatevol
    )
    missing_tools = []
    route_unused_missing_tools = []
    if not state.has_flash_erase:
        if ubi_replace_only_tools_ok:
            route_unused_missing_tools.append("flash_erase")
        else:
            missing_tools.append("flash_erase")
    if not state.has_nandwrite:
        if ubi_replace_only_tools_ok:
            route_unused_missing_tools.append("nandwrite")
        else:
            missing_tools.append("nandwrite")
    if state.has_ubi and not state.has_ubiupdatevol:
        missing_tools.append("ubiupdatevol")

    if not state.has_nanddump:
        missing_tools.append("nanddump")
    if not state.has_sha256sum:
        missing_tools.append("sha256sum")

    if missing_tools:
        # On stock firmware (3 partitions), missing tools are expected —
        # they come with BraiinsOS. Don't double-block since the partition
        # layout is the real blocker.
        is_stock_layout = state.firmware_type == "stock" or state.mtd_count <= 3
        severity = Severity.WARNING if is_stock_layout else Severity.BLOCKER
        checks.append(PreflightCheck(
            severity, "Missing NAND tools",
            f"Not found: {', '.join(missing_tools)}"
            + (" (normal for stock firmware)" if is_stock_layout else ""),
        ))
    if route_unused_missing_tools:
        checks.append(PreflightCheck(
            Severity.INFO,
            "Route-unused NAND tools",
            "Not present but not required for BraiinsOS AM1/S9 UBI-replace: "
            f"{', '.join(route_unused_missing_tools)}",
        ))

    # An inactive firmware slot (10-partition A/B layout with a known active
    # slot) means we DON'T have to fit BraiinsOS's pre-sized rootfs volume:
    # the inactive-slot repartition route (UBI_CREATE_INACTIVE) reformats the
    # spare slot and builds a fresh, correctly-sized rootfs volume. In that case
    # a rootfs larger than the live volume is NOT a blocker.
    inactive_slot_available = (
        state.active_firmware_slot in ("1", "2") and state.mtd_count >= 10
    )
    if ubi_replace_only_tools_ok and rootfs_size > 0:
        rootfs_capacity = _ubi_rootfs_capacity_bytes(state)
        if rootfs_capacity > 0 and rootfs_size > rootfs_capacity and inactive_slot_available:
            checks.append(PreflightCheck(
                Severity.INFO,
                "Rootfs exceeds live volume — inactive-slot repartition",
                f"rootfs is {_format_bytes(rootfs_size)}, larger than the live "
                f"ubi0_{state.ubi_rootfs_vol_id or '1'} rootfs volume "
                f"({_format_bytes(rootfs_capacity)}), but an inactive firmware "
                "slot is available — the install will reformat the spare slot "
                "and build a fresh correctly-sized rootfs volume "
                "(UBI_CREATE_INACTIVE), leaving the running firmware as rollback.",
            ))
        elif rootfs_capacity > 0 and rootfs_size > rootfs_capacity:
            checks.append(PreflightCheck(
                Severity.BLOCKER,
                "Rootfs too large for UBI volume",
                "Direct BraiinsOS AM1/S9 UBI-replace cannot fit this package: "
                f"rootfs is {_format_bytes(rootfs_size)}, live ubi0_"
                f"{state.ubi_rootfs_vol_id or '1'} rootfs volume is "
                f"{_format_bytes(rootfs_capacity)}. No inactive firmware slot was "
                "identified for a repartition route. Build a smaller S9 rootfs "
                "or use a separately proven repartition/inactive-slot route.",
            ))
        elif rootfs_capacity > 0:
            checks.append(PreflightCheck(
                Severity.INFO,
                "UBI rootfs capacity",
                f"rootfs is {_format_bytes(rootfs_size)}, live ubi0_"
                f"{state.ubi_rootfs_vol_id or '1'} rootfs volume is "
                f"{_format_bytes(rootfs_capacity)}",
            ))
        else:
            checks.append(PreflightCheck(
                Severity.WARNING,
                "UBI rootfs capacity unknown",
                "Could not read the live rootfs volume size from UBI sysfs; "
                "ubiupdatevol will still enforce capacity during install.",
            ))

    # 5. Kernel version
    kver = state.kernel_version
    if kver.startswith("3.14"):
        checks.append(PreflightCheck(
            Severity.INFO, "Stock kernel",
            f"{kver} — will need kernel flash (no UIO support)",
        ))
    elif kver.startswith("4.4"):
        checks.append(PreflightCheck(
            Severity.INFO, "BraiinsOS kernel",
            f"{kver} — UIO support available",
        ))
    elif kver:
        checks.append(PreflightCheck(
            Severity.WARNING, "Unknown kernel",
            f"{kver} — UIO support uncertain",
        ))

    # 6. MTD partition count
    if state.mtd_count == 3:
        checks.append(PreflightCheck(
            Severity.INFO, "Stock partition layout",
            f"{state.mtd_count} MTD partitions (stock Bitmain)",
        ))
    elif state.mtd_count == 10:
        checks.append(PreflightCheck(
            Severity.INFO, "BraiinsOS partition layout",
            f"{state.mtd_count} MTD partitions (BraiinsOS)",
        ))
    elif state.mtd_count > 0:
        checks.append(PreflightCheck(
            Severity.WARNING, "Unusual partition layout",
            f"{state.mtd_count} MTD partitions",
        ))

    # 7. UBI state
    if state.has_ubi:
        checks.append(PreflightCheck(
            Severity.INFO, "UBI attached",
            f"{state.ubi_volumes} volumes: {', '.join(state.ubi_volume_names)}",
        ))

    # 8. Bad block count
    if state.bad_peb_count > 10:
        checks.append(PreflightCheck(
            Severity.WARNING, "High bad block count",
            f"{state.bad_peb_count} bad PEBs / {state.total_pebs} total",
        ))
    elif state.bad_peb_count > 0:
        checks.append(PreflightCheck(
            Severity.INFO, "NAND health",
            f"{state.bad_peb_count} bad PEBs / {state.total_pebs} total",
        ))

    # 9. Firmware type
    checks.append(PreflightCheck(
        Severity.INFO, "Current firmware",
        f"{state.firmware_type} {state.firmware_version}",
    ))

    # 10. Hardware identity probes (corruption-prevention preflight, 2026-04-29).
    # Refuse to flash a target whose dsPIC has been downgraded (fw=0x86) OR
    # whose hashboard EEPROM is unreadable. These conditions guarantee the
    # post-install unit will not mine and may have permanent damage that
    # the install cannot fix; flashing them wastes time AND risks driving
    # a corrupted dsPIC into a worse state. Override: --accept-degraded-hardware.
    checks.extend(check_hardware_identity(state))

    return checks


# Bus-noise / NAK signatures from a wrong-format dsPIC query. Per the lab unit
# RE: sending the wrong frame
# format produces a CHARACTERISTIC failure where the bus floats progressively
# low — e.g. [FF FE FC F8 F0]. Any all-0xff prefix is "bootloader / not
# responding". Treat these first bytes as INCONCLUSIVE (never a valid fw).
_FRAMED_NOISE_FIRST_BYTES = {"0xff", "0xfe", "0xfc", "0xf8", "0xf0"}


def parse_framed_fw_byte(framed_reply: str) -> str | None:
    """Extract the FW byte from a framed dsPIC GET_VERSION reply.

    `framed_reply` is the space-separated i2ctransfer read output, e.g.
    "0x86 0x0c 0x18 0x30 0x60" (fw=0x86, live-observed on lab unit) or
    "0x89 0x..." (production). Returns the normalised first byte ("0x86")
    or ``None`` when the reply is empty/noise/inconclusive (NAK, bus float,
    all-0xff bootloader prefix). A ``None`` return is FAIL-SAFE: the caller
    must NOT treat it as ALIVE.
    """
    if not framed_reply:
        return None
    tokens = [t.strip().lower() for t in framed_reply.replace(",", " ").split() if t.strip()]
    if not tokens:
        return None
    first = tokens[0]
    if not first.startswith("0x"):
        # Bare hex like "86" — normalise.
        try:
            first = f"0x{int(first, 16):02x}"
        except ValueError:
            return None
    else:
        try:
            first = f"0x{int(first, 16):02x}"
        except ValueError:
            return None
    # Bus-noise / NAK / bootloader-float prefix → inconclusive.
    if first in _FRAMED_NOISE_FIRST_BYTES:
        return None
    return first


_PROFILE_BUSES = {"s19j-zynq": "0", "s19j-bb": "0", "s19k-aml": "1"}


def _header_status(state: MinerState, addr: str) -> str:
    status = state.eeprom_status.get(addr, "reader unavailable")
    if status == "complete" and (
        state.eeprom_bus.get(addr) != _PROFILE_BUSES.get(state.hardware_profile)
        or not re.fullmatch(r"[0-9a-f]{2}( [0-9a-f]{2}){31}", state.eeprom_probe.get(addr, ""))
    ):
        return "incomplete observation"
    return status


def observed_eeprom_headers(receipt: str | None) -> tuple[dict[tuple[int, str], str], list[str]]:
    """Only publish complete headers from the fixed bus of a completed diagnostic."""
    if not receipt or receipt.rstrip().splitlines()[-1:] != ["HEADER_DONE"]:
        return {}, ["EEPROM-header checks at 0x50–0x52 unavailable (no topology receipt)."]
    state = parse_miner_state(receipt)
    bus = _PROFILE_BUSES.get(state.hardware_profile)
    if bus is None or state.hardware_probe_skip:
        reason = state.hardware_probe_skip or "topology unavailable"
        return {}, [f"EEPROM-header checks at 0x50–0x52 skipped ({reason})."]
    headers = {}
    notes = []
    for addr in ("0x50", "0x51", "0x52"):
        status = _header_status(state, addr)
        if status == "complete":
            headers[int(bus), addr] = state.eeprom_probe[addr]
        notes.append(f"{addr}: {status}")
    return headers, notes


def check_hardware_identity(state: MinerState) -> list[PreflightCheck]:
    """Inspect dsPIC FW bytes and EEPROM contents for corruption signs.

    Returns a list of PreflightChecks. Severity:
      BLOCKER  — framed fw=0x86 (proven downgrade victim) on any probed
                 dsPIC, OR a dsPIC that does NOT ACK the bus (DEAD/absent),
                 OR EEPROM at 0x50/0x51/0x52 returns a POPULATED first byte
                 that matches neither expected preamble (0x04/0x05) — an
                 untrusted/garbage board identity. (An all-0xff EEPROM =
                 unpopulated/absent slot and is benign — non-blocking.)
      WARNING  — dsPIC short-form 0xff with NO corroborating ACK/framed
                 evidence either way (legacy / inconclusive).
      INFO     — healthy / readable. A short-form 0xff that ALSO ACKs the
                 bus and returns a valid non-0x86 framed fw is ALIVE: the
                 0xff is the known short-form read-artifact, not a defect.

    2026-05-21 (lab unit live finding): the am2 BM1362 dsPIC speaks a FRAMED MSSP
    protocol, so a bare short-form read returns 0xff even when the chip is
    ALIVE. Live i2cdetect on lab unit proved the dsPICs at 0x20/0x22 ACK. This
    classifier now uses the ACK + framed GET_VERSION signals to avoid
    FALSE-BLOCKING those live units, WITHOUT weakening the fw=0x86
    corruption gate or the DEAD/absent gate. Default conservative: if the
    framed read is unavailable/inconclusive, stay at WARNING (does not allow
    a falsely-degraded unit through, does not falsely BLOCK a legacy probe).
    """
    out: list[PreflightCheck] = []

    # New transcripts name the topology decision. A skip never erases
    # measured damage, even in a contradictory or legacy transcript.
    if state.hardware_probe_skip:
        am1 = state.hardware_probe_skip == "am1"
        reasons = {
            "am1": "Passive identity indicates an am1/S9-family board.",
            "conflict": "Passive hardware identities disagree.",
            "incomplete": "Passive controller or product identity is incomplete.",
            "unmapped": "The physical topology is outside the qualified profiles.",
        }
        reason = reasons.get(state.hardware_probe_skip, "Topology is unconfirmed.")
        out.append(PreflightCheck(
            Severity.INFO if am1 else Severity.WARNING,
            "Built-in hardware probes skipped by design on am1" if am1 else "Hardware identity gates not run",
            f"{reason} dsPIC firmware (fw=0x86 at 0x20/0x21/0x22) and EEPROM-header "
            "bytes (0x50/0x51/0x52) have not been checked." + ("" if am1 else " Re-probe before install."),
        ))
    if state.hardware_profile:
        for addr in ("0x50", "0x51", "0x52"):
            status = _header_status(state, addr)
            if status != "complete":
                out.append(PreflightCheck(
                    Severity.WARNING, f"EEPROM-header check omitted at {addr}",
                    status + ". Re-probe before install.",
                ))
        if state.hardware_profile != "s19j-zynq":
            out.append(PreflightCheck(
                Severity.INFO, "dsPIC firmware check skipped by design",
                "The bus-0 dsPIC protocol at 0x20–0x22 is not qualified for this carrier.",
            ))
        else:
            for addr in ("0x20", "0x21", "0x22"):
                if not (state.dspic_probe.get(addr) or parse_framed_fw_byte(state.dspic_framed.get(addr, ""))
                        or state.dspic_ack.get(addr) in ("ack", "nack")):
                    out.append(PreflightCheck(
                        Severity.WARNING, f"dsPIC firmware check unavailable at {addr}",
                        "No usable firmware or ACK observation. Re-probe before install.",
                    ))

    if not (state.dspic_probe or state.eeprom_probe or state.dspic_ack or state.dspic_framed):
        return out or [PreflightCheck(
            Severity.INFO, "Hardware identity probe skipped",
            "No dsPIC firmware or hashboard EEPROM observation was reported.",
        )]

    # dsPIC FW byte analysis. Combine three probe signals per address:
    #   short  = bare short-form read byte (0xff is a known read-artifact)
    #   ack    = i2cdetect bus-ACK ("ack" | "nack" | "unknown")
    #   framed = framed/short GET_VERSION reply → fw byte (authoritative)
    dspic_addrs = sorted(
        set(state.dspic_probe)
        | set(state.dspic_ack)
        | set(state.dspic_framed)
    )
    for addr in dspic_addrs:
        raw = state.dspic_probe.get(addr, "")
        raw_lo = raw.lower()
        ack = state.dspic_ack.get(addr, "").lower()
        framed_reply = state.dspic_framed.get(addr, "")
        framed_fw = parse_framed_fw_byte(framed_reply)

        # 1. CORRUPTION GATE (preserve guarantee #3/#4 + voltage_fw_whitelist).
        #    fw=0x86 from EITHER the short-form read OR the framed read is the
        #    proven downgrade/bootloader state — BLOCK regardless of ACK.
        if raw_lo == "0x86" or framed_fw == "0x86":
            source = "framed GET_VERSION" if framed_fw == "0x86" else "short-form read"
            out.append(PreflightCheck(
                Severity.BLOCKER, f"dsPIC at {addr} reports fw=0x86 (corruption state)",
                f"fw=0x86 ({source}) is the proven post-PIC-RESET downgrade "
                "state. No production firmware (bosminer / VNish / Bitmain "
                "stock) supports it — bosminer rejects with `{ERR:V3} "
                "unexpected power controller version 134` and crash-loops. "
                "Recovery requires physical ICSP reflash to fw=0x89 OR "
                "hashboard swap. Override (NOT recommended): "
                "--accept-degraded-hardware.",
                override_flag="--accept-degraded-hardware",
            ))
            continue

        # 2. DEAD / ABSENT gate. An explicit bus NACK means no slave is
        #    present — still BLOCK (a chain that won't power up post-install).
        if ack == "nack":
            out.append(PreflightCheck(
                Severity.BLOCKER, f"dsPIC at {addr} does not ACK (DEAD/absent)",
                "The dsPIC voltage controller does not ACK its I²C address "
                "(no slave on the bus). The hashboard is unpopulated, "
                "unplugged, or hardware-dead — it will not power up "
                "post-install. Re-seat the board or explicitly accept this slot risk "
                "with --accept-degraded-hardware.",
                override_flag="--accept-degraded-hardware",
            ))
            continue

        # 3. ALIVE via framed read. A valid non-0x86 framed fw byte proves
        #    the dsPIC is alive even when the short-form read returned 0xff.
        #    This is the lab unit false-block fix.
        if framed_fw is not None:
            note = ""
            if raw_lo == "0xff":
                note = (
                    " Short-form read returned 0xff — this is the KNOWN am2 "
                    "read-artifact (the dsPIC speaks a framed protocol); the "
                    f"framed GET_VERSION fw={framed_fw} confirms it is ALIVE."
                )
            out.append(PreflightCheck(
                Severity.INFO, f"dsPIC at {addr} fw={framed_fw} (framed, alive)",
                f"Framed GET_VERSION returned fw={framed_fw} (looks healthy)." + note,
            ))
            continue

        # 4. ALIVE via ACK but framed read inconclusive. The address ACKs
        #    (chip present) but we couldn't get a clean framed fw byte.
        #    Conservative: this is NOT a corruption signal, but we also
        #    can't fully confirm — surface as WARNING (does not block).
        if ack == "ack":
            short_note = (
                " Short-form read returned 0xff (known am2 read-artifact)."
                if raw_lo == "0xff" else ""
            )
            out.append(PreflightCheck(
                Severity.WARNING, f"dsPIC at {addr} ACKs but framed read inconclusive",
                "The dsPIC ACKs its I²C address (present/alive) but the "
                "framed GET_VERSION reply was empty/noise, so the FW byte "
                "could not be confirmed." + short_note +
                " Not a corruption signal; re-probe or verify on the live "
                "unit before install.",
            ))
            continue

        # 5. Legacy / no corroborating ACK+framed evidence. Fall back to the
        #    short-form byte interpretation (back-compat with pre-2026-05-21
        #    gather output that emits only DSPIC_PROBE).
        if not raw:
            continue  # NACK / silent / address not present — fine
        if raw_lo == "0xff":
            out.append(PreflightCheck(
                Severity.WARNING, f"dsPIC at {addr} silent (0xff)",
                "Slave returns 0xff (no ACK or ICSP-only). Chain may not "
                "power up post-install. Hashboard may be unpopulated, "
                "wedged, or hardware-degraded.",
            ))
        else:
            out.append(PreflightCheck(
                Severity.INFO, f"dsPIC at {addr} fw={raw}",
                f"FW byte {raw} (looks healthy)",
            ))

    # EEPROM corruption check. Healthy hashboard EEPROMs start with one of
    # three known first bytes (format_version); dispatch is ALWAYS on byte 0,
    # never on a SKU label (BHB56801 was held as both format 4 and 5):
    #
    #   0x01 — format 1 (A3HB4xxxx / A3HB7xxxx, S21 Pro/Pro+/XP/+, BM1370).
    #          Byte 1 is board_name[0] (0x41 = 'A'), NOT a key-version
    #          selector; board_name is plaintext NUL-padded ASCII at
    #          raw[1:16]. The enciphered body raw[16:256] uses a key
    #          D-Central does not hold, so 0x01 pages are classified
    #          IDENTITY-ONLY (see classify_eeprom's format1_plaintext_name
    #          arm) — this gate must never treat their body as decoded, and
    #          anything beyond identity (energize/routing) stays
    #          hardware-gated on a real A3HB page read.
    #   0x04 — 0x04 0x11: BHB42xxx (BM1362, S19j Pro family). XXTEA
    #          (format 4), closed byte-exact.
    #   0x05 — 0x05 0x11: BHB56xxx + BHB68xxx (BM1366/1368 family; S19K Pro
    #          NoPic, S19 XP, S21 family). XXTEA (format 5), closed
    #          byte-exact — NOT AES. Decodable offline; see
    #          internal development notes
    #
    # Historical note: the earlier "NOT accepted by this gate (format 1)"
    # position (2026-08-02 hardware-enablement queue P-1) was superseded when
    # the tuple was widened to include 0x01 for identity-only classification
    # (2026-08-23) — before that, a healthy S21 Pro/Pro+/XP/+ board was
    # false-BLOCKED as "untrusted board identity", pushing operators toward
    # --accept-degraded-hardware.
    #
    # Live-verified on lab unit (S19K Pro NoPic, BHB56902, all 3 boards):
    # `bosminer eeprom-parse` returns full chip metadata for 0x05 0x11 (a
    # convenience fallback; formats 4/5 are also decodable offline).
    # See research/s19/S19K_PRO_BOSMINER_INIT_RE.md.
    #
    # Future preambles (0x06+) should be added here as new hashboard
    # families ship — track via bosminer model-list.json updates.
    # Unknown first bytes stay BLOCKER (fail-closed).
    HEALTHY_EEPROM_PREAMBLE_BYTES = ("01", "04", "05")

    HEX_CHARS = set("0123456789abcdef")

    # A1b-S9-1: S9 has PICs at 0x55-0x57 and no BHB EEPROM at 0x50-0x52. A
    # non-0x04/0x05 first byte there is therefore NOT a corrupt hashboard, and
    # applying the BHB preamble whitelist would FALSE-BLOCK a healthy S9 install.
    # Ignore legacy raw EEPROM observations on am1.
    _board_family = detect_board_family(state)
    # Family classification deliberately refuses model-only Zynq inference,
    # because a model label must never select an AM1/AM2 writer.  EEPROM
    # interpretation is a narrower question: exact legacy S9-era product
    # labels are sufficient to know that 0x50-0x52 are not BHB04/05 EEPROMs.
    # Keep this explicit allow-list so S19/S21 strings cannot accidentally
    # inherit the legacy bypass.
    _legacy_product = re.sub(
        r"[^a-z0-9]+", "", _resolve_model_string(state).replace("antminer", "")
    )
    _legacy_s9_eeprom_layout = _legacy_product in {
        "s9",
        "s9i",
        "s9j",
        "s9d",
        "s9dual",
        "t9",
        "t9plus",
        "r4",
    }
    if _board_family == "am1" or _legacy_s9_eeprom_layout:
        eeprom_probe_items: list = []
        if state.eeprom_probe:
            out.append(PreflightCheck(
                Severity.INFO, "EEPROM preamble check skipped (am1/S9)",
                "S9 (am1) has no BHB-class hashboard EEPROM at 0x50-0x52. "
                "The legacy observation cannot establish hashboard identity.",
            ))
    else:
        eeprom_probe_items = list(state.eeprom_probe.items())
        # A1b-L3-1: am2/am3 carry a hashboard EEPROM. If the gate found no
        # populated entry AND i2c userspace tools were unavailable on the target,
        # the corruption gate could not run and would otherwise fall open
        # SILENTLY. Surface it (revives the previously-dead "probe skipped"
        # notice) so the operator re-probes before a persistent install.
        if _board_family in ("am2", "am3"):
            _populated = any(
                v and v.strip()
                and not all(b.lower() == "ff" for b in v.split() if len(b) == 2)
                for v in state.eeprom_probe.values()
            )
            if not _populated and (state.has_i2c_tools or "").lower() == "no":
                out.append(PreflightCheck(
                    Severity.WARNING, "hashboard EEPROM identity not probed",
                    "No readable hashboard EEPROM was found and i2c userspace "
                    "tools (i2cdump) were unavailable on the target, so the EEPROM "
                    "identity/corruption gate could not run. Install i2c-tools and "
                    "re-probe before a persistent install; do not treat the board "
                    "identity as confirmed.",
                ))
    for addr, hex_str in eeprom_probe_items:
        if not hex_str:
            continue
        bytes_seq = [b.lower() for b in hex_str.split() if len(b) == 2]
        if not bytes_seq:
            continue
        if any(b == "xx" or any(ch not in HEX_CHARS for ch in b) for b in bytes_seq):
            out.append(PreflightCheck(
                Severity.BLOCKER, f"EEPROM at {addr} untrusted header",
                "EEPROM read returned unknown/unreadable byte placeholders "
                f"({hex_str.strip()!r}). Hashboard identity is unreadable, "
                "so the unit is treated as untrusted rather than absent; "
                "refusing to energize, tune, or persistently install against it. "
                "Override (lab/recovery only, NOT recommended): "
                "--accept-degraded-hardware.",
                override_flag="--accept-degraded-hardware",
            ))
            continue
        if all(b == "ff" for b in bytes_seq):
            # All-0xff (even a short all-ff read) = unpopulated/absent slot, benign.
            continue
        if len(bytes_seq) < 4:
            # Populated but TOO SHORT to validate the preamble — a corrupt board
            # can glitch back a non-0xff partial reply; silently dropping it would
            # let an unconfirmed board identity pass. WARNING (non-blocking) so the
            # operator re-probes before energize/tune/persistent install.
            out.append(PreflightCheck(
                Severity.WARNING, f"EEPROM at {addr} malformed/short reply",
                f"Read returned {len(bytes_seq)} valid byte(s) "
                f"({hex_str.strip()!r}) — too short to confirm the hashboard "
                f"preamble. Board identity is UNCONFIRMED; re-probe before "
                f"energize/tune/persistent install.",
            ))
            continue
        first = bytes_seq[0]
        if first not in HEALTHY_EEPROM_PREAMBLE_BYTES:
            # POPULATED but UNTRUSTED identity. We already excluded the
            # all-0xff unpopulated/absent case above, so a first byte here
            # is present and is NONE of the whitelisted format_version
            # bytes (0x01 identity-only / 0x04 / 0x05) → corruption or an
            # unknown/non-standard hashboard. Energizing / tuning / a
            # persistent install against an untrusted board identity
            # violates the corruption-prevention guarantee (see :1231-1238
            # and PRODUCTION-READINESS-MATRIX §7 #15) — BLOCK it. The only
            # sanctioned bypass is the existing lab/recovery override
            # (--accept-degraded-hardware), which downgrades this to a
            # WARNING in the installer.
            out.append(PreflightCheck(
                Severity.BLOCKER, f"EEPROM at {addr} untrusted header",
                f"First byte 0x{first} is populated but matches no known "
                f"hashboard format_version "
                f"({', '.join('0x' + b for b in HEALTHY_EEPROM_PREAMBLE_BYTES)} "
                f"= format-1 identity-only / BHB42xxx / BHB56xxx-class). "
                f"This is an untrusted board "
                f"identity (EEPROM corruption or an unknown/non-standard "
                f"hashboard) — refusing to energize, tune, or persistently "
                f"install against it. (All-0xff unpopulated slots are benign "
                f"and handled separately.) EEPROM head: "
                f"{' '.join(bytes_seq[:8])}. Override (lab/recovery only, "
                f"NOT recommended): --accept-degraded-hardware.",
                override_flag="--accept-degraded-hardware",
            ))
        elif not state.hardware_profile or _header_status(state, addr) == "complete":
            from dcent_toolbox.core.eeprom_decoder import classify_eeprom

            classification = classify_eeprom(" ".join(bytes_seq))
            bus_note = ""
            if addr in state.eeprom_bus:
                bus_note = f" on i2c-{state.eeprom_bus[addr]}"
            out.append(PreflightCheck(
                Severity.INFO, f"EEPROM at {addr} preamble OK",
                f"Header 0x{first} 0x{bytes_seq[1]} ({classification.family}; "
                f"{classification.offline_status}){bus_note}",
            ))

    # Phase H.14: surface bosminer-detected model when running on a
    # BraiinsOS+ unit. This is far more reliable than raw-byte preamble
    # for variant disambiguation (e.g. distinguishing "S19K Pro NoPic"
    # from "S19 XP" — both have 0x05 0x11 preamble + BHB56xxx, but
    # different chip counts). License-clean: we run their binary on
    # hardware we own; we never extract or ship their AES key.
    if state.bosminer_detected_model:
        out.append(PreflightCheck(
            Severity.INFO,
            "Bosminer auto-detected model",
            f"`bosminer model -d` says: {state.bosminer_detected_model}",
        ))
    if state.bosminer_toml_model:
        out.append(PreflightCheck(
            Severity.INFO,
            "Bosminer config model",
            f"/etc/bosminer.toml model = {state.bosminer_toml_model}",
        ))

    return out


def check_sig_bypass_visibility(state: MinerState, board_family: str) -> list[PreflightCheck]:
    """Report-only stock-web-rail signature-bypass visibility (PR-018-FU1).

    Consults the host-side, ``device_contact: none``
    :func:`dcent_toolbox.preflight.sig_bypass_matrix.classify_sig_bypass`
    matrix so the operator sees, BEFORE any attempt, which Bitmain
    web-signature-bypass method (if any) the detected
    ``(model, firmware_version)`` resolves to — instead of flying blind
    into the trial-and-error ``build_signature_bypass`` →
    ``build_july2019_bypass`` sequence in ``cli/commands/unlock.py``.

    **This is preflight REPORTING only.** It NEVER returns a
    :data:`Severity.BLOCKER`, never appends to ``plan.blockers``, never
    auto-attempts a bypass, and never relaxes any confirmation. A
    ``NOT_BYPASSABLE`` / ``UNKNOWN`` verdict surfaces a conservative
    WARNING (verify-first / not flashable via the web-sig rail) so the
    plan is MORE cautious, never less. The trial-and-error sequence
    remains the *execution* fallback when the operator explicitly
    proceeds; this only adds the up-front *visibility*.

    Severity mapping (uses the EXISTING ``Severity`` vocabulary only —
    no new proof-ladder terms are invented here; the
    ``confirmation_required`` / ``not_attempted`` framing lives in the
    detail text, mapped onto INFO/WARNING):

      BYPASSABLE / CONDITIONALLY_BYPASSABLE
          → :data:`Severity.INFO` ("method X applicable").
      NOT_WEB_SIGNATURE_RAIL
          → :data:`Severity.INFO` (declares the wrong rail; the install
            planner's route registry already routes BB/AML/CV elsewhere
            — not a block, just visibility).
      NOT_BYPASSABLE
          → :data:`Severity.WARNING` (clear "not flashable via the
            web-sig rail; verify-first / use the SD-card rail" — a
            blocking-class *reason*, surfaced as a non-destructive
            warning so it does not alter the destructive gate set).
      UNKNOWN_NEEDS_HARDWARE
          → :data:`Severity.WARNING` (``confirmation_required``-class
            caution: the planner must NOT silently "try anyway").

    Args:
        state: Parsed miner state (``state.model`` /
            ``state.firmware_version`` are the only inputs consumed).
        board_family: The planner's already-resolved board family
            (``detect_board_family`` output) — passed as the explicit
            board-class hint so a S19j-Pro model name that spans
            Zynq/Amlogic/CVitek carriers resolves via the reliable
            SoC-probe family rather than an ambiguous model token.

    Returns:
        Exactly one :class:`PreflightCheck` (INFO or WARNING — never
        BLOCKER) describing the resolved verdict + its matrix-doc
        citation.
    """
    # Imported lazily so the historical SSH-probed preflight module has
    # no hard import dependency on the host-only matrix package and so
    # this stays a strictly additive, side-effect-free helper.
    from dcent_toolbox.preflight.sig_bypass_matrix import (
        BypassVerdict,
        classify_sig_bypass,
    )

    # Map the planner's board-family token onto the matrix's board-class
    # enum value strings. Only the families the matrix understands are
    # forwarded as an explicit hint; anything else is left to the
    # classifier's conservative model-token + UNKNOWN fallback (it never
    # returns an optimistic verdict on UNKNOWN).
    _FAMILY_TO_BOARD_CLASS = {
        "am1": "zynq",            # Zynq 7010 — S9 family
        "am2": "zynq",           # Zynq 7007S — S17/S19/S19j Pro Loki XIL
        "zynq": "zynq",
        "zynq-unknown": None,    # positively-unknown Zynq: let the matrix decide
        "am3-bb": "beaglebone",
        "amlogic": "amlogic",
        "cv1835": "cvitek",
    }
    explicit_board_class = _FAMILY_TO_BOARD_CLASS.get((board_family or "").lower())

    decision = classify_sig_bypass(
        state.model or "",
        state.firmware_version or "",
        explicit_board_class=explicit_board_class,
    )

    verdict = decision.verdict
    label_target = (
        f"{state.model or 'unknown-model'} / "
        f"{state.firmware_version or 'unknown-fw'}"
    )

    if verdict in (BypassVerdict.BYPASSABLE, BypassVerdict.CONDITIONALLY_BYPASSABLE):
        method = decision.primary_method.value
        cond = (
            "conditionally " if verdict == BypassVerdict.CONDITIONALLY_BYPASSABLE
            else ""
        )
        fb = ""
        if decision.fallback_methods:
            fb = (
                " · fallback: "
                + ", ".join(m.value for m in decision.fallback_methods)
            )
        rail_fb = (
            f" · reliable fallback rail: {decision.fallback_rail_hint}"
            if decision.fallback_rail_hint else ""
        )
        return [PreflightCheck(
            Severity.INFO,
            "Stock web-signature bypass: method applicable",
            (
                f"{label_target}: {cond}bypassable via web-sig rail — "
                f"primary method '{method}'{fb}{rail_fb}. This is "
                f"informational only; the unlock execution path still "
                f"requires explicit operator confirmation (no method is "
                f"auto-attempted from preflight). Cite: {decision.citation}."
            ),
        )]

    if verdict == BypassVerdict.NOT_WEB_SIGNATURE_RAIL:
        return [PreflightCheck(
            Severity.INFO,
            "Stock web-signature bypass: not the applicable rail",
            (
                f"{label_target}: the CGI/runme web-signature bypass does "
                f"NOT apply to this control board — the install planner "
                f"routes it via {decision.fallback_rail_hint or 'a non-web rail'} "
                f"(no web-sig defeat is attempted or needed). "
                f"{decision.rationale} Cite: {decision.citation}."
            ),
        )]

    if verdict == BypassVerdict.NOT_BYPASSABLE:
        return [PreflightCheck(
            Severity.WARNING,
            "Stock web-signature bypass: NOT bypassable (verify-first)",
            (
                f"{label_target}: no corpus-attested working web-signature "
                f"bypass — this target is NOT flashable via the web-sig "
                f"rail. Recommended path: {decision.fallback_rail_hint or 'SD-card rail'} "
                f"(verify-first). The trial-and-error unlock sequence may "
                f"still be attempted if the operator explicitly proceeds, "
                f"but it is expected to fail; treat success as proof-pending "
                f"until SSH actually opens. {decision.rationale} "
                f"Cite: {decision.citation}."
            ),
        )]

    # BypassVerdict.UNKNOWN_NEEDS_HARDWARE — confirmation_required-class
    # caution. The planner must NOT downgrade this to "try anyway
    # silently"; the uncertainty is surfaced so the operator decides.
    return [PreflightCheck(
        Severity.WARNING,
        "Stock web-signature bypass: UNKNOWN (needs hardware confirmation)",
        (
            f"{label_target}: bypassability could not be resolved from "
            f"the detected model + firmware-version string — the matrix "
            f"is conservative and returns UNKNOWN rather than an "
            f"optimistic 'bypassable'. Do NOT assume the web-sig rail "
            f"will work; confirm on hardware or prefer "
            f"{decision.fallback_rail_hint or 'the SD-card rail'}. The "
            f"trial-and-error unlock sequence is unchanged but its "
            f"outcome remains proof-pending here. {decision.rationale} "
            f"Cite: {decision.citation}."
        ),
    )]


def has_blockers(checks: list[PreflightCheck]) -> bool:
    """Return True if any check is a blocker."""
    return any(c.severity == Severity.BLOCKER for c in checks)


def _int(s: str) -> int:
    """Safe int conversion."""
    try:
        return int(s)
    except (ValueError, TypeError):
        return 0
