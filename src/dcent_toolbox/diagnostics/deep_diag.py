# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Deep hardware diagnostics — hw_diag.sh-level checks via SSH.

Comprehensive health check covering SoC identification, FPGA status,
I2C bus scanning, NAND health, fan control, temperature sensors,
and kernel error detection. Based on our hw_diag.sh tool.

Works on: Zynq (S9/S17/S19), Amlogic (S21), BeagleBone, CVitek
"""

from __future__ import annotations

from dataclasses import dataclass, field

from dcent_toolbox.core.miner import Miner
from dcent_toolbox.core.credentials import get_credentials
from dcent_toolbox.transport.ssh import ssh_command
from dcent_toolbox.utils.logging import log


@dataclass
class DeepDiagResult:
    """Comprehensive hardware diagnostic report."""
    ip: str
    soc_type: str = "unknown"
    soc_id: str = ""

    # CPU  (None = probe not read — never conflate an unread count with a real 0)
    cpu_online: int | None = None
    cpu_possible: int | None = None
    cpu_freq_mhz: int = 0
    cpu_boot_failures: bool = False

    # Memory
    ram_total_mb: int = 0
    ram_free_mb: int = 0
    ram_available_mb: int = 0

    # NAND/Storage
    mtd_partitions: list[dict] = field(default_factory=list)
    nand_bad_blocks: int = 0
    ubi_wear_level: int = 0
    disk_usage_pct: int = 0

    # FPGA (Zynq only)
    fpga_state: str = ""
    fpga_done: bool = False
    uio_count: int = 0
    fpga_bitstream_id: str = ""

    # I2C
    i2c_devices: dict[str, list[str]] = field(default_factory=dict)
    hash_boards_detected: int = 0

    # Fans  (fan_pwm_pct None = PWM register not read, NOT commanded-0)
    fan_pwm_pct: int | None = None
    fan_rpms: list[int] = field(default_factory=list)
    dead_fans: int = 0

    # Temperature  (soc_temp_c None = die temp not measured, never a real 0C)
    soc_temp_c: float | None = None
    vccint_mv: int = 0
    vccaux_mv: int = 0
    board_temps: list[float] = field(default_factory=list)

    # Network
    eth_speed: str = ""
    eth_ip: str = ""
    dns_ok: bool = False

    # Mining
    firmware_type: str = ""
    mining_process: str = ""
    load_avg: str = ""

    # Kernel
    kernel_errors: int = 0
    axi_faults: int = 0
    nand_errors: int = 0

    # Overall
    warnings: list[str] = field(default_factory=list)
    failures: list[str] = field(default_factory=list)

    @property
    def health_score(self) -> int:
        """0-100 health score based on diagnostic results."""
        score = 100
        score -= len(self.failures) * 15
        score -= len(self.warnings) * 5
        score -= self.dead_fans * 20
        score -= min(self.kernel_errors, 10) * 2
        if self.nand_bad_blocks > 10:
            score -= 10
        if self.cpu_boot_failures:
            score -= 20
        return max(0, score)

    def to_dict(self) -> dict:
        return {
            "ip": self.ip,
            "soc_type": self.soc_type,
            "health_score": self.health_score,
            "cpu": {"online": self.cpu_online, "possible": self.cpu_possible},
            "memory": {"total_mb": self.ram_total_mb, "free_mb": self.ram_free_mb},
            "nand": {"bad_blocks": self.nand_bad_blocks, "partitions": len(self.mtd_partitions)},
            "fpga": {"state": self.fpga_state, "done": self.fpga_done, "uio_count": self.uio_count},
            "i2c": {"boards_detected": self.hash_boards_detected, "devices": self.i2c_devices},
            "fans": {"pwm_pct": self.fan_pwm_pct, "rpms": self.fan_rpms, "dead": self.dead_fans},
            "temperature": {"soc_c": self.soc_temp_c, "boards": self.board_temps},
            "network": {"speed": self.eth_speed, "ip": self.eth_ip},
            "mining": {"firmware": self.firmware_type, "process": self.mining_process},
            "kernel": {"errors": self.kernel_errors, "axi_faults": self.axi_faults},
            "warnings": self.warnings,
            "failures": self.failures,
        }


def assess_fans(fan_rpms: list[int], fan_pwm_pct: int | None) -> tuple[int, str | None]:
    """S5-2: count dead fans + build an optional failure message. Pure/testable.

    A 0-RPM channel is a DEAD fan only when something proves the fans SHOULD be
    spinning: another fan on the board is spinning, or the PWM is commanded > 0.
    At PWM 0 with all fans idle, 0 RPM is expected (mirrors the false-dead-fan
    caution in the probe). ``fan_pwm_pct`` may be ``None`` when the PWM register
    was never read (non-Zynq board / devmem failed) — an UNKNOWN PWM is not a
    commanded-on signal, so it never on its own promotes a 0-RPM channel to
    dead; the caller flags the all-zero-with-unknown-PWM case as a WARNING.
    Returns ``(dead_count, failure_msg_or_None)``; an empty rpm list (no readable
    tachometer) returns ``(0, None)`` — the caller raises a WARNING for that case
    instead of silently scoring a clean 100.
    """
    if not fan_rpms:
        return 0, None
    spinning = [r for r in fan_rpms if r > 0]
    zero = [r for r in fan_rpms if r == 0]
    pwm_commanded = fan_pwm_pct is not None and fan_pwm_pct > 0
    if zero and (spinning or pwm_commanded):
        why = "other fans spin" if spinning else f"PWM={fan_pwm_pct}%"
        return len(zero), (
            f"{len(zero)} fan(s) reporting 0 RPM while {why} (seized/disconnected)"
        )
    return 0, None


async def run_deep_diagnostics(
    miner: Miner,
    password: str | None = None,
) -> DeepDiagResult:
    """Run comprehensive hardware diagnostics on a miner via SSH.

    Equivalent to running hw_diag.sh but driven from Python.
    """
    result = DeepDiagResult(ip=miner.ip)

    if not miner.has_ssh:
        result.failures.append("SSH not available")
        return result

    # Authenticate
    creds = get_credentials(miner.firmware, password=password)
    user, pwd = None, None
    for u, p in creds:
        output = await ssh_command(miner.ip, u, p, "echo OK", timeout=5.0)
        if output and "OK" in output:
            user, pwd = u, p
            break
    if not user:
        result.failures.append("SSH authentication failed")
        return result

    async def run(cmd: str, timeout: float = 10.0) -> str:
        output = await ssh_command(miner.ip, user, pwd, cmd, timeout=timeout)
        return (output or "").strip()

    # --- SoC Identification ---
    soc_output = await run(
        "cat /sys/devices/soc0/soc_id 2>/dev/null || "
        "cat /proc/device-tree/compatible 2>/dev/null | tr '\\0' '\\n'"
    )
    if "zynq" in soc_output.lower():
        result.soc_type = "zynq"
    elif "amlogic" in soc_output.lower() or "meson" in soc_output.lower():
        result.soc_type = "amlogic"
    elif "am33" in soc_output.lower():
        result.soc_type = "beaglebone"
    elif "cvitek" in soc_output.lower() or "cv18" in soc_output.lower():
        result.soc_type = "cvitek"
    result.soc_id = soc_output.split("\n")[0] if soc_output else ""

    # --- CPU ---
    cpu_online = await run("cat /sys/devices/system/cpu/online 2>/dev/null")
    if cpu_online:
        # Parse "0-1" format. Guard malformed output (this is the twin of the
        # cpu_possible parse below, which was already guarded — a diagnostic
        # must fail-soft on unexpected firmware output, not crash the whole run).
        try:
            parts = cpu_online.split("-")
            result.cpu_online = (
                int(parts[1]) - int(parts[0]) + 1 if len(parts) == 2 else 1
            )
        except ValueError:
            pass

    # cpu_possible was declared + emitted in to_dict but never assigned (always
    # reported 0). Read it so the count is real; both fields stay None if unread.
    cpu_possible = await run("cat /sys/devices/system/cpu/possible 2>/dev/null")
    if cpu_possible:
        try:
            parts = cpu_possible.split("-")
            result.cpu_possible = (
                int(parts[1]) - int(parts[0]) + 1 if len(parts) == 2 else 1
            )
        except ValueError:
            pass

    # dmesg-derived signals (CPU-boot / kernel / AXI / NAND errors) are only
    # meaningful if the kernel log is readable; a restricted (kernel.dmesg_restrict)
    # or non-root dmesg yields empty output that would otherwise score as "clean".
    # Probe availability once and warn at the end if it was blind.
    dmesg_readable = bool(await run("dmesg 2>/dev/null | head -1"))

    cpu_fail = await run("dmesg 2>/dev/null | grep -c 'CPU.*failed' 2>/dev/null")
    if cpu_fail and cpu_fail.isdigit() and int(cpu_fail) > 0:
        result.cpu_boot_failures = True
        result.warnings.append(f"CPU boot failures detected: {cpu_fail}")

    # --- Memory ---
    mem_output = await run("cat /proc/meminfo 2>/dev/null | head -3")
    for line in mem_output.split("\n"):
        # /proc/meminfo is usually well-formed, but a restricted/odd firmware can
        # emit a valueless or non-numeric line — fail-soft rather than crash.
        try:
            if "MemTotal" in line:
                result.ram_total_mb = int(line.split()[1]) // 1024
            elif "MemFree" in line:
                result.ram_free_mb = int(line.split()[1]) // 1024
            elif "MemAvailable" in line:
                result.ram_available_mb = int(line.split()[1]) // 1024
        except (ValueError, IndexError):
            pass

    # --- NAND / MTD ---
    mtd_output = await run("cat /proc/mtd 2>/dev/null")
    for line in mtd_output.split("\n"):
        if line.startswith("mtd"):
            parts = line.split(":")
            if len(parts) >= 2:
                rest = parts[1].strip().split()
                if len(rest) >= 3:
                    try:
                        size = int(rest[0], 16)
                    except ValueError:
                        continue  # not a valid /proc/mtd line — skip, don't crash
                    result.mtd_partitions.append({
                        "dev": parts[0].strip(),
                        "size": size,
                        "name": " ".join(rest[2:]).strip('"'),
                    })

    # Bad blocks
    bad_blocks = await run(
        "cat /sys/class/ubi/ubi*/bad_peb_count 2>/dev/null | "
        "awk '{s+=$1} END{print s}'"
    )
    if bad_blocks and bad_blocks.isdigit():
        result.nand_bad_blocks = int(bad_blocks)
        if result.nand_bad_blocks > 10:
            result.warnings.append(f"NAND bad blocks: {result.nand_bad_blocks}")

    # Disk usage
    df_output = await run("df / 2>/dev/null | tail -1")
    if df_output:
        parts = df_output.split()
        for p in parts:
            if p.endswith("%"):
                result.disk_usage_pct = int(p.rstrip("%"))
                if result.disk_usage_pct > 90:
                    result.warnings.append(f"Disk usage: {result.disk_usage_pct}%")

    # --- FPGA (Zynq) ---
    if result.soc_type == "zynq":
        fpga_state = await run(
            "cat /sys/class/fpga_manager/fpga0/state 2>/dev/null"
        )
        result.fpga_state = fpga_state

        # DEVCFG_STATUS register: 0xF8007014, bit 2 = PCFG_DONE (Xilinx UG585)
        # NOT 0xF8007080 which is DEVCFG_LOCK (debug register)
        fpga_done = await run(
            "devmem 0xF8007014 32 2>/dev/null"
        )
        if fpga_done:
            try:
                val = int(fpga_done, 0)
                result.fpga_done = bool(val & (1 << 2))
            except ValueError:
                pass

        uio_count = await run("ls -d /dev/uio* 2>/dev/null | wc -l")
        if uio_count and uio_count.isdigit():
            result.uio_count = int(uio_count)

    # --- I2C Devices ---
    i2c_buses = await run("ls /dev/i2c-* 2>/dev/null")
    if i2c_buses:
        for bus_path in i2c_buses.split("\n"):
            bus_path = bus_path.strip()
            if not bus_path:
                continue
            bus_num = bus_path.split("-")[-1]
            devices = await run(
                f"i2cdetect -y {bus_num} 2>/dev/null | "
                f"grep -oE '[0-9a-f][0-9a-f]' | grep -v '^--'"
            )
            if devices:
                addrs = [a.strip() for a in devices.split("\n") if a.strip() and a.strip() != "--"]
                if addrs:
                    result.i2c_devices[f"i2c-{bus_num}"] = addrs

        # Count hash boards (PIC addresses 0x55-0x57)
        pic_addrs = {"55", "56", "57"}
        for bus, addrs in result.i2c_devices.items():
            for addr in addrs:
                if addr in pic_addrs:
                    result.hash_boards_detected += 1

    # --- Fans ---
    if result.soc_type == "zynq":
        fan_pwm = await run("devmem 0x42800010 32 2>/dev/null")
        if fan_pwm:
            try:
                pwm_val = int(fan_pwm, 0)
                result.fan_pwm_pct = pwm_val * 100 // 255
            except ValueError:
                pass

        # 0x42800014 is the SECOND fan-control PWM channel, not a tachometer —
        # reading it as RPM gives false dead-fan hits whenever PWM ch2 == 0.
        # FPGA tach registers are on different, board-variant addresses not
        # in scope here; rely on the hwmon sysfs path below for RPM data.

    # hwmon fans (generic)
    fan_output = await run("cat /sys/class/hwmon/*/fan*_input 2>/dev/null")
    if fan_output:
        for line in fan_output.split("\n"):
            if line.strip().isdigit():
                result.fan_rpms.append(int(line.strip()))

    # S5-2: `dead_fans` was declared, penalized in `health_score` (-20 each), and
    # emitted in `to_dict` — but NEVER assigned, so a seized fan scored a clean
    # 100 and a tech could ship it. Populate it via the pure `assess_fans` helper.
    if result.fan_rpms:
        result.dead_fans, dead_fan_msg = assess_fans(result.fan_rpms, result.fan_pwm_pct)
        if dead_fan_msg:
            result.failures.append(dead_fan_msg)
        elif result.fan_pwm_pct is None and all(r == 0 for r in result.fan_rpms):
            # Every tachometer reads 0 but the commanded PWM was never read
            # (non-Zynq board, or devmem failed) — a seized bank is
            # indistinguishable from intentionally-idle fans. Do NOT score a
            # clean 0-dead; surface it as unverified.
            result.warnings.append(
                "all fans reading 0 RPM but commanded PWM is unknown — fan "
                "health unconfirmed (possible seized bank)"
            )
    else:
        # No readable tachometer at all — do NOT silently score a clean 100.
        result.warnings.append(
            "no fan tachometer readable (hwmon fan*_input absent) — fan health "
            "could not be verified"
        )

    # --- Temperature ---
    if result.soc_type == "zynq":
        # XADC temperature
        xadc_temp = await run(
            "cat /sys/bus/iio/devices/iio\\:device0/in_temp0_raw 2>/dev/null"
        )
        if xadc_temp and xadc_temp.isdigit():
            raw = int(xadc_temp)
            result.soc_temp_c = round((raw >> 4) * 503.975 / 4096 - 273.15, 1)

    # hwmon temps (generic)
    temp_output = await run("cat /sys/class/hwmon/*/temp*_input 2>/dev/null")
    if temp_output:
        for line in temp_output.split("\n"):
            if line.strip().isdigit():
                temp = int(line.strip()) / 1000.0  # millidegrees
                result.board_temps.append(round(temp, 1))

    # Temperature safety thresholds. soc_temp_c is None when the die temp could
    # not be measured (non-Zynq board, or Zynq XADC path absent) — never treat an
    # unread sensor as a cold, safe chip.
    if result.soc_temp_c is not None and result.soc_temp_c > 85:
        result.failures.append(f"SoC over-temperature: {result.soc_temp_c}C (limit 85C)")
    elif result.soc_temp_c is not None and result.soc_temp_c > 75:
        result.warnings.append(f"SoC temperature elevated: {result.soc_temp_c}C")
    elif result.soc_temp_c is None and not result.board_temps:
        # Neither the SoC die nor any board sensor was readable — thermal health
        # is unverified; do NOT let a possibly-overheating unit score a clean 100.
        result.warnings.append(
            "SoC die temperature unreadable (XADC + hwmon temps absent) — "
            "thermal health could not be verified"
        )

    for temp in result.board_temps:
        if temp > 95:
            result.failures.append(f"Board over-temperature: {temp}C — immediate danger")
        elif temp > 80:
            result.warnings.append(f"Board running hot: {temp}C")

    # --- Network ---
    eth_speed = await run(
        "cat /sys/class/net/eth0/speed 2>/dev/null"
    )
    if eth_speed and eth_speed.isdigit():
        result.eth_speed = f"{eth_speed} Mbps"

    eth_ip = await run(
        "ip addr show eth0 2>/dev/null | grep 'inet ' | awk '{print $2}'"
    )
    result.eth_ip = eth_ip.split("/")[0] if eth_ip else ""

    # --- Mining Process ---
    proc_output = await run(
        "ps w 2>/dev/null | grep -iE 'miner|bm|cg|dash|bosm|dcentrald' | grep -v grep"
    )
    if proc_output:
        if "dcentrald" in proc_output:
            result.firmware_type = "dcentos"
            result.mining_process = "dcentrald"
        elif "bosminer" in proc_output:
            result.firmware_type = "braiinsos"
            result.mining_process = "bosminer"
        elif "dashd" in proc_output:
            result.firmware_type = "vnish"
            result.mining_process = "dashd"
        elif "bmminer" in proc_output:
            result.firmware_type = "stock"
            result.mining_process = "bmminer"
        elif "cgminer" in proc_output:
            result.firmware_type = "stock"
            result.mining_process = "cgminer"

    load_avg = await run("cat /proc/loadavg 2>/dev/null")
    result.load_avg = load_avg

    # --- Kernel Errors ---
    error_count = await run(
        "dmesg 2>/dev/null | grep -ciE 'error|panic|oops|fault' 2>/dev/null"
    )
    if error_count and error_count.isdigit():
        result.kernel_errors = int(error_count)

    axi_count = await run(
        "dmesg 2>/dev/null | grep -c 'axi' 2>/dev/null"
    )
    if axi_count and axi_count.isdigit():
        result.axi_faults = int(axi_count)
        if result.axi_faults > 0:
            result.warnings.append(f"AXI bus faults: {result.axi_faults}")

    nand_err = await run(
        "dmesg 2>/dev/null | grep -ciE 'nand.*error|ubi.*error' 2>/dev/null"
    )
    if nand_err and nand_err.isdigit():
        result.nand_errors = int(nand_err)
        if result.nand_errors > 0:
            result.warnings.append(f"NAND errors in dmesg: {result.nand_errors}")

    # dmesg was unreadable → the four dmesg-derived error signals above are
    # unverified, NOT proven-clean.
    if not dmesg_readable:
        result.warnings.append(
            "kernel log (dmesg) unreadable — CPU-boot / kernel / AXI / NAND "
            "error signals could not be verified"
        )

    # Coverage floor: absence-of-data must not read as health. If almost none of
    # the core hardware probes returned data (an SSH-reachable but stripped /
    # unresponsive target), flag the score as partial rather than verified-healthy.
    core_probe_hits = sum(bool(x) for x in (
        result.soc_id,
        result.ram_total_mb,
        result.mtd_partitions,
        result.fan_rpms or result.board_temps,
        result.cpu_online,
    ))
    if core_probe_hits <= 1:
        result.warnings.append(
            f"health_score is partial: only {core_probe_hits}/5 core hardware "
            "probes returned data — treat as indeterminate, not verified-healthy"
        )

    return result
