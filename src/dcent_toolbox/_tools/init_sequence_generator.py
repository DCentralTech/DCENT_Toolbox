#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""
init_sequence_generator.py -- ASIC Initialization Sequence Builder

Generates complete initialization sequences for BM13xx ASIC chip chains,
ready to send over serial UART. Supports BM1366, BM1368, BM1370, BM1397,
and BM1362 chips.

Generated sequences include:
  1. Chip detection (read register 0x00 broadcast)
  2. Chain inactive (stop relay for enumeration)
  3. Address assignment (each chip gets unique address)
  4. Baud rate configuration
  5. Frequency configuration (PLL setup)
  6. Voltage domain configuration hints
  7. Core register initialization
  8. Ticket mask (difficulty) configuration
  9. Version rolling enable (BM1366+)

Usage:
  # Generate default BM1366 init for 110 chips
  python init_sequence_generator.py --chip bm1366 --chips 110

  # Generate BM1397 init with custom frequency
  python init_sequence_generator.py --chip bm1397 --chips 63 --freq 500

  # Generate with annotated output
  python init_sequence_generator.py --chip bm1366 --chips 10 --output annotated

  # Generate as Python byte arrays
  python init_sequence_generator.py --chip bm1370 --chips 91 --output python

  # Custom frequency and voltage
  python init_sequence_generator.py --chip bm1366 --chips 110 --freq 500 --voltage 0.40

  # Run built-in tests
  python init_sequence_generator.py --test

Examples:
  python init_sequence_generator.py --chip bm1366 --chips 110
  python init_sequence_generator.py --chip bm1397 --chips 63 --freq 400 --output annotated
  python init_sequence_generator.py --chip bm1370 --chips 91 --output python
"""

import argparse
import struct
import sys

# ---------------------------------------------------------------------------
# CRC Functions (self-contained, copied from verify_crc.py)
# ---------------------------------------------------------------------------


def crc5(data: bytes) -> int:
    """CRC-5 (poly 0x05, init 0x1F) for ASIC command packets.

    The algorithm processes each bit MSB-first. The feedback polynomial is
    x^5 + x^2 + 1 with an initial register of 0x1F (all ones in 5 bits).
    """
    crc = 0x1F
    for byte_val in data:
        for bit_pos in range(7, -1, -1):
            bit = (byte_val >> bit_pos) & 1
            new_bit = ((crc >> 4) ^ bit) & 1
            crc = ((crc << 1) | new_bit) ^ (new_bit << 2)
            crc &= 0x1F
    return crc

# ---------------------------------------------------------------------------
# Protocol Constants
# ---------------------------------------------------------------------------

TX_PREAMBLE = bytes([0x55, 0xAA])

TYPE_CMD     = 0x40
TYPE_JOB     = 0x20
GROUP_SINGLE = 0x00
GROUP_ALL    = 0x10
CMD_SETADDRESS = 0x00
CMD_WRITE      = 0x01
CMD_READ       = 0x02
CMD_INACTIVE   = 0x03

# Crystal frequency
FCLKI = 25.0  # MHz

# ---------------------------------------------------------------------------
# Chip Configurations
# ---------------------------------------------------------------------------

CHIP_CONFIGS = {
    "bm1366": {
        "chip_id": 0x1366,
        "cores": 894,
        "cores_per_group": 8,   # small core groups
        "default_chips": 110,
        "response_len": 11,
        "job_id_increment": 8,
        "default_freq_mhz": 500,
        "freq_range": (100, 800),
        "fbdiv_range": (144, 235),
        "pll_vco_threshold": 2400,  # MHz, above this use 0x50
        "default_voltage": 0.40,
        "do_not_respond_val": 0x00070000,
        "core_reg_init": [
            (0x3C, 0x80000540),  # Core reg 0: clock delay, MMEN enable
            (0x3C, 0x80000510),  # Core reg 0: variant
        ],
        "misc_control_init": 0xFF0FC100,
        "io_driver_init": 0x02111111,
        "analog_mux_init": 0x00000003,
        "fast_uart_config": 0x00000000,
        "version_rolling": True,
        "version_mask": 0x1FFFE000,
    },
    "bm1368": {
        "chip_id": 0x1368,
        "cores": 864,
        "cores_per_group": 16,
        "default_chips": 108,
        "response_len": 11,
        "job_id_increment": 24,
        "default_freq_mhz": 525,
        "freq_range": (100, 800),
        "fbdiv_range": (144, 235),
        "pll_vco_threshold": 2400,
        "default_voltage": 1.20,
        "do_not_respond_val": 0x00070000,
        "core_reg_init": [
            (0x3C, 0x80000540),
            (0x3C, 0x80000510),
        ],
        "misc_control_init": 0xFF0FC100,
        "io_driver_init": 0x02111111,
        "analog_mux_init": 0x00000003,
        "fast_uart_config": 0x00000000,
        "version_rolling": True,
        "version_mask": 0x1FFFE000,
    },
    "bm1370": {
        "chip_id": 0x1370,
        "cores": 1024,
        "cores_per_group": 16,
        "default_chips": 91,
        "response_len": 11,
        "job_id_increment": 24,
        "default_freq_mhz": 575,
        "freq_range": (100, 900),
        "fbdiv_range": (160, 239),
        "pll_vco_threshold": 2400,
        "default_voltage": 0.35,
        "do_not_respond_val": 0x00070000,
        "core_reg_init": [
            (0x3C, 0x80000540),
            (0x3C, 0x80000510),
        ],
        "misc_control_init": 0xFF0FC100,
        "io_driver_init": 0x02111111,
        "analog_mux_init": 0x00000003,
        "fast_uart_config": 0x00000000,
        "version_rolling": True,
        "version_mask": 0x1FFFE000,
    },
    "bm1397": {
        "chip_id": 0x1397,
        "cores": 672,
        "cores_per_group": 8,
        "default_chips": 63,
        "response_len": 9,
        "job_id_increment": 4,
        "default_freq_mhz": 400,
        "freq_range": (100, 700),
        "fbdiv_range": (60, 200),
        "pll_vco_threshold": 0,  # BM1397 uses fixed 0x40
        "default_voltage": 0.35,
        "do_not_respond_val": 0x00070000,
        "core_reg_init": [
            (0x3C, 0x80000540),
        ],
        "misc_control_init": 0x00000000,
        "io_driver_init": 0x02111111,
        "analog_mux_init": 0x00000003,
        "fast_uart_config": 0x00000000,
        "version_rolling": False,
        "version_mask": 0,
    },
    "bm1362": {
        "chip_id": 0x1362,
        "cores": 896,
        "cores_per_group": 8,
        "default_chips": 126,
        "response_len": 11,
        "job_id_increment": 8,
        "default_freq_mhz": 500,
        "freq_range": (100, 800),
        "fbdiv_range": (144, 235),
        "pll_vco_threshold": 2400,
        "default_voltage": 0.32,
        "do_not_respond_val": 0x00070000,
        "core_reg_init": [
            (0x3C, 0x80000540),
            (0x3C, 0x80000510),
        ],
        "misc_control_init": 0xFF0FC100,
        "io_driver_init": 0x02111111,
        "analog_mux_init": 0x00000003,
        "fast_uart_config": 0x00000000,
        "version_rolling": True,
        "version_mask": 0x1FFFE000,
    },
}


# ---------------------------------------------------------------------------
# Frame Building Functions
# ---------------------------------------------------------------------------

def build_cmd_frame(header: int, data: bytes) -> bytes:
    """Build a complete CMD frame with CRC5."""
    length = len(data) + 3
    payload = bytes([header, length]) + data
    crc = crc5(payload)
    return TX_PREAMBLE + payload + bytes([crc])


def cmd_chain_inactive() -> bytes:
    """Build Chain Inactive command (broadcast)."""
    return build_cmd_frame(TYPE_CMD | GROUP_ALL | CMD_INACTIVE, bytes([0x00, 0x00]))


def cmd_set_address(addr: int) -> bytes:
    """Build Set Chip Address command."""
    return build_cmd_frame(TYPE_CMD | GROUP_SINGLE | CMD_SETADDRESS, bytes([addr, 0x00]))


def cmd_read_register(chip_addr: int, reg_addr: int, broadcast: bool = True) -> bytes:
    """Build Read Register command."""
    group = GROUP_ALL if broadcast else GROUP_SINGLE
    return build_cmd_frame(TYPE_CMD | group | CMD_READ, bytes([chip_addr, reg_addr]))


def cmd_write_register(chip_addr: int, reg_addr: int, value: int,
                       broadcast: bool = True) -> bytes:
    """Build Write Register command."""
    group = GROUP_ALL if broadcast else GROUP_SINGLE
    data = bytes([chip_addr, reg_addr,
                  (value >> 24) & 0xFF,
                  (value >> 16) & 0xFF,
                  (value >> 8) & 0xFF,
                  value & 0xFF])
    return build_cmd_frame(TYPE_CMD | group | CMD_WRITE, data)


# ---------------------------------------------------------------------------
# PLL Frequency Calculation
# ---------------------------------------------------------------------------

def calculate_pll_params(target_freq_mhz: float, chip_type: str) -> dict:
    """Calculate PLL parameters for a target frequency.

    PLL formula: fPLL = fCLKI * FBDIV / (REFDIV * POSTDIV1 * POSTDIV2)
    where fCLKI = 25 MHz

    Returns dict with FBDIV, REFDIV, POSTDIV1, POSTDIV2, actual_freq_mhz.
    """
    config = CHIP_CONFIGS[chip_type]
    fbdiv_min, fbdiv_max = config["fbdiv_range"]

    best = None
    best_error = float('inf')

    # Search for best PLL parameters
    for refdiv in range(1, 4):
        for postdiv1 in range(1, 8):
            for postdiv2 in range(1, 8):
                # Constraint: postdiv1 >= postdiv2 for stability
                if postdiv2 > postdiv1:
                    continue
                fbdiv_exact = target_freq_mhz * refdiv * postdiv1 * postdiv2 / FCLKI
                fbdiv = round(fbdiv_exact)
                if fbdiv < fbdiv_min or fbdiv > fbdiv_max:
                    continue
                actual = FCLKI * fbdiv / (refdiv * postdiv1 * postdiv2)
                error = abs(actual - target_freq_mhz)
                if error < best_error:
                    best_error = error
                    best = {
                        "fbdiv": fbdiv,
                        "refdiv": refdiv,
                        "postdiv1": postdiv1,
                        "postdiv2": postdiv2,
                        "actual_freq_mhz": actual,
                        "error_mhz": error,
                        "vco_freq_mhz": FCLKI * fbdiv / refdiv,
                    }

    if best is None:
        # Fallback: simple parameters
        fbdiv = max(fbdiv_min, min(fbdiv_max, round(target_freq_mhz / FCLKI)))
        best = {
            "fbdiv": fbdiv,
            "refdiv": 1,
            "postdiv1": 1,
            "postdiv2": 1,
            "actual_freq_mhz": FCLKI * fbdiv,
            "error_mhz": abs(FCLKI * fbdiv - target_freq_mhz),
            "vco_freq_mhz": FCLKI * fbdiv,
        }

    return best


def pll_params_to_register(params: dict, chip_type: str) -> int:
    """Convert PLL parameters to a 32-bit register value.

    Register format (typical):
        bits[31:24] = VCO scaling byte (0x40 for BM1397, 0x40/0x50 for others)
        bits[23:16] = FBDIV
        bits[15:8]  = REFDIV (lower 6 bits)
        bits[7:4]   = POSTDIV1 (lower 3 bits)
        bits[3:0]   = POSTDIV2 (lower 3 bits)
    """
    config = CHIP_CONFIGS[chip_type]

    # VCO scaling byte
    vco_byte = 0x40
    if config["pll_vco_threshold"] > 0 and params["vco_freq_mhz"] >= config["pll_vco_threshold"]:
        vco_byte = 0x50

    fbdiv = params["fbdiv"] & 0xFF
    refdiv = params["refdiv"] & 0x3F
    postdiv1 = params["postdiv1"] & 0x07
    postdiv2 = params["postdiv2"] & 0x07

    return (vco_byte << 24) | (fbdiv << 16) | (refdiv << 8) | (postdiv1 << 4) | postdiv2


# ---------------------------------------------------------------------------
# Baud Rate Calculation
# ---------------------------------------------------------------------------

def calculate_baud_params(target_baud: int) -> dict:
    """Calculate baud rate denominator for MISC_CONTROL register.

    Baud = 25MHz / ((denominator + 1) * 8)
    Default: denominator=26 -> 115,749 bps
    """
    denominator = round(25000000 / (target_baud * 8)) - 1
    denominator = max(0, min(255, denominator))
    actual_baud = 25000000 // ((denominator + 1) * 8)
    return {
        "denominator": denominator,
        "actual_baud": actual_baud,
    }


# ---------------------------------------------------------------------------
# Init Sequence Generator
# ---------------------------------------------------------------------------

class InitSequenceEntry:
    """Represents one step in an init sequence."""

    def __init__(self, frame: bytes, description: str, phase: str = ""):
        self.frame = frame
        self.description = description
        self.phase = phase

    def hex(self) -> str:
        return self.frame.hex()

    def __repr__(self):
        return f"<{self.description}: {self.hex()}>"


def generate_init_sequence(chip_type: str, num_chips: int,
                           target_freq_mhz: float = None,
                           target_voltage: float = None,
                           target_baud: int = 115200,
                           ticket_mask: int = 0x00,
                           enable_version_rolling: bool = True) -> list:
    """Generate a complete initialization sequence for a chain of ASICs.

    Args:
        chip_type: One of 'bm1366', 'bm1368', 'bm1370', 'bm1397', 'bm1362'
        num_chips: Number of chips in the chain (1-255)
        target_freq_mhz: Target hash frequency in MHz (None for chip default)
        target_voltage: Target voltage (for annotation only, actual voltage is set via I2C PIC)
        target_baud: UART baud rate (default 115200)
        ticket_mask: Difficulty ticket mask value
        enable_version_rolling: Enable hardware version rolling (BM1366+ only)

    Returns:
        List of InitSequenceEntry objects
    """
    config = CHIP_CONFIGS[chip_type]
    if target_freq_mhz is None:
        target_freq_mhz = config["default_freq_mhz"]
    if target_voltage is None:
        target_voltage = config["default_voltage"]

    sequence = []

    # ---- Phase 1: Chip Detection ----
    sequence.append(InitSequenceEntry(
        cmd_read_register(0x00, 0x00, broadcast=True),
        "Read CHIP_ADDR (0x00) broadcast -- detect chips on chain",
        phase="DETECT",
    ))

    # ---- Phase 2: Chain Inactive ----
    # Send 3x as per ESP-Miner convention
    for i in range(3):
        sequence.append(InitSequenceEntry(
            cmd_chain_inactive(),
            f"Chain Inactive ({i+1}/3) -- disable relay for enumeration",
            phase="ENUMERATE",
        ))

    # ---- Phase 3: Address Assignment ----
    for chip_idx in range(num_chips):
        addr = chip_idx * 2  # Addresses: 0x00, 0x02, 0x04, ...
        if addr > 0xFE:
            addr = addr & 0xFE
        sequence.append(InitSequenceEntry(
            cmd_set_address(addr),
            f"Set chip[{chip_idx}] address = 0x{addr:02X}",
            phase="ENUMERATE",
        ))

    # ---- Phase 4: Initial Register Configuration ----

    # DO_NOT_RESPOND register (0xA8) -- broadcast
    sequence.append(InitSequenceEntry(
        cmd_write_register(0x00, 0xA8, config["do_not_respond_val"], broadcast=True),
        f"Set DO_NOT_RESPOND = 0x{config['do_not_respond_val']:08X}",
        phase="CONFIG",
    ))

    # MISC_CONTROL (0x18) -- broadcast
    if config["misc_control_init"]:
        sequence.append(InitSequenceEntry(
            cmd_write_register(0x00, 0x18, config["misc_control_init"], broadcast=True),
            f"Set MISC_CONTROL = 0x{config['misc_control_init']:08X}",
            phase="CONFIG",
        ))

    # IO Driver (0x58) -- broadcast
    sequence.append(InitSequenceEntry(
        cmd_write_register(0x00, 0x58, config["io_driver_init"], broadcast=True),
        f"Set IO_DRIVER = 0x{config['io_driver_init']:08X}",
        phase="CONFIG",
    ))

    # Analog Mux (0x54) -- broadcast
    sequence.append(InitSequenceEntry(
        cmd_write_register(0x00, 0x54, config["analog_mux_init"], broadcast=True),
        f"Set ANALOG_MUX = 0x{config['analog_mux_init']:08X}",
        phase="CONFIG",
    ))

    # Core Register init (0x3C) -- broadcast
    for reg_addr, value in config["core_reg_init"]:
        sequence.append(InitSequenceEntry(
            cmd_write_register(0x00, reg_addr, value, broadcast=True),
            f"Set CORE_REG (0x{reg_addr:02X}) = 0x{value:08X}",
            phase="CONFIG",
        ))

    # ---- Phase 5: Frequency Configuration ----
    pll_params = calculate_pll_params(target_freq_mhz, chip_type)
    pll_reg_val = pll_params_to_register(pll_params, chip_type)

    # Write PLL0 (0x08)
    sequence.append(InitSequenceEntry(
        cmd_write_register(0x00, 0x08, pll_reg_val, broadcast=True),
        f"Set PLL0 = 0x{pll_reg_val:08X}  "
        f"(FBDIV={pll_params['fbdiv']} REFDIV={pll_params['refdiv']} "
        f"POST1={pll_params['postdiv1']} POST2={pll_params['postdiv2']} "
        f"-> {pll_params['actual_freq_mhz']:.1f} MHz)",
        phase="FREQUENCY",
    ))

    # Also set PLL1/2/3 to same value for consistency
    for pll_reg in [0x60, 0x64, 0x68]:
        pll_name = {0x60: "PLL1", 0x64: "PLL2", 0x68: "PLL3"}[pll_reg]
        sequence.append(InitSequenceEntry(
            cmd_write_register(0x00, pll_reg, pll_reg_val, broadcast=True),
            f"Set {pll_name} = 0x{pll_reg_val:08X} ({pll_params['actual_freq_mhz']:.1f} MHz)",
            phase="FREQUENCY",
        ))

    # ---- Phase 6: Baud Rate Configuration ----
    if target_baud != 115200:
        baud_params = calculate_baud_params(target_baud)
        bt8d = baud_params["denominator"]
        # MISC_CONTROL: write baud denominator into upper byte
        misc_val = (bt8d << 24) | (config["misc_control_init"] & 0x00FFFFFF)
        sequence.append(InitSequenceEntry(
            cmd_write_register(0x00, 0x18, misc_val, broadcast=True),
            f"Set baud rate: BT8D={bt8d} -> {baud_params['actual_baud']} bps",
            phase="BAUDRATE",
        ))

    # ---- Phase 7: Ticket Mask (Difficulty) ----
    ticket_val = ticket_mask
    sequence.append(InitSequenceEntry(
        cmd_write_register(0x00, 0x14, ticket_val, broadcast=True),
        f"Set TICKET_MASK = 0x{ticket_val:08X}",
        phase="DIFFICULTY",
    ))

    # ---- Phase 8: Nonce Timeout ----
    # Set a reasonable nonce timeout
    timeout_val = 0x0000FFFF
    sequence.append(InitSequenceEntry(
        cmd_write_register(0x00, 0x5C, timeout_val, broadcast=True),
        f"Set NONCE_TIMEOUT = 0x{timeout_val:08X}",
        phase="CONFIG",
    ))

    # ---- Phase 9: Version Rolling (BM1366+ only) ----
    if config["version_rolling"] and enable_version_rolling:
        mask = config["version_mask"]
        mask_shifted = (mask >> 13) & 0xFFFF
        ver_val = 0x90000000 | mask_shifted
        sequence.append(InitSequenceEntry(
            cmd_write_register(0x00, 0xA4, ver_val, broadcast=True),
            f"Enable version rolling: mask=0x{mask:08X} (reg val=0x{ver_val:08X})",
            phase="VERSION_ROLLING",
        ))

    # ---- Phase 10: Per-chip Nonce Offset (optional, for multi-chip chains) ----
    if num_chips > 1:
        # Set CHIP_NONCE_OFFSET (0x0C) per chip to distribute nonce space
        nonce_range = 0xFFFFFFFF // num_chips
        for chip_idx in range(num_chips):
            addr = chip_idx * 2
            offset_val = chip_idx * nonce_range
            sequence.append(InitSequenceEntry(
                cmd_write_register(addr, 0x0C, offset_val, broadcast=False),
                f"Set chip[{chip_idx}] (0x{addr:02X}) nonce offset = 0x{offset_val:08X}",
                phase="NONCE_OFFSET",
            ))

    # ---- Phase 11: Final Read -- Verify Initialization ----
    sequence.append(InitSequenceEntry(
        cmd_read_register(0x00, 0x00, broadcast=True),
        f"Final read CHIP_ADDR broadcast -- verify all {num_chips} chips respond",
        phase="VERIFY",
    ))

    # Add voltage annotation (not a UART command, just informational)
    sequence.append(InitSequenceEntry(
        b"",  # No frame -- this is metadata
        f"NOTE: Set voltage to {target_voltage:.3f}V per domain via I2C PIC controller",
        phase="VOLTAGE_NOTE",
    ))

    return sequence


# ---------------------------------------------------------------------------
# Output Formatting
# ---------------------------------------------------------------------------

def format_raw_hex(sequence: list) -> str:
    """Output sequence as raw hex, one frame per line."""
    lines = []
    for entry in sequence:
        if entry.frame:
            lines.append(entry.frame.hex())
    return "\n".join(lines)


def format_annotated(sequence: list, chip_type: str, num_chips: int,
                     target_freq: float, target_voltage: float) -> str:
    """Output sequence with annotations."""
    lines = []
    lines.append(f"# {'=' * 68}")
    lines.append(f"# ASIC Init Sequence: {chip_type.upper()} x{num_chips}")
    lines.append(f"# Target frequency: {target_freq:.1f} MHz")
    lines.append(f"# Target voltage: {target_voltage:.3f} V/domain")
    lines.append(f"# Total commands: {sum(1 for e in sequence if e.frame)}")
    lines.append(f"# {'=' * 68}")
    lines.append("")

    current_phase = ""
    for i, entry in enumerate(sequence):
        if entry.phase != current_phase:
            current_phase = entry.phase
            lines.append(f"# --- {current_phase} ---")

        if entry.frame:
            lines.append(f"# [{i:03d}] {entry.description}")
            hex_str = entry.frame.hex()
            # Break long hex into readable chunks
            if len(hex_str) > 40:
                lines.append(f"{hex_str[:40]}")
                for j in range(40, len(hex_str), 40):
                    lines.append(f"  {hex_str[j:j+40]}")
            else:
                lines.append(hex_str)
            lines.append("")
        else:
            lines.append(f"# [{i:03d}] {entry.description}")
            lines.append("")

    return "\n".join(lines)


def format_python(sequence: list, chip_type: str, num_chips: int) -> str:
    """Output sequence as Python code."""
    lines = []
    lines.append(f'"""{chip_type.upper()} x{num_chips} initialization sequence."""')
    lines.append("")
    lines.append(f"CHIP_TYPE = \"{chip_type}\"")
    lines.append(f"NUM_CHIPS = {num_chips}")
    lines.append("")
    lines.append("INIT_SEQUENCE = [")

    for entry in sequence:
        if entry.frame:
            hex_vals = ", ".join(f"0x{b:02X}" for b in entry.frame)
            lines.append(f"    # {entry.description}")
            lines.append(f"    bytes([{hex_vals}]),")
            lines.append("")

    lines.append("]")
    lines.append("")
    lines.append("")
    lines.append("def send_init_sequence(uart_write_fn):")
    lines.append('    """Send the init sequence using the provided UART write function."""')
    lines.append("    import time")
    lines.append("    for i, frame in enumerate(INIT_SEQUENCE):")
    lines.append("        uart_write_fn(frame)")
    lines.append("        time.sleep(0.010)  # 10ms between commands")
    lines.append("    print(f'Sent {len(INIT_SEQUENCE)} init commands')")

    return "\n".join(lines)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description="ASIC Initialization Sequence Builder",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s --chip bm1366 --chips 110
  %(prog)s --chip bm1397 --chips 63 --freq 400
  %(prog)s --chip bm1366 --chips 110 --output annotated
  %(prog)s --chip bm1370 --chips 91 --output python
  %(prog)s --chip bm1366 --chips 10 --freq 500 --voltage 0.40
  %(prog)s --test
        """)
    parser.add_argument("--chip", choices=list(CHIP_CONFIGS.keys()),
                        default="bm1366", help="Target chip type (default: bm1366)")
    parser.add_argument("--chips", "-n", type=int, default=None,
                        help="Number of chips in chain (default: chip-specific)")
    parser.add_argument("--freq", type=float, default=None,
                        help="Target hash frequency in MHz (default: chip-specific)")
    parser.add_argument("--voltage", type=float, default=None,
                        help="Target voltage per domain (for annotation)")
    parser.add_argument("--baud", type=int, default=115200,
                        help="UART baud rate (default: 115200)")
    parser.add_argument("--ticket-mask", type=lambda x: int(x, 0), default=0x00,
                        help="Ticket mask / difficulty filter (default: 0)")
    parser.add_argument("--no-version-rolling", action="store_true",
                        help="Disable version rolling")
    parser.add_argument("--output", choices=["hex", "annotated", "python"],
                        default="hex", help="Output format (default: hex)")
    parser.add_argument("--pll-info", action="store_true",
                        help="Show PLL parameter calculation for target frequency")
    parser.add_argument("--test", action="store_true", help="Run built-in tests")
    args = parser.parse_args()

    if args.test:
        sys.exit(run_tests())

    config = CHIP_CONFIGS[args.chip]
    num_chips = args.chips if args.chips is not None else config["default_chips"]
    target_freq = args.freq if args.freq is not None else config["default_freq_mhz"]
    target_voltage = args.voltage if args.voltage is not None else config["default_voltage"]

    if num_chips < 1 or num_chips > 127:
        print("Error: --chips must be 1-127", file=sys.stderr)
        sys.exit(1)

    if args.pll_info:
        pll = calculate_pll_params(target_freq, args.chip)
        print(f"PLL Parameters for {args.chip.upper()} at {target_freq:.1f} MHz:")
        print(f"  FBDIV:    {pll['fbdiv']}")
        print(f"  REFDIV:   {pll['refdiv']}")
        print(f"  POSTDIV1: {pll['postdiv1']}")
        print(f"  POSTDIV2: {pll['postdiv2']}")
        print(f"  VCO:      {pll['vco_freq_mhz']:.1f} MHz")
        print(f"  Actual:   {pll['actual_freq_mhz']:.1f} MHz")
        print(f"  Error:    {pll['error_mhz']:.2f} MHz")
        reg_val = pll_params_to_register(pll, args.chip)
        print(f"  Register: 0x{reg_val:08X}")
        return

    sequence = generate_init_sequence(
        chip_type=args.chip,
        num_chips=num_chips,
        target_freq_mhz=target_freq,
        target_voltage=target_voltage,
        target_baud=args.baud,
        ticket_mask=args.ticket_mask,
        enable_version_rolling=not args.no_version_rolling,
    )

    if args.output == "hex":
        print(format_raw_hex(sequence))
    elif args.output == "annotated":
        print(format_annotated(sequence, args.chip, num_chips, target_freq, target_voltage))
    elif args.output == "python":
        print(format_python(sequence, args.chip, num_chips))


# ---------------------------------------------------------------------------
# Unit Tests
# ---------------------------------------------------------------------------

def run_tests():
    passed = 0
    failed = 0
    total = 0

    def check(name, condition, detail=""):
        nonlocal passed, failed, total
        total += 1
        if condition:
            passed += 1
            print(f"  PASS: {name}")
        else:
            failed += 1
            print(f"  FAIL: {name}  {detail}")

    print("=" * 70)
    print("init_sequence_generator.py -- Unit Tests")
    print("=" * 70)

    # --- Test 1: Frame building ---
    print("\n--- Frame Building ---")

    frame = cmd_chain_inactive()
    expected = bytes([0x55, 0xAA, 0x53, 0x05, 0x00, 0x00, 0x03])
    check("Chain inactive matches known bytes",
          frame == expected,
          f"expected {expected.hex()}, got {frame.hex()}")

    frame = cmd_set_address(0x00)
    expected = bytes([0x55, 0xAA, 0x40, 0x05, 0x00, 0x00, 0x1C])
    check("Set address 0x00 matches known bytes",
          frame == expected,
          f"expected {expected.hex()}, got {frame.hex()}")

    frame = cmd_read_register(0x00, 0x00, broadcast=True)
    expected = bytes([0x55, 0xAA, 0x52, 0x05, 0x00, 0x00, 0x0A])
    check("Read reg 0x00 broadcast matches known bytes",
          frame == expected,
          f"expected {expected.hex()}, got {frame.hex()}")

    # Write register with known value
    frame = cmd_write_register(0x00, 0xA8, 0x00070000, broadcast=True)
    expected = bytes([0x55, 0xAA, 0x51, 0x09, 0x00, 0xA8, 0x00, 0x07, 0x00, 0x00, 0x03])
    check("Write reg 0xA8 matches known bytes",
          frame == expected,
          f"expected {expected.hex()}, got {frame.hex()}")

    # Version mask write
    frame = cmd_write_register(0x00, 0xA4, 0x9000FFFF, broadcast=True)
    expected = bytes([0x55, 0xAA, 0x51, 0x09, 0x00, 0xA4, 0x90, 0x00, 0xFF, 0xFF, 0x1C])
    check("Version mask write matches known bytes",
          frame == expected,
          f"expected {expected.hex()}, got {frame.hex()}")

    # --- Test 2: PLL calculation ---
    print("\n--- PLL Calculation ---")

    # BM1366 at 500 MHz
    pll = calculate_pll_params(500, "bm1366")
    check("BM1366 500MHz: FBDIV in range",
          144 <= pll["fbdiv"] <= 235,
          f"FBDIV={pll['fbdiv']}")
    check("BM1366 500MHz: actual freq close",
          abs(pll["actual_freq_mhz"] - 500) < 10,
          f"actual={pll['actual_freq_mhz']:.1f}")

    # BM1397 at 400 MHz
    pll = calculate_pll_params(400, "bm1397")
    check("BM1397 400MHz: FBDIV in range",
          60 <= pll["fbdiv"] <= 200,
          f"FBDIV={pll['fbdiv']}")
    check("BM1397 400MHz: actual freq close",
          abs(pll["actual_freq_mhz"] - 400) < 10,
          f"actual={pll['actual_freq_mhz']:.1f}")

    # BM1370 at 575 MHz
    pll = calculate_pll_params(575, "bm1370")
    check("BM1370 575MHz: FBDIV in range",
          160 <= pll["fbdiv"] <= 239,
          f"FBDIV={pll['fbdiv']}")

    # PLL register encoding
    test_params = {"fbdiv": 200, "refdiv": 1, "postdiv1": 1, "postdiv2": 1,
                   "vco_freq_mhz": 5000}
    reg = pll_params_to_register(test_params, "bm1366")
    check("PLL register: FBDIV encoded",
          (reg >> 16) & 0xFF == 200)
    check("PLL register: REFDIV encoded",
          (reg >> 8) & 0x3F == 1)
    check("PLL register: VCO >= 2400 uses 0x50",
          (reg >> 24) & 0xFF == 0x50)

    test_params_low = {"fbdiv": 80, "refdiv": 1, "postdiv1": 1, "postdiv2": 1,
                       "vco_freq_mhz": 2000}
    reg_low = pll_params_to_register(test_params_low, "bm1366")
    check("PLL register: VCO < 2400 uses 0x40",
          (reg_low >> 24) & 0xFF == 0x40)

    # BM1397 always uses 0x40
    reg_1397 = pll_params_to_register(test_params, "bm1397")
    check("BM1397 PLL: always uses 0x40",
          (reg_1397 >> 24) & 0xFF == 0x40)

    # --- Test 3: Baud rate calculation ---
    print("\n--- Baud Rate ---")

    baud = calculate_baud_params(115200)
    check("115200 baud: denominator ~26",
          25 <= baud["denominator"] <= 27,
          f"denom={baud['denominator']}")
    check("115200 baud: actual close",
          abs(baud["actual_baud"] - 115200) < 1000,
          f"actual={baud['actual_baud']}")

    baud_1m = calculate_baud_params(1000000)
    check("1M baud: denominator reasonable",
          baud_1m["denominator"] >= 0,
          f"denom={baud_1m['denominator']}")

    # --- Test 4: Sequence generation ---
    print("\n--- Sequence Generation ---")

    # BM1366 x10
    seq = generate_init_sequence("bm1366", 10)
    check("BM1366 x10: sequence not empty", len(seq) > 0)

    # Check phases
    phases = set(e.phase for e in seq)
    check("Has DETECT phase", "DETECT" in phases)
    check("Has ENUMERATE phase", "ENUMERATE" in phases)
    check("Has CONFIG phase", "CONFIG" in phases)
    check("Has FREQUENCY phase", "FREQUENCY" in phases)
    check("Has VERSION_ROLLING phase", "VERSION_ROLLING" in phases)
    check("Has VERIFY phase", "VERIFY" in phases)

    # Count address assignments (ENUMERATE phase only)
    addr_cmds = [e for e in seq if "Set chip[" in e.description and e.phase == "ENUMERATE"]
    check("10 address assignments", len(addr_cmds) == 10,
          f"got {len(addr_cmds)}")

    # Count chain inactive commands
    ci_cmds = [e for e in seq if "Chain Inactive" in e.description]
    check("3 chain inactive commands", len(ci_cmds) == 3)

    # All frames have valid CRC5 (for non-empty CMD frames)
    all_crc_valid = True
    for entry in seq:
        if entry.frame and len(entry.frame) >= 5 and entry.frame[0:2] == TX_PREAMBLE:
            header_byte = entry.frame[2]
            is_job = bool(header_byte & TYPE_JOB) and not bool(header_byte & TYPE_CMD)
            if not is_job:
                computed = crc5(entry.frame[2:-1])
                if computed != entry.frame[-1]:
                    all_crc_valid = False
                    break
    check("All CMD frames have valid CRC5", all_crc_valid)

    # --- Test 5: BM1397 (no version rolling) ---
    print("\n--- BM1397 Sequence ---")

    seq_1397 = generate_init_sequence("bm1397", 5)
    vr_cmds = [e for e in seq_1397 if "version rolling" in e.description.lower()]
    check("BM1397: no version rolling commands", len(vr_cmds) == 0,
          f"found {len(vr_cmds)}")

    # --- Test 6: All chip types ---
    print("\n--- All Chip Types ---")

    for ctype in CHIP_CONFIGS:
        seq = generate_init_sequence(ctype, 3)
        check(f"{ctype}: generates sequence", len(seq) > 0)
        # Verify first command is detect
        check(f"{ctype}: starts with detect",
              seq[0].phase == "DETECT",
              f"first phase: {seq[0].phase}")
        # Verify last real command is verify
        real_cmds = [e for e in seq if e.frame]
        if real_cmds:
            check(f"{ctype}: ends with verify read",
                  "verify" in real_cmds[-1].description.lower() or
                  "Final read" in real_cmds[-1].description)

    # --- Test 7: Output formatting ---
    print("\n--- Output Formatting ---")

    seq_small = generate_init_sequence("bm1366", 2)

    hex_out = format_raw_hex(seq_small)
    check("Hex output: non-empty", len(hex_out) > 0)
    check("Hex output: contains 55aa", "55aa" in hex_out.lower())

    annotated = format_annotated(seq_small, "bm1366", 2, 500.0, 0.40)
    check("Annotated: contains chip name", "BM1366" in annotated)
    check("Annotated: contains frequency", "500" in annotated)
    check("Annotated: contains phase markers", "DETECT" in annotated)

    python_out = format_python(seq_small, "bm1366", 2)
    check("Python: contains bytes([", "bytes([" in python_out)
    check("Python: contains INIT_SEQUENCE", "INIT_SEQUENCE" in python_out)
    check("Python: contains send function", "send_init_sequence" in python_out)

    # --- Test 8: Custom frequency ---
    print("\n--- Custom Frequency ---")

    seq_custom = generate_init_sequence("bm1366", 3, target_freq_mhz=700)
    freq_cmds = [e for e in seq_custom if "PLL0" in e.description]
    check("Custom 700MHz: has PLL0 command", len(freq_cmds) >= 1)
    if freq_cmds:
        check("Custom 700MHz: mentions frequency in description",
              "MHz" in freq_cmds[0].description)

    # --- Test 9: Edge cases ---
    print("\n--- Edge Cases ---")

    seq_1 = generate_init_sequence("bm1366", 1)
    addr_cmds_1 = [e for e in seq_1 if "Set chip[" in e.description and e.phase == "ENUMERATE"]
    check("Single chip: 1 address assignment", len(addr_cmds_1) == 1)

    # Verify address 0x00 for first chip
    first_addr_entry = addr_cmds_1[0]
    check("Single chip: address is 0x00",
          first_addr_entry.frame == cmd_set_address(0x00))

    # Large chain
    seq_large = generate_init_sequence("bm1366", 110)
    addr_cmds_large = [e for e in seq_large if "Set chip[" in e.description and e.phase == "ENUMERATE"]
    check("110 chips: 110 address assignments", len(addr_cmds_large) == 110)

    # Summary
    print()
    print("=" * 70)
    status = "ALL PASSED" if failed == 0 else f"{failed} FAILED"
    print(f"Summary: {passed}/{total} tests passed  [{status}]")
    print("=" * 70)
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    main()
