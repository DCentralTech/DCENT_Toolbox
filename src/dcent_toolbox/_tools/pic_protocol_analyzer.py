#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""
pic_protocol_analyzer.py -- PIC Microcontroller I2C Protocol Reference & Analyzer

Documents the complete PIC I2C command set used on Antminer hash boards,
shows per-model differences, generates example command sequences, and
provides a comparison mode between S19/S19j Pro/S21 era PIC protocols.

PIC MCU: PIC16F1704 (Microchip, 8-bit, 14-pin TSSOP/SOIC)
    - 7 KB flash, 512 bytes RAM, 256 bytes EEPROM
    - I2C slave peripheral (MSSP module)
    - 10-bit ADC (used for voltage/temperature sensing)
    - DAC output (used for voltage feedback control)
    - Operating range: 2.3-5.5V, -40 to +85C
    - On hash boards: controls DC-DC converter output voltage via DAC/FB pin

Protocol:
    All PIC commands are prefixed with magic bytes 0x55, 0xAA.
    Commands are sent as individual I2C byte writes.
    The I2C address is determined by the A0/A1/A2 pins on the 18-pin
    hash board connector (pins 6, 7, 8).

Sources:
    - bitmaintech/bmminer-mix driver-btm-c5.h and driver-btm-soc.h
    - bitaxeorg/ESP-Miner TPS546 driver (S21+ replacement architecture)
    - skot/bitcrane_test_scripts APW_PSU.py
    - BraiinsOS bosminer voltage formula: pic_value = round(1608.420446 - 170.423497 * V)
    - S19j Pro kernel logs showing I2C addresses 0x48-0x4B
    - Zeus Mining repair guides
    - Microchip PIC16F1704 datasheet
"""

import argparse
import sys
from dataclasses import dataclass, field
from typing import List, Optional, Tuple


# ---------------------------------------------------------------------------
# PIC Command Definitions
# ---------------------------------------------------------------------------

@dataclass
class PICCommand:
    """A single PIC I2C command definition."""
    code: int
    name: str
    direction: str      # "write", "read", "write-read"
    payload_len: int    # bytes of data after command code
    response_len: int   # expected response bytes (0 if write-only)
    description: str
    notes: str = ""


# Complete PIC command set from driver-btm-c5.h / driver-btm-soc.h
PIC_COMMANDS = {
    0x01: PICCommand(0x01, "SET_PIC_FLASH_POINTER", "write", 2, 0,
        "Set flash read/write pointer (high byte, low byte)",
        "Used before flash read/write/erase operations. Pointer is 16-bit address."),
    0x02: PICCommand(0x02, "SEND_DATA_TO_IIC", "write", 32, 0,
        "Write up to 32 bytes of data to PIC I2C cache buffer",
        "Data is staged in RAM before being committed to flash via cmd 0x05."),
    0x03: PICCommand(0x03, "READ_DATA_FROM_IIC", "read", 0, 32,
        "Read up to 32 bytes from PIC at current flash pointer",
        "Returns data from flash at the address set by cmd 0x01."),
    0x04: PICCommand(0x04, "ERASE_IIC_FLASH", "write", 0, 0,
        "Erase 32-byte flash sector at current pointer",
        "Erases the sector containing the address set by SET_PIC_FLASH_POINTER."),
    0x05: PICCommand(0x05, "WRITE_DATA_INTO_PIC", "write", 0, 0,
        "Commit cached data (from cmd 0x02) to flash",
        "Writes the 32-byte cache buffer to flash at the pointer address."),
    0x06: PICCommand(0x06, "JUMP_FROM_LOADER_TO_APP", "write", 0, 0,
        "Boot PIC application firmware from bootloader",
        "PIC has a bootloader at low addresses; app starts at 0x0300."),
    0x07: PICCommand(0x07, "RESET_PIC", "write", 0, 0,
        "Hard reset the PIC microcontroller",
        "Forces PIC back to bootloader. Used during firmware update or error recovery."),
    0x08: PICCommand(0x08, "GET_PIC_FLASH_POINTER", "read", 0, 2,
        "Read current flash pointer value",
        "Returns 2 bytes: pointer_high, pointer_low."),
    0x09: PICCommand(0x09, "ERASE_PIC_APP_PROGRAM", "write", 0, 0,
        "Erase entire PIC application firmware",
        "Erases flash from 0x0300 to 0x0F7F. Used before reflashing."),
    0x10: PICCommand(0x10, "SET_VOLTAGE", "write", 1, 0,
        "Set hash board voltage via DAC (0-255 value)",
        "Higher value = LOWER voltage. Formula: V = (1608.420446 - pic_value) / 170.423497"),
    0x11: PICCommand(0x11, "SET_VOLTAGE_TIME", "write", 1, 0,
        "Set voltage ramp timing parameter",
        "Controls how quickly voltage changes. Stored in EEPROM at 0xA0."),
    0x12: PICCommand(0x12, "SET_HASH_BOARD_ID", "write", 12, 0,
        "Write board identification data (12 bytes)",
        "Board ID stored in PIC flash. Used for board tracking/matching."),
    0x13: PICCommand(0x13, "GET_HASH_BOARD_ID", "read", 0, 12,
        "Read board identification data",
        "Returns 12-byte board ID."),
    0x15: PICCommand(0x15, "ENABLE_VOLTAGE", "write", 1, 0,
        "Enable (0x01) or disable (0x00) DC-DC converter output",
        "Master on/off for hash board power. Must be enabled before SET_VOLTAGE."),
    0x16: PICCommand(0x16, "SEND_HEART_BEAT", "write", 0, 0,
        "PIC heartbeat keepalive signal",
        "CRITICAL: Must be sent every 10 seconds or PIC shuts down voltage output!"),
    0x17: PICCommand(0x17, "GET_PIC_SOFTWARE_VERSION", "read", 0, 1,
        "Read PIC firmware version byte",
        "Expected value: 0x03. Different versions may have different command sets."),
    0x18: PICCommand(0x18, "GET_VOLTAGE", "read", 0, 1,
        "Read current voltage DAC setting",
        "Returns the last value written via SET_VOLTAGE (0-255)."),
    0x22: PICCommand(0x22, "WR_TEMP_OFFSET_VALUE", "write", 1, 0,
        "Write temperature sensor calibration offset",
        "Stored in EEPROM at SENSOR_OFFSET_ADDR (0x98)."),
    0x23: PICCommand(0x23, "RD_TEMP_OFFSET_VALUE", "read", 0, 1,
        "Read temperature sensor calibration offset",
        "Returns the offset value written by cmd 0x22."),
}


# ---------------------------------------------------------------------------
# PIC I2C Address Mapping
# ---------------------------------------------------------------------------

@dataclass
class BoardAddressMap:
    """I2C address mapping for a hash board slot."""
    slot: int           # 0, 1, or 2 (Chain0, Chain1, Chain2)
    pic_addr: int       # PIC I2C address
    temp_sensor_1: int  # First temperature sensor address
    temp_sensor_2: int  # Second temperature sensor address
    eeprom_addr: int    # EEPROM I2C address


@dataclass
class ModelI2CMap:
    """Complete I2C address map for a miner model."""
    model: str
    pic_base_addr: int
    boards: List[BoardAddressMap]
    has_pic: bool
    voltage_controller: str
    notes: str = ""


# I2C address maps per model family
I2C_MAPS = {
    "S9": ModelI2CMap(
        model="Antminer S9",
        pic_base_addr=0x50,
        has_pic=True,
        voltage_controller="PIC16F1704 DAC",
        boards=[
            BoardAddressMap(0, 0x50, 0x4C, 0x48, 0x50),
            BoardAddressMap(1, 0x51, 0x4D, 0x49, 0x51),
            BoardAddressMap(2, 0x52, 0x4E, 0x4A, 0x52),
        ],
        notes="PIC address: 0x50 + chain_index. A0/A1/A2 pins set from connector pins 6/7/8.",
    ),
    "S17": ModelI2CMap(
        model="Antminer S17/T17",
        pic_base_addr=0x50,
        has_pic=True,
        voltage_controller="PIC16F1704 DAC",
        boards=[
            BoardAddressMap(0, 0x50, 0x4C, 0x48, 0x50),
            BoardAddressMap(1, 0x51, 0x4D, 0x49, 0x51),
            BoardAddressMap(2, 0x52, 0x4E, 0x4A, 0x52),
        ],
        notes="Same PIC address scheme as S9. Commands accessed via FPGA IIC_COMMAND register.",
    ),
    "S19": ModelI2CMap(
        model="Antminer S19/S19 Pro (Zynq)",
        pic_base_addr=0x50,
        has_pic=True,
        voltage_controller="PIC16F1704 DAC",
        boards=[
            BoardAddressMap(0, 0x50, 0x4C, 0x48, 0x50),
            BoardAddressMap(1, 0x51, 0x4D, 0x49, 0x51),
            BoardAddressMap(2, 0x52, 0x4E, 0x4A, 0x52),
        ],
        notes="Zynq board: PIC accessed via FPGA IIC_COMMAND register (0x0030). "
              "Each I2C byte is a separate transaction.",
    ),
    "S19jPro": ModelI2CMap(
        model="Antminer S19j Pro (BBB/Amlogic)",
        pic_base_addr=0x48,
        has_pic=True,
        voltage_controller="PIC16F1704 DAC",
        boards=[
            BoardAddressMap(0, 0x48, 0x4C, 0x4F, 0x50),
            BoardAddressMap(1, 0x49, 0x4D, 0x4F, 0x51),
            BoardAddressMap(2, 0x4A, 0x4E, 0x4F, 0x52),
        ],
        notes="KEY DIFFERENCE: PIC base address changed from 0x50 to 0x48! "
              "BBB/Amlogic boards use direct I2C (no FPGA intermediary). "
              "Confirmed from S19j Pro kernel logs showing I2C writes to 0x48-0x4B. "
              "The fourth address 0x4B may be used for a 4th slot or alternate function.",
    ),
    "S19XP": ModelI2CMap(
        model="Antminer S19 XP",
        pic_base_addr=0x48,
        has_pic=True,
        voltage_controller="PIC16F1704 DAC",
        boards=[
            BoardAddressMap(0, 0x48, 0x4C, 0x4F, 0x50),
            BoardAddressMap(1, 0x49, 0x4D, 0x4F, 0x51),
            BoardAddressMap(2, 0x4A, 0x4E, 0x4F, 0x52),
        ],
        notes="Uses 0x48 base like S19j Pro. BM1366 chip with 11 voltage domains per board.",
    ),
    "S21": ModelI2CMap(
        model="Antminer S21/T21",
        pic_base_addr=0x00,
        has_pic=False,
        voltage_controller="Direct LDO/buck (no PIC)",
        boards=[
            BoardAddressMap(0, 0x00, 0x4C, 0x48, 0x50),
            BoardAddressMap(1, 0x00, 0x4D, 0x49, 0x51),
            BoardAddressMap(2, 0x00, 0x4E, 0x4A, 0x52),
        ],
        notes="NO PIC on S21 hash boards! The PIC and MOS circuits were removed. "
              "Voltage control is handled differently -- operational amplifiers replace PIC-based "
              "DC-DC control. Voltage domains use LDOs (1.2V/0.8V) powered from boost converter. "
              "The control board sets voltage via firmware-controlled signals rather than I2C "
              "PIC commands.",
    ),
    "S21Pro": ModelI2CMap(
        model="Antminer S21 Pro/XP",
        pic_base_addr=0x00,
        has_pic=False,
        voltage_controller="Direct LDO/buck (no PIC)",
        boards=[
            BoardAddressMap(0, 0x00, 0x4C, 0x48, 0x50),
            BoardAddressMap(1, 0x00, 0x4D, 0x49, 0x51),
            BoardAddressMap(2, 0x00, 0x4E, 0x4A, 0x52),
        ],
        notes="Like S21: no PIC. BM1370 chip. Uses MP2019 buck converters for high-voltage "
              "domains and LDO regulators for standard domains.",
    ),
}


# ---------------------------------------------------------------------------
# Voltage Conversion Formulas
# ---------------------------------------------------------------------------

def pic_value_to_voltage(pic_value: int) -> float:
    """
    Convert PIC DAC value (0-255) to hash board voltage.

    Formula from BraiinsOS bosminer Rust source:
        pic_value = round(1608.420446 - 170.423497 * voltage)
    Inverse:
        voltage = (1608.420446 - pic_value) / 170.423497

    Higher pic_value = LOWER voltage (inverted relationship).
    """
    return (1608.420446 - pic_value) / 170.423497


def voltage_to_pic_value(voltage: float) -> int:
    """
    Convert desired voltage to PIC DAC value.

    pic_value = round(1608.420446 - 170.423497 * voltage)
    Clamped to [0, 255].
    """
    raw = round(1608.420446 - 170.423497 * voltage)
    return max(0, min(255, raw))


def pic_voltage_ramp_sequence(start_value: int, target_value: int,
                              step: int = 5, delay_ms: int = 100) -> List[Tuple[int, float]]:
    """
    Generate a voltage ramp sequence (list of (pic_value, voltage) tuples).

    Voltage ramps are done in steps to avoid large current transients.
    Default: step by 5 DAC units, 100ms between each step.

    Note: since higher DAC = lower voltage, ramping UP in voltage means
    DECREASING the DAC value.
    """
    sequence = []
    current = start_value
    if target_value < start_value:
        # Increasing voltage (decreasing DAC value)
        while current > target_value:
            current = max(current - step, target_value)
            sequence.append((current, pic_voltage_to_voltage(current)))
    else:
        # Decreasing voltage (increasing DAC value)
        while current < target_value:
            current = min(current + step, target_value)
            sequence.append((current, pic_voltage_to_voltage(current)))
    return sequence


# Alias for consistency
pic_voltage_to_voltage = pic_value_to_voltage


# ---------------------------------------------------------------------------
# I2C Command Sequence Generator
# ---------------------------------------------------------------------------

def generate_i2c_bytes(addr: int, cmd_code: int,
                       data: Optional[List[int]] = None) -> List[int]:
    """
    Generate the raw I2C byte sequence for a PIC command.

    Format: [addr_write, 0x55, 0xAA, cmd_code, data...]
    For reads: [addr_write, 0x55, 0xAA, cmd_code] then [addr_read, response...]

    Note: On Bitmain hardware, each byte is often sent as a separate I2C
    transaction (not a single burst). This is due to the PIC's MSSP module
    limitations and the FPGA intermediary on Zynq boards.

    Args:
        addr: I2C slave address (7-bit, e.g. 0x50)
        cmd_code: PIC command code (e.g. 0x10 for SET_VOLTAGE)
        data: Optional data bytes after command

    Returns:
        List of bytes representing the I2C transaction.
    """
    sequence = [addr << 1, 0x55, 0xAA, cmd_code]
    if data:
        sequence.extend(data)
    return sequence


def format_i2c_sequence(sequence: List[int], label: str = "") -> str:
    """Format an I2C byte sequence for display."""
    hex_str = " ".join(f"0x{b:02X}" for b in sequence)
    if label:
        return f"{label}: [{hex_str}]"
    return f"[{hex_str}]"


# ---------------------------------------------------------------------------
# Command Sequence Generators (High-Level Operations)
# ---------------------------------------------------------------------------

def generate_read_voltage(model_key: str, slot: int = 0) -> List[str]:
    """Generate the I2C command sequence to read current voltage."""
    i2c_map = I2C_MAPS.get(model_key)
    if not i2c_map or not i2c_map.has_pic:
        return [f"Model {model_key}: No PIC -- voltage read not via I2C PIC commands"]

    board = i2c_map.boards[slot]
    addr = board.pic_addr
    lines = [
        f"-- Read Voltage: {i2c_map.model}, Slot {slot}, PIC addr 0x{addr:02X} --",
        format_i2c_sequence(
            generate_i2c_bytes(addr, 0x18),
            "GET_VOLTAGE (0x18)"
        ),
        "  -> PIC returns 1 byte: DAC value (0-255)",
        "  -> Convert: voltage = (1608.420446 - dac_value) / 170.423497",
    ]
    return lines


def generate_set_voltage(model_key: str, target_voltage: float,
                         slot: int = 0) -> List[str]:
    """Generate the I2C command sequence to set voltage with ramp."""
    i2c_map = I2C_MAPS.get(model_key)
    if not i2c_map or not i2c_map.has_pic:
        return [f"Model {model_key}: No PIC -- voltage set not via I2C PIC commands"]

    board = i2c_map.boards[slot]
    addr = board.pic_addr
    dac_value = voltage_to_pic_value(target_voltage)

    lines = [
        f"-- Set Voltage: {i2c_map.model}, Slot {slot}, PIC addr 0x{addr:02X} --",
        f"   Target: {target_voltage:.4f}V -> DAC value {dac_value}",
        "",
        "Step 1: Enable voltage output",
        format_i2c_sequence(
            generate_i2c_bytes(addr, 0x15, [0x01]),
            "ENABLE_VOLTAGE (0x15, data=0x01)"
        ),
        "",
        "Step 2: Ramp voltage from default (176) to target",
    ]

    ramp = pic_voltage_ramp_sequence(176, dac_value, step=5)
    for i, (val, volts) in enumerate(ramp[:5]):
        lines.append(format_i2c_sequence(
            generate_i2c_bytes(addr, 0x10, [val]),
            f"  SET_VOLTAGE step {i+1}: DAC={val} ({volts:.4f}V)"
        ))
    if len(ramp) > 5:
        lines.append(f"  ... ({len(ramp) - 5} more steps, 100ms between each)")
    if ramp:
        final_val, final_v = ramp[-1]
        lines.append(f"  Final: DAC={final_val} -> {final_v:.4f}V")

    lines.extend([
        "",
        "Step 3: Send heartbeat (must repeat every 10s)",
        format_i2c_sequence(
            generate_i2c_bytes(addr, 0x16),
            "SEND_HEART_BEAT (0x16)"
        ),
    ])
    return lines


def generate_read_temperature(model_key: str, slot: int = 0) -> List[str]:
    """Generate the I2C command sequence to read temperature sensors."""
    i2c_map = I2C_MAPS.get(model_key)
    if not i2c_map:
        return [f"Model {model_key}: Unknown model"]

    board = i2c_map.boards[slot]
    lines = [
        f"-- Read Temperature: {i2c_map.model}, Slot {slot} --",
        f"   Sensor 1 addr: 0x{board.temp_sensor_1:02X}",
        f"   Sensor 2 addr: 0x{board.temp_sensor_2:02X}",
        "",
        "TMP75/LM75A temperature read (register 0x00):",
        f"  Write: [0x{board.temp_sensor_1 << 1:02X}, 0x00]  (select temp register)",
        f"  Read:  [0x{(board.temp_sensor_1 << 1) | 1:02X}, MSB, LSB]  (2 bytes, big-endian)",
        "  Convert: T = (raw >> 4) / 16.0  (12-bit, 0.0625C resolution)",
        "",
        f"  Write: [0x{board.temp_sensor_2 << 1:02X}, 0x00]",
        f"  Read:  [0x{(board.temp_sensor_2 << 1) | 1:02X}, MSB, LSB]",
        "  Convert: T = (raw >> 4) / 16.0",
    ]
    return lines


def generate_get_version(model_key: str, slot: int = 0) -> List[str]:
    """Generate the I2C command sequence to read PIC firmware version."""
    i2c_map = I2C_MAPS.get(model_key)
    if not i2c_map or not i2c_map.has_pic:
        return [f"Model {model_key}: No PIC"]

    board = i2c_map.boards[slot]
    addr = board.pic_addr
    lines = [
        f"-- Get PIC Version: {i2c_map.model}, Slot {slot}, PIC addr 0x{addr:02X} --",
        format_i2c_sequence(
            generate_i2c_bytes(addr, 0x17),
            "GET_PIC_SOFTWARE_VERSION (0x17)"
        ),
        "  -> PIC returns 1 byte: version number (expected: 0x03)",
    ]
    return lines


# ---------------------------------------------------------------------------
# Comparison Mode
# ---------------------------------------------------------------------------

def print_comparison():
    """Print a comparison of PIC protocols across model generations."""
    print()
    print("=" * 90)
    print("  PIC I2C Protocol Comparison Across Antminer Generations")
    print("=" * 90)
    print()

    # Address comparison
    print("1. I2C Address Mapping")
    print("-" * 90)
    print(f"  {'Model':<25} {'Slot 0':>8} {'Slot 1':>8} {'Slot 2':>8} {'Base':>8} {'Has PIC':>8}")
    print(f"  {'-'*25} {'-'*8} {'-'*8} {'-'*8} {'-'*8} {'-'*8}")
    for key, m in I2C_MAPS.items():
        addrs = [f"0x{b.pic_addr:02X}" if m.has_pic else "N/A" for b in m.boards]
        base = f"0x{m.pic_base_addr:02X}" if m.has_pic else "N/A"
        has = "Yes" if m.has_pic else "NO"
        print(f"  {m.model:<25} {addrs[0]:>8} {addrs[1]:>8} {addrs[2]:>8} {base:>8} {has:>8}")

    print()
    print("2. Voltage Control Architecture")
    print("-" * 90)
    print(f"  {'Model':<25} {'Controller':<30} {'Interface':<20}")
    print(f"  {'-'*25} {'-'*30} {'-'*20}")
    for key, m in I2C_MAPS.items():
        iface = "FPGA -> I2C" if key in ["S9", "S17", "S19"] else (
                "Direct I2C" if m.has_pic else "LDO/OpAmp (no I2C)")
        print(f"  {m.model:<25} {m.voltage_controller:<30} {iface:<20}")

    print()
    print("3. Key Protocol Differences")
    print("-" * 90)
    print()
    print("  S9/S17 Era (Zynq + PIC):")
    print("    - PIC at 0x50 + chain_index")
    print("    - I2C accessed through FPGA IIC_COMMAND register (0x0030)")
    print("    - Each I2C byte is a separate AXI write to FPGA")
    print("    - Heartbeat required every 10 seconds")
    print("    - Voltage formula: V = (1608.420446 - pic_value) / 170.423497")
    print("    - Default DAC value: 176 (startup voltage)")
    print("    - Ramp: step by 5, 100ms delay between steps")
    print()
    print("  S19j Pro / S19 XP Era (BBB/Amlogic + PIC):")
    print("    - PIC at 0x48 + chain_index (ADDRESS CHANGED from 0x50!)")
    print("    - Direct I2C from CPU (no FPGA intermediary)")
    print("    - Same command set (0x01-0x23) as S9 era")
    print("    - Same voltage formula")
    print("    - Additional commands: 0x22/0x23 (temp offset read/write)")
    print("    - PIC version still expected as 0x03")
    print("    - EEPROM at 0x50+chain (unchanged)")
    print()
    print("  S21/S21 Pro Era (Amlogic, NO PIC):")
    print("    - PIC REMOVED from hash board design")
    print("    - Operational amplifiers replace PIC-based voltage control")
    print("    - Voltage domains use LDO regulators (1.2V, 0.8V)")
    print("    - High-voltage domains use MP2019 buck converters")
    print("    - Temperature sensors still on I2C (0x4C-0x4E, 0x48-0x4A)")
    print("    - EEPROM still on I2C (XXTEA encrypted on v4 boards)")
    print("    - Voltage control is firmware-driven, not I2C-PIC-driven")
    print()

    print("4. Impact on Firmware Development")
    print("-" * 90)
    print()
    print("  For S9/S17/S19 (PIC-based):")
    print("    - Must implement PIC I2C command protocol")
    print("    - Must implement heartbeat timer (10-second watchdog)")
    print("    - Must implement voltage ramp sequences")
    print("    - Must handle PIC flash read/write for board ID and calibration")
    print("    - On Zynq: must route I2C through FPGA register writes")
    print()
    print("  For S19j Pro / S19 XP (PIC-based, different address):")
    print("    - Same PIC protocol, different I2C base address (0x48 vs 0x50)")
    print("    - Direct I2C access (simpler implementation)")
    print("    - Must detect board type to use correct address")
    print()
    print("  For S21/S21 Pro (PIC-less):")
    print("    - NO PIC commands needed")
    print("    - Voltage control via different mechanism (TBD / firmware-specific)")
    print("    - Simpler I2C bus (only temp sensors + EEPROM)")
    print("    - Must still implement EEPROM read/write (XXTEA decryption)")
    print()


# ---------------------------------------------------------------------------
# PIC Flash Memory Map
# ---------------------------------------------------------------------------

def print_pic_flash_map():
    """Print the PIC16F1704 flash memory organization."""
    print()
    print("=" * 70)
    print("  PIC16F1704 Flash Memory Map")
    print("=" * 70)
    print()
    print("  Address Range    Size    Content")
    print("  " + "-" * 60)
    print("  0x0000 - 0x02FF  768B    Bootloader (protected)")
    print("  0x0300 - 0x0F7F  3.2KB   Application firmware")
    print("  0x0F80 - 0x0F9F  32B     Bad core tracking data (magic: 0x23)")
    print("  0x0FA0 - 0x0FBF  32B     Frequency calibration data (magic: 0x7D)")
    print("  0x0FC0 - 0x0FFF  64B     Configuration/reserved")
    print()
    print("  Flash sector size: 32 bytes (erase granularity)")
    print("  Total usable flash: ~3.5 KB")
    print()
    print("  EEPROM Layout (on-board AT24C02, 256 bytes):")
    print("  " + "-" * 60)
    print("  0x00 - 0x7F      128B    Board data / serial number")
    print("  0x80 - 0x8F      16B     Hash board ID (HASH_ID_ADDR)")
    print("  0x90 - 0x97      8B      Voltage settings (VOLTAGE_ADDR)")
    print("  0x98 - 0x9F      8B      Sensor offset (SENSOR_OFFSET_ADDR)")
    print("  0xA0 - 0xA7      8B      Voltage timing (VOLTAGE_SET_TIME)")
    print("  0xA8 - 0xFF      88B     Reserved / calibration")
    print()


# ---------------------------------------------------------------------------
# Command Reference
# ---------------------------------------------------------------------------

def print_command_reference():
    """Print the complete PIC command reference."""
    print()
    print("=" * 90)
    print("  PIC I2C Command Reference (PIC16F1704 on Antminer Hash Boards)")
    print("=" * 90)
    print()
    print("  Protocol: All commands prefixed with magic bytes 0x55, 0xAA")
    print("  Format:   [I2C_ADDR_W] [0x55] [0xAA] [CMD] [DATA...]")
    print("  Read:     [I2C_ADDR_W] [0x55] [0xAA] [CMD] -> [I2C_ADDR_R] [RESPONSE...]")
    print()
    print(f"  {'Code':<6} {'Name':<30} {'Dir':<12} {'Payload':<8} {'Resp':<6} {'Description'}")
    print(f"  {'-'*6} {'-'*30} {'-'*12} {'-'*8} {'-'*6} {'-'*35}")

    for code in sorted(PIC_COMMANDS.keys()):
        cmd = PIC_COMMANDS[code]
        print(f"  0x{cmd.code:02X}   {cmd.name:<30} {cmd.direction:<12} "
              f"{cmd.payload_len:<8} {cmd.response_len:<6} {cmd.description[:35]}")

    print()
    print("  Voltage Conversion:")
    print("    PIC to Voltage: V = (1608.420446 - pic_value) / 170.423497")
    print("    Voltage to PIC: pic_value = round(1608.420446 - 170.423497 * V)")
    print()
    print("  Example DAC values:")
    for dac in [100, 120, 140, 160, 176, 190, 200, 220, 240]:
        v = pic_value_to_voltage(dac)
        print(f"    DAC {dac:>3} -> {v:.4f}V")
    print()


# ---------------------------------------------------------------------------
# Test Vectors
# ---------------------------------------------------------------------------

def run_tests():
    """Test the PIC protocol analyzer functions."""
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

    # ====================================================================
    print("=" * 70)
    print("Section 1: Voltage Conversion Formulas")
    print("=" * 70)

    desc = "DAC 176 (default) -> ~8.40V"
    v = pic_value_to_voltage(176)
    check(desc, 8.0 < v < 9.0, f"got {v:.4f}V")

    desc = "DAC 0 -> ~9.44V (maximum voltage)"
    v = pic_value_to_voltage(0)
    check(desc, 9.0 < v < 10.0, f"got {v:.4f}V")

    desc = "DAC 255 -> ~7.94V (minimum voltage)"
    v = pic_value_to_voltage(255)
    check(desc, 7.0 < v < 8.5, f"got {v:.4f}V")

    desc = "Higher DAC value = lower voltage (inverted)"
    v_low_dac = pic_value_to_voltage(100)
    v_high_dac = pic_value_to_voltage(200)
    check(desc, v_low_dac > v_high_dac,
          f"DAC 100 -> {v_low_dac:.4f}V, DAC 200 -> {v_high_dac:.4f}V")

    desc = "Round-trip: 8.5V -> DAC -> ~8.5V"
    dac = voltage_to_pic_value(8.5)
    v_back = pic_value_to_voltage(dac)
    check(desc, abs(v_back - 8.5) < 0.01,
          f"DAC={dac}, v_back={v_back:.4f}V")

    desc = "voltage_to_pic_value clamps to [0, 255]"
    check(desc, voltage_to_pic_value(20.0) == 0 and voltage_to_pic_value(-5.0) == 255)

    # ====================================================================
    print()
    print("=" * 70)
    print("Section 2: I2C Address Mapping")
    print("=" * 70)

    desc = "S9 Slot 0 PIC address is 0x50"
    check(desc, I2C_MAPS["S9"].boards[0].pic_addr == 0x50)

    desc = "S9 Slot 1 PIC address is 0x51"
    check(desc, I2C_MAPS["S9"].boards[1].pic_addr == 0x51)

    desc = "S9 Slot 2 PIC address is 0x52"
    check(desc, I2C_MAPS["S9"].boards[2].pic_addr == 0x52)

    desc = "S19j Pro Slot 0 PIC address is 0x48 (different from S9!)"
    check(desc, I2C_MAPS["S19jPro"].boards[0].pic_addr == 0x48)

    desc = "S19j Pro Slot 1 PIC address is 0x49"
    check(desc, I2C_MAPS["S19jPro"].boards[1].pic_addr == 0x49)

    desc = "S21 has NO PIC"
    check(desc, I2C_MAPS["S21"].has_pic == False)

    desc = "S21 Pro has NO PIC"
    check(desc, I2C_MAPS["S21Pro"].has_pic == False)

    desc = "S19 uses FPGA-based I2C (PIC at 0x50)"
    check(desc, I2C_MAPS["S19"].has_pic and I2C_MAPS["S19"].pic_base_addr == 0x50)

    # ====================================================================
    print()
    print("=" * 70)
    print("Section 3: Command Definitions")
    print("=" * 70)

    desc = "SET_VOLTAGE is command 0x10"
    check(desc, PIC_COMMANDS[0x10].name == "SET_VOLTAGE")

    desc = "ENABLE_VOLTAGE is command 0x15"
    check(desc, PIC_COMMANDS[0x15].name == "ENABLE_VOLTAGE")

    desc = "SEND_HEART_BEAT is command 0x16"
    check(desc, PIC_COMMANDS[0x16].name == "SEND_HEART_BEAT")

    desc = "GET_PIC_SOFTWARE_VERSION is command 0x17"
    check(desc, PIC_COMMANDS[0x17].name == "GET_PIC_SOFTWARE_VERSION")

    desc = "GET_VOLTAGE is command 0x18"
    check(desc, PIC_COMMANDS[0x18].name == "GET_VOLTAGE")

    desc = "RESET_PIC is command 0x07"
    check(desc, PIC_COMMANDS[0x07].name == "RESET_PIC")

    desc = "All command codes are in the database"
    expected_codes = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
                      0x09, 0x10, 0x11, 0x12, 0x13, 0x15, 0x16, 0x17,
                      0x18, 0x22, 0x23]
    check(desc, all(c in PIC_COMMANDS for c in expected_codes),
          f"missing: {[c for c in expected_codes if c not in PIC_COMMANDS]}")

    # ====================================================================
    print()
    print("=" * 70)
    print("Section 4: I2C Byte Sequence Generation")
    print("=" * 70)

    desc = "SET_VOLTAGE to S9 slot 0: starts with [0xA0, 0x55, 0xAA, 0x10]"
    seq = generate_i2c_bytes(0x50, 0x10, [176])
    check(desc, seq == [0xA0, 0x55, 0xAA, 0x10, 176],
          f"got {[hex(b) for b in seq]}")

    desc = "SET_VOLTAGE to S19j Pro slot 0: starts with [0x90, 0x55, 0xAA, 0x10]"
    seq = generate_i2c_bytes(0x48, 0x10, [176])
    check(desc, seq == [0x90, 0x55, 0xAA, 0x10, 176],
          f"got {[hex(b) for b in seq]}")

    desc = "SEND_HEART_BEAT has no data payload"
    seq = generate_i2c_bytes(0x50, 0x16)
    check(desc, seq == [0xA0, 0x55, 0xAA, 0x16],
          f"got {[hex(b) for b in seq]}")

    # ====================================================================
    print()
    print("=" * 70)
    print("Section 5: Voltage Ramp Sequence")
    print("=" * 70)

    desc = "Ramp from 176 to 160: 4 steps of 5 (176 -> 171 -> 166 -> 161 -> 160)"
    ramp = pic_voltage_ramp_sequence(176, 160, step=5)
    values = [r[0] for r in ramp]
    check(desc, values == [171, 166, 161, 160],
          f"got {values}")

    desc = "Ramp from 160 to 176: 4 steps (voltage decrease = DAC increase)"
    ramp = pic_voltage_ramp_sequence(160, 176, step=5)
    values = [r[0] for r in ramp]
    check(desc, values == [165, 170, 175, 176],
          f"got {values}")

    desc = "Ramp voltages are monotonically increasing (when DAC decreasing)"
    ramp = pic_voltage_ramp_sequence(200, 150, step=10)
    voltages = [r[1] for r in ramp]
    check(desc, all(voltages[i] < voltages[i+1] for i in range(len(voltages)-1)),
          f"voltages: {[f'{v:.2f}' for v in voltages]}")

    # ====================================================================
    print()
    print("=" * 70)
    print("Section 6: High-Level Sequence Generation")
    print("=" * 70)

    desc = "generate_read_voltage for S9 produces valid output"
    lines = generate_read_voltage("S9", 0)
    check(desc, len(lines) > 0 and "GET_VOLTAGE" in lines[1])

    desc = "generate_read_voltage for S21 returns 'No PIC' message"
    lines = generate_read_voltage("S21", 0)
    check(desc, "No PIC" in lines[0])

    desc = "generate_set_voltage for S19jPro uses 0x48 address"
    lines = generate_set_voltage("S19jPro", 8.5, 0)
    check(desc, "0x48" in lines[0])

    desc = "generate_get_version for S19 produces valid output"
    lines = generate_get_version("S19", 0)
    check(desc, "0x17" in lines[1])

    # ====================================================================
    # Summary
    print()
    print("=" * 70)
    status = "ALL PASSED" if failed == 0 else f"{failed} FAILED"
    print(f"Summary: {passed}/{total} tests passed  [{status}]")
    print("=" * 70)
    return 0 if failed == 0 else 1


# ---------------------------------------------------------------------------
# CLI Interface
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description="PIC Microcontroller I2C Protocol Analyzer for Antminer Hash Boards",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s --test
  %(prog)s --commands              # Print complete command reference
  %(prog)s --addresses             # Print I2C address map for all models
  %(prog)s --compare               # Compare PIC protocols across generations
  %(prog)s --flash-map             # Print PIC flash memory organization
  %(prog)s --read-voltage S19jPro  # Generate read-voltage I2C sequence
  %(prog)s --set-voltage S19 8.5   # Generate set-voltage I2C sequence
  %(prog)s --read-temp S21 1       # Read temperature for slot 1
  %(prog)s --get-version S9 0      # Read PIC version for slot 0
  %(prog)s --dac-table             # Print DAC value to voltage lookup table
        """
    )
    parser.add_argument("--test", action="store_true",
                        help="Run test vectors")
    parser.add_argument("--commands", action="store_true",
                        help="Print complete PIC command reference")
    parser.add_argument("--addresses", action="store_true",
                        help="Print I2C address map for all models")
    parser.add_argument("--compare", action="store_true",
                        help="Compare PIC protocols across S19/S19j Pro/S21")
    parser.add_argument("--flash-map", action="store_true",
                        help="Print PIC flash memory organization")
    parser.add_argument("--dac-table", action="store_true",
                        help="Print DAC to voltage lookup table")
    parser.add_argument("--read-voltage", type=str, metavar="MODEL",
                        help="Generate read-voltage command sequence")
    parser.add_argument("--set-voltage", nargs=2, metavar=("MODEL", "VOLTS"),
                        help="Generate set-voltage command sequence")
    parser.add_argument("--read-temp", nargs="*", metavar=("MODEL",),
                        help="Generate read-temperature command sequence")
    parser.add_argument("--get-version", nargs="*", metavar=("MODEL",),
                        help="Generate get-PIC-version command sequence")
    parser.add_argument("--slot", type=int, default=0,
                        help="Hash board slot (0, 1, or 2, default: 0)")

    args = parser.parse_args()

    if args.test:
        sys.exit(run_tests())

    if args.commands:
        print_command_reference()
        return

    if args.addresses:
        print()
        print("=" * 80)
        print("  I2C Address Map: All Antminer Models")
        print("=" * 80)
        for key, m in I2C_MAPS.items():
            print(f"\n  {m.model}:")
            for b in m.boards:
                pic_str = f"0x{b.pic_addr:02X}" if m.has_pic else "N/A"
                print(f"    Slot {b.slot}: PIC={pic_str}  Temp1=0x{b.temp_sensor_1:02X}  "
                      f"Temp2=0x{b.temp_sensor_2:02X}  EEPROM=0x{b.eeprom_addr:02X}")
            if m.notes:
                print(f"    Note: {m.notes}")
        return

    if args.compare:
        print_comparison()
        return

    if args.flash_map:
        print_pic_flash_map()
        return

    if args.dac_table:
        print()
        print("PIC DAC Value to Voltage Lookup Table")
        print(f"  {'DAC':>5}  {'Voltage':>10}")
        print(f"  {'-'*5}  {'-'*10}")
        for dac in range(0, 256, 5):
            v = pic_value_to_voltage(dac)
            print(f"  {dac:>5}  {v:>10.4f}V")
        return

    if args.read_voltage:
        for line in generate_read_voltage(args.read_voltage, args.slot):
            print(line)
        return

    if args.set_voltage:
        model, volts = args.set_voltage
        for line in generate_set_voltage(model, float(volts), args.slot):
            print(line)
        return

    if args.read_temp:
        model = args.read_temp[0] if args.read_temp else "S21"
        for line in generate_read_temperature(model, args.slot):
            print(line)
        return

    if args.get_version:
        model = args.get_version[0] if args.get_version else "S9"
        for line in generate_get_version(model, args.slot):
            print(line)
        return

    # Default: show comparison + command reference
    print_comparison()
    print_command_reference()


if __name__ == "__main__":
    main()
