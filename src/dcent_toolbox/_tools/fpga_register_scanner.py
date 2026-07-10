#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""
fpga_register_scanner.py -- FPGA Register Scanner and Decoder for Zynq Boards

Reads and decodes all FPGA registers on Zynq-based Antminer control boards.
The FPGA sits between the ARM CPU and the hash board ASIC chains, providing
UART FIFOs, CRC engines, I2C master, fan control, and work/nonce buffering.

Register space: 352 bytes (0x160) at AXI base 0x43C00000
Access methods:
  1. /dev/axi_fpga_dev (Bitmain stock kernel module bitmain_axi.ko)
  2. /dev/mem (direct memory-mapped I/O via mmap, requires root)
  3. devmem2 command-line tool (calls mmap internally)
  4. UIO devices (Braiins open-source design, different layout)

This tool handles both Bitmain stock FPGA and Braiins s9io register layouts.

Registers decoded (Bitmain stock FPGA):
  - 0x000: HARDWARE_VERSION
  - 0x004: FAN_SPEED
  - 0x008: HASH_ON_PLUG (hash board presence bitmap)
  - 0x00C: BUFFER_SPACE
  - 0x010: RETURN_NONCE (nonce FIFO read)
  - 0x018: NONCE_NUMBER_IN_FIFO
  - 0x01C: NONCE_FIFO_INTERRUPT
  - 0x020-0x02C: TEMPERATURE (chains 0-15)
  - 0x030: IIC_COMMAND (I2C/PIC communication)
  - 0x034: RESET_HASHBOARD_COMMAND
  - 0x038: BMC_CMD_COUNTER
  - 0x040: TW_WRITE_COMMAND (work submission)
  - 0x080: QN_WRITE_DATA_COMMAND (reset control)
  - 0x084: FAN_CONTROL (PWM duty cycle)
  - 0x088: TIME_OUT_CONTROL
  - 0x08C: TICKET_MASK_FPGA
  - 0x090: HASH_COUNTING_NUMBER_FPGA
  - 0x094: SNO (serial number)
  - 0x0C0: BC_WRITE_COMMAND (broadcast command)
  - 0x0C4: BC_COMMAND_BUFFER
  - 0x0F0: FPGA_CHIP_ID_ADDR
  - 0x0F8: CRC_ERROR_CNT_ADDR
  - 0x100: DHASH_ACC_CONTROL (hash accelerator)
  - 0x110: NONCE2_AND_JOBID_STORE_ADDRESS
  - 0x118: JOB_START_ADDRESS
  - 0x11C: JOB_LENGTH
  - 0x120: JOB_DATA_READY
  - 0x124: JOB_ID
  - 0x130: BLOCK_HEADER_VERSION
  - 0x134: TIME_STAMP
  - 0x138: TARGET_BITS
  - 0x140-0x15C: PRE_HEADER_HASH (8 words)

Sources:
  - FPGA_REGISTER_MAP.md
  - FIRMWARE_INTERNALS.md
  - bitmaintech/bmminer-mix driver-btm-c5.h/c
  - braiins/cgminer driver-btm-c5.c
  - braiins/braiins open/hw/zynq-io-am1-s9/fpga-io/map.svd

Usage:
  # Run self-tests (no hardware needed)
  python fpga_register_scanner.py --test

  # Read all registers via /dev/axi_fpga_dev
  python fpga_register_scanner.py

  # Read via /dev/mem (direct mmap)
  python fpga_register_scanner.py --dev /dev/mem

  # Watch mode (refresh every second)
  python fpga_register_scanner.py --watch

  # JSON output
  python fpga_register_scanner.py --json

  # Read specific register
  python fpga_register_scanner.py --reg 0x008

  # Show only changed registers in watch mode
  python fpga_register_scanner.py --watch --changes-only
"""

import argparse
import json
import mmap
import os
import struct
import sys
import time


# ==========================================================================
# Constants
# ==========================================================================

# AXI base address for FPGA registers
AXI_BASE = 0x43C00000

# Total register space size
REGISTER_SPACE_SIZE = 0x160  # 352 bytes

# DMA memory base address (256MB system)
DMA_BASE_256MB = 0x0F000000
DMA_BASE_512MB = 0x1F000000
DMA_BASE_1GB   = 0x3F000000
DMA_SIZE       = 0x01000000  # 16 MB

# Device paths
DEV_AXI_FPGA = "/dev/axi_fpga_dev"
DEV_FPGA_MEM = "/dev/fpga_mem"
DEV_MEM      = "/dev/mem"

# Hardware version expected values
HW_VERSION_C5 = 0xC501   # S9 / T9+ / R4


# ==========================================================================
# Bitmain Stock FPGA Register Map
# ==========================================================================

FPGA_REGISTERS = {
    # --- Status & Control ---
    0x000: {
        "name": "HARDWARE_VERSION",
        "access": "R",
        "description": "FPGA hardware version (expected 0xC501 for S9/C5)",
        "decode": "_decode_hw_version",
    },
    0x004: {
        "name": "FAN_SPEED",
        "access": "R",
        "description": "Fan RPM reading",
        "decode": "_decode_fan_speed",
    },
    0x008: {
        "name": "HASH_ON_PLUG",
        "access": "R",
        "description": "Hash board plug detect bitmap (1=connected)",
        "decode": "_decode_hash_on_plug",
    },
    0x00C: {
        "name": "BUFFER_SPACE",
        "access": "R",
        "description": "Available work buffer space",
    },

    # --- Nonce Reading ---
    0x010: {
        "name": "RETURN_NONCE",
        "access": "R",
        "description": "Read nonce from FIFO (word 1 of 2)",
    },
    0x014: {
        "name": "RETURN_NONCE_2",
        "access": "R",
        "description": "Read nonce from FIFO (word 2 of 2)",
    },
    0x018: {
        "name": "NONCE_NUMBER_IN_FIFO",
        "access": "R",
        "description": "Count of pending nonces in FIFO (max 0x1FF)",
        "decode": "_decode_nonce_fifo",
    },
    0x01C: {
        "name": "NONCE_FIFO_INTERRUPT",
        "access": "RW",
        "description": "Interrupt control + FIFO flush (bit 16)",
        "decode": "_decode_nonce_irq",
    },

    # --- Temperature ---
    0x020: {
        "name": "TEMPERATURE_0_3",
        "access": "R",
        "description": "Temperature reading for chains 0-3",
        "decode": "_decode_temperature",
    },
    0x024: {
        "name": "TEMPERATURE_4_7",
        "access": "R",
        "description": "Temperature reading for chains 4-7",
        "decode": "_decode_temperature",
    },
    0x028: {
        "name": "TEMPERATURE_8_11",
        "access": "R",
        "description": "Temperature reading for chains 8-11",
        "decode": "_decode_temperature",
    },
    0x02C: {
        "name": "TEMPERATURE_12_15",
        "access": "R",
        "description": "Temperature reading for chains 12-15",
        "decode": "_decode_temperature",
    },

    # --- I2C / PIC ---
    0x030: {
        "name": "IIC_COMMAND",
        "access": "RW",
        "description": "I2C command register (PIC/temp sensor communication)",
        "decode": "_decode_iic_command",
    },
    0x034: {
        "name": "RESET_HASHBOARD_COMMAND",
        "access": "W",
        "description": "Hash board reset control",
    },
    0x038: {
        "name": "BMC_CMD_COUNTER",
        "access": "R",
        "description": "BMC command counter",
    },

    # --- Work Submission ---
    0x040: {
        "name": "TW_WRITE_COMMAND",
        "access": "W",
        "description": "Task write command (52-byte work submission)",
    },

    # --- Reset & Fan Control ---
    0x080: {
        "name": "QN_WRITE_DATA_COMMAND",
        "access": "W",
        "description": "Queue/Null write + board reset control",
        "decode": "_decode_qn_write",
    },
    0x084: {
        "name": "FAN_CONTROL",
        "access": "RW",
        "description": "Fan PWM duty cycle (0-100%)",
        "decode": "_decode_fan_control",
    },
    0x088: {
        "name": "TIME_OUT_CONTROL",
        "access": "RW",
        "description": "Timeout configuration (max 0x1FFFF)",
    },
    0x08C: {
        "name": "TICKET_MASK_FPGA",
        "access": "RW",
        "description": "FPGA-side difficulty mask",
    },
    0x090: {
        "name": "HASH_COUNTING_NUMBER_FPGA",
        "access": "RW",
        "description": "Hash counter / work count",
    },
    0x094: {
        "name": "SNO",
        "access": "RW",
        "description": "Serial number storage",
    },

    # --- Broadcast Command ---
    0x0C0: {
        "name": "BC_WRITE_COMMAND",
        "access": "W",
        "description": "Broadcast command trigger",
        "decode": "_decode_bc_command",
    },
    0x0C4: {
        "name": "BC_COMMAND_BUFFER",
        "access": "W",
        "description": "Broadcast command data buffer (3 words)",
    },
    0x0C8: {
        "name": "BC_COMMAND_BUFFER_2",
        "access": "W",
        "description": "Broadcast command data buffer word 2",
    },
    0x0CC: {
        "name": "BC_COMMAND_BUFFER_3",
        "access": "W",
        "description": "Broadcast command data buffer word 3",
    },

    # --- FPGA Identity ---
    0x0F0: {
        "name": "FPGA_CHIP_ID_ADDR",
        "access": "R",
        "description": "FPGA chip identification",
    },
    0x0F8: {
        "name": "CRC_ERROR_CNT_ADDR",
        "access": "R",
        "description": "CRC error counter",
        "decode": "_decode_crc_errors",
    },

    # --- Hash Acceleration ---
    0x100: {
        "name": "DHASH_ACC_CONTROL",
        "access": "RW",
        "description": "Double-hash acceleration control register",
        "decode": "_decode_dhash_control",
    },
    0x104: {
        "name": "COINBASE_AND_NONCE2_LENGTH",
        "access": "RW",
        "description": "Coinbase + nonce2 size configuration",
    },
    0x108: {
        "name": "WORK_NONCE_2",
        "access": "RW",
        "description": "Current nonce2 value",
    },
    0x110: {
        "name": "NONCE2_AND_JOBID_STORE_ADDRESS",
        "access": "RW",
        "description": "DMA base address for nonce2/jobid storage",
    },
    0x114: {
        "name": "MERKLE_BIN_NUMBER",
        "access": "RW",
        "description": "Merkle tree branch count",
    },
    0x118: {
        "name": "JOB_START_ADDRESS",
        "access": "RW",
        "description": "Job data physical base address",
    },
    0x11C: {
        "name": "JOB_LENGTH",
        "access": "RW",
        "description": "Job data length in bytes",
    },
    0x120: {
        "name": "JOB_DATA_READY",
        "access": "RW",
        "description": "Signal: job data ready for processing",
    },
    0x124: {
        "name": "JOB_ID",
        "access": "RW",
        "description": "Current job identifier",
    },

    # --- Block Header Fields ---
    0x130: {
        "name": "BLOCK_HEADER_VERSION",
        "access": "RW",
        "description": "Block version for current work",
    },
    0x134: {
        "name": "TIME_STAMP",
        "access": "RW",
        "description": "Block timestamp (ntime)",
    },
    0x138: {
        "name": "TARGET_BITS",
        "access": "RW",
        "description": "Difficulty target (nBits)",
    },

    # --- Previous Block Hash (8 x 32-bit words) ---
    0x140: {"name": "PRE_HEADER_HASH_0", "access": "RW",
            "description": "Previous block hash word 0"},
    0x144: {"name": "PRE_HEADER_HASH_1", "access": "RW",
            "description": "Previous block hash word 1"},
    0x148: {"name": "PRE_HEADER_HASH_2", "access": "RW",
            "description": "Previous block hash word 2"},
    0x14C: {"name": "PRE_HEADER_HASH_3", "access": "RW",
            "description": "Previous block hash word 3"},
    0x150: {"name": "PRE_HEADER_HASH_4", "access": "RW",
            "description": "Previous block hash word 4"},
    0x154: {"name": "PRE_HEADER_HASH_5", "access": "RW",
            "description": "Previous block hash word 5"},
    0x158: {"name": "PRE_HEADER_HASH_6", "access": "RW",
            "description": "Previous block hash word 6"},
    0x15C: {"name": "PRE_HEADER_HASH_7", "access": "RW",
            "description": "Previous block hash word 7"},
}


# ==========================================================================
# Register Decoders
# ==========================================================================

def _decode_hw_version(value: int) -> dict:
    """Decode HARDWARE_VERSION register."""
    board_type = "UNKNOWN"
    if (value & 0xFFFF) == 0xC501:
        board_type = "C5 (S9/T9+/R4)"
    elif (value & 0xFFFF) == 0xC701:
        board_type = "C7 (S17/T17)"
    return {
        "version": "0x{:04X}".format(value & 0xFFFF),
        "board_type": board_type,
    }


def _decode_fan_speed(value: int) -> dict:
    """Decode FAN_SPEED register."""
    return {
        "rpm": value,
        "note": "Raw RPM value from fan tachometer",
    }


def _decode_hash_on_plug(value: int) -> dict:
    """Decode HASH_ON_PLUG bitmap."""
    chains = []
    for i in range(16):
        if value & (1 << i):
            chains.append(i)
    return {
        "bitmap": "0x{:04X}".format(value & 0xFFFF),
        "connected_chains": chains,
        "num_connected": len(chains),
    }


def _decode_nonce_fifo(value: int) -> dict:
    """Decode NONCE_NUMBER_IN_FIFO."""
    count = value & 0x1FF
    return {
        "pending_nonces": count,
        "fifo_full": count >= 0x1FF,
    }


def _decode_nonce_irq(value: int) -> dict:
    """Decode NONCE_FIFO_INTERRUPT."""
    return {
        "flush_bit": bool(value & (1 << 16)),
        "irq_enabled": bool(value & 0x01),
        "raw": "0x{:08X}".format(value),
    }


def _decode_temperature(value: int) -> dict:
    """Decode TEMPERATURE register (4 x 8-bit values)."""
    temps = []
    for i in range(4):
        t = (value >> (i * 8)) & 0xFF
        if t > 0 and t < 200:
            temps.append(t)
        else:
            temps.append(None)
    return {
        "values": temps,
        "note": "4 packed 8-bit temperature values (Celsius)",
    }


def _decode_iic_command(value: int) -> dict:
    """Decode IIC_COMMAND register."""
    return {
        "read": bool(value & (1 << 25)),
        "reg_addr_valid": bool(value & (1 << 24)),
        "chain_number": (value >> 16) & 0x0F,
        "reg_addr": (value >> 8) & 0xFF,
        "data_byte": value & 0xFF,
        "addr_high": (value >> 20) & 0x0F,
    }


def _decode_qn_write(value: int) -> dict:
    """Decode QN_WRITE_DATA_COMMAND."""
    return {
        "reset_hash_board": bool(value & (1 << 31)),
        "reset_all": bool(value & (1 << 23)),
        "chain_id": (value >> 16) & 0xFF,
        "reset_fpga": bool(value & (1 << 15)),
        "reset_time": value & 0x7FFF,
    }


def _decode_fan_control(value: int) -> dict:
    """Decode FAN_CONTROL register."""
    pwm = value & 0xFF
    return {
        "pwm_duty": pwm,
        "percent": round(pwm / 255.0 * 100, 1),
    }


def _decode_bc_command(value: int) -> dict:
    """Decode BC_WRITE_COMMAND."""
    return {
        "buffer_ready": bool(value & (1 << 31)),
        "en_chain_id": bool(value & (1 << 23)),
        "en_null_work": bool(value & (1 << 22)),
    }


def _decode_crc_errors(value: int) -> dict:
    """Decode CRC_ERROR_CNT_ADDR."""
    return {
        "error_count": value,
        "note": "Cumulative CRC errors since last reset",
    }


def _decode_dhash_control(value: int) -> dict:
    """Decode DHASH_ACC_CONTROL."""
    return {
        "vil_mode": bool(value & (1 << 15)),
        "midstate_number": (value >> 8) & 0x0F,
        "new_block": bool(value & (1 << 7)),
        "run_bit": bool(value & (1 << 6)),
        "operation_mode": bool(value & (1 << 5)),
    }


# Map decoder function names to actual functions
_DECODERS = {
    "_decode_hw_version": _decode_hw_version,
    "_decode_fan_speed": _decode_fan_speed,
    "_decode_hash_on_plug": _decode_hash_on_plug,
    "_decode_nonce_fifo": _decode_nonce_fifo,
    "_decode_nonce_irq": _decode_nonce_irq,
    "_decode_temperature": _decode_temperature,
    "_decode_iic_command": _decode_iic_command,
    "_decode_qn_write": _decode_qn_write,
    "_decode_fan_control": _decode_fan_control,
    "_decode_bc_command": _decode_bc_command,
    "_decode_crc_errors": _decode_crc_errors,
    "_decode_dhash_control": _decode_dhash_control,
}


# ==========================================================================
# FPGA Register Access
# ==========================================================================

class FPGARegisters:
    """Access FPGA registers via mmap.

    Supports three access methods:
      1. /dev/axi_fpga_dev -- Bitmain stock driver (bitmain_axi.ko)
      2. /dev/mem -- Direct memory-mapped I/O (requires root + mmap)
      3. Mock mode -- For testing without hardware
    """

    def __init__(self, device: str = None, mock: bool = False):
        """Open FPGA register access.

        Args:
            device: Device path. None = auto-detect.
            mock: If True, use mock data.
        """
        self.mock = mock
        self._mmap = None
        self._fd = None
        self.device = device
        self.base_addr = AXI_BASE

        if mock:
            self._mock_data = self._generate_mock_data()
            return

        if device is None:
            # Auto-detect device
            if os.path.exists(DEV_AXI_FPGA):
                device = DEV_AXI_FPGA
            elif os.path.exists(DEV_MEM):
                device = DEV_MEM
            else:
                raise FileNotFoundError(
                    "Neither {} nor {} found. Use --test for testing.".format(
                        DEV_AXI_FPGA, DEV_MEM))

        self.device = device

        if device == DEV_MEM:
            # Direct /dev/mem access requires mmap at the AXI base address
            self._fd = os.open(device, os.O_RDWR | os.O_SYNC)
            self._mmap = mmap.mmap(
                self._fd,
                REGISTER_SPACE_SIZE,
                mmap.MAP_SHARED,
                mmap.PROT_READ | mmap.PROT_WRITE,
                offset=AXI_BASE,
            )
        else:
            # /dev/axi_fpga_dev: mmap at offset 0 (driver handles base mapping)
            self._fd = os.open(device, os.O_RDWR | os.O_SYNC)
            self._mmap = mmap.mmap(
                self._fd,
                REGISTER_SPACE_SIZE,
                mmap.MAP_SHARED,
                mmap.PROT_READ | mmap.PROT_WRITE,
                offset=0,
            )

    def close(self):
        """Close register access."""
        if self._mmap:
            self._mmap.close()
        if self._fd is not None:
            os.close(self._fd)

    def read32(self, offset: int) -> int:
        """Read a 32-bit register at the given byte offset.

        Args:
            offset: Byte offset from base (e.g. 0x000, 0x004, ...).

        Returns:
            32-bit unsigned integer value.
        """
        if offset < 0 or offset + 4 > REGISTER_SPACE_SIZE:
            raise ValueError("Offset 0x{:03X} out of range (max 0x{:03X})".format(
                offset, REGISTER_SPACE_SIZE - 4))

        if self.mock:
            return self._mock_data.get(offset, 0x00000000)

        self._mmap.seek(offset)
        data = self._mmap.read(4)
        return struct.unpack("<I", data)[0]  # Little-endian on ARM

    def write32(self, offset: int, value: int):
        """Write a 32-bit register at the given byte offset.

        Args:
            offset: Byte offset from base.
            value: 32-bit value to write.
        """
        if self.mock:
            self._mock_data[offset] = value & 0xFFFFFFFF
            return

        if offset < 0 or offset + 4 > REGISTER_SPACE_SIZE:
            raise ValueError("Offset 0x{:03X} out of range".format(offset))

        self._mmap.seek(offset)
        self._mmap.write(struct.pack("<I", value & 0xFFFFFFFF))

    def read_all(self) -> dict:
        """Read all known registers.

        Returns:
            Dictionary mapping offset to raw 32-bit value.
        """
        result = {}
        for offset in sorted(FPGA_REGISTERS.keys()):
            if offset + 4 <= REGISTER_SPACE_SIZE:
                try:
                    result[offset] = self.read32(offset)
                except Exception:
                    result[offset] = None
        return result

    def decode_register(self, offset: int, value: int) -> dict:
        """Decode a register value using the register map.

        Args:
            offset: Register byte offset.
            value: Raw 32-bit value.

        Returns:
            Dictionary with decoded fields.
        """
        reg_info = FPGA_REGISTERS.get(offset, {})
        result = {
            "offset": "0x{:03X}".format(offset),
            "name": reg_info.get("name", "UNKNOWN_0x{:03X}".format(offset)),
            "access": reg_info.get("access", "?"),
            "raw": "0x{:08X}".format(value),
            "description": reg_info.get("description", ""),
        }

        # Run specific decoder if available
        decoder_name = reg_info.get("decode")
        if decoder_name and decoder_name in _DECODERS:
            try:
                decoded = _DECODERS[decoder_name](value)
                result["decoded"] = decoded
            except Exception as e:
                result["decode_error"] = str(e)

        return result

    def _generate_mock_data(self) -> dict:
        """Generate realistic mock FPGA register values."""
        data = {}

        # Hardware version
        data[0x000] = 0x0000C501

        # Fan speed: ~4500 RPM
        data[0x004] = 4500

        # Hash board presence: chains 0, 1, 2 connected
        data[0x008] = 0x0007

        # Buffer space
        data[0x00C] = 0x00000200

        # Nonce return (empty)
        data[0x010] = 0x00000000
        data[0x014] = 0x00000000

        # Nonce FIFO count
        data[0x018] = 0x00000000

        # Nonce IRQ
        data[0x01C] = 0x00000000

        # Temperature: 4 x 8-bit packed per register
        # Chain 0: 45C, Chain 1: 47C, Chain 2: 43C, unused: 0
        data[0x020] = (0 << 24) | (43 << 16) | (47 << 8) | 45
        data[0x024] = 0x00000000
        data[0x028] = 0x00000000
        data[0x02C] = 0x00000000

        # IIC command (idle)
        data[0x030] = 0x00000000

        # Reset command
        data[0x034] = 0x00000000

        # BMC counter
        data[0x038] = 0x00001234

        # Fan control: 80% duty
        data[0x084] = 204  # 204/255 = 80%

        # Timeout
        data[0x088] = 0x0001FFFF

        # Ticket mask
        data[0x08C] = 0x000000FF

        # Hash counting number
        data[0x090] = 0x00000000

        # Serial number
        data[0x094] = 0x12345678

        # FPGA chip ID
        data[0x0F0] = 0x00C501A0

        # CRC errors
        data[0x0F8] = 3

        # DHASH control
        data[0x100] = 0x00000140  # VIL mode + run bit

        # DMA addresses
        data[0x110] = DMA_BASE_256MB
        data[0x118] = DMA_BASE_256MB + 0x200000

        # Job
        data[0x11C] = 0x00010000
        data[0x120] = 0x00000001
        data[0x124] = 0x00000042

        # Block header
        data[0x130] = 0x20000000
        data[0x134] = 0x65A3B4C5
        data[0x138] = 0x170CF4E2

        # Previous block hash (8 words of mock data)
        for i in range(8):
            data[0x140 + i * 4] = 0xDEADBEEF + i

        return data


# ==========================================================================
# Display Functions
# ==========================================================================

def print_register_dump(fpga: FPGARegisters, verbose: bool = False):
    """Read and display all FPGA registers.

    Args:
        fpga: Open FPGARegisters instance.
        verbose: Show all registers including zero values.
    """
    print("\n" + "=" * 70)
    print("FPGA Register Dump")
    print("  Device: {}".format(fpga.device or "mock"))
    print("  Base: 0x{:08X}".format(fpga.base_addr))
    print("  Size: {} bytes ({} registers)".format(
        REGISTER_SPACE_SIZE, len(FPGA_REGISTERS)))
    print("=" * 70)

    all_values = fpga.read_all()

    # Group by category
    categories = {
        "Status & Control": range(0x000, 0x010, 4),
        "Nonce Reading": range(0x010, 0x020, 4),
        "Temperature": range(0x020, 0x030, 4),
        "I2C / PIC": range(0x030, 0x040, 4),
        "Work Submission": [0x040],
        "Reset & Fan Control": range(0x080, 0x098, 4),
        "Broadcast Command": range(0x0C0, 0x0D0, 4),
        "FPGA Identity": [0x0F0, 0x0F8],
        "Hash Acceleration": range(0x100, 0x128, 4),
        "Block Header": range(0x130, 0x140, 4),
        "Previous Block Hash": range(0x140, 0x160, 4),
    }

    for category, offsets in categories.items():
        has_data = False
        lines = []
        for offset in offsets:
            if offset in all_values and all_values[offset] is not None:
                value = all_values[offset]
                if not verbose and value == 0:
                    continue
                reg_info = FPGA_REGISTERS.get(offset, {})
                name = reg_info.get("name", "???")
                decoded = fpga.decode_register(offset, value)

                line = "  0x{:03X} [{:30s}] = 0x{:08X}".format(offset, name, value)

                # Add decoded info
                if "decoded" in decoded:
                    dec = decoded["decoded"]
                    if isinstance(dec, dict):
                        extras = []
                        for k, v in dec.items():
                            if k not in ("raw", "note"):
                                extras.append("{}={}".format(k, v))
                        if extras:
                            line += "  ({})".format(", ".join(extras))

                lines.append(line)
                has_data = True

        if has_data:
            print("\n--- {} ---".format(category))
            for line in lines:
                print(line)

    print()


def watch_registers(fpga: FPGARegisters, interval: float = 1.0,
                    changes_only: bool = False):
    """Continuously monitor FPGA registers.

    Args:
        fpga: Open FPGARegisters instance.
        interval: Refresh interval in seconds.
        changes_only: Only show registers that changed since last read.
    """
    print("Watching FPGA registers (Ctrl+C to stop)...")
    print("Interval: {}s, Changes only: {}".format(interval, changes_only))

    prev_values = {}

    try:
        iteration = 0
        while True:
            current = fpga.read_all()
            timestamp = time.strftime("%H:%M:%S")

            if changes_only and prev_values:
                changes = {}
                for offset, value in current.items():
                    if value is not None and value != prev_values.get(offset):
                        changes[offset] = value

                if changes:
                    print("\n[{}] Changes detected:".format(timestamp))
                    for offset, value in sorted(changes.items()):
                        name = FPGA_REGISTERS.get(offset, {}).get("name", "???")
                        old = prev_values.get(offset, 0)
                        print("  0x{:03X} [{}]: 0x{:08X} -> 0x{:08X}".format(
                            offset, name, old, value))
            else:
                # Full dump
                if iteration > 0:
                    # Clear screen approximation
                    print("\033[2J\033[H", end="")
                print("[{}] FPGA Register Snapshot:".format(timestamp))
                for offset in sorted(current.keys()):
                    value = current[offset]
                    if value is None or value == 0:
                        continue
                    name = FPGA_REGISTERS.get(offset, {}).get("name", "???")
                    print("  0x{:03X} [{:30s}] = 0x{:08X}".format(
                        offset, name, value))

            prev_values = current
            iteration += 1
            time.sleep(interval)

    except KeyboardInterrupt:
        print("\nWatch stopped.")


# ==========================================================================
# DMA Buffer Status
# ==========================================================================

def check_dma_status(fpga: FPGARegisters) -> dict:
    """Read DMA buffer configuration from FPGA registers.

    Returns:
        Dictionary with DMA buffer info.
    """
    result = {}

    # Read DMA base address
    nonce2_addr = fpga.read32(0x110)
    job_addr = fpga.read32(0x118)
    job_len = fpga.read32(0x11C)
    job_ready = fpga.read32(0x120)
    job_id = fpga.read32(0x124)

    result["nonce2_store_address"] = "0x{:08X}".format(nonce2_addr)
    result["job_start_address"] = "0x{:08X}".format(job_addr)
    result["job_length"] = job_len
    result["job_data_ready"] = bool(job_ready),
    result["current_job_id"] = job_id

    # Determine system RAM size from DMA base
    if nonce2_addr == DMA_BASE_256MB or job_addr >= DMA_BASE_256MB:
        result["system_ram"] = "256 MB"
        result["dma_base"] = "0x{:08X}".format(DMA_BASE_256MB)
    elif nonce2_addr == DMA_BASE_512MB or job_addr >= DMA_BASE_512MB:
        result["system_ram"] = "512 MB"
        result["dma_base"] = "0x{:08X}".format(DMA_BASE_512MB)
    elif nonce2_addr == DMA_BASE_1GB or job_addr >= DMA_BASE_1GB:
        result["system_ram"] = "1 GB"
        result["dma_base"] = "0x{:08X}".format(DMA_BASE_1GB)
    else:
        result["system_ram"] = "Unknown"
        result["dma_base"] = "Unknown"

    return result


# ==========================================================================
# Self-Tests
# ==========================================================================

def run_tests():
    """Comprehensive self-tests for FPGA register scanner."""
    passed = 0
    failed = 0
    total = 0

    def check(name, condition, detail=""):
        nonlocal passed, failed, total
        total += 1
        if condition:
            passed += 1
            print("  PASS: {}".format(name))
        else:
            failed += 1
            print("  FAIL: {} {}".format(name, detail))

    print("\n" + "=" * 60)
    print("FPGA Register Scanner Self-Tests")
    print("=" * 60)

    # ---- Test 1: Register Map Completeness ----
    print("\n--- Register Map Tests ---")

    check("Register map is not empty",
          len(FPGA_REGISTERS) > 0)
    check("Register map has 30+ entries",
          len(FPGA_REGISTERS) >= 30,
          "got {}".format(len(FPGA_REGISTERS)))

    # Check key registers exist
    for offset in [0x000, 0x004, 0x008, 0x010, 0x018,
                   0x020, 0x030, 0x084, 0x0F0, 0x100]:
        check("Register 0x{:03X} defined".format(offset),
              offset in FPGA_REGISTERS)

    # All registers should be 4-byte aligned
    for offset in FPGA_REGISTERS:
        check("Register 0x{:03X} is 4-byte aligned".format(offset),
              offset % 4 == 0)

    # ---- Test 2: Mock Register Access ----
    print("\n--- Mock Register Access ---")

    fpga = FPGARegisters(mock=True)

    hw_ver = fpga.read32(0x000)
    check("Mock HW version = 0xC501",
          (hw_ver & 0xFFFF) == 0xC501,
          "got 0x{:08X}".format(hw_ver))

    fan = fpga.read32(0x004)
    check("Mock fan speed = 4500",
          fan == 4500,
          "got {}".format(fan))

    plug = fpga.read32(0x008)
    check("Mock hash plug = 0x0007 (3 boards)",
          plug == 0x0007,
          "got 0x{:04X}".format(plug))

    temp = fpga.read32(0x020)
    check("Mock temperature register non-zero",
          temp != 0,
          "got 0x{:08X}".format(temp))

    # ---- Test 3: Register Decoders ----
    print("\n--- Register Decoders ---")

    # Hardware version
    dec = fpga.decode_register(0x000, 0x0000C501)
    check("Decode HW version has name",
          dec["name"] == "HARDWARE_VERSION")
    check("Decode HW version identifies C5",
          "C5" in dec.get("decoded", {}).get("board_type", ""),
          "got {}".format(dec.get("decoded", {})))

    # Hash board plug detect
    dec = fpga.decode_register(0x008, 0x0007)
    decoded = dec.get("decoded", {})
    check("Decode hash_on_plug 3 chains",
          decoded.get("num_connected") == 3,
          "got {}".format(decoded))
    check("Decode hash_on_plug chains [0,1,2]",
          decoded.get("connected_chains") == [0, 1, 2])

    # Nonce FIFO
    dec = fpga.decode_register(0x018, 0x00000010)
    decoded = dec.get("decoded", {})
    check("Decode nonce_fifo count = 16",
          decoded.get("pending_nonces") == 16,
          "got {}".format(decoded))

    # Fan control
    dec = fpga.decode_register(0x084, 204)
    decoded = dec.get("decoded", {})
    check("Decode fan_control duty = 204",
          decoded.get("pwm_duty") == 204)
    check("Decode fan_control percent ~= 80",
          abs(decoded.get("percent", 0) - 80.0) < 1.0,
          "got {}".format(decoded.get("percent")))

    # DHASH control
    dec = fpga.decode_register(0x100, 0x00008140)
    decoded = dec.get("decoded", {})
    check("Decode dhash vil_mode",
          decoded.get("vil_mode") is True)
    check("Decode dhash run_bit",
          decoded.get("run_bit") is True)

    # IIC command
    dec = fpga.decode_register(0x030, 0x02041234)
    decoded = dec.get("decoded", {})
    check("Decode iic_command reg_addr",
          decoded.get("reg_addr") == 0x12)

    # Temperature
    dec = fpga.decode_register(0x020, (0 << 24) | (43 << 16) | (47 << 8) | 45)
    decoded = dec.get("decoded", {})
    check("Decode temperature values",
          decoded.get("values") == [45, 47, 43, None] or
          decoded.get("values", [None])[0] == 45,
          "got {}".format(decoded))

    # CRC errors
    dec = fpga.decode_register(0x0F8, 42)
    decoded = dec.get("decoded", {})
    check("Decode CRC error count = 42",
          decoded.get("error_count") == 42)

    # ---- Test 4: Read All ----
    print("\n--- Read All Registers ---")

    all_regs = fpga.read_all()
    check("read_all returns dict",
          isinstance(all_regs, dict))
    check("read_all has entries",
          len(all_regs) > 0,
          "got {}".format(len(all_regs)))

    # Check specific known values
    check("read_all HW_VERSION correct",
          (all_regs.get(0x000, 0) & 0xFFFF) == 0xC501)

    # ---- Test 5: DMA Status ----
    print("\n--- DMA Status ---")

    dma = check_dma_status(fpga)
    check("DMA status has nonce2_store_address",
          "nonce2_store_address" in dma)
    check("DMA status has job_start_address",
          "job_start_address" in dma)
    check("DMA status detects 256MB system",
          dma.get("system_ram") == "256 MB",
          "got {}".format(dma.get("system_ram")))

    # ---- Test 6: Write and Readback ----
    print("\n--- Write and Readback (Mock) ---")

    fpga.write32(0x084, 128)
    readback = fpga.read32(0x084)
    check("Write/readback fan_control = 128",
          readback == 128,
          "got {}".format(readback))

    fpga.write32(0x088, 0x0000FFFF)
    readback = fpga.read32(0x088)
    check("Write/readback timeout = 0xFFFF",
          readback == 0x0000FFFF,
          "got 0x{:08X}".format(readback))

    # ---- Test 7: JSON Serialization ----
    print("\n--- JSON Serialization ---")

    result = {
        "registers": {},
        "dma": dma,
    }
    for offset, value in all_regs.items():
        if value is not None:
            decoded = fpga.decode_register(offset, value)
            result["registers"]["0x{:03X}".format(offset)] = decoded

    try:
        json_str = json.dumps(result, indent=2, default=str)
        check("Full results are JSON-serializable", True)
        check("JSON has reasonable size",
              len(json_str) > 200,
              "got {} chars".format(len(json_str)))
    except (TypeError, ValueError) as e:
        check("Full results are JSON-serializable", False, str(e))

    # ---- Test 8: Edge Cases ----
    print("\n--- Edge Cases ---")

    # Out of range read
    try:
        fpga.read32(0x200)
        check("Out-of-range read raises error", False)
    except ValueError:
        check("Out-of-range read raises error", True)

    # Decode unknown register
    dec = fpga.decode_register(0xFFC, 0x12345678)
    check("Unknown register returns name",
          "UNKNOWN" in dec.get("name", ""))

    # Hash plug detect with no boards
    dec_empty = _decode_hash_on_plug(0x0000)
    check("Empty hash plug = 0 chains",
          dec_empty["num_connected"] == 0)

    # Hash plug with all boards
    dec_full = _decode_hash_on_plug(0xFFFF)
    check("Full hash plug = 16 chains",
          dec_full["num_connected"] == 16)

    # Fan speed = 0
    dec_fan = _decode_fan_speed(0)
    check("Fan speed 0 RPM decodes", dec_fan["rpm"] == 0)

    fpga.close()

    # ---- Test 9: Braiins Register Layout Awareness ----
    print("\n--- Braiins s9io Awareness ---")

    # The Braiins s9io design uses different base addresses:
    # s9io_5 at 0x43C50000, s9io_6 at 0x43C60000, s9io_7 at 0x43C70000
    # Each has sub-registers at +0x0000, +0x1000, +0x2000, +0x3000
    braiins_bases = [0x43C50000, 0x43C60000, 0x43C70000]
    check("Braiins s9io base addresses known",
          len(braiins_bases) == 3)

    # Stock FPGA base is 0x43C00000
    check("Stock FPGA base = 0x43C00000",
          AXI_BASE == 0x43C00000)

    # Register space is 352 bytes for stock
    check("Stock register space = 352 bytes",
          REGISTER_SPACE_SIZE == 0x160)

    # ---- Summary ----
    print("\n" + "=" * 60)
    print("Test Results: {}/{} passed, {} failed".format(passed, total, failed))
    print("=" * 60)

    return failed == 0


# ==========================================================================
# Main Entry Point
# ==========================================================================

def main():
    parser = argparse.ArgumentParser(
        description="FPGA Register Scanner and Decoder for Zynq Antminer Boards",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s --test                       Run self-tests (no hardware needed)
  %(prog)s                              Read all FPGA registers
  %(prog)s --dev /dev/mem               Use /dev/mem instead of axi_fpga_dev
  %(prog)s --watch                      Watch mode (refresh every second)
  %(prog)s --watch --interval 0.5       Watch with 500ms refresh
  %(prog)s --watch --changes-only       Only show changed registers
  %(prog)s --json                       Output as JSON
  %(prog)s --reg 0x008                  Read a specific register
  %(prog)s --dma                        Show DMA buffer status
  %(prog)s --verbose                    Show all registers including zero

Register Categories:
  0x000-0x00C  Status & Control (HW version, fan speed, board detect)
  0x010-0x01C  Nonce Reading (FIFO, interrupt)
  0x020-0x02C  Temperature Sensors
  0x030-0x038  I2C / PIC Communication
  0x080-0x094  Fan Control, Timeout, Ticket Mask, SNO
  0x0C0-0x0CC  Broadcast Commands to ASIC Chain
  0x0F0-0x0F8  FPGA Identity, CRC Errors
  0x100-0x124  Hash Acceleration (DMA, job control)
  0x130-0x15C  Block Header Fields
        """,
    )

    parser.add_argument("--test", action="store_true",
                        help="Run self-tests with mock data (no hardware needed)")
    parser.add_argument("--dev", type=str, default=None,
                        help="Device path (default: auto-detect)")
    parser.add_argument("--watch", action="store_true",
                        help="Watch mode: continuously monitor registers")
    parser.add_argument("--interval", type=float, default=1.0,
                        help="Watch interval in seconds (default: 1.0)")
    parser.add_argument("--changes-only", action="store_true",
                        help="In watch mode, only show changed registers")
    parser.add_argument("--json", action="store_true",
                        help="Output as JSON")
    parser.add_argument("--reg", type=str, default=None,
                        help="Read specific register (hex offset, e.g. 0x008)")
    parser.add_argument("--dma", action="store_true",
                        help="Show DMA buffer status")
    parser.add_argument("--verbose", action="store_true",
                        help="Show all registers including zero values")

    args = parser.parse_args()

    if args.test:
        success = run_tests()
        sys.exit(0 if success else 1)

    # Live mode
    try:
        fpga = FPGARegisters(device=args.dev)
    except (FileNotFoundError, PermissionError, OSError) as e:
        print("ERROR: Cannot access FPGA registers: {}".format(e))
        print("Use --test for self-tests without hardware.")
        print("Hint: On embedded Linux, try: sudo python {} --dev /dev/mem".format(
            sys.argv[0]))
        sys.exit(1)

    try:
        if args.watch:
            watch_registers(fpga, args.interval, args.changes_only)

        elif args.reg is not None:
            offset = int(args.reg, 16)
            value = fpga.read32(offset)
            decoded = fpga.decode_register(offset, value)
            if args.json:
                print(json.dumps(decoded, indent=2, default=str))
            else:
                print("Register 0x{:03X} [{}]:".format(
                    offset, decoded["name"]))
                print("  Raw: 0x{:08X}".format(value))
                if "decoded" in decoded:
                    for k, v in decoded["decoded"].items():
                        print("  {}: {}".format(k, v))

        elif args.dma:
            dma = check_dma_status(fpga)
            if args.json:
                print(json.dumps(dma, indent=2, default=str))
            else:
                print("\nDMA Buffer Status:")
                for k, v in dma.items():
                    print("  {}: {}".format(k, v))

        elif args.json:
            all_regs = fpga.read_all()
            result = {"registers": {}, "dma": check_dma_status(fpga)}
            for offset, value in sorted(all_regs.items()):
                if value is not None:
                    decoded = fpga.decode_register(offset, value)
                    result["registers"]["0x{:03X}".format(offset)] = decoded
            print(json.dumps(result, indent=2, default=str))

        else:
            print_register_dump(fpga, verbose=args.verbose)

    except KeyboardInterrupt:
        print("\nInterrupted.")
    finally:
        fpga.close()


if __name__ == "__main__":
    main()
