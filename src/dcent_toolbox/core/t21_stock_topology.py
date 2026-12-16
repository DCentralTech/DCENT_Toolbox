# SPDX-License-Identifier: GPL-3.0-only
"""Read matched T21 topology records from authenticated FR-1.20 stock roles."""

from hashlib import sha256
import json
import stat

from . import current_sd_copy as ordinary
from .am2_xilinx_payload_codec import _parse_newc
from .s21e_xp_hydro_boot_rootfs_evidence import _bounded_gzip, _Ext2Reader, _validate_uboot


_PINS = {
    "BHB68701": "4d2b37890f4cad2e15fdae557e7cdfb864f7ee7d8e69526902f4f71088286a3d",
    "BHB68703": "056a9bd58ac9974c3551b4c7e83f6f3e414237ab6774cfe7d882564480dde12f",
    "BHB68705": "608a15db9ccea4f75c83b3e47665a7d42aa17d0c2ec16890b0d8db127a2165a3",
    "BHB68707": "70c38245339aebc41c0c94d1929a7a5dedb19a2939707c0a07e58589922ac89b",
    "BHB68709": "d2008bfc3aabe7456c3a7566bfdcf1f9d98795588b6daf2e57d8a0ba4ad63d79",
}
HASHBOARDS = tuple(_PINS)
_PATHS = {board: f"etc/topol_{board}.conf" for board in HASHBOARDS}


def _read_topology(members, component, source):
    roster = {}
    for board, path in _PATHS.items():
        data = members[path]
        digest = sha256(data).hexdigest()
        ordinary._need(digest == _PINS[board], f"Exact signed T21 topology required for {board}")
        row = json.loads(data)
        asic, chain = row["asic"], row["chain"]
        ordinary._need(row["machine"] == board, f"T21 stock topology selector differs for {board}")
        roster[board] = {
            "source_path": path, "size_bytes": len(data), "sha256": digest,
            "asic": asic["asic_id"], "address_interval": asic["asic_addr_interval"],
            "chips_per_chain": chain["chain_asic_num"], "declared_slots": chain["chain_num"],
            "processor_literal": row["processor"]["type"], "stock_psu_family": row["power"]["type"],
            "pic_type": chain["pic"]["type"], "fan_records": len(row["fan"]),
            "temperature_sensor_types": sorted({sensor["type"] for sensor in chain["pic"]["sensor"]}),
        }
    return {
        "stock_hashboard_selectors": list(HASHBOARDS), "stock_geometry": roster,
        "source_component": component, "source_component_sha256": sha256(source).hexdigest(),
        "physical_controller_binding_verified": False,
    }


def read_from_cvitek(p3):
    """Inspect the five topology files inside the signed p3 compressed CPIO."""
    image = _bounded_gzip(p3, limit=24 * 1024**2, label="T21 Cvitek p3")
    paths = frozenset(_PATHS.values())
    _, files = _parse_newc(image, selected=paths)
    ordinary._need(files.keys() == paths and all(stat.S_ISREG(mode) for mode, _ in files.values()),
                   "Five exact regular T21 topology files required in signed Cvitek p3")
    return _read_topology({path: data for path, (_, data) in files.items()}, "BOOT.bin", p3)


def read_from_zynq(minerfs):
    """Inspect the exact regular ext2 files inside the signed Zynq minerfs."""
    label = "T21 Zynq minerfs"
    _, compressed = _validate_uboot(minerfs, expected_type=3, expected_compression=1, label=label)
    image = _bounded_gzip(compressed, limit=32 * 1024**2, label=label)
    fs = _Ext2Reader(image, label)
    return _read_topology({path: fs.read_file(f"/{path}") for path in _PATHS.values()},
                          "minerfs.image.gz", minerfs)
