# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Exact, non-authorizing capability evidence from the held S9 FDT.

The analyzer reads one regular file into one immutable byte snapshot, pins its
identity, and delegates structural parsing to the bounded generic FDT parser.
It does not contact hardware or a network, and it provides no register-access,
install, recovery, payload, or writer operation.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
from typing import Any, Dict, Optional, Sequence, Tuple, Union

from dcent_toolbox.core.flattened_device_tree import (
    FdtDocument,
    FdtFormatError,
    FdtLimits,
    parse_fdt,
)


SCHEMA_VERSION = 1
SOURCE_RELATIVE_PATH = "research/extractions/s9/s9_devicetree.dtb"
SOURCE_SIZE_BYTES = 16_384
SOURCE_SHA256 = "c500204acdf9bc53b0062276f9bc25b5ccd6d568d032419979af89426a11fea7"

_FDT_LIMITS = FdtLimits(
    max_total_bytes=64 * 1024,
    max_nodes=256,
    max_properties=1024,
    max_property_bytes=64 * 1024,
    max_reservations=16,
    max_depth=32,
    max_name_bytes=256,
    max_path_bytes=1024,
)

_EXPECTED_HEADER = {
    "total_size": SOURCE_SIZE_BYTES,
    "structure_offset": 72,
    "strings_offset": 11_452,
    "reserve_offset": 40,
    "version": 17,
    "last_compatible_version": 16,
    "boot_cpu_id": 0,
    "strings_size": 1_230,
    "structure_size": 11_380,
}
_EXPECTED_RESERVATIONS = ((0x07FF9000, 0x00004000),)
_EXPECTED_GPIO = (
    (
        "/amba_pl/gpio@41200000",
        0x41200000,
        0x00010000,
        9,
        "all-inputs",
    ),
    (
        "/amba_pl/gpio@41210000",
        0x41210000,
        0x00010000,
        13,
        "all-outputs",
    ),
)
_EXPECTED_GENERIC_UIO = (
    ("fan-control", "/amba_pl/fan-control", 0x42800000, 0x00001000),
    ("chain6-common", "/amba_pl/chain6-common", 0x43C00000, 0x00001000),
    ("chain6-cmd-rx", "/amba_pl/chain6-cmd-rx", 0x43C01000, 0x00001000),
    ("chain6-work-rx", "/amba_pl/chain6-work-rx", 0x43C02000, 0x00001000),
    ("chain6-work-tx", "/amba_pl/chain6-work-tx", 0x43C03000, 0x00001000),
    ("chain7-common", "/amba_pl/chain7-common", 0x43C10000, 0x00001000),
    ("chain7-cmd-rx", "/amba_pl/chain7-cmd-rx", 0x43C11000, 0x00001000),
    ("chain7-work-rx", "/amba_pl/chain7-work-rx", 0x43C12000, 0x00001000),
    ("chain7-work-tx", "/amba_pl/chain7-work-tx", 0x43C13000, 0x00001000),
    ("chain8-common", "/amba_pl/chain8-common", 0x43C20000, 0x00001000),
    ("chain8-cmd-rx", "/amba_pl/chain8-cmd-rx", 0x43C21000, 0x00001000),
    ("chain8-work-rx", "/amba_pl/chain8-work-rx", 0x43C22000, 0x00001000),
    ("chain8-work-tx", "/amba_pl/chain8-work-tx", 0x43C23000, 0x00001000),
    (
        "miner-glitch-monitor",
        "/amba_pl/miner-glitch-monitor",
        0x43D00000,
        0x00001000,
    ),
)


class HeldS9FdtCapabilityEvidenceError(ValueError):
    """The exact held source or its bounded FDT facts failed closed."""


@dataclass(frozen=True)
class _SourceIdentity:
    device: int
    inode: int


def _require(condition: bool, detail: str) -> None:
    if not condition:
        raise HeldS9FdtCapabilityEvidenceError(detail)


def _read_exact_snapshot(path: Path) -> Tuple[bytes, _SourceIdentity]:
    """Admit one exact regular file through one stable handle."""

    try:
        pathname_before = path.lstat()
        if not stat.S_ISREG(pathname_before.st_mode):
            raise HeldS9FdtCapabilityEvidenceError("held S9 DTB is not a regular file")
        with path.open("rb") as stream:
            opened = os.fstat(stream.fileno())
            if not os.path.samestat(pathname_before, opened):
                raise HeldS9FdtCapabilityEvidenceError(
                    "held S9 DTB identity changed while opening"
                )
            if opened.st_size != SOURCE_SIZE_BYTES:
                raise HeldS9FdtCapabilityEvidenceError("held S9 DTB size drift")
            snapshot = stream.read(SOURCE_SIZE_BYTES + 1)
            inspected = os.fstat(stream.fileno())
        pathname_after = path.lstat()
    except HeldS9FdtCapabilityEvidenceError:
        raise
    except (OSError, ValueError) as exc:
        raise HeldS9FdtCapabilityEvidenceError(
            f"held S9 DTB exact-snapshot read failed: {exc}"
        ) from exc
    if (
        not os.path.samestat(opened, inspected)
        or not os.path.samestat(opened, pathname_after)
        or inspected.st_size != SOURCE_SIZE_BYTES
    ):
        raise HeldS9FdtCapabilityEvidenceError(
            "held S9 DTB identity changed while reading"
        )
    if len(snapshot) != SOURCE_SIZE_BYTES:
        raise HeldS9FdtCapabilityEvidenceError("held S9 DTB short/oversized read")
    if hashlib.sha256(snapshot).hexdigest() != SOURCE_SHA256:
        raise HeldS9FdtCapabilityEvidenceError("held S9 DTB SHA-256 drift")
    return snapshot, _SourceIdentity(device=opened.st_dev, inode=opened.st_ino)


def _one_u32(document: FdtDocument, path: str, name: str) -> int:
    cells = document.u32_cells(path, name)
    _require(len(cells) == 1, f"expected one u32 cell at {path}:{name}")
    return cells[0]


def _register_window(document: FdtDocument, path: str) -> Tuple[int, int]:
    cells = document.u32_cells(path, "reg")
    _require(len(cells) == 2, f"expected one 32-bit register window at {path}")
    return cells[0], cells[1]


def _assert_compatible(document: FdtDocument, path: str, expected: str) -> None:
    actual = document.string_list(path, "compatible")
    _require(actual == (expected,), f"compatible drift at {path}")


def _vendor_topology(document: FdtDocument) -> Dict[str, Any]:
    _require(len(document.nodes) == 72, "held S9 DTB node-count drift")
    _require(document.property_count == 416, "held S9 DTB property-count drift")
    actual_header = {
        name: getattr(document.header, name) for name in _EXPECTED_HEADER
    }
    _require(actual_header == _EXPECTED_HEADER, "held S9 DTB header-layout drift")
    reservations = tuple((item.address, item.size) for item in document.reservations)
    _require(reservations == _EXPECTED_RESERVATIONS, "held S9 DTB reservation-map drift")

    model = document.ascii_string("/", "model")
    _require(model == "AntMiner S9 Miner Control Board", "held S9 root model drift")
    _assert_compatible(document, "/", "xlnx,zynq-7000")
    _require(_one_u32(document, "/", "#address-cells") == 1, "root address cells drift")
    _require(_one_u32(document, "/", "#size-cells") == 1, "root size cells drift")
    _assert_compatible(document, "/amba_pl", "simple-bus")
    _require(
        document.require_property("/amba_pl", "ranges") == b"",
        "programmable-logic bus ranges drift",
    )

    gpio_controllers = []
    for path, base, size, width, direction in _EXPECTED_GPIO:
        _assert_compatible(document, path, "xlnx,xps-gpio-1.00.a")
        _require(
            _register_window(document, path) == (base, size),
            f"GPIO reg drift at {path}",
        )
        _require(
            _one_u32(document, path, "xlnx,gpio-width") == width,
            f"GPIO width drift at {path}",
        )
        _require(
            _one_u32(document, path, "xlnx,is-dual") == 0,
            f"GPIO dual flag drift at {path}",
        )
        input_flag = _one_u32(document, path, "xlnx,all-inputs")
        output_flag = _one_u32(document, path, "xlnx,all-outputs")
        expected_flags = (1, 0) if direction == "all-inputs" else (0, 1)
        _require(
            (input_flag, output_flag) == expected_flags,
            f"GPIO direction drift at {path}",
        )
        gpio_controllers.append(
            {
                "base_address": base,
                "declared_direction": direction,
                "gpio_width": width,
                "path": path,
                "window_size_bytes": size,
            }
        )

    i2c_path = "/amba_pl/i2c@41600000"
    _assert_compatible(document, i2c_path, "xlnx,xps-iic-2.00.a")
    i2c_base, i2c_size = _register_window(document, i2c_path)
    _require((i2c_base, i2c_size) == (0x41600000, 0x00010000), "I2C reg drift")

    actual_generic_paths = tuple(
        node.path
        for node in document.nodes
        if node.property("compatible") == b"generic-uio\x00"
    )
    expected_generic_paths = tuple(item[1] for item in _EXPECTED_GENERIC_UIO)
    _require(
        actual_generic_paths == expected_generic_paths,
        "generic-uio node set/order drift",
    )
    generic_windows = []
    for role, path, base, size in _EXPECTED_GENERIC_UIO:
        _assert_compatible(document, path, "generic-uio")
        _require(
            _register_window(document, path) == (base, size),
            f"generic-uio register window drift at {path}",
        )
        generic_windows.append(
            {
                "base_address": base,
                "path": path,
                "role": role,
                "window_size_bytes": size,
            }
        )

    return {
        "declaration_source": "exact-held-vendor-flattened-device-tree",
        "generic_uio_windows": generic_windows,
        "gpio_controllers": gpio_controllers,
        "i2c_controller": {
            "base_address": i2c_base,
            "path": i2c_path,
            "window_size_bytes": i2c_size,
        },
        "programmable_logic_bus": {"compatible": "simple-bus", "path": "/amba_pl"},
        "root_compatible": "xlnx,zynq-7000",
        "root_model": model,
    }


def analyze_held_s9_fdt_capability_evidence(
    workspace_root: Union[str, os.PathLike],
) -> Dict[str, Any]:
    """Return exact held S9 FDT facts without authorizing their runtime use."""

    source_path = Path(workspace_root) / Path(SOURCE_RELATIVE_PATH)
    snapshot, _identity = _read_exact_snapshot(source_path)
    try:
        document = parse_fdt(snapshot, limits=_FDT_LIMITS)
        topology = _vendor_topology(document)
    except HeldS9FdtCapabilityEvidenceError:
        raise
    except FdtFormatError as exc:
        raise HeldS9FdtCapabilityEvidenceError(
            f"held S9 DTB structure/property drift: {exc}"
        ) from exc
    except (KeyError, TypeError, ValueError) as exc:
        raise HeldS9FdtCapabilityEvidenceError(
            f"held S9 DTB evidence parsing failed: {exc}"
        ) from exc

    return {
        "fdt": {
            "format": "flattened-device-tree-v17",
            "node_count": len(document.nodes),
            "property_count": document.property_count,
            "reservation_count": len(document.reservations),
            "structural_status": "verified",
        },
        "kind": "held-s9-fdt-capability-evidence",
        "proof_scope": {
            "analysis_authorized": True,
            "board_identity_authority": False,
            "device_contact": "none",
            "filesystem_mutation": False,
            "install_authority": False,
            "network_contact": "none",
            "register_access_authority": False,
            "recovery_authority": False,
            "runtime_address_authority": False,
            "vendor_declared_topology_only": True,
            "writer_authority": False,
        },
        "registry_assessment": {
            "bounded_increment": "exact-held-vendor-dtb-topology-evidence",
            "identity": "fpga_fifo_carriers::am1-s9",
            "prior_state": "registered-unassessed",
        },
        "schema_version": SCHEMA_VERSION,
        "source": {
            "relative_path": SOURCE_RELATIVE_PATH,
            "sha256": SOURCE_SHA256,
            "size_bytes": SOURCE_SIZE_BYTES,
            "snapshot_state": "exact-size-and-sha256-verified",
        },
        "vendor_declared_topology": topology,
    }


def render_held_s9_fdt_capability_evidence(
    workspace_root: Union[str, os.PathLike],
) -> str:
    evidence = analyze_held_s9_fdt_capability_evidence(workspace_root)
    return json.dumps(evidence, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n"


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Emit exact, read-only held S9 device-tree capability evidence."
    )
    parser.add_argument("workspace_root", type=Path)
    args = parser.parse_args(argv)
    try:
        rendered = render_held_s9_fdt_capability_evidence(args.workspace_root)
    except HeldS9FdtCapabilityEvidenceError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    sys.stdout.write(rendered)
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())


__all__ = [
    "HeldS9FdtCapabilityEvidenceError",
    "SOURCE_RELATIVE_PATH",
    "SOURCE_SHA256",
    "SOURCE_SIZE_BYTES",
    "analyze_held_s9_fdt_capability_evidence",
    "render_held_s9_fdt_capability_evidence",
]
