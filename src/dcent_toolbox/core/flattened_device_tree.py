# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Bounded, read-only Flattened Device Tree parser.

This module accepts one immutable byte snapshot and returns structural data
only.  It opens no path or device, performs no overlay/application operation,
and grants no runtime or writer authority.  Consumers must separately pin the
artifact identity and assert the exact properties relevant to their profile.
"""

from __future__ import annotations

from dataclasses import dataclass
import struct
from typing import Optional, Tuple


FDT_MAGIC = 0xD00DFEED
FDT_BEGIN_NODE = 1
FDT_END_NODE = 2
FDT_PROP = 3
FDT_NOP = 4
FDT_END = 9
FDT_HEADER_BYTES = 40


class FdtFormatError(ValueError):
    """The supplied bytes are not a supported, bounded FDT document."""


@dataclass(frozen=True)
class FdtLimits:
    """Explicit resource bounds for parsing an untrusted FDT snapshot."""

    max_total_bytes: int = 2 * 1024 * 1024
    max_nodes: int = 4096
    max_properties: int = 16384
    max_property_bytes: int = 2 * 1024 * 1024
    max_reservations: int = 256
    max_depth: int = 128
    max_name_bytes: int = 256
    max_path_bytes: int = 4096
    max_structure_regions: int = 32768


@dataclass(frozen=True)
class FdtHeader:
    total_size: int
    structure_offset: int
    strings_offset: int
    reserve_offset: int
    version: int
    last_compatible_version: int
    boot_cpu_id: int
    strings_size: int
    structure_size: int


@dataclass(frozen=True)
class FdtReservation:
    address: int
    size: int


@dataclass(frozen=True)
class FdtProperty:
    name: str
    value: bytes


@dataclass(frozen=True)
class FdtNode:
    path: str
    properties: Tuple[FdtProperty, ...]

    def property(self, name: str) -> Optional[bytes]:
        for prop in self.properties:
            if prop.name == name:
                return prop.value
        return None


@dataclass(frozen=True)
class FdtStructureRegion:
    """A validated token's byte range in the original FDT snapshot."""

    token: int
    path: str
    start: int
    end: int
    property_name: Optional[str] = None
    property_name_offset: Optional[int] = None


@dataclass(frozen=True)
class FdtDocument:
    header: FdtHeader
    reservations: Tuple[FdtReservation, ...]
    nodes: Tuple[FdtNode, ...]
    structure_regions: Tuple[FdtStructureRegion, ...] = ()

    @property
    def property_count(self) -> int:
        return sum(len(node.properties) for node in self.nodes)

    def node(self, path: str) -> Optional[FdtNode]:
        for node in self.nodes:
            if node.path == path:
                return node
        return None

    def require_node(self, path: str) -> FdtNode:
        node = self.node(path)
        if node is None:
            raise FdtFormatError(f"required FDT node is absent: {path}")
        return node

    def require_property(self, path: str, name: str) -> bytes:
        value = self.require_node(path).property(name)
        if value is None:
            raise FdtFormatError(f"required FDT property is absent: {path}:{name}")
        return value

    def string_list(self, path: str, name: str) -> Tuple[str, ...]:
        value = self.require_property(path, name)
        if not value or value[-1] != 0:
            raise FdtFormatError(f"FDT string-list is not NUL terminated: {path}:{name}")
        fields = value[:-1].split(b"\x00")
        if not fields or any(not field for field in fields):
            raise FdtFormatError(f"FDT string-list contains an empty item: {path}:{name}")
        try:
            return tuple(field.decode("ascii") for field in fields)
        except UnicodeDecodeError as exc:
            raise FdtFormatError(f"FDT string-list is not ASCII: {path}:{name}") from exc

    def ascii_string(self, path: str, name: str) -> str:
        values = self.string_list(path, name)
        if len(values) != 1:
            raise FdtFormatError(f"FDT property is not one ASCII string: {path}:{name}")
        return values[0]

    def u32_cells(self, path: str, name: str) -> Tuple[int, ...]:
        value = self.require_property(path, name)
        if not value or len(value) % 4:
            raise FdtFormatError(f"FDT property is not whole u32 cells: {path}:{name}")
        return struct.unpack(">{}I".format(len(value) // 4), value)


def _align4(value: int) -> int:
    return (value + 3) & ~3


def _ranges_overlap(first: Tuple[int, int], second: Tuple[int, int]) -> bool:
    return first[0] < second[1] and second[0] < first[1]


def _bounded_ascii_name(raw: bytes, label: str) -> str:
    try:
        name = raw.decode("ascii")
    except UnicodeDecodeError as exc:
        raise FdtFormatError(f"{label} is not ASCII") from exc
    if any(ord(char) < 0x20 or ord(char) > 0x7E for char in name):
        raise FdtFormatError(f"{label} contains a non-printable character")
    return name


def parse_fdt(data: bytes, *, limits: FdtLimits = FdtLimits(), record_structure: bool = False) -> FdtDocument:
    """Parse one exact FDT byte snapshot under explicit global bounds."""

    if not isinstance(data, bytes):
        raise FdtFormatError("FDT input must be one immutable bytes snapshot")
    limit_values = (
        limits.max_total_bytes,
        limits.max_nodes,
        limits.max_properties,
        limits.max_property_bytes,
        limits.max_reservations,
        limits.max_depth,
        limits.max_name_bytes,
        limits.max_path_bytes,
        limits.max_structure_regions,
    )
    if any(
        isinstance(value, bool) or not isinstance(value, int) or value <= 0
        for value in limit_values
    ):
        raise FdtFormatError("FDT resource limits must be positive integers")
    if len(data) < FDT_HEADER_BYTES or len(data) > limits.max_total_bytes:
        raise FdtFormatError("DTB is truncated or exceeds bounded policy")

    fields = struct.unpack_from(">10I", data, 0)
    (
        magic,
        total_size,
        structure_offset,
        strings_offset,
        reserve_offset,
        version,
        last_compatible_version,
        boot_cpu_id,
        strings_size,
        structure_size,
    ) = fields
    if magic != FDT_MAGIC or total_size != len(data):
        raise FdtFormatError("DTB magic/total-size mismatch")
    if version != 17 or not 16 <= last_compatible_version <= version:
        raise FdtFormatError("unsupported DTB version contract")
    if structure_offset % 4 or reserve_offset % 8:
        raise FdtFormatError("DTB block alignment is invalid")

    def checked_range(offset: int, size: int, label: str) -> Tuple[int, int]:
        if offset < FDT_HEADER_BYTES or size <= 0 or offset > len(data) - size:
            raise FdtFormatError(f"DTB {label} block is out of bounds")
        return offset, offset + size

    structure_range = checked_range(structure_offset, structure_size, "structure")
    strings_range = checked_range(strings_offset, strings_size, "strings")
    if _ranges_overlap(structure_range, strings_range):
        raise FdtFormatError("DTB structure and strings blocks overlap")

    reservations = []
    reserve_position = reserve_offset
    while True:
        if reserve_position > len(data) - 16:
            raise FdtFormatError("DTB reserve map is unterminated or out of bounds")
        address, size = struct.unpack_from(">QQ", data, reserve_position)
        reserve_position += 16
        if address == 0 and size == 0:
            break
        if len(reservations) >= limits.max_reservations:
            raise FdtFormatError("DTB reserve map exceeds bounded policy")
        if size == 0 or address > (1 << 64) - 1 - size:
            raise FdtFormatError("DTB reserve-map entry is invalid")
        reservations.append(FdtReservation(address=address, size=size))
    reserve_range = (reserve_offset, reserve_position)
    header_range = (0, FDT_HEADER_BYTES)
    for first, second, label in (
        (header_range, reserve_range, "header/reserve"),
        (header_range, structure_range, "header/structure"),
        (header_range, strings_range, "header/strings"),
        (reserve_range, structure_range, "reserve/structure"),
        (reserve_range, strings_range, "reserve/strings"),
    ):
        if _ranges_overlap(first, second):
            raise FdtFormatError(f"DTB {label} blocks overlap")

    strings = data[strings_range[0] : strings_range[1]]

    def property_name(offset: int) -> str:
        if offset >= len(strings):
            raise FdtFormatError("DTB property-name offset is out of bounds")
        end = strings.find(b"\x00", offset)
        if end < 0 or end - offset > limits.max_name_bytes:
            raise FdtFormatError("DTB property name is unterminated or unbounded")
        name = _bounded_ascii_name(strings[offset:end], "DTB property name")
        if not name or "/" in name:
            raise FdtFormatError("DTB property name is empty or contains a slash")
        return name

    position = structure_range[0]
    structure_end = structure_range[1]
    stack = []
    node_order = []
    node_properties = {}
    node_property_names = {}
    property_count = 0
    property_bytes = 0
    parents_with_children = set()
    regions = []
    path = ""
    saw_end = False

    while position <= structure_end - 4:
        token_start = position
        token = struct.unpack_from(">I", data, position)[0]
        position += 4
        name = name_offset = None
        if token == FDT_BEGIN_NODE:
            end = data.find(b"\x00", position, structure_end)
            if end < 0 or end - position > limits.max_name_bytes:
                raise FdtFormatError("DTB node name is unterminated or unbounded")
            node_name = _bounded_ascii_name(data[position:end], "DTB node name")
            if not node_order:
                if node_name:
                    raise FdtFormatError("DTB root node name must be empty")
            elif not stack:
                raise FdtFormatError("DTB contains more than one root node")
            elif not node_name or "/" in node_name:
                raise FdtFormatError("DTB child node name is empty or contains a slash")
            name_end = end + 1
            position = _align4(name_end)
            if position > structure_end:
                raise FdtFormatError("DTB node-name padding leaves structure block")
            if any(data[name_end:position]):
                raise FdtFormatError("DTB node-name padding is nonzero")
            if len(stack) >= limits.max_depth:
                raise FdtFormatError("DTB node depth exceeds bounded policy")
            if stack:
                parent_path = "/" + "/".join(item for item in stack if item)
                parents_with_children.add(parent_path)
            stack.append(node_name)
            path = "/" + "/".join(item for item in stack if item)
            if len(path.encode("ascii")) > limits.max_path_bytes:
                raise FdtFormatError("DTB node path exceeds bounded policy")
            if path in node_properties:
                raise FdtFormatError(f"duplicate DTB node: {path}")
            if len(node_order) >= limits.max_nodes:
                raise FdtFormatError("DTB node count exceeds bounded policy")
            node_order.append(path)
            node_properties[path] = []
            node_property_names[path] = set()
        elif token == FDT_END_NODE:
            if not stack:
                raise FdtFormatError("DTB node stack underflow")
            stack.pop()
        elif token == FDT_PROP:
            if not stack or position > structure_end - 8:
                raise FdtFormatError("malformed DTB property")
            length, name_offset = struct.unpack_from(">II", data, position)
            position += 8
            if length > limits.max_property_bytes or position > structure_end - length:
                raise FdtFormatError("DTB property value is out of bounds")
            value_end = position + length
            next_position = _align4(value_end)
            if next_position > structure_end:
                raise FdtFormatError("DTB property padding leaves structure block")
            value = data[position:value_end]
            position = next_position
            path = "/" + "/".join(item for item in stack if item)
            if path in parents_with_children:
                raise FdtFormatError(f"DTB property follows a child node: {path}")
            name = property_name(name_offset)
            if name in node_property_names[path]:
                raise FdtFormatError(f"duplicate DTB property: {path}:{name}")
            if property_count >= limits.max_properties:
                raise FdtFormatError("DTB property count exceeds bounded policy")
            if property_bytes > limits.max_property_bytes - length:
                raise FdtFormatError("DTB property bytes exceed global bounded policy")
            node_properties[path].append(FdtProperty(name=name, value=value))
            node_property_names[path].add(name)
            property_count += 1
            property_bytes += length
        elif token == FDT_NOP:
            pass
        elif token == FDT_END:
            if stack:
                raise FdtFormatError("DTB ended with open nodes")
            saw_end = True
        else:
            raise FdtFormatError(f"unknown DTB structure token {token}")
        if record_structure:
            if len(regions) >= limits.max_structure_regions:
                raise FdtFormatError("DTB structure region count exceeds bounded policy")
            regions.append(FdtStructureRegion(token, path, token_start, position, name, name_offset))
        if token == FDT_END_NODE:
            path = "/" + "/".join(stack[1:]) if stack else ""
        if saw_end:
            break

    if not saw_end or not node_order:
        raise FdtFormatError("DTB has no complete FDT_END token")
    if any(data[position:structure_end]):
        raise FdtFormatError("DTB structure block has nonzero trailing data")

    header = FdtHeader(
        total_size=total_size,
        structure_offset=structure_offset,
        strings_offset=strings_offset,
        reserve_offset=reserve_offset,
        version=version,
        last_compatible_version=last_compatible_version,
        boot_cpu_id=boot_cpu_id,
        strings_size=strings_size,
        structure_size=structure_size,
    )
    nodes = tuple(
        FdtNode(path=path, properties=tuple(node_properties[path])) for path in node_order
    )
    return FdtDocument(
        header=header,
        reservations=tuple(reservations),
        nodes=nodes,
        structure_regions=tuple(regions),
    )


__all__ = [
    "FDT_MAGIC",
    "FdtDocument",
    "FdtFormatError",
    "FdtHeader",
    "FdtLimits",
    "FdtNode",
    "FdtStructureRegion",
    "FdtProperty",
    "FdtReservation",
    "parse_fdt",
]
