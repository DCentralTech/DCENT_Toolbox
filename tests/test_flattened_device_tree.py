# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import struct

import pytest

from dcent_toolbox.core.flattened_device_tree import (
    FDT_BEGIN_NODE,
    FDT_END,
    FDT_END_NODE,
    FDT_MAGIC,
    FDT_PROP,
    FdtFormatError,
    FdtLimits,
    parse_fdt,
)


def _align4(data: bytes) -> bytes:
    return data + b"\x00" * ((-len(data)) % 4)


def _begin(name: bytes) -> bytes:
    return struct.pack(">I", FDT_BEGIN_NODE) + _align4(name + b"\x00")


def _property(name_offset: int, value: bytes) -> bytes:
    return struct.pack(">III", FDT_PROP, len(value), name_offset) + _align4(value)


def _build_fdt(structure: bytes, strings: bytes) -> bytes:
    reserve_offset = 40
    reserve = bytes(16)
    structure_offset = reserve_offset + len(reserve)
    strings_offset = structure_offset + len(structure)
    total_size = strings_offset + len(strings)
    header = struct.pack(
        ">10I",
        FDT_MAGIC,
        total_size,
        structure_offset,
        strings_offset,
        reserve_offset,
        17,
        16,
        0,
        len(strings),
        len(structure),
    )
    return header + reserve + structure + strings


def _positive_fdt() -> bytes:
    strings = b"compatible\x00clock-frequency\x00reg\x00"
    compatible = 0
    clock = len(b"compatible\x00")
    reg = clock + len(b"clock-frequency\x00")
    structure = b"".join(
        (
            _begin(b""),
            _property(compatible, b"vendor,board\x00"),
            _property(clock, struct.pack(">I", 25_000_000)),
            _begin(b"child@1000"),
            _property(reg, struct.pack(">II", 0x1000, 0x100)),
            struct.pack(">I", FDT_END_NODE),
            struct.pack(">I", FDT_END_NODE),
            struct.pack(">I", FDT_END),
        )
    )
    return _build_fdt(structure, strings)


def test_parse_fdt_returns_typed_bounded_structure() -> None:
    document = parse_fdt(_positive_fdt())

    assert [node.path for node in document.nodes] == ["/", "/child@1000"]
    assert document.property_count == 3
    assert document.string_list("/", "compatible") == ("vendor,board",)
    assert document.u32_cells("/", "clock-frequency") == (25_000_000,)
    assert document.u32_cells("/child@1000", "reg") == (0x1000, 0x100)
    assert document.reservations == ()
    assert not document.structure_regions


def test_fdt_token_regions_cover_original_structure_under_an_explicit_cap() -> None:
    raw = _positive_fdt()
    document = parse_fdt(raw, record_structure=True)
    regions = document.structure_regions
    assert [region.path for region in regions if region.token == FDT_END_NODE] == ["/child@1000", "/"]
    expected_end = document.header.structure_offset + document.header.structure_size
    assert regions[0].start == document.header.structure_offset and regions[-1].end == expected_end
    assert b"".join(raw[item.start:item.end] for item in regions) == raw[regions[0].start:expected_end]
    assert [region.property_name_offset for region in regions if region.token == FDT_PROP] == [0, 11, 27]
    with pytest.raises(FdtFormatError, match="structure region count exceeds"):
        parse_fdt(raw, record_structure=True, limits=FdtLimits(max_structure_regions=len(regions) - 1))


def test_parse_fdt_accepts_valid_suffix_shared_property_names() -> None:
    strings = b"vendor,property\x00"
    suffix_offset = len(b"vendor,")
    structure = (
        _begin(b"")
        + _property(suffix_offset, b"value")
        + struct.pack(">II", FDT_END_NODE, FDT_END)
    )

    document = parse_fdt(_build_fdt(structure, strings))

    assert document.require_property("/", "property") == b"value"


@pytest.mark.parametrize("mutable", [bytearray(_positive_fdt()), memoryview(_positive_fdt())])
def test_parse_fdt_requires_one_immutable_bytes_snapshot(mutable: object) -> None:
    with pytest.raises(FdtFormatError, match="immutable bytes snapshot"):
        parse_fdt(mutable)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("field_index", "value", "message"),
    (
        (0, 0, "magic/total-size mismatch"),
        (1, len(_positive_fdt()) - 1, "magic/total-size mismatch"),
        (5, 16, "unsupported DTB version contract"),
        (2, 41, "block alignment is invalid"),
    ),
)
def test_parse_fdt_refuses_header_drift(
    field_index: int, value: int, message: str
) -> None:
    malformed = bytearray(_positive_fdt())
    struct.pack_into(">I", malformed, field_index * 4, value)

    with pytest.raises(FdtFormatError, match=message):
        parse_fdt(bytes(malformed))


def test_parse_fdt_refuses_overlapping_blocks() -> None:
    malformed = bytearray(_positive_fdt())
    structure_offset = struct.unpack_from(">I", malformed, 8)[0]
    struct.pack_into(">I", malformed, 12, structure_offset)

    with pytest.raises(FdtFormatError, match="blocks overlap"):
        parse_fdt(bytes(malformed))


@pytest.mark.parametrize(
    ("structure", "message"),
    (
        (
            _begin(b"")
            + _property(0, b"one\x00")
            + _property(0, b"two\x00")
            + struct.pack(">II", FDT_END_NODE, FDT_END),
            "duplicate DTB property",
        ),
        (
            _begin(b"")
            + _begin(b"child")
            + struct.pack(">I", FDT_END_NODE)
            + _begin(b"child")
            + struct.pack(">III", FDT_END_NODE, FDT_END_NODE, FDT_END),
            "duplicate DTB node",
        ),
        (
            _begin(b"")
            + _begin(b"child")
            + struct.pack(">I", FDT_END_NODE)
            + _property(0, b"late\x00")
            + struct.pack(">II", FDT_END_NODE, FDT_END),
            "property follows a child node",
        ),
        (
            _begin(b"")
            + struct.pack(">I", FDT_END_NODE)
            + _begin(b"second")
            + struct.pack(">II", FDT_END_NODE, FDT_END),
            "more than one root node",
        ),
        (
            struct.pack(">I", FDT_BEGIN_NODE)
            + b"\x00\x01\x00\x00"
            + struct.pack(">II", FDT_END_NODE, FDT_END),
            "node-name padding is nonzero",
        ),
        (_begin(b"") + struct.pack(">II", FDT_END_NODE, 0x12345678), "unknown"),
    ),
)
def test_parse_fdt_refuses_ambiguous_structure(structure: bytes, message: str) -> None:
    with pytest.raises(FdtFormatError, match=message):
        parse_fdt(_build_fdt(structure, b"name\x00"))


def test_parse_fdt_enforces_global_counts_bytes_and_depth() -> None:
    document = _positive_fdt()
    cases = (
        (FdtLimits(max_nodes=1), "node count"),
        (FdtLimits(max_properties=2), "property count"),
        (FdtLimits(max_property_bytes=15), "property bytes"),
        (FdtLimits(max_depth=1), "node depth"),
    )
    for limits, message in cases:
        with pytest.raises(FdtFormatError, match=message):
            parse_fdt(document, limits=limits)


def test_parse_fdt_refuses_invalid_limits_and_non_ascii_strings() -> None:
    with pytest.raises(FdtFormatError, match="positive integers"):
        parse_fdt(_positive_fdt(), limits=FdtLimits(max_nodes=0))

    document = parse_fdt(_positive_fdt())
    compatible = document.require_property("/", "compatible")
    assert compatible == b"vendor,board\x00"
    malformed = _positive_fdt().replace(compatible, b"vendor,boar\xff\x00", 1)
    with pytest.raises(FdtFormatError, match="not ASCII"):
        parse_fdt(malformed).string_list("/", "compatible")


# Independent literal v17 format fixtures: reserve terminator40..56,
# root/property/END structure56..88, and `value\0` strings at88..91.
# These bytes do not use _build_fdt, _align4 or any Subject serializer.
_FDT_STRINGS_ALIGNMENT_STRUCTURE = (
    "0000000100000000000000030000000400000000123456780000000200000009"
)
_FDT_STRINGS_ALIGNMENT_FIXTURES = (
    (88, bytes.fromhex(
        "d00dfeed0000005e0000003800000058000000280000001100000010000000000000000600000020"
        + "00" * 16 + _FDT_STRINGS_ALIGNMENT_STRUCTURE + "76616c756500"
    )),
    (89, bytes.fromhex(
        "d00dfeed0000005f0000003800000059000000280000001100000010000000000000000600000020"
        + "00" * 16 + _FDT_STRINGS_ALIGNMENT_STRUCTURE + "0076616c756500"
    )),
    (90, bytes.fromhex(
        "d00dfeed00000060000000380000005a000000280000001100000010000000000000000600000020"
        + "00" * 16 + _FDT_STRINGS_ALIGNMENT_STRUCTURE + "000076616c756500"
    )),
    (91, bytes.fromhex(
        "d00dfeed00000061000000380000005b000000280000001100000010000000000000000600000020"
        + "00" * 16 + _FDT_STRINGS_ALIGNMENT_STRUCTURE + "00000076616c756500"
    )),
)


@pytest.mark.parametrize(
    ("strings_offset", "snapshot"),
    _FDT_STRINGS_ALIGNMENT_FIXTURES,
    ids=("aligned", "gap-one", "gap-two", "gap-three"),
)
def test_parse_fdt_accepts_strings_block_without_alignment(
    strings_offset: int, snapshot: bytes
) -> None:
    document = parse_fdt(snapshot)

    assert len(snapshot) == strings_offset + 6
    assert document.header.strings_offset == strings_offset
    assert document.header.structure_offset == 56
    assert document.header.reserve_offset == 40
    assert document.reservations == ()
    assert document.property_count == 1
    assert [
        (node.path, [(prop.name, prop.value) for prop in node.properties])
        for node in document.nodes
    ] == [("/", [("value", b"\x12\x34\x56\x78")])]
    assert document.u32_cells("/", "value") == (0x12345678,)


# The existing header-drift and overlapping-block cases already cover bad
# structure alignment and structure/string overlap. Add the four missing
# malformed controls against the same independent literal base snapshot.
_FDT_STRINGS_ALIGNMENT_BASE = _FDT_STRINGS_ALIGNMENT_FIXTURES[0][1]


def _fdt_strings_alignment_changed_word(offset: int, value: int) -> bytes:
    base = _FDT_STRINGS_ALIGNMENT_BASE
    return base[:offset] + struct.pack(">I", value) + base[offset + 4:]


@pytest.mark.parametrize(
    ("snapshot", "message"),
    (
        (_fdt_strings_alignment_changed_word(16, 41), "block alignment is invalid"),
        (_FDT_STRINGS_ALIGNMENT_BASE[:-1], "magic/total-size mismatch"),
        (_fdt_strings_alignment_changed_word(12, 92), "strings block is out of bounds"),
        (_fdt_strings_alignment_changed_word(72, 6), "property-name offset is out of bounds"),
    ),
    ids=("reserve-alignment", "truncated", "strings-range", "name-offset-range"),
)
def test_parse_fdt_retains_bounds_with_unaligned_strings_support(
    snapshot: bytes, message: str
) -> None:
    with pytest.raises(FdtFormatError, match=message):
        parse_fdt(snapshot)
