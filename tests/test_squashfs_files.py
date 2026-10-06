"""Actual mksquashfs-produced files and independent malformed-content controls."""

from pathlib import Path
import hashlib
import json
import struct

import pytest

from dcent_toolbox.core import squashfs_files as reader

ROOT = Path(__file__).resolve().parents[3]
FIXTURES = (
    ROOT
    / "internal development notes"
)


@pytest.fixture(scope="module")
def fixtures():
    record = json.loads(FIXTURES.read_text())
    assert record["passed"]
    loaded = {}
    for name, entry in record["images"].items():
        raw = (ROOT / entry["path"]).read_bytes()
        assert len(raw) == entry["bytes"] and hashlib.sha256(raw).hexdigest() == entry["sha256"]
        loaded[name] = raw
    return loaded, record["expected_inventory"]


@pytest.mark.parametrize("name", ("gzip", "xz", "raw", "no-fragments"))
def test_complete_actual_tool_inventory(fixtures, name):
    images, expected = fixtures
    filesystem = reader.SquashfsFiles(images[name])
    inventory = filesystem.inventory()
    observed = {
        path: {k: v for k, v in row.items() if k != "inode"} for path, row in inventory.items()
    }
    assert observed == expected
    assert filesystem.read("large") == filesystem.read("hardlink")
    assert filesystem.read("empty") == b""
    assert filesystem.read("sparse") == bytes(24576) + b"sparse-tail"
    assert filesystem.read("files/file-0042") == b"fragment-42"
    assert len(filesystem._fragment_cache) <= 8


@pytest.mark.parametrize(
    "offset,format_,value",
    [
        (0, "I", 0),
        (4, "I", 0),
        (4, "I", 32769),
        (12, "I", 12345),
        (16, "I", 32769),
        (20, "H", 5),
        (22, "H", 19),
        (24, "H", 0x8000),
        (26, "H", 0),
        (28, "H", 3),
        (30, "H", 1),
        (32, "Q", 1),
        (40, "Q", 95),
        (48, "Q", 96),
        (56, "Q", 96),
        (64, "Q", 95),
        (72, "Q", 96),
        (80, "Q", 96),
        (88, "Q", 96),
    ],
)
def test_superblock_and_index_refusals(fixtures, offset, format_, value):
    raw = bytearray(fixtures[0]["gzip"])
    struct.pack_into("<" + format_, raw, offset, value)
    with pytest.raises(ValueError):
        reader.SquashfsFiles(bytes(raw)).inventory()


@pytest.mark.parametrize("name", ("gzip", "xz", "raw", "no-fragments"))
def test_truncation_padding_and_metadata_failure(fixtures, name):
    raw = fixtures[0][name]
    filesystem = reader.SquashfsFiles(raw)
    with pytest.raises(ValueError):
        reader.SquashfsFiles(raw[: filesystem.used - 1])
    with pytest.raises(ValueError):
        reader.SquashfsFiles(raw[: filesystem.used] + b"\x01")
    changed = bytearray(raw)
    struct.pack_into("<H", changed, filesystem.inode_start, 0)
    with pytest.raises(ValueError):
        reader.SquashfsFiles(bytes(changed))
    with pytest.raises(ValueError):
        reader.SquashfsFiles(bytearray(raw))


@pytest.mark.parametrize("name", ("gzip", "xz", "no-fragments"))
def test_actual_compressed_file_corruption_refused(fixtures, name):
    raw = fixtures[0][name]
    filesystem = reader.SquashfsFiles(raw)
    inode = filesystem.find("large")
    assert inode and inode.block_sizes[0] and not inode.block_sizes[0] & 0x1000000
    changed = bytearray(raw)
    changed[inode.start] ^= 0xFF
    with pytest.raises(ValueError):
        reader.SquashfsFiles(bytes(changed)).read("large")


def test_valid_uncompressed_content_mutation_changes_identity(fixtures):
    raw = fixtures[0]["raw"]
    filesystem = reader.SquashfsFiles(raw)
    inode = filesystem.find("large")
    assert inode and inode.block_sizes[0] & 0x1000000
    changed = bytearray(raw)
    changed[inode.start] ^= 1
    # Content is not a filesystem syntax error. The firmware reader must compare
    # this actual content/root digest with independently qualified source pins.
    assert reader.SquashfsFiles(bytes(changed)).read("large") != filesystem.read("large")


def raw_inode_offset(filesystem, reference):
    block, offset = reference >> 16, reference & 0xFFFF
    frame = filesystem.inode_start + block
    encoded = struct.unpack_from("<H", filesystem.raw, frame)[0]
    assert encoded & 0x8000 and offset + 2 <= encoded & 0x7FFF
    kind = struct.unpack_from("<H", filesystem.raw, frame + 2 + offset)[0]
    assert offset + {1: 32, 2: 32, 8: 40, 9: 56}[kind] <= encoded & 0x7FFF
    return frame + 2 + offset


@pytest.mark.parametrize(
    "fault", ["oversize", "fragment", "offset", "links", "uid", "mode", "type", "number", "parent"]
)
def test_actual_uncompressed_inode_mutations(fixtures, fault):
    raw = fixtures[0]["raw"]
    filesystem = reader.SquashfsFiles(raw)
    target = (
        filesystem.inode(filesystem.root_reference)
        if fault == "parent"
        else filesystem.find("files/file-0001" if fault == "offset" else "large")
    )
    location = raw_inode_offset(filesystem, target.reference)
    kind = struct.unpack_from("<H", raw, location)[0]
    changed = bytearray(raw)
    if fault == "oversize":
        struct.pack_into(
            "<Q" if kind == 9 else "<I",
            changed,
            location + (24 if kind == 9 else 28),
            reader.MAX_FILE + 1,
        )
    elif fault == "fragment":
        struct.pack_into("<I", changed, location + (44 if kind == 9 else 20), 100000)
    elif fault == "offset":
        assert target.fragment != reader.NO_FRAGMENT
        struct.pack_into("<I", changed, location + (48 if kind == 9 else 24), 0xFFFFFF)
    elif fault == "links":
        struct.pack_into("<I", changed, location + 40, 7)
    elif fault == "uid":
        struct.pack_into("<H", changed, location + 4, 257)
    elif fault == "mode":
        struct.pack_into("<H", changed, location + 2, 0x8000)
    elif fault == "type":
        struct.pack_into("<H", changed, location, 15)
    elif fault == "number":
        struct.pack_into("<I", changed, location + 12, 0)
    elif fault == "parent":
        struct.pack_into("<I", changed, location + (28 if kind == 1 else 28), 0)
    with pytest.raises(ValueError):
        reader.SquashfsFiles(bytes(changed)).inventory()


@pytest.mark.parametrize(
    "path",
    (
        "/large",
        "../large",
        "files/../large",
        "files//file-0001",
        "./large",
        "relative/child",
        "absolute/child",
    ),
)
def test_host_path_and_symlink_traversal_refused(fixtures, path):
    filesystem = reader.SquashfsFiles(fixtures[0]["gzip"])
    with pytest.raises(ValueError):
        filesystem.find(path)


def test_read_limits_and_full_inventory_budget(fixtures, monkeypatch):
    filesystem = reader.SquashfsFiles(fixtures[0]["xz"])
    with pytest.raises(ValueError):
        filesystem.read("large", 100)
    with pytest.raises(ValueError):
        filesystem.read("relative")
    with pytest.raises(ValueError):
        filesystem.read("absent")
    monkeypatch.setattr(reader, "MAX_CONTENT", 100)
    with pytest.raises(ValueError, match="budget"):
        filesystem.inventory()


@pytest.mark.parametrize(
    "fault",
    [
        "frame",
        "position",
        "position_inside_header",
        "name",
        "name_nul",
        "name_slash",
        "name_size",
        "too_many_indexes",
    ],
)
def test_actual_directory_index_consistency(fixtures, fault):
    raw = fixtures[0]["raw"]
    fs = reader.SquashfsFiles(raw)
    directory = fs.find("files")
    location = raw_inode_offset(fs, directory.reference)
    assert struct.unpack_from("<H", raw, location)[0] == 8
    assert struct.unpack_from("<H", raw, location + 32)[0] == 1
    assert struct.unpack_from("<III", raw, location + 40) == (8184, 0, 8)
    changed = bytearray(raw)
    if fault == "frame":
        struct.pack_into("<I", changed, location + 44, sorted(fs.directory_frames)[1])
    elif fault == "position":
        struct.pack_into("<I", changed, location + 40, directory.size)
    elif fault == "position_inside_header":
        struct.pack_into("<I", changed, location + 40, 8185)
    elif fault == "name":
        changed[location + 52] = ord("g")
    elif fault == "name_nul":
        changed[location + 52] = 0
    elif fault == "name_slash":
        changed[location + 52] = ord("/")
    elif fault == "name_size":
        struct.pack_into("<I", changed, location + 48, 256)
    elif fault == "too_many_indexes":
        struct.pack_into("<H", changed, location + 32, 1025)
    with pytest.raises(ValueError, match="directory index"):
        reader.SquashfsFiles(bytes(changed)).inventory()


def test_swapping_complete_entries_refuses_before_name_lookup(fixtures):
    raw = fixtures[0]["raw"]
    fs = reader.SquashfsFiles(raw)
    inode = fs.inode(fs.root_reference)
    frame = fs.directory_start + inode.start
    assert struct.unpack_from("<H", raw, frame)[0] & 0x8000
    location = frame + 2 + inode.offset
    assert struct.unpack_from("<I", raw, location)[0] == 1
    first = location + 12
    second = first + 9 + struct.unpack_from("<H", raw, first + 6)[0]
    end = second + 9 + struct.unpack_from("<H", raw, second + 6)[0]
    assert raw[first + 8 : second] == b"absolute" and raw[second + 8 : end] == b"empty"
    changed = raw[:first] + raw[second:end] + raw[first:second] + raw[end:]
    with pytest.raises(ValueError, match="strictly ordered"):
        reader.SquashfsFiles(changed).find("absolute")


@pytest.fixture(scope="module")
def multi_index_fixture():
    manifest = json.loads((FIXTURES.parent / "seven-squashfs-index-fixture-v1.json").read_text())
    assert manifest["passed"]
    raw = (ROOT / manifest["image"]["path"]).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == manifest["image"]["sha256"]
    fs = reader.SquashfsFiles(raw)
    inode = fs.find("files")
    assert len(inode.directory_indexes) >= 3
    return raw, manifest, fs, inode


def test_actual_multiple_indexes_and_non_ascii_names(multi_index_fixture):
    raw, manifest, fs, inode = multi_index_fixture
    inventory = fs.inventory()
    assert len(inventory) == len(manifest["payloads"]) + 2
    for name, expected in manifest["payloads"].items():
        assert {k: inventory[name][k] for k in ("bytes", "sha256")} == expected
    for name in (
        "files/file-0000",
        "files/file-0480",
        "files/file-1000",
        "files/file-1599",
        "éclair",
        "Ωmega",
    ):
        assert hashlib.sha256(fs.read(name)).hexdigest() == manifest["payloads"][name]["sha256"]
    assert [name.encode() for name in fs.entries(fs.inode(fs.root_reference))] == sorted(
        name.encode() for name in fs.entries(fs.inode(fs.root_reference))
    )


def replace_metadata_bytes(raw, frames, table, block, offset, relative, data):
    """Edit actual uncompressed metadata bytes across physical frame headers."""
    changed = bytearray(raw)
    for n, byte in enumerate(data):
        current, position = block, offset + relative + n
        while position >= len(frames[current][0]):
            frame, following = frames[current]
            position -= len(frame)
            current = following
        assert struct.unpack_from("<H", raw, table + current)[0] & 0x8000
        changed[table + current + 2 + position] = byte
    return bytes(changed)


@pytest.mark.parametrize(
    "fault",
    [
        "duplicate_position",
        "decreasing_position",
        "duplicate_name",
        "decreasing_name",
        "wrong_first_name",
        "wrong_frame",
        "name_crosses_bound",
    ],
)
def test_multiple_index_order_and_target_controls(multi_index_fixture, fault):
    raw, _, fs, inode = multi_index_fixture
    first, second = inode.directory_indexes[:2]
    second_offset = 40 + 12 + len(first[2])
    relative = second_offset
    if fault == "duplicate_position":
        data = struct.pack("<I", first[0])
    elif fault == "decreasing_position":
        data = struct.pack("<I", first[0] - 1)
    elif fault == "duplicate_name":
        relative += 12
        data = first[2]
    elif fault == "decreasing_name":
        relative += 12
        data = b"a" + second[2][1:]
    elif fault == "wrong_first_name":
        relative += 12
        data = b"z" + second[2][1:]
    elif fault == "wrong_frame":
        relative += 4
        data = struct.pack("<I", first[1])
    elif fault == "name_crosses_bound":
        relative += 8
        data = struct.pack("<I", 256)
    changed = replace_metadata_bytes(
        raw,
        fs.inode_frames,
        fs.inode_start,
        inode.reference >> 16,
        inode.reference & 65535,
        relative,
        data,
    )
    with pytest.raises(ValueError, match="directory index"):
        reader.SquashfsFiles(changed).inventory()


def test_strict_name_order_applies_across_directory_groups(multi_index_fixture):
    raw, _, fs, inode = multi_index_fixture
    directory = fs._read_metadata(fs.directory_frames, inode.start, inode.offset, inode.size)
    count = struct.unpack_from("<I", directory)[0] + 1
    position = 12
    for _ in range(count):
        position += 9 + struct.unpack_from("<H", directory, position + 6)[0]
    assert position + 20 < len(directory)
    assert directory[position + 20 : position + 25] == b"file-"
    changed = replace_metadata_bytes(
        raw, fs.directory_frames, fs.directory_start, inode.start, inode.offset, position + 20, b"a"
    )
    with pytest.raises(ValueError, match="strictly ordered"):
        reader.SquashfsFiles(changed).inventory()
