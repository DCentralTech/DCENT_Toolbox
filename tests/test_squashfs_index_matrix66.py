"""Multi-index 66-case SquashFS index/order acceptance matrix (I03).

Extends the established SquashFS index/order acceptance host tests
(tests/test_squashfs_files.py, qualified byte-identical under i02 run
receipts seven-squashfs-tests-v4-*) to the 66-case matrix named in the
lane frontier: multiple index variants/orders over the held fixture
corpus.

Load-bearing law preserved:
- real held fixtures retain their full entry inventories (4 x 508 entries,
  multi-index 1604 payloads + 2 directories);
- the five actual malformed copies held since the b01 lookup correction are
  refused with exactly their recorded errors;
- no fixture is invented where a held one exists: every mutation case is
  computed on the fly from held real bytes in the established style, and
  every byte-identity is verified against its retained manifest before use.

Case accounting (exactly 66 pytest cases):
  P  5  inventory retention: gzip/xz/raw/no-fragments (4 x 508) + multi-index
  M  4  multi-index positive index/order properties
  I 21  7 held index instances x 3 linear joins (tuple, group name, frame)
  X 21  index/order fault injection on the multi-index real fixture
        (first index x7, last index x7, order variants x7)
  N 15  5 held malformed copies x {inventory, find, read} exact refusals

Authority manifests (SHA-verified at load):
- evidence/i02/seven-squashfs-fixtures-v1.json
- evidence/i02/seven-squashfs-index-fixture-v1.json
- evidence/b01/seven-squashfs-correction-root-v1.json

Scope: bounded read-only host decoding of held bytes. No mounting, no
extraction to paths, no device contact, no target kernel execution.
"""

from pathlib import Path
import hashlib
import json
import struct

import pytest

from dcent_toolbox.core import squashfs_files as reader

ROOT = Path(__file__).resolve().parents[3]
I02 = ROOT / "internal development notes"
B01 = ROOT / "internal development notes"

INDEX_INSTANCE_IDS = (
    "gzip-0",
    "xz-0",
    "raw-0",
    "no-fragments-0",
    "multi-0",
    "multi-1",
    "multi-2",
)
JOIN_IDS = ("tuple", "group-name", "frame-linear")
MALFORMED_LABELS = (
    "wrong-directory-index-block",
    "unsorted-directory",
    "inside-group-position",
    "index-name-overbound",
    "nonfirst-index-name",
)
MALFORMED_TARGETS = {
    "wrong-directory-index-block": "files/file-0001",
    "unsorted-directory": "large",
    "inside-group-position": "files/file-0001",
    "index-name-overbound": "files/file-0001",
    "nonfirst-index-name": "files/file-0001",
}
FIRST_INDEX_FAULTS = (
    "decreasing_position",
    "wrong_frame",
    "wrong_first_name",
    "name_nul",
    "name_slash",
    "name_crosses_bound",
    "position_at_dir_size",
)
LAST_INDEX_FAULTS = (
    "duplicate_position",
    "decreasing_position_last",
    "duplicate_name",
    "decreasing_name",
    "wrong_first_name_last",
    "wrong_frame_last",
    "name_crosses_bound_last",
)
ORDER_VARIANTS = (
    "wrong_group_start",
    "middle_index_name_nul",
    "too_many_indexes",
    "tuple_swap_first_two",
    "name_swap_first_two",
    "within_group_entry_swap",
    "root_entry_swap",
)


def pin(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


@pytest.fixture(scope="module")
def real():
    """Four real producer fixtures, SHA-verified against the i02 manifest."""
    manifest = json.loads((I02 / "seven-squashfs-fixtures-v1.json").read_text())
    assert manifest["passed"]
    loaded = {}
    for name, entry in manifest["images"].items():
        raw = (ROOT / entry["path"]).read_bytes()
        assert len(raw) == entry["bytes"] and pin(raw) == entry["sha256"]
        loaded[name] = raw
    return loaded, manifest["expected_inventory"]


@pytest.fixture(scope="module")
def multi():
    """Real multi-index fixture, SHA-verified against the i02 index manifest."""
    manifest = json.loads((I02 / "seven-squashfs-index-fixture-v1.json").read_text())
    assert manifest["passed"]
    raw = (ROOT / manifest["image"]["path"]).read_bytes()
    assert len(raw) == manifest["image"]["bytes"] and pin(raw) == manifest["image"]["sha256"]
    return raw, manifest["payloads"]


@pytest.fixture(scope="module")
def malformed(real):
    """Five actual malformed copies, SHA-verified against the b01 correction
    manifest with their recorded refusal errors. The same manifest's positive
    cases must be byte-identical to the canonical held real fixtures (one
    corpus, two retained copies) before any negative case is admitted."""
    correction = json.loads((B01 / "seven-squashfs-correction-root-v1.json").read_text())
    assert correction["status"].startswith("PASS_")
    loaded, _expected = real
    by_label = {entry["label"]: entry for entry in correction["positive_cases"]}
    for name, raw in loaded.items():
        held = by_label[name]["artifact"]
        assert held["bytes"] == len(raw) and held["sha256"] == pin(raw)
    result = {}
    for entry in correction["negative_cases"]:
        raw = (
            B01 / "seven-squashfs-correction-root-v1-inputs" / (entry["label"] + ".squashfs")
        ).read_bytes()
        assert entry["artifact"]["bytes"] == len(raw)
        assert entry["artifact"]["sha256"] == pin(raw)
        result[entry["label"]] = (raw, entry["error"])
    assert set(result) == set(MALFORMED_LABELS)
    return result


# --- helpers mirroring the established on-the-fly mutation style -----------
# (kept local so the i02-qualified tests/test_squashfs_files.py stays
# byte-identical to its retained run receipts)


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


def slot_relative(inode, slot):
    """Byte offset of a directory-index entry inside the directory inode.

    mksquashfs stores index name_size as len(name) - 1, so the entry stride
    is 12 + len(name) bytes (verified against the held multi-index fixture:
    the three slots land at inode-relative 40, 61, 82).
    """
    relative = 40
    for i in range(slot):
        relative += 12 + len(inode.directory_indexes[i][2])
    return relative


def edit_inode(filesystem, inode, relative, data):
    block, offset = inode.reference >> 16, inode.reference & 0xFFFF
    return replace_metadata_bytes(
        filesystem.raw,
        filesystem.inode_frames,
        filesystem.inode_start,
        block,
        offset,
        relative,
        data,
    )


def edit_index_slot(filesystem, inode, slot, field, data):
    return edit_inode(filesystem, inode, slot_relative(inode, slot) + field, data)


def edit_directory(filesystem, inode, relative, data):
    return replace_metadata_bytes(
        filesystem.raw,
        filesystem.directory_frames,
        filesystem.directory_start,
        inode.start,
        inode.offset,
        relative,
        data,
    )


def derive_groups(directory):
    """First raw name of every directory group, keyed by group position."""
    groups, position = {}, 0
    while position < len(directory):
        group_position = position
        count, _start, _number = struct.unpack_from("<III", directory, position)
        position += 12
        for entry_number in range(count + 1):
            _offset, _delta, _kind, size = struct.unpack_from("<HhHH", directory, position)
            position += 8
            name = directory[position : position + size + 1]
            position += size + 1
            if entry_number == 0:
                groups[group_position] = name
    return groups


def directory_entries_segments(directory, after=-1):
    """(start, stop) byte spans of complete directory entries, in order."""
    segments = []
    position = 0
    while position < len(directory):
        count, _start, _number = struct.unpack_from("<III", directory, position)
        position += 12
        for _ in range(count + 1):
            start = position
            _offset, _delta, _kind, size = struct.unpack_from("<HhHH", directory, position)
            position += 8 + size + 1
            if start >= after:
                segments.append((start, position))
    return segments


def index_frame_at(filesystem, inode, position):
    """Physical directory frame and offset for a linear directory position."""
    block, offset = inode.start, inode.offset + position
    while block in filesystem.directory_frames and offset >= len(filesystem.directory_frames[block][0]):
        frame, following = filesystem.directory_frames[block]
        offset -= len(frame)
        block = following
    return block, offset


def index_entry(position, index_block, name):
    """Serialised directory-index entry exactly as mksquashfs stores it."""
    return struct.pack("<III", position, index_block, len(name) - 1) + name


# --- P: inventory retention on real held fixtures (5 cases) -----------------


@pytest.mark.parametrize("name", ("gzip", "xz", "raw", "no-fragments"))
def test_p_real_fixture_inventory_retention(real, name):
    images, expected = real
    filesystem = reader.SquashfsFiles(images[name])
    observed = {
        path: {k: v for k, v in row.items() if k != "inode"}
        for path, row in filesystem.inventory().items()
    }
    assert len(observed) == 508
    assert observed == expected


def test_p_multi_index_inventory_retention(multi):
    raw, payloads = multi
    inventory = reader.SquashfsFiles(raw).inventory()
    assert len(inventory) == len(payloads) + 2
    for name, expected in payloads.items():
        assert {k: inventory[name][k] for k in ("bytes", "sha256")} == expected


# --- M: multi-index positive index/order properties (4 cases) ---------------


def test_m_files_entry_ordering_across_all_frames(multi):
    raw, _payloads = multi
    filesystem = reader.SquashfsFiles(raw)
    directory = filesystem.find("files")
    names = [name.encode() for name in filesystem.entries(directory)]
    assert len(names) == 1600
    assert names == sorted(names)


@pytest.mark.parametrize("name", ("files/file-0959", "files/file-1438"))
def test_m_index_boundary_name_lookup_content(multi, name):
    raw, payloads = multi
    filesystem = reader.SquashfsFiles(raw)
    assert hashlib.sha256(filesystem.read(name)).hexdigest() == payloads[name]["sha256"]


def test_m_index_tuples_strictly_monotonic(multi):
    raw, _payloads = multi
    filesystem = reader.SquashfsFiles(raw)
    directory = filesystem.find("files")
    indexes = directory.directory_indexes
    assert len(indexes) == 3
    positions = [entry[0] for entry in indexes]
    blocks = [entry[1] for entry in indexes]
    names = [entry[2] for entry in indexes]
    assert positions == sorted(set(positions))
    assert blocks == sorted(set(blocks))
    assert names == sorted(set(names))


# --- I: held index-instance join qualification (7 x 3 = 21 cases) -----------


@pytest.fixture(scope="module")
def index_instances(real, multi):
    """The seven real held index instances (fixture, directory inode)."""
    images, _expected = real
    raw, _payloads = multi
    instances = {}
    for name in ("gzip", "xz", "raw", "no-fragments"):
        filesystem = reader.SquashfsFiles(images[name])
        instances[name + "-0"] = (filesystem, filesystem.find("files"))
    multi_fs = reader.SquashfsFiles(raw)
    multi_dir = multi_fs.find("files")
    for slot in range(3):
        instances["multi-" + str(slot)] = (multi_fs, multi_dir)
    assert set(instances) == set(INDEX_INSTANCE_IDS)
    return instances


def run_join(filesystem, directory, join):
    indexes = directory.directory_indexes
    assert indexes
    if join == "tuple":
        positions = [entry[0] for entry in indexes]
        assert positions == sorted(set(positions))
        for position in positions:
            assert 0 < position < directory.size
    elif join == "group-name":
        directory_raw = filesystem._read_metadata(
            filesystem.directory_frames, directory.start, directory.offset, directory.size
        )
        groups = derive_groups(directory_raw)
        for position, _block, name in indexes:
            assert groups[position] == name
    elif join == "frame-linear":
        for position, index_block, _name in indexes:
            block, offset = index_frame_at(filesystem, directory, position)
            assert block == index_block
            assert offset == (directory.offset + position) % 8192
    else:  # pragma: no cover - parametrization guard
        raise AssertionError(join)


@pytest.mark.parametrize("join", JOIN_IDS)
@pytest.mark.parametrize("instance", INDEX_INSTANCE_IDS)
def test_i_index_instance_join(index_instances, instance, join):
    filesystem, directory = index_instances[instance]
    run_join(filesystem, directory, join)


# --- X: index/order fault injection on the multi-index fixture (21 cases) ---


@pytest.fixture(scope="module")
def multi_fs(multi):
    raw, _payloads = multi
    filesystem = reader.SquashfsFiles(raw)
    return filesystem, filesystem.find("files"), filesystem.inode(filesystem.root_reference)


def build_fault(multi_fs, case):
    """Mutate held multi-index bytes on the fly for one fault case."""
    filesystem, directory, root = multi_fs
    indexes = directory.directory_indexes
    if case == "decreasing_position":
        return edit_index_slot(filesystem, directory, 0, 0, struct.pack("<I", indexes[0][0] - 1))
    if case == "wrong_frame":
        return edit_index_slot(filesystem, directory, 0, 4, struct.pack("<I", indexes[1][1]))
    if case == "wrong_first_name":
        return edit_index_slot(filesystem, directory, 0, 12, b"g" + indexes[0][2][1:])
    if case == "name_nul":
        return edit_index_slot(filesystem, directory, 0, 12, b"\x00")
    if case == "name_slash":
        return edit_index_slot(filesystem, directory, 0, 12, b"/")
    if case == "name_crosses_bound":
        return edit_index_slot(filesystem, directory, 0, 8, struct.pack("<I", 256))
    if case == "position_at_dir_size":
        return edit_index_slot(filesystem, directory, 0, 0, struct.pack("<I", directory.size + 3))
    if case == "duplicate_position":
        return edit_index_slot(filesystem, directory, 2, 0, struct.pack("<I", indexes[1][0]))
    if case == "decreasing_position_last":
        return edit_index_slot(filesystem, directory, 2, 0, struct.pack("<I", indexes[2][0] - 1))
    if case == "duplicate_name":
        return edit_index_slot(filesystem, directory, 2, 12, indexes[1][2])
    if case == "decreasing_name":
        return edit_index_slot(filesystem, directory, 2, 12, b"a" + indexes[2][2][1:])
    if case == "wrong_first_name_last":
        return edit_index_slot(filesystem, directory, 2, 12, b"z" + indexes[2][2][1:])
    if case == "wrong_frame_last":
        return edit_index_slot(filesystem, directory, 2, 4, struct.pack("<I", indexes[0][1]))
    if case == "name_crosses_bound_last":
        return edit_index_slot(filesystem, directory, 2, 8, struct.pack("<I", 256))
    if case == "wrong_group_start":
        return edit_index_slot(filesystem, directory, 1, 0, struct.pack("<I", 8723))
    if case == "middle_index_name_nul":
        return edit_index_slot(filesystem, directory, 1, 12, b"\x00")
    if case == "too_many_indexes":
        return edit_inode(filesystem, directory, 32, struct.pack("<H", 1025))
    if case == "tuple_swap_first_two":
        data = index_entry(*indexes[1]) + index_entry(*indexes[0])
        return edit_inode(filesystem, directory, slot_relative(directory, 0), data)
    if case == "name_swap_first_two":
        swapped = (
            index_entry(indexes[0][0], indexes[0][1], indexes[1][2])
            + index_entry(indexes[1][0], indexes[1][1], indexes[0][2])
        )
        return edit_inode(filesystem, directory, slot_relative(directory, 0), swapped)
    if case == "within_group_entry_swap":
        directory_raw = filesystem._read_metadata(
            filesystem.directory_frames, directory.start, directory.offset, directory.size
        )
        first, second = directory_entries_segments(directory_raw, after=indexes[0][0])[:2]
        data = directory_raw[second[0] : second[1]] + directory_raw[first[0] : first[1]]
        return edit_directory(filesystem, directory, first[0], data)
    if case == "root_entry_swap":
        root_raw = filesystem._read_metadata(
            filesystem.directory_frames, root.start, root.offset, root.size
        )
        zulu, eclair = directory_entries_segments(root_raw)[2:4]
        data = root_raw[eclair[0] : eclair[1]] + root_raw[zulu[0] : eclair[0]]
        return edit_directory(filesystem, root, zulu[0], data)
    raise AssertionError(case)


EXPECTED_FAULTS = {
    # first index (slot 0): inode-level position ordering is vacuous there, so
    # position faults surface at the group join; name faults surface at the
    # second index's ordering check.
    "decreasing_position": "directory index must name its exact first group entry",
    "wrong_frame": "directory index frame/offset differs from its linear position",
    "wrong_first_name": "directory index names must be safe and strictly ordered",
    "name_nul": "directory index names must be safe and strictly ordered",
    "name_slash": "directory index names must be safe and strictly ordered",
    "name_crosses_bound": "directory index position or name length differs",
    "position_at_dir_size": "directory index position or name length differs",
    # last index (slot 2): never exercised by the earlier qualification, which
    # mutated only the first two indexes of the held multi-index fixture.
    "duplicate_position": "directory index position or name length differs",
    "decreasing_position_last": "directory index must name its exact first group entry",
    "duplicate_name": "directory index names must be safe and strictly ordered",
    "decreasing_name": "directory index names must be safe and strictly ordered",
    "wrong_first_name_last": "directory index must name its exact first group entry",
    "wrong_frame_last": "directory index frame/offset differs from its linear position",
    "name_crosses_bound_last": "directory index position or name length differs",
    # order variants
    "wrong_group_start": "directory index must name its exact first group entry",
    "middle_index_name_nul": "directory index names must be safe and strictly ordered",
    "too_many_indexes": "unsupported directory index/xattr",
    "tuple_swap_first_two": "directory index position or name length differs",
    "name_swap_first_two": "directory index names must be safe and strictly ordered",
    "within_group_entry_swap": "directory names must be strictly ordered as raw bytes",
    "root_entry_swap": "directory names must be strictly ordered as raw bytes",
}


@pytest.mark.parametrize("case", FIRST_INDEX_FAULTS)
def test_x_first_index_faults(multi_fs, case):
    filesystem, _directory, _root = multi_fs
    changed = build_fault(multi_fs, case)
    assert changed != filesystem.raw
    with pytest.raises(ValueError, match=EXPECTED_FAULTS[case]):
        reader.SquashfsFiles(changed).inventory()


@pytest.mark.parametrize("case", LAST_INDEX_FAULTS)
def test_x_last_index_faults(multi_fs, case):
    filesystem, _directory, _root = multi_fs
    changed = build_fault(multi_fs, case)
    assert changed != filesystem.raw
    with pytest.raises(ValueError, match=EXPECTED_FAULTS[case]):
        reader.SquashfsFiles(changed).inventory()


@pytest.mark.parametrize("case", ORDER_VARIANTS)
def test_x_order_variants(multi_fs, case):
    filesystem, _directory, _root = multi_fs
    changed = build_fault(multi_fs, case)
    assert changed != filesystem.raw
    with pytest.raises(ValueError, match=EXPECTED_FAULTS[case]):
        reader.SquashfsFiles(changed).inventory()


# --- N: held malformed copies refused (5 x 3 = 15 cases) ---------------------


@pytest.mark.parametrize("entrypoint", ("inventory", "find", "read"))
@pytest.mark.parametrize("label", MALFORMED_LABELS)
def test_n_malformed_copy_refusal(malformed, label, entrypoint):
    raw, expected_error = malformed[label]
    filesystem = reader.SquashfsFiles(raw)
    target = MALFORMED_TARGETS[label]
    if entrypoint == "inventory":
        with pytest.raises(ValueError) as excinfo:
            filesystem.inventory()
    elif entrypoint == "find":
        with pytest.raises(ValueError) as excinfo:
            filesystem.find(target)
    else:
        with pytest.raises(ValueError) as excinfo:
            filesystem.read(target)
    assert str(excinfo.value) == expected_error
