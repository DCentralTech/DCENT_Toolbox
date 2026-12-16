"""Synthetic sparse raw NAND exports. No guest, updater or hardware is invoked."""
import hashlib
import json
from pathlib import Path
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "dcentos/emu-twin/track-b/b2"))
from ota_media import SnapshotError, compare_cut


def snapshot(path, boundary, allocated):
    path.mkdir()
    bitmap = bytearray(16384)
    pages = bytearray()
    for index, contents in sorted(allocated.items()):
        bitmap[index // 8] |= 1 << (index % 8)
        pages.extend(contents)
    meta = dict(schema="dcentos.test-nandsim-flash.v1", boundary=boundary, bad_blocks=[],
                kernel_sha256="1"*64, module_sha256="2"*64, base_btf_sha256="3"*64, module_btf_sha256="4"*64,
                allocated_pages=len(allocated), allocated_erased_pages=sum(p == b"\xff"*2112 for p in allocated.values()),
                geometry=dict(bytes=256*1024**2, page_size=2048, oob_size=64, page_count=131072,
                              erase_size=131072, raw_page_size=2112))
    for name, data in [("bbt", bytes(512)), ("allocation", bitmap), ("pages", pages)]:
        (path / (name + ".bin")).write_bytes(data)
        meta[name + "_sha256"] = hashlib.sha256(data).hexdigest()
    (path / "snapshot.json").write_text(json.dumps(meta))
    return path


@pytest.mark.parametrize("fault,expected", [
    ("valid", None), ("unchanged", "indistinguishable"), ("stale", "cold reopen"),
    ("protected", "outside authenticated"), ("oob", "cold reopen"), ("alias", "distinct"),
    ("wrong-stage", "observed boundary"), ("forged", "raw NAND/OOB"),
])
def test_same_media_receipt_pair(tmp_path, fault, expected):
    original = {1: b"a"*2112, 90: b"b"*2112}
    after = dict(original)
    if fault != "unchanged":
        after[91] = b"c"*2112
    if fault == "protected":
        del after[1]
    first = snapshot(tmp_path / "before", "before", original)
    stop = snapshot(tmp_path / "cut", "mid-ubi", after)
    cold_pages = dict(original if fault == "stale" else after)
    if fault == "oob":
        cold_pages[91] = cold_pages[91][:-1] + b"d"
    cold = snapshot(tmp_path / "cold", "cold-reopen", cold_pages)
    if fault == "forged":
        (cold / "pages.bin").write_bytes(b"X" * (2112 * len(after)))
    if fault == "alias":
        cold = stop
    kwargs = dict(kernel_sha256="1"*64, module_sha256="2"*64, writable_pages=(64, 128),
                  boundary="mid-erase" if fault == "wrong-stage" else "mid-ubi")
    if expected:
        with pytest.raises(SnapshotError, match=expected):
            compare_cut(first, stop, cold, **kwargs)
    else:
        result = compare_cut(first, stop, cold, **kwargs)
        assert result["changed_pages"] == [91]
        assert result["evidence_class"] == "S"


@pytest.mark.parametrize("active,bank,generation,case", [
    (1, 0, 12, "committed"), (2, 1, 255, "committed"), (1, 1, 16, "torn"),
    (2, 0, 12, "new-state-drift"), (1, 1, 12, "generation-skip"),
    (1, 0, 12, "ambiguous-original"), (1, 0, 12, "two-corrupt"),
    (1, 0, 12, "foreign-prefix"), (1, 0, 12, "wrong-device"),
    (1, 0, 12, "outside-inactive"), (1, 1, 12, "wrong-cold"),
    (2, 0, 12, "crossed-board"),
])
def test_xil_redundant_store_cold_readback(tmp_path, active, bank, generation, case):
    import zlib
    from dcent_toolbox.core.am2_first_install_executor import EXPECTED_PARTITIONS, FW_ENV_CONFIG
    from ota_media import compare_redundant_env_cut

    # Public dual10 fixture geometry. No device environment or media is read.
    def record(slot, flag, owner=b"fixture"):
        body = b"firmware=" + str(slot).encode() + b"\0owner=" + owner + b"\0\0"
        data = body.ljust(131072 - 5, b"\xff")
        return zlib.crc32(data).to_bytes(4, "little") + bytes([flag]) + data

    def logical(slot):
        return hashlib.sha256(f"firmware={slot}\0owner=fixture\0\0".encode()).hexdigest()

    def pages(pair):
        return {
            24 * 512 + index * 64 + page: data[page * 2048:(page + 1) * 2048] + bytes(64)
            for index, data in enumerate(pair) for page in range(64)
        }

    pair = [b"", b""]
    pair[bank] = record(active, generation)
    pair[1-bank] = record(3-active, generation if case == "ambiguous-original" else (generation - 1) % 256)
    if case == "two-corrupt":
        pair = [bytes(131072), bytes(131072)]
    original = pages(pair)
    pair[1-bank] = record(3-active, (generation + (2 if case == "generation-skip" else 1)) % 256,
                          b"changed" if case == "new-state-drift" else b"fixture")
    if case == "torn":
        pair[1-bank] = pair[1-bank][:99] + bytes(131072 - 99)
    changed = pages(pair)
    if case == "outside-inactive":
        changed[1] = b"X" * 2112
    stages = [{"operation": "install:before-first-write", "writes": 0, "roles": []},
              {"operation": "fw_setenv:syscall-18", "writes": 1,
               "roles": ["device:mtd7" if case == "wrong-device" else "device:mtd4"]}]
    paths = [snapshot(tmp_path / label, boundary, data) for label, boundary, data in (
        ("old", "before", original), ("cut", "canonical:1:fw_setenv:syscall-18", changed),
        ("reopened", "cold-reopen", changed))]
    layout = "".join(f'mtd{i}: {size:08x} 00020000 "{name}"\n' for i, (name, size) in enumerate(EXPECTED_PARTITIONS))
    selected = active if case == "torn" else 3-active
    args = dict(board="am2-s19pro" if case == "crossed-board" else "am2-s19j",
                partition_map=layout.encode(), fw_env_config=FW_ENV_CONFIG, active_slot=active,
                previous_sha256=logical(active), next_sha256=logical(3-active),
                cold_logical_sha256=logical(3-selected if case == "wrong-cold" else selected),
                baseline_events=stages, observed_prefix=stages[1:] if case == "foreign-prefix" else stages,
                kernel_sha256="1"*64, module_sha256="2"*64)
    if case not in ("committed", "torn"):
        with pytest.raises(SnapshotError):
            compare_redundant_env_cut(*paths, **args)
        return
    receipt = compare_redundant_env_cut(*paths, **args)
    assert receipt["cold_slot"] == selected
    assert receipt["cold_selected_copy"] == (bank if case == "torn" else 1-bank)
    assert receipt["cold_copies"][bank]["crc_valid"]
    assert receipt["cold_copies"][1-bank]["crc_valid"] == (case == "committed")
    assert receipt["before_copies"][bank]["logical_sha256"] == logical(active)
    if case == "committed" and bank == 1:
        import subprocess
        request = {key: value for key, value in args.items() if key not in ("partition_map", "fw_env_config")}
        (tmp_path / "observations.json").write_text(json.dumps(request))
        (tmp_path / "geometry").write_bytes(args["partition_map"])
        (tmp_path / "fw-config").write_bytes(args["fw_env_config"])
        script = Path(__file__).resolve().parents[2] / "dcentos/emu-twin/track-b/b2/ota_media.py"
        completed = subprocess.run([sys.executable, "-I", str(script), *paths, tmp_path / "geometry",
                                    tmp_path / "fw-config", tmp_path / "observations.json"],
                                   check=True, capture_output=True, timeout=15)
        assert json.loads(completed.stdout) == receipt
