# SPDX-License-Identifier: GPL-3.0-only
"""B5-02 held storage evidence. Each broker node emits its observed fields with -s."""

import errno
import gzip
import hashlib
import json
import os
from pathlib import Path
import struct
import xml.etree.ElementTree as ET
import zipfile
import zlib

import pytest

from dcent_toolbox.bmu import BmuSingleHeader
from dcent_toolbox.core.am2_xilinx_payload_codec import _parse_newc
from dcent_toolbox.core import cv1835_bcb100_variant_evidence as donors
from dcent_toolbox.core import cv1835_emmc_install_transaction as tx
from dcent_toolbox.core import cv1835_stock_boot_inputs as stock
from tests.cv_emmc_model import PowerLoss, build_stock_cv_unit
from tests.test_cv1835_emmc_install_transaction import desk_authority
from tests.test_cv_install_verified_window_receipts import writes_since


ROOT = Path(__file__).resolve().parents[3]
STOCK = Path("research/firmware-archive/vnish-farm-2026-05-01/stock/x19")
PLAIN_J_CPIO = Path("research/extractions/bitmain-stock-s19jpro-20221226/unpacked/inner/CVCtrl_BHB42XXX.tar")
ROWS = [
    ("kernel", 8192, 32768), ("marker", 40960, 2048), ("minerfs", 43008, 65536),
    ("sig", 108544, 4096), ("config", 112640, 17824), ("miner", 130464, 17824),
    ("nvdata", 148288, 2097152),
]
K_DONOR = "cv-s19kpro-stock-sd2nand-components"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def report(**fields):
    print("B5_STORAGE " + json.dumps(fields, sort_keys=True))


def gpt_intervals(image):
    """Read the primary GPT from the CIMG payload. Validate before using either table."""
    header = bytearray(image[512:1024])
    assert header[:8] == b"EFI PART"
    revision, size, header_crc, reserved = struct.unpack_from("<4I", header, 8)
    assert (revision, size, reserved) == (0x10000, 92, 0)
    struct.pack_into("<I", header, 16, 0)
    assert zlib.crc32(header[:size]) == header_crc, "GPT header CRC"
    current, backup, first_usable, last_usable = struct.unpack_from("<4Q", header, 24)
    assert (current, backup, first_usable, last_usable) == (1, 7399999, 34, 7399966)
    table_lba, count, stride, array_crc = struct.unpack_from("<Q3I", header, 72)
    assert (table_lba, count, stride) == (2, 128, 128)
    entries = image[table_lba * 512:table_lba * 512 + count * stride]
    assert len(entries) == count * stride
    assert zlib.crc32(entries) == array_crc, "GPT array CRC"
    rows = []
    previous_last = first_usable - 1
    for offset in range(0, len(entries), stride):
        entry = entries[offset:offset + stride]
        if entry[:16] == bytes(16):
            assert entry == bytes(stride)
            continue
        start, last = struct.unpack_from("<QQ", entry, 32)
        assert previous_last < start <= last <= last_usable
        previous_last = last
        label = entry[56:128].decode("utf-16-le").rstrip("\0")
        rows.append((label, start, last - start + 1))
    return rows, {"header": f"{header_crc:08x}", "entries": f"{array_crc:08x}"}


def xml_intervals(xml, boot_cimg):
    document = ET.fromstring(xml)
    assert document.tag == "physical_partition"
    assert document.attrib == {"size_in_kb": "3700000", "type": "emmc"}
    # XML prescribes the active lengths/order. Only the boot CIMG supplies its base.
    first, = struct.unpack_from("<I", boot_cimg, 0x48)
    rows = []
    for partition in document.findall("partition"):
        sectors = 2 * int(partition.attrib["size_in_kb"])
        rows.append((partition.attrib["label"], first, sectors))
        first += sectors
    return rows


@pytest.mark.parametrize("case", ["k"])
def test_gpt_xml_intervals(case):
    bound, data = donors.load_verified_cv1835_recovery_components(ROOT, evidence_id=K_DONOR)
    rows, checksums = gpt_intervals(data["gpt.img"][128:])
    assert rows == ROWS == xml_intervals(data["partition_emmc_miner.xml"], data["boot.emmc"])
    wrappers = {}
    for filename, role, first in [
        ("boot.emmc", "kernel", 8192), ("minerfs.gz", "minerfs", 43008),
        ("sig.bin", "sig", 108544), ("gpt.img", "gpt", 0),
    ]:
        raw = data[filename]
        assert raw[:4] == b"CIMG"
        assert struct.unpack_from("<4I", raw, 4) == (1, 64, 1, len(raw) - 64)
        assert raw[20:64].rstrip(b"\0").decode("ascii") == role
        kind, length, destination, crc = struct.unpack_from("<4I", raw, 64)
        assert (kind, length, destination) == (1, len(raw) - 128, first)
        assert raw[80:128] == bytes(48) and zlib.crc32(raw[128:]) == crc
        wrappers[filename] = {"role": role, "lba": destination, "payload_bytes": length,
                              "crc32": f"{crc:08x}", "sha256": digest(raw)}
    report(case=case, source=bound.path, source_sha256=bound.archive_sha256, gpt_crc32=checksums,
           intervals=rows, xml_sha256=digest(data["partition_emmc_miner.xml"]), wrappers=wrappers)


def test_plain_j_parent_search_bounds():
    source = ROOT / STOCK / "s19jpro" / stock.S19J_PRO_SOURCE
    receipt = stock.process_stock_boot_inputs("cv1835-s19jpro", source, "inspect")["receipt"]
    assert receipt["outer_merge_custody_verified"] and receipt["selected_inner_bmu_and_component_signatures_verified"]
    inner = receipt["selected_inner_bmu"]
    with source.open("rb") as stream:
        stream.seek(inner["offset"])
        header = BmuSingleHeader.from_bytes(stream.read(2048))
        role, = [item for item in header.files if item.name == "BOOT.bin"]
        stream.seek(inner["offset"] + role.data_offset)
        p3 = stream.read(role.size)
    assert digest(p3) == receipt["files"]["BOOT.bin"]["sha256"]
    authenticated_cpio = gzip.decompress(p3)
    archive = ROOT / PLAIN_J_CPIO
    with archive.open("rb") as stream:
        assert stream.read(len(authenticated_cpio)) == authenticated_cpio
        tail = stream.read()
        assert len(tail) == 77
        assert digest(authenticated_cpio + tail) == "5b79d088a160849964dceaf1d5d06e9b948ab1de626bb07128948d736a1c75a8"
    names, selected = _parse_newc(authenticated_cpio)
    assert selected == {}
    carrier_names = {"fip.bin", "bl2.bin", "bl31.bin", "bl32.bin", "bl33.bin", "u-boot.bin",
                     "sdboot.itb", "boot.emmc", "ramboot.itb", "gpt.img", "partition_emmc_miner.xml"}
    found = [name for name in names if Path(name).name.lower() in carrier_names]
    assert len(names) == 746 and found == []

    plus = ROOT / STOCK / "s19jpro-plus" / "S19j%20Pro+-7007-AML-CV-SDcard-firmwares.zip"
    with plus.open("rb") as stream:
        assert digest(stream.read()) == "80051955fad9a9d0e02643259a1fc2ed37b225fb86161671b936ae63f5213deb"
    with zipfile.ZipFile(plus) as zipped:
        prefix = "S19j Pro+卡刷包/CV/"
        plus_xml = zipped.read(prefix + "partition_emmc_miner.xml")
        plus_boot = zipped.read(prefix + "boot.emmc")
    assert digest(plus_xml) == donors.SHARED_PARTITION_XML_SHA256
    assert digest(plus_boot) == "ea3c5dcc02ddccd7c1ac27ad876e92450ef46eb49a72f9fce0bd934374190ea1"
    assert digest(plus_boot[128:]) != receipt["files"]["uImage"]["sha256"]
    report(case="plain-j", parent=receipt["source_bmu"], inner=inner, checked_role_pins={
        name: receipt["files"][name] for name in ("BOOT.bin", "devicetree.dtb", "uImage")},
        authenticated_cpio_sha256=digest(authenticated_cpio), signed_cpio_bytes=len(authenticated_cpio),
        search_source=str(PLAIN_J_CPIO), searched_members=len(names), searched_names=sorted(carrier_names),
        found=found, unbound_trailing_bytes=len(tail), plus_xml_sha256=digest(plus_xml),
        plus_boot_payload_sha256=digest(plus_boot[128:]), exact_plain_j_intervals=None)


@pytest.mark.parametrize("model", ["s19kpro", "s19xp", "s19jxp", "s19pro", "t21"])
def test_donor_corroboration(model):
    evidence_id = "cv-t21-held-unlock-components" if model == "t21" else f"cv-{model}-stock-sd2nand-components"
    evidence, data = donors.load_verified_cv1835_recovery_components(ROOT, evidence_id=evidence_id)
    rows, checksums = gpt_intervals(data["gpt.img"][128:])
    assert rows == ROWS == xml_intervals(data["partition_emmc_miner.xml"], data["boot.emmc"])
    report(case="topology-" + model, source=evidence.path, source_sha256=evidence.archive_sha256,
           gpt_sha256=digest(data["gpt.img"]), gpt_crc32=checksums, xml_sha256=digest(data["partition_emmc_miner.xml"]))


@pytest.mark.parametrize("fault", ["header-crc", "array-crc", "cimg-crc", "destination-lba"])
def test_storage_fault(fault):
    _, data = donors.load_verified_cv1835_recovery_components(ROOT, evidence_id=K_DONOR)
    if fault in ("header-crc", "array-crc"):
        raw = bytearray(data["gpt.img"][128:])
        offset = 512 + 56 if fault == "header-crc" else 1024 + 56
        raw[offset] ^= 1
        reason = "GPT header CRC" if fault == "header-crc" else "GPT array CRC"
        with pytest.raises(AssertionError, match=reason):
            gpt_intervals(raw)
    else:
        raw = bytearray(data["boot.emmc"])
        offset = 128 if fault == "cimg-crc" else 0x48
        raw[offset] ^= 1
        reason = "CRC32" if fault == "cimg-crc" else "destination"
        with pytest.raises(donors.Cv1835VariantEvidenceError, match=reason):
            donors._parse_cimg("boot.emmc", bytes(raw), digest(raw))
    report(case=fault, changed_offset=offset, changed_sha256=digest(raw), refusal=reason)


class RegularWindowMedia:
    """One sparse ordinary file per user-area window; readbacks use filesystem extents."""

    def __init__(self, directory, stock_media):
        self.total_lbas = stock_media.total_lbas
        self.gpt_rows = stock_media.gpt_rows
        self.files = {}
        self.interrupt = False
        for window in tx.CV1835_EMMC_WINDOWS:
            path = directory / window.part
            with path.open("xb") as output:
                output.truncate(window.size_bytes)
                for lba, sector in stock_media.sectors.items():
                    index = lba - window.start_lba
                    if 0 <= index < window.size_lbas:
                        output.seek(index * tx.SECTOR)
                        output.write(sector)
            self.files[window.part] = path

    def capture_window(self, part):
        path = self.files[part]
        size = path.stat().st_size
        sectors = {}
        cursor = 0
        with path.open("rb") as stream:
            fd = stream.fileno()
            while cursor < size:
                try:
                    start = os.lseek(fd, cursor, os.SEEK_DATA)
                except OSError as err:
                    if err.errno != errno.ENXIO:
                        raise
                    break
                cursor = min(os.lseek(fd, start, os.SEEK_HOLE), size)
                assert start % tx.SECTOR == cursor % tx.SECTOR == 0 and cursor > start
                for offset in range(start, cursor, tx.SECTOR):
                    raw = os.pread(fd, tx.SECTOR, offset)
                    if any(raw):
                        sectors[offset // tx.SECTOR] = raw
        return tx.LbaSparseImage(size // tx.SECTOR, tx.SECTOR, sectors, fill="0x00")

    def discard_window(self, part):
        path = self.files[part]
        size = path.stat().st_size
        with path.open("wb") as output:
            output.truncate(size)
        return "0x00"

    def write_window(self, part, image):
        with self.files[part].open("r+b") as stream:
            assert image.size_lbas * tx.SECTOR == os.fstat(stream.fileno()).st_size
            for sector, data in image.sectors.items():
                stream.seek(sector * tx.SECTOR)
                stream.write(data)
                if self.interrupt:
                    self.interrupt = False
                    stream.flush()
                    os.fsync(stream.fileno())
                    raise PowerLoss()


@pytest.mark.parametrize("drift", [False, True], ids=["interrupted-p3", "changed-neighbor"])
def test_interrupted_subset_restore(tmp_path, drift):
    target = "cv1835-s19kpro"
    adapter = build_stock_cv_unit(board_target=target, model="Antminer S19k Pro", model_key="s19kpro")
    adapter.media = RegularWindowMedia(tmp_path, adapter.media)
    artifact = tx.build_cv_install_artifact(model_key="s19kpro", board_targets=[target], subtype="CVCtrl",
                                          payloads={"minerfs": b"m" * 1024}, expected_dcent_fingerprint="fixture")
    authority = desk_authority(target)
    workspace = tmp_path / "transaction"
    tx.prepare_install_transaction(adapter, artifact, workspace, authority=authority)
    before = {w.part: adapter.capture_window(w.part) for w in tx.CV1835_EMMC_WINDOWS}
    adapter.media.interrupt = True
    with pytest.raises(PowerLoss):
        tx.execute_install_transaction(adapter, artifact, workspace, authority, confirmed=True)
    assert not adapter.capture_window("p3").equals(before["p3"])
    if drift:
        with adapter.media.files["p4"].open("r+b") as neighbor:
            neighbor.write(bytes([0x91]) * 512)
    at_cut = {w.part: adapter.capture_window(w.part) for w in tx.CV1835_EMMC_WINDOWS}
    operations = list(adapter.mutations)
    if drift:
        assert not at_cut["p4"].equals(before["p4"])
        with pytest.raises(tx.CvEmmcTransactionError, match="writable window p4 has no staged payload"):
            tx.restore_factory_state(adapter, workspace, authority)
        assert adapter.mutations == operations
        for part, image in at_cut.items():
            assert adapter.capture_window(part).equals(image)
    else:
        outcome = tx.restore_factory_state(adapter, workspace, authority)
        assert outcome["state"] == "restored_factory_state_after_fault"
        assert outcome["mutations_performed"] == 1
        assert writes_since(adapter, len(operations)) == ["p3"]
        for part, image in before.items():
            assert adapter.capture_window(part).equals(image)
    report(case="changed-neighbor" if drift else "interrupted-p3", restore_operations=adapter.mutations[len(operations):],
           before={p: i.logical_sha256() for p, i in before.items()},
           after={p: adapter.capture_window(p).logical_sha256() for p in before})
