"""Full-logical-byte SHA equivalence at the unchanged real CV window sizes."""
import hashlib
import random
from types import SimpleNamespace

import pytest

from dcent_toolbox.core import cv1835_emmc_install_transaction as tx
from dcent_toolbox.core.cv1835_emmc_install_transaction import (
    CV1835_EMMC_WINDOWS, LbaSparseImage, SECTOR, window_by_name,
)


def sectorwise_reference(image):
    # Independent retained predecessor algorithm: every sector is SHA input.
    digest = hashlib.sha256()
    fill = bytes([int(image.fill, 16)]) * SECTOR
    for index in range(image.size_lbas):
        digest.update(image.sectors.get(index, fill))
    return digest.hexdigest()


@pytest.mark.parametrize("window", CV1835_EMMC_WINDOWS, ids=lambda w: w.part)
@pytest.mark.parametrize("fill", ["0x00", "0xff"])
def test_sparse_hash_matches_sectorwise_reference_at_real_window_capacity(window, fill):
    # Reverse insertion order catches an incorrect dictionary-order hash.
    sectors = {window.size_lbas - 1: b"L" * SECTOR,
               window.size_lbas // 2: b"M" * SECTOR, 0: b"F" * SECTOR}
    image = LbaSparseImage(window.size_lbas, SECTOR, sectors, fill=fill)
    assert image.logical_sha256() == sectorwise_reference(image)
    assert image.size_lbas == window.size_lbas


def test_fill_block_boundaries_preserve_hash_order_and_bytes():
    size = window_by_name("minerfs").size_lbas
    image = LbaSparseImage(size, SECTOR,
                           {size - 1: b"Z" * SECTOR, 2049: b"D" * SECTOR,
                            2048: b"C" * SECTOR, 2047: b"B" * SECTOR, 0: b"A" * SECTOR})
    assert image.logical_sha256() == sectorwise_reference(image)


def test_dense_real_marker_window_keeps_sectorwise_equivalence():
    size = window_by_name("marker").size_lbas
    image = LbaSparseImage(size, SECTOR, {i: b"D" * SECTOR for i in range(size)})
    assert image.logical_sha256() == sectorwise_reference(image)
    # A second ordinary dense-byte SHA oracle, independent of sector updates.
    assert image.logical_sha256() == hashlib.sha256(image.read()).hexdigest()


@pytest.mark.parametrize("key", [True, 1.5])
def test_legacy_constructor_key_behavior_is_preserved(key):
    size = window_by_name("marker").size_lbas
    image = LbaSparseImage(size, SECTOR, {key: b"K" * SECTOR})
    assert image.logical_sha256() == sectorwise_reference(image)


def test_hash_recomputes_changed_explicit_sector_without_cache():
    size = window_by_name("minerfs").size_lbas
    image = LbaSparseImage(size, SECTOR, {0: b"A" * SECTOR})
    before = image.logical_sha256()
    image.sectors[size - 1] = b"Z" * SECTOR
    assert image.logical_sha256() != before
    assert image.logical_sha256() == sectorwise_reference(image)


@pytest.mark.parametrize("fill", ["0x00", "0xff"])
@pytest.mark.parametrize("seed", [0, 1, 0xDC37])
def test_seeded_sparse_real_minerfs_window_matches_dense_sector_oracle(fill, seed):
    size = window_by_name("minerfs").size_lbas
    random_source = random.Random(seed)
    indices = random_source.sample(range(size), 64)
    sectors = {}
    fill_sector = bytes([int(fill, 16)]) * SECTOR
    for index in indices:
        data = bytes(random_source.randrange(256) for _ in range(SECTOR))
        if data == fill_sector:
            data = bytes([data[0] ^ 1]) + data[1:]
        sectors[index] = data
    image = LbaSparseImage(size, SECTOR, sectors, fill=fill)
    assert image.logical_sha256() == sectorwise_reference(image)


@pytest.mark.parametrize("fill", ["0x00", "0xff"])
def test_empty_real_marker_window_hashes_its_complete_fill_bytes(fill):
    size = window_by_name("marker").size_lbas
    image = LbaSparseImage(size, SECTOR, {}, fill=fill)
    dense = bytes([int(fill, 16)]) * (size * SECTOR)
    assert image.logical_sha256() == hashlib.sha256(dense).hexdigest()


@pytest.mark.parametrize("fill", ["0x00", "0xff"])
def test_packed_archive_reopens_with_exact_sectors_and_digest(tmp_path, fill):
    archive = tmp_path / "archive"
    image = LbaSparseImage(4097, SECTOR, {0: b"A" * SECTOR, 2048: b"B" * SECTOR, 4096: b"C" * SECTOR}, fill)
    expected = sectorwise_reference(image)
    assert image.store(archive) == expected
    assert {path.name for path in archive.iterdir()} == {"index.json", "sectors.bin"}
    assert LbaSparseImage.verified_digest(archive) == expected
    assert LbaSparseImage.load(archive, expected_sha256=expected).equals(image)
    with pytest.raises(tx.CvEmmcTransactionError, match="prepared digest"):
        LbaSparseImage.load(archive, expected_sha256="0" * 64)


def test_packed_nvdata_exceeds_the_old_index_limit(tmp_path):
    archive = tmp_path / "nvdata"
    size_lbas = window_by_name("nvdata").size_lbas
    record_count = 165646  # first dense low-LBA v1 index over one MiB
    content = b"D" * SECTOR
    image = LbaSparseImage(size_lbas, SECTOR, dict.fromkeys(range(record_count), content), fill="0x00")
    expected = hashlib.sha256()
    expected.update(content * record_count)
    remaining = size_lbas - record_count
    while remaining:
        count = min(remaining, 2048)
        expected.update(bytes(SECTOR * count))
        remaining -= count
    assert image.store(archive) == expected.hexdigest()
    assert (archive / "index.json").stat().st_size < 512
    assert (archive / "sectors.bin").stat().st_size == record_count * (SECTOR + 4)
    assert LbaSparseImage.verified_digest(archive) == expected.hexdigest()


@pytest.mark.parametrize(("mutation", "reason"), [
    ("truncate", "packed file size"), ("append", "packed file size"),
    ("duplicate", "record order"), ("fill", "record order"), ("digest", "retained sparse image digest"),
])
def test_packed_archive_rejects_incomplete_or_changed_records(tmp_path, mutation, reason):
    archive = tmp_path / "archive"
    image = LbaSparseImage(128, SECTOR, {0: b"A" * SECTOR, 5: b"B" * SECTOR}, fill="0x00")
    image.store(archive)
    stream = archive / "sectors.bin"
    original = stream.read_bytes()
    first = 4 + SECTOR
    changed = {
        "truncate": original[:-1], "append": original + b"X",
        "duplicate": original[:first] + original[:4] + original[first + 4:],
        "fill": original[:first + 4] + bytes(SECTOR), "digest": original[:-1] + b"X",
    }[mutation]
    stream.write_bytes(changed)
    with pytest.raises(tx.CvEmmcTransactionError, match=reason):
        LbaSparseImage.verified_digest(archive)


def test_legacy_archive_remains_readable_without_rewriting_files(tmp_path):
    import json

    image = LbaSparseImage(8, SECTOR, {3: b"V" * SECTOR}, fill="0xff")
    path = tmp_path / "index.json"
    path.write_text(json.dumps({"schema": "lba-sparse-image/v1", "size_lbas": image.size_lbas,
                               "sector": SECTOR, "fill": image.fill, "sha256": image.logical_sha256(), "sectors": [3]}))
    sector = tmp_path / "s000000003.bin"
    sector.write_bytes(image.sectors[3])
    before = {file.name: file.read_bytes() for file in tmp_path.iterdir()}
    assert LbaSparseImage.verified_digest(tmp_path) == image.logical_sha256()
    assert LbaSparseImage.load(tmp_path).equals(image)
    assert {file.name: file.read_bytes() for file in tmp_path.iterdir()} == before


def test_real_one_gib_nvdata_hash_processes_every_logical_byte(monkeypatch):
    size = window_by_name("nvdata").size_lbas
    assert size * SECTOR == 1024 ** 3
    image = LbaSparseImage(size, SECTOR, {size - 1: b"Z" * SECTOR, 0: b"A" * SECTOR})
    expected = sectorwise_reference(image)
    genuine_sha256 = hashlib.sha256
    observations = []

    class ObservedGenuineHash:
        def __init__(self):
            self.actual = genuine_sha256()
            self.logical_bytes = 0
            self.update_calls = 0

        def update(self, data):
            self.logical_bytes += len(data)
            self.update_calls += 1
            self.actual.update(data)

        def hexdigest(self):
            return self.actual.hexdigest()

    def observed_sha256():
        observed = ObservedGenuineHash()
        observations.append(observed)
        return observed

    # Observe only this module's factory; every byte still enters real SHA256.
    # The independent oracle above uses the unmodified standard hashlib.
    monkeypatch.setattr(tx, "hashlib", SimpleNamespace(sha256=observed_sha256))
    assert image.logical_sha256() == expected
    assert len(observations) == 1
    assert observations[0].logical_bytes == size * SECTOR == 1024 ** 3
    assert observations[0].update_calls < 4096  # not 2,097,152 sector calls


@pytest.mark.parametrize("redirect", ["getitem", "get"])
def test_legacy_dict_subclass_lookups_match_read_and_sectorwise_hash(redirect):
    class LegacySectors(dict):
        def __getitem__(self, key):
            if redirect == "getitem" and key == 0:
                return b"B" * SECTOR
            return super().__getitem__(key)

        def get(self, key, default=None):
            if redirect == "get" and key == 0:
                return b"B" * SECTOR
            return super().get(key, default)

    # Constructor items are A; inherited/overridden get and indexing differ.
    # Use the unchanged real marker geometry, not a reduced device fixture.
    size = window_by_name("marker").size_lbas
    image = LbaSparseImage(size, SECTOR, LegacySectors({0: b"A" * SECTOR}))
    expected = hashlib.sha256(image.read()).hexdigest()
    assert image.logical_sha256() == expected == sectorwise_reference(image)
