"""Exercise only the raw pre-stage2 window and readback side of SD recovery."""
from tests.test_b2_am2_ota_ladder import snapshot
from install_restore import PROC_MTD, SOURCE_STOCK_8PART, SnapshotError, compare_restore
import pytest


@pytest.mark.parametrize("fault", [None, "prefix", "stale-window", "factory", "wrong-map", "reused-snapshot"])
def test_stock8_transition_cut_and_restored_raw_regions(tmp_path, fault):
    source = {10: b"B" * 2112, 32 * 512: b"K" * 2112, 240 * 512: b"F" * 2112}
    actual = dict(source)
    del actual[32 * 512]  # interrupted erase of the real mtd0+32 MiB transition window
    if fault == "prefix":
        del actual[10]
    final = dict(actual if fault == "stale-window" else source)
    if fault == "factory":
        final[240 * 512] = final[240 * 512][:-1] + b"X"
    name = "stock8-mid-transition-erase"
    paths = [snapshot(tmp_path / label, boundary, pages) for label, boundary, pages in (
        ("source", "before", source), ("stop", name, actual), ("cold", "cold-reopen", actual),
        ("restored", "after-source-restore", final))]
    if fault == "reused-snapshot":
        paths[3] = paths[2]
    def run():
        return compare_restore(*paths, source=SOURCE_STOCK_8PART, layout=b"another" if fault == "wrong-map" else PROC_MTD,
                               boundary=name, active_slot=None, kernel_sha256="1" * 64, module_sha256="2" * 64)
    if fault:
        with pytest.raises(SnapshotError):
            run()
    else:
        receipt = run()
        assert receipt["cut"]["changed_pages"] == [32 * 512]
        assert receipt["exempt_from_restored_byte_equality"] == []
