"""Source-specific raw rollback comparisons in both classic slot directions."""
import pytest
from tests.test_b2_am2_ota_ladder import snapshot
from install_restore import CLASSIC, EXPECTED_PARTITIONS, SnapshotError, compare_restore


@pytest.mark.parametrize("active", [1, 2])
@pytest.mark.parametrize("fault", [None, "active", "factory-oob", "config", "wrong-origin"])
def test_classic_original_slot_during_inactive_rollback(tmp_path, active, fault):
    # The classic layout is independently fixed at 0/8/20/22/24/24.5/25/112/169/226 MiB.
    firmware = {1: 112 * 512, 2: 169 * 512}
    original = {4: b"B" * 2112, firmware[1]: b"A" * 2112, firmware[2]: b"C" * 2112,
                12544: b"P" * 2112, 226 * 512: b"F" * 2112}
    interrupted = dict(original)
    interrupted[firmware[3 - active]] = b"N" * 2112
    restored = dict(interrupted)
    if fault in ("active", "factory-oob", "config"):
        page = {"active": firmware[active], "factory-oob": 226 * 512, "config": 12544}[fault]
        restored[page] = restored[page][:-1] + b"X"
    stage = "classic-mid-inactive-firmware"
    paths = [snapshot(tmp_path / label, boundary, pages) for label, boundary, pages in (
        ("source", "before", original), ("stop", stage, interrupted), ("cold", "cold-reopen", interrupted),
        ("restored", "after-source-restore", restored))]
    mtd = "".join(f'mtd{i}: {size:08x} 00020000 "{name}"\n' for i, (name, size) in enumerate(EXPECTED_PARTITIONS))
    def run():
        return compare_restore(*paths, source="luxos" if fault == "wrong-origin" else CLASSIC,
                               layout=mtd.encode(), boundary=stage, active_slot=active,
                               kernel_sha256="1" * 64, module_sha256="2" * 64)
    if fault:
        with pytest.raises(SnapshotError):
            run()
    else:
        result = run()
        assert result["original_slot"] == active
        assert result["cut"]["changed_pages"] == [firmware[3 - active]]
        assert result["evidence_class"] == "S"
