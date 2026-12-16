"""Exercise the two actual B3-04 capsule digests against distinct ordinary-file originals."""
import errno
import json
import stat
import uuid

import pytest

from dcent_toolbox.core import am3_bb_nand_transaction as tx
from pathlib import Path

from tests import test_am3_bb_nand_transaction as baseline
from tests.b3_bb_file_fixture import PUBLICATION, LAYOUTS, components, loader, public_fixture, sha, source_selector


class DialectFiles(baseline.FileNand):
    def __init__(self, directory, layout):
        super().__init__(directory)
        _, _, self.recovery, runtime = components(layout)
        self.unit["helper_sha256"] = runtime["helper_sha256"]
        # Distinct data at each end catches an apparent restore that lost the
        # rest of the 96 MiB LuxOS filesystem after restoring its selector.
        for part, size in enumerate(tx.SIZES):
            path = directory / f"mtd{part}"
            assert stat.S_ISREG(path.lstat().st_mode)
            mark = f"B3 {layout} original {part}".encode("ascii")
            with path.open("r+b") as out:
                out.write(mark)
                out.seek(size - len(mark))
                out.write(mark)
        (directory / "mtd4").write_bytes(loader(layout).ljust(tx.SIZES[4], b"\xff"))
        (directory / "mtd5").write_bytes(source_selector(layout)[0])
        self.initial = {i: tx._file_sha(directory / f"mtd{i}") for i in range(12)}

    def verify_recovery(self, plan):
        super().verify_recovery(plan)
        assert plan["sd_recovery_files"] == {name: sha(data) for name, data in self.recovery.items()}


def capsule_and_adapter(tmp_path, monkeypatch, layout, source):
    # The producer publishes this pointer only after all admission and reproducibility
    # checks pass for both products. No test generates its own replacement capsule.
    pair_path = PUBLICATION / "verified-pair.json"
    if not pair_path.is_file():
        pytest.skip("verified-pair.json not yet published; run test_b3_bb_capsule_admission.py first")
    pair = json.loads(pair_path.read_text())
    assert set(pair) == set(LAYOUTS) and len(set(pair.values())) == 2
    assert pair[layout] == public_fixture()["products"][layout]["capsule_sha256"]
    bundle = PUBLICATION / pair[layout]
    capsule = bundle / "capsule.tar.gz"
    assert sha(capsule.read_bytes()) == pair[layout]
    admission = json.loads((bundle / "admission.json").read_text())
    authority = bundle / "public.hex"
    assert sha(bytes.fromhex(authority.read_text())) == admission["trusted_public_sha256"]
    monkeypatch.delenv("DCENT_RELEASE_PUBKEY_HEX", raising=False)
    monkeypatch.setenv("DCENT_RELEASE_PUBKEY_FILE", str(authority))
    synthetic = frozenset(sha(loader(x)) for x in LAYOUTS)
    assert synthetic.isdisjoint(tx.KNOWN_BOOTLOADER_IMAGES)
    monkeypatch.setattr(tx, "KNOWN_BOOTLOADER_IMAGES", synthetic)
    return capsule, DialectFiles(tmp_path / "originals", source)


@pytest.mark.parametrize("layout", LAYOUTS)
def test_crossed_originals_refused_before_writing(tmp_path, monkeypatch, layout, record_property):
    source = next(item for item in LAYOUTS if item != layout)
    capsule, adapter = capsule_and_adapter(tmp_path, monkeypatch, layout, source)
    # Hold recovery files fixed to isolate the original partition binding.
    adapter.recovery = components(layout)[2]
    with pytest.raises(tx.BbTransactionError, match="original bootloader differs"):
        tx.prepare_transaction(capsule, tmp_path / "transaction", adapter)
    assert adapter.writes == []
    adapter.assert_original()
    record_property("refused_layout", source)
    record_property("capsule_sha256", sha(capsule.read_bytes()))
    record_property("writes", json.dumps(adapter.writes))


@pytest.mark.parametrize("layout", LAYOUTS)
def test_actual_capsule_verified_install_then_restore(tmp_path, monkeypatch, layout, record_property):
    capsule, adapter = capsule_and_adapter(tmp_path, monkeypatch, layout, layout)
    directory = tmp_path / "transaction"
    prepared = tx.prepare_transaction(capsule, directory, adapter)
    assert adapter.writes == []
    installed = baseline.execute(adapter, directory, prepared)
    assert installed == {"state": "write_verified_boot_pending", "reboot_performed": False}
    assert adapter.writes == [11, 5]
    stages = [event["state"] for event in tx._history(directory)]
    assert stages.index("mtd11_verified") < stages.index("mtd5_write_started")
    for slot in (7, 8):
        assert tx._file_sha(adapter.directory / f"mtd{slot}") == adapter.initial[slot]
    adapter.unit["boot_id"] = str(uuid.uuid4())
    assert baseline.execute(adapter, directory, prepared, restore=True)["state"] == "original_source_restored_boot_pending"
    assert adapter.writes == [11, 5, 11, 5]
    adapter.assert_original()
    record_property("capsule_sha256", prepared["capsule_sha256"])
    record_property("writes", json.dumps(adapter.writes))
    record_property("events", json.dumps([event["state"] for event in tx._history(directory)]))


@pytest.mark.parametrize("layout", LAYOUTS)
@pytest.mark.parametrize("interrupted", [11, 5])
def test_actual_capsule_fresh_identity_restores_all_originals(
    tmp_path, monkeypatch, layout, interrupted, record_property,
):
    capsule, adapter = capsule_and_adapter(tmp_path, monkeypatch, layout, layout)
    journal = tmp_path / "transaction"
    prepared = tx.prepare_transaction(capsule, journal, adapter)
    assert prepared["capsule_sha256"] == sha(capsule.read_bytes()) and adapter.writes == []
    adapter.fault = f"power-{interrupted}"
    with pytest.raises(baseline.PowerLoss):
        baseline.execute(adapter, journal, prepared)
    expected = [11] if interrupted == 11 else [11, 5]
    assert adapter.writes == expected
    if interrupted == 5:
        events = [e["state"] for e in tx._history(journal)]
        assert events.index("mtd11_verified") < events.index("mtd5_write_started")
    for slot in (7, 8):
        assert tx._file_sha(adapter.directory / f"mtd{slot}") == adapter.initial[slot]
    # Authorizations name the exact fresh boot and unit.
    nonce = str(uuid.uuid4())
    stale = tx.confirmation_token(prepared["prepared_sha256"], adapter.identity(), "restore", nonce)
    previous_boot = adapter.unit["boot_id"]
    adapter.unit["boot_id"] = str(uuid.uuid4())
    assert previous_boot != adapter.unit["boot_id"]
    original_mac = adapter.unit["mac"]
    adapter.unit["mac"] = "02:00:00:00:00:13"
    with pytest.raises(tx.BbTransactionError, match="identity differs"):
        baseline.execute(adapter, journal, prepared, restore=True)
    adapter.unit["mac"] = original_mac
    assert baseline.execute(adapter, journal, prepared, token=stale, nonce=nonce, restore=True)["state"] == "recovery_required"
    assert adapter.writes == expected
    assert baseline.execute(adapter, journal, prepared, restore=True)["state"] == "original_source_restored_boot_pending"
    assert adapter.writes[len(expected):] == ([11] if interrupted == 11 else [11, 5])
    adapter.assert_original()
    for slot in range(12):
        assert tx._file_sha(journal / f"mtd{slot}.before") == adapter.initial[slot]
    record_property("capsule_sha256", prepared["capsule_sha256"])
    record_property("fresh_boot", previous_boot != adapter.unit["boot_id"])
    record_property("writes", json.dumps(adapter.writes))
    record_property("events", json.dumps([event["state"] for event in tx._history(journal)]))
    record_property("before_sha256", json.dumps(adapter.initial))
    record_property("after_sha256", json.dumps({
        slot: tx._file_sha(adapter.directory / f"mtd{slot}") for slot in range(12)
    }))


@pytest.mark.parametrize("layout", LAYOUTS)
@pytest.mark.parametrize("fault", ["lie-11", "lie-5", "changed", "journal-full", "restore-fails"])
def test_actual_capsule_mutation_and_recovery_failures(tmp_path, monkeypatch, layout, fault, record_property):
    capsule, adapter = capsule_and_adapter(tmp_path, monkeypatch, layout, layout)
    directory = tmp_path / "transaction"
    prepared = tx.prepare_transaction(capsule, directory, adapter)
    assert adapter.writes == []
    failed_publications = []
    if fault == "changed":
        with (adapter.directory / "mtd11").open("r+b") as dest:
            dest.write(b"changed after prepare")
    elif fault == "journal-full":
        adapter.fault = "write-5"
        link = tx.os.link

        def publish(source, dest):
            if adapter.failed and Path(dest).name.startswith("event-"):
                failed_publications.append(Path(dest).name)
                raise OSError(errno.ENOSPC, "fixture journal capacity exhausted")
            return link(source, dest)

        monkeypatch.setattr(tx.os, "link", publish)
    else:
        adapter.fault = fault

    result = baseline.execute(adapter, directory, prepared)
    if fault == "changed":
        assert result["state"] == "refused_before_write" and adapter.writes == []
    elif fault == "restore-fails":
        assert result["state"] == "recovery_required" and result["recovery_error"]
        assert tx._history(directory)[-1]["state"] == "recovery_required"
        assert all(tx._file_sha(directory / f"mtd{i}.before") == adapter.initial[i] for i in range(12))
    else:
        if fault == "journal-full":
            assert failed_publications and result["journal_durable"] is False
        assert result["state"] == "original_source_restored_boot_pending"
        assert adapter.writes == ([11, 11] if fault == "lie-11" else [11, 5, 11, 5])
        adapter.assert_original()
    record_property("fault", fault)
    record_property("state", result["state"])
    record_property("writes", json.dumps(adapter.writes))
    record_property("capsule_sha256", prepared["capsule_sha256"])

