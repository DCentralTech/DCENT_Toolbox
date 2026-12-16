"""Per-invocation verified CV window-write receipts on the existing sparse model."""
import pytest

from dcent_toolbox.core import cv1835_emmc_install_transaction as tx
from tests.cv_emmc_model import PowerLoss, build_dcent_artifact, build_stock_cv_unit
from tests.test_cv1835_emmc_install_transaction import desk_authority


def prepare(tmp_path, *, minerfs_only=False):
    adapter = build_stock_cv_unit()
    artifact = build_dcent_artifact()
    if minerfs_only:
        artifact = tx.build_cv_install_artifact(
            model_key=artifact.model_key, board_targets=artifact.board_targets,
            subtype=artifact.subtype, payloads={"minerfs": artifact.payloads["minerfs"]},
            expected_dcent_fingerprint=artifact.expected_dcent_fingerprint)
    workspace = tmp_path / "transaction"
    tx.prepare_install_transaction(adapter, artifact, workspace, authority=desk_authority())
    return adapter, artifact, workspace


def writes_since(adapter, start):
    return [part for operation, part in adapter.mutations[start:] if operation == "write_window"]


def test_minerfs_subset_reports_its_one_actual_verified_write(tmp_path):
    adapter, artifact, workspace = prepare(tmp_path, minerfs_only=True)
    factory = {w.part: adapter.capture_window(w.part) for w in tx.CV1835_EMMC_WINDOWS}
    start = len(adapter.mutations)
    result = tx.execute_install_transaction(adapter, artifact, workspace,
                                           desk_authority(), confirmed=True)
    assert result["state"] == "dcent_installed_boot_pending"
    assert writes_since(adapter, start) == ["p3"]
    assert result["mutations_performed"] == len(writes_since(adapter, start)) == 1
    for window in tx.CV1835_EMMC_WINDOWS:
        if window.part != "p3":
            assert adapter.capture_window(window.part).equals(factory[window.part])

    start = len(adapter.mutations)
    restored = tx.restore_factory_state(adapter, workspace, desk_authority())
    assert restored["state"] == "restored_factory_state_after_fault"
    assert writes_since(adapter, start) == ["p3"]
    assert restored["mutations_performed"] == 1
    for window in tx.CV1835_EMMC_WINDOWS:
        assert adapter.capture_window(window.part).equals(factory[window.part])
    settled = list(adapter.mutations)
    assert tx.restore_factory_state(adapter, workspace, desk_authority())["mutations_performed"] == 0
    assert adapter.mutations == settled


def test_full_install_still_reports_three_actual_verified_writes(tmp_path):
    adapter, artifact, workspace = prepare(tmp_path)
    start = len(adapter.mutations)
    result = tx.execute_install_transaction(adapter, artifact, workspace,
                                           desk_authority(), confirmed=True)
    assert writes_since(adapter, start) == ["p1", "p3", "p4"]
    assert result["mutations_performed"] == len(writes_since(adapter, start)) == 3


@pytest.mark.parametrize("interrupt_part,expected_writes", [("p3", ["p3", "p4"]),
                                                          ("p4", ["p4"])])
def test_resume_counts_only_the_remaining_writes_in_this_invocation(
    tmp_path, interrupt_part, expected_writes
):
    adapter, artifact, workspace = prepare(tmp_path)
    adapter.media.power_loss_in_window = (interrupt_part, 0)
    with pytest.raises(PowerLoss):
        tx.execute_install_transaction(adapter, artifact, workspace,
                                       desk_authority(), confirmed=True)
    start = len(adapter.mutations)
    result = tx.resume_install_transaction(adapter, workspace, desk_authority(), confirmed=True)
    assert result["state"] == "dcent_installed_boot_pending"
    assert writes_since(adapter, start) == expected_writes
    assert result["mutations_performed"] == len(writes_since(adapter, start))


def test_resume_after_all_verified_writes_reports_zero_new_mutations(tmp_path, monkeypatch):
    adapter, artifact, workspace = prepare(tmp_path)
    append = tx.Journal.append

    def lose_before_settled_commit(journal, state, detail):
        if state == "dcent_installed_boot_pending":
            raise PowerLoss()
        return append(journal, state, detail)

    # Actual modeled writes and readbacks finish; only the final state append
    # is interrupted. No successful-write journal entries are fabricated.
    monkeypatch.setattr(tx.Journal, "append", lose_before_settled_commit)
    with pytest.raises(PowerLoss):
        tx.execute_install_transaction(adapter, artifact, workspace,
                                       desk_authority(), confirmed=True)
    monkeypatch.setattr(tx.Journal, "append", append)
    start = len(adapter.mutations)
    result = tx.resume_install_transaction(adapter, workspace, desk_authority(), confirmed=True)
    assert result["state"] == "dcent_installed_boot_pending"
    assert writes_since(adapter, start) == []
    assert result["mutations_performed"] == 0


def test_settled_resume_keeps_existing_no_write_receipt(tmp_path):
    adapter, artifact, workspace = prepare(tmp_path)
    tx.execute_install_transaction(adapter, artifact, workspace, desk_authority(), confirmed=True)
    start = len(adapter.mutations)
    result = tx.resume_install_transaction(adapter, workspace, desk_authority(), confirmed=True)
    assert result["mutations_performed"] == 0
    assert writes_since(adapter, start) == []


def test_factory_restore_keeps_three_verified_writes_and_exact_before_images(tmp_path):
    for label, subset, parts in (("full", False, ["p1", "p3", "p4"]), ("minerfs", True, ["p3"])):
        (tmp_path / label).mkdir()
        adapter, artifact, workspace = prepare(tmp_path / label, minerfs_only=subset)
        factory = {w.part: adapter.capture_window(w.part) for w in tx.CV1835_EMMC_WINDOWS}
        tx.execute_install_transaction(adapter, artifact, workspace, desk_authority(), confirmed=True)
        start = len(adapter.mutations)
        if subset:
            # Even an untouched window's before-image must still match its receipt.
            stored = workspace / "before/p1/sectors.bin"
            previous = stored.read_bytes()
            assert previous
            stored.write_bytes(previous[:-1] + bytes([previous[-1] ^ 1]))
            with pytest.raises(tx.CvEmmcTransactionError, match="digest|checksum|sha256"):
                tx.restore_factory_state(adapter, workspace, desk_authority())
            assert writes_since(adapter, start) == []
            stored.write_bytes(previous)
        result = tx.restore_factory_state(adapter, workspace, desk_authority())
        assert result["state"] == "restored_factory_state_after_fault"
        assert writes_since(adapter, start) == parts
        assert result["mutations_performed"] == len(writes_since(adapter, start)) == len(parts)
        for window in tx.CV1835_EMMC_WINDOWS:
            assert adapter.capture_window(window.part).equals(factory[window.part])


def test_unconfirmed_install_keeps_zero_write_receipt(tmp_path):
    adapter, artifact, workspace = prepare(tmp_path)
    start = len(adapter.mutations)
    result = tx.execute_install_transaction(adapter, artifact, workspace,
                                           desk_authority(), confirmed=False)
    assert result["state"] == "refused_before_write"
    assert result["mutations_performed"] == 0
    assert writes_since(adapter, start) == []
