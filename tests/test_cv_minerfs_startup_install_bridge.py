"""Pure CV startup-to-minerfs transaction bridge; no storage adapter or miner."""
import copy
from dataclasses import replace
import gzip
import hashlib
import io

import pytest

from dcent_toolbox.core import cv_overlay_package as overlay
from dcent_toolbox.core import cv1835_emmc_install_transaction as tx
from tests.test_cv_overlay_package import _cpio_root


def digest(data):
    return hashlib.sha256(data).hexdigest()


@pytest.fixture(scope="module")
def source_pair(tmp_path_factory):
    archive = _cpio_root(tmp_path_factory.mktemp("cv-bridge-input"))
    capacity = tx.window_by_name("minerfs").size_bytes
    for filename in ("factory-root.cpio", "factory-root-extra.cpio"):
        stream = io.BytesIO()
        with gzip.GzipFile(filename=filename, fileobj=stream, mode="wb", mtime=1700000000) as compressor:
            compressor.write(archive)
        first = stream.getvalue()
        original = first + b"\xff" * (capacity - len(first))
        startup = overlay.build_cv_minerfs_startup_payload(original, capacity_bytes=capacity)
        if len(startup.image) % tx.SECTOR:
            break
    assert len(startup.image) % tx.SECTOR, "fixture must exercise nonzero sector padding"
    return original, startup


def arguments(original):
    return dict(original_minerfs=original, original_minerfs_sha256=digest(original),
                admitted_capacity_bytes=len(original), model_key="s19jpro",
                board_target=overlay.BOARD_TARGET_CV, subtype="CVCtrl_BHB42XXX",
                expected_dcent_fingerprint="DCENT-test-runtime-fingerprint")


def test_bridge_preserves_compact_startup_and_adds_only_ff_to_sector(source_pair):
    original, startup = source_pair
    # The prior transaction API rejects the unaligned compact candidate.
    compact = tx.build_cv_install_artifact(
        model_key="s19jpro", board_targets=(overlay.BOARD_TARGET_CV,),
        subtype="CVCtrl_BHB42XXX", payloads={"minerfs": startup.image},
        expected_dcent_fingerprint="DCENT-test-runtime-fingerprint")
    with pytest.raises(tx.CvEmmcTransactionError, match="sector aligned"):
        compact.verified()
    artifact, receipt = tx.build_cv_minerfs_startup_install_artifact(startup, **arguments(original))
    assert artifact.verified() is artifact
    assert set(artifact.payloads) == {"minerfs"}
    payload = artifact.payloads["minerfs"]
    count = (-len(startup.image)) % tx.SECTOR
    assert payload == startup.image + b"\xff" * count
    assert 0 < count < tx.SECTOR
    assert len(payload) % tx.SECTOR == 0 and len(payload) <= len(original)
    first = startup.manifest["first_member_bytes"]
    assert payload[:first] == original[:first]
    assert receipt["transaction_payload_sha256"] == digest(payload)
    assert receipt["compact_startup_sha256"] == digest(startup.image)
    assert receipt["transaction_artifact_manifest_sha256"] == artifact.manifest_sha256


def test_bridge_preserves_input_manifest_and_grants_no_execution(source_pair):
    original, startup = source_pair
    saved = copy.deepcopy(startup.manifest)
    artifact, receipt = tx.build_cv_minerfs_startup_install_artifact(startup, **arguments(original))
    assert startup.manifest == saved
    assert receipt["startup_manifest"] == saved
    assert receipt["source_minerfs_sha256"] == digest(original)
    assert receipt["source_minerfs_bytes"] == len(original)
    for key in ("authorizes_execution", "authorizes_native_installation", "device_write_performed",
                "stock_startup_unpacking_qualified", "hardware_boot_or_mining_qualified"):
        assert receipt[key] is False
    assert isinstance(artifact, tx.CvInstallArtifact)


@pytest.mark.parametrize("changed", [
    {"admitted_capacity_bytes": True},
    {"admitted_capacity_bytes": 1024 * 1024},
    {"original_minerfs_sha256": "0" * 64},
    {"original_minerfs_sha256": "F" * 64},
    {"board_target": "cv1835-s21"},
])
def test_bridge_rejects_wrong_admitted_source_capacity_or_target(source_pair, changed):
    original, startup = source_pair
    params = dict(arguments(original), **changed)
    with pytest.raises(tx.CvEmmcTransactionError):
        tx.build_cv_minerfs_startup_install_artifact(startup, **params)


def test_bridge_requires_the_complete_original_partition(source_pair):
    original, startup = source_pair
    params = arguments(original)
    params.update(original_minerfs=original[:-1], original_minerfs_sha256=digest(original[:-1]))
    with pytest.raises(tx.CvEmmcTransactionError, match="complete"):
        tx.build_cv_minerfs_startup_install_artifact(startup, **params)


def test_changed_source_cannot_be_rebound_under_an_old_startup_candidate(source_pair):
    original, startup = source_pair
    changed = original[:-1] + b"\0"
    params = arguments(changed)
    with pytest.raises(tx.CvEmmcTransactionError, match="source/capacity/target"):
        tx.build_cv_minerfs_startup_install_artifact(startup, **params)


def test_rehashed_counterfeit_candidate_is_not_accepted(source_pair):
    original, startup = source_pair
    changed = startup.image[:-1] + b"\0"
    manifest = dict(startup.manifest, output_sha256=digest(changed))
    counterfeit = replace(startup, image=changed, manifest=manifest)
    with pytest.raises(tx.CvEmmcTransactionError, match="source-derived"):
        tx.build_cv_minerfs_startup_install_artifact(counterfeit, **arguments(original))


@pytest.mark.parametrize("changed", [
    {"required_stage_root": "/nvdata/other"},
    {"first_member_preserved_exactly": False},
    {"authorizes_native_installation": True},
])
def test_forged_startup_metadata_cannot_change_the_install_contract(source_pair, changed):
    original, startup = source_pair
    counterfeit = replace(startup, manifest=dict(startup.manifest, **changed))
    with pytest.raises(tx.CvEmmcTransactionError, match="source-derived"):
        tx.build_cv_minerfs_startup_install_artifact(counterfeit, **arguments(original))
