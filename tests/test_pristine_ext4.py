"""Actual mke2fs bytes and complete-image adverse cases for fresh SD data."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
import uuid

import pytest

from dcent_toolbox.core.pristine_ext4 import PristineExt4Error, inspect_pristine_ext4

IDENTITY = "43a863bb-7b34-58fe-bbad-7110a4d397d2"
TARGETS = ("am1-s9i", "am1-s9j", "am2-s17p", "am2-s17plus", "am2-t17", "am2-t17plus", "am2-s19pro")


def held(path):
    return (
        Path(r"\\wsl.localhost\Ubuntu-22.04" + path.replace("/", "\\"))
        if os.name == "nt"
        else Path(path)
    )


@pytest.fixture(scope="module")
def actual():
    path = held("/root/dcent-seven-data-fixture-v1/data.ext4")
    if not path.is_file():
        pytest.skip("retained original mke2fs fixture unavailable")
    raw = path.read_bytes()
    assert (
        hashlib.sha256(raw).hexdigest()
        == "4d55af9eaa7f614da9a93cd447e2b7fd837086947ef4014a41c50f63a3166741"
    )
    return raw


def test_complete_original_mke2fs_fixture(actual):
    observed = inspect_pristine_ext4(actual, expected_uuid=IDENTITY)
    assert observed["complete_image_bytes_verified"]
    assert observed["directories"] == ["/", "/lost+found"]
    assert observed["regular_user_files"] == []
    assert not observed["journal_replay_required"]
    assert not observed["retained_runtime_data_verified"]
    assert not observed["device_io"]
    assert not observed["install_authority"]


@pytest.mark.parametrize("target", TARGETS)
def test_actual_seven_target_producer_outputs(target):
    path = held(f"/root/dcent-seven-data-producer-{target}-v2/data.ext4")
    if not path.is_file():
        pytest.skip("new exact-target mke2fs producer output unavailable")
    identity = str(uuid.uuid5(uuid.NAMESPACE_URL, "https://d-cent.local/native-sd/v1/" + target))
    raw = path.read_bytes()
    assert inspect_pristine_ext4(raw, expected_uuid=identity)["uuid"] == identity
    if target != "am1-s9i":
        with pytest.raises(PristineExt4Error, match="identity"):
            inspect_pristine_ext4(raw, expected_uuid=IDENTITY)


@pytest.mark.parametrize(
    "identity",
    [
        None,
        "",
        "bad",
        IDENTITY.upper(),
        uuid.UUID(IDENTITY),
        str(uuid.UUID(int=0)),
        "43a863bb7b3458febbad7110a4d397d2",
    ],
)
def test_expected_identity_requires_canonical_nonzero_string(actual, identity):
    with pytest.raises(PristineExt4Error, match="UUID"):
        inspect_pristine_ext4(actual, expected_uuid=identity)


@pytest.mark.parametrize("kind", ["truncated", "extended", "mutable", "view", "text"])
def test_complete_immutable_partition_required(actual, kind):
    candidate = {
        "truncated": lambda: actual[:-1],
        "extended": lambda: actual + b"\0",
        "mutable": lambda: bytearray(actual),
        "view": lambda: memoryview(actual),
        "text": lambda: "filesystem",
    }[kind]()
    with pytest.raises(PristineExt4Error, match="immutable complete"):
        inspect_pristine_ext4(candidate, expected_uuid=IDENTITY)


# Actual on-disk offsets cover geometry, all metadata types and both occupied
# and unallocated slack. These mutate real mkfs bytes, not a synthetic builder.
@pytest.mark.parametrize(
    "offset",
    [
        pytest.param(0, id="boot-padding"),
        pytest.param(1024 + 4, id="block-count"),
        pytest.param(1024 + 12, id="free-block-count"),
        pytest.param(1024 + 56, id="ext4-magic"),
        pytest.param(1024 + 58, id="filesystem-dirty"),
        pytest.param(1024 + 92, id="journal-feature"),
        pytest.param(1024 + 96, id="incompatible-feature"),
        pytest.param(1024 + 100, id="readonly-feature"),
        pytest.param(1024 + 120, id="data-label"),
        pytest.param(1024 + 136, id="previous-mount"),
        pytest.param(1024 + 224, id="journal-inode-selector"),
        pytest.param(1024 + 232, id="orphan-head"),
        pytest.param(1024 + 236, id="hash-identity"),
        pytest.param(1024 + 268, id="journal-extent-backup"),
        pytest.param(1024 + 1023, id="superblock-reserved"),
        pytest.param(4096 + 4, id="inode-bitmap-location"),
        pytest.param(4096 + 12, id="group-free-counters"),
        pytest.param(4096 + 18, id="uninitialized-group"),
        pytest.param(4096 + 32, id="extra-descriptor"),
        pytest.param(8192 + 161, id="unowned-block-allocation"),
        pytest.param(8192 + 2048, id="block-bitmap-padding"),
        pytest.param(12288 + 1, id="unowned-inode-allocation"),
        pytest.param(12288 + 512, id="inode-bitmap-padding"),
        pytest.param(16384 + 40, id="bad-block-reference"),
        pytest.param(16640, id="root-mode"),
        pytest.param(16640 + 26, id="root-link-count"),
        pytest.param(16640 + 52, id="root-logical-extent"),
        pytest.param(16640 + 60, id="root-physical-extent"),
        pytest.param(16896, id="reserved-inode-content"),
        pytest.param(18176 + 60, id="journal-physical-extent"),
        pytest.param(18944 + 26, id="lost-found-link-count"),
        pytest.param(19200, id="unallocated-inode-content"),
        pytest.param(260 * 4096, id="root-dot-inode"),
        pytest.param(260 * 4096 + 16, id="root-dotdot-reclen"),
        pytest.param(260 * 4096 + 32, id="lost-found-name"),
        pytest.param(260 * 4096 + 100, id="root-directory-slack"),
        pytest.param(261 * 4096 + 12, id="lost-found-parent"),
        pytest.param(262 * 4096 + 4, id="empty-directory-reclen"),
        pytest.param(264 * 4096 + 60, id="empty-directory-hidden-entry"),
        pytest.param(265 * 4096, id="jbd2-magic"),
        pytest.param(265 * 4096 + 28, id="journal-pending-transaction"),
        pytest.param(265 * 4096 + 36, id="journal-feature"),
        pytest.param(265 * 4096 + 48, id="journal-uuid"),
        pytest.param(265 * 4096 + 1024, id="journal-superblock-padding"),
        pytest.param(266 * 4096, id="journal-transaction-data"),
        pytest.param(1289 * 4096, id="unallocated-data"),
        pytest.param(64 * 1024 * 1024 - 1, id="partition-final-byte"),
    ],
)
def test_actual_mutation_refused(actual, offset):
    candidate = bytearray(actual)
    candidate[offset] ^= 1
    with pytest.raises(PristineExt4Error):
        inspect_pristine_ext4(bytes(candidate), expected_uuid=IDENTITY)
