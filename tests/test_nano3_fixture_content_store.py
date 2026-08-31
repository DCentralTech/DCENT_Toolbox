from __future__ import annotations

import hashlib
import os
from dataclasses import replace

import pytest

from dcent_toolbox.core import nano3_fixture_content_store as store_module
from dcent_toolbox.core import nano3_fixture_mutation_protocol as protocol


STORE_ID = "340f64e9-7ff8-43fd-9537-9e487215e463"
FIXTURE_ID = "fixture-dcent-0017"


def _artifact(role: str, data: bytes):
    return protocol.Nano3FixtureMutationArtifact(
        role=role,
        media_type=protocol.NANO3_FIXTURE_MUTATION_ARTIFACT_MEDIA_TYPES[role],
        size_bytes=len(data),
        sha256=hashlib.sha256(data).hexdigest(),
    )


def _store(tmp_path):
    root = tmp_path / "fixture-store"
    profile = store_module.provision_nano3_fixture_content_store(
        root=root.resolve(),
        store_id=STORE_ID,
        fixture_asset_id=FIXTURE_ID,
    )
    return store_module.Nano3FixtureContentStore(root.resolve()), profile


def test_provision_and_reopen_exact_marked_store(tmp_path):
    store, profile = _store(tmp_path)

    assert store.profile == profile
    assert profile.store_id == STORE_ID
    assert profile.fixture_asset_id == FIXTURE_ID
    assert profile.root.is_absolute()
    assert (profile.root / "store.json").is_file()
    assert (profile.root / "sha256").is_dir()


def test_provision_refuses_relative_existing_or_placeholder_roots(tmp_path):
    with pytest.raises(
        store_module.Nano3FixtureContentStoreError, match="absolute nonexistent"
    ):
        store_module.provision_nano3_fixture_content_store(
            root="relative-store",
            store_id=STORE_ID,
            fixture_asset_id=FIXTURE_ID,
        )
    existing = tmp_path / "existing"
    existing.mkdir()
    with pytest.raises(
        store_module.Nano3FixtureContentStoreError, match="absolute nonexistent"
    ):
        store_module.provision_nano3_fixture_content_store(
            root=existing.resolve(),
            store_id=STORE_ID,
            fixture_asset_id=FIXTURE_ID,
        )
    with pytest.raises(
        store_module.Nano3FixtureContentStoreError, match="placeholder"
    ):
        store_module.provision_nano3_fixture_content_store(
            root=(tmp_path / "placeholder-id").resolve(),
            store_id=STORE_ID,
            fixture_asset_id="fixture-example",
        )


def test_open_refuses_unmarked_or_noncanonical_store(tmp_path):
    unmarked = tmp_path / "unmarked"
    unmarked.mkdir(mode=0o700)
    with pytest.raises(
        store_module.Nano3FixtureContentStoreError, match="marker"
    ):
        store_module.Nano3FixtureContentStore(unmarked.resolve())

    store, profile = _store(tmp_path)
    marker = profile.root / "store.json"
    marker.write_text('{ "schema": "wrong" }\n', encoding="ascii")
    with pytest.raises(
        store_module.Nano3FixtureContentStoreError, match="not canonical"
    ):
        store_module.Nano3FixtureContentStore(profile.root)
    assert store.profile.root == profile.root


def test_stage_rehash_load_and_idempotent_restage(tmp_path):
    store, _profile = _store(tmp_path)
    data = b"candidate rootfs pair\n"
    artifact = _artifact("candidate-image", data)

    first = store.stage(artifact=artifact, chunks=(data[:5], data[5:]))
    second = store.stage(artifact=artifact, chunks=(b"ignored on restage",))

    assert first.already_present is False
    assert second.already_present is True
    assert first.object_path == second.object_path
    assert first.bytes_hashed == len(data)
    assert first.filesystem_durability_proven is False
    assert first.rollback_resistance_proven is False
    assert first.authorizes_device_contact is False
    assert first.authorizes_mutation is False
    assert store.load(artifact) == data


def test_stage_and_load_preserve_windows_text_sentinel_bytes_exactly(tmp_path):
    store, _profile = _store(tmp_path)
    data = b"line-one\r\nline-two\nlegacy-eof:\x1a\x00\xff"
    artifact = _artifact("loader", data)

    store.stage(artifact=artifact, chunks=(data[:9], data[9:]))

    assert store.load(artifact) == data


@pytest.mark.parametrize(
    "chunks, message",
    (
        ((b"short",), "shorter"),
        ((b"candidate rootfs pair\nextra",), "exceeds"),
        ((b"candidate rootfs PAIR\n",), "hash differs"),
        ((b"", b"candidate rootfs pair\n"), "nonempty immutable"),
        ((bytearray(b"candidate rootfs pair\n"),), "nonempty immutable"),
    ),
)
def test_stage_rejects_wrong_bytes_and_removes_temporary_file(
    tmp_path, chunks, message
):
    store, _profile = _store(tmp_path)
    data = b"candidate rootfs pair\n"
    artifact = _artifact("candidate-image", data)

    with pytest.raises(store_module.Nano3FixtureContentStoreError, match=message):
        store.stage(artifact=artifact, chunks=chunks)

    shard = store.profile.root / "sha256" / artifact.sha256[:2]
    assert list(shard.glob(".stage-*")) == []
    assert not (shard / artifact.sha256).exists()


def test_stage_rejects_one_oversize_chunk_before_publish(tmp_path):
    store, _profile = _store(tmp_path)
    data = b"x" * (store_module.NANO3_FIXTURE_CONTENT_CHUNK_MAX_BYTES + 1)
    artifact = _artifact("candidate-image", data)
    with pytest.raises(
        store_module.Nano3FixtureContentStoreError, match="chunk exceeds"
    ):
        store.stage(artifact=artifact, chunks=(data,))


def test_load_rejects_post_stage_tamper(tmp_path):
    store, _profile = _store(tmp_path)
    data = b"rollback rootfs pair\n"
    artifact = _artifact("rollback-image", data)
    receipt = store.stage(artifact=artifact, chunks=(data,))
    os.chmod(receipt.object_path, 0o600)
    receipt.object_path.write_bytes(b"x" * len(data))

    with pytest.raises(
        store_module.Nano3FixtureContentStoreError, match="hash differs"
    ):
        store.load(artifact)


def test_load_rejects_second_hardlink(tmp_path):
    store, _profile = _store(tmp_path)
    data = b"pinned loader\n"
    artifact = _artifact("loader", data)
    receipt = store.stage(artifact=artifact, chunks=(data,))
    alias = tmp_path / "alias"
    os.link(receipt.object_path, alias)

    with pytest.raises(
        store_module.Nano3FixtureContentStoreError, match="one regular link"
    ):
        store.load(artifact)


def test_load_rejects_missing_object(tmp_path):
    store, _profile = _store(tmp_path)
    artifact = _artifact("loader", b"missing loader")
    with pytest.raises(
        store_module.Nano3FixtureContentStoreError, match="shard"
    ):
        store.load(artifact)


def test_stage_rejects_wrong_media_type_or_role(tmp_path):
    store, _profile = _store(tmp_path)
    data = b"candidate"
    artifact = _artifact("candidate-image", data)
    with pytest.raises(store_module.Nano3FixtureContentStoreError, match="media type"):
        store.stage(
            artifact=replace(artifact, media_type="application/vnd.dcent.kdimg"),
            chunks=(data,),
        )
    with pytest.raises(store_module.Nano3FixtureContentStoreError, match="role"):
        store.stage(
            artifact=replace(artifact, role="host-path"),
            chunks=(data,),
        )


def test_complete_job_loads_exact_roles_into_immutable_mapping(tmp_path):
    store, _profile = _store(tmp_path)
    artifacts = []
    expected = {}
    for index, role in enumerate(protocol.NANO3_FIXTURE_MUTATION_ARTIFACT_ROLES):
        size = 64 if role == "fixture-erase-boundary-signature" else 32 if role == "fixture-erase-boundary-observer-public-key" else index + 1
        data = bytes([index + 1]) * size
        artifact = _artifact(role, data)
        store.stage(artifact=artifact, chunks=(data,))
        artifacts.append(artifact)
        expected[role] = data

    loaded = store.load_job(tuple(artifacts))

    assert dict(loaded) == expected
    with pytest.raises(TypeError):
        loaded["candidate-image"] = b"swap"  # type: ignore[index]
    with pytest.raises(store_module.Nano3FixtureContentStoreError, match="exact complete"):
        store.load_job(tuple(artifacts[:-1]))
