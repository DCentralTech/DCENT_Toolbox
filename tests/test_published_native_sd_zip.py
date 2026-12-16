"""Exercise archived native inputs and the existing writer without a device."""

import hashlib
from pathlib import Path
from types import SimpleNamespace
from zipfile import ZIP_DEFLATED, ZipFile

import pytest
from dcent_toolbox.core import current_sd_install as install
from dcent_toolbox.core import native_sd_zip as reader
from dcent_toolbox.core import native_sd_journey as journey
from dcent_toolbox.core import sd_first_install as flow

BODY = b"fixture image body"
SIGNATURE = b"s" * 64
TARGET = "am2-s19"


def pair(path: Path, *, body=BODY, filename="test.img"):
    with ZipFile(path, "w", compression=ZIP_DEFLATED) as archive:
        archive.writestr(filename, body)
        archive.writestr(filename + ".sig", SIGNATURE)


@pytest.mark.parametrize("kind", ("file", "archive", "directory", "archive-directory"))
def test_native_writer_receives_the_same_authenticated_raw_bytes(tmp_path, monkeypatch, kind):
    """Stub crypto above the actual archive reader and leave install policy in use."""
    source = tmp_path / ("test.img" if kind == "file" else "test.zip")
    image = source
    if kind in {"directory", "archive-directory"}:
        source.mkdir()
        image = source / ("DCENTOS_XIL3_S19_beta20261002.img.zip" if kind == "archive-directory" else "test.img")
    if kind.startswith("archive"):
        pair(image)
        if kind == "archive-directory":
            pair(source / "DCENTOS_XIL3_T19_beta20261002.img.zip")
    else:
        image.write_bytes(BODY)
        image.with_suffix(".img.sig").write_bytes(SIGNATURE)
    digest = hashlib.sha256(BODY).hexdigest()
    observed = []
    trust = object()

    def authenticate(path, target, version, channel, key, raw, outer):
        assert (path, target, version, channel, key, raw, outer) == (
            image, TARGET, "0.9.0", "beta", trust, BODY, SIGNATURE,
        )
        return {"state": install.SIGNED_NATIVE_PAIR_STATE, "image_path": str(path), "image_sha256": digest}

    async def writer(path, device, *, verify, yes, dry_run, expected_sha256, historical_recovery=False):
        assert (device, verify, yes, dry_run, expected_sha256, historical_recovery) == (
            "modeled-sd", True, False, False, digest, False,
        )
        assert path.read_bytes() == BODY
        observed.append(path)
        return SimpleNamespace(success=True, errors=[], to_dict=lambda: {"success": True})

    monkeypatch.setattr(install, "_trusted_key", lambda: trust)
    monkeypatch.setattr(install, "_inspect_native_pair", authenticate)
    monkeypatch.setattr(flow, "write_sdcard", writer)
    result = flow.plan_sd_first_install(TARGET, source, device="modeled-sd", dry_run=False, release_version="0.9.0")
    assert result["sd_first_state"] == "media_written"
    assert result["output_image_path"] == str(image)
    (writer_path,) = observed
    if kind.startswith("archive"):
        assert writer_path != image
        assert not writer_path.exists()
        assert result["build_plan"]["source_archive"]["image_member"] == "test.img"
    else:
        assert writer_path == image
        assert "source_archive" not in result["build_plan"]
    assert image.exists()


@pytest.mark.parametrize(("control", "message"), (
    ("changed", "changed since authentication"),
    ("quarantined", "quarantined local-analysis artifact"),
))
def test_changed_or_quarantined_zip_is_refused_before_the_writer(tmp_path, monkeypatch, control, message):
    archive = tmp_path / "source.zip"
    pair(archive)
    digest = hashlib.sha256(BODY).hexdigest()
    policy_for = flow.policy_for

    def authenticate(path, *_args):
        return {"state": install.SIGNED_NATIVE_PAIR_STATE, "image_path": str(path), "image_sha256": digest}

    def change_after_authentication(target):
        if control == "changed":
            pair(archive, body=b"different container")
        else:
            archive.with_suffix(".zip.analysis.json").write_text("{}")
        return policy_for(target)

    async def forbidden(*_args, **_kwargs):
        pytest.fail("writer must not open a changed archive source")

    monkeypatch.setattr(install, "_trusted_key", lambda: object())
    monkeypatch.setattr(install, "_inspect_native_pair", authenticate)
    monkeypatch.setattr(flow, "policy_for", change_after_authentication)
    monkeypatch.setattr(flow, "write_sdcard", forbidden)
    result = flow.plan_sd_first_install(TARGET, archive, device="never-open", dry_run=False, release_version="0.9.0")
    assert result["sd_first_state"] == "write_refused"
    assert result["write_outcome"] == "not_attempted"
    assert message in result["message"]


def test_expansion_is_checked_before_any_member_is_opened(tmp_path, monkeypatch):
    path = tmp_path / "over-limit.zip"
    pair(path, body=bytes(65))
    monkeypatch.setattr(reader, "MAX_NATIVE_IMAGE_BYTES", 64)

    def forbidden(*_args, **_kwargs):
        pytest.fail("must check image size before opening a ZIP member")

    monkeypatch.setattr(ZipFile, "open", forbidden)
    with pytest.raises(reader.NativeSdArchiveError, match="decompression bound"):
        reader.read_native_pair_zip(path)


@pytest.mark.parametrize("changed", (False, True))
@pytest.mark.parametrize("from_folder", (False, True))
@pytest.mark.parametrize("requested_version", ("0.9.0", None))
def test_zip_recovery_copy_keeps_archive_custody_and_loose_output(
    tmp_path, monkeypatch, changed, from_folder, requested_version,
):
    """Stub crypto above real archive, descriptor and publication paths."""
    inputs = tmp_path / "inputs"
    inputs.mkdir()
    archive = inputs / ("DCENTOS_XIL3_S19_beta20261002.img.zip" if from_folder else "source.zip")
    if from_folder:
        pair(inputs / "DCENTOS_XIL3_T19_beta20261002.img.zip")
    pair(archive)
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    authority = object()
    parent = tmp_path / "outputs"
    parent.mkdir(mode=0o700)
    output = parent / "recovery"

    def authenticate(image, target, version, channel, key, raw, outer, *, project_companions=False):
        assert (target, channel, key, outer) == (TARGET, "beta", authority, SIGNATURE)
        assert version in (requested_version, "0.9.0")
        assert image.name == "test.img"
        report = {
            "schema": install.current_native_release.SCHEMA, "state": install.SIGNED_NATIVE_PAIR_STATE,
            "board_target": target, "version": "0.9.0", "channel": channel, "image_path": str(image),
            "image_sha256": hashlib.sha256(raw).hexdigest(), "image_bytes": len(raw),
        }
        return report, {".sig": outer} if project_companions else {}

    monkeypatch.setattr(install, "_trusted_key", lambda: authority)
    monkeypatch.setattr(install, "_verify_published_snapshot", authenticate)
    selected = journey.plan_native_sd(board_target=TARGET, action="recovery-copy",
                                      image=inputs if from_folder else archive,
                                      output=output, release_version=requested_version)
    assert selected["inspection"]["version"] == "0.9.0"
    assert selected["inspection"]["source_archive"]["sha256"] == digest
    guide = journey.describe_plan(selected)
    assert f"--payload {output / 'test.img'}" in guide
    assert f"--payload {output / archive.name}" not in guide
    assert "--release-version 0.9.0" in guide
    if changed:
        pair(archive, body=b"replacement")
        with pytest.raises(ValueError, match="changed since review"):
            journey.execute_native_sd(selected)
        assert not output.exists()
    else:
        result = journey.execute_native_sd(selected)
        assert result["publication"]["accepted"]
        assert result["source_archive"]["sha256"] == digest
        assert Path(result["output_image"]).name == "test.img"
        assert Path(result["output_image"]).read_bytes() == BODY
        assert Path(result["output_image"]).with_suffix(".img.sig").read_bytes() == SIGNATURE
        assert hashlib.sha256(archive.read_bytes()).hexdigest() == digest
