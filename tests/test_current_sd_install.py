"""Current signed schemas cannot fall through to legacy integrity-only media."""
import argparse
import json

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from dcent_toolbox.core import current_sd_install as current
from dcent_toolbox.core.sd_first_install import plan_sd_first_install


@pytest.mark.parametrize("schema", sorted(current.SCHEMAS))
def test_current_media_requires_expected_version_before_writer(tmp_path, schema):
    image = tmp_path / "dcentos-sd.img"
    image.write_bytes(b"not a signed image")
    (tmp_path / "dcentos-sd.img.manifest.json").write_text(json.dumps({"schema": schema}))
    result = plan_sd_first_install("am2-s17plus", image, device="never-open", dry_run=False)
    assert result["sd_first_state"] == "payload_invalid"
    assert "--release-version" in result["message"]
    assert result["write_outcome"] == "not_attempted"


def test_declared_current_schema_cannot_downgrade_after_reader_failure(tmp_path):
    image = tmp_path / "dcentos-sd.img"
    image.write_bytes(b"not a signed image")
    (tmp_path / "dcentos-sd.img.manifest.json").write_text(json.dumps({"schema": current.current_native_release.SCHEMA}))
    result = plan_sd_first_install("am2-s17plus", image, device="never-open", dry_run=False,
                                   release_version="0.9.0")
    assert result["sd_first_state"] == "payload_invalid"
    assert result["write_outcome"] == "not_attempted"


def test_explicit_release_version_refuses_historical_manifest(tmp_path):
    image = tmp_path / "dcentos-sd.img"
    (tmp_path / "dcentos-sd.img.manifest.json").write_text('{"schema":"dcentos.native_zynq_sd_card.v1"}')
    with pytest.raises(ValueError, match="signed current-media"):
        current.inspect_current_sd_install(image, "am2-s17plus", version="0.9.0")


@pytest.fixture
def signed_version_bundle(tmp_path, monkeypatch):
    image = tmp_path / "dcentos-sd.img"
    image.write_bytes(b"full image validated by independent reader")
    (tmp_path / (image.name + ".manifest.json")).write_text(json.dumps(
        {"schema": current.current_native_release.SCHEMA, "version": "9.9.9"}
    ))
    key = Ed25519PrivateKey.generate()
    public = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    monkeypatch.setattr(current, "_load_release_pubkey_bytes", lambda: public)
    manifest = json.dumps({
        "manifest_profile": current.signed_runtime_image.PROFILE,
        "board_target": "am2-s17plus", "channel": "beta", "version": "0.10.0",
        "daemon_sha256": "ab" * 32, "daemon_size": 512,
    }).encode()
    runtime = tmp_path / (image.name + current.RUNTIME_EXPORT)
    runtime.write_bytes(manifest)
    signature = tmp_path / (image.name + current.RUNTIME_SIGNATURE)
    signature.write_bytes(key.sign(manifest))
    return image, runtime, signature


@pytest.mark.parametrize("input_kind", ("image", "build-folder", "release-folder"))
def test_discovery_passes_the_authenticated_version_to_the_full_reader(
    signed_version_bundle, monkeypatch, input_kind,
):
    image, _, _ = signed_version_bundle
    if input_kind == "release-folder":
        renamed = image.with_name("DCENTOS_S17PLUS_RELEASE.img")
        for sibling in list(image.parent.iterdir()):
            suffix = sibling.name.removeprefix(image.name)
            sibling.rename(renamed.with_name(renamed.name + suffix))
        image = renamed
    source = image if input_kind == "image" else image.parent
    passed = []

    def full_reader(path, target, *, version, channel, pubkey):
        public = serialization.load_pem_public_key(pubkey.read_bytes())
        assert public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw) == current._load_release_pubkey_bytes()
        passed.append((path, target, version, channel))
        return {"version": version}

    monkeypatch.setattr(current.current_native_release, "validate_current_native_release", full_reader)
    assert current.inspect_current_sd_install(
        source, "am2-s17plus", version=None, discover_version=True
    ) == {"version": "0.10.0"}
    assert passed == [(image, "am2-s17plus", "0.10.0", "beta")]


@pytest.mark.parametrize("defect", ["version_changed", "foreign_signer", "different_board", "stable"])
def test_discovery_refuses_unjoined_runtime_before_full_reader(signed_version_bundle, monkeypatch, defect):
    image, runtime, signature = signed_version_bundle
    target, channel = "am2-s17plus", "beta"
    if defect == "version_changed":
        runtime.write_bytes(runtime.read_bytes().replace(b"0.10.0", b"9.9.9"))
    elif defect == "foreign_signer":
        signature.write_bytes(Ed25519PrivateKey.generate().sign(runtime.read_bytes()))
    elif defect == "different_board":
        target = "am2-s17p"
    else:
        channel = "stable"

    def full_reader(*args, **kwargs):
        raise AssertionError("unjoined runtime export must fail before the full reader")

    monkeypatch.setattr(current.current_native_release, "validate_current_native_release", full_reader)
    with pytest.raises(ValueError, match="Runtime manifest signature|expected target and channel"):
        current.inspect_current_sd_install(image, target, version=None, channel=channel, discover_version=True)


@pytest.mark.parametrize("companion", [".runtime-image.json", ".release-manifest.json", ".update.json"])
def test_incomplete_native_bundle_cannot_select_published_pair(tmp_path, monkeypatch, companion):
    image = tmp_path / "release.img"
    image.write_bytes(b"fixture")
    image.with_suffix(".img.sig").write_bytes(bytes(64))
    image.with_suffix(".img" + companion).touch()

    def forbidden(*args, **kwargs):
        raise AssertionError("a remaining bundle companion must keep bundle verification")

    monkeypatch.setattr(current, "_inspect_published_image", forbidden)
    with pytest.raises(FileNotFoundError, match=r"release\.img\.manifest\.json"):
        current.inspect_current_sd_install(image, "am1-s15", version=None, discover_version=True)


@pytest.mark.parametrize("input_kind", ("image", "release-folder", "mixed-release-folder"))
def test_published_pair_checks_the_complete_signature_before_parsing(tmp_path, monkeypatch, input_kind):
    image = tmp_path / "DCENTOS_XIL1_S15_beta20261002.img"
    if input_kind == "mixed-release-folder":
        (tmp_path / "DCENTOS_XIL1_T15_beta20261002.img").touch()
        (tmp_path / "DCENTOS_XIL1_T15_beta20261002.img.sig").touch()
    key = Ed25519PrivateKey.generate()
    original = b"signed source bytes"
    image.write_bytes(original + b"altered data")
    image.with_suffix(".img.sig").write_bytes(key.sign(original))
    public = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    monkeypatch.setattr(current, "_load_release_pubkey_bytes", lambda: public)

    def forbidden(*args, **kwargs):
        raise AssertionError("bad outer signature must fail before parsing the boot and root")

    monkeypatch.setattr(current.current_native_release, "native_contents", forbidden)
    with pytest.raises(ValueError, match="Published image signature"):
        current.inspect_current_sd_install(image if input_kind == "image" else tmp_path, "am1-s15", version=None,
                                           discover_version=True)


def test_multiple_release_images_require_an_explicit_filename(tmp_path):
    images = [tmp_path / name for name in ("S15-first.img", "S15-second.img")]
    for image in images:
        image.touch()
        image.with_suffix(".img.sig").touch()
    with pytest.raises(ValueError, match="Supply the exact .img path"):
        current.select_current_sd_input(tmp_path, "am1-s15", version="0.9.0", channel="beta",
                                        allow_published=True)
    assert current.select_current_sd_input(images[0], "am1-s15", version="0.9.0", channel="beta",
                                           allow_published=True) == (images[0], True)


def test_mixed_publication_folder_selects_the_exact_target_and_channel(tmp_path):
    images = {name: tmp_path / f"DCENTOS_XIL3_{name}20261002.img"
              for name in ("S19_beta", "S19Plus_beta", "S19Pro_beta", "S19_stable")}
    for image in images.values():
        image.touch()
        image.with_suffix(".img.sig").touch()
    for target, channel, name in (
        ("am2-s19", "beta", "S19_beta"), ("am2-s19plus", "beta", "S19Plus_beta"),
        ("am2-s19pro", "beta", "S19Pro_beta"), ("am2-s19", "stable", "S19_stable"),
    ):
        assert current.select_current_sd_input(tmp_path, target, version="0.9.0", channel=channel,
                                               allow_published=True) == (images[name], True)
    for target, channel, allow_published in (
        ("am2-s19pro", "stable", True), ("am2-s19", "beta", False),
    ):
        with pytest.raises(ValueError, match="Supply the exact .img path"):
            current.select_current_sd_input(tmp_path, target, version="0.9.0", channel=channel,
                                            allow_published=allow_published)


def test_multiple_exact_publications_require_an_explicit_filename(tmp_path):
    for name in ("DCENTOS_XIL2_T17e_beta20261002.img", "DCENTOS_XIL2_T17e_beta20261119.img"):
        (tmp_path / name).touch()
        (tmp_path / (name + ".sig")).touch()
    with pytest.raises(ValueError, match="Supply the exact .img path"):
        current.select_current_sd_input(tmp_path, "am2-t17e", version="0.9.0", channel="beta",
                                        allow_published=True)
    # A damaged bundle with a publication filename also leaves the choice ambiguous.
    (tmp_path / "DCENTOS_XIL2_T17e_beta20261119.img.manifest.json").write_text("{")
    with pytest.raises(ValueError, match="Supply the exact .img path"):
        current.select_current_sd_input(tmp_path, "am2-t17e", version="0.9.0", channel="beta",
                                        allow_published=True)


@pytest.mark.parametrize("unrelated_archive", (False, True))
def test_loose_development_folder_selects_exact_beta_target_and_bundle(tmp_path, unrelated_archive):
    targets = ("am1-s9i", "am1-s9j")
    images = {target: tmp_path / f"dcentos-{target}-DEVELOPMENT_ONLY.img" for target in targets}
    for image in images.values():
        image.touch()
        image.with_suffix(".img.sig").touch()
        image.with_suffix(".img.manifest.json").write_text(
            json.dumps({"schema": current.current_native_release.SCHEMA}))
        image.with_suffix(".img.runtime-image.json").touch()
        image.with_suffix(".img.runtime-image.sig").touch()
    if unrelated_archive:
        (tmp_path / "DCENTOS_XIL1_S15_beta20261002.img.zip").touch()
    for target, image in images.items():
        assert current.select_current_sd_input(tmp_path, target, version="0.10.0", channel="beta",
                                               allow_published=True) == (image, False)
    with pytest.raises(ValueError, match="Supply the exact .img path"):
        current.select_current_sd_input(tmp_path, "am1-s9i", version="0.10.0", channel="stable",
                                        allow_published=True)
    images["am1-s9i"].with_suffix(".img.manifest.json").unlink()
    with pytest.raises(FileNotFoundError, match="am1-s9i-DEVELOPMENT_ONLY.img.manifest.json"):
        current.select_current_sd_input(tmp_path, "am1-s9i", version="0.10.0", channel="beta",
                                        allow_published=True)


def test_loose_development_bundle_and_publisher_pair_need_explicit_path_for_same_board(tmp_path):
    development = tmp_path / "dcentos-am1-s9i-DEVELOPMENT_ONLY.img"
    publisher = tmp_path / "DCENTOS_XIL1_S9i_beta20261002.img"
    sibling = tmp_path / "DCENTOS_XIL1_S9j_beta20261002.img"
    for image in (development, publisher, sibling):
        image.touch()
        image.with_suffix(".img.sig").touch()
    development.with_suffix(".img.manifest.json").write_text(
        json.dumps({"schema": current.current_native_release.SCHEMA}))
    options = dict(version="0.10.0", channel="beta", allow_published=True)
    assert current.select_current_sd_input(development, "am1-s9i", **options) == (development, False)
    assert current.select_current_sd_input(publisher, "am1-s9i", **options) == (publisher, True)
    assert current.select_current_sd_input(tmp_path, "am1-s9j", **options) == (sibling, True)
    with pytest.raises(ValueError, match="exact .img or .img.zip path"):
        current.select_current_sd_input(tmp_path, "am1-s9i", **options)


def test_broken_canonical_bundle_refuses_alternate_image_in_same_folder(tmp_path):
    (tmp_path / "dcentos-sd.img.manifest.json").write_text("{")
    (tmp_path / "other.img").touch()
    (tmp_path / "other.img.sig").touch()
    (tmp_path / "dcentos-am1-s15-DEVELOPMENT_ONLY.img.zip").touch()
    with pytest.raises(json.JSONDecodeError):
        current.select_current_sd_input(tmp_path, "am1-s15", version="0.9.0", channel="beta",
                                        allow_published=True)


def test_archive_release_folder_selects_the_exact_board_and_channel(tmp_path):
    names = (
        "DCENTOS_XIL3_S19_beta20261002.img.zip",
        "DCENTOS_XIL3_S19_stable20261002.img.zip",
        "DCENTOS_XIL3_S19a_beta20261002.img.zip",
        "dcentos-am2-s19plus-DEVELOPMENT_ONLY.img.zip",
    )
    for name in names:
        (tmp_path / name).touch()
    for target, channel, name in (
        ("am2-s19", "beta", names[0]), ("am2-s19", "stable", names[1]),
        ("am2-s19a", "beta", names[2]), ("am2-s19plus", "beta", names[3]),
    ):
        assert current.select_current_sd_input(tmp_path, target, version="0.9.0", channel=channel,
                                               allow_published=True) == (tmp_path / name, False)


def test_mixed_native_transports_select_same_named_loose_pair_or_exact_archive(tmp_path):
    archive = tmp_path / "DCENTOS_XIL3_S19_beta20261002.img.zip"
    archive.touch()
    sibling = tmp_path / "DCENTOS_XIL3_T19_beta20261002.img"
    sibling.touch()
    sibling.with_suffix(".img.sig").touch()
    options = dict(version="0.9.0", channel="beta", allow_published=True)
    assert current.select_current_sd_input(tmp_path, "am2-s19", **options) == (archive, False)
    assert current.select_current_sd_input(tmp_path, "am2-t19", **options) == (sibling, True)
    loose = archive.with_suffix("")
    loose.touch()
    loose.with_suffix(".img.sig").touch()
    assert current.select_current_sd_input(tmp_path, "am2-s19", **options) == (loose, True)
    (tmp_path / "DCENTOS_XIL3_S19_beta20261119.img.zip").touch()
    with pytest.raises(ValueError, match="exact .img or .img.zip path"):
        current.select_current_sd_input(tmp_path, "am2-s19", **options)


def test_zip_folder_supports_single_archive_but_does_not_choose_from_ambiguity(tmp_path):
    first = tmp_path / "downloaded.img.zip"
    first.touch()
    options = dict(version="0.9.0", channel="beta", allow_published=True)
    assert current.select_current_sd_input(tmp_path, "am2-s19", **options) == (first, False)
    (tmp_path / "other.img.zip").touch()
    with pytest.raises(ValueError, match="exact .img or .img.zip path"):
        current.select_current_sd_input(tmp_path, "am2-s19", **options)


def test_sd_install_parser_exposes_expected_release_identity():
    from dcent_toolbox.cli.commands import sdcard
    parser = argparse.ArgumentParser()
    sdcard.register(parser.add_subparsers())
    args = parser.parse_args(["sdcard", "install", "--board-target", "am2-t17e", "--payload", "card.img",
                             "--release-version", "0.9.0", "--release-channel", "beta", "--dry-run"])
    assert args.release_version == "0.9.0"
    assert args.release_channel == "beta"


@pytest.mark.parametrize("config", ['[mining]\nenabled=true\n', '[mining', 'mining="bad"\n', ''])
def test_first_install_configuration_must_parse_and_start_idle(tmp_path, config):
    from dcent_toolbox.core.am2_install_entry import _validate_config_and_recovery
    image, settings = tmp_path / "recovery.img", tmp_path / "config.toml"
    image.write_bytes(b"test recovery")
    settings.write_text(config)
    with pytest.raises(ValueError):
        _validate_config_and_recovery(image, None, settings)
