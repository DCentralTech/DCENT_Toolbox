"""Ordinary CLI access to the existing signed-current native file journey."""
from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

import pytest

from dcent_toolbox.cli.commands import sdcard
from dcent_toolbox.core import current_sd_install as install
from dcent_toolbox.core import current_sd_update as media
from dcent_toolbox.core import native_sd_journey as journey


def invoke(arguments, *, public=None, wrong_key=False, expected=0):
    environment = dict(os.environ)
    environment["PYTHONPATH"] = str(Path(install.__file__).resolve().parents[2])
    if public is not None:
        environment["DCENT_RELEASE_PUBKEY_FILE"] = str(public)
        environment.pop("DCENT_RELEASE_PUBKEY_HEX", None)
    if wrong_key:
        environment["DCENT_RELEASE_PUBKEY_HEX"] = "01" * 32
    process = subprocess.run([sys.executable, "-m", "dcent_toolbox", *arguments],
        env=environment, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=300)
    assert process.returncode == expected, process.stdout.decode(errors="replace") + process.stderr.decode(errors="replace")
    return process


def request(operation, image, *, target="am1-s9", output=None, previous=None, version="0.10.0"):
    values = ["--json", "sdcard", "current-native", operation, "--board-target", target,
              "--image", str(image), "--release-version", version, "--release-channel", "beta"]
    if output:
        values += ["--output", str(output)]
    if previous:
        values += ["--current-image", str(previous)]
    return values


def json_result(arguments, **options):
    return json.loads(invoke(arguments, **options).stdout)["result"]


def sha(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for body in iter(lambda: stream.read(1024**2), b""):
            digest.update(body)
    return digest.hexdigest()


def test_current_native_help_exposes_current_only_models_and_release_identity():
    result = invoke(["sdcard", "current-native", "--help"])
    assert all(value.encode() in result.stdout for value in
        ("am1-s9", "am2-s17e", "am2-t17e", "am2-s19j", "--release-version",
         "--release-channel", "--current-image", "recovery-copy"))


@pytest.mark.parametrize("format_name", ("json", "csv"))
@pytest.mark.parametrize("before", (True, False))
def test_current_native_respects_global_machine_formats_without_opening_any_device(tmp_path, format_name, before):
    arguments = request("inspect", tmp_path / "absent.img")[1:]
    arguments = ["--" + format_name, *arguments] if before else [*arguments, "--" + format_name]
    raw = invoke(arguments, expected=2).stdout.decode()
    if format_name == "json":
        result = json.loads(raw)["result"]
    else:
        rows = list(csv.DictReader(io.StringIO(raw)))
        assert len(rows) == 1
        result = rows[0]
    assert result["state"] == "refused" and result["device_contact"] == "none"


@pytest.mark.parametrize("select_version", (True, False))
def test_current_native_never_downgrades_historical_schema(tmp_path, select_version):
    image = tmp_path / "historical.img"
    image.write_bytes(b"TEST historical placeholder; no boot or release authority")
    manifest = Path(str(image) + ".manifest.json")
    manifest.write_text(json.dumps({"schema": "TEST historical format"}))
    inputs = {item: sha(item) for item in (image, manifest)}
    arguments = request("inspect", image)
    if not select_version:
        version = arguments.index("--release-version")
        del arguments[version:version + 2]
    result = json_result(arguments, expected=2)
    assert result["state"] == "refused" and "signed current-media schema" in result["message"]
    assert all(sha(item) == value for item, value in inputs.items())


@pytest.mark.parametrize("operation", ("prepare", "update", "recovery-copy"))
def test_current_native_write_modes_require_new_output_before_image_read(tmp_path, operation):
    result = json_result(request(operation, tmp_path / "absent.img"), expected=2)
    assert "New output folder is required" in result["message"]
    assert list(tmp_path.iterdir()) == []


def test_current_native_rejects_previous_snapshot_on_inspect(tmp_path):
    result = json_result(request("inspect", tmp_path / "absent.img", previous=tmp_path / "old.img"), expected=2)
    assert "snapshot is used only for update" in result["message"]
    assert list(tmp_path.iterdir()) == []


@pytest.mark.timeout(540)
def test_published_s15_rollback_preserves_all_configured_test_release_data(tmp_path):
    directory = os.environ.get("DCENT_FIRST_BOOT_PUBLISHED_DIR")
    development = os.environ.get("DCENT_FIRST_BOOT_S15_ROLLFORWARD_IMAGE")
    development_key = os.environ.get("DCENT_FIRST_BOOT_TEST_PUBKEY")
    if not all((directory, development, development_key)):
        pytest.skip("explicit published Beta and S15 rollforward TEST release/key paths required")
    directory, development, development_key = map(Path, (directory, development, development_key))
    incoming = directory / "DCENTOS_XIL1_S15_beta20261002.img"
    detached = incoming.with_suffix(".img.sig")
    public = directory / "DCENTOS_BETA_RELEASE_ED25519.pub.pem"
    assert all(not incoming.with_suffix(".img" + suffix).exists() for suffix in install.BUNDLE_COMPANIONS)
    inspection = json_result(request("inspect", incoming, target="am1-s15", version="0.9.0"), public=public)
    assert inspection["state"] == install.SIGNED_NATIVE_PAIR_STATE
    assert inspection["operation"] == "inspect" and inspection["physical_media_written"] is False
    assert inspection["image_sha256"] == sha(incoming)
    wrong_version = json_result(request("inspect", incoming, target="am1-s15"), public=public, expected=2)
    assert wrong_version["state"] == "refused"
    operator, jobs = tmp_path / "operator", tmp_path / "jobs"
    operator.mkdir(mode=0o700)
    jobs.mkdir(mode=0o700)
    settings = operator / "pool.json"
    settings.write_text(json.dumps({"pools": [{"url": "stratum+tcp://test.example:3333",
                                              "user": "TEST.worker", "pass": "TEST-password"}]}))
    pinned = (incoming, detached, public, development, development_key, settings)
    original = {path: sha(path) for path in pinned}
    initial = json_result(["--json", "sdcard", "first-boot", "--board-target", "am1-s15", "--image",
                           str(development), "--release-version", "0.10.0", "--pools", str(settings),
                           "--dhcp", "--output", str(jobs / "configured")], public=development_key)
    current = Path(initial["output_image"])
    old_sha = sha(current)
    rollback = json_result(request("update", incoming, target="am1-s15", previous=current,
                                   output=jobs / "rollback", version="0.9.0"), public=public)
    assert rollback["source_format"] == "published_image_and_signature"
    assert rollback["publication"]["accepted"] and rollback["data_preserved_byte_exact"]
    assert rollback["inspection"]["source_image_sha256"] == original[incoming]
    assert rollback["inspection"]["schema"] == media.PRESERVED_SCHEMA
    image = Path(rollback["output_image"])
    data_offset = initial["data_offset"]
    with current.open("rb") as stream:
        stream.seek(data_offset)
        old_data = stream.read(media.DATA_BYTES)
    end = data_offset + media.DATA_BYTES
    output_bytes, incoming_bytes = image.read_bytes(), incoming.read_bytes()
    assert len(output_bytes) == len(incoming_bytes)
    assert output_bytes[:data_offset] == incoming_bytes[:data_offset]
    assert output_bytes[end:] == incoming_bytes[end:]
    assert output_bytes[data_offset:end] == old_data
    assert image.with_suffix(".img.sig").read_bytes() == detached.read_bytes()
    data = tmp_path / "rollback-data.ext4"
    data.write_bytes(old_data)
    cfg = subprocess.check_output(["debugfs", "-R", "cat /dcentrald.toml", str(data)], timeout=15)
    assert b'test.example:3333' in cfg and b'enabled = false' in cfg
    installed = json_result(["--json", "sdcard", "install", "--board-target", "am1-s15",
                             "--payload", str(image), "--dry-run"], public=public)
    assert installed["sd_first_state"] == "dry_run_ready" and installed["write_outcome"] == "not_attempted"
    assert "TEST-password" not in json.dumps([initial, rollback, installed])
    assert sha(current) == old_sha and all(sha(path) == digest for path, digest in original.items())
    evidence = os.environ.get("DCENT_NATIVE_PUBLISHED_UPDATE_EVIDENCE")
    if evidence:
        Path(evidence).write_bytes(media.encoded({
            "scope": "ordinary S15 rollback from configured TEST 0.10.0 to original published pair Beta 0.9.0",
            "source_pins": {str(path): digest for path, digest in original.items()},
            "prior_card_sha256": old_sha, "prior_card_unchanged": True, "data": media.pin(old_data),
            "independent_debugfs_config": media.pin(cfg), "all_firmware_bytes_from_incoming": True,
            "author": initial, "rollback": rollback, "ordinary_install": installed,
            "physical_qualification": "pending",
        }))


@pytest.mark.parametrize("target", sorted(install.TARGETS))
def test_every_current_target_reaches_exact_versioned_reader_before_any_legacy_route(tmp_path, monkeypatch, capsys, target):
    """Caller routing only: authenticated reader explicitly stubbed, not crypto."""
    image = tmp_path / "TEST-routing.img"
    image.write_bytes(b"TEST routing fixture, not firmware")
    calls = []

    def authenticated_reader(path, selected, *, version, channel, allow_published=False, discover_version=False):
        assert allow_published is True
        assert discover_version is False
        calls.append((Path(path), selected, version, channel))
        return {"schema": install.current_native_release.SCHEMA, "board_target": selected,
                "version": version, "channel": channel, "release_authentication_verified": True,
                "image_path": str(path), "TEST": "authenticated reader explicitly stubbed"}

    original = journey._reader

    def historical_reader(selected):
        original(selected)  # Preserve the real selector's exact target admission.

        def forbidden(*args, **kwargs):
            raise AssertionError("current schema reached a historical reader")

        return forbidden, forbidden

    monkeypatch.setattr(install, "inspect_current_sd_install", authenticated_reader)
    monkeypatch.setattr(journey, "_reader", historical_reader)
    parser = argparse.ArgumentParser()
    sdcard.register(parser.add_subparsers(dest="command"))
    arguments = request("inspect", image, target=target)[1:] + ["--output-format", "json"]
    args = parser.parse_args(arguments)
    assert args.func(args) == 0
    result = json.loads(capsys.readouterr().out)["result"]
    assert result["board_target"] == target and result["version"] == "0.10.0"
    assert calls == [(image, target, "0.10.0", "beta")] * 2
    assert image.read_bytes() == b"TEST routing fixture, not firmware"


@pytest.mark.parametrize(("target", "digest", "exit_code"), (
    ("am2-s19", "70d1dd9ec670d1586cf585fe05f2ce639b5ac5f8835dcaec7dd6ec21b5ca302b", 80),
    ("am2-t19", "5da1e10271f5e7e9ecf412f26eef223f71a6249f9137bbb6e0a1607775297b91", 80),
    ("am2-s17p", "90ef9c1e17f2e25a16d48c0c0258f4842eaa9ed0d5183a86a13e63f32ce5c61f", 1),
    ("am2-s17plus", "fe81010dec603ea46c18cfbb8857a9d308d3e567fc366f62fbfc56a359892cd7", 1),
    ("am2-t17", "528e32a9cea6eb0920edd6076c93d9fe52ccedd2cc52ce6330e8e0c3588b8900", 1),
    ("am2-t17plus", "c66fbbfe010f0b0201be6c327339082a7b6ea2273a4b0ccf12b0256120221372", 1),
    ("am2-s17p", "fe81010dec603ea46c18cfbb8857a9d308d3e567fc366f62fbfc56a359892cd7", None),
    ("am2-s19pro", "3e487b7b1aba93a9a38940aa82bbeeb4d6b0a175e506311faf79766855307b57", None),
    ("am2-t19", "a" * 64, None),
))
def test_published_startup_advisory_reaches_inspect_and_install_without_refusing(
    target, digest, exit_code, tmp_path, monkeypatch, capsys,
):
    """Check the CLI handoff from an explicitly stubbed authenticated report."""
    image = tmp_path / "published.img"
    image.write_bytes(b"fixture")
    image.with_suffix(".img.sig").write_bytes(b"fixture")
    monkeypatch.setattr(install, "_trusted_key", lambda: object())
    monkeypatch.setattr(install, "_verify_published_snapshot", lambda *_args: (
        {"schema": install.current_native_release.SCHEMA, "state": install.SIGNED_NATIVE_PAIR_STATE,
         "image_path": str(image), "image_sha256": digest, "board_target": target,
         "release_authentication_verified": True},
        {},
    ))
    parser = argparse.ArgumentParser()
    sdcard.register(parser.add_subparsers(dest="command"))
    inspect = parser.parse_args([
        *request("inspect", image, target=target, version="0.9.0")[1:], "--output-format", "json",
    ])
    assert inspect.func(inspect) == 0
    inspection = json.loads(capsys.readouterr().out)["result"]
    assert inspection["state"] == install.SIGNED_NATIVE_PAIR_STATE
    assert ("startup_advisory" in inspection) is (exit_code is not None)
    dry_run = parser.parse_args([
        "sdcard", "install", "--board-target", target, "--payload", str(image), "--dry-run",
        "--release-version", "0.9.0",
    ])
    dry_run.output_format = "json"
    assert dry_run.func(dry_run) == 0
    checked = json.loads(capsys.readouterr().out)["result"]
    assert checked["sd_first_state"] == "dry_run_ready"
    assert checked["write_outcome"] == "not_attempted"
    assert checked["build_plan"]["image_sha256"] == inspection["image_sha256"]
    if exit_code is not None:
        advisory = inspection["startup_advisory"]
        assert advisory["early_init_exit_code"] == exit_code
        assert checked["build_plan"]["startup_advisory"] == advisory
        assert checked["message"] == inspection["message"]
        assert "maintenance console" in checked["message"]
        if exit_code == 1:
            assert advisory["startup_stop"] == "sd_removable_flag_check"
            expected_successors = {
                "am2-s17p": "e5bd04505bd87ac83419c2ab18e6afe05f7e235c00566852fa619fd5d50c478f",
                "am2-s17plus": "fd8e16a7671b8907a39f70f61580ada7657397efe3f4ac8682a33c810533decb",
                "am2-t17": "0d0f45a0284d68a6c3f5bd51c401ac34d2fb69a564942c61a3283a72f305ae21",
                "am2-t17plus": "006869df6ee7dbeffd77c4dfb2747f47c639ae5ea9f54dd96fc514826eea0a14",
            }
            if target in expected_successors:
                successor = advisory["qualified_development_successor"]
                assert successor["board_target"] == target and successor["version"] == "0.10.0"
                assert successor["scope"] == "model_idle_startup_and_management"
                assert successor["image_sha256"] == expected_successors[target]
                assert f"image for {target}" in checked["next_step"]
            else:
                assert "qualified_development_successor" not in advisory
                assert f"startup result for {target}" in checked["next_step"]
        else:
            assert f"image for {target}" in checked["next_step"]
        assert "Start Mining" not in checked["next_step"]
    else:
        assert "startup_advisory" not in checked["build_plan"]
        assert "Add --device" in checked["next_step"]


def test_superseded_drop1_digest_refuses_write_until_historical_recovery(tmp_path, monkeypatch, capsys):
    """FU-147 / D6: Superseded Drop-1 digests refuse device writes unless --historical-recovery."""
    import asyncio
    from dcent_toolbox.core import sd_first_install, sdcard_writer

    superseded_sha = "70d1dd9ec670d1586cf585fe05f2ce639b5ac5f8835dcaec7dd6ec21b5ca302b"
    image = tmp_path / "renamed_candidate.img"
    image.write_bytes(b"fixture-superseded")
    image.with_suffix(".img.sig").write_bytes(b"fixture-sig")
    monkeypatch.setattr(install, "_trusted_key", lambda: object())
    monkeypatch.setattr(install, "_verify_published_snapshot", lambda *_args, **_kwargs: (
        {"schema": install.current_native_release.SCHEMA, "state": install.SIGNED_NATIVE_PAIR_STATE,
         "image_path": str(image), "image_sha256": superseded_sha, "board_target": "am2-s19",
         "release_authentication_verified": True},
        {},
    ))
    write_calls = []

    async def fake_write_sdcard(source, device, **kwargs):
        write_calls.append((Path(source), device, kwargs))
        return sdcard_writer.WriteResult(
            success=True, bytes_written=18, sha256_match=True, duration_s=0.01,
            platform="linux", device=device, image_path=str(source),
            sha256_source=superseded_sha, sha256_readback_sample=superseded_sha,
            errors=[], dry_run=False, plan={"historical_recovery": kwargs.get("historical_recovery")},
        )

    monkeypatch.setattr(sd_first_install, "write_sdcard", fake_write_sdcard)
    parser = argparse.ArgumentParser()
    sdcard.register(parser.add_subparsers(dest="command"))

    # Default and --yes MUST refuse with zero writer calls.
    for extra in ([], ["--yes"]):
        args = parser.parse_args([
            "sdcard", "install", "--board-target", "am2-s19", "--payload", str(image),
            "--device", "/dev/sdz", "--release-version", "0.9.0", *extra,
        ])
        args.output_format = "json"
        assert args.func(args) == 1
        refused = json.loads(capsys.readouterr().out)["result"]
        assert refused["sd_first_state"] == "write_refused"
        assert refused["write_outcome"] == "not_attempted"
        assert "--historical-recovery" in refused["message"]
    assert write_calls == []

    # Explicit --historical-recovery reaches the writer exactly once.
    args = parser.parse_args([
        "sdcard", "install", "--board-target", "am2-s19", "--payload", str(image),
        "--device", "/dev/sdz", "--release-version", "0.9.0", "--historical-recovery",
    ])
    args.output_format = "json"
    assert args.func(args) == 0
    written = json.loads(capsys.readouterr().out)["result"]
    assert written["sd_first_state"] == "media_written"
    assert len(write_calls) == 1
    assert write_calls[0][2]["historical_recovery"] is True

    # Direct raw write_sdcard path also refuses superseded digest (even on a renamed file).
    monkeypatch.setattr(sdcard_writer, "_hash_open_file", lambda _fh: superseded_sha)
    raw_refused = asyncio.run(
        sdcard_writer.write_sdcard(image, "/dev/sdz", dry_run=False, yes=True, historical_recovery=False)
    )
    assert raw_refused.success is False
    assert raw_refused.bytes_written == 0
    assert any("--historical-recovery" in err for err in raw_refused.errors)


@pytest.fixture(scope="module")
def actual_inputs():
    names = ("DCENT_FIRST_BOOT_TEST_IMAGE", "DCENT_FIRST_BOOT_TEST_PUBKEY", "DCENT_CURRENT_NATIVE_TEST_CARD")
    if any(not os.environ.get(name) for name in names):
        pytest.skip("explicit retained TEST release/key and provisioned card required for actual CLI journey")
    paths = tuple(Path(os.environ[name]) for name in names)
    assert all(path.is_file() and not path.is_symlink() for path in paths)
    return paths


@pytest.mark.timeout(1200)
def test_actual_current_native_cli_inspect_prepare_recovery_update_and_install(actual_inputs, tmp_path, monkeypatch):
    """Real configured TEST authority, native files, crypto, producer and CLI."""
    source, public, previous = actual_inputs
    monkeypatch.setenv("DCENT_RELEASE_PUBKEY_FILE", str(public))
    monkeypatch.delenv("DCENT_RELEASE_PUBKEY_HEX", raising=False)
    jobs = tmp_path / "jobs"
    jobs.mkdir(mode=0o700)
    input_files = set(source.parent.iterdir()) | set(previous.parent.iterdir())
    pins = {path: sha(path) for path in input_files if path.is_file()}
    receipts = {}
    inspected = json_result(request("inspect", source), public=public)
    assert inspected["release_authentication_verified"] and inspected["operation"] == "inspect"
    assert inspected["device_contact"] == "none" and not inspected["physical_media_written"]
    receipts["inspect"] = inspected
    for operation in ("prepare", "recovery-copy"):
        result = json_result(request(operation, source, output=jobs / operation), public=public)
        assert result["publication"]["accepted"] and result["operation"] == operation
        output = Path(result["output_image"])
        assert all(Path(str(output) + suffix).read_bytes() == Path(str(source) + suffix).read_bytes()
            for suffix in ("", ".manifest.json", ".sig", ".runtime-image.json", ".runtime-image.sig"))
        independent = install.inspect_current_sd_install(output, "am1-s9", version="0.10.0")
        assert independent["release_authentication_verified"] and independent["image_sha256"] == sha(source)
        receipts[operation] = result
    # The snapshot is the actual first-boot provisioned card from the preceding
    # full qualification; no daemon/role/session file is manufactured here.
    old = json_result(request("inspect", previous), public=public)
    assert old["operator_data_publisher_authenticated"] is False
    updated = json_result(request("update", source, output=jobs / "update", previous=previous), public=public)
    assert updated["publication"]["accepted"] and updated["data_preserved_byte_exact"]
    output = Path(updated["output_image"])
    checked = install.inspect_current_sd_install(output, "am1-s9", version="0.10.0")
    assert checked["immutable_firmware_reconstructed_and_authenticated"]
    assert checked["operator_data_publisher_authenticated"] is False
    document = json.loads(Path(str(source) + ".manifest.json").read_bytes())
    raw = source.read_bytes()
    offset = media.data_bounds(raw, document)
    prior_data = previous.read_bytes()[offset:offset + media.DATA_BYTES]
    assert output.read_bytes()[offset:offset + media.DATA_BYTES] == prior_data
    assert output.read_bytes()[:offset] == raw[:offset]
    fs, _report, names = media.data_reader(prior_data, checked["data_uuid"])
    assert {b"dcentrald.toml", b"network/static"} <= names.keys()
    config = media.current_native_release.tomllib.loads(fs.content(names[b"dcentrald.toml"]["inode"])[1].decode())
    assert config["mining"]["enabled"] is False
    assert config["pool"]["failover2"]["url"] == "stratum+tcp://pool2.example:3333"
    assert fs.content(names[b"network/static"]["inode"])[1].startswith(b"IP=192.0.2.8\n")
    ordinary = json_result(["--json", "sdcard", "install", "--board-target", "am1-s9", "--payload", str(output),
        "--release-version", "0.10.0", "--dry-run"], public=public)
    assert ordinary["sd_first_state"] == "dry_run_ready" and ordinary["device_contact"] == "none"
    receipts.update(previous_inspection=old, update=updated, independent_update=checked, ordinary_install=ordinary)
    for name, options in (("wrong-key", {"wrong_key": True}), ("wrong-model", {"target": "am1-s9j"})):
        target = options.pop("target", "am1-s9")
        rejected = json_result(request("prepare", source, target=target, output=jobs / name),
                               public=public, expected=2, **options)
        assert rejected["state"] == "refused" and not (jobs / name).exists()
        receipts[name] = rejected
    assert all(sha(path) == value for path, value in pins.items())
    assert "TEST-secret" not in json.dumps(receipts)
    evidence = os.environ.get("DCENT_CURRENT_NATIVE_TEST_EVIDENCE")
    if evidence:
        retained = Path(evidence)
        retained.mkdir(mode=0o700)
        shutil.copytree(output.parent, retained / "updated-bundle")
        for name, receipt in receipts.items():
            (retained / (name + ".json")).write_bytes(media.encoded(receipt))
        (retained / "JOURNEY.json").write_bytes(media.encoded({
            "status": "PASS", "scope": "normal CLI; ordinary files; explicitly configured TEST-only release authority",
            "source_image": {"path": str(source), "sha256": pins[source]},
            "provisioned_snapshot": {"path": str(previous), "sha256": pins[previous]},
            "configured_TEST_public_key": {"path": str(public), "sha256": sha(public)},
            "output_image": {"path": str(retained / "updated-bundle" / output.name), "sha256": sha(output)},
            "data": media.pin(prior_data), "all_five_source_files_copied_exactly": True,
            "recovery_copy_all_five_files_exact": True, "update_complete_data_preserved": True,
            "operator_data_publisher_authenticated": False, "mining_enabled": False,
            "ordinary_install_state": ordinary["sd_first_state"], "source_inputs_unchanged": True,
            "wrong_key_rejected": True, "wrong_model_rejected": True,
            "physical_media_written": False, "physical_qualification": "pending"}))
