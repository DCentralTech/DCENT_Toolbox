"""Actual file-backed first-boot data and retained-release installation journey."""
from __future__ import annotations

import csv
import hashlib
import io
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from dcent_toolbox.core import current_sd_first_boot as first
from dcent_toolbox.core import current_sd_install as install
from dcent_toolbox.core import current_sd_update as media
from dcent_toolbox.core import current_sd_update_prepare as update

DEFAULT = b'''# signed model-specific default
[mining]
enabled = false
model = "antminer-s9"
frequency_mhz = 400
[thermal]
max_temp_c = 85
[pool]
url = ""
worker = ""
password = "x"
'''


def source_config(firmware, count=3):
    rows = [{"url": f"stratum+tcp://pool{index}.example:3333", "user": "TEST.operator.worker",
             "pass": 'TEST-secret-"\\\\-é'} for index in range(count)]
    if firmware in ("stock", "vnish"):
        # Foreign hardware/session intent must never be imported.
        return json.dumps({"pools": rows, "mining": {"enabled": True, "frequency": 900},
                           "thermal": {"max_temp_c": 150}, "dcentrald": "foreign-daemon"}).encode()
    if firmware == "epic":
        return ('coin = "btc"\nunique_worker_id = true\n' + "".join(
            "\n[[stratum_configs]]\n" + "\n".join(f"{key} = {json.dumps(value)}"
            for key, value in (("pool", row["url"]), ("login", row["user"]),
                               ("password", row["pass"]))) + "\n" for row in rows)).encode()
    return ("[autotuning]\npower_target = 9999\n" + "".join(
        "\n[[group.pool]]\n" + "\n".join(f"{key} = {json.dumps(value)}"
        for key, value in (("url", row["url"]), ("user", row["user"]),
                           ("password", row["pass"]))) + "\n" for row in rows)).encode()


@pytest.mark.parametrize("firmware", ("stock", "vnish", "braiinsos", "luxos", "epic"))
def test_pool_migration_changes_only_endpoints_and_keeps_idle_hardware(firmware):
    raw, count, warnings = first._pool_config(DEFAULT, source_config(firmware), firmware)
    result = media.current_native_release.tomllib.loads(raw.decode())
    original = media.current_native_release.tomllib.loads(DEFAULT.decode())
    assert count == 3 and raw.startswith(b"# signed model-specific default")
    assert {key: value for key, value in result.items() if key != "pool"} == {
        key: value for key, value in original.items() if key != "pool"}
    assert result["mining"]["enabled"] is False
    assert warnings == (["Imported the base ePIC login without its device-derived suffix"]
                        if firmware == "epic" else [])
    for index, pool in enumerate((result["pool"], result["pool"]["failover1"], result["pool"]["failover2"])):
        assert pool["url"] == f"stratum+tcp://pool{index}.example:3333"
        assert pool["worker"] == "TEST.operator.worker"
        assert pool["password"] == 'TEST-secret-"\\\\-é'


@pytest.mark.parametrize("cause", ("zero", "four", "duplicate-key", "enabled", "other-route"))
def test_pool_migration_does_not_silently_drop_pools_or_change_signed_policy(cause):
    source = source_config("stock", 0 if cause == "zero" else 4 if cause == "four" else 1)
    default = DEFAULT
    if cause == "duplicate-key":
        source = b'{"pools": [], "pools": [{"url": "stratum+tcp://pool:3333"}]}'
    elif cause == "enabled":
        default = default.replace(b"enabled = false", b"enabled = true")
    elif cause == "other-route":
        default += b'\n[pool.failover1]\nurl="stratum+tcp://retained.example:3333"\n'
    with pytest.raises(ValueError):
        first._pool_config(default, source, "stock")


@pytest.mark.parametrize("url", ("stratum+tcp://pool:3333/", "STRATUM+TCP://pool:3333",
    "stratum+tcp://bad_host:3333", "stratum+tcp://pool:0", "stratum2+tcp://pool:3333",
    "stratum+tcp://user@pool:3333", "stratum+tcp://pool:3333?password=TEST-secret",
    "stratum+tcp://[fe80::1%25eth0]:3333"))
def test_imported_endpoint_matches_native_v1_url_contract(url):
    with pytest.raises(ValueError, match="explicit V1"):
        first._pool_config(DEFAULT, json.dumps({"pools": [{"url": url}]}).encode(), "stock")


def test_non_bmp_credentials_and_del_round_trip_as_native_toml():
    source = {"url": "stratum+tls://[2001:db8::1]:3333", "user": "TEST.worker.\u2028💎",
              "pass": "TEST-password-😀-\x7f-\u0085-\u2028-\u2029-\\ud83d\\ude00"}
    raw, count, _warnings = first._pool_config(DEFAULT, json.dumps({"pools": [source]}).encode(), "stock")
    pool = media.current_native_release.tomllib.loads(raw.decode())["pool"]
    assert count == 1 and pool == {"url": source["url"], "worker": source["user"], "password": source["pass"]}


def test_first_boot_surfaces_missing_pool_password_and_refuses_redacted_value():
    source = {"url": "stratum+tcp://pool.example:3333", "user": "TEST.worker"}
    raw, count, warnings = first._pool_config(
        DEFAULT, json.dumps({"pools": [source]}).encode(), "stock")
    assert count == 1
    assert media.current_native_release.tomllib.loads(raw.decode())["pool"]["password"] == ""
    assert warnings == ["Pool slot 1: source did not supply a password. Confirm it before mining."]

    source["pass"] = "***"
    with pytest.raises(ValueError, match=r"redacted in slot\(s\) 1"):
        first._pool_config(DEFAULT, json.dumps({"pools": [source]}).encode(), "stock")


STATIC_NETWORK = b"IP=192.0.2.8\nMASK=24\nGW=192.0.2.1\nDNS=192.0.2.53\n"


@pytest.mark.parametrize(("target", "network"), (
    (None, b""), (None, STATIC_NETWORK), ("am1-s15", b""), ("am1-s9se", STATIC_NETWORK),
    ("am2-s17e", b""),
))
def test_real_ext4_editor_writes_only_bounded_operator_paths(tmp_path, target, network):
    if not all(shutil.which(tool) for tool in ("mke2fs", "debugfs", "e2fsck")):
        pytest.skip("file-backed e2fsprogs provider unavailable")
    identity = "fab245ce-f00d-4d57-9111-000000000001"
    image = tmp_path / "pristine.ext4"
    with image.open("xb") as stream:
        stream.truncate(media.DATA_BYTES)
    if target is None:
        label = "DCENT_SD_DATA"
        geometry = ["-N", "4096", "-m", "0", "-O",
                    "none,has_journal,extent,filetype,sparse_super,large_file,extra_isize"]
    else:
        label = {"am1-s15": "DCENT_BM1391_DT", "am1-s9se": "DCENT_C43_DATA",
                 "am2-s17e": "DCENT_BM1396_DT"}[target]
        geometry = ["-N", "16384", "-m", "5", "-G", "16", "-O",
                    "none,has_journal,ext_attr,resize_inode,dir_index,filetype,extent,flex_bg,"
                    "sparse_super,large_file,uninit_bg,dir_nlink,extra_isize"]
    subprocess.run([shutil.which("mke2fs"), "-q", "-t", "ext4", "-b", "4096", "-I", "256", *geometry,
        "-E", "lazy_itable_init=0,lazy_journal_init=0,root_owner=0:0,nodiscard,hash_seed=" + identity,
        "-U", identity, "-L", label,
        str(image)], check=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    data = image.read_bytes()
    bodies = {b"dcentrald.toml": first._pool_config(DEFAULT, source_config("stock", 1), "stock")[0],
              b"network/static": network}
    changed, runs = first._provision_data(data, identity, bodies, target=target)
    assert image.read_bytes() == data and changed != data
    assert len(runs) == 2 and all(row["direct_child_reaped"] for row in runs)
    fs, _report, names = media.data_reader(changed, identity, require_bundled=True, target=target)
    assert set(names) == {b"", b"lost+found", b"dcentrald.toml", b"network", b"network/static"}
    assert all(fs.content(names[name]["inode"])[1] == body for name, body in bodies.items())


@pytest.mark.parametrize("target", ("am1-s15", "am1-s9se"))
def test_ext2_first_boot_cannot_use_generic_v1_data_validation(tmp_path, target):
    with pytest.raises(ValueError, match="requires the native v2 profile"):
        media.validate_current_sd_update(tmp_path / "card.img", target, version="0.9.0",
                                         channel="beta", pubkey=tmp_path / "release.pem")


def file_pin(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_first_boot_names_missing_file_formatter_before_output_work(monkeypatch):
    monkeypatch.setattr(update.shutil, "which", lambda name: None)
    with pytest.raises(ValueError, match="First-boot preparation needs Linux e2fsprogs: debugfs, e2fsck"):
        first._provision_data(b"not an image", "not a UUID", {b"network/static": b""})


@pytest.fixture(scope="module")
def actual_release():
    image = os.environ.get("DCENT_FIRST_BOOT_TEST_IMAGE")
    public = os.environ.get("DCENT_FIRST_BOOT_TEST_PUBKEY")
    if not image or not public:
        pytest.skip("set explicit retained TEST-only current native image/public-key paths for actual release journey")
    image, public = Path(image), Path(public)
    assert image.is_file() and public.is_file()
    return image, public


def cli(arguments, public):
    environment = dict(os.environ, DCENT_RELEASE_PUBKEY_FILE=str(public))
    environment.pop("DCENT_RELEASE_PUBKEY_HEX", None)
    environment["PYTHONPATH"] = str(Path(first.__file__).resolve().parents[2])
    result = subprocess.run([sys.executable, "-m", "dcent_toolbox", *arguments], env=environment,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120)
    assert result.returncode == 0, result.stdout.decode(errors="replace") + result.stderr.decode(errors="replace")
    return json.loads(result.stdout)["result"]


@pytest.mark.parametrize("companion", (".runtime-image.json", ".release-manifest.json", ".update.json"))
def test_first_boot_keeps_incomplete_bundles_out_of_published_intake(tmp_path, monkeypatch, companion):
    image = tmp_path / "release.img"
    image.write_bytes(b"fixture")
    image.with_suffix(".img.sig").write_bytes(bytes(64))
    image.with_suffix(".img" + companion).touch()

    def forbidden(*args, **kwargs):
        raise AssertionError("incomplete bundle reached published-pair verification")

    monkeypatch.setattr(install, "_verify_published_snapshot", forbidden)
    with pytest.raises(ValueError, match=r"release\.img\.manifest\.json"):
        first.prepare_first_boot(image, "am1-s15", version="0.9.0", dhcp=True)


def test_first_boot_authenticates_published_bytes_before_parsing(tmp_path, monkeypatch):
    image = tmp_path / "release.img"
    key = Ed25519PrivateKey.generate()
    image.write_bytes(b"modified source bytes")
    image.with_suffix(".img.sig").write_bytes(key.sign(b"original source bytes"))
    public = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    monkeypatch.setattr(install, "_load_release_pubkey_bytes", lambda: public)

    def forbidden(*args, **kwargs):
        raise AssertionError("bad image signature reached boot/root parsing")

    monkeypatch.setattr(media.current_native_release, "native_contents", forbidden)
    with pytest.raises(ValueError, match="Published image signature"):
        first.prepare_first_boot(image, "am1-s15", version="0.9.0", dhcp=True)


@pytest.mark.timeout(240)
@pytest.mark.parametrize(("target", "asset", "schema"), (
    ("am1-s15", "XIL1_S15", media.PRESERVED_SCHEMA),
    ("am1-s9k", "XIL1_S9k", media.PRESERVED_SCHEMA),
    ("am1-s9se", "XIL1_S9SE", media.PRESERVED_SCHEMA),
    ("am1-t15", "XIL1_T15", media.PRESERVED_SCHEMA),
    ("am2-s17e", "XIL2_S17e", media.PRESERVED_SCHEMA),
    ("am2-s17p", "XIL2_S17", media.SCHEMA),
    ("am2-s17plus", "XIL2_S17Plus", media.SCHEMA),
    ("am2-t17", "XIL2_T17", media.SCHEMA),
    ("am2-t17e", "XIL2_T17e", media.PRESERVED_SCHEMA),
    ("am2-t17plus", "XIL2_T17Plus", media.SCHEMA),
    ("am2-s19", "XIL3_S19", media.SCHEMA),
    ("am2-s19a", "XIL3_S19a", media.SCHEMA),
    ("am2-s19plus", "XIL3_S19Plus", media.SCHEMA),
    ("am2-s19pro", "XIL3_S19Pro", media.SCHEMA),
    ("am2-t19", "XIL3_T19", media.SCHEMA),
))
def test_published_pair_first_boot_and_ordinary_install(tmp_path, target, asset, schema):
    directory = os.environ.get("DCENT_FIRST_BOOT_PUBLISHED_DIR")
    if not directory:
        pytest.skip("set DCENT_FIRST_BOOT_PUBLISHED_DIR to the exact flat Beta release directory")
    directory = Path(directory)
    image = directory / ("DCENTOS_" + asset + "_beta20261002.img")
    signature = image.with_suffix(".img.sig")
    public = directory / "DCENTOS_BETA_RELEASE_ED25519.pub.pem"
    assert all(not image.with_suffix(".img" + suffix).exists() for suffix in install.BUNDLE_COMPANIONS)
    inputs = tmp_path / "inputs"
    inputs.mkdir()
    pools, network = inputs / "pools.json", inputs / "network.conf"
    pools.write_bytes(source_config("stock"))
    network.write_bytes(STATIC_NETWORK)
    original = {path: file_pin(path) for path in (image, signature, public, pools, network)}
    jobs = tmp_path / "jobs"
    jobs.mkdir(mode=0o700)
    output = jobs / "configured"
    cli_target = "am2-s17pro" if target == "am2-s17p" else target
    args = ["--json", "sdcard", "first-boot", "--board-target", cli_target, "--image", str(image),
            "--release-version", "0.9.0", "--pools", str(pools), "--network", str(network)]
    plan = cli(args, public)
    assert plan["source_format"] == "published_image_and_signature"
    assert plan["board_target"] == target
    assert [row["path"] for row in plan["source_files"]] == [str(image), str(signature)]
    assert plan["pool_count"] == 3 and plan["network_mode"] == "static" and not output.exists()
    result = cli([*args, "--output", str(output)], public)
    prepared = Path(result["output_image"])
    assert result["inspection"]["schema"] == schema
    assert result["inspection"]["immutable_firmware_reconstructed_and_authenticated"]
    assert result["inspection"]["source_image_sha256"] == original[image]
    assert result["operator_data_publisher_authenticated"] is False
    assert result["publication"]["original_input_pins_rechecked"]
    assert prepared.with_suffix(".img.sig").read_bytes() == signature.read_bytes()
    ordinary = cli(["--json", "sdcard", "install", "--board-target", target,
                    "--payload", str(prepared), "--dry-run"], public)
    assert ordinary["sd_first_state"] == "dry_run_ready" and ordinary["write_outcome"] == "not_attempted"
    data = tmp_path / "detached-data.ext4"
    with prepared.open("rb") as stream:
        stream.seek(plan["data_offset"])
        data.write_bytes(stream.read(media.DATA_BYTES))
    config = subprocess.check_output(["debugfs", "-R", "cat /dcentrald.toml", str(data)], timeout=15)
    settings = media.current_native_release.tomllib.loads(config.decode())
    assert settings["mining"]["enabled"] is False
    assert settings["pool"]["url"] == "stratum+tcp://pool0.example:3333"
    assert settings["pool"]["failover2"]["url"] == "stratum+tcp://pool2.example:3333"
    network_data = subprocess.check_output(["debugfs", "-R", "cat /network/static", str(data)], timeout=15)
    assert network_data == b"IP=192.0.2.8\nMASK=255.255.255.0\nGW=192.0.2.1\nDNS=192.0.2.53\n"
    assert "TEST-secret" not in json.dumps([plan, result, ordinary])
    assert all(file_pin(path) == pin for path, pin in original.items())
    evidence = os.environ.get("DCENT_FIRST_BOOT_PAIR_EVIDENCE")
    if evidence:
        (Path(evidence) / (target + ".json")).write_bytes(media.encoded({
            "source_pins": {str(path): digest for path, digest in original.items()},
            "review": plan, "prepared": result, "installer_dry_run": ordinary,
            "debugfs_readback": {"config": media.pin(config), "network": media.pin(network_data),
                                 "mining_enabled": False, "pool_count": 3},
            "unchanged_inputs": True, "physical_qualification": "pending",
        }))


@pytest.mark.parametrize(("target", "asset"), (("am1-s9i", "S9i"), ("am1-s9j", "S9j")))
def test_first_boot_rejects_published_am1_raw_fpga_loader(tmp_path, monkeypatch, target, asset):
    directory = os.environ.get("DCENT_FIRST_BOOT_PUBLISHED_DIR")
    if not directory:
        pytest.skip("set DCENT_FIRST_BOOT_PUBLISHED_DIR to the exact flat Beta release directory")
    directory = Path(directory)
    image = directory / ("DCENTOS_XIL1_" + asset + "_beta20261002.img")
    monkeypatch.delenv("DCENT_RELEASE_PUBKEY_HEX", raising=False)
    monkeypatch.setenv("DCENT_RELEASE_PUBKEY_FILE", str(directory / "DCENTOS_BETA_RELEASE_ED25519.pub.pem"))
    output = tmp_path / "configured"
    with pytest.raises(ValueError, match="corrected fpga loadb"):
        first.prepare_first_boot(image, target, version="0.9.0", dhcp=True, output=output)
    assert not output.exists()


@pytest.mark.asyncio
async def test_tui_first_boot_binds_review_to_local_selection(tmp_path, monkeypatch):
    from dcent_toolbox.core.native_sd_journey import MODELS
    from dcent_toolbox.tui.tools import list_tools, run_tool

    spec = next(tool for tool in list_tools() if tool.name == "native-sd-first-boot")
    models = next(arg.choices for arg in spec.args if arg.name == "model")
    assert {MODELS[model] for model in models} == install.TARGETS
    assert spec.has_plan_mode and not spec.requires_target
    candidate = tmp_path / "original.img"
    output = tmp_path / "configured card"
    args = dict(model="S9", image=str(candidate), output=str(output), release_version="0.10.0",
                network_mode="dhcp")
    calls = []

    def prepare(image, target, **kwargs):
        calls.append(kwargs)
        return {"image_path": image, "board_target": target, "version": kwargs["version"],
                "channel": kwargs["channel"], "network_mode": "dhcp", "pool_count": 0}

    monkeypatch.setattr(first, "prepare_first_boot", prepare)
    review = await run_tool(spec.name, [], args, plan_only=True)
    assert review.ok and review.device_contact == "none"
    assert "First-boot network: DHCP" in review.raw_output
    assert calls[0]["dhcp"] is True and "output" not in calls[0]
    execute = {**args, "_host_package_plan": review.rows[0]["plan"]}
    for changes in ({"output": str(tmp_path / "other")}, {"network_mode": "image-default"},
                    {"release_version": "0.9.0"}, {"_host_package_plan": None}):
        refused = await run_tool(spec.name, [], {**execute, **changes})
        assert not refused.ok and "changed since review" in refused.summary
    refused = await run_tool(spec.name, [], {**args, "network": str(candidate)}, plan_only=True)
    assert not refused.ok and "network file only for static or stock" in refused.summary
    refused = await run_tool(spec.name, ["192.0.2.8"], args, plan_only=True)
    assert not refused.ok and refused.device_contact == "none"
    assert len(calls) == 1 and not output.exists()


@pytest.mark.asyncio
@pytest.mark.timeout(480)
async def test_actual_signed_first_boot_via_tui_confirmation(actual_release, tmp_path, monkeypatch):
    from dcent_toolbox.tui.app import DcentToolboxTUI
    from dcent_toolbox.tui.tools import list_tools
    from dcent_toolbox.tui.widgets.arg_prompt import ArgPromptModal
    from dcent_toolbox.tui.widgets.confirm import ProofLadderConfirm

    image, public = actual_release
    monkeypatch.setenv("DCENT_RELEASE_PUBKEY_FILE", str(public))
    monkeypatch.delenv("DCENT_RELEASE_PUBKEY_HEX", raising=False)
    inputs, jobs = tmp_path / "operator", tmp_path / "jobs"
    inputs.mkdir(mode=0o700)
    jobs.mkdir(mode=0o700)
    pools, network = inputs / "pools.toml", inputs / "network.conf"
    pools.write_bytes(source_config("epic", 1))
    network.write_bytes(STATIC_NETWORK)
    original = {path: file_pin(path) for path in (image, pools, network)}
    output = jobs / "configured card"
    settings = dict(model="S9", image=str(image), output=str(output), release_version="0.10.0",
                    pools=str(pools), source_firmware="epic", network=str(network), network_mode="static")
    spec = next(tool for tool in list_tools() if tool.name == "native-sd-first-boot")
    app = DcentToolboxTUI(enable_audio=False, enable_fx=False, show_splash=False)
    async with app.run_test(size=(110, 45)) as pilot:
        form = ArgPromptModal(spec.title, spec.args)
        await app.push_screen(form)
        for name, value in settings.items():
            form._widgets[name].value = value
        args, errors = form._collect()
        assert not errors and args is not None
        form.dismiss(None)
        await pilot.pause()
        modal = ProofLadderConfirm(spec, [], args, fx=False)
        await app.push_screen(modal)
        while modal.phase == "plan":
            await pilot.pause(0.05)
        review = modal.plan_result
        assert review and review.ok and not output.exists()
        assert "Pools to import: 1" in review.raw_output
        assert "First-boot network: static" in review.raw_output
        assert "TEST-secret" not in json.dumps(review.rows) + review.raw_output
        await pilot.press("y")
        while modal.final_result is None:
            await pilot.pause(0.05)
        done = modal.final_result
        assert done.ok and done.device_contact == "none", done.summary

    result = done.rows[0]["report"]
    command = next(line.partition(": ")[2] for line in done.raw_output.splitlines()
                   if line.startswith("Validate the prepared image with: "))
    tokens = shlex.split(command)
    assert tokens[tokens.index("--payload") + 1] == result["output_image"] == str(output / image.name)
    assert tokens[-1] == "--dry-run" and "--device" not in tokens
    independently_checked = cli(["--json", *tokens[1:]], public)
    assert independently_checked["sd_first_state"] == "dry_run_ready"
    assert result["inspection"]["immutable_firmware_reconstructed_and_authenticated"]
    assert result["operator_settings_readback_verified"] and result["pool_count"] == 1
    assert result["network_mode"] == "static"
    assert "TEST-secret" not in json.dumps(done.rows) + done.raw_output
    assert all(file_pin(path) == pin for path, pin in original.items())
    evidence = os.environ.get("DCENT_FIRST_BOOT_TUI_EVIDENCE")
    if evidence:
        Path(evidence).write_bytes(media.encoded({
            "scope": "normal Textual review, Y confirmation and ordinary CLI dry run on a TEST-signed S9 image",
            "review": review.rows[0]["plan"],
            "publication": result,
            "installer": independently_checked,
            "command": tokens,
            "unchanged_inputs": {str(path): pin for path, pin in original.items()},
            "temporary_files_removed_by_test_fixture": True,
        }))


@pytest.mark.timeout(480)
@pytest.mark.parametrize(("target", "version", "image_variable"), (
    ("am2-s19", "0.10.0", "DCENT_FIRST_BOOT_BM1398_IMAGE"),
    ("am2-s19pro", "0.10.0", "DCENT_FIRST_BOOT_BM1398_PRO_IMAGE"),
    ("am2-s19pro", "0.9.0", "DCENT_FIRST_BOOT_BM1398_PRO_PUBLISHED_IMAGE"),
))
def test_actual_bm1398_release_first_boot_imports_pool_and_keeps_firmware(tmp_path, target, version, image_variable):
    candidate = os.environ.get(image_variable)
    published = version == "0.9.0"
    key = os.environ.get("DCENT_FIRST_BOOT_PUBLISHED_PUBKEY" if published else "DCENT_FIRST_BOOT_TEST_PUBKEY")
    if not candidate or not key:
        pytest.skip("set explicit retained BM1398 image and public key")
    image, public = Path(candidate), Path(key)
    operator, jobs = tmp_path / "operator", tmp_path / "jobs"
    operator.mkdir(mode=0o700)
    jobs.mkdir(mode=0o700)
    pool_input = operator / "epic.toml"
    pool_input.write_bytes(source_config("epic", 1))
    original = file_pin(image)
    prepared = cli([
        "sdcard", "first-boot", "--board-target", target, "--image", str(image),
        "--release-version", version, "--source-firmware", "epic", "--pools", str(pool_input),
        "--dhcp", "--output", str(jobs / "prepared"), "--output-format", "json",
    ], public)
    assert prepared["pool_count"] == 1 and prepared["network_mode"] == "dhcp"
    assert prepared["consumers"] == {
        "pool_consumer": first.PUBLISHED_090_SUPERVISOR if published else first.BM1398_SUPERVISOR,
        "network_consumer": first.LEGACY_NETWORK if published else first.NETWORK,
    }
    assert prepared["inspection"]["immutable_firmware_reconstructed_and_authenticated"]
    assert not prepared["inspection"]["operator_data_publisher_authenticated"]
    offset = prepared["data_offset"]
    raw, source = Path(prepared["output_image"]).read_bytes(), image.read_bytes()
    assert raw[:offset] == source[:offset] and raw[offset + media.DATA_BYTES:] == source[offset + media.DATA_BYTES:]
    fs, _report, names = media.data_reader(raw[offset:offset + media.DATA_BYTES], prepared["data_uuid"])
    config = media.current_native_release.tomllib.loads(fs.content(names[b"dcentrald.toml"]["inode"])[1].decode())
    assert config["pool"]["url"] == "stratum+tcp://pool0.example:3333"
    assert config["mining"]["enabled"] is False
    assert fs.content(names[b"network/static"]["inode"])[1] == b""
    assert file_pin(image) == original


@pytest.mark.timeout(600)
def test_actual_signed_release_first_boot_reader_cli_and_update_preserve_settings(actual_release, tmp_path, monkeypatch):
    """No firmware-reader, crypto, ext4, writer or CLI substitution in this case."""
    image, public = actual_release
    monkeypatch.setenv("DCENT_RELEASE_PUBKEY_FILE", str(public))
    monkeypatch.delenv("DCENT_RELEASE_PUBKEY_HEX", raising=False)
    inputs, jobs = tmp_path / "operator", tmp_path / "jobs"
    inputs.mkdir(mode=0o700)
    jobs.mkdir(mode=0o700)
    pools, network = inputs / "pools.json", inputs / "network.conf"
    pools.write_bytes(source_config("stock"))
    network.write_bytes(b"IP=192.0.2.8\nMASK=24\nGW=192.0.2.1\nDNS=192.0.2.53\n")
    original = {path: file_pin(path) for path in image.parent.iterdir() if path.is_file()}
    operator = {path: file_pin(path) for path in (pools, network)}
    kwargs = dict(version="0.10.0", pools=pools, network=network)
    plan = first.prepare_first_boot(image, "am1-s9", **kwargs)
    assert plan["pool_count"] == 3 and plan["network_mode"] == "static"
    assert "TEST-secret" not in json.dumps(plan) and not (jobs / "first").exists()
    # Actual parser custody: changed operator bytes cannot use the reviewed plan.
    pools.write_bytes(source_config("stock", 1))
    with pytest.raises(ValueError, match="changed since review"):
        first.prepare_first_boot(image, "am1-s9", output=jobs / "changed", expected=plan, **kwargs)
    assert not (jobs / "changed").exists()
    pools.write_bytes(source_config("stock"))
    plan = first.prepare_first_boot(image, "am1-s9", **kwargs)
    prepared = cli(["sdcard", "first-boot", "--board-target", "am1-s9", "--image", str(image),
                    "--pools", str(pools), "--network", str(network),
                    "--output", str(jobs / "first"), "--output-format", "json"], public)
    assert prepared["inspection"]["version"] == plan["version"] == "0.10.0"
    assert prepared["operator_files"] == plan["operator_files"]
    output = Path(prepared["output_image"])
    checked = install.inspect_current_sd_install(output, "am1-s9", version="0.10.0")
    assert checked["immutable_firmware_reconstructed_and_authenticated"]
    assert checked["operator_data_publisher_authenticated"] is False
    offset = plan["data_offset"]
    raw, source = output.read_bytes(), image.read_bytes()
    assert raw[:offset] == source[:offset] and raw[offset + media.DATA_BYTES:] == source[offset + media.DATA_BYTES:]
    assert all(Path(str(output) + suffix).read_bytes() == Path(str(image) + suffix).read_bytes()
               for suffix in (".sig", ".runtime-image.json", ".runtime-image.sig"))
    fs, _report, names = media.data_reader(raw[offset:offset + media.DATA_BYTES], plan["data_uuid"])
    config = media.current_native_release.tomllib.loads(fs.content(names[b"dcentrald.toml"]["inode"])[1].decode())
    source_root, *_rest = media.current_native_release.native_contents(source, "am1-s9")
    signed_default = media.current_native_release.tomllib.loads(source_root.read("etc/dcentrald.toml").decode())
    assert {key: value for key, value in config.items() if key != "pool"} == {
        key: value for key, value in signed_default.items() if key != "pool"}
    assert config["mining"]["enabled"] is False and config["pool"]["failover2"]["url"].endswith("pool2.example:3333")
    assert fs.content(names[b"network/static"]["inode"])[1] == b"IP=192.0.2.8\nMASK=255.255.255.0\nGW=192.0.2.1\nDNS=192.0.2.53\n"
    assert "TEST-secret" not in json.dumps(prepared)
    ordinary = cli(["--json", "sdcard", "install", "--board-target", "am1-s9", "--payload", str(output),
                    "--release-version", "0.10.0", "--dry-run"], public)
    assert ordinary["sd_first_state"] == "dry_run_ready" and ordinary["device_contact"] == "none"
    # Prepared operator data remains an ordinary existing configuration. A
    # firmware update retains every data byte and never applies imported tuning.
    review = update.inspect_for_update(image, "am1-s9", current_image=output, version=None)
    retained = update.prepare_current_sd_update(image, "am1-s9", current_image=output,
        output=jobs / "update", version=None, expected=review)
    assert retained["data_preserved_byte_exact"]
    assert review["version"] == retained["inspection"]["version"] == "0.10.0"
    assert Path(retained["output_image"]).read_bytes()[offset:offset + media.DATA_BYTES] == raw[offset:offset + media.DATA_BYTES]
    with pytest.raises(ValueError, match="pristine signed release"):
        first.prepare_first_boot(output, "am1-s9", **kwargs)
    with pytest.raises(ValueError):
        first.prepare_first_boot(image, "am1-s9j", **kwargs)
    monkeypatch.setenv("DCENT_RELEASE_PUBKEY_HEX", "01" * 32)
    with pytest.raises(ValueError):
        first.prepare_first_boot(image, "am1-s9", **kwargs)
    assert all(file_pin(path) == value for path, value in original.items())
    assert all(file_pin(path) == value for path, value in operator.items())
    evidence = os.environ.get("DCENT_FIRST_BOOT_TEST_EVIDENCE")
    if evidence:
        destination = Path(evidence)
        destination.mkdir(mode=0o700)
        shutil.copytree(output.parent, destination / "bundle")
        for name, value in (("author.json", prepared), ("independent-reader.json", checked),
                            ("ordinary-cli.json", ordinary), ("update-preservation.json", retained)):
            (destination / name).write_bytes(media.encoded(value))
        (destination / "JOURNEY.json").write_bytes(media.encoded({
            "status": "PASS", "scope": "ordinary-file TEST-only signed S9 software journey",
            "source_image": {"path": str(image), "sha256": original[image]},
            "configured_TEST_public_key": {"path": str(public), "sha256": file_pin(public)},
            "output_image": {"path": str(destination / "bundle" / output.name), "sha256": file_pin(output)},
            "firmware_prefix": media.pin(source[:offset]),
            "firmware_suffix": media.pin(source[offset + media.DATA_BYTES:]),
            "operator_settings": plan["operator_files"], "operator_data_publisher_authenticated": False,
            "unchanged_signed_firmware_and_signatures": True, "mining_enabled": False,
            "existing_update_preserved_all_data_bytes": True, "ordinary_cli_install_state": ordinary["sd_first_state"],
            "wrong_key_rejected": True, "wrong_model_rejected": True,
            "changed_input_rejected": True, "existing_config_not_overwritten": True,
            "original_inputs_unchanged": True, "physical_qualification": "pending"}))


@pytest.mark.timeout(180)
def test_actual_publication_close_failure_clears_acceptance_after_written_output(actual_release, tmp_path, monkeypatch):
    image, public = actual_release
    monkeypatch.setenv("DCENT_RELEASE_PUBKEY_FILE", str(public))
    monkeypatch.delenv("DCENT_RELEASE_PUBKEY_HEX", raising=False)
    jobs = tmp_path / "jobs"
    jobs.mkdir(mode=0o700)
    original_close = first.custody._Directory.close

    def close_then_fail(directory):
        original_close(directory)
        if directory.path == image.parent:
            raise OSError("TEST actual source-directory close failure after closing its FD")

    monkeypatch.setattr(first.custody._Directory, "close", close_then_fail)
    with pytest.raises(first.custody.CopyError) as raised:
        first.prepare_first_boot(image, "am1-s9", version="0.10.0", dhcp=True, output=jobs / "failed")
    assert (jobs / "failed" / image.name).is_file()
    assert raised.value.outcome["output_created"] is True
    assert raised.value.outcome["partial_output_preserved"] is True
    assert raised.value.outcome["accepted"] is False
    assert raised.value.outcome["physical_media_written"] is False
    raw = (jobs / "failed" / image.name).read_bytes()
    document = json.loads(Path(str(image) + ".manifest.json").read_bytes())
    offset = media.data_bounds(raw, dict(document, artifacts={**document["artifacts"],
        "data.ext4": media.pin(raw[-media.DATA_BYTES:])}))
    data_uuid = media.current_native_release.current_am1.geometry("am1-s9")["data_uuid"]
    fs, _report, names = media.data_reader(raw[offset:offset + media.DATA_BYTES], data_uuid)
    assert set(names) == {b"", b"lost+found", b"network", b"network/static"}
    assert fs.content(names[b"network/static"]["inode"])[1] == b""


def test_first_boot_cli_help_is_available_without_image_or_provider():
    result = subprocess.run([sys.executable, "-m", "dcent_toolbox", "sdcard", "first-boot", "--help"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
    assert result.returncode == 0 and b"--source-firmware" in result.stdout and b"--dhcp" in result.stdout
    assert b"am2-s17e" in result.stdout and b"am2-t17e" in result.stdout


@pytest.mark.parametrize("format_name", ("json", "csv"))
@pytest.mark.parametrize("before_command", (True, False))
def test_first_boot_cli_global_formats_survive_option_placement(tmp_path, format_name, before_command):
    arguments = ["sdcard", "first-boot", "--board-target", "am1-s9", "--image", str(tmp_path / "absent.img"),
                 "--release-version", "0.10.0", "--dhcp"]
    flag = "--" + format_name
    arguments = [flag, *arguments] if before_command else [*arguments, flag]
    process = subprocess.run([sys.executable, "-m", "dcent_toolbox", *arguments],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
    assert process.returncode == 2
    if format_name == "json":
        result = json.loads(process.stdout)["result"]
    else:
        rows = list(csv.DictReader(io.StringIO(process.stdout.decode())))
        assert len(rows) == 1
        result = rows[0]
    assert result["state"] == "refused" and result["device_contact"] == "none"
