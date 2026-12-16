"""Linux source/plan/claim boundaries with explicit ordinary-file TEST fixtures.

No helper or formatter executes here. Real installed canonical readback is a
separately retained integration proof; these cases need no optional host tools.
"""
import hashlib
import json
import os
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

if sys.platform != "linux":
    pytest.skip("optional Linux file/FD data preparation", allow_module_level=True)

from dcent_toolbox.core import native_sd_entropy_data as module
BOOT = "11111111-1111-4111-8111-111111111111"
DATA_UUID = "954980cc-ef16-5f77-99b2-2686c984b077"
TRANSACTION = "22222222-2222-4222-8222-222222222222"
TARGET = "am2-s19"


def write(path, body, mode=0o600):
    path.write_bytes(body)
    path.chmod(mode)


def declaration():
    return module.entropy._declaration("TEST-ONLY-DECLARATION", TARGET, TRANSACTION)


def package(root, *, pair=None):
    root.mkdir(mode=0o700)
    keys = root / "keys"
    keys.mkdir(mode=0o700)
    if pair:
        for name in ["random-seed", ".random-seed.born"]:
            write(keys / name, (pair / name).read_bytes())
    else:
        seed = bytes(range(256)) * 2
        write(keys / "random-seed", seed)
        write(keys / ".random-seed.born", ("v1 " + BOOT + " " + hashlib.sha256(seed).hexdigest()).encode())
    fd = os.open(keys, os.O_RDONLY | os.O_DIRECTORY)
    try:
        bound = module.entropy._pair(fd)
    finally:
        os.close(fd)
    manifest = {"profile": module.entropy.PROFILE, "declaration": declaration(), "pair": bound,
                "seed_bytes": 512, "requested_helper_mode": "--initialize-if-missing-at",
                "fixture": "TEST-ONLY; not real entropy or physical identity"}
    write(root / "private-manifest.json", json.dumps(manifest).encode())
    write(root / "state.json", json.dumps({"profile": module.entropy.PROFILE, "state": "prepared"}).encode())
    return root


@pytest.fixture(scope="module")
def host_tools(tmp_path_factory):
    # Synthetic unique regular bytes exercise pin/FD admission without requiring
    # fakeroot/e2fsprogs or executing a program in these boundary cases.
    root=tmp_path_factory.mktemp("entropy-TEST-tools")
    result={}
    for name in module.TOOLS:
        path=root/name
        body=("TEST-ONLY-NEVER-EXECUTED-"+name).encode()
        write(path,body,0o755)
        result[name]={"path":str(path),"sha256":hashlib.sha256(body).hexdigest()}
    return result


@pytest.fixture
def job(tmp_path, host_tools):
    inputs = tmp_path / "inputs"
    inputs.mkdir(mode=0o700)
    image = inputs / "source.img"
    write(image, b"TEST-ONLY-FAKE-SOURCE")
    for suffix in [".manifest.json", ".sig", ".runtime-image.json", ".runtime-image.sig"]:
        write(Path(str(image) + suffix), ("TEST-ONLY" + suffix).encode())
    public = inputs / "test-public.pem"
    write(public, b"TEST-ONLY-KEY")
    tools = inputs / "host-tools.json"
    write(tools, json.dumps(host_tools).encode())
    jobs = tmp_path / "jobs"
    jobs.mkdir(mode=0o700)
    return {"image": image, "target": TARGET, "version": "0.10.0", "channel": "beta", "public": public,
            "package": package(tmp_path / "package"), "declaration": declaration(),
            "output": jobs / "new-data", "tool_manifest": tools}


def auth(snapshot, name, target, version, channel):
    # Control-plane fixture only. Real artifact/crypto qualification is a
    # separately retained command using the actual independent signed reader.
    base = Path(f"/proc/self/fd/{snapshot}")
    assert (base / name).read_bytes() == b"TEST-ONLY-FAKE-SOURCE"
    assert (base / "release.pub").read_bytes() == b"TEST-ONLY-KEY"
    assert target == TARGET and version == "0.10.0" and channel == "beta"
    return {"source_sha256": hashlib.sha256((base / name).read_bytes()).hexdigest(),
            "board_target": target, "data_bytes": module.DATA_BYTES, "data_uuid": DATA_UUID,
            "data_label": "DCENT_SD_DATA", "data_start_sector": 296960}


def state(job):
    return json.loads((job["package"] / "state.json").read_text())["state"]


def stop_after_claim(name):
    if name == "claimed":
        raise ValueError("TEST deliberate postclaim interruption")


def test_authentication_failure_never_claims_or_creates_data(job):
    def rejected(*args):
        raise ValueError("TEST wrong signing authority")

    with pytest.raises(ValueError, match="signing authority"):
        module.prepare(**job, authenticate_source=rejected)
    assert state(job) == "prepared"
    assert (job["output"] / "preparation-failed.json").is_file()
    assert not (job["output"] / "data.ext4").exists()


def test_authentication_cannot_select_a_different_snapshot(job):
    def changed(*args):
        return {**auth(*args), "source_sha256": "0" * 64}

    with pytest.raises(ValueError, match="retained input"):
        module.prepare(**job, authenticate_source=changed)
    assert state(job) == "prepared"


@pytest.mark.parametrize("failure", ["partial", "claimed", "pair", "manifest-hardlink", "seed-hardlink", "keys-symlink"])
def test_unavailable_package_never_reaches_copy(job, tmp_path, failure):
    root = job["package"]
    if failure == "partial":
        write(root / ".state.new", b"TEST partial claim")
    elif failure == "claimed":
        write(root / "state.json", json.dumps({"profile": module.entropy.PROFILE, "state": "claimed"}).encode())
    elif failure == "pair":
        write(root / "keys/random-seed", b"corrupt")
    elif failure.endswith("hardlink"):
        path = root / ("private-manifest.json" if failure == "manifest-hardlink" else "keys/random-seed")
        os.link(path, tmp_path / "extra-link")
    else:
        (root / "keys").rename(root / "original-keys")
        (root / "keys").symlink_to(root / "original-keys", target_is_directory=True)
    with pytest.raises((OSError, ValueError)):
        module.prepare(**job, authenticate_source=auth)
    assert not (job["output"] / "data.ext4").exists()


def test_claimed_failure_is_retained_and_cannot_be_reoffered(job):
    source = job["image"].read_bytes()
    pair = (job["package"] / "keys/random-seed").read_bytes()
    with pytest.raises(ValueError, match="postclaim"):
        module.prepare(**job, authenticate_source=auth, fault=stop_after_claim)
    assert state(job) == "claimed"
    assert (job["output"] / "preparation-failed.json").is_file()
    repeated = {**job, "output": job["output"].with_name("second-data")}
    with pytest.raises(ValueError, match="state"):
        module.prepare(**repeated, authenticate_source=auth)
    assert not (repeated["output"] / "data.ext4").exists()
    assert job["image"].read_bytes() == source
    assert (job["package"] / "keys/random-seed").read_bytes() == pair


def test_output_and_symlink_parent_are_create_only(job, tmp_path):
    job["output"].mkdir()
    write(job["output"] / "sentinel", b"untouched")
    with pytest.raises(FileExistsError):
        module.prepare(**job, authenticate_source=auth)
    assert (job["output"] / "sentinel").read_bytes() == b"untouched"
    alias = tmp_path / "alias"
    alias.symlink_to(job["output"].parent, target_is_directory=True)
    with pytest.raises(OSError):
        module.prepare(**{**job, "output": alias / "new"}, authenticate_source=auth)
    assert not (job["output"].parent / "new").exists() and state(job) == "prepared"


def test_ancestor_replacement_cannot_redirect_outputs_or_claim(job):
    parent = job["output"].parent
    saved = parent.with_name("held-original-jobs")

    def replace(name):
        if name == "before_claim":
            parent.rename(saved)
            parent.mkdir(mode=0o700)
            job["output"].mkdir(mode=0o700)
            write(job["output"] / "sentinel", b"untouched")

    with pytest.raises(ValueError, match="identity changed"):
        module.prepare(**job, authenticate_source=auth, fault=replace)
    assert state(job) == "prepared"
    assert sorted(p.name for p in job["output"].iterdir()) == ["sentinel"]
    assert (job["output"] / "sentinel").read_bytes() == b"untouched"
    assert (saved / job["output"].name / "preparation-failed.json").is_file()


def test_package_replacement_after_claim_does_not_copy_to_a_foreign_tree(job):
    old = job["package"].with_name("held-package")

    def replace(name):
        if name == "claimed":
            job["package"].rename(old)
            job["package"].mkdir(mode=0o700)
            write(job["package"] / "sentinel", b"untouched")

    with pytest.raises(ValueError, match="identity changed"):
        module.prepare(**job, authenticate_source=auth, fault=replace)
    assert json.loads((old / "state.json").read_text())["state"] == "claimed"
    assert sorted(p.name for p in job["package"].iterdir()) == ["sentinel"]
    assert not (job["output"] / "data.ext4").exists()


def test_tool_hash_mismatch_is_before_claim(job):
    path = job["tool_manifest"]
    tools = json.loads(path.read_text())
    tools["mke2fs"]["sha256"] = "0" * 64
    write(path, json.dumps(tools).encode())
    with pytest.raises(ValueError, match="host tool SHA256"):
        module.prepare(**job, authenticate_source=auth)
    assert state(job) == "prepared"


@pytest.mark.parametrize("bad_path", [None, 7, [], "", "relative-tool"])
def test_invalid_tool_path_clean_refusal_before_claim(job, bad_path, monkeypatch, capsys):
    tools = json.loads(job["tool_manifest"].read_text())
    tools["mke2fs"]["path"] = bad_path
    write(job["tool_manifest"], json.dumps(tools).encode())
    original = module.prepare
    monkeypatch.setattr(module, "prepare", lambda *a, **kw: original(*a, **kw, authenticate_source=auth))
    arguments = ["--image", str(job["image"]), "--public-key", str(job["public"]),
                 "--package", str(job["package"]), "--output", str(job["output"]),
                 "--tool-pins", str(job["tool_manifest"]), "--target", TARGET,
                 "--version", "0.10.0", "--device-id", "TEST-ONLY-DECLARATION",
                 "--transaction-id", TRANSACTION]
    assert module.main(arguments) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert json.loads(captured.err) == {"status": "optional_data_preparation_incomplete",
                                      "error_type": "ValueError", "installation_performed": False}
    assert state(job) == "prepared" and not (job["output"] / "data.ext4").exists()


def test_private_manifest_must_be_object_before_claim(job):
    write(job["package"] / "private-manifest.json", b"[]")
    with pytest.raises(ValueError, match="package/declaration"):
        module.prepare(**job, authenticate_source=auth)
    assert state(job) == "prepared"


def test_plan_is_repeatable_non_consuming_and_never_stages_private_pair(job):
    before = {path.name: path.read_bytes() for path in job["package"].iterdir() if path.is_file()}
    def forbidden(*_args):
        pytest.fail("plan invoked formatter")

    for output in (job["output"], job["output"].with_name("second-plan")):
        result = module.prepare(**{**job, "output": output}, plan=True,
                                authenticate_source=auth, formatter=forbidden)
        assert result["status"] == "private_data_plan_validated"
        assert result["claim_performed"] is result["data_created"] is False
        assert sorted(path.name for path in output.iterdir()) == ["authenticated-source", "plan.json"]
        assert json.loads((output / "plan.json").read_text()) == result
        public = json.dumps(result)
        for secret in ["private_pair", "declaration", "pair", "seed_sha256", "birth_sha256", "data_sha256"]:
            assert secret not in result
        assert (job["package"] / "keys/random-seed").read_bytes().hex() not in public
        assert state(job) == "prepared"
    assert before == {path.name: path.read_bytes() for path in job["package"].iterdir() if path.is_file()}


@pytest.mark.parametrize("changed", ["parent", "output"])
def test_private_output_permissions_rechecked_before_claim(job, changed):
    def unsafe(name):
        if name == "before_claim":
            (job["output"].parent if changed == "parent" else job["output"]).chmod(0o755)

    with pytest.raises(ValueError, match="mode0700"):
        module.prepare(**job, authenticate_source=auth, fault=unsafe)
    assert state(job) == "prepared" and not (job["output"] / "data.ext4").exists()


def test_special_input_is_rejected_before_device_or_fifo_open(tmp_path, monkeypatch):
    os.mkfifo(tmp_path / "pipe")
    fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    real_open = os.open

    def checked_open(path, *args, **kwargs):
        if path == "pipe":
            pytest.fail("special input was opened")
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(module.os, "open", checked_open)
    try:
        with pytest.raises(ValueError, match="before opening"):
            module.Input(fd, "pipe", 512)
    finally:
        os.close(fd)


def test_authenticate_uses_the_pinned_directory_projection_and_consumer_generation(tmp_path, monkeypatch):
    raw = b"TEST source identity"
    write(tmp_path / "source.img", raw)
    write(tmp_path / "release.pub", b"TEST explicit key")
    script = b"TEST consumer source"
    monkeypatch.setattr(module, "CONSUMER", {"test-consumer": hashlib.sha256(script).hexdigest()})
    profile = {"board_target": TARGET, "data_bytes": module.DATA_BYTES, "data_uuid": DATA_UUID,
               "data_label": "DCENT_SD_DATA", "data_start_sector": 296960}
    class Root:
        broken = False

        def _entry(self, name):
            return (2, 0o755) if name in {"test-consumer", "etc/dcentos/native-zynq-sd.json"} else None

        def read(self, name, *_args):
            return json.dumps(profile).encode() if name.endswith(".json") else (script + b"!" if self.broken else script)

    root = Root()
    calls = []

    def validate(path, target, **options):
        calls.append((path, target, options))
        assert path.read_bytes() == raw and options["pubkey"].read_bytes() == b"TEST explicit key"
        return {"image_sha256": hashlib.sha256(raw).hexdigest()}

    reader = SimpleNamespace(validate_current_native_release=validate, native_contents=lambda *a: (
        root, {}, {}, [(296960, 131072, 0x83)], {"data_uuid": DATA_UUID}))
    fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        result = module.authenticate(fd, "source.img", TARGET, "0.10.0", "beta", reader=reader)
        assert result["data_uuid"] == DATA_UUID and len(calls) == 1
        assert str(calls[0][0]).startswith("/proc/self/fd/")
        root.broken = True
        with pytest.raises(ValueError, match="consumer generation"):
            module.authenticate(fd, "source.img", TARGET, "0.10.0", "beta", reader=reader)
        profile = []
        with pytest.raises(ValueError, match="data profile"):
            module.authenticate(fd, "source.img", TARGET, "0.10.0", "beta", reader=reader)
    finally:
        os.close(fd)





def test_loaded_inventory_binds_installed_preparer_and_normal_readers():
    inventory=module.loaded_sources()
    expected=[Path(module.__file__).resolve(),Path(module.entropy.__file__).resolve(),
              *[Path(owner.__file__).resolve() for owner in module.owners()]]
    assert all(str(path) in inventory and path.is_relative_to(module.PACKAGE_ROOT) for path in expected)
    assert all(inventory[str(path)]['sha256']==hashlib.sha256(path.read_bytes()).hexdigest() for path in expected)


def test_source_drift_inventory_control_rejects_before_claim_without_source_writes(job,monkeypatch):
    # The real private-file mutation negative is retained in the qualified
    # prototype. Product tests inject a controlled inventory change instead.
    source=Path(module.__file__).resolve()
    owners=[source,Path(module.entropy.__file__).resolve(),
            *[Path(owner.__file__).resolve() for owner in module.owners()]]
    before={path:path.read_bytes() for path in owners}
    real_inventory=module.loaded_sources
    changed=False
    def inventory():
        result=real_inventory()
        if changed:
            result[str(source)]={**result[str(source)],'sha256':'0'*64}
        return result
    def change(name):
        nonlocal changed
        if name=='before_claim':changed=True
    monkeypatch.setattr(module,'loaded_sources',inventory)
    with pytest.raises(ValueError,match='loaded source/helper changed'):
        module.prepare(**job,authenticate_source=auth,fault=change)
    assert state(job)=='prepared' and not (job['output']/'data.ext4').exists()
    assert all(path.read_bytes()==raw for path,raw in before.items())
