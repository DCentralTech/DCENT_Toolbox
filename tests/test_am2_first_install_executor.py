# SPDX-License-Identifier: GPL-3.0-only
"""Execute canonical POSIX stage1 against ordinary-file flash and env fixtures.

These tests prove orchestration/readback/resume boundaries, not NAND electrical
behavior or kernel UBI. Kernel nandsim is a separate integration requirement.
"""
from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import struct
import tarfile
import zlib

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

from dcent_toolbox.core import am2_first_install_executor as ex
from dcent_toolbox.core import am2_xil_first_install as contract
from tests.am2_runtime_fixture import am2_signed_rootfs  # noqa: F401 -- actual shared ELF/root fixture


def _posix(path: Path) -> str:
    text = path.resolve().as_posix()
    return "/" + text[0].lower() + text[2:] if os.name == "nt" else text


def _shell() -> str:
    path = "C:/Program Files/Git/bin/bash.exe" if os.name == "nt" else shutil.which("sh")
    if not path or not Path(path).is_file():
        pytest.skip("POSIX shell unavailable")
    return str(path)


def _put(root: Path, name: str, data: bytes) -> None:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def _kernel():
    payload = b"kernel-image\n" * 100
    header = bytearray(struct.pack(
        ">7I4B32s", 0x27051956, 0, 0, len(payload), 0x8000, 0x8000,
        zlib.crc32(payload), 5, 2, 2, 0, b"test kernel",
    ))
    struct.pack_into(">I", header, 4, zlib.crc32(header))
    return bytes(header) + payload


def _rootfs():
    payload = b"squashfs-rootfs-image\n" * 100
    return struct.pack("<5I6H8Q", 0x73717368, 1, 0, 131072, 0,
                       4, 17, 0, 1, 4, 0, 0, 96 + len(payload), *([0] * 6)) + payload


def _fdt(properties, children=()):
    strings = bytearray()
    def aligned(value): return value + bytes(-len(value) % 4)
    def node(name, props, descendants):
        result = struct.pack(">I", 1) + aligned(name.encode() + b"\0")
        for key, value in props.items():
            offset = len(strings)
            strings.extend(key.encode() + b"\0")
            result += struct.pack(">III", 3, len(value), offset) + aligned(value)
        for child in descendants: result += node(*child)
        return result + struct.pack(">I", 2)
    body = node("", properties, children) + struct.pack(">I", 9)
    return struct.pack(">10I", 0xd00dfeed, 56 + len(body) + len(strings),
                       56, 56 + len(body), 40, 17, 16, 0, len(strings), len(body)) + bytes(16) + body + strings


def _fit(model=b"Antminer X19 Miner Control Board\0"):
    dtb = _fdt({"compatible": b"xlnx,zynq-7000\0", "model": model})
    def image(name, kind, data):
        props = {"type": kind, "arch": b"arm\0", "compression": b"none\0", "data": data}
        if kind == b"kernel\0":
            props.update(os=b"linux\0", load=struct.pack(">I", 0x8000), entry=struct.pack(">I", 0x8000))
        return (name, props, [
            ("hash@1", {"algo": b"crc32\0", "value": struct.pack(">I", zlib.crc32(data))}, []),
            ("hash@2", {"algo": b"sha1\0", "value": hashlib.sha1(data).digest()}, []),
        ])
    return _fdt({}, [
        ("images", {}, [image("kernel@1", b"kernel\0", b"ARM Linux payload"),
                        image("fdt@1", b"flat_dt\0", dtb)]),
        ("configurations", {"default": b"config@1\0"}, [
            ("config@1", {"kernel": b"kernel@1\0", "fdt": b"fdt@1\0"}, []),
        ]),
    ]) + b"\xff" * 32


def _fabric(monkeypatch):
    # Ordinary-file transaction tests use an artificial donor with a scoped
    # digest. The production constant and real ARM writer are separately tested.
    data = b"F" * 2083859
    monkeypatch.setattr(ex, "FPGA_SHA256", hashlib.sha256(data).hexdigest())
    return _fdt({}, [("images", {}, [("system-bit", {
        "type": b"firmware\0", "arch": b"arm\0", "compression": b"none\0", "data": data,
    }, [("hash-1", {"algo": b"sha256\0", "value": hashlib.sha256(data).digest()}, [])])])])


def _writer_elf():
    raw = bytearray(84)
    raw[:7] = b"\x7fELF\x01\x01\x01"
    struct.pack_into("<HH", raw, 16, 2, 40)
    struct.pack_into("<I", raw, 28, 52)
    struct.pack_into("<HH", raw, 42, 32, 1)
    struct.pack_into("<I", raw, 52, 1)
    return bytes(raw)


def _boot_templates():
    script = Path(__file__).resolve().parents[2] / "dcentos/scripts/prepare_am2_fabric_boot.py"
    spec = importlib.util.spec_from_file_location("i01_test_boot_producer", script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return {f"payload/bootenv{fw}.json": json.dumps(module.nand_boot_environment(
        fw, ex.VENDOR_BOOT_PLACEHOLDER)).encode() for fw in (1, 2)}


def test_exact_fabric_fit_refuses_payload_corruption(monkeypatch):
    raw = _fabric(monkeypatch)
    ex.validate_fpga_image(raw)
    with pytest.raises(ValueError, match="exact donor"):
        ex.validate_fpga_image(raw.replace(b"F" * 32, b"X" + b"F" * 31, 1))


def test_arm_writer_refuses_dynamic_loader():
    raw = bytearray(_writer_elf())
    struct.pack_into("<I", raw, 52, 3)
    with pytest.raises(ValueError, match="dynamic loader"):
        ex.validate_static_arm_writer(bytes(raw))


def test_firmware_fit_with_erased_padding_and_legacy_uimage_are_admitted():
    ex.validate_kernel_image(_fit())
    ex.validate_kernel_image(_kernel())


@pytest.mark.parametrize("target", ["am2-s17p", "am2-s17plus", "am2-t17", "am2-t17plus"])
def test_17_family_capsules_select_the_exact_shared_donor_model(target):
    admitted = _fit(b"Antminer S17 Miner Control Board\0")
    ex.validate_kernel_image(admitted, target)
    with pytest.raises(ValueError, match="device tree"):
        ex.validate_kernel_image(_fit(), target)
    with pytest.raises(ValueError, match="model-bound FIT"):
        ex.validate_kernel_image(_kernel(), target)
    with pytest.raises(ValueError, match="device tree"):
        ex.validate_kernel_image(admitted, "am2-s19pro")


def test_rollback_uses_installed_stage1_after_toolbox_update(setup_install, tmp_path, monkeypatch):
    inputs, transport, session = setup_install
    ex.execute_am2_first_install(inputs, transport, session, confirm=True)
    updated = tmp_path / "updated-stage1.sh"
    updated.write_bytes(b"#!/bin/sh\n# A future Toolbox version\n")
    monkeypatch.setattr(ex, "STAGE1_PATH", updated)
    result = ex.resume_am2_first_install(session, transport, action="rollback", confirm=True)
    assert result["state"] == "rolled_back"


def test_resume_refuses_changed_installed_stage1(setup_install):
    inputs, transport, session = setup_install
    ex.execute_am2_first_install(inputs, transport, session, confirm=True)
    (transport.root / "transaction/stage1.sh").write_bytes(b"#!/bin/sh\nexit 0\n")
    with pytest.raises(ex.Am2FirstInstallError, match="staged executor changed"):
        ex.resume_am2_first_install(session, transport, action="rollback", confirm=True)


@pytest.mark.parametrize("bare_hex", [False, True])
def test_vendor_fw_env_config_comments_and_implicit_sector_count_install(setup_install, bare_hex):
    inputs, transport, session = setup_install
    vendor_config = (b"# MTD device name Device offset Env. size Flash sector size\n\n"
                     b"/dev/mtd4           0x00000         0x20000     0x20000\n"
                     b"/dev/mtd4           0x20000         0x20000     0x20000\n")
    if bare_hex:
        vendor_config = vendor_config.replace(b"0x", b"")
        vendor_config = vendor_config.replace(b"/dev/mtd4           20000", b"/dev/mtd4           131072")
    (transport.root / "etc/fw_env.config").write_bytes(vendor_config)
    result = ex.execute_am2_first_install(inputs, transport, session, confirm=True)
    assert result["state"] == "committed"


def test_healthy_deleted_boot_flags_are_restored_as_deletions(setup_install):
    inputs, transport, session = setup_install
    path = transport.root / "env"
    healthy = b"firmware=1\nminer_hwid=fixture123\nfactory_serial=NEVER-CHANGE\nnandboot=run vendor_boot\n"
    path.write_bytes(healthy)
    ex.execute_am2_first_install(inputs, transport, session, confirm=True)
    assert b"upgrade_stage=0\n" in path.read_bytes()
    ex.resume_am2_first_install(session, transport, action="rollback", confirm=True)
    assert path.read_bytes() == healthy


def test_decimal_looking_environment_geometry_is_refused(setup_install):
    inputs, transport, session = setup_install
    wrong = b"/dev/mtd4 0 131072 131072\n/dev/mtd4 131072 131072 131072\n"
    (transport.root / "etc/fw_env.config").write_bytes(wrong)
    with pytest.raises(ValueError, match="redundant-copy geometry"):
        ex.execute_am2_first_install(inputs, transport, session, confirm=True)
    assert transport.mutations == []


def test_bare_hex_looking_offset_is_decimal_and_misaligned():
    with pytest.raises(ValueError, match="redundant-copy geometry"):
        ex.validate_fw_env_config(b"/dev/mtd4 0 20000 20000\n/dev/mtd4 20000 20000 20000\n")
    ex.validate_fw_env_config(b"/dev/mtd4 0 20000 20000\n/dev/mtd4 131072 20000 20000\n")


def test_zstd_rootfs_is_not_admitted_to_am2_44_kernel():
    rootfs = bytearray(_rootfs())
    struct.pack_into("<H", rootfs, 20, 6)
    with pytest.raises(ValueError, match="requires XZ"):
        ex.validate_rootfs_image(bytes(rootfs))


@pytest.mark.parametrize("payload", [
    _fit().replace(b"ARM Linux payload", b"BAD Linux payload"),
    _fit()[:-1] + b"\x00", _kernel()[:-1] + b"\x00",
])
def test_corrupt_image_or_fit_padding_is_refused(payload):
    with pytest.raises(ValueError): ex.validate_kernel_image(payload)


def test_exact_full_nand_backup_accepts_real_bytes_and_refuses_corruption(tmp_path):
    from dcent_toolbox.unlocks.firmware_backup import AM2_FULL_NAND_MANIFEST
    full = tmp_path / "full_nand"
    full.mkdir()
    rows = []
    for index, (name, size) in enumerate(ex.EXPECTED_PARTITIONS):
        path = full / f"mtd{index}.bin"
        with path.open("wb") as handle:
            handle.truncate(size)
        rows.append({"dev": f"/dev/mtd{index}", "name": name,
                     "path": str(path.relative_to(tmp_path)), "size_bytes": size,
                     "declared_size": size, "erasesize": 131072, "ok": True,
                     "sha256": ex._file_sha(path)})
    data = {"schema_version": 2, "kind": "am2_full_nand_backup",
            "readback_verified": True, "required_partitions_present": True,
            "full_inventory_present": True,
            "expected_partitions": [f"/dev/mtd{i}" for i in range(10)],
            "miner": {"mac": "02:00:00:00:00:01", "board_target": "am2-s19jpro-zynq"},
            "partitions": rows}
    manifest = tmp_path / AM2_FULL_NAND_MANIFEST
    manifest.write_text(json.dumps(data))
    assert ex.validate_recovery_inputs(tmp_path, "am2-s19jpro-zynq", "02:00:00:00:00:01") == ex._file_sha(manifest)
    with pytest.raises(ValueError, match="MAC"):
        ex.validate_recovery_inputs(tmp_path, "am2-s19jpro-zynq", "02:00:00:00:00:02")
    with (full / "mtd4.bin").open("r+b") as handle:
        handle.seek(100)
        handle.write(b"CORRUPTED")
    with pytest.raises(ValueError, match="SHA256"):
        ex.validate_recovery_inputs(tmp_path, "am2-s19jpro-zynq", "02:00:00:00:00:01")


class ShellFixtureTransport:
    target_host = "192.0.2.10"

    def __init__(self, root: Path):
        self.root = root
        self.fail = ""
        self.opens = 0
        self.closed = False
        self.mutations = []
        self.directory = ""
        _put(root, "FIXTURE", b"dcent-am2-ordinary-files-v1\n")
        _put(root, "sys/class/net/eth0/address", b"02:00:00:00:00:01\n")
        text = 'dev:    size   erasesize  name\n' + "".join(
            f'mtd{i}: {size:08x} 00020000 "{name}"\n'
            for i, (name, size) in enumerate(ex.EXPECTED_PARTITIONS)
        )
        _put(root, "proc/mtd", text.encode())
        _put(root, "proc/cmdline", b"console=ttyPS0 ubi.mtd=7 root=ubi0:rootfs\n")
        _put(root, "etc/fw_env.config", ex.FW_ENV_CONFIG)
        _put(root, "etc/dropbear/dropbear_ed25519_host_key", b"ordinary-fixture server private identity\n")
        _put(root, "env", b"firmware=1\nupgrade_stage=0\nfirst_boot=no\nminer_hwid=fixture123\nfactory_serial=NEVER-CHANGE\nnandboot=run vendor_boot\n")
        _put(root, "overlay/pools.conf", b"original vendor configuration\n")
        _put(root, "factory", b"factory-calibration-and-serial\n")
        _put(root, "active_slot", b"vendor kernel and rootfs\n")
        _put(root, "active_fpga", b"vendor active FPGA\n")
        (root / "tmp").mkdir()
        (root / "flash").mkdir()

    def open(self): self.opens += 1
    def close(self): self.closed = True

    def read_file(self, path, limit=1024**2):
        if path.startswith("/data/vendor-first-install/"):
            path = "flash/data/vendor-first-install/" + path.rsplit("/", 1)[1]
        if path.startswith(self.directory + "/") and self.directory:
            path = "transaction/" + path[len(self.directory) + 1:]
        return (self.root / path.lstrip("/")).read_bytes()

    def stage(self, directory, files):
        self.directory = directory
        for name, data in files.items(): _put(self.root, "transaction/" + name, data)

    def run(self, command, timeout=600):
        if command == "fw_printenv -c /etc/fw_env.config":
            return 0, (self.root / "env").read_text()
        args = shlex.split(command)
        mode = args[2]
        request_sha = args[4]
        local_work = (self.root / "flash/data/vendor-first-install" if
                      args[3] == "/data/vendor-first-install" else self.root / "transaction")
        if mode in {"install", "rollback"}: self.mutations.append(mode)
        env = os.environ.copy()
        env["DCENT_AM2_FIXTURE_FAIL"] = self.fail
        result = subprocess.run(
            [_shell(), _posix(local_work / "stage1.sh"), mode,
             _posix(local_work), request_sha,
             "--fixture-root", _posix(self.root)],
            env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            timeout=30, check=False,
        )
        return result.returncode, result.stdout.decode(errors="replace")


@pytest.fixture
def setup_install(tmp_path, monkeypatch, am2_signed_rootfs):
    key, rootfs = am2_signed_rootfs
    raw_key = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    monkeypatch.setenv("DCENT_RELEASE_PUBKEY_HEX", raw_key.hex())
    members = {
        contract.STAGE1_MEMBER: ex.STAGE1_PATH.read_bytes(),
        ex.KERNEL_MEMBER: _kernel(),
        ex.ROOTFS_MEMBER: rootfs,
        ex.FPGA_MEMBER: _fabric(monkeypatch), ex.WRITER_MEMBER: _writer_elf(),
        **_boot_templates(),
    }
    manifest = {
        "schema": contract.CAPSULE_SCHEMA, "package_type": contract.CAPSULE_PACKAGE_TYPE,
        "version": "1.2.3", "board_target": "am2-s19jpro-zynq",
        "accepted_source_layouts": ["braiins-dual-ubi-mtd7-mtd8"],
        "transition_mechanism": "inactive_slot_write", "post_install_artifact": "fixture.tar",
        "migration_scope": "vendor overlay archive plus explicit DCENT config",
        "checksums": {name: hashlib.sha256(data).hexdigest() for name, data in members.items()},
    }
    manifest_bytes = json.dumps(manifest, sort_keys=True).encode()
    members.update({"manifest.json": manifest_bytes, "MANIFEST.sig": key.sign(manifest_bytes)})
    capsule = tmp_path / "capsule.tar.gz"
    with tarfile.open(capsule, "w:gz") as archive:
        for name, data in members.items():
            info = tarfile.TarInfo(name); info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    recovery = tmp_path / "recovery.img"; recovery.write_bytes(b"held recovery fixture")
    config = tmp_path / "dcentrald.toml"; config.write_bytes(b'[mining]\nenabled = false\nmodel = "s19jpro"\n')
    inputs = ex.Am2FirstInstallInputs(
        capsule=capsule, board_target="am2-s19jpro-zynq",
        source_layout="braiins-dual-ubi-mtd7-mtd8", mac="02:00:00:00:00:01",
        hwid="fixture123", artifact_dir=tmp_path / "backup", recovery_image=recovery,
        recovery_sha256=hashlib.sha256(recovery.read_bytes()).hexdigest(), config=config,
    )
    # The full-NAND validator has its own real-byte test above. This seam
    # avoids repeatedly writing/hashing 256 MiB per target-shell fault case.
    monkeypatch.setattr(ex, "validate_recovery_inputs", lambda *_: "a" * 64)
    transport = ShellFixtureTransport(tmp_path / "target")
    transport.expected_rootfs = rootfs
    return inputs, transport, tmp_path / "session.json"


def test_actual_signed_rootfs_binds_capsule_runtime_key_version_board_and_default(am2_signed_rootfs, monkeypatch):
    key, rootfs = am2_signed_rootfs
    public = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    monkeypatch.setenv("DCENT_RELEASE_PUBKEY_HEX", public.hex())
    document = ex.validate_runtime_rootfs(rootfs, "am2-s19jpro-zynq", "1.2.3")
    assert document["board_target"] == "am2-s19j" and "settings_default_sha256" in document
    for target, version in (("am2-s19pro", "1.2.3"), ("am2-s19jpro-zynq", "1.2.4")):
        with pytest.raises(ex.Am2FirstInstallError, match="runtime refused"):
            ex.validate_runtime_rootfs(rootfs, target, version)
    foreign = Ed25519PrivateKey.generate().public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    monkeypatch.setenv("DCENT_RELEASE_PUBKEY_HEX", foreign.hex())
    with pytest.raises(ex.Am2FirstInstallError, match="runtime refused"):
        ex.validate_runtime_rootfs(rootfs, "am2-s19jpro-zynq", "1.2.3")
    with pytest.raises(ex.Am2FirstInstallError, match="runtime refused"):
        ex.validate_runtime_rootfs(_rootfs(), "am2-s19jpro-zynq", "1.2.3")


def test_complete_first_install_executes_shell_and_preserves_original(setup_install):
    inputs, transport, session = setup_install
    original = {name: (transport.root / name).read_bytes() for name in ("factory", "active_slot", "active_fpga", "overlay/pools.conf")}
    result = ex.execute_am2_first_install(inputs, transport, session, confirm=True)
    assert result["state"] == "committed"
    assert result["receipt"]["reboot_performed"] == "false"
    assert (transport.root / "flash/kernel").read_bytes() == _kernel()
    assert (transport.root / "flash/rootfs").read_bytes() == transport.expected_rootfs
    assert (transport.root / "flash/data/dcentrald.toml").read_bytes() == inputs.config.read_bytes()
    assert (transport.root / "flash/data/vendor-first-install/overlay.tar").is_file()
    assert b"firmware=2\n" in (transport.root / "env").read_bytes()
    assert b"dcent_native_slot=2\n" in (transport.root / "env").read_bytes()
    assert b"dcent_vendor_nandboot=run vendor_boot\n" in (transport.root / "env").read_bytes()
    assert Path(result["recovery_client_key_path"]).is_file()
    public = (transport.root / "flash/data/dcent/authorized_keys").read_bytes()
    assert public.startswith(b"ssh-ed25519 ")
    assert ex._sha(public) == result["recovery_client_public_sha256"]
    assert (transport.root / "flash/data/keys/dropbear/dropbear_ed25519_host_key").read_bytes() == (transport.root / "etc/dropbear/dropbear_ed25519_host_key").read_bytes()
    assert (transport.root / "flash/fpga2").read_bytes() == (transport.root / "transaction/am2-fabric.itb").read_bytes()
    for name, value in original.items(): assert (transport.root / name).read_bytes() == value
    assert transport.closed


def test_manual_rollback_restores_exact_original_tuple(setup_install):
    inputs, transport, session = setup_install
    before = (transport.root / "env").read_bytes()
    ex.execute_am2_first_install(inputs, transport, session, confirm=True)
    result = ex.resume_am2_first_install(session, transport, action="rollback", confirm=True)
    assert result["state"] == "rolled_back"
    assert (transport.root / "env").read_bytes() == before


def test_postboot_rollback_uses_persisted_bytes_and_original_slot(setup_install):
    inputs, transport, session = setup_install
    before = (transport.root / "env").read_bytes()
    ex.execute_am2_first_install(inputs, transport, session, confirm=True)
    _put(transport.root, "proc/cmdline", b"ubi.mtd=8 root=ubi0:rootfs\n")
    env_path = transport.root / "env"
    env_path.write_bytes(env_path.read_bytes().replace(b"upgrade_stage=0\n", b"upgrade_stage=1\n"))
    _put(transport.root, "etc/fw_env.config", b"# DCENT formatting\n/dev/mtd4 0 0x20000 0x20000\n/dev/mtd4 0x20000 0x20000 0x20000\n")
    # The old /tmp staging directory is no longer needed after boot.
    result = ex.resume_am2_first_install(session, transport, action="rollback",
                                         confirm=True, postboot=True)
    assert result["state"] == "rolled_back"
    assert (transport.root / "env").read_bytes() == before


def test_postboot_paramiko_uses_generated_client_key_without_old_password(setup_install, tmp_path):
    inputs, fixture, session = setup_install
    result = ex.execute_am2_first_install(inputs, fixture, session, confirm=True)
    class RecordingParamiko(ex.ParamikoAm2TargetTransport):
        def open(self):
            self.observed_credentials = (self.key_filename, self.password)
        def read_file(self, path, limit=1024**2):
            return fixture.read_file(path, limit)
        def run(self, command, timeout=600):
            return fixture.run(command, timeout)
        def close(self):
            pass
    transport = RecordingParamiko(fixture.target_host, tmp_path / "known_hosts", password="old-vendor-password")
    ex.resume_am2_first_install(session, transport, postboot=True)
    assert transport.observed_credentials == (result["recovery_client_key_path"], None)


@pytest.mark.parametrize("failure", ["fpga", "kernel", "rootfs", "readback"])
def test_precommit_fault_keeps_selector_and_resumes_actual_writes(setup_install, failure):
    inputs, transport, session = setup_install
    before = (transport.root / "env").read_bytes()
    transport.fail = failure
    with pytest.raises(ex.Am2FirstInstallError, match="did not complete"):
        ex.execute_am2_first_install(inputs, transport, session, confirm=True)
    assert (transport.root / "env").read_bytes() == before
    transport.fail = ""
    result = ex.resume_am2_first_install(session, transport, action="install", confirm=True)
    assert result["state"] == "committed"


@pytest.mark.parametrize("failure", ["env_before", "env_after"])
def test_indeterminate_env_never_retries_install_but_can_restore(setup_install, failure):
    inputs, transport, session = setup_install
    before = (transport.root / "env").read_bytes()
    transport.fail = failure
    with pytest.raises(ex.Am2FirstInstallError):
        ex.execute_am2_first_install(inputs, transport, session, confirm=True)
    assert json.loads(session.read_text())["state"] == "env_commit_pending"
    transport.fail = ""
    with pytest.raises(ex.Am2FirstInstallError):
        ex.resume_am2_first_install(session, transport, action="install", confirm=True)
    ex.resume_am2_first_install(session, transport, action="rollback", confirm=True)
    assert (transport.root / "env").read_bytes() == before


@pytest.mark.parametrize("file, value", [
    ("sys/class/net/eth0/address", b"02:00:00:00:00:02\n"),
    ("etc/fw_env.config", b"/dev/mtd9 0 0x20000\n"),
    ("proc/cmdline", b"ubi.mtd=7 ubi.mtd=8\n"),
    ("proc/mtd", b'mtd4: 00080000 00020000 "factory"\n'),
])
def test_wrong_identity_or_storage_refuses_before_mutation(setup_install, file, value):
    inputs, transport, session = setup_install
    _put(transport.root, file, value)
    with pytest.raises(ex.Am2FirstInstallError):
        ex.execute_am2_first_install(inputs, transport, session, confirm=True)
    assert transport.mutations == []
    assert list((transport.root / "flash").iterdir()) == []


def test_bad_hwid_target_preflight_refuses_before_flash(setup_install):
    inputs, transport, session = setup_install
    _put(transport.root, "env", b"firmware=1\nupgrade_stage=0\nfirst_boot=no\nminer_hwid=wrong\n")
    with pytest.raises(ex.Am2FirstInstallError):
        ex.execute_am2_first_install(inputs, transport, session, confirm=True)
    assert transport.mutations == []


def test_confirmation_refuses_before_any_connection(setup_install):
    inputs, transport, session = setup_install
    with pytest.raises(ex.Am2FirstInstallError, match="--yes"):
        ex.execute_am2_first_install(inputs, transport, session)
    assert transport.opens == 0
    assert not session.exists()


def test_recovery_pin_mismatch_refuses_before_connection(setup_install):
    inputs, transport, session = setup_install
    inputs.recovery_image.write_bytes(b"different bytes")
    with pytest.raises(ex.Am2FirstInstallError, match="recovery image hash"):
        ex.execute_am2_first_install(inputs, transport, session, confirm=True)
    assert transport.opens == 0


def test_capsule_hash_and_signed_stage1_are_rechecked(setup_install):
    inputs, transport, session = setup_install
    inputs.capsule.write_bytes(b"tampered")
    with pytest.raises(ex.Am2FirstInstallError, match="capsule refused"):
        ex.execute_am2_first_install(inputs, transport, session, confirm=True)
    assert transport.opens == 0


def test_duplicate_session_cannot_start_second_transaction(setup_install):
    inputs, transport, session = setup_install
    ex.execute_am2_first_install(inputs, transport, session, confirm=True)
    opens = transport.opens
    with pytest.raises(FileExistsError):
        ex.execute_am2_first_install(inputs, transport, session, confirm=True)
    assert transport.opens == opens


def test_status_and_committed_resume_are_non_mutating(setup_install):
    inputs, transport, session = setup_install
    ex.execute_am2_first_install(inputs, transport, session, confirm=True)
    before = (transport.root / "env").read_bytes()
    assert ex.resume_am2_first_install(session, transport)["state"] == "committed"
    assert ex.resume_am2_first_install(session, transport, action="install", confirm=True)["state"] == "committed"
    assert (transport.root / "env").read_bytes() == before


def test_other_active_slot_uses_other_inactive_volume(setup_install):
    inputs, transport, session = setup_install
    _put(transport.root, "proc/cmdline", b"ubi.mtd=8 root=ubi0:rootfs\n")
    _put(transport.root, "env", b"firmware=2\nupgrade_stage=0\nfirst_boot=no\nminer_hwid=fixture123\nnandboot=run vendor_boot\n")
    result = ex.execute_am2_first_install(inputs, transport, session, confirm=True)
    assert result["receipt"]["active_mtd"] == "8"
    assert result["receipt"]["inactive_mtd"] == "7"
    assert (transport.root / "flash/fpga1").is_file()
    assert b"dcent_native_slot=1\n" in (transport.root / "env").read_bytes()


@pytest.mark.parametrize("nandboot", ["", "run nandboot_init", "run dcent_nandboot"])
def test_uninitialized_or_nested_boot_policy_refuses_before_staging(setup_install, nandboot):
    inputs, transport, session = setup_install
    env = transport.root / "env"
    env.write_bytes(env.read_bytes().replace(b"nandboot=run vendor_boot", f"nandboot={nandboot}".encode()))
    with pytest.raises(ValueError, match="initialized original vendor"):
        ex.execute_am2_first_install(inputs, transport, session, confirm=True)
    assert not (transport.root / "transaction").exists()
    assert transport.mutations == []
    assert b"firmware=1\n" in (transport.root / "env").read_bytes()


def test_malformed_config_is_rejected_before_contact(setup_install):
    inputs, transport, session = setup_install
    inputs.config.write_bytes(b"[mining\ninvalid toml")
    with pytest.raises(ValueError):
        ex.execute_am2_first_install(inputs, transport, session, confirm=True)
    assert transport.opens == 0
