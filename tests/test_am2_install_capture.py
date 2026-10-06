# SPDX-License-Identifier: GPL-3.0-only
"""Exact controller/configured-SKU detection; no ASIC census is fabricated."""
import pytest

from dcent_toolbox.core import am2_install_capture as capture
from dcent_toolbox.core.am2_first_install_executor import EXPECTED_PARTITIONS, FW_ENV_CONFIG, Am2FirstInstallError


class Source:
    target_host = "192.0.2.10"
    def __init__(self):
        self.files = {
            "/proc/device-tree/model": b"Antminer X19 Miner Control Board\x00",
            "/proc/device-tree/compatible": b"xlnx,zynq-7000\x00",
            "/sys/class/net/eth0/address": b"02:00:00:00:00:01\n",
            "/proc/sys/kernel/random/boot_id": b"12345678-1234-1234-1234-123456789abc\n",
            "/etc/os-release": b'ID=braiins\nVERSION_ID="fixture"\n',
            "/etc/bos_version": b"BraiinsOS fixture\n",
            "/etc/bosminer.toml": b'model="Antminer S19j Pro"\n',
            "/etc/fw_env.config": FW_ENV_CONFIG,
            "/proc/mtd": ("dev:    size   erasesize  name\n" + "".join(
                f'mtd{i}: {size:08x} 00020000 "{name}"\n' for i, (name, size) in enumerate(EXPECTED_PARTITIONS))).encode(),
        }
        self.commands = []

    def read_file(self, path, maximum=65536): return self.files[path]
    def run(self, command, timeout):
        self.commands.append(command)
        if command.startswith("if [ -e "):
            return 0, "present" if command.split()[3] in self.files else ""
        assert command == "fw_printenv -c /etc/fw_env.config"
        return 0, "miner_hwid=fixture123\nfirmware=1\nnandboot=run original\n"


def test_exact_source_tuple_and_route_use_no_bus_probe_or_mutation():
    source = Source()
    value = capture.observe_install_source(source, "am2-s19jpro-zynq")
    assert value["source_layout"] == "braiins-dual-ubi-mtd7-mtd8"
    assert value["identity_scope"] == "controller_and_vendor_configured_sku"
    assert value["environment"]["firmware"] == "1"
    assert all("i2c" not in command and "bosminer model" not in command and "fw_setenv" not in command for command in source.commands)


@pytest.mark.parametrize("path,value", [
    ("/proc/device-tree/model", b"Antminer S17 Miner Control Board\x00"),
    ("/proc/device-tree/compatible", b"xlnx,zynq-7000\x00foreign\x00"),
    ("/sys/class/net/eth0/address", b"00:00:00:00:00:00\n"),
    ("/sys/class/net/eth0/address", b"01:00:00:00:00:01\n"),
    ("/etc/bosminer.toml", b'model="Antminer S19 Pro"\n'),
    ("/etc/bosminer.toml", b'model="Antminer S19j Pro Hydro"\n'),
    ("/etc/bosminer.toml", b'model="Antminer S19j Pro"\nmodel="Antminer S19j Pro"\n'),
    ("/proc/sys/kernel/random/boot_id", b"missing"),
    ("/config/luxminer.toml", b"# conflicting firmware\n"),
    ("/config/CONF_MINER_TYPE", b"Antminer S19 Pro\n"),
])
def test_conflicting_or_incomplete_source_cannot_select_a_capsule_route(path, value):
    source = Source(); source.files[path] = value
    with pytest.raises(ValueError): capture.observe_install_source(source, "am2-s19jpro-zynq")


def test_missing_sku_never_infers_target_from_common_control_board():
    source = Source(); source.files.pop("/etc/bosminer.toml")
    with pytest.raises(Am2FirstInstallError, match="configured SKU"):
        capture.observe_install_source(source, "am2-s19jpro-zynq")


def test_protected_unit_guard_is_bound_to_observed_mac_as_well_as_address():
    source = Source(); source.files["/sys/class/net/eth0/address"] = b"aa:bb:cc:dd:ee:ff\n"
    with pytest.raises(Am2FirstInstallError, match="protected lab unit"):
        capture.observe_install_source(source, "am2-s19jpro-zynq")
    assert capture.observe_install_source(source, "am2-s19jpro-zynq", confirm_non_fan_install=True)["mac"] == "aa:bb:cc:dd:ee:ff"


def test_retired_observed_unit_refuses_before_backup_or_vendor_tool_access(tmp_path, monkeypatch):
    import json
    from dcent_toolbox.preflight.retired import PRIVATE_RETIRED_MAC_REGISTRY_ENV
    registry = tmp_path / "retired.json"
    registry.write_text(json.dumps({"retired_macs": [{"mac": "02:00:00:00:00:01"}]}))
    monkeypatch.setenv(PRIVATE_RETIRED_MAC_REGISTRY_ENV, str(registry))
    source = Source()
    with pytest.raises(Am2FirstInstallError, match="retired unit"):
        capture.observe_install_source(source, "am2-s19jpro-zynq", confirm_non_fan_install=True)
    assert source.commands == []
    # A different listed unit never grants or revokes authority by IP alias.
    source.files["/sys/class/net/eth0/address"] = b"02:00:00:00:00:02\n"
    assert capture.observe_install_source(source, "am2-s19jpro-zynq")["mac"] == "02:00:00:00:00:02"


def test_unavailable_explicit_retirement_registry_refuses_source_admission(tmp_path, monkeypatch):
    from dcent_toolbox.preflight.retired import PRIVATE_RETIRED_MAC_REGISTRY_ENV
    monkeypatch.setenv(PRIVATE_RETIRED_MAC_REGISTRY_ENV, str(tmp_path / "missing.json"))
    source = Source()
    with pytest.raises(RuntimeError, match="registry not found"):
        capture.observe_install_source(source, "am2-s19jpro-zynq")
    assert source.commands == []


class NandSource(Source):
    """Exact-geometry inert NAND transport; reads are real local file bytes."""
    def __init__(self):
        super().__init__()
        import struct, zlib
        body = b"miner_hwid=fixture123\0firmware=1\0nandboot=run original\0\0"
        body += b"\xff" * (131072 - 5 - len(body))
        record = struct.pack("<I", zlib.crc32(body)) + b"\1" + body
        self.environment = record * 2 + b"\xff" * (262144)
        self.paths = {}
        self.fault = None
        self.readback = []

    def download_file(self, device, destination, size):
        index = int(device.removeprefix("/dev/mtd"))
        with destination.open("xb") as handle:
            if index == 4:
                handle.write(self.environment)
            else:
                handle.truncate(size)
        self.paths[device] = destination
        if self.fault == ("download", index):
            raise ConnectionError("inert wire interrupted after retained write")

    def run(self, command, timeout=600):
        if command.startswith("sha256sum "):
            import hashlib
            device = command.split()[1]
            self.readback.append(device)
            with self.paths[device].open("rb") as handle:
                observed = hashlib.sha256()
                for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                    observed.update(chunk)
                digest = observed.hexdigest()
            if self.fault == ("hash", int(device.removeprefix("/dev/mtd"))):
                digest = "0" * 64
            return 0, digest + "  " + device + "\n"
        return super().run(command, timeout)


@pytest.fixture(scope="module")
def complete_nand_capture(tmp_path_factory):
    source = NandSource()
    observed = capture.observe_install_source(source, "am2-s19jpro-zynq")
    directory = tmp_path_factory.mktemp("capture-owner") / "backup"
    manifest = capture.capture_dual_ubi_backup(source, directory, observed)
    return source, directory, observed, manifest


def test_exact_full_capture_second_pass_and_actual_restore_source(complete_nand_capture):
    from dcent_toolbox.core.stock_revert_transaction import load_stock_restore_source
    source, directory, observed, manifest = complete_nand_capture
    assert source.readback == [f"/dev/mtd{i}" for i in range(10)]
    assert manifest["readback_verified"] is True
    from dcent_toolbox.core.am2_first_install_executor import validate_recovery_inputs
    assert validate_recovery_inputs(directory, observed["board_target"], observed["mac"])
    assert manifest["total_size_bytes"] == sum(size for _, size in EXPECTED_PARTITIONS)
    destination = capture.stage_dual_ubi_restore_source(directory, observed, manifest)
    restored = load_stock_restore_source(destination)
    assert restored.family_key == "am2-dual-ubi-10mtd"
    assert restored.unit["board_target"] == "am2-s19j"
    assert restored.unit["mac"] == observed["mac"]
    assert restored.expected_stock_fingerprint == observed["firmware_fingerprint"]
    assert dict(restored.stock_env) == observed["environment"]
    assert set(restored.images) == {7, 8}
    for part in (7, 8):
        assert restored.images[part].logical_sha256() == manifest["partitions"][part]["sha256"]
    with pytest.raises(FileExistsError):
        capture.stage_dual_ubi_restore_source(directory, observed, manifest)


@pytest.mark.parametrize("part", range(10))
def test_each_failed_independent_readback_refuses(complete_nand_capture, part):
    source, directory, observed, manifest = complete_nand_capture
    source.fault = ("hash", part)
    try:
        with pytest.raises(Am2FirstInstallError, match="readback differs"):
            capture.verify_dual_ubi_backup(source, directory, observed, manifest)
    finally:
        source.fault = None


@pytest.mark.parametrize("part", [0, 4, 9])
def test_transport_loss_retains_partial_files_without_success_manifest(tmp_path, part):
    source = NandSource(); source.fault = ("download", part)
    observed = capture.observe_install_source(source, "am2-s19jpro-zynq")
    directory = tmp_path / "partial"
    with pytest.raises(ConnectionError):
        capture.capture_dual_ubi_backup(source, directory, observed)
    assert (directory / f"full_nand/mtd{part}.bin").exists()
    from dcent_toolbox.unlocks.firmware_backup import AM2_FULL_NAND_MANIFEST
    assert not (directory / AM2_FULL_NAND_MANIFEST).exists()
    assert not source.readback
    with pytest.raises(FileExistsError):
        capture.capture_dual_ubi_backup(source, directory, observed)


def test_final_boot_change_does_not_refresh_original_capture(complete_nand_capture):
    source, directory, observed, manifest = complete_nand_capture
    original = source.files["/proc/sys/kernel/random/boot_id"]
    source.files["/proc/sys/kernel/random/boot_id"] = b"22345678-1234-1234-1234-123456789abc"
    try:
        with pytest.raises(Am2FirstInstallError, match="boot/environment changed"):
            capture.verify_dual_ubi_backup(source, directory, observed, manifest)
    finally:
        source.files["/proc/sys/kernel/random/boot_id"] = original


def test_retained_partition_extra_link_is_refused(tmp_path):
    import os
    path = tmp_path / "nand"
    path.write_bytes(b"x" * 131072)
    os.link(path, tmp_path / "alias")
    with pytest.raises(Am2FirstInstallError, match="identity/size"):
        capture.retained_partition(path, 131072)
