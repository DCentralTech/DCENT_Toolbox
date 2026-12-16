"""Read-only AML probe observations on an ordinary modeled target filesystem."""
import asyncio
from pathlib import Path
import shlex
import shutil
import subprocess

import pytest

from dcent_toolbox.core.miner import Miner
from dcent_toolbox.unlocks import firmware_backup as fb


@pytest.mark.parametrize("missing_mtd5", [False, True])
def test_probe_keeps_all_available_geometry_and_chip_observations(
    monkeypatch, tmp_path, missing_mtd5
):
    target = tmp_path / "modeled-target"
    target.mkdir()
    sysfs = target / "mtd"
    sysfs.mkdir()
    nodes = {"mtd0": {"name": "bootloader", "size": "2097152", "erasesize": "131072",
                       "writesize": "2048", "oobsize": "64"},
             "mtd6": {"name": "nvdata", "size": "1048576", "erasesize": "131072",
                       "writesize": "2048", "oobsize": "64"}}
    if not missing_mtd5:
        nodes["mtd5"] = {"name": "config", "size": "5242880", "erasesize": "131072"}
    for name, attributes in nodes.items():
        directory = sysfs / name
        directory.mkdir()
        for attribute, value in attributes.items():
            (directory / attribute).write_text(value + "\n", encoding="utf-8")
    device = sysfs / "mtd0/device"
    device.mkdir()
    (device / "manufacturer").write_text("Winbond\n", encoding="utf-8")
    (device / "model").write_text("W29N01HV\n", encoding="utf-8")
    # mtdNro is not a distinct partition observation.
    decoy = sysfs / "mtd0ro"
    decoy.mkdir()
    (decoy / "name").write_text("not-a-partition\n", encoding="utf-8")
    proc = target / "proc_mtd"
    proc.write_text('dev: size erasesize name\n' + ''.join(
        f'{name}: {int(values["size"]):08x} {int(values["erasesize"]):08x} "{values["name"]}"\n'
        for name, values in sorted(nodes.items())), encoding="utf-8")
    model = target / "model"
    model.write_text("AML observation fixture\n", encoding="utf-8")
    bos = target / "bos_version"
    bos.write_text("fixture\n", encoding="utf-8")
    runtime = target / "runtime.log"
    runtime.write_text("", encoding="utf-8")
    commands = []

    async def auth(*args, **kwargs):
        return "root", "fixture"

    async def forbidden_transport(*args, **kwargs):
        pytest.fail("read-only probe must not upload or download target files")

    async def command(ip, user, password, cmd, **kwargs):
        commands.append(cmd)
        assert not any(word in cmd for word in ("flash_erase", "nandwrite", "ubiformat", "ubimkvol"))
        # Substitute only read paths; Bash executes the actual probe loop.
        replacements = {"/sys/class/mtd/": shlex.quote(str(sysfs)) + "/",
                        "/proc/mtd": shlex.quote(str(proc)),
                        "/proc/device-tree/model": shlex.quote(str(model)),
                        "/etc/bos_version": shlex.quote(str(bos)),
                        "/tmp/dcentrald.log": shlex.quote(str(runtime))}
        for original, fixture in replacements.items():
            cmd = cmd.replace(original, fixture)
        executable = shutil.which("bash")
        assert executable, "bash required for the modeled read-only probe"
        prelude = "uname() { echo fixture-linux; }\ndmesg() { echo 'nand: Winbond W29N01HV fixture, ECC 8'; }\n"
        result = subprocess.run([executable, "-s"], input=prelude + cmd + "\n", text=True,
                                capture_output=True, timeout=15, check=False)
        assert result.returncode == 0, result.stderr
        return result.stdout

    monkeypatch.setattr(fb, "_resolve_ssh_auth", auth)
    monkeypatch.setattr(fb, "ssh_command", command)
    monkeypatch.setattr(fb, "ssh_upload", forbidden_transport)
    monkeypatch.setattr(fb, "ssh_download", forbidden_transport)
    output = tmp_path / "probe"
    result = asyncio.run(fb.probe_amlogic_rootfs_window(
        Miner(ip="192.0.2.42", model="Antminer S19 XP"), output))
    assert result is not None and set(result) == {"probe_path"}
    observed = Path(result["probe_path"]).read_text(encoding="utf-8")
    for name, attributes in nodes.items():
        for attribute, value in attributes.items():
            assert f"{sysfs}/{name}/{attribute}={value}\n" in observed
    assert f"{sysfs}/mtd0/device/manufacturer=Winbond\n" in observed
    assert f"{sysfs}/mtd0/device/model=W29N01HV\n" in observed
    assert "nand: Winbond W29N01HV fixture, ECC 8" in observed
    assert "not-a-partition" not in observed
    assert f"{sysfs}/mtd6/offset=" not in observed  # absent values stay absent
    if missing_mtd5:
        assert f"{sysfs}/mtd5/" not in observed
    assert len(commands) == 1
