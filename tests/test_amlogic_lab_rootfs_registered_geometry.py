"""Exercise the lab writer's actual guard with modeled reads and flash markers."""
from pathlib import Path
import shlex
import shutil
import subprocess

import pytest

REPO = Path(__file__).resolve().parents[3]
SCRIPT = REPO / "projects/dcentos/scripts/amlogic_lab_rootfs.sh"
LIBRARY = REPO / "projects/dcentos/scripts/lib/am3_geometry.sh"
SIX = """dev: size erasesize name
mtd0: 00200000 00020000 "bootloader"
mtd1: 00800000 00020000 "tpl"
mtd2: 03200000 00020000 "stock_system"
mtd3: 00500000 00020000 "stock_config"
mtd4: 02000000 00020000 "overlay"
mtd5: 09900000 00020000 "system"
"""


def function_source(path, name):
    text = path.read_text(encoding="utf-8")
    prefix = name + "() {\n"
    assert text.count(prefix) == 1
    body = text.split(prefix, 1)[1].split("\n}\n", 1)[0]
    return prefix + body + "\n}\n"


def run_guard(tmp_path, *, proc_mtd=SIX, sysfs=None, overrides=None):
    executable = shutil.which("bash")
    assert executable, "bash is required for the modeled actual guard"
    proc = tmp_path / "proc_mtd.txt"
    proc.write_text(proc_mtd, encoding="utf-8")
    values = {"name": "system", "size": "160432128", "erasesize": "131072"}
    values.update(sysfs or {})
    parameters = {"ROOTFS_MTD": "/dev/mtd5", "ROOTFS_OFFSET_HEX": "0x05100000",
                  "ROOTFS_WINDOW_HEX": "0x02800000", "ROOTFS_OFFSET_DEC": "84934656",
                  "ROOTFS_WINDOW_DEC": "41943040", "ROOTFS_ERASE_COUNT": "320",
                  "ROOTFS_ERASESIZE_EXPECTED": "131072"}
    parameters.update(overrides or {})
    parts = [f"{key}={shlex.quote(value)}" for key, value in parameters.items()]
    parts += [function_source(LIBRARY, "dcent_am3_require_exact_s19k_mtd_map_file"),
              function_source(SCRIPT, "rootfs_write_guard_command"),
              "cat() { case \"$1\" in"]
    parts += [f"/sys/class/mtd/mtd5/{key}) printf '%s\\n' {shlex.quote(value)} ;;"
              for key, value in values.items()]
    parts += ["*) return 1 ;; esac; }", "flash_erase() { echo ERASE; }",
              "nandwrite() { echo WRITE; }",
              "dcent_fixture_guard=$(rootfs_write_guard_command) || exit 1",
              # Redirect the validator itself, including its readability check.
              "dcent_fixture_validator=" + shlex.quote("dcent_am3_require_exact_s19k_mtd_map_file /proc/mtd"),
              "dcent_fixture_replacement=" + shlex.quote(
                  "dcent_am3_require_exact_s19k_mtd_map_file " + shlex.quote(str(proc))),
              'dcent_fixture_guard=${dcent_fixture_guard/"$dcent_fixture_validator"/"$dcent_fixture_replacement"}',
              # /dev/null is a harmless real character node for that one test.
              "dcent_fixture_guard=${dcent_fixture_guard//\"[ -c /dev/mtd5 ]\"/\"[ -c /dev/null ]\"}",
              'eval "$dcent_fixture_guard" && flash_erase && nandwrite']
    return subprocess.run([executable, "-s"], input="\n".join(parts) + "\n", text=True,
                          capture_output=True, timeout=15, check=False)


@pytest.mark.skipif(not SCRIPT.is_file(), reason="DCENT_OS source scripts absent")
def test_registered_six_partition_map_keeps_write_and_recovery_available(tmp_path):
    result = run_guard(tmp_path)
    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines() == ["ERASE", "WRITE"]


@pytest.mark.skipif(not SCRIPT.is_file(), reason="DCENT_OS source scripts absent")
@pytest.mark.parametrize("proc_mtd", [
    SIX.replace('"system"', '"foreign"'),
    SIX.replace("09900000", "09a00000"),
    SIX.replace("00020000", "00040000"),
    "\n".join(SIX.splitlines()[:-1]) + "\n",
    SIX + 'mtd6: 00020000 00020000 "extra"\n',
])
def test_changed_or_missing_partition_map_cannot_reach_flash_markers(tmp_path, proc_mtd):
    result = run_guard(tmp_path, proc_mtd=proc_mtd)
    assert result.returncode != 0
    assert "ERASE" not in result.stdout and "WRITE" not in result.stdout


@pytest.mark.skipif(not SCRIPT.is_file(), reason="DCENT_OS source scripts absent")
@pytest.mark.parametrize("sysfs", [{"name": "config"}, {"size": "161480704"},
                                  {"erasesize": "65536"}])
def test_live_node_must_still_match_registered_partition(tmp_path, sysfs):
    result = run_guard(tmp_path, sysfs=sysfs)
    assert result.returncode != 0
    assert "ERASE" not in result.stdout and "WRITE" not in result.stdout


@pytest.mark.skipif(not SCRIPT.is_file(), reason="DCENT_OS source scripts absent")
@pytest.mark.parametrize("overrides", [
    {"ROOTFS_MTD": "/dev/mtd4"}, {"ROOTFS_OFFSET_DEC": "0"},
    # DEC remains correct in both cases; reject the actual wrong HEX argument.
    {"ROOTFS_OFFSET_HEX": "0x05100000+0"},
    {"ROOTFS_WINDOW_HEX": "0x02800000+0"},
    {"ROOTFS_WINDOW_DEC": "83886080"}, {"ROOTFS_ERASE_COUNT": "640"},
    {"ROOTFS_ERASESIZE_EXPECTED": "65536"},
])
def test_validated_node_and_window_are_the_ones_passed_to_flash(tmp_path, overrides):
    result = run_guard(tmp_path, overrides=overrides)
    assert result.returncode != 0
    assert "ERASE" not in result.stdout and "WRITE" not in result.stdout


@pytest.mark.skipif(not SCRIPT.is_file(), reason="DCENT_OS source scripts absent")
def test_write_and_restore_recheck_in_the_same_target_command():
    text = SCRIPT.read_text(encoding="utf-8")
    assert 'write_guard=$(rootfs_write_guard_command) || exit 1' in function_source(
        SCRIPT, "validate_target_rootfs_geometry")
    for arm, remote in [("write", "dcentos_candidate.uimage"),
                        ("restore", "amlogic_restore.uimage")]:
        body = text.split("    " + arm + ")", 1)[1].split("        ;;", 1)[0]
        expected = ('ROOTFS_WRITE_GUARD=$(rootfs_write_guard_command) || exit 1\n'
                    '        ssh $SSH_OPTS "root@$MINER_IP" "$ROOTFS_WRITE_GUARD\n'
                    'flash_erase $ROOTFS_MTD $ROOTFS_OFFSET_HEX $ROOTFS_ERASE_COUNT && '
                    'nandwrite -p -s $ROOTFS_OFFSET_HEX $ROOTFS_MTD /tmp/' + remote + '"')
        assert expected in body
