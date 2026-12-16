"""Match the old batch ABI without normalizing source values.

The exact ARM writer's ordinary-file controls prove its1024-byte fgets buffer,
empty deletion, leading blank trimming, and preserved trailing whitespace.
These tests execute the host author and actual shell preflight/merge gates.
No device or env writer is invoked by the tests.
"""
import shutil
import subprocess

import pytest

from dcent_toolbox.core.s9_env_commit import build_preflight
from dcent_toolbox.core.uboot_env import build_uboot_env


SHELLS = [["/bin/sh"]] + ([[shutil.which("busybox"), "ash"]] if shutil.which("busybox") else [])


def functions():
    code = build_preflight({"x": "source"}, {"x": "final"})
    return code[code.index("env_valid_records()"):
                code.index('env_read_snapshot "$ENV_TXN/before.txt"')]


@pytest.mark.parametrize("value,valid", [("R" * 1020, True), ("R" * 1021, False),
    ("é" * 510, True), ("é" * 511, False), ("", False), (" value", False),
    ("\tvalue", False), ("value ", True), ("value\t", True)])
@pytest.mark.parametrize("shell", SHELLS)
def test_host_and_shell_agree_on_byte_exact_writer_representation(tmp_path, shell, value, valid):
    if valid:
        build_preflight({"x": value}, {"x": value})
    else:
        with pytest.raises(ValueError):
            build_preflight({"x": value}, {"x": value})
    path = tmp_path / "source.txt"
    path.write_text("x=" + value + "\n")
    result = subprocess.run(shell + ["-c", "export LC_ALL=C\n" + functions() +
                            f"env_valid_records '{path}' && env_writer_records '{path}'\n"],
                            text=True, capture_output=True, timeout=5)
    assert (result.returncode == 0) == valid


@pytest.mark.parametrize("extra_byte", [0, 1])
@pytest.mark.parametrize("shell", SHELLS)
def test_full_merged_inventory_accounts_for_header_and_double_nul(tmp_path, shell, extra_byte):
    #130 complete1006-byte records plus a286-byte final record land exactly
    #at131066 text bytes, leaving five header bytes and one extra NUL.
    before = {f"k{i:03}": "R" * 1000 for i in range(130)}
    desired = {"k130": "F" * (280 + extra_byte)}
    all_values = dict(before, **desired)
    if extra_byte:
        with pytest.raises(ValueError):
            build_uboot_env(all_values, header_size=5)
    else:
        assert len(build_uboot_env(all_values, header_size=5)) == 131072
    (tmp_path / "before.txt").write_text("".join(f"{k}={v}\n" for k,v in sorted(before.items())))
    (tmp_path / "desired.txt").write_text("".join(f"{k}={v}\n" for k,v in desired.items()))
    code = build_preflight({"x": "source"}, {"x": "final"})
    merge = code[code.index("# Replace desired keys"):]
    setup = f"set -eu\nexport LC_ALL=C\nENV_TXN='{tmp_path}'\nerror() {{ echo \"$*\" >&2; exit 1; }}\n"
    result = subprocess.run(shell + ["-c", setup + functions() + merge],
                            text=True, capture_output=True, timeout=5)
    assert (result.returncode == 0) == (not extra_byte), result.stderr
    if extra_byte:
        assert "five-byte-header capacity" in result.stderr
