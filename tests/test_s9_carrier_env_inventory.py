"""Require complete known inventories for each independently captured bank.

Actual CRC/physical offsets/flags and old ARM FD4 decode have separate guest
proofs. This executes the production final-inventory join on ordinary files,
including operator keys outside the authored boot-script subset.
"""
import shutil
import subprocess

import pytest

from dcent_toolbox.core.s9_env_commit import build_preflight


SHELLS = [["/bin/sh"]] + ([[shutil.which("busybox"), "ash"]] if shutil.which("busybox") else [])


def inventory(values):
    return "".join(f"{key}={value}\n" for key,value in sorted(values.items()))


@pytest.mark.parametrize("shell", SHELLS)
@pytest.mark.parametrize("mode", ["known-old-new", "both-final", "lost-unknown", "changed-unknown",
                                 "crossed-old-banks", "selected-old", "no-final-bank"])
def test_final_pair_requires_exact_known_physical_inventories(tmp_path, shell, mode):
    old_a = {"bootcmd": "TEST raw carrier", "operator_unknown": "old calibration = A"}
    old_b = dict(old_a, operator_unknown="latest calibration = B")
    final = dict(old_b, bootcmd="TEST named rescue", firmware="1")
    a, b, selected = dict(old_a), dict(final), dict(final)
    if mode == "both-final":
        a = dict(final)
    elif mode == "lost-unknown":
        b.pop("operator_unknown")
    elif mode == "changed-unknown":
        a["operator_unknown"] = "unobserved calibration = C"
    elif mode == "crossed-old-banks":
        a = dict(old_b)
    elif mode == "selected-old":
        selected = dict(old_a)
    elif mode == "no-final-bank":
        b = dict(old_b)
    for leaf, values in (("source.a.txt", old_a), ("source.b.txt", old_b),
                         ("expected.txt", final), ("after.a.txt", a),
                         ("after.b.txt", b), ("after.selected.txt", selected)):
        (tmp_path / leaf).write_text(inventory(values))
    authored = build_preflight(old_b, final)
    definitions = authored[authored.index("env_valid_records()"):
                           authored.index('env_read_snapshot "$ENV_TXN/before.txt"')]
    result = subprocess.run(shell + ["-c", f"ENV_TXN='{tmp_path}'\n" + definitions +
                                    "env_pair_known_final after\n"],
                            capture_output=True, text=True, timeout=5)
    assert (result.returncode == 0) == (mode in {"known-old-new", "both-final"}), result.stderr
