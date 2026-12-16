"""S37 device-boundary trace checks (the guest runner produces the syscalls)."""
import json
import subprocess
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path

import pytest
from .test_b4_update_evidence import RECORDS

spec = spec_from_file_location("b4_first_drive", RECORDS / "runner/first_drive.py")
reader = module_from_spec(spec)
spec.loader.exec_module(reader)
validate_first_drive = reader.validate_first_drive


def test_shell_boot_recipes_by_exact_artifact_target():
    project = Path(__file__).resolve().parents[2] / "dcentos"
    contract = json.loads((project / "contracts/hardware/amlogic-gpio437.json").read_bytes())
    known = {row["board_target"] for row in contract["profiles"]}
    assert "am3-t21" in known
    assert next(row["hashboard_names"] for row in contract["profiles"] if row["board_target"] == "am3-t21") == [
        "BHB68701", "BHB68703"]
    card_only = {"am3-s19jpro-nopic-bhb42603", "am3-s19jpro-nopic-bhb42631",
                 "am3-s19jpro-nopic-bhb42651", "am3-s19jpro-plus-nopic"}
    assert card_only.isdisjoint(known)
    for overlay in ("amlogic", "common"):
        helper = project / f"br2_external_dcentos/board/{overlay}/rootfs-overlay/usr/share/dcentos/amlogic-gpio437.sh"
        for target in sorted(known | card_only | {"unknown-b4"}):
            result = subprocess.run(["/bin/sh", "-c", '. "$1" && dcent_gpio437_drive_levels "$2"',
                                     "b4", helper, target], text=True, capture_output=True, check=False)
            if target in known:
                assert (result.returncode, result.stdout) == (0, "0 1 high\n"), (overlay, target)
            else:
                assert (result.returncode, result.stdout) == (2, ""), (overlay, target)


def test_packaged_s37_first_drive_and_capability():
    # Reader control, independent of the orchestrator's service run.
    sample = {"driven_raw_levels": [1, 1], "gpio437_writes": [["direction", "in", True], ["active_low", "0", True],
                                 ["direction", "high", True], ["value", "1", True]],
              "initial_on_raw": 0, "initial_active_low": 1, "rc": 0,
              "boot_safe_receipt": True, "failed_direction_readback": False}
    validate_first_drive(sample, 1, capable=True)
    with pytest.raises(ValueError):
        validate_first_drive(sample | {"gpio437_writes": [["direction", "low", True], *sample["gpio437_writes"]]}, 1, capable=True)
    veto = {"sysfs_mutation_attempts": [], "rc": 1, "boot_safe_receipt": False, "gpio437_writes": [], "stderr": "unsealed Amlogic identity"}
    validate_first_drive(veto, 1, capable=False)
    with pytest.raises(ValueError):
        validate_first_drive(veto | {"gpio437_writes": [["direction", "high", True]]}, 1, capable=False)
    with pytest.raises(ValueError):
        validate_first_drive(veto | {"sysfs_mutation_attempts": ["openat gpio445/value O_WRONLY = -1"]}, 1, capable=False)
    with pytest.raises(ValueError):
        validate_first_drive(sample | {"driven_raw_levels": [0, 1]}, 1, capable=True)
    rejected = {**sample, "failed_direction_readback": True, "rc": 1, "boot_safe_receipt": False,
                "gpio437_writes": sample["gpio437_writes"][:-1], "driven_raw_levels": [1]}
    validate_first_drive(rejected, 1, capable=True)
    with pytest.raises(ValueError):
        validate_first_drive(rejected | {"boot_safe_receipt": True}, 1, capable=True)


def test_incomplete_boot_identity_and_unknown_target():
    unknown = {"gpio437_writes": [], "driven_raw_levels": [], "sysfs_mutation_attempts": [],
               "rc": 1, "boot_safe_receipt": False}
    reader.validate_undriven(unknown, known=False)
    incomplete = unknown | {"rc": 0, "boot_safe_receipt": True,
                            "gpio437_writes": [["direction", "in", True], ["active_low", "0", True]]}
    reader.validate_undriven(incomplete, known=True)
    for invalid in (incomplete | {"driven_raw_levels": [1]}, incomplete | {"gpio437_writes": []}):
        with pytest.raises(ValueError):
            reader.validate_undriven(invalid, known=True)
    with pytest.raises(ValueError):
        reader.validate_undriven(unknown | {"sysfs_mutation_attempts": ['write(2</sys/class/gpio/export>, "437\\n", 4) = -1']},
                                 known=False)
