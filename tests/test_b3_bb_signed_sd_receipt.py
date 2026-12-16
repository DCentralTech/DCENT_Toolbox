"""Pre-F controls for resident-SD command-line evidence, independent of RG-15 and RG-16."""
import hashlib
import importlib.util
import re
from pathlib import Path

import pytest

from dcent_toolbox.core.am3_bb_sd_authoring import uenv as recovery_uenv


SCRIPTS = Path(__file__).resolve().parents[2] / "dcentos" / "scripts"
SPEC = importlib.util.spec_from_file_location("bb_args", SCRIPTS / "inspect_bb_resident_bootargs.py")
BB_ARGS = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BB_ARGS)


def lab_uenv():
    # The shell's single-quoted heredoc emits exactly these bytes to FAT.
    recipe = (SCRIPTS / "build_am3_bb_sd_resident_uboot_image.sh").read_bytes()
    before, marker, remainder = recipe.partition(b"""cat > "$UENV_TMP" <<'EOF'\n""")
    assert marker and before
    body, end, _ = remainder.partition(b"\nEOF\n")
    assert end
    # Reproduce F7 as a one-field mutation even after the lab recipe itself
    # adopts a bounded panic timeout.
    body, count = re.subn(rb"(?<!\S)panic=[^\s]+", b"panic=0", body)
    assert count == 1
    return body + b"\n"


def observed_args(data):
    return next(line.split(b"=", 1)[1] for line in data.splitlines()
                if line.startswith(b"bootargs=")) + b"\n"


def test_f7_mutation_refuses_even_when_observed_cmdline_matches():
    data = lab_uenv()
    with pytest.raises(ValueError, match="panic timeout"):
        BB_ARGS.compare_bootargs(data, observed_args(data), 5)


def test_authored_bootargs_and_guest_observation_agree_on_bounded_timeout():
    data = lab_uenv().replace(b"panic=0", b"panic=5")
    result = BB_ARGS.compare_bootargs(data, observed_args(data), 5)
    assert result["panic_seconds"] == 5
    assert result["files"] == ["uImage", "devicetree.dtb", "uramdisk.image.gz"]


@pytest.mark.parametrize(("old", "new", "error"), [
    (b"panic=0", b"panic=0 panic=5", "panic timeout"),
    (b"panic=0", b"", "panic timeout"),
    (b"panic=0", b"-- panic=5", "panic timeout"),
    (b"mmcpart=1", b"mmcpart=2", "launch grammar"),
    (b"run loaduimage loadfdt", b"run loaduimage substitute", "launch grammar"),
    (b"bootinitramfs=bootm", b"bootinitramfs=setenv bootargs panic=5; bootm", "launch grammar"),
    (b"loadaddr=0x80200000", b"loadaddr=0x80200000;reset", "load address"),
    (b"bootfile=uImage", b"bootfile=uImage;reset", "payload filename"),
])
def test_mutated_effective_uenv_refuses(old, new, error):
    data = lab_uenv()
    assert old in data
    changed = data.replace(old, new)
    with pytest.raises(ValueError, match=error):
        BB_ARGS.compare_bootargs(changed, observed_args(changed), 5)


def test_another_boot_cannot_supply_a_different_observed_cmdline():
    data = lab_uenv().replace(b"panic=0", b"panic=5")
    with pytest.raises(ValueError, match="guest cmdline differs"):
        BB_ARGS.compare_bootargs(data, observed_args(lab_uenv()), 5)


def test_recovery_only_ramdisk_uenv_cannot_supply_mining_boot_evidence():
    # First-party member extracted from FAT mmc0:1 of the 1 GiB development
    # card b002ee1934ab8489…; B3-03/bootargs.json binds the complete disk.
    data = (
        b'bootenv=uEnv.txt\n'
        b'uenvcmd=setenv bootargs console=ttyS0,115200n8 root=/dev/ram0 rw rdinit=/init panic=0; mmc dev 0 && '
        b'mmc rescan && '
        b'fatload mmc 0:1 0x80200000 dcent-recovery/uImage && '
        b'fatload mmc 0:1 0x84000000 dcent-recovery/devicetree.dtb && '
        b'fatload mmc 0:1 0x85000000 dcent-recovery/uramdisk.image.gz && '
        b'bootm 0x80200000 0x85000000 0x84000000\n'
    )
    assert len(data) == 345
    assert hashlib.sha256(data).hexdigest() == "79c0a262e032106ec678625098e5fc05da0451ca8cdf4f40dfd02a115fb63e52"
    assert b"rdinit=/init panic=0" in data
    for recovery in [data, recovery_uenv("ttyS0")]:
        assert b"dcent-recovery/uramdisk.image.gz" in recovery
        with pytest.raises(ValueError, match="launch grammar"):
            BB_ARGS.compare_bootargs(recovery, b"rdinit=/init panic=0", 5)
