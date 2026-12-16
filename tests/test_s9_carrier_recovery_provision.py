"""Execute authored recovery ordering/readback with explicit ordinary-file I/O.

Only device metadata and NAND command I/O are adapted. Actual held tools on
virtual NAND separately prove that ABI, erase extent and bad-block behavior.
These controls execute the actual shell digest, byte count, padding and exit
gates and cannot open a host device: every adapted command copies named files
inside its pytest directory after checking the exact production argv.
"""
from pathlib import Path
import hashlib
import shutil
import subprocess
import tarfile

import pytest

from dcent_toolbox.core import s9_carrier_recovery as recovery


SHELLS = [["/bin/sh"]] + ([[shutil.which("busybox"), "ash"]] if shutil.which("busybox") else [])


@pytest.fixture(scope="module")
def donor():
    archive = Path(__file__).resolve().parents[1] / "packages/braiins-os_am1-s9_ssh_22.08.1-plus.tar.gz"
    if not archive.is_file():
        pytest.skip("held donor required for exact pinned NAND-byte controls")
    values = {}
    with tarfile.open(archive) as source:
        for member in source.getmembers():
            if member.name.endswith(("/fit.itb", "/system.bit.gz")):
                data = source.extractfile(member).read()
                values[Path(member.name).name] = data + b"\xff" * (-len(data) % 2048)
    assert hashlib.sha256(values["fit.itb"]).hexdigest() == recovery.FIT_PADDED_SHA256
    assert hashlib.sha256(values["system.bit.gz"]).hexdigest() == recovery.FPGA_PADDED_SHA256
    return values


def execute(root, donor, shell, mode):
    for leaf, data in (("source", donor["fit.itb"]), ("fpga", donor["system.bit.gz"]),
                       ("erased", b"\xff" * recovery.FIT_PADDED_BYTES)):
        (root / leaf).write_bytes(data)
    (root / "destination").write_bytes(donor["fit.itb"] if mode == "already-valid" else b"\xff" * recovery.FIT_PADDED_BYTES)
    if mode in {"bad-source", "bad-padding", "bad-fpga"}:
        leaf = "fpga" if mode == "bad-fpga" else "source"
        data = bytearray((root / leaf).read_bytes())
        data[-1 if mode == "bad-padding" else 0] ^= 1
        (root / leaf).write_bytes(data)
    setup = f'''set -eu
umask 077
STAGING='{root}'
QA_MODE='{mode}'
QA_EVENTS='{root}/events'
stage() {{ :; }}
sync() {{ :; }}
progress() {{ :; }}
error() {{ printf '%s\\n' "$*" >&2; exit 1; }}
carrier_arm_nand() {{ echo armed >> "$QA_EVENTS"; }}
nanddump() {{
    [ "$#" = 9 ] && [ "$1:$2:$3:$5:$7" = '--omitoob:--bb=skipbad:--length:--start:--file' ] || exit 91
    case "$9:$6:$4" in
        /dev/mtd2:0:165888) cp '{root}/fpga' "$8";;
        /dev/mtd8:0x3300000:5890048) cp '{root}/source' "$8";;
        /dev/mtd6:0:5890048) cp '{root}/destination' "$8";;
        *) exit 92;;
    esac
    [ "$QA_MODE" != dump-failed-after-complete ] || return 7
}}
mtd() {{
    [ "$#:$1:$2" = '2:erase:/dev/mtd6' ] || exit 93
    echo erase >> "$QA_EVENTS"
    [ "$QA_MODE" != erase-failed ] || return 7
    cp '{root}/erased' '{root}/destination'
}}
nandwrite() {{
    [ "$#:$1:$2:$3" = '3:-p:/dev/mtd6:{root}/recovery-transaction/readback' ] || exit 94
    echo write >> "$QA_EVENTS"
    cp "$3" '{root}/destination'
    [ "$QA_MODE" != write-failed-after-complete ] || return 7
    if [ "$QA_MODE" = corrupt-destination ]; then printf X > '{root}/destination'; fi
}}
'''
    prefix, tail = recovery.PREFLIGHT.rsplit("recovery_device 6\nrecovery_device 7\n", 1)
    # Kernel/sysfs/rdev authority is a separate actual-VM proof, not an
    # ordinary-file claim. Retain all authored NAND/readback/ordering logic.
    metadata = '''recovery_device() { printf 'identity:%s\\n' "$1" >> "$QA_EVENTS"; }
'''
    source = setup + prefix + metadata + "recovery_device 6\nrecovery_device 7\n" + tail + recovery.PROVISION
    # This test host may have unrelated real UBI sysfs. Its admission is
    # explicitly outside this pure command/readback seam.
    source = source.replace('[ ! -e /sys/class/ubi/ubi0 ]', '[ 1 = 1 ]')
    result = subprocess.run(shell + ["-c", source], capture_output=True, text=True, timeout=15)
    events = (root / "events").read_text().splitlines()
    return result, events


@pytest.mark.parametrize("shell", SHELLS)
def test_valid_source_is_armed_copied_and_exact_readback_precedes_ready(tmp_path, donor, shell):
    result, events = execute(tmp_path, donor, shell, "blank")
    assert result.returncode == 0, result.stderr
    assert events.index("armed") < events.index("erase") < events.index("write")
    assert (tmp_path / "source").read_bytes() == donor["fit.itb"]
    assert (tmp_path / "destination").read_bytes() == donor["fit.itb"]
    assert "label=recovery bytes=5888772" in result.stdout


@pytest.mark.parametrize("shell", SHELLS)
def test_exact_existing_destination_never_erases_or_rewrites(tmp_path, donor, shell):
    result, events = execute(tmp_path, donor, shell, "already-valid")
    assert result.returncode == 0, result.stderr
    assert "erase" not in events and "write" not in events
    assert "label=recovery bytes=5888772" in result.stdout


@pytest.mark.parametrize("mode", ["bad-source", "bad-padding", "bad-fpga", "dump-failed-after-complete"])
@pytest.mark.parametrize("shell", SHELLS)
def test_unproved_source_or_failed_complete_dump_never_arms_or_erases(tmp_path, donor, shell, mode):
    result, events = execute(tmp_path, donor, shell, mode)
    assert result.returncode != 0
    assert "armed" not in events and "erase" not in events and "write" not in events
    assert "label=recovery" not in result.stdout


@pytest.mark.parametrize("mode", ["erase-failed", "write-failed-after-complete", "corrupt-destination"])
@pytest.mark.parametrize("shell", SHELLS)
def test_failed_mutation_or_bad_readback_never_grants_env_or_target_format(tmp_path, donor, shell, mode):
    result, events = execute(tmp_path, donor, shell, mode)
    assert result.returncode != 0
    assert "armed" in events and "erase" in events
    assert "label=recovery" not in result.stdout
    assert (tmp_path / "source").read_bytes() == donor["fit.itb"]
