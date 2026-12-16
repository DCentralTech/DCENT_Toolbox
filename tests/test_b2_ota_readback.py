"""Observe pre-flip writer verification using ordinary files with synthetic payloads."""
import hashlib
import re
import subprocess
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[2] / "dcentos"
BOARD = ROOT / "br2_external_dcentos/board/zynq"
SELECTORS = ("am2-s19jpro", "am2-s19pro", "am2-s17pro", "am2-s17plus", "am2-t17", "am2-t17plus")


def shell_function(source, name):
    match = re.search(rf"^{name}\(\)\s*\{{.*?^\}}$", source, re.M | re.S)
    assert match is not None, name
    return match.group()


@pytest.mark.parametrize("selector", SELECTORS)
@pytest.mark.parametrize("changed", [False, True])
def test_preflip_against_original_manifest(tmp_path, selector, changed):
    source = (BOARD / selector / "rootfs-overlay/usr/sbin/sysupgrade").read_text()
    helper = (BOARD / "rootfs-overlay/usr/libexec/dcentos/am2-native-ota.sh").read_text()
    tool = ROOT / "scripts/lib/am2_ota_boot.py"
    payload = b"B2 manifest-bound kernel fixture"
    stage = tmp_path / "stage"
    stage.write_bytes(payload if not changed else b"!" + payload[1:])
    volume = tmp_path / "volume"
    volume.write_bytes(stage.read_bytes() + b"unused-volume-tail")

    body = shell_function(source, "preflip_verify_volume")
    # Execute the writer's own kernel call. Only its volume operand is replaced.
    call = re.search(r"^preflip_verify_volume kernel /dev/ubi1_0 .+$", source, re.M)
    assert call is not None
    invocation = call.group().replace("/dev/ubi1_0", '"$VOLUME"')
    setup = ['preflip_fail() { echo "refused: $*" >&2; exit 23; }',
             'VOLUME=$1; KERNEL_TEMP=$2; KERNEL_SOURCE=$2; AM2_OTA_KERNEL_SIZE=$3; KERNEL_SHA=$4; AM2_OTA_TOOL=$5']
    if "preflip_readback_hash()" in source:
        setup.append(shell_function(source, "preflip_readback_hash"))
    if "am2_ota_verify_payload_bytes()" in helper:
        setup.append(shell_function(helper, "am2_ota_verify_payload_bytes"))
    result = subprocess.run(["sh", "-eu", "-c", "\n".join([*setup, body, invocation]), "fixture",
                             str(volume), str(stage), str(len(payload)), hashlib.sha256(payload).hexdigest(),
                             str(tool)], text=True, capture_output=True, timeout=10)
    assert result.returncode == (23 if changed else 0), result.stderr
    if changed:
        assert "refused:" in result.stderr
    else:
        assert "SHA256 verified" in result.stdout


@pytest.mark.parametrize("truncated", [False, True])
def test_signed_extent_reader_handles_short_transfers_without_consuming_the_tail(monkeypatch, truncated):
    import io
    monkeypatch.syspath_prepend(str(ROOT / "scripts/lib"))
    from am2_ota_boot import hash_payload_extent

    extent = b"01234567" * 70000
    content = extent[:-1] if truncated else extent + b"next-volume-data"

    class ShortReader(io.BytesIO):
        def read(self, size=-1):
            assert 0 < size <= min(256 * 1024, len(extent) - self.tell())
            return super().read(min(size, 16001))

    source = ShortReader(content)
    if truncated:
        with pytest.raises(ValueError, match="ended before"):
            hash_payload_extent(source, len(extent))
    else:
        assert hash_payload_extent(source, len(extent)) == hashlib.sha256(extent).hexdigest()
        assert source.tell() == len(extent)
