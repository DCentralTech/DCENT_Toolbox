"""Independent CRC/header vectors against the actual C validator.

The harness calls only the pure bounded validator on ordinary bytes. Actual
ARM MTD geometry, ECC, bad-bank refusal and snapshot exclusivity are qualified
separately in the admitted disposable VM; no host MTD path is opened here.
"""
import binascii
from pathlib import Path
import shutil
import subprocess

import pytest


@pytest.fixture(scope="module")
def validator(tmp_path_factory):
    compiler = shutil.which("cc")
    if not compiler:
        pytest.skip("native compiler required for pure C CRC controls")
    root = tmp_path_factory.mktemp("carrier-crc")
    source = Path(__file__).resolve().parents[1] / "src/dcent_toolbox/_s9_install/s9_nand_window.c"
    harness = root / "harness.c"
    harness.write_text('#define main s9_tool_main\n#include "' + str(source) + '"\n#undef main\n'
                       'int main(int argc,char **argv) { unsigned char bytes[CARRIER_ENV_BYTES];\n'
                       'if(argc!=2) return 91; FILE *f=fopen(argv[1],"rb");\n'
                       'if(!f || fread(bytes,1,sizeof(bytes),f)!=sizeof(bytes) || fgetc(f)!=EOF) return 92;\n'
                       'fclose(f); carrier_env_validate(bytes); printf("flags=%u\\n",bytes[4]); return 0; }\n')
    binary = root / "validate"
    subprocess.run([compiler, "-std=c11", "-O2", str(harness), "-o", str(binary)], check=True,
                   capture_output=True)
    return root, binary


def env_bytes(*, flag=1, terminated=True):
    payload = b"operator_unknown=retain exactly = calibration\0firmware=1\0\0"
    data = payload + b"\xff" * (0x20000 - 5 - len(payload)) if terminated else b"A" * (0x20000 - 5)
    return binascii.crc32(data).to_bytes(4, "little") + bytes([flag]) + data


@pytest.mark.parametrize("flag", [0, 1, 2, 254, 255])
def test_crc_is_independent_of_record_flag_and_retains_actual_flag(validator, flag):
    root, binary = validator
    path = root / "record"
    path.write_bytes(env_bytes(flag=flag))
    result = subprocess.run([str(binary), str(path)], capture_output=True, text=True)
    assert result.returncode == 0 and result.stdout == f"flags={flag}\n"


@pytest.mark.parametrize("offset", [0, 3, 5, 64, 0x1ffff])
def test_corrupt_header_inventory_or_padding_cannot_be_valid_crc(validator, offset):
    root, binary = validator
    path = root / "record"
    data = bytearray(env_bytes())
    data[offset] ^= 1
    path.write_bytes(data)
    result = subprocess.run([str(binary), str(path)], capture_output=True, text=True)
    assert result.returncode != 0 and "CRC differs" in result.stderr


def test_crc_valid_unterminated_inventory_still_refuses(validator):
    root, binary = validator
    path = root / "record"
    path.write_bytes(env_bytes(terminated=False))
    result = subprocess.run([str(binary), str(path)], capture_output=True, text=True)
    assert result.returncode != 0 and "terminator" in result.stderr


@pytest.mark.parametrize("separator", [b"\n", b"\r"])
def test_crc_valid_value_cannot_masquerade_as_additional_text_records(validator, separator):
    root, binary = validator
    path = root / "record"
    body = (b"operator_unknown=before" + separator + b"shadow=carry\0\0").ljust(0x20000 - 5, b"\xff")
    path.write_bytes(binascii.crc32(body).to_bytes(4, "little") + b"\x01" + body)
    result = subprocess.run([str(binary), str(path)], capture_output=True, text=True)
    assert result.returncode != 0 and "inline LF/CR" in result.stderr
