"""Raw syscall evidence must fully parse before asserting no flash mutation."""

from pathlib import Path
import importlib.util
import pytest

PATH = Path(__file__).resolve().parents[2] / "dcentos/scripts/s9_fpga_window_offline_nandsim.py"
spec = importlib.util.spec_from_file_location("s9_trace", PATH)
trace = importlib.util.module_from_spec(spec)
spec.loader.exec_module(trace)


def test_complete_raw_readonly_calls_are_admitted():
    text = """111 ioctl(3, 0x80204d01, {type=0x4, size=33554432}) = 0
111 ioctl(3, 0x40084d0b, [3145728]) = 1
111 ioctl(3, 0x80104d12, {corrected=0, failed=0}) = 0
"""
    calls = trace.parse_ioctl_calls(text, trace.READ_ONLY_MTD_IOCTL_IDS)
    assert [row[1] for row in calls] == [0x80204D01, 0x40084D0B, 0x80104D12]
    assert [row[3] for row in calls] == [0, 1, 0]


@pytest.mark.parametrize("command", [0x40084D02, 0x40104D14, 0x40084D0C, 0x12345678])
def test_every_mutation_or_unknown_request_refuses_noerase_claim(command):
    with pytest.raises(RuntimeError, match="unadmitted ioctl"):
        trace.parse_ioctl_calls(
            f"ioctl(3, 0x{command:x}, {{start=0, length=131072}}) = 0\n",
            trace.READ_ONLY_MTD_IOCTL_IDS,
        )


@pytest.mark.parametrize(
    "line",
    [
        "ioctl(3, MEMGETINFO, {}) = 0",
        "ioctl(3, 0x80204d01, {} <unfinished ...>",
        "123 <... ioctl resumed>) = 0",
        "ioctl(3, 0x80204d01, {}) = ?",
        "ioctl(3, not_an_id, {}) = 0",
    ],
)
def test_unparsed_ioctl_evidence_refuses(line):
    with pytest.raises(RuntimeError, match="unparsed/partial ioctl"):
        trace.parse_ioctl_calls(line, trace.READ_ONLY_MTD_IOCTL_IDS)
