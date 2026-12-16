"""Bind an upstream-loader control to its actual carrier kernel and report."""
import hashlib
import json
from pathlib import Path

import pytest

from .test_b4_update_evidence import RECORDS


def load_pinned(info):
    payload = Path(info["path"]).read_bytes()
    assert hashlib.sha256(payload).hexdigest() == info["sha256"]
    return json.loads(payload)


def bind_control(positive, summary, loader, child):
    if positive["model_loader"] != loader or summary["kernel_carrier"] != child:
        raise ValueError("loader or child mismatch")
    assert positive["resident_proprietary_code_executed"] is False
    assert summary["resident_loader_or_physical_device_contact"] is False
    assert summary["positive_authenticated_operator_checks"] == 15
    assert summary["board_script_control_aborted_at_unmapped_aarch64_far"] == "0xff80024c"


def test_bound_trace_and_swapped_child():
    facts = json.loads((RECORDS / "bl33_cases.json").read_text())
    positive = load_pinned(facts["positive_receipt"])
    summary = load_pinned(facts["carrier_receipt"])
    loader, child = facts["executed_loader"], facts["executed_child"]
    bind_control(positive, summary, loader, child)
    with pytest.raises(ValueError, match="child mismatch"):
        bind_control(positive, summary, loader, child | {"sha256": "0" * 64})
