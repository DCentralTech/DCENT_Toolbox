# SPDX-License-Identifier: GPL-3.0-only
"""Public report fixture for the two candidate CV userspace products."""
import argparse
import json
from pathlib import Path
import socket
import tarfile

import pytest

from dcent_toolbox.cli.commands import support


@pytest.mark.parametrize("product", ["cv1835-s19jpro-bhb42601", "cv1835-s19kpro-nopic-bhb56902"],
                         ids=["retail-j", "k-nopic"])
def test_local_support_preserves_only_boolean_cv_decisions(product, tmp_path: Path, monkeypatch):
    def network_call(*args, **kwargs):
        raise AssertionError("local support command attempted network access")

    monkeypatch.setattr(socket, "socket", network_call)
    parser = argparse.ArgumentParser()
    support.register(parser.add_subparsers())
    private_marker = "B5_SYNTHETIC_EXCLUDED_FIELD"
    ip = "192.0.2.51"
    base = {"board_target": product, "source_firmware": "vnish" if "s19jpro" in product else "awesome", "method": "dry_run",
            "ip": ip, "identity": {"model": "CV fixture", "hostname": private_marker},
            "risk_acknowledged": True, "planner": {"route_id": "competitor_migration"},
            "checks": [{"severity": "warning", "label": "fixture", "detail": private_marker}]}
    for tag, risk_ack, origin_ack in (("accepted", True, False), ("declined", False, True),
                                      ("invalid", private_marker, private_marker)):
        row = dict(base, risk_acknowledged=risk_ack, origin_acknowledged=origin_ack,
                   package={"version": "0.11.0"})
        report = tmp_path / f"{tag}.json"
        report.write_text(json.dumps({"plans": [row]}))
        output = tmp_path / f"{tag}.tar.gz"
        opts = parser.parse_args(["support", "bundle", "--evidence", str(report), "-o", str(output)])
        assert opts.func(opts) == 0
        with tarfile.open(output) as archive:
            assert archive.getnames() == ["install-evidence.json"]
            data = archive.extractfile("install-evidence.json").read()
        assert private_marker.encode() not in data and ip.encode() not in data
        bundle = json.loads(data)
        assert bundle["redacted"] is True and len(bundle["plans"]) == 1
        saved = bundle["plans"][0]
        assert saved["board_target"] == product
        if tag == "invalid":
            assert "risk_acknowledged" not in saved and "origin_acknowledged" not in saved
        else:
            assert saved["risk_acknowledged"] is risk_ack and saved["origin_acknowledged"] is origin_ack
