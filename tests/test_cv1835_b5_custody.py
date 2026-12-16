# SPDX-FileCopyrightText: 2026 D-Central Technologies
# SPDX-License-Identifier: GPL-3.0-only

"""Reproduce exact CV NAND package custody using the WP-03 checkout layout."""

import hashlib
import io
import json
import os
from pathlib import Path
import stat
import tarfile

import pytest


CHECKOUT = Path(__file__).resolve().parents[3]
FIXTURE = Path(__file__).parent / "fixtures/cv1835_b5/carrier_inputs.json"
CARRIERS = json.loads(FIXTURE.read_text(encoding="utf-8"))["carriers"]
IDENTITY = "overlay.tar.gz!etc/fw-info"


def _check_capture(path, profile):
    if not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError("ordinary archive required")
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != profile["sha256"]:
        raise ValueError("outer SHA-256 mismatch")
    expected = profile["members"]
    observed = {}
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        for name in expected.keys() - {IDENTITY}:
            matches = [m for m in archive if m.name == name]
            assert len(matches) == 1 and matches[0].isreg()
            size = matches[0].size
            assert size == expected[name]["bytes"]
            with archive.extractfile(matches[0]) as member:
                value = member.read(size + 1)
            observed[name] = {"bytes": len(value), "sha256": hashlib.sha256(value).hexdigest()}
            if name == "overlay.tar.gz":
                with tarfile.open(fileobj=io.BytesIO(value), mode="r:gz") as overlay:
                    info = [m for m in overlay if m.name == "etc/fw-info"]
                    assert len(info) == 1 and info[0].isreg()
                    assert info[0].size == expected[IDENTITY]["bytes"] <= 8192
                    with overlay.extractfile(info[0]) as metadata:
                        encoded = metadata.read(info[0].size + 1)
                identity = json.loads(encoded)
                observed[IDENTITY] = {
                    "bytes": len(encoded),
                    "sha256": hashlib.sha256(encoded).hexdigest(),
                    "fields": {key: identity[key] for key in expected[IDENTITY]["fields"]},
                }
    assert observed == expected
    return observed


@pytest.mark.parametrize("carrier", CARRIERS)
def test_carrier_parent_and_role(carrier):
    profile = CARRIERS[carrier]
    observed = _check_capture(CHECKOUT / profile["path"], profile)
    if IDENTITY in observed:
        identity = observed[IDENTITY]["fields"]
        assert identity["platform"] == "cv" and identity["install_type"] == "nand"
        assert set(observed) == {"overlay.tar.gz", IDENTITY, "scripts/boot",
                                 "scripts/updateos.sh", "scripts/bootos.sh"}
    else:
        assert set(observed) == {"fw.tar.gz", "fw.tar.gz.sig", "runme.sh", "runme.sh.sig"}


@pytest.mark.parametrize("cross", ["j-as-k", "install-as-update", "altered", "missing"])
def test_crossed_carrier_refuses(cross, tmp_path):
    private = tmp_path / "custody"
    private.mkdir(mode=0o700)
    info = private.stat()
    assert stat.S_IMODE(info.st_mode) == 0o700 and info.st_uid == os.getuid()
    print(f"B5 custody scratch uid={info.st_uid} mode={stat.S_IMODE(info.st_mode):04o}")
    profile = CARRIERS["awesome-j"]
    path = CHECKOUT / profile["path"]
    if cross == "j-as-k":
        # Prove that the genuine shared boot helper cannot select the parent.
        actual = _check_capture(path, profile)
        k = CARRIERS["awesome-k"]
        assert actual["scripts/boot"] == k["members"]["scripts/boot"]
        assert actual[IDENTITY]["fields"]["model"] != k["members"][IDENTITY]["fields"]["model"]
        profile = k
    elif cross == "install-as-update":
        profile = CARRIERS["rc5-j-update"]
        path = CHECKOUT / CARRIERS["rc5-j"]["path"]
    elif cross == "altered":
        data = bytearray(path.read_bytes())
        data[-1] ^= 1
        path = private / "one-byte-change.tar.gz"
        path.write_bytes(data)
    else:
        with pytest.raises(FileNotFoundError):
            _check_capture(private / "missing.tar.gz", profile)
        return
    with pytest.raises(ValueError, match="outer SHA-256 mismatch"):
        _check_capture(path, profile)
