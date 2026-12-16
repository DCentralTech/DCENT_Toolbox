"""Exact policy vectors from the authenticated generic C24 root.

Full signed-root/namespace and actual boot/API joins are separate retained
artifact proofs. These controls isolate optional target/geometry selection.
"""
import json
from pathlib import Path

import pytest

from dcent_toolbox.core import current_native_release as media

FIXTURES = Path(__file__).with_name("fixtures")
SUPERVISOR = (FIXTURES / "native-sd-image-owned-S82dcentrald.sh").read_bytes()
PROFILE = (FIXTURES / "native-sd-S9-storage.json").read_bytes()
ARTIFACT = json.loads((FIXTURES / "native-sd-S9-root-artifact.json").read_bytes())


def test_current_c43_root_uses_its_protected_regular_file_reader(monkeypatch):
    reader = media.c43.ExtFiles.__new__(media.c43.ExtFiles)
    monkeypatch.setattr(reader, "find", lambda path: 7 if path == "etc/example" else None)

    def read_inode(number, *, maximum, expected_links):
        assert (number, maximum, expected_links) == (7, 32, 1)
        return b"protected content"

    monkeypatch.setattr(reader, "contents", read_inode)
    assert media.Root(reader).read("etc/example", 32) == b"protected content"
    with pytest.raises(ValueError, match="required C43 root file absent"):
        media.Root(reader).read("etc/absent", 32)


class ProtectedRoot:
    def __init__(self, supervisor=SUPERVISOR, profile=PROFILE):
        self.supervisor = supervisor
        self.profile = profile

    def exists(self, name):
        return name == "etc/dcentos/native-zynq-sd.json"

    def read(self, name, maximum=128 * 1024):
        if name == "etc/init.d/S82dcentrald":
            return self.supervisor
        assert name == "etc/dcentos/native-zynq-sd.json"
        assert len(self.profile) <= maximum
        return self.profile


def test_actual_generic_root_profile_selects_bundled_with_own_data_identity():
    result = media.bundled_daemon_selection(
        ProtectedRoot(), "am1-s9", root_artifact=ARTIFACT)
    assert result is not None
    assert result["board_target"] == "am1-s9"
    assert result["immutable_root"] == {"artifact": "rootfs.squashfs", **ARTIFACT}
    assert result["native_contract"] == {
        "path": "etc/dcentos/native-zynq-sd.json", **media.pin(PROFILE)}
    assert result["selected_daemon_path"] == "/usr/local/bin/dcentrald"
    assert result["stored_data_daemon_selected"] is False
    assert result["retained_compat_eligibility_required"] is True
    profile = json.loads(PROFILE)
    assert profile["data_uuid"] == "ab4a8b1c-9c81-5f34-96e3-c44f19e5dc77"
    assert profile["data_start_sector"] == 198656
    assert profile["data_bytes"] == 64 * 1024**2


@pytest.mark.parametrize("revision", ("body", "sibling-profile", "uuid", "extra-field"))
def test_generic_policy_does_not_expand_to_other_root_or_profile(revision):
    body, profile = SUPERVISOR, PROFILE
    if revision == "body":
        body += b"\n# Unreviewed supervisor revision\n"
    elif revision == "sibling-profile":
        profile = (FIXTURES / "native-sd-S9i-storage.json").read_bytes()
    else:
        document = json.loads(profile)
        document["data_uuid" if revision == "uuid" else "unreviewed"] = "unknown"
        profile = json.dumps(document).encode()
    assert media.bundled_daemon_selection(
        ProtectedRoot(body, profile), "am1-s9", root_artifact=ARTIFACT) is None


def test_unknown_generic_root_returns_no_optional_policy_without_reading():
    class NoReads:
        def exists(self, name):
            raise AssertionError("unknown root must not be promoted")

        def read(self, name, maximum=128 * 1024):
            raise AssertionError("unknown root must not be promoted")

    assert media.bundled_daemon_selection(NoReads(), "am1-s9", root_artifact={
        **ARTIFACT, "sha256": "0" * 64}) is None
