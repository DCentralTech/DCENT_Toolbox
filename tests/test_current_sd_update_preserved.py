"""Real signed-message/ext4 boundaries; actual Squashfs reader is stubbed.

The exact first-party S82 fixture is the cb482 native S9i/S9j body, SHA256
cb1e67afca4317c959e1158503be8e39f38eba23ded019108ab642b41140d9cf.
Genuine release/card/boot joins are separate artifact qualifications.
"""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess

import pytest

from tests.test_current_sd_update import (  # noqa: F401 - shared real fixtures
    authored, pristine, request, tools, IDENTITY, OFFSET, TARGET,
)
from dcent_toolbox.core import current_sd_install as install
from dcent_toolbox.core import current_sd_update as media
from dcent_toolbox.core import current_sd_update_prepare as update
from dcent_toolbox.core import native_sd_journey as journey

SUPERVISOR = Path(__file__).with_name("fixtures") / "native-sd-image-owned-S82dcentrald.sh"


def selection(body):
    class Root:
        def exists(self, name):
            return name == "etc/dcentos/native-zynq-sd.json"

        def read(self, name, maximum=128 * 1024):
            if name == "etc/init.d/S82dcentrald":
                return body
            assert name == "etc/dcentos/native-zynq-sd.json"
            return SUPERVISOR.with_name("native-sd-S9i-storage.json").read_bytes()
    return media.current_native_release.bundled_daemon_selection(Root(), TARGET,
        root_artifact=json.loads(SUPERVISOR.with_name("native-sd-S9i-root-artifact.json").read_bytes()))


@tools
def test_image_owned_update_preserves_all_data_without_e2fsprogs(authored, monkeypatch):
    with authored(override=True, supervisor=SUPERVISOR.read_bytes()) as case:
        plan = journey.plan_native_sd(**request(case))
        assert plan["inspection"]["update_profile"] == media.PRESERVED_PROFILE
        assert plan["inspection"]["data_preserved_byte_exact"]
        assert "byte-for-byte unchanged" in journey.describe_plan(plan)
        with monkeypatch.context() as patch:
            patch.setattr(update.shutil, "which", lambda name: None)
            result = journey.execute_native_sd(plan)
        image = Path(result["output_image"])
        assert image.read_bytes()[OFFSET:] == case["used_data"]
        assert result["data_preserved_byte_exact"] and not result["managed_prior_override_archived"]
        assert result["tool_runs"] == [] and result["data_policy"] == media.DATA_POLICY
        assert not Path(str(image) + media.BACKUP_SUFFIX).exists()
        fs, _report, names = media.data_reader(image.read_bytes()[OFFSET:], IDENTITY)
        assert fs.content(names[b"dcentrald"]["inode"])[1] == case["old_daemon"]
        assert fs.content(names[b"dcentrald.toml"]["inode"])[1].startswith(b"# TEST saved")
        checked = install.inspect_current_sd_install(image, TARGET, version="0.10.0")
        assert checked["schema"] == media.PRESERVED_SCHEMA
        assert checked["daemon_selection"] == selection(SUPERVISOR.read_bytes())
        assert checked["operator_data_publisher_authenticated"] is False
        with pytest.raises(ValueError):
            journey.execute_native_sd(plan)
        with pytest.raises(ValueError, match="identity"):
            install.inspect_current_sd_install(image, TARGET, version="0.10.1")
        with monkeypatch.context() as patch:
            patch.setattr(install, "_load_release_pubkey_bytes", lambda: bytes(reversed(range(32))))
            with pytest.raises(ValueError, match="source authentication"):
                install.inspect_current_sd_install(image, TARGET, version="0.10.0")


@tools
@pytest.mark.parametrize("mutation", ("path", "assignment", "duplicate", "comment", "profile"))
def test_signed_unknown_supervisor_cannot_acquire_local_v2_policy(authored, mutation):
    body = SUPERVISOR.read_bytes()
    changed = {
        "path": body.replace(b'DAEMON="/usr/local/bin/dcentrald"', b'DAEMON="/data/dcentrald"'),
        "assignment": body + b'\nDAEMON="/data/dcentrald"\n',
        "duplicate": body + b'\nselect_dcentrald_paths() { DAEMON="/data/dcentrald"; }\n',
        "comment": body + b"\n# unreviewed supervisor revision\n",
        "profile": body,
    }[mutation]
    profile = None
    if mutation == "profile":
        profile = json.loads(SUPERVISOR.with_name("native-sd-S9i-storage.json").read_bytes())
        profile["data_uuid"] = "00000000-0000-0000-0000-000000000000"
        profile = media.encoded(profile)
    else:
        assert selection(changed) is None
    with authored(supervisor=changed, native_profile=profile) as case:
        # Source bytes, including this changed body, have a real valid TEST
        # signature. Unknown policy retains the separately admitted v1 route.
        plan = journey.plan_native_sd(**request(case))
        assert plan["inspection"]["update_profile"] == media.PROFILE
        result = journey.execute_native_sd(plan)
        image = Path(result["output_image"])
        assert install.inspect_current_sd_install(image, TARGET, version="0.10.0")["schema"] == media.SCHEMA
        metadata = Path(str(image) + ".manifest.json")
        document = json.loads(metadata.read_bytes())
        del document["prior_override"]
        document.update(schema=media.PRESERVED_SCHEMA, data_policy=media.DATA_POLICY,
                        daemon_selection=selection(body), data_selection={"path": "/data/dcentos-compat", "state": "absent"})
        metadata.write_bytes(media.encoded(document))
        with pytest.raises(ValueError, match="authenticated native image-owned"):
            install.inspect_current_sd_install(image, TARGET, version="0.10.0")


@tools
def test_preserved_policy_keeps_pending_recovery_and_exact_shape_checks(authored):
    with authored(override=True, pending=True, supervisor=SUPERVISOR.read_bytes()) as case:
        with pytest.raises(ValueError, match="pending persistent-deploy recovery"):
            journey.plan_native_sd(**request(case))
        assert not case["output"].exists()
    with authored(supervisor=SUPERVISOR.read_bytes()) as case:
        result = journey.execute_native_sd(journey.plan_native_sd(**request(case)))
        image = Path(result["output_image"])
        metadata = Path(str(image) + ".manifest.json")
        document = json.loads(metadata.read_bytes())
        document["prior_override"] = None
        metadata.write_bytes(media.encoded(document))
        with pytest.raises(ValueError, match="exact data-preserving"):
            install.inspect_current_sd_install(image, TARGET, version="0.10.0")


@pytest.mark.skipif(os.name != "posix" or not shutil.which("sh"),
                    reason="native POSIX shell function-span provider required")
def test_actual_supervisor_compat_span_can_redefine_selection_and_is_ineligible(tmp_path):
    """Execute only two actual pure function spans; never the full supervisor."""
    text = SUPERVISOR.read_text()
    spans = []
    for name in ("select_dcentrald_paths", "bosminer_pic_bootstrap_enabled"):
        matches = re.findall(r"(?ms)^" + name + r"\(\) \{\n.*?^\}\n", text)
        assert len(matches) == 1
        spans.append(matches[0])
    compat = (b"BOSMINER_PIC_BOOTSTRAP=0\n"
              b'select_dcentrald_paths() { DAEMON="/data/dcentrald"; }\n')
    path = tmp_path / "operator-compat"
    path.write_bytes(compat)
    script = "\n".join(spans) + ("\nDEFAULT_COMPAT=/dev/null\nPERSISTENT_COMPAT=$1\n"
        "select_dcentrald_paths; printf 'BEFORE=%s\\n' \"$DAEMON\"\n"
        "bosminer_pic_bootstrap_enabled || true\n"
        "select_dcentrald_paths; printf 'AFTER=%s\\n' \"$DAEMON\"\n")
    result = subprocess.run(["sh", "-s", "--", str(path)], input=script,
                            text=True, capture_output=True, timeout=5)
    assert result.returncode == 0 and result.stdout == (
        "BEFORE=/usr/local/bin/dcentrald\nAFTER=/data/dcentrald\n")

    class Data:
        def content(self, inode):
            assert inode == 12
            return None, compat
    assert media.retained_daemon_selection(Data(), {
        b"dcentos-compat": {"kind": 0x8000, "bytes": len(compat), "inode": 12}}) is None


@tools
def test_literal_compat_preserves_all_data_and_cannot_be_locally_relabelled(authored):
    compat = (b"# Saved compatibility preferences\nBOSMINER_PIC_BOOTSTRAP=0\n"
              b'BOSMINER_PIC_BOOTSTRAP_ALLOW_MODEL="am1-s9" # literal only\n')
    with authored(override=True, supervisor=SUPERVISOR.read_bytes(), compat=compat) as case:
        plan = journey.plan_native_sd(**request(case))
        assert plan["inspection"]["update_profile"] == media.PRESERVED_PROFILE
        result = journey.execute_native_sd(plan)
        image = Path(result["output_image"])
        assert image.read_bytes()[OFFSET:] == case["used_data"]
        assert result["data_selection"]["state"] == "inert_literal_assignments"
        assert result["data_selection"]["content"] == media.pin(compat)
        assert result["data_selection"]["assignments"] == {
            "BOSMINER_PIC_BOOTSTRAP": "0", "BOSMINER_PIC_BOOTSTRAP_ALLOW_MODEL": "am1-s9"}
        metadata = Path(str(image) + ".manifest.json")
        document = json.loads(metadata.read_bytes())
        document["data_selection"]["assignments"]["DAEMON"] = "/data/dcentrald"
        metadata.write_bytes(media.encoded(document))
        with pytest.raises(ValueError, match="retained compatibility data"):
            install.inspect_current_sd_install(image, TARGET, version="0.10.0")


@tools
def test_executable_compat_keeps_existing_archive_route_without_fresh_release_veto(authored):
    with authored(supervisor=SUPERVISOR.read_bytes(), compat=(
            b'BOSMINER_PIC_BOOTSTRAP=0\nselect_dcentrald_paths() { DAEMON="/data/dcentrald"; }\n')) as case:
        plan = journey.plan_native_sd(**request(case))
        assert plan["inspection"]["release_authentication_verified"]
        assert plan["inspection"]["update_profile"] == media.PROFILE
        assert plan["inspection"]["data_selection"] is None
        assert not case["output"].exists()


def test_optional_evidence_never_promotes_unknown_root_or_vetoes_bounded_profile_read():
    artifact = json.loads(SUPERVISOR.with_name("native-sd-S9i-root-artifact.json").read_bytes())

    class Root:
        def exists(self, name):
            return True

        def read(self, name, maximum=128 * 1024):
            if name == "etc/init.d/S82dcentrald":
                return SUPERVISOR.read_bytes()
            raise ValueError("actual protected-root bounded read failed")

    assert media.current_native_release.bundled_daemon_selection(
        Root(), TARGET, root_artifact=artifact) is None
    assert media.current_native_release.bundled_daemon_selection(
        Root(), TARGET, root_artifact={**artifact, "sha256": "0" * 64}) is None


@pytest.mark.parametrize("body,accepted", (
    (b"", True), (b"# comment\n", True), (b"BOSMINER_PIC_BOOTSTRAP='0'\n", True),
    (b"BOSMINER_PIC_BOOTSTRAP=1; DAEMON=/data/dcentrald\n", False),
    (b"BOSMINER_PIC_BOOTSTRAP=$(printf 1)\n", False),
    (b"BOSMINER_PIC_BOOTSTRAP=`printf 1`\n", False),
    (b"IFS=/\n", False), (b". /data/other\n", False),
    (b"BOSMINER_PIC_BOOTSTRAP=0\nBOSMINER_PIC_BOOTSTRAP=1\n", False),
    (b"BOSMINER_PIC_BOOTSTRAP=0\x00\n", False),
))
def test_compat_eligibility_is_inert_data_only(body, accepted):
    class Data:
        def content(self, inode):
            assert inode == 12
            return None, body
    report = media.retained_daemon_selection(Data(), {
        b"dcentos-compat": {"kind": 0x8000, "bytes": len(body), "inode": 12}})
    assert (report is not None) is accepted


def test_compat_namespace_does_not_follow_an_operator_symlink():
    class Data:
        def content(self, inode):
            raise AssertionError("non-file compatibility paths must not be read")
    assert media.retained_daemon_selection(Data(), {})["state"] == "absent"
    assert media.retained_daemon_selection(Data(), {
        b"dcentos-compat": {"kind": 0x4000, "bytes": 4096, "inode": 12}})["state"] == "directory_not_sourced"
    assert media.retained_daemon_selection(Data(), {
        b"dcentos-compat": {"kind": 0xA000, "bytes": 15, "inode": 12}}) is None
