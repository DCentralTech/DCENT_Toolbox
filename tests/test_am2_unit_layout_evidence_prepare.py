# SPDX-License-Identifier: GPL-3.0-only
"""Authored local preparation controls; no keys, device or complete NAND fixture.

Existing capsule authentication and ten-file backup owners are explicit doubles.
The observer and verifier's fixed public reads/hash pass, geometry/CRC/HWID,
record validation and exclusive publication are real first-party operations.
"""
import hashlib
import json
from pathlib import Path
import struct
from types import SimpleNamespace
import zlib

import pytest

from dcent_toolbox.core import am2_install_capture as capture
from dcent_toolbox.core import am2_unit_layout_evidence as evidence


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


@pytest.fixture
def prepared_inputs(tmp_path, monkeypatch):
    target, mac = "am2-s19jpro-zynq", "02:00:00:00:00:01"
    backup = tmp_path / "existing-backup"
    (backup / "full_nand").mkdir(parents=True)
    body = b"miner_hwid=public-fixture\x00firmware=1\x00private_fixture=NEVER_EXPORT\x00\x00"
    body += b"\xff" * (131072 - 5 - len(body))
    env = (struct.pack("<I", zlib.crc32(body)) + b"\x01" + body) * 2 + b"\xff" * 262144
    env_path = backup / "full_nand/mtd4.bin"
    env_path.write_bytes(env)
    rows = [dict(dev=f"/dev/mtd{i}", name=name, path=f"full_nand/mtd{i}.bin",
                 declared_size=size, size_bytes=size, erasesize=131072,
                 sha256=sha(env) if i == 4 else sha(f"authored-partition-{i}".encode()))
            for i, (name, size) in enumerate(capture.EXPECTED_PARTITIONS)]
    manifest = dict(miner=dict(board_target=target, mac=mac, firmware="luxos"),
                    partitions=rows, readback_verified=True)
    manifest_path = backup / evidence.AM2_FULL_NAND_MANIFEST
    manifest_path.write_text(json.dumps(manifest))
    capsule = tmp_path / "capsule-owner-double.data"
    capsule.write_bytes(b"AUTHENTICATED-MEMBER-OWNER-DOUBLE-NO-SIGNATURE")
    calls = []

    class AuthoredPinnedTransport:
        target_host = "192.0.2.1"

        def __init__(self):
            self.opens = self.closes = self.hashes = 0
            self.on_hash = self.on_close = None
            self.close_error = False
            self.fw_error = False
            self.paths = {
                "/proc/device-tree/model": b"Antminer X19 Miner Control Board\x00",
                "/proc/device-tree/compatible": b"xlnx,zynq-7000\x00",
                "/sys/class/net/eth0/address": mac.encode() + b"\n",
                "/proc/sys/kernel/random/boot_id": b"12345678-1234-1234-1234-123456789abc\n",
                "/etc/os-release": b"ID=luxos\nVERSION_ID=authored\n",
                "/proc/mtd": ("dev:    size   erasesize  name\n" + "".join(
                    f'mtd{i}: {size:08x} 00020000 "{name}"\n'
                    for i, (name, size) in enumerate(capture.EXPECTED_PARTITIONS))).encode(),
                "/config/CONF_MINER_TYPE": b"S19jPro\n",
                "/config/luxminer.toml": b'pool_password="NEVER_EXPORT_TOML"\n',
                "/etc/fw_env.config": b"/dev/mtd4 0x00000 0x20000 0x20000 1\n/dev/mtd4 0x20000 0x20000 0x20000 1\n",
            }

        def open(self):
            self.opens += 1
            calls.append(("open",))

        def close(self):
            self.closes += 1
            calls.append(("close",))
            if self.on_close:
                self.on_close()
            if self.close_error:
                raise RuntimeError("authored-close-failure")

        def read_file(self, path, maximum):
            calls.append(("read", path, maximum))
            raw = self.paths[path]
            assert len(raw) <= maximum
            return raw

        def run(self, command, timeout):
            calls.append(("run", command, timeout))
            if command.startswith("if [ -e "):
                path = command.split()[3]
                assert command == f"if [ -e {path} ] || [ -L {path} ]; then printf present; fi"
                assert timeout == 15
                return 0, "present" if path in self.paths else ""
            if command == "fw_printenv -c /etc/fw_env.config":
                assert timeout == 30
                if self.fw_error:
                    raise RuntimeError("authored-env-failure")
                return 0, "miner_hwid=public-fixture\nfirmware=1\nprivate_fixture=NEVER_EXPORT_ENV\n"
            if command.startswith("sha256sum /dev/mtd"):
                assert timeout == 600
                index = int(command.rsplit("mtd", 1)[1])
                self.hashes += 1
                if self.on_hash:
                    self.on_hash(self.hashes)
                return 0, rows[index]["sha256"] + "  /dev/mtd" + str(index) + "\n"
            raise AssertionError("unexpected remote operation:" + command)

        def stage(self, *_args, **_kwargs):
            raise AssertionError("remote write forbidden")

        def download_file(self, *_args, **_kwargs):
            raise AssertionError("new NAND capture forbidden")

    transport = AuthoredPinnedTransport()

    def capsule_owner(path, actual_target, source):
        assert (Path(path), actual_target, source) == (capsule, target, evidence.SOURCE_LUXOS_DUAL_UBI)
        calls.append(("capsule-owner-double",))
        return {}, sha(capsule.read_bytes())

    def backup_owner(path, actual_target, actual_mac):
        assert (Path(path), actual_target, actual_mac) == (backup, target, mac)
        calls.append(("backup-owner-double",))
        return sha(manifest_path.read_bytes())

    def partition_owner(path, size, *, sparse=False):
        assert sparse is False
        index = int(Path(path).stem.removeprefix("mtd"))
        assert size == capture.EXPECTED_PARTITIONS[index][1]
        calls.append(("partition-owner-double", index))
        return rows[index]["sha256"], None

    monkeypatch.setattr(evidence, "executable_capsule_members", capsule_owner)
    monkeypatch.setattr(evidence, "validate_recovery_inputs", backup_owner)
    monkeypatch.setattr(capture, "retained_partition", partition_owner)
    from dcent_toolbox.preflight import retired
    monkeypatch.setattr(retired, "check_retired", lambda _mac: None)
    output = tmp_path / "new-public-evidence.json"

    def prepare(**kwargs):
        return evidence.prepare_am2_unit_layout_evidence(transport=transport, target=target,
            capsule_path=capsule, artifact_dir=backup, output_path=output, **kwargs)

    return SimpleNamespace(target=target, mac=mac, backup=backup, capsule=capsule,
        manifest=manifest, manifest_path=manifest_path, output=output, env_path=env_path,
        rows=rows, calls=calls, transport=transport, prepare=prepare)


def test_prepare_uses_explicit_existing_backup_and_projects_only_public_evidence(prepared_inputs):
    f = prepared_inputs
    result = f.prepare(confirm_read_only_contact=True)
    record = json.loads(f.output.read_bytes())
    assert f.transport.opens == f.transport.closes == 1
    assert f.transport.hashes == 10
    assert [c[0] for c in f.calls].count("capsule-owner-double") == 1
    assert [c[0] for c in f.calls].count("backup-owner-double") == 1
    assert [c[0] for c in f.calls].count("partition-owner-double") == 10
    assert record["public_inputs"] == {key: f.transport.paths[path].decode("ascii")
        for key, path in [("proc_mtd", "/proc/mtd"), ("fw_env_config", "/etc/fw_env.config")]}
    assert record["observation"]["source_markers"] == {"braiins": False, "luxos": True}
    assert record["observation"]["miner_hwid"] == "public-fixture"
    assert "NEVER_EXPORT" not in f.output.read_text()
    assert result.evidence_sha256 == sha(f.output.read_bytes())
    assert result.observation_scope == "observed_during_explicit_read_only_preparation"
    assert result.authorizes_execution is result.persistent_write_authorized is False
    retained = evidence.inspect_am2_unit_layout_evidence(f.output, artifact_dir=f.backup,
        capsule_path=f.capsule, expected_target=f.target, expected_source=evidence.SOURCE_LUXOS_DUAL_UBI)
    assert retained.to_dict()["current_unit_verified"] is False
    assert retained.to_dict()["remote_readback_authenticated"] is False
    assert retained.to_dict()["global_dialect_proven"] is False
    assert result.to_dict()["retained_report"]["authorizes_execution"] is False


@pytest.mark.parametrize("confirmation", [False, None, 1, "yes", [], {}])
def test_explicit_confirmation_precedes_contact_or_artifact_owners(prepared_inputs, confirmation):
    f = prepared_inputs
    with pytest.raises(ValueError, match="explicit read-only"):
        f.prepare(confirm_read_only_contact=confirmation)
    assert f.calls == [] and not f.output.exists()


def test_default_observer_twelve_fields_and_verifier_none_remain_compatible(prepared_inputs):
    f = prepared_inputs
    observation = capture.observe_install_source(f.transport, f.target)
    assert set(observation) == {"board_target", "model", "compatible", "mac", "boot_id",
        "source_layout", "firmware", "configured_sku_target", "identity_scope",
        "proc_mtd_sha256", "environment", "firmware_fingerprint"}
    assert capture.verify_dual_ubi_backup(f.transport, f.backup, observation, f.manifest) is None
    assert f.transport.opens == f.transport.closes == 0
    assert f.transport.hashes == 10


@pytest.mark.parametrize("bad", [None, 1, "yes", [], {}])
def test_verifier_public_return_option_rejects_nonboolean_before_work(prepared_inputs, bad):
    f = prepared_inputs
    with pytest.raises(ValueError, match="boolean"):
        capture.verify_dual_ubi_backup(f.transport, f.backup, {}, f.manifest,
                                       return_public_observation=bad)
    assert f.calls == []


def test_braiins_or_foreign_backup_cannot_produce_lux_record(prepared_inputs):
    f = prepared_inputs
    del f.transport.paths["/config/luxminer.toml"]
    f.transport.paths["/etc/bos_version"] = b"authored-braiins"
    with pytest.raises(ValueError, match="exact observed LuxOS"):
        f.prepare(confirm_read_only_contact=True)
    assert f.transport.closes == 1 and not f.output.exists()
    assert not any(c[0] == "backup-owner-double" for c in f.calls)


@pytest.mark.parametrize("field,value", [("firmware", "braiinsos"), ("mac", "02:00:00:00:00:02"),
                                         ("board_target", "am2-s19pro")])
def test_backup_identity_cannot_be_relabelled_from_live_observation(prepared_inputs, field, value):
    f = prepared_inputs
    f.manifest["miner"][field] = value
    f.manifest_path.write_text(json.dumps(f.manifest))
    with pytest.raises(ValueError, match="backup unit/source"):
        f.prepare(confirm_read_only_contact=True)
    assert f.transport.closes == 1 and not f.output.exists()


@pytest.mark.parametrize("drift", ["boot", "public-config"])
def test_final_observation_and_raw_public_config_must_remain_equal(prepared_inputs, drift):
    f = prepared_inputs

    def change(count):
        if count == 10:
            if drift == "boot":
                f.transport.paths["/proc/sys/kernel/random/boot_id"] = b"12345678-1234-1234-1234-123456789abd\n"
            else:
                f.transport.paths["/etc/fw_env.config"] += b"# changed but still valid geometry\n"

    f.transport.on_hash = change
    with pytest.raises(ValueError, match="changed"):
        f.prepare(confirm_read_only_contact=True)
    assert f.transport.closes == 1 and not f.output.exists()


def test_primary_and_transport_close_errors_both_survive(prepared_inputs):
    f = prepared_inputs
    f.transport.fw_error = f.transport.close_error = True
    with pytest.raises(ValueError) as error:
        f.prepare(confirm_read_only_contact=True)
    assert "authored-env-failure" in str(error.value)
    assert "authored-close-failure" in str(error.value)
    assert f.transport.closes == 1 and not f.output.exists()


def test_input_manifest_drift_after_verification_refuses_record(prepared_inputs):
    f = prepared_inputs
    f.transport.on_close = lambda: f.manifest_path.write_text(json.dumps(f.manifest) + "\n")
    with pytest.raises(ValueError, match="inputs changed"):
        f.prepare(confirm_read_only_contact=True)
    assert not f.output.exists()


def test_environment_replacement_even_with_crc_valid_same_hwid_is_refused(prepared_inputs):
    f = prepared_inputs
    old = f.env_path.read_bytes()
    # Tail is outside CRC-checked records but remains part of bound mtd4 body.
    f.transport.on_hash = lambda count: f.env_path.write_bytes(old[:-1] + b"\x00") if count == 10 else None
    with pytest.raises(ValueError, match="backup hardware ID"):
        f.prepare(confirm_read_only_contact=True)
    assert f.transport.closes == 1 and not f.output.exists()


def test_existing_output_is_refused_before_any_owner_or_contact(prepared_inputs):
    f = prepared_inputs
    f.output.write_bytes(b"existing")
    with pytest.raises(ValueError, match="new evidence output"):
        f.prepare(confirm_read_only_contact=True)
    assert f.calls == [] and f.output.read_bytes() == b"existing"


def test_output_claim_collision_does_not_replace_foreign_file(prepared_inputs):
    f = prepared_inputs
    f.transport.on_close = lambda: f.output.write_bytes(b"competing-output")
    with pytest.raises(ValueError):
        f.prepare(confirm_read_only_contact=True)
    assert f.output.read_bytes() == b"competing-output"
    assert f.transport.opens == f.transport.closes == 1


@pytest.mark.parametrize("missing", ["host", "O_DIRECTORY", "O_NOFOLLOW", "O_CLOEXEC",
                                     "O_NONBLOCK", "open-dirfd", "stat-dirfd", "stat-nofollow", "fsync"])
def test_unsupported_publication_capability_refuses_before_owners_or_contact(prepared_inputs, monkeypatch, missing):
    f = prepared_inputs
    with monkeypatch.context() as patch:
        if missing == "host":
            patch.setattr(evidence.os, "name", "nt")
        elif missing.startswith("O_"):
            patch.setattr(evidence.os, missing, 0)
        elif missing == "open-dirfd":
            patch.setattr(evidence.os, "supports_dir_fd", evidence.os.supports_dir_fd - {evidence.os.open})
        elif missing == "stat-dirfd":
            patch.setattr(evidence.os, "supports_dir_fd", evidence.os.supports_dir_fd - {evidence.os.stat})
        elif missing == "stat-nofollow":
            patch.setattr(evidence.os, "supports_follow_symlinks",
                          evidence.os.supports_follow_symlinks - {evidence.os.stat})
        else:
            patch.setattr(evidence.os, "fsync", None)
        with pytest.raises(evidence.Am2UnitLayoutEvidenceError, match="capabilities required before contact"):
            f.prepare(confirm_read_only_contact=True)
    assert f.calls == []
    assert f.transport.opens == f.transport.closes == f.transport.hashes == 0
    assert not f.output.exists()
