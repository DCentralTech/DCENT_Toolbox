"""No-contact and mocked tests for the Experimental CV1835 runtime lane."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import replace
from pathlib import Path

import pytest

from dcent_toolbox.core.cv1835_nvdata_prep import (
    ADMITTED_RUNTIME_HELPER,
    ADMITTED_SOURCE_RUNTIME,
    RAW_BOOT_HELPER_SHA256,
    RAW_BOOTOS_SHA256,
    RAW_OVERLAY_SHA256,
    RAW_UPDATEOS_SHA256,
    Cv1835OpenRuntimeEvidence,
    prepare_cv1835_nvdata_runtime_bundle,
)
from dcent_toolbox.core.cv1835_nvdata_runtime import (
    CANDIDATE_ROOT,
    EXPECTED_FW_INFO_SHA256,
    EXPECTED_SUBTYPE_SHA256,
    SERVICE_BUNDLE_LOCK_PATH,
    SERVICE_BUNDLE_ROOT,
    Cv1835ReinjectionAuthorization,
    Cv1835RuntimeAuthorization,
    Cv1835RuntimeRefused,
    Cv1835RuntimeRemoteError,
    Cv1835ServiceBundleAuthorization,
    plan_cv1835_external_reinjection,
    plan_cv1835_runtime_staging,
    preflight_cv1835_open_runtime,
    preflight_cv1835_reinjection_state,
    reinjection_confirmation_token,
    rollback_confirmation_token,
    rollback_cv1835_runtime_candidate,
    rollback_cv1835_service_bundle,
    service_bundle_rollback_token,
    service_bundle_stage_token,
    stage_confirmation_token,
    stage_cv1835_runtime_candidate,
    stage_verified_cv1835_service_bundle,
    trigger_cv1835_external_reinjection,
    verify_cv1835_external_reinjection,
)


VENDOR_HASHES = {
    "/nvdata/anthillos/scripts/boot": RAW_BOOT_HELPER_SHA256,
    "/nvdata/anthillos/scripts/bootos.sh": RAW_BOOTOS_SHA256,
    "/nvdata/anthillos/scripts/updateos.sh": RAW_UPDATEOS_SHA256,
    "/nvdata/anthillos/overlay.tar.gz": RAW_OVERLAY_SHA256,
}


class FakeSession:
    """Small in-memory SSH surface; it never opens a socket."""

    def __init__(self) -> None:
        self.commands: list[str] = []
        self.uploads: list[str] = []
        self.reinjection_commands: list[str] = []
        self.files: dict[str, bytes] = {}
        self.modes: dict[str, str] = {}
        self.directories = {
            "/nvdata",
            "/nvdata/anthillos",
            "/nvdata/anthillos/config",
        }
        self.corrupt_after_publish = False
        self.transport_secret_failure = False
        self.uid = "0"
        self.subtype = "CVCtrl_BHB42XXX"
        self.subtype_hash = EXPECTED_SUBTYPE_SHA256
        self.firmware_active = True
        self.firmware_hash = EXPECTED_FW_INFO_SHA256
        self.firmware = {
            "model": "s19jpro",
            "platform": "cv",
            "fw_version": "1.2.6",
            "install_type": "nand",
        }
        self.mount = "/dev/mmcblk0p7|ext4|rw,relatime"
        self.vendor_hashes = dict(VENDOR_HASHES)
        self.free_kib = "1048576"
        self.mutate_mount_when_lock_acquired = False
        self.mutate_vendor_when_lock_acquired = False
        self.reinjection_activates = True

    async def exec_command(self, cmd: str, timeout: float = 30.0) -> tuple[int, str]:
        self.commands.append(cmd)
        if self.transport_secret_failure:
            raise RuntimeError("transport password=SUPERSECRET")
        if cmd == "id -u":
            return 0, f"{self.uid}\n"
        if cmd == "cat /etc/subtype":
            return 0, f"{self.subtype}\n"
        if cmd == "head -c 65537 /etc/fw-info":
            if not self.firmware_active:
                return 1, ""
            return 0, json.dumps(self.firmware)
        if cmd.startswith("command -v "):
            return 0, "/bin/tool\n"
        if cmd.startswith("awk '$2 == \"/nvdata\""):
            return 0, f"{self.mount}\n"
        if cmd == "df -Pk /nvdata | awk 'NR == 2 {print $4}'":
            return 0, f"{self.free_kib}\n"
        if cmd in {
            "test -e /sys/class/cvi-base/base_efuse_shadow",
            "test -b /dev/mmcblk0p5",
            "test -b /dev/mmcblk0p7",
            "test -d /nvdata && test ! -L /nvdata && "
            'test "$(readlink -f /nvdata)" = /nvdata',
            "test -d /nvdata/anthillos && test ! -L /nvdata/anthillos && "
            'test "$(readlink -f /nvdata/anthillos)" = /nvdata/anthillos',
        }:
            return 0, ""
        if cmd.startswith("if test -e "):
            path = cmd.split("if test -e ", 1)[1].split(" ||", 1)[0]
            if path == "/etc/fw-info":
                present = self.firmware_active
            else:
                present = path in self.files or path in self.directories
            return 0, "present\n" if present else "absent\n"
        if cmd.startswith("test -f "):
            path = cmd.split("test -f ", 1)[1].split(" &&", 1)[0]
            root_files = {"/etc/subtype", *self.vendor_hashes}
            if self.firmware_active:
                root_files.add("/etc/fw-info")
            present = path in root_files or path in self.files
            return (0, "") if present else (1, "")
        if cmd.startswith("mkdir -m 700 "):
            path = cmd.rsplit(" ", 1)[1]
            if path in self.directories or path in self.files:
                return 1, ""
            self.directories.add(path)
            if path.endswith(".dcentos-runtime.lock") and self.mutate_mount_when_lock_acquired:
                self.mount = "/dev/mmcblk0p5|ext4|rw,relatime"
            if path.endswith(".dcentos-runtime.lock") and self.mutate_vendor_when_lock_acquired:
                self.vendor_hashes["/nvdata/anthillos/scripts/boot"] = "0" * 64
            return 0, ""
        if cmd.startswith("rmdir "):
            path = cmd.split(" ", 1)[1]
            if path not in self.directories:
                return 1, ""
            self.directories.remove(path)
            return 0, ""
        if cmd.startswith("mv "):
            _, source, target = cmd.split()
            if source not in self.directories:
                return 1, ""
            self._move_tree(source, target)
            if target == CANDIDATE_ROOT and self.corrupt_after_publish:
                self.files[f"{target}/dcentrald"] += b"corrupt"
                self.corrupt_after_publish = False
            if target == SERVICE_BUNDLE_ROOT and self.corrupt_after_publish:
                self.files[f"{target}/usr/sbin/dcentrald"] += b"corrupt"
                self.corrupt_after_publish = False
            return 0, ""
        if cmd.startswith("chmod "):
            _, mode, path = cmd.split()
            if path not in self.files:
                return 1, ""
            self.modes[path] = mode.lstrip("0")
            return 0, ""
        if cmd.startswith("wc -c < "):
            path = cmd.split("<", 1)[1].strip()
            return (0, f"{len(self.files[path])}\n") if path in self.files else (1, "")
        if cmd.startswith("head -c "):
            match = re.fullmatch(r"head -c (\d+) (.+)", cmd)
            assert match
            size, path = int(match.group(1)), match.group(2)
            if path not in self.files:
                return 1, ""
            return 0, self.files[path][:size].decode("utf-8")
        if cmd.startswith("sha256sum "):
            path = cmd.split(" ", 1)[1]
            if path == "/etc/subtype":
                return 0, f"{self.subtype_hash}  {path}\n"
            if path == "/etc/fw-info" and self.firmware_active:
                return 0, f"{self.firmware_hash}  {path}\n"
            if path in self.vendor_hashes:
                return 0, f"{self.vendor_hashes[path]}  {path}\n"
            if path not in self.files:
                return 1, ""
            digest = hashlib.sha256(self.files[path]).hexdigest()
            return 0, f"{digest}  {path}\n"
        if cmd.startswith("stat -c '%s|%a' "):
            path = cmd.split("' ", 1)[1]
            if path not in self.files:
                return 1, ""
            return 0, f"{len(self.files[path])}|{self.modes[path]}\n"
        if cmd.startswith("stat -c '%u|%g|%h' "):
            path = cmd.split("' ", 1)[1]
            root_files = {"/etc/subtype", *self.vendor_hashes}
            if self.firmware_active:
                root_files.add("/etc/fw-info")
            return (0, "0|0|1\n") if path in root_files or path in self.files else (1, "")
        if cmd.startswith(
            "nohup sh -c 'cd /nvdata/anthillos/scripts && timeout 120 ./boot;"
        ):
            self.reinjection_commands.append(cmd)
            assert "/nvdata/anthillos/.dcentos-runtime.lock" in self.directories
            self.directories.remove("/nvdata/anthillos/.dcentos-runtime.lock")
            if self.reinjection_activates:
                self.firmware_active = True
            return 0, "started\n"
        if cmd.startswith("test -d "):
            path = cmd.split("test -d ", 1)[1].split(" &&", 1)[0]
            return (0, "") if path in self.directories else (1, "")
        if cmd == "sync":
            return 0, ""
        raise AssertionError(f"unexpected command: {cmd}")

    async def upload_file(self, local_path: str, remote_path: str) -> None:
        self.uploads.append(remote_path)
        self.files[remote_path] = Path(local_path).read_bytes()
        self.modes[remote_path] = "644"

    async def upload_bytes(
        self, data: bytes, remote_path: str, mode: int = 0o644
    ) -> None:
        self.uploads.append(remote_path)
        self.files[remote_path] = data
        self.modes[remote_path] = f"{mode:o}"

    def _move_tree(self, source: str, target: str) -> None:
        moving_dirs = sorted(
            (path for path in self.directories if path == source or path.startswith(source + "/")),
            key=len,
        )
        moving_files = [path for path in self.files if path.startswith(source + "/")]
        for path in moving_dirs:
            self.directories.remove(path)
            self.directories.add(target + path[len(source) :])
        for path in moving_files:
            new_path = target + path[len(source) :]
            self.files[new_path] = self.files.pop(path)
            self.modes[new_path] = self.modes.pop(path)


def _evidence() -> Cv1835OpenRuntimeEvidence:
    return Cv1835OpenRuntimeEvidence(
        board_target="cv1835-s19jpro",
        soc="cv1835",
        source_runtime=ADMITTED_SOURCE_RUNTIME,
        root_shell=True,
        emmc_device="/dev/mmcblk0",
        config_partition="/dev/mmcblk0p5",
        nvdata_partition="/dev/mmcblk0p7",
        nvdata_mount="/nvdata",
        nvdata_filesystem="ext4",
        anthillos_runtime_helper=ADMITTED_RUNTIME_HELPER,
    )


def _bundle(tmp_path: Path) -> Path:
    payload = tmp_path / "runtime-input"
    config = tmp_path / "config-input"
    payload.write_bytes(b"runtime-payload")
    config.write_text('{"pool":"redacted-at-output"}\n', encoding="utf-8")
    output = tmp_path / "bundle"
    prepare_cv1835_nvdata_runtime_bundle(
        payload_path=payload,
        config_path=config,
        output_dir=output,
        evidence=_evidence(),
    )
    return output


def _authorization(target: str = "192.0.2.10") -> Cv1835RuntimeAuthorization:
    return Cv1835RuntimeAuthorization(
        operation="stage",
        target=target,
        board_target="cv1835-s19jpro",
        allow_nvdata_candidate_write=True,
        acknowledge_external_reinjection_required=True,
        confirmation_token=stage_confirmation_token(target),
    )


def _reinjection_authorization(
    target: str = "192.0.2.10", deployment_id: str = "0123456789abcdef"
) -> Cv1835ReinjectionAuthorization:
    return Cv1835ReinjectionAuthorization(
        operation="reinject",
        target=target,
        board_target="cv1835-s19jpro",
        deployment_id=deployment_id,
        allow_vendor_overlay_reinjection=True,
        acknowledge_vendor_helper_volatile_mutations=True,
        acknowledge_vendor_miner_may_start=True,
        acknowledge_no_local_boot_hook=True,
        confirmation_token=reinjection_confirmation_token(target, deployment_id),
    )


def _seed_candidate(session: FakeSession, bundle: Path, deployment_id: str, path: str) -> None:
    manifest_bytes = (bundle / "CV1835_NVDATA_PREPARATION.json").read_bytes()
    manifest = json.loads(manifest_bytes)
    session.directories.add(path)
    for item in manifest["files"]:
        remote_path = f"{path}/{item['name']}"
        session.files[remote_path] = (bundle / item["name"]).read_bytes()
        session.modes[remote_path] = item["mode"].lstrip("0")
    session.files[f"{path}/CV1835_NVDATA_PREPARATION.json"] = manifest_bytes
    session.modes[f"{path}/CV1835_NVDATA_PREPARATION.json"] = "600"
    record = {
        "schema": 1,
        "deployment_id": deployment_id,
        "board_target": "cv1835-s19jpro",
        "source_runtime": ADMITTED_SOURCE_RUNTIME,
        "manifest_sha256": hashlib.sha256(manifest_bytes).hexdigest(),
        "proof_scope": "nvdata_candidate_bytes_readback_verified",
        "external_reinjection_required": True,
        "payload_started": False,
    }
    session.files[f"{path}/.dcentos-deployment.json"] = (
        json.dumps(record, indent=2, sort_keys=True) + "\n"
    ).encode()
    session.modes[f"{path}/.dcentos-deployment.json"] = "600"


def test_plan_validates_bundle_without_any_session_or_contact(tmp_path: Path) -> None:
    plan = plan_cv1835_runtime_staging(target="192.0.2.10", bundle_dir=_bundle(tmp_path))

    assert plan["device_contact"] == "none"
    assert plan["default_action"] == "refuse_contact"
    assert plan["execution_state"] == "not_started"
    assert plan["external_reinjection_required"] is True
    assert plan["automatic_on_device_boot_hook_proven"] is False
    assert plan["payload_start_authorized"] is False
    assert plan["required_confirmation_token"] == (
        "CV1835-STAGE:192.0.2.10:cv1835-s19jpro"
    )


@pytest.mark.asyncio
async def test_typed_preflight_proves_only_exact_already_open_runtime() -> None:
    session = FakeSession()

    result = await preflight_cv1835_open_runtime(
        session=session, target="192.0.2.10", required_bytes=1024
    )

    assert result.identity_state == "exact_already_open_runtime"
    assert result.nvdata_device == "/dev/mmcblk0p7"
    assert result.nvdata_filesystem == "ext4"
    assert result.nvdata_rw is True
    assert result.vendor_hashes == VENDOR_HASHES
    assert session.uploads == []


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("mismatch", "value"),
    [
        ("uid", "1000"),
        ("subtype", "CVCtrl_BHB56XXX"),
        ("subtype_hash", "0" * 64),
        ("firmware_model", "s21"),
        ("firmware_hash", "0" * 64),
        ("mount", "/dev/mmcblk0p5|ext4|rw,relatime"),
        ("vendor_hash", "0" * 64),
        ("free_kib", "0"),
    ],
)
async def test_each_remote_identity_mismatch_blocks_before_any_upload_or_lock(
    tmp_path: Path, mismatch: str, value: str
) -> None:
    session = FakeSession()
    if mismatch == "firmware_model":
        session.firmware["model"] = value
    elif mismatch == "vendor_hash":
        session.vendor_hashes["/nvdata/anthillos/scripts/boot"] = value
    else:
        setattr(session, mismatch, value)

    with pytest.raises((Cv1835RuntimeRefused, Cv1835RuntimeRemoteError)):
        await stage_cv1835_runtime_candidate(
            session=session,
            target="192.0.2.10",
            bundle_dir=_bundle(tmp_path),
            authorization=_authorization(),
            deployment_id="aaaaaaaaaaaaaaaa",
        )

    assert session.uploads == []
    assert not any(command.startswith("mkdir -m 700 ") for command in session.commands)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("operation", "rollback"),
        ("target", "192.0.2.11"),
        ("board_target", "cv1835-s21"),
        ("allow_nvdata_candidate_write", False),
        ("acknowledge_external_reinjection_required", False),
        ("confirmation_token", "wrong"),
    ],
)
async def test_every_authorization_mismatch_refuses_before_contact(
    tmp_path: Path, field: str, value: object
) -> None:
    session = FakeSession()
    authorization = replace(_authorization(), **{field: value})

    with pytest.raises(Cv1835RuntimeRefused, match="authorization"):
        await stage_cv1835_runtime_candidate(
            session=session,
            target="192.0.2.10",
            bundle_dir=_bundle(tmp_path),
            authorization=authorization,
            deployment_id="0123456789abcdef",
        )

    assert session.commands == []
    assert session.uploads == []


@pytest.mark.asyncio
async def test_stage_publishes_verified_candidate_without_starting_it(tmp_path: Path) -> None:
    session = FakeSession()
    deployment_id = "0123456789abcdef"

    result = await stage_cv1835_runtime_candidate(
        session=session,
        target="192.0.2.10",
        bundle_dir=_bundle(tmp_path),
        authorization=_authorization(),
        deployment_id=deployment_id,
    )

    assert result.proof_scope == "nvdata_candidate_bytes_readback_verified"
    assert result.readback_verified is True
    assert result.prior_candidate_preserved is False
    assert result.payload_started is False
    assert result.boot_hook_installed is False
    assert result.os_install_proven is False
    assert result.raw_storage_written is False
    assert CANDIDATE_ROOT in session.directories
    assert f"{CANDIDATE_ROOT}/dcentrald" in session.files
    assert "/nvdata/anthillos/.dcentos-runtime.lock" not in session.directories


@pytest.mark.asyncio
@pytest.mark.parametrize("phase", ["staging", "publication"])
@pytest.mark.parametrize("prior_candidate", [False, True])
async def test_coherent_remote_candidate_substitution_cannot_replace_selected_bundle(
    tmp_path: Path, phase: str, prior_candidate: bool
) -> None:
    class SubstitutingSession(FakeSession):
        def substitute(self, path: str) -> None:
            # Replace all three mutually consistent records. Checking the
            # remote files only against each other cannot detect this fault.
            replacement = b"different-runtime-candidate"
            self.files[f"{path}/dcentrald"] = replacement
            manifest_path = f"{path}/CV1835_NVDATA_PREPARATION.json"
            manifest = json.loads(self.files[manifest_path])
            payload = next(item for item in manifest["files"] if item["name"] == "dcentrald")
            payload["size"] = len(replacement)
            payload["sha256"] = hashlib.sha256(replacement).hexdigest()
            manifest_raw = (json.dumps(manifest, sort_keys=True) + "\n").encode()
            self.files[manifest_path] = manifest_raw
            record_path = f"{path}/.dcentos-deployment.json"
            record = json.loads(self.files[record_path])
            record["manifest_sha256"] = hashlib.sha256(manifest_raw).hexdigest()
            self.files[record_path] = (json.dumps(record, sort_keys=True) + "\n").encode()

        async def upload_bytes(self, data, remote_path, mode=0o644):
            await super().upload_bytes(data, remote_path, mode)
            if phase == "staging" and remote_path.endswith("/.dcentos-deployment.json"):
                self.substitute(remote_path.rsplit("/", 1)[0])

        async def exec_command(self, cmd, timeout=30.0):
            result = await super().exec_command(cmd, timeout)
            if phase == "publication" and cmd.startswith("mv ") and cmd.endswith(" " + CANDIDATE_ROOT):
                # Alter only the new deployment, not its automatic restoration.
                if ".dcentos-runtime-stage." in cmd:
                    self.substitute(CANDIDATE_ROOT)
            return result

    session = SubstitutingSession()
    bundle = _bundle(tmp_path)
    if prior_candidate:
        _seed_candidate(session, bundle, "1111111111111111", CANDIDATE_ROOT)
    original_payload = (bundle / "dcentrald").read_bytes()
    original_manifest = (bundle / "CV1835_NVDATA_PREPARATION.json").read_bytes()

    with pytest.raises((Cv1835RuntimeRefused, Cv1835RuntimeRemoteError)):
        await stage_cv1835_runtime_candidate(
            session=session,
            target="192.0.2.10",
            bundle_dir=bundle,
            authorization=_authorization(),
            deployment_id="2222222222222222",
        )

    if prior_candidate:
        assert session.files[f"{CANDIDATE_ROOT}/dcentrald"] == original_payload
        assert session.files[f"{CANDIDATE_ROOT}/CV1835_NVDATA_PREPARATION.json"] == original_manifest
        record = json.loads(session.files[f"{CANDIDATE_ROOT}/.dcentos-deployment.json"])
        assert record["deployment_id"] == "1111111111111111"
    else:
        assert CANDIDATE_ROOT not in session.directories
    failed = "/nvdata/anthillos/.dcentos-runtime-failed.2222222222222222"
    assert session.files[f"{failed}/dcentrald"] == b"different-runtime-candidate"
    assert "/nvdata/anthillos/.dcentos-runtime.lock" not in session.directories
    assert session.reinjection_commands == []


@pytest.mark.asyncio
async def test_stage_revalidates_identity_after_transaction_lock(tmp_path: Path) -> None:
    session = FakeSession()
    session.mutate_mount_when_lock_acquired = True

    with pytest.raises(Cv1835RuntimeRefused, match="partition"):
        await stage_cv1835_runtime_candidate(
            session=session,
            target="192.0.2.10",
            bundle_dir=_bundle(tmp_path),
            authorization=_authorization(),
            deployment_id="abababababababab",
        )

    assert session.uploads == []
    assert "/nvdata/anthillos/.dcentos-runtime.lock" not in session.directories


@pytest.mark.asyncio
async def test_existing_unmanaged_candidate_refuses_before_upload(tmp_path: Path) -> None:
    session = FakeSession()
    session.directories.add(CANDIDATE_ROOT)

    with pytest.raises((Cv1835RuntimeRefused, Cv1835RuntimeRemoteError)):
        await stage_cv1835_runtime_candidate(
            session=session,
            target="192.0.2.10",
            bundle_dir=_bundle(tmp_path),
            authorization=_authorization(),
            deployment_id="0123456789abcdef",
        )

    assert session.uploads == []
    assert CANDIDATE_ROOT in session.directories


@pytest.mark.asyncio
async def test_post_publish_failure_restores_verified_prior_candidate(tmp_path: Path) -> None:
    session = FakeSession()
    bundle = _bundle(tmp_path)
    _seed_candidate(session, bundle, "1111111111111111", CANDIDATE_ROOT)
    session.corrupt_after_publish = True

    with pytest.raises(Cv1835RuntimeRemoteError, match="automatic rollback completed"):
        await stage_cv1835_runtime_candidate(
            session=session,
            target="192.0.2.10",
            bundle_dir=bundle,
            authorization=_authorization(),
            deployment_id="2222222222222222",
        )

    old_record = json.loads(session.files[f"{CANDIDATE_ROOT}/.dcentos-deployment.json"])
    assert old_record["deployment_id"] == "1111111111111111"
    assert "/nvdata/anthillos/.dcentos-runtime-failed.2222222222222222" in (
        session.directories
    )


@pytest.mark.asyncio
async def test_post_publish_failure_without_prior_candidate_leaves_candidate_absent(
    tmp_path: Path,
) -> None:
    session = FakeSession()
    session.corrupt_after_publish = True

    with pytest.raises(Cv1835RuntimeRemoteError, match="automatic rollback completed"):
        await stage_cv1835_runtime_candidate(
            session=session,
            target="192.0.2.10",
            bundle_dir=_bundle(tmp_path),
            authorization=_authorization(),
            deployment_id="3333333333333333",
        )

    assert CANDIDATE_ROOT not in session.directories
    assert "/nvdata/anthillos/.dcentos-runtime-failed.3333333333333333" in (
        session.directories
    )


@pytest.mark.asyncio
async def test_explicit_rollback_restores_backup_with_readback(tmp_path: Path) -> None:
    session = FakeSession()
    bundle = _bundle(tmp_path)
    _seed_candidate(session, bundle, "4444444444444444", CANDIDATE_ROOT)
    new_id = "5555555555555555"
    await stage_cv1835_runtime_candidate(
        session=session,
        target="192.0.2.10",
        bundle_dir=bundle,
        authorization=_authorization(),
        deployment_id=new_id,
    )
    rollback_auth = Cv1835RuntimeAuthorization(
        operation="rollback",
        target="192.0.2.10",
        board_target="cv1835-s19jpro",
        allow_nvdata_candidate_write=True,
        acknowledge_external_reinjection_required=True,
        confirmation_token=rollback_confirmation_token("192.0.2.10", new_id),
    )

    result = await rollback_cv1835_runtime_candidate(
        session=session,
        target="192.0.2.10",
        authorization=rollback_auth,
        deployment_id=new_id,
    )

    record = json.loads(session.files[f"{CANDIDATE_ROOT}/.dcentos-deployment.json"])
    assert record["deployment_id"] == "4444444444444444"
    assert result.proof_scope == "nvdata_candidate_rollback_readback_verified"
    assert result.payload_started is False
    assert f"/nvdata/anthillos/.dcentos-runtime-withdrawn.{new_id}" in session.directories


@pytest.mark.asyncio
async def test_explicit_rollback_without_predecessor_withdraws_candidate(tmp_path: Path) -> None:
    session = FakeSession()
    deployment_id = "7777777777777777"
    await stage_cv1835_runtime_candidate(
        session=session,
        target="192.0.2.10",
        bundle_dir=_bundle(tmp_path),
        authorization=_authorization(),
        deployment_id=deployment_id,
    )
    authorization = Cv1835RuntimeAuthorization(
        operation="rollback",
        target="192.0.2.10",
        board_target="cv1835-s19jpro",
        allow_nvdata_candidate_write=True,
        acknowledge_external_reinjection_required=True,
        confirmation_token=rollback_confirmation_token("192.0.2.10", deployment_id),
    )

    result = await rollback_cv1835_runtime_candidate(
        session=session,
        target="192.0.2.10",
        authorization=authorization,
        deployment_id=deployment_id,
    )

    assert result.readback_verified is True
    assert CANDIDATE_ROOT not in session.directories
    assert f"/nvdata/anthillos/.dcentos-runtime-withdrawn.{deployment_id}" in (
        session.directories
    )


@pytest.mark.asyncio
async def test_transport_exception_redacts_underlying_secret() -> None:
    session = FakeSession()
    session.transport_secret_failure = True

    with pytest.raises(Cv1835RuntimeRemoteError) as captured:
        await preflight_cv1835_open_runtime(session=session, target="192.0.2.10")

    assert "SUPERSECRET" not in str(captured.value)


@pytest.mark.asyncio
async def test_all_executor_commands_exclude_destructive_storage_boot_and_runtime_actions(
    tmp_path: Path,
) -> None:
    session = FakeSession()
    await stage_cv1835_runtime_candidate(
        session=session,
        target="192.0.2.10",
        bundle_dir=_bundle(tmp_path),
        authorization=_authorization(),
        deployment_id="6666666666666666",
    )

    joined = "\n".join(session.commands).lower()
    for forbidden in (
        " dd ",
        "gdisk",
        "parted",
        "fdisk",
        "blkdiscard",
        "mkfs",
        "flash_erase",
        "nandwrite",
        "fw_setenv",
        "reboot",
        "insmod",
        "modprobe",
        "devmem",
        "/dev/mem",
        "/sys/class/gpio",
        "systemctl",
        "killall",
    ):
        assert forbidden not in joined
    assert not re.search(r">\s*/dev/mmcblk", joined)


def test_external_reinjection_plan_is_no_contact_and_truth_scoped() -> None:
    plan = plan_cv1835_external_reinjection(
        target="192.0.2.10", deployment_id="0123456789abcdef"
    )

    assert plan["device_contact"] == "none"
    assert plan["default_action"] == "refuse_contact"
    assert plan["external_janitor_mode"] == "explicit_one_shot_only"
    assert plan["automatic_on_device_boot_hook_proven"] is False
    assert plan["local_dcent_payload_start_authorized"] is False
    assert plan["vendor_helper_timeout_seconds"] == 120
    assert plan["required_confirmation_token"] == (
        "CV1835-REINJECT:192.0.2.10:cv1835-s19jpro:0123456789abcdef"
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("operation", "stage"),
        ("target", "192.0.2.11"),
        ("board_target", "cv1835-s21"),
        ("deployment_id", "1111111111111111"),
        ("allow_vendor_overlay_reinjection", False),
        ("acknowledge_vendor_helper_volatile_mutations", False),
        ("acknowledge_vendor_miner_may_start", False),
        ("acknowledge_no_local_boot_hook", False),
        ("confirmation_token", "wrong"),
    ],
)
async def test_each_reinjection_authorization_gate_refuses_before_contact(
    field: str, value: object
) -> None:
    session = FakeSession()
    authorization = replace(_reinjection_authorization(), **{field: value})

    with pytest.raises(Cv1835RuntimeRefused, match="authorization"):
        await trigger_cv1835_external_reinjection(
            session=session,
            target="192.0.2.10",
            deployment_id="0123456789abcdef",
            authorization=authorization,
        )

    assert session.commands == []


@pytest.mark.asyncio
async def test_inactive_reinjection_preflight_verifies_candidate_and_exact_substrate(
    tmp_path: Path,
) -> None:
    session = FakeSession()
    session.firmware_active = False
    deployment_id = "0123456789abcdef"
    _seed_candidate(session, _bundle(tmp_path), deployment_id, CANDIDATE_ROOT)

    result = await preflight_cv1835_reinjection_state(
        session=session, target="192.0.2.10", deployment_id=deployment_id
    )

    assert result.anthillos_active is False
    assert result.runtime_state.endswith("inactive_stock_root")
    assert result.subtype_sha256 == EXPECTED_SUBTYPE_SHA256
    assert result.firmware_sha256 is None
    assert result.candidate_readback_verified is True
    assert result.rollback_present is False
    assert session.uploads == []


@pytest.mark.asyncio
async def test_reinjection_trigger_runs_only_exact_bounded_vendor_helper(
    tmp_path: Path,
) -> None:
    session = FakeSession()
    session.firmware_active = False
    deployment_id = "0123456789abcdef"
    _seed_candidate(session, _bundle(tmp_path), deployment_id, CANDIDATE_ROOT)

    result = await trigger_cv1835_external_reinjection(
        session=session,
        target="192.0.2.10",
        deployment_id=deployment_id,
        authorization=_reinjection_authorization(),
    )

    assert result.trigger_started is True
    assert result.already_active is False
    assert result.verification_required is True
    assert result.local_dcent_payload_started is False
    assert len(session.reinjection_commands) == 1
    command = session.reinjection_commands[0]
    assert "timeout 120 ./boot" in command
    assert "nohup sh -c" in command
    assert CANDIDATE_ROOT not in command
    assert "/tmp/" not in command
    assert ">/dev/null 2>&1 </dev/null" in command
    assert result.log_path is None


@pytest.mark.asyncio
async def test_reinjection_active_exact_runtime_is_noop(tmp_path: Path) -> None:
    session = FakeSession()
    deployment_id = "0123456789abcdef"
    _seed_candidate(session, _bundle(tmp_path), deployment_id, CANDIDATE_ROOT)

    result = await trigger_cv1835_external_reinjection(
        session=session,
        target="192.0.2.10",
        deployment_id=deployment_id,
        authorization=_reinjection_authorization(),
    )

    assert result.trigger_started is False
    assert result.already_active is True
    assert session.reinjection_commands == []
    assert "/nvdata/anthillos/.dcentos-runtime.lock" not in session.directories


@pytest.mark.asyncio
async def test_reinjection_revalidates_vendor_hash_after_lock(tmp_path: Path) -> None:
    session = FakeSession()
    session.firmware_active = False
    session.mutate_vendor_when_lock_acquired = True
    deployment_id = "0123456789abcdef"
    _seed_candidate(session, _bundle(tmp_path), deployment_id, CANDIDATE_ROOT)

    with pytest.raises(Cv1835RuntimeRefused, match="vendor evidence hash"):
        await trigger_cv1835_external_reinjection(
            session=session,
            target="192.0.2.10",
            deployment_id=deployment_id,
            authorization=_reinjection_authorization(),
        )

    assert session.reinjection_commands == []
    assert "/nvdata/anthillos/.dcentos-runtime.lock" not in session.directories


@pytest.mark.asyncio
async def test_reinjection_refuses_transaction_lock_contention(tmp_path: Path) -> None:
    session = FakeSession()
    session.firmware_active = False
    session.directories.add("/nvdata/anthillos/.dcentos-runtime.lock")
    deployment_id = "0123456789abcdef"
    _seed_candidate(session, _bundle(tmp_path), deployment_id, CANDIDATE_ROOT)

    with pytest.raises(Cv1835RuntimeRefused, match="lock is already held"):
        await trigger_cv1835_external_reinjection(
            session=session,
            target="192.0.2.10",
            deployment_id=deployment_id,
            authorization=_reinjection_authorization(),
        )

    assert session.reinjection_commands == []


@pytest.mark.asyncio
async def test_reinjection_reconnect_verifies_exact_runtime_candidate_and_rollback(
    tmp_path: Path,
) -> None:
    session = FakeSession()
    session.firmware_active = False
    bundle = _bundle(tmp_path)
    deployment_id = "0123456789abcdef"
    rollback_id = "1111111111111111"
    rollback_path = f"/nvdata/anthillos/.dcentos-runtime-backup.{deployment_id}"
    _seed_candidate(session, bundle, deployment_id, CANDIDATE_ROOT)
    _seed_candidate(session, bundle, rollback_id, rollback_path)

    trigger = await trigger_cv1835_external_reinjection(
        session=session,
        target="192.0.2.10",
        deployment_id=deployment_id,
        authorization=_reinjection_authorization(),
    )
    result = await verify_cv1835_external_reinjection(
        session=session,
        target="192.0.2.10",
        deployment_id=deployment_id,
        expected_rollback_present=trigger.pretrigger_rollback_present,
        expected_rollback_deployment_id=trigger.pretrigger_rollback_deployment_id,
    )

    assert trigger.pretrigger_rollback_deployment_id == rollback_id
    assert result.vendor_overlay_active is True
    assert result.vendor_runtime_hash_verified is True
    assert result.candidate_readback_verified is True
    assert result.candidate_rollback_preserved is True
    assert result.local_dcent_payload_started is False
    assert result.local_boot_hook_installed is False
    assert result.raw_storage_written is False


@pytest.mark.asyncio
async def test_reinjection_verify_refuses_if_helper_does_not_activate_exact_runtime(
    tmp_path: Path,
) -> None:
    session = FakeSession()
    session.firmware_active = False
    session.reinjection_activates = False
    deployment_id = "0123456789abcdef"
    _seed_candidate(session, _bundle(tmp_path), deployment_id, CANDIDATE_ROOT)

    trigger = await trigger_cv1835_external_reinjection(
        session=session,
        target="192.0.2.10",
        deployment_id=deployment_id,
        authorization=_reinjection_authorization(),
    )
    with pytest.raises(Cv1835RuntimeRefused, match="postcondition is not active"):
        await verify_cv1835_external_reinjection(
            session=session,
            target="192.0.2.10",
            deployment_id=deployment_id,
            expected_rollback_present=trigger.pretrigger_rollback_present,
            expected_rollback_deployment_id=(
                trigger.pretrigger_rollback_deployment_id
            ),
        )


@pytest.mark.asyncio
async def test_reinjection_verify_refuses_changed_rollback_state(tmp_path: Path) -> None:
    session = FakeSession()
    session.firmware_active = False
    bundle = _bundle(tmp_path)
    deployment_id = "0123456789abcdef"
    rollback_path = f"/nvdata/anthillos/.dcentos-runtime-backup.{deployment_id}"
    _seed_candidate(session, bundle, deployment_id, CANDIDATE_ROOT)
    _seed_candidate(session, bundle, "1111111111111111", rollback_path)

    trigger = await trigger_cv1835_external_reinjection(
        session=session,
        target="192.0.2.10",
        deployment_id=deployment_id,
        authorization=_reinjection_authorization(),
    )
    session._move_tree(rollback_path, f"{rollback_path}.unexpected")

    with pytest.raises(Cv1835RuntimeRefused, match="rollback state changed"):
        await verify_cv1835_external_reinjection(
            session=session,
            target="192.0.2.10",
            deployment_id=deployment_id,
            expected_rollback_present=trigger.pretrigger_rollback_present,
            expected_rollback_deployment_id=(
                trigger.pretrigger_rollback_deployment_id
            ),
        )


@pytest.mark.asyncio
async def test_reinjection_commands_exclude_raw_storage_boot_chain_and_dcent_start(
    tmp_path: Path,
) -> None:
    session = FakeSession()
    session.firmware_active = False
    deployment_id = "0123456789abcdef"
    _seed_candidate(session, _bundle(tmp_path), deployment_id, CANDIDATE_ROOT)

    await trigger_cv1835_external_reinjection(
        session=session,
        target="192.0.2.10",
        deployment_id=deployment_id,
        authorization=_reinjection_authorization(),
    )

    joined = "\n".join(session.commands).lower()
    for forbidden in (
        " dd ",
        "gdisk",
        "parted",
        "fdisk",
        "blkdiscard",
        "mkfs",
        "flash_erase",
        "nandwrite",
        "fw_setenv",
        "reboot",
        "fip",
    ):
        assert forbidden not in joined
    assert not re.search(r">\s*/dev/mmcblk", joined)
    payload_path = f"{CANDIDATE_ROOT}/dcentrald"
    payload_commands = [command for command in session.commands if payload_path in command]
    assert payload_commands
    assert all(
        command.startswith(("sha256sum ", "stat -c "))
        for command in payload_commands
    )


# --------------------------------------------------------------------------
# Layer A universal /nvdata/dcentos/service-v1 Ed25519-verified service bundle
# --------------------------------------------------------------------------


def _build_ephemeral_signed_service_archive(
    *,
    board_target: str,
    starting_firmware: str,
    channel: str,
    monkeypatch,
    tamper_signature: bool = False,
):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    from dcent_toolbox.core import cv1835_release_candidate as pkg
    from dcent_toolbox.core import install_package, signed_runtime_image
    from dcent_toolbox.core.cv1835_service_route import product_identity
    from tests.fixtures.cv1835_b5.service_elf import structural_aarch64

    priv = Ed25519PrivateKey.generate()
    pub_bytes = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    monkeypatch.setattr(
        install_package, "DEFAULT_RELEASE_PUBKEY_HEXES", (pub_bytes.hex(),)
    )

    # Embed the ephemeral per-run public key into the structural ELF identity header.
    elf = bytearray(structural_aarch64())
    key_offset = 256 + len(signed_runtime_image.BUILD_PROFILE) + 4
    elf[key_offset : key_offset + 32] = pub_bytes

    release_dir = Path(__file__).resolve().parents[2] / "dcentos/scripts/cv1835_release"
    identity = product_identity(board_target, starting_firmware)
    payload = pkg.ServicePayload(
        identity=identity,
        channel=channel,
        daemon=bytes(elf),
        entry=(release_dir / "entry").read_bytes(),
        defaults=(release_dir / "defaults.toml").read_bytes(),
    )
    signature = priv.sign(payload.manifest())
    archive = payload.pack(signature, pub_bytes)
    if tamper_signature:
        mutated = bytearray(archive)
        # Flip the last byte of the signature inside the tar archive.
        sig_index = archive.index(signature)
        mutated[sig_index + 63] ^= 0xFF
        archive = bytes(mutated)
    return archive, identity, pub_bytes


def _service_stage_auth(
    *, target: str, board_target: str, starting_firmware: str, channel: str
) -> Cv1835ServiceBundleAuthorization:
    return Cv1835ServiceBundleAuthorization(
        operation="stage-service-bundle",
        target=target,
        board_target=board_target,
        starting_firmware=starting_firmware,
        channel=channel,
        allow_nvdata_service_write=True,
        acknowledge_no_boot_chain_mutation=True,
        confirmation_token=service_bundle_stage_token(target, board_target, channel),
    )


def _service_rollback_auth(
    *,
    target: str,
    board_target: str,
    starting_firmware: str,
    channel: str,
    deployment_id: str,
) -> Cv1835ServiceBundleAuthorization:
    return Cv1835ServiceBundleAuthorization(
        operation="rollback-service-bundle",
        target=target,
        board_target=board_target,
        starting_firmware=starting_firmware,
        channel=channel,
        allow_nvdata_service_write=True,
        acknowledge_no_boot_chain_mutation=True,
        confirmation_token=service_bundle_rollback_token(
            target, board_target, deployment_id
        ),
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "board_target,starting_firmware,subtype,channel",
    [
        ("cv1835-s19jpro-bhb42601", "vnish-anthillos-1.2.6", "CVCtrl_BHB42XXX", "lab-preview"),
        ("cv1835-s19jpro-nopic-bhb42651", "vnish-anthillos-1.2.6", "CVCtrl_BHB42XXX", "experimental"),
        ("cv1835-s19kpro-nopic-bhb56907", "awesome-1.2.6", "CVCtrl_BHB56XXX", "lab-preview"),
        ("cv1835-s19xp-bhb56801", "awesome-1.2.6", "CVCtrl_BHB56XXX", "experimental"),
        ("cv1835-s19jxp-bhb56804", "awesome-1.2.6", "CVCtrl_BHB56XXX", "lab-preview"),
    ],
)
async def test_layer_a_verified_service_bundle_stage_upgrade_and_rollback(
    monkeypatch,
    board_target: str,
    starting_firmware: str,
    subtype: str,
    channel: str,
) -> None:
    session = FakeSession()
    session.subtype = subtype
    archive, identity, pub_bytes = _build_ephemeral_signed_service_archive(
        board_target=board_target,
        starting_firmware=starting_firmware,
        channel=channel,
        monkeypatch=monkeypatch,
    )
    first_id = "aaaaaaaaaaaaaaaa"
    first = await stage_verified_cv1835_service_bundle(
        session=session,
        target="192.0.2.40",
        archive_bytes=archive,
        observed_identity=identity,
        channel=channel,
        authorization=_service_stage_auth(
            target="192.0.2.40",
            board_target=board_target,
            starting_firmware=starting_firmware,
            channel=channel,
        ),
        deployment_id=first_id,
        trusted_public_key=pub_bytes,
    )
    assert first.ed25519_verified is True
    assert first.readback_verified is True
    assert first.prior_bundle_preserved is False
    assert first.payload_started is False
    assert first.boot_chain_written is False
    assert first.raw_storage_written is False
    assert SERVICE_BUNDLE_LOCK_PATH not in session.directories

    # Second deployment backs up first and can roll back atomically.
    second_id = "bbbbbbbbbbbbbbbb"
    second = await stage_verified_cv1835_service_bundle(
        session=session,
        target="192.0.2.40",
        archive_bytes=archive,
        observed_identity=identity,
        channel=channel,
        authorization=_service_stage_auth(
            target="192.0.2.40",
            board_target=board_target,
            starting_firmware=starting_firmware,
            channel=channel,
        ),
        deployment_id=second_id,
        trusted_public_key=pub_bytes,
    )
    assert second.prior_bundle_preserved is True
    assert second.rollback_path == f"/nvdata/dcentos/.service-backup.{second_id}"

    rolled = await rollback_cv1835_service_bundle(
        session=session,
        target="192.0.2.40",
        board_target=board_target,
        starting_firmware=starting_firmware,
        authorization=_service_rollback_auth(
            target="192.0.2.40",
            board_target=board_target,
            starting_firmware=starting_firmware,
            channel=channel,
            deployment_id=second_id,
        ),
        deployment_id=second_id,
    )
    assert rolled.operation == "rollback-service-bundle"
    assert rolled.readback_verified is True
    assert rolled.boot_chain_written is False
    assert rolled.raw_storage_written is False
    active_record = json.loads(
        session.files[f"{SERVICE_BUNDLE_ROOT}/.dcentos-service-deployment.json"].decode("utf-8")
    )
    assert active_record["deployment_id"] == first_id

    # Assert zero boot-chain / raw-eMMC / devmem commands ever touched the session.
    joined = "\n".join(session.commands).lower()
    for forbidden in (
        " dd ", "blkdiscard", "gdisk", "fdisk", "devmem",
        "mmcblk0p1", "fip", "gpt", "fw_setenv", "reboot",
    ):
        assert forbidden not in joined


@pytest.mark.asyncio
async def test_layer_a_refuses_bad_ed25519_sig_and_mismatched_subtype_before_write(
    monkeypatch,
) -> None:
    board_target = "cv1835-s19kpro-nopic-bhb56902"
    starting_firmware = "awesome-1.2.6"
    tampered, identity, pub_bytes = _build_ephemeral_signed_service_archive(
        board_target=board_target,
        starting_firmware=starting_firmware,
        channel="lab-preview",
        monkeypatch=monkeypatch,
        tamper_signature=True,
    )
    session = FakeSession()
    session.subtype = "CVCtrl_BHB56XXX"
    with pytest.raises(Cv1835RuntimeRefused, match="Ed25519 or contract verification failed"):
        await stage_verified_cv1835_service_bundle(
            session=session,
            target="192.0.2.41",
            archive_bytes=tampered,
            observed_identity=identity,
            channel="lab-preview",
            authorization=_service_stage_auth(
                target="192.0.2.41",
                board_target=board_target,
                starting_firmware=starting_firmware,
                channel="lab-preview",
            ),
            deployment_id="cccccccccccccccc",
            trusted_public_key=pub_bytes,
        )
    # Refused locally BEFORE any remote contact!
    assert session.commands == []
    assert session.uploads == []

    # Legacy collapsed target refused before contact.
    with pytest.raises(Cv1835RuntimeRefused, match="not a registered M1"):
        service_bundle_stage_token("192.0.2.41", "cv1835-s19kpro", "lab-preview")

    # Valid signed archive against wrong remote controller subtype refuses before write!
    valid, identity, pub_bytes = _build_ephemeral_signed_service_archive(
        board_target=board_target,
        starting_firmware=starting_firmware,
        channel="lab-preview",
        monkeypatch=monkeypatch,
    )
    wrong_board = FakeSession()
    wrong_board.subtype = "CVCtrl_BHB42XXX"
    with pytest.raises(Cv1835RuntimeRefused, match="remote board subtype"):
        await stage_verified_cv1835_service_bundle(
            session=wrong_board,
            target="192.0.2.41",
            archive_bytes=valid,
            observed_identity=identity,
            channel="lab-preview",
            authorization=_service_stage_auth(
                target="192.0.2.41",
                board_target=board_target,
                starting_firmware=starting_firmware,
                channel="lab-preview",
            ),
            deployment_id="dddddddddddddddd",
            trusted_public_key=pub_bytes,
        )
    assert wrong_board.uploads == []

    # Post-publish readback corruption automatically rolls back to prior bundle.
    corrupt_session = FakeSession()
    corrupt_session.subtype = "CVCtrl_BHB56XXX"
    await stage_verified_cv1835_service_bundle(
        session=corrupt_session,
        target="192.0.2.42",
        archive_bytes=valid,
        observed_identity=identity,
        channel="lab-preview",
        authorization=_service_stage_auth(
            target="192.0.2.42",
            board_target=board_target,
            starting_firmware=starting_firmware,
            channel="lab-preview",
        ),
        deployment_id="1111111111111111",
        trusted_public_key=pub_bytes,
    )
    corrupt_session.corrupt_after_publish = True
    with pytest.raises(Cv1835RuntimeRemoteError, match="automatic rollback completed"):
        await stage_verified_cv1835_service_bundle(
            session=corrupt_session,
            target="192.0.2.42",
            archive_bytes=valid,
            observed_identity=identity,
            channel="lab-preview",
            authorization=_service_stage_auth(
                target="192.0.2.42",
                board_target=board_target,
                starting_firmware=starting_firmware,
                channel="lab-preview",
            ),
            deployment_id="2222222222222222",
            trusted_public_key=pub_bytes,
        )
    restored_rec = json.loads(
        corrupt_session.files[f"{SERVICE_BUNDLE_ROOT}/.dcentos-service-deployment.json"].decode("utf-8")
    )
    assert restored_rec["deployment_id"] == "1111111111111111"
    assert SERVICE_BUNDLE_LOCK_PATH not in corrupt_session.directories
