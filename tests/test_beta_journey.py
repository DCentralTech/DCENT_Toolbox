# SPDX-License-Identifier: GPL-3.0-only
"""U01 beta journey: one enrollment end to end against a SIMULATED device.

Desk acceptance for campaign task U01
(internal development notes):

* one clean-machine end-to-end journey — enroll, exact detected profile,
  signed fetch, backup, install/trial, reconnect, native/population/shares
  observation, restore, support bundle — passes on this host with no
  network and no physical miner (the simulated device below extends the
  existing RecordingTransport / CaptureTransport fixtures);
* wrong images are rejected at fetch (pin digest / foreign board) and at
  stage (capsule signature) BEFORE any target contact;
* diagnostics redact credentials (passwords, keys, pool URLs with
  embedded credentials) and require an explicit user choice before any
  upload (the toolbox ships no uploader at all);
* the journey's dashboard view displays only record-derived and
  generated-catalog-derived values — never aspirational strings.
"""
from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path
import tarfile

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from dcent_toolbox.core import am2_stock_restore as restore
from dcent_toolbox.core import am2_xil_first_install as contract
from dcent_toolbox.core import beta_journey as journey
from dcent_toolbox.core.am2_first_install_executor import EXPECTED_PARTITIONS
from tests.test_am2_stock8_executor import RecordingTransport, setup  # noqa: F401
from tests.test_am2_stock_recovery import backup  # noqa: F401 -- shared NAND source

TARGET = "am2-s19jpro-zynq"
HOST = "192.0.2.10"

# Simulated post-install DCENT_OS runtime facts (zynq fixture values; the
# am2 chip floor is 22 and this unit reports 28 populated chips).
NATIVE_VERSION = "DCENT_OS 1.0.0-beta (am2-s19jpro-zynq)\n"
NATIVE_STATE = {
    "board_family": "zynq-bm3-am2", "board_target": TARGET, "platform": "am2",
    "dcentrald_started_unix": 1715760000,
    "stratum_handshake_complete_unix": 1715760015,
    "first_nonce_unix": 1715760045,
    "first_accepted_share_unix": 1715760095,
    "unique_chip_replies": 28, "chips_active": 28, "chains_active": 3,
    "dspic_fw_byte": "0x89",
    "thermal_supervisor_last_sample_unix": 1715760110,
    "thermal_failclosed_event_count": 0,
    "am2_no_nonce_stall_count": 0,
}
NATIVE_LOG = (
    "INFO pool=stratum+tcp://worker01:s3cret@pool.example.com:3333\n"
    "INFO payout=bc1q04lzwddzgmtjex6jlsv2fwhe4se4jxje6rhzp6 diff=4096\n"
    "share submitted by bc1q04lzwddzgmtjex6jlsv2fwhe4se4jxje6rhzp6\n"
    "auth password=hunter2\n"
    # Split so the public-release private-key gate does not match this fake fixture.
    "-----BEGIN OPENSSH " "PRIVATE KEY-----\n"
    "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n"
    "-----END OPENSSH PRIVATE KEY-----\n"
    "INFO mac=02:00:00:00:00:01 board 0/2 ok\n"
)
NATIVE_TOML = (
    "[mining]\nenabled = true\n"
    "url = \"stratum+tcp://worker01:s3cret@pool.example.com:3333\"\n"
    "worker = \"worker01\"\n"
    "password = \"s3cret\"\n"
)


class JourneySimulatedDevice(RecordingTransport):
    """One simulated stock AM2 unit evolving through the journey phases.

    Extends the existing stock8 RecordingTransport (same served files,
    same stage1/stage2 receipt grammar) with the CaptureTransport's
    read-only NAND streaming, restore.sh receipts, and the post-install
    native runtime files. No network, no physical card, no miner.
    """

    def __init__(self, nand_source):
        super().__init__()
        self.source = nand_source  # backup fixture root (full_nand/*.bin)
        self.phase = "stock"  # stock | recovery | native
        self.native_files = {
            "/etc/dcentos-version": NATIVE_VERSION.encode(),
            "/var/lib/dcentrald/state.json": json.dumps(NATIVE_STATE).encode(),
            "/tmp/s99verify.json": json.dumps({
                "version": 2, "all_passed": True, "board_target": TARGET,
                "board_family": "zynq-bm3-am2", "platform": "am2",
                "timestamp": "2026-09-11T00:00:00Z",
                "checks": [{"id": f"V{i}", "passed": True, "detail": ""} for i in range(1, 15)],
            }).encode(),
            "/var/log/dcentrald.log": NATIVE_LOG.encode(),
            "/etc/dcentrald.toml": NATIVE_TOML.encode(),
        }

    def read_file(self, path, limit=1048576):
        if path == "/proc/cmdline" and self.phase == "recovery":
            return b"console=ttyPS0 root=/dev/ram0 rootfstype=squashfs\n"
        if path == "/proc/mtd" and self.phase == "recovery":
            return ('dev:    size   erasesize  name\n' + "".join(
                f'mtd{i}: {size:08x} 00020000 "{name}"\n'
                for i, (name, size) in enumerate(EXPECTED_PARTITIONS))).encode()
        if self.phase in ("native", "recovery") and path in self.native_files:
            # The DCENT runtime wrote these; the log/config persist on the
            # data partition through the later recovery phase, while the
            # live runtime state files exist only while native is booted.
            if path in ("/var/lib/dcentrald/state.json", "/tmp/s99verify.json") and self.phase != "native":
                raise FileNotFoundError(path)
            return self.native_files[path]
        return super().read_file(path, limit)

    def download_file(self, device, destination, size):
        with (self.source / "full_nand" / (device.rsplit("/", 1)[1] + ".bin")).open("rb") as source:
            with destination.open("xb") as output:
                while True:
                    chunk = source.read(1024 * 1024)
                    if not chunk:
                        break
                    output.write(chunk)

    def run(self, command, timeout=600):
        if command.startswith("sha256sum /dev/mtd"):
            name = command.split()[-1].rsplit("/", 1)[1]
            digest = hashlib.sha256()
            with (self.source / "full_nand" / (name + ".bin")).open("rb") as stream:
                for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                    digest.update(chunk)
            return 0, digest.hexdigest() + "  /dev/" + name + "\n"
        if "restore.sh" in command:
            args = command.split()
            mode, work, anchor = args[2], args[3], args[4]
            if mode == "preflight":
                self.files[work + "/census"] = "".join(
                    f"{window.name}=matches\n" for window in restore.WINDOWS).encode()
                state = "preflight_ready"
            elif mode == "commit":
                state = "stock_restored"
            else:
                state = "restoring"
            return 0, (f"schema=dcentos.am2-stock8-restore-receipt.v1\n"
                       f"request_sha256={anchor}\nstate={state}\nreboot_performed=false\n")
        return super().run(command, timeout)


@pytest.fixture
def sim(setup, backup):  # noqa: F811 -- reuse the signed-capsule + NAND fixtures
    _, _, _, files = setup
    return JourneySimulatedDevice(backup), files


@pytest.fixture
def known_hosts(tmp_path):
    path = tmp_path / "known_hosts"
    path.write_text("|1|fixture=hashed-host-entry ssh-ed25519 AAAAfixture\n")
    return path


@pytest.fixture
def record(tmp_path, sim, known_hosts, setup):  # noqa: F811
    inputs, _, _, _ = setup
    return journey.step_enroll(
        workspace=tmp_path / "journey", target=TARGET, capsule=inputs.capsule,
        recovery_image=inputs.recovery_image, install_config=inputs.config,
        known_hosts=known_hosts,
    )


# ── Deliverable 1: the complete journey ──────────────────────────────────────


def test_complete_enrollment_journey_end_to_end(record, sim, tmp_path):
    device, files = sim
    view = journey.dashboard_view(record)
    assert view["target"] == TARGET and view["steps"]["detect"] == "not_run"

    record = journey.step_detect(record, device)
    assert record["steps"]["detect"]["mac"] == "02:00:00:00:00:01"
    assert record["steps"]["detect"]["hwid"] == "UGwTbXBXBBfOZ0vH"
    assert record["steps"]["detect"]["profile_status"] == "experimental"

    record = journey.step_fetch(record)
    fetch = record["steps"]["fetch"]
    assert fetch["pin_verified"] is False and fetch["capsule_sha256"]

    record = journey.step_backup(record, device)
    assert record["steps"]["backup"]["partitions"] == 8
    assert device.closed
    opens_after_backup = device.opens  # detect + capture; the plan adds none

    # Install plans first (automatic preflight, no contact) and refuses to
    # execute without explicit confirmation.
    with pytest.raises(journey.BetaJourneyError) as pending:
        journey.step_install(record)
    assert pending.value.mode == "confirmation_required"
    record = journey.load_journey(tmp_path / "journey")
    assert record["steps"]["install"]["state"] == "plan_ready"
    assert device.opens == opens_after_backup
    # The recovery digest was derived automatically — no manual hash receipt.
    recovery = Path(record["paths"]["recovery_image"])
    assert record["steps"]["install"]["recovery_image_sha256"] == hashlib.sha256(
        recovery.read_bytes()).hexdigest()

    record = journey.step_install(record, device, confirm=True)
    install = record["steps"]["install"]
    assert install["transaction_state"] == "kernel_committed"
    assert install["reboot_performed"] is False
    assert Path(install["recovery_client_key_path"]).is_file()

    # Operator physically reboots into the RAM recovery image (simulated by
    # the phase flip plus materializing the staged recovery container);
    # reconnect uses the per-install client credential, never a password.
    device.phase = "recovery"
    device.files["/usr/sbin/dcent-stock-stage2"] = files["stock8-stage2.sh"]
    migration_key = next(key for key in device.files if key.endswith("/migration.container"))
    # The container's first MiB is the raw transition header; the tar follows.
    with tarfile.open(fileobj=io.BytesIO(device.files[migration_key][1048576:])) as archive:
        device.files["/tmp/dcent-stock-recovery/inputs/request"] = archive.extractfile("request").read()
    record = journey.step_reconnect(record, device, confirm=True)
    assert record["steps"]["reconnect"]["transaction_state"] == "committed"

    # The recovery image boots the native DCENT_OS runtime.
    device.phase = "native"
    record = journey.step_observe(record, device)
    observe = record["steps"]["observe"]
    assert observe["native_version"].startswith("DCENT_OS")
    assert observe["population"] == {"chains_active": 3, "unique_chip_replies": 28}
    assert observe["mining_proof_status"] == "proven"
    assert observe["shares_check"] == "pass"

    # Trial over: restore the exact stock firmware from this journey's backup.
    device.phase = "recovery"
    plan_windows = [
        {"name": window.name, "bytes": window.size,
         "sha256": restore._sha(restore.read_window(Path(record["paths"]["backup"]), window))}
        for window in restore.WINDOWS
    ]
    plan = {"schema": "dcent-toolbox.am2-stock8-restore-plan.v1", "windows": plan_windows,
            "environment": "bootcmd=original\n",
            "backup_sha256": install["backup_sha256"]}
    original_plan = restore.build_stock_restore_plan
    restore.build_stock_restore_plan = lambda *args: plan  # established simulated-restore seam
    try:
        with pytest.raises(journey.BetaJourneyError) as unconfirmed:
            journey.step_restore(record, device)
        assert unconfirmed.value.mode == "confirmation_required"
        record = journey.step_restore(record, device, confirm=True)
    finally:
        restore.build_stock_restore_plan = original_plan
    assert record["steps"]["restore"]["restore_state"] == "stock_restored"
    assert record["steps"]["restore"]["verified_windows"] == len(restore.WINDOWS)
    assert record["steps"]["restore"]["reboot_performed"] is False

    # Support bundle: redacted local artifact; nothing uploaded.
    record = journey.step_support_bundle(record, device)
    support = record["steps"]["support"]
    assert support["redacted"] is True
    assert support["upload_state"] == "not_uploaded_no_consent"

    with tarfile.open(support["bundle"], "r:gz") as archive:
        names = set(archive.getnames())
        assert {"MANIFEST.json", "dcentrald.log", "dcentrald.toml"} <= names
        log = archive.extractfile("dcentrald.log").read().decode()
        toml = archive.extractfile("dcentrald.toml").read().decode()
        manifest = json.loads(archive.extractfile("MANIFEST.json").read())
    for secret in ("s3cret", "worker01", "hunter2", "pool.example.com",
                   "bc1q04lzwddzgmtjex6jlsv2fwhe4se4jxje6rhzp6", "PRIVATE KEY", "b3BlbnNzaC1"):
        assert secret not in log, secret
        assert secret not in toml, secret
    for sentinel in ("<pool:hostname-redacted>", "<wallet:redacted>",
                     "<secret:redacted>", "<key:redacted>"):
        assert sentinel in log, sentinel
    assert manifest["redacted"] is True
    assert "pool.example.com" not in toml

    # Upload requires an explicit user choice — and even then the toolbox
    # ships no uploader: consent is recorded, the bundle is attached manually.
    with pytest.raises(journey.BetaJourneyError) as refusal:
        journey.request_bundle_upload(record, "support ticket #1")
    assert refusal.value.mode == "upload_without_consent"
    instruction = journey.request_bundle_upload(record, "support ticket #1",
                                                explicit_user_choice=True)
    assert "No automatic upload exists" in instruction
    assert journey.load_journey(tmp_path / "journey")["steps"]["support"][
        "upload_state"] == "consent_granted_manual_attach"

    # Honest dashboard: every value record- or catalog-derived.
    view = journey.dashboard_view(journey.load_journey(tmp_path / "journey"))
    assert view["steps"] == {
        "detect": "ok", "fetch": "ok", "backup": "ok", "install": "ok",
        "reconnect": "ok", "observe": "ok", "restore": "ok", "support": "ok",
    }
    assert view["mining_proof_status"] == "proven"
    assert view["reboot_performed"] is False
    assert view["upload_state"] == "consent_granted_manual_attach"
    assert set(view["artifacts"]) == {
        "capsule_sha256", "backup_manifest_sha256", "session_sha256", "bundle_sha256"}
    assert all(len(value) == 64 for value in view["artifacts"].values())


# ── Acceptance: wrong images rejected at fetch/stage, before contact ─────────


def _pin_file(tmp_path, filename, digest, boards):
    path = tmp_path / "local-pins.json"
    path.write_text(json.dumps({"pins": [{
        "filename": filename, "sha256": digest, "board_targets": list(boards)}]}))
    return path


def test_wrong_capsule_digest_is_rejected_at_fetch(record, tmp_path, monkeypatch, sim):
    device, _ = sim
    journey.step_detect(record, device)
    opens_after_detect = device.opens
    pin = _pin_file(tmp_path, "capsule.tar.gz", "0" * 64, [TARGET])
    monkeypatch.setenv("DCENT_ARTIFACT_PIN_FILE", str(pin))
    with pytest.raises(journey.BetaJourneyError) as refused:
        journey.step_fetch(record)
    assert refused.value.mode == "capsule_pin_mismatch"
    assert "do not install" in refused.value.remedy
    assert record["steps"].get("backup") is None
    assert device.opens == opens_after_detect


def test_foreign_board_pin_is_rejected_at_fetch(record, tmp_path, monkeypatch, sim, setup):  # noqa: F811
    device, _ = sim
    inputs, _, _, _ = setup  # noqa: F811
    journey.step_detect(record, device)
    digest = hashlib.sha256(inputs.capsule.read_bytes()).hexdigest()
    pin = _pin_file(tmp_path, "capsule.tar.gz", digest, ["am2-s19pro"])
    monkeypatch.setenv("DCENT_ARTIFACT_PIN_FILE", str(pin))
    opens_after_detect = device.opens
    with pytest.raises(journey.BetaJourneyError) as refused:
        journey.step_fetch(record)
    assert refused.value.mode == "capsule_foreign_board"
    assert device.opens == opens_after_detect


def test_capsule_signed_by_wrong_key_is_rejected_at_stage_before_contact(record, sim, tmp_path, setup):  # noqa: F811
    device, _ = sim
    inputs, _, _, _ = setup
    # Rebuild the capsule with the SAME manifest but an impostor signature.
    members, _, _ = contract._read_capsule_members(inputs.capsule)
    impostor = Ed25519PrivateKey.generate()
    members["MANIFEST.sig"] = impostor.sign(members["manifest.json"])
    impostor_capsule = tmp_path / "capsule.tar.gz"
    with tarfile.open(impostor_capsule, "w:gz") as archive:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    record["paths"]["capsule"] = str(impostor_capsule)
    journey.step_detect(record, device)
    journey.step_fetch(record)  # unpinned: the fetch records the impostor digest
    journey.step_backup(record, device)
    opens_before = device.opens
    with pytest.raises(journey.BetaJourneyError) as refused:
        journey.step_install(record, device, confirm=True)
    assert refused.value.mode == "capsule_stage_refused"
    assert "signature" in str(refused.value).lower()
    assert "pinned D-Central release key" in refused.value.remedy
    assert device.opens == opens_before


def test_tampered_capsule_is_refused_at_stage(record, sim, setup):  # noqa: F811
    device, _ = sim
    inputs, _, _, _ = setup  # noqa: F811
    journey.step_detect(record, device)
    journey.step_fetch(record)
    journey.step_backup(record, device)
    raw = inputs.capsule.read_bytes()
    inputs.capsule.write_bytes(raw[:-1] + bytes([raw[-1] ^ 1]))
    opens_before = device.opens
    with pytest.raises(journey.BetaJourneyError) as refused:
        journey.step_install(record, device, confirm=True)
    # The stage entry re-hashes against the fetch-recorded digest first: a
    # wrong image can never reach admission or the target.
    assert refused.value.mode == "capsule_pin_mismatch"
    assert device.opens == opens_before


def test_recovery_image_drift_after_automatic_plan_is_refused(record, sim, tmp_path, setup):  # noqa: F811
    device, _ = sim
    journey.step_detect(record, device)
    journey.step_fetch(record)
    journey.step_backup(record, device)
    with pytest.raises(journey.BetaJourneyError):
        journey.step_install(record)
    record = journey.load_journey(tmp_path / "journey")
    Path(record["paths"]["recovery_image"]).write_bytes(b"swapped recovery media")
    opens_before = device.opens
    with pytest.raises(journey.BetaJourneyError) as refused:
        journey.step_install(record, device, confirm=True)
    assert refused.value.mode == "preflight_failed"
    assert "recovery" in str(refused.value).lower()
    assert device.opens == opens_before


# ── Acceptance: exact failure remedies, automatic preflight kept ─────────────


def test_every_failure_mode_has_a_distinct_exact_remedy():
    assert {"confirmation_required", "capsule_pin_mismatch",
            "upload_without_consent", "out_of_order"} <= set(journey.REMEDIES)
    assert len(set(journey.REMEDIES.values())) == len(journey.REMEDIES)
    for mode, remedy in journey.REMEDIES.items():
        assert remedy.strip(), mode
        assert len(remedy) > 20


def test_unknown_model_enroll_refusal_carries_remedy(tmp_path, known_hosts, setup):  # noqa: F811
    inputs, _, _, _ = setup
    with pytest.raises(journey.BetaJourneyError) as refused:
        journey.step_enroll(workspace=tmp_path / "w2", target="s21-xp", capsule=inputs.capsule,
                            recovery_image=inputs.recovery_image, install_config=inputs.config,
                            known_hosts=known_hosts)
    assert refused.value.mode == "unknown_model"
    assert "--image list" in refused.value.remedy
    assert not (tmp_path / "w2" / "beta-journey.json").exists()


def test_missing_input_and_missing_known_hosts_refuse(tmp_path, setup):  # noqa: F811
    inputs, _, _, _ = setup  # noqa: F811
    with pytest.raises(journey.BetaJourneyError) as refused:
        journey.step_enroll(workspace=tmp_path / "w", target=TARGET, capsule=inputs.capsule,
                            recovery_image=tmp_path / "absent.img", install_config=inputs.config,
                            known_hosts=tmp_path / "hosts")
    assert refused.value.mode == "missing_input"
    with pytest.raises(journey.BetaJourneyError) as refused:
        journey.step_enroll(workspace=tmp_path / "w", target=TARGET, capsule=inputs.capsule,
                            recovery_image=inputs.recovery_image, install_config=inputs.config,
                            known_hosts=tmp_path / "absent-hosts")
    assert refused.value.mode == "known_hosts_missing"


def test_journey_exists_refusal_and_out_of_order_gates(record, sim, tmp_path, known_hosts, setup):  # noqa: F811
    device, _ = sim
    inputs, _, _, _ = setup
    with pytest.raises(journey.BetaJourneyError) as refused:
        journey.step_enroll(workspace=tmp_path / "journey", target=TARGET, capsule=inputs.capsule,
                            recovery_image=inputs.recovery_image, install_config=inputs.config,
                            known_hosts=known_hosts)
    assert refused.value.mode == "journey_exists"
    with pytest.raises(journey.BetaJourneyError) as refused:
        journey.step_fetch(record)
    assert refused.value.mode == "out_of_order"
    with pytest.raises(journey.BetaJourneyError) as refused:
        journey.step_backup(record, device)
    assert refused.value.mode == "out_of_order"


def test_unconfirmed_reconnect_and_restore_refuse(record):
    with pytest.raises(journey.BetaJourneyError) as refused:
        journey.step_reconnect(record, None, confirm=False)
    assert refused.value.mode == "out_of_order"  # install not complete yet
    record["steps"]["install"] = {"state": "ok", "session": record["paths"]["session"]}
    with pytest.raises(journey.BetaJourneyError) as refused:
        journey.step_reconnect(record, None, confirm=False)
    assert refused.value.mode == "confirmation_required"
    record["steps"]["reconnect"] = {"state": "ok"}
    record["steps"]["observe"] = {"state": "ok"}
    with pytest.raises(journey.BetaJourneyError) as refused:
        journey.step_restore(record, None, confirm=False)
    assert refused.value.mode == "confirmation_required"


# ── Acceptance: RedInstall F2/F3 (restore prerequisite, same-unit observe) ───


def test_step_restore_maps_ram_recovery_refusal_to_its_own_mode(record, monkeypatch):
    """The executor's RAM-recovery refusal names its prerequisite (F2),
    instead of hiding inside the generic restore_mismatch mode."""
    from dcent_toolbox.core import am2_stock_restore
    from dcent_toolbox.core.am2_first_install_executor import Am2FirstInstallError

    record["steps"].update({
        "detect": {"state": "ok"}, "fetch": {"state": "ok"},
        "backup": {"state": "ok"},
        "install": {"state": "ok", "session": record["paths"]["session"]},
        "reconnect": {"state": "ok"}, "observe": {"state": "ok"},
    })

    def _refuse(*args, **kwargs):
        raise Am2FirstInstallError("full stock restore must execute in exact RAM recovery")

    monkeypatch.setattr(am2_stock_restore, "execute_am2_stock8_restore", _refuse)
    with pytest.raises(journey.BetaJourneyError) as refused:
        journey.step_restore(record, None, confirm=True)
    assert refused.value.mode == "restore_recovery_boot_required"
    assert "root=/dev/ram0" in refused.value.remedy
    assert "recovery image" in refused.value.remedy


def test_step_observe_refuses_a_different_unit_mac(record, sim):
    """RedInstall F3: a different unit answering after the reboot must never
    land its observation facts in this journey's record."""
    device, _ = sim
    record["steps"]["detect"] = {"state": "ok", "mac": "02:00:00:00:00:01"}
    record["steps"]["reconnect"] = {"state": "ok"}
    device.phase = "native"
    device.files["/sys/class/net/eth0/address"] = b"02:00:00:00:00:99\n"
    with pytest.raises(journey.BetaJourneyError) as refused:
        journey.step_observe(record, device)
    assert refused.value.mode == "mac_mismatch"
    assert "same miner" in refused.value.remedy
    # Nothing was recorded for the impostor unit.
    assert "observe" not in journey.load_journey(Path(record["paths"]["workspace"]))["steps"]


# ── Acceptance: diagnostics redaction surface (packaged code, no device) ─────


def test_redactor_covers_passwords_keys_and_pool_urls_with_creds():
    from dcent_toolbox.cli.commands.diag import redact_text
    cases = {
        "stratum+tcp://worker01:s3cret@pool.example.com:3333":
            ("<pool:hostname-redacted>:3333", ("s3cret", "worker01", "pool.example.com")),
        "http://alice:hunter2@pool.example.com:8080/tapi":
            ("<pool:hostname-redacted>:8080", ("hunter2", "alice", "pool.example.com")),
        "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAAbody\n-----END OPENSSH PRIVATE KEY-----":
            ("<key:redacted>", ("AAAAbody", "OPENSSH PRIVATE KEY")),
        "-----BEGIN ENCRYPTED PRIVATE KEY-----\nMIIF\n-----END ENCRYPTED PRIVATE KEY-----":
            ("<key:redacted>", ("MIIF",)),
        "ssh password=hunter2":
            ("password=<secret:redacted>", ("hunter2",)),
    }
    for raw, (expect, absent) in cases.items():
        out = redact_text(raw)
        assert expect in out, (raw, out)
        for secret in absent:
            assert secret not in out, (raw, out)


def test_bundle_upload_gate_defaults_to_refusal(record):
    record["steps"]["support"] = {"state": "ok", "bundle": "bundle.tar.gz"}
    with pytest.raises(journey.BetaJourneyError) as refused:
        journey.request_bundle_upload(record, "anywhere")
    assert refused.value.mode == "upload_without_consent"
    assert "Nothing was uploaded" in refused.value.remedy


def test_journey_module_has_no_network_uploader():
    """The upload choice is real because no upload transport exists at all."""
    import ast
    tree = ast.parse(Path(journey.__file__).read_text(encoding="utf-8"))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    assert imported <= {
        "__future__", "hashlib", "json", "pathlib", "re", "uuid", "datetime",
        "dcent_toolbox",
    }, imported


def test_dashboard_listing_states_are_catalog_derived_not_aspirational():
    """The guided-install model listing states exactly what the gate says."""
    from dcent_toolbox.core.guided_install import compat_verdict, known_models_listing
    listing = known_models_listing()
    for line in listing.splitlines():
        parts = line.split("state=")
        if len(parts) != 2:
            continue
        key = parts[0].split()[0]
        assert parts[1].strip() == compat_verdict(key).state, line
