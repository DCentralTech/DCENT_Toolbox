# SPDX-License-Identifier: GPL-3.0-only
"""Comprehensive stdlib unittest + pytest suite for CV1835 installed service
lifecycle, D68 pool provenance/restart, failed-cut custody latching, parasitic
overlay rail validation, A6 individual 0x2C/0x34 prohibition, EEPROM 0x50-0x57
write-deny, WP-25/RG-40 pre-identity probe veto, and fail-closed admission.
"""
from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[3]
SRC_DIR = REPO_ROOT / "projects" / "dcent-toolbox" / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from dcent_toolbox.core.cv1835_overlay_rail import (  # noqa: E402
    BUILD_PROFILE_MAGIC,
    DAEMON_MEMBER,
    DEFAULTS_MEMBER,
    ENTRY_MEMBER,
    LEGACY_GENERIC_CV_TARGETS,
    MANIFEST_MEMBER,
    P3_EXPECTED_CAPACITY_BYTES,
    P3_EXPECTED_SIZE_LBAS,
    P3_EXPECTED_START_LBA,
    P3_OVERLAY_SCHEMA,
    P3_REQUIRED_FORBIDDEN_TARGETS,
    SIGNATURE_MEMBER,
    bm1362_crc5,
    build_selector_admission_matrix,
    validate_bm1362_write_stream,
    validate_defaults_toml,
    validate_eeprom_write_deny,
    validate_entry_script,
    validate_exact_identity_binding,
    validate_loader_evidence_file,
    validate_manifest_bytes,
    validate_overlay_archive,
    validate_p3_overlay_manifest,
    validate_pic1704_guard,
    validate_pre_identity_gather,
)
from dcent_toolbox.core.cv1835_service_lifecycle import (  # noqa: E402
    CustodyLatchError,
    EXACT_M1_SELECTORS,
    HardwareAdmissionError,
    HardwareAdmissionEvidence,
    J_INNER_SHA256,
    J_PARENT_SHA256,
    K_PARENT_SHA256,
    LocalServiceSupervisor,
    PoolProvenance,
    RailReadbackSample,
    UpgradePoolCandidate,
    evaluate_hardware_admission,
)


RELEASE_DIR = REPO_ROOT / "projects" / "dcentos" / "scripts" / "cv1835_release"
VALIDATE_CLI = RELEASE_DIR / "validate_overlay.py"
LOADER_EVIDENCE = REPO_ROOT / "docs" / "dev" / "2026-12-02-track-b5-cv1835" / "loader-evidence.json"
TRIAL_MANIFEST_FIXTURE = (
    REPO_ROOT / "projects" / "dcentos" / "dcentrald" / "dcentrald-api"
    / "tests" / "fixtures" / "cv1835-trial-manifest.json"
)


def _synthetic_aarch64_elf(version: str = "0.11.0") -> bytes:
    """Structural ELF64 AArch64 fixture with .dcent.runtime section (never executed)."""
    raw = bytearray(1024)
    raw[:16] = b"\x7fELF\x02\x01\x01" + bytes(9)
    struct.pack_into("<HHIQQQIHHHHHH", raw, 16, 2, 183, 1, 0x10000, 64, 768, 0, 64, 56, 1, 64, 3, 1)
    struct.pack_into("<IIQQQQQQ", raw, 64, 1, 5, 0, 0x10000, 0x10000, 512, 512, 4096)
    names = b"\0.shstrtab\0.dcent.runtime\0"
    raw[128:128 + len(names)] = names
    struct.pack_into("<IIQQQQIIQQ", raw, 832, 1, 3, 0, 0, 128, len(names), 0, 0, 1, 0)
    struct.pack_into("<IIQQQQIIQQ", raw, 896, 11, 1, 2, 0x10100, 256, 196, 0, 0, 1, 0)
    raw[256:452] = (
        BUILD_PROFILE_MAGIC
        + bytes((1, 0, 6, 0))
        + bytes(range(32))
        + version.encode("ascii").ljust(128, b"\0")
    )
    return bytes(raw)


def _make_uart_write_hex(opcode: int, chip_addr: int, reg: int) -> str:
    body = bytes((opcode, 0x09, chip_addr, reg, 0, 0, 0, 0))
    frame = b"\x55\xaa" + body + bytes((bm1362_crc5(body),))
    return frame.hex()


def _build_canonical_overlay_tar(
    *,
    target: str = "cv1835-s19jpro-bhb42601",
    controller: str = "CVCtrl_BHB42XXX",
    selector: str = "BHB42601",
    origin: str = "vnish-anthillos-1.2.6",
    parent_sha: str = J_PARENT_SHA256,
    inner_sha: str = J_INNER_SHA256,
    channel: str = "lab-preview",
    daemon: bytes | None = None,
    defaults: bytes | None = None,
    entry: bytes | None = None,
) -> bytes:
    daemon_bytes = _synthetic_aarch64_elf() if daemon is None else daemon
    defaults_bytes = (RELEASE_DIR / "defaults.toml").read_bytes() if defaults is None else defaults
    entry_bytes = (RELEASE_DIR / "entry").read_bytes() if entry is None else entry
    manifest_doc = {
        "channel": channel,
        "identity": {
            "board_target": target,
            "controller": controller,
            "selector": selector,
            "starting_firmware": origin,
            "stock_inner_sha256": inner_sha,
            "stock_parent_sha256": parent_sha,
        },
        "manifest_profile": "dcentos-cv-service/v1",
        "members": {
            DAEMON_MEMBER: {"bytes": len(daemon_bytes), "sha256": hashlib.sha256(daemon_bytes).hexdigest()},
            ENTRY_MEMBER: {"bytes": len(entry_bytes), "sha256": hashlib.sha256(entry_bytes).hexdigest()},
            DEFAULTS_MEMBER: {"bytes": len(defaults_bytes), "sha256": hashlib.sha256(defaults_bytes).hexdigest()},
        },
        "route": "competitor_migration",
        "version": "0.11.0",
    }
    manifest_bytes = (json.dumps(manifest_doc, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
    sig_bytes = bytes(64)
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:", format=tarfile.USTAR_FORMAT) as archive:
        for name, data, mode in (
            (DAEMON_MEMBER, daemon_bytes, 0o755),
            (ENTRY_MEMBER, entry_bytes, 0o755),
            (DEFAULTS_MEMBER, defaults_bytes, 0o644),
            (MANIFEST_MEMBER, manifest_bytes, 0o644),
            (SIGNATURE_MEMBER, sig_bytes, 0o644),
        ):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = mode
            archive.addfile(info, io.BytesIO(data))
    return buf.getvalue()


class TestCv1835ServiceLifecycleAndD68(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name) / "cv-session"
        self.root.mkdir(mode=0o700)
        self.defaults = (RELEASE_DIR / "defaults.toml").read_bytes()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_d68_empty_factory_and_sample_pools_stay_inactive(self) -> None:
        for idx, provenance in enumerate(
            (PoolProvenance.EMPTY, PoolProvenance.FACTORY, PoolProvenance.SAMPLE)
        ):
            session_root = Path(self._tmp.name) / f"case-{idx}"
            session_root.mkdir(mode=0o700)
            sup = LocalServiceSupervisor(session_root)
            outcome, state = sup.seed_or_upgrade_pool(
                self.defaults,
                UpgradePoolCandidate(provenance, "stratum+tcp://pool.invalid:3333", "owner.rig1"),
            )
            self.assertEqual(outcome, "configure-pool")
            self.assertEqual(state.pool_url, "")
            self.assertFalse(state.mining_dispatch_ready)
            self.assertFalse(state.confirmation_required)
            self.assertEqual(state.protocol, "sv1")
            self.assertFalse(state.autotuner_enabled)
            self.assertEqual(state.fan_max_pwm, 30)

    def test_d68_owner_pool_migrates_and_survives_restart(self) -> None:
        sup = LocalServiceSupervisor(self.root)
        digest = "a" * 64
        before = sup.before_image()
        sup.stop_previous(before)
        sup.stage(None, digest)
        outcome, state = sup.seed_or_upgrade_pool(
            self.defaults,
            UpgradePoolCandidate(
                PoolProvenance.OWNER,
                "stratum+tcp://solo.miner.invalid:3333",
                "bc1qowner.worker01",
            ),
        )
        self.assertEqual(outcome, "owner-pool-migrated")
        self.assertTrue(state.mining_dispatch_ready)
        self.assertEqual(state.pool_url, "stratum+tcp://solo.miner.invalid:3333")
        self.assertEqual(state.pool_worker, "bc1qowner.worker01")

        # Re-seeding never clobbers the saved pool.
        reseed_outcome, reseed_state = sup.seed_or_upgrade_pool(
            self.defaults,
            UpgradePoolCandidate(PoolProvenance.EMPTY),
        )
        self.assertEqual(reseed_outcome, "session-config-exists")
        self.assertEqual(reseed_state.pool_url, "stratum+tcp://solo.miner.invalid:3333")

        # Restart with fresh supervisor instance preserves the saved pool cleanly.
        restarted = LocalServiceSupervisor(self.root)
        reloaded = restarted.restart_service(digest)
        self.assertEqual(reloaded.pool_url, "stratum+tcp://solo.miner.invalid:3333")
        self.assertEqual(reloaded.pool_worker, "bc1qowner.worker01")
        self.assertTrue(reloaded.mining_dispatch_ready)

    def test_d68_owner_label_with_factory_placeholder_stays_inactive(self) -> None:
        sup = LocalServiceSupervisor(self.root)
        outcome, state = sup.seed_or_upgrade_pool(
            self.defaults,
            UpgradePoolCandidate(
                PoolProvenance.OWNER,
                "stratum+tcp://stratum.example.com:3333",
                "antminer_1",
            ),
        )
        self.assertEqual(outcome, "configure-pool")
        self.assertFalse(state.mining_dispatch_ready)
        self.assertEqual(state.pool_url, "")

    def test_d68_ambiguous_pool_requires_explicit_confirmation(self) -> None:
        sup = LocalServiceSupervisor(self.root)
        outcome, state = sup.seed_or_upgrade_pool(
            self.defaults,
            UpgradePoolCandidate(
                PoolProvenance.AMBIGUOUS,
                "stratum+tcp://unknown-prior.invalid:3333",
                "prior.worker",
            ),
        )
        self.assertEqual(outcome, "confirm-pool-in-setup")
        self.assertFalse(state.mining_dispatch_ready)
        self.assertTrue(state.confirmation_required)
        self.assertEqual(state.pending_ambiguous_url, "stratum+tcp://unknown-prior.invalid:3333")

        # Explicit confirmation activates and persists across restart.
        confirmed = sup.confirm_ambiguous_pool(self.defaults, approved=True)
        self.assertTrue(confirmed.mining_dispatch_ready)
        self.assertFalse(confirmed.confirmation_required)
        self.assertEqual(confirmed.pool_url, "stratum+tcp://unknown-prior.invalid:3333")

        # Decline path leaves device inactive.
        root2 = Path(self._tmp.name) / "decline"
        root2.mkdir(mode=0o700)
        sup2 = LocalServiceSupervisor(root2)
        sup2.seed_or_upgrade_pool(
            self.defaults,
            UpgradePoolCandidate(
                PoolProvenance.AMBIGUOUS,
                "stratum+tcp://unknown-prior.invalid:3333",
                "prior.worker",
            ),
        )
        declined = sup2.confirm_ambiguous_pool(self.defaults, approved=False)
        self.assertFalse(declined.mining_dispatch_ready)
        self.assertFalse(declined.confirmation_required)
        self.assertEqual(declined.pool_url, "")

    def test_saved_pool_via_wizard_persists_across_restart(self) -> None:
        sup = LocalServiceSupervisor(self.root)
        digest = "b" * 64
        before = sup.before_image()
        sup.stop_previous(before)
        sup.stage(None, digest)
        _, fresh = sup.seed_or_upgrade_pool(self.defaults)
        self.assertFalse(fresh.mining_dispatch_ready)

        saved = sup.save_pool(self.defaults, "stratum+tcp://my-pool.invalid:4444", "sovereign.node")
        self.assertTrue(saved.mining_dispatch_ready)

        # Fresh supervisor restart retains pool while honoring fail-closed hardware gate.
        sup_after_restart = LocalServiceSupervisor(self.root)
        hw_decision = evaluate_hardware_admission(
            HardwareAdmissionEvidence(
                board_target="cv1835-s19jpro-bhb42601",
                channel="lab-preview",
                starting_firmware="vnish-anthillos-1.2.6",
                stock_parent_sha256=J_PARENT_SHA256,
                controller="CVCtrl_BHB42XXX",
                selector="BHB42601",
            )
        )
        self.assertFalse(hw_decision.energize_allowed)
        reloaded = sup_after_restart.restart_service(digest, admission=hw_decision)
        self.assertEqual(reloaded.pool_url, "stratum+tcp://my-pool.invalid:4444")
        self.assertEqual(reloaded.pool_worker, "sovereign.node")
        with self.assertRaises(HardwareAdmissionError):
            sup_after_restart.activate(digest, energize_slots=[0], admission=hw_decision)

    def test_failed_cut_custody_latch_persists_across_restart_until_positive_readback(self) -> None:
        sup = LocalServiceSupervisor(self.root, off_limit_mv=100)
        digest = "c" * 64
        before = sup.before_image()
        sup.stop_previous(before)
        sup.stage(None, digest)
        # Synthesize an admitted-for-unit-test decision ONLY to test the custody latch FSM.
        model_admitted = evaluate_hardware_admission(
            HardwareAdmissionEvidence(
                board_target="cv1835-s19jpro-bhb42601",
                channel="lab-preview",
                starting_firmware="vnish-anthillos-1.2.6",
                stock_parent_sha256=J_PARENT_SHA256,
                controller="CVCtrl_BHB42XXX",
                selector="BHB42601",
                loader_disposition="wp50-matched-qualified-unit",
                field_action_authorized=True,
                rail_off_readback_verified=True,
                rail_off_source_receipt="unit-test-only",
                wp16_abort_cut_verified=True,
                wp16_abort_receipt="unit-test-only",
                wp23_accepted_shares=3,
                wp23_has_nonzero_version_roll=True,
                wp23_above_target_rejected_control=True,
                wp23_signed_candidate_sha256=digest,
                a6_bm1362_0x2c_writes=0,
                a6_bm1362_0x34_writes=0,
                eeprom_0x50_0x57_write_deny_verified=True,
                pre_identity_i2c_probes=0,
            )
        )
        self.assertTrue(model_admitted.energize_allowed)
        sup.activate(digest, energize_slots=[0, 1], admission=model_admitted)

        # Stuck rail on slot 0 fails cutoff confirmation and persists durable latch.
        sup.set_rail_readback_samples([
            RailReadbackSample(0, 6800, True, "rail-monitor", 1),
            RailReadbackSample(1, 20, True, "rail-monitor", 1),
        ])
        self.assertFalse(sup.fence_and_confirm_off(digest))
        self.assertTrue(sup.latch.is_latched())

        # Re-instantiated supervisor (simulating restart / installer retry) remains latched.
        restarted = LocalServiceSupervisor(self.root, off_limit_mv=100)
        self.assertTrue(restarted.latch.is_latched())
        with self.assertRaises(CustodyLatchError):
            restarted.activate(digest)
        with self.assertRaises(CustodyLatchError):
            restarted.restart_service(digest)
        with self.assertRaises(CustodyLatchError):
            restarted.restore(before)
        with self.assertRaises(CustodyLatchError):
            restarted.release(before)
        with self.assertRaises(CustodyLatchError):
            restarted.save_pool(self.defaults, "stratum+tcp://pool.invalid:3333", "w1")

        # Non-independent power-endpoint ACK cannot clear the latch.
        restarted.set_rail_readback_samples([
            RailReadbackSample(0, 10, True, "power-endpoint", 2),
            RailReadbackSample(1, 10, True, "rail-monitor", 2),
        ])
        self.assertFalse(restarted.fence_and_confirm_off(digest))
        self.assertTrue(restarted.latch.is_latched())

        # Positive independent rail-monitor readback <= 100mV clears latch and allows restore + release.
        restarted.set_rail_readback_samples([
            RailReadbackSample(0, 15, True, "rail-monitor", 3),
            RailReadbackSample(1, 20, True, "rail-monitor", 3),
        ])
        self.assertTrue(restarted.fence_and_confirm_off(digest))
        self.assertFalse(restarted.latch.is_latched())
        # Home PWM-30 cap enforced after cut confirmed.
        with self.assertRaises(ValueError):
            restarted.set_home_fan_pwm(31)
        restarted.set_home_fan_pwm(30)
        restarted.restore(before)
        self.assertEqual(restarted.restored_digest(), before)
        restarted.release(before)


class TestCv1835OverlayRailAndSafetyGuards(unittest.TestCase):
    def test_exact_binding_rejects_legacy_collapse_and_crosses(self) -> None:
        valid = {
            "board_target": "cv1835-s19jpro-bhb42601",
            "controller": "CVCtrl_BHB42XXX",
            "selector": "BHB42601",
            "starting_firmware": "vnish-anthillos-1.2.6",
            "stock_inner_sha256": J_INNER_SHA256,
            "stock_parent_sha256": J_PARENT_SHA256,
        }
        bound = validate_exact_identity_binding(valid)
        self.assertEqual(bound["selector"], "BHB42601")

        for legacy in LEGACY_GENERIC_CV_TARGETS:
            with self.assertRaises(ValueError):
                validate_exact_identity_binding({**valid, "board_target": legacy})

        for bad in (
            {**valid, "selector": "BHB42603"},
            {**valid, "controller": "CVCtrl_BHB56XXX"},
            {**valid, "stock_parent_sha256": K_PARENT_SHA256},
            {**valid, "starting_firmware": "awesome-1.2.6"},
            {**valid, "board_target": "cv1835-s19kpro-nopic-bhb56902-dash"},
        ):
            with self.assertRaises(ValueError):
                validate_exact_identity_binding(bad)

    def test_a6_individual_0x2c_and_0x34_write_prohibition(self) -> None:
        good_bc = _make_uart_write_hex(0x51, 0x00, 0x28)
        good_sc = _make_uart_write_hex(0x41, 0x02, 0x18)
        bad_2c_bc = _make_uart_write_hex(0x51, 0x00, 0x2C)
        bad_2c_sc = _make_uart_write_hex(0x41, 0x02, 0x2C)
        bad_34_bc = _make_uart_write_hex(0x51, 0x00, 0x34)
        bad_34_sc = _make_uart_write_hex(0x41, 0x02, 0x34)

        ok = validate_bm1362_write_stream([good_bc, good_sc])
        self.assertTrue(ok.passed)
        self.assertEqual((ok.writes_0x2c, ok.writes_0x34), (0, 0))

        # Isolated 0x2C MUST fail independently.
        for stream in ([good_bc, bad_2c_bc], [bad_2c_sc]):
            with self.assertRaisesRegex(ValueError, "0x2c=1 0x34=0"):
                validate_bm1362_write_stream(stream)

        # Isolated 0x34 MUST fail independently.
        for stream in ([bad_34_bc, good_sc], [bad_34_sc]):
            with self.assertRaisesRegex(ValueError, "0x2c=0 0x34=1"):
                validate_bm1362_write_stream(stream)

        # Both present.
        with self.assertRaisesRegex(ValueError, "0x2c=1 0x34=1"):
            validate_bm1362_write_stream([bad_2c_bc, good_sc, bad_34_sc])

        # Bad CRC5 and empty stream rejected.
        bad_crc = good_bc[:-2] + f"{(int(good_bc[-2:], 16) ^ 1):02x}"
        with self.assertRaisesRegex(ValueError, "CRC5"):
            validate_bm1362_write_stream([bad_crc])
        with self.assertRaisesRegex(ValueError, "empty"):
            validate_bm1362_write_stream([])

    def test_eeprom_0x50_0x57_write_deny_and_wp25_pre_identity_veto(self) -> None:
        bus = [
            (boundary, op, addr)
            for addr in range(0x50, 0x58)
            for boundary, op in (("caller", "write"), ("guard", "denied"))
        ]
        bus.append(("mock-bus", "read", 0x48))
        res = validate_eeprom_write_deny(bus)
        self.assertEqual(res["backend_writes"], 0)
        self.assertEqual(res["denied"], list(range(0x50, 0x58)))

        for addr in range(0x50, 0x58):
            with self.assertRaisesRegex(ValueError, "prohibited backend transfer"):
                validate_eeprom_write_deny(bus + [("mock-bus", "write", addr)])
            without_one = [ev for ev in bus if ev != ("guard", "denied", addr)]
            with self.assertRaisesRegex(ValueError, "incomplete EEPROM"):
                validate_eeprom_write_deny(without_one)

        # WP-25 / RG-40 zero pre-identity I2C probes.
        clean_gather = [
            {"kind": "passive-dt-read"},
            {"kind": "identity-classified", "board_target": "cv1835-s19jpro-bhb42601"},
        ]
        self.assertEqual(validate_pre_identity_gather(clean_gather)["pre_identity_i2c_probes"], 0)
        for bad_addr in (0x20, 0x50, 0x55, 0x57):
            with self.assertRaisesRegex(ValueError, "WP-25/RG-40"):
                validate_pre_identity_gather([
                    {"kind": "i2c-probe", "address": bad_addr},
                    {"kind": "identity-classified", "board_target": "cv1835-s19jpro-bhb42601"},
                ])
        with self.assertRaisesRegex(ValueError, "collapsed"):
            validate_pre_identity_gather([
                {"kind": "identity-classified", "board_target": "cv1835-s19jpro"},
            ])

        # PIC1704 fw=0x86, short-form setpoint, and RESET refusals.
        with self.assertRaisesRegex(ValueError, "0x86"):
            validate_pic1704_guard(0x86, "set_voltage")
        with self.assertRaisesRegex(ValueError, "short-form"):
            validate_pic1704_guard(0x85, "short_form_set_voltage")
        with self.assertRaisesRegex(ValueError, "RESET"):
            validate_pic1704_guard(0x85, "pic_reset")

    def test_overlay_archive_validation_and_fail_closed_admission(self) -> None:
        validate_defaults_toml((RELEASE_DIR / "defaults.toml").read_bytes())
        validate_entry_script((RELEASE_DIR / "entry").read_bytes())
        validate_manifest_bytes(TRIAL_MANIFEST_FIXTURE.read_bytes())
        loader_check = validate_loader_evidence_file(LOADER_EVIDENCE)
        self.assertTrue(loader_check["all_field_actions_closed"])

        archive = _build_canonical_overlay_tar()
        report = validate_overlay_archive(archive)
        self.assertEqual(report["binding"]["board_target"], "cv1835-s19jpro-bhb42601")
        self.assertFalse(report["admission"]["admitted"])
        self.assertFalse(report["admission"]["energize_allowed"])
        self.assertFalse(report["admission"]["field_action_authorized"])
        self.assertIn("independent_rail_off_readback_missing", report["admission"]["blocking_reasons"])

        # Experimental channel additionally requires WP-40 RG-15 twin boot.
        exp_archive = _build_canonical_overlay_tar(channel="experimental")
        exp_report = validate_overlay_archive(exp_archive)
        self.assertIn("wp40_rg15_signed_experimental_boot_missing", exp_report["admission"]["blocking_reasons"])

        # Legacy collapsed target inside archive fails closed.
        bad_collapsed = _build_canonical_overlay_tar(target="cv1835-s19jpro")
        with self.assertRaisesRegex(ValueError, "legacy collapsed"):
            validate_overlay_archive(bad_collapsed)

        # Invalid channel 'beta' fails closed.
        bad_channel = _build_canonical_overlay_tar(channel="beta")
        with self.assertRaisesRegex(ValueError, "invalid CV preview channel"):
            validate_overlay_archive(bad_channel)

        # Full selector admission matrix is strictly fail-closed for all 12 M1 + 4 M2 selectors.
        matrix = build_selector_admission_matrix(LOADER_EVIDENCE)
        self.assertEqual(matrix["m1_selector_count"], 12)
        self.assertEqual(matrix["m2_selector_count"], 4)
        self.assertFalse(matrix["any_energize_allowed"])
        self.assertFalse(matrix["any_field_action_authorized"])
        self.assertEqual(len(EXACT_M1_SELECTORS), 12)
        m1_rows = [row for row in matrix["selectors"] if row["tier"] == "M1"]
        self.assertEqual(len(m1_rows), 12)
        self.assertTrue(all(row["registered_candidate"] for row in m1_rows))

    def test_p3_overlay_manifest_validation_and_cli_check(self) -> None:
        valid_manifest = {
            "schema": P3_OVERLAY_SCHEMA,
            "board_target": "cv1835-s19kpro-nopic-bhb56902",
            "target_partition": "p3",
            "target_window": "minerfs",
            "start_lba": P3_EXPECTED_START_LBA,
            "size_lbas": P3_EXPECTED_SIZE_LBAS,
            "capacity_bytes": P3_EXPECTED_CAPACITY_BYTES,
            "overlay_bytes": 4096,
            "overlay_sha256": "a" * 64,
            "reversible_backup_required": True,
            "fip_untouched": True,
            "gpt_untouched": True,
            "p1_kernel_fit_untouched": True,
            "forbidden_targets": sorted(P3_REQUIRED_FORBIDDEN_TARGETS),
        }
        result = validate_p3_overlay_manifest(json.dumps(valid_manifest).encode("utf-8"))
        self.assertEqual(result["target_partition"], "p3")
        self.assertTrue(result["boot_chain_protected"])

        # Negative cases: p1 LBA, oversize payload, p1_kernel_fit_untouched=False, missing forbidden target, unknown target.
        bad_cases = (
            ({**valid_manifest, "start_lba": 8192}, "LBA 43008"),
            ({**valid_manifest, "target_partition": "p1"}, "p3 / minerfs"),
            ({**valid_manifest, "overlay_bytes": P3_EXPECTED_CAPACITY_BYTES + 1}, "out of bounds"),
            ({**valid_manifest, "p1_kernel_fit_untouched": False}, "p1_kernel_fit_untouched"),
            ({**valid_manifest, "fip_untouched": False}, "fip_untouched"),
            ({**valid_manifest, "forbidden_targets": ["fip.bin", "gpt.img"]}, "forbid fip.bin"),
            ({**valid_manifest, "board_target": "am3-s21"}, "unsupported CV1835"),
        )
        for bad, pattern in bad_cases:
            with self.assertRaisesRegex(ValueError, pattern):
                validate_p3_overlay_manifest(json.dumps(bad).encode("utf-8"))

        with tempfile.TemporaryDirectory() as tmp:
            manifest_path = Path(tmp) / "p3-overlay-manifest.json"
            manifest_path.write_text(json.dumps(valid_manifest), encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, str(VALIDATE_CLI), "check-p3-overlay", str(manifest_path)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertTrue(json.loads(proc.stdout)["ok"])

            bad_path = Path(tmp) / "bad-p1.json"
            bad_path.write_text(
                json.dumps({**valid_manifest, "target_partition": "p1", "start_lba": 8192}),
                encoding="utf-8",
            )
            bad_proc = subprocess.run(
                [sys.executable, str(VALIDATE_CLI), "check-p3-overlay", str(bad_path)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(bad_proc.returncode, 0)

    def test_validate_overlay_cli_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            archive_path = tmp_dir / "candidate.tar"
            archive_path.write_bytes(_build_canonical_overlay_tar())
            frames_ok = tmp_dir / "good.txt"
            frames_ok.write_text(_make_uart_write_hex(0x51, 0x00, 0x28) + "\n", encoding="utf-8")
            frames_bad = tmp_dir / "bad_2c.txt"
            frames_bad.write_text(_make_uart_write_hex(0x51, 0x00, 0x2C) + "\n", encoding="utf-8")

            for subcmd in (
                ["check-assets"],
                ["check-manifest", str(TRIAL_MANIFEST_FIXTURE)],
                ["check-archive", str(archive_path)],
                ["check-a6", str(frames_ok)],
            ):
                proc = subprocess.run(
                    [sys.executable, str(VALIDATE_CLI), *subcmd],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                out = json.loads(proc.stdout)
                self.assertTrue(out["ok"])

            bad_proc = subprocess.run(
                [sys.executable, str(VALIDATE_CLI), "check-a6", str(frames_bad)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(bad_proc.returncode, 0)
            self.assertIn("0x2c=1 0x34=0", bad_proc.stderr)


if __name__ == "__main__":
    unittest.main()
