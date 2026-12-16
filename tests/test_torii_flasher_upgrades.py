# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Unit tests for Torii- & DirtyOS-beating Toolbox flasher, transport, manifest,
USB hardening, bidirectional config migration, and Desktop Flasher upgrades.

Runs cleanly under stdlib ``python3 -m unittest`` with zero network or hardware.
"""

from __future__ import annotations

import base64
import hashlib
import http.client
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from dcent_toolbox.core.config_migration import (
    export_bidirectional_config,
    from_dcentos_config,
    is_redacted_password,
    migrate_config,
    to_dcentos_config,
)
from dcent_toolbox.core.release_manifest_fetch import (
    ReleaseManifestError,
    _ED25519_B,
    _ED25519_L,
    _ED25519_Q,
    _ed_point_mul,
    check_toolbox_self_update,
    download_verified_release_bundle,
    ed25519_verify_pure,
    fetch_signed_release_manifest,
    parse_and_verify_release_manifest,
    parse_ed25519_public_key,
    parse_semver,
    verify_ed25519_signature,
)
from dcent_toolbox.core.serial_discovery import SerialPortInfo, find_uart_adapters
from dcent_toolbox.transport.ota import (
    OTA_UPLOAD_ACCEPTED,
    OTA_UPLOAD_CONFLICT_LOCKED,
    OTA_UPLOAD_FAILED_BEFORE_UPLOAD,
    OTA_UPLOAD_UNKNOWN_AFTER_UPLOAD,
    build_ota_print_plan,
    http11_streaming_ota_upload,
)
from dcent_toolbox.transport.usb_hardening import (
    UsbDeviceDescriptor,
    classify_uart_console_banner,
    enrich_windows_com_descriptors,
    extract_usb_interface_number,
    peek_uart_asic_classifier,
    sort_linux_usb_ports,
)


def _ed_point_compress(pt: tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = pt
    z_inv = pow(z, _ED25519_Q - 2, _ED25519_Q)
    x_aff = (x * z_inv) % _ED25519_Q
    y_aff = (y * z_inv) % _ED25519_Q
    return (y_aff | ((x_aff & 1) << 255)).to_bytes(32, "little")


def _ed25519_sign_test_only(seed_32: bytes, message: bytes) -> tuple[bytes, bytes]:
    """Deterministic RFC 8032 Ed25519 signer for offline unit-test fixtures only."""
    h = hashlib.sha512(seed_32).digest()
    a_bytes = bytearray(h[:32])
    a_bytes[0] &= 248
    a_bytes[31] &= 63
    a_bytes[31] |= 64
    a = int.from_bytes(a_bytes, "little")
    pub = _ed_point_compress(_ed_point_mul(a, _ED25519_B))

    r = int.from_bytes(hashlib.sha512(h[32:] + message).digest(), "little") % _ED25519_L
    r_enc = _ed_point_compress(_ed_point_mul(r, _ED25519_B))
    k = int.from_bytes(hashlib.sha512(r_enc + pub + message).digest(), "little") % _ED25519_L
    s = (r + k * a) % _ED25519_L
    return pub, r_enc + s.to_bytes(32, "little")


class _FakeHttpResponse:
    def __init__(self, status: int, body: bytes = b"OK"):
        self.status = status
        self._body = body

    def read(self, amt: int = -1) -> bytes:
        return self._body[:amt] if amt >= 0 else self._body


class _FakeHttpConnection:
    def __init__(self, status: int = 200, body: bytes = b"OK", fail_after_send: bool = False):
        self.status = status
        self.body = body
        self.fail_after_send = fail_after_send
        self.method = ""
        self.path = ""
        self.headers: dict[str, str] = {}
        self.chunks: list[bytes] = []
        self.closed = False

    def putrequest(self, method: str, path: str, skip_accept_encoding: bool = False):
        self.method = method
        self.path = path

    def putheader(self, key: str, value: str):
        self.headers[key] = value

    def endheaders(self):
        pass

    def send(self, data: bytes):
        self.chunks.append(bytes(data))

    def getresponse(self):
        if self.fail_after_send:
            raise http.client.RemoteDisconnected("peer closed after OTA write")
        return _FakeHttpResponse(self.status, self.body)

    def close(self):
        self.closed = True


class TestIsolatedHttp11StreamingOta(unittest.TestCase):
    def test_streaming_upload_closes_connection_and_chunks_payload(self):
        conn = _FakeHttpConnection(status=200, body=b"accepted")
        progress_events: list[tuple[int, str]] = []
        payload = b"A" * 150000

        res = http11_streaming_ota_upload(
            "203.0.113.10",
            "/api/system/OTA",
            payload,
            chunk_size=65536,
            on_progress=lambda pct, msg: progress_events.append((pct, msg)),
            connection_factory=lambda h, p, t: conn,
        )
        self.assertEqual(res.state, OTA_UPLOAD_ACCEPTED)
        self.assertTrue(conn.closed)
        self.assertEqual(conn.headers["Connection"], "close")
        self.assertEqual(conn.headers["Content-Length"], str(len(payload)))
        self.assertEqual(len(conn.chunks), 3)
        self.assertEqual(b"".join(conn.chunks), payload)
        self.assertGreaterEqual(len(progress_events), 3)

    def test_409_conflict_upload_lock_and_close(self):
        conn = _FakeHttpConnection(status=409, body=b"upload already in progress")
        res = http11_streaming_ota_upload(
            "203.0.113.10",
            "/api/system/upgrade",
            b"firmware",
            connection_factory=lambda h, p, t: conn,
        )
        self.assertEqual(res.state, OTA_UPLOAD_CONFLICT_LOCKED)
        self.assertEqual(res.http_status, 409)
        self.assertTrue(conn.closed)

    def test_disconnect_after_full_send_is_unknown_never_accepted(self):
        conn = _FakeHttpConnection(fail_after_send=True)
        res = http11_streaming_ota_upload(
            "203.0.113.10",
            "/api/system/OTA",
            b"1234",
            connection_factory=lambda h, p, t: conn,
        )
        self.assertEqual(res.state, OTA_UPLOAD_UNKNOWN_AFTER_UPLOAD)
        self.assertFalse(res.accepted)
        self.assertTrue(conn.closed)

    def test_empty_payload_refused_before_upload(self):
        res = http11_streaming_ota_upload("203.0.113.10", "/api/system/OTA", b"")
        self.assertEqual(res.state, OTA_UPLOAD_FAILED_BEFORE_UPLOAD)

    def test_print_plan_dry_run_is_deterministic_and_zero_writes(self):
        with tempfile.TemporaryDirectory() as td:
            fw = Path(td) / "bitaxe-gamma.bin"
            fw.write_bytes(b"DCENT-OTA-TEST-PAYLOAD")
            plan = build_ota_print_plan(
                "203.0.113.20",
                fw,
                board_target="bitaxe-gamma",
                device_model="Gamma",
                manifest_verified=True,
                post_install_posture="idle",
            )
            self.assertFalse(plan.write_attempted)
            self.assertEqual(plan.payload_sha256, hashlib.sha256(b"DCENT-OTA-TEST-PAYLOAD").hexdigest())
            self.assertEqual(plan.post_install_posture, "idle")
            rendered = plan.format_text()
            self.assertIn("--print-plan", rendered)
            self.assertIn("Ed25519 manifest verified", rendered)
            self.assertIn("Connection: close", rendered)
            with self.assertRaises(ValueError):
                build_ota_print_plan("203.0.113.20", fw, post_install_posture="bogus")


class TestUsbHardeningAndUartPeek(unittest.TestCase):
    def test_windows_com_to_usb_descriptor_enrichment(self):
        raw_ports = [
            SerialPortInfo(
                device="COM7",
                description="USB Serial Device (COM7)",
                hwid="USB\\VID_303A&PID_1001&MI_00\\AABBCCDD",
                vid=0x303A,
                pid=0x1001,
                manufacturer="Microsoft",
            ),
            SerialPortInfo(
                device="COM9",
                description="USB Serial Device (COM9)",
                hwid="USB\\VID_10C4&PID_EA60\\CP2102SER",
                vid=0x10C4,
                pid=0xEA60,
                manufacturer="Microsoft",
            ),
        ]
        usb_descs = [
            UsbDeviceDescriptor(
                vid=0x303A,
                pid=0x1001,
                manufacturer="Espressif",
                product="Bitaxe Gamma USB JTAG",
                serial_number="AABBCCDD",
                interface_number=0,
                interface_name="CDC-ACM Console",
            )
        ]
        enriched = enrich_windows_com_descriptors(raw_ports, usb_descs)
        self.assertEqual(enriched[0].descriptor_source, "usb_descriptor")
        self.assertEqual(enriched[0].port.manufacturer, "Espressif")
        self.assertEqual(enriched[0].port.product, "Bitaxe Gamma USB JTAG")
        self.assertEqual(enriched[0].raw_manufacturer, "Microsoft")
        self.assertEqual(enriched[0].usb_interface_number, 0)

        # Second port has no matching USB descriptor -> falls back to honest vid_pid_hint
        self.assertEqual(enriched[1].descriptor_source, "vid_pid_hint")
        self.assertEqual(enriched[1].port.manufacturer, "Silicon Labs")

    def test_linux_usb_interface_number_port_sorting_and_sysfs(self):
        with tempfile.TemporaryDirectory() as td:
            sysfs = Path(td)
            for name, iface_hex in (("ttyUSB10", "00"), ("ttyUSB2", "01")):
                d = sysfs / name / "device"
                d.mkdir(parents=True)
                (d / "bInterfaceNumber").write_text(iface_hex + "\n", encoding="utf-8")

            p_iface1 = SerialPortInfo(
                device="/dev/ttyUSB2",
                hwid="USB VID:PID=0403:6010 LOCATION=1-2.3:1.1",
                vid=0x0403,
                pid=0x6010,
            )
            p_iface0 = SerialPortInfo(
                device="/dev/ttyUSB10",
                hwid="USB VID:PID=0403:6010 LOCATION=1-2.3:1.0",
                vid=0x0403,
                pid=0x6010,
            )
            p_other_bus = SerialPortInfo(
                device="/dev/ttyUSB0",
                hwid="USB VID:PID=0403:6010 LOCATION=2-1:1.0",
                vid=0x0403,
                pid=0x6010,
            )
            self.assertEqual(extract_usb_interface_number(p_iface0, sysfs_root=sysfs), 0)
            self.assertEqual(extract_usb_interface_number(p_iface1, sysfs_root=sysfs), 1)

            ordered = sort_linux_usb_ports([p_other_bus, p_iface1, p_iface0], sysfs_root=sysfs)
            self.assertEqual([p.device for p in ordered], ["/dev/ttyUSB10", "/dev/ttyUSB2", "/dev/ttyUSB0"])

            adapters = find_uart_adapters([p_other_bus, p_iface1, p_iface0], sysfs_root=sysfs)
            self.assertEqual([p.device for p in adapters], ["/dev/ttyUSB10", "/dev/ttyUSB2", "/dev/ttyUSB0"])

    def test_3s_readonly_uart_console_peek_classifies_bitaxe_and_nerdqaxe_and_redacts(self):
        chunks = [
            b"I (120) main: DCENT_axe v0.11.0 boot\n",
            b"I (140) wifi: wifi_password=SuperSecretWifi123\n",
            b"I (210) asic: NerdQAxe++ detected 4x BM1370 chips\n",
        ]
        idx = {"i": 0}
        now = {"t": 0.0}

        def fake_read(_timeout: float) -> bytes:
            i = idx["i"]
            now["t"] += 0.2
            if i < len(chunks):
                idx["i"] += 1
                return chunks[i]
            return b""

        res = peek_uart_asic_classifier(
            "/dev/ttyACM0",
            duration_s=3.0,
            read_fn=fake_read,
            monotonic_fn=lambda: now["t"],
        )
        self.assertTrue(res.read_only)
        self.assertEqual(res.tx_bytes_written, 0)
        self.assertEqual(res.classified_board, "nerdqaxe-plus-plus")
        self.assertEqual(res.asic_model, "BM1370")
        self.assertEqual(res.chip_count_hint, 4)
        self.assertEqual(res.firmware_hint, "DCENT_axe")
        self.assertEqual(res.confidence, "high")
        self.assertNotIn("SuperSecretWifi123", res.raw_excerpt)
        self.assertIn("<REDACTED>", res.raw_excerpt)

        gamma = classify_uart_console_banner("AxeOS init: Bitaxe Gamma BM1370 ready")
        self.assertEqual(gamma.classified_board, "bitaxe-gamma")
        self.assertEqual(gamma.asic_model, "BM1370")
        self.assertEqual(gamma.confidence, "high")


class TestSignedReleaseManifestAndSelfUpdate(unittest.TestCase):
    def test_rfc8032_ed25519_official_vectors(self):
        # RFC 8032 §7.1 TEST 1 (empty message)
        pk1 = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        sig1 = bytes.fromhex(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        )
        self.assertTrue(ed25519_verify_pure(pk1, b"", sig1))
        self.assertTrue(verify_ed25519_signature(pk1, b"", sig1))
        # Flip 1 bit -> must reject
        bad_sig = bytes([sig1[0] ^ 1]) + sig1[1:]
        self.assertFalse(ed25519_verify_pure(pk1, b"", bad_sig))
        self.assertFalse(ed25519_verify_pure(pk1, b"x", sig1))

        # RFC 8032 §7.1 TEST 2 (1-byte message 0x72)
        pk2 = bytes.fromhex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
        sig2 = bytes.fromhex(
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
            "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
        )
        self.assertTrue(ed25519_verify_pure(pk2, b"\x72", sig2))

    def test_fetch_verify_download_and_self_update(self):
        bundle_bytes = b"DCENT_OS_V0110_SIGNED_RELEASE_BUNDLE" * 16
        bundle_sha = hashlib.sha256(bundle_bytes).hexdigest()
        manifest_obj = {
            "product": "DCENT_TOOLBOX",
            "version": "0.12.0",
            "channel": "beta",
            "source_commit": "a" * 40,
            "release_url": "https://github.com/DCentralTech/DCENT_OS/releases/tag/v0.12.0",
            "assets": [
                {
                    "name": "dcent-toolbox-0.12.0-linux-x86_64.tar.gz",
                    "board_target": "host-toolbox",
                    "platform_target": "linux-x86_64",
                    "artifact_kind": "toolbox-archive",
                    "url": "https://github.com/DCentralTech/DCENT_OS/releases/download/v0.12.0/dcent-toolbox-0.12.0-linux-x86_64.tar.gz",
                    "sha256": bundle_sha,
                    "size": len(bundle_bytes),
                    "minimum_version": "0.10.0",
                }
            ],
        }
        manifest_bytes = json.dumps(manifest_obj, sort_keys=True).encode("utf-8")
        seed = hashlib.sha256(b"dcent-test-only-seed-0110").digest()
        pub, sig = _ed25519_sign_test_only(seed, manifest_bytes)

        # Also test SPKI PEM key parsing!
        spki_der = bytes.fromhex("302a300506032b6570032100") + pub
        pem = "-----BEGIN PUBLIC KEY-----\n" + base64.b64encode(spki_der).decode("ascii") + "\n-----END PUBLIC KEY-----\n"
        self.assertEqual(parse_ed25519_public_key(pem), pub)

        def fake_fetch(url: str, _max_bytes: int) -> bytes:
            if url.endswith(".sig"):
                return sig
            return manifest_bytes

        verified = fetch_signed_release_manifest(
            "https://github.com/DCentralTech/DCENT_OS/releases/download/v0.12.0/manifest.json",
            "https://github.com/DCentralTech/DCENT_OS/releases/download/v0.12.0/manifest.json.sig",
            [pem],
            fetch_fn=fake_fetch,
        )
        self.assertTrue(verified.signature_verified)
        self.assertEqual(verified.signer_pubkey_hex, pub.hex())

        # Self-update checks
        upd = check_toolbox_self_update(verified, "0.11.0-rc.1", platform_target="linux-x86_64")
        self.assertEqual(upd.status, "update_available")
        self.assertFalse(upd.automatic_install)
        self.assertIsNotNone(upd.asset)

        cur = check_toolbox_self_update(verified, "0.12.0", platform_target="linux-x86_64")
        self.assertEqual(cur.status, "up_to_date")
        self.assertIsNone(cur.asset)

        too_old = check_toolbox_self_update(verified, "0.9.0", platform_target="linux-x86_64")
        self.assertEqual(too_old.status, "minimum_version_not_met")

        # 1-click verified download + cache reuse + tamper refusal
        with tempfile.TemporaryDirectory() as td:
            asset = verified.assets[0]
            dl = download_verified_release_bundle(
                verified,
                asset,
                Path(td),
                stream_fn=lambda _u: [bundle_bytes[:64], bundle_bytes[64:]],
            )
            self.assertFalse(dl.cached)
            self.assertTrue(dl.destination.is_file())
            self.assertEqual(dl.sha256, bundle_sha)

            # Second download reuses verified cache
            dl2 = download_verified_release_bundle(
                verified,
                asset,
                Path(td),
                stream_fn=lambda _u: (_ for _ in ()).throw(AssertionError("should hit cache")),
            )
            self.assertTrue(dl2.cached)

            # Corrupt bytes -> refuses and deletes .part file
            with tempfile.TemporaryDirectory() as td2:
                tampered = b"X" * len(bundle_bytes)
                with self.assertRaises(ReleaseManifestError):
                    download_verified_release_bundle(
                        verified,
                        asset,
                        Path(td2),
                        stream_fn=lambda _u: [tampered],
                    )
                self.assertEqual(list(Path(td2).iterdir()), [])

        # Tampered manifest rejected
        with self.assertRaises(ReleaseManifestError):
            parse_and_verify_release_manifest(manifest_bytes + b" ", sig, [pub])

        # SemVer ordering sanity
        self.assertLess(parse_semver("0.11.0-rc.1"), parse_semver("0.11.0"))


class TestBidirectionalConfigMigration(unittest.TestCase):
    def test_redacted_password_warning_and_bidirectional_network_preservation(self):
        stock_cfg = json.dumps({
            "pools": [
                {"url": "stratum+tcp://pool.example:3333", "user": "bc1qminer.rig1", "pass": "********"},
                {"url": "stratum+tcp://backup.example:3333", "user": "bc1qminer.rig1", "pass": "x"},
            ],
            "network": {
                "nettype": "Static",
                "ipaddress": "192.168.10.42",
                "netmask": "255.255.255.0",
                "gateway": "192.168.10.1",
                "dnsservers": "1.1.1.1,9.9.9.9",
                "hostname": "rack-a-s19",
            },
        })
        migrated = migrate_config(stock_cfg, source_firmware="stock")
        self.assertTrue(migrated.ok)
        self.assertTrue(migrated.has_redacted_passwords)
        self.assertEqual(migrated.redacted_password_slots, [1])
        self.assertTrue(any("redacted" in w.lower() for w in migrated.warnings))
        self.assertIsNotNone(migrated.network)
        assert migrated.network is not None
        self.assertEqual(migrated.network.mode, "static")
        self.assertEqual(migrated.network.ip_address, "192.168.10.42")
        self.assertEqual(migrated.network.dns_servers, ["1.1.1.1", "9.9.9.9"])

        # Default posture is mining (A7); idle is opt-in
        dcent_default = to_dcentos_config(migrated)
        self.assertEqual(dcent_default["post_install_posture"], "mining")
        dcent_idle = to_dcentos_config(migrated, post_install_posture="idle")
        self.assertEqual(dcent_idle["post_install_posture"], "idle")
        self.assertTrue(dcent_idle["provenance"]["has_redacted_passwords"])

        # Round-trip DCENT_OS -> BraiinsOS TOML -> Stock JSON
        back_from_dcent = from_dcentos_config(dcent_idle)
        toml_out = export_bidirectional_config(back_from_dcent, "braiinsos")
        self.assertIn("[[group.pool]]", toml_out)
        self.assertIn('ip_address = "192.168.10.42"', toml_out)

        from_toml = migrate_config(toml_out, source_firmware="braiinsos")
        stock_out = export_bidirectional_config(from_toml, "stock")
        parsed_stock = json.loads(stock_out)
        self.assertEqual(len(parsed_stock["pools"]), 2)
        self.assertEqual(parsed_stock["network"]["ipaddress"], "192.168.10.42")
        self.assertEqual(parsed_stock["network"]["gateway"], "192.168.10.1")

        self.assertTrue(is_redacted_password("***"))
        self.assertTrue(is_redacted_password("<REDACTED>"))
        self.assertFalse(is_redacted_password("x"))


class TestDesktopFlasherStaticContract(unittest.TestCase):
    def test_cypherpunk_tokens_wizard_and_tauri_commands(self):
        desktop = Path(__file__).resolve().parents[1] / "desktop"
        tokens_css = (desktop / "src/styles/dcent-tokens.css").read_text(encoding="utf-8")
        self.assertIn("#070710", tokens_css)
        self.assertIn("#FAA500", tokens_css)
        self.assertIn("#00FF41", tokens_css)
        self.assertNotIn("fonts.googleapis.com", tokens_css)

        wizard = (desktop / "src/components/FlasherWizard.svelte").read_text(encoding="utf-8")
        for cmd in (
            "dcent_discover",
            "dcent_plan",
            "dcent_backup",
            "dcent_verify",
            "dcent_flash",
            "dcent_telemetry_watch",
        ):
            self.assertIn(cmd, wizard)
        self.assertIn("--print-plan", wizard)
        self.assertIn("--accept-ds4432u-risk", wizard)

        main_rs = (desktop / "src-tauri/src/main.rs").read_text(encoding="utf-8")
        for cmd in (
            "dcent_sidecar_status",
            "dcent_discover",
            "dcent_plan",
            "dcent_backup",
            "dcent_verify",
            "dcent_flash",
            "dcent_telemetry_watch",
            "dcent_scan",
            "dcent_doctor",
            "dcent_help_topic",
        ):
            self.assertIn(f"fn {cmd}(", main_rs)
            self.assertIn(cmd, main_rs.split("generate_handler!")[1])
        # Verify real CLI subcommands/flags & fail-closed security invariants
        self.assertIn('"list-ports"', main_rs)
        self.assertIn('"--k230-list"', main_rs)
        self.assertIn('"save"', main_rs)
        self.assertIn('"--output-dir"', main_rs)
        self.assertIn('"package"', main_rs)
        self.assertIn('"inspect"', main_rs)
        self.assertIn('"--serial"', main_rs)
        self.assertIn('"--k230"', main_rs)
        self.assertIn('"ds-install-v2@"', main_rs)
        self.assertIn(".output()", main_rs)
        non_comment_rs = "\n".join(
            line for line in main_rs.splitlines() if not line.lstrip().startswith("//")
        )
        self.assertNotIn(".unwrap_or(true)", non_comment_rs)
        self.assertNotIn('"capture"', main_rs)
        self.assertEqual(main_rs.count("{"), main_rs.count("}"))
        self.assertEqual(main_rs.count("("), main_rs.count(")"))


class TestStandaloneImportsAndPostureWiring(unittest.TestCase):
    def test_standalone_core_modules_import_without_trackb_modules(self):
        import ast
        from dcent_toolbox.core import (
            esp_rail_risk,
            install_risk,
            k230_execution_contract,
            k230_flasher,
            preflight,
        )
        self.assertTrue(callable(preflight.explicit_cv_target))
        self.assertTrue(callable(k230_execution_contract.k230_execution_fact))
        self.assertTrue(callable(k230_flasher.plan_flash))
        self.assertTrue(callable(install_risk.warning_for_row))
        self.assertTrue(callable(esp_rail_risk.electrical_warning))

        # Verify every Track B cross-lane import in owned files is guarded by try/except ImportError
        trackb_modules = (
            "cv1835_service_route",
            "k230_nano3s_sdk",
            "nano3s_install_warning",
            "b6_signed_profile",
            "b6_trial_media",
        )
        src_root = Path(__file__).resolve().parents[1] / "src/dcent_toolbox"
        checked_paths = (
            "core/preflight.py",
            "core/installer.py",
            "core/k230_execution_contract.py",
            "core/k230_flasher.py",
            "core/install_risk.py",
            "cli/commands/diag.py",
            "cli/commands/install.py",
            "cli/commands/sdcard.py",
            "cli/commands/support.py",
            "tui/install/wizard_steps/execute.py",
            "tui/install/wizard_steps/plan.py",
            "tui/install/wizard_steps/verify.py",
            "tui/widgets/install_wizard.py",
        )
        for rel in checked_paths:
            tree = ast.parse((src_root / rel).read_text(encoding="utf-8"))
            parent_map: dict[ast.AST, ast.AST] = {}
            for parent in ast.walk(tree):
                for child in ast.iter_child_nodes(parent):
                    parent_map[child] = parent
            for node in ast.walk(tree):
                if isinstance(node, ast.ImportFrom):
                    mod = node.module or ""
                    names = [a.name for a in node.names]
                    if any(tb in mod or tb in names for tb in trackb_modules):
                        cur: ast.AST | None = node
                        guarded = False
                        while cur is not None:
                            if isinstance(cur, ast.Try) and any(
                                isinstance(h.type, ast.Name) and h.type.id == "ImportError"
                                for h in cur.handlers
                            ):
                                guarded = True
                                break
                            cur = parent_map.get(cur)
                        self.assertTrue(guarded, f"Unguarded Track B import in {rel}: {ast.unparse(node)}")

    def test_post_install_posture_wiring_mining_and_idle(self):
        import types
        from unittest import mock

        # Execute InstallPlan + apply_post_install_posture live even when optional
        # external deps (cryptography/httpx/paramiko/asyncssh) are absent.
        fake_pkgs: dict[str, types.ModuleType] = {}
        for name in (
            "cryptography",
            "cryptography.exceptions",
            "cryptography.hazmat",
            "cryptography.hazmat.primitives",
            "cryptography.hazmat.primitives.asymmetric",
            "cryptography.hazmat.primitives.asymmetric.ed25519",
            "cryptography.hazmat.primitives.asymmetric.rsa",
            "cryptography.hazmat.primitives.asymmetric.padding",
            "cryptography.hazmat.primitives.asymmetric.utils",
            "cryptography.hazmat.primitives.serialization",
            "cryptography.hazmat.primitives.hashes",
            "httpx",
            "asyncssh",
            "paramiko",
            "rich",
            "rich.console",
            "rich.logging",
            "rich.table",
            "rich.panel",
            "rich.progress",
        ):
            if name not in sys.modules:
                m = types.ModuleType(name)
                m.__path__ = []
                if name == "cryptography.exceptions":
                    m.InvalidSignature = type("InvalidSignature", (Exception,), {})
                if name == "cryptography.hazmat.primitives":
                    m.hashes = types.SimpleNamespace(
                        SHA1=object, SHA224=object, SHA256=object, SHA384=object, SHA512=object
                    )
                    m.serialization = types.SimpleNamespace(load_pem_public_key=lambda *a, **k: None)
                if name == "cryptography.hazmat.primitives.asymmetric.ed25519":
                    m.Ed25519PublicKey = type("Ed25519PublicKey", (), {})
                if name == "cryptography.hazmat.primitives.asymmetric.rsa":
                    m.RSAPublicKey = type("RSAPublicKey", (), {})
                if name == "cryptography.hazmat.primitives.asymmetric.padding":
                    m.PKCS1v15 = type("PKCS1v15", (), {})
                if name == "cryptography.hazmat.primitives.asymmetric.utils":
                    m.Prehashed = type("Prehashed", (), {})
                if name == "cryptography.hazmat.primitives.serialization":
                    m.load_pem_public_key = lambda *a, **k: None
                if name == "cryptography.hazmat.primitives.hashes":
                    m.SHA256 = object
                if name == "httpx":
                    m.Timeout = lambda *a, **k: None
                    m.Limits = lambda *a, **k: None
                    m.AsyncClient = object
                    m.HTTPError = Exception
                    m.ConnectError = Exception
                    m.ReadError = Exception
                    m.TimeoutException = Exception
                if name == "paramiko":
                    m.MissingHostKeyPolicy = type("MissingHostKeyPolicy", (), {})
                    m.AutoAddPolicy = type("AutoAddPolicy", (), {})
                    m.RejectPolicy = type("RejectPolicy", (), {})
                    m.SSHClient = type("SSHClient", (), {})
                    m.SSHException = Exception
                    m.AuthenticationException = Exception
                if name == "rich.console":
                    m.Console = type("Console", (), {"__init__": lambda self, *a, **k: None, "print": lambda self, *a, **k: None})
                if name == "rich.logging":
                    import logging as _logging
                    m.RichHandler = type("RichHandler", (_logging.NullHandler,), {"__init__": lambda self, *a, **k: _logging.NullHandler.__init__(self)})
                if name == "rich.table":
                    m.Table = type("Table", (), {})
                if name == "rich.panel":
                    m.Panel = type("Panel", (), {})
                if name == "rich.progress":
                    m.Progress = type("Progress", (), {})
                fake_pkgs[name] = m

        with mock.patch.dict(sys.modules, fake_pkgs):
            from dcent_toolbox.core.installer import InstallPlan, apply_post_install_posture
            from dcent_toolbox.core.miner import Miner

            plan = InstallPlan(miner=Miner(ip="203.0.113.55"), method=None, source_firmware="stock")
            self.assertEqual(plan.to_dict()["post_install_posture"], "mining")

            apply_post_install_posture(plan, "idle")
            plan_dict = plan.to_dict()
            self.assertEqual(plan_dict["post_install_posture"], "idle")
            self.assertTrue(
                any(c["label"] == "Post-install posture" and "idle" in c["detail"] for c in plan_dict["checks"])
            )
            with self.assertRaises(ValueError):
                apply_post_install_posture(plan, "invalid-posture")

        # Verify install.py and ota.py both consume args.post_install_posture (not dead args)
        root = Path(__file__).resolve().parents[1] / "src/dcent_toolbox/cli/commands"
        install_src = (root / "install.py").read_text(encoding="utf-8")
        ota_src = (root / "ota.py").read_text(encoding="utf-8")
        self.assertIn("apply_post_install_posture(plan, post_install_posture)", install_src)
        self.assertIn('getattr(args, "post_install_posture", "mining")', ota_src)
        self.assertIn('"post_install_posture": post_install_posture', ota_src)


if __name__ == "__main__":
    unittest.main()
