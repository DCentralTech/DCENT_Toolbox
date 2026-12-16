"""Tests for packaged release_pins_0110.json and release_pins.py (WP-36)."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from dcent_toolbox.core import published_sysupgrade, release_pins, release_trust


class TestReleasePins0110(unittest.TestCase):
    def test_packaged_release_pins_loads_and_matches_trust_registry(self):
        table = release_pins.load_release_pins()
        self.assertEqual(table.release_version, "0.11.0")
        self.assertEqual(table.public_key_hex, release_trust.CURRENT_RELEASE_PUBKEY_HEX)
        self.assertEqual(len(table.historical_development_pins), 4)
        self.assertEqual(len(table.superseded_digests), 10)
        for board in ("am2-s17p", "am2-s17plus", "am2-t17", "am2-t17plus"):
            dev = table.lookup_development_successor(board)
            self.assertIsNotNone(dev)
            self.assertEqual(dev.version, "0.10.0")
            self.assertEqual(dev.evidence_class, "model_idle_startup_and_management")

    def test_superseded_drop1_digests_lookup_by_digest_independent_of_filename(self):
        # All 10 known defective Drop-1 digests are indexed strictly by SHA-256.
        expected = {
            "c7e9dd669770aa4a976879544f6a39d5907fa5245470804763c7a6ee24a45754": "am1-s9i",
            "b0c4c179c9de5ebc62be97f4733e79b2a6532544c2bd63970805bf551c3a4eae": "am1-s9j",
            "90ef9c1e17f2e25a16d48c0c0258f4842eaa9ed0d5183a86a13e63f32ce5c61f": "am2-s17p",
            "fe81010dec603ea46c18cfbb8857a9d308d3e567fc366f62fbfc56a359892cd7": "am2-s17plus",
            "528e32a9cea6eb0920edd6076c93d9fe52ccedd2cc52ce6330e8e0c3588b8900": "am2-t17",
            "c66fbbfe010f0b0201be6c327339082a7b6ea2273a4b0ccf12b0256120221372": "am2-t17plus",
            "70d1dd9ec670d1586cf585fe05f2ce639b5ac5f8835dcaec7dd6ec21b5ca302b": "am2-s19",
            "7fca552e34546162b808235fcca0020d1d222870384de47f092dec9ec5fad59e": "am2-s19a",
            "479ef5fca2ce6b5c9ac6bb76b37bedfc1d2133ecf7dea2a2c6bc6e9c6d6feade": "am2-s19plus",
            "5da1e10271f5e7e9ecf412f26eef223f71a6249f9137bbb6e0a1607775297b91": "am2-t19",
        }
        for sha, board in expected.items():
            rec = release_pins.lookup_superseded_digest(sha)
            self.assertIsNotNone(rec, f"missing superseded digest for {board}")
            self.assertEqual(rec.board_target, board)
            self.assertIn("--historical-recovery", rec.refusal_message())
            self.assertTrue(rec.erratum)
        self.assertIsNone(release_pins.lookup_superseded_digest("a" * 64))

    def test_emitted_pins_merge_determinism_and_tamper_rejection(self):
        baseline = json.loads(release_pins.DEFAULT_PINS_PATH.read_text(encoding="utf-8"))
        pin_row = {
            "producer": "am1-s9-sysupgrade",
            "board_target": "am1-s9",
            "version": "0.11.0",
            "source_commit": "b" * 40,
            "hardware_recipe": "board-default",
            "install_route": "first_install_and_self_update",
            "install_mode": "sysupgrade",
            "artifact_kind": "sysupgrade-tar",
            "path": "DCENTOS_XIL1_S9_v0.11.0.tar",
            "size": 12345,
            "sha256": "1" * 64,
            "url": "https://example.invalid/DCENTOS_XIL1_S9_v0.11.0.tar",
            "companions": [],
        }
        emitted = {
            "version": "0.11.0",
            "source_commit": "b" * 40,
            "public_key_hex": release_trust.CURRENT_RELEASE_PUBKEY_HEX,
            "pins": [pin_row],
        }
        merged_a = release_pins.merge_emitted_pins(baseline, emitted)
        merged_b = release_pins.merge_emitted_pins(baseline, emitted)
        self.assertEqual(json.dumps(merged_a, sort_keys=True), json.dumps(merged_b, sort_keys=True))
        table = release_pins.parse_release_pins_document(merged_a)
        found = table.lookup_pin(board_target="am1-s9", version="0.11.0")
        self.assertIsNotNone(found)
        self.assertEqual(found.sha256, "1" * 64)
        self.assertIsNone(table.lookup_pin(sha256="2" * 64))

        # Colliding with a superseded digest must fail closed.
        bad_emitted = dict(emitted, pins=[dict(pin_row, sha256="70d1dd9ec670d1586cf585fe05f2ce639b5ac5f8835dcaec7dd6ec21b5ca302b")])
        with self.assertRaises(release_pins.ReleasePinError):
            release_pins.merge_emitted_pins(baseline, bad_emitted)

        # Duplicate tuple must fail closed.
        dup_emitted = dict(emitted, pins=[pin_row, dict(pin_row, sha256="2" * 64)])
        with self.assertRaises(release_pins.ReleasePinError):
            release_pins.merge_emitted_pins(baseline, dup_emitted)

    def test_duplicate_json_keys_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad_path = Path(tmp) / "dup.json"
            bad_path.write_text('{"schema_version": 1, "schema_version": 1}', encoding="utf-8")
            with self.assertRaises(release_pins.ReleasePinError):
                release_pins.load_release_pins(bad_path)

    def test_published_sysupgrade_recognizes_v0110_and_dated_names(self):
        self.assertEqual(
            published_sysupgrade.published_sysupgrade_target("DCENTOS_XIL1_S9_v0.11.0.tar"),
            "am1-s9",
        )
        self.assertEqual(
            published_sysupgrade.published_sysupgrade_target("DCENTOS_XIL1_S9_beta20261002.tar"),
            "am1-s9",
        )
        self.assertIsNone(
            published_sysupgrade.published_sysupgrade_target("DCENTOS_XIL1_S9_v0.12.0.tar")
        )


if __name__ == "__main__":
    unittest.main()
