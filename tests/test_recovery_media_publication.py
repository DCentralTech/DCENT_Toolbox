# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@dcentral.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""The per-rail recovery-media catalog laws (the E4 parity lane).

The catalog is the DCENT answer to ePIC's published per-rail sdrecovery
images: one typed document that states, for every rail, what recovery media
exists and whether it is staged, composed, deferred, local-only, dormant,
or refused.  These tests pin the honesty laws and the bidirectional drift
check against the canonical release-producer table.
"""

from __future__ import annotations

import argparse
import copy
import shlex
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "src"))
sys.path.insert(
    0, str(HERE.parents[1] / "dcentos" / "scripts")
)  # release_producer.py — the canonical producer table

from dcent_toolbox.core.recovery_media_publication import (  # noqa: E402
    INDEX_PROFILE,
    RecoveryMediaCatalogError,
    canonical_index_bytes,
    cross_check_producers,
    recovery_media_index,
    verify_recovery_media_index,
)
from release_producer import list_producers  # noqa: E402


def _producer_rows() -> list[dict]:
    return [
        {
            "board_target": p.board_target,
            "artifact_kind": p.artifact_kind,
            "artifact_filename": p.primary_artifact,
        }
        for p in list_producers()
    ]


class RosterLaw(unittest.TestCase):
    def test_build_verify_roundtrip(self) -> None:
        document = recovery_media_index()
        self.assertEqual(document["profile"], INDEX_PROFILE)
        summary = verify_recovery_media_index(document, _producer_rows())
        staged = [e for e in document["rails"] if e["posture"] == "staged"]
        self.assertGreaterEqual(len(staged), 18)
        self.assertEqual(summary["staged_rails"], len(staged))
        self.assertLessEqual(len(document["rails"]), 64)

    def test_every_posture_and_family_is_present(self) -> None:
        document = recovery_media_index()
        postures = {e["posture"] for e in document["rails"]}
        self.assertEqual(
            postures,
            {
                "staged", "operator_composed", "deferred_license_review",
                "local_emission_only", "dormant", "refused",
            },
        )
        families = {e["family"] for e in document["rails"]}
        self.assertEqual(
            families, {"am1", "am2", "am3", "cvitek", "whatsminer", "nano3",
                       "stm32mp15"},
        )

    def test_staged_cross_check_is_exact_both_directions(self) -> None:
        rows = _producer_rows()
        self.assertEqual(cross_check_producers(recovery_media_index(), rows), [])
        media_targets = {
            r["board_target"] for r in rows
            if r["artifact_kind"] in {"native-sd-image", "sd-payload-tar"}
        }
        staged = {
            e["board_targets"][0]
            for e in recovery_media_index()["rails"]
            if e["posture"] == "staged"
        }
        self.assertEqual(staged, media_targets)

    def test_staged_rails_exist_in_the_enablement_matrix(self) -> None:
        from dcent_toolbox.core.dcentos_install_matrix import load_enablement_matrix

        rows = load_enablement_matrix()
        family_by_target = {r.board_target: r.family for r in rows}
        catalog_to_matrix = {
            "am1": {"zynq"}, "am2": {"zynq"},
            "am3": {"beaglebone", "amlogic"},
            "cvitek": {"cvitek"}, "whatsminer": {"whatsminer"},
            "stm32mp15": {"stm32mp15"}, "nano3": set(),
        }
        for entry in recovery_media_index()["rails"]:
            for target in entry["board_targets"]:
                if target in family_by_target:
                    self.assertIn(
                        family_by_target[target],
                        catalog_to_matrix.get(entry["family"], set()),
                        f"{target}: catalog family {entry['family']} vs matrix "
                        f"{family_by_target[target]}",
                    )

    def test_donor_bytes_are_never_staged(self) -> None:
        for entry in recovery_media_index()["rails"]:
            if entry["posture"] == "staged":
                self.assertEqual(entry["source_law"], "dcent_native")
            if entry["posture"] == "local_emission_only":
                self.assertNotIn("artifact_filename", entry)
                self.assertIn("procedure", entry)

    def test_legacy_hybrid_catalog_command_selects_the_exact_local_builder(self) -> None:
        from dcent_toolbox.cli.commands import sdcard

        document = recovery_media_index()
        parser = argparse.ArgumentParser(prog="dcent")
        sdcard.register(parser.add_subparsers())
        for target in ("am1-s9i", "am1-s9j", "am1-s9d", "am1-t9plus"):
            with self.subTest(target=target):
                entry = next(
                    row for row in document["rails"]
                    if row["media_kind"] == "hybrid_sd" and target in row["board_targets"]
                )
                procedure = (
                    entry["procedure"].replace("<target>", target)
                    .replace("<exact-bundle>", "held-bundle")
                    .replace("<s9d-3.8.6.zip>", "held-s9d.zip")
                    .replace("<t9plus-recovery.zip>", "t9+0-SD-20Tools.zip")
                )
                tokens = shlex.split(procedure)
                tokens.remove("--json")
                command = parser.parse_args(tokens[1:])
                self.assertIs(command.func, sdcard.run_am1_artifact)
                self.assertEqual(command.board_target, target)
                self.assertEqual(command.bundle, "held-bundle")
                donors = {"am1-s9d": "held-s9d.zip", "am1-t9plus": "t9+0-SD-20Tools.zip"}
                self.assertEqual(command.recovery_archive, donors.get(target))
                self.assertIsNone(command.output)

    def test_canonical_bytes_are_deterministic(self) -> None:
        first = canonical_index_bytes(recovery_media_index())
        second = canonical_index_bytes(recovery_media_index())
        self.assertEqual(first, second)
        self.assertTrue(first.endswith(b"\n"))


class RefusalsAreDeliverables(unittest.TestCase):
    def _tamper(self, mutate) -> dict:
        document = copy.deepcopy(recovery_media_index())
        mutate(document)
        return document

    def test_wrong_profile_refuses(self) -> None:
        with self.assertRaises(RecoveryMediaCatalogError):
            verify_recovery_media_index(
                self._tamper(lambda d: d.__setitem__("profile", "other/v1"))
            )

    def test_unknown_posture_refuses(self) -> None:
        def mutate(d: dict) -> None:
            d["rails"][0]["posture"] = "published_by_vibes"

        with self.assertRaises(RecoveryMediaCatalogError):
            verify_recovery_media_index(self._tamper(mutate))

    def test_staged_vendor_donor_refuses(self) -> None:
        def mutate(d: dict) -> None:
            staged = next(e for e in d["rails"] if e["posture"] == "staged")
            staged["source_law"] = "vendor_donor_verbatim"

        with self.assertRaises(RecoveryMediaCatalogError):
            verify_recovery_media_index(self._tamper(mutate))

    def test_local_only_with_release_filename_refuses(self) -> None:
        def mutate(d: dict) -> None:
            local = next(
                e for e in d["rails"]
                if e["posture"] == "local_emission_only"
            )
            local["artifact_filename"] = "dcentos-sd.img"

        with self.assertRaises(RecoveryMediaCatalogError):
            verify_recovery_media_index(self._tamper(mutate))

    def test_refused_without_reason_refuses(self) -> None:
        def mutate(d: dict) -> None:
            refused = next(e for e in d["rails"] if e["posture"] == "refused")
            refused.pop("reason")

        with self.assertRaises(RecoveryMediaCatalogError):
            verify_recovery_media_index(self._tamper(mutate))

    def test_duplicate_rail_key_refuses(self) -> None:
        def mutate(d: dict) -> None:
            donor = next(e for e in d["rails"] if e["posture"] == "staged")
            clone = copy.deepcopy(donor)
            other = next(
                e for e in d["rails"]
                if e["posture"] == "staged"
                and e["board_targets"][0] != donor["board_targets"][0]
            )
            clone["board_targets"] = other["board_targets"]
            clone["release_producer"] = other["board_targets"][0]
            clone["artifact_filename"] = other["artifact_filename"]
            d["rails"].append(clone)

        with self.assertRaises(RecoveryMediaCatalogError):
            verify_recovery_media_index(self._tamper(mutate))

    def test_unsorted_catalog_refuses(self) -> None:
        def mutate(d: dict) -> None:
            d["rails"].reverse()

        with self.assertRaises(RecoveryMediaCatalogError):
            verify_recovery_media_index(self._tamper(mutate))

    def test_producer_filename_drift_refuses(self) -> None:
        def mutate(d: dict) -> None:
            staged = next(
                e for e in d["rails"]
                if e["posture"] == "staged"
                and e["artifact_kind"] == "native-sd-image"
                and e["artifact_filename"] != "dcentos-sd.img"
            )
            staged["artifact_filename"] = "dcentos-wrong-sd.img"

        document = self._tamper(mutate)
        findings = cross_check_producers(document, _producer_rows())
        self.assertTrue(any("filename drifted" in f for f in findings))
        with self.assertRaises(RecoveryMediaCatalogError):
            verify_recovery_media_index(document, _producer_rows())

    def test_missing_published_rail_refuses(self) -> None:
        """The E4 parity pin: dropping a published rail from the catalog is a refusal."""
        document = copy.deepcopy(recovery_media_index())
        drop = next(
            e for e in document["rails"]
            if e["posture"] == "staged" and e["family"] == "am1"
        )
        document["rails"].remove(drop)
        findings = cross_check_producers(document, _producer_rows())
        self.assertTrue(
            any("absent from the recovery catalog" in f for f in findings)
        )


class CatalogCli(unittest.TestCase):
    def test_catalog_json_command_carries_every_rail(self) -> None:
        import argparse
        import contextlib
        import io
        import json as json_module

        from dcent_toolbox.cli.commands import recovery as recovery_module

        root = argparse.ArgumentParser(prog="dcent")
        subparsers = root.add_subparsers(dest="command")
        recovery_module.register(subparsers)
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            args = root.parse_args(["recovery", "catalog", "--json"])
            args.func(args)
        document = json_module.loads(buffer.getvalue())
        verify_recovery_media_index(document)
        targets = {
            t for e in document["rails"] for t in e["board_targets"]
        }
        self.assertIn("am3-bb-s19jpro", targets)
        self.assertIn("whatsminer-m60s", targets)
        postures = {e["posture"] for e in document["rails"]}
        self.assertIn("refused", postures)
        self.assertIn("staged", postures)

    def test_catalog_table_command_smoke(self) -> None:
        import argparse
        import contextlib
        import io

        from dcent_toolbox.cli.commands import recovery as recovery_module

        root = argparse.ArgumentParser(prog="dcent")
        subparsers = root.add_subparsers(dest="command")
        recovery_module.register(subparsers)
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            args = root.parse_args(["recovery", "catalog"])
            args.func(args)
        text = buffer.getvalue()
        self.assertIn("staged", text)
        self.assertIn("refused", text)
        self.assertIn("Per-rail recovery media", text)


if __name__ == "__main__":
    unittest.main()
