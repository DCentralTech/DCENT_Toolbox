"""Device-anchor PEM SHA-256 lineage detection tests (WP-36, 2698 vs 131d)."""
from __future__ import annotations

import asyncio
import hashlib
import unittest

from dcent_toolbox.core import device_anchor, release_trust


class TestUpgradeLineageByAnchor(unittest.TestCase):
    def test_canonical_pem_and_der_digests_match_release_trust_registry(self):
        pem_131d = device_anchor.ed25519_pem_from_raw_hex(release_trust.CURRENT_RELEASE_PUBKEY_HEX)
        der_131d = device_anchor.ed25519_spki_der_from_raw_hex(release_trust.CURRENT_RELEASE_PUBKEY_HEX)
        self.assertEqual(hashlib.sha256(pem_131d).hexdigest(), release_trust.CURRENT_RELEASE_PUBKEY_PEM_SHA256)
        self.assertEqual(hashlib.sha256(der_131d).hexdigest(), release_trust.CURRENT_RELEASE_PUBKEY_DER_SHA256)

        pem_2698 = device_anchor.ed25519_pem_from_raw_hex(release_trust.HISTORICAL_XIL_PUBKEY_HEX)
        der_2698 = device_anchor.ed25519_spki_der_from_raw_hex(release_trust.HISTORICAL_XIL_PUBKEY_HEX)
        self.assertEqual(hashlib.sha256(pem_2698).hexdigest(), release_trust.HISTORICAL_XIL_PUBKEY_PEM_SHA256)
        self.assertEqual(hashlib.sha256(der_2698).hexdigest(), release_trust.HISTORICAL_XIL_PUBKEY_DER_SHA256)

    def test_matched_131d_device_and_131d_package_is_compatible(self):
        pem_131d = device_anchor.ed25519_pem_from_raw_hex(release_trust.CURRENT_RELEASE_PUBKEY_HEX)
        obs = device_anchor.classify_device_anchor(pem_131d)
        self.assertTrue(obs.present and obs.recognized)
        self.assertEqual(obs.lineage, device_anchor.LINEAGE_CURRENT)
        self.assertEqual(obs.pem_sha256, release_trust.CURRENT_RELEASE_PUBKEY_PEM_SHA256)
        self.assertEqual(obs.pubkey_hex, release_trust.CURRENT_RELEASE_PUBKEY_HEX)

        verdict = device_anchor.assess_upgrade_lineage(
            obs, package_signer_hex=release_trust.CURRENT_RELEASE_PUBKEY_HEX
        )
        self.assertTrue(verdict.compatible)
        self.assertTrue(verdict.device_will_admit)
        self.assertTrue(verdict.can_proceed)
        self.assertFalse(verdict.requires_named_override)
        self.assertEqual(verdict.status, "matched")

    def test_2698_device_with_131d_package_requires_reinstall_or_named_override(self):
        obs = device_anchor.classify_device_anchor(
            pem_sha256=release_trust.HISTORICAL_XIL_PUBKEY_PEM_SHA256
        )
        self.assertTrue(obs.present and obs.recognized)
        self.assertEqual(obs.lineage, device_anchor.LINEAGE_LEGACY_2698)
        self.assertEqual(obs.pubkey_hex, release_trust.HISTORICAL_XIL_PUBKEY_HEX)

        blocked = device_anchor.assess_upgrade_lineage(
            obs,
            package_signer_hex=release_trust.CURRENT_RELEASE_PUBKEY_HEX,
            accept_lineage_mismatch=False,
        )
        self.assertFalse(blocked.compatible)
        self.assertFalse(blocked.device_will_admit)
        self.assertFalse(blocked.can_proceed)
        self.assertTrue(blocked.requires_named_override)
        self.assertEqual(blocked.status, "legacy_device_current_package")
        self.assertIn("26985575", blocked.warning)
        self.assertIn("131d0f08", blocked.warning)
        self.assertIn("reinstall", blocked.reinstall_guidance.lower())
        self.assertEqual(blocked.override_flag, "--accept-lineage-mismatch")

        # Named override permits host-side dispatch, but verification stays truthful:
        # compatible and device_will_admit remain False!
        overridden = device_anchor.assess_upgrade_lineage(
            obs,
            package_signer_hex=release_trust.CURRENT_RELEASE_PUBKEY_HEX,
            accept_lineage_mismatch=True,
        )
        self.assertFalse(overridden.compatible)
        self.assertFalse(overridden.device_will_admit)
        self.assertTrue(overridden.override_accepted)
        self.assertTrue(overridden.can_proceed)

    def test_131d_device_with_2698_package_is_refused_with_guidance(self):
        obs = device_anchor.classify_device_anchor(
            pem_sha256=release_trust.CURRENT_RELEASE_PUBKEY_PEM_SHA256
        )
        verdict = device_anchor.assess_upgrade_lineage(
            obs, package_signer_hex=release_trust.HISTORICAL_XIL_PUBKEY_HEX
        )
        self.assertFalse(verdict.compatible)
        self.assertFalse(verdict.device_will_admit)
        self.assertFalse(verdict.can_proceed)
        self.assertEqual(verdict.status, "current_device_legacy_package")
        self.assertIn("131d0f08", verdict.warning)
        self.assertIn("26985575", verdict.warning)

    def test_missing_malformed_foreign_and_invalid_signature_controls(self):
        missing = device_anchor.classify_device_anchor(None)
        self.assertEqual(missing.lineage, device_anchor.LINEAGE_MISSING)
        v_missing = device_anchor.assess_upgrade_lineage(
            missing, package_signer_hex=release_trust.CURRENT_RELEASE_PUBKEY_HEX
        )
        self.assertEqual(v_missing.status, "missing_device_anchor")
        self.assertFalse(v_missing.can_proceed)

        malformed = device_anchor.classify_device_anchor(b"not-a-valid-pem-key")
        self.assertEqual(malformed.lineage, device_anchor.LINEAGE_MALFORMED)
        v_mal = device_anchor.assess_upgrade_lineage(
            malformed, package_signer_hex=release_trust.CURRENT_RELEASE_PUBKEY_HEX
        )
        self.assertEqual(v_mal.status, "malformed_device_anchor")
        self.assertFalse(v_mal.can_proceed)

        foreign_pem = device_anchor.ed25519_pem_from_raw_hex("aa" * 32)
        foreign = device_anchor.classify_device_anchor(foreign_pem)
        self.assertEqual(foreign.lineage, device_anchor.LINEAGE_FOREIGN)
        self.assertFalse(foreign.recognized)
        v_foreign = device_anchor.assess_upgrade_lineage(
            foreign, package_signer_hex=release_trust.CURRENT_RELEASE_PUBKEY_HEX
        )
        self.assertEqual(v_foreign.status, "foreign_device_anchor")
        self.assertFalse(v_foreign.can_proceed)

        # Invalid package signature can NEVER be bypassed even with accept_lineage_mismatch=True.
        obs_131d = device_anchor.classify_device_anchor(
            pem_sha256=release_trust.CURRENT_RELEASE_PUBKEY_PEM_SHA256
        )
        v_bad_sig = device_anchor.assess_upgrade_lineage(
            obs_131d,
            package_signer_hex=release_trust.CURRENT_RELEASE_PUBKEY_HEX,
            package_signature_valid=False,
            accept_lineage_mismatch=True,
        )
        self.assertEqual(v_bad_sig.status, "unverified_package")
        self.assertFalse(v_bad_sig.can_proceed)
        self.assertFalse(v_bad_sig.override_accepted)

    def test_ssh_readonly_anchor_observation(self):
        pem_2698 = device_anchor.ed25519_pem_from_raw_hex(
            release_trust.HISTORICAL_XIL_PUBKEY_HEX
        ).decode("ascii")
        commands_seen: list[str] = []

        async def fake_ssh(ip, user, pwd, cmd, timeout=5.0):
            commands_seen.append(cmd)
            if "cat /etc/dcentos/release_ed25519.pub" in cmd:
                return pem_2698
            return ""

        obs = asyncio.run(
            device_anchor.observe_device_anchor_over_ssh("192.0.2.10", "root", "test", ssh_fn=fake_ssh)
        )
        self.assertEqual(obs.lineage, device_anchor.LINEAGE_LEGACY_2698)
        self.assertEqual(obs.pem_sha256, release_trust.HISTORICAL_XIL_PUBKEY_PEM_SHA256)
        self.assertEqual(len(commands_seen), 1)
        self.assertTrue(commands_seen[0].startswith("cat /etc/dcentos/release_ed25519.pub"))
        self.assertNotIn(" > ", commands_seen[0])  # strictly read-only


if __name__ == "__main__":
    unittest.main()
