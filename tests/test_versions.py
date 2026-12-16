"""Version-channel and RG-V SemVer 2.0.0 regression pins (unittest + pytest)."""
from __future__ import annotations

import asyncio
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from dcent_toolbox.core import versions


RG_V_ORDERED = (
    "0.9.0-beta.1",
    "0.9.0-beta.2",
    "0.9.0-beta.10",
    "0.9.0",
    "0.10.0",
    "0.11.0-rc.1",
    "0.11.0",
)


def test_default_firmware_release_channel_is_dcent_os_family():
    assert versions.GITHUB_REPO == "DCentralTech/DCENT_OS"
    assert versions.GITHUB_RELEASES_URL == "https://api.github.com/repos/DCentralTech/DCENT_OS/releases"
    assert "niccolosottile/DCENT_axe" not in versions.GITHUB_RELEASES_URL


class TestSemVerAndChannelDiscovery(unittest.TestCase):
    def test_default_firmware_release_channel(self):
        test_default_firmware_release_channel_is_dcent_os_family()

    def test_rg_v_strict_semver_ordering_chain(self):
        for idx, lower in enumerate(RG_V_ORDERED):
            self.assertEqual(versions.compare_versions(lower, lower), 0)
            self.assertEqual(versions.compare_versions(f"v{lower}", lower), 0)
            for higher in RG_V_ORDERED[idx + 1:]:
                self.assertEqual(
                    versions.compare_versions(lower, higher), -1,
                    f"expected {lower} < {higher}",
                )
                self.assertEqual(
                    versions.compare_versions(higher, lower), 1,
                    f"expected {higher} > {lower}",
                )

    def test_build_metadata_and_prerelease_rules(self):
        self.assertEqual(versions.compare_versions("0.11.0+build.1", "0.11.0+build.2"), 0)
        self.assertEqual(versions.compare_versions("v0.11.0+abc", "0.11.0"), 0)
        self.assertEqual(versions.compare_versions("0.9.0-1", "0.9.0-alpha"), -1)
        self.assertEqual(versions.compare_versions("0.9.0-alpha", "0.9.0-alpha.1"), -1)
        self.assertEqual(versions.compare_versions("0.9.0-alpha.1", "0.9.0-alpha.beta"), -1)
        self.assertEqual(versions.compare_versions("0.9.0-beta.2", "0.9.0-beta.10"), -1)
        self.assertEqual(versions.compare_versions("0.9.0-beta.10", "0.9.0"), -1)

    def test_malformed_versions_raise_value_error(self):
        for bad in (
            "",
            "   ",
            "garbage",
            "v",
            "0.9",
            "01.2.3",
            "0.09.0",
            "0.9.0-beta.01",
            "0.9.0-",
            "0.9.0+",
            "toolbox-v2.6.0",
        ):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                versions.compare_versions(bad, "0.11.0")
            with self.subTest(bad_rhs=bad), self.assertRaises(ValueError):
                versions.compare_versions("0.11.0", bad)

    def test_get_latest_version_channel_aware_paginated_github(self):
        # Unsorted pages with drafts, foreign tags, prerelease-flagged v0.11.0,
        # and stable v0.10.0.
        page1 = [
            {"tag_name": "toolbox-v2.6.0", "draft": False, "prerelease": False},
            {"tag_name": "v0.12.0", "draft": True, "prerelease": False},
            {"tag_name": "v0.9.0-beta.1", "draft": False, "prerelease": True},
            {"tag_name": "v0.11.0", "draft": False, "prerelease": True},
            {"tag_name": "not-semver", "draft": False, "prerelease": False},
        ] + [
            {"tag_name": f"v0.8.{i}", "draft": False, "prerelease": False}
            for i in range(95)
        ]
        page2 = [
            {"tag_name": "v0.10.0", "draft": False, "prerelease": False},
            {"tag_name": "v0.9.0-beta.10", "draft": False, "prerelease": True},
            {"tag_name": "v0.9.0-beta.2", "draft": False, "prerelease": True},
        ]
        seen_urls: list[str] = []

        async def fake_http_get_json(url: str, timeout: float = 5.0):
            seen_urls.append(url)
            if "&page=1" in url:
                return page1
            if "&page=2" in url:
                return page2
            return []

        with patch.object(versions, "MANIFEST_SEARCH_PATHS", []), \
                patch.object(versions, "http_get_json", side_effect=fake_http_get_json):
            stable_ver, stable_src = asyncio.run(versions.get_latest_version(channel="stable"))
            self.assertEqual(stable_ver, "v0.10.0")
            self.assertEqual(stable_src, "GitHub")
            self.assertTrue(any("&page=1" in u for u in seen_urls))
            self.assertTrue(any("&page=2" in u for u in seen_urls))

            pre_ver, pre_src = asyncio.run(versions.get_latest_version(channel="prerelease"))
            self.assertEqual(pre_ver, "v0.11.0")
            self.assertEqual(pre_src, "GitHub")

            beta_ver, beta_src = asyncio.run(versions.get_latest_version(channel="beta"))
            self.assertEqual(beta_ver, "v0.11.0")
            self.assertEqual(beta_src, "GitHub")

    def test_manual_and_local_manifest_precedence(self):
        with tempfile.TemporaryDirectory() as tmp:
            manifest = Path(tmp) / "versions.json"
            manifest.write_text(
                json.dumps({
                    "latest": "0.10.0",
                    "channels": {"stable": "0.10.0", "prerelease": "0.11.0-rc.1"},
                }),
                encoding="utf-8",
            )
            with patch.object(versions, "MANIFEST_SEARCH_PATHS", [manifest]):
                ver, src = asyncio.run(versions.get_latest_version(manual_version="0.11.0"))
                self.assertEqual((ver, src), ("v0.11.0", "manual"))

                ver_s, src_s = asyncio.run(versions.get_latest_version(channel="stable"))
                self.assertEqual(ver_s, "v0.10.0")
                self.assertIn("manifest", src_s)

                ver_p, src_p = asyncio.run(versions.get_latest_version(channel="prerelease"))
                self.assertEqual(ver_p, "v0.11.0-rc.1")
                self.assertIn("manifest", src_p)


if __name__ == "__main__":
    unittest.main()
