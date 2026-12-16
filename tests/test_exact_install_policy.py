# SPDX-License-Identifier: GPL-3.0-only
"""Exact policy authority with explicit TEST signature premise and fake I/O."""
import unittest
from unittest.mock import PropertyMock, patch

from dcent_toolbox.core import installer
from dcent_toolbox.core.install_package import InstallPackage, PackageManifest
from dcent_toolbox.core.miner import Miner


PREFIX = "Exact target policy:"


class GatherSession:
    user = "root"
    password = "TEST"
    is_connected = True

    def __init__(self, target):
        self.target = target

    async def upload_bytes(self, _raw, name, **_kwargs):
        assert name == "/tmp/dcent_gather.sh"

    async def exec_command(self, command, **_kwargs):
        assert command == "sh /tmp/dcent_gather.sh; rm -f /tmp/dcent_gather.sh"
        return 0, "\n".join([
            "KERNEL_VER=4.4.0-xilinx", "ARCH=armv7l", "FW_TYPE=braiinsos", "FW_VER=22.08.1",
            "SOC=zynq", "UIO_COUNT=14", "MTD_COUNT=10", "HAS_UBI=yes", "UBI_VOLS=3",
            "UBI_VOL_NAME=kernel", "UBI_VOL_NAME=rootfs", "UBI_VOL_NAME=rootfs_data",
            "UBI_MTD_NUM=7", "ACTIVE_SLOT=1", "HAS_FLASH_ERASE=yes", "HAS_NANDWRITE=yes",
            "HAS_UBIUPDATEVOL=yes", "HAS_UBIFORMAT=yes", "HAS_NANDDUMP=yes", "HAS_SHA256SUM=yes",
            "TMP_FREE_KB=180000", "RAM_MB=512", "NAND_BLOCK0=ok", "HWID=" + self.target,
            "MODEL=Antminer " + self.target.removeprefix("am1-").upper(), "GATHER_DONE", "",
        ])

    def close(self):
        pass


class ExactPolicyTests(unittest.IsolatedAsyncioTestCase):
    async def plan(self, target, assumed_signed=True):
        package = InstallPackage(
            rootfs=b"hsqs" + bytes(4096), kernel=b"\xd0\x0d\xfe\xedTEST",
            manifest=PackageManifest(version="0.9.0", package_type="sysupgrade",
                                     board_family="am1", board_target="am1-s9"),
            manifest_bytes=b'{"TEST_ONLY":true,"board_target":"am1-s9"}',
        )

        async def yes(*_args, **_kwargs):
            return True

        async def gather(*_args, **_kwargs):
            return GatherSession(target)

        with patch.object(installer, "_check_ssh_port", yes), patch.object(installer, "_try_ssh_connect", gather):
            if assumed_signed:
                # Isolate downstream policy; no signature/archive admission is claimed.
                with patch.object(InstallPackage, "signature_status", new_callable=PropertyMock, return_value="signed"):
                    plan = await installer.create_install_plan(Miner(ip="192.0.2.1"), package, accept_retired_target=True)
            else:
                plan = await installer.create_install_plan(Miner(ip="192.0.2.1"), package, accept_retired_target=True)
        self.assertEqual(package.signature_status, "unsigned")
        return plan, package

    async def execute_denied_transport(self, plan, package):
        contacts = []

        async def denied(*_args, **_kwargs):
            contacts.append(True)
            return None

        with patch.object(installer, "_try_ssh_connect", denied):
            result = await installer.execute_install(plan.miner, plan, package)
        self.assertFalse(result.success)
        return result, contacts

    async def test_exact_siblings_do_not_borrow_base_policy(self):
        for target in ("am1-s9i", "am1-s9j"):
            with self.subTest(target=target):
                plan, _package = await self.plan(target)
                self.assertEqual(installer._policy_row_for_plan(plan).board_target, target)
                self.assertTrue(plan.is_blocked)
                self.assertTrue(any(b.startswith(PREFIX) for b in plan.blockers))

    async def test_executor_rechecks_policy_after_stale_metadata_is_cleared(self):
        for target in ("am1-s9i", "am1-s9j"):
            with self.subTest(target=target):
                plan, package = await self.plan(target)
                plan.blockers.clear()
                plan.planner_outcome = "supported"
                result, contacts = await self.execute_denied_transport(plan, package)
                self.assertEqual(contacts, [])
                self.assertTrue(result.error.startswith(PREFIX))

    async def test_base_s9_plan_still_reaches_its_normal_executor_boundary(self):
        plan, package = await self.plan("am1-s9")
        self.assertFalse(plan.is_blocked)
        self.assertEqual(plan.planner_outcome, "supported")
        self.assertEqual(installer._policy_row_for_plan(plan).board_target, "am1-s9")
        _result, contacts = await self.execute_denied_transport(plan, package)
        self.assertEqual(len(contacts), 1)

    async def test_unsigned_packages_still_have_signature_blockers_and_no_executor_contact(self):
        for target in ("am1-s9", "am1-s9i", "am1-s9j"):
            with self.subTest(target=target):
                plan, package = await self.plan(target, assumed_signed=False)
                self.assertTrue(plan.is_blocked)
                self.assertTrue(any("signature" in b.lower() or "unsigned" in b.lower() for b in plan.blockers))
                _result, contacts = await self.execute_denied_transport(plan, package)
                self.assertEqual(contacts, [])

    async def test_exact_sd_guidance_survives_denied_persistent_plan(self):
        for target in ("am1-s9i", "am1-s9j"):
            with self.subTest(target=target):
                plan, _package = await self.plan(target)
                self.assertIn("--board-target " + target + " ", installer.external_media_inspection_hint("am1", plan.board_target))

    async def test_genuine_s17_policy_alias_and_runtime_only_mode_preserved(self):
        for label in ("am2-s17", "am2-s17p", "am2-s17pro"):
            plan = installer.InstallPlan(miner=Miner(ip="192.0.2.1"), method=None,
                                         source_firmware="braiinsos", board_target=label)
            self.assertEqual(installer._policy_row_for_plan(plan).board_target, "am2-s17p")
        for target in ("am1-s9i", "am1-s9j"):
            plan, _package = await self.plan(target)
            plan.execution_mode = "runtime_only"
            installer._finalize_plan(plan)
            self.assertFalse(any(b.startswith(PREFIX) for b in plan.blockers))

    async def test_other_exact_denied_rows_cannot_borrow_allowed_amlogic_bases(self):
        for denied, base in (("am3-s19kpro", "amlogic-s19k"), ("amlogic-s21plus", "amlogic-s21")):
            with self.subTest(denied=denied, base=base):
                plan = installer.InstallPlan(miner=Miner(ip="192.0.2.1"),
                                             method=installer.InstallMethod.AMLOGIC_ROOTFS_WINDOW,
                                             source_firmware="stock", board_target=denied)
                self.assertEqual(installer._policy_row_for_plan(plan).board_target, denied)
                result, contacts = await self.execute_denied_transport(plan, None)
                self.assertIn("policy", result.error.lower())
                self.assertEqual(contacts, [])
                self.assertTrue(installer._persistent_policy_block(plan).startswith(PREFIX))
                plan.board_target = base
                self.assertEqual(installer._persistent_policy_block(plan), "")

    async def test_unavailable_matrix_blocks_persistent_transport_without_blocking_runtime_mode(self):
        plan = installer.InstallPlan(miner=Miner(ip="192.0.2.1"),
                                     method=installer.InstallMethod.UBI_CREATE_INACTIVE,
                                     source_firmware="braiinsos", board_target="am1-s9")
        with patch.object(installer, "load_enablement_matrix", side_effect=installer.EnablementMatrixError("TEST missing")):
            result, contacts = await self.execute_denied_transport(plan, None)
            self.assertEqual(contacts, [])
            self.assertTrue(result.error.startswith(PREFIX))
            self.assertIsNone(installer._policy_row_for_plan(plan))
            plan.execution_mode = "runtime_only"
            self.assertEqual(installer._persistent_policy_block(plan), "")


if __name__ == "__main__":
    unittest.main()
