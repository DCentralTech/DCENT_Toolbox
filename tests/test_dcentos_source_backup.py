"""INSTALL-06 DCENT_OS-source config backup & restore tests (WP-36)."""
from __future__ import annotations

import asyncio
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from dcent_toolbox.core.miner import FirmwareType, Miner
from dcent_toolbox.unlocks import config_backup


def _make_dcentos_miner(ip: str = "192.0.2.50") -> Miner:
    return Miner(ip=ip, firmware=FirmwareType.DCENTOS, ports_open=[22])


class TestDCentOsSourceBackup(unittest.TestCase):
    def test_data_dcentrald_takes_precedence_over_etc_and_preserves_exact_hashes(self):
        data_cfg = "[mining]\nenabled = true\n\n[pool]\nurl = \"stratum+tcp://pool.example:3333\"\n"
        etc_cfg = "[mining]\nenabled = false\n"
        fake_fs = {
            "/data/dcentrald.toml": data_cfg,
            "/etc/dcentrald.toml": etc_cfg,
            "/etc/hostname": "dcent-s9-01\n",
        }

        async def fake_ssh(ip, user, pwd, cmd, timeout=5.0):
            if cmd == "echo OK":
                return "OK\n"
            for path, body in fake_fs.items():
                if cmd == f"cat {path} 2>/dev/null":
                    return body
            return ""

        with patch.object(config_backup, "ssh_command", side_effect=fake_ssh):
            backup = asyncio.run(config_backup.backup_config(_make_dcentos_miner(), password="root"))

        self.assertIsNotNone(backup)
        assert backup is not None
        self.assertEqual(backup.effective_config_path, "/data/dcentrald.toml")
        self.assertEqual(backup.files["/data/dcentrald.toml"], data_cfg)
        self.assertEqual(backup.files["/etc/dcentrald.toml"], etc_cfg)
        self.assertEqual(
            backup.file_sha256["/data/dcentrald.toml"],
            hashlib.sha256(data_cfg.encode("utf-8")).hexdigest(),
        )
        self.assertEqual(backup.verification_level, config_backup.VERIFICATION_LEVEL_SHA256)
        self.assertTrue(backup.verify_integrity())

        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "backup.json"
            receipt = backup.save_verified(dest)
            self.assertTrue(receipt["verified"])
            self.assertEqual(receipt["effective_config_path"], "/data/dcentrald.toml")
            self.assertEqual(
                receipt["file_sha256"]["/data/dcentrald.toml"],
                hashlib.sha256(data_cfg.encode("utf-8")).hexdigest(),
            )
            reloaded = config_backup.ConfigBackup.from_json(dest.read_text(encoding="utf-8"))
            self.assertTrue(reloaded.verify_integrity())
            self.assertEqual(reloaded.files["/data/dcentrald.toml"], data_cfg)

    def test_etc_fallback_used_when_data_config_absent(self):
        etc_cfg = "[mining]\nenabled = false\n"

        async def fake_ssh(ip, user, pwd, cmd, timeout=5.0):
            if cmd == "echo OK":
                return "OK\n"
            if cmd == "cat /etc/dcentrald.toml 2>/dev/null":
                return etc_cfg
            if cmd == "cat /etc/hostname 2>/dev/null":
                return "dcent-fallback\n"
            return ""

        with patch.object(config_backup, "ssh_command", side_effect=fake_ssh):
            backup = asyncio.run(config_backup.backup_config(_make_dcentos_miner(), password="root"))

        self.assertIsNotNone(backup)
        assert backup is not None
        self.assertEqual(backup.effective_config_path, "/etc/dcentrald.toml")
        self.assertTrue(backup.verify_integrity())

    def test_empty_and_hostname_only_captures_fail_closed(self):
        async def empty_ssh(ip, user, pwd, cmd, timeout=5.0):
            return "OK\n" if cmd == "echo OK" else ""

        with patch.object(config_backup, "ssh_command", side_effect=empty_ssh):
            self.assertIsNone(asyncio.run(config_backup.backup_config(_make_dcentos_miner(), password="root")))

        async def hostname_only_ssh(ip, user, pwd, cmd, timeout=5.0):
            if cmd == "echo OK":
                return "OK\n"
            if cmd == "cat /etc/hostname 2>/dev/null":
                return "dcent-empty\n"
            return ""

        with patch.object(config_backup, "ssh_command", side_effect=hostname_only_ssh):
            self.assertIsNone(asyncio.run(config_backup.backup_config(_make_dcentos_miner(), password="root")))

    def test_restore_refuses_tampered_bytes_with_zero_writes_and_checks_sentinel(self):
        cfg = "[mining]\nenabled = true\n"
        backup = config_backup.ConfigBackup(
            ip="192.0.2.50",
            firmware=FirmwareType.DCENTOS.value,
            timestamp="2026-12-15T00:00:00",
            files={"/data/dcentrald.toml": cfg},
            file_sha256={"/data/dcentrald.toml": hashlib.sha256(cfg.encode("utf-8")).hexdigest()},
            effective_config_path="/data/dcentrald.toml",
        )
        # Tamper with content after capture -> restore must refuse with ZERO SSH writes.
        tampered = config_backup.ConfigBackup.from_json(backup.to_json())
        tampered.files["/data/dcentrald.toml"] = "[mining]\nenabled = false\n"
        writes: list[str] = []

        async def record_ssh(ip, user, pwd, cmd, timeout=5.0):
            if cmd == "echo OK":
                return "OK\n"
            writes.append(cmd)
            return config_backup._RESTORE_OK_SENTINEL

        with patch.object(config_backup, "ssh_command", side_effect=record_ssh):
            self.assertFalse(asyncio.run(config_backup.restore_config(_make_dcentos_miner(), tampered, password="root")))
            self.assertEqual(writes, [])

            # Untampered backup writes cleanly when sentinel is returned.
            self.assertTrue(asyncio.run(config_backup.restore_config(_make_dcentos_miner(), backup, password="root")))
            self.assertEqual(len(writes), 1)
            self.assertIn(config_backup._RESTORE_OK_SENTINEL, writes[0])

        # Missing sentinel on write failure returns False.
        async def fail_write_ssh(ip, user, pwd, cmd, timeout=5.0):
            return "OK\n" if cmd == "echo OK" else ""

        with patch.object(config_backup, "ssh_command", side_effect=fail_write_ssh):
            self.assertFalse(asyncio.run(config_backup.restore_config(_make_dcentos_miner(), backup, password="root")))

    def test_legacy_unhashed_backup_json_loads_compatibly(self):
        legacy_json = json.dumps({
            "ip": "192.0.2.50",
            "firmware": "dcentos",
            "timestamp": "2026-06-01T00:00:00",
            "files": {"/etc/dcentrald.toml": "[mining]\nenabled = false\n"},
            "system_info": {"hostname": "legacy-miner"},
        })
        reloaded = config_backup.ConfigBackup.from_json(legacy_json)
        self.assertEqual(reloaded.verification_level, config_backup.VERIFICATION_LEVEL_LEGACY)
        self.assertEqual(reloaded.effective_config_path, "/etc/dcentrald.toml")
        self.assertTrue(reloaded.verify_integrity())


if __name__ == "__main__":
    unittest.main()
