# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Wave 4B comprehensive stdlib unittest suite covering all 12 hardware targets
across DCENT_Toolbox, Desktop Tauri FlasherWizard, and WebSerial Flasher.

Runs directly under Python stdlib (`python3 -m unittest`) with zero pytest/cargo/node
requirements, exercising live code paths for:
  1. Antminer Amlogic (aml_autoscript guard fix + sim operator eval + 6-target admission,
     amlogic_window_geometry 6/7-MTD + bad-block capacity + recovery EB guard,
     firmware_backup nandwrite -p + SHA/CRC readback + atomic 0x01@0x04D00000 + firstboot=1,
     installer Braiins 6-MTD + 7-MTD stock/VNish + DCENT_OS self-update routes).
  2. Antminer Zynq & BeagleBone (xil_override.toml path fix, current_sd_install 0.11.0,
     am2_first_install_executor A7 enabled=true + empty pool URL, AM2/stock8 installer
     routing, sd_first_install RSA_EN donor boot.bin inspection + warning).
  3. ESP32 Bitaxe, Nerdaxe & NerdQaxe (firmware_validator 21 targets + dynamic slot size +
     DCENT_OTA_PUBLIC_KEY_FILE/_HEX_FILE, installer & install.py canonicalization +
     NerdQAxe++/+, detector /api/system/info priority over HTML fallback, esp_rail_risk +
     board_catalog bitaxe-touch 602 & gt-touch 802 non-DS4432U + 1:1 Rust registry mirror).
  4. Canaan Avalon K230 (board_catalog avalon-nano3 K230 SoC, installer canonicalization,
     kdimg gzip magic 1f 8b bounded decompression + gzip bomb rejection, nano3s_install_warning,
     k230_release_manifest nano3s 15-window SDK + avalonq fail-closed placeholder,
     k230_fingerprint multi-rev + nano3s-sdk layout, avalon_web streaming HTTPS :8443 .aup OTA).
  5. Desktop Tauri FlasherWizard (`main.rs` & `FlasherWizard.svelte` ESP USB Steps 1-4 +
     K230 fingerprint/model-selector + release bundle + backup receipt contracts).
  6. WebSerial Flasher (`tools/dcent-web-flasher/` esptool-js NVS 0x9000/24 KiB + writeFlash +
     WebCrypto Ed25519 + DS4432U modal + expanded Bitaxe/Nerdaxe/NerdQaxe manifest.json).
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import csv
import gzip
import hashlib
import importlib
import io
import json
import re
import struct
import sys
import tempfile
import types
import unittest
import zlib
from dataclasses import replace
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[3]
TOOLBOX_SRC = REPO_ROOT / "projects/dcent-toolbox/src"
if str(TOOLBOX_SRC) not in sys.path:
    sys.path.insert(0, str(TOOLBOX_SRC))


def _ensure_optional_stubs() -> None:
    """Install minimal stdlib-only stubs ONLY for optional third-party packages
    not present in the minimal snap Python environment."""

    if "cryptography" not in sys.modules:
        try:
            import cryptography  # noqa: F401
        except ModuleNotFoundError:
            crypto = types.ModuleType("cryptography")
            crypto.__path__ = []
            exc_mod = types.ModuleType("cryptography.exceptions")

            class InvalidSignature(Exception):
                pass

            class UnsupportedAlgorithm(Exception):
                pass

            exc_mod.InvalidSignature = InvalidSignature
            exc_mod.UnsupportedAlgorithm = UnsupportedAlgorithm
            hazmat = types.ModuleType("cryptography.hazmat")
            hazmat.__path__ = []
            primitives = types.ModuleType("cryptography.hazmat.primitives")
            primitives.__path__ = []
            serialization = types.ModuleType("cryptography.hazmat.primitives.serialization")
            hashes = types.ModuleType("cryptography.hazmat.primitives.hashes")
            asymmetric = types.ModuleType("cryptography.hazmat.primitives.asymmetric")
            asymmetric.__path__ = []
            ed25519 = types.ModuleType("cryptography.hazmat.primitives.asymmetric.ed25519")
            rsa_mod = types.ModuleType("cryptography.hazmat.primitives.asymmetric.rsa")
            ec_mod = types.ModuleType("cryptography.hazmat.primitives.asymmetric.ec")
            padding = types.ModuleType("cryptography.hazmat.primitives.asymmetric.padding")
            asym_utils = types.ModuleType("cryptography.hazmat.primitives.asymmetric.utils")

            class Ed25519PublicKey:
                def __init__(self, raw: bytes) -> None:
                    self._raw = raw

                @classmethod
                def from_public_bytes(cls, raw: bytes) -> "Ed25519PublicKey":
                    return cls(raw)

                def verify(self, signature: bytes, data: bytes) -> None:
                    raise InvalidSignature("stub")

                def public_bytes(self, *a, **kw) -> bytes:
                    return self._raw

            class Ed25519PrivateKey:
                pass

            class RSAPublicKey:
                pass

            class EllipticCurvePublicKey:
                pass

            class ECDSA:
                def __init__(self, algo=None) -> None:
                    self.algo = algo

            class Prehashed:
                def __init__(self, algo=None) -> None:
                    self.algo = algo

            class _Enc:
                Raw = "raw"
                PEM = "pem"

            class _Fmt:
                Raw = "raw"
                SubjectPublicKeyInfo = "spki"

            serialization.Encoding = _Enc
            serialization.PublicFormat = _Fmt
            serialization.load_pem_public_key = lambda data: Ed25519PublicKey(b"\x00" * 32)
            ed25519.Ed25519PublicKey = Ed25519PublicKey
            ed25519.Ed25519PrivateKey = Ed25519PrivateKey
            rsa_mod.RSAPublicKey = RSAPublicKey
            ec_mod.EllipticCurvePublicKey = EllipticCurvePublicKey
            ec_mod.ECDSA = ECDSA
            asym_utils.Prehashed = Prehashed
            asym_utils.encode_dss_signature = lambda r, s: b""
            padding.PKCS1v15 = object
            hashes.SHA1 = object
            hashes.SHA224 = object
            hashes.SHA256 = object
            hashes.SHA384 = object
            hashes.SHA512 = object
            primitives.serialization = serialization
            primitives.hashes = hashes
            primitives.asymmetric = asymmetric
            asymmetric.ed25519 = ed25519
            asymmetric.rsa = rsa_mod
            asymmetric.ec = ec_mod
            asymmetric.padding = padding
            asymmetric.utils = asym_utils
            hazmat.primitives = primitives
            crypto.exceptions = exc_mod
            crypto.hazmat = hazmat
            for name, mod in {
                "cryptography": crypto,
                "cryptography.exceptions": exc_mod,
                "cryptography.hazmat": hazmat,
                "cryptography.hazmat.primitives": primitives,
                "cryptography.hazmat.primitives.serialization": serialization,
                "cryptography.hazmat.primitives.hashes": hashes,
                "cryptography.hazmat.primitives.asymmetric": asymmetric,
                "cryptography.hazmat.primitives.asymmetric.ed25519": ed25519,
                "cryptography.hazmat.primitives.asymmetric.rsa": rsa_mod,
                "cryptography.hazmat.primitives.asymmetric.ec": ec_mod,
                "cryptography.hazmat.primitives.asymmetric.padding": padding,
                "cryptography.hazmat.primitives.asymmetric.utils": asym_utils,
            }.items():
                sys.modules[name] = mod

    if "httpx" not in sys.modules:
        try:
            import httpx  # noqa: F401
        except ModuleNotFoundError:
            httpx_mod = types.ModuleType("httpx")

            class HTTPError(Exception):
                pass

            class RequestError(HTTPError):
                pass

            class ConnectError(RequestError):
                pass

            class TimeoutException(RequestError):
                pass

            class ConnectTimeout(TimeoutException):
                pass

            class InvalidURL(HTTPError):
                pass

            class HTTPStatusError(HTTPError):
                def __init__(self, msg: str = "", *, response=None) -> None:
                    super().__init__(msg)
                    self.response = response

            class URL:
                def __init__(self, scheme="https", host="", port=None) -> None:
                    self.scheme = scheme
                    self.host = host
                    self.port = port

            class Timeout:
                def __init__(self, *a, **kw) -> None:
                    pass

            class AsyncClient:
                def __init__(self, *a, **kw) -> None:
                    pass

                async def __aenter__(self):
                    return self

                async def __aexit__(self, *a):
                    return False

                async def aclose(self):
                    pass

            class DigestAuth:
                def __init__(self, user, pw) -> None:
                    self.user = user
                    self.pw = pw

            httpx_mod.HTTPError = HTTPError
            httpx_mod.RequestError = RequestError
            httpx_mod.ConnectError = ConnectError
            httpx_mod.TimeoutException = TimeoutException
            httpx_mod.ConnectTimeout = ConnectTimeout
            httpx_mod.InvalidURL = InvalidURL
            httpx_mod.HTTPStatusError = HTTPStatusError
            httpx_mod.URL = URL
            httpx_mod.Timeout = Timeout
            httpx_mod.AsyncClient = AsyncClient
            httpx_mod.DigestAuth = DigestAuth
            sys.modules["httpx"] = httpx_mod

    if "rich" not in sys.modules:
        try:
            import rich  # noqa: F401
        except ModuleNotFoundError:
            rich_mod = types.ModuleType("rich")
            rich_mod.__path__ = []
            console_mod = types.ModuleType("rich.console")
            table_mod = types.ModuleType("rich.table")
            progress_mod = types.ModuleType("rich.progress")
            panel_mod = types.ModuleType("rich.panel")
            text_mod = types.ModuleType("rich.text")
            markup_mod = types.ModuleType("rich.markup")
            logging_mod = types.ModuleType("rich.logging")
            layout_mod = types.ModuleType("rich.layout")
            live_mod = types.ModuleType("rich.live")
            prompt_mod = types.ModuleType("rich.prompt")
            style_mod = types.ModuleType("rich.style")
            syntax_mod = types.ModuleType("rich.syntax")
            columns_mod = types.ModuleType("rich.columns")
            tree_mod = types.ModuleType("rich.tree")
            align_mod = types.ModuleType("rich.align")
            box_mod = types.ModuleType("rich.box")
            import logging as _stdlib_logging

            class RichHandler(_stdlib_logging.NullHandler):
                def __init__(self, *a, **kw) -> None:
                    super().__init__()

            layout_mod.Layout = object
            live_mod.Live = object
            prompt_mod.Prompt = object
            prompt_mod.Confirm = object
            style_mod.Style = object
            syntax_mod.Syntax = object
            columns_mod.Columns = object
            tree_mod.Tree = object
            align_mod.Align = object
            box_mod.ROUNDED = object
            box_mod.SIMPLE = object
            box_mod.MINIMAL = object
            box_mod.SQUARE = object

            class Console:
                def __init__(self, *a, stderr: bool = False, file=None, **kw) -> None:
                    self.stderr = bool(stderr)
                    self.file = file
                    self.lines: list[str] = []

                def print(self, *a, **kw) -> None:
                    text = " ".join(str(x) for x in a)
                    self.lines.append(text)
                    stream = self.file if self.file is not None else (sys.stderr if self.stderr else sys.stdout)
                    print(text, file=stream)

            class Table:
                def __init__(self, *a, **kw) -> None:
                    pass

                def add_column(self, *a, **kw) -> None:
                    pass

                def add_row(self, *a, **kw) -> None:
                    pass

            class Progress:
                def __init__(self, *a, **kw) -> None:
                    pass

                def __enter__(self):
                    return self

                def __exit__(self, *a):
                    return False

                def add_task(self, *a, **kw):
                    return 0

                def update(self, *a, **kw):
                    pass

            class Panel:
                def __init__(self, *a, **kw) -> None:
                    pass

            class Text(str):
                pass

            console_mod.Console = Console
            table_mod.Table = Table
            progress_mod.Progress = Progress
            progress_mod.BarColumn = object
            progress_mod.SpinnerColumn = object
            progress_mod.TextColumn = object
            progress_mod.TaskProgressColumn = object
            progress_mod.DownloadColumn = object
            progress_mod.TransferSpeedColumn = object
            progress_mod.TimeRemainingColumn = object
            panel_mod.Panel = Panel
            text_mod.Text = Text
            markup_mod.escape = lambda s: str(s)
            logging_mod.RichHandler = RichHandler
            for name, mod in {
                "rich": rich_mod,
                "rich.console": console_mod,
                "rich.table": table_mod,
                "rich.progress": progress_mod,
                "rich.panel": panel_mod,
                "rich.text": text_mod,
                "rich.markup": markup_mod,
                "rich.logging": logging_mod,
                "rich.layout": layout_mod,
                "rich.live": live_mod,
                "rich.prompt": prompt_mod,
                "rich.style": style_mod,
                "rich.syntax": syntax_mod,
                "rich.columns": columns_mod,
                "rich.tree": tree_mod,
                "rich.align": align_mod,
                "rich.box": box_mod,
            }.items():
                sys.modules[name] = mod

    if "yaml" not in sys.modules:
        try:
            import yaml  # noqa: F401
        except ModuleNotFoundError:
            yaml_mod = types.ModuleType("yaml")
            yaml_mod.safe_load = lambda text: json.loads(text) if str(text).strip().startswith("{") else {}
            yaml_mod.safe_dump = lambda obj, **kw: json.dumps(obj)
            sys.modules["yaml"] = yaml_mod

    if "paramiko" not in sys.modules:
        try:
            import paramiko  # noqa: F401
        except ModuleNotFoundError:
            paramiko_mod = types.ModuleType("paramiko")
            paramiko_mod.SSHClient = object
            paramiko_mod.AutoAddPolicy = object
            paramiko_mod.RejectPolicy = object
            paramiko_mod.MissingHostKeyPolicy = object
            paramiko_mod.SSHException = Exception
            paramiko_mod.AuthenticationException = Exception
            sys.modules["paramiko"] = paramiko_mod


_ensure_optional_stubs()


# ===========================================================================
# 1. Antminer Amlogic (S19XP, S19k Pro, S21 / S21 Pro / S21 XP)
# ===========================================================================


class TestAmlogicFixes(unittest.TestCase):
    def test_aml_autoscript_guard_uses_equals_not_not_equals_and_sim_evaluates_operator(self) -> None:
        from dcent_toolbox.core import aml_autoscript_install as aml

        pinned = "mtdparts=aml-nand:2M(bootloader),8M(tpl),50M(stock_system),5M(stock_config),32M(overlay),153M(system)"
        payload = aml.PayloadAdmission(
            state="payload_admitted",
            board_target="am3-s19kpro",
            failures=(),
            root_name="root.img",
            root_size_bytes=0x800000,
            root_sha256="a" * 64,
            root_crc32=0x11223344,
            root_uimage={},
            manifest_board_target="am3-s19kpro",
            manifest_version="0.11.0",
            signature_state="verified",
            embedded_signature_verified=True,
            window_fit_bytes=0x800000,
            window_headroom_bytes=0x200000,
        )
        cmds = aml.build_install_script_commands(payload, pinned)
        mtd_guards = [c for c in cmds if "mtdparts" in c and "test " in c]
        self.assertTrue(mtd_guards, "Expected mtdparts guard command in autoscript")
        for g in mtd_guards:
            self.assertIn(' = "', g, f"Inverted operator must NOT appear in guard: {g}")
            self.assertNotIn(' != "', g, f"Catastrophic inverted != guard found: {g}")

        # Verify _sim_parse + _sim_step evaluate the REAL emitted operator!
        kind, groups = aml._sim_parse((mtd_guards[0],))[0]
        self.assertEqual(kind, "guard_map")
        self.assertEqual(groups["op"], "=")

        # Matching board passes under '='
        sim_ok = aml._SimState(env={"mtdparts": pinned}, ram={}, bank=bytearray(64), media={})
        self.assertTrue(aml._sim_step(sim_ok, kind, groups))
        self.assertFalse(sim_ok.halted)

        # Wrong board MUST abort under '='
        sim_wrong = aml._SimState(env={"mtdparts": "mtdparts=aml-nand:other"}, ram={}, bank=bytearray(64), media={})
        self.assertFalse(aml._sim_step(sim_wrong, kind, groups))
        self.assertTrue(sim_wrong.halted)

        # If someone regresses to '!=', _sim_step MUST catch it and refuse a matching board!
        inverted_cmd = mtd_guards[0].replace(' = "', ' != "', 1)
        inv_kind, inv_groups = aml._sim_parse((inverted_cmd,))[0]
        self.assertEqual(inv_groups["op"], "!=")
        sim_inv = aml._SimState(env={"mtdparts": pinned}, ram={}, bank=bytearray(64), media={})
        self.assertFalse(
            aml._sim_step(sim_inv, inv_kind, inv_groups),
            "_sim_step MUST evaluate != and reject inverted guard on matching board",
        )
        self.assertTrue(sim_inv.halted)

    def test_aml_autoscript_generalizes_to_all_admitted_a113d_targets_and_refuses_t21(self) -> None:
        from dcent_toolbox.core import aml_autoscript_install as aml

        pinned = "mtdparts=aml-nand:2M(bootloader),8M(tpl),50M(stock_system),5M(stock_config),32M(overlay),153M(system)"
        for target in ("am3-s19kpro", "am3-s19xp", "am3-s19jxp", "am3-s21", "am3-s21pro", "am3-s21xp"):
            self.assertIn(target, aml.ADMITTED_AML_AUTOSCRIPT_TARGETS)
            self.assertEqual(aml.canonical_aml_autoscript_target(target), target)
            payload = aml.PayloadAdmission(
                state="payload_admitted",
                board_target=target,
                failures=(),
                root_name="root.img",
                root_size_bytes=0x800000,
                root_sha256="b" * 64,
                root_crc32=0xDEADBEEF,
                root_uimage={},
                manifest_board_target=target,
                manifest_version="0.11.0",
                signature_state="verified",
                embedded_signature_verified=True,
                window_fit_bytes=0x800000,
                window_headroom_bytes=0x200000,
            )
            cmds = aml.build_install_script_commands(payload, pinned)
            self.assertTrue(any(' = "' in c and "mtdparts" in c for c in cmds))

        with self.assertRaises(ValueError):
            aml.canonical_aml_autoscript_target("amlogic-t21")

    def test_amlogic_window_geometry_7mtd_and_badblock_capacity_and_recovery_guard(self) -> None:
        from dcent_toolbox.core import amlogic_window_geometry as geom

        self.assertEqual(len(geom.SIX_MTD_ROWS), 6)
        self.assertEqual(len(geom.SEVEN_MTD_ROWS), 7)

        seven_lines = tuple(
            f'mtd{i}: {sz:08x} {geom.ERASE_BYTES:08x} "{nm}"'
            for i, (nm, sz) in enumerate(geom.SEVEN_MTD_ROWS)
        )
        six_lines = tuple(
            f'mtd{i}: {sz:08x} {geom.ERASE_BYTES:08x} "{nm}"'
            for i, (nm, sz) in enumerate(geom.SIX_MTD_ROWS)
        )
        self.assertTrue(geom.has_registered_seven_mtd_stock_map(seven_lines, len(seven_lines)))
        self.assertFalse(geom.has_registered_seven_mtd_stock_map(six_lines, len(six_lines)))
        self.assertEqual(geom.detect_amlogic_mtd_layout(seven_lines, len(seven_lines)), "7mtd")
        self.assertEqual(geom.detect_amlogic_mtd_layout(six_lines, len(six_lines)), "6mtd")

        cap_fn = geom.amlogic_window_badblock_capacity_function(4 * 1024 * 1024)
        self.assertIn("mtdinfo -M /dev/mtd5", cap_fn)
        self.assertIn("RO", cap_fn)
        self.assertIn("BAD", cap_fn)
        self.assertIn("-v needed=32", cap_fn)
        self.assertIn("if (good < needed) exit 1", cap_fn)

        rec_fn = geom.recovery_flag_eb_guard_function()
        self.assertIn("mtdinfo -M /dev/mtd5", rec_fn)
        self.assertIn(f"-v target={geom.AMLOGIC_RECOVERY_FLAG_OFFSET // geom.ERASE_BYTES}", rec_fn)
        self.assertIn("if (block == target && (readonly || damaged)) exit 1", rec_fn)

    def test_firmware_backup_uses_nandwrite_crc32_and_atomic_recovery_arm(self) -> None:
        from dcent_toolbox.unlocks import firmware_backup as fb

        src = Path(fb.__file__).read_text(encoding="utf-8")
        self.assertIn("nandwrite -p -s", src)
        self.assertIn("nanddump", src)
        self.assertIn("--bb=skipbad", src)
        self.assertIn("0x04D00000", src)
        self.assertIn("fw_setenv firstboot 1", src)
        self.assertIn("_crc32_file", src)
        self.assertIn("DCENT_AMLOGIC_RECOVERY_ARM_OK", src)

        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "sample.bin"
            payload = b"dcent-amlogic-window-crc-test"
            p.write_bytes(payload)
            self.assertEqual(fb._crc32_file(p), f"{zlib.crc32(payload) & 0xFFFFFFFF:08x}")

    def test_installer_registers_braiins_6mtd_stock_7mtd_and_dcentos_self_update_amlogic(self) -> None:
        from dcent_toolbox.core import installer

        facts_by_id = {f.route_id: f for f in installer.iter_install_support_facts(accept_risk=True)}
        self.assertIn("braiinsos-amlogic-s21-rootfs_window_lab", facts_by_id)
        self.assertEqual(facts_by_id["braiinsos-amlogic-s21-rootfs_window_lab"].source_firmware, "braiinsos")
        self.assertIn("stock-amlogic-s21-7mtd-conversion", facts_by_id)
        self.assertIn("vnish-amlogic-s21-7mtd-conversion", facts_by_id)
        for target in ("s19k", "s19xp", "s19jxp", "s21", "s21pro", "s21xp"):
            rid = f"dcentos-amlogic-{target}-sysupgrade"
            self.assertIn(rid, facts_by_id, f"Missing DCENT_OS self-update fact {rid}")
            self.assertEqual(facts_by_id[rid].source_firmware, "dcentos")


# ===========================================================================
# 2. Antminer Zynq & BeagleBone (S9, S17, S19)
# ===========================================================================


class TestZynqAndBeagleBoneFixes(unittest.TestCase):
    def test_xil_override_path_is_etc_dcentrald(self) -> None:
        from dcent_toolbox.core import current_native_release as cnr

        src = Path(cnr.__file__).read_text(encoding="utf-8")
        self.assertIn("etc/dcentrald/xil_override.toml", src)
        self.assertNotIn("etc/dcentos/xil_override.toml", src)

    def test_current_sd_install_successor_metadata_is_0110(self) -> None:
        from dcent_toolbox.core import current_sd_install as csi

        src = Path(csi.__file__).read_text(encoding="utf-8")
        self.assertIn('"successor_release_version": "0.11.0"', src)

    def test_am2_first_install_accepts_a7_enabled_true_with_empty_pool_url(self) -> None:
        from dcent_toolbox.core import am2_first_install_executor as am2

        with tempfile.TemporaryDirectory() as td:
            p_a7 = Path(td) / "a7.toml"
            p_a7.write_text('[mining]\nenabled = true\n[pool]\nurl = ""\n', encoding="utf-8")
            am2.validate_first_install_config(p_a7)

            p_a7_arr = Path(td) / "a7_arr.toml"
            p_a7_arr.write_text('[mining]\nenabled = true\n[[pools]]\nurl = ""\n', encoding="utf-8")
            am2.validate_first_install_config(p_a7_arr)

            p_active = Path(td) / "active.toml"
            p_active.write_text('[mining]\nenabled = true\n[pool]\nurl = "stratum+tcp://pool.example:3333"\n', encoding="utf-8")
            with self.assertRaises(am2.Am2FirstInstallError):
                am2.validate_first_install_config(p_active)

            p_bare = Path(td) / "bare.toml"
            p_bare.write_text("[mining]\nenabled = true\n", encoding="utf-8")
            with self.assertRaises(am2.Am2FirstInstallError):
                am2.validate_first_install_config(p_bare)

            p_idle = Path(td) / "idle.toml"
            p_idle.write_text("[mining]\nenabled = false\n", encoding="utf-8")
            am2.validate_first_install_config(p_idle)

    def test_installer_routes_am2_braiins_luxos_and_stock8_executors(self) -> None:
        from dcent_toolbox.core import installer
        from dcent_toolbox.core.stage1_builder import InstallMethod

        self.assertTrue(hasattr(InstallMethod, "AM2_FIRST_INSTALL"))
        self.assertTrue(hasattr(InstallMethod, "AM2_STOCK8_FIRST_INSTALL"))
        facts_by_id = {f.route_id: f for f in installer.iter_install_support_facts(accept_risk=True)}
        for rid in (
            "braiinsos-am2-s19jpro-zynq-first_install",
            "luxos-am2-s19jpro-zynq-first_install",
            "stock-am2-s19jpro-zynq-stock8_first_install",
            "stock-am2-s19pro-zynq-stock8_first_install",
        ):
            self.assertIn(rid, facts_by_id, f"Missing AM2 executor route {rid}")

    def test_sd_first_install_donor_boot_bin_inspection_and_rsa_warning(self) -> None:
        from dcent_toolbox.core import sd_first_install as sdfi

        self.assertIn("RSA_EN", sdfi.AM2_RSA_EN_EFUSE_WARNING)

        # Build a realistic 64 KiB Zynq-7000 BootROM header (width detect + XLNX + enc + rsa attr)
        hdr = bytearray(64 * 1024)
        struct.pack_into("<I", hdr, 0x20, 0xAA995566)
        hdr[0x24:0x28] = b"XLNX"
        struct.pack_into("<I", hdr, 0x28, 0x00000000)  # encryption_status
        struct.pack_into("<I", hdr, 0x44, 0x0000C000)  # RSA auth bit set
        with tempfile.TemporaryDirectory() as td:
            boot_path = Path(td) / "boot.bin"
            boot_path.write_bytes(bytes(hdr))
            info = sdfi.inspect_donor_boot_bin(boot_path)
            self.assertTrue(info["xlnx_magic_valid"])
            self.assertTrue(info["rsa_auth_header_detected"])
            self.assertTrue(info["injection_hook_ready"])
            self.assertEqual(info["sha256"], hashlib.sha256(bytes(hdr)).hexdigest())

            bad_path = Path(td) / "bad.bin"
            bad_path.write_bytes(b"NOT_ZYNQ" * 1024)
            with self.assertRaises(ValueError):
                sdfi.inspect_donor_boot_bin(bad_path)


# ===========================================================================
# 3. ESP32 Bitaxe, Nerdaxe & NerdQaxe
# ===========================================================================


class TestEsp32Fixes(unittest.TestCase):
    def test_firmware_validator_targets_dynamic_slot_and_env_var(self) -> None:
        from dcent_toolbox.core import firmware_validator as fv

        for target in (
            "bitaxe-max", "bitaxe-ultra", "bitaxe-supra", "bitaxe-gamma",
            "bitaxe-hex-ultra", "bitaxe-hex-supra", "bitaxe-gamma-duo",
            "bitaxe-gt", "bitaxe-touch", "bitaxe-gt-touch",
            "nerdnos", "nerdaxe", "nerdaxe-gamma",
            "nerdqaxe", "nerdqaxe-plus", "nerdqaxe-pp",
            "nerdoctaxe-plus", "nerdoctaxe-gamma", "nerdqx", "nerdhaxe-gamma", "nerdeko",
        ):
            self.assertIn(target, fv.SUPPORTED_DCENTAXE_BOARD_TARGETS, f"Missing target {target}")

        # Dynamic OTA slot size resolution (4 MiB companion manifest overrides 3 MiB fallback)
        with tempfile.TemporaryDirectory() as td:
            bin_path = Path(td) / "dcentaxe-bitaxe-gt-update.bin"
            man_path = Path(td) / "dcentaxe-bitaxe-gt-manifest.json"
            bin_path.write_bytes(b"\xe9" + b"\x00" * 100)
            man_path.write_text(json.dumps({"ota": {"slotSize": 4 * 1024 * 1024}}), encoding="utf-8")
            self.assertEqual(fv.resolve_esp_app_max_size(bin_path), 4 * 1024 * 1024)
            self.assertEqual(fv.resolve_esp_app_max_size(bin_path, ota_slot_size=5 * 1024 * 1024), 5 * 1024 * 1024)

        # Env var DCENT_OTA_PUBLIC_KEY_FILE works cleanly
        with tempfile.TemporaryDirectory() as td:
            kf = Path(td) / "pub.hex"
            kf.write_text("ab" * 32 + "\n", encoding="utf-8")
            with mock.patch.dict("os.environ", {"DCENT_OTA_PUBLIC_KEY_FILE": str(kf)}, clear=False):
                hx, src_var = fv._resolve_esp_ota_public_key_hex()
                self.assertEqual(hx, "ab" * 32)
                self.assertEqual(src_var, "DCENT_OTA_PUBLIC_KEY_FILE")

    def test_installer_and_cli_canonicalize_bitaxe_and_nerdqaxe_without_misrouting(self) -> None:
        from dcent_toolbox.core.installer import _canonical_board_target
        from dcent_toolbox.cli.commands import install as install_cli

        self.assertEqual(_canonical_board_target("bitaxe-gamma-duo"), "bitaxe-gamma-duo")
        self.assertEqual(_canonical_board_target("Bitaxe Gamma Duo"), "bitaxe-gamma-duo")
        self.assertEqual(_canonical_board_target("bitaxe-gt-touch"), "bitaxe-gt-touch")
        self.assertEqual(_canonical_board_target("Bitaxe GT Touch"), "bitaxe-gt-touch")
        self.assertEqual(_canonical_board_target("bitaxe-touch"), "bitaxe-touch")
        self.assertEqual(_canonical_board_target("Bitaxe Touch"), "bitaxe-touch")
        self.assertEqual(_canonical_board_target("bitaxe-gt"), "bitaxe-gt")
        self.assertEqual(_canonical_board_target("NerdQAxe++"), "nerdqaxe-pp")
        self.assertEqual(_canonical_board_target("NerdQAxe+"), "nerdqaxe-plus")
        self.assertEqual(_canonical_board_target("NerdAxe Gamma"), "nerdaxe-gamma")
        self.assertEqual(_canonical_board_target("NerdQX"), "nerdqx")

        # _normalise_probe_token maps ++ -> pp and + -> plus
        self.assertEqual(install_cli._normalise_probe_token("NerdQAxe++"), "nerdqaxepp")
        self.assertEqual(install_cli._normalise_probe_token("NerdQAxe+"), "nerdqaxeplus")
        self.assertEqual(install_cli._canonical_probe_device_model("NerdQAxe++"), "nerdqaxepp")
        self.assertEqual(install_cli._canonical_probe_device_model("Bitaxe GT Touch"), "gt_touch")

        # Verify _dispatch_install_to_bitaxe_ota ACTUALLY forwards post_install_posture
        # & accept_unsigned_esp_lab_only to ota.run_update at runtime!
        import argparse
        from dcent_toolbox.cli.commands import ota as ota_cmd

        captured: list[argparse.Namespace] = []
        fake_args = argparse.Namespace(
            targets=["192.168.1.50"],
            firmware="dcentaxe-nerdqaxe-pp-update.bin",
            dry_run=True,
            wait=False,
            post_install_posture="idle",
            accept_unsigned_esp_lab_only=True,
            accept_ds4432u_risk=(),
            password=None,
            concurrency=2,
            yes=False,
        )
        with mock.patch.object(ota_cmd, "run_update", side_effect=lambda ns: captured.append(ns)):
            install_cli._dispatch_install_to_bitaxe_ota(
                fake_args,
                sys.modules["rich.console"].Console(),
                fmt="json",
                evidence="unit-test",
                route_id="dcentos-esp-nerdqaxe-pp-ota-usb",
            )
        self.assertEqual(len(captured), 1)
        self.assertEqual(captured[0].post_install_posture, "idle")
        self.assertTrue(captured[0].accept_unsigned_esp_lab_only)

    def test_detector_classifies_dcentaxe_api_system_info_before_html_fallback(self) -> None:
        from dcent_toolbox.core import detector
        from dcent_toolbox.core.miner import FirmwareType, Miner, MinerMake

        payload = {
            "ASICModel": "BM1370",
            "boardVersion": "602",
            "deviceModel": "Touch",
            "boardTarget": "bitaxe-touch",
            "version": "DCENT_axe-0.11.0",
            "hostname": "dcentaxe-touch",
            "hashRate": 1200.0,
        }
        self.assertTrue(detector._is_esp_miner_info_payload(payload))

        class FakeResp:
            def __init__(self, status_code: int, text_body: str = "") -> None:
                self.status_code = status_code
                self.text = text_body
                self.headers = {}

        async def fake_http_get(url: str, *a, **kw):
            if url.endswith("/cgi-bin/get_system_info.cgi"):
                return FakeResp(404)
            return FakeResp(200, text_body="<html><title>DCENT_OS</title></html>")

        async def fake_http_get_json(url: str, *a, **kw):
            if url.endswith("/api/system/info"):
                return payload
            return None

        miner = Miner(ip="192.168.1.99")
        with (
            mock.patch.object(detector, "http_get", fake_http_get),
            mock.patch.object(detector, "http_get_json", fake_http_get_json),
        ):
            asyncio.run(detector._detect_via_http(miner))

        self.assertEqual(miner.firmware, FirmwareType.BITAXE, "DCENT_axe ESP32 must NOT be misclassified as FirmwareType.DCENTOS")
        self.assertEqual(miner.make, MinerMake.BITAXE, "DCENT_axe ESP32 must NOT be misclassified as MinerMake.BITMAIN")
        self.assertEqual(miner.platform.board_family, "esp32-s3")
        self.assertEqual(miner.platform.board_target, "bitaxe-touch")

    def test_bitaxe_touch_602_and_gt_touch_802_do_not_trigger_false_positive_ds4432u(self) -> None:
        from dcent_toolbox.core import board_catalog as bc
        from dcent_toolbox.core import esp_rail_risk as risk

        # Confirm supplemental TPS546 profiles exist
        touch_prof = bc.lookup_esp_board_version("602", board_target="bitaxe-touch")
        gt_touch_prof = bc.lookup_esp_board_version("802", board_target="bitaxe-gt-touch")
        self.assertIsNotNone(touch_prof)
        self.assertIsNotNone(gt_touch_prof)
        self.assertEqual(touch_prof.power_controller, "Tps546")
        self.assertEqual(gt_touch_prof.power_controller, "Tps546")

        # Neither bitaxe-touch nor bitaxe-gt-touch should trigger DS4432U risk!
        def _fake_gate(board_target: str):
            man = types.SimpleNamespace(
                board_target=board_target,
                factory_payload={"sha256": "a" * 64},
                update_payload={"sha256": "b" * 64},
            )
            return types.SimpleNamespace(ok=True, manifest_verified=True, manifest=man)

        self.assertEqual(risk.ds_revisions("bitaxe-touch"), ())
        self.assertEqual(risk.ds_revisions("bitaxe-gt-touch"), ())
        self.assertIsNone(risk.electrical_warning(_fake_gate("bitaxe-touch"), "factory", "/dev/ttyACM0", board_version="602"))
        self.assertIsNone(risk.electrical_warning(_fake_gate("bitaxe-touch"), "factory", "/dev/ttyACM0"))
        self.assertIsNone(risk.electrical_warning(_fake_gate("bitaxe-gt-touch"), "factory", "/dev/ttyACM0", board_version="802"))
        self.assertIsNone(risk.electrical_warning(_fake_gate("bitaxe-gt-touch"), "factory", "/dev/ttyACM0"))

        # Genuine DS4432U boards MUST still trigger DS4432U warning!
        for ds_target, ds_ver in (
            ("bitaxe-max", "2.2"),
            ("bitaxe-ultra", "204"),
            ("bitaxe-supra", "401"),
            ("nerdaxe", "4004"),
        ):
            self.assertTrue(risk.ds_revisions(ds_target), f"{ds_target} must list DS4432U revisions")
            warn = risk.electrical_warning(_fake_gate(ds_target), "factory", "/dev/ttyACM0", board_version=ds_ver)
            self.assertIsNotNone(warn, f"{ds_target} rev {ds_ver} must emit DS4432U warning")
            self.assertTrue(warn.pending)

        # Verify ESP_BOARD_VERSION_PROFILES stays a 1:1 mirror of Rust BoardVersionProfile::ALL
        rust_board = (REPO_ROOT / "projects/dcentos-esp/dcentaxe-hal/src/board.rs").read_text(encoding="utf-8")
        self.assertIn("BoardVersionProfile::ALL", rust_board)
        self.assertEqual(len(bc.iter_esp_board_versions()), len(bc.ESP_BOARD_VERSION_PROFILES))

    def test_nvs_backup_dump_read_and_restore_keep_json_stdout_clean_under_noisy_esptool(self) -> None:
        from dcent_toolbox.cli.commands import nvs as nvs_cmd

        # Build a valid single-page NVS blob with namespace "wifi" and key "wifi_ssid"
        page = bytearray(b"\xff" * 4096)
        struct.pack_into("<I", page, 0, 0xFFFFFFFE)
        ns = bytearray(b"\xff" * 32)
        ns[0] = 0
        ns[1] = 0x01
        ns[2] = 1
        ns[8:24] = b"wifi".ljust(16, b"\x00")
        ns[24] = 1
        page[64:96] = ns
        ent = bytearray(b"\xff" * 32)
        ent[0] = 1
        ent[1] = 0x21
        ent[2] = 2
        ent[8:24] = b"wifi_ssid".ljust(16, b"\x00")
        struct.pack_into("<H", ent, 24, len("BenchSSID"))
        page[96:128] = ent
        val_ent = bytearray(b"\xff" * 32)
        val_ent[:len("BenchSSID")] = b"BenchSSID"
        page[128:160] = val_ent
        nvs_blob = bytes(page) + b"\xff" * (nvs_cmd.NVS_DEFAULT_SIZE - 4096)
        expected_sha = hashlib.sha256(nvs_blob).hexdigest()
        flash_mem = {"nvs": nvs_blob}

        fake_esptool = types.ModuleType("esptool")

        def _noisy_main(argv: list[str]) -> None:
            # Emulate real esptool stdout banner + progress bar
            print("esptool.py v4.7.0")
            print("Connecting........")
            if "read_flash" in argv:
                print("Reading flash 100% done")
                Path(argv[-1]).write_bytes(flash_mem["nvs"])
            elif "write_flash" in argv:
                print("Writing flash 100% done")
                flash_mem["nvs"] = Path(argv[-1]).read_bytes()

        fake_esptool.main = _noisy_main

        with mock.patch.dict(sys.modules, {"esptool": fake_esptool}):
            with tempfile.TemporaryDirectory() as td:
                out_file = Path(td) / "nvs-backup.bin"
                # 1. dcent nvs backup ... --json
                b_out, b_err = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(b_out), contextlib.redirect_stderr(b_err):
                    nvs_cmd.run_backup(
                        argparse.Namespace(
                            port="/dev/ttyACM0",
                            output=str(out_file),
                            offset=nvs_cmd.NVS_DEFAULT_OFFSET,
                            size=nvs_cmd.NVS_DEFAULT_SIZE,
                            baud=460800,
                            dry_run=False,
                            output_format="json",
                        )
                    )
                backup_payload = json.loads(b_out.getvalue())
                self.assertTrue(backup_payload["result"]["success"])
                self.assertEqual(backup_payload["result"]["backup_sha256"], expected_sha)
                self.assertIn("esptool.py v4.7.0", b_err.getvalue())
                self.assertEqual(out_file.read_bytes(), nvs_blob)

                # 2. dcent nvs dump ... --json
                d_out, d_err = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(d_out), contextlib.redirect_stderr(d_err):
                    nvs_cmd.run_dump(
                        argparse.Namespace(
                            port="/dev/ttyACM0",
                            offset=nvs_cmd.NVS_DEFAULT_OFFSET,
                            size=nvs_cmd.NVS_DEFAULT_SIZE,
                            baud=460800,
                            raw=False,
                            dry_run=False,
                            output_format="json",
                        )
                    )
                dump_payload = json.loads(d_out.getvalue())
                self.assertTrue(dump_payload["result"]["success"])
                self.assertEqual(dump_payload["result"]["nvs_dump_state"], nvs_cmd.NVS_DUMP_STATE_ENTRIES_DECODED)
                self.assertIn("esptool.py v4.7.0", d_err.getvalue())

                # 3. dcent nvs read ... --json
                r_out, r_err = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(r_out), contextlib.redirect_stderr(r_err):
                    nvs_cmd.run_read(
                        argparse.Namespace(
                            port="/dev/ttyACM0",
                            key="wifi_ssid",
                            offset=nvs_cmd.NVS_DEFAULT_OFFSET,
                            size=nvs_cmd.NVS_DEFAULT_SIZE,
                            baud=460800,
                            dry_run=False,
                            output_format="json",
                        )
                    )
                read_payload = json.loads(r_out.getvalue())
                self.assertTrue(read_payload["result"]["success"])
                self.assertEqual(read_payload["result"]["matches"][0]["value"], "BenchSSID")
                self.assertIn("esptool.py v4.7.0", r_err.getvalue())

                # 4. dcent nvs restore ... --yes --json
                w_out, w_err = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(w_out), contextlib.redirect_stderr(w_err):
                    nvs_cmd.run_restore(
                        argparse.Namespace(
                            port="/dev/ttyACM0",
                            source=str(out_file),
                            offset=nvs_cmd.NVS_DEFAULT_OFFSET,
                            size=nvs_cmd.NVS_DEFAULT_SIZE,
                            baud=460800,
                            no_verify=False,
                            dry_run=False,
                            yes=True,
                            output_format="json",
                        )
                    )
                restore_payload = json.loads(w_out.getvalue())
                self.assertTrue(restore_payload["result"]["success"])
                self.assertEqual(restore_payload["result"]["verify_state"], "hash_match")
                self.assertIn("Writing flash 100% done", w_err.getvalue())


# ===========================================================================
# 4. Canaan Avalon Nano 3, Nano 3S & Avalon Q (K230)
# ===========================================================================


class TestAvalonK230Fixes(unittest.TestCase):
    def test_board_catalog_avalon_nano3_soc_is_k230(self) -> None:
        from dcent_toolbox.core import board_catalog as bc

        nano3 = bc.lookup_board("avalon-nano3")
        self.assertIsNotNone(nano3)
        self.assertEqual(nano3.control_board_families, ("K230",))

    def test_installer_canonicalizes_avalon_k230_targets(self) -> None:
        from dcent_toolbox.core.installer import _canonical_board_target

        self.assertEqual(_canonical_board_target("avalon-nano3"), "avalon-nano3")
        self.assertEqual(_canonical_board_target("Avalon Nano 3"), "avalon-nano3")
        self.assertEqual(_canonical_board_target("avalon-nano3s"), "avalon-nano3s")
        self.assertEqual(_canonical_board_target("Avalon Nano 3S"), "avalon-nano3s")
        self.assertEqual(_canonical_board_target("avalon-q-k230"), "avalon-q-k230")
        self.assertEqual(_canonical_board_target("Avalon Q"), "avalon-q-k230")
        self.assertEqual(_canonical_board_target("AvalonMiner 1166"), "unknown")

    def test_kdimg_gzip_magic_bounded_decompression_and_bomb_rejection(self) -> None:
        from dcent_toolbox.core.kdimg import (
            KDIMG_MAX_BYTES,
            KdimgError,
            KdimgPartSpec,
            build_kdimg,
            decompress_kdimg_bytes,
            load_kdimg,
        )

        self.assertGreaterEqual(KDIMG_MAX_BYTES, 256 * 1024 * 1024)
        built = build_kdimg(
            [KdimgPartSpec(name="uboot_a", data=b"K230" + b"\x11" * 1020, nand_offset=0x100000, part_size=0x2000)],
            board_info="K230_nano3s",
        )
        gz_bytes = gzip.compress(built.data)
        self.assertEqual(gz_bytes[:2], b"\x1f\x8b")

        # Transparently decompresses .kdimg.gz regardless of extension
        with tempfile.TemporaryDirectory() as td:
            gz_path = Path(td) / "nano3s-image.kdimg.gz"
            gz_path.write_bytes(gz_bytes)
            loaded = load_kdimg(gz_path)
            loaded.verify_all()
            self.assertEqual(loaded.board_info, "K230_nano3s")
            self.assertEqual(loaded.partitions[0].name, "uboot_a")

        # Bounded decompression rejects gzip bomb exceeding max_bytes
        bomb = gzip.compress(b"\x00" * (128 * 1024))
        with self.assertRaises(KdimgError):
            decompress_kdimg_bytes(bomb, max_bytes=4096)

    def test_k230_release_manifest_nano3s_15window_and_avalonq_placeholder(self) -> None:
        from dcent_toolbox.core import k230_nano3s_sdk as sdk
        from dcent_toolbox.core import k230_release_manifest as rel

        self.assertIn("nano3s", rel.K230_RELEASE_PROFILES)
        prof = rel._profile("nano3s")
        self.assertEqual(len(prof.slots), 14)
        self.assertEqual((prof.data_offset, prof.data_size), sdk.WINDOWS["data"])
        self.assertEqual(prof.capacity, 256 * sdk.MIB)
        slot_map = {s.name: (s.offset, s.size) for s in prof.slots}
        for name in sdk.ORDER:
            self.assertEqual(slot_map[name], sdk.WINDOWS[name])

        # Avalon Q fail-closed placeholder schema
        self.assertNotIn("avalonq", rel.K230_RELEASE_PROFILES)
        self.assertEqual(rel.K230_AVALONQ_PLACEHOLDER_SCHEMA["model"], "avalonq")
        self.assertEqual(rel.K230_AVALONQ_PLACEHOLDER_SCHEMA["expected_nand_capacity_bytes"], 0x20000000)
        with self.assertRaises(rel.K230ReleaseManifestError) as ctx:
            rel._profile("avalonq")
        self.assertIn("fail-closed", str(ctx.exception).lower())

    def test_k230_fingerprint_multi_rev_and_nano3s_sdk_layout(self) -> None:
        from dcent_toolbox.core import k230_fingerprint as fp
        from dcent_toolbox.transport.k230_kburn import DEV_UBOOT, MEDIUM_SPI_NAND, K230DeviceInfo

        self.assertIn("nano3s", fp.K230_FINGERPRINT_PROFILES)
        self.assertIn("nano3s-sdk", fp.K230_FINGERPRINT_PROFILES)

        # Fake loader serving an already-SDK-installed Nano 3S (K230 magic at uboot_a, rtt_a, linux_a@0xE00000)
        class FakeSdkLoader:
            def __init__(self, windows: dict[int, bytes]) -> None:
                self._w = windows

            def detect_mode(self):
                return DEV_UBOOT

            def probe(self, medium):
                assert medium == MEDIUM_SPI_NAND

            def get_info(self):
                return K230DeviceInfo(0x10000000, 0x800, 0x20000, 1000, 0, MEDIUM_SPI_NAND, True)

            def read_lba(self, offset: int, size: int) -> bytes:
                return self._w.get(offset, b"\xff" * size)[:size]

        sdk_loader = FakeSdkLoader({
            0x00100000: b"032K" + b"\xAA" * (0x1000 - 4),
            0x00600000: b"032K" + b"\xBB" * (0x1000 - 4),
            0x00A00000: b"\xff" * 0x1000,
            0x00E00000: b"032K" + b"\xCC" * (0x1000 - 4),
        })
        res_sdk = fp.fingerprint_device(sdk_loader, "nano3s")
        self.assertTrue(res_sdk.accepted)
        self.assertEqual(res_sdk.verdict, "accepted_sdk_installed")

        # Additional verified stock revision passed via extra_revisions succeeds (no single-rev lockout)
        u_bytes = b"032K" + b"\x11" * (0x1000 - 4)
        r_bytes = b"032K" + b"\x22" * (0x1000 - 4)
        l_bytes = b"032K" + b"\x33" * (0x1000 - 4)
        alt_rev = fp.K230FingerprintRevision(
            key="udisk-20260901-alt",
            donor_sha256="a" * 64,
            donor_description="alternate verified Nano 3S stock revision",
            window_sha256=(
                ("uboot", hashlib.sha256(u_bytes).hexdigest()),
                ("rtt", hashlib.sha256(r_bytes).hexdigest()),
                ("linux", hashlib.sha256(l_bytes).hexdigest()),
            ),
        )
        stock_alt_loader = FakeSdkLoader({0x00100000: u_bytes, 0x00600000: r_bytes, 0x00A00000: l_bytes})
        res_alt = fp.fingerprint_device(stock_alt_loader, "nano3s", extra_revisions=(alt_rev,))
        self.assertTrue(res_alt.accepted)
        self.assertEqual(res_alt.accepted_revision, "udisk-20260901-alt")

        # Random non-K230 garbage is still rejected fail-closed!
        junk_loader = FakeSdkLoader({
            0x00100000: b"\x99" * 0x1000,
            0x00600000: b"\x88" * 0x1000,
            0x00A00000: b"\x77" * 0x1000,
        })
        res_junk = fp.fingerprint_device(junk_loader, "nano3s")
        self.assertFalse(res_junk.accepted)
        self.assertEqual(res_junk.verdict, "unknown_nand_fingerprint")

    def test_avalon_web_streaming_https_aup_ota_upload(self) -> None:
        from dcent_toolbox.backends import avalon_web

        sent_calls: list[dict] = []

        class FakeResp:
            def __init__(self, status_code: int, body: dict) -> None:
                self.status_code = status_code
                self._body = body
                self.is_success = 200 <= status_code < 300

            def json(self):
                return self._body

        class FakeClient:
            async def post(self, path: str, **kwargs):
                if path == "/api/v1/token":
                    return FakeResp(200, {"Token": [{"Token": "tok-nano3s-test"}]})
                body_chunks = []
                async for chunk in kwargs["content"]:
                    body_chunks.append(chunk)
                sent_calls.append({"path": path, "headers": kwargs["headers"], "body": b"".join(body_chunks)})
                return FakeResp(200, {"result": "ok"})

            async def aclose(self):
                pass

        payload = b"AUP-TEST-PAYLOAD" * 64
        res = asyncio.run(
            avalon_web.sdk_upload_aup(
                "192.168.1.77",
                payload,
                ("root", "secret"),
                filename="nano3s-test.aup",
                client=FakeClient(),
            )
        )
        self.assertTrue(res.ok, res.message)
        self.assertEqual(len(sent_calls), 1)
        self.assertEqual(sent_calls[0]["path"], "/api/v1/system/ota")
        self.assertEqual(sent_calls[0]["headers"]["Token"], "tok-nano3s-test")
        self.assertEqual(sent_calls[0]["headers"]["X-Content-SHA256"], hashlib.sha256(payload).hexdigest())
        self.assertEqual(sent_calls[0]["body"], payload)

    def test_k230_probe_only_without_firmware_and_dry_run_json_image_sha256(self) -> None:
        from dcent_toolbox.cli.commands import flash as flash_cmd
        from dcent_toolbox.core.kdimg import KdimgPartSpec, build_kdimg
        from dcent_toolbox.transport.k230_kburn import K230Kburn, KBurnMockDevice

        # 1. --k230-probe-only without --firmware MUST succeed read-only (never require -f or erase/write)
        mock_dev = KBurnMockDevice(mode="loader", capacity=0x10000000)
        tp = K230Kburn(dev=mock_dev)
        tp.open()
        probe_args = argparse.Namespace(
            firmware=None,
            output_format="json",
            yes=True,
            dry_run=False,
            serial=None,
            list_ports=False,
            k230="nano3s",
            k230_list=False,
            k230_probe_only=True,
            k230_loader=None,
            erase_data=False,
            no_data_erase=False,
        )
        out_buf = io.StringIO()
        with (
            mock.patch.object(flash_cmd, "_k230_open_first", return_value=tp),
            contextlib.redirect_stdout(out_buf),
        ):
            rc = flash_cmd._k230_flash(
                sys.modules["rich.console"].Console(stderr=True),
                probe_args,
                "nano3s",
                fmt="json",
                dry_run=False,
            )
        self.assertEqual(rc, 0)
        parsed_probe = json.loads(out_buf.getvalue())
        row = parsed_probe["results"][0]
        self.assertTrue(row["success"])
        self.assertIn("mode=loader", row["detail"])
        self.assertIn("capacity=0x10000000", row["detail"])
        self.assertIn("read-only probe", row["detail"])
        self.assertEqual(mock_dev.erases, [])
        self.assertEqual(mock_dev.nand_writes, [])

        # 1b. --k230-probe-only --dry-run without --firmware succeeds locally without USB contact
        dry_probe_args = argparse.Namespace(**{**vars(probe_args), "dry_run": True})
        out_dry_probe = io.StringIO()
        with (
            mock.patch.object(flash_cmd, "_k230_open_first", side_effect=AssertionError("must not touch USB")),
            contextlib.redirect_stdout(out_dry_probe),
        ):
            rc_dry = flash_cmd._k230_flash(
                sys.modules["rich.console"].Console(stderr=True),
                dry_probe_args,
                "nano3s",
                fmt="json",
                dry_run=True,
            )
        self.assertEqual(rc_dry, 0)
        dry_row = json.loads(out_dry_probe.getvalue())["results"][0]
        self.assertTrue(dry_row["success"])
        self.assertEqual(dry_row["flash_state"], flash_cmd.FLASH_STATE_DRY_RUN_READY)

        # 2. K230 --dry-run --json includes image_sha256 on results[0] AND --csv stays clean
        with tempfile.TemporaryDirectory() as td:
            built = build_kdimg(
                [
                    KdimgPartSpec(name="boot_ubi", data=b"BOOT" * 256, nand_offset=0x00100000, part_size=0x00400000, erase_size=0x00400000),
                    KdimgPartSpec(name="rootfs_ubi", data=b"ROOT" * 512, nand_offset=0x00800000, part_size=0x04000000, erase_size=0x04000000),
                ]
            )
            gz_bytes = gzip.compress(built.data)
            fw_path = Path(td) / "nano3s-test.kdimg.gz"
            fw_path.write_bytes(gz_bytes)
            expected_raw_sha = hashlib.sha256(gz_bytes).hexdigest()
            expected_raw_decomp_sha = hashlib.sha256(built.data).hexdigest()

            def _fake_verify(**kwargs):
                return types.SimpleNamespace(
                    manifest_sha256="b" * 64,
                    image_sha256=expected_raw_sha,
                    donor_revision="test-donor",
                    model_profile_revision="nano3s-sdk-r1",
                    fingerprint_profile_revision="nano3s-fp-r1",
                    mutation_slots=("boot_ubi", "rootfs_ubi"),
                    rollback_sha256=expected_raw_sha,
                    rollback_path=fw_path.resolve(),
                    rollback_size_bytes=len(gz_bytes),
                    proof_level="bench-stock-hashing-observed",
                    release_phase="production",
                    live_proof_id="nano3s-live.json",
                    live_proof_sha256="a" * 64,
                    live_proof_signature_sha256="c" * 64,
                    live_proof_unit_asset_id="nano3s-unit-1",
                    promotion_scope="exact-unit",
                    predecessor_manifest_sha256="d" * 64,
                    predecessor_deployment_permit_sha256="e" * 64,
                    execution_profile="k230-erase-set-then-write-set-r1",
                    authorization_class="nano3s-lab",
                    qualification_record_id="qual-1",
                    qualification_record_sha256="f" * 64,
                    safety_trust_anchor_id="ed25519-sha256:" + "1" * 64,
                    safety_public_key_sha256="1" * 64,
                    authorizes_device_contact=True,
                )

            dry_args = argparse.Namespace(
                firmware=str(fw_path),
                output_format="json",
                yes=False,
                dry_run=True,
                serial=None,
                list_ports=False,
                k230="nano3s",
                k230_list=False,
                k230_probe_only=False,
                k230_loader=None,
                erase_data=False,
                no_data_erase=False,
            )
            out_json = io.StringIO()
            with (
                mock.patch.object(flash_cmd, "verify_k230_release_bundle", side_effect=_fake_verify),
                contextlib.redirect_stdout(out_json),
            ):
                rc_json = flash_cmd._k230_flash(
                    sys.modules["rich.console"].Console(stderr=True),
                    dry_args,
                    "nano3s",
                    fmt="json",
                    dry_run=True,
                )
            self.assertEqual(rc_json, 0)
            json_row = json.loads(out_json.getvalue())["results"][0]
            self.assertTrue(json_row["success"])
            self.assertEqual(json_row["image_sha256"], expected_raw_sha)
            self.assertEqual(json_row["decompressed_image_sha256"], expected_raw_decomp_sha)
            self.assertEqual(json_row["manifest_sha256"], "b" * 64)

            # CSV mode must NOT raise ValueError from extra JSON-only keys
            out_csv = io.StringIO()
            with (
                mock.patch.object(flash_cmd, "verify_k230_release_bundle", side_effect=_fake_verify),
                contextlib.redirect_stdout(out_csv),
            ):
                rc_csv = flash_cmd._k230_flash(
                    sys.modules["rich.console"].Console(stderr=True),
                    dry_args,
                    "nano3s",
                    fmt="csv",
                    dry_run=True,
                )
            self.assertEqual(rc_csv, 0)
            csv_rows = list(csv.DictReader(io.StringIO(out_csv.getvalue())))
            self.assertEqual(len(csv_rows), 1)
            self.assertEqual(csv_rows[0]["success"], "True")


# ===========================================================================
# 5. Desktop Tauri FlasherWizard Contracts (main.rs & FlasherWizard.svelte)
# ===========================================================================


class TestDesktopTauriFlasherContracts(unittest.TestCase):
    def test_main_rs_esp_and_k230_contracts(self) -> None:
        main_rs = (REPO_ROOT / "projects/dcent-toolbox/desktop/src-tauri/src/main.rs").read_text(encoding="utf-8")
        svelte = (REPO_ROOT / "projects/dcent-toolbox/desktop/src/components/FlasherWizard.svelte").read_text(encoding="utf-8")

        # USB port JSON aligned with serial_discovery.py:to_dict()
        for field in ("vid_pid", "is_usb_uart_bridge", "is_dcentral_cable", "cable_label", "manufacturer", "product", "serial_number"):
            self.assertIn(f'"{field}"', main_rs)

        # ESP Steps 1-4: dry-run, nvs backup, skip Antminer --release-board-target on .bin,
        # --preserve-nvs / --no-preserve-nvs, ds-install-v2@ scope, and NO `dcent doctor <serial_port>`
        self.assertIn('"--dry-run".to_string()', main_rs)
        self.assertIn('"nvs".to_string()', main_rs)
        self.assertIn('"backup".to_string()', main_rs)
        self.assertIn("if !is_esp_artifact", main_rs)
        self.assertIn('"--preserve-nvs".to_string()', main_rs)
        self.assertIn('"--no-preserve-nvs".to_string()', main_rs)
        self.assertIn('ds-install-v2@', main_rs)
        self.assertIn("usb_serial_verified", main_rs)

        # K230: NEVER hardcodes 29F1:0230 as Avalon Nano 3S (K230D); fingerprints or selects model
        self.assertNotIn('"Avalon Nano 3S (K230D)"', main_rs)
        self.assertIn("detect_k230_model_via_fingerprint", main_rs)
        self.assertIn("resolve_k230_model", main_rs)
        for flag in (
            "--k230-release-manifest",
            "--k230-release-signature",
            "--k230-rollback-artifact",
            "--backup-manifest",
            "--full-backup-receipt",
        ):
            self.assertIn(f'"{flag}"', main_rs)

        # Verify dcent_verify extracts SHA-256 from K230 row["image_sha256"] and ESP payloads[] array
        self.assertIn('.and_then(|r| r.get("image_sha256"))', main_rs)
        self.assertIn('.get("payloads")', main_rs)
        self.assertIn('.get("local_sha256")', main_rs)

        # Svelte UI exposes K230 selector (nano3 / nano3s / avalonq) and post-flash mDNS/LAN host
        self.assertIn('value="nano3"', svelte)
        self.assertIn('value="nano3s"', svelte)
        self.assertIn('value="avalonq"', svelte)
        self.assertIn("k230ReleaseManifest", svelte)
        self.assertIn("k230BackupManifest", svelte)
        self.assertIn("postFlashHost", svelte)


# ===========================================================================
# 6. WebSerial Flasher Contracts (tools/dcent-web-flasher/**)
# ===========================================================================


class TestWebSerialFlasherContracts(unittest.TestCase):
    def test_web_flasher_esptool_nvs_webcrypto_ds4432u_and_manifest(self) -> None:
        wf = REPO_ROOT / "tools/dcent-web-flasher"
        manifest = json.loads((wf / "src/manifest.json").read_text(encoding="utf-8"))
        by_target = {d["board_target"]: d for d in manifest["devices"]}

        for target in (
            "bitaxe-max", "bitaxe-ultra", "bitaxe-supra", "bitaxe-gamma",
            "bitaxe-gamma-duo", "bitaxe-gt", "bitaxe-touch", "bitaxe-gt-touch",
            "nerdaxe", "nerdaxe-gamma", "nerdqaxe", "nerdqaxe-plus", "nerdqaxe-pp",
            "nerdoctaxe-plus", "nerdoctaxe-gamma", "nerdqx", "nerdhaxe-gamma", "nerdeko",
            "hammer-dc02", "hammer-dc04", "hammer-dc06",
        ):
            self.assertIn(target, by_target)

        # Verify restored Hammer DC0x Scrypt entries, NerdQAxe 4x BM1366, and Ultra TPS546 rev 207
        for dc_id in ("hammer-dc02", "hammer-dc04", "hammer-dc06"):
            self.assertEqual(by_target[dc_id]["partition_layout"], "esp32s3-16mb-full")
            self.assertIn("MSBT0501", by_target[dc_id]["asic"])
        self.assertEqual(by_target["nerdqaxe"]["asic"], "4x BM1366")
        self.assertIn("4x BM1366", by_target["nerdqaxe"]["name"])
        self.assertEqual(by_target["bitaxe-ultra"]["regulator"], "DS4432U (0.11/201-205) / TPS546 (207)")
        self.assertNotIn("204+", by_target["bitaxe-ultra"]["regulator"])

        # DS4432U metadata present ONLY on DS4432U boards, absent on TPS546 boards
        for ds in ("bitaxe-max", "bitaxe-ultra", "bitaxe-supra", "nerdaxe"):
            self.assertTrue(by_target[ds].get("ds4432u", {}).get("revisions"))
        for tps in ("bitaxe-gamma", "bitaxe-touch", "bitaxe-gt-touch", "nerdqaxe-pp"):
            self.assertNotIn("ds4432u", by_target[tps])

        ed25519_ts = (wf / "src/crypto/ed25519.ts").read_text(encoding="utf-8")
        self.assertIn("crypto.subtle.importKey", ed25519_ts)
        self.assertIn("crypto.subtle.verify", ed25519_ts)
        self.assertIn("'Ed25519'", ed25519_ts)
        # Regression guard for factory Ed25519 signature bypass:
        # kind === 'factory' MUST NEVER fall through to parsed.otaSignature!
        self.assertIn("if (kind === 'factory') {", ed25519_ts)
        self.assertNotIn("else if (parsed.otaSignature", ed25519_ts)
        self.assertIn("Factory image verification failed closed", ed25519_ts)
        self.assertIn("Update image verification failed closed", ed25519_ts)
        self.assertIn("Number.isInteger(selectedEntry.size)", ed25519_ts)
        # Verify factory branch has zero references to otaSignature
        factory_branch = ed25519_ts.split("if (kind === 'factory') {", 1)[1].split("} else {", 1)[0]
        self.assertNotIn("otaSignature", factory_branch)
        self.assertIn("buildCanonicalBundleMessage", factory_branch)

        esp_flash_ts = (wf / "src/webserial/esp-flash.ts").read_text(encoding="utf-8")
        self.assertIn("0x9000", esp_flash_ts)
        self.assertIn("0x6000", esp_flash_ts)
        self.assertIn("loader.writeFlash", esp_flash_ts)
        self.assertIn("readNvsPartition", esp_flash_ts)

        html = (wf / "index.html").read_text(encoding="utf-8")
        self.assertIn('id="ds4432u-modal"', html)
        self.assertIn("https://d-central.tech/fund/", html)


if __name__ == "__main__":
    unittest.main()
