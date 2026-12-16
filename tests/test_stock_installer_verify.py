import asyncio
import re
from pathlib import Path
from types import SimpleNamespace

import pytest

from dcent_toolbox.core import installer
from dcent_toolbox.core import stock_installer
from dcent_toolbox.core.install_package import InstallPackage, PackageManifest
from dcent_toolbox.core.stock_installer import (
    StockPartitionMapError,
    parse_proc_mtd,
    validate_s9_braiins_partition_map,
)


class _FakeSession:
    def __init__(self, output: str) -> None:
        self.output = output
        self.commands: list[str] = []
        self.closed = False

    async def exec_command(self, command: str, timeout: float = 10.0):
        self.commands.append(command)
        return 0, self.output

    def close(self) -> None:
        self.closed = True


def test_stock_verify_requires_dcentos_version_not_uname(monkeypatch):
    seen: dict[str, object] = {}
    fake_session = _FakeSession("DCENT_VERSION_BEGIN\n\nDCENT_VERSION_END\n5.10.0-stock\n")

    async def fake_try_ssh(ip, **kwargs):
        seen["credentials"] = kwargs["credentials"]
        seen["include_stock_s9_default"] = kwargs["include_stock_s9_default"]
        return fake_session

    async def fake_rediscover(*args, **kwargs):
        seen["rediscover_called"] = True
        return None

    monkeypatch.setattr(installer, "_try_ssh_connect", fake_try_ssh)
    monkeypatch.setattr(installer, "_rediscover_dcentos_by_mac", fake_rediscover)

    ok, proof, discovered_ip = asyncio.run(
        stock_installer._verify_stock_dcentos_boot(
            "192.168.1.50",
            "admin",
            "aa:bb:cc:dd:ee:ff",
            attempts=1,
            poll_interval_s=0.0,
        )
    )

    assert ok is False
    assert proof == ""
    assert discovered_ip == ""
    assert ("root", "admin") not in seen["credentials"]
    assert seen["include_stock_s9_default"] is False
    assert "DCENT_VERSION_BEGIN" in fake_session.commands[0]
    assert fake_session.closed is True
    assert seen["rediscover_called"] is True


def test_stock_verify_accepts_nonempty_dcentos_version(monkeypatch):
    fake_session = _FakeSession(
        "DCENT_VERSION_BEGIN\nDCENT_OS beta20260615\nDCENT_VERSION_END\n5.10.0-dcent\n"
    )

    async def fake_try_ssh(ip, **kwargs):
        return fake_session

    async def fake_rediscover(*args, **kwargs):  # pragma: no cover
        raise AssertionError("same-IP positive proof must not rediscover")

    monkeypatch.setattr(installer, "_try_ssh_connect", fake_try_ssh)
    monkeypatch.setattr(installer, "_rediscover_dcentos_by_mac", fake_rediscover)

    ok, proof, discovered_ip = asyncio.run(
        stock_installer._verify_stock_dcentos_boot(
            "192.168.1.50",
            "admin",
            "aa:bb:cc:dd:ee:ff",
            attempts=1,
            poll_interval_s=0.0,
        )
    )

    assert ok is True
    assert "DCENT_OS beta20260615" in proof
    assert "kernel 5.10.0-dcent" in proof
    assert discovered_ip == "192.168.1.50"


def test_stock_verify_mac_rediscovery_uses_dcentos_only_credentials(monkeypatch):
    seen: dict[str, object] = {}

    async def fake_try_ssh(ip, **kwargs):
        seen["try_credentials"] = kwargs["credentials"]
        seen["try_include_stock_s9_default"] = kwargs["include_stock_s9_default"]
        return None

    async def fake_rediscover(plan, original_ip, verify_creds, expected_slot, progress=None):
        seen["mac"] = plan.identity.mac
        seen["original_ip"] = original_ip
        seen["rediscover_credentials"] = verify_creds
        seen["expected_slot"] = expected_slot
        return "192.168.1.77", "DCENT_OS beta20260615 [re-found at new IP]"

    monkeypatch.setattr(installer, "_try_ssh_connect", fake_try_ssh)
    monkeypatch.setattr(installer, "_rediscover_dcentos_by_mac", fake_rediscover)

    ok, proof, discovered_ip = asyncio.run(
        stock_installer._verify_stock_dcentos_boot(
            "192.168.1.50",
            "admin",
            "aa:bb:cc:dd:ee:ff",
            attempts=1,
            poll_interval_s=0.0,
        )
    )

    assert ok is True
    assert proof.startswith("DCENT_OS beta20260615")
    assert discovered_ip == "192.168.1.77"
    assert seen["mac"] == "aa:bb:cc:dd:ee:ff"
    assert seen["original_ip"] == "192.168.1.50"
    assert seen["expected_slot"] is None
    assert seen["try_include_stock_s9_default"] is False
    assert ("root", "admin") not in seen["try_credentials"]
    assert ("root", "admin") not in seen["rediscover_credentials"]


# ===========================================================================
# Exact S9 BraiinsOS partition-map validation (braiins-geom-s23 hardening)
#
# The phase-2 gate used to be COUNT-ONLY (new_mtd_count < 10), which
# admits the Braiins OS 26.10 twelve-partition Zynq geometry — where
# mtd7='stock1' and mtd8='antminer_configs' are the recover-to-stock
# regions that phase 2's `ubiformat /dev/mtd7` would destroy. The strict
# model mirrors am2_first_install_executor.validate_partition_map.
# ===========================================================================

# Exact S9 BraiinsOS 10-partition map (names/sizes from
# uboot_env.BRAIINS_MTDPARTS; erasesize 0x20000 per live S9 captures:
# research/s9/S9_STOCK_LIVE_PROBE.md).
S9_BRAIINS_10ROW_MTD = (
    'dev:    size   erasesize  name\n'
    'mtd0: 00080000 00020000 "boot"\n'
    'mtd1: 00280000 00020000 "uboot"\n'
    'mtd2: 00200000 00020000 "fpga1"\n'
    'mtd3: 00200000 00020000 "fpga2"\n'
    'mtd4: 00080000 00020000 "uboot_env"\n'
    'mtd5: 00080000 00020000 "miner_cfg"\n'
    'mtd6: 01600000 00020000 "recovery"\n'
    'mtd7: 05f00000 00020000 "firmware1"\n'
    'mtd8: 05f00000 00020000 "firmware2"\n'
    'mtd9: 02400000 00020000 "factory"\n'
)

# Braiins OS 26.10 twelve-partition Zynq geometry (declared layout from
# internal development notes §2).
BRAIINS_26_10_12ROW_MTD = (
    'dev:    size   erasesize  name\n'
    'mtd0: 00800000 00020000 "boot"\n'
    'mtd1: 00c00000 00020000 "boot-failover"\n'
    'mtd2: 00200000 00020000 "fpga1"\n'
    'mtd3: 00200000 00020000 "fpga2"\n'
    'mtd4: 00080000 00020000 "uboot_env"\n'
    'mtd5: 00080000 00020000 "miner_cfg"\n'
    'mtd6: 00f00000 00020000 "uboot"\n'
    'mtd7: 02000000 00020000 "stock1"\n'
    'mtd8: 00800000 00020000 "antminer_configs"\n'
    'mtd9: 02000000 00020000 "stock2"\n'
    'mtd10: 05400000 00020000 "system"\n'
    'mtd11: 03c00000 00020000 "overlay"\n'
)


def test_parse_proc_mtd_decodes_exact_kernel_rows():
    rows = parse_proc_mtd(S9_BRAIINS_10ROW_MTD)
    assert rows[0] == (0, "boot", 0x00080000, 0x20000)
    assert rows[7] == (7, "firmware1", 0x05F00000, 0x20000)
    assert rows[9] == (9, "factory", 0x02400000, 0x20000)
    assert len(rows) == 10

    with pytest.raises(ValueError):
        parse_proc_mtd("mtd0: 00080000 00020000 boot\n")  # missing quotes
    with pytest.raises(ValueError):
        parse_proc_mtd("garbage\n")


def test_validate_s9_braiins_partition_map_accepts_exact_10_row_map():
    validate_s9_braiins_partition_map(S9_BRAIINS_10ROW_MTD)  # must not raise


def test_validate_s9_braiins_partition_map_refuses_12_row_braiins_26_10_map():
    """The Braiins 26.10 twelve-partition geometry is refused and the
    message names the protected regions (mtd7 stock1 / mtd8
    antminer_configs) so the operator can see WHY it failed closed."""
    with pytest.raises(StockPartitionMapError) as excinfo:
        validate_s9_braiins_partition_map(BRAIINS_26_10_12ROW_MTD)

    message = str(excinfo.value)
    assert "12 rows" in message
    assert "mtd7='stock1'" in message
    assert "mtd8='antminer_configs'" in message
    assert "not the S9 BraiinsOS 10-partition layout" in message


@pytest.mark.parametrize(
    "mtd_text",
    [
        pytest.param("\n".join(S9_BRAIINS_10ROW_MTD.splitlines()[:10]) + "\n",
                     id="9-rows-missing-factory"),
        pytest.param(S9_BRAIINS_10ROW_MTD.rstrip("\n")
                     + '\nmtd10: 00800000 00020000 "extra"\n',
                     id="11-rows-one-extra"),
    ],
)
def test_validate_s9_braiins_partition_map_refuses_off_by_one_row_counts(mtd_text):
    with pytest.raises(StockPartitionMapError):
        validate_s9_braiins_partition_map(mtd_text)


def test_validate_s9_braiins_partition_map_refuses_am2_dual_ubi_map():
    """Same row count, different platform family (the AM2 dual-UBI 10-row
    map from am2_first_install_executor.EXPECTED_PARTITIONS) — the S9 stock
    installer must never ubiformat an AM2 mtd7."""
    am2_map = (
        'dev:    size   erasesize  name\n'
        'mtd0: 00800000 00020000 "boot"\n'
        'mtd1: 00c00000 00020000 "boot-failover"\n'
        'mtd2: 00200000 00020000 "fpga1"\n'
        'mtd3: 00200000 00020000 "fpga2"\n'
        'mtd4: 00080000 00020000 "uboot_env"\n'
        'mtd5: 00080000 00020000 "miner_cfg"\n'
        'mtd6: 05700000 00020000 "recovery"\n'
        'mtd7: 03900000 00020000 "firmware1"\n'
        'mtd8: 03900000 00020000 "firmware2"\n'
        'mtd9: 01e00000 00020000 "factory"\n'
    )
    with pytest.raises(StockPartitionMapError):
        validate_s9_braiins_partition_map(am2_map)


@pytest.mark.parametrize(
    "mtd_text",
    [
        pytest.param(S9_BRAIINS_10ROW_MTD.replace("05f00000", "05e00000", 1),
                     id="wrong-firmware1-size"),
        pytest.param(S9_BRAIINS_10ROW_MTD.replace("00020000", "00040000"),
                     id="wrong-erasesize-every-row"),
    ],
)
def test_validate_s9_braiins_partition_map_refuses_size_and_erasesize_drift(mtd_text):
    with pytest.raises(StockPartitionMapError):
        validate_s9_braiins_partition_map(mtd_text)


@pytest.mark.parametrize("mtd_text", ["", "not a partition map\n", "mtdX: nope\n"])
def test_validate_s9_braiins_partition_map_refuses_garbage(mtd_text):
    with pytest.raises(StockPartitionMapError):
        validate_s9_braiins_partition_map(mtd_text)


# ---------------------------------------------------------------------------
# Phase-2 gate integration (install_stock_to_dcentos drives the exact-map
# validator over the post-reboot /proc/mtd BEFORE any NAND write)
# ---------------------------------------------------------------------------


class _ScriptedSession:
    """Duck-typed SSH session dispatching responses by command substring."""

    is_connected = True

    def __init__(self, responses: dict[str, tuple[int, str]]) -> None:
        self.responses = responses
        self.commands: list[str] = []
        self.uploads: list[str] = []
        self.closed = False

    async def exec_command(self, command: str, timeout: float = 10.0):
        self.commands.append(command)
        for key, value in self.responses.items():
            if key in command:
                return value
        return 0, ""

    async def exec_streaming(self, command: str, timeout: float = 300.0):
        self.commands.append(command)
        for key, value in self.responses.items():
            if key in command:
                return value
        return 0, ""

    async def upload_bytes(self, data: bytes, path: str, mode: int | None = None):
        self.uploads.append(path)
        return 0, ""

    def close(self) -> None:
        self.closed = True


def _drive_stock_validation(
    monkeypatch,
    validate_output: str,
    *,
    dry_run: bool = False,
):
    """Run install_stock_to_dcentos up to (and including) the phase-0
    validation + staging-preflight gates; the flow never reaches phase 1
    (no 'nohup' response is scripted, so a leaked phase-1 run fails
    loudly)."""
    bos = SimpleNamespace(firmware={
        "boot.bin": b"BOOT", "u-boot.img": b"UB", "system.bit.gz": b"FPGA",
        "fit.itb": b"FIT",
    })
    monkeypatch.setattr(
        stock_installer, "resolve_package_path",
        lambda *args, **kwargs: Path("/tmp/fake-braiins.tar.gz"),
    )
    monkeypatch.setattr(stock_installer, "_extract_package", lambda path: bos)
    monkeypatch.setattr(stock_installer, "resolve_s9_nand_tool",
                        lambda *a: b"bounded-helper-transport-fixture")

    phase1_session = _ScriptedSession({
        "dcent_validate.sh": (0, validate_output),
    })

    async def fake_connect(ip, passwords, timeout=15.0):
        return phase1_session

    monkeypatch.setattr(stock_installer, "_connect_with_creds", fake_connect)

    package = InstallPackage(
        rootfs=b"rootfs-payload",
        kernel=b"kernel-payload",
        manifest=PackageManifest(version="test", model="S9"),
    )
    result = asyncio.run(
        stock_installer.install_stock_to_dcentos(
            "10.0.0.9", "admin", package,
            braiins_package_path="/tmp/fake-braiins.tar.gz",
            dry_run=dry_run,
        )
    )
    return result, phase1_session


def _stock_validate_output(
    *,
    model: str = "Antminer S9",
    mtd_hash: str = "8bc020c6db888c7e8062fbbd4a6fb2a6",
    mtd_count: int = 3,
    data_free_kb: str = "204800",
) -> str:
    return (
        "CTRL_BD=XILINX\n"
        f"MTD_HASH={mtd_hash}\n"
        f"MODEL={model}\n"
        "MAC=04:92:d4:e1:18:18\n"
        f"MTD_COUNT={mtd_count}\n"
        f"DATA_FREE_KB={data_free_kb}\n"
    )


# --- F-03: exact model admission + exact MTD-hash admission -------------------


@pytest.mark.parametrize("model", ["Antminer S9", "antminer s9", "Antminer  S9", "S9"])
def test_f03_exact_model_admission_accepts_plain_s9_forms(monkeypatch, model):
    result, _ = _drive_stock_validation(
        monkeypatch, _stock_validate_output(model=model), dry_run=True,
    )
    assert result.success is True
    # The flow passed validation AND the phase-1 staging preflight.


@pytest.mark.parametrize(
    "model",
    [
        "Antminer S9i",
        "Antminer S9j",
        "Antminer R4",
        "Antminer S9 SE",
        "Antminer S19j Pro",
        "S9 VNish farm unit",  # VNish form must match exactly, not substring
        "",
    ],
)
def test_f03_wrong_model_refused_before_any_flash(monkeypatch, model):
    result, session = _drive_stock_validation(
        monkeypatch, _stock_validate_output(model=model), dry_run=True,
    )
    assert result.success is False
    assert "Unsupported model" in result.error
    assert "Antminer S9" in result.error  # the admitted set is named
    # Nothing was uploaded to the target (the validate script upload is
    # the only permitted pre-gate I/O).
    assert session.uploads == ["/tmp/dcent_validate.sh"]


def test_f03_vnish_on_stock_model_form_still_admitted(monkeypatch):
    """The documented VNish-on-stock route keeps the stock 3-partition
    layout; its compile_time form 'Antminer S9 (VNish <ver>)' is
    admitted by the exact matcher (mirroring braiins_installer)."""
    result, _ = _drive_stock_validation(
        monkeypatch,
        _stock_validate_output(model="Antminer S9 (VNish 2.0.6)"),
        dry_run=True,
    )
    assert result.success is True


def test_f03_unknown_3_partition_mtd_hash_now_refuses(monkeypatch):
    """The warn-only hash path is gone: an unknown 3-partition layout is
    a hard refusal naming the observed hash and the admitted set."""
    result, session = _drive_stock_validation(
        monkeypatch, _stock_validate_output(mtd_hash="deadbeef" * 2), dry_run=True,
    )
    assert result.success is False
    assert "Unknown 3-partition /proc/mtd layout" in result.error
    assert "deadbeefdeadbeef" in result.error
    assert "8bc020c6db888c7e8062fbbd4a6fb2a6" in result.error
    assert "dbed76afa7bff618ddea25b0c4ba69a7" in result.error
    assert session.uploads == ["/tmp/dcent_validate.sh"]


def test_f03_admitted_3_partition_hashes_still_pass(monkeypatch):
    for admitted in ("8bc020c6db888c7e8062fbbd4a6fb2a6",
                     "dbed76afa7bff618ddea25b0c4ba69a7"):
        result, _ = _drive_stock_validation(
            monkeypatch, _stock_validate_output(mtd_hash=admitted), dry_run=True,
        )
        assert result.success is True


# --- F-05: phase-1 staging preflight ------------------------------------------


def test_f05_phase1_staging_preflight_refuses_with_exact_numbers(monkeypatch):
    # /data reports 512 KiB free; the boot components + the 1 MiB
    # headroom cannot fit — the exact numbers must appear in the refusal.
    result, session = _drive_stock_validation(
        monkeypatch, _stock_validate_output(data_free_kb="512"), dry_run=True,
    )
    assert result.success is False
    assert result.error.startswith("staging preflight refused at /data:")
    assert "need 1.0 MiB (" in result.error and " bytes)" in result.error
    assert "have 512 KiB (524288 bytes) free" in result.error
    # Refused BEFORE any destructive op: no staging mkdir/upload ran.
    assert not any("mkdir" in c for c in session.commands)
    assert session.uploads == ["/tmp/dcent_validate.sh"]


def test_f05_phase1_staging_preflight_fails_closed_on_unreadable_df(monkeypatch):
    result, _ = _drive_stock_validation(
        monkeypatch, _stock_validate_output(data_free_kb=""), dry_run=True,
    )
    assert result.success is False
    assert "could not read free space" in result.error
    assert "refusing before any upload or erase" in result.error


def _drive_stock_install_to_phase2(monkeypatch, phase2_mtd_text: str, *, workspace_mode="success", free_kib=225280, child_outcome="success"):
    """Run install_stock_to_dcentos with every remote seam faked so the
    flow reaches the post-reboot phase-2 partition-map gate."""
    bos = SimpleNamespace(firmware={
        "boot.bin": b"BOOT", "u-boot.img": b"UB", "system.bit.gz": b"FPGA",
        "fit.itb": b"FIT",
    })
    monkeypatch.setattr(
        stock_installer, "resolve_package_path",
        lambda *args, **kwargs: Path("/tmp/fake-braiins.tar.gz"),
    )
    monkeypatch.setattr(stock_installer, "_extract_package", lambda path: bos)
    monkeypatch.setattr(stock_installer, "resolve_s9_nand_tool",
                        lambda *a: b"bounded-helper-transport-fixture")
    # This fixture tests transport/map admission, not donor authorization.
    # Its b'FIT' member is deliberately not the pinned real recovery FIT.
    from dcent_toolbox.core.uboot_env import build_install_env, S9_FIRST_INSTALL_RECOVERY_FIT_SIZE, S9_FIRST_INSTALL_RECOVERY_FIT_SHA256
    monkeypatch.setattr(stock_installer, "build_install_env", lambda **kwargs:
                        build_install_env(1, mac="04:92:d4:e1:18:18",
                            recovery_fit_size=S9_FIRST_INSTALL_RECOVERY_FIT_SIZE,
                            recovery_fit_sha256=S9_FIRST_INSTALL_RECOVERY_FIT_SHA256))

    phase1_session = _ScriptedSession({
        "dcent_validate.sh": (
            0,
            "CTRL_BD=XILINX\n"
            "MTD_HASH=8bc020c6db888c7e8062fbbd4a6fb2a6\n"
            "MODEL=Antminer S9\n"
            "MAC=04:92:d4:e1:18:18\n"
            "MTD_COUNT=3\n"
            # F-05: the validate round-trip now also reports /data free
            # space (KiB) for the phase-1 staging preflight.
            "DATA_FREE_KB=204800\n",
        ),
        "nohup": (0, "DCENT_LAUNCHED_PID=1\nDCENT_EXIT=0\n"),
    })
    # The authenticated RAM carrier uses /tmp; the map round-trip carries its df
    # probe behind the sentinel, so map + space verdict share one SSH op.
    phase2_mtd_probe = (
        phase2_mtd_text.rstrip("\n")
        + "\n---DCENT-DATA-DF---\n"
        + "Filesystem           1K-blocks      Used Available Use% Mounted on\n"
        + f"tmpfs                 255852      48    {free_kib}   1% /tmp\n"
    )
    class CarrierSession(_ScriptedSession):
        def __init__(self):
            super().__init__({"cat /proc/mtd": (0, phase2_mtd_probe),
                              "STAGE1_PID=$!": (0, "DCENT_LAUNCHED_PID=1\nDCENT_EXIT=0\nREADBACK_TRANSPORT_TEST\n")})
            self.events = []
            self.bodies = {}
            self.workspace_path = None
            self.phase1 = phase1_session

        async def exec_command(self, command, timeout=10.0):
            self.events.append(("exec", command))
            if "cannot release clean carrier refusal" in command and child_outcome == "failed-armed":
                self.commands.append(command)
                return 1, "carrier custody phase/nonce differs"
            if "fw_printenv -c /proc/self/fd/3" in command:
                self.commands.append(command)
                from dcent_toolbox.core.uboot_env import build_stock_transition_env, parse_uboot_env
                values, _ = parse_uboot_env(build_stock_transition_env(
                    "04:92:d4:e1:18:18", hwid="04:92:d4:e1:18:18", miner_model="Antminer S9",
                    bitstream_size=4, kernel_size=3))
                return 0, "".join(f"{key}={value}\n" for key,value in sorted(values.items()))
            if "DCENT_CARRIER_WORKSPACE_V2" in command:
                self.commands.append(command)
                match = re.search(r"ROOT='(/tmp/dcent-install[.][0-9a-f]{32})'", command)
                assert match is not None
                self.workspace_path = match[1]
                if workspace_mode == "reject":
                    return 1, "DCENT_CARRIER_ERROR:not the qualified RAM carrier topology"
                record = f"DCENT_CARRIER_WORKSPACE_V2 {match[1]} 13 100 101 102 103 01234567-89ab-cdef-0123-456789abcdef\n"
                return 0, record + ("foreign diagnostic\n" if workspace_mode == "ambiguous" else "")
            return await super().exec_command(command, timeout)

        async def exec_streaming(self, command, timeout=300.0):
            self.events.append(("launch", command))
            from hashlib import sha256
            intent = self.bodies[self.workspace_path + "/payload/install_intent.json"]
            records = [
                "DCENT_STOCK_PHASE2_READBACK_OK label=rootfs bytes=14 sha256=" + sha256(b"rootfs-payload").hexdigest() + " device=/dev/ubi0_1",
                "DCENT_STOCK_PHASE2_READBACK_OK label=kernel bytes=14 sha256=" + sha256(b"kernel-payload").hexdigest() + " device=/dev/ubi0_0",
                "DCENT_STOCK_PHASE2_READBACK_OK label=uboot-env inventory=complete writer=redundant-fw_setenv",
                "DCENT_STOCK_PHASE2_READBACK_OK label=recovery bytes=5888772 sha256=ecd346bc2944666b77d689358c338c781e46625fb5546b2919cff1d071ed0767 device=/dev/mtd6",
                f"DCENT_STOCK_PHASE2_READBACK_OK label=install-intent bytes={len(intent)} sha256={sha256(intent).hexdigest()} device=/dev/ubi0_2",
            ]
            # The transport seam supplies exact evidence for these test bytes;
            # separate process/guest tests qualify the actual child/MTD writer.
            if child_outcome == "missing-readback":
                records.pop()
            elif child_outcome == "duplicate-readback":
                records.append(records[0])
            status = {"missing-status": "", "duplicate-status": "DCENT_EXIT=0\nDCENT_EXIT=0\n",
                      "byte-overflow": "DCENT_EXIT=256\n", "failed": "DCENT_EXIT=7\n",
                      "failed-armed": "DCENT_EXIT=7\n"}.get(child_outcome, "DCENT_EXIT=0\n")
            return 0, status + "READBACK_TRANSPORT_TEST\n" + "\n".join(records) + "\n"

        async def upload_bytes(self, data, path, mode=None):
            self.events.append(("upload", path))
            self.bodies[path] = data
            return await super().upload_bytes(data, path, mode)

    phase2_session = CarrierSession()


    async def fake_connect(ip, passwords, timeout=15.0):
        return phase1_session

    async def fake_reboot(session):
        if session is phase2_session:
            session.events.append(("reboot",))
        return True

    async def fake_wait(ip, passwords, timeout=300.0, poll_interval=15.0,
                        on_progress=None):
        return phase2_session

    async def fake_verify(ip, password, mac, progress=None, **kwargs):
        return True, "DCENT_OS test", ip

    async def fake_sleep(delay):
        return None

    monkeypatch.setattr(stock_installer, "_connect_with_creds", fake_connect)
    monkeypatch.setattr(stock_installer, "_reboot_miner", fake_reboot)
    monkeypatch.setattr(stock_installer, "_wait_for_ssh", fake_wait)
    monkeypatch.setattr(stock_installer, "_verify_stock_dcentos_boot", fake_verify)
    monkeypatch.setattr(stock_installer.asyncio, "sleep", fake_sleep)

    package = InstallPackage(
        rootfs=b"rootfs-payload",
        kernel=b"kernel-payload",
        manifest=PackageManifest(version="test", model="S9"),
    )
    result = asyncio.run(
        stock_installer.install_stock_to_dcentos(
            "10.0.0.9", "admin", package,
            braiins_package_path="/tmp/fake-braiins.tar.gz",
        )
    )
    return result, phase2_session


def test_stock_phase2_gate_refuses_12_row_map_before_any_write(monkeypatch):
    """A unit that comes back from the phase-1 reboot with the Braiins
    26.10 twelve-partition map must be refused at the gate — no upload,
    no ubiformat, mtd7 (stock1) and mtd8 (antminer_configs) untouched."""
    result, phase2_session = _drive_stock_install_to_phase2(
        monkeypatch, BRAIINS_26_10_12ROW_MTD,
    )

    assert result.success is False
    assert result.phase1_complete is True
    assert result.phase2_complete is False
    assert "mtd7='stock1'" in result.error
    assert "mtd8='antminer_configs'" in result.error
    assert "12 rows" in result.error
    # Fail-closed means fail EARLY: nothing but the read-only /proc/mtd
    # + /data df probe round-trip (F-05 folded the staging probe into
    # the same SSH op) reached the phase-2 session.
    assert phase2_session.commands == [
        "cat /proc/mtd 2>/dev/null; echo ---DCENT-DATA-DF---; "
        "df -Pk /tmp 2>/dev/null || df -k /tmp 2>/dev/null"
    ]
    assert phase2_session.uploads == []


def test_stock_phase2_gate_accepts_exact_10_row_map_and_proceeds(monkeypatch):
    """The legacy/expected S9 BraiinsOS 10-partition map still flows: the
    gate passes and phase 2 uploads the rootfs (the install completes)."""
    result, phase2_session = _drive_stock_install_to_phase2(
        monkeypatch, S9_BRAIINS_10ROW_MTD,
    )

    assert result.success is True
    assert result.phase1_complete is True
    assert result.phase2_complete is True
    assert (
        "cat /proc/mtd 2>/dev/null; echo ---DCENT-DATA-DF---; "
        "df -Pk /tmp 2>/dev/null || df -k /tmp 2>/dev/null"
    ) in phase2_session.commands
    assert any(p.endswith("/rootfs.squashfs") for p in phase2_session.uploads)
    assert sum(event[0] == "reboot" for event in phase2_session.events) == 1


@pytest.mark.parametrize("workspace_mode", ["reject", "ambiguous"])
def test_carrier_refusal_or_ambiguous_identity_precedes_all_phase2_uploads(monkeypatch, workspace_mode):
    result, session = _drive_stock_install_to_phase2(
        monkeypatch, S9_BRAIINS_10ROW_MTD, workspace_mode=workspace_mode)
    assert not result.success and result.phase1_complete and not result.phase2_complete
    assert session.uploads == []
    assert not any(event[0] == "launch" for event in session.events)


def test_carrier_capacity_floor_refuses_before_workspace_or_upload(monkeypatch):
    result, session = _drive_stock_install_to_phase2(monkeypatch, S9_BRAIINS_10ROW_MTD, free_kib=1)
    assert not result.success
    assert "staging preflight refused at /tmp" in result.error
    assert "1024 bytes" in result.error
    assert session.uploads == [] and session.workspace_path is None


def test_carrier_payload_fits_but_recovery_and_journal_scratch_do_not(monkeypatch):
    result, session = _drive_stock_install_to_phase2(monkeypatch, S9_BRAIINS_10ROW_MTD, free_kib=16 * 1024)
    assert not result.success and "staging preflight refused at /tmp" in result.error
    assert "16777216 bytes" in result.error
    assert session.uploads == [] and session.workspace_path is None


def test_carrier_custody_joins_upload_script_and_retained_launch_log(monkeypatch):
    result, session = _drive_stock_install_to_phase2(monkeypatch, S9_BRAIINS_10ROW_MTD)
    assert result.success
    root = session.workspace_path
    assert root is not None
    assert all(path.startswith(root + "/payload/") for path in session.uploads)
    admitted = next(i for i,e in enumerate(session.events) if e[0] == "exec" and "DCENT_CARRIER_WORKSPACE_V2" in e[1])
    assert admitted < next(i for i,e in enumerate(session.events) if e[0] == "upload")
    body = session.bodies[root + "/payload/stage1.sh"].decode()
    assert body.index("private transaction identity changed") < body.index("ACTUAL_SHA=$(sha256sum")
    launch = next(e[1] for e in session.events if e[0] == "launch")
    assert root + "/evidence/stage1.log" in launch
    assert "trap '' HUP; exec sh" in launch
    assert "READBACK_TRANSPORT_TEST" in result.log
    assert any(path.startswith("/data/dcent_install/") for path in session.phase1.uploads)


@pytest.mark.parametrize("outcome", ["missing-status", "duplicate-status", "byte-overflow",
                                     "missing-readback", "duplicate-readback", "failed", "failed-armed"])
def test_phase2_ambiguous_or_incomplete_child_evidence_never_reboots(monkeypatch, outcome):
    result, session = _drive_stock_install_to_phase2(
        monkeypatch, S9_BRAIINS_10ROW_MTD, child_outcome=outcome)
    assert not result.success and not result.phase2_complete
    assert "/evidence/stage1.log" in result.error
    assert not any(event[0] == "reboot" for event in session.events)
    # The outcome-specific caller admits only explicit prewrite refusal,
    # and its actual shell guard refuses armed/uncertain cleanup.
    clean_aborts = [e for e in session.events if e[0] == "exec" and "cannot release clean carrier refusal" in e[1]]
    assert bool(clean_aborts) == (outcome in {"failed", "failed-armed"})
    if outcome == "failed":
        assert "refused before NAND" in result.error and "custody was released" in result.error
    else:
        assert "DO NOT rerun or reboot" in result.error


def test_local_prelaunch_safety_refusal_releases_only_staging_custody(monkeypatch):
    original = stock_installer.validate_stage1_safety
    def reject_phase2(script, method=None, **kwargs):
        if method == stock_installer.InstallMethod.STOCK_PHASE2:
            return ["TEST phase2 safety refusal"]
        return original(script, method=method, **kwargs)
    monkeypatch.setattr(stock_installer, "validate_stage1_safety", reject_phase2)
    result, session = _drive_stock_install_to_phase2(monkeypatch, S9_BRAIINS_10ROW_MTD)
    assert not result.success and not result.phase2_complete
    assert "TEST phase2 safety refusal" in result.error
    assert not any(event[0] == "launch" for event in session.events)
    aborts = [e[1] for e in session.events if e[0] == "exec" and "cannot release clean carrier refusal" in e[1]]
    assert len(aborts) == 1 and "phase=staging" in aborts[0]
    assert "staging already has a child claim" in aborts[0]
