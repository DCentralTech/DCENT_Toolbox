"""Phase 2K remediation (2026-05-15): regression tests for the
DCENT_SE / DCENT_Completeness / DCENT_QA review findings on the
Phase 2 v2p2 install-route wave.

Findings closed here:

* **SE-F1 (HIGH)** — `detect_board_target` short-circuited to
  `amlogic-stock` on the canonical 7-partition Bitmain layout BEFORE
  the s21pro/s21xp branch, so a real stock-Bitmain (or VNish) S21 Pro /
  S21 XP unit silently classified as `amlogic-stock` and fell into the
  BM1368-tuned rootfs-window planner branch. Fixed by reordering the
  classifier AND adding a defense-in-depth `product_family` bail to the
  stock-Amlogic rootfs-window planner branch.
* **SE-F2 (HIGH)** — `_validate_amlogic_rootfs_window_route` used the
  coarse, BM1370-blind `_amlogic_product_hint` (S21 / S21 Pro / S21 XP
  all collapse to "s21"), so a BM1368 sysupgrade manifest would match a
  BM1370 target. Fixed by pointing it at `_amlogic_product_family_hint`.
* **SE-F7 (LOW)** — function-top comment said board_target is
  `amlogic-s19j`; it's actually `amlogic-stock` (source_firmware is the
  discriminator).
* **QA-F006 (INFO)** — Phase 2B had only classifier-level coverage for
  BM1370 silent-routing; this adds a planner-level proof that BM1368
  facts are NOT selected when an S21 Pro is present.

No miner is contacted — every SSH seam is monkeypatched.
"""

from __future__ import annotations

import asyncio
import inspect

import pytest

from dcent_toolbox.core import installer
from dcent_toolbox.core.install_package import InstallPackage, PackageManifest
from dcent_toolbox.core.installer import (
    _amlogic_product_family_hint,
    _validate_amlogic_rootfs_window_route,
)
from dcent_toolbox.core.miner import Miner
from dcent_toolbox.core.preflight import MinerState, detect_board_target


# ---------------------------------------------------------------------------
# Shared fixtures — a canonical 7-partition stock-Bitmain Amlogic gather.
# ---------------------------------------------------------------------------


_CANONICAL_AMLOGIC_MTD_LINES = (
    'mtd0: 00200000 00020000 "bootloader"',
    'mtd1: 00800000 00020000 "tpl"',
    'mtd2: 00200000 00020000 "misc"',
    'mtd3: 01000000 00020000 "recovery"',
    'mtd4: 02000000 00020000 "boot"',
    'mtd5: 00500000 00020000 "config"',
    'mtd6: 0b900000 00020000 "nvdata"',
)


def _canonical_stock_amlogic_gather(model: str) -> str:
    lines = [
        "KERNEL_VER=4.9.113",
        "HOSTNAME=Antminer",
        "ARCH=aarch64",
        "FW_TYPE=stock",
        "FW_VER=Bitmain",
        "SOC=amlogic",
        f"MODEL={model}",
        "MAC=aa:bb:cc:dd:ee:ff",
        "MTD_COUNT=7",
    ]
    lines += [f"MTD_LINE={ln}" for ln in _CANONICAL_AMLOGIC_MTD_LINES]
    lines += [
        "HAS_FLASH_ERASE=yes",
        "HAS_NANDWRITE=yes",
        "HAS_NANDDUMP=yes",
        "HAS_SHA256SUM=yes",
        "HAS_UBIFORMAT=yes",
        "TMP_FREE_KB=180000",
        "RAM_MB=1024",
        "NAND_BLOCK0=ok",
        "GATHER_DONE",
    ]
    return "\n".join(lines) + "\n"


class _FakeRootStockAmlogicSession:
    user = "root"
    password = "root"
    is_connected = True

    def __init__(self, output: str):
        self.output = output
        self.closed = False

    async def upload_bytes(self, data: bytes, remote_path: str, mode: int = 0o644):
        assert data

    async def exec_command(self, command: str, timeout: float = 30.0):
        return 0, self.output

    def close(self):
        self.closed = True


def _am3_s21_package() -> InstallPackage:
    """A BM1368-flavoured S21 sysupgrade manifest."""
    return InstallPackage(
        rootfs=b"\x27\x05\x19\x56" + (b"\x00" * 1024),
        manifest=PackageManifest(
            package_type="sysupgrade",
            board_family="am3",
            board_target="am3-s21",
            model="Antminer S21",
            target_side_sysupgrade=False,
            toolbox_install_mode="host_driven_rootfs_window_lab",
            toolbox_target_side_sysupgrade=False,
        ),
        manifest_bytes=b"{}",
    )


def _restore_verified_amlogic_artifacts(tmp_path, model: str, board_target: str):
    artifact_dir = tmp_path / "amlogic-artifacts"
    artifact_dir.mkdir()
    (artifact_dir / "backup.uimage").write_bytes(b"\x27\x05\x19\x56backup")
    (artifact_dir / "manifest.json").write_text(
        '{\n'
        '  "miner_ip": "192.168.1.150",\n'
        f'  "model": "{model}",\n'
        '  "mac": "aa:bb:cc:dd:ee:ff",\n'
        '  "firmware": "stock",\n'
        '  "firmware_version": "Bitmain",\n'
        f'  "board_target": "{board_target}",\n'
        '  "backup_sha256": "backup"\n'
        '}',
        encoding="utf-8",
    )
    (artifact_dir / "restore_manifest.json").write_text(
        '{\n  "match": true,\n  "actual_sha256": "backup"\n}',
        encoding="utf-8",
    )
    return artifact_dir


# ---------------------------------------------------------------------------
# SE-F1 (a) — classifier reorder: a 7-partition BM1370 unit must NOT
# resolve to `amlogic-stock`.
# ---------------------------------------------------------------------------


def _state(model: str) -> MinerState:
    return MinerState(
        arch="aarch64",
        soc="amlogic",
        model=model,
        hwid="",
        ram_mb=1024,
        tmp_free_kb=180_000,
        kernel_version="4.9.113",
        hostname="Antminer",
        mtd_count=7,
        mtd_lines=[f'mtd{i}: 00200000 00020000 "{n}"' for i, n in enumerate(
            ("bootloader", "tpl", "misc", "recovery", "boot", "config", "nvdata")
        )],
    )


def test_se_f1_canonical_layout_s21pro_classifies_as_amlogic_s21pro():
    """A real stock-Bitmain S21 Pro HAS the canonical 7-partition layout.
    Before the SE-F1 reorder this returned `amlogic-stock`; it must now
    return `amlogic-s21pro` so it falls through to the BM1370 fact."""
    state = _state("Antminer S21 Pro")
    assert detect_board_target(state) == "amlogic-s21pro"


def test_se_f1_canonical_layout_s21xp_classifies_as_amlogic_s21xp():
    state = _state("Antminer S21 XP")
    assert detect_board_target(state) == "amlogic-s21xp"


def test_se_f1_canonical_layout_base_s21_still_amlogic_stock_no_regression():
    """No-regression: a base S21 (BM1368) with the canonical layout
    still short-circuits to `amlogic-stock` (the BM1368 path is correct
    for it)."""
    state = _state("Antminer S21")
    assert detect_board_target(state) == "amlogic-stock"


def test_se_f1_canonical_layout_s19j_still_amlogic_stock_no_regression():
    """No-regression: a stock S19j Pro Amlogic still resolves
    `amlogic-stock` (Bitmain reports the canonical layout regardless of
    carrier; the planner discriminates by product_family)."""
    state = _state("Antminer S19j Pro")
    assert detect_board_target(state) == "amlogic-stock"


# ---------------------------------------------------------------------------
# SE-F1 (b) + QA-F006 — planner-level: an S21 Pro restore-verified plan
# must NOT commit AMLOGIC_ROOTFS_WINDOW and must NOT pick a BM1368 fact.
# ---------------------------------------------------------------------------


def test_se_f1_qa_f006_s21pro_restore_verified_does_not_commit_rootfs_window(
    monkeypatch, tmp_path
):
    """End-to-end planner proof (QA-F006): a restore-verified S21 Pro
    with root SSH must NOT select the BM1368-tuned
    `stock-amlogic-stock-rootfs_window_lab` route, must NOT commit
    AMLOGIC_ROOTFS_WINDOW, and must surface the BM1370 evidence-gap."""

    async def _ssh_port_open(ip: str, timeout: float = 3.0):
        return True

    async def _connect(ip: str, password: str = ""):
        return _FakeRootStockAmlogicSession(
            _canonical_stock_amlogic_gather("Antminer S21 Pro")
        )

    monkeypatch.setattr(installer, "_check_ssh_port", _ssh_port_open)
    monkeypatch.setattr(installer, "_try_ssh_connect", _connect)
    artifact_dir = _restore_verified_amlogic_artifacts(
        tmp_path, "Antminer S21 Pro", "amlogic-s21pro"
    )

    plan = asyncio.run(
        installer.create_install_plan(
            Miner(ip="192.168.1.150", model="Antminer S21 Pro"),
            _am3_s21_package(),
            artifact_dir=str(artifact_dir),
        )
    )

    # SE-F1 (a): the classifier reorder routes BM1370 away from
    # amlogic-stock.
    assert plan.board_target == "amlogic-s21pro"
    # The BM1368-tuned destructive route is NOT selected.
    assert plan.route_id != "stock-amlogic-stock-rootfs_window_lab"
    assert plan.route_id != "amlogic-s19jpro-stock-rootfs_window_lab"
    # The destructive rootfs-window method was NOT committed.
    assert plan.method != installer.InstallMethod.AMLOGIC_ROOTFS_WINDOW
    # QA-F006: a BM1368 fact must NOT be the matched fact.
    matched = installer._matched_install_support_fact(plan)
    assert matched is not None
    assert matched.board_target == "amlogic-s21pro"
    assert matched.route_id == "stock-amlogic-s21pro-evidence-gap"
    assert matched.planner_outcome == "evidence-gap"
    assert plan.planner_outcome != "supported"


def test_se_f1b_planner_branch_bails_for_bm1370_hint_even_if_target_is_amlogic_stock(
    monkeypatch, tmp_path
):
    """SE-F1 (b) defense-in-depth: even if a future probe shape leaves
    board_target=amlogic-stock while the model declares S21 Pro, the
    stock-Amlogic rootfs-window planner branch must bail on the BM1370
    product hint (the BM1368 writer can never silently accept BM1370)."""

    # Force the legacy short-circuit by patching the classifier to keep
    # returning amlogic-stock, while the model string still declares
    # S21 Pro — this isolates the planner-branch guard from the
    # classifier reorder.
    import dcent_toolbox.core.installer as inst_mod

    real_detect = inst_mod.detect_board_target

    def _force_amlogic_stock(state):  # noqa: ANN001
        if "s21 pro" in (state.model or "").lower():
            return "amlogic-stock"
        return real_detect(state)

    async def _ssh_port_open(ip: str, timeout: float = 3.0):
        return True

    async def _connect(ip: str, password: str = ""):
        return _FakeRootStockAmlogicSession(
            _canonical_stock_amlogic_gather("Antminer S21 Pro")
        )

    monkeypatch.setattr(inst_mod, "detect_board_target", _force_amlogic_stock)
    monkeypatch.setattr(installer, "_check_ssh_port", _ssh_port_open)
    monkeypatch.setattr(installer, "_try_ssh_connect", _connect)
    # `_amlogic_identity` derives the artifact board_target from
    # miner.model — "Antminer S21 Pro" contains "s21" → "amlogic-s21",
    # so the stored artifact manifest must say "amlogic-s21" for the
    # artifact-state to reach `restore_verified` and let the plan reach
    # the stock-Amlogic rootfs-window branch where the BM1370 guard
    # lives. (This is exactly the dangerous combination SE-F1 (b)
    # protects against: a unit whose model declares BM1370 but whose
    # detected board_target stayed amlogic-stock.)
    artifact_dir = _restore_verified_amlogic_artifacts(
        tmp_path, "Antminer S21 Pro", "amlogic-s21"
    )

    plan = asyncio.run(
        installer.create_install_plan(
            Miner(ip="192.168.1.150", model="Antminer S21 Pro"),
            _am3_s21_package(),
            artifact_dir=str(artifact_dir),
        )
    )

    # board_target was forced to amlogic-stock, yet the destructive method
    # must stay un-committed.
    assert plan.board_target == "amlogic-stock"
    assert plan.method != installer.InstallMethod.AMLOGIC_ROOTFS_WINDOW
    assert plan.planner_outcome != "supported"
    # 2026-09 identity honesty: the ambiguous marketing-S21 identity now
    # refuses BEFORE the BM1370 chip-vs-writer guard can be reached — a
    # strictly-earlier, equally fail-closed gate on the same plan. The plan
    # can never commit the BM1368 rootfs-window writer for an S21 Pro unit.
    assert plan.blockers
    assert any("not a control board" in b for b in plan.blockers)


# ---------------------------------------------------------------------------
# SE-F2 — `_validate_amlogic_rootfs_window_route` must reject a BM1368
# package manifest against a BM1370 target model.
# ---------------------------------------------------------------------------


class _Identity:
    def __init__(self, model: str):
        self.model = model


def test_se_f2_validator_rejects_bm1368_package_on_bm1370_target():
    """A BM1368 (`amlogic-s21`) sysupgrade manifest paired with an
    S21 Pro (BM1370) target model must now fail the route validator
    (it passed before because the coarse hint collapsed both to
    's21')."""
    plan = installer.InstallPlan(
        miner=Miner(ip="10.0.0.1", model="Antminer S21 Pro"),
        method=None,
        source_firmware="stock",
    )
    plan.route_id = "stock-amlogic-stock-rootfs_window_lab"
    plan.source_firmware = "stock"
    plan.board_family = "amlogic"
    plan.board_target = "amlogic-stock"
    plan.planner_outcome = "supported"
    plan.identity = _Identity("Antminer S21 Pro")

    package = InstallPackage(
        rootfs=b"\x27\x05\x19\x56" + (b"\x00" * 1024),
        manifest=PackageManifest(
            package_type="sysupgrade",
            board_family="amlogic",
            board_target="amlogic-s21",
            model="Antminer S21",
            target_side_sysupgrade=False,
            toolbox_install_mode="host_driven_rootfs_window_lab",
            toolbox_target_side_sysupgrade=False,
        ),
        manifest_bytes=b"{}",
    )

    err = _validate_amlogic_rootfs_window_route(plan, package)
    assert err is not None
    assert "product family does not match" in err


def test_se_f2_validator_accepts_matching_bm1370_package_on_bm1370_target():
    """Boundary: a BM1370 (`amlogic-s21pro`) manifest on an S21 Pro
    target must still validate (the family hint matches)."""
    plan = installer.InstallPlan(
        miner=Miner(ip="10.0.0.1", model="Antminer S21 Pro"),
        method=None,
        source_firmware="stock",
    )
    plan.route_id = "stock-amlogic-stock-rootfs_window_lab"
    plan.source_firmware = "stock"
    plan.board_family = "amlogic"
    plan.board_target = "amlogic-stock"
    plan.planner_outcome = "supported"
    plan.identity = _Identity("Antminer S21 Pro")

    package = InstallPackage(
        rootfs=b"\x27\x05\x19\x56" + (b"\x00" * 1024),
        manifest=PackageManifest(
            package_type="sysupgrade",
            board_family="amlogic",
            board_target="amlogic-s21pro",
            model="Antminer S21 Pro",
            target_side_sysupgrade=False,
            toolbox_install_mode="host_driven_rootfs_window_lab",
            toolbox_target_side_sysupgrade=False,
        ),
        manifest_bytes=b"{}",
    )

    err = _validate_amlogic_rootfs_window_route(plan, package)
    # Family-hint stage must NOT be the failure (any other gate noise is
    # out of scope here — assert specifically the SE-F2 stage passes).
    if err is not None:
        assert "product family does not match" not in err


def test_se_f2_family_hint_is_bm1370_aware():
    """The validator must now use the BM1370-aware family hint."""
    assert _amlogic_product_family_hint("Antminer S21 Pro") == "s21pro"
    assert _amlogic_product_family_hint("Antminer S21 XP") == "s21xp"
    assert _amlogic_product_family_hint("Antminer S21") == "s21"
    assert _amlogic_product_family_hint("amlogic-s21") == "s21"


# ---------------------------------------------------------------------------
# SE-F7 — the function-top comment must not claim board_target is
# `amlogic-s19j`; the discriminator is source_firmware.
# ---------------------------------------------------------------------------


def test_se_f7_validator_comment_corrected():
    src = inspect.getsource(_validate_amlogic_rootfs_window_route)
    # The corrected comment must affirm amlogic-stock + name
    # source_firmware as the discriminator.
    assert "amlogic-stock" in src
    assert "source_firmware" in src
    # The wrong phrasing ("amlogic-s19j not amlogic-stock") must be gone.
    assert "amlogic-s19j` not `amlogic-stock" not in src
    assert "`amlogic-s19j` not" not in src


# ---------------------------------------------------------------------------
# QA-F006 — explicit planner-level proof named exactly as the QA report
# requested: a fake SSH session reporting an S21 Pro hwid must NOT pick
# a BM1368 fact.
# ---------------------------------------------------------------------------


def test_create_install_plan_amlogic_s21pro_picks_bm1370_route(monkeypatch):
    """QA-F006: a fake SSH session → S21 Pro hwid → the planner must
    surface the BM1370 evidence-gap fact and must NOT select any
    BM1368 (`amlogic-s21` / `amlogic-stock`) fact."""

    async def _ssh_port_open(ip: str, timeout: float = 3.0):
        return True

    async def _connect(ip: str, password: str = ""):
        # hwid carries the S21 Pro signal; canonical layout present too.
        gather = _canonical_stock_amlogic_gather("Antminer S21 Pro")
        gather = gather.replace(
            "MODEL=Antminer S21 Pro",
            "MODEL=Antminer S21 Pro\nHWID=amlogic-s21pro",
        )
        return _FakeRootStockAmlogicSession(gather)

    monkeypatch.setattr(installer, "_check_ssh_port", _ssh_port_open)
    monkeypatch.setattr(installer, "_try_ssh_connect", _connect)

    plan = asyncio.run(
        installer.create_install_plan(
            Miner(ip="192.168.1.150", model="Antminer S21 Pro"),
            package=None,
        )
    )

    assert plan.board_target == "amlogic-s21pro"
    matched = installer._matched_install_support_fact(plan)
    assert matched is not None
    # The matched fact is a BM1370 fact, NEVER a BM1368 one.
    assert matched.board_target == "amlogic-s21pro"
    assert "s21pro" in (matched.product_family or "")
    assert matched.route_id not in (
        "stock-amlogic-stock-rootfs_window_lab",
        "amlogic-s19jpro-stock-rootfs_window_lab",
        "braiinsos-amlogic-s21-runtime",
        "vnish-amlogic-s21-evidence-gap",
    )
    assert plan.planner_outcome != "supported"


# ---------------------------------------------------------------------------
# Completeness-C06 — am2 S19 Pro Zynq persistent-lab route is registered
# (mirroring the S19j Pro one). Registration only — live flash gated.
# ---------------------------------------------------------------------------


def test_phase2k_c06_am2_s19pro_zynq_persistent_lab_route_registered():
    facts = list(installer.iter_install_support_facts())
    by_route = {f.route_id: f for f in facts}

    assert "braiinsos-am2-s19pro-zynq-persistent-lab" in by_route
    new_fact = by_route["braiinsos-am2-s19pro-zynq-persistent-lab"]
    sibling = by_route["braiinsos-am2-s19jpro-zynq-persistent-lab"]

    # Mirror the S19j Pro vendor first-install evidence boundary.
    assert new_fact.source_firmware == sibling.source_firmware == "braiinsos"
    assert new_fact.board_family == sibling.board_family == "am2"
    assert new_fact.board_target == "am2-s19pro"
    assert new_fact.planner_outcome == sibling.planner_outcome == "evidence-gap"
    assert new_fact.install_method == sibling.install_method == ""
    assert new_fact.required_capabilities == sibling.required_capabilities
    assert new_fact.transports == sibling.transports
    assert new_fact.local_inputs == sibling.local_inputs
    assert new_fact.proof_scope == sibling.proof_scope == "exact_target_lab_only"
    # Non-executable posture and exact-target distinction must be explicit.
    assert "No install method is bound" in new_fact.notes
    assert "first-install capsule" in new_fact.notes
    assert "BM1398" in new_fact.notes


def test_phase2k_c06_am2_s19pro_persistent_lab_opt_in_gated(monkeypatch):
    """The new route must NOT win without --accept-am2-persistent-lab --i-have-recovery —
    a S19 Pro plan without the flag stays on the runtime-only fact."""

    s19pro_gather = "\n".join(
        [
            "KERNEL_VER=4.14.0",
            "HOSTNAME=Antminer",
            "ARCH=armv7l",
            "FW_TYPE=braiinsos",
            "FW_VER=22.08",
            "SOC=zynq",
            "MODEL=Antminer S19 Pro",
            "MAC=aa:bb:cc:dd:ee:ff",
            "UIO_COUNT=20",
            "MTD_COUNT=0",
            "HAS_SHA256SUM=yes",
            "TMP_FREE_KB=180000",
            "RAM_MB=1024",
            "HWID=am2-s19pro",
            "GATHER_DONE",
        ]
    ) + "\n"

    async def _ssh_port_open(ip: str, timeout: float = 3.0):
        return True

    async def _connect(ip: str, password: str = ""):
        return _FakeRootStockAmlogicSession(s19pro_gather)

    monkeypatch.setattr(installer, "_check_ssh_port", _ssh_port_open)
    monkeypatch.setattr(installer, "_try_ssh_connect", _connect)

    plan = asyncio.run(
        installer.create_install_plan(
            Miner(ip="192.168.1.129", model="Antminer S19 Pro"),
            package=None,
        )
    )
    # No --accept-am2-persistent-lab --i-have-recovery → persistent-lab route must NOT be
    # the matched fact (the opt-in gate keeps it out).
    matched = installer._matched_install_support_fact(plan)
    if matched is not None:
        assert matched.route_id != "braiinsos-am2-s19pro-zynq-persistent-lab"
