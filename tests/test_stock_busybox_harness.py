# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""The stock-userland harness's own proof: the honest-skip paths (every
gap named, every loader attempt recorded — a fake green is never an
option) and, wherever the held corpus + qemu + a loader make the stock
busybox actually runnable, the happy path executing the REAL device
userland (ADV-S19-04 / ADV-S20-03)."""

from __future__ import annotations

import hashlib
import os
import stat
from pathlib import Path

import pytest

from tests import stock_busybox_harness as harness_module
from tests.stock_busybox_harness import (
    FROZEN_STOCK_APPLETS,
    STOCK_BUSYBOX_SHA256,
    StockBusyboxHarness,
    StockUserlandUnavailable,
    locate_stock_extraction,
    require_stock_userland,
    stock_command_words,
)


@pytest.fixture(autouse=True)
def _fresh_cache():
    StockBusyboxHarness._cache.clear()
    yield
    StockBusyboxHarness._cache.clear()


def _corpus_available() -> bool:
    try:
        locate_stock_extraction()
        return True
    except StockUserlandUnavailable:
        return False


# --- the skip paths: every gap named, nothing silent -------------------------


def test_missing_extraction_diagnosis_names_every_tried_root(monkeypatch, tmp_path):
    monkeypatch.delenv("DCENT_CV_STOCK_EXTRACTION", raising=False)
    monkeypatch.setattr(harness_module, "_walk_repo_root", lambda: None)
    monkeypatch.setattr(
        harness_module, "_main_worktree_root", lambda root: None
    )
    with pytest.raises(StockUserlandUnavailable) as missing:
        locate_stock_extraction()
    diagnosis = missing.value.diagnosis
    assert "held stock extraction is absent" in diagnosis
    assert "gitignored corpus does not ride worktrees" in diagnosis
    assert "DCENT_CV_STOCK_EXTRACTION" in diagnosis  # the escape hatch named
    assert "busybox checked at:" in diagnosis  # and the concrete probes


def test_env_override_candidate_is_reported_when_wrong(monkeypatch, tmp_path):
    monkeypatch.setenv("DCENT_CV_STOCK_EXTRACTION", str(tmp_path))
    # The env candidate is a hint, not a mandate: a wrong value is
    # recorded, then the normal roots resolve (or the gap is named).
    try:
        root = locate_stock_extraction()
        assert root.is_dir()
    except StockUserlandUnavailable as unavailable:
        assert str(tmp_path) in unavailable.diagnosis


def test_missing_qemu_diagnosis_names_the_binary_and_the_fix(monkeypatch):
    if not _corpus_available():
        pytest.skip("held corpus absent — qemu-gap shape tested via locate")
    monkeypatch.setattr(
        harness_module, "_QEMU_CANDIDATES", ("qemu-arm-missing",)
    )
    monkeypatch.setattr(harness_module.shutil, "which", lambda name: None)
    with pytest.raises(StockUserlandUnavailable) as missing:
        StockBusyboxHarness()
    diagnosis = missing.value.diagnosis
    assert "qemu-arm is absent" in diagnosis
    assert "qemu-user" in diagnosis  # the install route is named
    assert "qemu-arm-missing" in diagnosis


def test_no_loader_diagnosis_proves_every_attempt(monkeypatch, tmp_path):
    """The ADV-S20-03 demand: when the busybox cannot run, the skip
    PROVES it — every strategy's argv, rc, captured output and guest
    syscall count. A fake qemu that exits 1 silently reproduces the
    exact failure shape the stock 2014 loader shows on this host."""
    if not _corpus_available():
        pytest.skip("held corpus absent — the loader-pin requires real bytes")
    fake_qemu = tmp_path / "fake-qemu-arm"
    fake_qemu.write_text("#!/bin/sh\nexit 1\n")
    fake_qemu.chmod(0o755)
    monkeypatch.delenv("DCENT_STOCK_ARMHF_LOADER", raising=False)
    with pytest.raises(StockUserlandUnavailable) as unavailable:
        StockBusyboxHarness(qemu=str(fake_qemu))
    diagnosis = unavailable.value.diagnosis
    assert "no loader strategy ran it" in diagnosis
    for label in ("stock-glibc-2.19", "host-cross-armhf"):
        assert f"loader {label}:" in diagnosis, label
    assert "rc=1" in diagnosis
    assert "guest-syscalls=0" in diagnosis
    assert "died before executing a single guest instruction" in diagnosis
    assert "PT_INTERP=/lib/ld-linux-armhf.so.3" in diagnosis


def test_swapped_corpus_fails_the_byte_pin(monkeypatch, tmp_path):
    """A corpus changed under the harness must fail loudly — never a
    quietly different applet set under a passing suite."""
    fake_root = tmp_path / "extraction"
    (fake_root / "bin").mkdir(parents=True)
    (fake_root / "bin" / "busybox").write_bytes(b"\x7fELF" + b"\x01\x01" * 8)
    monkeypatch.setattr(
        harness_module, "locate_stock_extraction", lambda: fake_root
    )
    with pytest.raises(StockUserlandUnavailable) as mismatch:
        StockBusyboxHarness()
    assert "does not match its pin" in mismatch.value.diagnosis
    assert STOCK_BUSYBOX_SHA256 in mismatch.value.diagnosis


def test_require_stock_userland_skips_honestly(monkeypatch):
    def unavailable() -> Path:
        raise StockUserlandUnavailable("named gap")

    monkeypatch.setattr(harness_module, "locate_stock_extraction", unavailable)
    with pytest.raises(pytest.skip.Exception, match="named gap"):
        require_stock_userland()


# --- the portable word-lemma (used by the admission allowlist) ---------------


def test_stock_command_words_sees_inside_substitutions():
    marker = (
        "printf '%s %s' $(head -c 4096 /dev/mmcblk0p2 | wc -c) "
        "$(head -c 4096 /dev/mmcblk0p2 | tr -d '\\0' | wc -c)"
    )
    assert stock_command_words(marker) == [
        "printf", "head", "wc", "head", "tr", "wc",
    ]
    assert stock_command_words("a | b || c && d; e") == list("abcde")
    assert stock_command_words("cat x 2>/dev/null || true") == ["cat", "true"]
    assert stock_command_words("") == []


# --- the happy path: the REAL stock userland executes ------------------------


@pytest.mark.skipif(not _corpus_available(), reason=(
    "held corpus absent — the gitignored extraction does not ride "
    "worktrees; run where the corpus is held"
))
class TestStockUserlandRunnable:
    def _harness(self) -> StockBusyboxHarness:
        return require_stock_userland()

    def test_echo_and_substrate_disclosure(self):
        harness = self._harness()
        result = harness.run_sh("echo stock-userland-token")
        assert result.returncode == 0, result.stderr
        assert result.out == "stock-userland-token"
        assert ("sh", "-c") == (result.argv[-3], result.argv[-2])
        assert harness.loader_label in (
            "operator", "stock-glibc-2.19", "host-cross-armhf",
        )
        # the disclosure names its substrate honestly per strategy
        if harness.loader_label == "stock-glibc-2.19":
            assert "STOCK" in harness.substrate_disclosure
        elif harness.loader_label == "host-cross-armhf":
            assert "HOST cross armhf loader/libc substrate" in (
                harness.substrate_disclosure
            )
        else:
            assert "operator" in harness.substrate_disclosure

    def test_stock_arm_identity_not_a_host_binary(self):
        result = self._harness().run_sh("uname -m")
        assert result.out == "armv7l", (
            f"host binary executed through the guest: {result.stdout!r}"
        )

    def test_marker_pipeline_two_counts(self, tmp_path):
        marker = tmp_path / "mmcblk0p2"
        command = (
            "printf '%s %s' $(head -c 4096 /dev/mmcblk0p2 | wc -c) "
            "$(head -c 4096 /dev/mmcblk0p2 | tr -d '\\0' | wc -c)"
        )
        for content, expected in (
            (b"\x00" * 4096, "4096 0"),
            (b"\x00" * 4094 + b"\x01\x02", "4096 2"),
        ):
            marker.write_bytes(content)
            result = self._harness().run_sh(
                command.replace("/dev/mmcblk0p2", str(marker))
            )
            assert result.out == expected, result.stdout

    def test_live_inventory_equals_the_frozen_pin(self):
        inventory = self._harness().applet_inventory()
        assert inventory == FROZEN_STOCK_APPLETS
        assert len(inventory) == 140

    def test_sysroot_restores_the_flattened_away_shapes(self):
        harness = self._harness()
        bin_dir = harness.sysroot / "bin"
        busybox = bin_dir / "busybox"
        # exec bit restored (the extraction carries mode 600)
        assert stat.S_IMODE(busybox.stat().st_mode) & 0o111
        # the applet symlink farm the device /bin ships
        for applet in ("sh", "head", "tr", "wc", "printf", "sha256sum"):
            link = bin_dir / applet
            assert link.is_symlink(), applet
            assert link.resolve() == busybox.resolve()
        # the real non-busybox /bin files, exec-able
        parted = bin_dir / "parted"
        assert parted.is_file()
        assert parted.stat().st_size == (
            harness.extraction / "bin" / "parted"
        ).stat().st_size
        # the loader alias exists for guest-exec interp resolution
        assert (harness.sysroot / "lib" / "ld-linux-armhf.so.3").is_file()

    def test_the_extraction_is_never_written(self):
        harness = self._harness()
        corpus_busybox = harness.extraction / "bin" / "busybox"
        digest = hashlib.sha256(corpus_busybox.read_bytes()).hexdigest()
        assert digest == STOCK_BUSYBOX_SHA256  # unchanged by assembly
        # the sysroot lives outside the corpus and holds the copies
        assert harness.sysroot not in harness.extraction.parents
        assert harness.sysroot.is_dir()
        # and the corpus busybox never gained an exec bit (no chmod there)
        mode = stat.S_IMODE(corpus_busybox.stat().st_mode)
        assert not mode & 0o111, "the corpus was written — forbidden"
