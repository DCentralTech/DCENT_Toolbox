# SPDX-License-Identifier: GPL-3.0-only
"""Original genuine-API regression cases; only private real files are changed."""
from contextlib import contextmanager
import os
from pathlib import Path
import resource
import sys
from tempfile import TemporaryDirectory
import unittest

from dcent_toolbox.core import current_native_release as current
from dcent_toolbox.core import zynq_native_sd_card as seven

PAYLOAD = bytes(range(256)) * 256
CAP = 512 * 1024**2
LOW_AS = 256 * 1024**2
_race = None


def _on_open(event, args):
    # A genuine CPython audit event schedules a real OS change after lstat and
    # before os.open. No product attribute, stat result or file object is replaced.
    global _race
    pending = _race
    if event == "open" and pending is not None and isinstance(args[0], (str, bytes, os.PathLike)) and os.fsdecode(args[0]) == pending["path"]:
        _race = None
        pending["fired"] = True
        pending["action"]()


sys.addaudithook(_on_open)


@contextmanager
def _at_open(path, action):
    global _race
    if _race is not None:
        raise AssertionError("only one private fixture race")
    pending = {"path": str(path), "action": action, "fired": False}
    _race = pending
    try:
        yield pending
    finally:
        _race = None


@contextmanager
def _low_memory():
    previous = resource.getrlimit(resource.RLIMIT_AS)
    if previous[1] != resource.RLIM_INFINITY and previous[1] < LOW_AS:
        raise AssertionError("qualification needs a hard AS allowance of at least256MiB")
    if previous[0] != resource.RLIM_INFINITY and previous[0] < LOW_AS:
        raise AssertionError("test never raises an existing soft AS limit")
    resource.setrlimit(resource.RLIMIT_AS, (LOW_AS, previous[1]))
    try:
        yield
    finally:
        resource.setrlimit(resource.RLIMIT_AS, previous)


class SnapshotActualSizeTests(unittest.TestCase):
    def setUp(self):
        self.temporary = TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.path = self.root / "input.bin"
        self.path.write_bytes(PAYLOAD)

    def test_01_small_snapshot_with_large_cap_under_low_AS(self):
        with _low_memory():
            got = seven._snapshot(self.path, CAP)
        self.assertEqual(got, PAYLOAD)

    def test_02_current_directory_reader_uses_bounded_snapshot_under_low_AS(self):
        root = current.DirectoryRoot(self.root)
        with _low_memory():
            got = root.read("input.bin", CAP)
        self.assertEqual(got, PAYLOAD)

    def test_03_exact_size_limit_accepts_complete_bytes(self):
        self.assertEqual(seven._snapshot(self.path, len(PAYLOAD)), PAYLOAD)

    def test_04_over_limit_file_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "bounded regular file"):
            seven._snapshot(self.path, len(PAYLOAD) - 1)

    def test_05_empty_file_remains_rejected(self):
        self.path.write_bytes(b"")
        with self.assertRaisesRegex(ValueError, "bounded regular file"):
            seven._snapshot(self.path, CAP)

    def test_06_named_symlink_remains_rejected(self):
        alias = self.root / "alias.bin"
        alias.symlink_to(self.path.name)
        with self.assertRaisesRegex(ValueError, "bounded regular file"):
            seven._snapshot(alias, CAP)

    def test_07_hardlinked_file_remains_rejected(self):
        os.link(self.path, self.root / "other-link.bin")
        with self.assertRaisesRegex(ValueError, "bounded regular file"):
            seven._snapshot(self.path, CAP)

    def test_08_real_inode_replacement_before_open_is_rejected(self):
        replacement = self.root / "replacement.bin"
        replacement.write_bytes(PAYLOAD)
        with _at_open(self.path, lambda: replacement.replace(self.path)) as race:
            with self.assertRaisesRegex(ValueError, "changed while opening"):
                seven._snapshot(self.path, CAP)
        self.assertTrue(race["fired"])

    def test_09_real_growth_between_stat_and_open_is_rejected(self):
        def grow():
            with self.path.open("ab") as stream:
                stream.write(b"x")
        with _at_open(self.path, grow) as race:
            with self.assertRaisesRegex(ValueError, "changed while opening"):
                seven._snapshot(self.path, CAP)
        self.assertTrue(race["fired"])

    def test_10_real_symlink_swap_before_open_is_rejected(self):
        self.assertTrue(hasattr(os, "O_NOFOLLOW"), "genuine Linux nofollow profile required")
        other = self.root / "other.bin"
        other.write_bytes(PAYLOAD)
        def replace_with_symlink():
            self.path.unlink()
            self.path.symlink_to(other.name)
        with _at_open(self.path, replace_with_symlink) as race:
            with self.assertRaises(OSError):
                seven._snapshot(self.path, CAP)
        self.assertTrue(race["fired"])


if __name__ == "__main__":
    unittest.main()
