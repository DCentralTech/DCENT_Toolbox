# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Model-specific stock/third-party revert transaction (drive / observe /
restore) for the I05 restore-and-boot-verification lane.

This module closes the ``braiins_revert.execute_revert_to_stock``
``NotImplementedError`` placeholder (findings.md row "Revert placeholders"):
the revert body is a REAL transaction — observe identity/layout, capture
factory bytes, restore the family's exact windows, flip the boot environment
EXCLUSIVELY through an ``fw_setenv``-semantics seam, verify by independent
readback, and only then report progress up the proof ladder. It runs against a
transport adapter (:class:`StockRevertAdapter`); the production implementation
is ``stock_revert_ssh.ParamikoStockRevertAdapter``. Offline claims use the
pure-Python flash/env model in ``tests/revert_bootenv_model.py`` and
``tests/revert_flash_model.py`` with fault injection at every interruption
point (power loss, transport drop mid-write, partial env flip, verification
mismatch).

LOAD-BEARING RULES BAKED IN (do not regress):

* **Env maps are fw_setenv-only.** The executor never raw-writes an
  environment partition (no ``dd``/``nandwrite``/``flash_erase`` route exists
  in this module at all). This pins the am2 weak-ECC mtd4 rule
   and the 2026-06-30 S17
  revert rule (flip via fw_setenv --script, then verify the post-flip values
  before success). The adapter seam is the only env mutation path.
* **Per-family windows are never relabeled.** The Classic Amlogic 7-MTD map
  (mtd5 ``config`` 5 MiB / mtd6 ``nvdata`` 185 MiB, held capture
  research/extractions/s19k/live-probe-78-2026-04-29/00-system/
  stock_s19jpro_post_luxos_uninstall.txt`` + evidence/r10/classic-storage-
  source-v1.json) is NOT the S19k 6-MTD map (mtd5 ``system`` 0x09900000,
  ``core/s19k_aml_first_install.S19K_AML_GEOMETRY``), and neither is the
  AM335x BB 12-MTD map (mtd11 nvdata 96 MiB + mtd5 bootenv,
  ``core/am3_bb_nand_transaction.SIZES``). The family is resolved from the
  OBSERVED /proc/mtd rows against these pinned tuples — never from a model
  string — and any mismatch refuses before the first mutation.
* **Factory bytes are preserved.** Every partition is captured (sparse)
  before the first mutation; preserved partitions are re-verified byte-exact
  after the restore; any verification mismatch stops the transaction and
  drives the restore path instead of continuing toward commit.
* **Fail-closed identity.** Wrong-image digests, mixed identity (backup from
  a different unit), unknown/repartitioned layouts and host-key changes
  without a recorded reboot boundary are all refusals, and every refusal
  happens BEFORE the first mutation.
* **No reboot is performed.** Final transaction state is
  ``stock_restored_boot_pending``; only an operator reboot plus a fresh
  fingerprint observation via :func:`confirm_stock_boot` reaches
  ``rollback_committed`` vocabulary. A reboot is never accepted-share or
  mining proof.

Schema: ``dcent-toolbox.stock-revert-transaction/v1``.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping, Protocol, runtime_checkable
import uuid
import zlib

# Proof-ladder states produced by this module (local_artifact_only /
# dry_run_ready / confirmation_required are shared with braiins_revert.py).
PROOF_PREPARED = "revert_prepared"
PROOF_WRITE_VERIFIED = "stock_windows_write_verified"
PROOF_BOOT_PENDING = "stock_restored_boot_pending"
PROOF_ROLLBACK_COMMITTED = "rollback_committed_observed"
PROOF_RESTORED_AFTER_FAULT = "restored_factory_state_after_fault"
PROOF_RECOVERY_REQUIRED = "recovery_required"
PROOF_REFUSED_BEFORE_WRITE = "refused_before_write"

SOURCE_SCHEMA = "dcent-toolbox.stock-revert-source/v1"
TRANSACTION_SCHEMA = "dcent-toolbox.stock-revert-transaction/v1"

MAX_EVENTS = 128

_ERASE = 0x20000


class RevertTransactionError(ValueError):
    """Any fail-closed refusal or transaction-contract violation."""


class PowerLossInterrupt(BaseException):
    """Re-raised transport power-loss signal.

    Modeled as BaseException (like the am3_bb_nand_transaction fault
    fixtures) so a power cut cannot run an in-process exception rollback
    handler: recovery happens on a fresh :func:`resume_revert` entry against
    the durable journal, never by optimistically continuing.
    """


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _json(data: object) -> bytes:
    return (json.dumps(data, sort_keys=True, separators=(",", ":")) + "\n").encode()


# --------------------------------------------------------------------------
# Sparse images (erased blocks are implicit 0xFF and never materialized)
# --------------------------------------------------------------------------


@dataclass
class SparseImage:
    """A partition-sized image stored as explicit blocks; missing = 0xFF.

    Block-equality with erased elision is exact byte-equality given the
    model/media invariant that an erased block reads as all-0xFF.
    """

    size: int
    erase_block: int
    blocks: dict[int, bytes]

    def __post_init__(self) -> None:
        if self.erase_block <= 0 or self.size <= 0 or self.size % self.erase_block:
            raise RevertTransactionError("sparse image size must be positive erase-block multiple")
        if self.erase_block not in (0x20000, 0x10000):
            raise RevertTransactionError("unexpected sparse erase-block size")
        for index, data in self.blocks.items():
            if not isinstance(data, bytes) or len(data) != self.erase_block:
                raise RevertTransactionError("sparse block length differs")
            if data == b"\xff" * self.erase_block:
                raise RevertTransactionError("all-0xFF blocks must stay implicit (erased)")
            if not 0 <= index < self.size // self.erase_block:
                raise RevertTransactionError("sparse block index out of partition")

    @classmethod
    def from_bytes(cls, data: bytes, *, erase_block: int = _ERASE) -> "SparseImage":
        if len(data) % erase_block:
            raise RevertTransactionError("image is not erase-block aligned")
        blocks: dict[int, bytes] = {}
        erased = b"\xff" * erase_block
        for index in range(len(data) // erase_block):
            block = data[index * erase_block:(index + 1) * erase_block]
            if block != erased:
                blocks[index] = block
        return cls(size=len(data), erase_block=erase_block, blocks=blocks)

    def read(self) -> bytes:
        erased = b"\xff" * self.erase_block
        return b"".join(
            self.blocks.get(index, erased) for index in range(self.size // self.erase_block)
        )

    def logical_sha256(self) -> str:
        digest = hashlib.sha256()
        erased = b"\xff" * self.erase_block
        for index in range(self.size // self.erase_block):
            digest.update(self.blocks.get(index, erased))
        return digest.hexdigest()

    def equals(self, other: "SparseImage") -> bool:
        return (self.size == other.size and self.erase_block == other.erase_block
                and self.blocks == other.blocks)

    # --- durable sparse on-disk form (index + one file per written block) --

    def store(self, directory: Path) -> None:
        directory.mkdir(mode=0o700)
        index = {"schema": "sparse-image/v1", "size": self.size,
                 "erase_block": self.erase_block, "sha256": self.logical_sha256(),
                 "blocks": sorted(self.blocks)}
        _create(directory / "index.json", _json(index))
        for index_number, data in sorted(self.blocks.items()):
            _create(directory / f"b{index_number:08d}.bin", data)

    @classmethod
    def load(cls, directory: Path) -> "SparseImage":
        index = json.loads(_read_file(directory / "index.json", 1 << 20).decode())
        if index.get("schema") != "sparse-image/v1":
            raise RevertTransactionError("sparse image index schema differs")
        blocks: dict[int, bytes] = {}
        for index_number in index["blocks"]:
            blocks[int(index_number)] = _read_file(directory / f"b{index_number:08d}.bin",
                                                   4 << 20)
        image = cls(size=int(index["size"]), erase_block=int(index["erase_block"]),
                    blocks=blocks)
        if image.logical_sha256() != index["sha256"]:
            raise RevertTransactionError("retained sparse image digest differs")
        return image


# --------------------------------------------------------------------------
# Pinned per-family layouts (never relabel)
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class MtdRow:
    name: str  # empty string = size-pinned only, name not asserted
    size: int


@dataclass(frozen=True)
class RevertFamilyLayout:
    key: str
    board_targets: frozenset
    rows: tuple
    windows: tuple  # ((part_index, expected_name), ...) rewritten by the revert
    env_row_index: int | None  # row that IS the env partition (raw writes refused)
    env_style: str
    env_note: str
    pinned_names: frozenset  # row indices whose name is evidence-pinned
    evidence: str

    def matches_rows(self, observed: tuple) -> bool:
        """Mechanical layout match: row count, every size, pinned names.

        Unpinned names are recorded but not asserted. Any mismatch refuses.
        """
        if len(observed) != len(self.rows):
            return False
        for index, (expected, actual) in enumerate(zip(self.rows, observed)):
            name, size = actual
            if size != expected.size:
                return False
            if index in self.pinned_names and name != expected.name:
                return False
        return True


def _classic_rows() -> tuple:
    # Held capture stock_s19jpro_post_luxos_uninstall.txt (comparative S19j
    # Pro AML stock evidence; live units must match mechanically or refuse):
    #   mtd0 00200000 bootloader | mtd1 00800000 tpl | mtd2 00200000 misc
    #   mtd3 01000000 recovery | mtd4 02000000 boot | mtd5 00500000 config
    #   mtd6 0b900000 nvdata ; erase 0x20000
    return (
        MtdRow("bootloader", 0x00200000), MtdRow("tpl", 0x00800000),
        MtdRow("misc", 0x00200000), MtdRow("recovery", 0x01000000),
        MtdRow("boot", 0x02000000), MtdRow("config", 0x00500000),
        MtdRow("nvdata", 0x0B900000),
    )


def _s19k_rows() -> tuple:
    from dcent_toolbox.core.s19k_aml_first_install import S19K_AML_GEOMETRY
    names = S19K_AML_GEOMETRY.proc_mtd_names
    sizes = S19K_AML_GEOMETRY.proc_mtd_sizes
    return tuple(MtdRow(name, size) for name, size in zip(names, sizes))


def _bb_rows() -> tuple:
    from dcent_toolbox.core.am3_bb_nand_transaction import SIZES
    # Names pinned only where the held dtb/boot-chain decode pins them
    # (am3_bb_nand_first_install layout expectation: mtd4 u-boot, mtd5
    # bootenv, mtd7 kernel, mtd8 root/factory-recovery, mtd11 nvdata).
    pinned = {4: "u-boot", 5: "bootenv", 7: "kernel", 8: "root", 11: "nvdata"}
    return tuple(MtdRow(pinned.get(index, ""), size)
                 for index, size in enumerate(SIZES))


CLASSIC_AML_7MTD = RevertFamilyLayout(
    key="classic-aml-7mtd",
    board_targets=frozenset({"am3-s19jpro-aml", "am3-s19jpro", "am3-s19jproplus"}),
    rows=_classic_rows(),
    windows=((5, "config"), (6, "nvdata")),
    env_row_index=None,
    env_style="fw_setenv_external",
    env_note=(
        "Amlogic environment device lives outside the seven MTD rows; this "
        "executor mutates it only through the adapter fw_setenv seam and "
        "never infers a raw offset."
    ),
    pinned_names=frozenset(range(7)),
    evidence=(
        "research/extractions/s19k/live-probe-78-2026-04-29/00-system/"
        "stock_s19jpro_post_luxos_uninstall.txt (held comparative capture) + "
        "internal development notes"
        "classic-storage-source-v1.json admitted_tuple (mtd6 nvdata "
        "193986560 bytes, erase 131072, volume nvdada_log). Unmatched units "
        "refuse."
    ),
)

S19K_AML_6MTD = RevertFamilyLayout(
    key="s19k-aml-6mtd",
    board_targets=frozenset({"am3-s19k"}),
    rows=_s19k_rows(),
    windows=((5, "system"),),
    env_row_index=None,
    env_style="fw_setenv_external",
    env_note=(
        "/dev/nand_env 64 KiB U-Boot 2015.01 environment (S19K_AML_GEOMETRY); "
        "mutated only through the adapter fw_setenv seam — never raw dd on "
        "the env device."
    ),
    pinned_names=frozenset(range(6)),
    evidence=(
        "core/s19k_aml_first_install.S19K_AML_GEOMETRY (live lab unit /proc/mtd "
        "six-row map; mtd5 system 0x09900000 @0x06700000, size-sum trap "
        "refused)."
    ),
)

AM3_BB_12MTD = RevertFamilyLayout(
    key="am3-bb-12mtd",
    board_targets=frozenset({"am3-bb-s19jpro"}),
    rows=_bb_rows(),
    windows=((11, "nvdata"),),
    env_row_index=5,
    env_style="fw_setenv_single_crc",
    env_note=(
        "mtd5 is the 128 KiB CRC'd BB bootenv. THIS executor mutates it only "
        "through the adapter fw_setenv seam; the BB install lane's separate "
        "transaction contract (core/am3_bb_nand_transaction) owns its own "
        "helper-mediated mtd5 replace path and is not reused here."
    ),
    pinned_names=frozenset({4, 5, 7, 8, 11}),
    evidence=(
        "core/am3_bb_nand_transaction.SIZES (12-partition BBCtrl NAND from "
        "the held sd2nand-BBCtrl stock dtb fixed-partitions decode) + "
        "core/am3_bb_nand_first_install layout expectation."
    ),
)

AM1_S9_10MTD = RevertFamilyLayout(
    key="am1-s9-original-stock", board_targets=frozenset({"am1-s9"}),
    rows=tuple(MtdRow(name, size) for name, size in (
        ("boot", 0x80000), ("uboot", 0x280000), ("fpga1", 0x200000),
        ("fpga2", 0x200000), ("uboot_env", 0x80000), ("miner_cfg", 0x80000),
        ("recovery", 0x1600000), ("firmware1", 0x5F00000),
        ("firmware2", 0x5F00000), ("factory", 0x2400000))),
    windows=((0, "boot"), (1, "uboot"), (2, "fpga1"), (3, "fpga2"),
             (6, "recovery"), (7, "firmware1"), (8, "firmware2"), (9, "factory")),
    env_row_index=4, env_style="fw_setenv_s9_stock_single",
    env_note="mtd4 weak-ECC physical environment is fw_setenv-only; original stock CRC/header is retained and checked separately. mtd5 unit configuration is preserved.",
    pinned_names=frozenset(range(10)),
    evidence="Held S9 DTB c500204a…fea7 /chosen bootargs supplies the ten exact current rows; stock DTB 3db62e20…8b956 supplies the original three physical ranges. Detached recovery execution only; no inactive-slot inference.",
)

def _am2_rows():
    from dcent_toolbox.core.am2_first_install_executor import EXPECTED_PARTITIONS
    return tuple(MtdRow(name, size) for name, size in EXPECTED_PARTITIONS)


AM2_DUAL_UBI = RevertFamilyLayout(
    key="am2-dual-ubi-10mtd",
    board_targets=frozenset({"am2-s17", "am2-s17p", "am2-s17pro", "am2-s17pro-zynq",
        "am2-s17plus", "am2-t17", "am2-t17plus", "am2-s19pro", "am2-s19pro-zynq",
        "am2-s19j", "am2-s19jpro", "am2-s19jpro-zynq"}),
    rows=_am2_rows(), windows=((7, "firmware1"), (8, "firmware2")),
    env_row_index=4, env_style="fw_setenv_redundant",
    env_note="Both saved pre-install firmware windows are restored in detached recovery; observed firmware/ubi.mtd selects no arbitrary inactive-slot substitute. mtd4 uses existing exact redundant fw_setenv configuration only.",
    pinned_names=frozenset(range(10)),
    evidence="core/am2_first_install_executor.EXPECTED_PARTITIONS and validate_fw_env_config; this restores a same-layout captured pre-install source. Original stock8 uses core/am2_stock_restore instead.",
)


FAMILY_LAYOUTS = (CLASSIC_AML_7MTD, S19K_AML_6MTD, AM3_BB_12MTD, AM1_S9_10MTD, AM2_DUAL_UBI)


def resolve_family(observed_rows: tuple) -> RevertFamilyLayout:
    """Resolve the family from OBSERVED /proc/mtd rows only — never a label.

    Zero or multiple matches refuse: a repartitioned third-party layout
    (e.g. an am1-style UBI repartition) is not a stock revert input on these
    families and must not be relabeled onto a pinned tuple.
    """
    matches = [family for family in FAMILY_LAYOUTS if family.matches_rows(observed_rows)]
    if not matches:
        raise RevertTransactionError(
            "observed /proc/mtd rows match no pinned stock family layout "
            f"({len(observed_rows)} rows); refusing before any mutation"
        )
    if len(matches) > 1:
        raise RevertTransactionError("observed layout matches multiple family layouts")
    return matches[0]


# --------------------------------------------------------------------------
# Restore source (the install-time saved backup; never fabricated here)
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class StockRestoreSource:
    """Saved stock state captured at install time, digested as one manifest.

    The revert restores EXACTLY these bytes. A source whose manifest digest
    does not recompute, whose family/unit differs from the observed unit, or
    whose images do not cover exactly the family windows is a wrong-image /
    mixed-identity refusal BEFORE the first mutation.
    """

    family_key: str
    unit: Mapping  # board_target/model/compatible/mac/serial
    images: Mapping[int, SparseImage]  # part index -> factory bytes
    stock_env: tuple  # ((key, value), ...) absolute fw_setenv entries
    expected_stock_fingerprint: str
    manifest_sha256: str
    original_environment: bytes | None = None

    def manifest(self) -> dict:
        result = {
            "schema": SOURCE_SCHEMA,
            "family_key": self.family_key,
            "unit": dict(self.unit),
            "image_sha256": {str(part): image.logical_sha256()
                             for part, image in sorted(self.images.items())},
            "image_sizes": {str(part): image.size
                            for part, image in sorted(self.images.items())},
            "stock_env": [list(entry) for entry in self.stock_env],
            "expected_stock_fingerprint": self.expected_stock_fingerprint,
        }
        if self.original_environment is not None:
            result["original_environment_hex"] = self.original_environment.hex()
        return result

    def verified(self) -> "StockRestoreSource":
        if _sha(_json(self.manifest())) != self.manifest_sha256:
            raise RevertTransactionError(
                "restore source manifest digest differs: wrong-image refusal"
            )
        return self


def build_stock_restore_source(*, family_key: str, unit: Mapping,
                               images: Mapping[int, SparseImage],
                               stock_env: tuple, expected_stock_fingerprint: str,
                               original_environment: bytes | None = None
                               ) -> StockRestoreSource:
    source = StockRestoreSource(
        family_key=family_key, unit=dict(unit), images=dict(images),
        stock_env=tuple(stock_env),
        expected_stock_fingerprint=expected_stock_fingerprint,
        manifest_sha256="",
        original_environment=original_environment,
    )
    return StockRestoreSource(
        family_key=source.family_key, unit=source.unit, images=source.images,
        stock_env=source.stock_env,
        expected_stock_fingerprint=source.expected_stock_fingerprint,
        manifest_sha256=_sha(_json(source.manifest())),
        original_environment=original_environment,
    )


def save_stock_restore_source(source: StockRestoreSource, directory: Path) -> Path:
    """Publish install-time stock bytes using the existing source/v1 schema.

    This is a host backup, not a signed distributable vendor image. Its unit
    identity must be matched again by the target before any restore write.
    """
    source.verified()
    families = [item for item in FAMILY_LAYOUTS if item.key == source.family_key]
    if len(families) != 1 or set(source.images) != {part for part, _ in families[0].windows}:
        raise RevertTransactionError("source does not cover one exact family")
    directory = Path(directory)
    directory.mkdir(mode=0o700)
    for part, image in source.images.items():
        image.store(directory / f"mtd{part}")
    _create(directory / "source.json", _json(source.manifest()))
    _create(directory / "source.sha256", (source.manifest_sha256 + "\n").encode())
    load_stock_restore_source(directory)
    return directory


def load_stock_restore_source(directory: Path) -> StockRestoreSource:
    directory = Path(directory)
    manifest = json.loads(_read_file(directory / "source.json", 1 << 20))
    expected = _read_file(directory / "source.sha256", 65).decode().strip()
    fields = {"schema", "family_key", "unit", "image_sha256", "image_sizes",
              "stock_env", "expected_stock_fingerprint"}
    if (set(manifest) not in (fields, fields | {"original_environment_hex"}) or manifest["schema"] != SOURCE_SCHEMA
            or not re.fullmatch(r"[0-9a-f]{64}", expected)
            or _sha(_json(manifest)) != expected):
        raise RevertTransactionError("saved stock source manifest differs")
    families = [item for item in FAMILY_LAYOUTS if item.key == manifest["family_key"]]
    if len(families) != 1:
        raise RevertTransactionError("saved stock source family is unknown")
    parts = {str(part) for part, _ in families[0].windows}
    if set(manifest["image_sha256"]) != parts or set(manifest["image_sizes"]) != parts:
        raise RevertTransactionError("saved stock source windows differ")
    images = {int(part): SparseImage.load(directory / f"mtd{part}") for part in parts}
    source = StockRestoreSource(
        manifest["family_key"], manifest["unit"], images,
        tuple(tuple(entry) for entry in manifest["stock_env"]),
        manifest["expected_stock_fingerprint"], expected,
        bytes.fromhex(manifest["original_environment_hex"]) if "original_environment_hex" in manifest else None,
    ).verified()
    if source.manifest() != manifest:
        raise RevertTransactionError("saved stock bytes differ from source manifest")
    if source.family_key == AM1_S9_10MTD.key:
        from dcent_toolbox.core.s9_stock_restore import validate_s9_stock_source
        validate_s9_stock_source(source)
    return source


def capture_stock_restore_source(adapter: "StockRevertAdapter") -> StockRestoreSource:
    """Read exact stock windows/env/unit from the installer's pinned session.

    Caller owns cutoff/quiescence and its separate full-NAND install backup.
    This reader grants no writes and refuses a changed boot, env, layout or
    unit during capture. The production adapter independently hashes each raw
    partition a second time before accepting its captured bytes.
    """
    rows = adapter.proc_mtd_rows()
    family = resolve_family(rows)
    if family.key == AM1_S9_10MTD.key:
        raise RevertTransactionError("S9 requires its original three-partition stock backup; current Braiins slots are not stock source")
    unit = _identity_gate(None, adapter, None, family)
    environment = adapter.fw_printenv()
    boot_id = adapter.observed_boot_id()
    fingerprint = adapter.observe_running_firmware()
    if not boot_id or not fingerprint:
        raise RevertTransactionError("stock capture requires boot and firmware identity")
    images = {part: adapter.capture(part) for part, _ in family.windows}
    if (adapter.proc_mtd_rows() != rows or adapter.fw_printenv() != environment
            or adapter.observed_boot_id() != boot_id
            or adapter.observe_running_firmware() != fingerprint):
        raise RevertTransactionError("stock state changed during capture")
    _identity_gate(unit, adapter, None, family)
    return build_stock_restore_source(family_key=family.key, unit=unit, images=images,
        stock_env=tuple(environment.items()), expected_stock_fingerprint=fingerprint)


# --------------------------------------------------------------------------
# Transport adapter seam
# --------------------------------------------------------------------------


@runtime_checkable
class StockRevertAdapter(Protocol):
    """The on-miner transport the executor drives (SSH/recovery or model).

    The production SSH adapter and tests/revert_flash_model.py implement this
    same protocol. Environment entries with None delete a key via fw_setenv.
    """

    def identity(self) -> dict: ...  # board_target/model/compatible/mac/serial

    def proc_mtd_rows(self) -> tuple: ...  # ((name, size), ...)

    def capture(self, part: int) -> SparseImage: ...

    def replace_window(self, part: int, image: SparseImage) -> None: ...

    def fw_printenv(self) -> dict: ...

    def fw_setenv_script(self, entries) -> dict: ...

    def observe_running_firmware(self) -> str: ...

    def observed_boot_id(self) -> str: ...

    def validate_write_plan(self, parts: tuple, *, environment_started: bool = False) -> None: ...

    def bind_transaction(self, workspace: Path) -> None: ...

    def observed_host_key(self) -> str: ...


# --------------------------------------------------------------------------
# Durable journal + workspace (power-loss safe publication)
# --------------------------------------------------------------------------


def _read_file(path: Path, maximum: int) -> bytes:
    path = Path(path)
    before = path.lstat()
    if (not stat.S_ISREG(before.st_mode) or getattr(before, "st_file_attributes", 0) & 0x400
            or not 0 < before.st_size <= maximum):
        raise RevertTransactionError(f"regular file required: {path.name}")
    with path.open("rb") as handle:
        opened = os.fstat(handle.fileno())
        data = handle.read(maximum + 1)
        after = os.fstat(handle.fileno())
    identity = lambda value: (value.st_dev, value.st_ino, value.st_size, value.st_mtime_ns)
    if (len(data) != before.st_size
            or not identity(before) == identity(opened) == identity(after) == identity(path.lstat())):
        raise RevertTransactionError(f"file out of bounds: {path.name}")
    return data


def _sync_directory(path: Path) -> None:
    if os.name == "posix":
        descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)


def _create(path: Path, data: bytes) -> None:
    """Publish via hard link: a power cut can strand a temp file but never
    expose a partial record, and never replaces an existing claim."""
    temporary = path.parent / (".pending-" + str(uuid.uuid4()))
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                         | getattr(os, "O_BINARY", 0), 0o600)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.link(temporary, path)
        _sync_directory(path.parent)
    finally:
        temporary.unlink(missing_ok=True)


class Journal:
    """Hash-chained event log; readers validate the full chain."""

    def __init__(self, directory: Path):
        self.directory = directory

    def history(self) -> list:
        events, previous = [], "0" * 64
        for number, path in enumerate(sorted(self.directory.glob("event-*.json"))):
            if path.name != f"event-{number:06d}.json":
                raise RevertTransactionError("transaction journal sequence differs")
            raw = _read_file(path, 1 << 20)
            item = json.loads(raw)
            if (not isinstance(item, dict) or item.get("previous_sha256") != previous):
                raise RevertTransactionError("transaction journal chain differs")
            previous = _sha(raw)
            events.append(item)
        return events

    def states(self) -> list:
        return [event["state"] for event in self.history()]

    def append(self, state: str, detail: dict | None = None) -> None:
        history = self.history()
        if len(history) >= MAX_EVENTS:
            raise RevertTransactionError("bounded transaction journal exhausted")
        previous = (_sha(_read_file(self.directory / f"event-{len(history) - 1:06d}.json",
                                    1 << 20))
                    if history else "0" * 64)
        _create(self.directory / f"event-{len(history):06d}.json",
                _json({"state": state, "previous_sha256": previous,
                       "detail": detail or {}}))


def _load_prepared(workspace: Path) -> dict:
    prepared = json.loads(_read_file(workspace / "prepared.json", 1 << 20).decode())
    if prepared.get("schema") != TRANSACTION_SCHEMA:
        raise RevertTransactionError("prepared transaction schema differs")
    required = {"schema", "family_key", "rows", "identity", "source_manifest_sha256",
                "windows", "before", "stock_env", "env_before", "host_key",
                "expected_stock_fingerprint", "boot_id_before", "source_manifest"}
    if set(prepared) != required:
        raise RevertTransactionError("prepared transaction fields differ")
    source_manifest = prepared["source_manifest"]
    if (_sha(_json(source_manifest)) != prepared["source_manifest_sha256"]
            or source_manifest["stock_env"] != prepared["stock_env"]
            or source_manifest["image_sha256"] != prepared["windows"]
            or source_manifest["expected_stock_fingerprint"] != prepared["expected_stock_fingerprint"]):
        raise RevertTransactionError("prepared source fields differ from retained source identity")
    family = resolve_family(tuple(tuple(row) for row in prepared["rows"]))
    if (prepared["family_key"] != family.key or source_manifest["family_key"] != family.key
            or set(prepared["windows"]) != {str(part) for part, _ in family.windows}
            or set(prepared["before"]) != {str(part) for part in range(len(family.rows))}):
        raise RevertTransactionError("prepared full backup or exact family differs")
    history = Journal(workspace).history()
    if (not history or history[0]["state"] != "prepared"
            or history[0]["detail"].get("prepared_sha256") != _sha(_json(prepared))):
        raise RevertTransactionError("prepared transaction differs from its journal binding")
    images = {}
    for part in prepared["before"]:
        before = SparseImage.load(workspace / "before" / f"mtd{part}")
        if (before.size != family.rows[int(part)].size
                or before.logical_sha256() != prepared["before"][part]):
            raise RevertTransactionError(f"retained before-image changed: mtd{part}")
    for part in prepared["windows"]:
        image = SparseImage.load(workspace / "source" / f"mtd{part}")
        if image.size != family.rows[int(part)].size or image.logical_sha256() != prepared["windows"][str(part)]:
            raise RevertTransactionError(f"retained source image changed: mtd{part}")
        images[int(part)] = image
    if family.key == AM1_S9_10MTD.key:
        from dcent_toolbox.core.s9_stock_restore import validate_s9_stock_source
        source = build_stock_restore_source(family_key=family.key, unit=source_manifest["unit"],
            images=images, stock_env=tuple(tuple(entry) for entry in prepared["stock_env"]),
            expected_stock_fingerprint=prepared["expected_stock_fingerprint"],
            original_environment=bytes.fromhex(source_manifest["original_environment_hex"]))
        validate_s9_stock_source(source)
    return prepared


# --------------------------------------------------------------------------
# Phase 1: prepare (READ-ONLY observe + capture; zero mutations)
# --------------------------------------------------------------------------


def _identity_gate(prepared_identity: Mapping | None, adapter: StockRevertAdapter,
                   source: StockRestoreSource | None, family: RevertFamilyLayout) -> dict:
    observed = adapter.identity()
    def same_board(left):
        if family.key == AM1_S9_10MTD.key:
            from dcent_toolbox.core.s9_stock_restore import s9_boot_identity_matches
            return (s9_boot_identity_matches(dict(left)) and s9_boot_identity_matches(observed)
                    and left.get("mac") == observed.get("mac"))
        return all(left.get(key) == observed.get(key)
                   for key in ("board_target", "model", "compatible", "mac"))
    for field in ("board_target", "model", "compatible", "mac"):
        if field not in observed or not observed[field]:
            raise RevertTransactionError(f"adapter identity missing field: {field}")
    if observed["board_target"] not in family.board_targets:
        raise RevertTransactionError(
            f"board_target {observed['board_target']!r} is not family "
            f"{family.key}; refusing before any mutation"
        )
    if source is not None:
        if source.unit.get("mac") != observed["mac"]:
            raise RevertTransactionError(
                "restore source MAC differs from observed unit: mixed-identity "
                "refusal before any mutation"
            )
        if not same_board(source.unit):
            raise RevertTransactionError(
                "restore source board identity differs from observed unit"
            )
    if prepared_identity is not None and not same_board(prepared_identity):
        raise RevertTransactionError("unit identity differs from prepared transaction")
    return observed


def prepare_revert(adapter: StockRevertAdapter, source: StockRestoreSource,
                   workspace: Path) -> dict:
    """Read-only preparation: observe, gate, capture factory bytes, stage.

    Contacts the adapter for reads ONLY. No partition is mutated, the env is
    not touched, and every gate fires before any mutation could ever happen.
    """
    source = source.verified()
    rows = adapter.proc_mtd_rows()
    family = resolve_family(rows)
    if family.key == AM1_S9_10MTD.key:
        from dcent_toolbox.core.s9_stock_restore import validate_s9_stock_source
        validate_s9_stock_source(source)
    if family.key != source.family_key:
        raise RevertTransactionError(
            f"source family {source.family_key} differs from observed family "
            f"{family.key}: never relabel layouts"
        )
    observed = _identity_gate(None, adapter, source, family)
    env_before = dict(adapter.fw_printenv())
    boot_id_before = adapter.observed_boot_id()
    host_key = adapter.observed_host_key()
    firmware_before = adapter.observe_running_firmware()
    if not boot_id_before or not firmware_before:
        raise RevertTransactionError("complete pre-restore boot observation required")
    if set(source.images) != {part for part, _name in family.windows}:
        raise RevertTransactionError(
            "restore source must cover exactly the family revert windows"
        )
    for part, name in family.windows:
        image = source.images[part]
        expected_size = rows[part][1]
        if image.size != expected_size:
            raise RevertTransactionError(
                f"window mtd{part} image size {image.size} differs from layout "
                f"size {expected_size}"
            )
        if name and rows[part][0] != name:
            raise RevertTransactionError(f"window mtd{part} name differs from layout")
    stock_env = tuple(source.stock_env)
    if (not stock_env or len({key for key, _ in stock_env}) != len(stock_env)
            or any(not isinstance(key, str) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]*", key)
                   or not isinstance(value, str) or any(char in value for char in "\x00\r\n")
                   for key, value in stock_env)):
        raise RevertTransactionError("stock env entries must be absolute key=value")

    workspace.mkdir(mode=0o700, parents=True)
    (workspace / "before").mkdir(mode=0o700)
    (workspace / "source").mkdir(mode=0o700)
    journal = Journal(workspace)
    if journal.history():
        raise RevertTransactionError("workspace already holds a transaction journal")

    before = {}
    for part in range(len(rows)):
        image = adapter.capture(part)
        if image.size != rows[part][1]:
            raise RevertTransactionError(f"captured mtd{part} geometry differs")
        image.store(workspace / "before" / f"mtd{part}")
        before[str(part)] = image.logical_sha256()
    windows = {}
    for part, _name in family.windows:
        source.images[part].store(workspace / "source" / f"mtd{part}")
        windows[str(part)] = source.images[part].logical_sha256()

    _identity_gate(observed, adapter, source, family)
    if (adapter.proc_mtd_rows() != rows or adapter.observed_boot_id() != boot_id_before
            or adapter.observed_host_key() != host_key or adapter.fw_printenv() != env_before
            or adapter.observe_running_firmware() != firmware_before):
        raise RevertTransactionError("controller boot/layout/environment changed during full backup")
    prepared = {
        "schema": TRANSACTION_SCHEMA,
        "family_key": family.key,
        "rows": [[name, size] for name, size in rows],
        "identity": dict(observed),
        "source_manifest_sha256": source.manifest_sha256,
        "windows": windows,
        "before": before,
        "stock_env": [list(entry) for entry in stock_env],
        "env_before": env_before,
        "host_key": host_key,
        "expected_stock_fingerprint": source.expected_stock_fingerprint,
        "boot_id_before": boot_id_before,
        "source_manifest": source.manifest(),
    }
    _create(workspace / "prepared.json", _json(prepared))
    journal.append("prepared", {"family": family.key, "windows": sorted(windows),
                                "prepared_sha256": _sha(_json(prepared))})
    return {
        "state": "prepared",
        "proof_ladder_state": PROOF_PREPARED,
        "family_key": family.key,
        "boot_observation": {
            "running_firmware": adapter.observe_running_firmware(),
            "env": dict(adapter.fw_printenv()),
        },
        "windows": sorted(int(part) for part in windows),
        "mutations_performed": 0,
    }


# --------------------------------------------------------------------------
# Phase 2: execute (drive -> observe per window, env flip LAST)
# --------------------------------------------------------------------------


def _observe_boot_state(adapter: StockRevertAdapter) -> dict:
    return {"running_firmware": adapter.observe_running_firmware(),
            "env": dict(adapter.fw_printenv()),
            "host_key": adapter.observed_host_key()}


def _check_reboot_boundary_host_key(prepared: dict, adapter: StockRevertAdapter,
                                    journal: Journal) -> str:
    """Host-key continuity: changes are only acceptable across a recorded
    reboot boundary (recovery rootfs may regenerate host keys). A key change
    with no recorded boundary is a refusal, never a silent re-pin."""
    current = adapter.observed_host_key()
    if current == prepared["host_key"]:
        return current
    states = journal.states()
    if "stock_restored_boot_pending" not in states:
        raise RevertTransactionError(
            "host key changed without a recorded reboot boundary; refusing"
        )
    journal.append("host_key_repinned_after_recorded_reboot", {})
    return current


def _write_window(adapter: StockRevertAdapter, journal: Journal, part: int,
                  image: SparseImage, expected_sha: str, *, prefix: str) -> None:
    """Drive one window, then observe it back. A mismatch never continues
    toward commit — the caller drives the restore path instead. Journal
    phases are mode-tagged so an interrupted restore stays a restore."""
    journal.append(f"{prefix}_mtd{part}_write_started", {})
    adapter.replace_window(part, image)
    observed = adapter.capture(part)
    if not observed.equals(image) or observed.logical_sha256() != expected_sha:
        raise RevertTransactionError(
            f"independent readback of mtd{part} differs from the written image"
        )
    journal.append(f"{prefix}_mtd{part}_write_verified", {})


def _window_phases(states: list) -> dict:
    """Latest phase per window part from the journal: pending/torn/verified.

    Revert writes journal ``window_mtd<part>_*`` events; restore (rollback)
    writes journal ``restore_mtd<part>_*`` events. The LATEST event for a
    window decides its phase, so an interrupted restore is resumable as a
    restore and never misread by revert-phase checks (and vice versa).
    """
    phases: dict = {}
    for state in states:
        for prefix in ("window_mtd", "restore_mtd"):
            if state.startswith(prefix + "") and state.endswith("_write_started"):
                try:
                    part = int(state[len(prefix):-len("_write_started")])
                except ValueError:
                    continue
                phases[part] = ("restore" if prefix == "restore_mtd" else "revert", "torn")
            elif state.startswith(prefix) and state.endswith("_write_verified"):
                try:
                    part = int(state[len(prefix):-len("_write_verified")])
                except ValueError:
                    continue
                phases[part] = ("restore" if prefix == "restore_mtd" else "revert",
                                "verified")
    return phases


def _verify_destinations(adapter: StockRevertAdapter, prepared: dict,
                         journal: Journal) -> set:
    """Recheck every partition against the state the journal says it is in.

    Preserved partitions must always match their before-images (any change is
    foreign tampering and refuses). Windows must match the bytes their latest
    journal phase committed (pending -> before-image, revert-verified ->
    staged stock source, restore-verified -> before-image); torn windows are
    the legitimate mid-interruption state and are returned for re-driving.
    The env row (when the family has one, e.g. the BB mtd5 bootenv)
    legitimately changes through the fw_setenv seam; byte-identity is claimed
    for windows (restored from the backup) and preserved partitions, while
    the env is restored VALUE-exact with post-flip verification — raw
    byte-exact env writes are the forbidden operation this module avoids.
    """
    rows = [tuple(row) for row in prepared["rows"]]
    family = resolve_family(rows)
    phases = _window_phases(journal.states())
    window_parts = {int(part) for part in prepared["windows"]}
    env_row = family.env_row_index
    pending: set = set()
    for part in range(len(rows)):
        current = adapter.capture(part)
        if part == env_row:
            if current.size != rows[part][1]:
                raise RevertTransactionError(f"env partition mtd{part} geometry differs")
            continue
        if part not in window_parts:
            if current.logical_sha256() != prepared["before"][str(part)]:
                raise RevertTransactionError(
                    f"preserved partition mtd{part} changed since preparation; "
                    "refusing before any further mutation"
                )
            continue
        mode, phase = phases.get(part, ("revert", "pending"))
        if phase == "torn":
            pending.add(part)  # expected mid-interruption state; re-drive
            continue
        if mode == "restore":
            expected = prepared["before"][str(part)]
        elif phase == "verified":
            expected = prepared["windows"][str(part)]
        else:
            expected = prepared["before"][str(part)]
        if current.logical_sha256() != expected:
            raise RevertTransactionError(
                f"window mtd{part} does not match its {mode} {phase} state; "
                "refusing before any further mutation"
            )
        if (mode, phase) == ("revert", "verified") or (
                mode, phase) == ("restore", "verified"):
            pass   # already committed in its own mode; nothing to rewrite
        else:
            pending.add(part)
    journal.append("destination_recheck_passed",
                   {"windows_to_write": sorted(pending)})
    return pending


def _flip_env(adapter: StockRevertAdapter, journal: Journal,
              entries: tuple, *, prefix: str, environment_format: str | None = None) -> None:
    """Env flip via the fw_setenv seam ONLY, then verify the post-flip values
    (bootslot/upgrade_stage-class proof generalized to the exact recorded
    entries). Replay is safe: values are absolute, never relative."""
    journal.append(f"{prefix}_env_flip_started", {})
    receipt = (adapter.fw_setenv_script(list(entries), environment_format=environment_format)
               if environment_format is not None else adapter.fw_setenv_script(list(entries)))
    if not receipt.get("committed"):
        raise RevertTransactionError("fw_setenv script did not report a commit")
    observed = adapter.fw_printenv()
    for key, value in entries:
        if observed.get(key) != value:
            raise RevertTransactionError(
                f"post-flip env verification failed for {key!r}"
            )
    journal.append(f"{prefix}_env_flip_verified", {"keys": [key for key, _ in entries]})


def execute_revert(adapter: StockRevertAdapter, workspace: Path, *,
                   confirmed: bool = False) -> dict:
    """Drive the prepared revert to ``stock_restored_boot_pending``.

    Fail-closed: without ``confirmed`` (the CLI ``--yes`` gate) nothing runs.
    Any window verification mismatch or transport fault stops the attempt;
    the restore path is :func:`restore_factory_state`, never a continuation.
    """
    prepared = _load_prepared(workspace)
    journal = Journal(workspace)
    family = resolve_family(tuple(tuple(row) for row in prepared["rows"]))
    _identity_gate(prepared["identity"], adapter, None, family)
    _check_reboot_boundary_host_key(prepared, adapter, journal)
    states = journal.states()
    if states[-1] not in ("prepared", "refused_before_write"):
        raise RevertTransactionError(
            "transaction is not at its fresh prepared state; use resume_revert"
        )
    if not confirmed:
        journal.append("refused_before_write", {"reason": "confirmation_required"})
        return {
            "state": "refused_before_write",
            "proof_ladder_state": PROOF_REFUSED_BEFORE_WRITE,
            "error": "destructive revert requires explicit confirmation (--yes)",
            "mutations_performed": 0,
            "reboot_performed": False,
        }
    return _drive_restore_or_revert(adapter, prepared, journal, mode="revert")


def _drive_restore_or_revert(adapter: StockRevertAdapter, prepared: dict,
                             journal: Journal, *, mode: str) -> dict:
    """The drive loop shared by revert execution, resume and rollback.

    ``mode="revert"`` writes the staged stock source into the windows that
    still need it; ``mode="restore"`` writes the prepared before-images back
    into every window (rollback). Both verify every write by independent
    readback and both settle the env only after every window is verified.
    """
    # The destination recheck is a PRE-WRITE refusal: a foreign change to any
    # preserved partition or a verified window stops the attempt hard (nothing
    # of ours has been mutated yet, so there is nothing to restore). Only the
    # write/verify/env phase below routes a failure into the restore path.
    family = resolve_family(tuple(tuple(row) for row in prepared["rows"]))
    adapter.bind_transaction(journal.directory)
    adapter.validate_write_plan(tuple(part for part, _ in family.windows),
        environment_started=any(state.endswith("env_flip_started") for state in journal.states()))
    pending = _verify_destinations(adapter, prepared, journal)
    try:
        if mode == "restore":
            prefix = "restore"
            for part, _name in family.windows:
                before = SparseImage.load(workspace_before(prepared, journal, part))
                _write_window(adapter, journal, part, before,
                              prepared["before"][str(part)], prefix=prefix)
            # Roll the env back to the recorded pre-attempt values through the
            # same fw_setenv seam (absolute values; idempotent replay).
            entries = list(prepared["env_before"].items())
            entries += [(key, None) for key, _ in prepared["stock_env"]
                        if key not in prepared["env_before"]]
            _flip_env(adapter, journal, entries, prefix=prefix,
                      environment_format="s9-redundant" if family.key == AM1_S9_10MTD.key else None)
            if adapter.fw_printenv() != prepared["env_before"]:
                raise RevertTransactionError("rollback environment differs from its complete backup")
            journal.append("restored_factory_state_after_fault",
                           {"family": family.key})
            return {
                "state": "restored_factory_state_after_fault",
                "proof_ladder_state": PROOF_RESTORED_AFTER_FAULT,
                "family_key": family.key,
                "mutations_performed": len(family.windows),
                "reboot_performed": False,
                "note": (
                    "factory windows and stock env restored and verified after "
                    "a fault; the failed revert stays explicit"
                ),
            }
        prefix = "window"
        for part, _name in family.windows:
            if part not in pending:
                continue  # already write-verified in this mode; rewriting adds nothing
            image = SparseImage.load(workspace_source(prepared, journal, part))
            _write_window(adapter, journal, part, image, prepared["windows"][str(part)],
                          prefix=prefix)
        entries = [tuple(entry) for entry in prepared["stock_env"]]
        stock_keys = {key for key, _ in entries}
        entries += [(key, None) for key in prepared["env_before"] if key not in stock_keys]
        _flip_env(adapter, journal, entries, prefix=prefix,
                  environment_format="s9-stock-single" if family.key == AM1_S9_10MTD.key else None)
        journal.append("stock_restored_boot_pending", {"family": family.key})
        return {
            "state": "stock_restored_boot_pending",
            "proof_ladder_state": PROOF_BOOT_PENDING,
            "family_key": family.key,
            "boot_observation": _observe_boot_state(adapter),
            "mutations_performed": len(family.windows),
            "reboot_performed": False,
            "note": (
                "stock windows write-verified and stock env verified; reboot "
                "is operator action and is not rollback proof by itself"
            ),
        }
    except RevertTransactionError as error:
        journal.append("attempt_failed", {"error": str(error), "mode": mode})
        if mode == "restore":
            journal.append("recovery_required", {"error": str(error)})
            return {
                "state": "recovery_required",
                "proof_ladder_state": PROOF_RECOVERY_REQUIRED,
                "error": str(error),
                "mutations_performed": 0,
                "reboot_performed": False,
            }
        restored = _drive_restore_or_revert(adapter, prepared, journal, mode="restore")
        restored["error"] = str(error)
        restored["note"] = (
            f"revert attempt failed ({error}); factory state was restored and "
            "verified; the failure stays explicit"
        )
        return restored
    # PowerLossInterrupt and transport exceptions deliberately propagate:
    # recovery belongs to resume_revert against the durable journal.


def workspace_before(prepared: dict, journal: Journal, part: int) -> Path:
    """Workspace path of the before-image for one window (journal-anchored)."""
    directory = journal.directory
    return directory / "before" / f"mtd{part}"


def workspace_source(prepared: dict, journal: Journal, part: int) -> Path:
    """Workspace path of the staged stock source image for one window."""
    directory = journal.directory
    return directory / "source" / f"mtd{part}"


# --------------------------------------------------------------------------
# Phase 3: resume (every interruption point recovers here)
# --------------------------------------------------------------------------


def resume_revert(adapter: StockRevertAdapter, workspace: Path, *,
                  confirmed: bool = False) -> dict:
    """Recovery entry after ANY interruption (power loss, transport drop,
    partial env flip). Re-observes identity, then finishes deterministically:
    a torn window is re-written from the staged source, a partially applied
    env flip is replayed (absolute entries are idempotent), and a completed
    revert is simply finalized. Interruptions never continue optimistically
    past verification: state advances only after each observe step passed.
    """
    prepared = _load_prepared(workspace)
    journal = Journal(workspace)
    family = resolve_family(tuple(tuple(row) for row in prepared["rows"]))
    _identity_gate(prepared["identity"], adapter, None, family)
    _check_reboot_boundary_host_key(prepared, adapter, journal)
    states = journal.states()
    if not states:
        raise RevertTransactionError("no transaction journal to resume")
    if states[-1] in ("stock_restored_boot_pending", "restored_factory_state_after_fault",
                      "recovery_required", "stock_boot_observed"):
        return {
            "state": states[-1],
            "proof_ladder_state": _proof_for_state(states[-1]),
            "mutations_performed": 0,
            "reboot_performed": False,
            "note": "transaction already settled; nothing to resume",
        }
    if not confirmed:
        return {
            "state": "refused_before_write",
            "proof_ladder_state": PROOF_REFUSED_BEFORE_WRITE,
            "error": "resuming the destructive revert requires confirmation (--yes)",
            "mutations_performed": 0,
            "reboot_performed": False,
        }
    # An interrupted ROLLBACK resumes as a rollback (restore mode); anything
    # else resumes the revert. The drive loop's recheck is journal-phase
    # aware: torn windows are re-written, verified windows are not rewritten,
    # and the env flip replays idempotently with full post-flip verification.
    mode = ("restore" if any(state.startswith("restore_mtd")
                             or state == "restore_env_flip_started"
                             for state in states) else "revert")
    journal.append("resume_started", {"from": states[-1], "mode": mode})
    return _drive_restore_or_revert(adapter, prepared, journal, mode=mode)


def _proof_for_state(state: str) -> str:
    return {
        "stock_restored_boot_pending": PROOF_BOOT_PENDING,
        "restored_factory_state_after_fault": PROOF_RESTORED_AFTER_FAULT,
        "recovery_required": PROOF_RECOVERY_REQUIRED,
        "stock_boot_observed": PROOF_ROLLBACK_COMMITTED,
    }.get(state, PROOF_PREPARED)


# --------------------------------------------------------------------------
# Phase 4: confirm the stock boot (after the operator reboots)
# --------------------------------------------------------------------------


def confirm_stock_boot(adapter: StockRevertAdapter, workspace: Path, *,
                       observed_fingerprint: str) -> dict:
    """Record the post-reboot observation and reach rollback_committed.

    The fingerprint is OBSERVED by the caller from the rebooted unit (physical
    telemetry) — it is never fabricated here and never inferred from the unit
    merely answering on the network. Host-key continuity across the recorded
    reboot boundary is enforced; accepted shares are NOT part of this proof.
    """
    prepared = _load_prepared(workspace)
    journal = Journal(workspace)
    states = journal.states()
    if states[-1] not in ("stock_restored_boot_pending", "stock_boot_not_confirmed"):
        raise RevertTransactionError(
            "stock boot can only be confirmed after stock_restored_boot_pending"
        )
    _identity_gate(prepared["identity"], adapter, None,
                   resolve_family(tuple(tuple(row) for row in prepared["rows"])))
    _check_reboot_boundary_host_key(prepared, adapter, journal)
    current_fingerprint = adapter.observe_running_firmware()
    boot_id = adapter.observed_boot_id()
    if (observed_fingerprint != prepared["expected_stock_fingerprint"]
            or current_fingerprint != observed_fingerprint
            or not boot_id or boot_id == prepared["boot_id_before"]):
        journal.append("stock_boot_not_confirmed", {
            "observed": observed_fingerprint,
            "expected": prepared["expected_stock_fingerprint"],
            "adapter_observed": current_fingerprint,
            "new_boot_observed": bool(boot_id and boot_id != prepared["boot_id_before"]),
        })
        return {
            "state": "stock_boot_not_confirmed",
            "proof_ladder_state": PROOF_BOOT_PENDING,
            "error": (
                f"observed fingerprint {observed_fingerprint!r} is not the "
                f"expected stock fingerprint "
                f"{prepared['expected_stock_fingerprint']!r}; rollback not proven"
            ),
            "mutations_performed": 0,
            "reboot_performed": False,
        }
    observation = _observe_boot_state(adapter)
    journal.append("stock_boot_observed", observation)
    return {
        "state": "stock_boot_observed",
        "proof_ladder_state": PROOF_ROLLBACK_COMMITTED,
        "boot_observation": observation,
        "mutations_performed": 0,
        "reboot_performed": False,
        "note": (
            "unit observed as stock after operator reboot; this is rollback "
            "commit proof, not accepted-share or mining proof"
        ),
    }


# --------------------------------------------------------------------------
# Explicit rollback drive (restore factory state after a failed attempt)
# --------------------------------------------------------------------------


def restore_factory_state(adapter: StockRevertAdapter, workspace: Path) -> dict:
    """Drive the restore path on demand (operator or automation choice)."""
    prepared = _load_prepared(workspace)
    journal = Journal(workspace)
    family = resolve_family(tuple(tuple(row) for row in prepared["rows"]))
    _identity_gate(prepared["identity"], adapter, None, family)
    _check_reboot_boundary_host_key(prepared, adapter, journal)
    return _drive_restore_or_revert(adapter, prepared, journal, mode="restore")
