# SPDX-License-Identifier: GPL-3.0-only
"""BusyBox/nandsim-style NAND flash model + fault-injecting stock-revert
adapter for the I05 lane (test support; pure Python, no hardware).

``ModelMtdNand`` models the target MTD map with the family's REAL partition
sizes (sparse per-erase-block storage; an absent block reads as all-0xFF) and
refuses raw writes to environment partitions / the external env device —
modeling the load-bearing rule that env mutation happens through fw_setenv
semantics only, never raw ``dd``/``nandwrite`` on a weak-ECC env target.

``ModelStockRevertAdapter`` implements the
``dcent_toolbox.core.stock_revert_transaction.StockRevertAdapter`` protocol
over the model plus :class:`tests.revert_bootenv_model.InMemoryBootenv`, with
fault injection at every interruption point:

* ``power_loss_in_window = (part|None, after_blocks)`` — modeled power cut
  mid ``replace_window`` (raises the model ``PowerLoss`` BaseException; the
  window stays torn exactly as programmed).
* ``drop_in_window = (part|None, after_blocks)`` — modeled SSH/transport
  drop (raises ConnectionError) with the same torn-window media state.
* ``corrupt_after_write = (part, block, xor_byte)`` — silent media
  divergence: the write "succeeds" but a block differs, driving the
  executor's verification-mismatch path (stop + restore, never continue
  toward commit).
* ``env_power_loss`` — one-shot :class:`PowerLossAt` point handed to the
  bootenv model (partial env flip).

Every mutation attempt (successful or not) is recorded in ``mutations`` so
tests can prove fail-closed rejections happened BEFORE the first mutation.
"""

from __future__ import annotations

import contextlib

from dcent_toolbox.core.stock_revert_transaction import (
    AM3_BB_12MTD,
    CLASSIC_AML_7MTD,
    S19K_AML_6MTD,
    SparseImage,
    build_stock_restore_source,
)
from tests.revert_bootenv_model import (  # noqa: F401 - re-exported for tests
    ENV_COPY_BYTES,
    InMemoryBootenv,
    PowerLoss,
    PowerLossAt,
)

ERASE = 0x20000
ERASED = b"\xff" * ERASE

FAMILIES = {"classic": CLASSIC_AML_7MTD, "s19k": S19K_AML_6MTD, "bb": AM3_BB_12MTD}


class ModelFaultError(RuntimeError):
    pass


class ModelMtdNand:
    """Sparse block-store NAND with env raw-write refusal."""

    def __init__(self, rows, *, env_raw_write_refusals=(), external_env_device=None):
        # rows: ((name, size), ...); sizes must be erase-block multiples.
        self.rows = list(rows)
        self.env_raw_write_refusals = frozenset(env_raw_write_refusals)
        self.external_env_device = external_env_device  # e.g. "/dev/nand_env"
        self.blocks: dict = {}  # (part, block_index) -> bytes (absent = erased)
        self.raw_ops: list = []  # every raw op attempt, refused ones included

    def _check(self, part: int) -> None:
        if not 0 <= part < len(self.rows):
            raise ModelFaultError(f"no such mtd{part}")

    def size(self, part: int) -> int:
        self._check(part)
        return self.rows[part][1]

    def read_block(self, part: int, index: int) -> bytes:
        self._check(part)
        return self.blocks.get((part, index), ERASED)

    def capture(self, part: int) -> SparseImage:
        """nanddump-style full readback as a sparse image."""
        self._check(part)
        size = self.size(part)
        count = size // ERASE
        blocks = {index: data for (p, index), data in self.blocks.items()
                  if p == part and data != ERASED}
        for index in blocks:
            if not 0 <= index < count:
                raise ModelFaultError(f"block index out of mtd{part}")
        return SparseImage(size=size, erase_block=ERASE, blocks=blocks)

    def erase_block(self, part: int, index: int) -> None:
        self._check(part)
        if part in self.env_raw_write_refusals:
            self.raw_ops.append(("erase_refused", part, index))
            raise ModelFaultError(
                f"raw erase refused on env partition mtd{part}: fw_setenv only"
            )
        self.raw_ops.append(("erase", part, index))
        self.blocks.pop((part, index), None)

    def raw_write(self, part: int, index: int, data: bytes) -> None:
        self._check(part)
        if len(data) != ERASE:
            raise ModelFaultError("raw block write must be one erase block")
        if part in self.env_raw_write_refusals:
            self.raw_ops.append(("write_refused", part, index))
            raise ModelFaultError(
                f"raw write refused on env partition mtd{part}: fw_setenv only"
            )
        self.raw_ops.append(("write", part, index))
        if data == ERASED:
            self.blocks.pop((part, index), None)
        else:
            self.blocks[(part, index)] = data

    def raw_write_external_env(self, data: bytes) -> None:
        """Any attempt to dd/nandwrite the external env device refuses."""
        self.raw_ops.append(("external_env_write_refused", self.external_env_device))
        raise ModelFaultError(
            f"raw write refused on {self.external_env_device}: fw_setenv only"
        )


class ModelStockRevertAdapter:
    """Protocol adapter over :class:`ModelMtdNand` + :class:`InMemoryBootenv`."""

    def __init__(self, *, family, unit, env: InMemoryBootenv, nand: ModelMtdNand,
                 running_firmware="third-party", post_reboot_firmware="stock",
                 host_key="ssh-ed25519 UNITKEYAAA"):
        self.family = family
        self.unit = dict(unit)
        self.nand = nand
        self.bootenv = env
        self.running_firmware = running_firmware
        self.post_reboot_firmware = post_reboot_firmware
        self.host_key = host_key
        self.rebooted = False
        # Fault injection state (each hook is one-shot).
        self.power_loss_in_window = None   # (part | None, after_blocks)
        self.drop_in_window = None         # (part | None, after_blocks)
        self.corrupt_after_write = None    # (part, block_index, xor_byte)
        self.env_power_loss = None         # PowerLossAt point for the bootenv
        self.mutations: list = []          # every mutation attempt, in order

    # --- protocol surface ---------------------------------------------------

    def identity(self) -> dict:
        return dict(self.unit)

    def proc_mtd_rows(self) -> tuple:
        return tuple((name, size) for name, size in self.nand.rows)

    def capture(self, part: int) -> SparseImage:
        return self.nand.capture(part)

    def replace_window(self, part: int, image: SparseImage) -> None:
        if image.size != self.nand.size(part):
            raise ModelFaultError(f"image size differs from mtd{part}")
        if part in self.nand.env_raw_write_refusals:
            raise ModelFaultError(
                f"window write refused on env partition mtd{part}: fw_setenv only"
            )
        self.mutations.append(("replace_window", part))
        count = image.size // ERASE
        written = 0
        for index in range(count):
            loss_target, after_blocks = self.power_loss_in_window or (None, None)
            if loss_target in (None, part) and after_blocks is not None \
                    and written >= after_blocks:
                self.power_loss_in_window = None  # one-shot
                raise PowerLoss()
            drop_target, drop_after = self.drop_in_window or (None, None)
            if drop_target in (None, part) and drop_after is not None \
                    and written >= drop_after:
                self.drop_in_window = None  # one-shot
                raise ConnectionError("modeled SSH drop mid-write")
            data = image.blocks.get(index)
            if data is None:
                self.nand.erase_block(part, index)
            else:
                self.nand.raw_write(part, index, data)
            written += 1
        corrupt = self.corrupt_after_write
        if corrupt is not None:
            corrupt_part, block, xor_byte = corrupt
            if corrupt_part == part:
                self.corrupt_after_write = None  # one-shot
                flipped = bytearray(self.nand.read_block(part, block))
                flipped[0] ^= xor_byte
                if bytes(flipped) == ERASED:
                    self.nand.erase_block(part, block)
                else:
                    self.nand.raw_write(part, block, bytes(flipped))

    def fw_printenv(self) -> dict:
        return self.bootenv.read_env()

    def fw_setenv_script(self, entries, *, environment_format=None) -> dict:
        self.mutations.append(("fw_setenv", tuple(entries)))
        self.bootenv.power_loss = self.env_power_loss
        self.env_power_loss = None  # one-shot
        return self.bootenv.write_env_script(list(entries))

    def observe_running_firmware(self) -> str:
        return self.post_reboot_firmware if self.rebooted else self.running_firmware

    def observed_host_key(self) -> str:
        return self.host_key

    def observed_boot_id(self) -> str:
        return "offline-new-boot" if self.rebooted else "offline-original-boot"

    def bind_transaction(self, workspace):
        pass

    def validate_write_plan(self, parts, *, environment_started=False):
        assert set(parts) == {part for part, _ in self.family.windows}

    # --- model-side helpers (not part of the protocol) ----------------------

    def reboot(self) -> None:
        """Operator action: reboot the unit (the executor never does this)."""
        self.rebooted = True


# --------------------------------------------------------------------------
# Unit builders: model a unit as INSTALLED with third-party firmware, with
# the install-time factory backup retained as the restore source.
# --------------------------------------------------------------------------


def _marker(seed: int) -> bytes:
    return bytes((seed + index) % 256 for index in range(ERASE))


def build_installed_unit(family, *, board_target, model, compatible, mac,
                         stock_env_entries, third_party_env_entries,
                         expected_stock_fingerprint="stock_bitmain_cgminer"):
    """Factory state -> install-time backup -> modeled third-party install.

    Returns ``(adapter, source)``. The source images are the FACTORY windows
    captured before the modeled install; the unit's windows/env now carry
    third-party content — exactly the state a revert must undo. Preserved
    partitions keep their factory content, so byte-identity is provable.
    """
    rows = [(row.name, row.size) for row in family.rows]
    nand = ModelMtdNand(
        rows,
        env_raw_write_refusals=({family.env_row_index}
                                if family.env_row_index is not None else ()),
        external_env_device=(None if family.env_row_index is not None
                             else "/dev/nand_env"),
    )
    # Factory content: marker blocks in each window and in the first two
    # preserved partitions; everything else stays factory-erased.
    for part, _name in family.windows:
        nand.blocks[(part, 0)] = _marker(part)
        nand.blocks[(part, 1)] = _marker(part + 100)
    for part in range(min(2, len(rows))):
        if (part, 0) not in nand.blocks:
            nand.blocks[(part, 0)] = _marker(part + 200)

    factory_windows = {part: nand.capture(part) for part, _name in family.windows}
    source = build_stock_restore_source(
        family_key=family.key,
        unit={"board_target": board_target, "model": model,
              "compatible": list(compatible), "mac": mac, "serial": "UNIT-79"},
        images={part: SparseImage(size=image.size, erase_block=image.erase_block,
                                  blocks=dict(image.blocks))
                for part, image in factory_windows.items()},
        stock_env=tuple(stock_env_entries),
        expected_stock_fingerprint=expected_stock_fingerprint,
    )

    # Modeled third-party install: overwrite the windows, flip the env.
    for part, _name in family.windows:
        nand.blocks[(part, 0)] = _marker(part + 50)
        nand.blocks[(part, 1)] = _marker(part + 150)
        if nand.size(part) > 2 * ERASE:
            nand.blocks[(part, nand.size(part) // ERASE - 1)] = _marker(part + 250)
    env = InMemoryBootenv(tuple(third_party_env_entries))

    unit = {"board_target": board_target, "model": model,
            "compatible": list(compatible), "mac": mac, "serial": "UNIT-79"}
    adapter = ModelStockRevertAdapter(
        family=family, unit=unit, env=env, nand=nand,
        running_firmware="third-party", post_reboot_firmware=expected_stock_fingerprint,
    )
    return adapter, source


def armed(adapter, **kwargs):
    """Arm one-shot faults for the duration of a block; always disarm."""
    return contextlib.contextmanager(_armed)(adapter, **kwargs)


@contextlib.contextmanager
def _armed(adapter, **kwargs):
    saved = (adapter.power_loss_in_window, adapter.drop_in_window,
             adapter.corrupt_after_write, adapter.env_power_loss)
    for key, value in kwargs.items():
        setattr(adapter, key, value)
    try:
        yield adapter
    finally:
        (adapter.power_loss_in_window, adapter.drop_in_window,
         adapter.corrupt_after_write, adapter.env_power_loss) = saved
