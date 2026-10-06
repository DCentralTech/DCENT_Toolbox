# SPDX-License-Identifier: GPL-3.0-only
"""Simulated-eMMC media + fault-injecting CV adapter for the I04 lane.

Test support only; pure Python, no hardware, no USB, no block devices.

``ModelEmmcMedia`` models the CV1835 user-area eMMC at the held topology's
REAL geometry (7,400,000 x 512-byte sectors = 3,700,000 KiB; seven GPT
windows from ``cv1835_emmc_install_transaction.CV1835_EMMC_WINDOWS``) with
sparse per-sector storage (an absent sector reads as the erased fill
0xFF).  The pre-kernel LBA region (0..8191, the GPT) refuses writes and the
modeled eMMC boot partitions (FIP territory, outside the user area) refuse
every operation — the boot chain is structurally unwritable, exactly as the
transaction contract demands.

``ModelCvEmmcAdapter`` implements the
``dcent_toolbox.core.cv1835_emmc_install_transaction.CvEmmcAdapter``
protocol over the media with one-shot fault injection at every interruption
point:

* ``power_loss_in_window = (part|None, after_sectors)`` — modeled power cut
  mid ``write_window`` (raises the model ``PowerLoss`` BaseException; the
  window stays torn exactly as programmed).
* ``drop_in_window = (part|None, after_sectors)`` — modeled transport drop
  (raises ConnectionError) with the same torn-window media state.
* ``corrupt_after_write = (part, sector, xor_byte)`` — silent media
  divergence: the write "succeeds" but one sector differs, driving the
  executor's verification-mismatch path (stop + restore, never continue).
* ``discard_fill_override`` — the discard seam reports a different erased
  fill token (exercises the never-assume-the-tail rule).

Every mutation attempt (successful or not) is recorded in ``mutations`` so
tests can prove fail-closed rejections happened BEFORE the first mutation.
"""

from __future__ import annotations

import contextlib

from dcent_toolbox.core.cv1835_emmc_install_transaction import (
    CV1835_EMMC_WINDOWS,
    EMMC_TOTAL_LBAS,
    GPT_REGION_END_LBA,
    SECTOR,
    LbaSparseImage,
    build_cv_install_artifact,
)

SECTOR_BYTES = b"\xff" * SECTOR


class PowerLoss(BaseException):
    """Modeled power cut (BaseException: no in-process rollback handler)."""


class ModelFaultError(RuntimeError):
    pass


class ModelEmmcMedia:
    """Sparse sector store with GPT-region and boot-partition refusals."""

    def __init__(self):
        self.total_lbas = EMMC_TOTAL_LBAS
        self.fill = SECTOR_BYTES
        self.sectors: dict = {}  # user-area lba -> bytes (absent = erased)
        self.boot_partitions: dict = {1: b"\xaa" * 512}  # FIP territory
        self.windows = {w.part: w for w in CV1835_EMMC_WINDOWS}
        self.gpt_rows = [
            {"name": w.name, "start_lba": w.start_lba, "size_lbas": w.size_lbas}
            for w in CV1835_EMMC_WINDOWS
        ]
        self.raw_ops: list = []
        # one-shot faults
        self.power_loss_in_window = None   # (part | None, after_sectors)
        self.drop_in_window = None         # (part | None, after_sectors)
        self.corrupt_after_write = None    # (part, sector_in_window, xor)

    # --- region guards ------------------------------------------------------

    def _check_user_window(self, part: str) -> None:
        if part not in self.windows:
            raise ModelFaultError(f"unknown eMMC window {part!r}")

    def _guard_lba(self, lba: int) -> None:
        if not 0 <= lba < self.total_lbas:
            raise ModelFaultError(f"lba {lba} outside the user area")
        if lba < GPT_REGION_END_LBA:
            self.raw_ops.append(("gpt_write_refused", lba))
            raise ModelFaultError(
                f"write to lba {lba} refused: GPT region is a forbidden "
                "boot-chain write"
            )

    # --- reads --------------------------------------------------------------

    def read_sector(self, lba: int) -> bytes:
        if not 0 <= lba < self.total_lbas:
            raise ModelFaultError(f"lba {lba} outside the user area")
        return self.sectors.get(lba, self.fill)

    def capture_window(self, part: str) -> LbaSparseImage:
        self._check_user_window(part)
        window = self.windows[part]
        sectors = {}
        for index in range(window.size_lbas):
            data = self.read_sector(window.start_lba + index)
            if data != self.fill:
                sectors[index] = data
        return LbaSparseImage(size_lbas=window.size_lbas, sector=SECTOR,
                              sectors=sectors, fill="0xff")

    # --- writes -------------------------------------------------------------

    def discard_window(self, part: str) -> str:
        """blkdiscard seam: erases the whole window and reports the OBSERVED
        erased fill token (the model erases to 0xFF)."""
        self._check_user_window(part)
        window = self.windows[part]
        self.raw_ops.append(("discard", part))
        for index in range(window.size_lbas):
            self._guard_lba(window.start_lba + index)
            self.sectors.pop(window.start_lba + index, None)
        return "0xff"

    def write_window(self, part: str, image: LbaSparseImage) -> None:
        """dd seam: writes EXACTLY the explicit sectors of the image."""
        self._check_user_window(part)
        window = self.windows[part]
        if image.size_lbas != window.size_lbas:
            raise ModelFaultError(f"image size differs from window {part}")
        self.raw_ops.append(("write", part))
        for index, data in image.sectors.items():
            absolute = window.start_lba + index
            self._guard_lba(absolute)
            # one-shot fault checks fire per written sector
            loss_target, after = self.power_loss_in_window or (None, None)
            if loss_target in (None, part) and after is not None \
                    and index >= after:
                self.power_loss_in_window = None
                raise PowerLoss()
            drop_target, drop_after = self.drop_in_window or (None, None)
            if drop_target in (None, part) and drop_after is not None \
                    and index >= drop_after:
                self.drop_in_window = None
                raise ConnectionError("modeled transport drop mid-write")
            self.sectors[absolute] = data
        corrupt = self.corrupt_after_write
        if corrupt is not None:
            corrupt_part, sector, xor_byte = corrupt
            if corrupt_part == part:
                self.corrupt_after_write = None
                absolute = window.start_lba + sector
                flipped = bytearray(self.read_sector(absolute))
                flipped[0] ^= xor_byte
                if bytes(flipped) == self.fill:
                    self.sectors.pop(absolute, None)
                else:
                    self.sectors[absolute] = bytes(flipped)

    # --- forbidden surfaces -------------------------------------------------

    def write_boot_partition(self, index: int, data: bytes) -> None:
        self.raw_ops.append(("boot_partition_write_refused", index))
        raise ModelFaultError(
            "write to eMMC boot partition refused: FIP destination has no "
            "held transaction or rollback"
        )

    def repartition(self, rows) -> None:
        """Negative-test helper: forge a foreign GPT topology."""
        self.gpt_rows = [dict(row) for row in rows]


class ModelCvEmmcAdapter:
    """Protocol adapter over :class:`ModelEmmcMedia`."""

    def __init__(self, *, media: ModelEmmcMedia, board_target: str,
                 model: str, model_key: str, subtype: str = "CVCtrl",
                 fw_info: dict | None = None, host_key: str = "ssh-ed25519 CVKEYAAA",
                 emmc_device: str = "/dev/mmcblk0"):
        self.media = media
        self.board_target = board_target
        self.model = model
        self.model_key = model_key
        self.subtype = subtype
        self.fw_info = fw_info if fw_info is not None else {
            "miner": model, "model": model_key, "platform": "cv",
            "fw_version": "20221226", "install_type": "nand",
        }
        self.host_key = host_key
        self.emmc_device = emmc_device
        self.rebooted = False
        self.post_reboot_identity: dict | None = None
        self.mutations: list = []
        self.discard_fill_override: str | None = None

    # --- protocol surface ---------------------------------------------------

    def identity(self) -> dict:
        return {
            "board_target": self.board_target,
            "model": self.model,
            "model_key": self.model_key,
            "platform": "cv",
            "subtype": self.subtype,
            "soc": "cv1835",
            "emmc_device": self.emmc_device,
            "emmc_size_bytes": self.media.total_lbas * SECTOR,
        }

    def gpt_partitions(self) -> list:
        return [dict(row) for row in self.media.gpt_rows]

    def capture_window(self, part: str) -> LbaSparseImage:
        return self.media.capture_window(part)

    def discard_window(self, part: str) -> str:
        self.mutations.append(("discard_window", part))
        if self.discard_fill_override is not None:
            return self.discard_fill_override
        return self.media.discard_window(part)

    def write_window(self, part: str, image: LbaSparseImage) -> None:
        self.mutations.append(("write_window", part))
        self.media.write_window(part, image)

    def observe_running_identity(self) -> dict:
        if self.rebooted and self.post_reboot_identity is not None:
            return dict(self.post_reboot_identity)
        return {"fw_info": dict(self.fw_info), "subtype": self.subtype}

    def observed_host_key(self) -> str:
        return self.host_key

    # --- model-side helpers (not part of the protocol) ----------------------

    def reboot(self, *, post_reboot_identity: dict | None = None) -> None:
        """Operator action: power cycle the unit (the executor never does)."""
        self.rebooted = True
        self.post_reboot_identity = post_reboot_identity


def _marker(seed: int) -> bytes:
    return bytes((seed + index) % 256 for index in range(SECTOR))


def build_stock_cv_unit(*, board_target="cv1835-s19jpro",
                        model="Antminer S19j Pro", model_key="s19j-xp",
                        subtype="CVCtrl") -> ModelCvEmmcAdapter:
    """Factory/stock CV1835 unit: GPT region populated, marker sectors in
    every window, factory_kernel.bin prefix in config, AnthillOS marker in
    nvdata — the state held evidence describes."""
    media = ModelEmmcMedia()
    # GPT region (protective MBR + header/entries area, LBAs 0..8191).
    for lba in (0, 1, 2):
        media.sectors[lba] = _marker(lba + 900)
    for window in CV1835_EMMC_WINDOWS:
        media.sectors[window.start_lba] = _marker(window.start_lba % 251)
        media.sectors[window.start_lba + 1] = _marker(window.start_lba % 251 + 7)
    # config (p5): factory_kernel.bin prefix (bootcount recovery territory).
    config = media.windows["p5"]
    media.sectors[config.start_lba] = b"factory_kernel.bin\x00" + b"\x11" * (SECTOR - 19)
    # nvdata (p7): AnthillOS persistence marker.
    nvdata = media.windows["p7"]
    media.sectors[nvdata.start_lba] = b"anthillos-overlay\x00" + b"\x22" * (SECTOR - 18)
    return ModelCvEmmcAdapter(media=media, board_target=board_target,
                              model=model, model_key=model_key, subtype=subtype)


def build_dcent_artifact(*, model_key="s19j-xp",
                         board_targets=("cv1835-s19jpro",),
                         subtype="CVCtrl", cimg_kernel: bool = False,
                         fingerprint="dcent-os-cv-0.1.0-fingerprint") -> object:
    """Synthetic DCENT install artifact for one CV unit (desk fixture).

    Payloads are small, sector-aligned, and distinct per window; with
    ``cimg_kernel=True`` the kernel payload is wrapped in a valid CIMG v1
    framing declaring the pinned kernel destination LBA.
    """
    import struct
    import zlib as _zlib

    payloads = {
        "kernel": bytes((0xA0 + index) % 256 for index in range(16 * SECTOR)),
        "minerfs": bytes((0xB0 + index) % 256 for index in range(24 * SECTOR)),
        "sig": bytes((0xC0 + index) % 256 for index in range(4 * SECTOR)),
    }
    if cimg_kernel:
        inner = payloads["kernel"]
        name = b"kernel"
        header = bytearray(128)
        header[0:4] = b"CIMG"
        struct.pack_into("<IIII", header, 4, 1, 64, 1, len(inner) + 64)
        header[20:20 + len(name)] = name
        struct.pack_into("<IIII", header, 0x40, 1, len(inner), 8192,
                         _zlib.crc32(inner) & 0xFFFFFFFF)
        payloads["kernel"] = bytes(header) + inner
    return build_cv_install_artifact(
        model_key=model_key,
        board_targets=list(board_targets),
        subtype=subtype,
        payloads=payloads,
        expected_dcent_fingerprint=fingerprint,
    )


def armed(adapter: ModelCvEmmcAdapter, **kwargs):
    """Arm one-shot faults for the duration of a block; always disarm."""
    return _armed(adapter, **kwargs)


@contextlib.contextmanager
def _armed(adapter: ModelCvEmmcAdapter, **kwargs):
    saved = (adapter.media.power_loss_in_window, adapter.media.drop_in_window,
             adapter.media.corrupt_after_write, adapter.discard_fill_override)
    for key, value in kwargs.items():
        if key in ("power_loss_in_window", "drop_in_window",
                   "corrupt_after_write"):
            setattr(adapter.media, key, value)
        else:
            setattr(adapter, key, value)
    try:
        yield adapter
    finally:
        (adapter.media.power_loss_in_window, adapter.media.drop_in_window,
         adapter.media.corrupt_after_write, adapter.discard_fill_override) = saved
