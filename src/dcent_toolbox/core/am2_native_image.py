# SPDX-License-Identifier: GPL-3.0-only
"""Consume complete current S17-family/S19 Pro cards on Windows or Linux."""
from pathlib import Path
import struct

from dcent_toolbox.core.am2_external_media import AM2_MEDIA_SPECS
from dcent_toolbox.core.native_sd_image import validate_native_image
from dcent_toolbox.core.signed_zynq_sd_card import inspect_signed_zynq_card

TARGETS = frozenset(key for key, spec in AM2_MEDIA_SPECS.items()
                    if spec.manifest_schema == "dcentos.sd_boot_media_manifest.v1")


def validate_native_am2_image(path: Path, target: str) -> dict:
    if target not in TARGETS:
        raise ValueError("no current native AM2 media policy for this exact target")
    current = inspect_signed_zynq_card(path, target)
    if current is not None:
        return current
    spec = AM2_MEDIA_SPECS[target]
    media = validate_native_image(path, target, schema=spec.manifest_schema,
                                  manifest_target=spec.manifest_target,
                                  default_image=Path(spec.image_relative).name,
                                  required_fields={
                                      "board_target": target,
                                      "control_board_family": "zynq-bm3-am2",
                                      "install_scope": "external_media_boot",
                                      "requires_sd_present": True,
                                      "persistent_install_authorized": False,
                                      "nand_mutation_authorized": False,
                                      "allow_incomplete": False,
                                  })
    # These builders boot raw squashfs partition 2. A FAT-only file bundle
    # loses the root filesystem, even if its sidecar declares all files present.
    with Path(media["image_path"]).open("rb") as stream:
        header = stream.read(512)
        partitions = [header[446+i*16:462+i*16] for i in range(2)]
        boot, rootfs = partitions
        boot_start, boot_sectors = struct.unpack_from("<II", boot, 8)
        root_start, root_sectors = struct.unpack_from("<II", rootfs, 8)
        if (boot[0] != 0x80 or boot[4] not in (0x0B, 0x0C)
                or rootfs[4] != 0x83 or not boot_start or not boot_sectors
                or not root_sectors or root_start < boot_start + boot_sectors
                or (root_start + root_sectors) * 512 > media["image_bytes"]):
            raise ValueError("native AM2 image lacks the complete two-partition boot layout")
        stream.seek(root_start * 512)
        if stream.read(4) != b"hsqs":
            raise ValueError("native AM2 image partition 2 is not raw squashfs")
    return media
