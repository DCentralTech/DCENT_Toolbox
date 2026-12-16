# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""Exact model installation cards; runtime support is separate from a writer."""

from dataclasses import dataclass


@dataclass(frozen=True)
class AmlogicInstallCard:
    target: str
    label: str
    factory_identity: str
    storage: str
    preparation: str
    remaining: str


SEVEN_MTD_STORAGE = (
    'Seven MTD partitions: mtd5=config (5 MiB), mtd6=nvdata (185 MiB); '
    'existing UBI0 volume0 nvdada_log. The six-MTD mtd5 writer is incompatible.'
)

MODEL_INSTALL_CARDS = {
    'am3-aml-s19jpro': AmlogicInstallCard(
        'am3-s19jpro-aml', 'S19j Pro Classic 126',
        'BHB42601/42621/42641, 126 BM1362 chips, retained fw89 PIC application',
        SEVEN_MTD_STORAGE,
        'dcent sdcard classic-native prepare --image <signed-prebuilt-card> --output <new-folder>',
        'Exact resident Classic recovery/update entry loads the native booti card; '
        'trusted verified media and verify absent/enabled are required. Stock boot selection is preserved. '
        'Insertion-only boot, physical qualification and a NAND install/restore transaction remain unfinished.',
    ),
    'am3-aml-s19jproa': AmlogicInstallCard(
        'am3-s19jproa', 'S19j Pro A 126',
        'BHB42603/42631/42651, 126 BM1362 chips, measured APW12 v0x75..0x77 PSU owner',
        SEVEN_MTD_STORAGE,
        'dcent package nopic-loader: inspect or prepare retained A126 local loader files',
        'Exact A126 resident/cold entry and authenticated backup, install and '
        'restore transaction are unfinished.',
    ),
    'am3-aml-s19jproplus': AmlogicInstallCard(
        'am3-s19jproplus', 'S19j Pro+ 120',
        'BHB42612, 120 BM1362 chips, measured supported PSU version selects its protocol',
        SEVEN_MTD_STORAGE,
        'dcent package nopic-loader: inspect or prepare retained Plus120 local loader files',
        'Exact Plus120 resident/cold entry and authenticated backup, install and '
        'restore transaction are unfinished.',
    ),
    'am3-aml-s19xp': AmlogicInstallCard(
        'am3-s19xp', 'S19 XP', 'BHB56801/56802, 110 BM1366 chips',
        'The package supplies exact kernel/DTB identity; no persistent writer geometry is admitted.',
        'Build the exact am3-s19xp package and validate its signed manifest locally',
        'Exact storage, boot selection, backup/readback and restore transaction are unfinished.',
    ),
    'am3-aml-s19jxp': AmlogicInstallCard(
        'am3-s19jxp', 'S19j XP', 'BHB56804, 110 BM1366 chips',
        'The package supplies exact kernel/DTB identity; no persistent writer geometry is admitted.',
        'Build the exact am3-s19jxp package and validate its signed manifest locally',
        'Exact storage, boot selection, backup/readback and restore transaction are unfinished.',
    ),
}
