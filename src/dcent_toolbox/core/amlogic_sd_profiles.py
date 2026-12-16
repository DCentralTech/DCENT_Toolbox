# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""Literal identities for ordinary AML host input sets, not hardware support.

Whole archive and member identities were independently joined to the held public
sources. Sharing this immutable policy data does not share either phase's I/O,
ZIP or manifest implementation. No model detection or execution is authorized.
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ArchiveProfile:
    profile_id: str
    label: str
    schema: str
    archive_bytes: int
    archive_sha256: str
    stock_archive_bytes: int
    stock_archive_sha256: str
    loader_bytes: int
    loader_sha256: str
    stock_member: str
    members: tuple[tuple[str, int, str], ...]


PROFILES: tuple[ArchiveProfile, ...] = (
    ArchiveProfile(
        's19k-aml-v1.2.6',
        'S19k Pro AML v1.2.6 (archive identity only)',
        'dcent.s19k-aml-resolved-host-inputs/v1',
        41638348,
        'b4a8a6bb28d3f8ef50eb5d42a425af6982d0b70e168e9bd1195431b430464541',
        25534852,
        '1f15f0f586ec46d5957bc7b6e11b5d8038953e4995df4cf2322d3aaa54417bad',
        818688,
        '5438fb730e9610bfdbb96c454d92cfb626980f21a358f695f9b2c155a7bf3691',
        'downgrade/aml_sdc_burn.UBOOT.ENC',
        (
            ('aml_autoscript', 288, '7450a332a0697e8a358cf12d87346f06b15c4c5541fc0ac42827ca450f540a21'),
            ('aml_boot_package.enc', 19205860, 'bf21b6efd1faf7bb1982df9d195263c87a2e22fc97e742532283e0ac3c006e30'),
            ('aml_sdc_burn.ini', 602, 'a37b0bd7b0fd1442b4ee84a5e824808326990ee3f83155eefabcf5a820f70744'),
            ('aml_sdc_burn.UBOOT.ENC', 131, 'a9d64cb744e987d249f6feeac35c0294248f802a425e6db0665733f904a1f7b5'),
            ('aml_upgrade_package_enc.img', 22991024, 'be2a3e147d0de0bda57404c78a41da4fde9aa9554ffac5c8e32cdbc6c6212b74'),
        ),
    ),
    ArchiveProfile(
        's19jpro-aml-v1.2.6',
        'S19j Pro AML v1.2.6 (archive identity only)',
        'dcent.amlogic-resolved-host-inputs/v2',
        41639809,
        '7888c97c08fa34aa83bbc0c36b01b84940ef4897462f1ac7c5e30e77dd1bb252',
        25534852,
        '1f15f0f586ec46d5957bc7b6e11b5d8038953e4995df4cf2322d3aaa54417bad',
        818688,
        '5438fb730e9610bfdbb96c454d92cfb626980f21a358f695f9b2c155a7bf3691',
        'downgrade/aml_sdc_burn.UBOOT.ENC',
        (
            ('aml_autoscript', 288, '49184f603573a4250d2bce55fdc7ee24605ca0339ce7d4976f57c3e9b88c02c0'),
            ('aml_boot_package.enc', 19207224, 'da95e907334bc620bf8559d939cceb431f4dd23a86b661aee2ed923799e34d9b'),
            ('aml_sdc_burn.ini', 602, 'a37b0bd7b0fd1442b4ee84a5e824808326990ee3f83155eefabcf5a820f70744'),
            ('aml_sdc_burn.UBOOT.ENC', 131, 'a9d64cb744e987d249f6feeac35c0294248f802a425e6db0665733f904a1f7b5'),
            ('aml_upgrade_package_enc.img', 22991024, 'be2a3e147d0de0bda57404c78a41da4fde9aa9554ffac5c8e32cdbc6c6212b74'),
        ),
    ),
    ArchiveProfile(
        's19jpro-a-aml-v1.2.6',
        'S19j Pro A AML v1.2.6 (archive identity only)',
        'dcent.amlogic-resolved-host-inputs/v2',
        41627124,
        '2ca63deae40753aa952d490f708773a48b8b869f556f27431e8117f8e37d9c10',
        25534852,
        '1f15f0f586ec46d5957bc7b6e11b5d8038953e4995df4cf2322d3aaa54417bad',
        818688,
        '5438fb730e9610bfdbb96c454d92cfb626980f21a358f695f9b2c155a7bf3691',
        'downgrade/aml_sdc_burn.UBOOT.ENC',
        (
            ('aml_autoscript', 288, 'a00f8aa4434bb44722050de41ed220046233aa467f86d1644ecb9af8db29025f'),
            ('aml_boot_package.enc', 19195588, '18745d2c477e95b084681b7c8c9271c78b7c110f99570a227614d05b1bc32931'),
            ('aml_sdc_burn.ini', 602, 'a37b0bd7b0fd1442b4ee84a5e824808326990ee3f83155eefabcf5a820f70744'),
            ('aml_sdc_burn.UBOOT.ENC', 131, 'a9d64cb744e987d249f6feeac35c0294248f802a425e6db0665733f904a1f7b5'),
            ('aml_upgrade_package_enc.img', 22991024, 'be2a3e147d0de0bda57404c78a41da4fde9aa9554ffac5c8e32cdbc6c6212b74'),
        ),
    ),
    ArchiveProfile(
        's19j-plus-aml-v1.2.6',
        'S19j Plus AML v1.2.6 (archive identity only)',
        'dcent.amlogic-resolved-host-inputs/v2',
        41642124,
        '93dd75a936a8a6b025703a1d4dd7a6dde035fb404ff8770c323c52d20bc8a3a6',
        25534852,
        '1f15f0f586ec46d5957bc7b6e11b5d8038953e4995df4cf2322d3aaa54417bad',
        818688,
        '5438fb730e9610bfdbb96c454d92cfb626980f21a358f695f9b2c155a7bf3691',
        'downgrade/aml_sdc_burn.UBOOT.ENC',
        (
            ('aml_autoscript', 288, '4196a4c21176b718feaa3cec9cee8d7d36e4d519e0f59cc9a623250da360a6b7'),
            ('aml_boot_package.enc', 19208680, 'b82ea13c848c2c8e9718ecaab794018d1fd1c188cbd169e0dd15b186e1a75c1f'),
            ('aml_sdc_burn.ini', 602, 'a37b0bd7b0fd1442b4ee84a5e824808326990ee3f83155eefabcf5a820f70744'),
            ('aml_sdc_burn.UBOOT.ENC', 131, 'a9d64cb744e987d249f6feeac35c0294248f802a425e6db0665733f904a1f7b5'),
            ('aml_upgrade_package_enc.img', 22991024, 'be2a3e147d0de0bda57404c78a41da4fde9aa9554ffac5c8e32cdbc6c6212b74'),
        ),
    ),
    ArchiveProfile(
        's19j-xp-aml-v1.2.6',
        'S19j XP AML v1.2.6 (archive identity only)',
        'dcent.amlogic-resolved-host-inputs/v2',
        41631786,
        '7a3ba909ce99da3b8e057cf71dd0b842e871c691d25fdbbc8c99bddbd421e562',
        25534852,
        '1f15f0f586ec46d5957bc7b6e11b5d8038953e4995df4cf2322d3aaa54417bad',
        818688,
        '5438fb730e9610bfdbb96c454d92cfb626980f21a358f695f9b2c155a7bf3691',
        'downgrade/aml_sdc_burn.UBOOT.ENC',
        (
            ('aml_autoscript', 288, 'f261d12f1bffc6ef86c7aec843e712346869bdfa20ddd463426106b08b43576e'),
            ('aml_boot_package.enc', 19199832, '8d19e6188fd272c1ac307f531cc6306181d8a87d5f1eaa314ca3331d644b5faa'),
            ('aml_sdc_burn.ini', 602, 'a37b0bd7b0fd1442b4ee84a5e824808326990ee3f83155eefabcf5a820f70744'),
            ('aml_sdc_burn.UBOOT.ENC', 131, 'a9d64cb744e987d249f6feeac35c0294248f802a425e6db0665733f904a1f7b5'),
            ('aml_upgrade_package_enc.img', 22991024, 'be2a3e147d0de0bda57404c78a41da4fde9aa9554ffac5c8e32cdbc6c6212b74'),
        ),
    ),
    ArchiveProfile(
        's19xp-aml-v1.2.6',
        'S19 XP AML v1.2.6 (archive identity only)',
        'dcent.amlogic-resolved-host-inputs/v2',
        41641315,
        '8b1a3a16c752deeb50e4fc03fea0bfe64fce84ea612e7b4f022656ad9cf8cf41',
        25534852,
        '1f15f0f586ec46d5957bc7b6e11b5d8038953e4995df4cf2322d3aaa54417bad',
        818688,
        '5438fb730e9610bfdbb96c454d92cfb626980f21a358f695f9b2c155a7bf3691',
        'downgrade/aml_sdc_burn.UBOOT.ENC',
        (
            ('aml_autoscript', 288, '6f1512712420f64f4f6cd43b2a730545c71bc2a3d4a887233aed2ec21b49705b'),
            ('aml_boot_package.enc', 19209884, '41d64d7c6c924bd2b804b1f2b07a4657cc12ee6215df08d9174a28fe1a435870'),
            ('aml_sdc_burn.ini', 602, 'a37b0bd7b0fd1442b4ee84a5e824808326990ee3f83155eefabcf5a820f70744'),
            ('aml_sdc_burn.UBOOT.ENC', 131, 'a9d64cb744e987d249f6feeac35c0294248f802a425e6db0665733f904a1f7b5'),
            ('aml_upgrade_package_enc.img', 22991024, 'be2a3e147d0de0bda57404c78a41da4fde9aa9554ffac5c8e32cdbc6c6212b74'),
        ),
    ),
    ArchiveProfile(
        's21-aml-v1.2.6',
        'S21 AML v1.2.6 (archive identity only)',
        'dcent.amlogic-resolved-host-inputs/v2',
        41632887,
        'b24730482162990ac131f20969ea48c37da720770c7a82c9445ace53996ca59b',
        25534852,
        '1f15f0f586ec46d5957bc7b6e11b5d8038953e4995df4cf2322d3aaa54417bad',
        818688,
        '5438fb730e9610bfdbb96c454d92cfb626980f21a358f695f9b2c155a7bf3691',
        'downgrade/aml_sdc_burn.UBOOT.ENC',
        (
            ('aml_autoscript', 288, '522bf6bf96622b82997168f5c8a4beffeb1544f7e0ad15a9c15a7ff7272c5584'),
            ('aml_boot_package.enc', 19201300, '9eae573e1951b2a0dd56bd730b5c1ee1acd8e5eeb932d62b5085c3560b58366d'),
            ('aml_sdc_burn.ini', 602, 'a37b0bd7b0fd1442b4ee84a5e824808326990ee3f83155eefabcf5a820f70744'),
            ('aml_sdc_burn.UBOOT.ENC', 131, 'a9d64cb744e987d249f6feeac35c0294248f802a425e6db0665733f904a1f7b5'),
            ('aml_upgrade_package_enc.img', 22991024, 'be2a3e147d0de0bda57404c78a41da4fde9aa9554ffac5c8e32cdbc6c6212b74'),
        ),
    ),
    ArchiveProfile(
        's21pro-aml-v1.2.6',
        'S21 Pro AML v1.2.6 (archive identity only)',
        'dcent.amlogic-resolved-host-inputs/v2',
        41646528,
        '95044b56fa46b4d94a3d5ac94cdf6138a3774ce458de39b7f7c6a97238a3865d',
        25534852,
        '1f15f0f586ec46d5957bc7b6e11b5d8038953e4995df4cf2322d3aaa54417bad',
        818688,
        '5438fb730e9610bfdbb96c454d92cfb626980f21a358f695f9b2c155a7bf3691',
        'downgrade/aml_sdc_burn.UBOOT.ENC',
        (
            ('aml_autoscript', 288, 'c1a5a28debf0bec42a5dc98c036ef51b7821c80a91670ac77839e449e9fe9b02'),
            ('aml_boot_package.enc', 19214544, '4bda0b786fa1d8c7969d4f2d9c0e74bf47e25076687c6a18169998d07cdfb3d8'),
            ('aml_sdc_burn.ini', 602, 'a37b0bd7b0fd1442b4ee84a5e824808326990ee3f83155eefabcf5a820f70744'),
            ('aml_sdc_burn.UBOOT.ENC', 131, 'a9d64cb744e987d249f6feeac35c0294248f802a425e6db0665733f904a1f7b5'),
            ('aml_upgrade_package_enc.img', 22991024, 'be2a3e147d0de0bda57404c78a41da4fde9aa9554ffac5c8e32cdbc6c6212b74'),
        ),
    ),
    ArchiveProfile(
        's21plus-aml-v1.2.6',
        'S21 Plus AML v1.2.6 (archive identity only)',
        'dcent.amlogic-resolved-host-inputs/v2',
        41646870,
        'a2ff5ec9963ff6ccdc81760c5691e6e6d14bf1f0187feb5c3efd1a24222fa001',
        25534852,
        '1f15f0f586ec46d5957bc7b6e11b5d8038953e4995df4cf2322d3aaa54417bad',
        818688,
        '5438fb730e9610bfdbb96c454d92cfb626980f21a358f695f9b2c155a7bf3691',
        'downgrade/aml_sdc_burn.UBOOT.ENC',
        (
            ('aml_autoscript', 288, '86f2edf5339886d025ae1f83dbd7742081f8c5d3b55cf4773620999bca16dada'),
            ('aml_boot_package.enc', 19215640, '1a5969b54d8b093bd6855855c05154d88756f944e476f5658349408415e57be8'),
            ('aml_sdc_burn.ini', 602, 'a37b0bd7b0fd1442b4ee84a5e824808326990ee3f83155eefabcf5a820f70744'),
            ('aml_sdc_burn.UBOOT.ENC', 131, 'a9d64cb744e987d249f6feeac35c0294248f802a425e6db0665733f904a1f7b5'),
            ('aml_upgrade_package_enc.img', 22991024, 'be2a3e147d0de0bda57404c78a41da4fde9aa9554ffac5c8e32cdbc6c6212b74'),
        ),
    ),
    ArchiveProfile(
        's21xp-aml-v1.2.6',
        'S21 XP AML v1.2.6 (archive identity only)',
        'dcent.amlogic-resolved-host-inputs/v2',
        41641244,
        '8cbc6213dba13ca23dac86526320ed55dcbf52e70b6f663a8017a8fdbafe3fe1',
        25534852,
        '1f15f0f586ec46d5957bc7b6e11b5d8038953e4995df4cf2322d3aaa54417bad',
        818688,
        '5438fb730e9610bfdbb96c454d92cfb626980f21a358f695f9b2c155a7bf3691',
        'downgrade/aml_sdc_burn.UBOOT.ENC',
        (
            ('aml_autoscript', 288, 'c1a5a28debf0bec42a5dc98c036ef51b7821c80a91670ac77839e449e9fe9b02'),
            ('aml_boot_package.enc', 19209340, '246afbaff0af1cafe86ba6d87561bef1573fa03735bd3f763a5d5a8f9241e03f'),
            ('aml_sdc_burn.ini', 602, 'a37b0bd7b0fd1442b4ee84a5e824808326990ee3f83155eefabcf5a820f70744'),
            ('aml_sdc_burn.UBOOT.ENC', 131, 'a9d64cb744e987d249f6feeac35c0294248f802a425e6db0665733f904a1f7b5'),
            ('aml_upgrade_package_enc.img', 22991024, 'be2a3e147d0de0bda57404c78a41da4fde9aa9554ffac5c8e32cdbc6c6212b74'),
        ),
    ),
    ArchiveProfile(
        't21-aml-v1.2.6',
        'T21 AML v1.2.6 (archive identity only)',
        'dcent.amlogic-resolved-host-inputs/v2',
        41652471,
        'a90c1c9bc85636edbd49f57639c94239a1302d8d5ef0e823eb46795a6f0887c3',
        25534852,
        '1f15f0f586ec46d5957bc7b6e11b5d8038953e4995df4cf2322d3aaa54417bad',
        818688,
        '5438fb730e9610bfdbb96c454d92cfb626980f21a358f695f9b2c155a7bf3691',
        'downgrade/aml_sdc_burn.UBOOT.ENC',
        (
            ('aml_autoscript', 288, '56864abcee44b6e556a54b3d9b33c01617250233a0c976a3e9fbedc8e185b85d'),
            ('aml_boot_package.enc', 19221152, 'd2a2769fe1f5aa2e83ded53bc14af772ed9b8c879552572cbf0090d60e336644'),
            ('aml_sdc_burn.ini', 602, 'a37b0bd7b0fd1442b4ee84a5e824808326990ee3f83155eefabcf5a820f70744'),
            ('aml_sdc_burn.UBOOT.ENC', 131, 'a9d64cb744e987d249f6feeac35c0294248f802a425e6db0665733f904a1f7b5'),
            ('aml_upgrade_package_enc.img', 22991024, 'be2a3e147d0de0bda57404c78a41da4fde9aa9554ffac5c8e32cdbc6c6212b74'),
        ),
    ),
)
