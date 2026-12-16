# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Exact, host-only AM2 Xilinx vendor recovery-media preparation.

The held corpus contains two incompatible AM2 SD generations.  S17/T17
archives contain a kernel, DTB, ramdisk, and OTA capsule but no first-stage
loader.  Modern Xilinx archives contain a complete 52,429,312-byte disk image
whose FAT16 recovery partition carries a target-unique ``BOOT.BIN`` and
target-unique signed vendor payload.  The latter is useful as byte-exact
recovery media, but its signatures do not authorize DCENT payload replacement.

This module verifies those exact local artifacts and can materialize a
byte-identical regular ``.img`` plus a manifest.  It never contacts hardware,
opens a block device, mutates NAND, changes a boot environment, or substitutes
payload bytes.  Output creation is explicit, acknowledgement-gated, and
exclusive: existing paths are never overwritten or removed.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import struct
import tarfile
from typing import Optional
from zipfile import BadZipFile, ZipFile

from dcent_toolbox.core.am2_xilinx_held_media_census import HELD_XILINX_MEDIA

__all__ = [
    "AM2_XILINX_RECOVERY_PROFILES",
    "Am2XilinxArtifact",
    "Am2XilinxRecoveryAnalysis",
    "Am2XilinxRecoveryError",
    "Am2XilinxRecoveryResult",
    "analyze_am2_xilinx_recovery",
    "prepare_am2_xilinx_recovery_artifact",
]


IMAGE_BYTES = 52_429_312
MAX_SOURCE_BYTES = 72 * 1024 * 1024
MANIFEST_SCHEMA = "dcentos.am2_xilinx_vendor_recovery.v1"
COMMON_XIL_ARTIFACTS: dict[str, tuple[int, str]] = {
    "devicetree.dtb": (
        8_043,
        "89c8fc15d63c29aed9921551ce96f56edb85db79033de77101b57b0f4bd6dd9b",
    ),
    "devicetree.dtb.sig": (
        256,
        "41aa0568962ab26c72cb74eca2bbdc035422237cb27880ef794067149e227be4",
    ),
    "MINER.BTM": (
        2_048,
        "a5443fbfebd548332e31e23576bdd62e5c6607724ed344d9b36d76a0e0a017ce",
    ),
    "miner.btm.sig": (
        256,
        "4e81c666b82a0096fff729b32e0bb93a47efc3d21cbc3bf6e3162ecd313d0533",
    ),
    "uEnv.txt": (
        70,
        "bb52d354c7e8313f89031596a0bd9b54e35d0d08fab41d94c07266f23d222ba6",
    ),
    "uImage": (
        4_057_312,
        "c9c4d287896946a0f1387d047f93d799dc38d7591090b4e7cc947874a8eb5fd7",
    ),
    "uImage.sig": (
        256,
        "f96bbc804262be15f96305ec5224af0510335584980f1096ef641585516114fd",
    ),
}


class Am2XilinxRecoveryError(ValueError):
    """An AM2 recovery source or output boundary failed closed."""


@dataclass(frozen=True)
class _Profile:
    target: str
    model: str
    asic: str
    source_form: str
    archive_name: str
    archive_sha256: str
    image_name: str
    image_sha256: str
    boot_sha256: str
    boot_marker_hex: str
    update_sha256: str
    update_sig_sha256: str
    dcent_build_target: str
    default_raw_relative: str = ""
    source_relative: str = ""


def _held_tar_profile(
    target: str,
    image_sha256: str,
    boot_sha256: str,
    boot_marker_hex: str,
    update_sha256: str,
    update_sig_sha256: str,
) -> _Profile:
    """Bind one inner recovery image to its exact outer census identity."""

    held = HELD_XILINX_MEDIA[target]
    if held.archive_format != "tar-gzip" or len(held.expected_member_names) != 1:
        raise RuntimeError(f"held recovery profile {target} is not a one-image tar-gzip")
    return _Profile(
        target=target,
        model=held.model,
        asic="exact ASIC/controller identity requires independent physical evidence",
        source_form="tar-gzip-raw-disk",
        archive_name=Path(held.relative_path).name,
        archive_sha256=held.sha256,
        image_name=held.expected_member_names[0],
        image_sha256=image_sha256,
        boot_sha256=boot_sha256,
        boot_marker_hex=boot_marker_hex,
        update_sha256=update_sha256,
        update_sig_sha256=update_sig_sha256,
        dcent_build_target="",
        source_relative=held.relative_path,
    )


AM2_XILINX_RECOVERY_PROFILES: dict[str, _Profile] = {
    "am2-xil-s17": _Profile(
        "am2-xil-s17",
        "Antminer S17",
        "BM1397",
        "legacy-files-zip",
        "SD-Antminer-S17-awesome-incl-license-2.0.4.zip",
        "dc5dc0e06c57fc2597c726372eac2078b03c5b176f2a269a56dcc8fcce105d27",
        "",
        "",
        "",
        "",
        "",
        "",
        "am2-s17p",
    ),
    "am2-xil-t17": _Profile(
        "am2-xil-t17",
        "Antminer T17",
        "BM1396/BM1397 evidence conflict",
        "legacy-files-zip",
        "SD-Antminer-T17-awesome-incl-license-2.0.4.zip",
        "50b51a0917a23a183e96694478cd7767f120e75dff11a798e0315255f45ffa21",
        "",
        "",
        "",
        "",
        "",
        "",
        "",
    ),
    "am2-xil-l7": _Profile(
        "am2-xil-l7",
        "Antminer L7",
        "exact ASIC/controller identity requires independent physical evidence",
        "tar-gzip-raw-disk",
        "vnishfarm-l7-xil-sd-v1.2.6-rc5-install.tar.gz",
        "29818a589c72aebc5a0128ace6c7fd8366a27b64e2eed256501ec63095bfe599",
        "vnishfarm-l7-xil-sd-v1.2.6-rc5-install.img",
        "00f38de3d8bbddbfe00e797b845874bca9a8114d4f92186843797fe7e1a0e74f",
        "2775a25fd9b97e7d7dcc30b8bd35eed2f9d760014a96c059eca85a638856d95e",
        "dbd7",
        "1709924d75a9d37fe3c24c1ff6c5c736b4fe027dbfa7f0d161cd017c5a2a1b24",
        "77349e3adf0e6d8edcf4c6dc957933cf8d588abd0a0a53a21498a1ca1c1b8b1f",
        "",
        source_relative=(
            "research/firmware-archive/vnish-farm-2026-05-01/"
            "antminer/v1.2.6-rc5/L7/"
            "vnishfarm-l7-xil-sd-v1.2.6-rc5-install.tar.gz"
        ),
    ),
    "am2-xil-s19": _Profile(
        "am2-xil-s19",
        "Antminer S19",
        "BM1398",
        "raw-disk",
        "SD-awesome-s19-xil-sd-v1.2.6-install.zip",
        "bcdf9615db8c770948e44f7a7067ca8c7556525dc99808061bf1331f004e50e9",
        "awesome-s19-xil-sd-v1.2.6-install.img",
        "b6fe2c8eb4958c15e8b4d0b39afb7ef82124792fbba4e3ecc6d771d382197868",
        "700dcf85832d7b8c41f164f91fa0672bfee8b61e778f497f7c89c12aed19d8d3",
        "10b9",
        "fe033ec1bc549427f0cc49a3fb0b8afe948cec895cb5816a0027069cee281f03",
        "961ec98a1a1e512d6f4673b712b6560089a5d9a9f0ca71f9f90240f38d312db6",
        "",
        "research/extractions/vnish-firmware-2026-05-14-batch/"
        "s19-xil-v1.2.6/awesome-s19-xil-sd-v1.2.6-install.img",
    ),
    "am2-xil-s19j": _Profile(
        "am2-xil-s19j",
        "Antminer S19j",
        "BM1362",
        "raw-disk",
        "SD-awesome-s19j-xil-sd-v1.2.6-install.zip",
        "5c7e9f011f9db973739efd26665852902ecf959514c2f9fa149978e39d407cf8",
        "awesome-s19j-xil-sd-v1.2.6-install.img",
        "a7ae0f7b2b7c47d0586940cc9701b9b2a44f861381d01dcd31f81c618f5e5a85",
        "4c641adbd4f9e6e622c3a0f2ea9d749ec17b2ea6d757a116b9e2a289104e6010",
        "fbc2",
        "328a9c484dcc3b71047a55d33f1b805de97804a81c2978fef2a97b5d9c956e8f",
        "b52cb64db3eee86323c6656e873b950e1e770e32e7576ed30f20a4e89ae18699",
        "",
        "research/extractions/vnish-firmware-2026-05-14-batch/"
        "s19j-xil-v1.2.6/awesome-s19j-xil-sd-v1.2.6-install.img",
    ),
    "am2-xil-s19jpro": _Profile(
        "am2-xil-s19jpro",
        "Antminer S19j Pro",
        "BM1362",
        "raw-disk",
        "SD-awesome-s19jpro-xil-sd-v1.2.6-install.zip",
        "12912632da33986993a28a176b095192c851aa61ff73ee7db5a93b783d4f1941",
        "awesome-s19jpro-xil-sd-v1.2.6-install.img",
        "0d6442db1d490573492c160d331b3d64bc32f3d2d53cfc031bbe7062410b921e",
        "e473b6857b2039d40a1407934fc5b7ee82ddb04f41f376b42ccedd38f888563e",
        "9cc9",
        "190e3dda577a2817268f487aadb8302a3753110c260b8f8d4645fd8f2e1814e2",
        "85582d97684c8b876113704fa2d8fece6d8f7c7b72820aded3a739310e4850fe",
        "am2-s19j",
        "research/extractions/vnish-farm/s19jpro/"
        "awesome-1.2.6-xil-sd-install/awesome-s19jpro-xil-sd-v1.2.6-install.img",
    ),
    "am2-xil-s19pro": _Profile(
        "am2-xil-s19pro",
        "Antminer S19 Pro",
        "BM1398",
        "raw-disk",
        "SD-awesome-s19pro-xil-sd-v1.2.6-install.zip",
        "af649380e1268458bb60eb68089e143bd5672690ca39ad31b06a6a48784970dd",
        "awesome-s19pro-xil-sd-v1.2.6-install.img",
        "a6b7c268ea1a644b5ada9b0cd5f98a793fea8c6c021742c8ccdb6dfdc4e124a3",
        "8b6d4f440bcc9bf694217c253997b4f9eecc9e57f429ba1a66d3fc768d399809",
        "c3e5",
        "c8edc73e6c985cc30ffa851f2065cabc5b22149d677880073225fb0597b7d3ce",
        "d49f5bfb3cc577d67d9b4fafb35368e7ce4763c088ebcf699b3fac44d04f87d0",
        "am2-s19pro",
        "research/extractions/vnish-farm/s19pro/"
        "awesome-1.2.6-xil-sd-install/awesome-s19pro-xil-sd-v1.2.6-install.img",
    ),
    "am2-xil-s19xp": _Profile(
        "am2-xil-s19xp",
        "Antminer S19 XP",
        "BM1366",
        "raw-disk",
        "SD-awesome-s19xp-xil-sd-v1.2.6-install.zip",
        "08fe2536f91f6d86ebdbbdf6d2387c210998a7551f657a9e3b56320028b2c214",
        "awesome-s19xp-xil-sd-v1.2.6-install.img",
        "c154285d01f5a7685249d1c8af4e3d54b32a96a7e0c43b2e6e85bbdf85fc8498",
        "f421bc6ca26d12d88c298a1947e604a8e5f3670d0bc60ced918b23739cb405be",
        "5ac9",
        "4003c658d6bc38cc259997fb3d7bf14312122fc1a86b619b31b4fdf3ff764cc1",
        "6545105c0546405b4f140efac107ed72f5ef96760eeb5416902ab06129430fdd",
        "",
    ),
    "am2-xil-t19": _Profile(
        "am2-xil-t19",
        "Antminer T19",
        "BM1398",
        "raw-disk",
        "SD-awesome-t19-xil-sd-v1.2.6-install.zip",
        "27cba262ee43e445dba1d830d624af79a54256682b4db33b14f53608f2e84de9",
        "awesome-t19-xil-sd-v1.2.6-install.img",
        "8a413a3f83755df6358da97e8a6365119dedb8e8bcf062c6183c35c8a222b7e8",
        "daa1c0295b627f10bbec756f8afe52105582abd137cecf595ad8582d93491969",
        "61cc",
        "3b0d3f15a77504cedf8873e466917ba8c995190f1ff47bd03d81b9e4ba8dc6b1",
        "cfed3d100ce1f07af586ca1ce7f3419fa36bd67a2776b956c18d08936bd8169d",
        "",
    ),
    "am2-xil-t21": _Profile(
        "am2-xil-t21",
        "Antminer T21",
        "BM1368",
        "raw-disk",
        "SD-awesome-t21-xil-sd-v1.2.6-install.zip",
        "f08a1bad5c59c0ea3ab48cf52eb24d565b4eb8bfcc753cd4d252b88395af3e3d",
        "awesome-t21-xil-sd-v1.2.6-install.img",
        "4c15687ff62148d2f7750e7ec2a1ed3d92505e7de9980643546af2a13cd80e45",
        "b4afca9c90c4d9fc842c283dc28b2bee70a9a853b554fa2dba34e3c2d9b25b77",
        "d6cb",
        "72f116be7f2c31de6df8f921c90527e6656de5a998c7f566f2fbab4872b53270",
        "40cfb40da7e2974c5c6f96b9ce8d755f90b4efc33d1ae253d2c2068a15ef66e8",
        "",
        "research/extractions/vnish-firmware-2026-05-14-batch/"
        "t21-xil-v1.2.6/awesome-t21-xil-sd-v1.2.6-install.img",
    ),
    "am2-xil-s21-hydro": _Profile(
        "am2-xil-s21-hydro",
        "Antminer S21 Hydro",
        "BM1370",
        "raw-disk",
        "SD-awesome-s21-hydro-xil-sd-v1.2.6-install.zip",
        "6108f4a604a26cfa81cf886514c7e43526968395712e972c6b551cd85b37a51d",
        "awesome-s21-hydro-xil-sd-v1.2.6-install.img",
        "f5806a51bdc012ccb8275795da1eef4118c6c84674e7e9648956121ce74b9162",
        "ef072eacaef9296e61efc946ab46a6c156ab5a8fb53bbfc47ced71fd3a254363",
        "2cc2",
        "b6164c77213c6e736c05dd5dc526a99fbdba8124c030bd7300940ee95a01ed75",
        "e904818d9e7aabc909a8c0e9cb961fa978a6878678cd37949672739a03d74652",
        "",
        "research/extractions/vnish-firmware-2026-05-14-batch/"
        "s21-hydro-xil-v1.2.6/awesome-s21-hydro-xil-sd-v1.2.6-install.img",
    ),
}

AM2_XILINX_RECOVERY_PROFILES.update(
    {
        "am2-xil-s19-88": _held_tar_profile(
            "am2-xil-s19-88",
            "6bc43cbf6671c61c11bad1401e1605141aab29d95c8c03021fb373f6f983acc1",
            "fe5d27c40d5e67b41814a8029469f90be6e04ef0a523cdb09c5234d7e9a35eeb",
            "1408",
            "28f4cf85879d9d0a3a81f6889ea2c0958ca597e966503a3c5fb25b09ea093020",
            "6e48a8d88769b447257c6af754b90c742e40f3ce3904d6fc6beb0c16c381c753",
        ),
        "am2-xil-s19-hydro": _held_tar_profile(
            "am2-xil-s19-hydro",
            "f4f770968e19dec36784fdafb65e486818dbe391674c80d032e1908d1947e192",
            "f5c63b3c3137f5477abdc0077c94a4bd2109b251983eec04e60d8556d0d6e822",
            "33e4",
            "64a35c88081eba9a1cf4b0b62b5dc5e37337e9e1bd8cf60d2bd70887565913b4",
            "b0749d750908a3c1bf43128dae8e362d3a899ed92d37700b23a7b1bf05b2030f",
        ),
        "am2-xil-s19a": _held_tar_profile(
            "am2-xil-s19a",
            "7f1685cc970fcdb7c8f0d38d0d970ff192337d77f427896b3e5082f76aa85822",
            "7bb885ff6dabe5c2452c2d5ffc74f3edcee7f0c6d9923228d356d8a4027d81d3",
            "f4ef",
            "fed9d929dacb5bdf850e312274e3c310ec4c29b3f5105006a713d15fbf8d7e36",
            "bc020e572853db3ef1c378ae467adfad7df4c07e7dc905e5f432da806826e03e",
        ),
        "am2-xil-s19apro": _held_tar_profile(
            "am2-xil-s19apro",
            "e38ce1d9d8c0ca9c68f5ab17db627877cab120864879e56ad58374448e229825",
            "0e80f4e84e406b75107a0b7954040c536cc93e9881431880d7e8b2aa4b15c766",
            "2180",
            "280ddd47995ffe6eb6273761cc93363eab8e0a2f69fc7de660a18862b485f20d",
            "34b36875a471a64e76d6e6525bd6bb8146c9abf2bde98f3edae36ffd2ff8fb0a",
        ),
        "am2-xil-s19e-xp-hydro": _held_tar_profile(
            "am2-xil-s19e-xp-hydro",
            "a49caeef7ecdaa36a9d7ff77abbf585d36dccc640553c24f853cc918dc8f9cc2",
            "3f4f4da65139e9f8ab8b75a58617fc74f3488901be6696ea8aa44c17edcc8b57",
            "4aec",
            "67b40597310ff47139814860fdf31c29f139c56440634ecb74344cd7377092e4",
            "da622257a934eab8e12e263d45e304efb29be4efeb24f5cfe18fd6951407db64",
        ),
        "am2-xil-s19i": _held_tar_profile(
            "am2-xil-s19i",
            "eb489f0c46681b7a0cb087650f7000224169babed75022202c7fe7f51996a0e6",
            "5452355ade3ea6d4e0a42896086168a0f2f1ec282fdc5b4f16c2961aeead91e2",
            "03ed",
            "595594e6ae0323409d47ba267c6e83bf3af0caf67d244c9cf626747b8474f96f",
            "f02150f73c4e2983608d1d9787f04b1000fb50b48df5138da7a62bb6a9b1a08f",
        ),
        "am2-xil-s19j-plus": _held_tar_profile(
            "am2-xil-s19j-plus",
            "09a4502ddfa404e4749ff69f629c328ce5dc7b132c93ad56b0c042a1667590b8",
            "b995e97e287dc78921479706f3595f7c1df1a82ba16f0870510cc41a3e5fc4da",
            "22e2",
            "5384960043c94b24c2a122e70de7e63d3a6be89528bc049a7d60ed9762d266b6",
            "5898bdaa1ba9948ca174cac065e2bef518ce577ffe64f4587cd7bdb53edffaa7",
        ),
        "am2-xil-s19j-xp": _held_tar_profile(
            "am2-xil-s19j-xp",
            "5506afa920af38ff5ef022918ffe3f2e201ebff08235049145bab2d147834e68",
            "338270e5d4e2b470d5a13cc7e895aa3678c3d94af04f3c007a14ddfcc23b81a6",
            "5ee9",
            "c6544e6739b062420e2de41b20d6cbbf792a465e8143fd30927b00fd2b223dd6",
            "95785c92726167bacd9b3a8da383594b007e17cd7018c57f20a01f5b263b7c7e",
        ),
        "am2-xil-s19jpro-plus": _held_tar_profile(
            "am2-xil-s19jpro-plus",
            "94e8a581865ad8ba061b878cd07d8027cc4b043f73cf52c6328baebe127ee051",
            "094b699361ceffa9f74abc7fc4e4873e8d11e181f73c3e53cd829e7d156f1b9f",
            "06f6",
            "f496627d21aa928d2c1823045f42d3882eab6c64094873ea7ded3ae658ade224",
            "aee09db8feb84378a47bbec6758b15804495347a6e88f45071593dad2135a1c4",
        ),
        "am2-xil-s19kpro": _held_tar_profile(
            "am2-xil-s19kpro",
            "ba4ec9d549f9f3d2261803e8bc93490a5ee6ccc1f87ac5fc4892d5229d53875f",
            "6e4142346209e2cc233c082fec63ce261cbcf2bc14e5553d173275be74cf6295",
            "3af8",
            "8ef4c677354f4b085abf8b7bbcf2b1a980a8caab47471ee3fe822dfbc70bee56",
            "1c971ae461e9568acf41de4e512909e07a3974c49943c669043e22e66a4b06c2",
        ),
        "am2-xil-s19pro-a": _held_tar_profile(
            "am2-xil-s19pro-a",
            "ba304929dd27401d08ead1f0eb428201e86ba9d06d516d853d7beb19172e2e79",
            "281dec275ba49ee371be14aecfc5d5b94ed91efcca25ce0068cd6f1c1de8de31",
            "4eea",
            "202cb462cba67a6133efe61ebd5bab43f4c6015a743d7567e79b8320209c2435",
            "5c1b67210de163229527e6075c0062bf64f0aeecaf1c520f34a99bad5d08608e",
        ),
        "am2-xil-s19pro-hydro": _held_tar_profile(
            "am2-xil-s19pro-hydro",
            "b8fb480ce4644b84707413cb151417c875edf00250409b43b75045c3dd1e9b75",
            "5c3c4e5240758d7413c739736968359bb154d765e6fe96c12b38ff490499601d",
            "0bfb",
            "e432d9a90950c3c16d1fe50c6708ea26cb7e2bd41fa223b192eac9e699a6fd72",
            "ac8cac3e9ffcbf6269e68df7d220b334a0ad7dc5dbc47f83caa54000b5c01b0a",
        ),
        "am2-xil-s19pro-hydro-120": _held_tar_profile(
            "am2-xil-s19pro-hydro-120",
            "0ff6d7efb360324b41999e9938440373ea29b2fedd3b6a89c1aeac245d328319",
            "52f9e3c607e7631d5aac034b6e04e723819bc2aec2e17d9a60915c52153ba0e7",
            "4709",
            "985cae1bc37837da80b168160ab88b080ff4c16b78f5c5e5e910bb0bf657ab24",
            "60260d359cc4812c9f141b48dd783fce9d57f2fde78515bfe47bd1753d7497d9",
        ),
        "am2-xil-s19pro-plus-hydro": _held_tar_profile(
            "am2-xil-s19pro-plus-hydro",
            "aec3140e78b8b059282f4036f58e685e8d3e42fed0347a378329ae7528463820",
            "7f0de4a40c149c0ab84aa6a33029371182b7f67b47fecfd697a0fc84b4e8508f",
            "6204",
            "72410fd374108902e0c18bac6b69a39579681f006d94b2c59cee02e2427af111",
            "f96faa28aabc62a6129cef520571df97894eadba76283ce18039348d98acea84",
        ),
        "am2-xil-s19xp-hydro": _held_tar_profile(
            "am2-xil-s19xp-hydro",
            "cfcec68e3ddc48e6c3e1d751ee609d5561733eee2d04af69d722e21787ccf887",
            "63bf2cb385b05fb3f141a921eb4e90e8d2774344fd4aacbafee320f4a5e7ee43",
            "f2fc",
            "87136fce06ea3217d99557c8e40f14357386ce29a2ea3bc91dccae9ddfc7970f",
            "f83a9eb8930276b466784bb93d54815667aa9e0f5528f316ec311c04ae0f4d5a",
        ),
        "am2-xil-s21plus-hydro": _held_tar_profile(
            "am2-xil-s21plus-hydro",
            "87a76675cefebacf218d4fa2c522173a89be6feeebeb9dde084ee1a0dfac8e87",
            "9c46c044bbad2f417d2ef2d9f14289fba81a61ac71e60a8ea39213e91b584d02",
            "1feb",
            "c02675d2d37ac8bc75d8f3bb601cadf7538151e87f35030f4c2fd60655e65989",
            "532da12f4190894bfc00e3b713f7aaffa783c403fcff5f9e30d971d08c7f2f28",
        ),
        "am2-xil-s21xp-hydro": _held_tar_profile(
            "am2-xil-s21xp-hydro",
            "837d2b6bb5311be1b447244eaa3a7c8db09efa77ee5b8b85183d0feffccad3b9",
            "0bc520347ef28a2d71987e1043c6bfbf636280ec50cffbab0ca697e04a152599",
            "80dc",
            "1fee95598c21ef3dd3ac056cc4850b2a47cc8be71ef935ac9d522ff5c5ce370b",
            "0726ccc9455183d05671c8e3fe15ca7ace62ff8c018f43b7a06b559f56617cce",
        ),
        "am2-xil-t19-hydro": _held_tar_profile(
            "am2-xil-t19-hydro",
            "4d2b650c0784f8d5071aa4b12436222dacf71fa89a5fc73e00d17181388ec7d6",
            "5890c8579062446358887df0b8aafeac67b079a4d632789379250e831599626f",
            "3c15",
            "53ef2253a2aae1df8f6e401c36e6c5dea5a83e7d238ef17940926aa5b22e32d1",
            "2b951d8af571ee328bb38f3860427557d1c85e27559a45b6cf7afa3c2e19935b",
        ),
        "am2-xil-t19pro-hydro": _held_tar_profile(
            "am2-xil-t19pro-hydro",
            "675827d92ee622bcac153694c8622810445c08c9580f48d4a02c44f6e697c806",
            "1a42398dd756f81c0dc3aeaa9a20d94cce063c3f904d787a19513152f25b8309",
            "8df7",
            "7f2a19ba77999078eb1331c30ae1c21d0660f6775a972f2a7bd65d5de3b51470",
            "338b2f04f7697b17d06fddd76089a5adcaf67fb58d50e108f6467b5400cd3bb1",
        ),
    }
)

_ALIASES = {
    "s17": "am2-xil-s17",
    "t17": "am2-xil-t17",
    "s19": "am2-xil-s19",
    "s19j": "am2-xil-s19j",
    "s19jpro": "am2-xil-s19jpro",
    "s19-pro": "am2-xil-s19pro",
    "s19pro": "am2-xil-s19pro",
    "s19xp": "am2-xil-s19xp",
    "t19": "am2-xil-t19",
    "t21": "am2-xil-t21",
    "s21-hydro": "am2-xil-s21-hydro",
    "s21hydro": "am2-xil-s21-hydro",
}

_LEGACY_MEMBERS: dict[str, dict[str, tuple[int, str]]] = {
    "am2-xil-s17": {
        "Antminer-S17-awesome-incl-license-2.0.4.tar.gz": (
            12_445_532,
            "50c5e2423429bb62c57cd22164de7094fb14cb026d6ce3850ab6c18952afc124",
        ),
        "devicetree.dtb": (
            7_578,
            "7df5486a4e88a159c5f22d20a51e36c40d1bbe10a3db8695f0c33fecc4dafbfb",
        ),
        "uImage": (
            4_070_312,
            "02cb4168dde354c753d2ebb3ed4a8cd6bc84beac743adec339f9d1c092e9842e",
        ),
        "uramdisk.image.gz": (
            13_288_270,
            "199446967dca4668a698b1c97324f9ddb6d4b0a1c7a2a5d22575d7267c5a417e",
        ),
    },
    "am2-xil-t17": {
        "Antminer-T17-awesome-incl-license-2.0.4.tar.gz": (
            24_843_068,
            "cb58fc88c115078caa5c33e98d9f9c123f989637d0187141cffca5f0649a30f9",
        ),
        "devicetree.dtb": (
            7_578,
            "7df5486a4e88a159c5f22d20a51e36c40d1bbe10a3db8695f0c33fecc4dafbfb",
        ),
        "uImage": (
            4_070_312,
            "02cb4168dde354c753d2ebb3ed4a8cd6bc84beac743adec339f9d1c092e9842e",
        ),
        "uramdisk.image.gz": (
            13_288_270,
            "199446967dca4668a698b1c97324f9ddb6d4b0a1c7a2a5d22575d7267c5a417e",
        ),
    },
}


@dataclass(frozen=True)
class Am2XilinxArtifact:
    name: str
    size_bytes: int
    sha256: str
    role: str
    signature_state: str


@dataclass(frozen=True)
class Am2XilinxRecoveryAnalysis:
    target: str
    model: str
    asic: str
    state: str
    source_path: str
    source_kind: str
    source_sha256: str
    expected_source_sha256: str
    image_name: str
    image_size_bytes: int
    image_sha256: str
    partition_layout_state: str
    fat_state: str
    boot_marker_hex: str
    artifacts: tuple[Am2XilinxArtifact, ...]
    exact_vendor_recovery_verified: bool
    artifact_materialization_supported: bool
    dcent_build_target: str
    blockers: tuple[str, ...]
    remaining_evidence: tuple[str, ...]
    proof_ceiling: str
    canonical_artifact_id: str
    alias_of: str
    artifact_compatibility_invariant: str
    artifact_lineage_state: str
    signature_trust_state: str
    boot_semantics_state: str
    installer_semantics_state: str
    hardware_compatibility_state: str
    console_proof_state: str
    rank38_followable: bool
    device_contact: str = "none"
    network_contact: str = "none"
    block_device_write: str = "none"
    external_media_write_authorized: bool = False
    operator_boot_authorized: bool = False
    vendor_nand_execution_authorized: bool = False
    persistent_storage_write_authorized: bool = False
    dcent_payload_substitution_authorized: bool = False
    execution_state: str = "not_started"
    proof_scope: str = "exact-local-vendor-recovery-artifact-only"

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass(frozen=True)
class Am2XilinxRecoveryResult:
    analysis: Am2XilinxRecoveryAnalysis
    state: str
    success: bool
    output_path: str
    manifest_path: str
    output_sha256: str
    message: str
    device_contact: str = "none"
    network_contact: str = "none"
    block_device_write: str = "none"
    external_media_write_authorized: bool = False
    operator_boot_authorized: bool = False
    vendor_nand_execution_authorized: bool = False
    persistent_storage_write_authorized: bool = False
    dcent_payload_substitution_authorized: bool = False
    execution_state: str = "not_started"

    def to_dict(self) -> dict:
        return asdict(self)


def _canonical_target(target: str) -> str:
    value = (target or "").strip().lower()
    value = _ALIASES.get(value, value)
    if value not in AM2_XILINX_RECOVERY_PROFILES:
        options = ", ".join(sorted(AM2_XILINX_RECOVERY_PROFILES))
        raise Am2XilinxRecoveryError(
            f"unsupported exact AM2 Xilinx recovery target {value!r}; expected: {options}"
        )
    return value


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


_COMPATIBILITY_INVARIANT = (
    "SHA256 equality identifies byte-identical artifacts only; it does not establish "
    "miner-model, control-board, SoC, boot-selector, or NAND-layout compatibility."
)


def _canonical_artifact_id(profile: _Profile) -> str:
    digest = profile.image_sha256 or profile.archive_sha256
    kind = "vendor-recovery-image" if profile.image_sha256 else "vendor-recovery-source"
    return f"{kind}:sha256:{digest}"


def _is_reparse(metadata: os.stat_result) -> bool:
    flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    return bool(getattr(metadata, "st_file_attributes", 0) & flag)


def _read_stable_source(path: Path) -> tuple[bytes, str]:
    try:
        initial = os.lstat(path)
    except OSError as exc:
        raise Am2XilinxRecoveryError(f"cannot inspect recovery source: {exc}") from exc
    if (
        not stat.S_ISREG(initial.st_mode)
        or _is_reparse(initial)
        or getattr(initial, "st_nlink", 1) != 1
    ):
        raise Am2XilinxRecoveryError(
            "recovery source must be a single-link non-reparse regular file"
        )
    if initial.st_size <= 0 or initial.st_size > MAX_SOURCE_BYTES:
        raise Am2XilinxRecoveryError("recovery source size is outside the safety bound")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags)
    try:
        opened = os.fstat(descriptor)
        if (opened.st_dev, opened.st_ino, opened.st_size) != (
            initial.st_dev,
            initial.st_ino,
            initial.st_size,
        ):
            raise Am2XilinxRecoveryError("recovery source changed before opening")
        chunks: list[bytes] = []
        observed = 0
        digest = hashlib.sha256()
        while True:
            chunk = os.read(descriptor, 1024 * 1024)
            if not chunk:
                break
            observed += len(chunk)
            if observed > MAX_SOURCE_BYTES:
                raise Am2XilinxRecoveryError("recovery source exceeded the safety bound")
            digest.update(chunk)
            chunks.append(chunk)
        after = os.fstat(descriptor)
        current = os.lstat(path)
        identity = (initial.st_dev, initial.st_ino, initial.st_size)
        if identity != (after.st_dev, after.st_ino, after.st_size) or identity != (
            current.st_dev,
            current.st_ino,
            current.st_size,
        ):
            raise Am2XilinxRecoveryError("recovery source changed while reading")
    finally:
        os.close(descriptor)
    return b"".join(chunks), digest.hexdigest()


def _zip_regular_members(raw: bytes) -> dict[str, bytes]:
    try:
        with ZipFile(io.BytesIO(raw)) as archive:
            members = archive.infolist()
            if not members or len(members) > 16:
                raise Am2XilinxRecoveryError("ZIP member count is outside the safety bound")
            files: dict[str, bytes] = {}
            declared = 0
            for member in members:
                if member.is_dir():
                    continue
                name = member.filename
                if (
                    not name
                    or "/" in name
                    or "\\" in name
                    or name in files
                    or member.flag_bits & 0x1
                ):
                    raise Am2XilinxRecoveryError("ZIP contains unsafe or encrypted members")
                declared += member.file_size
                if member.file_size > IMAGE_BYTES or declared > 64 * 1024 * 1024:
                    raise Am2XilinxRecoveryError("ZIP declared content exceeds safety bounds")
                data = archive.read(member)
                if len(data) != member.file_size:
                    raise Am2XilinxRecoveryError("ZIP member decompressed size mismatch")
                files[name] = data
    except (BadZipFile, OSError, RuntimeError) as exc:
        raise Am2XilinxRecoveryError(f"cannot parse recovery ZIP: {exc}") from exc
    return files


def _tar_gzip_single_raw_image(raw: bytes, expected_name: str) -> bytes:
    """Read one exact regular raw image from a bounded in-memory tarball."""

    try:
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as archive:
            members = archive.getmembers()
            if len(members) != 1:
                raise Am2XilinxRecoveryError(
                    "modern Xilinx tar-gzip must contain exactly one member"
                )
            member = members[0]
            if (
                member.name != expected_name
                or not member.isreg()
                or member.issparse()
                or member.linkname
                or member.size != IMAGE_BYTES
            ):
                raise Am2XilinxRecoveryError(
                    "modern Xilinx tar-gzip member identity/type/size mismatch"
                )
            handle = archive.extractfile(member)
            if handle is None:
                raise Am2XilinxRecoveryError("cannot read exact tar-gzip image member")
            image = handle.read(IMAGE_BYTES + 1)
            if len(image) != IMAGE_BYTES or handle.read(1):
                raise Am2XilinxRecoveryError("tar-gzip image member length mismatch")
    except (tarfile.TarError, EOFError, OSError) as exc:
        raise Am2XilinxRecoveryError(f"cannot parse recovery tar-gzip: {exc}") from exc
    return image


def _legacy_artifacts(target: str, files: dict[str, bytes]) -> tuple[Am2XilinxArtifact, ...]:
    expected = _LEGACY_MEMBERS[target]
    if set(files) != set(expected):
        raise Am2XilinxRecoveryError("legacy S17/T17 ZIP member set is not exact")
    result: list[Am2XilinxArtifact] = []
    for name, (size, digest) in expected.items():
        data = files[name]
        if len(data) != size or _sha256(data) != digest:
            raise Am2XilinxRecoveryError(f"legacy recovery member mismatch: {name}")
        result.append(
            Am2XilinxArtifact(
                name=name,
                size_bytes=size,
                sha256=digest,
                role=("vendor-ota-capsule" if name.endswith(".tar.gz") else "boot-input"),
                signature_state="verified-separately" if name.endswith(".tar.gz") else "unsigned",
            )
        )
    return tuple(result)


def _fat16_files(image: bytes) -> dict[str, bytes]:
    if len(image) != IMAGE_BYTES or image[510:512] != b"\x55\xaa":
        raise Am2XilinxRecoveryError("raw image size or MBR signature mismatch")
    expected_partitions = (
        (0x80, 0x0C, 1, 65_536),
        (0x00, 0x83, 65_537, 4_096),
        (0x00, 0x83, 69_633, 32_768),
        (0x00, 0x00, 0, 0),
    )
    observed: list[tuple[int, int, int, int]] = []
    for index in range(4):
        entry = image[446 + index * 16 : 462 + index * 16]
        lba, sectors = struct.unpack_from("<II", entry, 8)
        observed.append((entry[0], entry[4], lba, sectors))
    if tuple(observed) != expected_partitions:
        raise Am2XilinxRecoveryError("raw image MBR partition layout mismatch")

    base = 512
    bpb = image[base : base + 512]
    bps = struct.unpack_from("<H", bpb, 11)[0]
    spc = bpb[13]
    reserved = struct.unpack_from("<H", bpb, 14)[0]
    fats = bpb[16]
    roots = struct.unpack_from("<H", bpb, 17)[0]
    fat_sectors = struct.unpack_from("<H", bpb, 22)[0]
    label = bpb[43:54].decode("ascii", "strict").rstrip()
    if (bps, spc, reserved, fats, roots, fat_sectors, label) != (
        512,
        4,
        4,
        2,
        512,
        64,
        "ANTHILLOS",
    ):
        raise Am2XilinxRecoveryError("raw image FAT16 geometry/label mismatch")
    fat_offset = base + reserved * bps
    root_offset = base + (reserved + fats * fat_sectors) * bps
    root_bytes = roots * 32
    data_offset = root_offset + root_bytes
    cluster_bytes = spc * bps
    max_cluster = (65_536 - (reserved + fats * fat_sectors) - roots * 32 // bps) // spc + 1

    def chain(start: int) -> tuple[int, ...]:
        current = start
        seen: set[int] = set()
        values: list[int] = []
        while 2 <= current < 0xFFF8:
            if current in seen or current > max_cluster:
                raise Am2XilinxRecoveryError("FAT16 cluster chain is cyclic or out of bounds")
            seen.add(current)
            values.append(current)
            current = struct.unpack_from("<H", image, fat_offset + current * 2)[0]
        if current < 0xFFF8:
            raise Am2XilinxRecoveryError("FAT16 cluster chain terminator is invalid")
        return tuple(values)

    files: dict[str, bytes] = {}
    owned_clusters: set[int] = set()
    long_names: list[str] = []
    for offset in range(root_offset, root_offset + root_bytes, 32):
        entry = image[offset : offset + 32]
        if entry[0] == 0:
            break
        if entry[0] == 0xE5:
            long_names = []
            continue
        if entry[11] == 0x0F:
            raw_name = entry[1:11] + entry[14:26] + entry[28:32]
            piece = "".join(
                chr(value) for value in struct.unpack("<13H", raw_name) if value not in (0, 0xFFFF)
            )
            long_names.insert(0, piece)
            continue
        if entry[11] & 0x18:
            long_names = []
            continue
        short = entry[:8].decode("ascii", "strict").rstrip()
        extension = entry[8:11].decode("ascii", "strict").rstrip()
        name = "".join(long_names) if long_names else short + (f".{extension}" if extension else "")
        long_names = []
        if name in files:
            raise Am2XilinxRecoveryError(f"duplicate FAT16 file: {name}")
        first_cluster = struct.unpack_from("<H", entry, 26)[0]
        size = struct.unpack_from("<I", entry, 28)[0]
        clusters = chain(first_cluster)
        if owned_clusters.intersection(clusters):
            raise Am2XilinxRecoveryError("FAT16 files share data clusters")
        owned_clusters.update(clusters)
        content = b"".join(
            image[
                data_offset + (cluster - 2) * cluster_bytes : data_offset
                + (cluster - 1) * cluster_bytes
            ]
            for cluster in clusters
        )[:size]
        if len(content) != size:
            raise Am2XilinxRecoveryError(f"FAT16 file is truncated: {name}")
        files[name] = content
    return files


def _xil_artifacts(profile: _Profile, image: bytes) -> tuple[Am2XilinxArtifact, ...]:
    files = _fat16_files(image)
    lower_names = {name.lower() for name in files}
    expected = dict(COMMON_XIL_ARTIFACTS)
    expected.update(
        {
            "BOOT.BIN": (81_920, profile.boot_sha256),
            "update.image.gz": (len(files.get("update.image.gz", b"")), profile.update_sha256),
            "update.image.gz.sig": (256, profile.update_sig_sha256),
        }
    )
    if set(files) != set(expected):
        raise Am2XilinxRecoveryError("FAT16 root file set is not exact")
    result: list[Am2XilinxArtifact] = []
    for name, (size, digest) in expected.items():
        data = files[name]
        if len(data) != size or _sha256(data) != digest:
            raise Am2XilinxRecoveryError(f"FAT16 artifact mismatch: {name}")
        if name == "BOOT.BIN" and data[0x4028:0x402A].hex() != profile.boot_marker_hex:
            raise Am2XilinxRecoveryError("BOOT.BIN target marker mismatch")
        if name == "uEnv.txt" and data != (
            b"uenvcmd=dcache off && fatload mmc 0 0x1000000 boot.bin && go 0x1000000"
        ):
            raise Am2XilinxRecoveryError("uEnv.txt recovery command mismatch")
        signature_state = "not-applicable"
        if name.endswith(".sig"):
            signature_state = "exact-bytes-pinned-trust-root-unverified"
        elif f"{name}.sig".lower() in lower_names:
            signature_state = "paired-signature-bytes-present"
        result.append(
            Am2XilinxArtifact(
                name=name,
                size_bytes=size,
                sha256=digest,
                role=(
                    "first-stage-loader"
                    if name == "BOOT.BIN"
                    else "vendor-payload"
                    if name == "update.image.gz"
                    else "boot-input"
                ),
                signature_state=signature_state,
            )
        )
    return tuple(result)


def _source_for_target(profile: _Profile, repo_root: Path) -> Optional[Path]:
    archive = (
        repo_root / profile.source_relative
        if profile.source_relative
        else repo_root / "research/firmware-archive" / profile.archive_name
    )
    if archive.is_file() and not archive.is_symlink():
        return archive
    if profile.default_raw_relative:
        raw = repo_root / profile.default_raw_relative
        if raw.is_file() and not raw.is_symlink():
            return raw
    return None


def _inspect(
    target: str,
    source_path: Path,
) -> tuple[Am2XilinxRecoveryAnalysis, bytes]:
    profile = AM2_XILINX_RECOVERY_PROFILES[target]
    raw, source_hash = _read_stable_source(source_path)
    is_zip = raw.startswith(b"PK\x03\x04")
    is_tar_gzip = raw.startswith(b"\x1f\x8b") and profile.source_form == "tar-gzip-raw-disk"
    expected_source = profile.archive_sha256 if is_zip or is_tar_gzip else profile.image_sha256
    if source_hash != expected_source:
        raise Am2XilinxRecoveryError(f"source SHA256 does not match exact {target} profile")
    if profile.source_form == "legacy-files-zip":
        if not is_zip:
            raise Am2XilinxRecoveryError("S17/T17 profile requires its exact ZIP")
        files = _zip_regular_members(raw)
        artifacts = _legacy_artifacts(target, files)
        blockers = (
            "The exact S17/T17 package has no BOOT.bin/FSBL/U-Boot first stage.",
            "The held OTA capsule writes ramfs MTD1 and conditional MTD4; it is not "
            "the modern MTD7/MTD8 DCENT A/B layout.",
            "No exact removable-media rollback selector is present in this archive.",
        )
        analysis = Am2XilinxRecoveryAnalysis(
            target=target,
            model=profile.model,
            asic=profile.asic,
            state="exact-legacy-files-verified-first-stage-missing",
            source_path=str(source_path),
            source_kind="zip",
            source_sha256=source_hash,
            expected_source_sha256=expected_source,
            image_name="",
            image_size_bytes=0,
            image_sha256="",
            partition_layout_state="not-present",
            fat_state="loose-files-only",
            boot_marker_hex="",
            artifacts=artifacts,
            exact_vendor_recovery_verified=False,
            artifact_materialization_supported=False,
            dcent_build_target=profile.dcent_build_target,
            blockers=blockers,
            remaining_evidence=(
                "Recover a model/controller-bound first stage and prove its SD selector.",
                "Define an exact backup/readback/manual-rollback contract for the six-partition layout.",
            ),
            proof_ceiling="Exact loose vendor inputs and capsule only; no self-contained SD recovery image.",
            canonical_artifact_id=_canonical_artifact_id(profile),
            alias_of="",
            artifact_compatibility_invariant=_COMPATIBILITY_INVARIANT,
            artifact_lineage_state="outer-zip-and-every-loose-member-sha256-pinned",
            signature_trust_state=(
                "vendor-ota-capsule-separately-analyzed; loose boot inputs unsigned"
            ),
            boot_semantics_state="incomplete-no-root-first-stage-or-selector-proof",
            installer_semantics_state=(
                "legacy-ota-writer-evidence-only; no self-contained recovery-media semantics"
            ),
            hardware_compatibility_state=(
                "target label only; physical controller PCB/SoC identity not proven"
            ),
            console_proof_state="absent-no-retained-target-console-transcript",
            rank38_followable=False,
        )
        return analysis, b""

    if is_zip:
        files = _zip_regular_members(raw)
        if set(files) != {profile.image_name}:
            raise Am2XilinxRecoveryError("modern Xilinx ZIP must contain one exact image")
        image = files[profile.image_name]
        source_kind = "zip"
    elif is_tar_gzip:
        image = _tar_gzip_single_raw_image(raw, profile.image_name)
        source_kind = "tar-gzip"
    else:
        image = raw
        source_kind = "raw-image"
    if len(image) != IMAGE_BYTES or _sha256(image) != profile.image_sha256:
        raise Am2XilinxRecoveryError("inner raw image does not match the exact target pin")
    artifacts = _xil_artifacts(profile, image)
    analysis = Am2XilinxRecoveryAnalysis(
        target=target,
        model=profile.model,
        asic=profile.asic,
        state="exact-vendor-recovery-image-verified",
        source_path=str(source_path),
        source_kind=source_kind,
        source_sha256=source_hash,
        expected_source_sha256=expected_source,
        image_name=profile.image_name,
        image_size_bytes=len(image),
        image_sha256=profile.image_sha256,
        partition_layout_state="exact-mbr-three-partition",
        fat_state="exact-fat16-anthillos-artifact-set",
        boot_marker_hex=profile.boot_marker_hex,
        artifacts=artifacts,
        exact_vendor_recovery_verified=True,
        artifact_materialization_supported=True,
        dcent_build_target=profile.dcent_build_target,
        blockers=(
            "This is a vendor NAND installer/recovery image and may mutate onboard storage when booted.",
            "Detached signature bytes are pinned but no held trust root authenticates them here.",
            "BOOT.BIN and update.image.gz are target-unique; cross-model substitution is forbidden.",
            "Replacing the vendor payload would stale its signature and is not a DCENT install path.",
            "The vendor model label does not independently prove the physical PCB/SoC identity.",
        ),
        remaining_evidence=(
            "Before physical use, positively identify the exact controller PCB/SoC and stage stock recovery/rollback.",
            "A DCENT build needs a target-specific defconfig, FPGA/ASIC/thermal implementation, "
            "boot-container authority, and a hardware boot witness.",
        ),
        proof_ceiling="Byte-exact vendor recovery artifact; no DCENT boot, install, or mining proof.",
        canonical_artifact_id=_canonical_artifact_id(profile),
        alias_of="",
        artifact_compatibility_invariant=_COMPATIBILITY_INVARIANT,
        artifact_lineage_state=(
            "outer-container-and-inner-image-sha256-pinned"
            if source_kind in {"zip", "tar-gzip"}
            else "raw-image-sha256-pinned-to-profile-declared-outer-lineage"
        ),
        signature_trust_state=(
            "detached-signature-bytes-pinned; trust root and cryptographic verification absent"
        ),
        boot_semantics_state=(
            "MBR/FAT16/uEnv loader contract and target marker verified; no console or boot witness"
        ),
        installer_semantics_state=(
            "vendor update payload/container is opaque; NAND writer and rollback semantics unverified"
        ),
        hardware_compatibility_state=(
            "vendor model label only; physical controller PCB/SoC identity not proven"
        ),
        console_proof_state="absent-no-retained-target-console-transcript",
        rank38_followable=False,
    )
    return analysis, image


def analyze_am2_xilinx_recovery(
    target: str,
    source_path: Optional[Path] = None,
    *,
    repo_root: Optional[Path] = None,
) -> Am2XilinxRecoveryAnalysis:
    """Verify one exact held AM2 recovery source without producing output."""

    canonical = _canonical_target(target)
    profile = AM2_XILINX_RECOVERY_PROFILES[canonical]
    # core/am2_xilinx_recovery.py lives below
    # <workspace>/src/dcent_toolbox/core. parents[5]
    # is therefore the shared workspace that actually owns research/;
    # parents[4] is only <workspace>/projects and made the public no-argument
    # analyzer report every held source as missing.
    root = Path(repo_root) if repo_root is not None else Path(__file__).resolve().parents[5]
    selected = Path(source_path) if source_path is not None else _source_for_target(profile, root)
    if selected is None:
        return Am2XilinxRecoveryAnalysis(
            target=canonical,
            model=profile.model,
            asic=profile.asic,
            state="exact-source-missing",
            source_path="",
            source_kind="",
            source_sha256="",
            expected_source_sha256=profile.archive_sha256 or profile.image_sha256,
            image_name=profile.image_name,
            image_size_bytes=0,
            image_sha256=profile.image_sha256,
            partition_layout_state="not-inspected",
            fat_state="not-inspected",
            boot_marker_hex=profile.boot_marker_hex,
            artifacts=(),
            exact_vendor_recovery_verified=False,
            artifact_materialization_supported=False,
            dcent_build_target=profile.dcent_build_target,
            blockers=("The exact held source path is unavailable.",),
            remaining_evidence=(
                f"Stage {profile.archive_name} at SHA256 {profile.archive_sha256} "
                "or the exact pinned raw image.",
            ),
            proof_ceiling="Profile inventory only; source bytes were not inspected.",
            canonical_artifact_id=_canonical_artifact_id(profile),
            alias_of="",
            artifact_compatibility_invariant=_COMPATIBILITY_INVARIANT,
            artifact_lineage_state="profile-only-source-not-inspected",
            signature_trust_state="not-inspected",
            boot_semantics_state="not-inspected",
            installer_semantics_state="not-inspected",
            hardware_compatibility_state=(
                "vendor model label only; physical controller PCB/SoC identity not proven"
            ),
            console_proof_state="absent-no-retained-target-console-transcript",
            rank38_followable=False,
        )
    return _inspect(canonical, selected)[0]


def _output_path_allowed(path: Path) -> None:
    _drive, path_without_drive = os.path.splitdrive(str(path))
    if ":" in path_without_drive:
        raise Am2XilinxRecoveryError("output must not use an NTFS alternate data stream")
    text = str(path).replace("\\", "/").lower()
    if text.startswith(("/dev/", "/sys/", "/proc/")):
        raise Am2XilinxRecoveryError("output must not be a device or virtual-filesystem path")
    if text.startswith(("//", "/device/", "/??/", "/globalroot/")):
        raise Am2XilinxRecoveryError("output must not use a UNC or device-namespace path")
    first_component = text.lstrip("/").split("/", 1)[0]
    if first_component in {"device", "globalroot", "??"}:
        raise Am2XilinxRecoveryError("output must not use a device-namespace path")
    reserved = path.name.rstrip(" .").split(".", 1)[0].upper()
    if reserved in {"CON", "PRN", "AUX", "NUL"} or re.match(r"^(COM|LPT)[1-9]$", reserved):
        raise Am2XilinxRecoveryError("output must not use a reserved device name")
    if path.suffix.lower() != ".img":
        raise Am2XilinxRecoveryError("output must use the .img suffix")


def _path_key(path: Path) -> str:
    return os.path.normcase(os.path.abspath(str(path)))


def _preflight_output_paths(output_path: Path, source_path: Path) -> tuple[Path, Path]:
    """Prove a future exclusive regular-file destination without creating it."""

    supplied = Path(output_path)
    _output_path_allowed(supplied)
    try:
        supplied_parent = supplied.parent.absolute()
        parent_metadata = os.lstat(supplied_parent)
        parent = supplied_parent.resolve(strict=True)
    except OSError as exc:
        raise Am2XilinxRecoveryError(f"cannot resolve output parent: {exc}") from exc
    if (
        not stat.S_ISDIR(parent_metadata.st_mode)
        or _is_reparse(parent_metadata)
        or _path_key(parent) != _path_key(supplied_parent)
    ):
        raise Am2XilinxRecoveryError(
            "output parent must be a real non-reparse directory with no symlinked path"
        )
    output = parent / supplied.name
    manifest = Path(f"{output}.manifest.json")
    try:
        source = Path(source_path).resolve(strict=True)
    except OSError as exc:
        raise Am2XilinxRecoveryError(
            f"cannot resolve recovery source for output preflight: {exc}"
        ) from exc
    for candidate in (output, manifest):
        if os.path.lexists(candidate):
            try:
                aliases_source = os.path.samefile(candidate, source)
            except OSError:
                aliases_source = False
            if aliases_source:
                raise Am2XilinxRecoveryError("output path must not alias the recovery source")
            raise Am2XilinxRecoveryError(
                "output image and manifest must not already exist (stale output refused)"
            )
        if _path_key(candidate) == _path_key(source):
            raise Am2XilinxRecoveryError("output path must not alias the recovery source")
    if _path_key(output) == _path_key(manifest):
        raise Am2XilinxRecoveryError("output image and manifest paths must be distinct")
    return output, manifest


def _owned_identity(path: Path, descriptor: int) -> bool:
    try:
        current = os.lstat(path)
        opened = os.fstat(descriptor)
    except OSError:
        return False
    return (
        stat.S_ISREG(current.st_mode)
        and not _is_reparse(current)
        and getattr(current, "st_nlink", 1) == 1
        and (current.st_dev, current.st_ino) == (opened.st_dev, opened.st_ino)
    )


def _write_all(descriptor: int, data: bytes) -> None:
    offset = 0
    while offset < len(data):
        written = os.write(descriptor, data[offset : offset + 1024 * 1024])
        if written <= 0:
            raise Am2XilinxRecoveryError("short write while materializing recovery artifact")
        offset += written


def prepare_am2_xilinx_recovery_artifact(
    target: str,
    source_path: Path,
    output_path: Path,
    *,
    execute: bool = False,
    acknowledge_vendor_nand_installer: bool = False,
) -> Am2XilinxRecoveryResult:
    """Plan or exclusively materialize a byte-identical vendor recovery image."""

    canonical = _canonical_target(target)
    analysis, image = _inspect(canonical, Path(source_path))
    output, manifest = _preflight_output_paths(Path(output_path), Path(source_path))
    if not analysis.artifact_materialization_supported:
        return Am2XilinxRecoveryResult(
            analysis,
            "unsupported-incomplete-recovery-source",
            False,
            str(output),
            str(manifest),
            "",
            "Exact S17/T17 loose files were verified, but no self-contained recovery image exists.",
        )
    if not execute:
        return Am2XilinxRecoveryResult(
            analysis,
            "plan-ready-no-output",
            True,
            str(output),
            str(manifest),
            "",
            "Exact vendor recovery bytes and a fresh regular-file destination were preflighted; execution was not requested.",
        )
    if not acknowledge_vendor_nand_installer:
        return Am2XilinxRecoveryResult(
            analysis,
            "acknowledgement-required",
            False,
            str(output),
            str(manifest),
            "",
            "Acknowledge that booting this vendor recovery image may mutate miner NAND.",
        )
    flags = (
        os.O_RDWR
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )
    image_fd = -1
    manifest_fd = -1
    success = False
    try:
        image_fd = os.open(output, flags, 0o600)
        manifest_fd = os.open(manifest, flags, 0o600)
        if not _owned_identity(output, image_fd) or not _owned_identity(manifest, manifest_fd):
            raise Am2XilinxRecoveryError("exclusive output identity could not be retained")
        _write_all(image_fd, image)
        os.fsync(image_fd)
        os.lseek(image_fd, 0, os.SEEK_SET)
        readback = hashlib.sha256()
        count = 0
        while True:
            chunk = os.read(image_fd, 1024 * 1024)
            if not chunk:
                break
            count += len(chunk)
            readback.update(chunk)
        if count != IMAGE_BYTES or readback.hexdigest() != analysis.image_sha256:
            raise Am2XilinxRecoveryError("materialized image readback mismatch")
        document = {
            "schema": MANIFEST_SCHEMA,
            "target": canonical,
            "model": analysis.model,
            "asic": analysis.asic,
            "source_kind": analysis.source_kind,
            "source_sha256": analysis.source_sha256,
            "image": output.name,
            "image_size_bytes": IMAGE_BYTES,
            "image_sha256": analysis.image_sha256,
            "proof_stage": "artifact_generated",
            "proof_scope": analysis.proof_scope,
            "canonical_artifact_id": analysis.canonical_artifact_id,
            "alias_of": analysis.alias_of,
            "artifact_compatibility_invariant": analysis.artifact_compatibility_invariant,
            "artifact_lineage_state": analysis.artifact_lineage_state,
            "signature_trust_state": analysis.signature_trust_state,
            "boot_semantics_state": analysis.boot_semantics_state,
            "installer_semantics_state": analysis.installer_semantics_state,
            "hardware_compatibility_state": analysis.hardware_compatibility_state,
            "console_proof_state": analysis.console_proof_state,
            "rank38_followable": False,
            "exact_vendor_recovery_verified": True,
            "vendor_nand_mutation_possible": True,
            "requires_exact_hardware_identity_before_media_use": True,
            "dcent_payload_substitution_authorized": False,
            "block_device_write_authorized": False,
            "external_media_write_authorized": False,
            "vendor_nand_execution_authorized": False,
            "persistent_storage_write_authorized": False,
            "operator_boot_authorized": False,
            "boot_witnessed": False,
            "artifacts": [asdict(item) for item in analysis.artifacts],
        }
        content = (json.dumps(document, indent=2, sort_keys=True) + "\n").encode("utf-8")
        _write_all(manifest_fd, content)
        os.fsync(manifest_fd)
        os.lseek(manifest_fd, 0, os.SEEK_SET)
        if os.read(manifest_fd, len(content) + 1) != content:
            raise Am2XilinxRecoveryError("recovery manifest readback mismatch")
        if not _owned_identity(output, image_fd) or not _owned_identity(manifest, manifest_fd):
            raise Am2XilinxRecoveryError("output identity changed during publication")
        success = True
    finally:
        output_owned = image_fd >= 0 and _owned_identity(output, image_fd)
        manifest_owned = manifest_fd >= 0 and _owned_identity(manifest, manifest_fd)
        if manifest_fd >= 0:
            os.close(manifest_fd)
        if image_fd >= 0:
            os.close(image_fd)
        if not success:
            if manifest_owned:
                try:
                    manifest.unlink()
                except OSError:
                    pass
            if output_owned:
                try:
                    output.unlink()
                except OSError:
                    pass
    return Am2XilinxRecoveryResult(
        analysis,
        "artifact-generated-readback-verified",
        True,
        str(output),
        str(manifest),
        analysis.image_sha256,
        "Byte-identical vendor recovery image and non-authorizing manifest created.",
    )
