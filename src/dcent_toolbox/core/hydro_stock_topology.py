# SPDX-License-Identifier: GPL-3.0-only
"""Read release-specific hashboard topology from signed stock minerfs."""

from dataclasses import dataclass
from hashlib import sha256
import json

from . import current_sd_copy as ordinary
from .s21e_xp_hydro_boot_rootfs_evidence import _bounded_gzip, _Ext2Reader, _validate_uboot


@dataclass(frozen=True)
class HydroTopologyWitness:
    minerfs_sha256: str
    topology_sha256: str
    selectors: tuple[str, ...]
    mixed_hashboard_primary: str | None = None


_S19_PRO_HYDRO = ("HHB42601", "HHB42602", "HHB42631")
_S19_XP_HYDRO = ("HHB56601", "HHB56611")
_S21_HYDRO = ("HHB68501", "HHB68502", "HHB68503")
_S21_PLUS_HYDRO = ("H6HB70701", "H6HB70702", "H6HB70704")

# Some stock tables contain neighboring products. Only release-specific selectors
# corroborated for the target are admitted. See zynq-hydro-authenticated-rosters.md.
PROFILES = {
    "s19j_pro_pic_zynq_20221226": HydroTopologyWitness(
        "f349d8f993a3a891345d506d1cd73f861e56dbab43716c14389ad37aaeedb06a",
        "61a6404ba73cbd81a178656f3677ecd111283984c8ce88d46e83614396d0ffe8",
        ("BHB42601", "BHB42621", "BHB42641"),
    ),
    "s19j_pro_plus_zynq_20230628": HydroTopologyWitness(
        "36169d3f53d1a008b3c783be586b8f3bf229408755854375b18a1beca4af72dd",
        "2d9c21074d252e92a2b344c91948403b23c6c48f84aef1a7ed8c96736d524a85",
        ("BHB42612",),
    ),
    "s19_88_bhb42801_20221227": HydroTopologyWitness(
        "97f5e093b0bc701e94f826efbd7050d988de073afffc99ce81a1c9400264c9b2",
        "61a6404ba73cbd81a178656f3677ecd111283984c8ce88d46e83614396d0ffe8",
        ("BHB42801",),
    ),
    "s19a_20221206": HydroTopologyWitness(
        "caa3ab15e7d3ef49d29fa6e58732f5e3f50c92c5cdb0a60afcc87b292bfc9853",
        "01ef73a6f358ba0407368d660487ade792297805e29675ae13e97f71936b809d",
        ("BHB28611",),
    ),
    "s19a_pro_20221206": HydroTopologyWitness(
        "1bcab395a6268cfe1daf18a57590eb5ed4ce4a23c6a6b6824f421e22890e7951",
        "b5affb7e75af66dc358d599873f9254e68137899ec38204cce61051c2a3b5d8b",
        ("BHB28501",),
    ),
    "s19j_zynq_20221226": HydroTopologyWitness(
        "2e6742cb8260bea280794985b6dae8690f8154d283a24d3c2f4a1d86a1bb4d24",
        "61a6404ba73cbd81a178656f3677ecd111283984c8ce88d46e83614396d0ffe8",
        ("BHB42701",),
    ),
    "s19_xp_zynq_20250207": HydroTopologyWitness(
        "5a96416704de1e91ebc1f58ee0a72b26e2aaa0b74a01a5bf7d85560241420551",
        "1e69538130d44cd396f2fcc3dafa2b839a6e1a4a56bca5b9dcd8650687f7eb7a",
        ("BHB56801", "BHB56802"), mixed_hashboard_primary="BHB56801",
    ),
    "s19j_xp_zynq_20250213": HydroTopologyWitness(
        "7ba4ab7d9d3a7dd0aedebfaae76270a38c8eacbe769e39af63151a6be2d953be",
        "b98c5cdb35bd8da2916dee167feda52b48719accd777f136ef0f49758d89831b",
        ("BHB56804",),
    ),
    "s19j_xp_zynq_20241013": HydroTopologyWitness(
        "4a8f8606cf3f2acfba0c10dd371e69038a59bc1180ec40b9426911fb7ec39e0c",
        "37e0db670b673ea6167749b88349fc67060fcc5a87af8812f4d85162b0c467bd",
        ("BHB56804",),
    ),
    "s19_pro_hydro_20230308": HydroTopologyWitness(
        "35857ed963859dcba453ef146a946e37df008038658c5bbfe5a37c24d047e1b7",
        "b4c29107baeaf2411abe23ffb3f4ba391bd5388544acf6ff9388ce98cee83ec4",
        _S19_PRO_HYDRO,
    ),
    "s19_pro_hydro_20240202": HydroTopologyWitness(
        "796a05b204dd7683ecb03b45389bda2ecf3f691b0bc84d40aec276e047859400",
        "1f9df2fcbe1ffd4362b879fa3203e4bda2a6b345e57e49d1213e40d54cfe9cd9",
        _S19_PRO_HYDRO,
    ),
    "s19_pro_plus_hydro_20230308": HydroTopologyWitness(
        "9b1f3ad499f4fbeb15c6de45722565c8ff2da237a16409639818faa74f94d697",
        "b4c29107baeaf2411abe23ffb3f4ba391bd5388544acf6ff9388ce98cee83ec4",
        _S19_PRO_HYDRO,
    ),
    "s19_xp_hydro_hhb56xxx_20230908": HydroTopologyWitness(
        "bf89a087637dbd97f0c3ff770c1ca45fff82e5be2f45d380f248d139a362be45",
        "6e1d1a0fb333f0b18e7586f0a113bae9d51eadc059c4d7214066b16edbb92fe6",
        _S19_XP_HYDRO,
    ),
    "s19_xp_hydro_hhb56xxx_20240923": HydroTopologyWitness(
        "bf7139d5c2419a1b84215a0bf2f8c590899a1eb5ccd94a5710b0770c513e5070",
        "250584a96fd697a4bebcf1cb580bbfafde9b7df3c124b7e1f5202e812c896471",
        _S19_XP_HYDRO,
    ),
    "s19_xp_plus_hydro_fr127": HydroTopologyWitness(
        "967842957a9c332f83e1db287079f56e5baac4892df2b5dbcc881a16065a2b6e",
        "4ee882ad00cd8e5a700f50af0f6b78f6a9fb3d5b2674274cd13579aed8259adf",
        ("HHB68701", "HHB68703"),
    ),
    "s19e_xp_hydro_20240624": HydroTopologyWitness(
        "be947213e106562979fb3cb7885adf9cc189e23dda03bd72c5b967bb6af6bb22",
        "db473e3c45a5dac334ac9d5c3ee5c811638798c1d7911a1aa68224f6bb9695a2",
        ("H6HB56702",),
    ),
    "t19_pro_hydro_20240417": HydroTopologyWitness(
        "65a0596a8a8f054ec4d073d421336eda71393aaba8d44241bb089323912fa4a6",
        "db473e3c45a5dac334ac9d5c3ee5c811638798c1d7911a1aa68224f6bb9695a2",
        ("HHB56702",),
    ),
    "s21_hydro_20240519": HydroTopologyWitness(
        "759e2b0bc44082805bf4826ac124ad928422348673e0fea275c16da87d283520",
        "f182b84b9b76b3fc706d2ecd2264fc2379f03ebe08924c578699041e9f6dd642",
        _S21_HYDRO,
    ),
    "s21_hydro_fr120": HydroTopologyWitness(
        "9e9c7cbe880c4c2304a091dc94d8fa31b7a1a68b896007aa8347de67e871353d",
        "4ee882ad00cd8e5a700f50af0f6b78f6a9fb3d5b2674274cd13579aed8259adf",
        _S21_HYDRO,
    ),
    "s21_plus_hydro_20250219": HydroTopologyWitness(
        "5151a628022529d73b17fb14f5e87e3893269fd098324e81826640a36a420cbe",
        "7edea76bd5140c749b4d95e16f726bdca0a8e25b1864c621a6be979c80e072b2",
        ("H6HB70701",),
    ),
    "s21_plus_hydro_fr1135": HydroTopologyWitness(
        "4b20eff7e619fdfb6423756830431cc6ad9657845fe195efb13139df7b4e3efc",
        "30efb6194a86350194616bb65e651fb423faa3aacf1b36e06eb389483df4c7d1",
        _S21_PLUS_HYDRO,
    ),
    "s21_plus_hydro_fr123": HydroTopologyWitness(
        "8293db342c963188e7b21ed72085732393bc21a7f67db54712f3e1cf6b6d9a5b",
        "994ad9293e3999a24a48eb96ccf45b049afedbef1d9591a9c5db94df03cc95b5",
        _S21_PLUS_HYDRO,
    ),
    "s21_xp_hydro": HydroTopologyWitness(
        "6974007b3f8ae843b7bf94be3b01883598d7d90afff0a941862f18c98ccc224e",
        "af1f52b339574609de87060f05683a160583bd31b7b84b2ee3b599c67b8099fb",
        ("H6HB70501",),
    ),
    "s21_xp_hydro_20241011": HydroTopologyWitness(
        "aaf1eba56c6cdf60bacf170cda7fc3145e2b9db757f5f359ea512f2e481a0748",
        "d765e8ef74534ccc5bfb7b1f6a1fc8e38af10ef2b0f8d3327b0d3ef4b6b70a57",
        ("H6HB70501",),
    ),
    "s21e_hydro_fr142": HydroTopologyWitness(
        "9adc5f6f0f466831585d98f929c834c47da1a25c7aaf8eb7a3ae9749e7218fec",
        "587ebe54b6544b65b69b0f6c1b328212cf3ba2b6b0261138acee4b8fe1ed3945",
        ("H6HB70801", "H6HB70802"),
    ),
    "s21e_xp_hydro_h6": HydroTopologyWitness(
        "5c062f0a50fc1475575119352e273651599aedb1d1805ff8ed97fbb0de127e59",
        "d765e8ef74534ccc5bfb7b1f6a1fc8e38af10ef2b0f8d3327b0d3ef4b6b70a57",
        ("H6HB70602",),
    ),
    "s21e_xp_hydro_h6_fr156": HydroTopologyWitness(
        "400da63a540778de3addba0c94b7b773c1edc178e2467c7a05ac4aaf344602d2",
        "af1f52b339574609de87060f05683a160583bd31b7b84b2ee3b599c67b8099fb",
        ("H6HB70602",),
    ),
    "u3s21exph": HydroTopologyWitness(
        "60de9853a34bd8cc7b55993fe1ac5f7c868caf3409ff31eedb3444c01c328f79",
        "0066deda29a6f3d7bedc3b9204474a95a625390d3e891822b535a0f5d137e578",
        ("H1HB70601", "H1HB70602", "H1HB70603"),
    ),
}
TOPOLOGY_PATH = "/etc/topol.conf"


def read_from_zynq(minerfs, witness, label):
    """Return the exact selected rows after checking both signed filesystem pins."""
    ordinary._need(sha256(minerfs).hexdigest() == witness.minerfs_sha256,
                   f"{label} signed miner filesystem differs from its independent pin")
    _, compressed = _validate_uboot(minerfs, expected_type=3, expected_compression=1, label=label)
    image = _bounded_gzip(compressed, limit=32 * 1024**2, label=label)
    data = _Ext2Reader(image, label).read_file(TOPOLOGY_PATH)
    ordinary._need(sha256(data).hexdigest() == witness.topology_sha256,
                   f"{label} stock topology differs from its independent pin")
    document = json.loads(data)
    rows = document.get("config", [document])
    roster = {}
    mixed = {}
    selectors_with_geometry = (witness.mixed_hashboard_primary,) if witness.mixed_hashboard_primary else witness.selectors
    for selector in selectors_with_geometry:
        matching = [row for row in rows if row.get("machine") == selector]
        ordinary._need(len(matching) == 1, f"{label} requires one exact stock topology row for {selector}")
        row, = matching
        if witness.mixed_hashboard_primary:
            names = row.get("mix_boardnames")
            ordinary._need(names == list(witness.selectors) and selector in names,
                           f"{label} requires the exact stock mixed-board selectors for {selector}")
            mixed = {"mixed_hashboard_selectors": names, "mixed_hashboard_primary": selector}
        asic, chain = row["asic"], row["chain"]
        roster[selector] = {
            "asic": asic["asic_id"], "address_interval": asic["asic_addr_interval"],
            "chips_per_chain": chain["chain_asic_num"], "declared_slots": chain["chain_num"],
            "processor_literal": row["processor"]["type"], "stock_psu_family": row["power"]["type"],
            "pic_type": chain.get("pic", {}).get("type"),
        }
    return {
        "stock_hashboard_selectors": list(witness.selectors), "stock_geometry": roster,
        "source_component": "minerfs.image.gz", "source_component_sha256": witness.minerfs_sha256,
        "topology_path": TOPOLOGY_PATH, "topology_sha256": witness.topology_sha256,
        "physical_controller_binding_verified": False, **mixed,
    }
