# SPDX-License-Identifier: GPL-3.0-only
"""Filename discovery hints and exact native SD model evidence."""

# These development image digests completed normal PID1, idle management,
# and clean DATA shutdown in the Cortex-A9 model.
BM1397_NATIVE_SD_MODEL_DIGESTS = {
    "am2-s17p": "e5bd04505bd87ac83419c2ab18e6afe05f7e235c00566852fa619fd5d50c478f",
    "am2-s17plus": "fd8e16a7671b8907a39f70f61580ada7657397efe3f4ac8682a33c810533decb",
    "am2-t17": "0d0f45a0284d68a6c3f5bd51c401ac34d2fb69a564942c61a3283a72f305ae21",
    "am2-t17plus": "006869df6ee7dbeffd77c4dfb2747f47c639ae5ea9f54dd96fc514826eea0a14",
}

# The firmware producer test checks this catalog against all native SD
# producers, including optional media. Signed image contents authorize use.
NATIVE_SD_RELEASE_STEMS = {
    "am1-s9": "DCENTOS_XIL1_S9_SD",
    "am1-s9i": "DCENTOS_XIL1_S9i",
    "am1-s9j": "DCENTOS_XIL1_S9j",
    "am1-s9se": "DCENTOS_XIL1_S9SE",
    "am1-s9k": "DCENTOS_XIL1_S9k",
    "am1-t9plus": "DCENTOS_XIL1_T9Plus",
    "am1-s15": "DCENTOS_XIL1_S15",
    "am1-t15": "DCENTOS_XIL1_T15",
    "am2-s17p": "DCENTOS_XIL2_S17",
    "am2-s17plus": "DCENTOS_XIL2_S17Plus",
    "am2-s17e": "DCENTOS_XIL2_S17e",
    "am2-t17": "DCENTOS_XIL2_T17",
    "am2-t17plus": "DCENTOS_XIL2_T17Plus",
    "am2-t17e": "DCENTOS_XIL2_T17e",
    "am2-s19pro": "DCENTOS_XIL3_S19Pro",
    "am2-s19": "DCENTOS_XIL3_S19",
    "am2-t19": "DCENTOS_XIL3_T19",
    "am2-s19a": "DCENTOS_XIL3_S19a",
    "am2-s19plus": "DCENTOS_XIL3_S19Plus",
    "am2-s19j": "DCENTOS_XIL3_S19jPro_SD",
}
