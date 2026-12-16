# SPDX-License-Identifier: GPL-3.0-only
"""Pinned first-party publisher lineage for isolated Amlogic management models."""

from dataclasses import dataclass


@dataclass(frozen=True)
class PublishedPredecessor:
    label: str
    archive_size: int
    archive_sha256: str
    signature_sha256: str
    public_key_sha256: str

    def receipt(self) -> dict[str, object]:
        return {
            "archive": {"size": self.archive_size, "sha256": self.archive_sha256},
            "signature_sha256": self.signature_sha256,
            "public_key_sha256": self.public_key_sha256,
        }


S19_CLASSIC_PREDECESSOR = PublishedPredecessor(
    label="S19 Xilinx",
    archive_size=219152384,
    archive_sha256="70d1dd9ec670d1586cf585fe05f2ce639b5ac5f8835dcaec7dd6ec21b5ca302b",
    signature_sha256="cdb84157807c348c18701f23a46d0758701f201558ee22b117db6adee1bc06b7",
    public_key_sha256="e56e4fe6a4fc23d300b43fb0ef4ede0dcfda19c8988eb9c11476981445e55ee3",
)
S19_CLASSIC_DAEMON_SHA256 = "1e83f17e5bf7a69abc5c1904e4884435c5ca7daaf304e1b757b8b24594da3068"
S19J_PRO_PREDECESSOR = PublishedPredecessor(
    label="S19j Pro Amlogic",
    archive_size=43110400,
    archive_sha256="a10997950421bb8068e9f3082657906b3dd1650cb687f6d7db1478886df2b000",
    signature_sha256="f7fa40f65ef190246b3e9151360c33600d92e448fc0ff76e8c0b1826dd9c9539",
    public_key_sha256="e56e4fe6a4fc23d300b43fb0ef4ede0dcfda19c8988eb9c11476981445e55ee3",
)
S19J_PRO_PLUS_NOPIC_PREDECESSOR = PublishedPredecessor(
    label="S19j Pro Plus Amlogic NoPIC",
    archive_size=43100160,
    archive_sha256="4f8fa45afeedc033f1447b137198100ecabd7ba055b1d6fcfdf7fdba26cb6697",
    signature_sha256="986e235e58c7567f631cddfefc87ef88b77008552f3b3b898ffd46622eacdc5d",
    public_key_sha256="e56e4fe6a4fc23d300b43fb0ef4ede0dcfda19c8988eb9c11476981445e55ee3",
)
MODEL_DAEMON_PATH = "usr/local/bin/dcentrald"

T21_LAB_ARCHIVE = {"size": 45588480, "sha256": "03b12102eb9b13a86d7ecd944b8a837cbdebe5b5206a131e0c670931fdd3945a"}
T21_LAB_RECEIPT_SHA256 = "0d2abf12e78843072375e3c051d03dff13805e3ec622a42fe1d26c05ac5461fb"
T21_LAB_KEY_SHA256 = "7acd551d34d26686d3531537ac12f8c64e997e02c14b466d091dd35d2cd39b30"
