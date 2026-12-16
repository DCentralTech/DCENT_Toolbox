# SPDX-License-Identifier: GPL-3.0-only
"""Regular-file recovery of two superseded, publisher-signed Drop-1 cards."""
import hashlib
import os
from pathlib import Path
from types import MappingProxyType

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from . import current_sd_copy as copier
from .zynq_native_sd_card import _snapshot

# October Drop-1 publisher anchor and signed-image identities from the release
# manifest. A later image sharing the same uEnv requires its own disposition.
PUBLISHER = bytes.fromhex("131d0f0830b9a4118fe2bfb0670babef628a9611aa186d05db081ce0d1599bec")
IMAGES = MappingProxyType({
    "am1-s9i": "c7e9dd669770aa4a976879544f6a39d5907fa5245470804763c7a6ee24a45754",
    "am1-s9j": "b0c4c179c9de5ebc62be97f4733e79b2a6532544c2bd63970805bf551c3a4eae",
})


def warning(target):
    return (f"Superseded {target} Drop-1 image {IMAGES[target]}. Its raw FPGA load can stop startup. "
            "Choose the corrected signed image with fpga loadb for ordinary use. "
            "Historical recovery creates a byte-for-byte host copy.")


def _capture(image, target, version, channel):
    from . import current_sd_install as installer
    if target not in IMAGES or channel != "beta":
        raise ValueError("Choose the exact Drop-1 S9i or S9j beta target for historical recovery")
    image = copier._canonical(image)
    if image.suffix != ".img":
        raise ValueError("Select the original .img and its adjacent publisher signature")
    raw = _snapshot(image, 161 * 1024**2)
    signature = _snapshot(Path(str(image) + ".sig"), 64)
    if hashlib.sha256(raw).hexdigest() != IMAGES[target]:
        raise ValueError("Historical image SHA-256 differs for " + target)
    checked, _ = installer._verify_published_snapshot(
        image, target, version, channel, Ed25519PublicKey.from_public_bytes(PUBLISHER),
        raw, signature, historical_recovery=True)
    audit = dict(board_target=target, image_path=str(image), image_sha256=IMAGES[target],
                 image_bytes=len(raw), signature_sha256=hashlib.sha256(signature).hexdigest(),
                 version=checked["version"], channel=checked["channel"], runtime_manifest=checked["runtime_manifest"],
                 release_authentication_verified=True, warning=warning(target), device_contact="none")
    return audit, raw, signature


def inspect(image, target, *, version=None, channel="beta"):
    return _capture(image, target, version, channel)[0]


def copy_reviewed(image, target, output, *, reviewed, historical_recovery, version=None, channel="beta"):
    if historical_recovery is not True:
        raise ValueError("An explicit historical recovery decision is required")
    audit, raw, signature = _capture(image, target, version, channel)
    if reviewed != audit:
        raise ValueError("Historical recovery review differs from the authenticated input")
    source = Path(audit["image_path"])
    output = copier._canonical(output)
    if source.parent == output or source.parent in output.parents:
        raise ValueError("Choose a new folder outside the input directory")
    # Publish the audit last. A failed or interrupted copy leaves an incomplete
    # private directory and cannot overwrite or resume over existing files.
    with copier._resources() as resources:
        parent = copier._Directory(output.parent)
        resources.append(parent)
        st = os.fstat(parent.fd)
        if st.st_uid != os.geteuid() or st.st_mode & 0o022:
            raise ValueError("Choose an owned output parent without group or world write permission")
        os.mkdir(output.name, mode=0o700, dir_fd=parent.fd)
        directory = copier._Directory(output, parent=parent)
        resources.append(directory)
        copier._lock_copy_directory(directory)
        for name, body in ((source.name, raw), (source.name + ".sig", signature)):
            copier._write(directory, name, copier._bytes_chunks(body))
            held = copier._File(directory, name, len(body))
            resources.append(held)
            if held.size != len(body) or held.sha != hashlib.sha256(body).hexdigest():
                raise ValueError("Historical recovery output readback differs for " + name)
        for held in resources[-2:]:
            held.check()
        receipt = {**audit, "historical_recovery": True, "output_image": str(output / source.name),
                   "readback_verified": True, "physical_qualification": "pending"}
        copier._write(directory, "historical-recovery.json", [copier._encoded(receipt)])
        os.fsync(directory.fd)
        os.fsync(parent.fd)
        directory.check()
    return receipt
