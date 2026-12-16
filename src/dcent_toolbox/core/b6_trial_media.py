# SPDX-License-Identifier: GPL-3.0-only
"""Prepare an authenticated B6 trial in a private directory using the ordinary copy owner."""
import asyncio
from pathlib import Path

from . import current_sd_copy
from .dcentos_install_matrix import policy_for
from .native_sd_zip import native_pair_write_source
from .sdcard_writer import full_image_readback_verified, write_sdcard
from .b6_signed_profile import TRIAL_CHANNELS, check_profile, trial_channel_admitted

ISSUES = "https://github.com/DCentralTech/DCENT_OS/issues"


def warning(board, channel):
    text = (f"{board} ({channel}). Mining and protective shutdown require qualification on your "
            "exact board, PSU and cooling system. Offline replay supplies model evidence only.")
    if not trial_channel_admitted(board, channel):
        text += " The bundled registry has no mining admission for this board and channel."
    return text


def trial_copy(board, path, output, *, selector, version, channel, acknowledged, dry_run, device=None, yes=False):
    result = dict(board_target=board, family="B6", resolved_sku=board, dry_run=dry_run,
                  sd_first_state="payload_invalid", supported=False, device_contact="none",
                  proof_scope="signed removable media", build_outcome="not_attempted",
                  write_outcome="not_attempted", risk_warning=warning(board, channel),
                  risk_acknowledged=acknowledged is True, next_step="")
    if channel not in TRIAL_CHANNELS or not selector or path is None:
        return dict(result, message="Select the trial channel, exact hashboard selector and signed image.")
    if acknowledged is not True and not dry_run:
        return dict(result, sd_first_state="write_refused", message=result["risk_warning"])
    try:
        plan = current_sd_copy.inspect_for_copy(Path(path), board, version=version, channel=channel)
        if not plan or not all(plan.get(k) is True for k in (
                "qualified_full_candidate", "release_authentication_verified",
                "independent_boot_and_root_verified", "requires_sd_present")):
            raise ValueError("Fully authenticated current removable media required")
        if plan.get("nand_writes") is not False:
            raise ValueError("Expected boot-only storage policy")
        manifest = plan["runtime_manifest"]
        if (manifest.get("manifest_profile"), manifest.get("board_target"), manifest.get("channel")) != (
                "dcentos-runtime-image/v2", board, channel):
            raise ValueError("Expected exact signed v2 board and channel")
        profile = manifest.get("b6_mining")
        check_profile(board, profile)
        if profile["selector"] != selector:
            raise ValueError("Signed trial selector differs from selected hashboard")
        result.update(supported=True, build_outcome="signed_image_verified", image_sha256=plan["image_sha256"],
                      b6_mining=profile, next_step=f"Report an issue at {ISSUES}. Attach a redacted dcent support bundle.")
        if device and output is not None:
            raise ValueError("Choose either a guarded SD writer or a local copy directory")
        if device:
            policy = policy_for(board)
            if not policy or policy.external_media_mode != "boot_only" or not policy.external_media_write_allowed:
                raise ValueError("An exact removable boot-media policy is required for the SD writer")
        if dry_run:
            return dict(result, sd_first_state="dry_run_ready", message=result["risk_warning"])
        if device:
            with native_pair_write_source(Path(plan["image_path"]), plan) as source:
                result.update(device_contact="SD writer invoked", device=str(device),
                              sd_first_state="write_refused", write_outcome="writer_started")
                write = asyncio.run(write_sdcard(source, device, verify=True, yes=yes, dry_run=False,
                                                 expected_sha256=plan["image_sha256"]))
            if not full_image_readback_verified(write) or write.sha256_readback != plan["image_sha256"]:
                return dict(result, sd_first_state="write_refused", write_outcome="verification_failed",
                            write_result=write.to_dict(), message="SD write or full-image verification failed.")
            return dict(result, sd_first_state="media_written", write_outcome="written",
                        readback_sha256=write.sha256_readback, write_result=write.to_dict(),
                        message="Verified the complete signed image on the SD card.")
        if output is None:
            raise ValueError("Supply a new ordinary output directory for the verified trial image")
        copied = current_sd_copy.copy_current_sd_media(Path(path), board, output=Path(output),
                                                      version=version, channel=channel, expected=plan)
        result.update(sd_first_state="write_refused", write_outcome="destination_unverified",
                      output_image_path=copied["output_image"])
        checked = current_sd_copy.verify_copy(plan, copied)
        if checked["image_sha256"] != plan["image_sha256"]:
            raise ValueError("Signed source and destination readback differ")
        return dict(result, sd_first_state="image_built", write_outcome="file_copy_read_back",
                    output_image_path=copied["output_image"], readback_sha256=checked["image_sha256"],
                    message="Prepared the signed image and verified the destination bytes.")
    except current_sd_copy.CopyError as error:
        return dict(result, sd_first_state="write_refused", write_outcome="copy_failed",
                    copy_outcome=error.outcome, message=str(error))
    except (OSError, ValueError, KeyError) as error:
        return dict(result, supported=False, message=str(error))
