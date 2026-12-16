# SPDX-License-Identifier: GPL-3.0-only
"""S19k Pro BHB56902 entry points for the signed BBCtrl reference model."""

from dcent_toolbox.core import am3_bb_reference_model as reference

PROFILE = reference.S19K_PRO


def process(args):
    return reference.process(args, PROFILE)


def verify_local_model(image, profile_observation, trusted_key, expected_image_sha256, *, output=None):
    return reference.verify_local_model(PROFILE, image, profile_observation, trusted_key,
                                        expected_image_sha256, output=output)
