# SPDX-License-Identifier: GPL-3.0-only
"""Explicit BM1391/C43 data profiles over the validated streaming ext4 core.

Only the filesystem algorithm is shared. Independent authenticated source
readers continue to own model, boot, runtime, FPGA and per-model data UUIDs.
Labels are decoder constants; no input is relabelled or used to infer a target.
"""
from __future__ import annotations

from .retained_bm1396_sd_data import RetainedBm1396Data


class RetainedBm1391Data(RetainedBm1396Data):
    FORMAT_LABEL = b'DCENT_BM1391_DT\0'
    FORMAT_NAME = 'BM1391'


class RetainedC43Data(RetainedBm1396Data):
    FORMAT_LABEL = b'DCENT_C43_DATA\0\0'
    FORMAT_NAME = 'C43'


_READERS = {'am1-s15':RetainedBm1391Data, 'am1-t15':RetainedBm1391Data,
            'am1-s9se':RetainedC43Data, 'am1-s9k':RetainedC43Data}
TARGETS = frozenset(_READERS)


def reader_for_target(target):
    try:
        return _READERS[target]
    except KeyError as error:
        raise ValueError('exact BM1391 or C43 retained-data target required') from error
