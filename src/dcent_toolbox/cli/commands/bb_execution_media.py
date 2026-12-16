# SPDX-License-Identifier: GPL-3.0-only
"""Expose ordinary-file authoring and inspection for BBCtrl development images."""
from __future__ import annotations

import argparse

from dcent_toolbox.core.am3_bb_execution_media import register_inspect
from dcent_toolbox.core.am3_bb_execution_compose import register_compose


def register(subparsers: argparse._SubParsersAction) -> None:
    parser = subparsers.add_parser(
        "bb-execution-media",
        help="Compose or inspect an ordinary BBCtrl development image",
        description="Prepare and verify the reviewed BBCtrl development SD profile.",
    )
    operations = parser.add_subparsers(dest="operation", required=True)
    register_compose(operations)
    register_inspect(operations)
