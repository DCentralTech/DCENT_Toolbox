# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Per-step UI builders for the Install Wizard.

Each module under here owns ONE wizard step. The composite modal in
``tui.widgets.install_wizard`` constructs them in order and swaps the
visible step based on a small branch-aware state machine:

    target -> method -> SD card / USB-OTG guidance -> (done)
                     -> Network / UART -> route -> artifact -> plan -> execute -> verify

The ``method`` step is the novice-facing method fork. SD card and USB-OTG use
terminal guidance steps; Network and UART continue into the install pipeline.

Every step exposes:

    class TargetStep:
        STEP_KEY: str
        STEP_TITLE: str
        def render(state) -> str
        def can_advance(state) -> bool
        def hint() -> str        # operator hint shown below the body

State is a plain dict on the wizard so steps stay testable.
"""

from __future__ import annotations

from .target import TargetStep
from .method import MethodStep
from .sdcard import SdCardStep
from .usb_otg import UsbOtgStep
from .route import RouteStep
from .artifact import ArtifactStep
from .plan import PlanStep
from .execute import ExecuteStep
from .verify import VerifyStep


STEP_ORDER: tuple[str, ...] = (
    TargetStep.STEP_KEY,
    MethodStep.STEP_KEY,
    SdCardStep.STEP_KEY,
    UsbOtgStep.STEP_KEY,
    RouteStep.STEP_KEY,
    ArtifactStep.STEP_KEY,
    PlanStep.STEP_KEY,
    ExecuteStep.STEP_KEY,
    VerifyStep.STEP_KEY,
)


STEPS = {
    cls.STEP_KEY: cls
    for cls in (
        TargetStep, MethodStep, SdCardStep, UsbOtgStep, RouteStep,
        ArtifactStep, PlanStep, ExecuteStep, VerifyStep,
    )
}


__all__ = [
    "STEP_ORDER",
    "STEPS",
    "TargetStep",
    "MethodStep",
    "SdCardStep",
    "UsbOtgStep",
    "RouteStep",
    "ArtifactStep",
    "PlanStep",
    "ExecuteStep",
    "VerifyStep",
]
