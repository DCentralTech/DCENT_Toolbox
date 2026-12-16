"""Review a running image's mining consent from the install verification step."""

from rich.markup import escape

from ..tools import ArgSpec
from ..widgets.arg_prompt import ArgPromptModal


async def review_mining_consent(screen, device, call_tool):
    messages = []
    review = await call_tool("fleet-rail", [device], {}, plan_only=True, on_log=messages.append)
    if not review.ok or not review.rows:
        screen.notify(escape(review.summary), severity="warning")
        return
    row = review.rows[0]
    flag = row.get("flag")
    if not row.get("scope") or flag not in {"--accept-crash-cut-gap", "--accept-ds4432u-risk"}:
        screen.notify("Running image has no verified consent binding.", severity="warning")
        return
    revoke = flag.replace("--accept-", "--revoke-", 1)
    form = ArgPromptModal(escape("\n".join(messages)), (
        ArgSpec("decision", "str", required=True, description=f"Enter {flag} or {revoke}"),
        ArgSpec("pcb_revision", "str", required=True, description="Revision printed on this controller"),
        ArgSpec("password", "secret", required=True, sensitive=True, description="Device owner password"),
    ))
    response = await screen.app.push_screen_wait(form)
    if not response:
        return
    decision = response.pop("decision", "")
    if decision not in {flag, revoke}:
        screen.notify("Enter the displayed named decision to record consent.", severity="warning")
        return
    response[decision[2:].replace("-", "_")] = row["scope"]
    result = await call_tool("fleet-rail", [device], response, plan_only=False)
    screen.notify(escape(result.summary), severity="information" if result.ok else "warning")
