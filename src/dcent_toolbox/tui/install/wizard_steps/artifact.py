# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Step 3 — Artifact.

Renders the firmware artifact catalog filtered to the chosen route's
expected family + kind. The right-hand side shows the metadata
(version, sha256, size, signed/unsigned) for the currently-highlighted
artifact so the operator can sanity-check what they're flashing
before they commit.
"""

from __future__ import annotations

from typing import Any


class ArtifactStep:
    STEP_KEY = "artifact"
    STEP_TITLE = "Artifact"

    @staticmethod
    def render(state: dict[str, Any]) -> str:
        artifacts = state.get("filtered_artifacts") or []
        if not artifacts:
            return (
                "[red]No firmware artifact matches the chosen route.[/red]\n"
                "Drop a sysupgrade tarball under dcentos/output/\n"
                "or ~/.dcent/firmware/ and reopen the wizard.\n\n"
                "Press Backspace to pick a different route."
            )
        chosen = state.get("chosen_artifact_path")
        if chosen is None:
            chosen = str(artifacts[0].path)
            state["chosen_artifact_path"] = chosen
        lines: list[str] = [
            "[bold]Artifact must match the selected route family and package kind.[/bold]",
            "Plan step rechecks signatures, restore_verified evidence, and route-specific size gates.",
            "",
        ]
        for art in artifacts:
            marker = "▶" if str(art.path) == chosen else " "
            sig = "[green]signed[/green]" if art.signed else "[yellow]unsigned[/yellow]"
            ver = art.version or "(no version)"
            lines.append(
                f"{marker} [bold]{art.path.name}[/bold]  {ver}  "
                f"[{sig}]  {art.size_mib:.1f} MiB"
            )
        # Detail panel for the currently-selected artifact.
        sel = next((a for a in artifacts if str(a.path) == chosen), None)
        if sel is not None:
            lines.append("")
            lines.append("[bold]Selected:[/bold]")
            lines.append(f"  path:     {sel.path}")
            lines.append(f"  family:   {sel.family}")
            lines.append(f"  kind:     {sel.kind}")
            lines.append(f"  version:  {sel.version or '(none)'}")
            lines.append(f"  sha256:   {sel.sha256 or '(unhashed)'}")
            lines.append(f"  size:     {sel.size_bytes:,} bytes "
                         f"({sel.size_mib:.1f} MiB)")
            lines.append(f"  signed:   {sel.signed}")
            lines.append(f"  routes:   {', '.join(sel.supported_routes) or '(none)'}")
            if sel.notes:
                lines.append(f"  notes:    {sel.notes}")
        return "\n".join(lines)

    @staticmethod
    def can_advance(state: dict[str, Any]) -> bool:
        return bool(state.get("chosen_artifact_path"))

    @staticmethod
    def hint() -> str:
        return (
            "↑/↓ to change, Enter to accept, Backspace to go back, "
            "Esc to cancel."
        )

    @staticmethod
    def select_next(state: dict[str, Any], delta: int) -> None:
        artifacts = state.get("filtered_artifacts") or []
        if not artifacts:
            return
        paths = [str(a.path) for a in artifacts]
        chosen = state.get("chosen_artifact_path")
        try:
            idx = paths.index(chosen)
        except ValueError:
            idx = 0
        new_idx = (idx + delta) % len(paths)
        state["chosen_artifact_path"] = paths[new_idx]


__all__ = ["ArtifactStep"]
