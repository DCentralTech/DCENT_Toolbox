# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Step 3 — Artifact.

Renders catalog files admitted by the shared locator expected
filenames. Filename match is not Ed25519. Ambiguous identity admits
nothing. Toolbox does not invent a download URL.
"""

from __future__ import annotations

from typing import Any


class ArtifactStep:
    STEP_KEY = "artifact"
    STEP_TITLE = "Artifact"

    @staticmethod
    def render(state: dict[str, Any]) -> str:
        artifacts = state.get("filtered_artifacts") or []
        shared = {}
        targets = state.get("targets") or []
        if targets:
            shared = (state.get("shared_profiles") or {}).get(targets[0]) or {}
        expected = ((shared.get("artifact") or {}).get("expected_filenames")) or []
        fetch = (shared.get("artifact") or {}).get("fetch_plan") or {}
        header: list[str] = []
        if shared.get("status") in {"ambiguous", "incomplete"}:
            header.append(
                "[yellow]Control board is not unique — refusing to pick a package.[/yellow]"
            )
        if expected:
            header.append("[bold]Expected signed package (shared locator):[/bold]")
            for name in expected:
                header.append(f"  · {name}")
        if fetch:
            header.append(
                f"Fetch: {fetch.get('status') or 'unknown'} · "
                f"url={fetch.get('url') or '(none)'} · download=false"
            )
            header.append("[dim]Filename match is not a signature. Plan-only.[/dim]")
        if not artifacts:
            missing = "\n".join(header) + ("\n\n" if header else "")
            reason = ((state.get("artifact_admission") or {}).get("reason")) or ""
            extra = f"{reason}\n" if reason else ""
            return (
                missing
                + extra
                + "[red]No local firmware artifact matches the named package.[/red]\n"
                "Drop the named signed package in a search dir and reopen.\n"
                "Toolbox does not invent a download URL.\n\n"
                "Press Backspace to pick a different route."
            )
        chosen = state.get("chosen_artifact_path")
        requires_choice = bool((state.get("artifact_admission") or {}).get("requires_choice"))
        if chosen is None and not requires_choice:
            chosen = str(artifacts[0].path)
            state["chosen_artifact_path"] = chosen
        if chosen is None:
            header.append("[yellow]More than one signed release matches. Select the archive to use.[/yellow]")
        lines: list[str] = header + ([""] if header else []) + [
            "[bold]Artifact must match the named signed package (filename match is not a signature).[/bold]",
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
        from dcent_toolbox.core.wizard_identity import wizard_artifact_can_advance

        return wizard_artifact_can_advance(state)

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
            new_idx = (idx + delta) % len(paths)
        except ValueError:
            new_idx = 0 if delta >= 0 else len(paths) - 1
        state["chosen_artifact_path"] = paths[new_idx]


__all__ = ["ArtifactStep"]
