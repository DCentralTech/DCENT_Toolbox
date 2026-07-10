# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""``dcent completion {bash,zsh,fish,powershell}`` — emit a shell
completion script for the whole ``dcent`` verb surface.

Why introspection (not a hardcoded verb list): ``dcent`` carries ~72
top-level commands and ~180 nested subcommands across the argparse tree,
and the surface grows every wave. A hand-maintained completion list
would drift the moment a new ``register()`` lands. Instead this command
**walks the live argparse tree** (rebuilt exactly the way ``app.main``
builds it, via :func:`register_all`) and emits a static script from what
it finds — so completion is always in lockstep with the real CLI.

The emitted script is *static* (a snapshot generated at the moment you
run ``dcent completion``); it does not call back into Python on every
TAB, so completion stays instant and works even if ``dcent`` is slow to
import. Re-run ``dcent completion`` after upgrading to refresh it.

This command is **local-only** — it never contacts a miner, never takes
a target, never opens a socket. It introspects the parser and prints a
script to stdout.

Examples
--------
    dcent completion bash   > /etc/bash_completion.d/dcent
    dcent completion bash   >> ~/.bashrc           # or source inline
    dcent completion zsh    > "${fpath[1]}/_dcent"
    dcent completion fish   > ~/.config/fish/completions/dcent.fish
    dcent completion powershell >> $PROFILE
"""

from __future__ import annotations

import argparse
import sys
from typing import Dict, List, Tuple

PROG = "dcent"

SHELLS: Tuple[str, ...] = ("bash", "zsh", "fish", "powershell")


# ---------------------------------------------------------------------------
# Argparse-tree introspection
# ---------------------------------------------------------------------------


def _build_root_parser() -> argparse.ArgumentParser:
    """Rebuild the root ``dcent`` parser the same way :func:`app.main`
    does, so the completion surface is exactly the live CLI surface.

    Imported lazily to avoid an import cycle (``commands/__init__`` imports
    this module) and to keep ``register_all`` side-effects out of module
    import time.
    """
    # Local imports: commands.__init__ imports this module during its own
    # import, so importing it at module top would be a cycle.
    from dcent_toolbox.cli.commands import register_all
    from dcent_toolbox.cli.common import add_global_args

    parser = argparse.ArgumentParser(prog=PROG)
    add_global_args(parser)
    subparsers = parser.add_subparsers(dest="command")
    register_all(subparsers)
    return parser


def _option_strings(parser: argparse.ArgumentParser) -> List[str]:
    """All ``--flag`` / ``-x`` option strings registered on *parser*,
    sorted and de-duplicated (long flags first for nicer menus)."""
    opts: set[str] = set()
    for action in parser._actions:
        for opt in action.option_strings:
            opts.add(opt)
    # Long options before short ones, then alphabetical within each group.
    return sorted(opts, key=lambda o: (not o.startswith("--"), o))


def _subcommands(parser: argparse.ArgumentParser) -> "Dict[str, argparse.ArgumentParser]":
    """The direct sub-subcommand choices of *parser* (empty if it has no
    nested subparser action)."""
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            # Preserve registration order; dict keys keep insertion order.
            return dict(action.choices)
    return {}


class _Node:
    """A single command node in the introspected tree.

    ``path`` is the space-joined command path *below* the program name
    (e.g. ``"asic i2c-scan"``; ``""`` for the root). ``options`` are the
    flags valid at this node. ``children`` maps child verb → :class:`_Node`.
    """

    __slots__ = ("path", "options", "children")

    def __init__(self, path: str, options: List[str], children: "Dict[str, _Node]"):
        self.path = path
        self.options = options
        self.children = children


def introspect_tree(parser: argparse.ArgumentParser | None = None) -> _Node:
    """Walk *parser* (default: the live root parser) into a :class:`_Node`
    tree of every command path, its valid options, and its child verbs."""
    parser = parser if parser is not None else _build_root_parser()
    return _walk(parser, path="")


def _walk(parser: argparse.ArgumentParser, *, path: str) -> _Node:
    children: Dict[str, _Node] = {}
    for name, child_parser in _subcommands(parser).items():
        child_path = f"{path} {name}".strip()
        children[name] = _walk(child_parser, path=child_path)
    return _Node(path=path, options=_option_strings(parser), children=children)


def _iter_nodes(node: _Node) -> "List[_Node]":
    """Depth-first list of *node* and all descendants."""
    out = [node]
    for child in node.children.values():
        out.extend(_iter_nodes(child))
    return out


# ---------------------------------------------------------------------------
# Script generators (one per shell)
# ---------------------------------------------------------------------------


def _bash_func_name(path: str) -> str:
    """Stable bash function-name suffix for a command path."""
    if not path:
        return "root"
    return path.replace(" ", "_").replace("-", "_")


def generate_bash(root: _Node) -> str:
    """Emit a bash completion script.

    Strategy: a single ``_dcent`` function reads ``COMP_WORDS``, walks the
    typed command path, and offers (a) the child verbs and (b) the option
    flags valid at the resolved node. The verb/option tables are baked in
    as a static ``case`` on the joined command path."""
    lines: List[str] = []
    lines.append(f"# bash completion for {PROG} — generated by `{PROG} completion bash`")
    lines.append("# Regenerate after upgrading dcent to refresh the verb surface.")
    lines.append(f"_{PROG}_completion() {{")
    lines.append("    local cur prev words cword")
    lines.append('    COMPREPLY=()')
    lines.append('    cur="${COMP_WORDS[COMP_CWORD]}"')
    lines.append("")
    lines.append("    # Reconstruct the command path (skip flags + their values,")
    lines.append("    # roughly) to find which node we are completing under.")
    lines.append("    local path=\"\"")
    lines.append("    local i")
    lines.append('    for (( i=1; i < COMP_CWORD; i++ )); do')
    lines.append('        local w="${COMP_WORDS[i]}"')
    lines.append('        case "$w" in')
    lines.append('            -*) ;;  # skip flags')
    lines.append('            *)')
    lines.append('                if [[ -z "$path" ]]; then path="$w"; else path="$path $w"; fi')
    lines.append('                ;;')
    lines.append('        esac')
    lines.append("    done")
    lines.append("")
    lines.append("    local verbs=\"\"")
    lines.append("    local opts=\"\"")
    lines.append('    case "$path" in')
    for node in _iter_nodes(root):
        verbs = " ".join(node.children.keys())
        opts = " ".join(node.options)
        match = node.path if node.path else "''"
        # Quote the path token(s) for the case label.
        label = node.path if node.path else ""
        lines.append(f'        "{label}")')
        lines.append(f'            verbs="{verbs}"')
        lines.append(f'            opts="{opts}"')
        lines.append("            ;;")
    lines.append('        *)')
    lines.append("            verbs=\"\"")
    lines.append("            opts=\"\"")
    lines.append("            ;;")
    lines.append("    esac")
    lines.append("")
    lines.append('    if [[ "$cur" == -* ]]; then')
    lines.append('        COMPREPLY=( $(compgen -W "$opts" -- "$cur") )')
    lines.append("    else")
    lines.append('        COMPREPLY=( $(compgen -W "$verbs $opts" -- "$cur") )')
    lines.append("    fi")
    lines.append("    return 0")
    lines.append("}")
    lines.append(f"complete -F _{PROG}_completion {PROG}")
    lines.append("")
    return "\n".join(lines)


def generate_zsh(root: _Node) -> str:
    """Emit a zsh completion script.

    Uses ``#compdef`` + a static path ``case`` mirroring the bash strategy,
    offering child verbs and option flags via ``compadd``."""
    lines: List[str] = []
    lines.append(f"#compdef {PROG}")
    lines.append(f"# zsh completion for {PROG} — generated by `{PROG} completion zsh`")
    lines.append("# Place on your $fpath as `_dcent`, or source inline.")
    lines.append("# Regenerate after upgrading dcent to refresh the verb surface.")
    lines.append(f"_{PROG}() {{")
    lines.append("    local -a verbs opts")
    lines.append("    local path=\"\"")
    lines.append("    local i w")
    lines.append("    # words[1] is the program name; walk the typed verbs.")
    lines.append('    for (( i=2; i < CURRENT; i++ )); do')
    lines.append('        w="${words[i]}"')
    lines.append('        case "$w" in')
    lines.append('            -*) ;;')
    lines.append('            *) if [[ -z "$path" ]]; then path="$w"; else path="$path $w"; fi ;;')
    lines.append("        esac")
    lines.append("    done")
    lines.append("")
    lines.append('    case "$path" in')
    for node in _iter_nodes(root):
        verbs = " ".join(node.children.keys())
        opts = " ".join(node.options)
        label = node.path if node.path else ""
        lines.append(f'        "{label}")')
        lines.append(f"            verbs=({verbs})")
        lines.append(f"            opts=({opts})")
        lines.append("            ;;")
    lines.append('        *)')
    lines.append("            verbs=()")
    lines.append("            opts=()")
    lines.append("            ;;")
    lines.append("    esac")
    lines.append("")
    lines.append("    compadd -- $verbs")
    lines.append("    compadd -- $opts")
    lines.append("}")
    lines.append(f"_{PROG} \"$@\"")
    lines.append("")
    return "\n".join(lines)


def generate_fish(root: _Node) -> str:
    """Emit a fish completion script.

    fish completions are declarative: one ``complete`` line per (command,
    candidate). We use ``__fish_seen_subcommand_from`` / a helper that
    checks the current command path so verbs/flags are offered only at the
    right depth."""
    lines: List[str] = []
    lines.append(f"# fish completion for {PROG} — generated by `{PROG} completion fish`")
    lines.append("# Install to ~/.config/fish/completions/dcent.fish")
    lines.append("# Regenerate after upgrading dcent to refresh the verb surface.")
    lines.append("")
    lines.append("# Helper: true when the command line (minus flags) is exactly")
    lines.append("# the given verb path under `dcent`.")
    lines.append(f"function __{PROG}_path_is")
    lines.append("    set -l want $argv")
    lines.append("    set -l toks (commandline -opc)")
    lines.append("    set -l path")
    lines.append("    # toks[1] is the program; collect non-flag tokens after it.")
    lines.append("    for tok in $toks[2..-1]")
    lines.append('        switch $tok')
    lines.append("            case '-*'")
    lines.append("            case '*'")
    lines.append("                set -a path $tok")
    lines.append("        end")
    lines.append("    end")
    lines.append('    test "$path" = "$want"')
    lines.append("end")
    lines.append("")
    for node in _iter_nodes(root):
        path = node.path
        cond = f'__{PROG}_path_is "{path}"'
        # Child verbs (only as positional candidates at this node).
        for verb, child in node.children.items():
            help_txt = _node_help(child)
            desc = f" -d '{_fish_escape(help_txt)}'" if help_txt else ""
            lines.append(
                f"complete -c {PROG} -n '{cond}' -f -a '{verb}'{desc}"
            )
        # Option flags valid at this node.
        for opt in node.options:
            if opt in ("-h", "--help"):
                continue
            stripped = opt.lstrip("-")
            if opt.startswith("--"):
                lines.append(f"complete -c {PROG} -n '{cond}' -l '{stripped}'")
            else:
                lines.append(f"complete -c {PROG} -n '{cond}' -s '{stripped}'")
    lines.append("")
    return "\n".join(lines)


def generate_powershell(root: _Node) -> str:
    """Emit a PowerShell ``Register-ArgumentCompleter`` script.

    Walks ``$commandAst`` tokens to resolve the typed verb path, then
    offers child verbs + option flags from a static hashtable keyed by the
    space-joined path."""
    lines: List[str] = []
    lines.append(f"# PowerShell completion for {PROG} — generated by `{PROG} completion powershell`")
    lines.append("# Add to your $PROFILE. Regenerate after upgrading dcent.")
    lines.append(f"Register-ArgumentCompleter -Native -CommandName {PROG} -ScriptBlock {{")
    lines.append("    param($wordToComplete, $commandAst, $cursorPosition)")
    lines.append("")
    lines.append("    $verbs = @{}")
    lines.append("    $opts = @{}")
    for node in _iter_nodes(root):
        label = node.path if node.path else ""
        verbs = " ".join(node.children.keys())
        opts = " ".join(node.options)
        # Single-quote PowerShell strings; '' escapes a literal quote.
        v_key = label.replace("'", "''")
        lines.append(f"    $verbs['{v_key}'] = '{verbs}'")
        lines.append(f"    $opts['{v_key}']  = '{opts}'")
    lines.append("")
    lines.append("    # Reconstruct the verb path from the AST (skip flags).")
    lines.append("    $elements = $commandAst.CommandElements")
    lines.append("    $pathParts = @()")
    lines.append("    for ($i = 1; $i -lt $elements.Count; $i++) {")
    lines.append("        $t = $elements[$i].Extent.Text")
    lines.append("        if ($t -like '-*') { continue }")
    lines.append("        if ($t -eq $wordToComplete) { continue }")
    lines.append("        $pathParts += $t")
    lines.append("    }")
    lines.append("    $path = ($pathParts -join ' ')")
    lines.append("")
    lines.append("    $candidates = @()")
    lines.append("    if ($verbs.ContainsKey($path) -and $verbs[$path]) {")
    lines.append("        $candidates += ($verbs[$path] -split ' ')")
    lines.append("    }")
    lines.append("    if ($opts.ContainsKey($path) -and $opts[$path]) {")
    lines.append("        $candidates += ($opts[$path] -split ' ')")
    lines.append("    }")
    lines.append("    $candidates |")
    lines.append("        Where-Object { $_ -and ($_ -like \"$wordToComplete*\") } |")
    lines.append("        Sort-Object -Unique |")
    lines.append("        ForEach-Object {")
    lines.append("            [System.Management.Automation.CompletionResult]::new(")
    lines.append("                $_, $_, 'ParameterName', $_)")
    lines.append("        }")
    lines.append("}")
    lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------


def _node_help(node: _Node) -> str:
    """One-line help text for a fish completion ``-d`` description.

    Always returns ``''`` for now, so fish ``-d`` descriptions are never
    emitted by :func:`generate_fish` (the ``if help_txt`` branch is
    permanently skipped). Implement by reading ``node``'s parser
    ``description`` or a ``help`` attribute when per-command descriptions
    are wanted."""
    return ""


def _fish_escape(text: str) -> str:
    """Escape a fish completion description for single-quoting."""
    return text.replace("\\", "\\\\").replace("'", "\\'")


_GENERATORS = {
    "bash": generate_bash,
    "zsh": generate_zsh,
    "fish": generate_fish,
    "powershell": generate_powershell,
}


def generate(shell: str, root: _Node | None = None) -> str:
    """Generate the completion script for *shell*.

    Raises :class:`ValueError` for an unknown shell.
    """
    gen = _GENERATORS.get(shell)
    if gen is None:
        raise ValueError(
            f"unsupported shell '{shell}' (choices: {', '.join(SHELLS)})"
        )
    root = root if root is not None else introspect_tree()
    return gen(root)


# ---------------------------------------------------------------------------
# CLI wiring
# ---------------------------------------------------------------------------


def register(subparsers: argparse._SubParsersAction) -> None:
    """Register ``dcent completion <shell>``."""
    p = subparsers.add_parser(
        "completion",
        help="Print a shell completion script (bash / zsh / fish / powershell)",
        description=(
            "Emit a shell completion script covering the entire dcent verb "
            "surface. The script is introspected from the live argparse tree "
            "(never hardcoded), so it stays in lockstep with the CLI. "
            "Local-only; never contacts a miner.\n\n"
            "Install examples:\n"
            "  dcent completion bash       > /etc/bash_completion.d/dcent\n"
            "  dcent completion zsh        > \"${fpath[1]}/_dcent\"\n"
            "  dcent completion fish       > ~/.config/fish/completions/dcent.fish\n"
            "  dcent completion powershell >> $PROFILE"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument(
        "shell",
        choices=SHELLS,
        help="Target shell for the completion script.",
    )
    p.set_defaults(func=run)


def run(args: argparse.Namespace) -> None:
    """Generate and print the completion script for the requested shell."""
    script = generate(args.shell)
    # Plain stdout — completion scripts are sourced/redirected, never
    # rendered. Trailing newline guaranteed by the generators.
    sys.stdout.write(script)
    if not script.endswith("\n"):
        sys.stdout.write("\n")


__all__ = [
    "register",
    "run",
    "generate",
    "introspect_tree",
    "generate_bash",
    "generate_zsh",
    "generate_fish",
    "generate_powershell",
    "SHELLS",
]
