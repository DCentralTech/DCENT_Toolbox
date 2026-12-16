# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Shared G1–G6 profile for the TUI InstallWizard.

One identity ladder: observations → capability → prepare → artifact stage.
The wizard must not invent a board from a marketing model or a catalog
first-match.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Mapping, Sequence

from dcent_toolbox.core.artifact_fetch import build_artifact_stage
from dcent_toolbox.core.artifact_locator import _name_matches_expected
from dcent_toolbox.core.install_methods import canonical_install_policy_target
from dcent_toolbox.core.s19k_honesty import is_s19k_board_target
from dcent_toolbox.core.stock_s19_first_install import first_install_write_block
from dcent_toolbox.core.board_catalog import lookup_board
from dcent_toolbox.core.device_capabilities import (
    build_capability_profile,
    hardware_identity_from_miner,
    observations_from_mapping,
)
from dcent_toolbox.core.prepare_access import plan_access_preparation


def _catalog_target(value: str) -> str:
    token = (value or "").strip()
    if not token:
        return ""
    return token if lookup_board(token) is not None else ""


def observations_from_wizard_context(
    ip: str, ctx: Mapping[str, Any] | None
) -> Any:
    raw = dict(ctx or {})
    family = str(raw.get("family") or raw.get("board_family") or "")
    target = _catalog_target(str(raw.get("board_target") or ""))
    if not target:
        target = _catalog_target(family)
    return observations_from_mapping(
        {
            "ip": ip,
            "model": raw.get("model") or "",
            "firmware": raw.get("firmware_type") or raw.get("firmware") or "",
            "firmware_version": raw.get("firmware_version") or raw.get("fw_version") or "",
            "board_family": family if not target else "",
            "board_target": target,
            "soc": raw.get("soc") or "",
            "controller": raw.get("control_board") or raw.get("controller") or "",
            "sku": raw.get("hashboard_sku") or raw.get("sku") or "",
            "ssh_authenticated": raw.get("has_root_ssh", raw.get("ssh_authenticated")),
            "ssh_port_open": raw.get("ssh_port_open"),
            "ports": raw.get("ports") or raw.get("ports_open") or (),
            "network_reachable": True,
            "evidence": list(raw.get("evidence") or []),
        }
    )


def profile_bundle_for_target(
    ip: str,
    ctx: Mapping[str, Any] | None,
    *,
    search_roots=None,
) -> dict[str, Any]:
    obs = observations_from_wizard_context(ip, ctx)
    profile = build_capability_profile(obs)
    prepare = plan_access_preparation(obs, profile=profile)
    stage = build_artifact_stage(obs, profile=profile, search_roots=search_roots)
    from dcent_toolbox.core.stock_s19_first_install import plan_stock_s19_first_install
    from dcent_toolbox.core.verify_admission import plan_verify_admission

    first_install = plan_stock_s19_first_install(obs, profile=profile)
    verify = plan_verify_admission(
        obs, profile=profile, first_install=first_install.to_dict()
    )
    from dcent_toolbox.core.first_install_readiness import plan_first_install_readiness

    readiness = plan_first_install_readiness(
        obs,
        profile=profile,
        prepare=prepare,
        artifact=stage,
        first_install=first_install,
        verify=verify,
        search_roots=search_roots,
    )
    from dcent_toolbox.core.unlock_rehearsal import plan_unlock_rehearsal

    rehearsal = plan_unlock_rehearsal(obs, profile=profile, prepare=prepare)
    from dcent_toolbox.core.s19k_honesty import plan_s19k_aml_dcentos_install

    s19k_aml = plan_s19k_aml_dcentos_install(obs, profile=profile)
    next_cmd = (profile.next_action or {}).get("command") or ""
    if s19k_aml.plan_command:
        next_cmd = s19k_aml.plan_command
    if "--yes" in next_cmd:
        next_cmd = next_cmd.replace("--yes", "").strip()
    return {
        "capability": profile.to_dict(),
        "prepare": prepare.to_dict(),
        "artifact": stage.to_dict(),
        "first_install": first_install.to_dict(),
        "verify": verify.to_dict(),
        "readiness": readiness.to_dict(),
        "unlock_rehearsal": rehearsal.to_dict(),
        "s19k_aml_install": s19k_aml.to_dict(),
        "status": profile.status,
        "board_target": profile.board_target,
        "headline": profile.headline,
        "next_action": next_cmd,
        "execution_allowed": False,
    }


def attach_shared_profiles(
    state: dict[str, Any],
    *,
    search_roots=None,
) -> dict[str, dict[str, Any]]:
    """Stamp ``state['shared_profiles']`` for every wizard target."""

    targets = list(state.get("targets") or [])
    contexts = state.get("contexts") or {}
    profiles: dict[str, dict[str, Any]] = {}
    for ip in targets:
        profiles[ip] = profile_bundle_for_target(
            ip, contexts.get(ip) or {}, search_roots=search_roots
        )
    state["shared_profiles"] = profiles
    return profiles


_BLOCKED_IDENTITY = frozenset({"ambiguous", "incomplete"})


def admit_wizard_artifacts(
    catalog: Sequence[Any],
    shared: Mapping[str, Any] | None,
    *,
    chosen_route_key: str | None = None,
) -> dict[str, Any]:
    """Admit an exact verified publication or a name from the shared locator."""

    shared = dict(shared or {})
    status = str(shared.get("status") or "")
    board = str(shared.get("board_target") or "")
    art = shared.get("artifact") or {}
    expected = tuple(art.get("expected_filenames") or ())
    locate_status = str(art.get("status") or "")
    route = str(chosen_route_key or "")
    matches = art.get("matches") or []
    # The locator also reports ambiguity when several dated releases match
    # one already identified board. The operator can choose a verified file.
    release_choice = (
        locate_status == "ambiguous" and bool(board) and art.get("board_target") == board
        and any(isinstance(match, dict) and match.get("detached_release_pair") == "present" for match in matches)
    )
    if status in _BLOCKED_IDENTITY or (locate_status in _BLOCKED_IDENTITY and not release_choice):
        return {
            "admitted": [],
            "chosen_path": None,
            "refused": [getattr(item.path, "name", str(item.path)) for item in catalog],
            "reason": "Control board is not unique — refusing to pick a package.",
            "expected_filenames": list(expected),
        }

    admitted: list[Any] = []
    published: list[Any] = []
    refused: list[str] = []
    package_board = canonical_install_policy_target(board)
    for item in catalog:
        path = getattr(item, "path", None)
        name = Path(str(path)).name if path is not None else ""
        kind = str(getattr(item, "kind", "") or "")
        if release_target := getattr(item, "release_board_target", ""):
            if release_target == package_board and getattr(item, "signed", False) is True:
                admitted.append(item)
                published.append(item)
            else:
                refused.append(name)
            continue
        if not expected:
            refused.append(name)
            continue
        if kind == "braiinsos-ssh":
            if board == "am1-s9" and (
                route.startswith("stock-s9") or "bridge" in route
            ):
                admitted.append(item)
                continue
            refused.append(name)
            continue
        if is_s19k_board_target(board) and "s21" in name.lower():
            refused.append(name)
            continue
        if not any(_name_matches_expected(name, exp) for exp in expected):
            refused.append(name)
            continue
        admitted.append(item)

    chosen = None
    locator_ambiguous = locate_status == "ambiguous"
    requires_choice = len(published) > 1 or locator_ambiguous
    locate_path = ""
    locate_name = ""
    if matches and isinstance(matches[0], dict):
        locate_path = str(matches[0].get("path") or "")
        locate_name = Path(locate_path or str(matches[0].get("filename") or "")).name
    inspect = art.get("inspect") or {}
    if not locate_name and inspect.get("path"):
        locate_path = str(inspect["path"])
        locate_name = Path(locate_path).name
    if locate_name and not requires_choice:
        for item in admitted:
            path = Path(item.path)
            if getattr(item, "release_board_target", ""):
                matched = bool(locate_path) and path.absolute() == Path(locate_path).absolute()
            else:
                matched = path.name.lower() == locate_name.lower()
            if matched:
                chosen = str(item.path)
                break
    if chosen is None and len(admitted) == 1 and not requires_choice:
        chosen = str(admitted[0].path)
    return {
        "admitted": admitted,
        "chosen_path": chosen,
        "refused": refused,
        "reason": "No named signed package for this board. Toolbox does not invent a URL."
                  if not expected and not published else "",
        "expected_filenames": list(expected),
        "requires_choice": requires_choice,
    }


def wizard_mixed_identity_block(state: Mapping[str, Any]) -> str | None:
    """Refuse one wizard execute when bulk targets are not one identity."""

    targets = [str(t) for t in (state.get("targets") or []) if t]
    if len(targets) <= 1:
        return None
    shared_map = state.get("shared_profiles") or {}
    signatures: set[tuple[str, str]] = set()
    for ip in targets:
        shared = shared_map.get(ip) or {}
        signatures.add(
            (
                str(shared.get("board_target") or "").strip(),
                str(shared.get("status") or "").strip(),
            )
        )
    if len(signatures) > 1:
        return "mixed miner identities refuse one wizard install execute"
    return None


def wizard_artifact_can_advance(state: Mapping[str, Any]) -> bool:
    """True only when the chosen file is admitted by the shared locator."""

    if wizard_mixed_identity_block(state):
        return False
    targets = list(state.get("targets") or [])
    shared = {}
    if targets:
        shared = (state.get("shared_profiles") or {}).get(targets[0]) or {}
    if str(shared.get("status") or "") in _BLOCKED_IDENTITY:
        return False
    chosen = state.get("chosen_artifact_path")
    if not chosen:
        return False
    decision = admit_wizard_artifacts(
        state.get("all_artifacts") or state.get("filtered_artifacts") or [],
        shared,
        chosen_route_key=state.get("chosen_route_key"),
    )
    return any(str(getattr(item, "path", "")) == str(chosen) for item in decision["admitted"])


def wizard_execute_block(state: Mapping[str, Any]) -> str | None:
    """Return a write refusal, or None if this wizard state may execute.

    Unique S9 is not blocked. Ambiguous identity, stock first-install
    evidence-gap, and customer_writable=false (S19k) refuse before
    ``yes=True`` reaches the install tool. Bulk mixed identities
    refuse even when every host is individually writable.
    """

    targets = list(state.get("targets") or [])
    if not targets:
        return None
    shared_map = state.get("shared_profiles") or {}
    for ip in targets:
        shared = shared_map.get(ip) or {}
        status = str(shared.get("status") or "")
        if status in _BLOCKED_IDENTITY:
            return f"capability status={status} refuses wizard execute"
        board = canonical_install_policy_target(str(shared.get("board_target") or ""))
        if board == "am3-s21pro":
            result = state.get("plan_result")
            rows = [row for row in getattr(result, "rows", ()) if row.get("ip") == ip]
            if len(rows) != 1 or not getattr(result, "ok", False) or rows[0].get("blockers"):
                return "Review a complete plan for this S21 Pro before executing."
            row = rows[0]
            if row.get("method") == "amlogic_rootfs_window":
                if row.get("artifact_state") != "restore_verified":
                    return "The S21 Pro rootfs-window plan requires exact restore-verified evidence."
                warning = row.get("risk_warning") or {}
                if warning.get("acknowledgement_required") and not row.get("risk_acknowledged"):
                    return "Review and acknowledge the risk for this S21 Pro route."
        reason = first_install_write_block(
            shared.get("first_install") or {},
            capability=shared.get("capability") or {},
            board_target=str(shared.get("board_target") or ""),
        )
        if reason:
            return reason
    return wizard_mixed_identity_block(state)


def first_target_host(targets: Sequence[str] | None) -> str:
    """Bare IP from a TUI target label (``IP · Model`` or IP)."""

    hosts = target_hosts(targets)
    return hosts[0] if hosts else ""


def target_hosts(targets: Sequence[str] | None) -> list[str]:
    """Ordered unique bare IPs from TUI target labels."""

    out: list[str] = []
    seen: set[str] = set()
    for token in targets or ():
        raw = str(token or "").strip()
        if not raw:
            continue
        if " · " in raw:
            raw = raw.split(" · ", 1)[0].strip()
        if not raw or raw in seen:
            continue
        seen.add(raw)
        out.append(raw)
    return out


def install_identity_from_miner(miner: Any) -> dict[str, Any]:
    """Best-effort model/board/family/soc from a TUI or core miner row."""

    if miner is None:
        return {
            "model": "",
            "board_target": "",
            "family": "",
            "soc": "",
            "firmware": "",
            "ssh_port_open": None,
            "ssh_authenticated": None,
        }
    model = str(getattr(miner, "model", "") or "").strip()
    name = str(getattr(miner, "name", "") or "").strip()
    if not model and " · " in name:
        model = name.split(" · ", 1)[1].strip()
    firmware = getattr(miner, "firmware", None)
    firmware_value = str(getattr(firmware, "value", firmware) or "").strip()
    platform = getattr(miner, "platform", None)
    board = str(
        getattr(miner, "board_target", "")
        or getattr(platform, "board_target", "")
        or ""
    ).strip()
    if board.lower() in {"", "unknown", "—", "-"}:
        board = ""
    family = str(
        getattr(miner, "board_family", "")
        or getattr(miner, "family", "")
        or getattr(platform, "board_family", "")
        or ""
    ).strip()
    if family.lower() in {"", "unknown", "—", "-"}:
        family = ""
    hw_family, soc = hardware_identity_from_miner(miner)
    if board:
        if not family:
            family = hw_family
    else:
        family = hw_family
    ports = tuple(getattr(miner, "ports_open", ()) or ())
    creds = getattr(miner, "credentials", None)
    return {
        "model": model,
        "board_target": board,
        "family": family,
        "soc": soc,
        "firmware": firmware_value,
        "ssh_port_open": 22 in ports if ports else None,
        "ssh_authenticated": None if creds is None else True,
    }


def identity_from_device_rows(
    targets: Sequence[str] | None,
    devices: Sequence[Any] | None = None,
    core_miners: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Resolve identity for the first target from cached device rows."""

    ip = first_target_host(targets)
    if not ip:
        return {
            "model": "",
            "board_target": "",
            "family": "",
            "soc": "",
            "firmware": "",
            "ssh_port_open": None,
            "ssh_authenticated": None,
        }
    if core_miners:
        miner = core_miners.get(ip)
        if miner is None:
            for key, row in dict(core_miners).items():
                if str(key) == ip or str(getattr(row, "ip", "") or "") == ip:
                    miner = row
                    break
        if miner is not None:
            return install_identity_from_miner(miner)
    for miner in devices or ():
        name = str(getattr(miner, "name", "") or "")
        mip = str(getattr(miner, "ip", "") or "")
        if (
            mip == ip
            or name == ip
            or name.startswith(ip + " ")
            or name.startswith(ip + " ·")
        ):
            return install_identity_from_miner(miner)
    return {
        "model": "",
        "board_target": "",
        "family": "",
        "soc": "",
        "firmware": "",
        "ssh_port_open": None,
        "ssh_authenticated": None,
    }


def merge_install_identity_args(
    args: Mapping[str, Any] | None,
    identity: Mapping[str, Any] | None,
) -> dict[str, Any]:
    """Fill missing board/model/family without overriding operator args."""

    merged = dict(args or {})
    ctx = install_identity_ctx(merged)
    ident: dict[str, Any] = {}
    for key, val in dict(identity or {}).items():
        if isinstance(val, bool):
            ident[key] = val
            continue
        if val is None:
            continue
        text = str(val).strip()
        if text:
            ident[key] = text
    if not ctx.get("model") and ident.get("model"):
        merged["model"] = ident["model"]
    if not ctx.get("board_target") and ident.get("board_target"):
        merged["board"] = ident["board_target"]
        merged["board_target"] = ident["board_target"]
    if not ctx.get("family") and ident.get("family"):
        merged["family"] = ident["family"]
    if not str(merged.get("soc") or "").strip() and ident.get("soc"):
        merged["soc"] = ident["soc"]
    if not str(merged.get("firmware") or merged.get("firmware_type") or "").strip() and ident.get("firmware"):
        merged["firmware"] = ident["firmware"]
    if merged.get("ssh_port_open") is None and ident.get("ssh_port_open") is not None:
        merged["ssh_port_open"] = ident["ssh_port_open"]
    if merged.get("ssh_authenticated") is None and ident.get("ssh_authenticated") is not None:
        merged["ssh_authenticated"] = ident["ssh_authenticated"]
    return merged


def bind_install_identity_args(
    args: Mapping[str, Any] | None,
    targets: Sequence[str] | None,
    *,
    devices: Sequence[Any] | None = None,
    core_miners: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """ArgPrompt install args plus cached miner identity for Confirm.

    Single-target fills missing board/model/family from that miner.
    Bulk Confirm is fail-closed: any write-blocked host, or mixed
    identities, stamps ``_install_identity_block`` so execute never
    smears host[0] onto the rest of the subset.
    """

    hosts = target_hosts(targets)
    merged = merge_install_identity_args(
        args, identity_from_device_rows(hosts[:1], devices, core_miners)
    )
    if len(hosts) <= 1:
        return merged
    reasons: list[str] = []
    signatures: set[tuple[str, str, str]] = set()
    for ip in hosts:
        per = merge_install_identity_args(
            args, identity_from_device_rows([ip], devices, core_miners)
        )
        reason = _write_block_for_identity_args(ip, per)
        if reason:
            reasons.append(f"{ip}: {reason}")
        ctx = install_identity_ctx(per)
        signatures.add(
            (
                ctx.get("board_target") or "",
                ctx.get("family") or "",
                ctx.get("model") or "",
            )
        )
    merged["_install_identity_checked"] = True
    if reasons:
        merged["_install_identity_block"] = reasons[0]
    elif len(signatures) > 1:
        merged["_install_identity_block"] = (
            "mixed miner identities refuse one Confirm install execute"
        )
    return merged


def install_identity_ctx(args: Mapping[str, Any] | None) -> dict[str, str]:
    """Pull board/model identity from install args. Ignore ArgPrompt noise.

    Palette/fleet always emit ``source=auto`` plus bool defaults. Those
    are not a control board. ``source=auto`` must not unique-pick or
    incomplete-block an install.
    """

    raw = dict(args or {})
    source = str(raw.get("firmware_type") or raw.get("source") or "").strip()
    if source.lower() in {"", "auto"}:
        source = ""
    return {
        "board_target": str(raw.get("board") or raw.get("board_target") or "").strip(),
        "family": str(raw.get("family") or "").strip(),
        "model": str(raw.get("model") or "").strip(),
        "firmware_type": source,
    }


def _write_block_for_identity_args(
    ip: str, args: Mapping[str, Any] | None
) -> str | None:
    ctx = install_identity_ctx(args)
    if not any(ctx.values()):
        return None
    host = ip or "0.0.0.0"
    bundle = profile_bundle_for_target(host, ctx)
    return wizard_execute_block(
        {"targets": [host], "shared_profiles": {host: bundle}}
    )


def confirm_install_execute_block(
    spec_name: str,
    targets: Sequence[str] | None,
    args: Mapping[str, Any] | None,
) -> str | None:
    """Refuse palette/Confirm ``install`` execute when identity is write-blocked.

    Empty args (no board/model/family) return None so detect-then-block
    stays in the CLI. Explicit S19k / model-only S19j / base S19 refuse
    before ``yes=True`` streams. Bulk Confirm without a per-target bind
    refuses instead of smearing host[0] onto the subset.
    """

    if str(spec_name or "") != "install":
        return None
    raw = dict(args or {})
    stamped = str(raw.get("_install_identity_block") or "").strip()
    if stamped:
        return stamped
    hosts = target_hosts(targets)
    if len(hosts) > 1 and not raw.get("_install_identity_checked"):
        return "bulk Confirm install refused until each target is identified"
    if not hosts:
        return _write_block_for_identity_args("0.0.0.0", args)
    return _write_block_for_identity_args(hosts[0], args)
