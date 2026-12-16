# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Fail-closed one-file packaging readiness. No published download URL.

North Star step 1 is Download → Launch. This module reports whether the
checkout can honestly produce a self-contained ``dcent`` binary. It never
invents a GitHub/PyPI download URL, never claims a published one-file,
and never emits ``--yes``.
"""

from __future__ import annotations

import ast
import importlib.util
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Optional
from urllib.parse import urlparse


PACKAGING_STATUS_UNPUBLISHED = "unpublished"
PACKAGING_STATUS_SPEC_INCOMPLETE = "spec_incomplete"
PACKAGING_STATUS_SPEC_BLOCKED = "spec_blocked"
PACKAGING_STATUS_ADVERTISED_URL = "advertised_unpublished_url"
PACKAGING_STATUS_BINARY_PRESENT = "binary_present"
PACKAGING_STATUS_REFUSED = "refused"

FUND_URL = "https://d-central.tech/fund/"
SPEC_REL = Path("packaging") / "pyinstaller" / "dcent.spec"
MAINTAINER_SPEC_REL = Path("packaging") / "pyinstaller.spec"
ENTRY_REL = Path("src") / "dcent_toolbox" / "__main__.py"
FUND_REL = Path("src") / "dcent_toolbox" / "cli" / "commands" / "fund.py"
SPEC_PATHS: tuple[Path, ...] = (SPEC_REL, MAINTAINER_SPEC_REL)

_PE_MAGIC = b"MZ"
_ELF_MAGIC = b"\x7fELF"
_MACHO_MAGICS = (
    b"\xfe\xed\xfa\xce",
    b"\xce\xfa\xed\xfe",
    b"\xfe\xed\xfa\xcf",
    b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe",
    b"\xbe\xba\xfe\xca",
)

ONEFILE_MIN_BYTES = 5 * 1024 * 1024
ONEFILE_MAX_BYTES = 250 * 1024 * 1024

REQUIRED_HIDDENIMPORTS: tuple[str, ...] = (
    "dcent_toolbox.cli.app",
    "dcent_toolbox.cli.commands",
    "dcent_toolbox.cli.commands.install",
    "dcent_toolbox.cli.commands.scan",
    "dcent_toolbox.cli.commands.prepare",
    "dcent_toolbox.cli.commands.artifact",
    "dcent_toolbox.cli.commands.fund",
    "dcent_toolbox.backends",
    "dcent_toolbox.core.device_capabilities",
    "dcent_toolbox.core.artifact_catalog",
    "dcent_toolbox.core.artifact_fetch",
    "dcent_toolbox.core.lan_discovery",
    "dcent_toolbox.core.stock_s19_first_install",
    "dcent_toolbox.core.forensics.engine",
)

DEFAULT_ADVERTISED_TEXT_PATHS: tuple[str, ...] = (
    "src/dcent_toolbox/cli/help_content.py",
    "src/dcent_toolbox/cli/app.py",
    "src/dcent_toolbox/core/doctor.py",
    "src/dcent_toolbox/tui/widgets/axe_wizard.py",
    "docs/GETTING_STARTED.md",
)

_INVENTED_DOWNLOAD_RE = re.compile(
    r"https?://(?:www\.)?github\.com/DCentralTech/"
    r"(?:DCENT_OS|DCENT_Toolbox)/releases(?:/[^\s\"')]+)?",
    re.IGNORECASE,
)


def toolbox_project_root() -> Path:
    """the toolbox — three parents above this module."""

    return Path(__file__).resolve().parents[3]


def invented_download_urls_in(text: str) -> tuple[str, ...]:
    """Return unpublished GitHub release URLs advertised as downloads.

    ``api.github.com`` version-check endpoints are not treated as a
    customer download. Comments that only forbid the URL still match if
    they contain a full ``https://github.com/.../releases`` string — keep
    those comments out of operator-facing files.
    """

    if not text:
        return ()
    found: list[str] = []
    seen: set[str] = set()
    for match in _INVENTED_DOWNLOAD_RE.findall(text):
        key = match.rstrip(".,);")
        lowered = key.lower()
        if lowered in seen:
            continue
        seen.add(lowered)
        found.append(key)
    return tuple(found)


def _literal_assignment(tree: ast.Module, name: str) -> Any:
    for node in tree.body:
        targets: list[ast.expr] = []
        value = None
        if isinstance(node, ast.Assign):
            targets = list(node.targets)
            value = node.value
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            targets = [node.target]
            value = node.value
        else:
            continue
        for tgt in targets:
            if isinstance(tgt, ast.Name) and tgt.id == name:
                return ast.literal_eval(value)
    raise AssertionError(f"{name} is not a top-level literal assignment in the spec")


def _module_importable(name: str) -> bool:
    try:
        return importlib.util.find_spec(name) is not None
    except (ImportError, ModuleNotFoundError, ValueError):
        return False


@dataclass(frozen=True)
class PackagingReadiness:
    """Honest one-file / Download→Launch status. Never a published product claim."""

    status: str
    python_runtime_required: bool
    customer_downloadable: bool
    published_url: Optional[str]
    url_status: str
    spec_path: str
    entry_ok: bool
    onefile_ok: bool
    datas_ok: bool
    hiddenimports_ok: bool
    fund_link_ok: bool
    spec_ok: bool
    binary_present: bool
    size_bytes: Optional[int]
    size_ok: Optional[bool]
    magic_ok: Optional[bool]
    advertised_urls: tuple[str, ...]
    missing_hiddenimports: tuple[str, ...]
    missing_datas: tuple[str, ...]
    reason: str
    next_action: str
    execution_allowed: bool = False
    download: bool = False
    destructive: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "python_runtime_required": self.python_runtime_required,
            "customer_downloadable": False,
            "published_url": None,
            "url_status": self.url_status,
            "spec_path": self.spec_path,
            "entry_ok": self.entry_ok,
            "onefile_ok": self.onefile_ok,
            "datas_ok": self.datas_ok,
            "hiddenimports_ok": self.hiddenimports_ok,
            "fund_link_ok": self.fund_link_ok,
            "spec_ok": self.spec_ok,
            "binary_present": self.binary_present,
            "size_bytes": self.size_bytes,
            "size_ok": self.size_ok,
            "magic_ok": self.magic_ok,
            "advertised_urls": list(self.advertised_urls),
            "missing_hiddenimports": list(self.missing_hiddenimports),
            "missing_datas": list(self.missing_datas),
            "reason": self.reason,
            "next_action": self.next_action,
            "execution_allowed": False,
            "download": False,
            "destructive": False,
        }


def _scan_default_texts(root: Path) -> tuple[str, ...]:
    found: list[str] = []
    seen: set[str] = set()
    for rel in DEFAULT_ADVERTISED_TEXT_PATHS:
        path = root / rel
        if not path.is_file():
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except OSError:
            continue
        for url in invented_download_urls_in(text):
            key = url.lower()
            if key in seen:
                continue
            seen.add(key)
            found.append(url)
    return tuple(found)


def _assess_spec(root: Path) -> dict[str, Any]:
    spec_path = root / SPEC_REL
    entry = root / ENTRY_REL
    fund = root / FUND_REL
    src_dir = root / "src"

    entry_ok = entry.is_file() and "main" in entry.read_text(encoding="utf-8")
    fund_link_ok = fund.is_file() and FUND_URL in fund.read_text(encoding="utf-8")

    onefile_ok = False
    datas_ok = False
    hiddenimports_ok = False
    missing_hidden: list[str] = []
    missing_datas: list[str] = []

    if spec_path.is_file():
        source = spec_path.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(spec_path))
        exe_calls = sum(
            1
            for node in ast.walk(tree)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "EXE"
        )
        onefile_ok = "COLLECT(" not in source and exe_calls == 1
        try:
            data_sources = _literal_assignment(tree, "_DATA_SOURCES")
            for rel_src, _dest in data_sources:
                if not (src_dir / rel_src).is_file():
                    missing_datas.append(str(rel_src))
            datas_ok = not missing_datas and bool(data_sources)
        except (AssertionError, ValueError, TypeError):
            datas_ok = False
            missing_datas.append("_DATA_SOURCES")
        try:
            hidden = list(_literal_assignment(tree, "hiddenimports"))
            hidden_set = set(hidden)
            for name in REQUIRED_HIDDENIMPORTS:
                if name not in hidden_set or not _module_importable(name):
                    missing_hidden.append(name)
        except (AssertionError, ValueError, TypeError):
            missing_hidden = list(REQUIRED_HIDDENIMPORTS)
    else:
        missing_hidden = list(REQUIRED_HIDDENIMPORTS)
        missing_datas.append(str(SPEC_REL))

    for rel in SPEC_PATHS:
        other = root / rel
        if not other.is_file():
            for name in REQUIRED_HIDDENIMPORTS:
                tagged = f"{rel.as_posix()}:{name}"
                if tagged not in missing_hidden and name not in missing_hidden:
                    missing_hidden.append(name)
            continue
        try:
            other_hidden = set(
                _literal_assignment(
                    ast.parse(other.read_text(encoding="utf-8"), filename=str(other)),
                    "hiddenimports",
                )
            )
        except (AssertionError, ValueError, TypeError, OSError, SyntaxError):
            other_hidden = set()
        for name in REQUIRED_HIDDENIMPORTS:
            if name not in other_hidden and name not in missing_hidden:
                missing_hidden.append(name)

    hiddenimports_ok = not missing_hidden

    spec_ok = bool(
        entry_ok and onefile_ok and datas_ok and hiddenimports_ok and fund_link_ok
    )
    return {
        "spec_path": str(spec_path),
        "entry_ok": entry_ok,
        "onefile_ok": onefile_ok,
        "datas_ok": datas_ok,
        "hiddenimports_ok": hiddenimports_ok,
        "fund_link_ok": fund_link_ok,
        "spec_ok": spec_ok,
        "missing_hiddenimports": tuple(missing_hidden),
        "missing_datas": tuple(missing_datas),
    }


def _executable_magic_ok(path: Path) -> bool:
    try:
        header = path.read_bytes()[:4]
    except OSError:
        return False
    if header.startswith(_PE_MAGIC) or header.startswith(_ELF_MAGIC):
        return True
    return header[:4] in _MACHO_MAGICS


def _assess_binary(local_binary: Optional[Path]) -> dict[str, Any]:
    if local_binary is None:
        return {
            "binary_present": False,
            "size_bytes": None,
            "size_ok": None,
            "magic_ok": None,
        }
    path = Path(local_binary)
    if not path.is_file():
        return {
            "binary_present": False,
            "size_bytes": None,
            "size_ok": False,
            "magic_ok": False,
        }
    size = path.stat().st_size
    size_ok = ONEFILE_MIN_BYTES <= size <= ONEFILE_MAX_BYTES
    return {
        "binary_present": True,
        "size_bytes": size,
        "size_ok": size_ok,
        "magic_ok": _executable_magic_ok(path),
    }


def _refuse_operator_url(url: str) -> bool:
    raw = (url or "").strip()
    if not raw:
        return False
    parsed = urlparse(raw)
    if parsed.scheme not in {"http", "https"}:
        return True
    return True


def assess_packaging_readiness(
    *,
    project_root: Optional[Path] = None,
    advertised_download_url: Optional[str] = None,
    advertised_texts: Optional[Iterable[str]] = None,
    local_binary: Optional[Path] = None,
) -> PackagingReadiness:
    """Inspect the one-file spec, fund link, advertised URLs, and optional binary.

    Never returns a published download. ``customer_downloadable`` is always
    false. ``execution_allowed`` / ``download`` / ``destructive`` stay false.
    """

    root = Path(project_root) if project_root is not None else toolbox_project_root()
    spec = _assess_spec(root)
    binary = _assess_binary(local_binary)

    advertised: list[str] = []
    seen: set[str] = set()
    if advertised_texts is None:
        for url in _scan_default_texts(root):
            key = url.lower()
            if key not in seen:
                seen.add(key)
                advertised.append(url)
    else:
        for text in advertised_texts:
            for url in invented_download_urls_in(text):
                key = url.lower()
                if key not in seen:
                    seen.add(key)
                    advertised.append(url)

    operator_url = (advertised_download_url or "").strip()
    if operator_url:
        key = operator_url.lower()
        if key not in seen:
            seen.add(key)
            advertised.append(operator_url)
    next_action = "dcent package readiness --json"

    def _result(
        status: str,
        reason: str,
        *,
        url_status: str = "unpublished",
    ) -> PackagingReadiness:
        return PackagingReadiness(
            status=status,
            python_runtime_required=True,
            customer_downloadable=False,
            published_url=None,
            url_status=url_status,
            spec_path=spec["spec_path"],
            entry_ok=spec["entry_ok"],
            onefile_ok=spec["onefile_ok"],
            datas_ok=spec["datas_ok"],
            hiddenimports_ok=spec["hiddenimports_ok"],
            fund_link_ok=spec["fund_link_ok"],
            spec_ok=spec["spec_ok"],
            binary_present=bool(binary["binary_present"]),
            size_bytes=binary["size_bytes"],
            size_ok=binary["size_ok"],
            magic_ok=binary["magic_ok"],
            advertised_urls=tuple(advertised),
            missing_hiddenimports=spec["missing_hiddenimports"],
            missing_datas=spec["missing_datas"],
            reason=reason,
            next_action=next_action,
        )

    if operator_url and _refuse_operator_url(operator_url):
        return _result(
            PACKAGING_STATUS_REFUSED,
            "No published one-file URL exists. Operator download URLs are "
            "recorded and refused; this increment does not invent a GitHub "
            "or PyPI download.",
            url_status="refused",
        )
    if advertised:
        return _result(
            PACKAGING_STATUS_ADVERTISED_URL,
            "Operator-facing text advertises an unpublished GitHub release "
            "URL as a download. Filename/URL match is not a signed one-file "
            "and is not a DCENT_OS publication proof.",
            url_status="advertised_unpublished",
        )
    if not spec["entry_ok"] or not spec["onefile_ok"]:
        return _result(
            PACKAGING_STATUS_SPEC_BLOCKED,
            "The one-file spec is blocked: entry point or EXE/one-file graph "
            "is missing. Python remains required. No published download.",
        )
    if not spec["spec_ok"]:
        missing = ", ".join(
            spec["missing_hiddenimports"] or spec["missing_datas"] or ("fund link",)
        )
        return _result(
            PACKAGING_STATUS_SPEC_INCOMPLETE,
            "The one-file spec is incomplete ("
            + missing
            + "). A built binary would drop North Star modules or the fund "
            "link. Python remains required. No published download.",
        )
    if binary["binary_present"] and (
        binary["size_ok"] is False or binary["magic_ok"] is False
    ):
        return _result(
            PACKAGING_STATUS_SPEC_BLOCKED,
            "A local file was named but it is not a recognized PE/ELF/Mach-O "
            "executable inside the one-file size budget. Size or magic "
            "alone is not a shippable toolbox download. Python remains "
            "required.",
        )
    if binary["binary_present"] and binary["size_ok"] and binary["magic_ok"]:
        return _result(
            PACKAGING_STATUS_BINARY_PRESENT,
            "A local executable is present and within the size budget. "
            "That is not a published HTTPS download and is not codesign, "
            "notarization, or Ed25519 proof. Python remains required.",
        )
    return _result(
        PACKAGING_STATUS_UNPUBLISHED,
        "One-file spec, maintainer spec, entry, North Star hiddenimports, "
        "and fund link are present. No published download URL exists. "
        "Launch still requires a Python runtime.",
    )
