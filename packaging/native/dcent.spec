# Canonical native installer payload: always a console one-folder build.
import os
from pathlib import Path
from PyInstaller.utils.hooks import collect_data_files, collect_submodules, copy_metadata

project = Path(SPECPATH).resolve().parents[1]
datas = collect_data_files("dcent_toolbox") + copy_metadata("dcent-toolbox")
# These wheel-declared helpers are opened by filesystem path at runtime.
# K230 recovery also hashes these exact safety-critical source files as well
# as executing bytecode at import and again before USB access. Preserve that
# source identity contract alongside the PYZ archive; do not relax it frozen.
datas += collect_data_files("dcent_toolbox", include_py_files=True,
    includes=["_tools/*.py", "_s19k_backup/*.py", "cli/commands/flash.py",
              "core/k230_factory_recovery.py", "core/k230_factory_recovery_consumption.py",
              "core/k230_execution_contract.py", "core/k230_fingerprint.py",
              "core/k230_flasher.py", "core/kdimg.py", "transport/k230_kburn.py"])
policy = os.environ.get("DCENT_TOOLBOX_BUILD_POLICY")
if policy:
    datas.append((policy, "dcent_toolbox/data"))
identity = os.environ.get("DCENT_MAC_APP_IDENTITY") or None
a = Analysis([str(project / "src/dcent_toolbox/__main__.py")],
    pathex=[str(project / "src")], binaries=[], datas=datas,
    hiddenimports=collect_submodules("dcent_toolbox"),
    excludes=["pytest", "pytest_asyncio", "pytest_cov", "ruff"],
    hookspath=[], hooksconfig={}, runtime_hooks=[], noarchive=False)
pyz = PYZ(a.pure)
exe = EXE(pyz, a.scripts, [], exclude_binaries=True, name="dcent", console=True,
    debug=False, strip=False, upx=False, target_arch=None,
    codesign_identity=identity, entitlements_file=None)
coll = COLLECT(exe, a.binaries, a.datas, name="dcent", strip=False, upx=False)
