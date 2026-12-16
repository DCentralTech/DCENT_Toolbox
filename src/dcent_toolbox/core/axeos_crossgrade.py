"""Describe an AxeOS-to-DCENT_axe application update at the actual writer."""
WARNING = ("Experimental AxeOS crossgrade. Current-image boot, settings migration and rollback "
           "need verification on this PCB. An OTA update retains the installed bootloader. "
           "Keep the original image and USB recovery route available. Review --accept-risk for this device.")
FOLLOW_UP = ("Report the board revision and image digest at https://github.com/DCentralTech/DCENT_OS/issues "
             "or collect a redacted dcent support bundle.")


def needs_disclosure(info, metadata):
    native_metadata = isinstance(metadata, dict) and bool(metadata.get("boardTarget") and metadata.get("deviceModel"))
    runtime = info.get("dcentaxe") if isinstance(info, dict) else None
    native_info = isinstance(runtime, dict) and bool(runtime.get("runtimeDeviceModel") and info.get("boardTarget"))
    return not (native_metadata or native_info)


def fields(acknowledged):
    return {"crossgrade_tier": "Experimental", "crossgrade_warning": WARNING,
            "crossgrade_acknowledged": bool(acknowledged)}


def matching_target(info, manifest):
    from .board_catalog import lookup_esp_board_version

    if not isinstance(info, dict):
        return False
    row = lookup_esp_board_version(str(info.get("boardVersion", "")))
    if row is None or manifest is None or row.board_target != manifest.board_target:
        return False
    if info.get("boardTarget") and info["boardTarget"] != row.board_target:
        return False

    def token(value):
        return "".join(char for char in str(value or "").casefold() if char.isalnum())

    model = token(info.get("deviceModel"))
    known = {token(row.model_key), token(row.board_target), token(manifest.device_model)}
    miner = token(info.get("minerModel") or info.get("minermodel"))
    return (model in known and token(info.get("ASICModel")) == token(row.asic)
            and (not miner or miner in known))
