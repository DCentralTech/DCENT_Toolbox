"""Arguments for the explicitly invoked post-freeze qualification."""
def pytest_addoption(parser):
    parser.addoption("--b10-run-spec", help="Path to the release owner's B10 post-freeze run specification")
    parser.addoption("--b10-mqtt-spec", help="Reviewed per-startup MQTT capture inventory")
    parser.addoption("--b10-mqtt-pin", help="Independently supplied SHA-256 of the MQTT inventory")
