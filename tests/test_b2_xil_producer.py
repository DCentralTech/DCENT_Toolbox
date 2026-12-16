"""Normal producer identity checks, before any signing or packaging."""
from pathlib import Path

import pytest


@pytest.fixture
def producer(monkeypatch):
    scripts = Path(__file__).resolve().parents[2] / "dcentos" / "scripts"
    monkeypatch.syspath_prepend(str(scripts))
    import release_producer
    return release_producer


def identity(producer, row, recipe):
    return producer._identity(row, "1" * 40, "0.11.0", "beta", recipe, "target_sysupgrade")


def test_generic_xil_product_rejects_crossed_recipe(producer):
    row = producer.get_producer("am2-s19jpro")
    assert identity(producer, row, "board-default")["board_target"] == "am2-s19j"
    with pytest.raises(producer.ProducerError, match="recipe"):
        identity(producer, row, "am2-s19j-xil25-loki")


def test_exact_loki_product(producer):
    generic = producer.get_producer("am2-s19jpro")
    sd = producer.get_producer("am2-s19j-sd")
    assert sd.hardware_recipe == generic.hardware_recipe == "board-default"
    if "am2-s19jpro-loki" not in producer._table():
        pytest.skip("cross-lane trust release_producer.py am2-s19jpro-loki entry pending integration")
    loki = producer.get_producer("am2-s19jpro-loki")
    assert loki.hardware_recipe == "am2-s19j-xil25-loki"
    assert sd.hardware_recipe == generic.hardware_recipe == "board-default"
    assert loki.input_profile == generic.input_profile
    assert len({row.release_stem for row in (generic, sd, loki)}) == 3
    assert identity(producer, loki, loki.hardware_recipe)["hardware_recipe"] == loki.hardware_recipe
    with pytest.raises(producer.ProducerError, match="recipe"):
        identity(producer, loki, "board-default")
    with pytest.raises(producer.ProducerError, match="recipe"):
        producer.cohort([generic.producer, loki.producer])
