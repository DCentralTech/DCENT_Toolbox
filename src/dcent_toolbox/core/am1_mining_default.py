"""Check the signed AM1 default at the protected-root and first-boot boundaries."""

POOL_START_TARGETS = frozenset({"am1-s9", "am1-s9i", "am1-s9j", "am1-s9se", "am1-s9k", "am1-s15", "am1-t15"})


def validate_mining_default(config, target, version):
    mining = config.get("mining")
    pool_start = version == "0.11.0" and target in POOL_START_TARGETS
    if not isinstance(mining, dict) or mining.get("enabled") is not pool_start:
        raise ValueError("Signed mining default differs for this release and board")
    if pool_start:
        if mining.get("model") != target.removeprefix("am1-") or mining.get("passthrough") is not False:
            raise ValueError("Signed AM1 native mining identity differs")
        pool = config.get("pool")
        if not isinstance(pool, dict) or any(pool.get(name) != "" for name in ("url", "worker")):
            raise ValueError("Signed AM1 default must wait for an operator pool")
        if any(name in pool for name in ("sv2_url", "failover1", "failover2")):
            raise ValueError("Signed AM1 default contains an alternate pool route")
    return pool_start
