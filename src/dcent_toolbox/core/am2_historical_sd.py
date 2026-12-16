# SPDX-License-Identifier: GPL-3.0-only
"""Published 0.9 SD images with an observed early-init failure in the A9 model."""

# These five published BM1398 roots share one early-init script. The four
# pinned cards reach only the console in matched Cortex-A9 model boots.
_PUBLISHED_BM1398_CONSOLE_ONLY = {
    "am2-s19": "70d1dd9ec670d1586cf585fe05f2ce639b5ac5f8835dcaec7dd6ec21b5ca302b",
    "am2-s19a": "7fca552e34546162b808235fcca0020d1d222870384de47f092dec9ec5fad59e",
    "am2-s19plus": "479ef5fca2ce6b5c9ac6bb76b37bedfc1d2133ecf7dea2a2c6bc6e9c6d6feade",
    "am2-t19": "5da1e10271f5e7e9ecf412f26eef223f71a6249f9137bbb6e0a1607775297b91",
}
# These four publisher images reach the SD helper, where Linux 4.4.92
# reports an SD-class card with the whole-disk removable flag cleared.
_PUBLISHED_BM1397_CONSOLE_ONLY = {
    "am2-s17p": "90ef9c1e17f2e25a16d48c0c0258f4842eaa9ed0d5183a86a13e63f32ce5c61f",
    "am2-s17plus": "fe81010dec603ea46c18cfbb8857a9d308d3e567fc366f62fbfc56a359892cd7",
    "am2-t17": "528e32a9cea6eb0920edd6076c93d9fe52ccedd2cc52ce6330e8e0c3588b8900",
    "am2-t17plus": "c66fbbfe010f0b0201be6c327339082a7b6ea2273a4b0ccf12b0256120221372",
}


def historical_startup_warning(digest: str) -> str | None:
    for table, code in ((_PUBLISHED_BM1397_CONSOLE_ONLY, 1), (_PUBLISHED_BM1398_CONSOLE_ONLY, 80)):
        for target, published in table.items():
            if digest == published:
                return (f"Historical recovery media for {target} ({published}). "
                        f"Matched model boot reached the maintenance console with exit {code}. "
                        "Writing this image requires explicit historical recovery selection.")
    return None
