"""Host input boundaries for the carrier-only workspace author.

Exact authored shell execution and filesystem negatives run separately in
the held-kernel/carrier guest. These tests reject command/path injection
and ambiguous remote custody records before a caller can upload anything.
"""
import pytest

from dcent_toolbox.core.s9_carrier_staging import (
    CarrierWorkspace, parse_prepared, render_guard, render_preparation,
)


@pytest.mark.parametrize("nonce", ["", "a" * 31, "A" * 32, "../data", "a'$(id)'" + "a" * 24])
def test_untrusted_nonce_cannot_author_a_remote_shell_or_path(nonce):
    with pytest.raises(ValueError):
        render_preparation(nonce, 32 * 1024**2)


@pytest.mark.parametrize("suffix", [
    " 13 100 101 102 103 01234567-89ab-cdef-0123-456789abcdef\nforeign stdout\n",
    " 13 100 101 102 103 01234567-89ab-cdef-0123-456789abcdef\nDCENT_CARRIER_WORKSPACE_V2 duplicate\n",
    " 13 100 100 102 103 01234567-89ab-cdef-0123-456789abcdef\n",
    " 13 0 101 102 103 01234567-89ab-cdef-0123-456789abcdef\n",
    " 13 100 101 -1 103 01234567-89ab-cdef-0123-456789abcdef\n",
    " 13 100 101 102 100 01234567-89ab-cdef-0123-456789abcdef\n",
    " 13 100 101 102 103 not-a-boot-uuid\n",
])
def test_remote_receipt_ambiguity_cannot_become_upload_custody(suffix):
    nonce = "a" * 32
    with pytest.raises(ValueError):
        parse_prepared("DCENT_CARRIER_WORKSPACE_V2 /tmp/dcent-install." + nonce + suffix, nonce)


def test_prepared_identity_is_tied_to_requested_nonce_and_immutable():
    nonce = "a" * 32
    line = "DCENT_CARRIER_WORKSPACE_V2 /tmp/dcent-install." + nonce + " 13 100 101 102 103 01234567-89ab-cdef-0123-456789abcdef\n"
    workspace = parse_prepared(line, nonce)
    assert workspace == CarrierWorkspace(nonce, 13, 100, 101, 102, 103, "01234567-89ab-cdef-0123-456789abcdef")
    assert workspace.log.startswith(workspace.evidence + "/")
    assert not workspace.log.startswith(workspace.payload + "/")
    with pytest.raises(ValueError):
        parse_prepared(line, "b" * 32)
    with pytest.raises(ValueError):
        render_guard(workspace, -1)


@pytest.mark.parametrize("amount", [-1, True, 1.0, 129 * 1024**2])
def test_unbounded_capacity_demand_cannot_author_upload_admission(amount):
    with pytest.raises(ValueError):
        render_preparation("a" * 32, amount)
