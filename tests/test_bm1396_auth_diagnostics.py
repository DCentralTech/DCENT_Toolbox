"""Authentication failures identify explicit authority without trusting image keys."""
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidSignature

from dcent_toolbox.core import bm1396_sd_media as bm
from dcent_toolbox.core import sd_first_install as install


def test_invalid_signature_is_direct_typed_auth_failure(monkeypatch):
    def invalid(*args):raise InvalidSignature
    monkeypatch.setattr(bm,'_validate',invalid)
    with pytest.raises(bm.Bm1396AuthenticationError,match='independently trusted') as error:
        bm.validate_bm1396_image(Path('image'),'am2-s17e',version='0.9.0',channel='beta',pubkey=Path('public'))
    assert 'DCENT_RELEASE_PUBKEY_FILE' in str(error.value)
    assert 'not trusted automatically' in str(error.value)


def test_installer_auth_action_does_not_send_user_to_reselect_same_image(monkeypatch):
    def invalid(*args,**kwargs):raise bm.Bm1396AuthenticationError('explicit trust mismatch')
    monkeypatch.setattr(install,'inspect_current_sd_install',invalid)
    result=install._plan_current_native_image('am2-s17e',Path('image'),None,
        dry_run=True,yes=False,output_path=None,release_version='0.9.0')
    assert result['sd_first_state']=='payload_invalid'
    assert 'Signature verification failed' in result['next_step']
    assert 'Do not swap trust keys' in result['next_step']
    assert 'DCENT_RELEASE_PUBKEY_FILE' not in result['next_step']
    assert result['write_outcome']=='not_attempted'
