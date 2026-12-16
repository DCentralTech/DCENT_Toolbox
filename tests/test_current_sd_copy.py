"""Authored tiny-file copy/custody controls; full native-media reader is stubbed."""
import hashlib
import json
import os
from pathlib import Path
import shlex
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from dcent_toolbox.core import current_sd_copy as copy
from dcent_toolbox.core import current_sd_install as current
from dcent_toolbox.core import native_sd_journey as journey

PUBLIC = bytes(range(32))  # Authored public-only fixture; no private key/signing.
linux_copy = pytest.mark.skipif(not copy._backend_available(), reason="Linux anchored-copy backend unavailable")


def fd_set():
    result = set()
    for value in os.listdir('/proc/self/fd'):
        try:
            os.fstat(int(value))
        except OSError:
            continue
        result.add(int(value))
    return result


@pytest.fixture
def authored(tmp_path, monkeypatch):
    # Normal successful copies require a private owner-controlled output parent.
    # The shared project tmp fixture inherits the host's group-write umask.
    tmp_path.chmod(0o700)
    calls = []
    monkeypatch.setattr(current, '_load_release_pubkey_bytes', lambda: PUBLIC)

    def reader(path, target, *, version, channel, pubkey):
        expected_key = Ed25519PublicKey.from_public_bytes(PUBLIC).public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        assert pubkey.read_bytes() == expected_key
        calls.append(Path(path))
        raw = Path(path).read_bytes()
        metadata = Path(str(path) + '.manifest.json').read_bytes()
        document = json.loads(metadata)
        if (document['image'], document['board_target'], document['version'], document['channel']) != (
                Path(path).name, target, version, channel):
            raise ValueError('authored exact identity mismatch')
        if document['image_sha256'] != hashlib.sha256(raw).hexdigest():
            raise ValueError('authored content mismatch')
        if Path(str(path) + '.sig').read_bytes() != b'O' * 64:
            raise ValueError('authored outer signature refusal')
        if (hashlib.sha256(Path(str(path) + '.runtime-image.json').read_bytes()).hexdigest() != document['runtime_sha256']
                or Path(str(path) + '.runtime-image.sig').read_bytes() != b'R' * 64):
            raise ValueError('authored runtime export mismatch')
        result = dict(schema=document['schema'], image_path=str(path), image_bytes=len(raw),
                      image_sha256=hashlib.sha256(raw).hexdigest(), board_target=target,
                      version=version, channel=channel, qualified_full_candidate=True,
                      release_authentication_verified=True, physical_qualification='pending',
                      network_contact='none', device_contact='none')
        if target in current.bm1396_sd_media.TARGETS:
            result.update(manifest_path=str(path) + '.manifest.json',
                          manifest_sha256=hashlib.sha256(metadata).hexdigest())
        return result

    monkeypatch.setattr(current.current_native_release, 'validate_current_native_release', reader)
    monkeypatch.setattr(current.bm1396_sd_media, 'validate_bm1396_image', reader)

    def make(name='current.img', target='am2-s17plus'):
        source = tmp_path / ('source-' + str(len(list(tmp_path.iterdir()))))
        source.mkdir()
        image = source / name
        raw = b'AUTHORED ORDINARY MEDIA; NOT A NATIVE SD IMAGE\n' + b'x' * (copy.CHUNK + 17)
        image.write_bytes(raw)
        runtime = json.dumps(dict(board_target=target, version='0.9.0')).encode()
        Path(str(image) + '.runtime-image.json').write_bytes(runtime)
        Path(str(image) + '.runtime-image.sig').write_bytes(b'R' * 64)
        Path(str(image) + '.sig').write_bytes(b'O' * 64)
        schema = (current.bm1396_sd_media.SCHEMA if target in current.bm1396_sd_media.TARGETS
                  else current.current_native_release.SCHEMA)
        Path(str(image) + '.manifest.json').write_text(json.dumps(dict(
            schema=schema, image=name, board_target=target, version='0.9.0', channel='beta',
            image_sha256=hashlib.sha256(raw).hexdigest(), runtime_sha256=hashlib.sha256(runtime).hexdigest()), indent=1))
        return SimpleNamespace(image=image, target=target, version='0.9.0', channel='beta', calls=calls)

    return make


def plan(case, path=None):
    return copy.inspect_for_copy(path or case.image, case.target, version=case.version, channel=case.channel)


def produce(case, expected, output):
    return copy.copy_current_sd_media(case.image, case.target, output=output,
                                     version=case.version, channel=case.channel, expected=expected)


def resume_copy(case, expected, output, pin=None):
    return copy.copy_current_sd_media(
        case.image, case.target, output=output, version=case.version, channel=case.channel,
        expected=expected, resume=True,
        expected_image_sha256=expected["image_sha256"] if pin is None else pin,
    )


@linux_copy
def test_resume_accepts_exact_prefixes_preserves_inodes_and_rechecks_receipt(authored, tmp_path):
    case = authored()
    expected = plan(case)
    output = tmp_path / "continue-copy"
    original = produce(case, expected, output)
    image = Path(original["output_image"])
    receipt = Path(original["preparation_receipt"])
    before = {path: path.read_bytes() for path in output.iterdir()}
    image.write_bytes(before[image][:copy.CHUNK + 5])
    receipt.write_bytes(before[receipt][:17])
    signature = image.with_suffix(".img.sig")
    signature.unlink()
    inodes = {path: path.stat().st_ino for path in output.iterdir()}

    result = resume_copy(case, expected, output)
    assert result["state"] == "signed_current_media_copy_resumed"
    assert result["publication"]["existing_output_reused"]
    assert not result["publication"]["output_created"]
    assert result["publication"]["retained_prefix_bytes"][image.name] == copy.CHUNK + 5
    assert result["publication"]["retained_prefix_bytes"][receipt.name] == 17
    assert copy.verify_copy(expected, result)["image_sha256"] == expected["image_sha256"]
    assert all(path.read_bytes() == body for path, body in before.items())
    assert all(path.stat().st_ino == inode for path, inode in inodes.items())
    unchanged = {path: path.stat().st_mtime_ns for path in before}
    resume_copy(case, expected, output)
    assert {path: path.stat().st_mtime_ns for path in before} == unchanged


@linux_copy
@pytest.mark.parametrize(
    ("conflict", "message"),
    [
        ("wrong pin", "differs from the supplied pin"),
        ("wrong prefix", "differs from the authenticated prefix"),
        ("foreign file", "Unexpected existing"),
        ("hard link", "owned private regular file"),
        ("wrong mode", "owned private regular file"),
    ],
)
def test_resume_refuses_conflicts_before_appending_valid_image(authored, tmp_path, conflict, message):
    case = authored()
    expected = plan(case)
    output = tmp_path / "continue-copy"
    output.mkdir(mode=0o700)
    partial_image = output / case.image.name
    partial_image.touch(mode=0o600)
    partial_image.write_bytes(case.image.read_bytes()[:13])
    sidecar = output / (case.image.name + ".sig")
    pin = None
    if conflict == "wrong pin":
        pin = "0" * 64
    elif conflict == "hard link":
        library_leaf = tmp_path / "separately-held-signature"
        library_leaf.touch(mode=0o600)
        library_leaf.write_bytes(b"O" * 64)
        os.link(library_leaf, sidecar)
    else:
        leaf = output / "foreign" if conflict == "foreign file" else sidecar
        leaf.touch(mode=0o600)
        leaf.write_bytes(b"wrong" if conflict != "wrong mode" else b"O")
        if conflict == "wrong mode":
            leaf.chmod(0o644)
    before = {path: (path.read_bytes(), path.stat().st_ino) for path in output.iterdir()}
    with pytest.raises(copy.CopyError, match=message):
        resume_copy(case, expected, output, pin=pin)
    assert {path: (path.read_bytes(), path.stat().st_ino) for path in output.iterdir()} == before


@linux_copy
def test_resume_can_retry_an_interrupted_append(authored, tmp_path, monkeypatch):
    case = authored()
    expected = plan(case)
    output = tmp_path / "continue-copy"
    output.mkdir(mode=0o700)
    image = output / case.image.name
    image.touch(mode=0o600)
    image.write_bytes(case.image.read_bytes()[:5])
    inode = image.stat().st_ino
    append = copy._append_existing_prefix

    def interrupted(directory, name, chunks, prefix):
        def interrupted_chunks(start):
            yield next(chunks(start))[:19]
            raise OSError("interrupted append")
        append(directory, name, interrupted_chunks, prefix)

    with monkeypatch.context() as patch:
        patch.setattr(copy, "_append_existing_prefix", interrupted)
        with pytest.raises(copy.CopyError, match="interrupted append") as failure:
            resume_copy(case, expected, output)
    assert failure.value.outcome["partial_output_preserved"]
    assert image.read_bytes() == case.image.read_bytes()[:24]
    assert list(output.iterdir()) == [image]
    result = resume_copy(case, expected, output)
    assert image.stat().st_ino == inode and image.read_bytes() == case.image.read_bytes()
    assert copy.verify_copy(expected, result)["release_authentication_verified"]


@linux_copy
def test_resume_refuses_a_copy_directory_owned_by_another_operation(authored, tmp_path):
    import fcntl

    case = authored()
    expected = plan(case)
    output = tmp_path / "continue-copy"
    output.mkdir(mode=0o700)
    directory = copy._Directory(output)
    try:
        fcntl.flock(directory.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with pytest.raises(copy.CopyError, match="already in use"):
            resume_copy(case, expected, output)
        assert not list(output.iterdir())
    finally:
        directory.close()


@linux_copy
@pytest.mark.parametrize('name', ('current.img', 'dcentos-sd.img', 'toolbox-preparation.json'))
def test_exact_five_bytes_basename_and_bounded_reader_calls(authored, tmp_path, name):
    case = authored(name)
    original = {item.name: item.read_bytes() for item in case.image.parent.iterdir()}
    expected = plan(case, case.image.parent if name == 'dcentos-sd.img' else None)
    output = tmp_path / 'prepared'
    result = produce(case, expected, output)
    assert result['publication']['accepted'] is True
    assert all(result['publication'][key] is True for key in
               ('receipt_synced', 'directory_fsync_completed', 'parent_fsync_completed'))
    assert result['publication']['release_files_synced'] == 5
    assert {item.name for item in output.iterdir()} == set(original) | {name + '.copy.json'}
    assert all((output / member).read_bytes() == raw for member, raw in original.items())
    assert {item.name: item.read_bytes() for item in case.image.parent.iterdir()} == original
    assert copy.verify_copy(expected, result)['image_sha256'] == expected['image_sha256']
    assert case.calls == [case.image, case.image, output / name, output / name]
    receipt = json.loads(Path(result['preparation_receipt']).read_bytes())
    assert 'publication' not in receipt and not any('fsync' in key for key in receipt)


@linux_copy
def test_bm1396_style_manifest_path_is_only_explicit_path_relocation(authored, tmp_path):
    case = authored(target='am2-t17e')
    expected = plan(case)
    result = produce(case, expected, tmp_path / 'bm-copy')
    observed = copy.verify_copy(expected, result)
    assert observed['manifest_path'] == result['output_image'] + '.manifest.json'
    assert observed['manifest_sha256'] == expected['copy_source_report']['manifest_sha256']


def test_missing_backend_refuses_current_prepare_before_output_keeps_inspect(authored, tmp_path, monkeypatch):
    case = authored()
    monkeypatch.setattr(copy, '_backend_available', lambda: False)
    output = tmp_path / 'not-created'
    with pytest.raises(ValueError, match='Linux.*install'):
        plan(case)
    assert not output.exists()
    observed = current.inspect_current_sd_install(case.image, case.target, version=case.version)
    assert observed['release_authentication_verified'] is True


def test_historical_classifier_does_not_require_copy_backend(tmp_path, monkeypatch):
    image = tmp_path / 'historical.img'
    image.write_bytes(b'AUTHORED')
    Path(str(image) + '.manifest.json').write_text('{"schema":"dcentos.native_zynq_sd_card.v1"}')
    monkeypatch.setattr(copy, '_backend_available', lambda: False)
    assert copy.inspect_for_copy(image, 'am2-s17plus', version=None) is None
    with pytest.raises(ValueError, match='signed current-media'):
        copy.inspect_for_copy(image, 'am2-s17plus', version='0.9.0')


@linux_copy
@pytest.mark.parametrize('suffix', ('.manifest.json', '.sig', '.runtime-image.json', '.runtime-image.sig'))
def test_missing_required_metadata_has_no_output_and_closes_all(authored, tmp_path, suffix):
    case = authored()
    expected = plan(case)
    Path(str(case.image) + suffix).unlink()
    before = fd_set()
    output = tmp_path / 'missing-copy'
    with pytest.raises(copy.CopyError) as failure:
        produce(case, expected, output)
    assert not output.exists() and failure.value.outcome['output_created'] is False
    assert fd_set() == before


@linux_copy
@pytest.mark.parametrize('cause', ('missing-authority', 'wrong-version', 'outer-signature', 'runtime-export'))
def test_authentication_refusals_never_reach_mkdir_or_legacy(authored, tmp_path, monkeypatch, cause):
    case = authored()
    expected = plan(case)
    if cause == 'missing-authority':
        monkeypatch.setattr(current, '_load_release_pubkey_bytes', lambda: None)
    elif cause == 'wrong-version':
        case.version = '9.9.9'
    elif cause == 'outer-signature':
        Path(str(case.image) + '.sig').write_bytes(b'X' * 64)
    else:
        Path(str(case.image) + '.runtime-image.json').write_bytes(b'wrong export')
    monkeypatch.setattr(journey, '_reader', lambda *_: (_ for _ in ()).throw(AssertionError('legacy selection forbidden')))
    output = tmp_path / 'auth-copy'
    with pytest.raises(copy.CopyError):
        produce(case, expected, output)
    assert not output.exists()


@linux_copy
@pytest.mark.parametrize('kind', ('file', 'directory', 'dangling-symlink', 'directory-symlink'))
def test_existing_destination_namespace_is_never_replaced(authored, tmp_path, kind):
    case = authored()
    expected = plan(case)
    output = tmp_path / 'collision'
    if kind == 'file':
        output.write_bytes(b'KEEP')
    elif kind == 'directory':
        output.mkdir()
        (output / 'keep').write_bytes(b'KEEP')
    elif kind == 'dangling-symlink':
        output.symlink_to(tmp_path / 'absent')
    else:
        target = tmp_path / 'directory-target'
        target.mkdir()
        (target / 'keep').write_bytes(b'KEEP')
        output.symlink_to(target, target_is_directory=True)
    before = output.lstat()
    with pytest.raises(copy.CopyError):
        produce(case, expected, output)
    assert os.path.samestat(before, output.lstat())
    if kind == 'file':
        assert output.read_bytes() == b'KEEP'
    elif kind in ('directory', 'directory-symlink'):
        assert (output / 'keep').read_bytes() == b'KEEP' and sorted(p.name for p in output.iterdir()) == ['keep']
    else:
        assert not (tmp_path / 'absent').exists()


@linux_copy
def test_group_or_world_writable_output_parent_remains_rejected(authored, tmp_path):
    case = authored()
    expected = plan(case)
    tmp_path.chmod(0o777)
    before = fd_set()
    output = tmp_path / 'unsafe-output'
    with pytest.raises(copy.CopyError, match='output parent without group or world write'):
        produce(case, expected, output)
    assert not output.exists() and fd_set() == before


@linux_copy
@pytest.mark.parametrize('kind', ('symlink', 'hardlink', 'fifo'))
def test_source_nonordinary_leaf_is_rejected_before_readable_open(authored, tmp_path, monkeypatch, kind):
    case = authored()
    expected = plan(case)
    image = case.image
    if kind == 'hardlink':
        os.link(image, tmp_path / 'external-link')
    else:
        parked = image.with_name('parked-original')
        image.rename(parked)
        if kind == 'symlink':
            image.symlink_to(parked)
        else:
            os.mkfifo(image)
    opened = []
    original_open = copy.os.open

    def trace(path, flags, *args, **kwargs):
        opened.append((str(path), flags))
        return original_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(copy.os, 'open', trace)
    monkeypatch.setattr(copy, '_backend_available', lambda: True)  # Preserve admitted backend while wrapping os.open.
    with pytest.raises(copy.CopyError):
        produce(case, expected, tmp_path / 'nonordinary-copy')
    assert not any(path == str(image) and not flags & os.O_PATH for path, flags in opened)


@linux_copy
def test_source_change_after_review_and_held_reader_mutation_refuse(authored, tmp_path, monkeypatch):
    case = authored()
    expected = plan(case)
    original_auth = copy._authenticate

    def mutate(*args, **kwargs):
        result = original_auth(*args, **kwargs)
        case.image.write_bytes(case.image.read_bytes() + b'changed-after-admission')
        return result

    monkeypatch.setattr(copy, '_authenticate', mutate)
    before = fd_set()
    with pytest.raises(copy.CopyError):
        produce(case, expected, tmp_path / 'source-drift')
    assert not (tmp_path / 'source-drift').exists() and fd_set() == before


@linux_copy
def test_parent_swap_at_create_writes_only_held_original_tree(authored, tmp_path, monkeypatch):
    case = authored()
    expected = plan(case)
    parent = tmp_path / 'parent'
    parent.mkdir(mode=0o700)
    output = parent / 'copy'
    parked = tmp_path / 'parked-parent'
    original_open = copy.os.open
    changed = []

    def swap(path, flags, *args, **kwargs):
        if str(path) == case.image.name and flags & os.O_CREAT and not changed:
            parent.rename(parked)
            parent.mkdir(mode=0o700)
            (parent / 'SENTINEL').write_bytes(b'KEEP')
            changed.append(True)
        return original_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(copy.os, 'open', swap)
    monkeypatch.setattr(copy, '_backend_available', lambda: True)  # Preserve admitted backend while wrapping os.open.
    with pytest.raises(copy.CopyError) as failure:
        produce(case, expected, output)
    assert changed and failure.value.outcome['output_created'] is True
    assert sorted(p.name for p in parent.iterdir()) == ['SENTINEL']
    assert (parent / 'SENTINEL').read_bytes() == b'KEEP'
    assert (parked / 'copy').is_dir()


@linux_copy
def test_directory_open_failure_after_mkdir_reports_owned_partial(authored, tmp_path, monkeypatch):
    case = authored()
    expected = plan(case)
    original = copy._Directory.__init__

    def fail(self, path, *, parent=None):
        if parent is not None:
            raise OSError('authored output-directory open refusal')
        return original(self, path, parent=parent)

    monkeypatch.setattr(copy._Directory, '__init__', fail)
    output = tmp_path / 'claimed-copy'
    before = fd_set()
    with pytest.raises(copy.CopyError) as failure:
        produce(case, expected, output)
    assert output.is_dir() and not list(output.iterdir())
    assert failure.value.outcome['output_created'] is True and failure.value.outcome['accepted'] is False
    assert fd_set() == before


@linux_copy
def test_write_failure_and_close_failure_preserve_first_cause_all_closes(authored, tmp_path, monkeypatch):
    case = authored()
    expected = plan(case)
    original_close = copy._File.close
    attempts = []

    def close(self):
        original_close(self)
        attempts.append(self.name)
        if len(attempts) == 1:
            raise OSError('authored close observation')

    # Source replan closes before mutation: install close fault only at the first write.
    def fail(*_args, **_kwargs):
        monkeypatch.setattr(copy._File, 'close', close)
        raise OSError('authored first write failure')

    monkeypatch.setattr(copy, '_write', fail)
    output = tmp_path / 'failed-copy'
    before = fd_set()
    with pytest.raises(copy.CopyError) as failure:
        produce(case, expected, output)
    assert len(attempts) == 5 and fd_set() == before
    assert failure.value.outcome['accepted'] is False
    assert 'authored first write failure' in failure.value.outcome['failure_details']['primary_error']
    assert failure.value.outcome['failure_details']['close_errors']


@linux_copy
def test_late_fsync_output_mutation_is_detected_with_retained_holders(authored, tmp_path, monkeypatch):
    case = authored()
    expected = plan(case)
    output = tmp_path / 'late-mutation'
    original_sync = copy.os.fsync
    changed = []

    def sync(fd):
        if os.path.samestat(os.fstat(fd), output.stat()) and not changed:
            target = output / case.image.name
            target.write_bytes(target.read_bytes() + b'changed-after-reader')
            changed.append(True)
        return original_sync(fd)

    monkeypatch.setattr(copy.os, 'fsync', sync)
    with pytest.raises(copy.CopyError) as failure:
        produce(case, expected, output)
    assert changed and failure.value.outcome['accepted'] is False
    assert failure.value.outcome['directory_fsync_completed'] is True


@linux_copy
def test_valid_bundle_after_directory_fsync_failure_does_not_claim_durability(authored, tmp_path, monkeypatch):
    case = authored()
    expected = plan(case)
    output = tmp_path / 'unconfirmed'
    original = copy.os.fsync

    def fail(fd):
        if os.path.samestat(os.fstat(fd), output.stat()):
            raise OSError('authored directory fsync refusal')
        return original(fd)

    monkeypatch.setattr(copy.os, 'fsync', fail)
    with pytest.raises(copy.CopyError) as failure:
        produce(case, expected, output)
    outcome = failure.value.outcome
    assert not outcome['accepted'] and not outcome['directory_fsync_completed'] and outcome['receipt_synced']
    result = dict(output_directory=str(output), output_image=str(output / case.image.name),
                  preparation_receipt=str(output / (case.image.name + '.copy.json')))
    assert copy.verify_copy(expected, result)['release_authentication_verified'] is True
    receipt = json.loads(Path(result['preparation_receipt']).read_bytes())
    assert 'publication' not in receipt and not any('fsync' in key for key in receipt)


@linux_copy
@pytest.mark.parametrize('change', ('image', 'sidecar', 'receipt', 'extra'))
def test_postcopy_changed_bytes_or_namespace_refuse_independent_readback(authored, tmp_path, change):
    case = authored()
    expected = plan(case)
    output = tmp_path / 'postcopy'
    result = produce(case, expected, output)
    member = {'image': case.image.name, 'sidecar': case.image.name + '.sig',
              'receipt': case.image.name + '.copy.json', 'extra': 'UNEXPECTED'}[change]
    (output / member).write_bytes(b'authored mutation')
    with pytest.raises(ValueError):
        copy.verify_copy(expected, result)


@linux_copy
@pytest.mark.asyncio
async def test_real_tui_prepare_review_copy_explicit_cli_path_and_recheck(authored, tmp_path):
    from textual.app import App
    from dcent_toolbox.tui.tools.wrappers import firmware
    from dcent_toolbox.tui.widgets.arg_prompt import ArgPromptModal

    case = authored('release with space.img')
    output = tmp_path / 'tui-copy'
    args = dict(model='S17+', action='prepare', image=str(case.image), output=str(output),
                release_version='0.9.0', release_channel='beta')
    app = App()
    async with app.run_test(size=(110, 45)) as pilot:
        form = ArgPromptModal(firmware._NATIVE_SD_FILES_SPEC.title, firmware._NATIVE_SD_FILES_SPEC.args)
        await app.push_screen(form)
        await pilot.pause()
        for key, value in args.items():
            form._widgets[key].value = value
        collected, error = form._collect()
        assert not error and collected is not None
        form.dismiss(None)
        await pilot.pause()
    review = await firmware._run_native_sd_files(targets=[], args=collected, plan_only=True, on_log=lambda *_: None)
    assert review.ok is True
    reviewed = review.rows[0]['plan']
    execute = dict(collected, _host_package_plan=reviewed)
    result = await firmware._run_native_sd_files(targets=[], args=execute, plan_only=False, on_log=lambda *_: None)
    assert result.ok is True and result.device_contact == 'none'
    assert len(case.calls) == 8  # One review + finite seven source/output admissions in execute.
    command = next(line.split(': ', 1)[1] for line in result.raw_output.splitlines()
                   if line.startswith('Validate the exact copied image with: '))
    tokens = shlex.split(command)
    assert tokens[tokens.index('--payload') + 1] == str(output / case.image.name)
    assert tokens[-1] == '--dry-run' and '--device' not in tokens
    changed = dict(execute, release_version='0.9.1')
    refused = await firmware._run_native_sd_files(targets=[], args=changed, plan_only=False, on_log=lambda *_: None)
    assert refused.ok is False


@linux_copy
@pytest.mark.asyncio
@pytest.mark.parametrize('action', ('resume-prepare', 'resume-recovery-copy'))
async def test_tui_resume_requires_and_rechecks_the_recorded_signed_image(authored, tmp_path, action):
    from dcent_toolbox.tui.tools.wrappers import firmware

    case = authored()
    output = tmp_path / 'tui-resume'
    output.mkdir(mode=0o700)
    image = output / case.image.name
    prefix = case.image.read_bytes()[:137]
    image.write_bytes(prefix)
    image.chmod(0o600)
    inode = image.stat().st_ino
    args = dict(model='S17+', action=action, image=str(case.image), output=str(output), release_version='0.9.0')
    action_field = next(arg for arg in firmware._NATIVE_SD_FILES_SPEC.args if arg.name == 'action')
    assert action in action_field.choices
    review = await firmware._run_native_sd_files(targets=[], args=args, plan_only=True, on_log=None)
    assert not review.ok and 'recorded image SHA-256' in review.error
    pin = plan(case)['image_sha256']
    args['expected_image_sha256'] = pin.upper()
    review = await firmware._run_native_sd_files(targets=[], args=args, plan_only=True, on_log=None)
    assert review.ok and f'Authenticated image SHA-256: {pin}' in review.raw_output
    assert f'Existing host folder: {output}' in review.raw_output
    assert 'Action: resume ' in review.raw_output
    assert list(output.iterdir()) == [image] and image.read_bytes() == prefix
    args['_host_package_plan'] = review.rows[0]['plan']
    changed = await firmware._run_native_sd_files(
        targets=[], args={**args, 'expected_image_sha256': '0' * 64}, plan_only=False, on_log=None,
    )
    assert not changed.ok and 'changed since review' in changed.error
    assert list(output.iterdir()) == [image] and image.read_bytes() == prefix
    done = await firmware._run_native_sd_files(targets=[], args=args, plan_only=False, on_log=None)
    assert done.ok and done.device_contact == 'none'
    assert done.rows[0]['report']['state'] == 'signed_current_media_copy_resumed'
    assert image.stat().st_ino == inode and image.read_bytes() == case.image.read_bytes()


@linux_copy
def test_verify_refuses_namespace_entry_added_by_authenticated_reader(authored, tmp_path, monkeypatch):
    case = authored()
    expected = plan(case)
    output = tmp_path / 'reader-added-member'
    result = produce(case, expected, output)
    original_auth = copy._authenticate

    def add_member(image, *args, **kwargs):
        observed = original_auth(image, *args, **kwargs)
        (output / 'UNEXPECTED_AFTER_AUTH').write_bytes(b'authored side effect')
        return observed

    monkeypatch.setattr(copy, '_authenticate', add_member)
    with pytest.raises(ValueError, match='namespace changed'):
        copy.verify_copy(expected, result)


@linux_copy
@pytest.mark.parametrize('suffix', ('.sig', '.runtime-image.sig'))
def test_wrong_signature_length_closes_registered_holders(authored, tmp_path, suffix):
    case = authored()
    expected = plan(case)
    Path(str(case.image) + suffix).write_bytes(b'X' * 63)
    before = fd_set()
    with pytest.raises(copy.CopyError, match='64-byte') as failure:
        produce(case, expected, tmp_path / 'short-signature')
    assert failure.value.outcome['output_created'] is False and fd_set() == before


@linux_copy
def test_short_stream_read_retains_owned_partial_and_closes_all(authored, tmp_path, monkeypatch):
    case = authored()
    expected = plan(case)
    original_write, original_read = copy._write, copy.os.pread
    source_stat = case.image.stat()
    shortened = []

    def write(directory, name, chunks):
        def read(fd, count, offset):
            raw = original_read(fd, count, offset)
            if count and os.path.samestat(os.fstat(fd), source_stat) and not shortened:
                shortened.append(True)
                return raw[:-1]
            return raw
        with monkeypatch.context() as context:
            context.setattr(copy.os, 'pread', read)
            return original_write(directory, name, chunks)

    monkeypatch.setattr(copy, '_write', write)
    output = tmp_path / 'short-read'
    before = fd_set()
    with pytest.raises(copy.CopyError, match='Short ordinary') as failure:
        produce(case, expected, output)
    assert shortened and failure.value.outcome['output_created'] is True
    assert failure.value.outcome['accepted'] is False and (output / case.image.name).stat().st_size == 0
    assert fd_set() == before


@linux_copy
def test_valid_but_different_rebound_output_refuses_exact_reviewed_pins(authored, tmp_path):
    case = authored()
    expected = plan(case)
    output = tmp_path / 'valid-rebound'
    result = produce(case, expected, output)
    image = output / case.image.name
    changed = b'B' + image.read_bytes()[1:]
    assert hashlib.sha256(changed).hexdigest() != expected['image_sha256']
    image.write_bytes(changed)
    manifest = Path(str(image) + '.manifest.json')
    document = json.loads(manifest.read_bytes())
    document['image_sha256'] = hashlib.sha256(changed).hexdigest()
    manifest.write_text(json.dumps(document))
    # The authored reader accepts this self-consistent different release bundle.
    # It is still not the exact five-file source reviewed by the caller.
    observed = copy._authenticate(image, case.target, case.version, case.channel)
    assert observed['release_authentication_verified'] is True
    assert observed['image_sha256'] == document['image_sha256']
    with pytest.raises(ValueError, match='Copied release bytes differ'):
        copy.verify_copy(expected, result)
    assert case.image.read_bytes() != changed


def test_current_model_choices_cover_readers_without_reordering_historical_choices():
    from dcent_toolbox.tui.tools.wrappers import firmware

    original = ("S9 SE (C43)", "S9k (C43)", "S15 (BM1391)", "T15 (BM1391)",
                "S9i", "S9j", "S17 / S17 Pro", "S17+", "T17", "T17+", "S19 Pro")
    appended = ("S9", "S17e (BM1396)", "T17e (BM1396)", "S19j Pro (AM2)", "S19 (BM1398)",
                "S19a (BM1398)", "S19+ (BM1398)", "T19 (BM1398)")
    assert tuple(journey.MODELS) == original + appended
    assert tuple(journey.MODELS[name] for name in appended) == (
        "am1-s9", "am2-s17e", "am2-t17e", "am2-s19j", "am2-s19", "am2-s19a", "am2-s19plus", "am2-t19")
    assert len(journey.MODELS) == len(set(journey.MODELS.values()))
    assert set(journey.MODELS.values()) == current.TARGETS
    assert not set(current.bm1396_sd_media.TARGETS) & set(journey.ZYNQ_MODELS.values())
    model_field = next(field for field in firmware._NATIVE_SD_FILES_SPEC.args if field.name == "model")
    assert model_field.choices == original + appended
    assert model_field.choices[0] == "S9 SE (C43)"


@pytest.mark.asyncio
@pytest.mark.parametrize("target", ("am2-s17e", "am2-t17e"))
@pytest.mark.parametrize("action", ("inspect", pytest.param("prepare", marks=linux_copy)))
async def test_bm1396_real_form_review_and_exact_copy_use_existing_readers(authored, tmp_path, target, action):
    from textual.app import App
    from dcent_toolbox.tui.tools.wrappers import firmware
    from dcent_toolbox.tui.widgets.arg_prompt import ArgPromptModal

    # The existing authored fixture stubs only native-media authentication.
    # Real selection, configured-authority projection, form, copy and readback run.
    case = authored(target=target)
    original = {item.name: item.read_bytes() for item in case.image.parent.iterdir()}
    model = "S17e (BM1396)" if target == "am2-s17e" else "T17e (BM1396)"
    args = dict(model=model, action=action, image=str(case.image),
                release_version=case.version, release_channel=case.channel)
    output = tmp_path / "bm1396-prepared"
    if action == "prepare":
        args["output"] = str(output)
    app = App()
    async with app.run_test(size=(110, 45)) as pilot:
        form = ArgPromptModal(firmware._NATIVE_SD_FILES_SPEC.title, firmware._NATIVE_SD_FILES_SPEC.args)
        await app.push_screen(form)
        await pilot.pause()
        for key, value in args.items():
            form._widgets[key].value = value
        collected, errors = form._collect()
        assert not errors and collected == args
        form.dismiss(collected)
        await pilot.pause()
    review = await firmware._run_native_sd_files(targets=[], args=collected, plan_only=True, on_log=None)
    assert review.ok and review.device_contact == "none"
    plan = review.rows[0]["plan"]
    assert plan["selection"]["board_target"] == target
    assert plan["inspection"]["schema"] == current.bm1396_sd_media.SCHEMA
    done = await firmware._run_native_sd_files(
        targets=[], args={**collected, "_host_package_plan": plan}, plan_only=False, on_log=None)
    assert done.ok and done.device_contact == "none"
    assert "Release authentication verified" in done.raw_output
    assert {item.name: item.read_bytes() for item in case.image.parent.iterdir()} == original
    if action == "prepare":
        result = done.rows[0]["report"]
        assert result["publication"]["accepted"] is True
        assert result["publication"]["all_source_and_output_close_attempted"] is True
        assert {item.name for item in output.iterdir()} == set(original) | {case.image.name + ".copy.json"}
        assert all((output / name).read_bytes() == body for name, body in original.items())
        assert result["inspection"]["manifest_path"] == str(output / (case.image.name + ".manifest.json"))
        assert len(case.calls) == 8
    else:
        assert not output.exists() and len(case.calls) == 2
    before_calls = len(case.calls)
    changed = await firmware._run_native_sd_files(
        targets=[], args={**collected, "release_version": "wrong-version", "_host_package_plan": plan},
        plan_only=False, on_log=None)
    assert not changed.ok and "selection changed" in changed.raw_output
    assert len(case.calls) == before_calls


@pytest.mark.parametrize("target", ("am2-s17e", "am2-t17e"))
@pytest.mark.parametrize("cause, action", (
    ("historical", "inspect"), ("historical", "prepare"),
    ("sibling", "inspect"), ("missing-signed-version", "inspect"), ("untrusted-version", "inspect"),
    ("wrong-version", "inspect"), ("missing-authority", "inspect"), ("outer-signature", "inspect"),
    ("stable-channel", "inspect"), ("invalid-geometry", "update"),
))
def test_bm1396_current_only_failures_never_reach_historical_preparer(
        authored, tmp_path, monkeypatch, target, cause, action):
    case = authored(target=target)
    output = tmp_path / "never-prepared"
    request = dict(board_target=target, action=action, image=case.image,
                   release_version=case.version, release_channel=case.channel)
    if action != "inspect":
        request["output"] = output
    if action == "update":
        request["current_image"] = case.image

    def no_historical(*args, **kwargs):
        raise AssertionError("BM1396 current-only choice reached historical reader/preparer")

    monkeypatch.setattr(journey, "_reader", no_historical)
    if cause == "historical":
        sidecar = Path(str(case.image) + ".manifest.json")
        document = json.loads(sidecar.read_bytes())
        document["schema"] = "dcentos.native_zynq_sd_card.v1"
        sidecar.write_text(json.dumps(document))
        request["release_version"] = None
        message = "BM1396.*signed current-media schema"
    elif cause == "sibling":
        request["board_target"] = "am2-t17e" if target == "am2-s17e" else "am2-s17e"
        message = "authored exact identity mismatch"
    elif cause == "missing-signed-version":
        request["release_version"] = None
        Path(str(case.image) + ".runtime-image.sig").unlink()

        def no_authority():
            raise AssertionError("Missing signed version evidence must refuse before authority lookup")

        monkeypatch.setattr(current, "_load_release_pubkey_bytes", no_authority)
        message = "both signed runtime files"
    elif cause == "untrusted-version":
        request["release_version"] = None
        message = "Runtime manifest signature does not match the trusted release key"
    elif cause == "wrong-version":
        request["release_version"] = "wrong-version"
        message = "authored exact identity mismatch"
    elif cause == "missing-authority":
        monkeypatch.setattr(current, "_load_release_pubkey_bytes", lambda: None)
        message = "no trusted release signing authority"
    elif cause == "outer-signature":
        Path(str(case.image) + ".sig").write_bytes(b"X" * 64)
        message = "authored outer signature refusal"
    elif cause == "stable-channel":
        request["release_channel"] = "stable"
        message = "authored exact identity mismatch"
    else:
        message = "exact authenticated BM1396 data geometry required"
    original = {item.name: item.read_bytes() for item in case.image.parent.iterdir()}
    with pytest.raises(ValueError, match=message):
        journey.plan_native_sd(**request)
    assert not output.exists()
    assert {item.name: item.read_bytes() for item in case.image.parent.iterdir()} == original


@linux_copy
@pytest.mark.parametrize("target", ("am1-s9i", "am1-s9j", "am2-s17e", "am2-t17e"))
def test_current_recovery_copy_uses_existing_authenticated_five_file_route(
        authored, tmp_path, target):
    case = authored(target=target)
    original = {item.name: item.read_bytes() for item in case.image.parent.iterdir()}
    output_parent = tmp_path / "private-output-parent"
    output_parent.mkdir(mode=0o700)
    output = output_parent / "fresh-recovery-copy"
    before_fds = fd_set()
    reviewed = journey.plan_native_sd(
        board_target=target, action="recovery-copy", image=case.image,
        output=output, release_version=case.version, release_channel=case.channel)
    assert not output.exists()
    assert reviewed["inspection"]["copy_profile"] == copy.COPY_PROFILE
    assert reviewed["inspection"]["release_authentication_verified"] is True
    result = journey.execute_native_sd(reviewed)
    assert result["publication"]["accepted"] is True
    assert result["publication"]["release_files_synced"] == 5
    assert {item.name for item in output.iterdir()} == set(original) | {case.image.name + ".copy.json"}
    assert all((output / name).read_bytes() == body for name, body in original.items())
    assert {item.name: item.read_bytes() for item in case.image.parent.iterdir()} == original
    assert "Recovery copy" in journey.describe_plan(reviewed)
    assert fd_set() == before_fds
