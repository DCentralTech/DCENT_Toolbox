"""Independent sparse FAT fixtures; no producer, tools, board or network required."""
from __future__ import annotations

import hashlib
import io
import os
from pathlib import Path
import struct

import pytest

from dcent_toolbox.core import am3_bb_execution_media as media
from dcent_toolbox.core.sd_first_install import SdFirstState, plan_sd_first_install


def _row(name, attr, cluster=0, size=0):
    row = bytearray(32)
    row[:11], row[11] = name, attr
    struct.pack_into('<H',row,26,cluster)
    struct.pack_into('<I',row,28,size)
    return bytes(row)


def _named(name, alias, attr, cluster, size=0):
    # Independent literal LFN encoder, including its VFAT checksum and terminator.
    checksum = 0
    for value in alias:
        checksum = ((checksum >> 1)+(128 if checksum & 1 else 0)+value) % 256
    units = list(map(ord,name))+[0]
    units += [65535]*((-len(units)) % 13)
    rows = []
    count = len(units)//13
    for part in range(count,0,-1):
        encoded = struct.pack('<13H',*units[(part-1)*13:part*13])
        row = bytearray(32)
        row[0],row[11],row[13] = part+(64 if part == count else 0),15,checksum
        row[1:11],row[14:26],row[28:32] = encoded[:10],encoded[10:22],encoded[22:]
        rows.append(bytes(row))
    return b''.join(rows)+_row(alias,attr,cluster,size)


@pytest.fixture
def card(tmp_path,monkeypatch):
    payloads = {name:('fixture '+name+'\n').encode() for name in media.PAYLOAD_PINS}
    selectors = {'recovery':b'bootenv=uEnv.txt\nuenvcmd=recovery\n',
                 'execution':b'bootenv=uEnv.txt\nuenvcmd=execution\n'}
    def pin(body): return len(body),hashlib.sha256(body).hexdigest()
    monkeypatch.setattr(media,'PAYLOAD_PINS',{n:pin(b) for n,b in payloads.items()})
    monkeypatch.setattr(media,'SELECTOR_PINS',{n:pin(b) for n,b in selectors.items()})

    def make(selected='recovery'):
        path = tmp_path/(selected+'.img')
        files = dict(payloads,**{'uEnv.txt':selectors[selected]})
        if selected == 'execution': files['uEnv.recovery.txt'] = selectors['recovery']
        boot = bytearray(512)
        struct.pack_into('<HBHBH',boot,11,512,4,4,2,512)
        boot[21] = 248
        struct.pack_into('<H',boot,22,256)
        struct.pack_into('<I',boot,32,262112)
        boot[43:54],boot[54:62],boot[510:512] = b'DCENTBBDEV ',b'FAT16   ',b'\x55\xaa'
        fat = bytearray(256*512)
        struct.pack_into('<HHHH',fat,0,0xfff8,0xffff,0xffff,0xffff)
        root = bytearray(_row(b'DCENTBBDEV ',8))
        root += _named('dcent-recovery',b'RECOVE~1   ',16,2)
        root += _named('dcent-raw-bootz-execution',b'EXECUT~1   ',16,3)
        directories = {name:bytearray(_row(b'.          ',16,c)+_row(b'..         ',16,0))
                       for name,c in [('dcent-recovery',2),('dcent-raw-bootz-execution',3)]}
        data_offset,cluster_bytes = (4+512)*512+512*32,2048
        cluster = 4
        positions = {}
        mbr = bytearray(512)
        for index,(status,kind,start,count) in enumerate([(128,12,1,262143),(0,131,262144,1835008)]):
            struct.pack_into('<B3sB3sII',mbr,446+index*16,status,bytes(3),kind,bytes(3),start,count)
        mbr[510:] = b'\x55\xaa'
        with path.open('xb') as out:
            out.truncate(media.IMAGE_BYTES)
            out.write(mbr)
            out.seek(512);out.write(boot)
            for name,body in files.items():
                alias = f'FILE{cluster:04}TXT'.encode()
                entry = _named(name.rsplit('/',1)[-1],alias,32,cluster,len(body))
                if '/' in name: directories[name.split('/')[0]] += entry
                else: root += entry
                pos = 512+data_offset+(cluster-2)*cluster_bytes
                positions[name] = pos
                out.seek(pos);out.write(body)
                struct.pack_into('<H',fat,cluster*2,0xffff)
                cluster += 1
            for name,c in [('dcent-recovery',2),('dcent-raw-bootz-execution',3)]:
                out.seek(512+data_offset+(c-2)*cluster_bytes);out.write(directories[name])
            for offset in [512+4*512,512+(4+256)*512]:out.seek(offset);out.write(fat)
            out.seek(512+(4+512)*512);out.write(root)
            sb = bytearray(1024)
            struct.pack_into('<I',sb,4,(media.IMAGE_BYTES-media.DATA_OFFSET)//4096)
            struct.pack_into('<I',sb,24,2)
            struct.pack_into('<HH',sb,56,0xef53,1)
            struct.pack_into('<III',sb,92,0x103c,0x242,0x6b)
            sb[104:120] = bytes.fromhex('12345678123456781234567812345678')
            sb[120:136] = b'DCENTBBDEV'+bytes(6)
            out.seek(media.DATA_OFFSET+1024);out.write(sb)
        return path,positions,512+data_offset,512+(4+512)*512
    return make


def _inventory(path):
    with path.open('rb') as stream:
        return media._boot_inventory(media._Region(stream,512,media.DATA_OFFSET-512))


@pytest.mark.parametrize('selected',['recovery','execution'])
def test_exact_nested_inventory_for_both_selectors(card,selected):
    path,_,_,_ = card(selected)
    actual,files = _inventory(path)
    assert actual == selected
    assert len(files) == (9 if selected == 'execution' else 8)


def test_portable_fat_reader_returns_only_exact_admitted_file_payloads(card):
    path, _, _, _ = card()
    _, inventory = _inventory(path)
    limits = {name: pin["bytes"] for name, pin in inventory.items()}
    directories = {"dcent-recovery", "dcent-raw-bootz-execution"}

    def extract(stream, file_limits):
        return media.read_exact_fat16_files(
            stream, offset=512, size=262112 * 512, label=b"DCENTBBDEV ",
            directories=directories, file_limits=file_limits,
        )

    with path.open("rb") as stream:
        files = extract(stream, limits)
        assert {name: hashlib.sha256(body).hexdigest() for name, body in files.items()} == {
            name: pin["sha256"] for name, pin in inventory.items()
        }
        with pytest.raises(ValueError, match="FAT file type/count/size"):
            extract(stream, {**limits, "uEnv.txt": limits["uEnv.txt"] - 1})
        with pytest.raises(ValueError, match="exact FAT16 file inventory differs"):
            extract(stream, {**limits, "unknown.itb": 1})


@pytest.mark.parametrize('kind',['fat-copy','cycle','alias','free-data','unclaimed','lfn-checksum','lfn-order','hidden-entry','file-pin','selector'])
def test_malformed_allocation_names_or_payload_refused(card,kind):
    path,positions,data,root = card()
    with path.open('r+b') as stream:
        if kind == 'fat-copy':
            stream.seek(512+(4+256)*512+8);stream.write(b'\0\0')
        elif kind in ('cycle','alias','unclaimed'):
            c,v = (4,4) if kind == 'cycle' else (4,5) if kind == 'alias' else (99,0xffff)
            for offset in [512+4*512,512+(4+256)*512]:
                stream.seek(offset+c*2);stream.write(struct.pack('<H',v))
        elif kind == 'free-data':
            stream.seek(data+(99-2)*2048);stream.write(b'x')
        elif kind == 'lfn-checksum':
            stream.seek(root+32+13);stream.write(b'\x00')
        elif kind == 'lfn-order':
            stream.seek(root+32);stream.write(b'\x43')
        elif kind == 'hidden-entry':
            stream.seek(root+512);stream.write(b'\x01')
        else:
            name = 'uEnv.txt' if kind == 'selector' else 'dcent-recovery/uImage'
            stream.seek(positions[name]);stream.write(b'!')
    with pytest.raises(ValueError): _inventory(path)


@pytest.mark.parametrize('offset,body',[(56,b'\0\0'),(58,b'\x02\0'),(104,bytes(16)),(120,b'wrong'),(96,struct.pack('<I',0x246)),(4,bytes(4))])
def test_data_header_refuses_wrong_format_clean_state_or_identity(card,offset,body):
    path,_,_,_ = card()
    with path.open('r+b') as stream:
        stream.seek(media.DATA_OFFSET+1024+offset);stream.write(body)
    with path.open('rb') as stream,pytest.raises(ValueError,match='ext4 header'):
        media._data_header(media._Region(stream,media.DATA_OFFSET,media.IMAGE_BYTES-media.DATA_OFFSET))


def test_public_result_keeps_data_and_auth_boundaries_explicit(card):
    path,_,_,_ = card('execution')
    with path.open('rb') as stream: expected = hashlib.file_digest(stream,'sha256').hexdigest()
    result = media.inspect_execution_media(path,expected_sha256=expected.upper())
    assert result['selected_boot_entry'] == 'execution'
    assert result['image_sha256'] == expected and result['explicit_expected_digest_verified']
    # This synthetic data has a header, not an ext4 filesystem: never certify it.
    assert result['data_partition']['header_geometry_and_clean_state_verified']
    assert not result['data_partition']['filesystem_consistency_verified']
    assert not result['data_partition']['exact_known_empty_data']
    assert all(result[name] is False for name in ['release_authentication_verified','physical_boot_validated',
        'transport_credentials_verified','native_install_authority','persistent_install_ready'])


def test_wrong_expected_hash_leaves_no_evidence_output(card,tmp_path,capsys):
    path,_,_,_ = card()
    output = tmp_path/'result.json'
    assert media.main(['inspect','--image',str(path),'--expected-sha256','0'*64,'--output',str(output)]) == 2
    assert not output.exists() and 'explicit expected digest' in capsys.readouterr().out


def test_changed_named_image_is_detected_after_streaming(card,monkeypatch):
    path,_,_,_ = card()
    original = media._Region.digest
    def changed(region, image_digest):
        result = original(region, image_digest)
        if region.offset == media.DATA_OFFSET:
            info = path.stat()
            os.utime(path,ns=(info.st_atime_ns,info.st_mtime_ns+1000000000))
        return result
    monkeypatch.setattr(media._Region,'digest',changed)
    with pytest.raises(ValueError,match='changed during inspection'):media.inspect_execution_media(path)


def test_standard_sd_path_reads_and_copies_first_party_media(card, tmp_path):
    if not media.ordinary._backend_available():
        pytest.skip('anchored ordinary copy requires the Linux backend')
    source, _, _, _ = card('execution')
    parent = tmp_path / 'private'
    parent.mkdir(mode=0o700)
    dest = parent / 'local-copy'
    preview = plan_sd_first_install('am3-bb-s19jpro', str(source), output_path=dest, dry_run=True)
    assert preview['sd_first_state'] == SdFirstState.DRY_RUN_READY and not dest.exists()
    copied = plan_sd_first_install('am3-bb-s19jpro', source, output_path=dest, dry_run=False)
    assert copied['sd_first_state'] == SdFirstState.IMAGE_BUILT, copied['message']
    result = copied['build_plan']
    assert result['publication']['accepted'] and result['publication']['full_output_readback']
    assert result['selected_boot_entry'] == 'execution'
    final = dest / 'bbctrl-development.img'
    assert copied['output_image_path'] == str(final)
    assert final.stat().st_mode & 0o777 == 0o600 and dest.stat().st_mode & 0o777 == 0o700
    with source.open('rb') as incoming, final.open('rb') as outgoing:
        assert hashlib.file_digest(incoming, 'sha256').hexdigest() == result['image_sha256']
        assert hashlib.file_digest(outgoing, 'sha256').hexdigest() == result['image_sha256']


def test_standard_sd_path_with_device_stops_before_reading_the_image(tmp_path):
    source = tmp_path / 'missing.img'
    device = tmp_path / 'plain-file-sentinel'
    device.write_bytes(b'untouched')
    dest = tmp_path / 'absent-output'
    copied = plan_sd_first_install('am3-bb-s19jpro', source, str(device), output_path=dest, dry_run=False)
    assert copied['sd_first_state'] == SdFirstState.WRITE_REFUSED
    assert not dest.exists() and device.read_bytes() == b'untouched'


def test_standard_sd_path_copies_signed_ram_recovery_with_verified_identity(tmp_path, monkeypatch):
    from dcent_toolbox.cli.bb_recovery import media_identity
    from dcent_toolbox.core import am3_bb_recovery_media as recovery

    if not media.ordinary._backend_available():
        pytest.skip('anchored ordinary copy requires the Linux backend')
    source = tmp_path / 'signed.img'
    source.write_bytes(bytes(512 + 43) + recovery.FAT_LABEL)
    image_digest = hashlib.sha256(source.read_bytes()).hexdigest()
    identity = {'schema': 'dcentos.am3-bb-nand-recovery-media/v2', 'board_target': 'am3-bb-s19jpro',
                'transport': {'host_key_sha256': 'a' * 64}, 'helper_sha256': 'b' * 64,
                'image_sha256': image_digest, 'native_install_capsule_retained': False}
    monkeypatch.setattr(recovery, 'inspect_recovery_media', lambda path: {
        'image_bytes': path.stat().st_size, 'image_sha256': image_digest, 'runtime_media_receipt': identity})
    (tmp_path / 'signed.img.json').write_text('unverified adjacent metadata')
    parent = tmp_path / 'private'
    parent.mkdir(mode=0o700)
    destination = parent / 'prepared'

    preview = plan_sd_first_install('am3-bb-s19jpro', source, output_path=destination, dry_run=True)
    assert preview['sd_first_state'] == SdFirstState.DRY_RUN_READY
    assert preview['proof_scope'] == 'bbctrl_signed_ram_recovery_local_verification'
    assert not destination.exists()

    copied = plan_sd_first_install('am3-bb-s19jpro', source, output_path=destination, dry_run=False)
    assert copied['sd_first_state'] == SdFirstState.IMAGE_BUILT
    result = copied['build_plan']
    assert result['publication']['runtime_receipt_synced_and_verified']
    assert result['publication']['accepted']
    assert Path(result['output_image']).read_bytes() == source.read_bytes()
    assert media_identity(Path(result['output_media_receipt'])) == identity


def test_standard_sd_path_never_falls_back_from_recovery_authentication(tmp_path, monkeypatch):
    from dcent_toolbox.core import am3_bb_recovery_media as recovery

    source = tmp_path / 'recovery.img'
    source.write_bytes(bytes(512 + 43) + recovery.FAT_LABEL)

    def reject(_path):
        raise ValueError('release signature required')

    def development(_path):
        pytest.fail('signed recovery failure entered the development reader')

    monkeypatch.setattr(recovery, 'inspect_recovery_media', reject)
    monkeypatch.setattr(media, 'inspect_execution_media', development)
    result = plan_sd_first_install('am3-bb-s19jpro', source, dry_run=True)
    assert result['sd_first_state'] == SdFirstState.MEDIA_BUILD_FAILED
    assert result['message'] == 'release signature required'


def test_signed_copy_resume_keeps_both_prefixes_and_sparse_data(tmp_path, monkeypatch):
    from dcent_toolbox.core import am3_bb_recovery_media as recovery

    if not media.ordinary._backend_available():
        pytest.skip("anchored ordinary copy requires the Linux backend")
    source = tmp_path / "signed.img"
    with source.open("xb") as output:
        output.write(bytes(512 + 43) + recovery.FAT_LABEL)
        output.seek(14 * 1024**2 + 31)
        output.write(b"retained DATA")
        output.truncate(16 * 1024**2 + 513)
    with source.open("rb") as stream:
        image_sha = hashlib.file_digest(stream, "sha256").hexdigest()
    identity = {"board_target": "am3-bb-s19jpro", "image_sha256": image_sha}
    monkeypatch.setattr(recovery, "inspect_recovery_media", lambda path: {
        "image_bytes": path.stat().st_size, "image_sha256": image_sha, "runtime_media_receipt": identity,
    })
    parent = tmp_path / "private"
    parent.mkdir(mode=0o700)
    output = parent / "partial"
    output.mkdir(mode=0o700)
    image = output / "bbctrl-recovery.img"
    receipt = output / "bbctrl-recovery.img.json"
    with source.open("rb") as incoming:
        original_prefix = incoming.read(777)
    image.write_bytes(original_prefix)
    image.chmod(0o600)
    receipt.write_bytes(b"{invalid")
    receipt.chmod(0o600)
    original_inodes = {p.name: p.stat().st_ino for p in (image, receipt)}
    options = {"output_path": output, "resume": True, "expected_image_sha256": image_sha.upper()}

    rejected = plan_sd_first_install("am3-bb-s19jpro", source, dry_run=False, **options)
    assert rejected["sd_first_state"] == SdFirstState.MEDIA_BUILD_FAILED
    assert "differs from the authenticated prefix" in rejected["message"]
    assert image.read_bytes() == original_prefix and receipt.read_bytes() == b"{invalid"
    receipt_bytes = media.ordinary._encoded(identity)
    receipt.write_bytes(receipt_bytes[:37])

    verified = plan_sd_first_install("am3-bb-s19jpro", source, dry_run=True, **options)
    assert verified["sd_first_state"] == SdFirstState.DRY_RUN_READY
    assert image.stat().st_size == 777 and receipt.stat().st_size == 37

    completed = plan_sd_first_install("am3-bb-s19jpro", source, dry_run=False, **options)
    assert completed["sd_first_state"] == SdFirstState.IMAGE_BUILT, completed["message"]
    publication = completed["build_plan"]["publication"]
    assert publication["accepted"] and publication["resume_image_sha256_verified"]
    assert publication["retained_prefix_bytes"] == {image.name: 777, receipt.name: 37}
    assert image.stat().st_blocks * 512 < 2 * 1024**2
    with image.open("rb") as stream:
        assert hashlib.file_digest(stream, "sha256").hexdigest() == image_sha
    assert receipt.read_bytes() == receipt_bytes
    assert {item.name: item.stat().st_ino for item in (image, receipt)} == original_inodes
    prior_times = {item.name: item.stat().st_mtime_ns for item in (image, receipt)}
    again = plan_sd_first_install("am3-bb-s19jpro", source, dry_run=False, **options)
    assert again["build_plan"]["publication"]["retained_prefix_bytes"] == {
        image.name: source.stat().st_size, receipt.name: len(receipt_bytes),
    }
    assert {item.name: item.stat().st_mtime_ns for item in (image, receipt)} == prior_times


def test_resume_cannot_invoke_the_writer_or_another_board(tmp_path):
    source = tmp_path / "never-read.img"
    destination = tmp_path / "never-created"
    device = tmp_path / "device-sentinel"
    device.write_bytes(b"untouched")
    options = {"output_path": destination, "resume": True, "expected_image_sha256": "0" * 64}
    result = plan_sd_first_install("am3-bb-s19jpro", source, str(device), dry_run=False, **options)
    assert result["sd_first_state"] == SdFirstState.WRITE_REFUSED
    wrong = plan_sd_first_install("bcb100-s19jpro", source, str(device), dry_run=False, **options)
    assert wrong["sd_first_state"] == SdFirstState.PAYLOAD_INVALID
    assert not destination.exists() and device.read_bytes() == b"untouched"


def test_copy_rejects_corruption_before_successful_publication(card, tmp_path, monkeypatch):
    if not media.ordinary._backend_available():
        pytest.skip('anchored ordinary copy requires the Linux backend')
    source, _, _, _ = card()
    parent = tmp_path / 'private'
    parent.mkdir(mode=0o700)
    dest = parent / 'changed-copy'
    write = media.ordinary._write

    def changed(directory, name, chunks):
        write(directory, name, chunks)
        with (directory.path / name).open('r+b') as file:
            file.seek(media.DATA_OFFSET + 4096)
            file.write(b'changed')

    monkeypatch.setattr(media.ordinary, '_write', changed)
    result = plan_sd_first_install('am3-bb-s19jpro', source, output_path=dest, dry_run=False)
    assert result['sd_first_state'] == SdFirstState.MEDIA_BUILD_FAILED
    assert 'readback differs' in result['message']
    publication = result['build_plan']['publication']
    assert publication['partial_output_preserved'] and not publication['accepted']


def test_late_readback_change_during_source_recheck_is_refused(card, tmp_path, monkeypatch):
    if not media.ordinary._backend_available():
        pytest.skip('anchored ordinary copy requires the Linux backend')
    source, _, _, _ = card()
    parent = tmp_path / 'private'
    parent.mkdir(mode=0o700)
    dest = parent / 'late-copy'
    copy = dest / 'bbctrl-development.img'
    check = media.ordinary._File.check

    def corrupt_after_source_check(held):
        check(held)
        if held.path == source and copy.exists():
            with copy.open('r+b') as output:
                output.seek(media.DATA_OFFSET + 4096)
                output.write(b'late change')

    monkeypatch.setattr(media.ordinary._File, 'check', corrupt_after_source_check)
    result = plan_sd_first_install('am3-bb-s19jpro', source, output_path=dest, dry_run=False)
    assert result['sd_first_state'] == SdFirstState.MEDIA_BUILD_FAILED
    publication = result['build_plan']['publication']
    assert publication['parent_fsync_completed'] and publication['partial_output_preserved']
    assert not publication['accepted']


def test_nonregular_alias_and_size_refused_before_parser(tmp_path):
    target = tmp_path/'small';target.write_bytes(b'not a card')
    with pytest.raises(ValueError,match='1GiB'):media.inspect_execution_media(target)
    link = tmp_path/'alias';link.symlink_to(target)
    with pytest.raises(ValueError,match='canonical'):media.inspect_execution_media(link)
    hard = tmp_path/'hard';os.link(target,hard)
    with pytest.raises(ValueError,match='without links'):media.inspect_execution_media(hard)
    with pytest.raises(ValueError,match='64 hex'):media.inspect_execution_media(target,expected_sha256='bad')


def test_exact_region_short_read_and_bounds():
    source = media._Region(io.BytesIO(b'ab'),0,4)
    with pytest.raises(ValueError,match='truncated'):source.read(0,4)
    with pytest.raises(ValueError,match='partition'):source.read(3,2)


def test_alternate_short_name_collision_is_refused(card):
    path,_,data,_ = card()
    with path.open('r+b') as stream:
        # Keep both distinct valid LFN names, give the second entry the first
        # entry's alternate SFN and recompute its checksum independently.
        stream.seek(data)
        raw = bytearray(stream.read(2048))
        regular = [i for i in range(64,2048,32) if raw[i] and raw[i+11] == 32]
        first,second = regular[:2]
        alias = bytes(raw[first:first+11])
        raw[second:second+11] = alias
        checksum = 0
        for byte in alias:checksum = ((checksum >> 1)+(128 if checksum & 1 else 0)+byte) % 256
        cursor = second-32
        while cursor >= 64 and raw[cursor+11] == 15:
            raw[cursor+13] = checksum
            cursor -= 32
        stream.seek(data);stream.write(raw)
    with pytest.raises(ValueError,match='short-name aliases'):_inventory(path)


def test_lfn_cannot_replace_canonical_dot_directory(card):
    path,_,data,_ = card()
    with path.open('r+b') as stream:
        stream.seek(data)
        raw = stream.read(2048)
        replacement = _named('.',b'.          ',16,2)+raw[32:]
        stream.seek(data);stream.write(replacement[:2048])
    with pytest.raises(ValueError,match='dot directory'):_inventory(path)
