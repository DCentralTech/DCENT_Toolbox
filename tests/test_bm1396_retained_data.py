"""Independent mke2fs/debugfs BM1396 filesystem controls, ordinary TEST files."""
import shutil
import struct
import subprocess

import pytest

from dcent_toolbox.core.retained_bm1396_sd_data import RetainedBm1396Data
from dcent_toolbox.core.retained_native_sd_data import RetainedNativeData

IDENTITY = "2be50b10-0f74-508a-b439-faf6885c2478"


def make_data(path, identity=IDENTITY):
    if not shutil.which('mke2fs') or not shutil.which('debugfs'):
        pytest.skip('ordinary-file e2fsprogs fixture required')
    with path.open('wb') as handle:
        handle.truncate(64*1024**2)
    subprocess.run(['mke2fs','-q','-F','-t','ext4','-b','4096','-I','256','-N','16384',
        '-m','5','-U',identity,'-L','DCENT_BM1396_DT','-O',
        'none,has_journal,ext_attr,resize_inode,dir_index,filetype,extent,flex_bg,sparse_super,large_file,uninit_bg,dir_nlink,extra_isize',
        '-G','16','-E','lazy_itable_init=0,lazy_journal_init=0,root_owner=0:0,nodiscard,hash_seed='+identity,
        str(path)],check=True,capture_output=True,timeout=30)
    return path.read_bytes()


@pytest.fixture(scope='module')
def pristine(tmp_path_factory):
    return make_data(tmp_path_factory.mktemp('bm1396-data')/'data.ext4')


def test_real_independent_profile_and_generic_profile_remain_distinct(pristine):
    report = RetainedBm1396Data(pristine,IDENTITY).inspect()
    assert report['namespace_and_allocations_verified']
    assert report['allocated_blocks'] == 2061
    with pytest.raises(ValueError):
        RetainedNativeData(pristine,IDENTITY)


def test_exact_features_label_uuid_and_inode_geometry(pristine):
    for at in [1024,1024+58,1024+88,1024+92,1024+96,1024+100,1024+120,1024+206,4096]:
        changed=bytearray(pristine);changed[at]^=1
        with pytest.raises(ValueError):
            RetainedBm1396Data(bytes(changed),IDENTITY).inspect()
    with pytest.raises(ValueError):
        RetainedBm1396Data(pristine,'05a12990-c502-55c4-9c41-55bb24a23de8')


def test_resize_sparse_size_and_every_reserved_indirect_extent_are_checked(pristine):
    inode=37*4096+6*256
    for at in [inode+108,inode+40,inode+40+13*4,1061*4096+4,2*4096,3*4096,4*4096]:
        changed=bytearray(pristine);changed[at]^=1
        with pytest.raises(ValueError):
            RetainedBm1396Data(bytes(changed),IDENTITY).inspect()


def test_unowned_allocated_block_cannot_hide_behind_correct_counters(pristine):
    changed=bytearray(pristine);block=3000
    changed[5*4096+block//8] |= 1 << (block%8)
    for at,kind in [(1024+12,'I'),(4096+12,'H')]:
        old=struct.unpack_from('<'+kind,changed,at)[0]
        struct.pack_into('<'+kind,changed,at,old-1)
    crc=0xffff
    for octet in changed[1128:1144]+bytes(4)+changed[4096:4126]:
        crc ^= octet
        for _ in range(8):crc=(crc>>1)^(0xa001 if crc&1 else 0)
    struct.pack_into('<H',changed,4126,crc)
    with pytest.raises(ValueError,match='lacks one complete owner'):
        RetainedBm1396Data(bytes(changed),IDENTITY).inspect()


def test_namespace_content_and_inert_prior_binary_are_retained(pristine,tmp_path):
    image=tmp_path/'used.ext4';image.write_bytes(pristine)
    value=tmp_path/'content';value.write_bytes(b'owned old executable\x00\xff')
    subprocess.run(['debugfs','-w','-R','write '+str(value)+' /dcentrald',str(image)],check=True,capture_output=True,timeout=30)
    raw=image.read_bytes();fs=RetainedBm1396Data(raw,IDENTITY);report=fs.inspect()
    row=report['inventory'][b'dcentrald'.hex()]
    assert fs.content(row['inode'])[1]==value.read_bytes()
    assert image.read_bytes()==raw


def test_dirty_and_recovery_required_filesystems_are_rejected(pristine):
    for at in [1024+58,1024+96]:
        changed=bytearray(pristine);changed[at]^=4
        with pytest.raises(ValueError):
            RetainedBm1396Data(bytes(changed),IDENTITY).inspect()


def test_multiple_sparse_files_stream_hash_without_an_aggregate_rejection(pristine,tmp_path):
    import hashlib
    import tracemalloc
    image=tmp_path/'sparse.ext4';image.write_bytes(pristine)
    empty=tmp_path/'empty';empty.write_bytes(b'')
    for index in range(3):
        for command in ['write '+str(empty)+' /sparse'+str(index),
                        'set_inode_field /sparse'+str(index)+' size 67108864']:
            subprocess.run(['debugfs','-w','-R',command,str(image)],check=True,capture_output=True,timeout=30)
    raw=image.read_bytes()
    expected=hashlib.sha256()
    for _ in range(16384):expected.update(bytes(4096))
    tracemalloc.start()
    try:
        fs=RetainedBm1396Data(raw,IDENTITY);report=fs.inspect()
        _current,peak=tracemalloc.get_traced_memory()
    finally:tracemalloc.stop()
    for index in range(3):
        row=report['inventory'][('sparse'+str(index)).encode().hex()]
        assert row['bytes']==67108864 and row['sha256']==expected.hexdigest()
        assert fs.cache[row['inode']][1] is None
    assert peak < 16*1024**2
    assert image.read_bytes()==raw


def test_sparse_and_unwritten_extents_hash_logical_zeroes_preserving_backing_bytes(pristine,tmp_path):
    import hashlib
    image=tmp_path/'unwritten.ext4';image.write_bytes(pristine)
    empty=tmp_path/'empty';empty.write_bytes(b'')
    for command in ['write '+str(empty)+' /unwritten','fallocate /unwritten 1 4',
                    'set_inode_field /unwritten size 32768']:
        subprocess.run(['debugfs','-w','-R',command,str(image)],check=True,capture_output=True,timeout=30)
    raw=bytearray(image.read_bytes());fs=RetainedBm1396Data(bytes(raw),IDENTITY);report=fs.inspect()
    number=report['inventory'][b'unwritten'.hex()]['inode']
    for logical,count,start,unwritten in fs._streams[number][1]:
        assert unwritten and logical==1 and count==4
        raw[start*4096:(start+count)*4096]=b'\xa5'*(count*4096)
    changed=bytes(raw);fs=RetainedBm1396Data(changed,IDENTITY);report=fs.inspect()
    row=report['inventory'][b'unwritten'.hex()]
    assert row['sha256']==hashlib.sha256(bytes(32768)).hexdigest()
    assert fs.content(number)[1]==bytes(32768)
    assert fs.raw==changed and b'\xa5'*4096 in changed
