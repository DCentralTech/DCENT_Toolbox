# SPDX-License-Identifier: GPL-3.0-only
"""No-follow bounded ordinary-file custody and anchored directory identity."""
import os
import stat
from pathlib import Path
from .contract import BODY_BYTES, MAX_JSON, digest, require


def metadata(s):
    return [s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_gid, s.st_nlink,
            s.st_size, s.st_mtime_ns, s.st_ctime_ns]


def direct(path, directory=False):
    path = Path(path)
    require(path.is_absolute() and '..' not in path.parts and path.name, 'absolute ordinary path required')
    fd = os.open('/', os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for at, name in enumerate(path.parts[1:]):
            final_file = not directory and at == len(path.parts) - 2
            flags = os.O_NOFOLLOW | os.O_CLOEXEC
            flags |= os.O_PATH if final_file else os.O_RDONLY | os.O_NONBLOCK | os.O_DIRECTORY
            new = os.open(name, flags, dir_fd=fd)
            os.close(fd)
            fd = new
            if final_file:
                # O_PATH does not call a special-file driver's open method.
                # Only our retained regular inode can reach the readable open.
                identified = os.fstat(fd)
                require(stat.S_ISREG(identified.st_mode) and identified.st_nlink == 1,
                        'ordinary single-link inode required before readable open')
                readable = os.open('/proc/self/fd/' + str(fd), os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
                try:
                    require(metadata(os.fstat(readable)) == metadata(identified),
                            'readable inode differs from held O_PATH inode')
                except BaseException:
                    os.close(readable)
                    raise
                os.close(fd)
                fd = readable
        return fd
    except BaseException:
        os.close(fd)
        raise


class Held:
    def __init__(self, path, maximum, expected_sha=None, expected_bytes=None):
        self.path = Path(path)
        self.fd = direct(self.path)
        try:
            self.meta = metadata(os.fstat(self.fd))
            require(stat.S_ISREG(self.meta[2]) and self.meta[5] == 1 and 0 < self.meta[6] <= maximum, 'bounded single-link ordinary input required')
            self.data = os.pread(self.fd, self.meta[6] + 1, 0)
            require(len(self.data) == self.meta[6], 'short ordinary input')
            self.sha = digest(self.data)
            require(expected_sha is None or self.sha == expected_sha, 'input SHA256 differs')
            require(expected_bytes is None or len(self.data) == expected_bytes, 'input length differs')
            self.check()
        except BaseException:
            os.close(self.fd)
            raise

    def check(self):
        require(metadata(os.fstat(self.fd)) == self.meta and digest(os.pread(self.fd, self.meta[6] + 1, 0)) == self.sha, 'held input drift')
        fd = direct(self.path)
        try:
            require(metadata(os.fstat(fd)) == self.meta and digest(os.pread(fd, self.meta[6] + 1, 0)) == self.sha, 'named input drift')
        finally:
            os.close(fd)
        require(metadata(os.fstat(self.fd)) == self.meta, 'input changed during rejoin')

    def close(self):
        os.close(self.fd)


class Parent:
    def __init__(self, path):
        self.path = Path(path)
        self.fd = direct(self.path, True)
        s = os.fstat(self.fd)
        self.identity = [s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_gid]
        try:
            require(stat.S_ISDIR(s.st_mode) and s.st_uid == os.geteuid() and not (s.st_mode & 0o022), 'owned non-publicly-writable output parent required')
            self.check()
        except BaseException:
            os.close(self.fd)
            raise

    def check(self):
        fd = direct(self.path, True)
        try:
            for value in (os.fstat(self.fd), os.fstat(fd)):
                require([value.st_dev, value.st_ino, value.st_mode, value.st_uid, value.st_gid] == self.identity, 'output parent identity drift')
        finally:
            os.close(fd)

    def close(self):
        os.close(self.fd)


CHUNK_BYTES = 131072


def _digest_fd(fd, size):
    """Hash a caller-qualified ordinary inode with bounded reads and exact EOF."""
    require(type(size) is int and 0 <= size <= 52 + MAX_JSON + BODY_BYTES + 32,
            'bounded ordinary digest size required')
    import hashlib
    result = hashlib.sha256()
    for offset in range(0, size, CHUNK_BYTES):
        count = min(CHUNK_BYTES, size - offset)
        chunk = os.pread(fd, count, offset)
        require(type(chunk) is bytes and len(chunk) == count, 'short ordinary input')
        result.update(chunk)
    require(os.pread(fd, 1, size) == b'', 'ordinary input grew')
    return result.hexdigest()


class HeldChunks:
    """Full content/identity custody without retaining a whole-file bytes body."""
    def __init__(self, path, maximum, expected_sha=None, expected_bytes=None):
        self.path = Path(path)
        self.fd = direct(self.path)
        try:
            self.meta = metadata(os.fstat(self.fd))
            require(stat.S_ISREG(self.meta[2]) and self.meta[5] == 1 and
                    0 < self.meta[6] <= maximum, 'bounded single-link ordinary input required')
            self.sha = _digest_fd(self.fd, self.meta[6])
            require(expected_sha is None or self.sha == expected_sha, 'input SHA256 differs')
            require(expected_bytes is None or self.meta[6] == expected_bytes, 'input length differs')
            self.check()
        except BaseException:
            os.close(self.fd)
            raise

    def chunks(self):
        require(metadata(os.fstat(self.fd)) == self.meta, 'held input drift')
        for offset in range(0, self.meta[6], CHUNK_BYTES):
            count = min(CHUNK_BYTES, self.meta[6] - offset)
            chunk = os.pread(self.fd, count, offset)
            require(type(chunk) is bytes and len(chunk) == count, 'short ordinary input')
            yield chunk
        require(os.pread(self.fd, 1, self.meta[6]) == b'' and
                metadata(os.fstat(self.fd)) == self.meta, 'held input drift')

    def check(self):
        require(metadata(os.fstat(self.fd)) == self.meta and
                _digest_fd(self.fd, self.meta[6]) == self.sha, 'held input drift')
        fd = direct(self.path)
        try:
            require(metadata(os.fstat(fd)) == self.meta and
                    _digest_fd(fd, self.meta[6]) == self.sha, 'named input drift')
        finally:
            os.close(fd)
        require(metadata(os.fstat(self.fd)) == self.meta, 'input changed during rejoin')

    def close(self):
        os.close(self.fd)
