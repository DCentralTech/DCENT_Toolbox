"""Read bounded ARM ELF loader requirements without loading or executing code.

This structural reader grants no runtime or firmware identity. Its caller must
join exact complete-image/source pins and resolve every dependency inside that
same immutable filesystem.
"""

from __future__ import annotations

import struct


def arm_elf_dependencies(raw: bytes) -> dict:
    if type(raw) is not bytes or not 52 <= len(raw) <= 48 * 1024 * 1024:
        raise ValueError("bounded immutable ELF bytes required")
    fields = struct.unpack_from("<16sHHIIIIIHHHHHH", raw)
    identity, kind, machine, version, entry, phoff, _shoff, flags, ehsize, phsize, count, *_rest = (
        fields
    )
    if (
        identity[:7] != b"\x7fELF\x01\x01\x01"
        or kind not in (1, 2, 3)
        or machine != 40
        or version != 1
        or ehsize != 52
    ):
        raise ValueError("ELF32 little-endian ARM object required")
    if count > 256 or (count and phsize != 32) or phoff > len(raw) - count * phsize:
        raise ValueError("bounded ELF program headers required")
    loads, dynamic, interpreters = [], [], []
    for index in range(count):
        tag, offset, vaddr, _paddr, size, memory, _permissions, alignment = struct.unpack_from(
            "<8I", raw, phoff + index * phsize
        )
        if offset > len(raw) - size:
            raise ValueError("ELF segment leaves immutable file")
        if tag == 1:
            if (
                size > memory
                or vaddr + memory > 2**32
                or (alignment > 1 and alignment & (alignment - 1))
            ):
                raise ValueError("invalid ELF load extent")
            loads.append((offset, vaddr, size))
        elif tag == 2:
            if not size or size % 8 or size > 128 * 1024:
                raise ValueError("bounded ELF dynamic table required")
            dynamic.append(raw[offset : offset + size])
        elif tag == 3:
            if not 2 <= size <= 4096:
                raise ValueError("bounded ELF interpreter required")
            value = raw[offset : offset + size]
            if value[-1:] != b"\0" or b"\0" in value[:-1]:
                raise ValueError("single terminated ELF interpreter required")
            path = value[:-1].decode("ascii")
            if not path.startswith("/") or any(
                part in ("", ".", "..") for part in path.split("/")[1:]
            ):
                raise ValueError("canonical absolute ELF interpreter required")
            interpreters.append(path)
    if len(interpreters) > 1 or len(dynamic) > 1 or (kind in (2, 3) and not loads):
        raise ValueError("unambiguous ELF loader segments required")
    needed, soname, search = [], None, []
    if dynamic:
        rows, ended = [], False
        for offset in range(0, len(dynamic[0]), 8):
            tag, value = struct.unpack_from("<II", dynamic[0], offset)
            if tag == 0:
                ended = True
                break
            rows.append((tag, value))
        if not ended:
            raise ValueError("terminated ELF dynamic table required")

        def single(tag):
            found = [value for key, value in rows if key == tag]
            if len(found) != 1:
                raise ValueError("unique ELF dynamic string table required")
            return found[0]

        address, size = single(5), single(10)
        if not 0 < size <= 4 * 1024 * 1024:
            raise ValueError("bounded ELF dynamic strings required")
        mappings = [
            offset + address - vaddr
            for offset, vaddr, extent in loads
            if vaddr <= address and address + size <= vaddr + extent
        ]
        if len(mappings) != 1:
            raise ValueError("unique file-backed ELF dynamic strings required")
        strings = raw[mappings[0] : mappings[0] + size]

        def string(index, *, allow_empty=False):
            if index >= len(strings):
                raise ValueError("ELF string offset leaves table")
            end = strings.find(b"\0", index)
            if end < 0 or not (0 if allow_empty else 1) <= end - index <= 4096:
                raise ValueError("bounded terminated ELF dynamic string required")
            value = strings[index:end].decode("ascii")
            if any(ord(char) < 32 or ord(char) >= 127 for char in value):
                raise ValueError("printable ELF loader string required")
            return value

        needed = [string(value) for tag, value in rows if tag == 1]
        names = [string(value) for tag, value in rows if tag == 14]
        if len(names) > 1 or len(needed) > 256 or len(set(needed)) != len(needed):
            raise ValueError("unambiguous bounded ELF dependency names required")
        soname = names[0] if names else None
        search = [
            ("rpath" if tag == 15 else "runpath", string(value, allow_empty=True))
            for tag, value in rows
            if tag in (15, 29)
        ]
        if len(search) > 2 or len({tag for tag, value in search}) != len(search):
            raise ValueError("unique ELF search path tags required")
    return {
        "elf_class": 32,
        "machine": machine,
        "kind": kind,
        "entry": entry,
        "flags": flags,
        "interpreter": interpreters[0] if interpreters else None,
        "needed": needed,
        "soname": soname,
        "search_paths": search,
        "dynamic": bool(dynamic),
        "execution": False,
    }
