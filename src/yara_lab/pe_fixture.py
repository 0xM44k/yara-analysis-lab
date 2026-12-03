"""Build a minimal PE32 image for lab fixtures.

The result is a file the triage parser can read. It is not executed.
"""

from __future__ import annotations

import random
import struct


def build_pe(
    imports: list[tuple[str, list[str]]] | None = None,
    *,
    wx: bool = False,
    random_pad: int = 0,
    seed: int = 1,
    trailing: bytes = b"",
) -> bytes:
    imports = imports or []
    content = bytearray(b"\x00" * (20 * (len(imports) + 1)))
    pieces = []
    for dll, functions in imports:
        name_off = len(content)
        content += dll.encode("ascii") + b"\x00"
        hint_offs = []
        for function in functions:
            if len(content) % 2:
                content += b"\x00"
            hint_offs.append(len(content))
            content += struct.pack("<H", 0) + function.encode("ascii") + b"\x00"
        ilt_off = len(content)
        content += b"\x00" * (4 * (len(functions) + 1))
        iat_off = len(content)
        content += b"\x00" * (4 * (len(functions) + 1))
        pieces.append((name_off, hint_offs, ilt_off, iat_off))
    if random_pad:
        rng = random.Random(seed)
        content += bytes(rng.getrandbits(8) for _ in range(random_pad))

    def rva(offset: int) -> int:
        return 0x1000 + offset

    for index, (name_off, hint_offs, ilt_off, iat_off) in enumerate(pieces):
        struct.pack_into("<IIIII", content, index * 20, rva(ilt_off), 0, 0, rva(name_off), rva(iat_off))
        for nth, hint in enumerate(hint_offs):
            struct.pack_into("<I", content, ilt_off + nth * 4, rva(hint))
            struct.pack_into("<I", content, iat_off + nth * 4, rva(hint))
    raw_size = (len(content) + 0x1FF) & ~0x1FF
    content += b"\x00" * (raw_size - len(content))
    optional = bytearray(0xE0)
    struct.pack_into("<H", optional, 0, 0x10B)
    struct.pack_into("<I", optional, 16, 0x1000)
    struct.pack_into("<I", optional, 20, 0x1000)
    struct.pack_into("<I", optional, 28, 0x00400000)
    struct.pack_into("<I", optional, 32, 0x1000)
    struct.pack_into("<I", optional, 36, 0x200)
    struct.pack_into("<H", optional, 48, 6)
    size_image = 0x1000 + ((len(content) + 0xFFF) & ~0xFFF)
    struct.pack_into("<I", optional, 56, size_image)
    struct.pack_into("<I", optional, 60, 0x200)
    struct.pack_into("<H", optional, 68, 3)
    struct.pack_into("<I", optional, 92, 16)
    struct.pack_into("<II", optional, 104, 0x1000, 20 * (len(imports) + 1))
    characteristics = 0x60000020
    if wx:
        characteristics |= 0x80000000
    section = bytearray(40)
    section[0:5] = b".text"
    struct.pack_into("<IIII", section, 8, len(content), 0x1000, raw_size, 0x200)
    struct.pack_into("<I", section, 36, characteristics)
    coff = struct.pack("<HHIIIHH", 0x14C, 1, 0, 0, 0, len(optional), 0x0102)
    blob = bytearray(0x200)
    blob[0:2] = b"MZ"
    struct.pack_into("<I", blob, 0x3C, 0x40)
    blob[0x40:0x44] = b"PE\x00\x00"
    blob[0x44 : 0x44 + len(coff)] = coff
    blob[0x58 : 0x58 + len(optional)] = optional
    blob[0x138 : 0x138 + 40] = section
    return bytes(blob) + bytes(content) + trailing
