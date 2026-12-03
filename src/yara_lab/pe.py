"""Minimal PE32/PE32+ reader for triage.

Malformed files produce warnings instead of a traceback. The reader never
maps the image or transfers control to it.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

_EXECUTE = 0x20000000
_WRITE = 0x80000000
_MAX_SECTIONS = 96
_MAX_DLLS = 64
_MAX_FUNCS = 512
_MAX_NAME = 256


@dataclass
class Section:
    name: str
    virtual_size: int
    virtual_address: int
    raw_size: int
    raw_pointer: int
    characteristics: int
    entropy: float = 0.0

    @property
    def writable_executable(self) -> bool:
        return bool(self.characteristics & _EXECUTE and self.characteristics & _WRITE)


@dataclass
class ImportDLL:
    dll: str
    functions: list[str]


@dataclass
class PEInfo:
    ok: bool
    warnings: list[str] = field(default_factory=list)
    machine: int | None = None
    characteristics: int | None = None
    is_pe32_plus: bool = False
    entry_point: int | None = None
    sections: list[Section] = field(default_factory=list)
    imports: list[ImportDLL] = field(default_factory=list)


def parse_pe(data: bytes) -> PEInfo | None:
    """Return None when the file is not a PE candidate (no MZ)."""
    if len(data) < 2 or data[:2] != b"MZ":
        return None
    info = PEInfo(ok=False)
    if len(data) < 0x40:
        info.warnings.append("truncated_dos_header")
        return info
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew < 0x40 or e_lfanew > 1024 * 1024 or e_lfanew + 24 > len(data):
        info.warnings.append("bad_e_lfanew")
        return info
    if data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        info.warnings.append("bad_pe_signature")
        return info
    coff = e_lfanew + 4
    machine, section_count, _timestamp, _symptr, _symcount, optional_size, characteristics = struct.unpack_from(
        "<HHIIIHH", data, coff
    )
    info.machine = machine
    info.characteristics = characteristics
    if section_count > _MAX_SECTIONS:
        info.warnings.append("section_limit")
        section_count = _MAX_SECTIONS
    optional = coff + 20
    if optional_size < 24 or optional + optional_size > len(data):
        info.warnings.append("truncated_optional_header")
        return info
    magic = struct.unpack_from("<H", data, optional)[0]
    if magic == 0x10B:
        info.is_pe32_plus = False
        entry_off = 16
        data_dir = 96
    elif magic == 0x20B:
        info.is_pe32_plus = True
        entry_off = 16
        data_dir = 112
    else:
        info.warnings.append("unknown_optional_magic")
        return info
    if optional + entry_off + 4 > len(data):
        info.warnings.append("truncated_entry_point")
        return info
    info.entry_point = struct.unpack_from("<I", data, optional + entry_off)[0]
    section_table = optional + optional_size
    for index in range(section_count):
        start = section_table + index * 40
        if start + 40 > len(data):
            info.warnings.append("truncated_section_table")
            break
        raw_name, virtual_size, virtual_address, raw_size, raw_pointer, _reloc, _lines, _reloc_n, _line_n, chars = (
            struct.unpack_from("<8sIIIIIIHHI", data, start)
        )
        name = raw_name.split(b"\x00", 1)[0].decode("latin-1", "replace")
        info.sections.append(
            Section(
                name=name,
                virtual_size=virtual_size,
                virtual_address=virtual_address,
                raw_size=raw_size,
                raw_pointer=raw_pointer,
                characteristics=chars,
            )
        )
    _read_imports(data, info, optional, data_dir, optional_size)
    info.ok = True
    return info


def _read_imports(data: bytes, info: PEInfo, optional: int, data_dir: int, optional_size: int) -> None:
    if data_dir + 16 > optional_size:
        info.warnings.append("no_data_directory")
        return
    import_rva, import_size = struct.unpack_from("<II", data, optional + data_dir + 8)
    if import_rva == 0 or import_size == 0:
        return
    offset = _rva_to_offset(info.sections, import_rva)
    if offset is None:
        info.warnings.append("import_rva_unmapped")
        return
    thunk_width = 8 if info.is_pe32_plus else 4
    ordinal_mask = 1 << 63 if info.is_pe32_plus else 1 << 31
    seen = 0
    while seen < _MAX_DLLS:
        if offset + 20 > len(data):
            info.warnings.append("truncated_import_descriptor")
            return
        oft, _time, _forwarder, name_rva, first_thunk = struct.unpack_from("<IIIII", data, offset)
        if oft == 0 and name_rva == 0 and first_thunk == 0:
            return
        dll = _cstring_at_rva(data, info.sections, name_rva)
        thunk_rva = oft or first_thunk
        functions: list[str] = []
        thunk_off = _rva_to_offset(info.sections, thunk_rva) if thunk_rva else None
        if dll is None or thunk_off is None:
            info.warnings.append("partial_import")
        else:
            for _ in range(_MAX_FUNCS):
                if thunk_off + thunk_width > len(data):
                    info.warnings.append("truncated_thunk")
                    break
                if thunk_width == 4:
                    thunk = struct.unpack_from("<I", data, thunk_off)[0]
                else:
                    thunk = struct.unpack_from("<Q", data, thunk_off)[0]
                thunk_off += thunk_width
                if thunk == 0:
                    break
                if thunk & ordinal_mask:
                    functions.append(f"#{thunk & 0xFFFF}")
                    continue
                hint_off = _rva_to_offset(info.sections, thunk & (ordinal_mask - 1))
                if hint_off is None or hint_off + 2 >= len(data):
                    info.warnings.append("bad_import_name")
                    continue
                functions.append(_cstring(data, hint_off + 2))
        info.imports.append(ImportDLL(dll=dll or "", functions=functions))
        offset += 20
        seen += 1
    if seen >= _MAX_DLLS:
        info.warnings.append("import_limit")


def _rva_to_offset(sections: list[Section], rva: int) -> int | None:
    for section in sections:
        span = max(section.virtual_size, section.raw_size)
        if section.virtual_address <= rva < section.virtual_address + span:
            delta = rva - section.virtual_address
            if delta >= section.raw_size:
                return None
            return section.raw_pointer + delta
    return None


def _cstring_at_rva(data: bytes, sections: list[Section], rva: int) -> str | None:
    offset = _rva_to_offset(sections, rva)
    if offset is None:
        return None
    return _cstring(data, offset)


def _cstring(data: bytes, offset: int) -> str:
    end = offset
    limit = min(len(data), offset + _MAX_NAME)
    while end < limit and data[end] != 0:
        end += 1
    return data[offset:end].decode("latin-1", "replace")
