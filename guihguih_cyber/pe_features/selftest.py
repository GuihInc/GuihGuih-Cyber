"""A tiny, harmless, structurally valid PE used to prove the AI pipeline works end to end (tests and packaged-app checks)."""

import struct


def minimal_pe(sections: int = 1) -> bytes:
    """A tiny but structurally valid 32-bit PE (harmless: its only code is NOPs), so pefile parses it for real."""
    header = bytearray(0x200)
    header[0:2] = b"MZ"
    struct.pack_into("<I", header, 0x3C, 0x40)
    header[0x40:0x44] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", header, 0x44, 0x14C, sections, 0, 0, 0, 0xE0, 0x102)
    optional = 0x58
    fields = (
        0x10B, 14, 0, 0x200 * sections, 0, 0, 0x1000, 0x1000, 0x1000, 0x400000, 0x1000, 0x200,
        4, 0, 0, 0, 4, 0, 0x1000 * (sections + 1), 0x200, 0, 3, 0, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16,
    )
    struct.pack_into("<HBBIIIIIIIIHHHHHHIIIIHHIIIIII", header, optional, *fields)
    section_table = optional + 0xE0
    for i in range(sections):
        struct.pack_into("<8sIIIIIIHHI", header, section_table + 40 * i, b".text" if i == 0 else b".data", 0x100, 0x1000 * (i + 1), 0x200, 0x200 * (i + 1), 0, 0, 0, 0, 0x60000020)
    return bytes(header) + b"\x90" * (0x200 * sections)
