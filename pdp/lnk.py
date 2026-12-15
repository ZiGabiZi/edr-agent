"""
Blocul lnk: ținta, argumentele și umplutura lor (MS-SHLLINK).
=============================================================

Un cititor minimal al formatului Shell Link, doar pentru cele două întrebări ale
indicatorilor:

- lnk_interpretor: ținta e un interpretor din INTERPRETERS, aleși din LOLBAS;
- lnk_argumente_umplute: argumentele ascund o comandă după o umplutură de
  caractere albe (CVE-2025-9491). Vectorul duce cea mai lungă secvență albă;
  pragul de 50 stă în motor.

Unde poate sta ținta
--------------------
Un lnk își poate descrie ținta în patru locuri, iar Windows nu le cere pe toate:
ultimul element din LinkTargetIDList, LocalBasePath din LinkInfo, blocul
EnvironmentVariableDataBlock (de exemplu %windir%\\system32\\cmd.exe) și
RELATIVE_PATH. Le citim pe toate; ținta e „interpretor" dacă oricare numește un
interpretor. Altfel, tipul ei vine din primul loc găsit, în ordinea de mai sus.

Caracterele albe sunt cele din descrierea Trend Micro a CVE-2025-9491: spațiu,
TAB, LF, VT, FF și CR (0x20, 0x09–0x0D).

Un lnk e citit tolerant: o lungime declarată care trece de sfârșitul fișierului
oprește citirea și aprinde FLAG_TRUNCATED, dar ce s-a citit până atunci rămâne.
"""

import struct
from typing import List, Optional

from pdp import measures
from pdp.family import LNK_HEADER_SIZE, PE_EXTENSIONS
from pdp.schema import FLAG_TRUNCATED, LnkTarget
from pdp.structure import BlockResult


LENGTH_CAP = 0xFFFF

# lnk_interpretor: proiectul LOLBAS (lolbas-project.github.io).
INTERPRETERS = frozenset(
    f"{name}.exe"
    for name in (
        "powershell pwsh cmd mshta wscript cscript rundll32 regsvr32 msiexec "
        "certutil bitsadmin conhost forfiles msbuild installutil hh"
    ).split()
)

WHITESPACE = frozenset(" \t\n\v\f\r")

# LinkFlags (MS-SHLLINK §2.1.1)
HAS_LINK_TARGET_ID_LIST = 0x0001
HAS_LINK_INFO = 0x0002
HAS_NAME = 0x0004
HAS_RELATIVE_PATH = 0x0008
HAS_WORKING_DIR = 0x0010
HAS_ARGUMENTS = 0x0020
HAS_ICON_LOCATION = 0x0040
IS_UNICODE = 0x0080

# LinkInfoFlags
VOLUME_ID_AND_LOCAL_BASE_PATH = 0x1

ENVIRONMENT_VARIABLE_BLOCK = 0xA0000001

# Elementul de fișier din IDList și blocul lui de extensie cu numele lung.
FILE_ENTRY_CLASS = 0x30
FILE_ENTRY_UNICODE = 0x04
FILE_EXTENSION_SIGNATURE = 0xBEEF0004


class _Truncated(Exception):
    pass


class _Reader:
    def __init__(self, data: bytes) -> None:
        self.data = data
        self.offset = 0

    def take(self, size: int) -> bytes:
        if size < 0 or self.offset + size > len(self.data):
            raise _Truncated()

        chunk = self.data[self.offset:self.offset + size]
        self.offset += size
        return chunk

    def u16(self) -> int:
        return struct.unpack("<H", self.take(2))[0]

    def u32(self) -> int:
        return struct.unpack("<I", self.take(4))[0]


def _c_string(data: bytes, offset: int) -> str:
    """Șir ANSI terminat cu NUL; latin-1, ca orice octet să aibă un caracter."""
    if offset >= len(data):
        return ""

    end = data.find(b"\x00", offset)
    return data[offset:end if end >= 0 else len(data)].decode("latin-1")


def _wide_string(data: bytes, offset: int) -> str:
    """Șir UTF-16LE terminat cu NUL."""
    end = offset

    while end + 1 < len(data) and data[end:end + 2] != b"\x00\x00":
        end += 2

    return data[offset:end].decode("utf-16-le", "replace")


def _file_entry_name(item: bytes) -> Optional[str]:
    """Numele dintr-un element de fișier al IDList-ului: cel lung, din blocul de
    extensie 0xBEEF0004, dacă există; altfel numele principal, adesea scurt
    (POWERS~1.EXE)."""
    if len(item) < 15 or item[0] & 0x70 != FILE_ENTRY_CLASS:
        return None

    unicode_primary = bool(item[0] & FILE_ENTRY_UNICODE)
    primary = (
        _wide_string(item, 12) if unicode_primary else _c_string(item, 12)
    )

    signature = struct.pack("<I", FILE_EXTENSION_SIGNATURE)
    position = item.find(signature, 12)

    if position >= 4:
        block = item[position - 4:]
        version = struct.unpack_from("<H", block, 2)[0]
        # Offsetul numelui lung în bloc depinde de versiunea lui (libfwsi).
        name_offset = 18
        if version >= 7:
            name_offset += 18
        if version >= 3:
            name_offset += 2
        if version >= 9:
            name_offset += 4
        if version >= 8:
            name_offset += 4

        if name_offset < len(block):
            long_name = _wide_string(block, name_offset)
            if long_name:
                return long_name

    return primary or None


def _id_list_target(id_list: bytes) -> Optional[str]:
    """Numele ultimului element din IDList, dacă e un element de fișier."""
    offset = 0
    last_item = None

    while offset + 2 <= len(id_list):
        (size,) = struct.unpack_from("<H", id_list, offset)

        if size == 0:
            break
        if size < 2 or offset + size > len(id_list):
            raise _Truncated()

        # Elementul fără câmpul de dimensiune: tipul e primul octet.
        last_item = id_list[offset + 2:offset + size]
        offset += size

    return _file_entry_name(last_item) if last_item else None


def _link_info_target(link_info: bytes) -> Optional[str]:
    if len(link_info) < 0x1C:
        raise _Truncated()

    header_size, flags = struct.unpack_from("<II", link_info, 4)
    if not flags & VOLUME_ID_AND_LOCAL_BASE_PATH:
        return None

    local_base_offset = struct.unpack_from("<I", link_info, 16)[0]
    suffix_offset = struct.unpack_from("<I", link_info, 24)[0]

    if header_size >= 0x24 and len(link_info) >= 0x24:
        unicode_base, unicode_suffix = struct.unpack_from("<II", link_info, 28)
        if unicode_base:
            return _wide_string(link_info, unicode_base) + (
                _wide_string(link_info, unicode_suffix) if unicode_suffix else ""
            )

    return _c_string(link_info, local_base_offset) + _c_string(link_info, suffix_offset)


def _basename(path: str) -> str:
    return path.replace("/", "\\").rsplit("\\", 1)[-1].strip().lower()


def _classify(targets: List[str]) -> LnkTarget:
    names = [_basename(target) for target in targets if target and _basename(target)]

    if not names:
        return LnkTarget.NOT_FOUND

    if any(name in INTERPRETERS for name in names):
        return LnkTarget.INTERPRETER

    first = names[0]
    extension = first.rsplit(".", 1)[-1] if "." in first else ""

    return LnkTarget.OTHER_EXECUTABLE if extension in PE_EXTENSIONS else LnkTarget.OTHER_FILE


def longest_whitespace_run(text: str) -> int:
    longest = current = 0

    for character in text:
        if character in WHITESPACE:
            current += 1
            longest = max(longest, current)
        else:
            current = 0

    return longest


def extract(data: bytes) -> BlockResult:
    reader = _Reader(data)
    id_list_target: Optional[str] = None
    link_info_target: Optional[str] = None
    environment_target: Optional[str] = None
    strings = {}
    truncated = False

    try:
        header = reader.take(LNK_HEADER_SIZE)
        (link_flags,) = struct.unpack_from("<I", header, 20)

        if link_flags & HAS_LINK_TARGET_ID_LIST:
            id_list_target = _id_list_target(reader.take(reader.u16()))

        if link_flags & HAS_LINK_INFO:
            start = reader.offset
            size = reader.u32()
            reader.offset = start
            link_info_target = _link_info_target(reader.take(size))

        # StringData, în ordinea fixă din MS-SHLLINK §2.4; fiecare șir are
        # numărul de caractere în față.
        unicode = bool(link_flags & IS_UNICODE)
        for flag in (HAS_NAME, HAS_RELATIVE_PATH, HAS_WORKING_DIR, HAS_ARGUMENTS, HAS_ICON_LOCATION):
            if link_flags & flag:
                count = reader.u16()
                raw = reader.take(count * 2 if unicode else count)
                strings[flag] = (
                    raw.decode("utf-16-le", "replace") if unicode else raw.decode("latin-1")
                )

        # ExtraData: blocuri cu dimensiunea în față, până la blocul terminal.
        while reader.offset + 4 <= len(data):
            start = reader.offset
            block_size = reader.u32()
            if block_size < 4:
                break
            reader.offset = start
            extra = reader.take(block_size)
            if block_size >= 8 and struct.unpack_from("<I", extra, 4)[0] == ENVIRONMENT_VARIABLE_BLOCK:
                # TargetAnsi (260 de octeți) urmat de TargetUnicode (520).
                unicode_target = _wide_string(extra, 8 + 260) if len(extra) >= 8 + 260 + 2 else ""
                environment_target = unicode_target or _c_string(extra[:8 + 260], 8)
    except _Truncated:
        truncated = True

    arguments = strings.get(HAS_ARGUMENTS, "")
    targets: List[str] = [
        target
        for target in (
            id_list_target, link_info_target, environment_target,
            strings.get(HAS_RELATIVE_PATH),
        )
        if target
    ]

    block = {
        "target_type": _classify(targets),
        "arguments_length": measures.cap(len(arguments), LENGTH_CAP),
        "longest_whitespace_run": measures.cap(longest_whitespace_run(arguments), LENGTH_CAP),
    }

    return BlockResult(block, FLAG_TRUNCATED if truncated else 0)
