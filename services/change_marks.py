"""
Semnele după care se vede că un fișier s-a schimbat, citite din Windows.
========================================================================

Problema rezolvată:
    Data modificării nu ajunge. Un program o poate pune la loc după ce rescrie
    fișierul, iar o scriere prin memorie mapată nu o schimbă deloc. Recitirea
    fiecărui fișier la fiecare parcurgere a zonei ar fi sigură, dar prea scumpă.

Soluția:
    Pe lângă mărime, dată și identitatea fișierului, se citesc:
    - momentul ultimei schimbări de orice fel (ChangeTime), pe care SetFileTime,
      funcția obișnuită pentru date, nu îl poate pune la loc;
    - numărul ultimei schimbări din jurnalul volumului (USN). Îl scrie sistemul de
      fișiere, crește la fiecare schimbare și nu se poate pune la loc fără drepturi
      de administrator.

    Citirea lor nu cere drepturi de administrator și nici citirea conținutului, deci
    merge și la un fișier blocat de alt program. Durează cam 0,1 ms de fișier.

Limite:
    - Cât timp un program ține fișierul deschis, o nouă scriere poate lăsa numărul
      neschimbat. El se schimbă la închidere.
    - O scriere prin memorie mapată schimbă numărul abia când ajunge pe disc. Dacă
      programul nu cere asta, Windows o poate amâna mult: la probele pe NTFS, numărul
      era același și la șase minute după închiderea fișierului.
      https://learn.microsoft.com/windows/win32/api/memoryapi/nf-memoryapi-unmapviewoffile
    - Un volum fără jurnal nu are numere, deci usn rămâne None. Acolo, o scriere prin
      memorie mapată nu se vede în semne.

Structurile și codurile vin din documentația Microsoft:
https://learn.microsoft.com/windows/win32/api/winioctl/ni-winioctl-fsctl_read_file_usn_data
"""

import ctypes
import os
import struct
from typing import Any, List, Optional

from services.known_files import ChangeMarks


_FILE_READ_ATTRIBUTES = 0x80
# Cât agentul ține fișierul deschis, orice alt program îl poate citi, scrie sau șterge.
_SHARE_EVERYTHING = 0x7
_OPEN_EXISTING = 3
_INVALID_HANDLE = ctypes.c_void_p(-1).value

_FILE_BASIC_INFO = 0
_FSCTL_READ_FILE_USN_DATA = 0x000900EB

# Din fiecare structură se iau doar câmpurile folosite; `x` sare peste restul.
# BY_HANDLE_FILE_INFORMATION: data modificării, volumul, apoi mărimea și numărul
# fișierului, fiecare din două jumătăți.
_FILE_INFORMATION = struct.Struct("<20x q I 2I 4x 2I")
# FILE_BASIC_INFO: ChangeTime vine după celelalte trei date.
_BASIC_INFORMATION = struct.Struct("<24x q 8x")
# USN_RECORD_V3: numărul vine după antet și după cei doi identificatori de fișier.
_USN_RECORD = struct.Struct("<40x q")

# Se cere numai versiunea 3 a înregistrării, pe care o dau și NTFS, și ReFS.
_USN_VERSIONS = struct.pack("<2H", 3, 3)
# La sfârșitul înregistrării stă numele fișierului, de cel mult 255 de caractere.
_USN_RECORD_BYTES = 1024


def _load_kernel32() -> Any:
    kernel32 = ctypes.WinDLL("kernel32")
    handle, number = ctypes.c_void_p, ctypes.c_uint32
    # Fără tipuri, ctypes ar trata handle-urile ca întregi de 32 de biți.
    signatures: List[Any] = [
        (
            kernel32.CreateFileW,
            handle,
            [ctypes.c_wchar_p, number, number, handle, number, number, handle],
        ),
        (kernel32.GetFileInformationByHandle, ctypes.c_int, [handle, handle]),
        (
            kernel32.GetFileInformationByHandleEx,
            ctypes.c_int,
            [handle, ctypes.c_int, handle, number],
        ),
        (
            kernel32.DeviceIoControl,
            ctypes.c_int,
            [handle, number, handle, number, handle, number, handle, handle],
        ),
        (kernel32.CloseHandle, ctypes.c_int, [handle]),
    ]
    for function, result, arguments in signatures:
        function.restype = result
        function.argtypes = arguments
    return kernel32


_KERNEL32: Any = _load_kernel32() if os.name == "nt" else None


def read_change_marks(file_path: str) -> Optional[ChangeMarks]:
    """
    Semnele unui fișier, sau None dacă nu se pot citi.

    Fără semne, fișierul se recitește la fiecare parcurgere a zonei. O eroare de aici
    costă deci timp, dar nu ascunde o schimbare.
    """
    if _KERNEL32 is None:
        return None

    handle = _KERNEL32.CreateFileW(
        file_path,
        _FILE_READ_ATTRIBUTES,
        _SHARE_EVERYTHING,
        None,
        _OPEN_EXISTING,
        0,
        None,
    )
    if handle == _INVALID_HANDLE:
        return None
    try:
        return _marks_of(handle)
    finally:
        _KERNEL32.CloseHandle(handle)


def _marks_of(handle: int) -> Optional[ChangeMarks]:
    information = ctypes.create_string_buffer(_FILE_INFORMATION.size)
    basic = ctypes.create_string_buffer(_BASIC_INFORMATION.size)
    if not _KERNEL32.GetFileInformationByHandle(handle, information):
        return None
    if not _KERNEL32.GetFileInformationByHandleEx(
        handle, _FILE_BASIC_INFO, basic, len(basic)
    ):
        return None

    modified_at, volume, size_high, size_low, id_high, id_low = (
        _FILE_INFORMATION.unpack(information)
    )
    (changed_at,) = _BASIC_INFORMATION.unpack(basic)
    return ChangeMarks(
        file_size=size_high << 32 | size_low,
        modified_at=modified_at,
        changed_at=changed_at,
        file_id=f"{volume:08x}-{id_high:08x}{id_low:08x}",
        usn=_usn_of(handle),
    )


def _usn_of(handle: int) -> Optional[int]:
    record = ctypes.create_string_buffer(_USN_RECORD_BYTES)
    if not _KERNEL32.DeviceIoControl(
        handle,
        _FSCTL_READ_FILE_USN_DATA,
        _USN_VERSIONS,
        len(_USN_VERSIONS),
        record,
        len(record),
        ctypes.byref(ctypes.c_uint32()),
        None,
    ):
        return None
    (usn,) = _USN_RECORD.unpack_from(record)
    # Windows dă zero când jurnalul volumului nu e pornit.
    return usn or None
