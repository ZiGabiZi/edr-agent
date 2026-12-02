"""
Blocul msi: fluxurile, acțiunile personalizate, PE-urile încorporate, semnătura.
===============================================================================

Un msi e o bază de date Windows Installer păstrată într-un container OLE. olefile
citește containerul; tabelele le citim aici, fără altă bibliotecă, după formatul
documentat de implementarea Wine (dlls/msi: table.c, string.c):

- numele fluxurilor sunt codate: două caractere dintr-un alfabet de 64 într-un
  singur caracter UTF-16 din intervalul 0x3800–0x47FF, iar tabelele au în față
  caracterul 0x4840;
- șirurile stau o singură dată, în _StringPool și _StringData; tabelele țin doar
  indicele lor, pe 2 octeți sau pe 3 când pool-ul o cere;
- fiecare tabelă e stocată pe coloane, nu pe rânduri: toate valorile primei
  coloane, apoi ale celei de-a doua …; descrierea coloanelor e în _Columns;
- un întreg pe 2 octeți se stochează plus 0x8000, unul pe 4 plus 0x80000000,
  iar 0 înseamnă NULL.

msi_actiune_executabila întreabă doar tipurile acțiunilor din CustomAction
(4.6 A); vectorul le duce ca bitmap (schema.MSI_CUSTOM_ACTION_BITS).
"""

import struct
from typing import Dict, List, Optional, Sequence, Tuple

from pdp import measures
from pdp.family import open_ole, pe_header_offset
from pdp.schema import MSI_CA_OTHER, MSI_CUSTOM_ACTION_BITS
from pdp.signature import verify_msi
from pdp.structure import BlockResult, StructureUnreadable


TABLE_PREFIX = "䡀"

MSITYPE_VALID = 0x0100
MSITYPE_STRING = 0x0800
MSITYPE_NULLABLE = 0x1000
MSITYPE_TEMPORARY = 0x4000

# Cât din începutul unui flux se citește ca să se vadă dacă e un PE: antetul
# PE stă aproape mereu în primii 512 octeți.
PE_PROBE_BYTES = 4096

COUNT_CAP = 0xFF


def _mime(value: int) -> str:
    if value < 10:
        return chr(ord("0") + value)
    if value < 36:
        return chr(ord("A") + value - 10)
    if value < 62:
        return chr(ord("a") + value - 36)
    return "." if value == 62 else "_"


def decode_stream_name(name: str) -> str:
    """Numele unui flux msi, decodat (Wine, decode_streamname)."""
    decoded = []

    for character in name:
        code = ord(character)

        if 0x3800 <= code < 0x4800:
            code -= 0x3800
            decoded.append(_mime(code & 0x3F))
            decoded.append(_mime((code >> 6) & 0x3F))
        elif 0x4800 <= code < 0x4840:
            decoded.append(_mime(code - 0x4800))
        else:
            decoded.append(character)

    return "".join(decoded)


def _read_table(ole, streams: Dict[str, List[str]], table: str) -> Optional[bytes]:
    path = streams.get(TABLE_PREFIX + table)
    return ole.openstream(path).read() if path else None


def _string_pool(ole, streams) -> Tuple[List[str], int]:
    """Șirurile, indexate de la 1, și câți octeți are o referință la șir."""
    pool = _read_table(ole, streams, "_StringPool")
    data = _read_table(ole, streams, "_StringData")

    if pool is None or data is None or len(pool) < 4 or len(pool) % 4:
        raise StructureUnreadable("msi: _StringPool sau _StringData lipsește ori e stricat")

    words = struct.unpack(f"<{len(pool) // 2}H", pool)
    reference_size = 3 if words[1] & 0x8000 else 2
    strings = [""]
    entries = len(words) // 2
    index = 1
    offset = 0

    while index < entries:
        length, references = words[2 * index], words[2 * index + 1]

        if length == 0 and references == 0:
            strings.append("")
            index += 1
            continue

        if length == 0:
            # Un șir de peste 64 KiB: lungimea stă în intrarea următoare.
            if index + 1 >= entries:
                raise StructureUnreadable("msi: șir lung fără lungime")
            length = (words[2 * index + 3] << 16) | words[2 * index + 2]
            index += 2
        else:
            index += 1

        if offset + length > len(data):
            raise StructureUnreadable("msi: _StringData e mai scurt decât _StringPool")

        strings.append(data[offset:offset + length].decode("latin-1"))
        offset += length

    return strings, reference_size


def _column_size(column_type: int, reference_size: int) -> int:
    if column_type & ~MSITYPE_NULLABLE == MSITYPE_STRING | MSITYPE_VALID:
        return 2   # coloană binară: indicele fluxului
    if column_type & MSITYPE_STRING:
        return reference_size
    return 4 if column_type & 0xFF == 4 else 2


def _columns_of(stream: bytes, sizes: Sequence[int]) -> List[List[int]]:
    """Valorile brute ale unei tabele stocate pe coloane."""
    row_size = sum(sizes)

    if row_size == 0 or len(stream) % row_size:
        raise StructureUnreadable("msi: tabela nu are un număr întreg de rânduri")

    rows = len(stream) // row_size
    columns = []
    base = 0

    for size in sizes:
        columns.append([
            int.from_bytes(stream[base + row * size:base + (row + 1) * size], "little")
            for row in range(rows)
        ])
        base += rows * size

    return columns


def _custom_action_types(ole, streams) -> List[Optional[int]]:
    """Tipul fiecărei acțiuni personalizate; None pentru un tip NULL."""
    stream = _read_table(ole, streams, "CustomAction")
    if not stream:
        return []

    strings, reference_size = _string_pool(ole, streams)

    columns_stream = _read_table(ole, streams, "_Columns")
    if columns_stream is None:
        raise StructureUnreadable("msi: lipsește _Columns")

    # _Columns: Table (șir), Number (i2), Name (șir), Type (i2).
    tables, numbers, names, types = _columns_of(
        columns_stream, (reference_size, 2, reference_size, 2)
    )

    table_ids = {index for index, value in enumerate(strings) if value == "CustomAction"}
    columns = sorted(
        (numbers[row] - 0x8000, names[row], types[row] - 0x8000)
        for row in range(len(tables))
        if tables[row] in table_ids
    )
    stored = [column for column in columns if not column[2] & MSITYPE_TEMPORARY]

    type_index = next(
        (
            index for index, (_, name, _) in enumerate(stored)
            if 0 < name < len(strings) and strings[name] == "Type"
        ),
        None,
    )
    if type_index is None:
        raise StructureUnreadable("msi: CustomAction fără coloana Type")

    sizes = [_column_size(column_type, reference_size) for _, _, column_type in stored]
    raw_types = _columns_of(stream, sizes)[type_index]
    bias = 0x8000_0000 if sizes[type_index] == 4 else 0x8000

    return [None if raw == 0 else raw - bias for raw in raw_types]


def custom_action_bitmap(types: Sequence[Optional[int]]) -> int:
    bitmap = 0

    for action_type in types:
        if action_type is None:
            bitmap |= MSI_CA_OTHER
        else:
            bitmap |= MSI_CUSTOM_ACTION_BITS.get(action_type & 0x3F, MSI_CA_OTHER)

    return bitmap


def extract(data: bytes) -> BlockResult:
    try:
        ole = open_ole(data)
    except Exception as exc:
        raise StructureUnreadable(f"olefile: {exc!r}") from exc

    try:
        try:
            paths = ole.listdir(streams=True, storages=False)
            root_streams = {
                decode_stream_name(path[0]): path for path in paths if len(path) == 1
            }
            types = _custom_action_types(ole, root_streams)
            embedded_pe = sum(
                1 for path in paths
                if pe_header_offset(ole.openstream(path).read(PE_PROBE_BYTES)) is not None
            )
        except StructureUnreadable:
            raise
        except Exception as exc:
            raise StructureUnreadable(f"olefile: {exc!r}") from exc
    finally:
        ole.close()

    block = {
        "stream_count": measures.cap(len(paths), COUNT_CAP),
        "custom_action_count": measures.cap(len(types), COUNT_CAP),
        "custom_action_types": custom_action_bitmap(types),
        "embedded_pe_count": measures.cap(embedded_pe, COUNT_CAP),
        "signature": verify_msi(data),
    }

    return BlockResult(block, 0)
