"""
Schema vectorului T1: forma pe fir, împachetarea și citirea înapoi.
==================================================================

Vectorul T1 (contracts/PROTOCOL.md §2.1) are trei părți, toate de dimensiune
fixă: antetul, partea generală și un singur bloc de familie. Modulul acesta e
singurul loc care știe cum arată octeții. Extractorii produc dicționare cu nume
de câmpuri; serverul primește dicționare cu aceleași nume. Nimeni altcineva nu
socotește offseturi.

De ce validarea e strictă la citire
-----------------------------------
La T1, vectorul e o afirmație a agentului (PROTOCOL §9). Serverul îl citește
prin decode_vector, deci orice octet în afara domeniului declarat (o entropie
peste 8 biți, un cod de semnătură necunoscut, un bit nedefinit) e respins, nu
interpretat. Un agent compromis nu trebuie să poată trimite valori pe care
extractorul cinstit nu le-ar putea produce.

De ce măsuri, nu verdicte
-------------------------
Vectorul poartă măsura (entropia maximă, numărul de importuri, cea mai lungă
linie), nu răspunsul la întrebarea indicatorului. Pragurile numerice stau în
motor, pe server: pdp/ descrie fișierul, motorul îl judecă. Listele
(API-uri, ambalatori, tokeni) stau în pdp/, pentru că vectorul n-are voie să
ducă șiruri (PROTOCOL §2.1) și deci nu le poate transporta.

Ordinea octeților e little-endian peste tot.
"""

import struct
from dataclasses import dataclass
from enum import IntEnum
from typing import Dict, Mapping, Optional, Tuple


SCHEMA_VERSION = 1

# Plafonul din PROTOCOL §2.1. Dacă un bloc nou l-ar depăși, se taie câmpuri;
# plafonul nu se mută. Testele verifică fiecare familie față de el.
MAX_VECTOR_BYTES = 128

# Entropia se transmite în miimi de bit pe octet: 0–8000. Miimile fac exact
# reprezentabile pragurile din literatură, care au cel mult trei zecimale:
# 6,677 și 7,199 (Bintropy, Lyda și Hamrock, 2007, citate dintr-o prezentare a
# lucrării) și 7,0 pe secțiuni (Mantovani et al., NDSS 2020), pragul ales pentru
# pe_entropie_sectiune. Valoarea se trunchiază, deci „≥ prag” e exact, „> prag” nu.
ENTROPY_SCALE = 1000
ENTROPY_MAX = 8 * ENTROPY_SCALE

# Proporțiile (nuli, tipăribili, histograma, non-ASCII) sunt din 255.
RATIO_SCALE = 255

# Densitatea caracterelor de evadare, în zecimi de mie: 2% = 200.
DENSITY_SCALE = 10_000


class VectorFormatError(ValueError):
    """Octeții nu formează un vector T1 valid pentru această versiune a schemei."""


class Family(IntEnum):
    """Familia de format. Codul e cel de pe fir; nu se renumerotează."""

    OTHER = 0
    PE = 1
    SCRIPT = 2
    LNK = 3
    HTML = 4
    MSI = 5
    ARCHIVE = 6


# --- Antetul -------------------------------------------------------------

# Familia recunoscută din conținut (PE, msi, lnk, arhivă) și extensia din cale
# aparțin unor liste diferite (pdp/family.py, extensie_nepotrivita).
FLAG_EXTENSION_MISMATCH = 0x01
# Structura declarată de format trece de sfârșitul fișierului (de exemplu datele
# unei secțiuni PE sau un șir din lnk).
FLAG_TRUNCATED = 0x02
# Conținutul începe cu semnătura unui format cunoscut, dar structura nu s-a putut
# citi. Blocul familiei rămâne atunci numai zerouri.
FLAG_UNREADABLE = 0x04
HEADER_FLAGS_MASK = FLAG_EXTENSION_MISMATCH | FLAG_TRUNCATED | FLAG_UNREADABLE


# --- Codurile comune -------------------------------------------------------

class Signature(IntEnum):
    """Rezultatul verificării Authenticode (pdp/signature.py). Motorul folosește
    doar VALID; restul e context pentru tabelele lucrării."""

    UNSIGNED = 0
    VALID = 1
    BAD_DIGEST = 2      # hash-ul semnat nu e al fișierului: fișier modificat
    UNTRUSTED = 3       # lanțul, certificatul sau contrasemnătura sunt respinse
    UNREADABLE = 4      # există o semnătură, dar nu se poate citi
    OTHER_ERROR = 5


class ScriptLanguage(IntEnum):
    """Limbajul scriptului, după extensie (PROTOCOL §2.1)."""

    PS1 = 1
    BAT = 2
    CMD = 3
    VBS = 4
    JS = 5
    HTA = 6
    WSF = 7
    PY = 8


class LnkTarget(IntEnum):
    NOT_FOUND = 0
    INTERPRETER = 1        # lista INTERPRETERS din pdp/lnk.py (lnk_interpretor)
    OTHER_EXECUTABLE = 2   # extensie din lista PE
    OTHER_FILE = 3


# --- Biții blocurilor --------------------------------------------------------

# PE · section_flags
PE_SECTION_WX = 0x01              # pe_sectiune_wx
PE_ENTRY_ANOMALY = 0x02           # pe_intrare_anormala
PE_PACKER_SECTION_NAME = 0x04     # pe_nume_ambalator
PE_SECTION_FLAGS_MASK = 0x07

# PE · header_violations: câte un bit pe regula „must” din specificația PE pe
# care antetul o încalcă (pe_antet_anormal = oricare)
PE_HDR_FILE_ALIGNMENT = 0x01      # FileAlignment nu e putere a lui 2 între 512 și
                                  # 65 536 (permis sub 512 doar dacă
                                  # SectionAlignment < 4096 și FA = SA)
PE_HDR_SECTION_ALIGNMENT = 0x02   # SectionAlignment < FileAlignment
PE_HDR_SIZE_OF_IMAGE = 0x04       # SizeOfImage nu e multiplu de SectionAlignment
PE_HDR_SIZE_OF_HEADERS = 0x08     # SizeOfHeaders nu e multiplu de FileAlignment
PE_HDR_SECTION_BEYOND_EOF = 0x10  # datele unei secțiuni trec de sfârșitul
                                  # fișierului (aprinde și FLAG_TRUNCATED)
PE_HEADER_VIOLATIONS_MASK = 0x1F

# PE · import_flags
PE_IMP_ALLOC = 0x01           # trioul pe_import_injectare: alocare,
PE_IMP_WRITE = 0x02           # scriere
PE_IMP_THREAD = 0x04          # și fir sau APC în alt proces
PE_IMP_ANTIDEBUG = 0x08       # pe_import_antidepanare
PE_IMP_DYNAMIC_LOAD = 0x10    # pentru pe_importuri_minime
PE_IMPORT_FLAGS_MASK = 0x1F

# html · smuggling_flags. Combinația o face motorul:
# html_contrabanda = BLOB și (MS_SAVE sau (CREATE_OBJECT_URL și DOWNLOAD_ATTRIBUTE))
HTML_BLOB = 0x01                  # Blob( : fișierul e construit în pagină
HTML_MS_SAVE = 0x02               # msSaveBlob sau msSaveOrOpenBlob: îl salvează
HTML_CREATE_OBJECT_URL = 0x04     # createObjectURL: îi face o adresă locală
HTML_DOWNLOAD_ATTRIBUTE = 0x08    # atributul download (<a … download>,
                                  # .download = … sau setAttribute("download"))
HTML_SMUGGLING_FLAGS_MASK = 0x0F

# msi · custom_action_types: bitmap-ul tipurilor de bază (tipul & 0x3F) ale
# acțiunilor personalizate, după documentația Microsoft „Custom Action Types".
# Ca să încapă în 16 biți, JScript și VBScript din aceeași sursă împart un bit
# (21 cu 22, 53 cu 54). Tipurile cerute de msi_actiune_executabila (2, 5, 6, 37,
# 38) au fiecare bitul lor, la fel celelalte tipuri care rulează un EXE (18, 34,
# 50), ca motorul să le poată adăuga fără o schemă nouă.
MSI_CUSTOM_ACTION_BITS: Mapping[int, int] = {
    1: 0x0001,    # DLL din tabela Binary
    2: 0x0002,    # EXE din tabela Binary
    5: 0x0004,    # JScript din tabela Binary
    6: 0x0008,    # VBScript din tabela Binary
    17: 0x0010,   # DLL dintr-un fișier instalat
    18: 0x0020,   # EXE dintr-un fișier instalat
    19: 0x0040,   # mesaj de eroare
    21: 0x0080,   # JScript dintr-un fișier instalat
    22: 0x0080,   # VBScript dintr-un fișier instalat
    34: 0x0100,   # EXE cu director de lucru
    35: 0x0200,   # setează un director
    37: 0x0400,   # JScript scris în tabelă
    38: 0x0800,   # VBScript scris în tabelă
    50: 0x1000,   # EXE din valoarea unei proprietăți
    51: 0x2000,   # setează o proprietate
    53: 0x4000,   # JScript din valoarea unei proprietăți
    54: 0x4000,   # VBScript din valoarea unei proprietăți
}
MSI_CA_OTHER = 0x8000   # orice alt tip de bază

# arhive · archive_flags
ARCHIVE_ENCRYPTED = 0x01          # arhiva_criptata
ARCHIVE_NESTED = 0x02             # arhiva_imbricata
ARCHIVE_JAR_MANIFEST = 0x04       # META-INF/MANIFEST.MF
ARCHIVE_JAVA_CLASS = 0x08         # intrări .class
ARCHIVE_EXECUTABLE_NAME = 0x10    # intrări cu extensie din lista PE
ARCHIVE_APPX_MANIFEST = 0x20      # AppxManifest.xml
ARCHIVE_FLAGS_MASK = 0x3F


# --- Formatul ----------------------------------------------------------------

_STRUCT_MAXIMUM = {"B": 0xFF, "H": 0xFFFF, "I": 0xFFFF_FFFF}


@dataclass(frozen=True)
class Field:
    """Un câmp de dimensiune fixă. Domeniul e fie un interval, fie o mască de biți."""

    name: str
    code: str                      # formatul struct: B, H sau I
    minimum: int = 0
    maximum: Optional[int] = None  # inclusiv; implicit tot domeniul tipului
    mask: Optional[int] = None     # pentru câmpurile de biți

    def accepts(self, value: int) -> bool:
        if not isinstance(value, int) or isinstance(value, bool):
            return False

        if self.mask is not None:
            return value & ~self.mask == 0 and value >= 0

        upper = _STRUCT_MAXIMUM[self.code] if self.maximum is None else self.maximum
        return self.minimum <= value <= upper


def _entropy(name: str) -> Field:
    return Field(name, "H", maximum=ENTROPY_MAX)


def _enum(name: str, enum_type: type[IntEnum]) -> Field:
    values = [member.value for member in enum_type]
    return Field(name, "B", minimum=min(values), maximum=max(values))


HEADER_FORMAT = "<BBB"   # versiunea, familia, steagurile

GENERAL_FIELDS: Tuple[Field, ...] = (
    _entropy("entropy"),
    Field("null_ratio", "B"),
    Field("printable_ratio", "B"),
    # Clasa k numără octeții cu nibble-ul de sus k: 0x00–0x0F, 0x10–0x1F, ...
    *(Field(f"hist_{k:x}", "B") for k in range(16)),
)

BLOCK_FIELDS: Mapping[Family, Tuple[Field, ...]] = {
    Family.OTHER: (),
    Family.PE: (
        Field("section_count", "B"),
        # Doar secțiunile de cel puțin 256 de octeți pe disc
        # (MIN_ENTROPY_SECTION_BYTES din pe.py);
        # 0 pentru toate trei când nu există niciuna.
        _entropy("section_entropy_min"),
        _entropy("section_entropy_max"),
        _entropy("section_entropy_mean"),
        Field("section_flags", "B", mask=PE_SECTION_FLAGS_MASK),
        Field("header_violations", "B", mask=PE_HEADER_VIOLATIONS_MASK),
        Field("import_flags", "B", mask=PE_IMPORT_FLAGS_MASK),
        Field("import_count", "H"),
        Field("overlay_size", "I"),
        _enum("signature", Signature),
    ),
    Family.SCRIPT: (
        _enum("language", ScriptLanguage),
        Field("download_tokens", "B"),
        Field("dynamic_exec_tokens", "B"),
        Field("encoding_tokens", "B"),
        Field("char_code_tokens", "B"),
        Field("evasion_tokens", "B"),
        Field("escape_density", "H", maximum=DENSITY_SCALE),
        Field("longest_line", "H"),
        Field("non_ascii_ratio", "B"),
    ),
    Family.LNK: (
        _enum("target_type", LnkTarget),
        Field("arguments_length", "H"),
        Field("longest_whitespace_run", "H"),
    ),
    Family.HTML: (
        Field("script_tags", "B"),
        Field("iframe_tags", "B"),
        Field("form_tags", "B"),
        Field("external_references", "B"),
        Field("smuggling_flags", "B", mask=HTML_SMUGGLING_FLAGS_MASK),
        Field("longest_base64_run", "H"),
    ),
    Family.MSI: (
        Field("stream_count", "B"),
        Field("custom_action_count", "B"),
        Field("custom_action_types", "H", mask=0xFFFF),
        Field("embedded_pe_count", "B"),
        _enum("signature", Signature),
    ),
    Family.ARCHIVE: (
        Field("entry_count", "H"),
        # Suma dimensiunilor necomprimate × 100 / suma celor comprimate.
        Field("compression_ratio", "H"),
        Field("archive_flags", "B", mask=ARCHIVE_FLAGS_MASK),
    ),
}

_GENERAL_FORMAT = "".join(field.code for field in GENERAL_FIELDS)


def _part_format(fields: Tuple[Field, ...]) -> str:
    return "".join(field.code for field in fields)


def vector_size(family: Family) -> int:
    """Dimensiunea fixă a vectorului pentru o familie, în octeți."""
    return struct.calcsize(
        HEADER_FORMAT + _GENERAL_FORMAT + _part_format(BLOCK_FIELDS[family])
    )


def zero_block(family: Family) -> Dict[str, int]:
    """Blocul unei familii cu structura necitibilă: numai zerouri."""
    return {field.name: 0 for field in BLOCK_FIELDS[family]}


@dataclass(frozen=True)
class T1Vector:
    """Vectorul citit înapoi. general și block mapează numele câmpului pe valoare."""

    version: int
    family: Family
    flags: int
    general: Mapping[str, int]
    block: Mapping[str, int]

    def has_flag(self, flag: int) -> bool:
        return bool(self.flags & flag)


def _check_part(
    fields: Tuple[Field, ...], values: Mapping[str, int], part: str,
    *, all_zero: bool = False,
) -> None:
    expected = [field.name for field in fields]

    if sorted(values) != sorted(expected):
        raise VectorFormatError(
            f"Partea {part} are câmpurile {sorted(values)}, schema cere "
            f"{sorted(expected)}."
        )

    for field in fields:
        value = values[field.name]

        if all_zero:
            if value != 0:
                raise VectorFormatError(
                    f"{part}.{field.name} = {value!r}, dar structura e marcată "
                    f"necitibilă: blocul trebuie să fie numai zerouri."
                )
        elif not field.accepts(value):
            raise VectorFormatError(
                f"{part}.{field.name} = {value!r} e în afara domeniului declarat."
            )


def encode_vector(
    family: Family,
    flags: int,
    general: Mapping[str, int],
    block: Mapping[str, int],
) -> bytes:
    """Împachetează un vector. Validează la fel de strict ca decode_vector: un
    extractor care produce o valoare în afara domeniului e o eroare de program,
    nu ceva de trimis pe fir."""
    family = Family(family)

    if flags & ~HEADER_FLAGS_MASK:
        raise VectorFormatError(f"Steaguri de antet nedefinite: {flags:#04x}.")

    block_fields = BLOCK_FIELDS[family]
    _check_part(GENERAL_FIELDS, general, "general")
    _check_part(
        block_fields, block, family.name.lower(),
        all_zero=bool(flags & FLAG_UNREADABLE),
    )

    blob = struct.pack(
        HEADER_FORMAT + _GENERAL_FORMAT + _part_format(block_fields),
        SCHEMA_VERSION,
        family,
        flags,
        *(general[field.name] for field in GENERAL_FIELDS),
        *(block[field.name] for field in block_fields),
    )

    if len(blob) > MAX_VECTOR_BYTES:
        raise VectorFormatError(
            f"Vectorul {family.name} are {len(blob)} B, peste plafonul de "
            f"{MAX_VECTOR_BYTES} B (PROTOCOL §2.1)."
        )

    return blob


def decode_vector(blob: bytes) -> T1Vector:
    """Citește un vector și îl respinge dacă nu e exact ce ar produce extractorul."""
    blob = bytes(blob)
    header_size = struct.calcsize(HEADER_FORMAT)

    if len(blob) < header_size:
        raise VectorFormatError(f"Vectorul are {len(blob)} B, mai puțin decât antetul.")

    version, family_code, flags = struct.unpack_from(HEADER_FORMAT, blob)

    if version != SCHEMA_VERSION:
        raise VectorFormatError(
            f"Versiunea schemei {version} nu e cunoscută (aceasta e {SCHEMA_VERSION})."
        )

    try:
        family = Family(family_code)
    except ValueError:
        raise VectorFormatError(f"Familia {family_code} nu e cunoscută.") from None

    if flags & ~HEADER_FLAGS_MASK:
        raise VectorFormatError(f"Steaguri de antet nedefinite: {flags:#04x}.")

    expected_size = vector_size(family)

    if len(blob) != expected_size:
        raise VectorFormatError(
            f"Un vector {family.name} are {expected_size} B; s-au primit {len(blob)}."
        )

    block_fields = BLOCK_FIELDS[family]
    values = struct.unpack_from(
        "<" + _GENERAL_FORMAT + _part_format(block_fields), blob, header_size
    )
    general = dict(zip((field.name for field in GENERAL_FIELDS), values))
    block = dict(zip((field.name for field in block_fields), values[len(GENERAL_FIELDS):]))

    _check_part(GENERAL_FIELDS, general, "general")
    _check_part(
        block_fields, block, family.name.lower(),
        all_zero=bool(flags & FLAG_UNREADABLE),
    )

    return T1Vector(
        version=version, family=family, flags=flags, general=general, block=block,
    )
