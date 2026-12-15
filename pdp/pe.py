"""
Blocul PE: secțiunile, antetul, importurile, overlay-ul și semnătura.
=====================================================================

Fiecare câmp servește unul dintre indicatorii PE din motor
(edr-server/app/analysis/indicators.py) sau e context declarat (overlay-ul,
entropiile minimă și medie).

Ce citește pefile și ce citim noi
---------------------------------
pefile citește antetele, tabela de secțiuni și tabela de importuri, într-un
singur loc (_read_pe), care întoarce numere simple. Restul modulului nu mai
atinge pefile. Două consecințe:

- orice excepție a lui pefile înseamnă structură necitibilă: cu aceeași versiune
  a bibliotecii, același fișier dă aceeași excepție pe agent și pe server;
- o eroare în codul nostru rămâne o eroare, nu se ascunde în același except.

Valorile se iau brute, din antet. pefile ajustează PointerToRawData cum face
încărcătorul Windows, dar regulile verificate aici sunt scrise în specificația
PE pentru câmpurile așa cum stau în fișier.

Importurile: doar tabela obișnuită (IMAGE_DIRECTORY_ENTRY_IMPORT), fără cele
întârziate (delay-load), atât pentru număr, cât și pentru liste. Importurile
prin ordinal intră în număr, dar nu se pot potrivi cu nicio listă.
"""

from typing import Any, Dict, List, NamedTuple, Optional, Tuple

import pefile

from pdp import measures
from pdp.schema import (
    FLAG_TRUNCATED,
    PE_ENTRY_ANOMALY,
    PE_HDR_FILE_ALIGNMENT,
    PE_HDR_SECTION_ALIGNMENT,
    PE_HDR_SECTION_BEYOND_EOF,
    PE_HDR_SIZE_OF_HEADERS,
    PE_HDR_SIZE_OF_IMAGE,
    PE_IMP_ALLOC,
    PE_IMP_ANTIDEBUG,
    PE_IMP_DYNAMIC_LOAD,
    PE_IMP_THREAD,
    PE_IMP_WRITE,
    PE_PACKER_SECTION_NAME,
    PE_SECTION_WX,
)
from pdp.signature import verify_pe
from pdp.structure import BlockResult, StructureUnreadable


IMAGE_SCN_CNT_CODE = 0x00000020
IMAGE_SCN_MEM_EXECUTE = 0x20000000
IMAGE_SCN_MEM_WRITE = 0x80000000

IMAGE_DIRECTORY_ENTRY_SECURITY = 4

# pe_entropie_sectiune: entropia se ia doar pe secțiunile cu cel puțin atâția
# octeți pe disc. Sub 256 B, entropia e plafonată de log2 n și instabilă; chiar
# 256 B de date aleatoare dau în medie doar ~7,17 biți/octet. 256 B e mărimea
# blocului la Wojnowicz et al. (arXiv 1607.04950); pragul minim e o judecată,
# declarată ca limită. Pragul de entropie însuși (section_entropy_max ≥ 7000)
# stă în motor și e ales în edr-server, measurements/calibrare-entropie-rezultate.md.
MIN_ENTROPY_SECTION_BYTES = 256

# Pagina de 4 KiB a arhitecturilor x86, x64 și ARM64. Sub ea, specificația cere
# FileAlignment = SectionAlignment, deci un FileAlignment sub 512 e permis.
PAGE_SIZE = 4096

# pe_nume_ambalator: nume din lista de secțiuni PE a lui Hexacorn (hexacorn.com).
PACKER_SECTION_NAMES = frozenset(
    name.lower()
    for name in (
        "UPX0 UPX1 UPX2 .aspack .adata .MPRESS1 .MPRESS2 .petite .vmp0 .vmp1 "
        ".vmp2 .themida .winlice .nsp0 .nsp1 .nsp2 PEC2 .packed .RLPack "
        ".enigma1 .enigma2"
    ).split()
)

# pe_import_injectare: câte una din fiecare categorie, după paginile ATT&CK
# T1055 (VirtualAllocExNuma, la Bazar), T1055.001 și .002 (alocare, scriere,
# fir la distanță), T1055.003 și .012 (SetThreadContext: firul deturnat continuă
# din codul injectat) și T1055.004 (APC). Variantele Zw* se socotesc ca Nt*.
# Comparațiile ignoră majusculele. ResumeThread lipsește intenționat: o importă
# orice program care pornește alt proces suspendat.
INJECTION_ALLOC = frozenset({
    "virtualallocex", "virtualallocexnuma",
    "ntallocatevirtualmemory", "zwallocatevirtualmemory",
})
INJECTION_WRITE = frozenset({
    "writeprocessmemory", "ntwritevirtualmemory", "zwwritevirtualmemory",
})
INJECTION_THREAD = frozenset({
    "createremotethread", "createremotethreadex", "ntcreatethreadex",
    "zwcreatethreadex", "rtlcreateuserthread", "queueuserapc",
    "ntqueueapcthread", "zwqueueapcthread",
    "setthreadcontext", "wow64setthreadcontext",
})

# pe_import_antidepanare (ATT&CK T1622). Fără IsDebuggerPresent, importat de
# biblioteca C a Microsoft în programe obișnuite, și fără OutputDebugString*.
ANTIDEBUG = frozenset({
    "checkremotedebuggerpresent", "ntqueryinformationprocess",
    "zwqueryinformationprocess", "ntsetinformationthread",
    "zwsetinformationthread",
})

# pe_importuri_minime: încărcarea dinamică. LoadLibrary* acoperă A, W, ExA, ExW.
DYNAMIC_LOAD_PREFIX = "loadlibrary"
DYNAMIC_LOAD = frozenset({
    "getprocaddress", "ldrloaddll", "ldrgetprocedureaddress",
})


class Section(NamedTuple):
    name: str                 # fără NUL-urile de la final, cu litere mici
    characteristics: int
    virtual_address: int
    virtual_size: int
    raw_pointer: int
    raw_size: int


class PeHeaders(NamedTuple):
    """Tot ce folosește blocul PE, citit o dată din pefile, ca numere simple."""

    entry_point: int
    file_alignment: int
    section_alignment: int
    size_of_image: int
    size_of_headers: int
    security_offset: int      # tabela de certificate: offset în fișier
    security_size: int
    sections: Tuple[Section, ...]
    import_count: int
    import_names: Tuple[str, ...]


def _read_pe(data: bytes) -> PeHeaders:
    try:
        pe = pefile.PE(data=data, fast_load=True)
        pe.parse_data_directories(
            directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]]
        )

        # pefile creează câmpurile structurilor la rulare, după formatul lor
        # (SizeOfImage, Name …), deci verificatorul de tipuri nu le cunoaște:
        # structurile se tratează ca Any.
        optional: Any = pe.OPTIONAL_HEADER
        if optional is None:
            raise StructureUnreadable("pefile: fișierul nu are antet opțional")
        pe_sections: List[Any] = list(pe.sections)

        sections = tuple(
            Section(
                name=section.Name.rstrip(b"\x00").decode("latin-1").lower(),
                characteristics=section.Characteristics,
                virtual_address=section.VirtualAddress,
                virtual_size=section.Misc_VirtualSize,
                raw_pointer=section.PointerToRawData,
                raw_size=section.SizeOfRawData,
            )
            for section in pe_sections
        )

        import_count = 0
        import_names = []
        for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", ()):
            for symbol in entry.imports:
                import_count += 1
                if symbol.name:
                    import_names.append(symbol.name.decode("latin-1").lower())

        directories = optional.DATA_DIRECTORY
        security = (
            directories[IMAGE_DIRECTORY_ENTRY_SECURITY]
            if len(directories) > IMAGE_DIRECTORY_ENTRY_SECURITY else None
        )

        return PeHeaders(
            entry_point=optional.AddressOfEntryPoint,
            file_alignment=optional.FileAlignment,
            section_alignment=optional.SectionAlignment,
            size_of_image=optional.SizeOfImage,
            size_of_headers=optional.SizeOfHeaders,
            security_offset=security.VirtualAddress if security else 0,
            security_size=security.Size if security else 0,
            sections=sections,
            import_count=import_count,
            import_names=tuple(import_names),
        )
    except StructureUnreadable:
        raise
    except Exception as exc:
        raise StructureUnreadable(f"pefile: {exc!r}") from exc


def _is_power_of_two(value: int) -> bool:
    return value > 0 and value & (value - 1) == 0


def header_violations(headers: PeHeaders, file_size: int) -> int:
    """pe_antet_anormal: câte un bit pe regulă din specificația PE (Microsoft)."""
    file_alignment = headers.file_alignment
    section_alignment = headers.section_alignment
    violations = 0

    # „The value should be a power of 2 between 512 and 64 K, inclusive. ... If
    # the SectionAlignment is less than the architecture's page size, then
    # FileAlignment must match SectionAlignment." Excepția nu aprinde bitul.
    usual = _is_power_of_two(file_alignment) and 512 <= file_alignment <= 65536
    small_page_exception = (
        _is_power_of_two(file_alignment)
        and section_alignment < PAGE_SIZE
        and file_alignment == section_alignment
    )
    if not (usual or small_page_exception):
        violations |= PE_HDR_FILE_ALIGNMENT

    if section_alignment < file_alignment:
        violations |= PE_HDR_SECTION_ALIGNMENT

    if section_alignment == 0 or headers.size_of_image % section_alignment:
        violations |= PE_HDR_SIZE_OF_IMAGE

    if file_alignment == 0 or headers.size_of_headers % file_alignment:
        violations |= PE_HDR_SIZE_OF_HEADERS

    if any(
        section.raw_size and section.raw_pointer + section.raw_size > file_size
        for section in headers.sections
    ):
        violations |= PE_HDR_SECTION_BEYOND_EOF

    return violations


def _contains(section: Section, rva: int) -> bool:
    size = section.virtual_size or section.raw_size
    return section.virtual_address <= rva < section.virtual_address + size


def section_flags(headers: PeHeaders) -> int:
    sections = headers.sections
    flags = 0

    if any(
        section.characteristics & IMAGE_SCN_MEM_WRITE
        and section.characteristics & IMAGE_SCN_MEM_EXECUTE
        for section in sections
    ):
        flags |= PE_SECTION_WX

    # pe_intrare_anormala: punctul de intrare ≠ 0 și nu cade în prima secțiune
    # cu MEM_EXECUTE sau CNT_CODE. Acoperă și punctul de intrare din afara
    # oricărei secțiuni, și lipsa unei secțiuni de cod.
    first_code: Optional[Section] = next(
        (
            section for section in sections
            if section.characteristics & (IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_CNT_CODE)
        ),
        None,
    )
    if headers.entry_point and (
        first_code is None or not _contains(first_code, headers.entry_point)
    ):
        flags |= PE_ENTRY_ANOMALY

    if any(section.name in PACKER_SECTION_NAMES for section in sections):
        flags |= PE_PACKER_SECTION_NAME

    return flags


def import_flags(import_names: Tuple[str, ...]) -> int:
    present = set(import_names)
    flags = 0

    if present & INJECTION_ALLOC:
        flags |= PE_IMP_ALLOC
    if present & INJECTION_WRITE:
        flags |= PE_IMP_WRITE
    if present & INJECTION_THREAD:
        flags |= PE_IMP_THREAD
    if present & ANTIDEBUG:
        flags |= PE_IMP_ANTIDEBUG
    if present & DYNAMIC_LOAD or any(name.startswith(DYNAMIC_LOAD_PREFIX) for name in present):
        flags |= PE_IMP_DYNAMIC_LOAD

    return flags


def overlay_size(headers: PeHeaders, file_size: int) -> int:
    """Octeții de după sfârșitul celei mai îndepărtate secțiuni de pe disc, fără
    tabela de certificate Authenticode, care stă tot acolo: altfel orice fișier
    semnat ar avea „overlay"."""
    end = headers.size_of_headers

    for section in headers.sections:
        if section.raw_size:
            end = max(end, section.raw_pointer + section.raw_size)

    overlay = max(0, file_size - end)

    if (
        headers.security_size
        and headers.security_offset >= end
        and headers.security_offset + headers.security_size <= file_size
    ):
        overlay -= headers.security_size

    return max(0, overlay)


def _section_ranges(headers: PeHeaders, file_size: int) -> List[Tuple[int, int]]:
    """Intervalele [început, sfârșit) ale secțiunilor pe disc, tăiate la fișier."""
    return [
        (
            min(section.raw_pointer, file_size),
            min(section.raw_pointer + section.raw_size, file_size),
        )
        for section in headers.sections
    ]


def _whole_file_histogram(
    data: bytes, ranges: List[Tuple[int, int]], histograms: List[List[int]],
) -> List[int]:
    """Histograma fișierului compusă din cele ale secțiunilor și ale golurilor
    dintre ele, când secțiunile nu se suprapun. Pe un PE mare economisește o
    trecere întreagă prin fișier; rezultatul e identic cu cel direct."""
    present = [
        (span, histogram) for span, histogram in zip(ranges, histograms)
        if span[1] > span[0]
    ]

    if not measures.disjoint_ranges(span for span, _ in present):
        return measures.byte_histogram(data)

    parts = [histogram for _, histogram in present]
    cursor = 0

    for start, end in sorted(span for span, _ in present):
        if start > cursor:
            parts.append(measures.byte_histogram(data[cursor:start]))
        cursor = max(cursor, end)

    parts.append(measures.byte_histogram(data[cursor:]))

    return measures.add_histograms(parts)


def extract(data: bytes) -> Tuple[BlockResult, List[int]]:
    """Blocul PE și histograma întregului fișier, pentru partea generală."""
    headers = _read_pe(data)
    file_size = len(data)

    ranges = _section_ranges(headers, file_size)
    histograms = [measures.byte_histogram(data[start:end]) for start, end in ranges]
    entropies = [
        measures.entropy_millibits(histogram)
        for (start, end), histogram in zip(ranges, histograms)
        if end - start >= MIN_ENTROPY_SECTION_BYTES
    ]

    violations = header_violations(headers, file_size)

    block: Dict[str, int] = {
        "section_count": measures.cap(len(headers.sections), 0xFF),
        "section_entropy_min": min(entropies) if entropies else 0,
        "section_entropy_max": max(entropies) if entropies else 0,
        "section_entropy_mean": sum(entropies) // len(entropies) if entropies else 0,
        "section_flags": section_flags(headers),
        "header_violations": violations,
        "import_flags": import_flags(headers.import_names),
        "import_count": measures.cap(headers.import_count, 0xFFFF),
        "overlay_size": measures.cap(overlay_size(headers, file_size), 0xFFFF_FFFF),
        "signature": verify_pe(data),
    }

    header_flags = FLAG_TRUNCATED if violations & PE_HDR_SECTION_BEYOND_EOF else 0

    return (
        BlockResult(block, header_flags),
        _whole_file_histogram(data, ranges, histograms),
    )
