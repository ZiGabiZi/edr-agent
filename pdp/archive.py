"""
Blocul arhivelor zip (și jar, msix, docx …): intrările și steagurile lor (4.6 A).
================================================================================

Se citește doar directorul central, prin zipfile; nicio intrare nu se
decomprimă. Fiecare steag vine din antetul intrării sau din numele ei.

- arhiva_criptata: o intrare are bitul 0 din „general purpose bit flag"
  (APPNOTE §4.4.4).
- arhiva_imbricata: numele unei intrări se termină într-o extensie de arhivă sau
  de imagine de disc. Fără jar: arhivele Java mari conțin legitim alte jar.
- Restul e context (PROTOCOL §2.1): manifestul Java, clasele, un executabil după
  nume (lista PE), manifestul Appx, numărul de intrări, raportul de compresie.
"""

import io
import zipfile
from typing import Dict

from pdp import measures
from pdp.family import PE_EXTENSIONS
from pdp.schema import (
    ARCHIVE_APPX_MANIFEST,
    ARCHIVE_ENCRYPTED,
    ARCHIVE_EXECUTABLE_NAME,
    ARCHIVE_JAR_MANIFEST,
    ARCHIVE_JAVA_CLASS,
    ARCHIVE_NESTED,
)
from pdp.structure import BlockResult, StructureUnreadable


NESTED_ARCHIVE_EXTENSIONS = frozenset(
    "zip rar 7z cab iso img vhd vhdx tar gz tgz bz2 xz".split()
)

ENCRYPTED_BIT = 0x0001


def _extension(name: str) -> str:
    base = name.rsplit("/", 1)[-1]
    return base.rsplit(".", 1)[-1].lower() if "." in base else ""


def archive_flags(infos) -> int:
    flags = 0

    for info in infos:
        name = info.filename
        lowered = name.lower()

        if info.flag_bits & ENCRYPTED_BIT:
            flags |= ARCHIVE_ENCRYPTED

        if name.endswith("/"):
            continue

        extension = _extension(name)

        if extension in NESTED_ARCHIVE_EXTENSIONS:
            flags |= ARCHIVE_NESTED
        if extension == "class":
            flags |= ARCHIVE_JAVA_CLASS
        if extension in PE_EXTENSIONS:
            flags |= ARCHIVE_EXECUTABLE_NAME
        if lowered == "meta-inf/manifest.mf":
            flags |= ARCHIVE_JAR_MANIFEST
        if lowered == "appxmanifest.xml":
            flags |= ARCHIVE_APPX_MANIFEST

    return flags


def extract(data: bytes) -> BlockResult:
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            infos = archive.infolist()
    except Exception as exc:
        raise StructureUnreadable(f"zipfile: {exc!r}") from exc

    uncompressed = sum(info.file_size for info in infos)
    compressed = sum(info.compress_size for info in infos)

    block: Dict[str, int] = {
        "entry_count": measures.cap(len(infos), 0xFFFF),
        "compression_ratio": measures.cap(
            (uncompressed * 100) // compressed if compressed else 0, 0xFFFF
        ),
        "archive_flags": archive_flags(infos),
    }

    return BlockResult(block, 0)
