"""
Calculul vectorului T1: familia, partea generală, blocul familiei.
==================================================================

Aceeași funcție rulează pe agent (la cererea T1), pe server (la T3, când își
reface singur vectorul din fișierul primit) și pe gazdă (oracolul și testul de
putere offline). De aceea primește conținutul și extensia, nu o cale: calea nu
pleacă niciodată de pe agent, iar serverul are doar extensia, din T0.
"""

from typing import Optional

from pdp import archive, html, lnk, measures, msi, pe, script
from pdp.family import extension_mismatch, normalize_extension, recognize
from pdp.schema import (
    FLAG_EXTENSION_MISMATCH,
    FLAG_UNREADABLE,
    Family,
    encode_vector,
    zero_block,
)
from pdp.structure import StructureUnreadable


def extract_vector(data: bytes, extension: Optional[str] = None) -> bytes:
    """Vectorul T1 al unui fișier, gata de trimis.

    data e tot conținutul fișierului; extension e extensia din cale, cu sau fără
    punct (pdp.extension_from_path o scoate dintr-o cale Windows). Un fișier
    stricat nu ridică excepții: structura necitibilă devine un steag în antet.
    """
    data = bytes(data)
    extension = normalize_extension(extension)
    family, unreadable = recognize(data, extension)

    flags = FLAG_UNREADABLE if unreadable else 0
    if extension_mismatch(family, extension):
        flags |= FLAG_EXTENSION_MISMATCH

    histogram = None
    block = {}

    try:
        if family is Family.PE:
            result, histogram = pe.extract(data)
        elif family is Family.SCRIPT:
            result = script.extract(data, extension)
        elif family is Family.LNK:
            result = lnk.extract(data)
        elif family is Family.HTML:
            result = html.extract(data)
        elif family is Family.MSI:
            result = msi.extract(data)
        elif family is Family.ARCHIVE:
            result = archive.extract(data)
        else:
            result = None

        if result is not None:
            block = result.block
            flags |= result.header_flags
    except StructureUnreadable:
        flags |= FLAG_UNREADABLE
        block = zero_block(family)

    if histogram is None:
        histogram = measures.byte_histogram(data)

    return encode_vector(family, flags, measures.general_part(histogram), block)
