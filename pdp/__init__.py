"""
pdp: extractorul treptei T1 a protocolului de divulgare progresivă.
===================================================================

Pachet comun, identic în rădăcina lui edr-agent și a lui edr-server: un vector
calculat diferit pe cele două mașini ar da verdicte diferite pentru același
fișier. Un test din fiecare repo îl compară cu exemplarul celuilalt, ca la
contracts/.

Ce face: recunoaște familia fișierului și îl descrie într-un vector de cel mult
128 B (contracts/PROTOCOL.md §2.1): antet, parte generală, un bloc de familie.
Pe agent, vectorul pleacă la cererea serverului; pe server și pe gazdă, același
cod reface vectorul din fișierul întreg, pentru oracol și pentru T3.

Ce nu face: nu judecă. Nu are ponderi, praguri de verdict sau YARA; acelea stau
în motor, în edr-server/app/analysis/. Tot acolo, în indicators.py, e sursa
fiecărui indicator numit în comentariile de aici. Importul lui pdp nu aduce
yara: agentul nu are și nu trebuie să aibă yara-python.

Dependențe: biblioteca standard, pefile, olefile și signify (cu lista de
certificate mscerts), la versiunile fixate în requirements.txt.

API-ul
------
    extract_vector(data, extension) -> bytes    vectorul unui fișier
    decode_vector(blob) -> T1Vector             citirea înapoi, strictă
    extension_from_path(path) -> str            extensia dintr-o cale Windows
"""

from pdp.extract import extract_vector
from pdp.family import extension_from_path
from pdp.schema import (
    MAX_VECTOR_BYTES,
    SCHEMA_VERSION,
    Family,
    T1Vector,
    VectorFormatError,
    decode_vector,
    vector_size,
)

__all__ = [
    "MAX_VECTOR_BYTES",
    "SCHEMA_VERSION",
    "Family",
    "T1Vector",
    "VectorFormatError",
    "decode_vector",
    "extension_from_path",
    "extract_vector",
    "vector_size",
]
