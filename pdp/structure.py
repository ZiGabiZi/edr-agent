"""
Ce întoarce un extractor de familie și cum spune că nu poate citi structura.
"""

from typing import Dict, NamedTuple


class StructureUnreadable(Exception):
    """Fișierul are semnătura familiei, dar structura nu se poate citi.

    extract.py o transformă în FLAG_UNREADABLE, cu blocul numai zerouri. Nu
    pleacă niciodată din pdp/: un fișier stricat e o descriere, nu o eroare.
    """


class BlockResult(NamedTuple):
    block: Dict[str, int]   # câmpurile blocului, cu numele din schema.BLOCK_FIELDS
    header_flags: int       # steaguri de antet descoperite de extractor (FLAG_TRUNCATED)
