"""
A doua citire a unui fișier raportat și vectorul lui T1, în procesul separat.
==============================================================================

Se pornește doar de services/t1_evidence.py, cu `python -m services.t1_worker`:
cererea vine pe stdin, răspunsul pleacă pe stdout, amândouă JSON.

Problema rezolvată:
    Între raportare și cerere pot trece zile. Vectorul trebuie să descrie exact
    conținutul cerut, nu ce se află acum la calea lui. De aceea fișierul se
    citește o singură dată, iar amprenta și vectorul ies din aceiași octeți.

Ordinea (contracts/PROTOCOL.md §6.3):
    1. ce e la cale: nimic, sau altceva decât un fișier obișnuit, înseamnă
       `content_gone`; altă mărime decât cea raportată, `content_changed`, fără
       citire;
    2. aceleași verificări pe fișierul deschis, fiindcă cel de la cale putea fi
       înlocuit între timp;
    3. cel mult mărimea raportată plus un octet: atât ajunge ca să se vadă că
       fișierul a crescut, fără să se citească tot ce s-a adăugat;
    4. amprenta, apoi versiunea extractorului și vectorul.

Ce nu se prinde aici:
    O cale care nu se poate decoda, memoria epuizată sau o versiune care nu se
    poate calcula opresc procesul cu o eroare. Agentul o vede și răspunde
    `agent_error`: sunt problemele lui, nu ale fișierului.

De ce se urmărește memoria:
    Extractorul ia orice eroare a bibliotecilor de citire drept structură
    necitibilă. Pentru un fișier stricat e corect. Dar și lipsa de memorie ajunge
    acolo, iar un fișier bun ar primi un vector greșit, cu rezultatul `ok`.
    Python anunță fiecare excepție ridicată, chiar dacă cineva o prinde, deci se
    vede de aici dacă a lipsit memoria. În pdp/ nu se poate repara fără o versiune
    nouă a motorului: codul lui intră în amprenta acestuia.
"""

import base64
import hashlib
import json
import os
import platform
import stat
import sys
from contextlib import contextmanager
from types import CodeType
from typing import Any, Dict, Iterator

from pdp import extension_from_path, extract_vector
from services.extractor_version import extractor_version
from services.path_encoding import decode_path
from services.t1_evidence import (
    CONTENT_CHANGED,
    CONTENT_GONE,
    CONTENT_UNREADABLE,
    OK,
)


# Un loc liber pentru unelte: 0, 1, 2 și 5 sunt rezervate pentru debugger, coverage,
# profiler și optimizator (https://docs.python.org/3/library/sys.monitoring.html).
_MONITORING_TOOL = 4


class _NotServed(Exception):
    """Fișierul nu mai poate da dovada cerută."""

    def __init__(self, outcome: str, access_denied: bool = False):
        super().__init__(outcome)
        self.outcome = outcome
        self.access_denied = access_denied


def compute(encoded_path: str, sha256: str, file_size: int) -> Dict[str, Any]:
    """Răspunsul pentru un fișier raportat, gata de scris ca JSON."""
    path = decode_path(encoded_path)
    try:
        content = _read(path, file_size)
        if len(content) != file_size or hashlib.sha256(content).hexdigest() != sha256:
            raise _NotServed(CONTENT_CHANGED)
    except _NotServed as problem:
        return {"outcome": problem.outcome, "access_denied": problem.access_denied}

    with _no_hidden_memory_error():
        version = extractor_version()
        # Extensia se ia din forma codată, singura pe care o are și serverul. Când
        # își reface vectorul din fișierul întreg, trebuie să obțină același rezultat.
        vector = extract_vector(content, extension_from_path(encoded_path))
    return {
        "outcome": OK,
        "vector": base64.b64encode(vector).decode("ascii"),
        "extractor_version": str(version),
        "code": version.code,
        "libraries": version.libraries,
        "python": platform.python_version(),
    }


@contextmanager
def _no_hidden_memory_error() -> Iterator[None]:
    """Ridică MemoryError la ieșire dacă a apărut una înăuntru, chiar prinsă."""
    seen = False

    def on_raise(code: CodeType, offset: int, error: BaseException) -> None:
        nonlocal seen
        if isinstance(error, MemoryError):
            seen = True

    monitoring = sys.monitoring
    monitoring.use_tool_id(_MONITORING_TOOL, "t1_worker")
    try:
        monitoring.register_callback(
            _MONITORING_TOOL, monitoring.events.RAISE, on_raise
        )
        monitoring.set_events(_MONITORING_TOOL, monitoring.events.RAISE)
        yield
    finally:
        # Scoate și evenimentele, și funcția.
        monitoring.free_tool_id(_MONITORING_TOOL)
    if seen:
        raise MemoryError("ran out of memory while reading the structure")


def _read(path: str, file_size: int) -> bytes:
    try:
        _check(os.stat(path), file_size)
        with open(path, "rb") as file:
            _check(os.fstat(file.fileno()), file_size)
            return file.read(file_size + 1)
    except (FileNotFoundError, NotADirectoryError) as error:
        raise _NotServed(CONTENT_GONE) from error
    except PermissionError as error:
        # Aici intră și fișierul ținut deschis de alt program.
        raise _NotServed(CONTENT_UNREADABLE, access_denied=True) from error
    except OSError as error:
        raise _NotServed(CONTENT_UNREADABLE) from error


def _check(status: os.stat_result, file_size: int) -> None:
    if not stat.S_ISREG(status.st_mode):
        raise _NotServed(CONTENT_GONE)
    if status.st_size != file_size:
        raise _NotServed(CONTENT_CHANGED)


def main() -> None:
    request = json.loads(sys.stdin.buffer.read())
    answer = compute(request["file_path"], request["sha256"], request["file_size"])
    sys.stdout.buffer.write(json.dumps(answer).encode("ascii"))


if __name__ == "__main__":
    main()
