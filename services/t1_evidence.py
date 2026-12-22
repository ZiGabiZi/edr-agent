"""
Dovada T1 pentru un fișier raportat, cerută procesului separat.
================================================================

Problema rezolvată:
    Vectorul se calculează în alt proces (services/t1_worker.py), ca un fișier
    făcut anume să nu poată bloca sau opri agentul. Aici agentul pornește acel
    proces și decide ce înseamnă felul în care s-a terminat.

Ce poate ieși:
    Unul dintre rezultatele din contracts/PROTOCOL.md §6.3 care țin de fișier,
    sau `agent_error` când calculul nu s-a terminat cu bine: termen depășit,
    memorie epuizată, proces mort sau un răspuns fără forma așteptată.

De ce se verifică răspunsul propriului proces:
    El a citit un fișier scris de altcineva. Dacă un parser a fost păcălit, ce
    vine înapoi nu mai e neapărat ce scrie în cod, iar de aici ar pleca la server.

Accesul refuzat:
    `access_denied` spune că merită reîncercat, de obicei fiindcă alt program ține
    fișierul deschis. Așteptarea e treaba apelantului, ca să poată servi alte
    cereri între timp.

Acest modul nu importă pdp/: agentul nu trebuie să încarce parserele.
"""

import base64
import json
import logging
import re
from typing import Any, NamedTuple, Optional

from services.limited_process import (
    LimitedProcessError,
    LimitedProcessStopped,
    run_limited,
)
from services.reported_events import ReportedEvent
from services.stop_signal import StopSignal


OK = "ok"
CONTENT_GONE = "content_gone"
CONTENT_CHANGED = "content_changed"
CONTENT_UNREADABLE = "content_unreadable"
AGENT_ERROR = "agent_error"

# Cât primește un calcul, ales după tools/masoara_t1.py pe un endpoint cu două
# procesoare și 2 GiB de memorie (22 decembrie 2026), cu fișiere de până la 200 MiB,
# cele mai mari pe care agentul le amprentează:
#   - memoria: un PE sau un html de 200 MiB cere 429 MiB. Pe mașină erau liberi circa
#     900, deci limita îi lasă loc și restului;
#   - timpul: un PE, un msi sau un zip de 200 MiB a durat cel mult 11 s, iar un script
#     de 20 MiB, 20 s. Un calcul blocat ține pe loc celelalte cereri, deci termenul nu
#     acoperă orice.
# Primesc agent_error scripturile de peste circa 30 MiB, un html de 200 MiB (41 s) și
# fișierele făcute anume să ceară memorie. Cel mai mare script din corpus are 5,3 MiB.
MEMORY_LIMIT_BYTES = 512 * 1024 * 1024
TIMEOUT_SECONDS = 30.0

# contracts/PROTOCOL.md §2.1; aceeași valoare ca pdp.schema.MAX_VECTOR_BYTES.
MAX_VECTOR_BYTES = 128

_VERSION_PATTERN = re.compile(r"[0-9]{1,3}\+[0-9a-f]{12}\+[0-9a-f]{12}")
_SHA256_PATTERN = re.compile(r"[0-9a-f]{64}")
_PYTHON_PATTERN = re.compile(r"[0-9A-Za-z.+]{1,32}")


class T1Evidence(NamedTuple):
    outcome: str
    vector: Optional[bytes] = None
    extractor_version: Optional[str] = None
    access_denied: bool = False


def compute_t1(
    event: ReportedEvent,
    memory_bytes: int,
    timeout_seconds: float,
    stop_event: StopSignal,
    logger: logging.Logger,
) -> T1Evidence:
    """
    Recitește fișierul și îi calculează vectorul.

    Nu ridică excepții pentru un calcul eșuat, doar LimitedProcessStopped când
    agentul se oprește: atunci nu există un rezultat de trimis.
    """
    request = {
        "file_path": event.file_path,
        "sha256": event.sha256,
        "file_size": event.file_size,
    }
    try:
        raw = run_limited(
            ["-m", "services.t1_worker"],
            json.dumps(request).encode("ascii"),
            memory_bytes,
            timeout_seconds,
            stop_event,
        )
        return _read_answer(raw, event.client_event_id, logger)
    except LimitedProcessStopped:
        raise
    except LimitedProcessError as error:
        logger.error("T1 failed for event %s: %s", event.client_event_id, error)
    except (ValueError, RecursionError) as error:
        # RecursionError: un JSON imbricat de mii de ori, tot un răspuns stricat.
        logger.error(
            "T1 process gave a malformed answer for event %s: %s",
            event.client_event_id,
            error,
        )
    return T1Evidence(AGENT_ERROR)


def _read_answer(raw: bytes, event_id: str, logger: logging.Logger) -> T1Evidence:
    """Dovada din răspunsul procesului; ValueError dacă nu are forma așteptată."""
    answer = json.loads(raw)
    if not isinstance(answer, dict):
        raise ValueError("not a JSON object")

    outcome = answer.get("outcome")
    if outcome in (CONTENT_GONE, CONTENT_CHANGED, CONTENT_UNREADABLE):
        return T1Evidence(outcome, access_denied=answer.get("access_denied") is True)
    if outcome != OK:
        raise ValueError("unknown outcome")

    version = _text(answer, "extractor_version", _VERSION_PATTERN)
    # Serverul primește doar forma scurtă. Amprentele întregi rămân în jurnalul
    # local, ca o diferență între două mașini să se poată cerceta.
    logger.info(
        "T1 computed for event %s with extractor %s (code=%s, libraries=%s, Python %s)",
        event_id,
        version,
        _text(answer, "code", _SHA256_PATTERN),
        _text(answer, "libraries", _SHA256_PATTERN),
        _text(answer, "python", _PYTHON_PATTERN),
    )
    return T1Evidence(OK, _vector(answer.get("vector")), version)


def _vector(value: Any) -> bytes:
    if not isinstance(value, str):
        raise ValueError("vector is not text")
    vector = base64.b64decode(value, validate=True)
    if not 0 < len(vector) <= MAX_VECTOR_BYTES:
        raise ValueError("vector has a wrong length")
    return vector


def _text(answer: dict, name: str, pattern: "re.Pattern[str]") -> str:
    value = answer.get(name)
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise ValueError(f"{name} is malformed")
    return value
