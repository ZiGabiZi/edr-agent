"""
Evidența fișierelor știute: ce a raportat agentul ultima dată la fiecare cale.
==============================================================================

Problema rezolvată:
    Agentul află de un fișier doar dintr-o notificare a sistemului. Ce există deja
    la pornire, ce se schimbă cât agentul e oprit și ce îi scapă se pot găsi numai
    parcurgând zona. Fără o evidență, fiecare parcurgere ar citi și ar raporta din
    nou toate fișierele.

Soluția:
    Un rând pentru fiecare cale, cu ultimul rezultat raportat și cu semnele după
    care se vede, fără a citi fișierul, dacă s-a schimbat de atunci. Un rând ocupă
    cam 250 de octeți.

Când e un fișier știut:
    Când serverul a confirmat evenimentul lui sau când evenimentul încă așteaptă în
    coadă. Unul scos din coada plină, respins sau corupt n-a ajuns la server, deci
    fișierul trebuie raportat din nou. Rândul ține numărul evenimentului din coadă
    până la confirmare. Dacă evenimentul nu mai e acolo și n-a fost confirmat,
    fișierul nu mai e știut, indiferent cum s-a pierdut evenimentul.

Cheia:
    Calea în forma din eveniment (services/path_encoding.py), cu litere mici.
    Pentru Windows, `Raport.txt` și `raport.txt` sunt același fișier, iar directorul
    supravegheat poate fi scris cu alte litere în config.json după o repornire.

Cine ține tranzacția:
    EventSpool, ca la services/reported_events.py. Rândul se scrie sau se anulează
    împreună cu evenimentul.

Limite:
    - Rândul unui fișier șters rămâne, fiindcă agentul nu raportează ștergerile.
    - Un director poate fi setat să deosebească literele mari de cele mici. Acolo,
      două nume care diferă doar prin litere împart un rând. Fișierele lor se pot
      raporta de mai multe ori, dar niciun conținut nu e trecut cu vederea.
"""

import os
import sqlite3
from typing import Any, NamedTuple, Optional


_SCHEMA = (
    # Calea e cheia. Fără WITHOUT ROWID s-ar păstra de două ori.
    """
    CREATE TABLE IF NOT EXISTS known_files (
        path_key    TEXT    PRIMARY KEY NOT NULL,
        hash_status TEXT    NOT NULL,
        sha256      TEXT,
        -- Evenimentul din coadă care duce rezultatul; NULL după confirmare.
        waiting_for INTEGER,
        file_size   INTEGER,
        modified_at INTEGER,
        changed_at  INTEGER,
        file_id     TEXT,
        usn         INTEGER
    ) WITHOUT ROWID
    """,
    """
    CREATE INDEX IF NOT EXISTS known_files_by_waiting_event
        ON known_files (waiting_for) WHERE waiting_for IS NOT NULL
    """,
)


class ChangeMarks(NamedTuple):
    """
    Ce spune Windows despre un fișier fără ca agentul să-i citească conținutul.

    O diferență nu dovedește că s-a schimbat conținutul, ci că fișierul trebuie
    recitit.
    """

    file_size: int
    modified_at: int
    changed_at: int
    # Text, fiindcă numărul poate trece de cel mai mare întreg din SQLite.
    file_id: str
    # Numărul ultimei schimbări, din jurnalul volumului. None unde nu e jurnal.
    usn: Optional[int]


class KnownFile(NamedTuple):
    """Ultimul rezultat raportat la o cale."""

    hash_status: str
    sha256: Optional[str]
    # None dacă nu s-au citit odată cu fișierul.
    marks: Optional[ChangeMarks]


def create_schema(connection: sqlite3.Connection) -> None:
    for statement in _SCHEMA:
        connection.execute(statement)


def remember(
    connection: sqlite3.Connection,
    spool_id: int,
    payload: Any,
    marks: Optional[ChangeMarks],
) -> None:
    """
    Scrie rezultatul unui eveniment tocmai pus în coadă, în locul celui vechi.

    Un eveniment fără fișier, cum e cel de pornire, nu schimbă nimic. La fel unul
    în care calea, starea sau amprenta nu sunt text: serverul îl va respinge.
    """
    if not isinstance(payload, dict):
        return
    file_path = payload.get("file_path")
    hash_status = payload.get("hash_status")
    sha256 = payload.get("sha256")
    if not isinstance(file_path, str) or not isinstance(hash_status, str):
        return
    if sha256 is not None and not isinstance(sha256, str):
        return

    connection.execute(
        "INSERT OR REPLACE INTO known_files (path_key, hash_status, sha256, "
        "waiting_for, file_size, modified_at, changed_at, file_id, usn) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            _path_key(file_path),
            hash_status,
            sha256,
            spool_id,
            *(marks if marks is not None else (None,) * len(ChangeMarks._fields)),
        ),
    )


def refresh_marks(
    connection: sqlite3.Connection, event_path: str, marks: ChangeMarks
) -> None:
    """Fișierul a fost recitit și are conținutul știut: se schimbă doar semnele."""
    connection.execute(
        "UPDATE known_files SET file_size = ?, modified_at = ?, changed_at = ?, "
        "file_id = ?, usn = ? WHERE path_key = ?",
        (*marks, _path_key(event_path)),
    )


def confirm(connection: sqlite3.Connection, spool_id: int) -> None:
    """Serverul a acceptat evenimentul, chiar dacă fusese deja scos din coada plină."""
    connection.execute(
        "UPDATE known_files SET waiting_for = NULL WHERE waiting_for = ?", (spool_id,)
    )


def find(connection: sqlite3.Connection, event_path: str) -> Optional[KnownFile]:
    """
    Fișierul de la o cale, dată în forma din eveniment; None dacă nu e știut.

    Coada nu refolosește numerele (AUTOINCREMENT), deci un eveniment pierdut nu
    poate părea din nou în așteptare.
    """
    row = connection.execute(
        "SELECT hash_status, sha256, file_size, modified_at, changed_at, file_id, usn "
        "FROM known_files WHERE path_key = ? AND (waiting_for IS NULL "
        "OR EXISTS (SELECT 1 FROM event_spool WHERE id = waiting_for))",
        (_path_key(event_path),),
    ).fetchone()
    if row is None:
        return None

    hash_status, sha256, *marks = row
    return KnownFile(
        hash_status, sha256, ChangeMarks(*marks) if marks[0] is not None else None
    )


def _path_key(event_path: str) -> str:
    return os.path.normcase(event_path)
