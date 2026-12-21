"""
Tabela fișierelor raportate: ce poate cere serverul înapoi de la agent.
========================================================================

Problema rezolvată:
    Serverul poate cere mai multe dovezi despre un fișier numai prin
    `client_event_id` și amprentă; calea nu apare niciodată în cerere
    (contracts/PROTOCOL.md §6.2). Coada nu îl poate ajuta pe agent să
    găsească fișierul, fiindcă șterge evenimentul imediat ce e confirmat.

Soluția:
    Un rând pentru fiecare eveniment cu amprentă, în aceeași bază cu coada.
    Rândul rămâne după ce evenimentul a plecat și spune ce s-a ales de el:

        pending    e în coadă, fără răspuns definitiv
        accepted   serverul a răspuns cu 2xx
        rejected   serverul l-a respins definitiv
        abandoned  agentul a renunțat la el (coada plină, mesaj corupt)

    `dispatch_started_at` se scrie înaintea primei trimiteri. Fără el, un
    eveniment primit de server, dar cu confirmarea pierdută, ar arăta la fel ca
    unul care n-a plecat niciodată. Marcajul nu dovedește că serverul a primit
    ceva, ci doar că trimiterea a început.

Ce poate cere serverul:
    Evenimentele `accepted`, plus cele `pending` și `abandoned` care au marcajul.
    Cererea trebuie să numească exact perechea `client_event_id` și amprentă.
    Orice altceva se refuză, deci și o stare necunoscută.

Cât ține agentul minte:
    Cel mult 7 zile de la starea finală. Un rând `pending` nu expiră, fiindcă
    evenimentul lui încă urmează să plece. Rândurile expirate se șterg la
    pornire și la adăugări, dar regula nu depinde de ștergere: pe o mașină
    liniștită, un rând expirat poate rămâne pe disc, însă nu se mai poate cere.

Cine ține tranzacția:
    EventSpool. Metodele de aici primesc conexiunea, nu fac commit și cer ca
    lacătul cozii să fie deținut. Așa, evenimentul și rândul lui se scriu sau
    se anulează împreună.

Limite:
    - Numărul de rânduri nu are încă plafon: în 7 zile, tabela crește cu fiecare
      fișier raportat.
    - Vechimea se măsoară cu ceasul mașinii, fiindcă trebuie să țină și peste o
      repornire. Un ceas dat înainte expiră rândurile mai devreme, iar unul dat
      înapoi le ține mai mult.
"""

import json
import logging
import re
import sqlite3
from typing import Any, NamedTuple, Optional


PENDING = "pending"
ACCEPTED = "accepted"
REJECTED = "rejected"
ABANDONED = "abandoned"

RETENTION_SECONDS = 7 * 24 * 60 * 60

# Câte rânduri expirate se șterg cel mult la o adăugare. După o pauză lungă pot
# expira toate odată, iar ștergerea lor într-o singură tranzacție ar ține
# lacătul cozii cât timp firul de amprentare așteaptă să scrie.
_EXPIRED_ROWS_PER_WRITE = 100

# Cel mai mare întreg pe care îl ține SQLite. Peste el, sqlite3 ridică
# OverflowError, care nu e o sqlite3.Error și ar scăpa de rollback.
_MAX_SQLITE_INTEGER = 2**63 - 1

_SHA256_PATTERN = re.compile(r"[0-9a-f]{64}")

_SCHEMA = (
    f"""
    CREATE TABLE IF NOT EXISTS reported_events (
        client_event_id     TEXT    PRIMARY KEY NOT NULL,
        spool_id            INTEGER NOT NULL,
        file_path           TEXT    NOT NULL,
        sha256              TEXT    NOT NULL,
        file_size           INTEGER NOT NULL,
        state               TEXT    NOT NULL
            CHECK (state IN ('{PENDING}', '{ACCEPTED}', '{REJECTED}', '{ABANDONED}')),
        state_changed_at    REAL    NOT NULL,
        -- Momentul primei trimiteri; NULL cât timp nu a început.
        dispatch_started_at REAL
    )
    """,
    """
    CREATE UNIQUE INDEX IF NOT EXISTS reported_events_by_spool_id
        ON reported_events (spool_id)
    """,
    # Doar rândurile care pot expira, în ordinea în care expiră.
    f"""
    CREATE INDEX IF NOT EXISTS reported_events_by_age
        ON reported_events (state_changed_at) WHERE state != '{PENDING}'
    """,
)


class ReportedEvent(NamedTuple):
    """Ce îi trebuie agentului ca să recitească un fișier raportat."""

    client_event_id: str
    file_path: str
    sha256: str
    file_size: int


def reported_event_from_payload(payload: Any) -> Optional[ReportedEvent]:
    """
    Rândul pentru un eveniment, sau None dacă evenimentul nu poate avea unul.

    ValueError înseamnă un eveniment cu amprentă din care lipsește altceva.
    build_file_event_payload() nu produce așa ceva, dar coada primește orice
    dicționar, iar un rând greșit ar trimite agentul la alt fișier.
    """
    if not isinstance(payload, dict) or payload.get("sha256") is None:
        return None

    client_event_id = payload.get("client_event_id")
    file_path = payload.get("file_path")
    sha256 = payload["sha256"]
    file_size = payload.get("file_size")

    if not isinstance(client_event_id, str) or not client_event_id:
        raise ValueError("client_event_id is missing or not a string")
    if not isinstance(file_path, str) or not file_path:
        raise ValueError("file_path is missing or not a string")
    if not isinstance(sha256, str) or not _SHA256_PATTERN.fullmatch(sha256):
        raise ValueError("sha256 is not 64 lowercase hex digits")
    # bool e subclasă de int, deci True ar trece drept mărimea 1.
    if isinstance(file_size, bool) or not isinstance(file_size, int):
        raise ValueError("file_size is missing or not an integer")
    if not 0 <= file_size <= _MAX_SQLITE_INTEGER:
        raise ValueError("file_size is out of range")

    # Windows permite în nume jumătăți de pereche UTF-16, pe care SQLite nu le
    # poate scrie. UnicodeEncodeError e un ValueError, deci iese pe aceeași cale.
    client_event_id.encode("utf-8")
    file_path.encode("utf-8")

    return ReportedEvent(client_event_id, file_path, sha256, file_size)


class ReportedEvents:
    """Operațiile pe tabelă. Tranzacția și lacătul sunt ale apelantului."""

    def __init__(self, logger: logging.Logger):
        self.logger = logger

    def create_schema(self, connection: sqlite3.Connection) -> None:
        for statement in _SCHEMA:
            connection.execute(statement)

    def remove_expired(
        self,
        connection: sqlite3.Connection,
        now: float,
        limit: int = _EXPIRED_ROWS_PER_WRITE,
    ) -> None:
        """Șterge cele mai vechi rânduri expirate; o limită negativă le ia pe toate."""
        connection.execute(
            "DELETE FROM reported_events WHERE rowid IN ("
            f"SELECT rowid FROM reported_events WHERE state != '{PENDING}' "
            "AND state_changed_at < ? ORDER BY state_changed_at LIMIT ?)",
            (now - RETENTION_SECONDS, limit),
        )

    def add_missing(self, connection: sqlite3.Connection, now: float) -> None:
        """
        Face rânduri pentru evenimentele din coadă care nu au.

        Apar când agentul e actualizat cu evenimente încă netrimise. Rândurile
        existente își păstrează starea.
        """
        waiting = connection.execute(
            "SELECT id, payload FROM event_spool "
            "WHERE id NOT IN (SELECT spool_id FROM reported_events) ORDER BY id"
        ).fetchall()

        for spool_id, serialized_payload in waiting:
            try:
                payload = json.loads(serialized_payload)
            except ValueError:
                # peek_batch() îl elimină și scrie în jurnal.
                continue
            self.add(connection, spool_id, payload, now)

        # `attempts` crește doar după o trimitere eșuată, deci evenimentul a
        # plecat cel puțin o dată. Momentul exact nu s-a păstrat; se scrie cel
        # al pornirii.
        connection.execute(
            "UPDATE reported_events SET dispatch_started_at = ? "
            "WHERE dispatch_started_at IS NULL "
            "AND spool_id IN (SELECT id FROM event_spool WHERE attempts > 0)",
            (now,),
        )

    def add(
        self,
        connection: sqlite3.Connection,
        spool_id: int,
        payload: Any,
        now: float,
    ) -> None:
        """
        Adaugă rândul unui eveniment din coadă.

        Un rând care nu se poate scrie nu oprește evenimentul: detecția
        contează mai mult decât posibilitatea de a cere dovezi mai târziu.
        """
        try:
            event = reported_event_from_payload(payload)
        except ValueError as error:
            self.logger.warning(
                "Spooled event id=%d has a hash but cannot be disclosed later: %s.",
                spool_id,
                error,
            )
            return

        if event is None:
            return

        connection.execute(
            "INSERT INTO reported_events (client_event_id, spool_id, file_path, "
            "sha256, file_size, state, state_changed_at) VALUES (?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT (client_event_id) DO NOTHING",
            (
                event.client_event_id,
                spool_id,
                event.file_path,
                event.sha256,
                event.file_size,
                PENDING,
                now,
            ),
        )
        (added,) = connection.execute("SELECT changes()").fetchone()
        if not added:
            self.logger.warning(
                "Spooled event id=%d reuses client_event_id %s; the first event keeps "
                "its record.",
                spool_id,
                event.client_event_id,
            )

    def mark_dispatch_started(
        self, connection: sqlite3.Connection, spool_id: int, now: float
    ) -> None:
        """Scrie marcajul o singură dată: reîncercările îl păstrează pe primul."""
        connection.execute(
            "UPDATE reported_events SET dispatch_started_at = ? "
            "WHERE spool_id = ? AND dispatch_started_at IS NULL",
            (now, spool_id),
        )

    def mark_accepted(
        self, connection: sqlite3.Connection, spool_id: int, now: float
    ) -> None:
        """Un 2xx câștigă și dacă evenimentul fusese deja scos din coada plină."""
        connection.execute(
            "UPDATE reported_events SET state = ?, state_changed_at = ? WHERE spool_id = ?",
            (ACCEPTED, now, spool_id),
        )

    def mark_rejected(
        self, connection: sqlite3.Connection, spool_id: int, now: float
    ) -> None:
        connection.execute(
            "UPDATE reported_events SET state = ?, state_changed_at = ? "
            "WHERE spool_id = ? AND state != ?",
            (REJECTED, now, spool_id, ACCEPTED),
        )

    def mark_abandoned(
        self, connection: sqlite3.Connection, spool_id: int, now: float
    ) -> None:
        connection.execute(
            "UPDATE reported_events SET state = ?, state_changed_at = ? "
            "WHERE spool_id = ? AND state = ?",
            (ABANDONED, now, spool_id, PENDING),
        )

    def find(
        self,
        connection: sqlite3.Connection,
        client_event_id: Any,
        sha256: Any,
        now: float,
    ) -> Optional[ReportedEvent]:
        """Evenimentul, dacă serverul poate cere dovezi despre el; altfel None."""
        # Valorile vin din cererea serverului. Un UUID și o amprentă sunt mereu
        # ASCII; un alt tip sau un surogat UTF-16 ar ridica în sqlite3 erori
        # care nu sunt sqlite3.Error.
        for value in (client_event_id, sha256):
            if not isinstance(value, str) or not value.isascii():
                return None

        row = connection.execute(
            "SELECT file_path, sha256, file_size, state, state_changed_at, "
            "dispatch_started_at FROM reported_events WHERE client_event_id = ?",
            (client_event_id,),
        ).fetchone()
        if row is None:
            return None

        file_path, reported_sha256, file_size, state, changed_at, started_at = row
        if reported_sha256 != sha256:
            return None
        if state != PENDING and changed_at < now - RETENTION_SECONDS:
            return None

        may_be_on_server = state == ACCEPTED or (
            state in (PENDING, ABANDONED) and started_at is not None
        )
        if not may_be_on_server:
            return None

        return ReportedEvent(client_event_id, file_path, reported_sha256, file_size)
