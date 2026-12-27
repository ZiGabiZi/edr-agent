"""
Tabela răspunsurilor la cererile de dovezi.
===========================================

Problema rezolvată:
    Un răspuns calculat cât serverul nu poate fi atins s-ar pierde la o repornire
    a agentului. În plus, serverul repetă o cerere la fiecare heartbeat până
    primește răspunsul (contracts/PROTOCOL.md §6.1). Fără o evidență, agentul ar
    citi fișierul din nou pentru fiecare repetare.

Soluția:
    Un rând pentru fiecare cerere la care agentul a răspuns, în aceeași bază cu
    coada evenimentelor. `payload` are corpul de trimis și devine NULL când
    serverul a dat un răspuns definitiv. Rândul rămâne: un răspuns la heartbeat
    aflat deja pe drum poate aduce cererea încă o dată.

De ce un plafon de rânduri și nu un termen:
    Rândurile golite sunt mici și folosesc doar la recunoașterea unei repetări.
    Un plafon mărginește tabela și când un server compromis cere fără oprire, și
    nu depinde de ceasul mașinii. Întâi se șterg rândurile golite, apoi cele mai
    vechi răspunsuri netrimise, pe care serverul le-a considerat probabil expirate.

Cine ține tranzacția:
    EventSpool, ca la reported_events.py. Funcțiile de aici primesc conexiunea, nu
    fac commit și cer ca lacătul cozii să fie deținut.
"""

import sqlite3
from typing import NamedTuple, Optional, Tuple


# Serverul ține cel mult 8 cereri deschise pe agent, deci plafonul e atins de
# răspunsuri netrimise doar dacă serverul nu respectă contractul.
DEFAULT_MAX_ANSWER_ROWS = 1_000

_SCHEMA = """
    CREATE TABLE IF NOT EXISTS disclosure_answers (
        id         INTEGER PRIMARY KEY AUTOINCREMENT,
        request_id TEXT    NOT NULL UNIQUE,
        -- Corpul de trimis; NULL după răspunsul definitiv al serverului.
        payload    TEXT
    )
"""


class AnswerAdded(NamedTuple):
    """Ce a schimbat o adăugare încă neconfirmată."""

    is_new: bool
    unsent_removed: int


def create_schema(connection: sqlite3.Connection) -> None:
    connection.execute(_SCHEMA)


def add(
    connection: sqlite3.Connection, request_id: str, payload: str, max_rows: int
) -> AnswerAdded:
    """Adaugă un răspuns. La aceeași cerere rămâne primul, trimis sau nu."""
    cursor = connection.execute(
        "INSERT INTO disclosure_answers (request_id, payload) VALUES (?, ?) "
        "ON CONFLICT (request_id) DO NOTHING",
        (request_id, payload),
    )
    if cursor.rowcount == 0:
        return AnswerAdded(is_new=False, unsent_removed=0)

    (rows,) = connection.execute("SELECT COUNT(*) FROM disclosure_answers").fetchone()
    if rows <= max_rows:
        return AnswerAdded(is_new=True, unsent_removed=0)

    surplus = connection.execute(
        "SELECT id, payload IS NOT NULL FROM disclosure_answers "
        "ORDER BY payload IS NOT NULL, id LIMIT ?",
        (rows - max_rows,),
    ).fetchall()
    connection.executemany(
        "DELETE FROM disclosure_answers WHERE id = ?",
        [(row_id,) for row_id, _ in surplus],
    )
    return AnswerAdded(is_new=True, unsent_removed=sum(unsent for _, unsent in surplus))


def oldest_unsent(connection: sqlite3.Connection) -> Optional[Tuple[int, str]]:
    return connection.execute(
        "SELECT id, payload FROM disclosure_answers "
        "WHERE payload IS NOT NULL ORDER BY id LIMIT 1"
    ).fetchone()


def finish(connection: sqlite3.Connection, row_id: int) -> None:
    connection.execute(
        "UPDATE disclosure_answers SET payload = NULL WHERE id = ?", (row_id,)
    )


def contains(connection: sqlite3.Connection, request_id: str) -> bool:
    row = connection.execute(
        "SELECT 1 FROM disclosure_answers WHERE request_id = ?", (request_id,)
    ).fetchone()
    return row is not None
