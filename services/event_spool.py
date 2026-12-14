"""
Coadă persistentă de evenimente (store-and-forward) pentru agentul EDR.
=======================================================================

Problema rezolvată:
    Evenimentele de fișier erau trimise direct pe rețea de pe thread-ul
    watchdog (fire-and-forget). Orice eșec de transport — server oprit,
    rețea căzută sau agent necunoscut de server (404 după un restart cu
    store volatil) — ducea la pierderea definitivă a evenimentului:
    payload-ul exista doar în memorie și era aruncat după un warning.

Soluția:
    Detecția și livrarea sunt decuplate printr-o coadă durabilă pe disc:

        watchdog (producător) ──▶ EventSpool (SQLite) ──▶ EventDispatcher ──▶ server

    - enqueue() este o operație strict locală: reușește indiferent de
      starea rețelei sau a serverului.
    - Evenimentele sunt șterse DOAR după confirmarea trimiterii
      (semantică at-least-once).
    - Coada supraviețuiește repornirii agentului, unei reporniri curate a
      sistemului și unei pene de curent: o adăugare confirmată e deja pe
      disc (vezi synchronous=FULL).
    - Dimensiunea cozii este plafonată; la depășire se elimină cele mai
      vechi evenimente (eviction FIFO), cu logare explicită.

Alegeri de implementare:
    - journal_mode=WAL: rezistență la crash și acces concurent între
      thread-ul watchdog (enqueue) și thread-ul dispatcher (peek/delete).
    - synchronous=FULL: în modul WAL, jurnalul se sincronizează pe disc la
      fiecare commit. Coada a folosit inițial NORMAL, care sincronizează doar
      la checkpoint: baza nu se strică, dar după o pană de curent ultimele
      tranzacții confirmate se pot anula. O ștergere anulată doar retrimite
      evenimentul, iar serverul refuză dublura după client_event_id. O
      adăugare anulată pierde însă evenimentul fără urmă: detecția s-a
      încheiat deja, iar serverul nu are cum să observe golul. Costul lui
      FULL e un fsync per adăugare (~2 ms, față de ~0,1 ms); la o rafală,
      limita rămâne coada de amprentare, nu coada de evenimente.
      Pierderea cu NORMAL se reproduce cu tools/proba_pana_de_curent.py.
    - O singură conexiune partajată (check_same_thread=False) serializată
      printr-un threading.Lock propriu — simplu și suficient pentru
      debitul de evenimente al unui singur agent.
    - Orice eroare SQLite într-o scriere anulează tranzacția înainte de a
      ridica EventSpoolError. sqlite3 deschide singur o tranzacție la prima
      modificare, iar conexiunea e partajată: fără rollback, ce reușise
      înaintea erorii ar fi confirmat de următorul commit, de pe orice thread.
"""

import json
import logging
import sqlite3
import threading
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


_BASE_DIR = Path(__file__).resolve().parent.parent
DEFAULT_SPOOL_PATH = _BASE_DIR / "event_spool.db"
DEFAULT_MAX_SPOOLED_EVENTS = 10_000


class EventSpoolError(Exception):
    """Eroare ridicată atunci când coada persistentă de evenimente nu poate fi accesată."""
    pass


class EventSpool:
    """
    Coadă FIFO persistentă pe disc (SQLite) pentru evenimentele agentului.

    Garanții:
      - enqueue() nu atinge rețeaua, deci nu eșuează din cauza serverului.
      - Un eveniment este șters DOAR după confirmarea trimiterii (mark_sent).
      - Coada este plafonată la max_events; la depășire se elimină cele mai
        vechi intrări, iar eliminarea este logată ca warning.
    """

    _SCHEMA = """
        CREATE TABLE IF NOT EXISTS event_spool (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            payload    TEXT    NOT NULL,
            created_at TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
            attempts   INTEGER NOT NULL DEFAULT 0
        )
    """

    def __init__(
        self,
        db_path: Path = DEFAULT_SPOOL_PATH,
        max_events: int = DEFAULT_MAX_SPOOLED_EVENTS,
        logger: Optional[logging.Logger] = None,
    ):
        self.db_path = Path(db_path)
        self.max_events = max_events
        self.logger = logger or logging.getLogger(__name__)
        self._lock = threading.Lock()

        try:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            self._connection = sqlite3.connect(
                str(self.db_path),
                check_same_thread=False,
            )
            self._connection.execute("PRAGMA journal_mode=WAL")
            self._connection.execute("PRAGMA synchronous=FULL")
            self._connection.execute(self._SCHEMA)
            self._connection.commit()
        except sqlite3.Error as error:
            raise EventSpoolError(
                f"Could not open event spool database {self.db_path}: {error}"
            ) from error

    def enqueue(self, event_payload: Dict[str, Any]) -> None:
        """
        Persistă un eveniment în coadă. Operație strict locală (disc).

        Apelabilă de pe orice thread — inclusiv thread-ul observer-ului
        watchdog, deoarece nu implică I/O de rețea.
        """
        serialized_payload = json.dumps(event_payload, ensure_ascii=False)

        with self._lock:
            try:
                self._connection.execute(
                    "INSERT INTO event_spool (payload) VALUES (?)",
                    (serialized_payload,),
                )
                dropped = self._evict_oldest_if_full_locked()
                self._connection.commit()
            except sqlite3.Error as error:
                self._rollback_quietly_locked()
                raise EventSpoolError(f"Could not enqueue event: {error}") from error

            # Abia după commit: dacă tranzacția eșuează, rollback-ul anulează
            # și ștergerea, iar un mesaj scris înainte ar anunța pierderea unor
            # evenimente care sunt încă în coadă.
            if dropped:
                self.logger.warning(
                    "Event spool reached capacity (max=%d): dropped %d oldest event(s).",
                    self.max_events,
                    dropped,
                )

    def _rollback_quietly_locked(self) -> None:
        """
        Anulează tranzacția deschisă implicit de sqlite3 după o eroare.

        Fără ea, modificările reușite înaintea erorii rămân în tranzacția
        conexiunii partajate: peek_batch() le vede deja, iar următorul
        commit() le confirmă. O adăugare raportată ca eșuată ar ajunge
        astfel pe disc și la server. După erori precum SQLITE_FULL sau
        SQLITE_IOERR, SQLite poate lăsa tranzacția parțial aplicată și cere
        ROLLBACK explicit: https://www.sqlite.org/lang_transaction.html

        Un eșec al rollback-ului doar se loghează: apelantul ridică oricum
        eroarea originală, care spune ce s-a întâmplat de fapt.
        Trebuie apelată doar cu _lock deținut.
        """
        try:
            self._connection.rollback()
        except sqlite3.Error as rollback_error:
            self.logger.error("Event spool rollback failed: %s", rollback_error)

    def _evict_oldest_if_full_locked(self) -> int:
        """
        Elimină cele mai vechi evenimente dacă s-a depășit plafonul cozii.

        Întoarce câte a șters în tranzacția curentă. Nu loghează: ștergerea
        devine reală abia la commit, pe care îl face apelantul.

        Politica FIFO: în context EDR, evenimentele recente sunt mai valoroase
        pentru răspunsul activ decât cele foarte vechi, care probabil au fost
        deja depășite operațional. Trebuie apelată doar cu _lock deținut.
        """
        (count,) = self._connection.execute(
            "SELECT COUNT(*) FROM event_spool"
        ).fetchone()

        overflow = count - self.max_events
        if overflow > 0:
            self._connection.execute(
                "DELETE FROM event_spool WHERE id IN "
                "(SELECT id FROM event_spool ORDER BY id LIMIT ?)",
                (overflow,),
            )
            return overflow
        return 0

    def peek_batch(self, limit: int) -> List[Tuple[int, Dict[str, Any]]]:
        """
        Returnează cele mai vechi evenimente din coadă FĂRĂ a le șterge.

        Ștergerea se face separat, prin mark_sent(), abia după confirmarea
        trimiterii — aceasta este esența semanticii at-least-once.
        Rândurile cu JSON corupt sunt eliminate și logate, ca să nu blocheze
        restul cozii.
        """
        with self._lock:
            try:
                rows = self._connection.execute(
                    "SELECT id, payload FROM event_spool ORDER BY id LIMIT ?",
                    (limit,),
                ).fetchall()
            except sqlite3.Error as error:
                raise EventSpoolError(f"Could not read event spool: {error}") from error

        batch: List[Tuple[int, Dict[str, Any]]] = []
        corrupted_row_ids: List[int] = []

        for row_id, serialized_payload in rows:
            try:
                batch.append((row_id, json.loads(serialized_payload)))
            except ValueError:
                corrupted_row_ids.append(row_id)

        for row_id in corrupted_row_ids:
            # Mesajul vine după ștergere: dacă mark_sent eșuează, rândul rămâne
            # în coadă și jurnalul nu trebuie să spună că a dispărut.
            self.mark_sent(row_id)
            self.logger.error(
                "Dropped corrupted spooled event (id=%d): payload is not valid JSON.",
                row_id,
            )

        return batch

    def mark_sent(self, row_id: int) -> None:
        """Șterge definitiv un eveniment confirmat ca trimis (sau abandonat explicit)."""
        with self._lock:
            try:
                self._connection.execute(
                    "DELETE FROM event_spool WHERE id = ?", (row_id,)
                )
                self._connection.commit()
            except sqlite3.Error as error:
                self._rollback_quietly_locked()
                raise EventSpoolError(
                    f"Could not delete spooled event {row_id}: {error}"
                ) from error

    def record_attempt(self, row_id: int) -> None:
        """Incrementează contorul de încercări eșuate al unui eveniment (observabilitate)."""
        with self._lock:
            try:
                self._connection.execute(
                    "UPDATE event_spool SET attempts = attempts + 1 WHERE id = ?",
                    (row_id,),
                )
                self._connection.commit()
            except sqlite3.Error as error:
                self._rollback_quietly_locked()
                raise EventSpoolError(
                    f"Could not update spooled event {row_id}: {error}"
                ) from error

    def pending_count(self) -> int:
        """Numărul de evenimente aflate încă în coadă."""
        with self._lock:
            try:
                (count,) = self._connection.execute(
                    "SELECT COUNT(*) FROM event_spool"
                ).fetchone()
            except sqlite3.Error as error:
                raise EventSpoolError(f"Could not count spooled events: {error}") from error
        return count

    def close(self) -> None:
        """Închide conexiunea la baza de date a cozii."""
        with self._lock:
            self._connection.close()