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
    - Orice excepție într-o scriere anulează tranzacția, nu doar erorile
      SQLite: un text care nu se poate scrie în UTF-8, de exemplu, dă
      UnicodeEncodeError. sqlite3 deschide singur o tranzacție la prima
      modificare, iar conexiunea e partajată: fără rollback, ce reușise
      înaintea erorii ar fi confirmat de următorul commit, de pe orice thread.
    - Aceeași bază ține și fișierele raportate (services/reported_events.py),
      din care agentul răspunde când serverul cere mai multe dovezi. Fiecare
      schimbare a cozii și starea rândului ei intră în aceeași tranzacție.
    - La fel, evidența fișierelor știute (services/known_files.py): ultimul
      rezultat raportat la fiecare cale, după care se recunoaște un fișier
      neschimbat.
    - Răspunsurile la cererile de dovezi stau tot aici, în tabela lor
      (services/answer_queue.py), și nu ocupă loc în coada de evenimente.
"""

import json
import logging
import sqlite3
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Optional, Tuple

from services import answer_queue, known_files
from services.file_event import event_path
from services.known_files import ChangeMarks, KnownFile
from services.reported_events import (
    DEFAULT_MAX_REPORTED_ROWS,
    ReportedEvent,
    ReportedEvents,
    TableChange,
)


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
      - Un eveniment este șters DOAR după un răspuns definitiv al serverului
        (mark_sent, mark_rejected), dacă nu e scos din coada plină.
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
        max_reported_rows: int = DEFAULT_MAX_REPORTED_ROWS,
        clock: Callable[[], float] = time.time,
        max_answer_rows: int = answer_queue.DEFAULT_MAX_ANSWER_ROWS,
    ):
        self.db_path = Path(db_path)
        self.max_events = max_events
        self.max_answer_rows = max_answer_rows
        self.logger = logger or logging.getLogger(__name__)
        self._lock = threading.Lock()
        self._clock = clock
        self._reported = ReportedEvents(self.logger, max_reported_rows)

        try:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            self._connection = sqlite3.connect(
                str(self.db_path),
                check_same_thread=False,
            )
            try:
                self._prepare_database()
            except BaseException:
                # Rămasă deschisă, conexiunea ar ține tranzacția începută și
                # baza blocată. Închiderea anulează ce nu s-a confirmat.
                self._connection.close()
                raise
        except sqlite3.Error as error:
            raise EventSpoolError(
                f"Could not open event spool database {self.db_path}: {error}"
            ) from error

    def _prepare_database(self) -> None:
        self._connection.execute("PRAGMA journal_mode=WAL")
        self._connection.execute("PRAGMA synchronous=FULL")
        self._connection.execute(self._SCHEMA)
        self._reported.create_schema(self._connection)
        known_files.create_schema(self._connection)
        answer_queue.create_schema(self._connection)
        now = self._clock()
        self._reported.remove_expired(self._connection, now, limit=-1)
        self._reported.add_missing(self._connection, now)
        self._reported.remove_over_cap(
            self._connection, self._reported.count_rows(self._connection)
        )
        self._connection.commit()
        self._reported.load_totals(self._connection)

    def enqueue(
        self, event_payload: Dict[str, Any], marks: Optional[ChangeMarks] = None
    ) -> None:
        """
        Persistă un eveniment în coadă. Operație strict locală (disc).

        Apelabilă de pe orice thread — inclusiv thread-ul observer-ului
        watchdog, deoarece nu implică I/O de rețea.

        Un eveniment cu amprentă primește și un rând în tabela fișierelor
        raportate. Rezultatul oricărui eveniment de fișier devine ultimul știut la
        calea lui. Totul intră în aceeași tranzacție. `marks` sunt semnele
        fișierului din momentul citirii și nu pleacă la server.
        """
        serialized_payload = json.dumps(event_payload, ensure_ascii=False)

        with self._lock:
            with self._write_transaction_locked("Could not enqueue event"):
                added = self._add_event_locked(serialized_payload, event_payload, marks)
            self._event_added_locked(*added)

    def enqueue_found(
        self,
        event_payload: Dict[str, Any],
        marks: Optional[ChangeMarks],
        known_before: Optional[KnownFile],
    ) -> bool:
        """
        Pune în coadă un fișier găsit la scanare. False dacă nu e nimic de raportat.

        known_before e ce întorcea known_file() înainte de citirea fișierului. Dacă
        evidența spune acum altceva, monitorul live a raportat calea în timpul
        citirii, iar rezultatul lui poate fi mai nou. Dacă rezultatul e cel știut, se
        scriu doar semnele, ca scanarea următoare să nu mai citească fișierul.

        Verificarea și adăugarea se fac sub același lacăt: între ele, alt fir nu
        poate raporta calea.
        """
        file_path = event_payload.get("file_path")
        hash_status = event_payload.get("hash_status")
        if not isinstance(file_path, str) or not isinstance(hash_status, str):
            raise ValueError("file_path or hash_status is missing or not a string")
        found = (hash_status, event_payload.get("sha256"))
        serialized_payload = json.dumps(event_payload, ensure_ascii=False)

        with self._lock:
            with self._write_transaction_locked("Could not enqueue found file"):
                known = known_files.find(self._connection, file_path)
                if known is not None:
                    if known != known_before:
                        return False
                    if (known.hash_status, known.sha256) == found:
                        if marks is not None and marks != known.marks:
                            known_files.refresh_marks(self._connection, file_path, marks)
                        return False
                added = self._add_event_locked(serialized_payload, event_payload, marks)
            self._event_added_locked(*added)
        return True

    def _add_event_locked(
        self,
        serialized_payload: str,
        event_payload: Dict[str, Any],
        marks: Optional[ChangeMarks],
    ) -> Tuple[int, TableChange]:
        """
        Scrie evenimentul și rândurile lui în tranzacția deschisă de apelant.

        Întoarce ce primește _event_added_locked() după commit.
        """
        now = self._clock()
        self._connection.execute(
            "INSERT INTO event_spool (payload) VALUES (?)",
            (serialized_payload,),
        )
        (row_id,) = self._connection.execute("SELECT last_insert_rowid()").fetchone()
        rows_added = self._reported.add(self._connection, row_id, event_payload, now)
        known_files.remember(self._connection, row_id, event_payload, marks)
        dropped = self._evict_oldest_if_full_locked(now)
        return dropped, self._reported.make_room(self._connection, rows_added, now)

    def _event_added_locked(self, dropped: int, change: TableChange) -> None:
        """
        Numără și anunță ce s-a șters la o adăugare, abia după commit.

        Dacă tranzacția eșuează, rollback-ul anulează și ștergerea, iar un mesaj
        scris înainte ar anunța pierderea unor evenimente care sunt încă în coadă.
        """
        self._reported.committed(change)
        if dropped:
            self.logger.warning(
                "Event spool reached capacity (max=%d): dropped %d oldest event(s).",
                self.max_events,
                dropped,
            )

    @contextmanager
    def _write_transaction_locked(self, failure: str) -> Iterator[None]:
        """
        Confirmă scrierile din bloc împreună sau le anulează pe toate.

        O eroare SQLite iese ca EventSpoolError, cu textul din failure. Orice
        altă excepție iese neschimbată, dar tot după rollback: conexiunea e
        partajată, deci cauza nu contează pentru ce ar rămâne în ea.
        Trebuie folosită doar cu _lock deținut.
        """
        try:
            yield
            self._connection.commit()
        except BaseException as error:
            self._rollback_quietly_locked()
            if isinstance(error, sqlite3.Error):
                raise EventSpoolError(f"{failure}: {error}") from error
            raise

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

    def _evict_oldest_if_full_locked(self, now: float) -> int:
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
            oldest = self._connection.execute(
                "SELECT id FROM event_spool ORDER BY id LIMIT ?", (overflow,)
            ).fetchall()
            for (row_id,) in oldest:
                self._connection.execute(
                    "DELETE FROM event_spool WHERE id = ?", (row_id,)
                )
                self._reported.mark_abandoned(self._connection, row_id, now)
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
            # Mesajul vine după ștergere: dacă ea eșuează, rândul rămâne
            # în coadă și jurnalul nu trebuie să spună că a dispărut.
            self._remove_event(row_id, self._reported.mark_abandoned)
            self.logger.error(
                "Dropped corrupted spooled event (id=%d): payload is not valid JSON.",
                row_id,
            )

        return batch

    def mark_sent(self, row_id: int) -> None:
        """Șterge din coadă un eveniment pe care serverul l-a acceptat (2xx)."""
        self._remove_event(row_id, self._accept)

    def _accept(self, connection: sqlite3.Connection, row_id: int, now: float) -> None:
        self._reported.mark_accepted(connection, row_id, now)
        known_files.confirm(connection, row_id)

    def mark_rejected(self, row_id: int) -> None:
        """Șterge din coadă un eveniment pe care serverul l-a respins definitiv."""
        self._remove_event(row_id, self._reported.mark_rejected)

    def _remove_event(
        self,
        row_id: int,
        mark_state: Callable[[sqlite3.Connection, int, float], None],
    ) -> None:
        """
        Șterge evenimentul și îi scrie starea finală, în aceeași tranzacție.

        Starea se scrie și dacă evenimentul nu mai e în coadă: cât dispatcher-ul
        îl trimite din memorie, o coadă plină îl poate scoate de pe disc.
        """
        with self._lock:
            with self._write_transaction_locked(f"Could not delete spooled event {row_id}"):
                self._connection.execute(
                    "DELETE FROM event_spool WHERE id = ?", (row_id,)
                )
                mark_state(self._connection, row_id, self._clock())

    def mark_dispatch_started(self, row_id: int) -> None:
        """
        Scrie pe disc că evenimentul urmează să fie trimis prima dată.

        Se apelează înaintea trimiterii. Scris după ea, o cădere între cele două
        ar lăsa la server un eveniment despre care agentul ar crede că n-a
        plecat niciodată. La reîncercări și la evenimentele fără amprentă nu
        schimbă niciun rând.
        """
        with self._lock:
            with self._write_transaction_locked(
                f"Could not mark spooled event {row_id} as being sent"
            ):
                self._reported.mark_dispatch_started(
                    self._connection, row_id, self._clock()
                )

    def record_attempt(self, row_id: int) -> None:
        """Incrementează contorul de încercări eșuate al unui eveniment (observabilitate)."""
        with self._lock:
            with self._write_transaction_locked(f"Could not update spooled event {row_id}"):
                self._connection.execute(
                    "UPDATE event_spool SET attempts = attempts + 1 WHERE id = ?",
                    (row_id,),
                )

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

    def find_reported(self, client_event_id: Any, sha256: Any) -> Optional[ReportedEvent]:
        """
        Fișierul despre care serverul poate cere dovezi, sau None.

        None acoperă toate refuzurile: eveniment necunoscut sau expirat, altă
        amprentă, respins de server sau netrimis încă. Nu spune nimic despre
        fișierul de pe disc, care poate lipsi sau se poate fi schimbat între timp.
        """
        with self._lock:
            try:
                return self._reported.find(
                    self._connection, client_event_id, sha256, self._clock()
                )
            except sqlite3.Error as error:
                raise EventSpoolError(f"Could not read reported files: {error}") from error

    def known_file(self, file_path: str) -> Optional[KnownFile]:
        """
        Ultimul rezultat raportat la calea dată, sau None dacă trebuie raportat.

        file_path e calea reală, ca la build_file_event_payload(). None înseamnă și
        un fișier al cărui eveniment s-a pierdut înainte să ajungă la server.
        """
        with self._lock:
            try:
                return known_files.find(self._connection, event_path(file_path))
            except sqlite3.Error as error:
                raise EventSpoolError(f"Could not read known files: {error}") from error

    def reported_removed_early(self) -> int:
        """Câte rânduri s-au șters din cauza plafonului, de când există baza."""
        with self._lock:
            return self._reported.removed_early

    def enqueue_answer(self, payload: Dict[str, Any]) -> bool:
        """
        Pune la rând un răspuns la o cerere de dovezi. False dacă are deja unul.

        Răspunsurile stau în aceeași bază cu evenimentele, dar în altă tabelă:
        pleacă înaintea lor și nu sunt scoase când coada de evenimente e plină.
        """
        request_id = payload.get("request_id")
        if not isinstance(request_id, str) or not request_id:
            raise ValueError("request_id is missing or not a string")
        serialized_payload = json.dumps(payload)

        with self._lock:
            with self._write_transaction_locked("Could not enqueue disclosure answer"):
                added = answer_queue.add(
                    self._connection,
                    request_id,
                    serialized_payload,
                    self.max_answer_rows,
                )
        if added.unsent_removed:
            self.logger.warning(
                "Disclosure answers table is full (max=%d): dropped %d unsent answer(s).",
                self.max_answer_rows,
                added.unsent_removed,
            )
        return added.is_new

    def next_answer(self) -> Optional[Tuple[int, Dict[str, Any]]]:
        """
        Cel mai vechi răspuns netrimis, FĂRĂ a-l scoate din coadă, sau None.

        Unul care nu se mai poate citi e scos și logat, ca să nu le blocheze pe
        cele de după el.
        """
        while True:
            with self._lock:
                try:
                    row = answer_queue.oldest_unsent(self._connection)
                except sqlite3.Error as error:
                    raise EventSpoolError(
                        f"Could not read disclosure answers: {error}"
                    ) from error
            if row is None:
                return None

            row_id, serialized_payload = row
            try:
                payload = json.loads(serialized_payload)
            except ValueError:
                payload = None
            if isinstance(payload, dict):
                return row_id, payload

            self.finish_answer(row_id)
            self.logger.error(
                "Dropped corrupted disclosure answer (id=%d): payload is not a JSON object.",
                row_id,
            )

    def finish_answer(self, row_id: int) -> None:
        """
        Încheie un răspuns: serverul l-a primit sau nu-l va accepta niciodată.

        Corpul se șterge, dar cererea rămâne cunoscută (has_answer).
        """
        with self._lock:
            with self._write_transaction_locked(
                f"Could not finish disclosure answer {row_id}"
            ):
                answer_queue.finish(self._connection, row_id)

    def has_answer(self, request_id: str) -> bool:
        """Dacă agentul a răspuns deja la cererea aceasta, trimis sau nu."""
        with self._lock:
            try:
                return answer_queue.contains(self._connection, request_id)
            except sqlite3.Error as error:
                raise EventSpoolError(
                    f"Could not look up disclosure answer: {error}"
                ) from error

    def close(self) -> None:
        """Închide conexiunea la baza de date a cozii."""
        with self._lock:
            self._connection.close()