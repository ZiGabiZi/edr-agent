"""
Tabela fișierelor raportate: rândul și starea lui.
==================================================

De ce există testele acestea:
    Din tabelă va afla agentul ce fișier îi cere serverul. Un rând care nu
    corespunde cozii l-ar face să refuze o cerere bună sau să răspundă despre
    un eveniment respins. Asta se poate întâmpla mai ales la o întrerupere:
    eveniment scos din coada plină cât e pe drum, tranzacție anulată la mijloc,
    proces oprit brusc.

Ce e confirmat pe disc se citește dintr-o conexiune separată, care nu vede
tranzacția deschisă a cozii. Oprirea bruscă e reală: un proces copil iese cu
os._exit(), fără close() și fără rollback.
"""

import json
import logging
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
from contextlib import closing
from pathlib import Path
from typing import Any, Dict, List, Optional
from unittest.mock import patch
from uuid import uuid4

from services.event_dispatcher import EventDispatcher
from services.event_spool import EventSpool, EventSpoolError
from services.reported_events import (
    ABANDONED,
    ACCEPTED,
    DEFAULT_MAX_REPORTED_ROWS,
    PENDING,
    REJECTED,
    RETENTION_SECONDS,
    ReportedEvent,
    reported_event_from_payload,
)
from services.transport import (
    FatalTransportError,
    MalformedResponseError,
    TransportError,
)

_REPO_ROOT = Path(__file__).resolve().parent.parent
_SHA = "a" * 64
_OTHER_SHA = "b" * 64


# Coada de dinaintea tabelei, așa cum a rămas pe mașinile deja instalate.
_OLD_SCHEMA = """
    CREATE TABLE event_spool (
        id         INTEGER PRIMARY KEY AUTOINCREMENT,
        payload    TEXT    NOT NULL,
        created_at TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
        attempts   INTEGER NOT NULL DEFAULT 0
    )
"""


def _event(**changes: Any) -> Dict[str, Any]:
    payload: Dict[str, Any] = {
        "client_event_id": str(uuid4()),
        "event_type": "file_created",
        "file_path": "C:\\zona\\fișier.exe",
        "sha256": _SHA,
        "file_size": 1234,
    }
    payload.update(changes)
    return payload


class _CommitFailsOnce:
    """Conexiune-paravan: următorul commit() ridică, restul merge la SQLite."""

    def __init__(self, inner: sqlite3.Connection):
        self.inner = inner
        self.commit_should_fail = True

    def commit(self) -> None:
        if self.commit_should_fail:
            self.commit_should_fail = False
            raise sqlite3.OperationalError("disk I/O error (simulat)")
        self.inner.commit()

    def __getattr__(self, name):
        return getattr(self.inner, name)


class _ReportedTestCase(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.db_path = Path(directory.name) / "event_spool.db"
        self.logger = logging.getLogger("test_reported_events")
        self.logger.addHandler(logging.NullHandler())
        self.now = 1_000_000.0
        self._open: List[EventSpool] = []
        self.addCleanup(self._close_all)

    def _close_all(self) -> None:
        for spool in self._open:
            connection = spool._connection
            getattr(connection, "inner", connection).close()
        self._open.clear()

    def open_spool(self, max_events: int = 100, max_rows: int = 1_000) -> EventSpool:
        spool = EventSpool(
            db_path=self.db_path,
            max_events=max_events,
            logger=self.logger,
            max_reported_rows=max_rows,
            clock=lambda: self.now,
        )
        self._open.append(spool)
        return spool

    def reopen(self, max_events: int = 100, max_rows: int = 1_000) -> EventSpool:
        self._close_all()
        return self.open_spool(max_events, max_rows)

    def query(self, sql: str, *parameters: Any) -> List[Any]:
        with closing(sqlite3.connect(str(self.db_path))) as reader:
            return reader.execute(sql, parameters).fetchall()

    def state(self, event: Dict[str, Any]) -> Optional[str]:
        rows = self.query(
            "SELECT state FROM reported_events WHERE client_event_id = ?",
            event["client_event_id"],
        )
        return rows[0][0] if rows else None

    def started_at(self, event: Dict[str, Any]) -> Optional[float]:
        [(value,)] = self.query(
            "SELECT dispatch_started_at FROM reported_events WHERE client_event_id = ?",
            event["client_event_id"],
        )
        return value

    def add(self, spool: EventSpool, **changes: Any) -> Dict[str, Any]:
        event = _event(**changes)
        spool.enqueue(event)
        return event

    def row_id(self, event: Dict[str, Any]) -> int:
        [(row_id,)] = self.query(
            "SELECT spool_id FROM reported_events WHERE client_event_id = ?",
            event["client_event_id"],
        )
        return row_id


class WhichEventsGetARowTests(_ReportedTestCase):
    def test_an_event_with_a_hash_gets_a_row(self) -> None:
        spool = self.open_spool()
        event = self.add(spool)
        [(row_id, payload)] = spool.peek_batch(10)

        self.assertEqual(payload, event)
        self.assertEqual(
            self.query("SELECT * FROM reported_events"),
            [
                (
                    event["client_event_id"],
                    row_id,
                    event["file_path"],
                    _SHA,
                    1234,
                    PENDING,
                    self.now,
                    None,
                )
            ],
        )

    def test_an_event_without_a_hash_gets_none(self) -> None:
        spool = self.open_spool()
        with self.assertNoLogs(self.logger, level="WARNING"):
            spool.enqueue({"client_event_id": str(uuid4()), "event_type": "agent_started"})
            spool.enqueue(_event(sha256=None))

        self.assertEqual(spool.pending_count(), 2)
        self.assertEqual(self.query("SELECT * FROM reported_events"), [])

    def test_a_malformed_event_is_still_delivered(self) -> None:
        """Rândul lipsește, dar evenimentul rămâne în coadă și pleacă la server."""
        wrong = {
            "id lipsă": {"client_event_id": None},
            "id număr": {"client_event_id": 7},
            "id gol": {"client_event_id": ""},
            "cale lipsă": {"file_path": None},
            "cale listă": {"file_path": ["C:\\a"]},
            "cale goală": {"file_path": ""},
            "amprentă scurtă": {"sha256": "a" * 63},
            "amprentă lungă": {"sha256": "a" * 65},
            "amprentă cu majuscule": {"sha256": "A" * 64},
            "amprentă cu linie nouă": {"sha256": "a" * 64 + "\n"},
            "amprentă număr": {"sha256": 5},
            "mărime lipsă": {"file_size": None},
            "mărime negativă": {"file_size": -1},
            "mărime boolean": {"file_size": True},
            "mărime text": {"file_size": "12"},
            "mărime zecimală": {"file_size": 1.5},
            "mărime peste SQLite": {"file_size": 2**63},
        }
        spool = self.open_spool()
        for index, (name, changes) in enumerate(wrong.items(), start=1):
            with self.subTest(name):
                with self.assertLogs(self.logger, level="WARNING"):
                    spool.enqueue(_event(**changes))
                self.assertEqual(spool.pending_count(), index)
                self.assertEqual(self.query("SELECT * FROM reported_events"), [])

    def test_text_that_sqlite_cannot_write_is_refused(self) -> None:
        for field in ("client_event_id", "file_path"):
            with self.subTest(field), self.assertRaises(ValueError):
                reported_event_from_payload(_event(**{field: "C:\\\ud800.exe"}))

    def test_an_empty_file_and_the_largest_size_are_accepted(self) -> None:
        spool = self.open_spool()
        for size in (0, 2**63 - 1):
            with self.subTest(size=size):
                self.assertEqual(self.state(self.add(spool, file_size=size)), PENDING)

    def test_a_reused_id_does_not_block_the_second_event(self) -> None:
        spool = self.open_spool()
        first = self.add(spool)
        with self.assertLogs(self.logger, level="WARNING") as logs:
            spool.enqueue(dict(first, sha256=_OTHER_SHA))

        self.assertIn("reuses client_event_id", logs.output[0])
        self.assertEqual(spool.pending_count(), 2)
        self.assertEqual(self.query("SELECT sha256 FROM reported_events"), [(_SHA,)])


class FinalStateTests(_ReportedTestCase):
    def test_each_answer_leaves_its_state_and_time(self) -> None:
        for finish, expected in (("mark_sent", ACCEPTED), ("mark_rejected", REJECTED)):
            with self.subTest(finish):
                spool = self.reopen()
                event, waiting = self.add(spool), self.add(spool)
                self.now += 60
                getattr(spool, finish)(self.row_id(event))

                self.assertEqual(self.state(event), expected)
                self.assertEqual(self.state(waiting), PENDING)
                self.assertEqual(
                    self.query(
                        "SELECT state_changed_at FROM reported_events "
                        "WHERE client_event_id = ?",
                        event["client_event_id"],
                    ),
                    [(self.now,)],
                )

    def test_a_late_rejection_does_not_undo_an_acceptance(self) -> None:
        spool = self.open_spool()
        event = self.add(spool)
        row_id = self.row_id(event)
        spool.mark_sent(row_id)
        spool.mark_rejected(row_id)

        self.assertEqual(self.state(event), ACCEPTED)

    def test_finishing_an_event_without_a_row_only_empties_the_queue(self) -> None:
        spool = self.open_spool()
        spool.enqueue({"event_type": "agent_started"})
        [(row_id, _payload)] = spool.peek_batch(1)
        spool.mark_sent(row_id)
        spool.mark_rejected(999_999)

        self.assertEqual(spool.pending_count(), 0)
        self.assertEqual(self.query("SELECT * FROM reported_events"), [])


class DispatchMarkTests(_ReportedTestCase):
    def test_only_the_mark_changes(self) -> None:
        spool = self.open_spool()
        event, other = self.add(spool), self.add(spool)
        created_at = self.now
        self.now += 60
        spool.mark_dispatch_started(self.row_id(event))

        self.assertEqual(
            self.query(
                "SELECT client_event_id, state, state_changed_at, dispatch_started_at "
                "FROM reported_events ORDER BY spool_id"
            ),
            [
                (event["client_event_id"], PENDING, created_at, self.now),
                (other["client_event_id"], PENDING, created_at, None),
            ],
        )
        self.assertEqual(spool.pending_count(), 2)

    def test_a_retry_keeps_the_time_of_the_first_attempt(self) -> None:
        spool = self.open_spool()
        event = self.add(spool)
        row_id = self.row_id(event)
        spool.mark_dispatch_started(row_id)
        first_attempt = self.now

        self.now += 60
        spool.mark_dispatch_started(row_id)
        spool = self.reopen()
        self.now += 60
        spool.mark_dispatch_started(row_id)

        self.assertEqual(self.started_at(event), first_attempt)

    def test_the_final_state_keeps_the_mark(self) -> None:
        for finish in ("mark_sent", "mark_rejected"):
            with self.subTest(finish):
                spool = self.reopen()
                event = self.add(spool)
                spool.mark_dispatch_started(self.row_id(event))
                marked_at = self.now
                self.now += 60
                getattr(spool, finish)(self.row_id(event))

                self.assertEqual(self.started_at(event), marked_at)

    def test_an_event_without_a_row_changes_nothing(self) -> None:
        spool = self.open_spool()
        event = self.add(spool)
        spool.enqueue({"event_type": "agent_started"})
        without_row = spool.peek_batch(10)[1][0]

        spool.mark_dispatch_started(without_row)
        spool.mark_dispatch_started(999_999)

        self.assertIsNone(self.started_at(event))
        self.assertEqual(spool.pending_count(), 2)


class WhatTheServerMayRequestTests(_ReportedTestCase):
    def _finish(self, spool: EventSpool, row_id: int, state: str) -> None:
        if state == ACCEPTED:
            spool.mark_sent(row_id)
        elif state == REJECTED:
            spool.mark_rejected(row_id)
        elif state == ABANDONED:
            spool._remove_event(row_id, spool._reported.mark_abandoned)

    def test_every_state_with_and_without_the_mark(self) -> None:
        allowed = {
            (PENDING, False): False,
            (PENDING, True): True,
            (ACCEPTED, False): True,
            (ACCEPTED, True): True,
            (REJECTED, False): False,
            (REJECTED, True): False,
            (ABANDONED, False): False,
            (ABANDONED, True): True,
        }
        spool = self.open_spool()
        for (state, marked), expected in allowed.items():
            with self.subTest(state=state, marked=marked):
                event = self.add(spool)
                row_id = self.row_id(event)
                if marked:
                    spool.mark_dispatch_started(row_id)
                self._finish(spool, row_id, state)

                self.assertEqual(self.state(event), state)
                found = spool.find_reported(event["client_event_id"], event["sha256"])
                self.assertEqual(found is not None, expected)

    def test_the_answer_describes_the_requested_event(self) -> None:
        """Același conținut, raportat din două locuri: fiecare id cu calea lui."""
        spool = self.open_spool()
        events = [
            self.add(spool, file_path="C:\\zona\\unu.exe"),
            self.add(spool, file_path="C:\\zona\\doi.exe"),
        ]
        for event in events:
            spool.mark_sent(self.row_id(event))
        spool = self.reopen()

        for event in events:
            self.assertEqual(
                spool.find_reported(event["client_event_id"], _SHA),
                ReportedEvent(event["client_event_id"], event["file_path"], _SHA, 1234),
            )

    def test_the_id_and_the_hash_must_belong_together(self) -> None:
        spool = self.open_spool()
        first, second = self.add(spool), self.add(spool, sha256=_OTHER_SHA)
        for event in (first, second):
            spool.mark_sent(self.row_id(event))
        first_id = first["client_event_id"]

        wrong = {
            "amprenta altui eveniment": (first_id, _OTHER_SHA),
            "amprentă neraportată": (first_id, "c" * 64),
            "amprentă cu majuscule": (first_id, _SHA.upper()),
            "amprentă scurtată": (first_id, _SHA[:-1]),
            "amprentă cu spațiu": (first_id, _SHA + " "),
            "id necunoscut": (str(uuid4()), _SHA),
            "id cu spațiu": (first_id + " ", _SHA),
            "id ca tipar SQL": ("%", _SHA),
            "id gol": ("", _SHA),
            "amprentă goală": (first_id, ""),
        }
        for name, (client_event_id, sha256) in wrong.items():
            with self.subTest(name):
                self.assertIsNone(spool.find_reported(client_event_id, sha256))

    def test_values_that_are_not_text_are_refused(self) -> None:
        spool = self.open_spool()
        event = self.add(spool)
        spool.mark_sent(self.row_id(event))
        event_id = event["client_event_id"]

        for wrong in (None, 7, 2**70, 1.5, True, b"a" * 64, [_SHA], {}, "\ud800"):
            with self.subTest(wrong=repr(wrong)):
                self.assertIsNone(spool.find_reported(wrong, _SHA))
                self.assertIsNone(spool.find_reported(event_id, wrong))

    def test_a_late_answer_changes_the_rule(self) -> None:
        spool = self.open_spool(max_events=1)
        for finish, expected in (("mark_sent", True), ("mark_rejected", False)):
            with self.subTest(finish):
                event = self.add(spool)
                row_id = self.row_id(event)
                spool.mark_dispatch_started(row_id)
                self.add(spool)
                self.assertEqual(self.state(event), ABANDONED)

                getattr(spool, finish)(row_id)
                found = spool.find_reported(event["client_event_id"], _SHA)
                self.assertEqual(found is not None, expected)

    def test_a_request_changes_nothing(self) -> None:
        spool = self.open_spool()
        event = self.add(spool)
        spool.mark_dispatch_started(self.row_id(event))
        before = self.query("SELECT * FROM reported_events")
        writes = spool._connection.total_changes
        spool.find_reported(event["client_event_id"], _SHA)
        spool.find_reported(str(uuid4()), _SHA)

        self.assertEqual(spool._connection.total_changes, writes)
        self.assertFalse(spool._connection.in_transaction)
        self.assertEqual(self.query("SELECT * FROM reported_events"), before)

    def test_a_database_error_is_not_a_refusal(self) -> None:
        spool = self.open_spool()
        event = self.add(spool)
        spool.close()

        with self.assertRaises(EventSpoolError):
            spool.find_reported(event["client_event_id"], _SHA)


class EvictedAndCorruptedEventsTests(_ReportedTestCase):
    def test_an_evicted_event_is_abandoned(self) -> None:
        spool = self.open_spool(max_events=1)
        first = self.add(spool)
        second = self.add(spool)

        self.assertEqual(self.state(first), ABANDONED)
        self.assertEqual(self.state(second), PENDING)

    def test_the_answer_for_an_event_evicted_in_flight_still_counts(self) -> None:
        """Dispatcher-ul îl trimite din memorie, deci răspunsul vine după evicție."""
        for finish, expected in (("mark_sent", ACCEPTED), ("mark_rejected", REJECTED)):
            with self.subTest(finish):
                spool = self.reopen(max_events=1)
                event = self.add(spool)
                row_id = self.row_id(event)

                self.add(spool)
                self.assertEqual(self.state(event), ABANDONED)

                getattr(spool, finish)(row_id)
                self.assertEqual(self.state(event), expected)
                self.assertEqual(spool.pending_count(), 1)

    def test_a_corrupted_event_is_abandoned(self) -> None:
        spool = self.open_spool()
        event = self.add(spool)
        spool._connection.execute("UPDATE event_spool SET payload = '{nu e json'")
        spool._connection.commit()

        self.assertEqual(spool.peek_batch(10), [])
        self.assertEqual(self.state(event), ABANDONED)
        self.assertEqual(spool.pending_count(), 0)


class FailedWritesLeaveBothTablesAloneTests(_ReportedTestCase):
    """Coada și tabela se schimbă împreună sau deloc."""

    def _fail_next_commit(self, spool: EventSpool) -> None:
        spool._connection = _CommitFailsOnce(spool._connection)  # type: ignore[assignment]

    def _confirm_leftovers(self, spool: EventSpool) -> None:
        # Un commit de pe altă cale ar scrie orice rămăsese neanulat.
        spool.mark_sent(999_999)

    def test_enqueue(self) -> None:
        spool = self.open_spool()
        self._fail_next_commit(spool)
        with self.assertRaises(EventSpoolError):
            self.add(spool)
        self._confirm_leftovers(spool)

        self.assertEqual(self.query("SELECT * FROM event_spool"), [])
        self.assertEqual(self.query("SELECT * FROM reported_events"), [])

    def test_enqueue_that_evicts(self) -> None:
        spool = self.open_spool(max_events=1)
        events = [self.add(spool), self.add(spool)]
        self._fail_next_commit(spool)
        with self.assertNoLogs(self.logger, level="WARNING"):
            with self.assertRaises(EventSpoolError):
                self.add(spool)
        self._confirm_leftovers(spool)

        self.assertEqual([self.state(event) for event in events], [ABANDONED, PENDING])
        self.assertEqual(spool.pending_count(), 1)

    def test_a_table_error_cancels_the_event_too(self) -> None:
        spool = self.open_spool()
        spool._connection.execute(
            "CREATE TRIGGER block_row BEFORE INSERT ON reported_events "
            "BEGIN SELECT RAISE(ABORT, 'insert blocat'); END"
        )
        with self.assertRaises(EventSpoolError):
            self.add(spool)
        self._confirm_leftovers(spool)

        self.assertEqual(self.query("SELECT * FROM event_spool"), [])

    def test_a_state_that_cannot_be_written_keeps_the_event(self) -> None:
        """Ștearsă separat, coada ar pierde evenimentul, iar rândul ar rămâne pending."""
        spool = self.open_spool()
        event = self.add(spool)
        spool._connection.execute(
            "CREATE TRIGGER block_state BEFORE UPDATE ON reported_events "
            "BEGIN SELECT RAISE(ABORT, 'update blocat'); END"
        )
        for operation in ("mark_sent", "mark_rejected"):
            with self.subTest(operation):
                with self.assertRaises(EventSpoolError):
                    getattr(spool, operation)(self.row_id(event))

                self.assertEqual(len(self.query("SELECT * FROM event_spool")), 1)
                self.assertEqual(self.state(event), PENDING)

    def test_the_final_states_and_the_mark(self) -> None:
        for operation in ("mark_sent", "mark_rejected", "mark_dispatch_started"):
            with self.subTest(operation):
                spool = self.reopen()
                event = self.add(spool)
                before = spool.pending_count()
                self._fail_next_commit(spool)
                with self.assertRaises(EventSpoolError):
                    getattr(spool, operation)(self.row_id(event))
                self._confirm_leftovers(spool)

                self.assertEqual(self.state(event), PENDING)
                self.assertIsNone(self.started_at(event))
                self.assertEqual(spool.pending_count(), before)


class RetentionTests(_ReportedTestCase):
    def _finished(self, spool: EventSpool, finish: str = "mark_sent") -> Dict[str, Any]:
        event = self.add(spool)
        spool.mark_dispatch_started(self.row_id(event))
        if finish == "abandon":
            spool._remove_event(self.row_id(event), spool._reported.mark_abandoned)
        else:
            getattr(spool, finish)(self.row_id(event))
        return event

    def _can_request(self, spool: EventSpool, event: Dict[str, Any]) -> bool:
        return spool.find_reported(event["client_event_id"], _SHA) is not None

    def test_seven_days(self) -> None:
        self.assertEqual(RETENTION_SECONDS, 604_800)

    def test_a_request_is_refused_after_seven_days_even_if_the_row_remains(self) -> None:
        spool = self.open_spool()
        events = [self._finished(spool), self._finished(spool, "abandon")]

        self.now += RETENTION_SECONDS
        self.assertEqual([self._can_request(spool, e) for e in events], [True, True])
        self.now += 1
        self.assertEqual([self._can_request(spool, e) for e in events], [False, False])
        self.assertEqual([self.state(e) for e in events], [ACCEPTED, ABANDONED])

    def test_the_time_runs_from_the_final_state(self) -> None:
        """Un eveniment care a stat mult în coadă nu expiră când e acceptat."""
        spool = self.open_spool()
        event = self.add(spool)
        self.now += 3 * RETENTION_SECONDS
        spool.mark_sent(self.row_id(event))
        self.now += RETENTION_SECONDS
        self.add(spool)

        self.assertEqual(self.state(event), ACCEPTED)
        self.assertTrue(self._can_request(spool, event))

    def test_adding_an_event_removes_expired_rows_in_every_final_state(self) -> None:
        spool = self.open_spool()
        expired = [self._finished(spool, f) for f in ("mark_sent", "mark_rejected", "abandon")]
        self.now += 1
        recent = self._finished(spool)
        self.now += RETENTION_SECONDS
        added = self.add(spool)

        self.assertEqual([self.state(e) for e in expired], [None, None, None])
        self.assertEqual(self.state(recent), ACCEPTED)
        self.assertEqual(self.state(added), PENDING)

    def test_a_pending_row_never_expires(self) -> None:
        spool = self.open_spool()
        event = self.add(spool)
        spool.mark_dispatch_started(self.row_id(event))
        self.now += 100 * RETENTION_SECONDS
        self.add(spool)
        spool = self.reopen()

        self.assertEqual(self.state(event), PENDING)
        self.assertTrue(self._can_request(spool, event))

    def test_starting_removes_all_expired_rows(self) -> None:
        spool = self.open_spool()
        for _ in range(3):
            self._finished(spool)
        self.now += RETENTION_SECONDS + 1

        with patch("services.reported_events._EXPIRED_ROWS_PER_WRITE", 1):
            self.reopen()
        self.assertEqual(self.query("SELECT * FROM reported_events"), [])

    def test_one_addition_removes_only_the_oldest_rows(self) -> None:
        spool = self.open_spool(max_events=1_000)
        first = self._finished(spool)
        self.now += 1
        with closing(sqlite3.connect(str(self.db_path))) as connection:
            connection.executemany(
                "INSERT INTO reported_events VALUES (?, ?, 'C:\\a', ?, 1, 'accepted', ?, 1)",
                ((str(uuid4()), -number, _SHA, self.now) for number in range(1, 151)),
            )
            connection.commit()
        self.now += RETENTION_SECONDS + 1

        for remaining in (51, 0):
            self.add(spool)
            self.assertIsNone(self.state(first))
            self.assertEqual(
                self.query("SELECT COUNT(*) FROM reported_events WHERE state = 'accepted'"),
                [(remaining,)],
            )

    def test_a_failed_addition_brings_the_expired_rows_back(self) -> None:
        spool = self.open_spool()
        event = self._finished(spool)
        self.now += RETENTION_SECONDS + 1
        spool._connection = _CommitFailsOnce(spool._connection)  # type: ignore[assignment]
        with self.assertRaises(EventSpoolError):
            self.add(spool)
        spool.mark_sent(999_999)

        self.assertEqual(self.state(event), ACCEPTED)
        self.assertEqual(spool.pending_count(), 0)

    def test_a_clock_set_back_does_not_lose_rows(self) -> None:
        spool = self.open_spool()
        event = self._finished(spool)
        self.now -= 100 * RETENTION_SECONDS
        self.add(spool)

        self.assertEqual(self.state(event), ACCEPTED)
        self.assertTrue(self._can_request(spool, event))


class RowCapTests(_ReportedTestCase):
    def _accepted(self, spool: EventSpool) -> Dict[str, Any]:
        event = self.add(spool)
        spool.mark_sent(self.row_id(event))
        return event

    def assert_totals_match_the_disk(self, spool: EventSpool) -> None:
        [(rows,)] = self.query("SELECT COUNT(*) FROM reported_events")
        counter = self.query("SELECT value FROM spool_counters")
        self.assertEqual(spool._reported.row_count, rows)
        self.assertEqual(spool.reported_removed_early(), counter[0][0] if counter else 0)

    def test_the_default_cap(self) -> None:
        self.assertEqual(DEFAULT_MAX_REPORTED_ROWS, 100_000)

    def test_the_oldest_final_row_leaves_first(self) -> None:
        """Contează când s-a încheiat evenimentul, nu când a intrat în coadă."""
        spool = self.open_spool(max_rows=3)
        waiting, late = self.add(spool), self.add(spool)
        self.now += 1
        early = self._accepted(spool)
        self.now += 1
        spool.mark_sent(self.row_id(late))
        self.assertEqual(spool.reported_removed_early(), 0)

        with self.assertLogs(self.logger, level="WARNING") as logs:
            newest = self.add(spool)

        self.assertIn("is full (max=3): 1 record(s)", logs.output[0])
        self.assertIsNone(self.state(early))
        self.assertIsNone(spool.find_reported(early["client_event_id"], _SHA))
        self.assertEqual(
            [self.state(event) for event in (waiting, late, newest)],
            [PENDING, ACCEPTED, PENDING],
        )
        self.assertEqual(spool.reported_removed_early(), 1)
        self.assert_totals_match_the_disk(spool)

    def test_pending_rows_may_exceed_the_cap(self) -> None:
        spool = self.open_spool(max_rows=2)
        with self.assertNoLogs(self.logger, level="WARNING"):
            events = [self.add(spool) for _ in range(4)]
        self.assertEqual([self.state(event) for event in events], [PENDING] * 4)
        self.assertEqual(spool.reported_removed_early(), 0)

        # Când se pot șterge, tabela revine la plafon dintr-o singură adăugare.
        for event in events:
            spool.mark_sent(self.row_id(event))
        self.add(spool)
        self.assertEqual(spool._reported.row_count, 2)
        self.assertEqual(spool.reported_removed_early(), 3)
        self.assert_totals_match_the_disk(spool)

    def test_expired_rows_make_room_and_are_not_counted(self) -> None:
        spool = self.open_spool(max_rows=2)
        expired = self._accepted(spool)
        self.now += RETENTION_SECONDS
        recent = self._accepted(spool)
        self.now += 1
        self.add(spool)

        self.assertIsNone(self.state(expired))
        self.assertEqual(self.state(recent), ACCEPTED)
        self.assertEqual(spool.reported_removed_early(), 0)
        self.assert_totals_match_the_disk(spool)

    def test_events_without_a_row_do_not_count(self) -> None:
        spool = self.open_spool(max_rows=1)
        event = self._accepted(spool)
        for _ in range(3):
            spool.enqueue({"event_type": "agent_started"})
        with self.assertLogs(self.logger, level="WARNING"):
            spool.enqueue(dict(event))
            spool.enqueue(_event(file_size=-1))

        self.assertEqual(self.state(event), ACCEPTED)
        self.assertEqual(spool.reported_removed_early(), 0)
        self.assert_totals_match_the_disk(spool)

    def test_the_counter_survives_a_restart(self) -> None:
        spool = self.open_spool(max_rows=1)
        for _ in range(3):
            self._accepted(spool)
        self.assertEqual(spool.reported_removed_early(), 2)

        spool = self.reopen(max_rows=1)
        self.assertEqual(spool.reported_removed_early(), 2)
        self._accepted(spool)
        self.assertEqual(spool.reported_removed_early(), 3)
        self.assert_totals_match_the_disk(spool)

    def test_a_lowered_cap_is_applied_at_startup(self) -> None:
        spool = self.open_spool()
        events = []
        for _ in range(5):
            events.append(self._accepted(spool))
            self.now += 1

        spool = self.reopen(max_rows=2)
        self.assertEqual(
            [self.state(event) for event in events], [None] * 3 + [ACCEPTED] * 2
        )
        self.assertEqual(spool.reported_removed_early(), 3)
        self.assert_totals_match_the_disk(spool)

    def test_a_failed_addition_changes_neither_the_disk_nor_the_totals(self) -> None:
        spool = self.open_spool(max_rows=1)
        event = self._accepted(spool)
        spool._connection = _CommitFailsOnce(spool._connection)  # type: ignore[assignment]
        with self.assertNoLogs(self.logger, level="WARNING"):
            with self.assertRaises(EventSpoolError):
                self.add(spool)
        spool.mark_sent(999_999)

        self.assertEqual(self.state(event), ACCEPTED)
        self.assertEqual(spool._reported.row_count, 1)
        self.assertEqual(spool.reported_removed_early(), 0)
        self.assert_totals_match_the_disk(spool)

    def test_a_full_table_is_not_announced_for_every_event(self) -> None:
        spool = self.open_spool(max_rows=1)
        with patch("services.reported_events._EARLY_REMOVAL_LOG_EVERY", 5):
            with self.assertLogs(self.logger, level="WARNING") as logs:
                for _ in range(12):
                    self._accepted(spool)

        # 11 rânduri șterse: se anunță primul, al cincilea și al zecelea.
        self.assertEqual(spool.reported_removed_early(), 11)
        self.assertEqual(len(logs.output), 3)


class EventsFoundAtStartupTests(_ReportedTestCase):
    def _old_queue(self, *rows: Any) -> None:
        with closing(sqlite3.connect(str(self.db_path))) as connection:
            connection.execute(_OLD_SCHEMA)
            connection.executemany(
                "INSERT INTO event_spool (payload, attempts) VALUES (?, ?)", rows
            )
            connection.commit()

    def _rows(self) -> List[Any]:
        return self.query("SELECT * FROM reported_events ORDER BY spool_id")

    def test_waiting_events_get_a_row(self) -> None:
        never_sent, tried = _event(), _event(sha256=_OTHER_SHA)
        self._old_queue((json.dumps(never_sent), 0), (json.dumps(tried), 3))
        spool = self.open_spool()

        self.assertEqual(
            self._rows(),
            [
                (never_sent["client_event_id"], 1, never_sent["file_path"], _SHA,
                 1234, PENDING, self.now, None),
                (tried["client_event_id"], 2, tried["file_path"], _OTHER_SHA,
                 1234, PENDING, self.now, self.now),
            ],
        )
        self.assertIsNone(spool.find_reported(never_sent["client_event_id"], _SHA))
        self.assertIsNotNone(spool.find_reported(tried["client_event_id"], _OTHER_SHA))

    def test_the_queue_itself_does_not_change(self) -> None:
        self._old_queue((json.dumps(_event()), 2), ('{"event_type": "agent_started"}', 0))
        before = self.query("SELECT * FROM event_spool")
        self.open_spool()

        self.assertEqual(self.query("SELECT * FROM event_spool"), before)

    def test_a_found_event_is_delivered_like_any_other(self) -> None:
        event = _event()
        self._old_queue((json.dumps(event), 0))
        spool = self.open_spool()
        [(row_id, _payload)] = spool.peek_batch(10)
        spool.mark_dispatch_started(row_id)
        spool.mark_sent(row_id)

        self.assertEqual(self.state(event), ACCEPTED)
        self.assertEqual(spool.pending_count(), 0)

    def test_starting_again_adds_and_changes_nothing(self) -> None:
        self._old_queue((json.dumps(_event()), 0), (json.dumps(_event()), 1))
        self.open_spool()
        before = self._rows()
        for _ in range(2):
            self.now += 60
            self.reopen()

        self.assertEqual(self._rows(), before)

    def test_existing_rows_keep_their_state(self) -> None:
        spool = self.open_spool(max_events=2)
        accepted, rejected, abandoned = (self.add(spool) for _ in range(3))
        waiting = self.add(spool)
        self.assertEqual(self.state(accepted), ABANDONED)
        spool.mark_sent(self.row_id(accepted))
        spool.mark_rejected(self.row_id(rejected))
        spool._remove_event(self.row_id(abandoned), spool._reported.mark_abandoned)
        spool.mark_dispatch_started(self.row_id(waiting))
        spool.record_attempt(self.row_id(waiting))
        before = self._rows()

        self.now += 60
        self.reopen(max_events=2)
        self.assertEqual(self._rows(), before)
        self.assertEqual(
            [self.state(event) for event in (accepted, rejected, abandoned, waiting)],
            [ACCEPTED, REJECTED, ABANDONED, PENDING],
        )

    def test_only_the_missing_row_is_added(self) -> None:
        """O versiune veche a rulat între timp și a adăugat un eveniment fără rând."""
        spool = self.open_spool()
        known, added_by_old_agent = self.add(spool), _event()
        self._close_all()
        with closing(sqlite3.connect(str(self.db_path))) as old_agent:
            old_agent.execute(
                "INSERT INTO event_spool (payload) VALUES (?)",
                (json.dumps(added_by_old_agent),),
            )
            old_agent.commit()
        [known_row] = self._rows()

        self.now += 60
        self.open_spool()
        self.assertEqual(self._rows()[0], known_row)
        self.assertEqual(len(self._rows()), 2)
        self.assertEqual(self.state(known), PENDING)
        self.assertEqual(self.state(added_by_old_agent), PENDING)

    def test_unusable_events_do_not_stop_the_agent_from_starting(self) -> None:
        good = _event()
        self._old_queue(
            ("{nu e json", 0),
            ("", 0),
            ("[]", 0),
            ("null", 0),
            ('"text"', 1),
            ('{"event_type": "agent_started"}', 1),
            (json.dumps(_event(sha256="A" * 64)), 0),
            (json.dumps(_event(file_size=2**70)), 0),
            (json.dumps(_event(file_path="C:\\\ud800.exe")), 0),
            (json.dumps(good), 0),
        )
        spool = self.open_spool()

        self.assertEqual(
            self.query("SELECT client_event_id FROM reported_events"),
            [(good["client_event_id"],)],
        )
        self.assertEqual(spool.pending_count(), 10)

    def test_the_same_event_twice_in_the_queue_gets_one_row(self) -> None:
        event = _event()
        self._old_queue((json.dumps(event), 0), (json.dumps(event), 0))
        spool = self.open_spool()

        self.assertEqual([row[1] for row in self._rows()], [1])
        self.assertEqual(spool.pending_count(), 2)

    def test_an_interrupted_start_leaves_no_partial_rows(self) -> None:
        events = [_event(), _event(sha256=_OTHER_SHA)]
        self._old_queue(*((json.dumps(event), 0) for event in events))
        self.reopen()
        with closing(sqlite3.connect(str(self.db_path))) as connection:
            connection.execute("DELETE FROM reported_events")
            connection.execute(
                "CREATE TRIGGER block_second BEFORE INSERT ON reported_events "
                f"WHEN NEW.sha256 = '{_OTHER_SHA}' "
                "BEGIN SELECT RAISE(ABORT, 'insert blocat'); END"
            )
            connection.commit()
        self._close_all()

        with self.assertRaises(EventSpoolError):
            self.open_spool()
        self.assertEqual(self._rows(), [])

        with closing(sqlite3.connect(str(self.db_path))) as connection:
            connection.execute("DROP TRIGGER block_second")
            connection.commit()
        self.open_spool()
        self.assertEqual([self.state(event) for event in events], [PENDING, PENDING])


class KilledProcessTests(_ReportedTestCase):
    """Procesul moare fără close() și fără rollback."""

    def _run_and_die(self, body: str) -> Dict[str, Any]:
        script = (
            "import json, os, sys\n"
            "from services.event_spool import EventSpool\n"
            "spool = EventSpool(db_path=sys.argv[1])\n"
            "spool.enqueue(json.loads(sys.argv[2]))\n"
            "[(row_id, _)] = spool.peek_batch(1)\n"
            f"{body}\n"
            "os._exit(7)\n"
        )
        event = _event()
        finished = subprocess.run(
            [sys.executable, "-c", script, str(self.db_path), json.dumps(event)],
            cwd=_REPO_ROOT,
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(finished.returncode, 7, finished.stderr)
        return event

    def test_between_the_mark_and_the_answer(self) -> None:
        event = self._run_and_die("spool.mark_dispatch_started(row_id)")
        spool = self.open_spool()

        self.assertEqual(spool.pending_count(), 1)
        self.assertEqual(self.state(event), PENDING)
        self.assertIsNotNone(self.started_at(event))

    def test_before_the_transaction_is_confirmed(self) -> None:
        event = self._run_and_die(
            "connection = spool._connection\n"
            "connection.execute('DELETE FROM event_spool')\n"
            "spool._reported.mark_accepted(connection, row_id, 1.0)"
        )
        spool = self.open_spool()

        self.assertEqual(spool.pending_count(), 1)
        self.assertEqual(self.state(event), PENDING)


class ConcurrentUseTests(_ReportedTestCase):
    def test_producers_and_the_consumer_leave_consistent_tables(self) -> None:
        """Amprentarea adaugă, dispatcher-ul golește, iar coada mică evacuează."""
        spool = self.open_spool(max_events=10, max_rows=60)
        self.logger.setLevel(logging.CRITICAL)
        self.addCleanup(self.logger.setLevel, logging.NOTSET)
        failures: List[BaseException] = []
        finished_producing = threading.Event()

        def produce() -> None:
            try:
                for _ in range(60):
                    self.add(spool)
            except BaseException as error:  # noqa: BLE001 - verificată mai jos
                failures.append(error)

        def consume() -> None:
            handled = 0
            try:
                while not finished_producing.is_set() or spool.pending_count():
                    for row_id, payload in spool.peek_batch(5):
                        spool.mark_dispatch_started(row_id)
                        if not spool.find_reported(payload["client_event_id"], _SHA):
                            raise AssertionError("evenimentul marcat a fost refuzat")
                        handled += 1
                        if handled % 7 == 0:
                            spool.mark_rejected(row_id)
                        else:
                            spool.mark_sent(row_id)
            except BaseException as error:  # noqa: BLE001 - verificată mai jos
                failures.append(error)

        producers = [threading.Thread(target=produce, daemon=True) for _ in range(3)]
        consumer = threading.Thread(target=consume, daemon=True)
        for thread in (*producers, consumer):
            thread.start()
        for thread in producers:
            thread.join(60)
        finished_producing.set()
        consumer.join(60)

        self.assertEqual(failures, [])
        self.assertFalse(any(t.is_alive() for t in (*producers, consumer)))
        self.assertEqual(spool.pending_count(), 0)
        self.assertEqual(
            self.query("SELECT COUNT(*) FROM reported_events WHERE state = ?", PENDING),
            [(0,)],
        )
        [(rows,)] = self.query("SELECT COUNT(*) FROM reported_events")
        self.assertEqual(rows, spool._reported.row_count)
        self.assertEqual(rows + spool.reported_removed_early(), 180)


class DispatcherStatesTests(_ReportedTestCase):
    """Dispatcher-ul real peste coada reală; doar rețeaua e înlocuită."""

    def _dispatch(self, spool: EventSpool, send: Any) -> None:
        dispatcher = EventDispatcher(
            spool=spool,
            server_url="http://server",
            agent_id="endpoint-01",
            stop_event=threading.Event(),
            logger=self.logger,
        )
        with patch("services.event_dispatcher.send_event", send), patch.object(
            dispatcher, "_sleep_backoff"
        ):
            dispatcher._dispatch_batch()

    def test_each_answer_leads_to_its_state(self) -> None:
        cases = (
            (FatalTransportError("HTTP 422"), REJECTED),
            (MalformedResponseError("corp inutil"), ACCEPTED),
            (TransportError("timeout"), PENDING),
        )
        spool = self.open_spool()
        for error, expected in cases:
            with self.subTest(type(error).__name__):
                event = self.add(spool)

                def send(server_url, payload, agent_key=None, error=error):
                    raise error

                self._dispatch(spool, send)
                self.assertEqual(self.state(event), expected)

    def test_the_mark_is_on_disk_before_the_event_leaves(self) -> None:
        spool = self.open_spool()
        event = self.add(spool)
        seen: List[Optional[float]] = []

        def send(server_url, payload, agent_key=None):
            seen.append(self.started_at(event))
            return {"status": "ok"}

        self._dispatch(spool, send)
        self.assertEqual(seen, [self.now])

    def test_only_the_events_that_left_are_marked(self) -> None:
        """Lotul are trei evenimente, dar serverul cade la primul."""
        spool = self.open_spool()
        events = [self.add(spool) for _ in range(3)]
        sent: List[Any] = []

        def send(server_url, payload, agent_key=None):
            sent.append(payload["client_event_id"])
            raise TransportError("timeout")

        self._dispatch(spool, send)
        self.assertEqual(sent, [events[0]["client_event_id"]])
        self.assertEqual(
            [self.started_at(event) for event in events], [self.now, None, None]
        )

    def test_events_evicted_while_the_batch_is_sent(self) -> None:
        """
        Cât pleacă primul, coada plină le scoate pe amândouă. Al doilea pleacă
        oricum din memorie, deci primește marcajul deși e deja abandonat.
        """
        spool = self.open_spool(max_events=2)
        events = [self.add(spool), self.add(spool)]
        seen: List[Any] = []

        def send(server_url, payload, agent_key=None):
            event = events[len(seen)]
            if not seen:
                self.add(spool)
                self.add(spool)
            seen.append((self.state(event), self.started_at(event)))
            return {"status": "ok"}

        self._dispatch(spool, send)
        self.assertEqual(seen, [(ABANDONED, self.now), (ABANDONED, self.now)])
        self.assertEqual([self.state(event) for event in events], [ACCEPTED, ACCEPTED])
        self.assertEqual(spool.pending_count(), 2)

    def test_a_mark_that_cannot_be_written_stops_only_its_event(self) -> None:
        """Un eveniment fără rând nu are ce marca, deci pleacă în continuare."""
        spool = self.open_spool()
        spool.enqueue({"event_type": "agent_started"})
        event = self.add(spool)
        spool._connection.execute(
            "CREATE TRIGGER block_mark BEFORE UPDATE ON reported_events "
            "BEGIN SELECT RAISE(ABORT, 'update blocat'); END"
        )
        sent: List[Any] = []

        def send(server_url, payload, agent_key=None):
            sent.append(payload["event_type"])
            return {"status": "ok"}

        with self.assertRaises(EventSpoolError):
            self._dispatch(spool, send)

        self.assertEqual(sent, ["agent_started"])
        self.assertEqual([payload for _id, payload in spool.peek_batch(10)], [event])
        self.assertIsNone(self.started_at(event))


if __name__ == "__main__":
    unittest.main()
