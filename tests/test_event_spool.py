"""
O scriere eșuată în coada de evenimente nu lasă nicio urmă.
============================================================

De ce există testele acestea:
    sqlite3 deschide singur o tranzacție la prima modificare, iar coada
    folosește o singură conexiune partajată între thread-uri. Fără rollback
    după o eroare, ce reușise înaintea ei rămânea în tranzacție: peek_batch()
    vedea deja rândul, iar următorul commit(), de pe orice thread, îl
    confirma. O adăugare raportată ca eșuată ajungea astfel pe disc, peste
    plafonul cozii, și putea fi trimisă la server.

Cum se provoacă eroarea:
    - Un trigger BEFORE DELETE cu RAISE(ABORT) face evicția să eșueze pe
      SQLite real. ABORT anulează doar instrucțiunea curentă, nu și
      tranzacția, exact ca o eroare parțială de felul SQLITE_FULL.
    - Un commit() care eșuează (disc plin, eroare de I/O) nu se poate provoca
      fiabil pe un disc real, așa că o conexiune-paravan îl face să ridice o
      singură dată; restul apelurilor merg la SQLite real.

Ce e confirmat pe disc se numără dintr-o conexiune separată, care nu vede
tranzacția deschisă a cozii.
"""

import logging
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest import mock

from services.event_spool import EventSpool, EventSpoolError


class _CommitFailsOnce:
    """Conexiune-paravan: următorul commit() ridică, restul merge la SQLite."""

    def __init__(self, inner: sqlite3.Connection, rollback_fails: bool = False):
        self.inner = inner
        self.rollback_fails = rollback_fails
        self.commit_should_fail = True

    def commit(self) -> None:
        if self.commit_should_fail:
            self.commit_should_fail = False
            raise sqlite3.OperationalError("disk I/O error (simulat)")
        self.inner.commit()

    def rollback(self) -> None:
        if self.rollback_fails:
            raise sqlite3.OperationalError("rollback failed (simulat)")
        self.inner.rollback()

    def __getattr__(self, name):
        return getattr(self.inner, name)


class _SpoolTestCase(unittest.TestCase):
    """Coada reală, cu plafonul 1, și uneltele care îi provoacă erori."""

    def setUp(self) -> None:
        self._directory = tempfile.TemporaryDirectory()
        self.db_path = Path(self._directory.name) / "event_spool.db"
        self.logger = logging.getLogger("test_event_spool")
        self.spool = EventSpool(db_path=self.db_path, max_events=1, logger=self.logger)

    def tearDown(self) -> None:
        connection = self.spool._connection
        inner = getattr(connection, "inner", connection)
        inner.close()
        self._directory.cleanup()

    def _committed_rows(self):
        with closing(sqlite3.connect(str(self.db_path))) as reader:
            return reader.execute(
                "SELECT payload, attempts FROM event_spool ORDER BY id"
            ).fetchall()

    def _commit_through_another_operation(self) -> None:
        # Ștergerea unui id inexistent nu schimbă nimic, dar face commit(),
        # deci ar confirma orice rămăsese dintr-o tranzacție neanulată.
        self.spool.mark_sent(999_999)

    def _block_deletes(self) -> None:
        self.spool._connection.execute(
            "CREATE TRIGGER block_delete BEFORE DELETE ON event_spool "
            "BEGIN SELECT RAISE(ABORT, 'delete blocat'); END"
        )
        self.spool._connection.commit()

    def _fail_next_commit(self, rollback_fails: bool = False) -> None:
        self.spool._connection = _CommitFailsOnce(
            self.spool._connection, rollback_fails=rollback_fails
        )

    def _only_row_id(self) -> int:
        [(row_id, _payload)] = self.spool.peek_batch(10)
        return row_id


class FailedWriteLeavesNoTraceTests(_SpoolTestCase):
    def test_failed_eviction_does_not_keep_the_new_event(self) -> None:
        self.spool.enqueue({"n": 1})
        self._block_deletes()

        with self.assertRaises(EventSpoolError):
            self.spool.enqueue({"n": 2})

        self.assertEqual([payload for _id, payload in self.spool.peek_batch(10)], [{"n": 1}])
        self.assertEqual(self.spool.pending_count(), 1)

        self.spool.record_attempt(self._only_row_id())
        self.assertEqual(self._committed_rows(), [('{"n": 1}', 1)])

    def test_failed_commit_in_enqueue_does_not_keep_the_event(self) -> None:
        self._fail_next_commit()

        with self.assertRaises(EventSpoolError):
            self.spool.enqueue({"n": 1})

        self.assertEqual(self.spool.pending_count(), 0)

        self._commit_through_another_operation()
        self.assertEqual(self._committed_rows(), [])

    def test_failed_commit_in_mark_sent_keeps_the_event(self) -> None:
        self.spool.enqueue({"n": 1})
        row_id = self._only_row_id()
        self._fail_next_commit()

        with self.assertRaises(EventSpoolError):
            self.spool.mark_sent(row_id)

        self.assertEqual(self._only_row_id(), row_id)

        self.spool.record_attempt(row_id)
        self.assertEqual(self._committed_rows(), [('{"n": 1}', 1)])

    def test_failed_commit_in_record_attempt_does_not_count(self) -> None:
        self.spool.enqueue({"n": 1})
        row_id = self._only_row_id()
        self._fail_next_commit()

        with self.assertRaises(EventSpoolError):
            self.spool.record_attempt(row_id)

        self._commit_through_another_operation()
        self.assertEqual(self._committed_rows(), [('{"n": 1}', 0)])

    def test_failed_rollback_is_logged_and_the_original_error_wins(self) -> None:
        self._fail_next_commit(rollback_fails=True)

        with self.assertLogs(self.logger, level="ERROR") as logs:
            with self.assertRaises(EventSpoolError) as raised:
                self.spool.enqueue({"n": 1})

        self.assertIn("disk I/O error", str(raised.exception))
        self.assertTrue(any("rollback failed" in line for line in logs.output))

    def test_text_that_sqlite_cannot_write_leaves_no_transaction_open(self) -> None:
        with self.assertRaises(UnicodeEncodeError):
            self.spool.enqueue({"n": "\ud800"})

        self.assertFalse(self.spool._connection.in_transaction)
        self.spool.enqueue({"n": 1})
        self.assertEqual(self._committed_rows(), [('{"n": 1}', 0)])

    def test_an_exception_that_is_not_from_sqlite_undoes_the_write(self) -> None:
        """
        Excepția vine după INSERT sau DELETE, deci fără rollback rândul ar
        aștepta în tranzacție și l-ar confirma următoarea scriere.
        """
        self.spool.enqueue({"n": 1})
        row_id = self._only_row_id()
        writes = {
            "add": lambda: self.spool.enqueue({"n": 2}),
            "mark_accepted": lambda: self.spool.mark_sent(row_id),
            "mark_rejected": lambda: self.spool.mark_rejected(row_id),
            "mark_dispatch_started": lambda: self.spool.mark_dispatch_started(row_id),
        }

        for method, write in writes.items():
            for error in (RuntimeError("neașteptat"), KeyboardInterrupt()):
                with self.subTest(method, error=type(error).__name__):
                    with mock.patch.object(self.spool._reported, method, side_effect=error):
                        with self.assertRaises(type(error)) as raised:
                            write()

                    self.assertIs(raised.exception, error)
                    self.assertFalse(self.spool._connection.in_transaction)
                    self._commit_through_another_operation()
                    self.assertEqual(self._committed_rows(), [('{"n": 1}', 0)])

    def test_a_row_id_too_large_for_sqlite_leaves_no_transaction_open(self) -> None:
        for write in (self.spool.record_attempt, self.spool.mark_sent):
            with self.subTest(write.__name__):
                with self.assertRaises(OverflowError):
                    write(2**63)
                self.assertFalse(self.spool._connection.in_transaction)


class DropMessagesFollowTheCommitTests(_SpoolTestCase):
    """
    Jurnalul anunță o eliminare doar după ce ea e confirmată pe disc.

    Un mesaj scris înaintea commit-ului rămânea în jurnal și când commit-ul
    eșua, deși rollback-ul anulase ștergerea: jurnalul spunea că s-au pierdut
    evenimente care erau încă în coadă și aveau să ajungă la server.
    """

    def _insert_corrupted_row(self) -> None:
        self.spool._connection.execute(
            "INSERT INTO event_spool (payload) VALUES ('{nu e json')"
        )
        self.spool._connection.commit()

    def test_a_confirmed_eviction_is_announced(self) -> None:
        self.spool.enqueue({"n": 1})

        with self.assertLogs(self.logger, level="WARNING") as logs:
            self.spool.enqueue({"n": 2})

        self.assertTrue(any("dropped 1 oldest" in line for line in logs.output))
        self.assertEqual(self._committed_rows(), [('{"n": 2}', 0)])

    def test_a_failed_commit_does_not_announce_an_eviction(self) -> None:
        self.spool.enqueue({"n": 1})
        self._fail_next_commit()

        with self.assertNoLogs(self.logger, level="WARNING"):
            with self.assertRaises(EventSpoolError):
                self.spool.enqueue({"n": 2})

        self.assertEqual(self._committed_rows(), [('{"n": 1}', 0)])

    def test_a_corrupted_row_is_announced_only_once_deleted(self) -> None:
        self._insert_corrupted_row()

        with self.assertLogs(self.logger, level="ERROR") as logs:
            self.assertEqual(self.spool.peek_batch(10), [])

        self.assertTrue(any("Dropped corrupted" in line for line in logs.output))
        self.assertEqual(self._committed_rows(), [])

    def test_a_corrupted_row_that_could_not_be_deleted_is_not_announced(self) -> None:
        self._insert_corrupted_row()
        self._fail_next_commit()

        with self.assertNoLogs(self.logger, level="ERROR"):
            with self.assertRaises(EventSpoolError):
                self.spool.peek_batch(10)

        self.assertEqual(self._committed_rows(), [("{nu e json", 0)])


if __name__ == "__main__":
    unittest.main()
