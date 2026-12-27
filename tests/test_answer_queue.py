"""
Coada pe disc a răspunsurilor la cererile de dovezi.
====================================================

De ce există testele acestea:
    Un răspuns pierdut lasă fișierul în așteptare pe server până expiră cererea,
    iar o cerere uitată îl face pe agent să citească din nou același fișier.
    Amândouă trebuie să țină și peste o repornire, și peste o scriere eșuată.
"""

import logging
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
from contextlib import closing
from pathlib import Path
from typing import Any, Dict, List
from uuid import uuid4

from services.event_spool import EventSpool, EventSpoolError


_REPO_ROOT = Path(__file__).resolve().parent.parent


def _answer(**changes: Any) -> Dict[str, Any]:
    payload: Dict[str, Any] = {
        "agent_id": "agent-test",
        "request_id": str(uuid4()),
        "outcome": "content_gone",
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


class _AnswerQueueTestCase(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.db_path = Path(directory.name) / "event_spool.db"
        self.logger = logging.getLogger("test_answer_queue")
        self.logger.addHandler(logging.NullHandler())
        self._open: List[EventSpool] = []
        self.addCleanup(self._close_all)

    def _close_all(self) -> None:
        for spool in self._open:
            connection = spool._connection
            getattr(connection, "inner", connection).close()
        self._open.clear()

    def open_spool(self, max_answer_rows: int = 100, max_events: int = 100) -> EventSpool:
        self._close_all()
        spool = EventSpool(
            db_path=self.db_path,
            max_events=max_events,
            logger=self.logger,
            max_answer_rows=max_answer_rows,
        )
        self._open.append(spool)
        return spool

    def query(self, sql: str, *parameters: Any) -> List[Any]:
        """Doar ce e confirmat pe disc: altă conexiune nu vede tranzacția cozii."""
        with closing(sqlite3.connect(str(self.db_path))) as reader:
            return reader.execute(sql, parameters).fetchall()

    def add(self, spool: EventSpool, **changes: Any) -> Dict[str, Any]:
        answer = _answer(**changes)
        self.assertTrue(spool.enqueue_answer(answer))
        return answer

    def finish_next(self, spool: EventSpool) -> None:
        found = spool.next_answer()
        assert found is not None
        spool.finish_answer(found[0])


class SendingOrderTests(_AnswerQueueTestCase):
    def test_an_empty_queue_has_nothing_to_send(self) -> None:
        self.assertIsNone(self.open_spool().next_answer())

    def test_answers_leave_in_the_order_they_came(self) -> None:
        spool = self.open_spool()
        answers = [self.add(spool) for _ in range(3)]

        for expected in answers:
            found = spool.next_answer()
            assert found is not None
            self.assertEqual(found[1], expected)
            spool.finish_answer(found[0])
        self.assertIsNone(spool.next_answer())

    def test_reading_an_answer_does_not_remove_it(self) -> None:
        spool = self.open_spool()
        self.add(spool)
        self.assertEqual(spool.next_answer(), spool.next_answer())

    def test_answers_and_events_do_not_mix(self) -> None:
        spool = self.open_spool(max_events=1)
        answer = self.add(spool)
        for number in range(3):
            spool.enqueue({"event_type": "agent_startup", "number": number})

        self.assertEqual(spool.pending_count(), 1)
        found = spool.next_answer()
        assert found is not None
        self.assertEqual(found[1], answer)

        spool.finish_answer(found[0])
        self.assertEqual(spool.pending_count(), 1)


class KnownRequestTests(_AnswerQueueTestCase):
    def test_a_request_is_known_before_and_after_its_answer_is_sent(self) -> None:
        spool = self.open_spool()
        answer = self.add(spool)
        self.assertTrue(spool.has_answer(answer["request_id"]))
        self.finish_next(spool)
        self.assertTrue(spool.has_answer(answer["request_id"]))
        self.assertFalse(spool.has_answer(str(uuid4())))

    def test_the_first_answer_to_a_request_is_kept(self) -> None:
        spool = self.open_spool()
        first = self.add(spool)
        second = dict(first, outcome="agent_error")

        self.assertFalse(spool.enqueue_answer(second))
        found = spool.next_answer()
        assert found is not None
        self.assertEqual(found[1], first)

    def test_a_finished_request_cannot_be_answered_again(self) -> None:
        spool = self.open_spool()
        answer = self.add(spool)
        self.finish_next(spool)

        self.assertFalse(spool.enqueue_answer(answer))
        self.assertIsNone(spool.next_answer())

    def test_the_evidence_leaves_the_disk_once_it_is_sent(self) -> None:
        spool = self.open_spool()
        self.add(spool, outcome="ok", vector="AQL/", extractor_version="1+a+b")
        self.finish_next(spool)
        self.assertEqual(self.query("SELECT payload FROM disclosure_answers"), [(None,)])


class RowLimitTests(_AnswerQueueTestCase):
    def test_sent_answers_are_forgotten_before_unsent_ones(self) -> None:
        spool = self.open_spool(max_answer_rows=3)
        unsent_and_oldest = self.add(spool)
        sent = [self.add(spool), self.add(spool)]
        for answer in sent:
            [(row_id,)] = self.query(
                "SELECT id FROM disclosure_answers WHERE request_id = ?",
                answer["request_id"],
            )
            spool.finish_answer(row_id)

        with self.assertNoLogs(self.logger, logging.WARNING):
            newest = self.add(spool)

        self.assertTrue(spool.has_answer(unsent_and_oldest["request_id"]))
        self.assertFalse(spool.has_answer(sent[0]["request_id"]))
        self.assertTrue(spool.has_answer(sent[1]["request_id"]))
        self.assertTrue(spool.has_answer(newest["request_id"]))

    def test_a_table_full_of_unsent_answers_drops_the_oldest_and_says_so(self) -> None:
        spool = self.open_spool(max_answer_rows=2)
        oldest, middle = self.add(spool), self.add(spool)

        with self.assertLogs(self.logger, logging.WARNING) as logs:
            newest = self.add(spool)

        self.assertIn("dropped 1 unsent answer(s)", logs.output[0])
        self.assertFalse(spool.has_answer(oldest["request_id"]))
        self.assertTrue(spool.has_answer(middle["request_id"]))
        self.assertTrue(spool.has_answer(newest["request_id"]))

    def test_a_lower_limit_is_reached_at_the_next_answer(self) -> None:
        spool = self.open_spool()
        for _ in range(5):
            self.add(spool)

        spool = self.open_spool(max_answer_rows=2)
        self.add(spool)
        self.assertEqual(self.query("SELECT COUNT(*) FROM disclosure_answers"), [(2,)])


class WrongInputTests(_AnswerQueueTestCase):
    def test_an_answer_without_a_usable_request_id_is_refused(self) -> None:
        spool = self.open_spool()
        without = _answer()
        del without["request_id"]
        for payload in (
            without,
            _answer(request_id=None),
            _answer(request_id=""),
            _answer(request_id=7),
        ):
            with self.subTest(payload=payload):
                with self.assertRaises(ValueError):
                    spool.enqueue_answer(payload)
        self.assertEqual(self.query("SELECT COUNT(*) FROM disclosure_answers"), [(0,)])

    def test_a_request_id_that_cannot_be_stored_leaves_nothing_behind(self) -> None:
        """SQLite refuză un surogat nepereche cu o eroare care nu e a lui."""
        spool = self.open_spool()
        with self.assertRaises(UnicodeEncodeError):
            spool.enqueue_answer(_answer(request_id="\ud800"))
        self.add(spool)
        self.assertEqual(self.query("SELECT COUNT(*) FROM disclosure_answers"), [(1,)])

    def test_unreadable_answers_do_not_block_the_next_one(self) -> None:
        spool = self.open_spool()
        damaged = [self.add(spool) for _ in range(3)]
        good = self.add(spool)
        with closing(sqlite3.connect(str(self.db_path))) as writer:
            for answer, text in zip(damaged, ('{"agent', "[1, 2]", "null")):
                writer.execute(
                    "UPDATE disclosure_answers SET payload = ? WHERE request_id = ?",
                    (text, answer["request_id"]),
                )
            writer.commit()

        with self.assertLogs(self.logger, logging.ERROR) as logs:
            found = spool.next_answer()

        assert found is not None
        self.assertEqual(found[1], good)
        self.assertEqual(len(logs.output), 3)

    def test_finishing_an_answer_that_is_gone_changes_nothing(self) -> None:
        spool = self.open_spool()
        answer = self.add(spool)
        spool.finish_answer(999)
        found = spool.next_answer()
        assert found is not None
        self.assertEqual(found[1], answer)


class FailureTests(_AnswerQueueTestCase):
    def fail_next_commit(self, spool: EventSpool) -> None:
        spool._connection = _CommitFailsOnce(spool._connection)  # type: ignore[assignment]

    def test_an_answer_that_was_not_saved_is_not_known(self) -> None:
        spool = self.open_spool()
        self.fail_next_commit(spool)
        answer = _answer()

        with self.assertRaises(EventSpoolError):
            spool.enqueue_answer(answer)

        self.assertFalse(spool.has_answer(answer["request_id"]))
        self.assertTrue(spool.enqueue_answer(answer))

    def test_a_dropped_answer_is_announced_only_after_it_is_dropped(self) -> None:
        spool = self.open_spool(max_answer_rows=1)
        kept = self.add(spool)
        self.fail_next_commit(spool)

        with self.assertNoLogs(self.logger, logging.WARNING):
            with self.assertRaises(EventSpoolError):
                spool.enqueue_answer(_answer())
        self.assertTrue(spool.has_answer(kept["request_id"]))

    def test_an_answer_that_could_not_be_finished_is_sent_again(self) -> None:
        spool = self.open_spool()
        self.add(spool)
        found = spool.next_answer()
        assert found is not None
        self.fail_next_commit(spool)

        with self.assertRaises(EventSpoolError):
            spool.finish_answer(found[0])
        self.assertEqual(spool.next_answer(), found)

    def test_a_closed_database_is_reported_as_a_spool_error(self) -> None:
        spool = self.open_spool()
        spool.close()
        for operation in (
            lambda: spool.enqueue_answer(_answer()),
            spool.next_answer,
            lambda: spool.finish_answer(1),
            lambda: spool.has_answer("x"),
        ):
            with self.assertRaises(EventSpoolError):
                operation()


class RestartTests(_AnswerQueueTestCase):
    def test_answers_and_known_requests_survive_a_restart(self) -> None:
        spool = self.open_spool()
        sent, unsent = self.add(spool), self.add(spool)
        self.finish_next(spool)

        spool = self.open_spool()
        self.assertTrue(spool.has_answer(sent["request_id"]))
        found = spool.next_answer()
        assert found is not None
        self.assertEqual(found[1], unsent)

    def test_an_answer_survives_a_sudden_exit(self) -> None:
        """Procesul copil iese cu os._exit(), fără close() și fără rollback."""
        script = (
            "import os, sys\n"
            "from services.event_spool import EventSpool\n"
            "spool = EventSpool(db_path=sys.argv[1])\n"
            "spool.enqueue_answer({'request_id': 'r-1', 'outcome': 'ok'})\n"
            "os._exit(7)\n"
        )
        finished = subprocess.run(
            [sys.executable, "-c", script, str(self.db_path)],
            cwd=_REPO_ROOT,
            timeout=60,
        )
        self.assertEqual(finished.returncode, 7)
        found = self.open_spool().next_answer()
        assert found is not None
        self.assertEqual(found[1], {"request_id": "r-1", "outcome": "ok"})

    def test_a_database_from_before_the_table_keeps_its_events(self) -> None:
        spool = self.open_spool()
        spool.enqueue({"event_type": "agent_startup"})
        self._close_all()
        with closing(sqlite3.connect(str(self.db_path))) as writer:
            writer.execute("DROP TABLE disclosure_answers")
            writer.commit()

        spool = self.open_spool()
        self.assertEqual(spool.pending_count(), 1)
        self.add(spool)


class ThreadTests(_AnswerQueueTestCase):
    def test_answers_and_events_written_together_are_all_kept(self) -> None:
        """Calculul, amprentarea și trimiterea folosesc baza din fire diferite."""
        spool = self.open_spool(max_answer_rows=1_000, max_events=1_000)
        failures: List[BaseException] = []

        def repeat(write) -> None:
            try:
                for _ in range(40):
                    write()
            except BaseException as error:
                failures.append(error)

        threads = [
            threading.Thread(target=repeat, args=(write,))
            for write in (
                lambda: spool.enqueue_answer(_answer()),
                lambda: spool.enqueue_answer(_answer()),
                lambda: spool.enqueue({"event_type": "agent_startup"}),
            )
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=60)

        self.assertEqual(failures, [])
        self.assertEqual(self.query("SELECT COUNT(*) FROM disclosure_answers"), [(80,)])
        self.assertEqual(spool.pending_count(), 40)


if __name__ == "__main__":
    unittest.main()
