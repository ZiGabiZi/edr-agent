"""
Evidența fișierelor știute: ce s-a raportat la fiecare cale.
============================================================

De ce există testele acestea:
    După evidență, agentul hotărăște că un fișier nu mai trebuie raportat. Un rând
    rămas după un eveniment pierdut ar ascunde fișierul: serverul nu l-a aflat, iar
    agentul crede că da. Un rând lipsă costă doar o citire și un eveniment în plus.
"""

import logging
import os
import sqlite3
import tempfile
import threading
import unittest
from contextlib import closing
from pathlib import Path
from typing import Any, Dict, Optional
from unittest.mock import patch

from services import known_files
from services.event_spool import EventSpool, EventSpoolError
from services.file_event import build_file_event_payload
from services.known_files import ChangeMarks, KnownFile


_SHA = "a" * 64
_OTHER_SHA = "b" * 64
_PATH = "C:\\zona\\fișier.exe"
_OTHER_PATH = "C:\\zona\\altul.exe"
_MARKS = ChangeMarks(
    file_size=1234,
    modified_at=134_000_000_000_000_000,
    changed_at=134_000_000_000_000_001,
    file_id=str(2**64 - 1),
    usn=90_000_000_000,
)
_NEW_MARKS = _MARKS._replace(changed_at=_MARKS.changed_at + 1, usn=90_000_000_100)


def _event(file_path: str = _PATH, sha256: Optional[str] = _SHA) -> Dict[str, Any]:
    return build_file_event_payload(
        agent_id="agent",
        event_type="file_created",
        file_path=file_path,
        agent_instance_id="instanta",
        sha256=sha256,
        hash_status="ok" if sha256 is not None else "unreadable",
        file_size=1234,
    )


class _KnownFilesTestCase(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.db_path = Path(directory.name) / "event_spool.db"
        self.logger = logging.getLogger("test_known_files")
        self.logger.addHandler(logging.NullHandler())
        self.logger.propagate = False
        self.spool = self.open_spool()
        self.addCleanup(lambda: self.spool.close())

    def open_spool(self, max_events: int = 100) -> EventSpool:
        return EventSpool(db_path=self.db_path, max_events=max_events, logger=self.logger)

    def restart(self, max_events: int = 100) -> None:
        self.spool.close()
        self.spool = self.open_spool(max_events)

    def report(self, event: Dict[str, Any], marks: Optional[ChangeMarks] = None) -> int:
        """Pune evenimentul în coadă și îi întoarce numărul."""
        self.spool.enqueue(event, marks)
        return self.spool.peek_batch(1_000)[-1][0]

    def found(
        self,
        sha256: Optional[str] = _SHA,
        marks: Optional[ChangeMarks] = _NEW_MARKS,
        known_before: Optional[KnownFile] = None,
    ) -> bool:
        """Ce face scanarea după ce a citit fișierul de la _PATH."""
        return self.spool.enqueue_found(_event(sha256=sha256), marks, known_before)

    def known_hash(self, file_path: str = _PATH) -> Optional[str]:
        known = self.spool.known_file(file_path)
        return known.sha256 if known is not None else None


class WhatIsKnownTests(_KnownFilesTestCase):
    def test_a_file_is_known_from_the_moment_its_event_is_queued(self) -> None:
        self.assertIsNone(self.spool.known_file(_PATH))

        self.report(_event())

        self.assertEqual(self.spool.known_file(_PATH), KnownFile("ok", _SHA, None))
        self.assertIsNone(self.spool.known_file(_OTHER_PATH))

    def test_it_stays_known_after_the_server_accepts_it(self) -> None:
        self.spool.mark_sent(self.report(_event()))
        self.assertEqual(self.known_hash(), _SHA)

        self.restart()
        self.assertEqual(self.known_hash(), _SHA)

    def test_the_last_result_replaces_the_previous_one(self) -> None:
        self.report(_event(), _MARKS)
        self.report(_event(sha256=_OTHER_SHA))
        self.assertEqual(self.spool.known_file(_PATH), KnownFile("ok", _OTHER_SHA, None))

        # Fișierul n-a mai putut fi citit: și asta e un rezultat raportat.
        self.report(_event(sha256=None))
        self.assertEqual(self.spool.known_file(_PATH), KnownFile("unreadable", None, None))

    def test_the_marks_come_back_exactly_and_never_leave_the_agent(self) -> None:
        for marks in (_MARKS, _MARKS._replace(usn=None), _MARKS._replace(file_size=0)):
            with self.subTest(marks=marks):
                event = _event()
                self.report(event, marks)

                known = self.spool.known_file(_PATH)
                self.assertEqual(known, KnownFile("ok", _SHA, marks))
                self.assertEqual(self.spool.peek_batch(1_000)[-1][1], event)

    @unittest.skipUnless(os.name == "nt", "doar Windows confundă literele mari cu cele mici")
    def test_the_same_path_in_other_letters_is_the_same_file(self) -> None:
        self.report(_event("C:\\Zona\\FIȘIER.exe"))
        self.report(_event("c:\\zona\\fișier.EXE", _OTHER_SHA))

        self.assertEqual(self.known_hash("C:\\ZONA\\Fișier.Exe"), _OTHER_SHA)

    def test_a_name_that_cannot_be_written_in_utf8_is_found(self) -> None:
        self.report(_event("C:\\zona\\\ud800.exe"))

        self.assertEqual(self.known_hash("C:\\zona\\\ud800.exe"), _SHA)
        self.assertIsNone(self.known_hash("C:\\zona\\\ud801.exe"))

    def test_an_event_without_a_file_changes_nothing(self) -> None:
        self.report(_event())
        self.report({"event_type": "agent_startup", "agent_id": "agent"})

        self.assertEqual(self.known_hash(), _SHA)


class FoundFilesTests(_KnownFilesTestCase):
    """Un fișier găsit la scanare se raportează doar dacă serverul nu-l știe așa."""

    def test_an_unknown_file_is_reported(self) -> None:
        event = _event()

        self.assertTrue(self.spool.enqueue_found(event, _MARKS, None))

        self.assertEqual([sent for _, sent in self.spool.peek_batch(10)], [event])
        self.assertEqual(self.spool.known_file(_PATH), KnownFile("ok", _SHA, _MARKS))

    def test_the_known_content_only_changes_the_marks(self) -> None:
        for marks in (_MARKS, None):
            with self.subTest(marks=marks):
                self.spool.mark_sent(self.report(_event(), marks))

                self.assertFalse(self.found(known_before=KnownFile("ok", _SHA, marks)))

                self.assertEqual(self.spool.pending_count(), 0)
                self.restart()
                known = self.spool.known_file(_PATH)
                self.assertEqual(known, KnownFile("ok", _SHA, _NEW_MARKS))

    def test_marks_that_could_not_be_read_do_not_erase_the_old_ones(self) -> None:
        self.report(_event(), _MARKS)
        known = KnownFile("ok", _SHA, _MARKS)

        self.assertFalse(self.found(marks=None, known_before=known))

        self.assertEqual(self.spool.known_file(_PATH), known)

    def test_marks_that_did_not_change_are_not_written_again(self) -> None:
        self.report(_event(), _MARKS)
        known = KnownFile("ok", _SHA, _MARKS)
        written = self.spool._connection.total_changes

        self.assertFalse(self.found(marks=_MARKS, known_before=known))

        self.assertEqual(self.spool._connection.total_changes, written)

    def test_other_files_keep_their_marks(self) -> None:
        self.report(_event(_OTHER_PATH), _MARKS)
        self.report(_event(), _MARKS)

        self.found(known_before=KnownFile("ok", _SHA, _MARKS))

        other = self.spool.known_file(_OTHER_PATH)
        self.assertEqual(other, KnownFile("ok", _SHA, _MARKS))

    def test_new_marks_do_not_stand_for_a_confirmation(self) -> None:
        row_id = self.report(_event(), _MARKS)
        self.assertFalse(self.found(known_before=KnownFile("ok", _SHA, _MARKS)))

        self.spool.mark_rejected(row_id)

        self.assertIsNone(self.known_hash())

    def test_a_changed_content_is_reported(self) -> None:
        self.spool.mark_sent(self.report(_event(), _MARKS))

        self.assertTrue(self.found(_OTHER_SHA, known_before=KnownFile("ok", _SHA, _MARKS)))

        self.assertEqual(self.spool.pending_count(), 1)
        known = self.spool.known_file(_PATH)
        self.assertEqual(known, KnownFile("ok", _OTHER_SHA, _NEW_MARKS))

    def test_a_file_that_stays_unreadable_is_reported_once(self) -> None:
        self.report(_event(), _MARKS)

        before = self.spool.known_file(_PATH)
        self.assertTrue(self.found(None, None, before))
        before = self.spool.known_file(_PATH)
        self.assertFalse(self.found(None, None, before))

        # Alt motiv, tot fără amprentă, e un rezultat nou.
        too_large = {**_event(sha256=None), "hash_status": "too_large"}
        self.assertTrue(self.spool.enqueue_found(too_large, None, before))
        self.assertTrue(self.found(known_before=self.spool.known_file(_PATH)))

    def test_a_live_report_during_the_read_wins(self) -> None:
        for known_before in (
            None,
            KnownFile("ok", "c" * 64, _MARKS),
            # Conținutul s-a schimbat și a revenit; doar semnele arată raportul nou.
            KnownFile("ok", _SHA, _NEW_MARKS),
        ):
            with self.subTest(known_before=known_before):
                self.report(_event(), _MARKS)
                queued = self.spool.pending_count()

                self.assertFalse(self.found(_OTHER_SHA, known_before=known_before))
                # Nici semnele: ar fi ale altei citiri decât amprenta de lângă ele.
                self.assertFalse(self.found(known_before=known_before))

                self.assertEqual(self.spool.pending_count(), queued)
                known = self.spool.known_file(_PATH)
                self.assertEqual(known, KnownFile("ok", _SHA, _MARKS))

    def test_a_live_report_cannot_slip_in_after_the_check(self) -> None:
        live = threading.Thread(
            target=self.spool.enqueue, args=(_event(sha256=_OTHER_SHA), _NEW_MARKS)
        )
        find = known_files.find

        def find_while_the_monitor_reports(*args: Any) -> Optional[KnownFile]:
            known = find(*args)
            live.start()
            live.join(0.2)
            self.assertTrue(live.is_alive())
            return known

        with patch.object(known_files, "find", find_while_the_monitor_reports):
            self.assertTrue(self.found(marks=_MARKS))
        live.join(10)

        sent = [event["sha256"] for _, event in self.spool.peek_batch(10)]
        self.assertEqual(sent, [_SHA, _OTHER_SHA])
        self.assertEqual(self.known_hash(), _OTHER_SHA)

    def test_an_event_lost_during_the_read_is_sent_again(self) -> None:
        row_id = self.report(_event(), _MARKS)
        before = self.spool.known_file(_PATH)
        self.spool.mark_rejected(row_id)

        self.assertTrue(self.found(known_before=before))

    def test_a_name_that_cannot_be_written_in_utf8_is_reported_once(self) -> None:
        file_path = "C:\\zona\\\ud800.exe"
        self.assertTrue(self.spool.enqueue_found(_event(file_path), _MARKS, None))

        before = self.spool.known_file(file_path)
        self.assertEqual(before, KnownFile("ok", _SHA, _MARKS))
        self.assertFalse(self.spool.enqueue_found(_event(file_path), _MARKS, before))

    def test_a_found_file_that_overfills_the_queue_is_announced(self) -> None:
        self.restart(max_events=1)
        self.report(_event(_OTHER_PATH))

        with self.assertLogs(self.logger, "WARNING") as logs:
            self.assertTrue(self.found())

        self.assertIn("dropped 1 oldest event(s)", logs.output[0])
        self.assertIsNone(self.known_hash(_OTHER_PATH))


class LostEventsTests(_KnownFilesTestCase):
    """Un eveniment care nu ajunge la server lasă fișierul neraportat."""

    def test_an_event_dropped_from_the_full_queue(self) -> None:
        self.restart(max_events=1)
        self.report(_event())
        self.report(_event(_OTHER_PATH))

        self.assertIsNone(self.known_hash(_PATH))
        self.assertEqual(self.known_hash(_OTHER_PATH), _SHA)

        self.restart()
        self.assertIsNone(self.known_hash(_PATH))

    def test_an_event_rejected_by_the_server(self) -> None:
        self.spool.mark_rejected(self.report(_event()))

        self.assertIsNone(self.known_hash())

    def test_a_corrupted_event(self) -> None:
        self.report(_event())
        with closing(sqlite3.connect(self.db_path)) as other, other:
            other.execute("UPDATE event_spool SET payload = '{'")
        self.assertEqual(self.spool.peek_batch(10), [])

        self.assertIsNone(self.known_hash())

    def test_an_event_accepted_after_it_was_dropped(self) -> None:
        # Dispatcher-ul îl avea deja în memorie când coada plină l-a scos de pe disc.
        self.restart(max_events=1)
        in_flight = self.report(_event())
        self.report(_event(_OTHER_PATH))
        self.assertIsNone(self.known_hash(_PATH))

        self.spool.mark_sent(in_flight)

        self.assertEqual(self.known_hash(_PATH), _SHA)

    def test_an_older_event_does_not_decide_for_the_newer_one(self) -> None:
        older = self.report(_event())
        newer = self.report(_event(sha256=_OTHER_SHA))

        self.spool.mark_rejected(older)
        self.assertEqual(self.known_hash(), _OTHER_SHA)

        older, newer = newer, self.report(_event())
        self.spool.mark_rejected(newer)
        self.spool.mark_sent(older)
        self.assertIsNone(self.known_hash())


class WrongInputTests(_KnownFilesTestCase):
    def test_values_that_are_not_text_change_nothing(self) -> None:
        self.spool.mark_sent(self.report(_event()))

        for change in (
            {"file_path": None},
            {"file_path": 7},
            {"file_path": [_PATH]},
            {"hash_status": None},
            {"hash_status": 7},
            {"sha256": 7},
            {"sha256": {"hex": _SHA}},
        ):
            with self.subTest(change=change):
                event = {**_event(sha256=_OTHER_SHA), **change}
                row_id = self.report(event)

                # Evenimentul rămâne în coadă; serverul hotărăște ce face cu el.
                self.assertEqual(self.spool.peek_batch(1), [(row_id, event)])
                self.assertEqual(self.known_hash(), _SHA)
                self.spool.mark_rejected(row_id)

    def test_a_payload_that_is_not_an_object(self) -> None:
        payload: Any = [_PATH, _SHA]
        self.report(payload)

        self.assertEqual(self.spool.pending_count(), 1)
        self.assertIsNone(self.known_hash())

    def test_a_found_file_without_a_path_or_a_status_is_refused(self) -> None:
        for change in ({"file_path": None}, {"file_path": 7}, {"hash_status": None}):
            with self.subTest(change=change):
                with self.assertRaises(ValueError):
                    self.spool.enqueue_found({**_event(), **change}, _MARKS, None)
        with self.assertRaises(ValueError):
            self.spool.enqueue_found({}, _MARKS, None)

        self.assertEqual(self.spool.pending_count(), 0)


class FailedWritesTests(_KnownFilesTestCase):
    """Evenimentul și rândul lui se scriu sau se anulează împreună."""

    def test_a_table_error_cancels_the_event_too(self) -> None:
        self.report(_event())
        with patch.object(
            known_files, "remember", side_effect=sqlite3.OperationalError("simulat")
        ):
            with self.assertRaises(EventSpoolError):
                self.spool.enqueue(_event(sha256=_OTHER_SHA))

        self.assertEqual(self.spool.pending_count(), 1)
        self.assertEqual(self.known_hash(), _SHA)

    def test_an_error_after_the_row_was_written_brings_the_old_one_back(self) -> None:
        self.report(_event())
        with patch.object(
            self.spool, "_evict_oldest_if_full_locked", side_effect=RuntimeError("simulat")
        ):
            with self.assertRaises(RuntimeError):
                self.spool.enqueue(_event(sha256=_OTHER_SHA))

        self.assertEqual(self.spool.pending_count(), 1)
        self.assertEqual(self.known_hash(), _SHA)

    def test_an_acceptance_that_fails_to_be_written_does_not_count(self) -> None:
        row_id = self.report(_event())
        with patch.object(
            known_files, "confirm", side_effect=sqlite3.OperationalError("simulat")
        ):
            with self.assertRaises(EventSpoolError):
                self.spool.mark_sent(row_id)
        self.assertEqual(self.spool.pending_count(), 1)

        self.spool.mark_rejected(row_id)
        self.assertIsNone(self.known_hash())

    def test_a_read_error_is_not_an_unknown_file(self) -> None:
        self.spool.close()

        with self.assertRaises(EventSpoolError):
            self.spool.known_file(_PATH)
        with self.assertRaises(EventSpoolError):
            self.found()

    def test_new_marks_that_fail_to_be_written_leave_the_old_ones(self) -> None:
        self.report(_event(), _MARKS)
        known = KnownFile("ok", _SHA, _MARKS)
        with patch.object(self.spool, "_connection", _FailingCommit(self.spool)):
            with self.assertRaises(EventSpoolError):
                self.found(known_before=known)

        self.assertEqual(self.spool.known_file(_PATH), known)


class OldDatabaseTests(_KnownFilesTestCase):
    def test_a_database_without_the_table_gets_one(self) -> None:
        self.report(_event())
        self.spool.close()
        with closing(sqlite3.connect(self.db_path)) as other, other:
            other.execute("DROP TABLE known_files")

        self.spool = self.open_spool()

        # Evenimentul de dinainte rămâne în coadă, dar fișierul lui nu e știut.
        self.assertEqual(self.spool.pending_count(), 1)
        self.assertIsNone(self.known_hash())
        self.report(_event(sha256=_OTHER_SHA))
        self.assertEqual(self.known_hash(), _OTHER_SHA)


class _FailingCommit:
    """Conexiunea cozii, cu un disc care nu mai primește nimic la commit."""

    def __init__(self, spool: EventSpool):
        self._real = spool._connection

    def commit(self) -> None:
        raise sqlite3.OperationalError("simulat")

    def __getattr__(self, name: str) -> Any:
        return getattr(self._real, name)


if __name__ == "__main__":
    unittest.main()
