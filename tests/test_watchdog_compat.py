"""
Corecturile peste watchdog 7.1.0 (services/watchdog_compat.py): oprirea
cititorului, lista de schimbări cerute, fără data ultimului acces, și predarea
schimbărilor fără să aștepte liniștea. Efectul ultimelor două pe lanțul real e
verificat în tests/test_file_pipeline_end_to_end.py.

Cursa de la oprire e rară, deci nu se poate aștepta într-un test. Se reproduce
determinist: prima anulare se pierde, exact ce se întâmplă când CancelIoEx
sosește înainte ca firul cititor să intre în ReadDirectoryChangesExW. Cu
oprirea originală, firul rămâne blocat până la următoarea schimbare din
director, iar oprirea nu se mai întoarce.
"""

import os
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from watchdog.version import VERSION_STRING

from services import watchdog_compat


class WatchdogVersionTests(unittest.TestCase):
    def test_the_installed_watchdog_is_the_one_the_patch_was_checked_against(self) -> None:
        """
        Dacă pică: watchdog s-a schimbat. Verifică dacă winapi.DirectoryChangeReader
        mai are cursa la oprire și dacă get_events() mai așteaptă liniștea,
        actualizează sau scoate corecturile, apoi PATCHED_WATCHDOG_VERSION.
        """
        self.assertEqual(VERSION_STRING, watchdog_compat.PATCHED_WATCHDOG_VERSION)


@unittest.skipUnless(os.name == "nt", "cititorul ReadDirectoryChangesW e specific Windows")
class ReaderStopTests(unittest.TestCase):
    def setUp(self) -> None:
        from watchdog.observers import winapi

        self.winapi = winapi
        self.assertTrue(watchdog_compat.apply())
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = directory.name

    def _stop_in_background(self, reader) -> threading.Thread:
        stopper = threading.Thread(target=reader.stop, daemon=True)
        stopper.start()
        stopper.join(timeout=5)
        return stopper

    def test_the_patch_is_in_place(self) -> None:
        self.assertIs(
            self.winapi.DirectoryChangeReader.stop,
            watchdog_compat._stop_until_the_reader_exits,
        )

    def test_a_lost_cancellation_does_not_hang_the_stop(self) -> None:
        reader = self.winapi.DirectoryChangeReader(self.directory, recursive=True)
        reader.start()

        original_cancel = self.winapi._cancel_handle_io
        calls = []

        def lose_the_first_cancellation(handle) -> None:
            calls.append(handle)
            if len(calls) > 1:
                original_cancel(handle)

        with patch.object(self.winapi, "_cancel_handle_io", lose_the_first_cancellation):
            stopper = self._stop_in_background(reader)

        self.assertFalse(stopper.is_alive(), "oprirea a rămas blocată după o anulare pierdută")
        self.assertGreaterEqual(len(calls), 2)

    def test_a_normal_stop_returns_and_releases_the_handle(self) -> None:
        reader = self.winapi.DirectoryChangeReader(self.directory, recursive=True)
        reader.start()

        stopper = self._stop_in_background(reader)

        self.assertFalse(stopper.is_alive())
        self.assertIsNone(reader._handle)

    def test_the_reader_no_longer_asks_for_last_access_changes(self) -> None:
        """
        Data ultimului acces o schimbă și citirea amprentării, deci cererea ei
        făcea agentul să-și vadă propria citire ca file_modified.
        """
        flags = self.winapi.WATCHDOG_FILE_NOTIFY_FLAGS
        self.assertEqual(flags & self.winapi.FILE_NOTIFY_CHANGE_LAST_ACCESS, 0)

    def test_every_other_change_type_is_still_requested(self) -> None:
        """
        Corectura scoate un singur tip. Lista e cea din watchdog 7.1.0, fără
        LAST_ACCESS: o scriere schimbă LAST_WRITE sau SIZE, iar redenumirile,
        atributele, securitatea și data creării rămân și ele observate.
        """
        w = self.winapi
        expected = (
            w.FILE_NOTIFY_CHANGE_FILE_NAME
            | w.FILE_NOTIFY_CHANGE_DIR_NAME
            | w.FILE_NOTIFY_CHANGE_ATTRIBUTES
            | w.FILE_NOTIFY_CHANGE_SIZE
            | w.FILE_NOTIFY_CHANGE_LAST_WRITE
            | w.FILE_NOTIFY_CHANGE_SECURITY
            | w.FILE_NOTIFY_CHANGE_CREATION
        )
        self.assertEqual(w.WATCHDOG_FILE_NOTIFY_FLAGS, expected)

    def test_applying_twice_changes_nothing(self) -> None:
        before = self.winapi.WATCHDOG_FILE_NOTIFY_FLAGS
        self.assertTrue(watchdog_compat.apply())
        self.assertEqual(self.winapi.WATCHDOG_FILE_NOTIFY_FLAGS, before)

    def test_a_second_stop_returns_at_once(self) -> None:
        reader = self.winapi.DirectoryChangeReader(self.directory, recursive=True)
        reader.start()
        reader.stop()

        with patch.object(self.winapi, "_cancel_handle_io") as cancel:
            reader.stop()

        cancel.assert_not_called()


@unittest.skipUnless(os.name == "nt", "cititorul ReadDirectoryChangesW e specific Windows")
class ReaderDeliveryTests(unittest.TestCase):
    """
    Predarea schimbărilor. Termenul cititorului e mult peste cel al testului:
    dacă get_events() ar aștepta din nou liniștea, firul n-ar termina la timp.
    """

    READER_TIMEOUT = 30.0
    TEST_TIMEOUT = 5.0

    def setUp(self) -> None:
        from watchdog.observers import winapi

        self.winapi = winapi
        self.assertTrue(watchdog_compat.apply())
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)
        self.reader = winapi.DirectoryChangeReader(str(self.directory), recursive=True)

    def _get_events_in_background(self) -> list:
        result = []
        worker = threading.Thread(
            target=lambda: result.append(self.reader.get_events(self.READER_TIMEOUT)),
            daemon=True,
        )
        worker.start()
        worker.join(timeout=self.TEST_TIMEOUT)
        self.assertFalse(
            worker.is_alive(), "get_events() a așteptat liniștea în loc să predea ce avea"
        )
        return result[0]

    def _buffer(self) -> tuple:
        """Un buffer valid, cu un singur eveniment, în formatul cititorului."""
        extended = self.reader._extended
        return (
            self.winapi._generate_observed_path_deleted_event(extended=extended),
            extended,
        )

    def test_a_real_change_is_delivered_without_waiting_for_silence(self) -> None:
        self.reader.start()
        self.addCleanup(self.reader.stop)
        (self.directory / "nou.bin").write_bytes(b"continut")

        events = self._get_events_in_background()

        self.assertIn("nou.bin", [event.src_path for event in events])

    def test_everything_already_queued_is_delivered_at_once(self) -> None:
        for _ in range(3):
            self.reader._buf_queue.put(self._buffer())

        self.assertEqual(len(self._get_events_in_background()), 3)
        self.assertTrue(self.reader._buf_queue.empty())

    def test_a_queue_refilled_while_drained_does_not_delay_the_delivery(self) -> None:
        """Ce sosește în timpul golirii rămâne pentru apelul următor."""
        buffers = self.reader._buf_queue
        buffers.put(self._buffer())
        buffers.put(self._buffer())
        original_get = buffers.get

        def get_and_refill(*args, **kwargs):
            item = original_get(*args, **kwargs)
            if buffers.qsize() < 2:
                buffers.put(self._buffer())
            return item

        with patch.object(buffers, "get", get_and_refill):
            events = self._get_events_in_background()

        self.assertEqual(len(events), 3)
        self.assertFalse(buffers.empty())

    def test_an_empty_buffer_does_not_hide_the_changes_after_it(self) -> None:
        self.reader._buf_queue.put((b"", self.reader._extended))
        self.reader._buf_queue.put(self._buffer())

        self.assertEqual(len(self._get_events_in_background()), 1)

    def test_without_changes_it_returns_empty_after_the_timeout(self) -> None:
        started = time.monotonic()

        self.assertEqual(self.reader.get_events(0.2), [])
        self.assertGreaterEqual(time.monotonic() - started, 0.15)


if __name__ == "__main__":
    unittest.main()
