"""
Corecturile peste watchdog 7.1.0 (services/watchdog_compat.py): oprirea
cititorului, lista de schimbări cerute, fără data ultimului acces, predarea
schimbărilor fără să aștepte liniștea, semnalarea notificărilor pierdute și
citirea numelor care nu sunt UTF-16 valid. Efectul lor pe lanțul real e verificat
în tests/test_file_pipeline_end_to_end.py (a doua, a treia și a cincea) și
tests/test_monitoring_state.py (a patra).

Cursa de la oprire e rară, deci nu se poate aștepta într-un test. Se reproduce
determinist: prima anulare se pierde, exact ce se întâmplă când CancelIoEx
sosește înainte ca firul cititor să intre în ReadDirectoryChangesExW. Cu
oprirea originală, firul rămâne blocat până la următoarea schimbare din
director, iar oprirea nu se mai întoarce.
"""

import ctypes
import os
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from watchdog.version import VERSION_STRING

from services import watchdog_compat


class WatchdogVersionTests(unittest.TestCase):
    def test_the_installed_watchdog_is_the_one_the_patch_was_checked_against(self) -> None:
        """
        Dacă pică: watchdog s-a schimbat. Verifică dacă winapi.DirectoryChangeReader
        mai are cursa la oprire, dacă get_events() mai așteaptă liniștea, dacă un
        buffer gol sau un fir cititor mort tot nu lasă nicio urmă și dacă
        structurile din buffer sau decodarea numelor s-au schimbat, actualizează sau scoate corecturile, apoi PATCHED_WATCHDOG_VERSION.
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

    def _records(self, names: list, extended: bool) -> bytes:
        """Un buffer ca al lui Windows: înregistrări aliniate la 8 octeți."""
        structure = (
            self.winapi.FileNotifyExtendedInformation
            if extended
            else self.winapi.FileNotifyInformation
        )
        name_offset = structure.FileName.offset
        buffer = b""

        for index, name in enumerate(names):
            encoded = name.encode("utf-16-le", "surrogatepass")
            size = name_offset + len(encoded)
            padding = 0 if index == len(names) - 1 else -size % 8

            record = structure()
            record.Action = self.winapi.FILE_ACTION_MODIFIED
            record.FileNameLength = len(encoded)
            record.NextEntryOffset = 0 if index == len(names) - 1 else size + padding
            if extended:
                # Una da, una nu: schimbare de atribute.
                record.LastChangeTime = index % 2
            buffer += bytes(record)[:name_offset] + encoded + b"\0" * padding

        return buffer

    def test_a_name_that_is_not_valid_utf16_hides_nothing(self) -> None:
        names = ["inainte.exe", "\ud800.exe", "dir\\\udfff", "\udc00\ud800", "dupa.exe"]
        for extended in (True, False):
            with self.subTest(extended=extended):
                self.reader._buf_queue.put((self._records(names, extended), extended))
                events = self._get_events_in_background()
                self.assertEqual([event.src_path for event in events], names)

    def test_valid_names_are_read_exactly_as_watchdog_reads_them(self) -> None:
        names = ["a", "ș.exe", "dir\\\U0001f4c4.txt", "\ufeffcu-bom", "x" * 255]

        extended = self._records(names, extended=True)
        self.reader._buf_queue.put((extended, True))
        self.assertEqual(
            [(e.action, e.src_path, e.is_attrib) for e in self._get_events_in_background()],
            self.winapi._parse_extended_event_buffer(extended),
        )

        plain = self._records(names, extended=False)
        self.reader._buf_queue.put((plain, False))
        self.assertEqual(
            [(e.action, e.src_path) for e in self._get_events_in_background()],
            self.winapi._parse_event_buffer(plain),
        )

    def test_without_changes_it_returns_empty_after_the_timeout(self) -> None:
        started = time.monotonic()

        self.assertEqual(self.reader.get_events(0.2), [])
        self.assertGreaterEqual(time.monotonic() - started, 0.15)


@unittest.skipUnless(os.name == "nt", "cititorul ReadDirectoryChangesW e specific Windows")
class LostNotificationTests(unittest.TestCase):
    """Bufferul umplut și firul cititor mort, pe cititorul real."""

    ERROR_NOTIFY_ENUM_DIR = 1022

    def setUp(self) -> None:
        from watchdog.observers import winapi

        self.winapi = winapi
        self.assertTrue(watchdog_compat.apply())
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)

    def _reader(self):
        reader = self.winapi.DirectoryChangeReader(str(self.directory), recursive=True)
        self.addCleanup(reader.stop)
        return reader

    @staticmethod
    def _emitter(reader) -> SimpleNamespace:
        return SimpleNamespace(_reader=reader)

    def test_a_burst_larger_than_the_buffer_is_counted(self) -> None:
        """
        Depășire adevărată: cititorul e ținut pe loc după prima citire, iar
        Windows primește mai multe schimbări decât încap într-un buffer mic.
        """
        entered, release = threading.Event(), threading.Event()
        original = watchdog_compat._original_run_inner
        reads = []

        def hold_after_the_first_read(reader, handle, buffer, nbytes) -> None:
            if len(reads) == 1:
                entered.set()
                release.wait(10)
            original(reader, handle, buffer, nbytes)
            reads.append(nbytes.value)

        with (
            patch.object(watchdog_compat, "reader_buffer_size", return_value=4096),
            patch.object(watchdog_compat, "_original_run_inner", hold_after_the_first_read),
        ):
            reader = self._reader()
            reader.start()
            time.sleep(0.2)
            (self.directory / "prima.bin").write_bytes(b"x")
            self.assertTrue(entered.wait(5))
            for index in range(200):
                (self.directory / f"rafala-{index:03d}.bin").write_bytes(b"x")
            release.set()

            deadline = time.monotonic() + 5
            while not watchdog_compat.notification_overflows(self._emitter(reader))[0]:
                self.assertLess(time.monotonic(), deadline, "depășirea n-a fost numărată")
                reader.get_events(0.1)

            self.assertIn(0, reads)
            reader.stop()

        _, last_at = watchdog_compat.notification_overflows(self._emitter(reader))
        self.assertIsNotNone(last_at)

    def test_a_normal_start_counts_no_overflow(self) -> None:
        """Semnalul de pornire e tot un buffer gol, dar nu e o pierdere."""
        reader = self._reader()
        reader.start()
        time.sleep(0.2)
        (self.directory / "nou.bin").write_bytes(b"x")

        self.assertTrue(reader.get_events(5))
        self.assertEqual(
            watchdog_compat.notification_overflows(self._emitter(reader)), (0, None)
        )

    def test_a_dead_reader_is_reported_with_its_reason(self) -> None:
        def fail(*_args) -> None:
            raise OSError(None, "simulata", None, self.ERROR_NOTIFY_ENUM_DIR)

        with (
            patch.object(watchdog_compat, "_original_run_inner", fail),
            patch.object(threading, "excepthook"),
        ):
            reader = self._reader()
            reader.start()
            reader_thread = reader._reader_thread
            assert reader_thread is not None
            reader_thread.join(5)

        reason = watchdog_compat.reader_failure(self._emitter(reader))
        assert reason is not None
        self.assertIn(str(self.ERROR_NOTIFY_ENUM_DIR), reason)

    def test_a_live_and_a_stopped_reader_are_not_failures(self) -> None:
        reader = self._reader()
        self.assertIsNone(watchdog_compat.reader_failure(self._emitter(reader)))
        reader.start()
        self.assertIsNone(watchdog_compat.reader_failure(self._emitter(reader)))
        reader.stop()
        self.assertIsNone(watchdog_compat.reader_failure(self._emitter(reader)))

    def test_an_emitter_without_a_reader_reports_nothing(self) -> None:
        self.assertIsNone(watchdog_compat.reader_failure(object()))
        self.assertEqual(watchdog_compat.notification_overflows(object()), (0, None))

    def test_only_local_volumes_get_the_large_buffer(self) -> None:
        """Pe rețea, peste 64 KB apelul pică; necunoscutul e tratat la fel."""
        expected = {
            2: watchdog_compat.LOCAL_BUFFER_SIZE,  # amovibil
            3: watchdog_compat.LOCAL_BUFFER_SIZE,  # fix
            6: watchdog_compat.LOCAL_BUFFER_SIZE,  # disc RAM
            0: self.winapi.BUFFER_SIZE,  # necunoscut
            1: self.winapi.BUFFER_SIZE,  # fără rădăcină
            4: self.winapi.BUFFER_SIZE,  # rețea
            5: self.winapi.BUFFER_SIZE,  # CD-ROM
        }
        for drive_type, size in expected.items():
            with (
                self.subTest(drive_type=drive_type),
                patch.object(watchdog_compat, "_drive_type", return_value=drive_type),
            ):
                self.assertEqual(
                    watchdog_compat.reader_buffer_size(str(self.directory)), size
                )

        self.assertLessEqual(self.winapi.BUFFER_SIZE, 64 * 1024)

    def test_the_buffer_is_ready_before_the_reader_starts(self) -> None:
        """
        Pregătit la prima citire, după ce start() s-a întors, bufferul lărgea
        intervalul în care schimbările se pierd.
        """
        reader = self._reader()
        self.assertEqual(
            len(vars(reader)["_edr_buffer"]),
            watchdog_compat.reader_buffer_size(str(self.directory)),
        )

    def test_only_the_received_bytes_are_copied(self) -> None:
        """Și numai ei: un zero în mijloc nu taie datele."""
        buffer = watchdog_compat._new_reader_buffer(watchdog_compat.LOCAL_BUFFER_SIZE)
        ctypes.memmove(buffer, b"a\x00b\x00c", 5)

        with patch.object(
            watchdog_compat.ctypes, "string_at", wraps=ctypes.string_at
        ) as string_at:
            self.assertEqual(buffer.raw[:5], b"a\x00b\x00c")
            self.assertEqual(buffer.raw[:0], b"")

        self.assertEqual([call.args[1] for call in string_at.call_args_list], [5, 0])


if __name__ == "__main__":
    unittest.main()
