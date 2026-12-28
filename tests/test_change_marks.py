"""
Semnele citite din Windows: ce schimbare văd și ce se întâmplă când lipsesc.
============================================================================

De ce există testele acestea:
    După semne, agentul hotărăște să nu mai citească un fișier. Dacă o schimbare nu
    s-ar vedea în ele, fișierul ar rămâne la server cu amprenta veche. Fiecare test
    face o schimbare reală pe disc, fiindcă tocmai purtarea sistemului de fișiere
    trebuie verificată.
"""

import ctypes
import logging
import mmap
import os
import re
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

from services import change_marks
from services.change_marks import read_change_marks
from services.event_spool import EventSpool
from services.file_event import build_file_event_payload
from services.known_files import ChangeMarks, KnownFile

if sys.platform == "win32":
    import _winapi
    import msvcrt

_FSCTL_SET_SPARSE = 0x000900C4


@unittest.skipUnless(sys.platform == "win32", "semnele se citesc doar din Windows")
class _MarksTestCase(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)

    def write(self, name: str, content: bytes) -> str:
        path = self.directory / name
        path.write_bytes(content)
        # Ceasul fișierelor are pași de câteva milisecunde; fără pauză, două
        # schimbări ar putea primi aceeași oră.
        time.sleep(0.05)
        return str(path)

    def marks(self, path: str) -> ChangeMarks:
        marks = read_change_marks(path)
        assert marks is not None, f"fără semne: {path}"
        return marks


class WhatTheMarksSeeTests(_MarksTestCase):
    def test_the_marks_describe_the_file(self) -> None:
        path = self.write("a.bin", b"x" * 1234)
        info = os.stat(path)

        marks = self.marks(path)

        self.assertEqual(marks.file_size, 1234)
        self.assertTrue(marks.file_id.endswith(f"-{info.st_ino:016x}"), marks.file_id)
        # Windows numără sute de nanosecunde din 1601, Python nanosecunde din 1970.
        since_1970 = marks.modified_at - 116_444_736_000_000_000
        self.assertEqual(since_1970 * 100, info.st_mtime_ns)

    def test_the_number_is_the_one_windows_shows(self) -> None:
        path = self.write("a.bin", b"date")

        answer = subprocess.run(
            ["fsutil", "usn", "readdata", path], capture_output=True, text=True
        ).stdout

        shown = re.search(r"^Usn\s*:\s*(\w+)", answer, re.MULTILINE)
        assert shown is not None, answer
        self.assertEqual(self.marks(path).usn or 0, int(shown[1], 0))

    def test_reading_the_file_changes_nothing(self) -> None:
        path = self.write("a.bin", b"x" * 1234)
        before = self.marks(path)

        Path(path).read_bytes()

        self.assertEqual(self.marks(path), before)

    def test_an_ordinary_write(self) -> None:
        path = self.write("a.bin", b"vechi")
        before = self.marks(path)

        self.write("a.bin", b"nou!!")

        after = self.marks(path)
        self.assertEqual(after.file_size, before.file_size)
        self.assertNotEqual(after.modified_at, before.modified_at)

    def test_a_write_that_puts_the_date_back(self) -> None:
        path = self.write("a.bin", b"vechi")
        info = os.stat(path)
        before = self.marks(path)

        self.write("a.bin", b"nou!!")
        os.utime(path, ns=(info.st_atime_ns, info.st_mtime_ns))

        after = self.marks(path)
        self.assertEqual(after.modified_at, before.modified_at)
        self.assertNotEqual(after.changed_at, before.changed_at)

    def test_another_file_put_in_its_place(self) -> None:
        path = self.write("a.bin", b"vechi")
        other = self.write("b.bin", b"nou!!")
        info = os.stat(path)
        before = self.marks(path)

        os.utime(other, ns=(info.st_atime_ns, info.st_mtime_ns))
        os.replace(other, path)

        after = self.marks(path)
        self.assertEqual(after.modified_at, before.modified_at)
        self.assertNotEqual(after.file_id, before.file_id)

    def test_a_write_through_mapped_memory(self) -> None:
        path = self.write("a.bin", b"v" * 4096)
        before = self.marks(path)
        if before.usn is None:
            self.skipTest("volumul de probă nu are jurnal USN")

        with open(path, "r+b") as handle, mmap.mmap(handle.fileno(), 0) as view:
            view[:3] = b"nou"
            # Numărul se schimbă abia când scrierea ajunge pe disc, iar fără flush()
            # Windows o poate amâna cu minute întregi.
            view.flush()

        after = self.marks(path)
        self.assertEqual(after._replace(usn=before.usn), before)
        self.assertNotEqual(after.usn, before.usn)

    def test_a_size_that_does_not_fit_in_32_bits(self) -> None:
        # Fișier rarefiat: are 5 GiB, dar ocupă doar ultima bucată.
        path = self.directory / "mare.bin"
        with path.open("wb") as handle:
            answer = change_marks._KERNEL32.DeviceIoControl(
                msvcrt.get_osfhandle(handle.fileno()),
                _FSCTL_SET_SPARSE,
                None,
                0,
                None,
                0,
                ctypes.byref(ctypes.c_uint32()),
                None,
            )
            self.assertTrue(answer, "volumul nu are fișiere rarefiate")
            handle.seek(5 * 2**30)
            handle.write(b"x")

        self.assertEqual(self.marks(str(path)).file_size, 5 * 2**30 + 1)


class FilesHardToOpenTests(_MarksTestCase):
    def test_a_file_locked_by_another_program(self) -> None:
        path = self.write("blocat.bin", b"date")
        before = self.marks(path)
        lock = _winapi.CreateFile(
            path, _winapi.GENERIC_READ, 0, 0, _winapi.OPEN_EXISTING, 0, 0
        )
        try:
            with self.assertRaises(PermissionError):
                open(path, "rb")
            self.assertEqual(self.marks(path), before)
        finally:
            _winapi.CloseHandle(lock)

    def test_a_name_that_cannot_be_written_in_utf8(self) -> None:
        path = self.write("\ud800.bin", b"date")

        self.assertEqual(self.marks(path).file_size, 4)

    def test_the_longest_name_does_not_lose_the_number(self) -> None:
        short = self.write("a.bin", b"date")
        # Prefixul lasă calea să treacă de 260 de caractere.
        longest = f"\\\\?\\{self.directory / ('x' * 255)}"
        Path(longest).write_bytes(b"date")
        self.addCleanup(os.remove, longest)

        self.assertEqual(self.marks(longest).usn is None, self.marks(short).usn is None)

    def test_what_is_not_a_readable_file_has_no_marks(self) -> None:
        self.write("a.bin", b"date")
        for path in (
            str(self.directory / "lipsă.bin"),
            str(self.directory),
            str(self.directory / "*.bin"),
            str(self.directory / ("x" * 40_000)),
            "NUL",
            "",
        ):
            with self.subTest(path=path[-60:]):
                self.assertIsNone(read_change_marks(path))

    def test_no_handle_stays_open(self) -> None:
        path = self.write("a.bin", b"date")
        self.marks(path)
        before = _open_handles()

        for _ in range(200):
            read_change_marks(path)
            read_change_marks("NUL")

        # Alte fire ale interpretorului pot deschide câteva între timp.
        self.assertLess(_open_handles() - before, 50)


class MissingMarksTests(_MarksTestCase):
    def test_a_volume_without_a_journal_keeps_the_other_marks(self) -> None:
        path = self.write("a.bin", b"date")
        expected = self.marks(path)._replace(usn=None)

        # Windows răspunde fie cu numărul zero, fie că nu cunoaște cererea.
        for answer in (1, 0):
            with self.subTest(answer=answer):
                kernel32 = _Kernel32("DeviceIoControl", answer)
                with patch.object(change_marks, "_KERNEL32", kernel32):
                    self.assertEqual(self.marks(path), expected)

    def test_a_failed_answer_is_never_used(self) -> None:
        path = self.write("a.bin", b"date")

        for name in ("GetFileInformationByHandle", "GetFileInformationByHandleEx"):
            with self.subTest(name=name):
                with patch.object(change_marks, "_KERNEL32", _Kernel32(name, 0)):
                    self.assertIsNone(read_change_marks(path))

    def test_another_system_has_no_marks(self) -> None:
        path = self.write("a.bin", b"date")

        with patch.object(change_marks, "_KERNEL32", None):
            self.assertIsNone(read_change_marks(path))

    def test_the_marks_survive_in_the_queue_database(self) -> None:
        path = self.write("a.bin", b"date")
        marks = self.marks(path)
        event = build_file_event_payload(
            agent_id="agent",
            event_type="file_found",
            file_path=path,
            agent_instance_id="instanta",
            sha256="a" * 64,
            hash_status="ok",
            file_size=marks.file_size,
        )
        spool = EventSpool(
            db_path=self.directory / "coada.db", logger=logging.getLogger("test")
        )
        self.addCleanup(spool.close)

        spool.enqueue(event, marks)

        self.assertEqual(spool.known_file(path), KnownFile("ok", "a" * 64, marks))


class _Kernel32:
    """Kernel32 în care o singură funcție răspunde altfel decât cea reală."""

    def __init__(self, name: str, answer: int):
        self._name = name
        self._answer = answer
        self._real = change_marks._KERNEL32

    def __getattr__(self, name: str) -> Any:
        return self._changed if name == self._name else getattr(self._real, name)

    def _changed(self, *arguments: Any) -> int:
        for argument in arguments:
            # După un eșec, ce se găsește în buffer nu înseamnă nimic.
            if not self._answer and isinstance(argument, ctypes.Array):
                ctypes.memset(argument, 0xFF, len(argument))
        return self._answer


def _open_handles() -> int:
    kernel32 = ctypes.WinDLL("kernel32")
    kernel32.GetCurrentProcess.restype = ctypes.c_void_p
    kernel32.GetProcessHandleCount.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    count = ctypes.c_uint32()
    kernel32.GetProcessHandleCount(kernel32.GetCurrentProcess(), ctypes.byref(count))
    return count.value


if __name__ == "__main__":
    unittest.main()
