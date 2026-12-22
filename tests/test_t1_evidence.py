"""
A doua citire și vectorul T1: ce pleacă și mai ales ce nu pleacă.
==================================================================

De ce există testele acestea:
    Un vector trimis pentru alt conținut decât cel cerut ar da un verdict greșit
    unui fișier. Orice nepotrivire trebuie deci să oprească vectorul, iar orice
    problemă a agentului trebuie să se deosebească de una a fișierului.

WorkerTests cheamă direct codul din proces, ca să poată schimba fișierul chiar
între verificări. EvidenceTests pornește procesul adevărat.
"""

import builtins
import hashlib
import json
import logging
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from base64 import b64decode, b64encode
from pathlib import Path
from typing import Any, Dict, Optional
from unittest.mock import patch

from pdp import MAX_VECTOR_BYTES as PDP_MAX_VECTOR_BYTES
from pdp import decode_vector, extract_vector
from pdp.schema import FLAG_UNREADABLE
from services import t1_evidence, t1_worker
from services.extractor_version import ExtractorVersionError, extractor_version
from services.limited_process import AGENT_ROOT, LimitedProcessStopped
from services.path_encoding import encode_path
from services.reported_events import ReportedEvent
from services.t1_evidence import (
    AGENT_ERROR,
    CONTENT_CHANGED,
    CONTENT_GONE,
    CONTENT_UNREADABLE,
    OK,
    T1Evidence,
    compute_t1,
)
from tests.pdp_support import fixture, fixture_paths
from tools.masoara_t1 import build

if sys.platform == "win32":
    import _winapi
    import msvcrt


_EVENT_ID = "7d2c1b0a-1111-4222-8333-444455556666"
_MIB = 1024 * 1024


def _sha256(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


@unittest.skipUnless(sys.platform == "win32", "agentul e doar pentru Windows")
class _FileTestCase(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def write(self, name: str, content: bytes) -> str:
        path = self.root / name
        path.write_bytes(content)
        return str(path)

    def hold_exclusively(self, path: str) -> None:
        """Deschide fișierul fără partajare, ca un program care încă îl scrie."""
        handle = _winapi.CreateFile(
            path, _winapi.GENERIC_READ, 0, 0, _winapi.OPEN_EXISTING, 0, 0
        )
        self.addCleanup(_winapi.CloseHandle, handle)


class WorkerTests(_FileTestCase):
    def compute(self, path: str, reported: bytes) -> Dict[str, Any]:
        return t1_worker.compute(encode_path(path), _sha256(reported), len(reported))

    def assert_refused(
        self, answer: Dict[str, Any], outcome: str, access_denied: bool = False
    ) -> None:
        """Rezultatul pleacă singur, fără vector și fără versiune."""
        self.assertEqual(answer, {"outcome": outcome, "access_denied": access_denied})

    # Fișierul e cel raportat

    def test_every_fixture_gives_the_vector_of_the_extractor(self) -> None:
        for path in fixture_paths():
            with self.subTest(path.name):
                content = path.read_bytes()
                answer = self.compute(str(path), content)
                self.assertEqual(answer["outcome"], OK)
                self.assertEqual(
                    b64decode(answer["vector"]), extract_vector(content, path.suffix)
                )
                self.assertEqual(answer["extractor_version"], str(extractor_version()))

    def test_an_empty_file_has_a_vector(self) -> None:
        answer = self.compute(self.write("gol.txt", b""), b"")
        self.assertEqual(b64decode(answer["vector"]), extract_vector(b"", "txt"))

    def test_a_hidden_lack_of_memory_is_not_a_broken_structure(self) -> None:
        # Bibliotecile fiecărei familii: extractorul prinde orice eroare a lor.
        for name, library in (
            ("zip_nested.zip", "zipfile.ZipFile"),
            ("custom_actions.msi", "olefile.OleFileIO"),
            ("pe_plain.dll", "pefile.PE"),
        ):
            with self.subTest(name):
                content = fixture(name)
                path = self.write(name, content)
                with patch(library, side_effect=MemoryError("simulat")):
                    with self.assertRaises(MemoryError):
                        self.compute(path, content)
                # Aceeași eroare, dar de citire, ține de fișier.
                with patch(library, side_effect=ValueError("simulat")):
                    self.assertEqual(self.compute(path, content)["outcome"], OK)

    def test_the_memory_watch_ends_with_the_calculation(self) -> None:
        content = fixture("zip_nested.zip")
        path = self.write("a.zip", content)
        self.compute(path, content)
        with patch("services.t1_worker.extract_vector", side_effect=RuntimeError):
            with self.assertRaises(RuntimeError):
                self.compute(path, content)
        self.assertIsNone(sys.monitoring.get_tool(t1_worker._MONITORING_TOOL))
        self.assertEqual(self.compute(path, content)["outcome"], OK)

    def test_a_broken_structure_is_not_a_failure(self) -> None:
        broken = fixture("pe_suspect.exe")[:100]
        answer = self.compute(self.write("stricat.exe", broken), broken)
        self.assertEqual(answer["outcome"], OK)
        self.assertTrue(
            decode_vector(b64decode(answer["vector"])).has_flag(FLAG_UNREADABLE)
        )

    def test_the_real_file_behind_an_encoded_name_is_read(self) -> None:
        name = "\ud800.ps1"
        with open(self.root / name, "wb") as file:
            file.write(b"Write-Host 1")
        path = str(self.root / name)
        self.assertIn("<D800>", encode_path(path))

        answer = self.compute(path, b"Write-Host 1")
        self.assertEqual(b64decode(answer["vector"]), extract_vector(b"Write-Host 1", "ps1"))
        os.remove(path)

    def test_the_extension_is_the_one_the_server_sees(self) -> None:
        path = "C:\\w\\a.e\ud800xe"
        content = fixture("pe_suspect.exe")
        with patch.object(t1_worker, "_read", return_value=content):
            with patch.object(t1_worker, "extract_vector", return_value=b"\x01") as extract:
                self.compute(path, content)
        extract.assert_called_once_with(content, "e<d800>xe")

    # Fișierul nu mai e cel raportat

    def test_nothing_or_something_else_at_the_path_is_gone(self) -> None:
        self.write("fisier", b"abc")
        (self.root / "director").mkdir()
        cases = ("lipsa.exe", "lipsa\\a.exe", "fisier\\a.exe", "director")
        for name in cases:
            with self.subTest(name):
                self.assert_refused(
                    self.compute(str(self.root / name), b"abc"), CONTENT_GONE
                )

    def test_another_size_is_refused_without_opening_the_file(self) -> None:
        path = self.write("a.exe", b"abc")
        with patch.object(builtins, "open") as opened:
            for reported in (b"ab", b"abcd", b""):
                with self.subTest(reported):
                    self.assert_refused(self.compute(path, reported), CONTENT_CHANGED)
        opened.assert_not_called()

    def test_other_bytes_of_the_same_size_are_refused(self) -> None:
        path = self.write("a.exe", b"abd")
        with patch.object(t1_worker, "extract_vector") as extract:
            self.assert_refused(self.compute(path, b"abc"), CONTENT_CHANGED)
        extract.assert_not_called()

    def test_a_file_replaced_before_it_is_opened_is_refused(self) -> None:
        path = self.write("a.exe", b"abc")
        self.write("altul", b"abcdef")
        real_open = open

        def swapped(name: str, mode: str) -> Any:
            os.replace(self.root / "altul", path)
            return real_open(name, mode)

        with patch.object(t1_worker, "_check", wraps=t1_worker._check) as check:
            with patch.object(builtins, "open", swapped):
                self.assert_refused(self.compute(path, b"abc"), CONTENT_CHANGED)
        self.assertEqual(check.call_count, 2)

    def test_a_file_that_grows_is_read_only_one_byte_further(self) -> None:
        """Fișierul crește după ultima verificare a mărimii."""
        path = self.write("a.log", b"abc")
        real_fstat = os.fstat

        def growing(descriptor: int) -> os.stat_result:
            status = real_fstat(descriptor)
            with open(path, "ab") as file:
                file.write(b"x" * 100_000)
            return status

        with patch.object(t1_worker.os, "fstat", growing):
            self.assertEqual(t1_worker._read(path, 3), b"abcx")
        self.write("a.log", b"abc")
        with patch.object(t1_worker.os, "fstat", growing):
            self.assert_refused(self.compute(path, b"abc"), CONTENT_CHANGED)

    # Fișierul nu se poate citi

    def test_a_file_held_by_another_program_may_be_tried_again(self) -> None:
        path = self.write("a.exe", b"abc")
        self.hold_exclusively(path)
        self.assert_refused(self.compute(path, b"abc"), CONTENT_UNREADABLE, True)

    def test_a_locked_region_may_be_tried_again(self) -> None:
        """Deschiderea reușește, citirea nu."""
        path = self.write("a.exe", b"abc")
        with open(path, "r+b") as other:
            msvcrt.locking(other.fileno(), msvcrt.LK_NBLCK, 3)
            try:
                self.assert_refused(self.compute(path, b"abc"), CONTENT_UNREADABLE, True)
            finally:
                other.seek(0)
                msvcrt.locking(other.fileno(), msvcrt.LK_UNLCK, 3)

    def test_another_read_error_is_final(self) -> None:
        path = self.write("a.exe", b"abc")
        with patch.object(builtins, "open", side_effect=OSError(5, "I/O error")):
            self.assert_refused(self.compute(path, b"abc"), CONTENT_UNREADABLE, False)

    # Problemele agentului nu se ascund în spatele fișierului

    def test_a_path_that_cannot_be_decoded_is_not_a_missing_file(self) -> None:
        for path in ("C:\\a<b.exe", "C:\\<d800>.exe", "C:\\\ud800.exe"):
            with self.subTest(ascii(path)):
                with self.assertRaises(ValueError):
                    t1_worker.compute(path, _sha256(b""), 0)

    def test_there_is_no_vector_without_a_version(self) -> None:
        path = self.write("a.exe", b"abc")
        with patch.object(
            t1_worker, "extractor_version", side_effect=ExtractorVersionError("x")
        ):
            with self.assertRaises(ExtractorVersionError):
                self.compute(path, b"abc")


class EvidenceTests(_FileTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.logger = logging.getLogger("tests.t1_evidence")
        self.stop = threading.Event()

    def evidence(
        self,
        path: str,
        reported: bytes,
        memory: int = 400 * _MIB,
        timeout: float = 60,
        encoded: Optional[str] = None,
    ) -> T1Evidence:
        event = ReportedEvent(
            client_event_id=_EVENT_ID,
            file_path=encoded or encode_path(path),
            sha256=_sha256(reported),
            file_size=len(reported),
        )
        return compute_t1(event, memory, timeout, self.stop, self.logger)

    def assert_agent_error(self, evidence: T1Evidence) -> None:
        self.assertEqual(evidence, T1Evidence(AGENT_ERROR, None, None, False))

    def test_a_crowded_archive_over_the_memory_limit_is_an_agent_error(self) -> None:
        # Citit întreg, directorul central cere peste 200 MiB. Limita ajunge
        # pentru pornire și pentru fișier, deci memoria se termină în zipfile.
        path = build("zip_intrari", 20 * _MIB, self.root).path
        content = Path(path).read_bytes()
        self.assert_agent_error(self.evidence(path, content, memory=120 * _MIB))

    def test_the_vector_comes_back_from_the_process(self) -> None:
        content = fixture("pe_suspect.exe")
        path = self.write("licență.exe", content)
        with self.assertLogs(self.logger, level="INFO") as logs:
            evidence = self.evidence(path, content)

        version = extractor_version()
        self.assertEqual(
            evidence,
            T1Evidence(OK, extract_vector(content, "exe"), str(version), False),
        )
        self.assertIn(version.code, logs.output[0])
        self.assertIn(version.libraries, logs.output[0])

    def test_the_result_about_the_file_comes_back_alone(self) -> None:
        path = self.write("a.exe", b"abc")
        self.assertEqual(self.evidence(path, b"abd"), T1Evidence(CONTENT_CHANGED))
        self.hold_exclusively(path)
        self.assertEqual(
            self.evidence(path, b"abc"),
            T1Evidence(CONTENT_UNREADABLE, access_denied=True),
        )

    def test_a_process_that_cannot_finish_is_an_agent_error(self) -> None:
        path = self.write("a.txt", b"abc")
        cases: Dict[str, Dict[str, Any]] = {
            "termen": {"timeout": 0.01},
            "memorie": {"memory": 8 * _MIB},
            "cale stricată": {"encoded": "C:\\a<b.txt"},
        }
        for name, limits in cases.items():
            with self.subTest(name):
                with self.assertLogs(self.logger, level="ERROR") as logs:
                    self.assert_agent_error(self.evidence(path, b"abc", **limits))
                self.assertIn(_EVENT_ID, logs.output[0])

    def test_a_stopping_agent_has_no_result(self) -> None:
        self.stop.set()
        with self.assertRaises(LimitedProcessStopped):
            self.evidence(self.write("a.txt", b"abc"), b"abc")

    def test_a_malformed_answer_is_an_agent_error(self) -> None:
        good: Dict[str, Any] = {
            "outcome": OK,
            "vector": b64encode(b"\x01" * 60).decode(),
            "extractor_version": "1+" + "a" * 12 + "+" + "b" * 12,
            "code": "a" * 64,
            "libraries": "b" * 64,
            "python": "3.14.6",
        }
        self.assertEqual(self._answer(good).outcome, OK)

        wrong: Dict[str, Any] = {
            "gol": b"", "nu e JSON": b"gata", "nu e UTF-8": b'"\xff"',
            "nu e obiect": b"[]", "imbricat": b"[" * 60_000, "fără rezultat": b"{}",
        }
        for field, values in {
            "outcome": ("agent_error", "refused_policy", None, 1, ["ok"], "OK"),
            "vector": (None, "", 5, "###", "AQ", "AQ==\n", b64encode(b"x" * 129).decode()),
            "extractor_version": (None, "", "1", good["extractor_version"] + "\n", 1),
            "code": (None, "a" * 63, "A" * 64),
            "libraries": (None, "b" * 65),
            "python": (None, "", "3.14\nERROR fals", "3" * 33),
        }.items():
            for value in values:
                wrong[f"{field}={value!r:.40}"] = {**good, field: value}
            wrong[f"{field} lipsă"] = {k: v for k, v in good.items() if k != field}

        for name, answer in wrong.items():
            with self.subTest(name):
                with self.assertLogs(self.logger, level="ERROR") as logs:
                    self.assert_agent_error(self._answer(answer))
                self.assertNotIn("\n", "".join(logs.output))

    def _answer(self, answer: Any) -> T1Evidence:
        raw = answer if isinstance(answer, bytes) else json.dumps(answer).encode()
        with patch.object(t1_evidence, "run_limited", return_value=raw):
            return self.evidence("C:\\a.exe", b"abc")

    def test_a_longest_vector_is_accepted(self) -> None:
        self.assertEqual(t1_evidence.MAX_VECTOR_BYTES, PDP_MAX_VECTOR_BYTES)
        longest = b"\x01" * PDP_MAX_VECTOR_BYTES
        self.assertEqual(t1_evidence._vector(b64encode(longest).decode()), longest)

    def test_the_agent_does_not_load_the_parsers(self) -> None:
        script = (
            "import sys, services.t1_evidence\n"
            "print([m for m in ('pdp', 'pefile', 'signify') if m in sys.modules])"
        )
        result = subprocess.run(
            [sys.executable, "-c", script],
            cwd=AGENT_ROOT, capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(result.stdout.strip(), "[]", result.stderr)


if __name__ == "__main__":
    unittest.main()
