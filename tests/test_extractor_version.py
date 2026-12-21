"""
Versiunea extractorului: aceleași fișiere dau același text, altele dau altul.
==============================================================================

De ce există testele acestea:
    Serverul compară doi vectori doar dacă versiunile lor sunt egale. O versiune
    care nu vede o schimbare ar face comparabili vectori calculați diferit, iar
    una care depinde de mașină ar face incomparabili toți vectorii.

Bibliotecile false sunt directoare temporare cu fișiere și cu un RECORD, exact
cum le lasă pip. Amprentele așteptate sunt scrise octet cu octet după contract
(PROTOCOL.md §6.3.1), nu calculate cu funcțiile verificate.
"""

import hashlib
import re
import shutil
import tempfile
import unittest
from importlib import metadata
from pathlib import Path
from typing import Dict, List, Optional
from unittest.mock import patch

from pdp import SCHEMA_VERSION, extract_vector
from services import extractor_version
from services.extractor_version import (
    LIBRARIES,
    ExtractorVersion,
    ExtractorVersionError,
    code_fingerprint,
    libraries_fingerprint,
)
from tests.wire_contract import require_peer_repo


def _sha256(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


class _TemporaryFilesTestCase(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def write(self, name: str, content: bytes) -> Path:
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
        return path


class CodeFingerprintTests(_TemporaryFilesTestCase):
    def test_the_bytes_are_the_ones_in_the_contract(self) -> None:
        self.write("pdp/b.py", b"y = 2\r\n")
        self.write("pdp/a.py", "# ș\n".encode("utf-8"))
        self.write("pdp/sub/c.py", b"")

        # Lungimea e în octeți și după normalizare: „ș” are doi, CRLF devine LF.
        self.assertEqual(
            code_fingerprint(self.root),
            _sha256(
                b"pdp/a.py\x005\x00# \xc8\x99\n"
                b"pdp/b.py\x006\x00y = 2\n"
                b"pdp/sub/c.py\x000\x00"
            ),
        )

    def test_the_order_is_that_of_the_whole_path(self) -> None:
        """`-` e înaintea lui `/`, deci directorul nu se grupează."""
        self.write("pdp/a/x.py", b"1")
        self.write("pdp/a-b.py", b"2")
        self.write("pdp/B.py", b"3")

        self.assertEqual(
            code_fingerprint(self.root),
            _sha256(b"pdp/B.py\x001\x003pdp/a-b.py\x001\x002pdp/a/x.py\x001\x001"),
        )

    def test_only_python_sources_count(self) -> None:
        self.write("pdp/a.py", b"x = 1\n")
        before = code_fingerprint(self.root)
        self.write("pdp/__pycache__/a.cpython-314.pyc", b"\x00")
        self.write("pdp/__pycache__/a.py", b"x = 2\n")
        self.write("pdp/notes.txt", b"note")
        self.write("services/other.py", b"x = 3\n")

        self.assertEqual(code_fingerprint(self.root), before)

    def test_any_change_of_the_code_is_seen(self) -> None:
        changes = {
            "un comentariu": ("pdp/a.py", b"x = 1  # nou\n"),
            "un fișier nou, gol": ("pdp/z.py", b""),
        }
        for name, (path, content) in changes.items():
            with self.subTest(name):
                self.write("pdp/a.py", b"x = 1\n")
                (self.root / "pdp/z.py").unlink(missing_ok=True)
                before = code_fingerprint(self.root)
                self.write(path, content)
                self.assertNotEqual(code_fingerprint(self.root), before)

    def test_missing_code_has_no_version(self) -> None:
        with self.assertRaises(ExtractorVersionError):
            code_fingerprint(self.root)
        (self.root / "pdp").mkdir()
        with self.assertRaises(ExtractorVersionError):
            code_fingerprint(self.root)

    def test_code_that_cannot_be_read_has_no_version(self) -> None:
        (self.root / "pdp" / "a.py").mkdir(parents=True)
        with self.assertRaises(ExtractorVersionError):
            code_fingerprint(self.root)

    def test_the_server_copy_gives_the_same_fingerprint(self) -> None:
        peer_repo = require_peer_repo("amprenta codului din pdp/ pe exemplarul serverului")
        self.assertEqual(code_fingerprint(peer_repo), code_fingerprint())


class LibrariesFingerprintTests(_TemporaryFilesTestCase):
    def install(
        self, name: str, files: Dict[str, bytes], record: Optional[bytes] = None
    ) -> None:
        for path, content in files.items():
            self.write(path, content)
        info = f"{name}-1.0.dist-info"
        self.write(f"{info}/METADATA", f"Name: {name}\nVersion: 1.0\n".encode())
        if record is None:
            listed: List[str] = [*files, f"{info}/METADATA", f"{info}/RECORD"]
            record = "".join(f"{path},,\n" for path in listed).encode("utf-8")
        self.write(f"{info}/RECORD", record)

    def fingerprint(self, *libraries: str) -> str:
        return libraries_fingerprint(libraries, search_path=[str(self.root)])

    def test_the_bytes_are_the_ones_in_the_contract(self) -> None:
        self.install("unu", {"unu/b.pem": b"\r\n", "unu/a.py": b"x"})
        self.install("doi", {"doi.py": b"yy"})

        # Bibliotecile în ordinea cerută, conținutul neschimbat, cu CRLF cu tot.
        self.assertEqual(
            self.fingerprint("unu", "doi"),
            _sha256(
                b"unu\x00unu/a.py\x001\x00x"
                b"unu\x00unu/b.pem\x002\x00\r\n"
                b"doi\x00doi.py\x002\x00yy"
            ),
        )

    def test_a_change_after_the_installation_is_seen(self) -> None:
        """RECORD rămâne același, deci amprentele din el nu l-ar arăta."""
        self.install("unu", {"unu/a.py": b"x = 1\n"})
        before = self.fingerprint("unu")
        self.write("unu/a.py", b"x = 2\n")

        self.assertNotEqual(self.fingerprint("unu"), before)

    def test_what_differs_between_machines_does_not_count(self) -> None:
        self.install("unu", {"unu/a.py": b"x"})
        before = self.fingerprint("unu")
        self.install(
            "unu",
            {},
            record=(
                b"../../Scripts/unu.exe,sha256=x,10\n"
                b"unu/../../unu.exe,,\n"
                b"/usr/bin/unu,,\n"
                b"C:/Python/unu.exe,,\n"
                b"unu/__pycache__/a.cpython-314.pyc,,\n"
                b"unu/old.pyc,,\n"
                b"unu-1.0.dist-info/INSTALLER,,\n"
                b"unu-1.0.dist-info/licenses/LICENSE,,\n"
                b"unu\\a.py,sha256=y,1\n"
                b"unu/a.py,,\n"
            ),
        )

        self.assertEqual(self.fingerprint("unu"), before)

    def test_a_missing_file_has_no_version(self) -> None:
        self.install("unu", {"unu/a.py": b"x", "unu/b.py": b"y"})
        (self.root / "unu/b.py").unlink()

        with self.assertRaises(ExtractorVersionError) as raised:
            self.fingerprint("unu")
        self.assertIn("unu", str(raised.exception))

    def test_a_missing_library_has_no_version(self) -> None:
        self.install("unu", {"unu/a.py": b"x"})
        with self.assertRaises(ExtractorVersionError) as raised:
            self.fingerprint("unu", "doi")
        self.assertIn("doi is not installed", str(raised.exception))

    def test_a_missing_record_has_no_version(self) -> None:
        self.install("unu", {"unu/a.py": b"x"})
        (self.root / "unu-1.0.dist-info/RECORD").unlink()
        with self.assertRaises(ExtractorVersionError):
            self.fingerprint("unu")

    def test_a_record_that_cannot_be_understood_has_no_version(self) -> None:
        wrong = {
            "gol": b"",
            "fără fișiere": b"unu-1.0.dist-info/METADATA,,\n",
            "rând gol": b"unu/a.py,,\n\nunu/a.py,,\n",
            "o singură coloană": b"unu/a.py\n",
            "patru coloane": b"unu/a.py,,,\n",
            "cale goală": b",,\n",
            "ghilimele neînchise": b'"unu/a.py,,\n',
            "nu e UTF-8": b"unu/\xff.py,,\n",
            "caracter NUL": b"unu/a\x00.py,,\n",
            "un director": b"unu,,\n",
        }
        for name, record in wrong.items():
            with self.subTest(name):
                self.install("unu", {"unu/a.py": b"x"}, record=record)
                with self.assertRaises(ExtractorVersionError):
                    self.fingerprint("unu")

    def test_the_same_files_elsewhere_give_the_same_fingerprint(self) -> None:
        self.install("unu", {"unu/a.py": b"x"})
        before = self.fingerprint("unu")
        moved = self.root / "alt loc cu ș"
        moved.mkdir()
        for name in ("unu", "unu-1.0.dist-info"):
            shutil.move(str(self.root / name), str(moved / name))

        self.assertEqual(
            libraries_fingerprint(["unu"], search_path=[str(moved)]), before
        )


class InstalledExtractorTests(unittest.TestCase):
    def test_the_text_has_the_shape_from_the_contract(self) -> None:
        version = extractor_version.extractor_version()

        self.assertRegex(str(version), re.compile(r"\A[0-9]+\+[0-9a-f]{12}\+[0-9a-f]{12}\Z"))
        self.assertEqual(
            str(ExtractorVersion(1, "a1b2c3d4e5f6" + "0" * 52, "0f9e8d7c6b5a" + "0" * 52)),
            "1+a1b2c3d4e5f6+0f9e8d7c6b5a",
        )

    def test_the_schema_is_the_first_byte_of_the_vector(self) -> None:
        self.assertEqual(extractor_version.extractor_version().schema, SCHEMA_VERSION)
        self.assertEqual(extract_vector(b"text", "txt")[0], SCHEMA_VERSION)

    def test_the_files_are_read_again_every_time(self) -> None:
        before = extractor_version.extractor_version()
        with patch.object(extractor_version, "libraries_fingerprint", return_value="f" * 64):
            self.assertNotEqual(extractor_version.extractor_version(), before)
        self.assertEqual(extractor_version.extractor_version(), before)

    def test_every_dependency_of_the_extractor_is_covered(self) -> None:
        """O dependență nouă a lui signify trebuie adăugată și în contract."""
        waiting = [("pefile", ""), ("olefile", ""), ("signify", "msi")]
        found = set()
        while waiting:
            name, extra = waiting.pop()
            found.add(name)
            for requirement in metadata.requires(name) or []:
                text, _, marker = requirement.partition(";")
                wanted_extra = re.search(r"extra\s*==\s*['\"](\w+)['\"]", marker)
                if wanted_extra and wanted_extra.group(1) != extra:
                    continue
                dependency = re.match(r"[\w.-]+", text.strip())
                assert dependency is not None, requirement
                if dependency.group() not in found:
                    waiting.append((dependency.group(), ""))

        self.assertEqual(sorted(found), list(LIBRARIES))


if __name__ == "__main__":
    unittest.main()
