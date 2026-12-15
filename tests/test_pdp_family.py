"""
Recunoașterea familiei și extensie_nepotrivita (PROTOCOL §2.1).

Conținutul decide pentru PE, lnk, msi și arhive; extensia doar pentru scripturi
și html. Testele fixează și ce NU aprinde nepotrivirea: o extensie lipsă sau
necunoscută (.tmp, pe care instalatoarele o folosesc pentru PE-uri tot timpul)
și orice fișier recunoscut după extensie. Că recunoașterea ajunge în antetul
vectorului se verifică în test_pdp_extract.py.
"""

import struct
import unittest

from pdp.family import (
    OLE_MAGIC,
    extension_from_path,
    extension_mismatch,
    normalize_extension,
    recognize,
)
from pdp.schema import Family
from tests.pdp_support import fixture


MSI_ROOT_CLSID_BYTES = bytes.fromhex("84100c0000000000c000000000000046")


class ContentRecognitionTests(unittest.TestCase):
    def test_fixtures_are_recognized_from_their_content(self) -> None:
        cases = {
            "pe_plain.dll": Family.PE,
            "pe_suspect.exe": Family.PE,
            "lnk_plain.lnk": Family.LNK,
            "custom_actions.msi": Family.MSI,
            "zip_nested.zip": Family.ARCHIVE,
            "jar_app.jar": Family.ARCHIVE,
        }
        for name, family in cases.items():
            with self.subTest(name=name):
                # Extensia „bin" e necunoscută: decide numai conținutul.
                self.assertEqual(recognize(fixture(name), "bin"), (family, False))

    def test_mz_without_a_pe_header_is_not_pe(self) -> None:
        dos_only = b"MZ" + bytes(0x3A) + struct.pack("<I", 0x40) + b"NOPE" + bytes(64)
        self.assertEqual(recognize(dos_only, "exe"), (Family.OTHER, False))

    def test_e_lfanew_beyond_the_file_is_not_pe(self) -> None:
        data = b"MZ" + bytes(0x3A) + struct.pack("<I", 0xFFFF) + bytes(16)
        self.assertEqual(recognize(data, "exe")[0], Family.OTHER)

    def test_content_wins_over_extension(self) -> None:
        self.assertEqual(recognize(fixture("pe_plain.dll"), "ps1"), (Family.PE, False))
        self.assertTrue(extension_mismatch(Family.PE, "ps1"))

    def test_an_empty_zip_is_still_an_archive(self) -> None:
        empty = b"PK\x05\x06" + bytes(18)
        self.assertEqual(recognize(empty, "zip"), (Family.ARCHIVE, False))

    def test_an_ole_container_with_another_clsid_is_not_msi(self) -> None:
        data = fixture("custom_actions.msi")
        self.assertEqual(data.count(MSI_ROOT_CLSID_BYTES), 1)
        other = data.replace(MSI_ROOT_CLSID_BYTES, bytes(16))

        self.assertEqual(recognize(other, "msi"), (Family.OTHER, False))

    def test_an_unreadable_ole_container_is_reported(self) -> None:
        self.assertEqual(recognize(OLE_MAGIC + bytes(600), "msi"), (Family.OTHER, True))

    def test_text_families_come_from_the_extension(self) -> None:
        text = b"Write-Output 'pdp'\n"
        for extension, family in (
            ("ps1", Family.SCRIPT), ("BAT", Family.SCRIPT), ("py", Family.SCRIPT),
            ("htm", Family.HTML), ("HTML", Family.HTML),
            ("txt", Family.OTHER), ("", Family.OTHER), (None, Family.OTHER),
        ):
            with self.subTest(extension=extension):
                self.assertEqual(
                    recognize(text, normalize_extension(extension)), (family, False)
                )


class ExtensionMismatchTests(unittest.TestCase):
    def test_another_known_family_fires(self) -> None:
        for family, extension in (
            (Family.PE, "pdf"), (Family.PE, "zip"), (Family.PE, "ps1"),
            (Family.ARCHIVE, "exe"), (Family.MSI, "exe"), (Family.LNK, "txt"),
        ):
            with self.subTest(family=family.name, extension=extension):
                self.assertTrue(extension_mismatch(family, extension))

    def test_own_unknown_or_missing_extension_does_not_fire(self) -> None:
        for family, extension in (
            (Family.PE, "dll"), (Family.PE, "tmp"), (Family.PE, ""),
            (Family.PE, "dat"), (Family.ARCHIVE, "docx"), (Family.ARCHIVE, "jar"),
            (Family.MSI, "msp"), (Family.LNK, "lnk"),
        ):
            with self.subTest(family=family.name, extension=extension):
                self.assertFalse(extension_mismatch(family, extension))

    def test_families_recognized_by_extension_never_fire(self) -> None:
        for family in (Family.SCRIPT, Family.HTML, Family.OTHER):
            with self.subTest(family=family.name):
                self.assertFalse(extension_mismatch(family, "exe"))


class ExtensionFromPathTests(unittest.TestCase):
    def test_windows_paths_are_cut_the_same_way_everywhere(self) -> None:
        cases = {
            "C:\\Users\\x\\Desktop\\Factura.PDF": "pdf",
            "C:\\dir.v2\\fisier": "",
            "C:\\a\\arhiva.tar.gz": "gz",
            "C:\\a\\fara.": "",
            "D:\\x\\.gitignore": "",
            "relativ\\script.ps1": "ps1",
        }
        for path, extension in cases.items():
            with self.subTest(path=path):
                self.assertEqual(extension_from_path(path), extension)

    def test_normalize_extension(self) -> None:
        for raw, normalized in ((".PS1", "ps1"), (" Exe ", "exe"), ("", ""), (None, "")):
            with self.subTest(raw=raw):
                self.assertEqual(normalize_extension(raw), normalized)


if __name__ == "__main__":
    unittest.main()
