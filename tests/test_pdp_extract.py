"""
Vectorul întreg: extract_vector leagă recunoașterea, extractorii și schema.

Testele celorlalte module verifică fiecare bucată separat. Aici se verifică ce
apare doar când sunt legate: antetul vectorului (familia, extensia nepotrivită,
structura necitibilă), partea generală și API-ul public al pachetului.
"""

import struct
import unittest
from typing import Optional

import pdp
from pdp.family import OLE_MAGIC
from pdp.schema import (
    FLAG_EXTENSION_MISMATCH,
    FLAG_UNREADABLE,
    Family,
    T1Vector,
    decode_vector,
)
from tests.pdp_support import fixture


def vector_of(data: bytes, extension: Optional[str]) -> T1Vector:
    return decode_vector(pdp.extract_vector(data, extension))


class HeaderTests(unittest.TestCase):
    def test_content_decides_and_a_foreign_extension_is_flagged(self) -> None:
        for name, extension, family in (
            ("pe_plain.dll", "ps1", Family.PE),
            ("zip_nested.zip", "pdf", Family.ARCHIVE),
        ):
            with self.subTest(name=name):
                vector = vector_of(fixture(name), extension)

                self.assertEqual(vector.family, family)
                self.assertTrue(vector.has_flag(FLAG_EXTENSION_MISMATCH))

    def test_an_unreadable_structure_becomes_a_flag_with_a_zero_block(self) -> None:
        broken_pe = b"MZ" + bytes(0x3A) + struct.pack("<I", 0x40) + b"PE\x00\x00" + bytes(8)
        for data, extension, family in (
            (broken_pe, "exe", Family.PE),
            (b"PK\x03\x04" + bytes(64), "zip", Family.ARCHIVE),
            (OLE_MAGIC + bytes(600), "msi", Family.OTHER),
        ):
            with self.subTest(family=family.name, extension=extension):
                vector = vector_of(data, extension)

                self.assertEqual(vector.family, family)
                self.assertTrue(vector.has_flag(FLAG_UNREADABLE))
                self.assertEqual(set(vector.block.values()) - {0}, set())

    def test_the_extension_is_normalized_before_recognition(self) -> None:
        for extension in ("PS1", ".ps1", " .Ps1 "):
            with self.subTest(extension=extension):
                self.assertEqual(vector_of(b"Write-Output 1\n", extension).family, Family.SCRIPT)


class GeneralPartTests(unittest.TestCase):
    def test_an_empty_file_has_an_all_zero_general_part(self) -> None:
        vector = vector_of(b"", "txt")

        self.assertEqual(vector.family, Family.OTHER)
        self.assertEqual(set(vector.general.values()), {0})


class PublicApiTests(unittest.TestCase):
    def test_the_package_exposes_what_the_agent_and_the_server_need(self) -> None:
        from pdp.family import extension_from_path

        self.assertIs(pdp.extension_from_path, extension_from_path)
        self.assertIs(pdp.decode_vector, decode_vector)
        self.assertEqual(
            sorted(pdp.__all__),
            sorted([
                "MAX_VECTOR_BYTES", "SCHEMA_VERSION", "Family", "T1Vector",
                "VectorFormatError", "decode_vector", "extension_from_path",
                "extract_vector", "vector_size",
            ]),
        )


if __name__ == "__main__":
    unittest.main()
