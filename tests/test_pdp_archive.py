"""
Blocul arhivelor: intrările criptate, arhivele imbricate și ce mai conține.

Testele cheamă direct pdp.archive.extract, care citește doar directorul central
al arhivei, fără să dezarhiveze nimic.
"""

import io
import unittest
import zipfile

from pdp import archive
from pdp.schema import (
    ARCHIVE_APPX_MANIFEST,
    ARCHIVE_ENCRYPTED,
    ARCHIVE_EXECUTABLE_NAME,
    ARCHIVE_JAR_MANIFEST,
    ARCHIVE_JAVA_CLASS,
    ARCHIVE_NESTED,
)
from pdp.structure import StructureUnreadable
from tests.pdp_support import fixture


def _flags(data: bytes) -> int:
    return archive.extract(data).block["archive_flags"]


class ArchiveTests(unittest.TestCase):
    def test_the_fixtures(self) -> None:
        self.assertEqual(_flags(fixture("zip_encrypted.zip")), ARCHIVE_ENCRYPTED)
        self.assertEqual(
            _flags(fixture("zip_nested.zip")), ARCHIVE_NESTED | ARCHIVE_EXECUTABLE_NAME
        )

        jar = archive.extract(fixture("jar_app.jar")).block
        self.assertEqual(jar["archive_flags"], ARCHIVE_JAR_MANIFEST | ARCHIVE_JAVA_CLASS)
        self.assertEqual(jar["entry_count"], 3)

    def test_a_jar_inside_an_archive_is_not_nesting(self) -> None:
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as created:
            created.writestr("lib/dependency.jar", b"x")
            created.writestr("AppxManifest.xml", b"<Package/>")

        self.assertEqual(_flags(buffer.getvalue()), ARCHIVE_APPX_MANIFEST)

    def test_an_empty_zip_has_no_entries(self) -> None:
        block = archive.extract(b"PK\x05\x06" + bytes(18)).block

        self.assertEqual(block["entry_count"], 0)
        self.assertEqual(block["archive_flags"], 0)

    def test_an_unreadable_zip_raises_structure_unreadable(self) -> None:
        with self.assertRaises(StructureUnreadable):
            archive.extract(b"PK\x03\x04" + bytes(64))


if __name__ == "__main__":
    unittest.main()
