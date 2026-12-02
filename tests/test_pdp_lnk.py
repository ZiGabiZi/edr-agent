"""
Blocul lnk: ținta, argumentele și umplutura lor (CVE-2025-9491).

Testele cheamă direct pdp.lnk.extract. lnk_padded.lnk se construiește în
memorie (tests/pdp_support.py), pentru că Defender îl pune în carantină.
"""

import unittest

from pdp import lnk
from pdp.schema import FLAG_TRUNCATED, LnkTarget
from tests.pdp_support import fixture


class LnkTests(unittest.TestCase):
    def test_padded_arguments_behind_an_interpreter(self) -> None:
        block = lnk.extract(fixture("lnk_padded.lnk")).block

        self.assertEqual(block["target_type"], LnkTarget.INTERPRETER)
        self.assertEqual(block["longest_whitespace_run"], 300)
        self.assertEqual(block["arguments_length"], 344)

    def test_a_plain_program_is_another_executable(self) -> None:
        block = lnk.extract(fixture("lnk_plain.lnk")).block

        self.assertEqual(block["target_type"], LnkTarget.OTHER_EXECUTABLE)
        self.assertEqual(block["arguments_length"], 0)

    def test_the_long_name_from_the_id_list_reveals_the_interpreter(self) -> None:
        # Numele principal e POWERS~1.EXE; powershell.exe e doar în blocul 0xBEEF0004.
        self.assertEqual(
            lnk.extract(fixture("lnk_idlist_interpreter.lnk")).block["target_type"],
            LnkTarget.INTERPRETER,
        )

    def test_a_truncated_lnk_keeps_what_was_read(self) -> None:
        result = lnk.extract(fixture("lnk_padded.lnk")[:300])

        self.assertTrue(result.header_flags & FLAG_TRUNCATED)
        # Calea relativă spre powershell.exe se citise înaintea tăieturii.
        self.assertEqual(result.block["target_type"], LnkTarget.INTERPRETER)
        self.assertEqual(result.block["arguments_length"], 0)

    def test_whitespace_is_the_ascii_set_only(self) -> None:
        self.assertEqual(lnk.longest_whitespace_run(" \t\n\v\f\r x"), 7)
        # Spațiul neîntrerupt (U+00A0) nu e în lista CVE-2025-9491.
        self.assertEqual(lnk.longest_whitespace_run("     "), 2)


if __name__ == "__main__":
    unittest.main()
