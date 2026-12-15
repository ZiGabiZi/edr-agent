"""
Blocul PE: fiecare câmp, cu definiția lui din pdp/pe.py.

Testele cheamă direct pdp.pe.extract, care întoarce blocul, steagurile de antet
și histograma întregului fișier. Variantele mici (un câmp de antet schimbat, un
fișier tăiat) se construiesc în memorie din fixture-uri.
"""

import struct
import unittest
from typing import Tuple

from pdp import measures, pe
from pdp.schema import (
    FLAG_TRUNCATED,
    PE_ENTRY_ANOMALY,
    PE_HDR_FILE_ALIGNMENT,
    PE_HDR_SECTION_ALIGNMENT,
    PE_HDR_SECTION_BEYOND_EOF,
    PE_HDR_SIZE_OF_HEADERS,
    PE_HDR_SIZE_OF_IMAGE,
    PE_IMP_ALLOC,
    PE_IMP_ANTIDEBUG,
    PE_IMP_DYNAMIC_LOAD,
    PE_IMP_THREAD,
    PE_IMP_WRITE,
    PE_PACKER_SECTION_NAME,
    PE_SECTION_WX,
    Signature,
)
from pdp.structure import StructureUnreadable
from tests.pdp_support import fixture


# Offseturile câmpurilor din antetul opțional al fixture-urilor PE
# (e_lfanew = 0x40, deci antetul opțional începe la 0x58).
OPTIONAL_HEADER = 0x58
ENTRY_POINT = OPTIONAL_HEADER + 16
SECTION_ALIGNMENT = OPTIONAL_HEADER + 32
FILE_ALIGNMENT = OPTIONAL_HEADER + 36
SIZE_OF_IMAGE = OPTIONAL_HEADER + 56
SIZE_OF_HEADERS = OPTIONAL_HEADER + 60


def _patched_pe(name: str, **fields: Tuple[int, int]) -> bytes:
    data = bytearray(fixture(name))
    for offset, value in fields.values():
        struct.pack_into("<I", data, offset, value)
    return bytes(data)


def _block(data: bytes) -> dict:
    return dict(pe.extract(data)[0].block)


class PeTests(unittest.TestCase):
    def test_the_suspect_fixture_lights_every_structural_field(self) -> None:
        result, _ = pe.extract(fixture("pe_suspect.exe"))
        block = result.block

        self.assertEqual(result.header_flags, 0)
        self.assertEqual(block["section_count"], 3)
        self.assertEqual(
            block["section_flags"], PE_SECTION_WX | PE_ENTRY_ANOMALY | PE_PACKER_SECTION_NAME
        )
        self.assertEqual(
            block["import_flags"],
            PE_IMP_ALLOC | PE_IMP_WRITE | PE_IMP_THREAD | PE_IMP_ANTIDEBUG | PE_IMP_DYNAMIC_LOAD,
        )
        self.assertEqual(block["import_count"], 6)
        self.assertEqual(block["overlay_size"], 100)
        self.assertEqual(block["header_violations"], 0)
        self.assertEqual(block["signature"], Signature.UNSIGNED)
        # UPX1 are 4096 de octeți pseudoaleatori; .text exact 6 biți.
        self.assertGreater(block["section_entropy_max"], 7900)
        self.assertLessEqual(block["section_entropy_min"], 6000)

    def test_the_plain_dll_lights_nothing(self) -> None:
        block = _block(fixture("pe_plain.dll"))

        self.assertEqual(block["section_flags"], 0)
        self.assertEqual(block["header_violations"], 0)
        # IsDebuggerPresent e importat, dar nu e pe lista anti-depanare: biblioteca
        # C a Microsoft îl importă și în programe obișnuite (pdp/pe.py).
        self.assertEqual(block["import_flags"], 0)
        self.assertEqual(block["import_count"], 4)
        self.assertEqual(block["overlay_size"], 0)
        # .text are exact 64 de valori, fiecare de 8 ori; .data e numai zerouri.
        self.assertEqual(block["section_entropy_max"], 6000)
        self.assertEqual(block["section_entropy_min"], 0)

    def test_each_injection_name_lights_its_category(self) -> None:
        cases = {
            PE_IMP_ALLOC: ("VirtualAllocEx", "VirtualAllocExNuma", "ZwAllocateVirtualMemory"),
            PE_IMP_WRITE: ("WriteProcessMemory", "NtWriteVirtualMemory"),
            PE_IMP_THREAD: (
                "CreateRemoteThread", "QueueUserAPC", "SetThreadContext",
                "Wow64SetThreadContext",
            ),
        }
        for bit, names in cases.items():
            for name in names:
                with self.subTest(name=name):
                    self.assertEqual(pe.import_flags((name.lower(),)), bit)

        # ResumeThread rămâne afară: îl importă orice program care pornește alt
        # proces suspendat.
        self.assertEqual(pe.import_flags(("resumethread",)), 0)

    def test_a_zero_entry_point_is_not_an_anomaly(self) -> None:
        flags = _block(_patched_pe("pe_suspect.exe", entry=(ENTRY_POINT, 0)))["section_flags"]

        self.assertFalse(flags & PE_ENTRY_ANOMALY)
        self.assertTrue(flags & PE_SECTION_WX)

    def test_an_entry_point_outside_every_section_is_an_anomaly(self) -> None:
        data = _patched_pe("pe_plain.dll", entry=(ENTRY_POINT, 0x9000))
        self.assertTrue(_block(data)["section_flags"] & PE_ENTRY_ANOMALY)

    def test_each_header_rule_has_its_own_bit(self) -> None:
        cases = [
            ({"fa": (FILE_ALIGNMENT, 0x300)}, PE_HDR_FILE_ALIGNMENT),
            ({"fa": (FILE_ALIGNMENT, 0x100)}, PE_HDR_FILE_ALIGNMENT),
            ({"sa": (SECTION_ALIGNMENT, 0x100)}, PE_HDR_SECTION_ALIGNMENT),
            ({"image": (SIZE_OF_IMAGE, 0x4100)}, PE_HDR_SIZE_OF_IMAGE),
            ({"headers": (SIZE_OF_HEADERS, 0x210)}, PE_HDR_SIZE_OF_HEADERS),
        ]
        for fields, bit in cases:
            with self.subTest(fields=fields):
                violations = _block(_patched_pe("pe_plain.dll", **fields))["header_violations"]
                self.assertTrue(violations & bit)

    def test_the_small_page_exception_does_not_fire(self) -> None:
        # SectionAlignment sub 4 KiB și egal cu FileAlignment: permis de specificație.
        data = _patched_pe(
            "pe_plain.dll", sa=(SECTION_ALIGNMENT, 0x200), fa=(FILE_ALIGNMENT, 0x200),
        )
        violations = _block(data)["header_violations"]

        self.assertFalse(violations & PE_HDR_FILE_ALIGNMENT)
        self.assertFalse(violations & PE_HDR_SECTION_ALIGNMENT)

    def test_a_truncated_file_is_flagged_and_still_described(self) -> None:
        result, _ = pe.extract(fixture("pe_plain.dll")[:0x500])

        self.assertTrue(result.header_flags & FLAG_TRUNCATED)
        self.assertTrue(result.block["header_violations"] & PE_HDR_SECTION_BEYOND_EOF)
        self.assertEqual(result.block["section_count"], 3)

    def test_an_unreadable_pe_raises_structure_unreadable(self) -> None:
        data = b"MZ" + bytes(0x3A) + struct.pack("<I", 0x40) + b"PE\x00\x00" + bytes(8)

        with self.assertRaises(StructureUnreadable):
            pe.extract(data)

    def test_the_whole_file_histogram_does_not_depend_on_the_shortcut(self) -> None:
        """Pe un PE, histograma întregului fișier se compune din cele ale
        secțiunilor și ale golurilor. Trebuie să fie identică, numărătoare cu
        numărătoare, cu histograma calculată direct, inclusiv pe un fișier tăiat
        și pe unul cu secțiuni suprapuse (unde scurtătura nu se aplică)."""
        plain = fixture("pe_plain.dll")
        overlapping = bytearray(plain)
        # PointerToRawData al lui .rdata (a doua secțiune) mutat peste .text.
        section_table = OPTIONAL_HEADER + 224
        struct.pack_into("<I", overlapping, section_table + 40 + 20, 0x200)

        for name, data in (
            ("pe_suspect.exe", fixture("pe_suspect.exe")),
            ("pe_plain.dll", plain),
            ("tăiat", plain[:0x500]),
            ("suprapus", bytes(overlapping)),
        ):
            with self.subTest(name=name):
                _, composed = pe.extract(data)
                self.assertEqual(composed, measures.byte_histogram(data))


if __name__ == "__main__":
    unittest.main()
