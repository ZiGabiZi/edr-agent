"""
Blocul msi: fluxurile, acțiunile personalizate și PE-urile încorporate.

Testele cheamă direct pdp.msi.extract. Fixture-ul custom_actions.msi e scris de
Windows Installer (build_fixtures.py --msi) și are trei acțiuni: VBScript în
tabelă (38), DLL din Binary (1) și setarea unui director (35).
"""

import unittest

from pdp import msi
from pdp.schema import MSI_CA_OTHER, MSI_CUSTOM_ACTION_BITS, Signature
from tests.pdp_support import fixture


class MsiTests(unittest.TestCase):
    def test_the_fixture(self) -> None:
        result = msi.extract(fixture("custom_actions.msi"))
        block = result.block

        self.assertEqual(result.header_flags, 0)
        self.assertEqual(block["custom_action_count"], 3)
        self.assertEqual(
            block["custom_action_types"],
            MSI_CUSTOM_ACTION_BITS[1] | MSI_CUSTOM_ACTION_BITS[35] | MSI_CUSTOM_ACTION_BITS[38],
        )
        self.assertEqual(block["embedded_pe_count"], 1)
        self.assertEqual(block["signature"], Signature.UNSIGNED)
        self.assertGreater(block["stream_count"], 3)

    def test_the_bitmap_uses_the_base_type(self) -> None:
        # Biții de deasupra lui 0x3F sunt opțiuni de execuție, nu tipul de bază.
        self.assertEqual(msi.custom_action_bitmap([38 | 0x400]), MSI_CUSTOM_ACTION_BITS[38])
        self.assertEqual(msi.custom_action_bitmap([2, 5]), 0x0002 | 0x0004)
        self.assertEqual(msi.custom_action_bitmap([None]), MSI_CA_OTHER)
        self.assertEqual(msi.custom_action_bitmap([63]), MSI_CA_OTHER)
        self.assertEqual(msi.custom_action_bitmap([]), 0)

    def test_stream_names_decode(self) -> None:
        # „CustomAction" codat cum îl scrie Windows Installer, cu prefixul de tabelă.
        alphabet = (
            "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._"
        )
        name = "CustomAction"
        encoded = "䡀" + "".join(
            chr(0x3800 + alphabet.index(name[i]) + (alphabet.index(name[i + 1]) << 6))
            for i in range(0, len(name), 2)
        )
        self.assertEqual(msi.decode_stream_name(encoded), "䡀CustomAction")


if __name__ == "__main__":
    unittest.main()
