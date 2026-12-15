"""
Vectorii de referință: fiecare fixture → vectorul așteptat, octet cu octet.

De ce există pe lângă testele extractorilor
-------------------------------------------
Testele extractorilor spun ce înseamnă câmpurile. Testul acesta spune altceva:
că același fișier dă exact același vector oriunde rulează pdp/. Agentul îl
calculează pe Windows, cu Python 3.14; serverul îl reface pe Linux, cu Python
3.12. Un octet diferit înseamnă că verdictul din T1 nu mai e cel pe care
serverul îl recalculează la T3. De aceea testul acesta se rulează în ambele
repo-uri și o dată pe VM-ul serverului.

expected_vectors.json se scrie cu build_fixtures.py --expected, iar valorile
lui sunt verificate câmp cu câmp în test_pdp_extractors.py. O diferență aici
înseamnă fie o schimbare de comportament (deci o versiune nouă a schemei și a
motorului), fie o dependență de platformă care trebuie găsită, nu acoperită.
"""

import json
import unittest

import pdp
from tests.pdp_support import EXPECTED_VECTORS, fixture, fixture_names


class ReferenceVectorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.expected = json.loads(EXPECTED_VECTORS.read_text(encoding="utf-8"))

    def test_every_fixture_has_a_reference_and_every_reference_a_fixture(self) -> None:
        self.assertEqual(
            fixture_names(), sorted(self.expected)
        )

    def test_every_fixture_produces_its_reference_vector(self) -> None:
        for name in fixture_names():
            with self.subTest(fixture=name):
                reference = self.expected[name]
                vector = pdp.extract_vector(fixture(name), pdp.extension_from_path(name))

                if vector.hex() != reference["vector"]:
                    decoded = pdp.decode_vector(vector)
                    self.fail(
                        f"{name}: vectorul diferă de referință.\n"
                        f"  acum:     general={dict(decoded.general)} "
                        f"block={dict(decoded.block)} flags={decoded.flags}\n"
                        f"  referință: general={reference['general']} "
                        f"block={reference['block']} flags={reference['flags']}"
                    )

    def test_the_readable_fields_match_the_stored_vector(self) -> None:
        """Câmpurile din JSON sunt doar pentru ochiul omului; trebuie să fie cele
        din vectorul stocat, altfel recenzia lor nu verifică nimic."""
        for name, reference in self.expected.items():
            with self.subTest(fixture=name):
                decoded = pdp.decode_vector(bytes.fromhex(reference["vector"]))

                self.assertEqual(decoded.family.name, reference["family"])
                self.assertEqual(decoded.flags, reference["flags"])
                self.assertEqual(dict(decoded.general), reference["general"])
                self.assertEqual(dict(decoded.block), reference["block"])


if __name__ == "__main__":
    unittest.main()
