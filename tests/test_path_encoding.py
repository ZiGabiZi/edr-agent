"""
Forma codată a căilor: reversibilă, cu o singură formă pentru fiecare cale.

Regula e în contracts/wire-contract.json, notele lui event_create_request.
"""

import random
import unittest

from services.file_event import build_file_event_payload
from services.path_encoding import decode_path, encode_path


_EXAMPLES = {
    "document.exe": "document.exe",
    "licență.pdf": "licență.pdf",
    "\U0001f4c4.txt": "\U0001f4c4.txt",
    "\ud800.exe": "<D800>.exe",
    "\udfff.txt": "<DFFF>.txt",
    # Jumătatea a doua înaintea primeia: nu e o pereche.
    "\udc00\ud800": "<DC00><D800>",
    # Fișierul numit chiar așa nu se confundă cu cel al cărui nume are surogat.
    "<D800>.exe": "<003C>D800>.exe",
    "a<b": "a<003C>b",
    "a>b": "a>b",
    "": "",
}


class PathEncodingTests(unittest.TestCase):
    def test_the_examples_go_both_ways(self) -> None:
        for path, encoded in _EXAMPLES.items():
            with self.subTest(ascii(path)):
                self.assertEqual(encode_path(path), encoded)
                self.assertEqual(decode_path(encoded), path)

    def test_every_unpaired_surrogate_goes_both_ways(self) -> None:
        for value in range(0xD800, 0xE000):
            path = f"C:\\zona\\{chr(value)}.exe"
            encoded = encode_path(path)
            self.assertEqual(encoded, f"C:\\zona\\<{value:04X}>.exe")
            self.assertEqual(decode_path(encoded), path)

    def test_the_neighbours_of_the_surrogate_range_stay_as_they_are(self) -> None:
        for path in ("\ud7ff", "\ue000"):
            self.assertEqual(encode_path(path), path)

    def test_generated_paths_have_one_form_each(self) -> None:
        pieces = ["\ud800", "\udbff", "\udc00", "\udfff", "<", ">", "D", "8",
                  "0", "3", "C", ".", "\\", "ș", "\U0001f4c4"]
        generator = random.Random(1)
        path_of = {}

        for _ in range(20_000):
            path = "".join(generator.choices(pieces, k=generator.randint(0, 9)))
            # Forma pe care o dă Windows: jumătățile alăturate sunt unite.
            path = path.encode("utf-16-le", "surrogatepass").decode(
                "utf-16-le", "surrogatepass"
            )
            encoded = encode_path(path)
            encoded.encode("utf-8")
            self.assertEqual(decode_path(encoded), path)
            self.assertEqual(path_of.setdefault(encoded, path), path)

    def test_the_two_halves_of_a_pair_become_the_character(self) -> None:
        self.assertEqual(encode_path("\ud83d\udcc4"), "\U0001f4c4")

    def test_anything_else_is_refused(self) -> None:
        wrong = {
            "< singur": "a<b",
            "secvență neînchisă": "<D800",
            "litere mici": "<d800>",
            "prea scurtă": "<D80>",
            "prea lungă": "<0D800>",
            "caracter care nu se codează": "<0041>",
            "vecinul de sus": "<E000>",
            "pereche scrisă ca două secvențe": "<D83D><DCC4>",
            "surogat brut": "\ud800.exe",
            "None": None,
            "octeți": b"C:\\a.exe",
            "număr": 7,
        }
        for name, encoded in wrong.items():
            with self.subTest(name), self.assertRaises(ValueError):
                decode_path(encoded)

    def test_the_refusal_does_not_repeat_the_path(self) -> None:
        # Mesajul poate ajunge în jurnal, unde surogatul brut nu se poate scrie.
        with self.assertRaises(ValueError) as raised:
            decode_path("C:\\secret\\\ud800")
        self.assertNotIn("secret", str(raised.exception))


class EventPathTests(unittest.TestCase):
    def test_the_event_carries_the_encoded_path(self) -> None:
        payload = build_file_event_payload(
            "agent-test", "file_created", "C:/tmp/\ud800.exe", "inst-1"
        )

        payload["file_path"].encode("utf-8")
        self.assertTrue(payload["file_path"].endswith("<D800>.exe"))
        self.assertTrue(decode_path(payload["file_path"]).endswith("\ud800.exe"))


if __name__ == "__main__":
    unittest.main()
