"""
Schema vectorului T1: dimensiunile, împachetarea și citirea strictă.

decode_vector refuză tot ce extractorul cinstit n-ar putea produce, pentru că pe
server vectorul e o afirmație a agentului (PROTOCOL §9). Testele de aici nu
citesc niciun fișier: construiesc vectori direct din schemă.
"""

import struct
import unittest

from pdp import schema
from pdp.schema import (
    BLOCK_FIELDS,
    ENTROPY_MAX,
    FLAG_EXTENSION_MISMATCH,
    FLAG_TRUNCATED,
    FLAG_UNREADABLE,
    GENERAL_FIELDS,
    MAX_VECTOR_BYTES,
    SCHEMA_VERSION,
    Family,
    Signature,
    VectorFormatError,
    decode_vector,
    encode_vector,
    vector_size,
    zero_block,
)


def _general(value: int = 0) -> dict:
    return {field.name: value for field in GENERAL_FIELDS}


def _maximal(fields) -> dict:
    """Cea mai mare valoare acceptată de fiecare câmp."""
    values = {}
    for field in fields:
        if field.mask is not None:
            values[field.name] = field.mask
        elif field.maximum is not None:
            values[field.name] = field.maximum
        else:
            values[field.name] = schema._STRUCT_MAXIMUM[field.code]
    return values


def _valid(family: Family) -> bytes:
    block = {field.name: max(field.minimum, 0) for field in BLOCK_FIELDS[family]}
    return encode_vector(family, 0, _general(), block)


class VectorSizeTests(unittest.TestCase):
    """Dimensiunile sunt fixate aici: o schimbare a lor e o versiune nouă a
    schemei și a motorului, nu o consecință tăcută a unei editări."""

    EXPECTED_SIZES = {
        Family.OTHER: 23,
        Family.PE: 40,
        Family.SCRIPT: 34,
        Family.LNK: 28,
        Family.HTML: 30,
        Family.MSI: 29,
        Family.ARCHIVE: 28,
    }

    def test_every_family_has_its_declared_size(self) -> None:
        self.assertEqual(
            {family: vector_size(family) for family in Family}, self.EXPECTED_SIZES
        )

    def test_no_family_exceeds_the_protocol_ceiling(self) -> None:
        for family in Family:
            with self.subTest(family=family.name):
                self.assertLessEqual(vector_size(family), MAX_VECTOR_BYTES)

    def test_the_schema_version_is_the_first_byte(self) -> None:
        self.assertEqual(_valid(Family.PE)[0], SCHEMA_VERSION)


class RoundTripTests(unittest.TestCase):
    def test_extreme_values_survive_packing_and_reading_back(self) -> None:
        for family in Family:
            for general, block in (
                (_general(0), {f.name: f.minimum for f in BLOCK_FIELDS[family]}),
                (_maximal(GENERAL_FIELDS), _maximal(BLOCK_FIELDS[family])),
            ):
                with self.subTest(family=family.name, block=block):
                    blob = encode_vector(
                        family, FLAG_EXTENSION_MISMATCH | FLAG_TRUNCATED, general, block,
                    )
                    vector = decode_vector(blob)

                    self.assertEqual(vector.family, family)
                    self.assertEqual(vector.flags, FLAG_EXTENSION_MISMATCH | FLAG_TRUNCATED)
                    self.assertEqual(dict(vector.general), general)
                    self.assertEqual(dict(vector.block), block)
                    self.assertEqual(len(blob), vector_size(family))

    def test_an_unreadable_structure_carries_a_zero_block(self) -> None:
        blob = encode_vector(Family.PE, FLAG_UNREADABLE, _general(), zero_block(Family.PE))
        vector = decode_vector(blob)

        self.assertTrue(vector.has_flag(FLAG_UNREADABLE))
        self.assertEqual(set(vector.block.values()), {0})

    def test_the_byte_order_is_little_endian(self) -> None:
        general = _general()
        general["entropy"] = 0x1234
        blob = encode_vector(Family.OTHER, 0, general, {})

        self.assertEqual(blob[3:5], b"\x34\x12")


class StrictDecodeTests(unittest.TestCase):
    """Fiecare refuz corespunde unui octet pe care un agent compromis l-ar putea
    trimite și pe care extractorul cinstit nu l-ar produce niciodată."""

    def _patched(self, family: Family, offset: int, fmt: str, value: int) -> bytes:
        blob = bytearray(_valid(family))
        struct.pack_into(fmt, blob, offset, value)
        return bytes(blob)

    def assertRejected(self, blob: bytes) -> None:
        with self.assertRaises(VectorFormatError):
            decode_vector(blob)

    def test_unknown_schema_version(self) -> None:
        self.assertRejected(self._patched(Family.PE, 0, "<B", SCHEMA_VERSION + 1))

    def test_unknown_family(self) -> None:
        self.assertRejected(self._patched(Family.OTHER, 1, "<B", 7))

    def test_wrong_length_for_the_family(self) -> None:
        blob = _valid(Family.PE)
        self.assertRejected(blob[:-1])
        self.assertRejected(blob + b"\x00")
        self.assertRejected(b"\x01\x01")

    def test_undefined_header_flag(self) -> None:
        self.assertRejected(self._patched(Family.OTHER, 2, "<B", 0x08))

    def test_entropy_above_eight_bits(self) -> None:
        self.assertRejected(self._patched(Family.OTHER, 3, "<H", ENTROPY_MAX + 1))

    def test_unknown_signature_code(self) -> None:
        offset = vector_size(Family.PE) - 1
        self.assertRejected(self._patched(Family.PE, offset, "<B", max(Signature) + 1))

    def test_script_language_zero(self) -> None:
        self.assertRejected(self._patched(Family.SCRIPT, 23, "<B", 0))

    def test_undefined_bit_in_a_bitmap(self) -> None:
        # archive_flags e ultimul octet al vectorului de arhivă; masca are 6 biți.
        self.assertRejected(
            self._patched(Family.ARCHIVE, vector_size(Family.ARCHIVE) - 1, "<B", 0x40)
        )

    def test_nonzero_block_behind_an_unreadable_flag(self) -> None:
        blob = bytearray(encode_vector(Family.LNK, FLAG_UNREADABLE, _general(), zero_block(Family.LNK)))
        blob[-1] = 1
        self.assertRejected(bytes(blob))


class EncodeRejectsTests(unittest.TestCase):
    def test_missing_and_extra_fields(self) -> None:
        block = zero_block(Family.HTML)
        del block["form_tags"]
        with self.assertRaises(VectorFormatError):
            encode_vector(Family.HTML, 0, _general(), block)

        block = zero_block(Family.HTML)
        block["imphash"] = 0
        with self.assertRaises(VectorFormatError):
            encode_vector(Family.HTML, 0, _general(), block)

    def test_value_outside_the_domain(self) -> None:
        block = zero_block(Family.LNK)
        block["arguments_length"] = 0x10000
        with self.assertRaises(VectorFormatError):
            encode_vector(Family.LNK, 0, _general(), block)

    def test_booleans_are_not_numbers_on_the_wire(self) -> None:
        block = zero_block(Family.LNK)
        block["target_type"] = True
        with self.assertRaises(VectorFormatError):
            encode_vector(Family.LNK, 0, _general(), block)


if __name__ == "__main__":
    unittest.main()
