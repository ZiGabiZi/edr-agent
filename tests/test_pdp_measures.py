"""
Măsurile numerice din pdp/: entropia și partea generală a vectorului.

Entropia e calculată numai cu întregi, deci același fișier dă aceeași miime de
bit pe Windows și pe Linux. Testele verifică atât cazurile exacte (8, 6, 1 bit),
cât și apropierea de formula cu virgulă mobilă.
"""

import math
import random
import unittest

from pdp import measures


class EntropyTests(unittest.TestCase):
    def test_log2_of_powers_of_two_is_exact(self) -> None:
        for exponent in (0, 1, 8, 20, 40, 63):
            with self.subTest(exponent=exponent):
                self.assertEqual(
                    measures.log2_fixed(1 << exponent), exponent << measures.FRACTION_BITS
                )

    def test_log2_agrees_with_the_float_formula(self) -> None:
        scale = 1 << measures.FRACTION_BITS
        for value in (3, 5, 7, 255, 1000, 123_456_789, 2**40 + 1):
            with self.subTest(value=value):
                self.assertAlmostEqual(
                    measures.log2_fixed(value) / scale, math.log2(value), places=12
                )

    def test_exact_distributions(self) -> None:
        self.assertEqual(measures.entropy_millibits([4] * 256), 8000)
        self.assertEqual(measures.entropy_millibits([1000] + [0] * 255), 0)
        self.assertEqual(measures.entropy_millibits([8] * 64 + [0] * 192), 6000)
        self.assertEqual(measures.entropy_millibits([5, 5] + [0] * 254), 1000)
        self.assertEqual(measures.entropy_millibits([0] * 256), 0)

    def test_random_histograms_stay_within_a_millibit_of_the_float_formula(self) -> None:
        generator = random.Random(20261201)
        for _ in range(200):
            histogram = [generator.randrange(0, 50) for _ in range(256)]
            total = sum(histogram)
            expected = -sum(c / total * math.log2(c / total) for c in histogram if c) * 1000

            with self.subTest(histogram=histogram[:8]):
                self.assertLessEqual(abs(measures.entropy_millibits(histogram) - expected), 1)

    def test_no_floating_point_in_the_entropy_path(self) -> None:
        histogram = measures.byte_histogram(bytes(range(256)) * 3 + b"abc")
        self.assertIsInstance(measures.entropy_millibits(histogram), int)


class GeneralPartTests(unittest.TestCase):
    def test_ratios_and_nibble_classes(self) -> None:
        data = b"\x00" * 50 + b"A" * 50 + b"\xff" * 100
        part = measures.general_part(measures.byte_histogram(data))

        self.assertEqual(part["null_ratio"], 50 * 255 // 200)
        self.assertEqual(part["printable_ratio"], 50 * 255 // 200)
        self.assertEqual(part["hist_0"], 50 * 255 // 200)
        self.assertEqual(part["hist_4"], 50 * 255 // 200)
        self.assertEqual(part["hist_f"], 100 * 255 // 200)
        self.assertEqual(part["entropy"], 1500)

    def test_tab_lf_and_cr_count_as_printable(self) -> None:
        part = measures.general_part(measures.byte_histogram(b"\t\n\r\x01"))
        self.assertEqual(part["printable_ratio"], 3 * 255 // 4)


class HelperTests(unittest.TestCase):
    def test_log2_refuses_values_below_one(self) -> None:
        with self.assertRaises(ValueError):
            measures.log2_fixed(0)

    def test_histogram_counts_every_byte_value(self) -> None:
        histogram = measures.byte_histogram(b"\x00\x00\xff")

        self.assertEqual(len(histogram), 256)
        self.assertEqual((histogram[0], histogram[0xFF], sum(histogram)), (2, 1, 3))

    def test_histograms_of_pieces_add_up_to_the_whole(self) -> None:
        data = bytes(range(256)) + b"pdp" * 50
        pieces = [measures.byte_histogram(data[:100]), measures.byte_histogram(data[100:])]

        self.assertEqual(measures.add_histograms(pieces), measures.byte_histogram(data))

    def test_ratio_truncates_and_never_exceeds_its_scale(self) -> None:
        self.assertEqual(measures.ratio(1, 3), 85)
        self.assertEqual(measures.ratio(5, 0), 0)
        self.assertEqual(measures.ratio(7, 5), 255)
        self.assertEqual(measures.ratio(1, 3, scale=10_000), 3333)

    def test_cap_keeps_a_value_inside_its_field(self) -> None:
        self.assertEqual(measures.cap(70_000, 0xFFFF), 0xFFFF)
        self.assertEqual(measures.cap(-1, 0xFF), 0)
        self.assertEqual(measures.cap(42, 0xFF), 42)

    def test_disjoint_ranges(self) -> None:
        self.assertTrue(measures.disjoint_ranges([(0, 10), (10, 20), (30, 40)]))
        self.assertTrue(measures.disjoint_ranges([(30, 40), (0, 10)]))
        self.assertFalse(measures.disjoint_ranges([(0, 10), (5, 20)]))
        self.assertFalse(measures.disjoint_ranges([(0, 50), (10, 20)]))


if __name__ == "__main__":
    unittest.main()
