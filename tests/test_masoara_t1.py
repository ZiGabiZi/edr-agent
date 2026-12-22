"""
Scriptul de măsurare a vectorului T1: măsoară calculul adevărat și nu scapă căi.
=================================================================================

De ce există testele acestea:
    Limitele agentului se aleg din cifrele scriptului. Un fișier construit greșit,
    pe care extractorul îl abandonează imediat, ar da timpi și memorie prea mici,
    iar limita aleasă după ele ar opri calcule bune.

Mărimile sunt mici: se verifică scriptul, nu mașina pe care rulează testele.
"""

import contextlib
import hashlib
import io
import json
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path
from typing import Any, Dict

from pdp import Family, decode_vector, extension_from_path, extract_vector
from pdp.schema import FLAG_UNREADABLE
from tools import masoara_t1
from tools.masoara_t1 import (
    BUILDERS,
    MIB,
    STAGES,
    Sample,
    build,
    choose_from_zone,
    measure,
    sample_from_zone,
)

_FAMILIES = {
    "pe": Family.PE,
    "ps1": Family.SCRIPT,
    "ps1_emoji": Family.SCRIPT,
    "html": Family.HTML,
    "msi": Family.MSI,
    "zip": Family.ARCHIVE,
    "zip_intrari": Family.ARCHIVE,
}


class _DirectoryTestCase(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)


class BuilderTests(_DirectoryTestCase):
    def test_each_file_is_read_to_the_end_as_its_family(self) -> None:
        self.assertEqual(set(BUILDERS), set(_FAMILIES))
        for name, family in _FAMILIES.items():
            for size in (100_000, MIB):
                with self.subTest(name, size=size):
                    sample = build(name, size, self.root)
                    content = Path(sample.path).read_bytes()
                    self.assertEqual(sample.size, len(content))
                    self.assertEqual(
                        sample.sha256, hashlib.sha256(content).hexdigest()
                    )
                    # zip_intrari are un număr întreg de intrări.
                    self.assertLess(size - len(content), 60)
                    self.assertLessEqual(len(content), size)
                    vector = decode_vector(
                        extract_vector(content, extension_from_path(sample.path))
                    )
                    self.assertEqual(vector.family, family)
                    self.assertFalse(vector.flags & FLAG_UNREADABLE)

    def test_the_crowded_archive_has_all_its_entries(self) -> None:
        sample = build("zip_intrari", 200_000, self.root)
        vector = decode_vector(extract_vector(Path(sample.path).read_bytes(), "zip"))
        self.assertGreater(vector.block["entry_count"], 4_000)


class ZoneTests(_DirectoryTestCase):
    def test_the_largest_files_come_first_then_the_rest_are_spread(self) -> None:
        (self.root / "sub").mkdir()
        for size in range(1, 41):
            (self.root / "sub" / f"{size}.txt").write_bytes(b"x" * size)
        sizes = [size for size, _ in choose_from_zone(self.root, 16, 30)]
        self.assertEqual(sizes[:10], list(range(30, 20, -1)))
        self.assertEqual(sizes[10:], [20, 17, 14, 10, 7, 4])

    def test_a_small_or_empty_zone_gives_what_it_has(self) -> None:
        self.assertEqual(choose_from_zone(self.root, 30, 100), [])
        for size in range(12):
            (self.root / f"{size}").write_bytes(b"x" * size)
        chosen = choose_from_zone(self.root, 30, 100)
        self.assertEqual([size for size, _ in chosen], list(range(11, -1, -1)))
        self.assertEqual(len(choose_from_zone(self.root, 3, 100)), 3)

    def test_a_file_gone_meanwhile_is_skipped(self) -> None:
        self.assertIsNone(sample_from_zone(str(self.root / "lipsa.txt")))

    def test_the_name_in_the_results_is_only_the_extension(self) -> None:
        path = self.root / "Factura Popescu.PDF"
        path.write_bytes(b"abc")
        sample = sample_from_zone(str(path))
        assert sample is not None
        self.assertEqual((sample.name, sample.size), ("zona.pdf", 3))


@unittest.skipUnless(sys.platform == "win32", "agentul e doar pentru Windows")
class MeasureTests(_DirectoryTestCase):
    def test_a_calculation_reports_its_time_and_memory(self) -> None:
        row = measure(build("ps1_emoji", 2 * MIB, self.root), 1024 * MIB, 60)
        self.assertEqual(row["rezultat"], "ok")
        self.assertNotIn("motiv", row)
        self.assertIs(row["structura_necitibila"], False)
        for stage in STAGES:
            self.assertGreater(row[stage], 0, stage)
        self.assertLessEqual(sum(row[stage] for stage in STAGES), row["total_ms"])
        # Textul ține 4 octeți de caracter, pe lângă fișierul însuși.
        self.assertGreater(row["varf_alocat_mib"], 5 * 2)
        self.assertGreater(row["ram_liber_minim_mib"], 0)

    def test_a_late_calculation_still_says_what_it_used(self) -> None:
        row = measure(build("ps1", 20 * MIB, self.root), 1024 * MIB, 1.0)
        self.assertEqual(row["rezultat"], "peste_termen")
        self.assertGreater(row["varf_alocat_mib"], 20)
        self.assertNotIn("vector_ms", row)

    def test_a_calculation_out_of_memory_gives_a_reason_without_paths(self) -> None:
        sample = build("ps1_emoji", 8 * MIB, self.root)
        row = measure(sample, 40 * MIB, 60)
        self.assertEqual(row["rezultat"], "esuat")
        self.assertIn("MemoryError", row["motiv"])
        self.assertNotIn(str(masoara_t1.AGENT_DIR.name), row["motiv"])

    def test_a_structure_that_was_not_read_is_marked(self) -> None:
        sample = build("zip", 100_000, self.root)
        Path(sample.path).write_bytes(content := b"PK\x03\x04" + b"stricat" * 9)
        broken = sample._replace(
            size=len(content), sha256=hashlib.sha256(content).hexdigest()
        )
        row = measure(broken, 1024 * MIB, 60)
        self.assertEqual((row["rezultat"], row["structura_necitibila"]), ("ok", True))

    def test_a_changed_file_is_not_counted_as_a_good_calculation(self) -> None:
        sample = build("ps1", MIB, self.root)
        Path(sample.path).write_bytes(b"altceva")
        self.assertEqual(measure(sample, 1024 * MIB, 60)["rezultat"], "content_changed")


class CommandTests(_DirectoryTestCase):
    def run_main(self, *arguments: str) -> None:
        with contextlib.redirect_stdout(io.StringIO()):
            with contextlib.redirect_stderr(io.StringIO()):
                masoara_t1.main(list(arguments))

    def test_wrong_options_are_refused_before_any_work(self) -> None:
        taken = self.root / "vechi.json"
        taken.write_text("rezultate vechi")
        fresh = str(self.root / "nou.json")
        for arguments in (
            ["--iesire", str(taken)],
            ["--iesire", fresh, "--zona", str(self.root / "lipsa")],
            ["--iesire", fresh, "--zona", str(taken)],
            ["--iesire", fresh, "--mib", "0"],
            ["--iesire", fresh, "--repetari", "-1"],
            ["--iesire", fresh, "--memorie-mib", "mult"],
            [],
        ):
            with self.subTest(arguments), self.assertRaises(SystemExit) as stopped:
                self.run_main(*arguments)
            self.assertEqual(stopped.exception.code, 2)
        self.assertEqual(taken.read_text(), "rezultate vechi")
        self.assertFalse(Path(fresh).exists())

    @unittest.skipUnless(sys.platform == "win32", "agentul e doar pentru Windows")
    def test_the_results_have_every_file_and_no_path(self) -> None:
        zone = self.root / "zona secreta"
        zone.mkdir()
        (zone / "Nume Privat.txt").write_bytes(b"abc")
        output = self.root / "t1.json"
        measured = []

        def quick(sample: Sample, memory: int, timeout: float) -> Dict[str, Any]:
            measured.append((sample.path, memory, timeout))
            if zone not in Path(sample.path).parents:
                # Câte unul odată: la 200 MiB fiecare, toate ar umple discul clonei.
                self.assertEqual(
                    list(Path(sample.path).parent.iterdir()), [Path(sample.path)]
                )
            return {
                "fisier": sample.name, "marime": sample.size, "rezultat": "ok",
                "total_ms": 1.0, "ram_liber_minim_mib": 1.0,
            }

        with unittest.mock.patch.object(masoara_t1, "measure", quick):
            self.run_main(
                "--iesire", str(output), "--zona", str(zone), "--mib", "1",
                "--repetari", "2", "--memorie-mib", "7", "--termen", "9",
            )
        text = output.read_text(encoding="utf-8")
        self.assertNotIn("Nume Privat", text)
        self.assertNotIn("secreta", text)
        results = json.loads(text)
        self.assertEqual(
            [(row["fisier"], row["repetare"]) for row in results["calcule"]],
            [(name, n) for name in (*BUILDERS, "zona.txt") for n in (1, 2)],
        )
        self.assertEqual({(m, t) for _, m, t in measured}, {(7 * MIB, 9.0)})
        # Fișierele construite se șterg; cele din zonă rămân neatinse.
        self.assertFalse(Path(measured[0][0]).exists())
        self.assertEqual((zone / "Nume Privat.txt").read_bytes(), b"abc")


if __name__ == "__main__":
    unittest.main()
