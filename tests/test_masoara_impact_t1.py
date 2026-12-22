"""
Scriptul care măsoară cât încetinește T1 restul agentului.
==========================================================

De ce există testele acestea:
    O rundă „cu T1” în care niciun vector nu se calculează, sau una „fără” în care
    se calculează, ar arăta că vectorii nu costă nimic. La fel o tabelă „plină”
    care nu e plină. Greșelile acestea nu se văd în cifre, doar aici.
"""

import contextlib
import io
import itertools
import json
import logging
import sqlite3
import sys
import tempfile
import unittest
import unittest.mock
from contextlib import closing
from pathlib import Path
from typing import Any, Dict, List

from services.event_spool import EventSpool
from services.reported_events import DEFAULT_MAX_REPORTED_ROWS
from tools import masoara_impact_t1
from tools.masoara_impact_t1 import (
    MIB,
    Round,
    fill_table,
    percentiles,
    report,
    summary,
)
from tools.masoara_t1 import build

_LOGGER = logging.getLogger("tests.masoara_impact_t1")


class _DirectoryTestCase(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def open_spool(self, path: Path) -> EventSpool:
        spool = EventSpool(path, logger=_LOGGER)
        self.addCleanup(spool.close)
        return spool


class FigureTests(unittest.TestCase):
    def test_percentiles(self) -> None:
        self.assertEqual(percentiles([]), {})
        self.assertEqual(percentiles([5]), {"p50": 5, "p95": 5, "max": 5})
        self.assertEqual(
            percentiles(list(range(100, 0, -1))), {"p50": 50.5, "p95": 96, "max": 100}
        )

    def test_the_summary_compares_the_rounds_of_the_same_table(self) -> None:
        def row(table: str, kind: str, speed: float, **changes: Any) -> Dict[str, Any]:
            figures = {"p50": speed, "p95": speed, "max": speed}
            return {
                "tabela": table, "t1": kind, "amprente_pe_s": speed, "mib_pe_s": speed,
                "livrate_pe_s": speed, "scriere_ms": figures,
                "intarziere_heartbeat_ms": figures, **changes,
            }

        lines = summary([
            row("goala", "fara", 100), row("goala", "cu", 40),
            row("goala", "cu", 60), row("goala", "fara", 300),
            row("plina", "fara", 0), row("plina", "cu", 7, scriere_ms={}),
        ])
        found = {(line["tabela"], line["masura"]): line for line in lines}
        self.assertEqual(len(found), 14)
        for name in ("amprente_pe_s", "scriere_p95_ms", "heartbeat_max_ms"):
            line = found["goala", name]
            self.assertEqual((line["fara"], line["cu"], line["raport"]), (200, 50, 0.25))
        # Fără termen de comparație nu există raport, nici împărțire la zero.
        self.assertIsNone(found["plina", "amprente_pe_s"]["raport"])
        self.assertIsNone(found["plina", "scriere_p50_ms"]["cu"])


class FullTableTests(_DirectoryTestCase):
    def test_the_full_table_deletes_an_old_row_for_each_new_event(self) -> None:
        path = self.root / "plina.db"
        fill_table(path)
        spool = self.open_spool(path)
        self.assertEqual(spool.reported_removed_early(), 0)
        for _ in range(3):
            sample = build("ps1", 1000, self.root)
            request = report(spool, sample)
        self.assertEqual(spool.reported_removed_early(), 3)
        with closing(sqlite3.connect(path)) as reader:
            [(rows,)] = reader.execute("SELECT count(*) FROM reported_events")
        self.assertEqual(rows, DEFAULT_MAX_REPORTED_ROWS)
        # Cele cerute sunt cele mai noi, deci nu ele se șterg.
        self.assertIsNotNone(
            spool.find_reported(request.client_event_id, request.sha256)
        )


@unittest.skipUnless(sys.platform == "win32", "agentul e doar pentru Windows")
class RoundTests(_DirectoryTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.spool = self.open_spool(self.root / "spool.db")
        self.to_hash = [build("pe", 50_000, self.root), build("zip", 70_000, self.root)]

    def round(self, requests: Any, memory: int = 400 * MIB) -> Round:
        return Round(self.spool, self.to_hash, requests, memory, 60)

    def test_a_round_without_t1_hashes_and_delivers(self) -> None:
        row = self.round(None).run(1)
        self.assertGreaterEqual(row["secunde"], 1)
        self.assertEqual(set(row["stari_amprenta"]), {"ok"})
        self.assertGreater(row["livrate_pe_s"], 0)
        # Fișierele alternează, deci media e la jumătatea dintre mărimile lor.
        self.assertAlmostEqual(
            row["mib_pe_s"] / row["amprente_pe_s"], 60_000 / MIB, delta=0.03
        )
        for name in ("scriere_ms", "intarziere_heartbeat_ms"):
            self.assertEqual(set(row[name]), {"p50", "p95", "max"})
        self.assertEqual((row["raspunsuri_t1"], row["asteptare_t1_ms"]), ({}, {}))

    def test_a_round_with_t1_computes_vectors_meanwhile(self) -> None:
        requests = itertools.cycle([
            report(self.spool, build("html", 60_000, self.root)),
            report(self.spool, build("msi", 80_000, self.root)),
        ])
        row = self.round(requests).run(4)
        self.assertEqual(set(row["raspunsuri_t1"]), {"ok"})
        self.assertGreater(row["asteptare_t1_ms"]["p50"], 0)
        self.assertGreater(row["stari_amprenta"]["ok"], 0)

    def test_a_t1_that_fails_is_not_counted_as_good(self) -> None:
        requests = itertools.cycle([report(self.spool, self.to_hash[0])])
        row = self.round(requests, memory=5 * MIB).run(2)
        self.assertEqual(set(row["raspunsuri_t1"]), {"agent_error"})


class CommandTests(_DirectoryTestCase):
    def run_main(self, *arguments: str) -> None:
        with contextlib.redirect_stdout(io.StringIO()):
            with contextlib.redirect_stderr(io.StringIO()):
                masoara_impact_t1.main(list(arguments))

    def test_wrong_options_are_refused_before_any_work(self) -> None:
        taken = self.root / "vechi.json"
        taken.write_text("rezultate vechi")
        fresh = str(self.root / "nou.json")
        for arguments in (
            ["--iesire", str(taken)],
            ["--iesire", fresh, "--secunde", "0"],
            ["--iesire", fresh, "--secunde", "nan"],
            ["--iesire", fresh, "--mib-t1", "-5"],
            ["--iesire", fresh, "--termen", "mult"],
            [],
        ):
            with self.subTest(arguments), self.assertRaises(SystemExit) as stopped:
                self.run_main(*arguments)
            self.assertEqual(stopped.exception.code, 2)
        self.assertEqual(taken.read_text(), "rezultate vechi")
        self.assertFalse(Path(fresh).exists())

    def test_the_rounds_alternate_on_both_tables(self) -> None:
        output = self.root / "impact.json"
        seen: List[Any] = []

        class Quick:
            def __init__(self, spool, to_hash, requests, memory, timeout):
                asked = {next(requests).sha256 for _ in range(10)} if requests else ()
                full = spool._reported.row_count == DEFAULT_MAX_REPORTED_ROWS
                seen.append((full, len(asked), memory, timeout))

            def run(self, seconds: float) -> Dict[str, Any]:
                return {"amprente_pe_s": seconds}

        with unittest.mock.patch.object(masoara_impact_t1, "Round", Quick):
            self.run_main(
                "--iesire", str(output), "--secunde", "3", "--mib-t1", "1",
                "--memorie-mib", "7", "--termen", "9",
            )
        results = json.loads(output.read_text(encoding="utf-8"))
        self.assertEqual(
            [(row["tabela"], row["t1"]) for row in results["runde"]],
            [(t, k) for t in ("goala", "plina") for k in ("fara", "cu", "cu", "fara")],
        )
        # Întâi trecerea care aduce fișierele în cache, apoi rundele. Cele cu T1
        # au câte un fișier din fiecare familie.
        self.assertEqual(seen, [
            (full, kinds, 7 * MIB, 9.0)
            for full in (False, True) for kinds in (0, 0, 5, 5, 0)
        ])
        self.assertNotIn(str(self.root), json.dumps(results))
        self.assertEqual(results["rezumat"][0]["raport"], 1)


if __name__ == "__main__":
    unittest.main()
