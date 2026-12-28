"""
Cât încetinește calculul vectorilor T1 restul agentului.
========================================================

La ce folosește:
    Cât se calculează un vector, agentul trebuie să amprenteze în continuare
    fișierele noi, să scrie evenimentele pe disc și să trimită heartbeat la timp.
    Aici se vede cât pierde din fiecare, pe o mașină ca endpoint-urile.

Ce rulează, toate în același proces, ca în agent:
    - FileHasher, cu mereu ceva la rând, amprentează fișiere construite aici;
    - EventSpool scrie fiecare eveniment, cu rândul lui din tabela fișierelor
      raportate;
    - un fir golește coada la fel ca dispatcher-ul, dar fără rețea. Merge deci mai
      repede decât cel adevărat și se bate mai des pe baza de date;
    - un fir care vrea să se trezească la intervale fixe ține locul heartbeat-ului:
      întârzierea lui e cât ar aștepta agentul până să poată trimite unul;
    - doar în rundele cu T1, DisclosureWorker răspunde la cereri fără pauză, pe
      fișiere din familii diferite, fiecare calcul în procesul lui.

Cum se compară:
    Rundele merg în ordinea fără, cu, cu, fără T1, ca o încetinire treptată a
    mașinii să nu pară efectul vectorilor. Totul se face de două ori: cu tabela
    fișierelor raportate goală și cu ea plină, când fiecare eveniment nou șterge
    unul vechi.

Limite:
    - E cazul cel mai rău: cereri T1 fără pauză peste amprentare fără pauză.
    - Fișierele sunt în cache, deci se compară procesorul, nu discul.
    - Heartbeat-ul adevărat are și rețea; aici se vede doar cât așteaptă firul.
    - Agentul instalat trebuie oprit, altfel intră și el în cifre.

Rulare, din rădăcina lui edr-agent, pe clonă:
    .venv\\Scripts\\python tools\\masoara_impact_t1.py --iesire t1-impact.json
"""

import argparse
import itertools
import json
import logging
import sqlite3
import statistics
import sys
import tempfile
import threading
import time
from contextlib import closing
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Sequence
from uuid import uuid4

AGENT_DIR = Path(__file__).resolve().parent.parent
# Scriptul pornește din tools/, iar modulele agentului stau în rădăcină.
sys.path.insert(0, str(AGENT_DIR))

from services.disclosure_answer import DisclosureAnswer, DisclosureResponder  # noqa: E402
from services.disclosure_request import DisclosureRequest  # noqa: E402
from services.disclosure_worker import DisclosureWorker  # noqa: E402
from services.event_spool import EventSpool  # noqa: E402
from services.file_hasher import FileHasher  # noqa: E402
from services.known_files import ChangeMarks  # noqa: E402
from services.path_encoding import encode_path  # noqa: E402
from services.reported_events import DEFAULT_MAX_REPORTED_ROWS  # noqa: E402
from services.settle_tracker import PendingFile, SettleTracker  # noqa: E402
from tools.masoara_t1 import MIB, Sample, build, conditions  # noqa: E402

LOGGER = logging.getLogger("masoara_impact_t1")

ORDER = ("fara", "cu", "cu", "fara")
TABLES = ("goala", "plina")

# Fișierele de amprentat: multe mici și unul mare, luate pe rând.
_SMALL_FILES = 40
_SMALL_BYTES = 64 * 1024
_LARGE_BYTES = 20 * MIB

_T1_KINDS = ("pe", "ps1", "html", "msi", "zip")
# Una în lucru și două la rând: procesul T1 nu stă niciodată.
_T1_WAITING = 3

_HASH_WAITING = 20
_TICK_SECONDS = 0.05
_BATCH = 50


def percentiles(values: Sequence[float]) -> Dict[str, float]:
    """Mediana, percentila 95 și maximul; un dicționar gol fără valori."""
    if not values:
        return {}
    ordered = sorted(values)
    return {
        "p50": round(statistics.median(ordered), 2),
        "p95": round(ordered[min(len(ordered) - 1, len(ordered) * 95 // 100)], 2),
        "max": round(ordered[-1], 2),
    }


class Round:
    """O rundă: pornește firele, le lasă să lucreze și strânge cifrele."""

    def __init__(
        self,
        spool: EventSpool,
        to_hash: Sequence[Sample],
        requests: Optional[Iterator[DisclosureRequest]],
        memory_bytes: int,
        timeout_seconds: float,
    ):
        self._spool = spool
        self._to_hash = to_hash
        self._requests = requests
        self._limits = (memory_bytes, timeout_seconds)
        self._stop = threading.Event()
        # După încheiere, firele mai scriu ce au în lucru; aceea nu se numără.
        self._closed = False
        self._enqueue_ms: List[float] = []
        self._late_ms: List[float] = []
        self._hashed_bytes = 0
        self._statuses: Dict[str, int] = {}
        self._delivered = 0
        self._asked_at: Dict[str, float] = {}
        self._answers: Dict[str, int] = {}
        self._answer_ms: List[float] = []

    def run(self, seconds: float) -> Dict[str, Any]:
        hasher = FileHasher(
            tracker=SettleTracker(),
            event_callback=self._report,
            agent_id="masuratoare",
            agent_instance_id=str(uuid4()),
            logger=LOGGER,
            shutdown_budget_seconds=0,
        )
        worker = DisclosureWorker(
            DisclosureResponder(self._spool, "T1", self._stop, LOGGER, *self._limits),
            self._answered,
            self._stop,
            LOGGER,
        )
        helpers = [
            threading.Thread(target=target, daemon=True)
            for target in (self._deliver, self._tick)
        ]
        files = itertools.cycle(self._to_hash)
        hasher.start()
        worker.start()
        for helper in helpers:
            helper.start()

        started = time.perf_counter()
        try:
            while time.perf_counter() - started < seconds:
                while hasher.queue_depth() < _HASH_WAITING:
                    hasher.submit(_pending(next(files)))
                while self._requests and len(self._asked_at) < _T1_WAITING:
                    request = next(self._requests)._replace(request_id=str(uuid4()))
                    self._asked_at[request.request_id] = time.perf_counter()
                    worker.submit(request)
                time.sleep(0.01)
        finally:
            self._closed = True
            elapsed = time.perf_counter() - started
            self._stop.set()
            worker.stop()
            hasher.stop()
            hasher.join()
            for thread in (worker, *helpers):
                thread.join()

        return {
            "secunde": round(elapsed, 2),
            "amprente_pe_s": round(self._statuses.get("ok", 0) / elapsed, 1),
            "mib_pe_s": round(self._hashed_bytes / MIB / elapsed, 1),
            "stari_amprenta": self._statuses,
            "livrate_pe_s": round(self._delivered / elapsed, 1),
            "scriere_ms": percentiles(self._enqueue_ms),
            "intarziere_heartbeat_ms": percentiles(self._late_ms),
            "raspunsuri_t1": self._answers,
            "asteptare_t1_ms": percentiles(self._answer_ms),
        }

    def _report(self, payload: Dict[str, Any], marks: Optional[ChangeMarks]) -> None:
        started = time.perf_counter()
        self._spool.enqueue(payload, marks)
        spent = (time.perf_counter() - started) * 1000
        if self._closed:
            return
        self._enqueue_ms.append(spent)
        status = payload["hash_status"]
        self._statuses[status] = self._statuses.get(status, 0) + 1
        if status == "ok":
            self._hashed_bytes += payload["file_size"]

    def _deliver(self) -> None:
        """Pașii dispatcher-ului pentru un server care acceptă tot, pe loc."""
        while not self._stop.is_set():
            batch = self._spool.peek_batch(_BATCH)
            for row_id, _ in batch:
                self._spool.mark_dispatch_started(row_id)
                self._spool.mark_sent(row_id)
                if not self._closed:
                    self._delivered += 1
            if not batch:
                self._stop.wait(0.01)

    def _tick(self) -> None:
        while True:
            started = time.perf_counter()
            if self._stop.wait(_TICK_SECONDS):
                return
            late = time.perf_counter() - started - _TICK_SECONDS
            self._late_ms.append(max(0.0, late * 1000))

    def _answered(self, answer: DisclosureAnswer) -> None:
        asked_at = self._asked_at.pop(answer.request_id)
        if self._closed:
            return
        self._answers[answer.outcome] = self._answers.get(answer.outcome, 0) + 1
        self._answer_ms.append((time.perf_counter() - asked_at) * 1000)


def _pending(sample: Sample) -> PendingFile:
    now = time.monotonic()
    return PendingFile(
        path=sample.path,
        event_type="file_created",
        occurred_at="2026-01-01T00:00:00+00:00",
        first_seen=now,
        last_seen=now,
        released_at=now,
    )


def fill_table(db_path: Path, rows: int = DEFAULT_MAX_REPORTED_ROWS) -> None:
    """Umple tabela cu fișiere acceptate, toate încă în termen."""
    EventSpool(db_path, logger=LOGGER).close()
    now = time.time()
    with closing(sqlite3.connect(db_path)) as connection, connection:
        connection.executemany(
            "INSERT INTO reported_events (client_event_id, spool_id, file_path, sha256,"
            " file_size, state, state_changed_at, dispatch_started_at)"
            " VALUES (?, ?, ?, ?, 1, 'accepted', ?, 1)",
            (
                # Identificatorii negativi nu se ciocnesc cu cei ai cozii.
                (str(uuid4()), -n, "C:\\" + "a" * 60, "a" * 64, now - n / 1000)
                for n in range(1, rows + 1)
            ),
        )


def report(spool: EventSpool, sample: Sample) -> DisclosureRequest:
    """Raportează un fișier ca agentul și întoarce cererea serverului pentru el."""
    event_id = str(uuid4())
    spool.enqueue({
        "client_event_id": event_id,
        "file_path": encode_path(sample.path),
        "sha256": sample.sha256,
        "file_size": sample.size,
    })
    [(row_id, _)] = spool.peek_batch(1)
    spool.mark_dispatch_started(row_id)
    spool.mark_sent(row_id)
    return DisclosureRequest(str(uuid4()), event_id, sample.sha256, "T1", False, None)


def summary(rounds: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Media rundelor fără T1, a celor cu T1 și raportul lor, pe fiecare tabelă."""
    lines = []
    for table in TABLES:
        for name, path in (
            ("amprente_pe_s", ("amprente_pe_s",)),
            ("mib_pe_s", ("mib_pe_s",)),
            ("livrate_pe_s", ("livrate_pe_s",)),
            ("scriere_p50_ms", ("scriere_ms", "p50")),
            ("scriere_p95_ms", ("scriere_ms", "p95")),
            ("heartbeat_p95_ms", ("intarziere_heartbeat_ms", "p95")),
            ("heartbeat_max_ms", ("intarziere_heartbeat_ms", "max")),
        ):
            means = {}
            for kind in ("fara", "cu"):
                values = []
                for row in rounds:
                    if (row["tabela"], row["t1"]) == (table, kind):
                        value: Any = row
                        for key in path:
                            value = value.get(key, {})
                        if value != {}:
                            values.append(value)
                means[kind] = round(statistics.mean(values), 2) if values else None
            ratio = (
                round(means["cu"] / means["fara"], 2)
                if means["cu"] is not None and means["fara"] else None
            )
            lines.append({"tabela": table, "masura": name, **means, "raport": ratio})
    return lines


def main(arguments: Optional[List[str]] = None) -> None:
    parser = argparse.ArgumentParser(description=(__doc__ or "").strip().splitlines()[0])
    parser.add_argument("--iesire", type=Path, required=True, help="fișierul JSON cu rezultatele")
    parser.add_argument("--secunde", type=float, default=8, help="cât ține o rundă")
    parser.add_argument("--mib-t1", type=int, default=5, help="mărimea fișierelor cerute")
    parser.add_argument("--memorie-mib", type=int, default=1024, help="limita procesului T1")
    parser.add_argument("--termen", type=float, default=120, help="termenul lui, în secunde")
    options = parser.parse_args(arguments)
    for name in ("secunde", "mib_t1", "memorie_mib", "termen"):
        if not getattr(options, name) > 0:
            parser.error(f"--{name.replace('_', '-')} trebuie să fie pozitiv")
    if options.iesire.exists():
        parser.error(f"{options.iesire} există deja; alege alt nume")
    logging.basicConfig(level=logging.ERROR)

    results: Dict[str, Any] = {
        "conditii": {
            **conditions(),
            "secunde": options.secunde,
            "mib_t1": options.mib_t1,
            "limita_mib": options.memorie_mib,
            "termen_s": options.termen,
        },
        "runde": [],
    }

    def save() -> None:
        options.iesire.write_text(
            json.dumps(results, ensure_ascii=False, indent=1) + "\n", encoding="utf-8"
        )

    # Scris de pe acum: o cale greșită se află înainte de măsurătoare, nu după.
    save()
    print(json.dumps(results["conditii"], ensure_ascii=False))
    with tempfile.TemporaryDirectory(prefix="masoara_impact_") as name:
        root = Path(name)
        (root / "t1").mkdir()
        to_hash = [build("zip", _LARGE_BYTES, root)]
        for number in range(_SMALL_FILES):
            (root / str(number)).mkdir()
            to_hash.append(build("pe", _SMALL_BYTES, root / str(number)))
        asked = [build(kind, options.mib_t1 * MIB, root / "t1") for kind in _T1_KINDS]

        for table in TABLES:
            db_path = root / f"{table}.db"
            if table == "plina":
                fill_table(db_path)
            with closing(EventSpool(db_path, logger=LOGGER)) as spool:
                # Același șir pentru toate rundele, ca fiecare familie să apuce să
                # fie calculată, oricât de scurtă ar fi o rundă.
                requests = itertools.cycle([report(spool, sample) for sample in asked])
                limits = (options.memorie_mib * MIB, options.termen)
                # Fără numărare: prima trecere aduce fișierele în cache.
                Round(spool, to_hash, None, *limits).run(min(2, options.secunde))
                for kind in ORDER:
                    row = {"tabela": table, "t1": kind}
                    row.update(
                        Round(
                            spool, to_hash, requests if kind == "cu" else None, *limits
                        ).run(options.secunde)
                    )
                    results["runde"].append(row)
                    save()
                    print(json.dumps(row, ensure_ascii=False), flush=True)

    results["rezumat"] = summary(results["runde"])
    save()
    print(f"\n{'tabela':<8}{'masura':<18}{'fara T1':>10}{'cu T1':>10}{'raport':>8}")
    for line in results["rezumat"]:
        print(
            f"{line['tabela']:<8}{line['masura']:<18}{line['fara']!s:>10}"
            f"{line['cu']!s:>10}{line['raport']!s:>8}"
        )
    print(f"Scris: {options.iesire}")


if __name__ == "__main__":
    main()
