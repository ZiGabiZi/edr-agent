"""
Criteriul Etapei 0, demonstrat prin lanțul real.
================================================

Un fișier scris în bucăți produce exact un eveniment, cu hash-ul conținutului
final.

De ce exista un gol aici:
    Fiecare etaj al fluxului era testat izolat — tracker-ul singur, hasher-ul
    singur, oprirea singură — iar `Observer`-ul watchdog nu era instanțiat de
    niciun test. Lanțul complet, de la sistemul de fișiere până în coada
    persistentă, nu fusese exercitat niciodată ca un tot.

    Diferența nu e academică. Toate testele de până acum presupun că watchdog
    se comportă cum credem noi: câte evenimente emite pentru o scriere, în ce
    ordine, cu ce căi. Testele cu dubluri nu pot infirma presupunerea, pentru
    că ele *sunt* presupunerea. Aici o punem față în față cu sistemul real.

Ce e diferit la testele de aici, și de ce merită știut înainte de a le atinge:
    Sunt singurele din suită care depind de ceasul real și de sistemul de
    fișiere al mașinii. Regula pe care o respectă toate: se așteaptă pe o
    CONDIȚIE, cu termen-limită generos, niciodată pe o durată fixă. Un
    `sleep(0.5)` care merge pe o mașină liberă devine intermitent pe una
    încărcată, iar un test care pică aleatoriu e mai rău decât niciun test:
    îl învață pe om să ignore culoarea roșie.

    Din același motiv perioada de liniște e mică (0.4s) dar termenele sunt
    mari (10s). Nu ne interesează *cât de repede* se întâmplă, ci *dacă* se
    întâmplă — viteza e reglaj, corectitudinea e contract.
"""

import hashlib
import os
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any, Callable, Dict, List

import agent
from services.change_marks import read_change_marks
from services.event_spool import EventSpool
from services.path_encoding import decode_path


_SETTLE_QUIET_SECONDS = 0.4
_WAIT_TIMEOUT_SECONDS = 10.0
_POLL_SECONDS = 0.02


class _RecordingDispatcher:
    """
    Dublura minimă a dispatcher-ului: doar wake(), exact cât cere callback-ul.

    NU e pornit niciun fir. Testele verifică ce ajunge în coadă, nu livrarea în
    rețea — aceea are testele ei, cu transportul înlocuit.
    """

    def __init__(self) -> None:
        self.wakes = 0

    def wake(self) -> None:
        self.wakes += 1


def _wait_until(predicate: Callable[[], bool], timeout: float = _WAIT_TIMEOUT_SECONDS) -> bool:
    """Așteaptă o condiție, nu o durată. Vezi nota din antetul modulului."""
    deadline = time.monotonic() + timeout

    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(_POLL_SECONDS)

    return predicate()


class FilePipelineEndToEndTests(unittest.TestCase):
    """Lanțul complet: watchdog -> tracker -> hasher -> spool."""

    def setUp(self) -> None:
        watched = tempfile.TemporaryDirectory(prefix="edr-e2e-watched-")
        state = tempfile.TemporaryDirectory(prefix="edr-e2e-state-")
        self.addCleanup(watched.cleanup)
        self.addCleanup(state.cleanup)

        self.watched_dir = Path(watched.name)
        self.spool = EventSpool(db_path=Path(state.name) / "event_spool.db")
        self.addCleanup(self.spool.close)

        self.dispatcher = _RecordingDispatcher()
        self.monitor = None

    def _start_monitor(self, **tuning: Any) -> None:
        config: Dict[str, Any] = {
            "agent_id": "endpoint-e2e",
            "agent_instance_id": "inst-e2e",
            "monitored_directories": [str(self.watched_dir)],
            "recursive_monitoring": True,
            # Perioadă de liniște mică, ca testul să dureze secunde, nu minute.
            # Cadența firului de eliberare trebuie să rămână mult sub ea, altfel
            # ar adăuga singură o latență comparabilă cu ce măsurăm.
            "settle_quiet_seconds": _SETTLE_QUIET_SECONDS,
            "release_poll_seconds": 0.05,
            "settle_max_wait_seconds": 10.0,
            "shutdown_hash_budget_seconds": 5.0,
            "shutdown_report_reserve_seconds": 1.0,
        }
        config.update(tuning)

        self.monitor = agent.start_file_monitoring(
            config,
            agent.build_file_event_callback(self.spool, self.dispatcher),  # type: ignore[arg-type]
        )
        self.assertIsNotNone(self.monitor, "monitorul trebuie să pornească")
        self.addCleanup(self._stop_monitor)

    def _stop_monitor(self) -> None:
        if self.monitor is not None:
            self.monitor.stop()
            self.monitor.join(timeout=5)
            self.monitor = None

    # -- ajutoare -----------------------------------------------------------

    def _write_in_chunks(self, name: str, chunks: List[bytes], pause: float) -> bytes:
        """
        Scrie un fișier în bucăți, deschizând și închizând la fiecare bucată.

        Aşa se comportă multe programe reale (append-and-close), iar pe Windows
        evită întrebarea separată despre partajarea unui handle deschis pentru
        scriere — care ar fi un al doilea subiect, nu cel testat aici.
        """
        path = self.watched_dir / name

        for chunk in chunks:
            with path.open("ab") as handle:
                handle.write(chunk)
                handle.flush()
            time.sleep(pause)

        return b"".join(chunks)

    def _spooled_events(self) -> List[Dict[str, Any]]:
        return [payload for _, payload in self.spool.peek_batch(100)]

    def _wait_for_events(self, count: int) -> List[Dict[str, Any]]:
        _wait_until(lambda: len(self._spooled_events()) >= count)
        return self._spooled_events()

    # -- criteriul ----------------------------------------------------------

    def test_a_file_written_in_chunks_produces_exactly_one_event(self) -> None:
        """
        Criteriul Etapei 0, literal.

        Fiecare bucată scrisă produce cel puțin un eveniment de sistem de
        fișiere. Dacă mecanismul de liniștire n-ar coalesce, aici ar apărea trei
        sau mai multe evenimente pentru un singur fișier — iar consola ar arăta
        activitate inventată de instrumentul de observare, nu de mașină.
        """
        self._start_monitor()

        content = self._write_in_chunks(
            "raport.bin", [b"prima-", b"a-doua-", b"a-treia"], pause=0.1
        )

        events = self._wait_for_events(1)

        self.assertEqual(
            len(events),
            1,
            f"un fișier scris în bucăți trebuie să producă exact un eveniment, "
            f"nu {len(events)}: {[e.get('file_path') for e in events]}",
        )

        event = events[0]
        self.assertEqual(event["hash_status"], "ok")
        self.assertEqual(event["sha256"], hashlib.sha256(content).hexdigest())
        self.assertEqual(event["file_size"], len(content))

    @unittest.skipUnless(sys.platform == "win32", "semnele se citesc doar din Windows")
    def test_the_marks_of_a_reported_file_are_remembered(self) -> None:
        """Un fișier raportat și neatins are în evidență chiar semnele de pe disc."""
        self._start_monitor()
        path = self.watched_dir / "raport.bin"
        path.write_bytes(b"continut")

        event = self._wait_for_events(1)[0]

        known = self.spool.known_file(str(path))
        assert known is not None
        self.assertEqual(known.sha256, event["sha256"])
        self.assertIsNotNone(known.marks)
        self.assertEqual(known.marks, read_change_marks(str(path)))

    def test_the_hash_is_of_the_final_content_not_an_intermediate_state(self) -> None:
        """
        Partea a doua a criteriului, formulată ca infirmare.

        Un hash calculat prea devreme e mai rău decât niciun hash: e SHA-256-ul
        unei stări care n-a existat niciodată ca fișier finit. Serverul l-ar
        interoga într-o reputație, ar primi „necunoscut" și ar escalada. Cazul
        rău e zgomotul; cazul foarte rău e un fișier malițios cunoscut care
        trece drept necunoscut fiindcă amprenta lui nu se potrivește cu nimic.
        """
        self._start_monitor()

        first_chunk = b"inceput-care-nu-trebuie-hash-uit"
        content = self._write_in_chunks(
            "in-crestere.bin", [first_chunk, b"-si-restul"], pause=0.15
        )

        event = self._wait_for_events(1)[0]

        self.assertEqual(event["sha256"], hashlib.sha256(content).hexdigest())
        self.assertNotEqual(
            event["sha256"],
            hashlib.sha256(first_chunk).hexdigest(),
            "hash-ul aparține unei stări intermediare, nu fișierului finit",
        )

    def test_the_coalescing_is_per_file_not_global(self) -> None:
        """
        Două fișiere scrise în paralel rămân două evenimente.

        Fără garda asta, o implementare care ar coalesce pe fereastră de timp în
        loc de pe fișier ar trece testul de mai sus și ar pierde tăcut tot ce se
        scrie simultan — adică exact tiparul unei rafale reale.
        """
        self._start_monitor()

        first = self.watched_dir / "unu.bin"
        second = self.watched_dir / "doi.bin"
        first.write_bytes(b"continutul-unu")
        second.write_bytes(b"continutul-doi")

        events = self._wait_for_events(2)
        paths = sorted(Path(event["file_path"]).name for event in events)

        self.assertEqual(paths, ["doi.bin", "unu.bin"])
        self.assertEqual(
            [event["sha256"] for event in events].count(None), 0, "ambele trebuie hash-uite"
        )

    def test_a_change_watchdog_classifies_as_attributes_is_still_observed(self) -> None:
        """
        De la watchdog 7.0, pe Windows, o schimbare a cărei dată de scriere
        rămâne în urma datei de schimbare sosește ca FileAttribEvent, nu ca
        FileModifiedEvent. Așa arată scrierile unei copieri, fiindcă CopyFile
        pune pe copie data sursei. Fără on_attrib() în handler, tracker-ul n-ar
        afla de ele.

        Schimbarea doar a datei e cel mai simplu mod de a produce exact
        clasificarea asta. Cu 6.0.0 dădea o a doua observație, deci un al
        doilea eveniment cu aceeași amprentă; comportamentul se păstrează.
        """
        self._start_monitor()
        path = self.watched_dir / "copiat.bin"
        path.write_bytes(b"continut-copiat")
        first = self._wait_for_events(1)
        self.assertEqual(len(first), 1)

        os.utime(path, (1_000_000_000, 1_000_000_000))

        events = self._wait_for_events(2)
        self.assertEqual(
            len(events), 2, "schimbarea clasificată drept atribute n-a fost observată"
        )
        self.assertEqual(events[0]["sha256"], events[1]["sha256"])

    @unittest.skipUnless(os.name == "nt", "data ultimului acces e anunțată așa doar pe Windows")
    def test_the_agent_does_not_see_its_own_read_as_a_modification(self) -> None:
        """
        Dublura din măsurătoarea 2.5, reprodusă pe lanțul real.

        Un fișier cu data de acces veche intră în zonă prin redenumire, ca la
        eliberarea corpusului. Amprentarea îl citește, iar Windows îi actualizează
        data accesului. Cât timp cititorul cerea și LAST_ACCESS, schimbarea sosea
        ca file_modified, iar fișierul era raportat a doua oară, cu aceeași
        amprentă. Pentru un fișier proaspăt Windows nu actualizează data, de
        aceea data se mută cu două zile în urmă: fără pasul ăsta testul ar
        trece și fără corectură.

        Absența nu se poate aștepta pe o condiție, deci se așteaptă un martor:
        un al doilea fișier, scris după primul eveniment. Schimbarea de acces
        sosește la citire, înaintea primului eveniment, deci o dublură s-ar
        stabiliza și s-ar amprenta înaintea martorului.
        """
        outside = tempfile.TemporaryDirectory(prefix="edr-e2e-outside-", dir=self.watched_dir.parent)
        self.addCleanup(outside.cleanup)
        source = Path(outside.name) / "vechi.bin"
        content = b"continut-cu-data-de-acces-veche" * 1024
        source.write_bytes(content)
        two_days_ago = time.time() - 2 * 86400
        os.utime(source, (two_days_ago, two_days_ago))

        self._start_monitor()
        os.replace(source, self.watched_dir / "vechi.bin")

        first = self._wait_for_events(1)
        self.assertEqual(len(first), 1)
        self.assertEqual(first[0]["sha256"], hashlib.sha256(content).hexdigest())

        (self.watched_dir / "martor.bin").write_bytes(b"martor")
        _wait_until(
            lambda: any(Path(e["file_path"]).name == "martor.bin" for e in self._spooled_events())
        )
        events = self._spooled_events()

        names = [Path(e["file_path"]).name for e in events]
        self.assertEqual(
            names,
            ["vechi.bin", "martor.bin"],
            f"citirea amprentării a produs un eveniment în plus: "
            f"{[(Path(e['file_path']).name, e['event_type']) for e in events]}",
        )

    @unittest.skipUnless(os.name == "nt", "doar Windows permite surogate nepereche în nume")
    def test_a_name_with_an_unpaired_surrogate_reaches_the_spool(self) -> None:
        """
        Numele nu se poate scrie în UTF-8, deci coada îl refuza, iar după cinci
        încercări evenimentul era aruncat.

        Fișierul intră în zonă într-un folder mutat: atunci numele lui vine din
        listarea directorului, nu din notificarea lui Windows.
        """
        outside = tempfile.TemporaryDirectory(prefix="edr-e2e-outside-", dir=self.watched_dir.parent)
        self.addCleanup(outside.cleanup)
        folder = Path(outside.name) / "folder"
        folder.mkdir()
        content = b"continut-cu-nume-imposibil"
        (folder / "\ud800.exe").write_bytes(content)

        self._start_monitor()
        os.replace(folder, self.watched_dir / "folder")

        events = self._wait_for_events(1)
        self.assertEqual([Path(e["file_path"]).name for e in events], ["<D800>.exe"])
        event = events[0]
        self.assertEqual(event["sha256"], hashlib.sha256(content).hexdigest())

        real_path = Path(decode_path(event["file_path"]))
        self.assertEqual(real_path.name, "\ud800.exe")
        self.assertEqual(real_path.read_bytes(), content)

    @unittest.skipUnless(os.name == "nt", "doar Windows permite surogate nepereche în nume")
    def test_a_name_with_an_unpaired_surrogate_does_not_blind_the_directory(self) -> None:
        """
        watchdog decoda numele strict, pe firul care observă directorul. Un
        singur fișier oprea firul, iar cel scris după el nu mai era raportat.

        Se verifică și că observarea nu s-a întrerupt: același emitter, viu, și
        niciun director pierdut. Altfel testul ar trece și dacă ciclul de
        recuperare ar reporni observarea destul de repede.
        """
        outside = tempfile.TemporaryDirectory(prefix="edr-e2e-outside-", dir=self.watched_dir.parent)
        self.addCleanup(outside.cleanup)
        source = Path(outside.name) / "\ud801.exe"
        source.write_bytes(b"redenumit")

        self._start_monitor()
        emitters = list(self.monitor.observer.emitters)  # type: ignore[union-attr]

        (self.watched_dir / "\ud800.exe").write_bytes(b"scris-direct")
        os.replace(source, self.watched_dir / "\ud801.exe")
        subfolder = self.watched_dir / "\udfff"
        subfolder.mkdir()
        (subfolder / "obisnuit.exe").write_bytes(b"in-folder")
        (self.watched_dir / "martor.exe").write_bytes(b"martor")

        events = self._wait_for_events(4)

        self.assertEqual(
            {
                os.path.relpath(event["file_path"], self.watched_dir): event.get("sha256")
                for event in events
            },
            {
                name: hashlib.sha256(content).hexdigest()
                for name, content in {
                    "<D800>.exe": b"scris-direct",
                    "<D801>.exe": b"redenumit",
                    "<DFFF>\\obisnuit.exe": b"in-folder",
                    "martor.exe": b"martor",
                }.items()
            },
        )
        self.assertEqual(list(self.monitor.observer.emitters), emitters)  # type: ignore[union-attr]
        self.assertTrue(all(emitter.is_alive() for emitter in emitters))
        self.assertTrue(self.monitor.covers_all_directories())  # type: ignore[union-attr]

    def test_a_file_written_constantly_does_not_hide_the_others(self) -> None:
        """
        Un singur fișier scris des nu are voie să orbească agentul.

        watchdog 7.1.0 predă schimbările abia după o secundă de liniște în
        toată zona. Un jurnal scris mai des de atât ținea pe loc evenimentele
        tuturor celorlalte fișiere, iar agentul raporta în continuare active.
        Zgomotul de aici nu se oprește până nu apare fișierul căutat, sau până
        la termen: dacă ar înceta singur, testul ar trece și fără corectură.

        Plafonul tracker-ului e coborât la două secunde, ca să se vadă și a
        doua jumătate: fișierul zgomotos e raportat și el cât timp încă se
        scrie, la plafon, fiindcă observațiile lui ajung în tracker.
        """
        self._start_monitor(settle_max_wait_seconds=2.0)
        stop_noise = threading.Event()

        def make_noise() -> None:
            while not stop_noise.wait(0.1):
                with (self.watched_dir / "jurnal.log").open("ab") as handle:
                    handle.write(b"x")

        noise = threading.Thread(target=make_noise, daemon=True)
        noise.start()

        def reported(name: str) -> bool:
            return any(
                Path(event["file_path"]).name == name for event in self._spooled_events()
            )

        try:
            self.assertTrue(_wait_until((self.watched_dir / "jurnal.log").exists))
            (self.watched_dir / "suspect.bin").write_bytes(b"continut-suspect")

            self.assertTrue(
                _wait_until(lambda: reported("suspect.bin")),
                "un fișier nou n-a fost raportat cât timp altul era scris",
            )
            self.assertTrue(
                _wait_until(lambda: reported("jurnal.log")),
                "fișierul scris continuu n-a fost eliberat la plafon",
            )
            self.assertTrue(noise.is_alive(), "zgomotul s-a oprit înaintea verificării")
        finally:
            stop_noise.set()
            noise.join(timeout=5)

    def test_the_event_reaches_the_persistent_spool_and_wakes_the_dispatcher(self) -> None:
        """
        Ultimele două verigi: coada e cea persistentă, iar producătorul chiar
        anunță consumatorul. Fără wake(), evenimentul ar pleca oricum la
        următorul ciclu de polling, dar cu o latență pe care nimeni nu a ales-o.
        """
        self._start_monitor()
        (self.watched_dir / "trezeste.bin").write_bytes(b"continut")

        self._wait_for_events(1)

        self.assertEqual(self.spool.pending_count(), 1)
        self.assertGreaterEqual(self.dispatcher.wakes, 1)

    def test_a_file_still_settling_at_shutdown_is_drained_not_lost(self) -> None:
        """
        Drenarea la oprire, pe lanțul real.

        Un fișier care încă se liniștește când vine semnalul de oprire ar fi
        pierdut definitiv fără drenare: firele de hashing și de eliberare sunt
        daemon, deci ar muri odată cu procesul, în mijlocul a ce fac. Bugetul de
        oprire există exact pentru fereastra asta.

        Perioada de liniște e ridicată deliberat la cinci secunde. Cu ea, fișierul
        NU are cum să fie eliberat pe calea normală în timpul testului, deci orice
        eveniment ajuns în coadă provine cu certitudine din drenare. Cu valoarea
        implicită mică, testul ar fi trecut și dacă drenarea n-ar fi existat.

        Se așteaptă întâi ca tracker-ul să fi înregistrat fișierul. Fără pasul
        ăsta, testul ar cere o garanție pe care sistemul nu o are: un fișier pe
        care observer-ul nu a apucat să îl vadă înainte de oprire nu e „pierdut",
        e necunoscut. Granița contează — prima versiune a testului o încălca și
        pica intermitent, arătând ca un defect care nu exista.
        """
        self._start_monitor(settle_quiet_seconds=5.0, settle_max_wait_seconds=30.0)

        content = b"scris-in-ultima-clipa"
        (self.watched_dir / "la-limita.bin").write_bytes(content)

        observed = _wait_until(
            lambda: self.monitor.tracker.pending_count() >= 1  # type: ignore[union-attr]
        )
        self.assertTrue(observed, "observer-ul nu a înregistrat fișierul în timp util")
        self.assertEqual(
            self._spooled_events(), [], "fișierul nu are voie să fi fost deja eliberat"
        )

        self.monitor.stop()  # type: ignore[union-attr]
        stopped = self.monitor.join(timeout=10)  # type: ignore[union-attr]
        self.monitor = None

        self.assertTrue(stopped, "toate etajele trebuie să se oprească în buget")

        events = self._spooled_events()
        self.assertEqual(len(events), 1, "drenarea trebuie să emită fișierul în așteptare")
        self.assertEqual(events[0]["sha256"], hashlib.sha256(content).hexdigest())
        self.assertEqual(events[0]["hash_status"], "ok")


if __name__ == "__main__":
    unittest.main()
