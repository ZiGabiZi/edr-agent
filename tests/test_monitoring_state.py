"""
Teste pentru câmpul monitoring din heartbeat (contract v10, "partial" din v11).

Problema închisă: dacă spool-ul nu se deschide, dacă FileMonitor nu pornește
sau dacă un fir al pipeline-ului moare după pornire, agentul rămâne "online" pe
server fără să supravegheze nimic, iar serverul nu află. Heartbeat-ul e singurul
canal care merge în toate trei cazurile, deci starea pleacă pe el, recalculată
la fiecare heartbeat.

v11 închide al patrulea caz: din mai multe directoare configurate doar unele
există. FileMonitor pornea, iar agentul raporta "active" peste o zonă
supravegheată doar în parte.

Recuperarea închide drumul înapoi: un director care apare sau reapare după
pornire intră sub observer, iar starea revine la "active" fără repornire.

Ultimele două pierderi sunt ale cititorului Windows: notificările aruncate când
i se umple bufferul și firul lui mort, cu emitter-ul încă viu. Amândouă lăsau
starea "active".
"""

import logging
import os
import shutil
import tempfile
import threading
import time
import unittest
from typing import Any
from unittest.mock import patch

import agent
from services import watchdog_compat
from services.event_spool import EventSpoolError
from services.file_monitor import FileMonitor
from services.transport import TransportError
from tests import test_agent_startup as startup
from tests.test_heartbeat_payload import _loop_isolated_from_the_network, _make_config


_SILENT = logging.getLogger("test_monitoring_state")
_SILENT.addHandler(logging.NullHandler())
_SILENT.propagate = False


class _Alive:
    """Dublură pentru spool / dispecer: contează doar is_alive()."""

    def __init__(self, alive: bool = True):
        self.alive = alive

    def is_alive(self) -> bool:
        return self.alive


class _Monitor:
    def __init__(self, alive: bool = True, complete: bool = True):
        self.alive = alive
        self.complete = complete

    def pipeline_alive(self) -> bool:
        return self.alive

    def covers_all_directories(self) -> bool:
        return self.complete


def _assess(event_spool: Any, file_monitor: Any, event_dispatcher: Any) -> str:
    """
    assess_monitoring cu dubluri în locul tipurilor reale.

    Funcția atinge doar „is None", pipeline_alive(), covers_all_directories()
    și is_alive(), deci dublurile de mai sus ajung. Tipurile ei cer însă
    EventSpool, FileMonitor și EventDispatcher; Any le lasă să treacă într-un
    singur loc, nu cu câte un type: ignore la fiecare apel.
    """
    return agent.assess_monitoring(event_spool, file_monitor, event_dispatcher)


class AssessMonitoringTests(unittest.TestCase):
    def test_a_healthy_pipeline_is_active(self) -> None:
        self.assertEqual(
            _assess(object(), _Monitor(), _Alive()), "active"
        )

    def test_no_spool_means_spool_unavailable(self) -> None:
        self.assertEqual(
            _assess(None, None, None), "spool_unavailable"
        )

    def test_no_monitor_means_monitor_unavailable(self) -> None:
        self.assertEqual(
            _assess(object(), None, _Alive()), "monitor_unavailable"
        )

    def test_a_dead_pipeline_thread_means_stopped(self) -> None:
        self.assertEqual(
            _assess(object(), _Monitor(alive=False), _Alive()),
            "stopped",
        )

    def test_a_dead_dispatcher_means_stopped(self) -> None:
        """Evenimentele se strâng în spool și nu mai pleacă: serverul e la fel de orb."""
        self.assertEqual(
            _assess(object(), _Monitor(), _Alive(alive=False)),
            "stopped",
        )

    def test_a_skipped_directory_means_partial(self) -> None:
        self.assertEqual(
            _assess(object(), _Monitor(complete=False), _Alive()),
            "partial",
        )

    def test_a_dead_pipeline_outranks_a_skipped_directory(self) -> None:
        """Un fir mort orbește toată zona, nu doar directorul lipsă."""
        self.assertEqual(
            _assess(
                object(), _Monitor(alive=False, complete=False), _Alive()
            ),
            "stopped",
        )


class DirectoryCoverageTests(unittest.TestCase):
    """Pe FileMonitor real: ce directoare a programat start()."""

    def setUp(self) -> None:
        self.directory = tempfile.TemporaryDirectory()
        self.missing = os.path.join(self.directory.name, "does-not-exist")
        self.monitor = None

    def tearDown(self) -> None:
        if self.monitor is not None:
            self.monitor.stop()
            self.monitor.join(timeout=5)
        self.directory.cleanup()

    def _start(self, directories) -> FileMonitor:
        self.monitor = FileMonitor(
            agent_id="agent-test",
            agent_instance_id="11111111-2222-3333-4444-555555555555",
            monitored_directories=directories,
            recursive_monitoring=False,
            event_callback=lambda payload, marks: None,
            logger=_SILENT,
        )
        self.monitor.start()
        return self.monitor

    def test_every_directory_present_covers_all(self) -> None:
        monitor = self._start([self.directory.name])

        self.assertTrue(monitor.covers_all_directories())
        self.assertEqual(monitor.unwatched_directories, [])

    def test_a_missing_directory_is_recorded_and_the_monitor_still_starts(self) -> None:
        monitor = self._start([self.directory.name, self.missing])

        self.assertTrue(monitor.pipeline_alive())
        self.assertFalse(monitor.covers_all_directories())
        self.assertEqual(monitor.unwatched_directories, [self.missing])

    def test_a_file_in_place_of_a_directory_is_recorded(self) -> None:
        not_a_directory = os.path.join(self.directory.name, "file.txt")
        with open(not_a_directory, "w", encoding="utf-8") as handle:
            handle.write("x")

        monitor = self._start([self.directory.name, not_a_directory])

        self.assertEqual(monitor.unwatched_directories, [not_a_directory])

    def test_the_real_monitor_reports_partial_on_the_heartbeat(self) -> None:
        """Cazul găsit la 21 octombrie 2026, cap la cap pe obiectul real."""
        monitor = self._start([self.directory.name, self.missing])

        self.assertEqual(
            _assess(object(), monitor, _Alive()), "partial"
        )


class LostDirectoryTests(unittest.TestCase):
    """
    Pe FileMonitor real și pe disc real: directorul dispare DUPĂ pornire.

    watchdog oprește doar emitter-ul directorului șters, iar observer-ul
    rămâne viu. Înainte de v11 complet, pipeline_alive() rămânea True și
    heartbeat-ul raporta "active" peste un director pe care nu-l mai vedea.
    """

    def setUp(self) -> None:
        self.root = tempfile.TemporaryDirectory()
        self.kept = os.path.join(self.root.name, "kept")
        self.doomed = os.path.join(self.root.name, "doomed")
        os.mkdir(self.kept)
        os.mkdir(self.doomed)
        self.monitor = FileMonitor(
            agent_id="agent-test",
            agent_instance_id="11111111-2222-3333-4444-555555555555",
            monitored_directories=[self.kept, self.doomed],
            recursive_monitoring=False,
            event_callback=lambda payload, marks: None,
            logger=_SILENT,
        )
        self.monitor.start()

    def tearDown(self) -> None:
        self.monitor.stop()
        self.monitor.join(timeout=5)
        self.root.cleanup()

    def _wait_until_lost(self, directory: str, timeout: float = 5.0) -> list:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            lost = self.monitor.lost_directories()
            if directory in lost:
                return lost
            time.sleep(0.05)
        return self.monitor.lost_directories()

    def test_a_healthy_start_loses_nothing(self) -> None:
        self.assertEqual(self.monitor.lost_directories(), [])
        self.assertEqual(
            _assess(object(), self.monitor, _Alive()), "active"
        )

    def test_deleting_a_watched_directory_turns_the_heartbeat_partial(self) -> None:
        shutil.rmtree(self.doomed)

        self.assertEqual(self._wait_until_lost(self.doomed), [self.doomed])
        # Observer-ul trăiește: fără verificarea nouă, starea ar fi "active".
        self.assertTrue(self.monitor.pipeline_alive())
        self.assertEqual(
            _assess(object(), self.monitor, _Alive()), "partial"
        )

    def test_the_emitter_of_a_deleted_directory_stops(self) -> None:
        """Semnalul de bază din watchdog, verificat separat de calea de pe disc."""
        emitter = self.monitor._emitter_for_directory[self.doomed]

        shutil.rmtree(self.doomed)

        emitter.join(timeout=5)
        self.assertFalse(emitter.is_alive())

    def test_moving_a_watched_directory_away_turns_the_heartbeat_partial(self) -> None:
        os.rename(self.doomed, os.path.join(self.root.name, "moved"))

        self.assertEqual(self._wait_until_lost(self.doomed), [self.doomed])
        self.assertEqual(
            _assess(object(), self.monitor, _Alive()), "partial"
        )

    def test_the_loss_is_logged_once_not_at_every_heartbeat(self) -> None:
        shutil.rmtree(self.doomed)
        self._wait_until_lost(self.doomed)

        with patch.object(self.monitor.logger, "warning") as warning:
            for _ in range(3):
                self.monitor.lost_directories()

        warning.assert_not_called()


def _wait_for(condition, timeout: float = 5.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if condition():
            return True
        time.sleep(0.05)
    return condition()


class _RealMonitorCase(unittest.TestCase):
    """
    FileMonitor real, pe disc real, cu două directoare existente și unul lipsă.

    Testele cu fir folosesc o cadență scurtă, ca să dovedească drumul real;
    cele cu cadență lungă cheamă recover_directories_once() direct, ca o
    trecere să fie exact una.
    """

    def setUp(self) -> None:
        self.root = tempfile.TemporaryDirectory()
        self.kept = os.path.join(self.root.name, "kept")
        self.doomed = os.path.join(self.root.name, "doomed")
        self.late = os.path.join(self.root.name, "late")
        os.mkdir(self.kept)
        os.mkdir(self.doomed)
        self.events: list = []
        self.monitor = None

    def tearDown(self) -> None:
        if self.monitor is not None:
            self.monitor.stop()
            self.monitor.join(timeout=5)
        self.root.cleanup()

    def _start(self, directories, recovery_poll_seconds: float) -> FileMonitor:
        self.monitor = FileMonitor(
            agent_id="agent-test",
            agent_instance_id="11111111-2222-3333-4444-555555555555",
            monitored_directories=directories,
            recursive_monitoring=False,
            event_callback=lambda payload, marks: self.events.append(payload),
            logger=_SILENT,
            quiet_seconds=0.1,
            max_wait_seconds=1.0,
            release_poll_seconds=0.05,
            recovery_poll_seconds=recovery_poll_seconds,
        )
        self.monitor.start()
        return self.monitor

    def _wait_for_dead_emitter_after_rmtree(self, monitor: FileMonitor):
        emitter = monitor._emitter_for_directory[self.doomed]
        shutil.rmtree(self.doomed)
        emitter.join(timeout=5)
        self.assertFalse(emitter.is_alive())
        return emitter

    def _assert_files_are_reported_from(self, directory: str) -> None:
        """Dovada că directorul e chiar supravegheat, nu doar contabilizat."""
        file_path = os.path.join(directory, "proba.txt")
        with open(file_path, "w", encoding="utf-8") as handle:
            handle.write("continut de proba")

        reported = _wait_for(
            lambda: any(
                os.path.normcase(event.get("file_path", ""))
                == os.path.normcase(os.path.abspath(file_path))
                for event in list(self.events)
            )
        )
        self.assertTrue(reported, f"no file event from {directory}")


class DirectoryRecoveryTests(_RealMonitorCase):
    """
    Directorul apare sau reapare DUPĂ pornire, iar firul de recuperare îl pune
    din nou sub observer.

    Înainte, zona rămânea parțială până la repornirea agentului: start()
    programa o singură dată, iar emitter-ul oprit la ștergere nu revenea.
    """

    def test_a_directory_created_after_start_turns_the_heartbeat_active(self) -> None:
        monitor = self._start([self.kept, self.late], recovery_poll_seconds=0.05)
        self.assertEqual(_assess(object(), monitor, _Alive()), "partial")

        os.mkdir(self.late)

        self.assertTrue(_wait_for(monitor.covers_all_directories))
        self.assertEqual(monitor.unwatched_directories, [])
        self.assertEqual(_assess(object(), monitor, _Alive()), "active")
        self._assert_files_are_reported_from(self.late)

    def test_a_deleted_and_recreated_directory_turns_the_heartbeat_active(self) -> None:
        monitor = self._start([self.kept, self.doomed], recovery_poll_seconds=0.05)

        shutil.rmtree(self.doomed)
        self.assertTrue(_wait_for(lambda: not monitor.covers_all_directories()))
        # Heartbeat-ul care a raportat pierderea a ajuns pe server.
        monitor.acknowledge_reported_losses()
        self.assertTrue(_wait_for(lambda: self.doomed in monitor.unwatched_directories))

        os.mkdir(self.doomed)

        self.assertTrue(_wait_for(monitor.covers_all_directories))
        self.assertEqual(_assess(object(), monitor, _Alive()), "active")
        self._assert_files_are_reported_from(self.doomed)

    def test_deletion_and_recreation_between_two_passes_recover_in_one(self) -> None:
        monitor = self._start([self.kept, self.doomed], recovery_poll_seconds=3600)
        old_emitter = self._wait_for_dead_emitter_after_rmtree(monitor)

        os.mkdir(self.doomed)

        self.assertEqual(monitor.recover_directories_once(), [self.doomed])
        new_emitter = monitor._emitter_for_directory[self.doomed]
        self.assertIsNot(new_emitter, old_emitter)
        self.assertTrue(new_emitter.is_alive())

    def test_a_loss_shorter_than_a_heartbeat_still_reaches_the_server(self) -> None:
        """
        Șters și recreat, apoi recuperat, fără ca vreun heartbeat să-l vadă
        lipsă. Fără zăvor, heartbeat-ul următor ar spune "active", iar
        pierderea n-ar lăsa nicio urmă pe server. Raportată și livrată o
        dată, apoi starea revine.
        """
        monitor = self._start([self.kept, self.doomed], recovery_poll_seconds=3600)
        self._wait_for_dead_emitter_after_rmtree(monitor)
        os.mkdir(self.doomed)
        monitor.recover_directories_once()

        self.assertEqual(_assess(object(), monitor, _Alive()), "partial")
        agent.acknowledge_monitoring_delivery(monitor, "partial")
        self.assertEqual(_assess(object(), monitor, _Alive()), "active")

    def test_a_directory_moved_and_replaced_between_two_passes_is_lost(self) -> None:
        """
        Emitter-ul vechi e viu (urmărește directorul mutat), iar la cale e tot
        un director. Doar identitatea arată că nu mai e cel programat.
        """
        monitor = self._start([self.kept, self.doomed], recovery_poll_seconds=3600)
        old_emitter = monitor._emitter_for_directory[self.doomed]

        os.rename(self.doomed, os.path.join(self.root.name, "moved"))
        os.mkdir(self.doomed)

        self.assertTrue(old_emitter.is_alive())
        self.assertEqual(monitor.lost_directories(), [self.doomed])

        self.assertEqual(monitor.recover_directories_once(), [self.doomed])
        old_emitter.join(timeout=5)
        self.assertFalse(old_emitter.is_alive())
        self.assertEqual(_assess(object(), monitor, _Alive()), "partial")
        agent.acknowledge_monitoring_delivery(monitor, "partial")
        self.assertEqual(_assess(object(), monitor, _Alive()), "active")
        self._assert_files_are_reported_from(self.doomed)

    def test_a_directory_still_missing_stays_unwatched(self) -> None:
        monitor = self._start([self.kept, self.doomed], recovery_poll_seconds=3600)
        self._wait_for_dead_emitter_after_rmtree(monitor)

        self.assertEqual(monitor.recover_directories_once(), [])
        self.assertEqual(monitor.unwatched_directories, [self.doomed])
        self.assertNotIn(self.doomed, monitor._emitter_for_directory)
        self.assertEqual(_assess(object(), monitor, _Alive()), "partial")

    @unittest.skipUnless(os.name == "nt", "handle-ul de director e specific Windows")
    def test_a_dead_emitter_handle_is_not_closed_a_second_time(self) -> None:
        """
        Fixează presupunerea despre watchdog 7.1.0 din _unschedule_directory():
        emitter-ul oprit la ștergere și-a scos deja cititorul, deci a doua
        oprire, din unschedule() sau din observer.stop(), nu mai închide niciun
        handle. Cu 6.0.0 îl închidea a doua oară, posibil peste alt obiect.
        """
        from watchdog.observers import winapi

        monitor = self._start([self.kept, self.doomed], recovery_poll_seconds=3600)
        old_emitter = self._wait_for_dead_emitter_after_rmtree(monitor)
        self.assertIsNone(old_emitter._reader)

        with patch.object(winapi, "_close_directory_handle") as close:
            monitor.recover_directories_once()
            old_emitter.stop()

        close.assert_not_called()

    def test_a_moved_directory_is_released_and_rewatched_when_replaced(self) -> None:
        monitor = self._start([self.kept, self.doomed], recovery_poll_seconds=3600)
        old_emitter = monitor._emitter_for_directory[self.doomed]

        os.rename(self.doomed, os.path.join(self.root.name, "moved"))
        monitor.recover_directories_once()

        # Emitter-ul urmărea directorul la noua lui locație, în afara zonei.
        old_emitter.join(timeout=5)
        self.assertFalse(old_emitter.is_alive())
        self.assertEqual(monitor.unwatched_directories, [self.doomed])

        os.mkdir(self.doomed)

        self.assertEqual(monitor.recover_directories_once(), [self.doomed])
        # Prima evaluare raportează pierderea pe care n-a văzut-o niciun heartbeat.
        self.assertFalse(monitor.covers_all_directories())
        monitor.acknowledge_reported_losses()
        self.assertTrue(monitor.covers_all_directories())

    def test_the_recovery_is_logged_and_a_second_loss_is_logged_again(self) -> None:
        monitor = self._start([self.kept, self.doomed], recovery_poll_seconds=3600)
        self._wait_for_dead_emitter_after_rmtree(monitor)
        monitor.recover_directories_once()
        os.mkdir(self.doomed)

        with patch.object(monitor.logger, "info") as info:
            monitor.recover_directories_once()

        self.assertIn(self.doomed, info.call_args.args)

        self._wait_for_dead_emitter_after_rmtree(monitor)
        with patch.object(monitor.logger, "warning") as warning:
            monitor.lost_directories()

        warning.assert_called_once()

    def test_after_stop_no_directory_is_scheduled(self) -> None:
        monitor = self._start([self.kept, self.late], recovery_poll_seconds=3600)
        monitor.stop()

        os.mkdir(self.late)

        self.assertEqual(monitor.recover_directories_once(), [])


_DELIVERED = {"status": "ok", "directive": {"action": "none"}}


@unittest.skipUnless(os.name == "nt", "cititorul ReadDirectoryChangesW e specific Windows")
class WindowsReaderLossTests(_RealMonitorCase):
    """Bufferul umplut și firul cititor mort, până la starea din heartbeat."""

    def _overflow(self, monitor: FileMonitor, directory: str) -> None:
        """Ce pune watchdog în coadă la o depășire: un buffer gol."""
        emitter = monitor._emitter_for_directory[directory]
        before, _ = watchdog_compat.notification_overflows(emitter)
        emitter._reader._buf_queue.put((b"", True))
        self.assertTrue(
            _wait_for(
                lambda: watchdog_compat.notification_overflows(emitter)[0] == before + 1
            )
        )

    def _kill_reader(self, monitor: FileMonitor, directory: str):
        """O singură eroare a apelului, apoi totul merge normal."""
        emitter = monitor._emitter_for_directory[directory]
        reader_thread = emitter._reader._reader_thread

        # Firul așteaptă deja în apelul real; schimbarea îl scoate, iar apelul
        # următor pică.
        def fail(*_args) -> None:
            raise OSError(None, "simulata", None, 1022)

        with (
            patch.object(watchdog_compat, "_original_run_inner", fail),
            patch.object(threading, "excepthook"),
        ):
            with open(os.path.join(directory, "declanseaza.txt"), "w") as handle:
                handle.write("x")
            reader_thread.join(5)

        self.assertFalse(reader_thread.is_alive())
        return emitter

    def test_an_overflow_turns_one_delivered_heartbeat_partial(self) -> None:
        monitor = self._start([self.kept, self.doomed], recovery_poll_seconds=3600)
        self.assertEqual(_assess(object(), monitor, _Alive()), "active")

        with self.assertLogs(_SILENT, level="ERROR") as logs:
            self._overflow(monitor, self.doomed)
            self.assertEqual(_assess(object(), monitor, _Alive()), "partial")
            # Nelivrată: rămâne în zăvor, fără a doua linie în log.
            self.assertEqual(_assess(object(), monitor, _Alive()), "partial")

        self.assertEqual(len(logs.output), 1)
        self.assertIn(self.doomed, logs.output[0])

        agent.acknowledge_monitoring_delivery(monitor, "partial")
        self.assertEqual(_assess(object(), monitor, _Alive()), "active")

        self._overflow(monitor, self.doomed)
        self.assertEqual(_assess(object(), monitor, _Alive()), "partial")

    def test_an_overflow_survives_the_replacement_of_its_reader(self) -> None:
        """Directorul se pierde și revine înainte de heartbeat: contorul dispare cu el."""
        monitor = self._start([self.kept, self.doomed], recovery_poll_seconds=3600)
        self._overflow(monitor, self.doomed)
        os.rename(self.doomed, os.path.join(self.root.name, "moved"))
        os.mkdir(self.doomed)

        with self.assertLogs(_SILENT, level="ERROR") as logs:
            self.assertEqual(monitor.recover_directories_once(), [self.doomed])
        self.assertTrue(any("buffer overflow" in line for line in logs.output))

        # Cititorul nou numără de la zero, iar o depășire a lui se vede.
        self.assertEqual(_assess(object(), monitor, _Alive()), "partial")
        agent.acknowledge_monitoring_delivery(monitor, "partial")
        self._overflow(monitor, self.doomed)
        self.assertEqual(_assess(object(), monitor, _Alive()), "partial")

    def test_a_dead_reader_is_a_lost_directory(self) -> None:
        monitor = self._start([self.kept, self.doomed], recovery_poll_seconds=3600)
        emitter = self._kill_reader(monitor, self.doomed)

        # De ce nu ajungea verificarea veche: emitter-ul încă trăiește.
        self.assertTrue(emitter.is_alive())
        with self.assertLogs(_SILENT, level="WARNING") as logs:
            self.assertEqual(monitor.lost_directories(), [self.doomed])
        self.assertIn("1022", logs.output[0])
        self.assertEqual(_assess(object(), monitor, _Alive()), "partial")

    def test_a_dead_reader_is_replaced_and_files_are_seen_again(self) -> None:
        monitor = self._start([self.kept, self.doomed], recovery_poll_seconds=3600)
        self._kill_reader(monitor, self.doomed)

        self.assertEqual(monitor.recover_directories_once(), [self.doomed])
        self.assertEqual(_assess(object(), monitor, _Alive()), "partial")
        agent.acknowledge_monitoring_delivery(monitor, "partial")
        self.assertEqual(_assess(object(), monitor, _Alive()), "active")
        self._assert_files_are_reported_from(self.doomed)


class LossDeliveryTests(unittest.TestCase):
    """
    Zăvorul pierderilor se deschide la livrare, nu la evaluare.

    Înainte, covers_all_directories() golea zăvorul chiar când se construia
    heartbeat-ul. Dacă trimiterea eșua, o pierdere scurtă, deja recuperată,
    nu mai ajungea pe server: heartbeat-ul următor spunea "active", iar nota
    v11 din contract („oricât de scurtă a fost pierderea") nu mai era adevărată.

    Pe FileMonitor real și pe disc real. Cadența lungă face ca fiecare trecere
    de recuperare să fie exact una, chemată din test.
    """

    def setUp(self) -> None:
        self.root = tempfile.TemporaryDirectory()
        self.kept = os.path.join(self.root.name, "kept")
        self.doomed = os.path.join(self.root.name, "doomed")
        os.mkdir(self.kept)
        os.mkdir(self.doomed)
        self.monitor = FileMonitor(
            agent_id="agent-test",
            agent_instance_id="11111111-2222-3333-4444-555555555555",
            monitored_directories=[self.kept, self.doomed],
            recursive_monitoring=False,
            event_callback=lambda payload, marks: None,
            logger=_SILENT,
            recovery_poll_seconds=3600,
        )
        self.monitor.start()

    def tearDown(self) -> None:
        self.monitor.stop()
        self.monitor.join(timeout=5)
        self.root.cleanup()

    def _lose_and_recover(self) -> None:
        """O pierdere pe care niciun heartbeat n-o vede: la evaluare, zona e întreagă."""
        emitter = self.monitor._emitter_for_directory[self.doomed]
        shutil.rmtree(self.doomed)
        emitter.join(timeout=5)
        self.assertFalse(emitter.is_alive())
        os.mkdir(self.doomed)
        self.assertEqual(self.monitor.recover_directories_once(), [self.doomed])

    def _state(self) -> str:
        return _assess(object(), self.monitor, _Alive())

    def _deliver(self, state: str) -> None:
        agent.acknowledge_monitoring_delivery(self.monitor, state)

    def _run_loop(self, replies: list) -> list:
        """
        heartbeat_loop cu monitorul real legat ca în run_agent. Fiecare
        răspuns din replies e fie corpul întors, fie excepția ridicată de
        send_heartbeat. Întoarce câmpul monitoring al fiecărei încercări.
        """
        stop_event = threading.Event()
        sent: list = []
        pending = iter(replies)

        def fake_send_heartbeat(server_url, agent_id, heartbeat_payload, agent_key=None):
            sent.append(heartbeat_payload["monitoring"])
            reply = next(pending)
            if len(sent) == len(replies):
                stop_event.set()
            if isinstance(reply, Exception):
                raise reply
            return reply

        with _loop_isolated_from_the_network(fake_send_heartbeat, stop_event):
            agent.heartbeat_loop(
                config=_make_config(),
                server_url="http://127.0.0.1:8000",
                system_info={},
                heartbeat_interval_seconds=0.01,
                stop_event=stop_event,
                monitoring_state=self._state,
                monitoring_delivered=self._deliver,
            )

        return sent

    def test_an_undelivered_loss_is_reported_again(self) -> None:
        self._lose_and_recover()

        self.assertEqual(self._state(), "partial")
        # Heartbeat-ul acela n-a ajuns: nicio confirmare, deci tot "partial".
        self.assertEqual(self._state(), "partial")

        self._deliver("partial")
        self.assertEqual(self._state(), "active")

    def test_a_loss_during_delivery_survives_the_acknowledgement(self) -> None:
        """
        Același director se pierde din nou cât timp heartbeat-ul e pe drum.
        Confirmarea acoperă doar ce a văzut evaluarea, nu și pierderea nouă.
        Un set de nume de directoare ar fi șters-o pe amândouă deodată.
        """
        self._lose_and_recover()
        self.assertEqual(self._state(), "partial")

        self._lose_and_recover()
        self._deliver("partial")

        self.assertEqual(self._state(), "partial")
        self._deliver("partial")
        self.assertEqual(self._state(), "active")

    def test_only_a_delivered_partial_opens_the_latch(self) -> None:
        """
        Un "stopped" livrat nu spune nimic despre pierderile din zăvor, iar
        evaluarea notată poate veni de la un heartbeat mai vechi, care a eșuat.
        """
        self._lose_and_recover()
        self.assertEqual(self._state(), "partial")

        for state in ("active", "stopped", "spool_unavailable", "monitor_unavailable"):
            self._deliver(state)

        self.assertEqual(self._state(), "partial")

    def test_acknowledging_without_a_monitor_does_nothing(self) -> None:
        agent.acknowledge_monitoring_delivery(None, "partial")

    def test_a_failed_heartbeat_does_not_swallow_a_short_loss(self) -> None:
        """Cazul găsit pe 17 noiembrie 2026, cap la cap prin bucla reală."""
        self._lose_and_recover()

        sent = self._run_loop([TransportError("server down"), _DELIVERED, _DELIVERED])

        self.assertEqual(sent, ["partial", "partial", "active"])

    def test_an_unregistered_reply_does_not_swallow_a_short_loss(self) -> None:
        """
        Răspunsul ajunge, dar serverul nu mai are agentul în registru, deci
        nu are pe ce agent să înregistreze tranziția.
        """
        self._lose_and_recover()
        unregistered = {"status": "unregistered", "directive": {"action": "reregister"}}

        with patch.object(agent, "register_agent_with_retry", return_value=True):
            sent = self._run_loop([unregistered, _DELIVERED, _DELIVERED])

        self.assertEqual(sent, ["partial", "partial", "active"])


class PipelineAliveTests(unittest.TestCase):
    """Pe FileMonitor real: is_running() se uita doar la observer."""

    def setUp(self) -> None:
        self.directory = tempfile.TemporaryDirectory()
        self.monitor = FileMonitor(
            agent_id="agent-test",
            agent_instance_id="11111111-2222-3333-4444-555555555555",
            monitored_directories=[self.directory.name],
            recursive_monitoring=False,
            event_callback=lambda payload, marks: None,
            logger=_SILENT,
        )

    def tearDown(self) -> None:
        self.monitor.stop()
        self.monitor.join(timeout=5)
        self.directory.cleanup()

    def test_a_monitor_that_never_started_is_not_alive(self) -> None:
        self.assertFalse(self.monitor.pipeline_alive())

    def test_a_started_monitor_is_alive(self) -> None:
        self.monitor.start()

        self.assertTrue(self.monitor.pipeline_alive())

    def test_a_dead_releaser_stops_the_pipeline_while_the_observer_runs(self) -> None:
        self.monitor.start()

        self.monitor.releaser.stop()
        self.monitor.releaser.join(timeout=5)

        self.assertTrue(self.monitor.is_running())
        self.assertFalse(self.monitor.pipeline_alive())

    def test_a_dead_recovery_thread_stops_the_pipeline(self) -> None:
        """Fără el, un director pierdut n-ar mai reveni până la repornire."""
        self.monitor.start()

        recovery_thread = self.monitor._recovery_thread
        assert recovery_thread is not None  # pentru verificatorul de tipuri
        self.monitor._recovery_stop.set()
        recovery_thread.join(timeout=5)

        self.assertTrue(self.monitor.is_running())
        self.assertFalse(self.monitor.pipeline_alive())

    def test_a_dead_observer_stops_the_pipeline(self) -> None:
        self.monitor.start()

        self.monitor.observer.stop()
        self.monitor.observer.join(timeout=5)

        self.assertFalse(self.monitor.pipeline_alive())


class HeartbeatLoopMonitoringTests(unittest.TestCase):
    def _run_loop(self, heartbeats: int, **loop_kwargs) -> list:
        stop_event = threading.Event()
        sent_payloads = []

        def fake_send_heartbeat(server_url, agent_id, heartbeat_payload, agent_key=None):
            sent_payloads.append(dict(heartbeat_payload))
            if len(sent_payloads) == heartbeats:
                stop_event.set()
            return {"status": "ok", "directive": {"action": "none"}}

        with _loop_isolated_from_the_network(fake_send_heartbeat, stop_event):
            agent.heartbeat_loop(
                config=_make_config(),
                server_url="http://127.0.0.1:8000",
                system_info={},
                heartbeat_interval_seconds=0.01,
                stop_event=stop_event,
                **loop_kwargs,
            )

        return sent_payloads

    def test_the_state_is_reassessed_at_every_heartbeat(self) -> None:
        """Moartea în timpul rulării: un semnal trimis doar la pornire n-ar prinde-o."""
        states = iter(["active", "active", "stopped"])

        sent = self._run_loop(3, monitoring_state=lambda: next(states))

        self.assertEqual(
            [payload["monitoring"] for payload in sent],
            ["active", "active", "stopped"],
        )

    def test_a_loop_without_a_pipeline_never_claims_active(self) -> None:
        sent = self._run_loop(1)

        self.assertEqual(sent[0]["monitoring"], "monitor_unavailable")


class RunAgentWiringTests(unittest.TestCase):
    """
    Cele două eșecuri de pornire din run_agent ajung pe heartbeat.

    Înainte, amândouă se terminau cu „continues with heartbeat only" în log și
    nimic pe fir: agentul se înregistra, rămânea "online", iar serverul nu afla.
    """

    def _monitoring_reported_by_run_agent(self, spool_factory, start_monitoring) -> str:
        return self._heartbeat_kwargs_from_run_agent(
            spool_factory, start_monitoring
        )["monitoring_state"]()

    def _heartbeat_kwargs_from_run_agent(self, spool_factory, start_monitoring) -> dict:
        journal: list = []
        stop_event = startup.FakeStopEvent(trip_after_waits=5)

        with patch.object(agent, "threading", startup._FakeThreadingModule(stop_event)),                 patch.object(agent, "signal"),                 patch.object(agent, "load_config", return_value=startup._make_config()),                 patch.object(agent, "collect_system_info", return_value={}),                 patch.object(agent, "EventSpool", spool_factory(journal)),                 patch.object(
                    agent,
                    "EventDispatcher",
                    lambda **kwargs: startup.FakeDispatcher(journal, **kwargs),
                ),                 patch.object(agent, "start_file_monitoring", start_monitoring),                 patch.object(agent, "check_server_health", return_value={"status": "ok"}),                 patch.object(agent, "register_agent", return_value={"status": "ok"}),                 patch.object(agent, "send_event", return_value={"status": "ok"}),                 patch.object(agent, "heartbeat_loop") as heartbeat_mock,                 patch.object(agent, "logger"):
            agent.run_agent()

        heartbeat_mock.assert_called_once()
        return dict(heartbeat_mock.call_args.kwargs)

    def test_a_spool_that_does_not_open_is_reported(self) -> None:
        def failing_spool(journal):
            def make(**kwargs):
                raise EventSpoolError("disk full")
            return make

        self.assertEqual(
            self._monitoring_reported_by_run_agent(
                failing_spool, lambda config, callback: None
            ),
            "spool_unavailable",
        )

    def test_a_monitor_that_does_not_start_is_reported(self) -> None:
        self.assertEqual(
            self._monitoring_reported_by_run_agent(
                lambda journal: (lambda **kwargs: startup.FakeSpool(journal)),
                lambda config, callback: None,
            ),
            "monitor_unavailable",
        )

    def test_the_delivery_acknowledgement_is_wired(self) -> None:
        """Fără ea, zăvorul nu s-ar mai deschide și agentul ar rămâne "partial"."""
        kwargs = self._heartbeat_kwargs_from_run_agent(
            lambda journal: (lambda **kwargs: startup.FakeSpool(journal)),
            lambda config, callback: None,
        )

        delivered = kwargs.get("monitoring_delivered")
        assert delivered is not None
        self.assertIsNot(delivered, agent._no_monitoring_acknowledgement)
        delivered("partial")


if __name__ == "__main__":
    unittest.main()
