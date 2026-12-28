"""
Cererile de dovezi, de la heartbeat până la răspunsul trimis.
=============================================================

De ce există testele acestea:
    Lista vine de la server, deci e intrare neîncrezută, și se repetă la fiecare
    heartbeat. O greșeală aici ar opri agentul, ar citi același fișier la fiecare
    10 secunde sau ar umple jurnalul cu aceeași cerere greșită.

IntakeTests și HeartbeatTests verifică lista. RunAgentTests pornește agentul
întreg: coada, calculul și trimiterea sunt cele reale, doar serverul e înlocuit.
"""

import base64
import hashlib
import json
import logging
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Any, Callable, Dict, List, Tuple
from unittest.mock import MagicMock, call, patch
from uuid import uuid4

import requests

import agent
from pdp import extract_vector
from services.disclosure_answer import DisclosureAnswer
from services.disclosure_intake import MAX_LISTED_REQUESTS, DisclosureIntake
from services.disclosure_request import DisclosureRequest
from services.disclosure_worker import DisclosureWorker
from services.event_spool import EventSpool, EventSpoolError
from services.file_event import FileEventCallback
from services.path_encoding import encode_path
from tests.test_heartbeat_payload import _loop_isolated_from_the_network


def _raw(**changes: Any) -> Dict[str, Any]:
    return {
        "request_id": str(uuid4()),
        "client_event_id": str(uuid4()),
        "sha256": "a" * 64,
        "tier": "T1",
        **changes,
    }


class _RecordingResponder:
    def __init__(self) -> None:
        self.served: List[str] = []

    def answer(self, request: DisclosureRequest) -> DisclosureAnswer:
        self.served.append(request.request_id)
        return DisclosureAnswer(request.request_id, "content_gone")


class IntakeTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.logger = logging.getLogger("tests.disclosure_intake")
        self.spool = EventSpool(
            db_path=Path(directory.name) / "spool.db", logger=self.logger
        )
        self.addCleanup(self.spool.close)
        self.responder = _RecordingResponder()
        self.worker = DisclosureWorker(
            self.responder,
            lambda answer: self.assertTrue(
                self.spool.enqueue_answer(agent.build_answer_payload("a", answer))
            ),
            threading.Event(),
            self.logger,
        )
        self.intake = DisclosureIntake(self.spool, self.worker, self.logger)

    def serve_all(self) -> None:
        while self.worker.process_next() == 0:
            pass

    def warnings_of(self, *lists: Any) -> List[str]:
        """Avertismentele și erorile scrise cât sosesc listele, pe rând."""
        with self.assertLogs(self.logger, logging.DEBUG) as logs:
            self.logger.debug("început")
            for listed in lists:
                self.intake.receive(listed)
        return [
            record.getMessage()
            for record in logs.records
            if record.levelno >= logging.WARNING
        ]

    def test_a_repeated_request_is_served_once(self) -> None:
        """În așteptare, în calcul sau cu răspunsul dat, cererea e aceeași."""
        first, second = _raw(), _raw()
        for _ in range(3):
            self.intake.receive([first, second])
        self.serve_all()
        for _ in range(3):
            self.intake.receive([first, second])
            self.serve_all()
        self.assertEqual(
            self.responder.served, [first["request_id"], second["request_id"]]
        )

    def test_an_answer_already_sent_still_counts(self) -> None:
        request = _raw()
        self.intake.receive([request])
        self.serve_all()
        queued = self.spool.next_answer()
        assert queued is not None
        self.spool.finish_answer(queued[0])
        self.intake.receive([request])
        self.serve_all()
        self.assertEqual(self.responder.served, [request["request_id"]])

    def test_an_answer_from_the_previous_run_still_counts(self) -> None:
        request = _raw()
        self.spool.enqueue_answer({"request_id": request["request_id"]})
        self.intake.receive([request])
        self.serve_all()
        self.assertEqual(self.responder.served, [])

    def test_an_answer_finished_during_the_check_is_not_calculated_again(self) -> None:
        """
        Calculul se termină exact între căutarea răspunsului pe disc și predarea
        cererii: răspunsul nu fusese găsit, iar cererea nu mai e la fir.
        """
        request = _raw()
        self.intake.receive([request])
        look_up = self.spool.has_answer

        def finished_right_after(request_id: str) -> bool:
            found = look_up(request_id)
            self.serve_all()
            return found

        with patch.object(self.spool, "has_answer", finished_right_after):
            self.intake.receive([request])
        self.serve_all()
        self.assertEqual(self.responder.served, [request["request_id"]])

    def test_an_answer_that_could_not_be_saved_is_calculated_again(self) -> None:
        request = _raw()
        self.intake.receive([request])
        with patch.object(
            self.spool, "enqueue_answer", side_effect=EventSpoolError("disk")
        ), self.assertLogs(self.logger, logging.ERROR):
            self.serve_all()
        self.assertIsNone(self.spool.next_answer())

        self.intake.receive([request])
        self.serve_all()
        self.assertEqual(self.responder.served, [request["request_id"]] * 2)
        self.assertIsNotNone(self.spool.next_answer())

    def test_a_list_that_is_absent_is_silent(self) -> None:
        self.assertEqual(self.warnings_of(None, [], None), [])

    def test_a_list_that_is_not_a_list_is_reported_once(self) -> None:
        for wrong in ("abc", {"request_id": "x"}, 7, True, 1.5):
            with self.subTest(wrong=wrong):
                self.intake.receive(None)
                self.assertEqual(len(self.warnings_of(wrong, wrong, wrong)), 1)
                self.assertEqual(self.responder.served, [])

    def test_a_malformed_request_is_reported_once_while_it_repeats(self) -> None:
        wrong_ones = (
            None,
            "T1",
            [],
            {},
            _raw(sha256="A" * 64),
            _raw(request_id=str(uuid4()).upper()),
            _raw(tier=["T1"]),
            _raw(confirmation=None),
        )
        for wrong in wrong_ones:
            with self.subTest(wrong=wrong):
                self.assertEqual(len(self.warnings_of([wrong], [wrong], [wrong])), 1)

    def test_an_unknown_field_is_reported_once_and_the_request_served(self) -> None:
        request = _raw(noutate="x")
        self.assertEqual(len(self.warnings_of([request], [request])), 1)
        self.serve_all()
        self.assertEqual(self.responder.served, [request["request_id"]])

    def test_values_that_only_look_equal_are_not_confused(self) -> None:
        """În Python True == 1, dar numai primul e o confirmare corectă."""
        correct = _raw(confirmation=True)
        wrong = {**correct, "request_id": correct["request_id"], "confirmation": 1}
        self.assertEqual(len(self.warnings_of([wrong], [correct])), 1)
        self.serve_all()
        self.assertEqual(self.responder.served, [correct["request_id"]])

    def test_a_bad_request_does_not_block_the_good_ones(self) -> None:
        good = _raw()
        nested: List[Any] = []
        for _ in range(200_000):
            nested = [nested]
        self.warnings_of([None, _raw(sha256=5), {"adanc": nested}, good])
        self.serve_all()
        self.assertEqual(self.responder.served, [good["request_id"]])

    def test_a_list_over_the_limit_is_cut_and_reported_once(self) -> None:
        listed = [_raw() for _ in range(MAX_LISTED_REQUESTS + 5)]
        self.assertEqual(len(self.warnings_of(listed, listed)), 1)
        self.serve_all()
        self.assertEqual(
            self.responder.served,
            [raw["request_id"] for raw in listed[:MAX_LISTED_REQUESTS]],
        )

    def test_the_memory_does_not_grow_with_new_requests(self) -> None:
        for _ in range(100):
            self.intake.receive([_raw(sha256="x") for _ in range(16)])
        self.assertLessEqual(len(self.intake._last_list), MAX_LISTED_REQUESTS)

    def test_a_request_waits_when_the_queue_cannot_be_read(self) -> None:
        request = _raw()
        with patch.object(
            self.spool, "has_answer", side_effect=EventSpoolError("disk")
        ):
            self.assertEqual(len(self.warnings_of([request])), 1)
        self.serve_all()
        self.assertEqual(self.responder.served, [])

        self.intake.receive([request])
        self.serve_all()
        self.assertEqual(self.responder.served, [request["request_id"]])

    def test_the_values_of_a_request_are_not_logged(self) -> None:
        with self.assertLogs(self.logger, logging.DEBUG) as logs:
            self.intake.receive([_raw(sha256="secret"), _raw(sha256="b" * 64)])
        text = "\n".join(logs.output)
        self.assertNotIn("secret", text)
        self.assertNotIn("b" * 64, text)


class HeartbeatTests(unittest.TestCase):
    def run_loop(self, response: Dict[str, Any], **options: Any) -> Tuple[int, str]:
        """Două heartbeat-uri cu același răspuns; întoarce câte au plecat și jurnalul."""
        stop_event = threading.Event()
        sent: List[None] = []

        def send(*args: Any, **kwargs: Any) -> Dict[str, Any]:
            sent.append(None)
            if len(sent) == 2:
                stop_event.set()
            return response

        with _loop_isolated_from_the_network(send, stop_event):
            agent.heartbeat_loop(
                config={
                    "agent_id": "endpoint-01",
                    "agent_instance_id": "11111111-2222-3333-4444-555555555555",
                    "agent_version": "1.0.0",
                },
                server_url="http://server",
                system_info={},
                heartbeat_interval_seconds=0.01,
                stop_event=stop_event,
                **options,
            )
            logged = str(agent.logger.mock_calls)  # type: ignore[attr-defined]
        return len(sent), logged

    def test_the_list_reaches_the_intake_at_every_heartbeat(self) -> None:
        for listed in ([_raw()], [], "abc", None):
            with self.subTest(listed=listed):
                received = MagicMock()
                self.run_loop(
                    {
                        "status": "ok",
                        "directive": {"action": "none"},
                        "disclosure_requests": listed,
                    },
                    receive_disclosure_requests=received,
                )
                self.assertEqual(
                    [made.args for made in received.call_args_list], [(listed,)] * 2
                )

    def test_an_old_server_sends_no_list(self) -> None:
        received = MagicMock()
        self.run_loop(
            {"status": "ok", "directive": {"action": "none"}},
            receive_disclosure_requests=received,
        )
        self.assertEqual([made.args for made in received.call_args_list], [(None,)] * 2)

    def test_the_requests_do_not_reach_the_log_with_the_response(self) -> None:
        response = {
            "status": "ok",
            "directive": {"action": "none"},
            "disclosure_requests": [_raw(sha256="c" * 64)],
        }
        sent, logged = self.run_loop(response)
        self.assertEqual(sent, 2)
        self.assertIn("Heartbeat response", logged)
        self.assertNotIn("c" * 64, logged)
        # Copia e doar pentru jurnal: răspunsul rămâne întreg.
        self.assertIn("disclosure_requests", response)


class AnswerTests(unittest.TestCase):
    def test_an_answer_is_queued_and_then_wakes_the_sender(self) -> None:
        """Fără trezire, ar pleca abia la următoarea verificare a cozii."""
        calls = MagicMock()
        with patch.object(agent, "DisclosureWorker") as worker:
            agent.start_disclosure_worker(
                {"agent_id": "endpoint-01", "disclosure_max_tier": "T1"},
                calls.spool,
                calls.dispatcher,
                threading.Event(),
            )
        on_answer = worker.call_args.args[1]
        on_answer(DisclosureAnswer("cererea", "content_gone"))
        self.assertEqual(calls.mock_calls, [
            call.spool.enqueue_answer({
                "agent_id": "endpoint-01",
                "request_id": "cererea",
                "outcome": "content_gone",
            }),
            call.dispatcher.wake(),
        ])


class _Server:
    """
    Serverul, la nivelul lui requests: ține minte ce primește pe fiecare rută și
    dă la heartbeat lista pe care o hotărăște testul.
    """

    def __init__(self) -> None:
        self.received: Dict[str, List[Dict[str, Any]]] = {}
        self.disclosure_status = 200
        self.next_action: Callable[[str], str] = lambda route: "none"
        self.listed: Callable[[], Any] = lambda: []
        self.on_heartbeat: Callable[[], None] = lambda: None

    def get(self, url: str, **kwargs: Any) -> requests.Response:
        return self._reply(200, {"status": "ok"})

    def post(self, url: str, data: bytes, **kwargs: Any) -> requests.Response:
        route = url.rsplit("/", 1)[1]
        self.received.setdefault(route, []).append(json.loads(data))
        if route == "disclosures":
            return self._reply(
                self.disclosure_status, {"next_action": self.next_action(route)}
            )
        if route == "heartbeat":
            self.on_heartbeat()
            return self._reply(200, {
                "status": "ok",
                "directive": {"action": "none"},
                "disclosure_requests": self.listed(),
            })
        return self._reply(
            200, {"status": "ok", "next_action": self.next_action(route)}
        )

    def _reply(self, status: int, body: Any) -> requests.Response:
        response = requests.Response()
        response.status_code = status
        response._content = json.dumps(body).encode("utf-8")
        return response

    @property
    def answers(self) -> List[Dict[str, Any]]:
        return self.received.get("disclosures", [])


@unittest.skipUnless(sys.platform == "win32", "agentul e doar pentru Windows")
class RunAgentTests(unittest.TestCase):
    CONTENT = b"continutul fisierului raportat"

    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.file = self.root / "raport.txt"
        self.file.write_bytes(self.CONTENT)
        self.request = _raw(sha256=hashlib.sha256(self.CONTENT).hexdigest())
        self.server = _Server()
        self.server.listed = self.once_reported

    def once_reported(self) -> List[Dict[str, Any]]:
        """Serverul poate cere un fișier abia după ce i-a fost raportat."""
        reported = [
            event.get("client_event_id") for event in self.server.received.get("events", [])
        ]
        return [self.request] if self.request["client_event_id"] in reported else []

    def report_the_file(self, config: Any, callback: FileEventCallback) -> None:
        callback({
            "event_type": "file_created",
            "client_event_id": self.request["client_event_id"],
            "file_path": encode_path(str(self.file)),
            "sha256": self.request["sha256"],
            "file_size": len(self.CONTENT),
        }, None)

    def run_agent(
        self,
        done: Callable[[], bool],
        max_tier: str = "T1",
        start_monitoring: Any = None,
        interval: float = 0.05,
        **replaced: Any,
    ) -> None:
        """Agentul întreg, până când `done` e adevărat la un heartbeat."""
        stop_event = threading.Event()
        timed_out: List[None] = []

        def give_up() -> None:
            timed_out.append(None)
            stop_event.set()

        def on_heartbeat() -> None:
            if done():
                stop_event.set()

        self.server.on_heartbeat = on_heartbeat
        config = {
            "agent_id": "endpoint-01",
            "agent_version": "1.0.0",
            "server_url": "http://server",
            "heartbeat_interval_seconds": interval,
            "monitored_directories": [str(self.root)],
            "recursive_monitoring": True,
            "disclosure_max_tier": max_tier,
            "agent_id_path": str(self.root / "agent_id"),
            "agent_key_path": str(self.root / "agent_key"),
            "enrollment_secret_path": str(self.root / "enrollment_secret"),
        }
        replacements = {
            "threading": MagicMock(Event=lambda: stop_event),
            "signal": MagicMock(),
            "load_config": lambda: config,
            "collect_system_info": lambda url: {},
            "resolve_agent_id": lambda config, info: None,
            "start_file_monitoring": start_monitoring or self.report_the_file,
            "EventSpool": lambda logger: EventSpool(
                db_path=self.root / "spool.db", logger=logger
            ),
            **replaced,
        }
        timer = threading.Timer(30, give_up)
        timer.start()
        try:
            with patch.multiple(agent, **replacements), patch.multiple(
                "services.transport.requests", get=self.server.get, post=self.server.post
            ):
                agent.run_agent()
        finally:
            timer.cancel()
        self.assertEqual(timed_out, [], "agentul n-a ajuns la capăt în 30 de secunde")

    def heartbeats(self) -> int:
        return len(self.server.received.get("heartbeat", []))

    def some_heartbeats_after_the_answer(self) -> Callable[[], bool]:
        """Serverul repetă cererea și după răspuns: abia atunci se vede dublura."""
        first_seen: List[int] = []

        def done() -> bool:
            if self.server.answers and not first_seen:
                first_seen.append(self.heartbeats())
            return bool(first_seen) and self.heartbeats() >= first_seen[0] + 10

        return done

    def test_a_request_in_a_heartbeat_ends_in_one_answer(self) -> None:
        self.run_agent(self.some_heartbeats_after_the_answer())

        [answer] = self.server.answers
        self.assertRegex(answer.pop("extractor_version"), r"^1\+[0-9a-f]{12}\+[0-9a-f]{12}$")
        self.assertEqual(answer, {
            "agent_id": "endpoint-01",
            "request_id": self.request["request_id"],
            "outcome": "ok",
            "vector": base64.b64encode(extract_vector(self.CONTENT, "txt")).decode(),
        })

    def test_the_answer_survives_a_restart_of_the_agent(self) -> None:
        """
        Prima rulare calculează, dar serverul nu primește. A doua n-ar mai avea din
        ce calcula, fiindcă fișierul e șters: răspunsul poate veni doar de pe disc.
        """
        self.server.disclosure_status = 500
        self.run_agent(lambda: bool(self.server.answers))
        self.assertEqual(self.server.answers[-1]["outcome"], "ok")

        self.file.unlink()
        self.server.received["disclosures"].clear()
        self.server.disclosure_status = 200
        self.run_agent(
            self.some_heartbeats_after_the_answer(),
            start_monitoring=lambda config, callback: None,
        )
        self.assertEqual([a["outcome"] for a in self.server.answers], ["ok"])

    def test_a_pending_request_brings_the_heartbeat_forward(self) -> None:
        """
        La un interval de un minut, doar grăbirea îl poate duce la capăt: întâi de
        la răspunsul la un eveniment, apoi de la răspunsul la prima dovadă.
        """
        second = {**self.request, "request_id": str(uuid4())}
        report: List[Callable[[], None]] = []

        def listed() -> List[Dict[str, Any]]:
            # Fișierul apare abia după primul heartbeat, care deci nu-l poate cere.
            if self.heartbeats() == 1:
                report[0]()
                return []
            return [second] if self.server.answers else self.once_reported()

        def next_action(route: str) -> str:
            waiting = len(self.server.answers) < 2 and self.once_reported()
            return "request_pending" if waiting else "none"

        self.server.listed = listed
        self.server.next_action = next_action
        with patch("services.heartbeat_pace.MIN_GAP_SECONDS", 0.05):
            self.run_agent(
                lambda: self.heartbeats() == 3,
                start_monitoring=lambda config, callback: report.append(
                    lambda: self.report_the_file(config, callback)
                ),
                interval=60,
            )
        self.assertEqual(self.server.answers[0]["request_id"], self.request["request_id"])

    def test_the_configured_ceiling_is_the_one_used(self) -> None:
        self.run_agent(lambda: bool(self.server.answers), max_tier="T0")
        self.assertEqual(self.server.answers, [{
            "agent_id": "endpoint-01",
            "request_id": self.request["request_id"],
            "outcome": "refused_policy",
        }])

    def test_an_agent_without_its_queue_keeps_its_heartbeat(self) -> None:
        def broken(logger: Any) -> None:
            raise EventSpoolError("disk full")

        self.server.listed = lambda: [self.request]
        self.run_agent(lambda: self.heartbeats() >= 3, EventSpool=broken)
        self.assertEqual(self.server.answers, [])

    def test_the_queue_stays_open_for_a_worker_that_did_not_stop(self) -> None:
        """Închisă, răspunsul la care lucrează firul s-ar pierde."""
        for alive in (True, False):
            with self.subTest(alive=alive):
                worker = MagicMock()
                worker.is_alive.return_value = alive
                spools: List[EventSpool] = []

                def open_spool(logger: Any) -> EventSpool:
                    spools.append(EventSpool(self.root / "spool.db", logger=logger))
                    return spools[-1]

                self.run_agent(
                    lambda: True,
                    EventSpool=open_spool,
                    start_disclosure_worker=lambda *args: worker,
                )
                worker.stop.assert_called_once()
                worker.join.assert_called_once()
                if alive:
                    spools[0].pending_count()
                    spools[0].close()
                else:
                    with self.assertRaises(EventSpoolError):
                        spools[0].pending_count()


if __name__ == "__main__":
    unittest.main()
