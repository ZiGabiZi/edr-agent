"""
Trimiterea răspunsurilor la cererile de dovezi.
===============================================

De ce există testele acestea:
    Răspunsurile pleacă pe firul evenimentelor. O greșeală aici ar putea retrimite
    la nesfârșit un răspuns deja primit, ar putea pierde unul bun sau, mai grav,
    ar putea opri detecțiile din cauza unei rute secundare.

Coada, dispatcher-ul și transportul sunt cele reale; doar serverul e înlocuit, la
nivelul lui requests.post.
"""

import json
import logging
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any, Callable, Dict, List, Tuple, Union
from unittest.mock import patch
from uuid import uuid4

import requests

from services.event_dispatcher import EventDispatcher
from services.event_spool import EventSpool, EventSpoolError
from services.transport import AGENT_KEY_HEADER
from services.wire_ledger import (
    CHANNEL_EVENTS,
    CHANNEL_EVIDENCE,
    WireLedger,
)
from tests.test_api_authentication import TOO_DEEP_FIELD


_OK = '{"next_action": "none"}'

# Codul și corpul unui răspuns HTTP, sau eroarea de rețea ridicată în locul lui.
Reply = Union[Tuple[int, str], Exception]


class _Server:
    """Ține minte ce a primit și răspunde pe fiecare rută cum îi spune testul."""

    def __init__(self) -> None:
        self.received: List[Tuple[str, Dict[str, Any]]] = []
        self.headers: List[Dict[str, str]] = []
        self.replies: Dict[str, Reply] = {
            "/api/events": (200, '{"status": "ok"}'),
            "/api/disclosures": (200, _OK),
        }
        self.on_receive: Callable[[str], None] = lambda path: None

    def post(self, url: str, data: bytes, timeout: int, headers: Dict[str, str]):
        path = url.removeprefix("http://server")
        self.received.append((path, json.loads(data)))
        self.headers.append(headers)
        self.on_receive(path)
        reply = self.replies[path]
        if isinstance(reply, Exception):
            raise reply
        response = requests.Response()
        response.status_code, body = reply
        response._content = body.encode("utf-8")
        return response

    def paths(self) -> List[str]:
        return [path.removeprefix("/api/") for path, _ in self.received]


class _AnswerDispatchTestCase(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.logger = logging.getLogger("test_answer_dispatch")
        self.logger.addHandler(logging.NullHandler())
        self.spool = EventSpool(
            db_path=Path(directory.name) / "event_spool.db", logger=self.logger
        )
        self.addCleanup(self.spool.close)

        self.stop_event = threading.Event()
        self.dispatcher = EventDispatcher(
            spool=self.spool,
            server_url="http://server",
            agent_id="endpoint-01",
            stop_event=self.stop_event,
            logger=self.logger,
            clock=lambda: self.now,
            on_request_pending=lambda: self.hurried.append(self.server.paths()[-1]),
        )
        self.hurried: List[str] = []
        self.now = 1_000.0

        self.server = _Server()
        self.ledger = WireLedger()
        for target, replacement in (
            ("services.transport.requests.post", self.server.post),
            ("services.transport.get_wire_ledger", lambda: self.ledger),
        ):
            patcher = patch(target, replacement)
            patcher.start()
            self.addCleanup(patcher.stop)

    def add_answer(self, **changes: Any) -> Dict[str, Any]:
        answer = {
            "agent_id": "endpoint-01",
            "request_id": str(uuid4()),
            "outcome": "ok",
            "vector": "AQL/",
            "extractor_version": "1+a1b2c3d4e5f6+0f9e8d7c6b5a",
            **changes,
        }
        self.assertTrue(self.spool.enqueue_answer(answer))
        return answer

    def add_event(self) -> None:
        self.spool.enqueue({"event_type": "agent_startup"})

    def dispatch(self) -> int:
        return self.dispatcher._dispatch_batch()

    def break_route(self, route: str, reply: Reply = (500, "{}")) -> None:
        self.server.replies[f"/api/{route}"] = reply

    def repair_route(self, route: str) -> None:
        self.server.replies[f"/api/{route}"] = (200, _OK)

    def run_for(self, seconds: float) -> None:
        """
        Bucla reală, cu așteptarea înlocuită de trecerea timpului simulat.

        O așteptare de zero secunde ar însemna o buclă care se învârte în gol, deci
        numărul de treceri e mărginit.
        """
        end = self.now + seconds
        turns = [0]

        def wait(timeout: float) -> None:
            turns[0] += 1
            self.assertLess(turns[0], 100_000, "the loop is spinning")
            self.now += timeout
            if self.now >= end:
                self.stop_event.set()

        self.stop_event.clear()
        with patch.object(self.dispatcher, "_wait", wait):
            self.dispatcher.run()
        self.stop_event.clear()


class OrderTests(_AnswerDispatchTestCase):
    def test_answers_leave_before_the_events_already_waiting(self) -> None:
        self.add_event()
        self.add_event()
        first, second = self.add_answer(), self.add_answer()

        self.assertEqual(self.dispatch(), 2)

        self.assertEqual(
            self.server.paths(), ["disclosures", "disclosures", "events", "events"]
        )
        self.assertEqual(
            [body for _, body in self.server.received[:2]], [first, second]
        )

    def test_an_answer_ready_during_a_batch_does_not_wait_for_its_end(self) -> None:
        for _ in range(3):
            self.add_event()

        def answer_is_ready(path: str) -> None:
            if len(self.server.received) == 1:
                self.add_answer()

        self.server.on_receive = answer_is_ready
        self.dispatch()
        self.assertEqual(
            self.server.paths(), ["events", "disclosures", "events", "events"]
        )

    def test_answers_leave_when_there_are_no_events(self) -> None:
        self.add_answer()
        self.dispatch()
        self.assertEqual(self.server.paths(), ["disclosures"])

    def test_nothing_more_leaves_once_the_agent_stops(self) -> None:
        self.add_event()
        self.add_answer()
        self.add_answer()
        self.server.on_receive = lambda path: self.stop_event.set()
        self.dispatch()
        self.assertEqual(self.server.paths(), ["disclosures"])


class FinalReplyTests(_AnswerDispatchTestCase):
    def test_a_final_reply_ends_the_answer(self) -> None:
        for name, reply in (
            ("primit", (200, _OK)),
            ("primit, corp inutil", (200, "[]")),
            ("deja primit", (409, '{"detail": "already received"}')),
            ("expirat", (410, '{"detail": "gone"}')),
            ("respins", (422, '{"detail": "bad vector"}')),
            ("alt refuz", (400, "nu e JSON")),
        ):
            with self.subTest(name):
                self.server.replies["/api/disclosures"] = reply
                self.server.received.clear()
                answer = self.add_answer()

                self.dispatch()
                self.dispatch()

                self.assertEqual(self.server.paths(), ["disclosures"])
                self.assertTrue(self.dispatcher._answers.is_due())
                self.assertTrue(self.spool.has_answer(answer["request_id"]))

    def test_a_rejected_answer_does_not_stop_the_next_one(self) -> None:
        self.server.replies["/api/disclosures"] = (422, "{}")
        self.add_answer()
        self.add_answer()
        with self.assertLogs(self.logger, logging.ERROR) as logs:
            self.dispatch()
        self.assertEqual(self.server.paths(), ["disclosures", "disclosures"])
        self.assertEqual(len(logs.output), 2)

    def test_an_expired_request_is_not_reported_as_an_error(self) -> None:
        self.server.replies["/api/disclosures"] = (410, "{}")
        self.add_answer()
        with self.assertNoLogs(self.logger, logging.ERROR):
            self.dispatch()

    def test_a_delivered_answer_ends_only_the_pause_of_its_route(self) -> None:
        for reply in ((200, _OK), (409, "{}"), (410, "{}")):
            with self.subTest(reply=reply):
                self.dispatcher._answers.failed()
                self.dispatcher._events.failed()
                self.now += 6.0
                self.dispatcher._events.failed()
                self.break_route("disclosures", reply)
                self.add_answer()
                self.dispatch()
                answers, events = self.dispatcher._answers, self.dispatcher._events
                self.assertEqual(answers._backoff.consecutive_failures, 0)
                self.assertGreater(events._backoff.consecutive_failures, 0)
                self.assertFalse(events.is_due())


class TemporaryFailureTests(_AnswerDispatchTestCase):
    def test_an_answer_stays_queued_and_leaves_first_next_time(self) -> None:
        for name, reply in (
            ("neautentificat", (401, "{}")),
            ("altă identitate", (403, "{}")),
            ("agent necunoscut", (404, "{}")),
            ("prea multe cereri", (429, "{}")),
            ("eroare de server", (500, "{}")),
            ("2xx care nu e JSON", (200, "<html>")),
            ("2xx imbricat prea adânc", (200, TOO_DEEP_FIELD)),
            ("fără rețea", requests.ConnectionError("down")),
            ("fără răspuns", requests.Timeout("slow")),
        ):
            with self.subTest(name):
                self.server.replies["/api/disclosures"] = reply
                self.server.received.clear()
                answer = self.add_answer()

                self.dispatch()
                self.dispatch()
                self.assertEqual(self.server.paths(), ["disclosures"])

                self.server.replies["/api/disclosures"] = (200, _OK)
                self.now += 6.0
                self.dispatch()
                self.assertEqual(
                    self.server.received[1:], [("/api/disclosures", answer)]
                )

    def test_a_reply_nested_too_deeply_leaves_the_loop_running(self) -> None:
        """Excepția scăpată de aici oprea firul, iar evenimentele nu mai plecau."""
        for route, add in (
            ("events", self.add_event),
            ("disclosures", self.add_answer),
        ):
            for status in (200, 500):
                with self.subTest(route=route, status=status):
                    self.server.received.clear()
                    self.break_route(route, (status, TOO_DEEP_FIELD))
                    add()
                    self.run_for(30)
                    self.assertGreater(self.server.paths().count(route), 1)
                    self.assertTrue(
                        self.spool.pending_count() or self.spool.next_answer()
                    )

                    self.repair_route(route)
                    self.run_for(300)
                    self.assertEqual(self.spool.pending_count(), 0)
                    self.assertIsNone(self.spool.next_answer())

    def test_a_broken_answer_route_does_not_stop_the_events(self) -> None:
        """404 e și ce ar spune un server mai vechi, fără ruta aceasta."""
        for status in (404, 500):
            with self.subTest(status=status):
                self.server.replies["/api/disclosures"] = (status, "{}")
                self.server.received.clear()
                self.now += 60.0
                self.add_answer()
                for _ in range(3):
                    self.add_event()

                self.assertEqual(self.dispatch(), 3)

                self.assertEqual(self.server.paths(), ["disclosures"] + ["events"] * 3)
                self.assertEqual(self.spool.pending_count(), 0)
                self.assertIsNotNone(self.spool.next_answer())

    def test_a_failure_in_the_middle_of_a_batch_pauses_only_the_answers(self) -> None:
        self.server.replies["/api/disclosures"] = (500, "{}")
        for _ in range(3):
            self.add_event()

        def answer_is_ready(path: str) -> None:
            if len(self.server.received) == 1:
                self.add_answer()

        self.server.on_receive = answer_is_ready
        self.assertEqual(self.dispatch(), 3)
        self.assertEqual(
            self.server.paths(), ["events", "disclosures", "events", "events"]
        )

    def test_a_wrong_identity_is_an_error_at_once_on_both_routes(self) -> None:
        """Nu se repară singură, deci nu poate aștepta pragul alarmei."""
        for route, add in (
            ("/api/events", self.add_event),
            ("/api/disclosures", self.add_answer),
        ):
            with self.subTest(route):
                self.server.replies[route] = (403, "{}")
                add()
                with self.assertLogs(self.logger, logging.ERROR) as logs:
                    self.dispatch()
                self.assertEqual(len(logs.output), 1)
                self.server.replies[route] = (200, _OK)
                self.now += 6.0
                self.dispatch()

    def test_an_answer_not_marked_as_finished_is_sent_again(self) -> None:
        self.add_answer()
        with patch.object(
            self.spool, "finish_answer", side_effect=EventSpoolError("disk")
        ):
            with self.assertRaises(EventSpoolError):
                self.dispatch()

        self.server.replies["/api/disclosures"] = (409, "{}")
        self.dispatch()
        self.assertEqual(self.server.paths(), ["disclosures", "disclosures"])
        self.assertIsNone(self.spool.next_answer())


class IndependentRoutesTests(_AnswerDispatchTestCase):
    def test_many_batches_leave_at_once_while_the_answers_fail(self) -> None:
        self.break_route("disclosures")
        self.add_answer()
        for _ in range(60):
            self.add_event()

        self.assertEqual([self.dispatch() for _ in range(3)], [20, 20, 20])
        self.assertEqual(self.server.paths().count("disclosures"), 1)

    def test_an_event_does_not_wait_for_the_pause_of_the_answers(self) -> None:
        self.break_route("disclosures")
        self.add_answer()
        self.run_for(600)
        self.assertFalse(self.dispatcher._answers.is_due())

        self.server.received.clear()
        self.add_event()
        self.dispatch()
        self.assertEqual(self.server.paths(), ["events"])

    def test_the_answers_leave_while_the_events_fail(self) -> None:
        self.break_route("events")
        self.add_event()
        self.dispatch()
        self.server.received.clear()

        answers = [self.add_answer() for _ in range(20)]
        self.dispatch()
        self.assertEqual([body for _, body in self.server.received], answers)
        self.assertEqual(self.spool.pending_count(), 1)

    def test_the_pause_of_the_answers_stays_under_a_minute(self) -> None:
        """Serverul uită o cerere după 5 minute, deci pauza nu poate fi la fel."""
        self.break_route("disclosures")
        self.break_route("events")
        self.add_answer()
        self.add_event()
        moments: Dict[str, List[float]] = {"disclosures": [], "events": []}
        self.server.on_receive = lambda path: moments[
            path.removeprefix("/api/")
        ].append(self.now)
        self.run_for(3_600)

        def longest(route: str) -> float:
            times = moments[route]
            return max(later - earlier for earlier, later in zip(times, times[1:]))

        # Bucla se uită la ceas o dată la 2 secunde, deci pauza se vede rotunjită.
        self.assertLessEqual(longest("disclosures"), 62)
        self.assertGreater(longest("disclosures"), 45)
        self.assertLessEqual(longest("events"), 302)
        self.assertGreater(longest("events"), 240)

    def test_a_server_that_is_down_is_not_flooded(self) -> None:
        for route in ("disclosures", "events"):
            self.break_route(route, requests.ConnectionError("down"))
        self.add_answer()
        self.add_event()
        self.run_for(3_600)

        # Cel puțin 50 de secunde între două încercări, după primele câteva.
        self.assertLess(self.server.paths().count("disclosures"), 80)
        self.assertLess(self.server.paths().count("events"), 25)
        self.assertEqual(self.spool.pending_count(), 1)
        self.assertIsNotNone(self.spool.next_answer())

    def test_waking_the_thread_does_not_shorten_a_pause(self) -> None:
        for route in ("disclosures", "events"):
            self.break_route(route)
        self.add_answer()
        self.add_event()
        for _ in range(50):
            self.dispatcher.wake()
            self.dispatch()
        self.assertEqual(self.server.paths(), ["disclosures", "events"])

    def test_both_routes_recover_after_a_long_outage(self) -> None:
        for route in ("disclosures", "events"):
            self.break_route(route)
        self.add_answer()
        self.add_event()
        self.run_for(3_600)
        for route in ("disclosures", "events"):
            self.repair_route(route)
        self.run_for(302)
        self.assertIsNone(self.spool.next_answer())
        self.assertEqual(self.spool.pending_count(), 0)

    def test_the_real_thread_sends_one_message_at_a_time_and_stops(self) -> None:
        """Firul adevărat, cu ceasul adevărat și serverul căzut."""
        for route in ("disclosures", "events"):
            self.break_route(route)
        self.add_answer()
        self.add_event()
        in_flight = [0, 0]
        batches = [0]

        def receive(path: str) -> None:
            in_flight[0] += 1
            in_flight[1] = max(in_flight)
            time.sleep(0.02)
            in_flight[0] -= 1

        self.server.on_receive = receive
        dispatcher = EventDispatcher(
            spool=self.spool,
            server_url="http://server",
            agent_id="endpoint-01",
            stop_event=self.stop_event,
            logger=self.logger,
            idle_poll_seconds=0.05,
        )
        real_batch = dispatcher._dispatch_batch

        def counted() -> int:
            batches[0] += 1
            return real_batch()

        with patch.object(dispatcher, "_dispatch_batch", counted):
            dispatcher.start()
            time.sleep(0.6)
            self.stop_event.set()
            dispatcher.stop()
            dispatcher.join(5)

        self.assertFalse(dispatcher.is_alive())
        self.assertEqual(sorted(self.server.paths()), ["disclosures", "events"])
        self.assertEqual(in_flight[1], 1)
        self.assertLess(batches[0], 30)


class SeparateAlarmsTests(_AnswerDispatchTestCase):
    def failing_answers_with_good_events(self, seconds: float) -> List[str]:
        """Un 403 doar pe ruta dovezilor, cu un eveniment livrat în fiecare minut."""
        self.break_route("disclosures", (403, "{}"))
        self.add_answer()
        with self.assertLogs(self.logger, logging.INFO) as logs:
            for _ in range(int(seconds // 60)):
                self.add_event()
                self.run_for(60)
        self.assertEqual(self.spool.pending_count(), 0)
        return [
            f"{record.levelname} {record.getMessage()}" for record in logs.records
        ]

    def test_a_delivered_event_does_not_announce_a_recovery(self) -> None:
        lines = self.failing_answers_with_good_events(600)
        self.assertEqual([line for line in lines if "recovered" in line], [])

    def test_the_alarm_of_the_answers_escalates_while_events_pass(self) -> None:
        lines = self.failing_answers_with_good_events(3_600)
        critical = [line for line in lines if line.startswith("CRITICAL")]
        self.assertTrue(critical)
        for line in critical:
            self.assertIn("Evidence delivery", line)
            self.assertIn("Evidence requests from the server go unanswered", line)
            # Evenimentele ajung, deci mașina e în continuare urmărită.
            self.assertNotIn("unmonitored", line)
            self.assertNotIn("spool", line)

    def test_the_alarm_of_the_events_keeps_its_text(self) -> None:
        self.break_route("events", (401, "{}"))
        self.add_event()
        with self.assertLogs(self.logger, logging.CRITICAL) as logs:
            self.run_for(3_600)
        self.assertIn("Event delivery", logs.output[0])
        self.assertIn("effectively unmonitored server-side", logs.output[0])
        self.assertIn("1 event(s) are waiting in the local spool", logs.output[0])

    def test_the_recovery_is_announced_by_the_route_that_recovered(self) -> None:
        self.break_route("disclosures", (403, "{}"))
        self.add_answer()
        self.dispatch()
        self.repair_route("disclosures")
        self.now += 6.0
        with self.assertLogs(self.logger, logging.INFO) as logs:
            self.dispatch()
        recovered = [line for line in logs.output if "recovered" in line]
        self.assertEqual(len(recovered), 2)
        for line in recovered:
            self.assertIn("Evidence delivery", line)


    def test_a_delivered_event_ends_the_pause_and_the_alarm_of_the_events(self) -> None:
        self.break_route("events", (401, "{}"))
        self.add_event()
        self.run_for(1_200)
        self.repair_route("events")
        self.now += 300.0
        with self.assertLogs(self.logger, logging.INFO) as logs:
            self.dispatch()
        self.assertEqual(len([line for line in logs.output if "recovered" in line]), 2)

        # Următorul eșec pornește iar de la pauza scurtă și fără alarmă critică.
        self.break_route("events", (401, "{}"))
        self.add_event()
        with self.assertNoLogs(self.logger, logging.CRITICAL):
            self.dispatch()
        self.now += 6.0
        self.server.received.clear()
        self.dispatch()
        self.assertEqual(self.server.paths(), ["events"])


class NextActionTests(_AnswerDispatchTestCase):
    def test_each_route_announces_a_pending_request(self) -> None:
        for route, add in (
            ("events", self.add_event),
            ("disclosures", self.add_answer),
        ):
            with self.subTest(route):
                self.hurried.clear()
                self.break_route(route, (200, '{"next_action": "request_pending"}'))
                add()
                self.dispatch()
                self.assertEqual(self.hurried, [route])
                self.repair_route(route)

    def test_any_other_answer_asks_for_nothing(self) -> None:
        """Primul caz e serverul mai vechi, fără câmpul acesta."""
        for body in (
            '{"status": "ok"}',
            "{}",
            '{"next_action": "none"}',
            '{"next_action": null}',
            '{"next_action": true}',
            '{"next_action": 1}',
            '{"next_action": ""}',
            '{"next_action": "REQUEST_PENDING"}',
            '{"next_action": "ceva nou"}',
            '{"next_action": ["request_pending"]}',
            '{"next_action": {"request_pending": true}}',
            '["request_pending"]',
            '"request_pending"',
        ):
            with self.subTest(body=body):
                self.break_route("events", (200, body))
                self.break_route("disclosures", (200, body))
                self.add_event()
                self.add_answer()
                self.dispatch()
                self.assertEqual(self.spool.pending_count(), 0)
                self.assertIsNone(self.spool.next_answer())
        self.assertEqual(self.hurried, [])

    def test_only_a_success_can_announce_a_request(self) -> None:
        for status in (400, 401, 404, 409, 410, 422, 500):
            with self.subTest(status=status):
                self.now += 300.0
                reply = (status, '{"next_action": "request_pending"}')
                self.break_route("events", reply)
                self.break_route("disclosures", reply)
                self.add_event()
                self.add_answer()
                self.dispatch()
        self.assertEqual(self.hurried, [])


class WhatLeavesTests(_AnswerDispatchTestCase):
    def test_the_answer_leaves_with_the_agent_key(self) -> None:
        class Credentials:
            agent_key = "cheia"

        self.dispatcher.credentials = Credentials()  # type: ignore[assignment]
        self.add_answer()
        self.dispatch()
        self.assertEqual(self.server.headers[0][AGENT_KEY_HEADER], "cheia")

    def test_the_bytes_are_counted_apart_from_the_events(self) -> None:
        answer = self.add_answer()
        self.add_event()
        self.dispatch()

        channels = self.ledger.snapshot().channels
        size = len(json.dumps(answer).encode("utf-8"))
        self.assertEqual(channels[CHANNEL_EVIDENCE].attempted_bytes, size)
        self.assertEqual(channels[CHANNEL_EVIDENCE].delivered_bytes, size)
        self.assertEqual(channels[CHANNEL_EVIDENCE].delivered_messages, 1)
        self.assertEqual(channels[CHANNEL_EVENTS].delivered_messages, 1)

    def test_an_answer_that_was_refused_still_counts(self) -> None:
        self.server.replies["/api/disclosures"] = (422, "{}")
        self.add_answer()
        self.dispatch()
        evidence = self.ledger.snapshot().channels[CHANNEL_EVIDENCE]
        self.assertGreater(evidence.delivered_bytes, 0)

    def test_the_evidence_is_not_written_to_the_log(self) -> None:
        self.add_answer(vector="dmVjdG9y")
        with self.assertLogs(self.logger, logging.DEBUG) as logs:
            self.dispatch()
        self.assertNotIn("dmVjdG9y", "\n".join(logs.output))


if __name__ == "__main__":
    unittest.main()
