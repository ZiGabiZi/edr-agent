"""
Firul cererilor de dovezi: rândul, reîncercările și oprirea.
============================================================

De ce există testele acestea:
    Un fișier blocat nu are voie să țină pe loc celelalte cereri, iar o cerere nu
    are voie să primească două răspunsuri sau niciunul. Amândouă greșelile ar
    arăta la server ca un agent care nu răspunde.

ScheduleTests mută ceasul cu mâna și servește pas cu pas, fără fir și fără
așteptări reale. ThreadTests pornește firul adevărat, iar ultimul lui test
folosește un fișier blocat pe bune și procesul care calculează vectorul.
"""

import hashlib
import logging
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Callable, Dict, List
from uuid import uuid4

from pdp import extract_vector
from services import disclosure_worker
from services.disclosure_answer import DisclosureAnswer, DisclosureResponder
from services.disclosure_request import DisclosureRequest
from services.disclosure_worker import (
    MAX_ATTEMPTS,
    MAX_WAITING_REQUESTS,
    RETRY_DELAY_SECONDS,
    DisclosureWorker,
)
from services.event_spool import EventSpool
from services.limited_process import LimitedProcessStopped
from services.path_encoding import encode_path
from services.t1_evidence import (
    AGENT_ERROR,
    CONTENT_CHANGED,
    CONTENT_GONE,
    CONTENT_UNREADABLE,
    OK,
)

if sys.platform == "win32":
    import _winapi


def _request(event_id: str = "", sha256: str = "a" * 64) -> DisclosureRequest:
    return DisclosureRequest(
        str(uuid4()), event_id or str(uuid4()), sha256, "T1", False, None
    )


def _denied(request: DisclosureRequest) -> DisclosureAnswer:
    return DisclosureAnswer(
        request.request_id, CONTENT_UNREADABLE, access_denied=True
    )


def _ok(request: DisclosureRequest) -> DisclosureAnswer:
    return DisclosureAnswer(request.request_id, OK, b"v", "1+a+b")


class _Responder:
    """Răspunde după un scenariu pe cerere; fără unul, răspunsul e `ok`."""

    def __init__(self) -> None:
        self.script: Dict[str, List[Callable]] = {}
        self.served: List[str] = []

    def answer(self, request: DisclosureRequest) -> DisclosureAnswer:
        self.served.append(request.request_id)
        steps = self.script.get(request.request_id)
        return (steps.pop(0) if steps else _ok)(request)


class _WorkerTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.logger = logging.getLogger("tests.disclosure_worker")
        self.responder = _Responder()
        self.answers: List[DisclosureAnswer] = []
        self.stop = threading.Event()


class ScheduleTests(_WorkerTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.now = 100.0
        self.worker = DisclosureWorker(
            self.responder,
            self.answers.append,
            self.stop,
            self.logger,
            clock=lambda: self.now,
        )

    def submit(self, *steps: Callable) -> DisclosureRequest:
        request = _request()
        self.responder.script[request.request_id] = list(steps)
        self.assertTrue(self.worker.submit(request))
        return request

    def serve_ready(self) -> float:
        """Servește tot ce a ajuns la rând; întoarce cât mai e de așteptat."""
        for _ in range(100):
            delay = self.worker.process_next()
            if delay > 0:
                return delay
        raise AssertionError("firul nu se mai oprește din servit")

    def assert_answered(self, *requests: DisclosureRequest) -> None:
        self.assertEqual(
            [answer.request_id for answer in self.answers],
            [request.request_id for request in requests],
        )

    def test_requests_are_served_in_the_order_they_came(self) -> None:
        requests = [self.submit() for _ in range(5)]
        self.serve_ready()
        self.assert_answered(*requests)

    def test_a_denied_access_is_tried_three_times_one_second_apart(self) -> None:
        request = self.submit(_denied, _denied, _denied, _ok)
        for attempt in range(1, 3):
            self.assertAlmostEqual(self.serve_ready(), RETRY_DELAY_SECONDS)
            self.now += RETRY_DELAY_SECONDS - 0.01
            self.serve_ready()
            self.assertEqual(len(self.responder.served), attempt)
            self.assertEqual(self.answers, [])
            self.now += 0.02
        self.serve_ready()
        self.assertEqual(self.answers, [_denied(request)])
        self.now += 60
        self.serve_ready()
        self.assertEqual(len(self.responder.served), 3)

    def test_the_contract_values_are_the_ones_used(self) -> None:
        self.assertEqual(
            (MAX_ATTEMPTS, RETRY_DELAY_SECONDS, MAX_WAITING_REQUESTS), (3, 1.0, 16)
        )

    def test_a_file_released_meanwhile_gives_its_evidence(self) -> None:
        request = self.submit(_denied, _ok)
        self.serve_ready()
        self.now += RETRY_DELAY_SECONDS
        self.serve_ready()
        self.assertEqual(self.answers, [_ok(request)])

    def test_the_wait_is_counted_from_the_end_of_the_attempt(self) -> None:
        def slow(request: DisclosureRequest) -> DisclosureAnswer:
            self.now += 10
            return _denied(request)

        self.submit(slow)
        self.assertAlmostEqual(self.serve_ready(), RETRY_DELAY_SECONDS)

    def test_a_waiting_request_does_not_hold_the_others(self) -> None:
        blocked = [self.submit(_denied, _denied, _denied) for _ in range(3)]
        free = [self.submit() for _ in range(3)]
        self.serve_ready()
        self.assert_answered(*free)
        self.now += RETRY_DELAY_SECONDS / 2
        late = self.submit()
        self.serve_ready()
        self.assert_answered(*free, late)
        for _ in range(2):
            self.now += RETRY_DELAY_SECONDS
            self.serve_ready()
        self.assert_answered(*free, late, *blocked)

    def test_a_steady_flow_of_new_requests_does_not_starve_a_retry(self) -> None:
        blocked = self.submit(_denied, _ok)
        self.worker.process_next()
        self.now += RETRY_DELAY_SECONDS
        self.now += 0.1
        self.submit()
        self.worker.process_next()
        self.assert_answered(blocked)

    def test_only_a_denied_access_is_retried(self) -> None:
        for outcome in (CONTENT_UNREADABLE, CONTENT_GONE, CONTENT_CHANGED, AGENT_ERROR):
            with self.subTest(outcome):
                self.answers.clear()
                request = self.submit(
                    lambda r, outcome=outcome: DisclosureAnswer(r.request_id, outcome)
                )
                self.serve_ready()
                self.assertEqual(
                    self.answers, [DisclosureAnswer(request.request_id, outcome)]
                )

    def test_a_request_already_here_is_not_served_twice(self) -> None:
        request = self.submit(_denied, _ok)
        self.assertFalse(self.worker.submit(request))
        self.serve_ready()
        self.assertFalse(self.worker.submit(request), "așteaptă reîncercarea")
        self.now += RETRY_DELAY_SECONDS
        self.serve_ready()
        self.assertEqual(self.answers, [_ok(request)])

    def test_a_request_is_open_until_its_answer_is_handed_over(self) -> None:
        """Altfel, cine o caută între timp n-ar găsi nici cererea, nici răspunsul."""
        seen: List[bool] = []
        self.worker._on_answer = lambda answer: seen.append(
            self.worker.is_open(answer.request_id)
        )
        request = self.submit(_denied, _ok)
        self.assertTrue(self.worker.is_open(request.request_id))
        self.worker.process_next()
        self.assertTrue(self.worker.is_open(request.request_id))
        self.now += RETRY_DELAY_SECONDS
        self.serve_ready()
        self.assertEqual(seen, [True])
        self.assertFalse(self.worker.is_open(request.request_id))

    def test_a_request_being_served_is_not_taken_again(self) -> None:
        taken: List[bool] = []

        def resubmit(request: DisclosureRequest) -> DisclosureAnswer:
            taken.append(self.worker.submit(request))
            return _ok(request)

        self.submit(resubmit)
        self.serve_ready()
        self.assertEqual(taken, [False])
        self.assertEqual(len(self.answers), 1)

    def test_requests_over_the_limit_are_dropped_until_there_is_room(self) -> None:
        self.submit(_denied)
        self.worker.process_next()
        requests = [self.submit() for _ in range(MAX_WAITING_REQUESTS - 1)]
        extra = _request()
        with self.assertLogs(self.logger, "WARNING"):
            self.assertFalse(self.worker.submit(extra))
        self.serve_ready()
        self.assert_answered(*requests)
        self.assertTrue(self.worker.submit(extra))

    def test_a_bug_in_one_request_is_answered_and_the_rest_go_on(self) -> None:
        def broken(request: DisclosureRequest) -> DisclosureAnswer:
            raise RuntimeError("simulat")

        first, second = self.submit(broken), self.submit()
        with self.assertLogs(self.logger, "ERROR"):
            self.serve_ready()
        self.assertEqual(
            self.answers,
            [DisclosureAnswer(first.request_id, AGENT_ERROR), _ok(second)],
        )

    def test_an_answer_nobody_takes_does_not_stop_the_rest(self) -> None:
        taken: List[DisclosureAnswer] = []

        def take(answer: DisclosureAnswer) -> None:
            if answer.request_id == first.request_id:
                raise OSError("simulat")
            taken.append(answer)

        self.worker = DisclosureWorker(
            self.responder, take, self.stop, self.logger, clock=lambda: self.now
        )
        first, second = self.submit(), self.submit()
        with self.assertLogs(self.logger, "ERROR"):
            self.serve_ready()
        self.assertEqual(taken, [_ok(second)])
        self.assertTrue(self.worker.submit(first), "poate fi cerută din nou")

    def test_a_calculation_cut_by_the_shutdown_has_no_answer(self) -> None:
        def cut(request: DisclosureRequest) -> DisclosureAnswer:
            raise LimitedProcessStopped("stop")

        self.submit(cut)
        self.serve_ready()
        self.assertEqual(self.answers, [])


class ThreadTests(_WorkerTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.answered = threading.Semaphore(0)

    def start(self, responder: disclosure_worker.Responder) -> DisclosureWorker:
        worker = DisclosureWorker(responder, self.take, self.stop, self.logger)
        worker.start()
        self.addCleanup(self.finish, worker)
        return worker

    def take(self, answer: DisclosureAnswer) -> None:
        self.answers.append(answer)
        self.answered.release()

    def finish(self, worker: DisclosureWorker) -> None:
        self.stop.set()
        worker.stop()
        worker.join(timeout=2)
        self.assertFalse(worker.is_alive(), "firul nu s-a oprit")

    def test_a_request_wakes_the_sleeping_thread(self) -> None:
        worker = self.start(self.responder)
        for _ in range(20):
            worker.submit(_request())
            # Sub cele 5 secunde cât doarme firul când nu are nimic de făcut.
            self.assertTrue(self.answered.acquire(timeout=2))

    def test_requests_from_several_threads_are_each_answered_once(self) -> None:
        worker = self.start(self.responder)
        requests = [_request() for _ in range(MAX_WAITING_REQUESTS)]
        threads = [
            threading.Thread(target=lambda part=requests[n::4]: [
                worker.submit(request) for request in part
            ])
            for n in range(4)
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        for _ in requests:
            self.assertTrue(self.answered.acquire(timeout=5))
        self.assertCountEqual(
            [answer.request_id for answer in self.answers],
            [request.request_id for request in requests],
        )

    def test_the_agent_stops_without_waiting_for_a_retry(self) -> None:
        tried = threading.Event()

        def denied(request: DisclosureRequest) -> DisclosureAnswer:
            tried.set()
            return _denied(request)

        request = _request()
        self.responder.script[request.request_id] = [denied] * MAX_ATTEMPTS
        worker = self.start(self.responder)
        worker.submit(request)
        self.assertTrue(tried.wait(timeout=5))
        self.stop.set()
        worker.stop()
        worker.join(timeout=RETRY_DELAY_SECONDS / 2)
        self.assertFalse(worker.is_alive())
        self.assertEqual(self.answers, [])

    @unittest.skipUnless(sys.platform == "win32", "agentul e doar pentru Windows")
    def test_a_file_locked_by_another_program_is_read_once_it_is_free(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        spool = EventSpool(db_path=root / "spool.db", logger=self.logger)
        self.addCleanup(spool.close)

        def report(name: str, content: bytes) -> DisclosureRequest:
            path = root / name
            path.write_bytes(content)
            event_id, sha256 = str(uuid4()), hashlib.sha256(content).hexdigest()
            spool.enqueue({
                "client_event_id": event_id,
                "file_path": encode_path(str(path)),
                "sha256": sha256,
                "file_size": len(content),
            })
            [(row_id, _)] = spool.peek_batch(1)
            spool.mark_dispatch_started(row_id)
            spool.mark_sent(row_id)
            return _request(event_id, sha256)

        locked, free = report("blocat.txt", b"blocat"), report("liber.txt", b"liber")
        handle = _winapi.CreateFile(
            str(root / "blocat.txt"),
            _winapi.GENERIC_READ,
            0,
            0,
            _winapi.OPEN_EXISTING,
            0,
            0,
        )
        try:
            worker = self.start(DisclosureResponder(
                spool, "T1", self.stop, self.logger
            ))
            worker.submit(locked)
            worker.submit(free)
            self.assertTrue(self.answered.acquire(timeout=30))
        finally:
            _winapi.CloseHandle(handle)
        self.assertTrue(self.answered.acquire(timeout=30))
        self.assertEqual(
            [(a.request_id, a.outcome, a.vector) for a in self.answers],
            [
                (free.request_id, OK, extract_vector(b"liber", "txt")),
                (locked.request_id, OK, extract_vector(b"blocat", "txt")),
            ],
        )


if __name__ == "__main__":
    unittest.main()
