"""
Răspunsul la o cerere de dovezi: ce rezultat primește fiecare situație.
=======================================================================

De ce există testele acestea:
    Fiecare verificare are testele ei. Aici se probează că sunt puse în ordine:
    un refuz cu numele greșit ar fi numărat la altă categorie, iar o verificare
    sărită ar divulga ceva despre un fișier interzis sau neraportat.

Baza și fișierele sunt reale. Procesul separat pornește doar în testele care au
nevoie de vector; în celelalte, o pornire a lui e o greșeală și pică testul.
"""

import hashlib
import json
import logging
import sqlite3
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Any, Dict, Optional
from unittest.mock import Mock, patch
from uuid import uuid4

from pdp import extract_vector
from services.config_loader import VALID_DISCLOSURE_MAX_TIERS
from services.disclosure_answer import (
    REFUSED_POLICY,
    REFUSED_UNKNOWN,
    UNSUPPORTED,
    DisclosureAnswer,
    DisclosureResponder,
)
from services.disclosure_request import DisclosureRequest, read_request
from services.event_spool import EventSpool
from services.extractor_version import extractor_version
from services.limited_process import LimitedProcessStopped
from services.path_encoding import encode_path
from services.reported_events import RETENTION_SECONDS
from services.t1_evidence import (
    AGENT_ERROR,
    CONTENT_CHANGED,
    CONTENT_GONE,
    CONTENT_UNREADABLE,
    OK,
    T1Evidence,
)
from tests.pdp_support import fixture

_COMPUTE = "services.disclosure_answer.compute_t1"
_MIB = 1024 * 1024


class _AnswerTestCase(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.logger = logging.getLogger("tests.disclosure_answer")
        self.logger.addHandler(logging.NullHandler())
        self.stop = threading.Event()
        self.now = 1_000_000.0
        self.spool = EventSpool(
            db_path=self.root / "spool.db", logger=self.logger, clock=lambda: self.now
        )
        self.addCleanup(self.spool.close)

    def report(
        self, name: str, content: bytes, state: str = "accepted"
    ) -> Dict[str, Any]:
        """Un fișier de pe disc și evenimentul lui, ajuns în starea cerută."""
        path = self.root / name
        path.write_bytes(content)
        event = {
            "client_event_id": str(uuid4()),
            "event_type": "file_created",
            "file_path": encode_path(str(path)),
            "sha256": hashlib.sha256(content).hexdigest(),
            "file_size": len(content),
        }
        self.spool.enqueue(event)
        [(row_id, _)] = self.spool.peek_batch(1)
        if state != "queued":
            self.spool.mark_dispatch_started(row_id)
        if state == "accepted":
            self.spool.mark_sent(row_id)
        elif state == "rejected":
            self.spool.mark_rejected(row_id)
        return event

    def request(self, event: Dict[str, Any], **changes: Any) -> DisclosureRequest:
        """Cererea trece prin read_request(), ca una venită de la server."""
        raw = {
            "request_id": str(uuid4()),
            "client_event_id": event["client_event_id"],
            "sha256": event["sha256"],
            "tier": "T1",
            **changes,
        }
        request = read_request(json.loads(json.dumps(raw)), self.logger)
        assert request is not None
        return request

    def responder(self, max_tier: str = "T1", spool: Any = None) -> DisclosureResponder:
        return DisclosureResponder(
            spool or self.spool, max_tier, 400 * _MIB, 60, self.stop, self.logger
        )


class OrderTests(_AnswerTestCase):
    """Refuzurile: nimic din ele nu are voie să pornească un calcul."""

    def setUp(self) -> None:
        super().setUp()
        compute = patch(_COMPUTE, side_effect=AssertionError("calcul pornit"))
        self.compute = compute.start()
        self.addCleanup(compute.stop)

    def assert_answer(
        self,
        outcome: str,
        request: DisclosureRequest,
        responder: Optional[DisclosureResponder] = None,
    ) -> None:
        """Rezultatul pleacă singur, legat de cererea lui."""
        answer = (responder or self.responder()).answer(request)
        self.assertEqual(
            answer, DisclosureAnswer(request.request_id, outcome, None, None, False)
        )

    def test_an_unsupported_request_touches_neither_database_nor_file(self) -> None:
        event = self.report("a.txt", b"abc")
        for ceiling in VALID_DISCLOSURE_MAX_TIERS:
            for changes in (
                {"tier": "T2"},
                {"tier": "T3"},
                {"regions": ["header"]},
                {"regions": ["header"], "confirmation": True},
            ):
                with self.subTest(ceiling=ceiling, **changes):
                    spool = Mock(spec=EventSpool)
                    self.assert_answer(
                        UNSUPPORTED,
                        self.request(event, **changes),
                        self.responder(ceiling, spool),
                    )
                    self.assertEqual(spool.mock_calls, [])

    def test_an_event_the_agent_never_reported_is_unknown(self) -> None:
        event = self.report("a.txt", b"abc")
        self.assert_answer(
            REFUSED_UNKNOWN, self.request(event, client_event_id=str(uuid4()))
        )

    def test_another_fingerprint_of_a_reported_event_is_unknown(self) -> None:
        first = self.report("a.txt", b"abc")
        second = self.report("b.txt", b"abcd")
        self.assert_answer(
            REFUSED_UNKNOWN, self.request(first, sha256=second["sha256"])
        )

    def test_an_event_that_never_left_or_was_rejected_is_unknown(self) -> None:
        for state in ("rejected", "queued"):
            with self.subTest(state):
                event = self.report(f"{state}.txt", state.encode(), state)
                self.assert_answer(REFUSED_UNKNOWN, self.request(event))

    def test_an_expired_event_is_unknown(self) -> None:
        event = self.report("a.txt", b"abc")
        self.now += RETENTION_SECONDS + 1
        self.assert_answer(REFUSED_UNKNOWN, self.request(event))

    def test_the_t0_ceiling_refuses_a_reported_file(self) -> None:
        event = self.report("a.txt", b"abc")
        self.assert_answer(REFUSED_POLICY, self.request(event), self.responder("T0"))

    def test_a_confirmation_does_not_pass_the_ceiling(self) -> None:
        event = self.report("a.txt", b"abc")
        self.assert_answer(
            REFUSED_POLICY,
            self.request(event, confirmation=True),
            self.responder("T0"),
        )

    def test_the_ceiling_says_nothing_about_an_unreported_file(self) -> None:
        event = self.report("a.txt", b"abc")
        self.assert_answer(
            REFUSED_UNKNOWN,
            self.request(event, client_event_id=str(uuid4())),
            self.responder("T0"),
        )

    def test_an_unreadable_database_is_not_a_refusal(self) -> None:
        event = self.report("a.txt", b"abc")
        with patch.object(
            self.spool._reported, "find", side_effect=sqlite3.OperationalError("I/O")
        ):
            for ceiling in VALID_DISCLOSURE_MAX_TIERS:
                with self.subTest(ceiling):
                    self.assert_answer(
                        AGENT_ERROR, self.request(event), self.responder(ceiling)
                    )

    def test_a_closed_database_is_not_a_refusal(self) -> None:
        request = self.request(self.report("a.txt", b"abc"))
        self.spool.close()
        self.assert_answer(AGENT_ERROR, request)

    def test_a_wrong_ceiling_is_refused_at_construction(self) -> None:
        for ceiling in ("T2", "T3", "t1", "", None, True, 1):
            with self.subTest(ceiling=ceiling), self.assertRaises(ValueError):
                self.responder(ceiling)  # type: ignore[arg-type]


class ComputedTests(_AnswerTestCase):
    """Ce se întâmplă după ce toate verificările au trecut."""

    @unittest.skipUnless(sys.platform == "win32", "agentul e doar pentru Windows")
    def test_the_answer_carries_the_vector_of_the_reported_file(self) -> None:
        content = fixture("pe_suspect.exe")
        for state in ("accepted", "pending"):
            with self.subTest(state):
                event = self.report(f"{state}.exe", content, state)
                request = self.request(event, confirmation=state == "pending")
                self.assertEqual(
                    self.responder().answer(request),
                    DisclosureAnswer(
                        request.request_id,
                        OK,
                        extract_vector(content, "exe"),
                        str(extractor_version()),
                        False,
                    ),
                )

    @unittest.skipUnless(sys.platform == "win32", "agentul e doar pentru Windows")
    def test_a_file_changed_or_deleted_since_gives_no_vector(self) -> None:
        for outcome in (CONTENT_CHANGED, CONTENT_GONE):
            with self.subTest(outcome):
                event = self.report(f"{outcome}.txt", b"abc")
                path = self.root / f"{outcome}.txt"
                if outcome == CONTENT_GONE:
                    path.unlink()
                else:
                    path.write_bytes(b"abd")
                request = self.request(event)
                self.assertEqual(
                    self.responder().answer(request),
                    DisclosureAnswer(request.request_id, outcome),
                )

    def test_the_file_comes_from_the_table_and_the_limits_from_the_agent(self) -> None:
        event = self.report("a.txt", b"abc")
        with patch(_COMPUTE, return_value=T1Evidence(AGENT_ERROR)) as compute:
            answer = self.responder().answer(self.request(event))
        self.assertEqual(answer.outcome, AGENT_ERROR)
        (reported, *limits), _ = compute.call_args
        self.assertEqual(reported._asdict(), {
            name: event[name]
            for name in ("client_event_id", "file_path", "sha256", "file_size")
        })
        self.assertEqual(limits, [400 * _MIB, 60, self.stop, self.logger])

    def test_a_denied_access_is_passed_on_to_whoever_retries(self) -> None:
        event = self.report("a.txt", b"abc")
        for denied in (True, False):
            evidence = T1Evidence(CONTENT_UNREADABLE, access_denied=denied)
            with self.subTest(denied), patch(_COMPUTE, return_value=evidence):
                answer = self.responder().answer(self.request(event))
                self.assertEqual(answer.outcome, CONTENT_UNREADABLE)
                self.assertIs(answer.access_denied, denied)

    def test_a_stopping_agent_gives_no_answer(self) -> None:
        event = self.report("a.txt", b"abc")
        with patch(_COMPUTE, side_effect=LimitedProcessStopped("stop")):
            with self.assertRaises(LimitedProcessStopped):
                self.responder().answer(self.request(event))


if __name__ == "__main__":
    unittest.main()
