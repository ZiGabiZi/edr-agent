"""
Pauza dintre reîncercări, la o pană lungă.
==========================================

De ce există testele acestea:
    Pauza crește ca o putere a lui 2 și abia apoi se plafonează. La al 1025-lea
    eșec consecutiv puterea nu mai încăpea într-un float, iar excepția oprea
    bucla de heartbeat, adică tot agentul, după câteva zile fără server.
"""

import logging
import unittest
from unittest.mock import patch

import agent
from services.backoff import HeartbeatBackoffController, compute_backoff_delay
from services.transport import TransportError
from tests.test_heartbeat_payload import _RecordingPace


_HOUR = 3600.0

# Pauza de pornire și plafonul, pentru heartbeat, evenimente și un canal cu
# plafon mic, care strânge eșecuri mai repede.
_CHANNELS = ((10.0, 300.0), (5.0, 300.0), (5.0, 60.0))


class _VirtualStop:
    """
    Un stop_event pe care așteptarea îl duce înainte în timp, fără să doarmă.

    Numărul de așteptări e mărginit: o pauză de zero secunde ar ține timpul pe loc,
    iar testul s-ar bloca în loc să pice.
    """

    def __init__(self, stop_after_seconds: float):
        self.now = 0.0
        self._stop_after = stop_after_seconds
        self._waits_left = 100_000

    def is_set(self) -> bool:
        return self.now >= self._stop_after

    def set(self) -> None:
        self._stop_after = self.now

    def wait(self, timeout: float = 0.0) -> bool:
        self._waits_left -= 1
        if self._waits_left < 0:
            raise AssertionError("the loop keeps waiting without any time passing")
        self.now += timeout
        return self.is_set()


class LongOutageTests(unittest.TestCase):
    def setUp(self) -> None:
        self.logger = logging.getLogger("test_backoff")
        self.logger.addHandler(logging.NullHandler())
        self.logger.propagate = False

    def controller(self, base: float, ceiling: float) -> HeartbeatBackoffController:
        return HeartbeatBackoffController(
            agent_id="endpoint-01",
            base_delay=base,
            max_delay=ceiling,
            logger=self.logger,
        )

    def test_thousands_of_failures_stay_under_the_ceiling(self) -> None:
        for base, ceiling in _CHANNELS:
            with self.subTest(base=base, ceiling=ceiling):
                backoff = self.controller(base, ceiling)
                delays = [backoff.record_failure() for _ in range(3_000)]
                self.assertLessEqual(max(delays), ceiling)
                # Odată atins, plafonul se păstrează: pauza scade doar cu jitterul.
                self.assertGreaterEqual(min(delays[10:]), ceiling / 1.2)

    def test_the_delays_that_worked_before_are_unchanged(self) -> None:
        with patch("services.backoff.random.uniform", return_value=0.03):
            for base, ceiling in _CHANNELS:
                for failures in range(1_024):
                    expected = min(ceiling / 1.2, base * 2.0**failures) * (
                        1.0 + (0.05 + 0.03)
                    )
                    self.assertEqual(
                        compute_backoff_delay(failures, 0.05, base, ceiling), expected
                    )

    def test_one_success_brings_back_the_first_delay(self) -> None:
        backoff = self.controller(5.0, 60.0)
        for _ in range(2_000):
            backoff.record_failure()
        backoff.record_success()

        self.assertEqual(backoff.consecutive_failures, 0)
        delay = backoff.record_failure()
        self.assertGreaterEqual(delay, 5.0)
        self.assertLessEqual(delay, 6.0)

    def test_the_heartbeat_loop_outlives_an_outage_of_96_hours(self) -> None:
        """Bucla reală; doar rețeaua și timpul sunt înlocuite."""
        stop_event = _VirtualStop(stop_after_seconds=97 * _HOUR)
        answered_at = []
        failures = []

        def send(*args, **kwargs):
            if stop_event.now < 96 * _HOUR:
                failures.append(stop_event.now)
                raise TransportError("server unreachable")
            answered_at.append(stop_event.now)
            return {
                "status": "ok",
                "directive": {"action": "none"},
                "next_heartbeat_seconds": 10,
            }

        config = {
            "agent_id": "endpoint-01",
            "agent_instance_id": "11111111-2222-3333-4444-555555555555",
            "agent_version": "1.0.0",
        }
        logging.disable(logging.CRITICAL)
        self.addCleanup(logging.disable, logging.NOTSET)
        with patch("agent.send_heartbeat", send):
            agent.heartbeat_loop(
                config,
                "http://server",
                {},
                10,
                stop_event,
                pace=_RecordingPace(stop_event),
            )

        self.assertGreater(len(failures), 1_024)
        self.assertLessEqual(answered_at[0], 96 * _HOUR + 300)
        # După revenire, cadența e din nou cea normală.
        self.assertAlmostEqual(answered_at[1] - answered_at[0], 10)


if __name__ == "__main__":
    unittest.main()
