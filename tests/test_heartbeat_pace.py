"""
Grăbirea heartbeat-ului.
========================

De ce există testele acestea:
    O grăbire pierdută înseamnă o cerere care așteaptă tot intervalul, iar una
    numărată de prea multe ori înseamnă un server asaltat de tot parcul. Niciuna nu
    dă vreo eroare: s-ar vedea doar în timpi.

PauseTests mută ceasul cu mâna. ThreadTests folosește fire și ceas adevărate.
"""

import threading
import time
import unittest
from typing import Any, Callable, Dict, List, Optional, Tuple
from unittest.mock import MagicMock, call, patch

import agent
from services import heartbeat_pace
from services.heartbeat_pace import MIN_GAP_SECONDS, HeartbeatPace
from services.transport import (
    AuthenticationError,
    IdentityMismatchError,
    TransportError,
)
from tests.test_heartbeat_payload import (
    _loop_isolated_from_the_network,
    _RecordingStopEvent,
)


class _Time:
    """Ceasul, plus ce se întâmplă la un moment anume, ca de pe alt fir."""

    def __init__(self) -> None:
        self.now = 1_000.0
        self.waits = 0
        self._later: List[Tuple[float, Callable[[], None]]] = []

    def after(self, seconds: float, action: Callable[[], None]) -> None:
        self._later.append((self.now + seconds, action))
        self._later.sort(key=lambda planned: planned[0])

    def pass_until(self, moment: float, done: Callable[[], bool]) -> None:
        while not done() and self._later and self._later[0][0] <= moment:
            self.now, action = self._later.pop(0)
            action()
        if not done():
            self.now = moment


class _Signal:
    """Ca threading.Event, dar așteptarea mută ceasul în loc să doarmă."""

    def __init__(self, clock: _Time) -> None:
        self._clock = clock
        self._is_set = False

    def is_set(self) -> bool:
        return self._is_set

    def set(self) -> None:
        self._is_set = True

    def clear(self) -> None:
        self._is_set = False

    def wait(self, timeout: Optional[float] = None) -> bool:
        assert timeout is not None and timeout > 0
        self._clock.waits += 1
        self._clock.pass_until(self._clock.now + timeout, self.is_set)
        return self._is_set


class PauseTests(unittest.TestCase):
    def setUp(self) -> None:
        self.time = _Time()
        self.stop = _Signal(self.time)
        self.pace = HeartbeatPace(self.stop, clock=lambda: self.time.now)
        self.pace._hurried = _Signal(self.time)  # type: ignore[assignment]

    def pause(self, interval: float = 10.0) -> float:
        started = self.time.now
        self.pace.wait(interval)
        return self.time.now - started

    def test_the_gap_is_the_one_in_the_contract(self) -> None:
        self.assertEqual(MIN_GAP_SECONDS, 2.0)

    def test_without_a_signal_the_pause_is_the_whole_interval(self) -> None:
        for interval in (0.3, 1.0, 2.0, 10.0, 42):
            with self.subTest(interval=interval):
                self.assertAlmostEqual(self.pause(interval), interval)

    def test_a_signal_ends_the_pause_but_not_before_two_seconds(self) -> None:
        for arrives, expected in ((0.0, 2.0), (1.0, 2.0), (1.9, 2.0), (2.7, 2.7), (9.9, 9.9)):
            with self.subTest(arrives=arrives):
                self.pace.starting()
                self.time.after(arrives, self.pace.hurry)
                self.assertAlmostEqual(self.pause(), expected)

    def test_a_signal_does_not_lengthen_a_short_cadence(self) -> None:
        """Serverul poate cere mai puțin de 2 secunde; grăbirea nu se opune."""
        self.pace.hurry()
        self.assertAlmostEqual(self.pause(1.0), 1.0)

    def test_ten_signals_bring_one_early_heartbeat(self) -> None:
        for moment in range(10):
            self.time.after(moment / 10, self.pace.hurry)
        self.assertAlmostEqual(self.pause(), 2.0)
        self.pace.starting()
        self.assertAlmostEqual(self.pause(), 10.0)

    def test_signals_that_never_stop_keep_the_two_seconds(self) -> None:
        for _ in range(20):
            self.pace.starting()
            self.pace.hurry()
            self.assertAlmostEqual(self.pause(), 2.0)

    def test_a_signal_during_a_heartbeat_is_not_lost(self) -> None:
        """Răspunsul aflat pe drum poate fi scris înainte ca cererea să existe."""
        self.pace.starting()
        self.pace.hurry()
        self.assertAlmostEqual(self.pause(), 2.0)

    def test_a_signal_before_a_heartbeat_is_served_by_it(self) -> None:
        self.pace.hurry()
        self.pace.starting()
        self.assertAlmostEqual(self.pause(), 10.0)

    def test_a_stop_ends_the_pause(self) -> None:
        for arrives in (0.0, 1.2, 2.2, 7.3):
            with self.subTest(arrives=arrives):
                self.stop.clear()
                self.time.after(arrives, self.stop.set)
                paused = self.pause(300)
                self.assertGreaterEqual(paused, arrives)
                self.assertLessEqual(paused, arrives + 0.5)

    def test_the_pause_does_not_spin(self) -> None:
        for signal_first in (False, True):
            with self.subTest(signal_first=signal_first):
                self.time.waits = 0
                if signal_first:
                    self.pace.hurry()
                paused = self.pause(60)
                self.assertLessEqual(self.time.waits, paused / 0.5 + 2)

    def test_the_clock_is_monotonic(self) -> None:
        """Ceasul mașinii poate fi dat înapoi, iar agentul ar tăcea atât."""
        self.assertIs(HeartbeatPace(self.stop)._clock, time.monotonic)


class ThreadTests(unittest.TestCase):
    def pause_in_a_thread(self, stop: threading.Event) -> Tuple[HeartbeatPace, threading.Thread]:
        pace = HeartbeatPace(stop)
        thread = threading.Thread(target=pace.wait, args=(60,), daemon=True)
        thread.start()
        self.addCleanup(stop.set)
        return pace, thread

    def test_a_signal_from_another_thread_wakes_the_pause_at_once(self) -> None:
        # Cu verificarea opririi la 60 de secunde, doar semnalul o mai poate trezi.
        with patch.object(heartbeat_pace, "MIN_GAP_SECONDS", 0.0), patch.object(
            heartbeat_pace, "_STOP_CHECK_SECONDS", 60
        ):
            pace, thread = self.pause_in_a_thread(threading.Event())
            time.sleep(0.05)
            self.assertTrue(thread.is_alive())
            pace.hurry()
            thread.join(timeout=5)
        self.assertFalse(thread.is_alive())

    def test_a_stop_from_another_thread_ends_the_pause(self) -> None:
        for gap in (0.0, 60.0):
            with self.subTest(gap=gap), patch.object(
                heartbeat_pace, "MIN_GAP_SECONDS", gap
            ):
                stop = threading.Event()
                _, thread = self.pause_in_a_thread(stop)
                time.sleep(0.05)
                stop.set()
                thread.join(timeout=5)
                self.assertFalse(thread.is_alive())


class LoopTests(unittest.TestCase):
    INTERVAL = 10

    def run_loop(self, send: Callable[..., Any], stop: Any, pace: Any) -> None:
        with _loop_isolated_from_the_network(send, stop):
            agent.heartbeat_loop(
                config={
                    "agent_id": "endpoint-01",
                    "agent_instance_id": "11111111-2222-3333-4444-555555555555",
                    "agent_version": "1.0.0",
                },
                server_url="http://server",
                system_info={},
                heartbeat_interval_seconds=self.INTERVAL,
                stop_event=stop,
                pace=pace,
            )

    def test_a_signal_does_not_shorten_the_pause_after_an_error(self) -> None:
        for error in (
            TransportError("server down"),
            AuthenticationError("401"),
            IdentityMismatchError("403"),
        ):
            with self.subTest(type(error).__name__):
                stop = _RecordingStopEvent()
                pace = HeartbeatPace(stop)
                sent: List[None] = []

                def send(*args: Any, **kwargs: Any) -> Dict[str, Any]:
                    sent.append(None)
                    pace.hurry()
                    if len(sent) == 3:
                        stop.set()
                    raise error

                self.run_loop(send, stop, pace)
                self.assertEqual(len(stop.wait_timeouts), 3)
                self.assertGreaterEqual(stop.wait_timeouts[0], self.INTERVAL)
                self.assertGreaterEqual(stop.wait_timeouts[1], 2 * self.INTERVAL)

    def test_the_signal_is_cleared_before_the_heartbeat_leaves(self) -> None:
        """Ștearsă după, una venită cât heartbeat-ul e pe drum s-ar pierde."""
        stop = threading.Event()
        calls = MagicMock()

        def send(*args: Any, **kwargs: Any) -> Dict[str, Any]:
            calls.sent()
            if calls.sent.call_count == 2:
                stop.set()
            return {"status": "ok", "directive": {"action": "none"}}

        self.run_loop(send, stop, calls.pace)
        self.assertEqual(
            calls.mock_calls,
            [call.pace.starting(), call.sent(), call.pace.wait(self.INTERVAL)] * 2,
        )


if __name__ == "__main__":
    unittest.main()
