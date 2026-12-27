"""
Pauza dintre două heartbeat-uri și grăbirea ei.
===============================================

Problema rezolvată:
    Cererile de dovezi vin doar în răspunsul la heartbeat. Când serverul are una,
    răspunsul la un eveniment sau la o dovadă o anunță prin `request_pending`, dar
    îl primește firul care trimite, nu cel cu heartbeat-ul. Fără un semnal între
    ele, cererea ar aștepta tot intervalul.

Regulile (contracts/PROTOCOL.md §6.6):
    - oricâte grăbiri vin, după un heartbeat trec cel puțin 2 secunde;
    - doar pauza normală se scurtează. Cea de după o eroare nu trece pe aici, ca un
      server care abia și-a revenit să nu fie asaltat.

Când e satisfăcută o grăbire:
    De primul heartbeat care pleacă după ea. Una venită cât un heartbeat e pe drum
    rămâne valabilă: răspunsul lui poate să fi fost scris înaintea cererii.
"""

import threading
import time
from typing import Callable, Union

from services.stop_signal import StopSignal


MIN_GAP_SECONDS = 2.0

# Cât poate trece până se observă o oprire cerută de alt fir. Grăbirea nu
# așteaptă atât: ea trezește pauza imediat.
_STOP_CHECK_SECONDS = 0.5


class HeartbeatPace:
    """hurry() se poate apela de pe orice fir; restul, doar din bucla de heartbeat."""

    def __init__(
        self, stop_event: StopSignal, clock: Callable[[], float] = time.monotonic
    ):
        self._stop_event = stop_event
        self._clock = clock
        self._hurried = threading.Event()

    def hurry(self) -> None:
        """Serverul are o cerere pentru agent: următorul heartbeat pleacă mai repede."""
        self._hurried.set()

    def starting(self) -> None:
        """Se apelează chiar înainte de trimitere: heartbeat-ul acesta ia cererile."""
        self._hurried.clear()

    def wait(self, interval: float) -> None:
        """Pauza normală: cel mult `interval` secunde, mai puțin la grăbire sau oprire."""
        started = self._clock()
        self._wait_until(started + min(interval, MIN_GAP_SECONDS), self._stop_event)
        self._wait_until(started + interval, self._hurried)

    def _wait_until(
        self, moment: float, signal: Union[StopSignal, threading.Event]
    ) -> None:
        while not self._stop_event.is_set() and not signal.is_set():
            remaining = moment - self._clock()
            if remaining <= 0:
                return
            signal.wait(timeout=min(remaining, _STOP_CHECK_SECONDS))
