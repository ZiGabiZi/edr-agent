"""
Firul care servește cererile de dovezi, una câte una.
=====================================================

Problema rezolvată:
    Un fișier ținut deschis de alt program nu se poate citi, dar peste o clipă
    poate că da. Răspunsul merită deci reîncercat. Dacă firul ar dormi între
    încercări, câteva fișiere blocate ar ține pe loc toate celelalte cereri, care
    ar expira degeaba.

Cum:
    Fiecare cerere are un moment de la care poate fi servită. Una nouă îl are
    imediat, iar una reîncercată, peste o secundă. Firul o ia mereu pe cea cu
    momentul cel mai vechi, deci cât așteaptă una, le servește pe celelalte.

Ce se reîncearcă:
    Doar accesul refuzat. Un fișier șters, schimbat sau o eroare a agentului dau
    răspuns imediat: încă o secundă nu le-ar schimba. Reîncercarea reia toate
    verificările, nu doar citirea.

Un singur calcul odată:
    Firul e unul singur, iar calculul se termină înainte să se ia altă cerere,
    deci nu pot exista două procese T1 simultan (contracts/PROTOCOL.md §7).

La oprirea agentului cererile neservite se pierd, fără răspuns: pentru server
ele expiră (§5.4), ca la orice agent oprit.
"""

import heapq
import logging
import threading
import time
from typing import Callable, List, NamedTuple, Protocol, Set

from services.disclosure_answer import DisclosureAnswer
from services.disclosure_request import DisclosureRequest
from services.limited_process import LimitedProcessStopped
from services.stop_signal import StopSignal
from services.t1_evidence import AGENT_ERROR


MAX_ATTEMPTS = 3
RETRY_DELAY_SECONDS = 1.0

# Cât cere serverul cel mult într-un răspuns la heartbeat (§6.1). Fără o limită,
# un server compromis ar putea umple memoria agentului cu cereri.
MAX_WAITING_REQUESTS = 16

# Cât doarme firul când nu are nimic de făcut. submit() și stop() îl trezesc.
_IDLE_SECONDS = 5.0


class Responder(Protocol):
    def answer(self, request: DisclosureRequest) -> DisclosureAnswer: ...


class _Waiting(NamedTuple):
    """Ordinea câmpurilor e ordinea de servire; `order` e unic, deci decide."""

    due_at: float
    order: int
    attempt: int
    request: DisclosureRequest


class DisclosureWorker(threading.Thread):
    """Primește cereri de pe orice fir și dă răspunsurile lui `on_answer`."""

    def __init__(
        self,
        responder: Responder,
        on_answer: Callable[[DisclosureAnswer], None],
        stop_event: StopSignal,
        logger: logging.Logger,
        clock: Callable[[], float] = time.monotonic,
    ):
        super().__init__(name="edr-disclosure-worker", daemon=True)
        self._responder = responder
        self._on_answer = on_answer
        self._stop_event = stop_event
        self._logger = logger
        self._clock = clock
        self._wakeup = threading.Event()
        self._lock = threading.Lock()
        self._waiting: List[_Waiting] = []
        # Cererile în așteptare, plus cea servită chiar acum.
        self._open: Set[str] = set()
        self._submitted = 0

    def is_open(self, request_id: str) -> bool:
        """
        Dacă cererea e aici: la rând, în calcul sau între două încercări.

        Pleacă de aici abia după ce răspunsul ei a fost dat lui `on_answer`.
        """
        with self._lock:
            return request_id in self._open

    def submit(self, request: DisclosureRequest) -> bool:
        """
        Pune cererea la rând. False dacă e deja aici sau dacă nu mai e loc.

        O cerere fără loc nu primește răspuns: agentul n-a aflat nimic despre
        fișier, deci niciun rezultat din contract n-ar fi adevărat.
        """
        with self._lock:
            if request.request_id in self._open:
                return False
            if len(self._open) >= MAX_WAITING_REQUESTS:
                self._logger.warning(
                    "Disclosure request %s dropped: %d requests are already waiting.",
                    request.request_id,
                    len(self._open),
                )
                return False
            self._open.add(request.request_id)
            self._push(request, attempt=1, due_at=self._clock())
        self._wakeup.set()
        return True

    def stop(self) -> None:
        """Trezește firul. Oprirea o hotărăște stop_event, ca la dispatcher."""
        self._wakeup.set()

    def run(self) -> None:
        while not self._stop_event.is_set():
            delay = self.process_next()
            if delay > 0:
                self._wakeup.wait(delay)
                # Ștearsă înainte de următoarea căutare: o cerere pusă între timp
                # e deja la rând, deci trezirea ei nu se poate pierde.
                self._wakeup.clear()

    def process_next(self) -> float:
        """
        Servește cererea ajunsă la rând, dacă există.

        Întoarce câte secunde se poate dormi până la următoarea; 0 după ce a
        servit una, fiindcă altele pot fi deja la rând.
        """
        with self._lock:
            if not self._waiting:
                return _IDLE_SECONDS
            delay = self._waiting[0].due_at - self._clock()
            if delay > 0:
                return delay
            current = heapq.heappop(self._waiting)

        try:
            answer = self._responder.answer(current.request)
        except LimitedProcessStopped:
            self._close(current.request)
            return 0
        except Exception:
            # O greșeală la o cerere nu are voie să oprească firul: toate cele
            # de după ea ar expira fără nicio urmă.
            self._logger.exception(
                "Disclosure request %s failed", current.request.request_id
            )
            answer = DisclosureAnswer(current.request.request_id, AGENT_ERROR)

        if answer.access_denied and current.attempt < MAX_ATTEMPTS:
            with self._lock:
                self._push(
                    current.request,
                    attempt=current.attempt + 1,
                    due_at=self._clock() + RETRY_DELAY_SECONDS,
                )
            return 0

        try:
            self._on_answer(answer)
        except Exception:
            self._logger.exception(
                "Could not hand over the answer to disclosure request %s",
                current.request.request_id,
            )
        self._close(current.request)
        return 0

    def _push(self, request: DisclosureRequest, attempt: int, due_at: float) -> None:
        """Se apelează cu lacătul luat."""
        self._submitted += 1
        heapq.heappush(
            self._waiting, _Waiting(due_at, self._submitted, attempt, request)
        )

    def _close(self, request: DisclosureRequest) -> None:
        with self._lock:
            self._open.discard(request.request_id)
