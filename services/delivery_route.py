"""
O rută de livrare către server: când se reîncearcă și când se dă alarma.
========================================================================

Problema rezolvată:
    Evenimentele și răspunsurile la cererile de dovezi pleacă pe același fir. Cu o
    pauză comună, o defecțiune doar pe una dintre rute o ținea pe loc și pe
    cealaltă, până la 5 minute. Cu o alarmă comună, un eveniment acceptat anunța
    drept rezolvat un refuz care continua la dovezi.

Soluția (contracts/PROTOCOL.md §6.4):
    După un eșec, ruta notează momentul de la care mai are voie să încerce. Firul nu
    doarme aici: întreabă is_due() și, dacă nu e momentul, se ocupă de cealaltă rută.

    Momentul nu depinde de cine trezește firul. Un eveniment nou nu schimbă faptul că
    serverul nu răspunde, deci nu scurtează pauza.
"""

import logging
import time
from typing import Callable, Optional

from services.auth_alarm import AuthFailureAlarm
from services.backoff import HeartbeatBackoffController


_BASE_DELAY_SECONDS = 5.0


class DeliveryRoute:
    """Folosită dintr-un singur fir, cel care trimite."""

    def __init__(
        self,
        name: str,
        agent_id: str,
        max_delay: float,
        alarm: AuthFailureAlarm,
        logger: logging.Logger,
        clock: Callable[[], float] = time.monotonic,
    ):
        self.name = name
        self._clock = clock
        self._alarm = alarm
        self._backoff = HeartbeatBackoffController(
            agent_id=agent_id,
            base_delay=_BASE_DELAY_SECONDS,
            max_delay=max_delay,
            logger=logger,
            channel=name,
        )
        self._retry_at: Optional[float] = None

    def is_due(self) -> bool:
        """Dacă are voie să trimită acum."""
        return self._retry_at is None or self._clock() >= self._retry_at

    def succeeded(self) -> None:
        self._backoff.record_success()
        self._alarm.record_success()

    def failed(self) -> None:
        """Un eșec temporar: următoarea încercare așteaptă."""
        delay = self._backoff.record_failure()
        self._retry_at = self._clock() + delay

    def refused_identity(
        self,
        error: Exception,
        attempt_level: int = logging.WARNING,
        detail_provider: Optional[Callable[[], str]] = None,
    ) -> None:
        """Serverul a refuzat cheia. Nu ține loc de failed()."""
        self._alarm.record_failure(
            str(error), detail_provider, attempt_level=attempt_level
        )
