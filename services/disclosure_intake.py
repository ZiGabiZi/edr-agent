"""
Cererile de dovezi din răspunsul la heartbeat: care ajung la calcul.
====================================================================

Problema rezolvată:
    Serverul repetă toate cererile deschise la fiecare heartbeat, până primește
    răspunsul sau până expiră (contracts/PROTOCOL.md §6.1). Fără o evidență, agentul
    ar citi același fișier la fiecare 10 secunde, iar o singură cerere greșită ar
    umple jurnalul.

Cum recunoaște ce a mai văzut:
    - o cerere cu forma corectă, după `request_id`: e deja la DisclosureWorker sau
      are deja răspuns în coada de pe disc, care supraviețuiește unei reporniri;
    - una greșită nu are un identificator de încredere, deci după tot conținutul ei.
      Se țin minte doar cele din ultima listă: cât serverul o repetă, tace, iar
      memoria nu crește.

Lista nu poate strica heartbeat-ul: receive() nu ridică nicio excepție.
"""

import json
import logging
from typing import Any, Dict, Optional

from services.disclosure_request import DisclosureRequest, read_request
from services.disclosure_worker import DisclosureWorker
from services.event_spool import EventSpool


# Cât poate avea lista, după contract. Restul nici nu se citește.
MAX_LISTED_REQUESTS = 16


class DisclosureIntake:
    """Folosită dintr-un singur fir, cel al heartbeat-ului."""

    def __init__(
        self, spool: EventSpool, worker: DisclosureWorker, logger: logging.Logger
    ):
        self._spool = spool
        self._worker = worker
        self._logger = logger
        # Conținutul fiecărei cereri din ultima listă -> cum a fost citită.
        self._last_list: Dict[str, Optional[DisclosureRequest]] = {}
        self._last_problem: Optional[str] = None

    def receive(self, listed: Any) -> None:
        """Lista, așa cum a venit de la server; None dacă lipsește."""
        self._report_problem(_problem_with(listed))
        if not isinstance(listed, list):
            listed = []

        current: Dict[str, Optional[DisclosureRequest]] = {}
        for raw in listed[:MAX_LISTED_REQUESTS]:
            try:
                content = json.dumps(raw, sort_keys=True)
                if content in self._last_list:
                    current[content] = self._last_list[content]
                elif content not in current:
                    current[content] = read_request(raw, self._logger)
                self._hand_over(current[content])
            except Exception:
                # O excepție scăpată de aici ar opri tot agentul, nu doar cererea.
                # Serverul o repetă, deci se încearcă din nou la heartbeat-ul următor.
                self._logger.exception("Could not take over a disclosure request")
        self._last_list = current

    def _hand_over(self, request: Optional[DisclosureRequest]) -> None:
        if request is None:
            return
        # Ordinea contează. Firul de calcul salvează răspunsul și abia apoi uită
        # cererea. Căutată întâi pe disc, una terminată chiar între cele două
        # verificări n-ar fi găsită nicăieri și s-ar calcula din nou.
        if self._worker.is_open(request.request_id):
            return
        if self._spool.has_answer(request.request_id):
            return
        if self._worker.submit(request):
            self._logger.info(
                "Disclosure request %s for %s taken over",
                request.request_id,
                request.tier,
            )

    def _report_problem(self, problem: Optional[str]) -> None:
        """O singură dată, cât problema rămâne aceeași."""
        if problem is not None and problem != self._last_problem:
            self._logger.warning("%s", problem)
        self._last_problem = problem


def _problem_with(listed: Any) -> Optional[str]:
    if listed is None:
        return None
    if not isinstance(listed, list):
        return "Ignoring disclosure_requests from server: it is not a list."
    if len(listed) > MAX_LISTED_REQUESTS:
        return (
            f"The server listed {len(listed)} disclosure requests; "
            f"only the first {MAX_LISTED_REQUESTS} are read."
        )
    return None
