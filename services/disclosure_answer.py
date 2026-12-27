"""
Răspunsul agentului la o cerere de dovezi.
==========================================

Problema rezolvată:
    Fiecare întrebare are deja codul ei: forma cererii
    (services/disclosure_request.py), evenimentul raportat (EventSpool), plafonul
    din configurație și calculul (services/t1_evidence.py). Aici sunt puse în
    ordine și fiecare refuz își primește numele.

De ce contează ordinea (contracts/PROTOCOL.md §6.3):
    - o cerere pe care agentul nu știe s-o servească nu atinge nici baza, nici
      fișierul;
    - evenimentul se verifică înaintea plafonului: „nu am voie" despre un fișier
      neraportat ar fi un răspuns fals;
    - fișierul se deschide ultimul, doar pentru o cerere legitimă și permisă.

Ce primește apelantul:
    Un răspuns pentru orice cerere cu forma corectă, inclusiv când baza locală nu
    se poate citi. Cererile cu formă greșită sunt oprite înainte, de
    read_request(), fiindcă ele nu primesc răspuns.
"""

import base64
import logging
from typing import Dict, NamedTuple, Optional

from services.config_loader import VALID_DISCLOSURE_MAX_TIERS
from services.disclosure_request import TIERS, DisclosureRequest
from services.event_spool import EventSpool, EventSpoolError
from services.stop_signal import StopSignal
from services.t1_evidence import (
    AGENT_ERROR,
    MEMORY_LIMIT_BYTES,
    OK,
    TIMEOUT_SECONDS,
    compute_t1,
)


UNSUPPORTED = "unsupported"
REFUSED_UNKNOWN = "refused_unknown"
REFUSED_POLICY = "refused_policy"

# De la cea mai mică divulgare la cea mai mare.
_TIER_ORDER = ("T0",) + TIERS


class DisclosureAnswer(NamedTuple):
    """Vectorul și versiunea există doar când `outcome` e `ok`."""

    request_id: str
    outcome: str
    vector: Optional[bytes] = None
    extractor_version: Optional[str] = None
    # Rămâne pe agent: spune că merită reîncercat, nu face parte din răspuns.
    access_denied: bool = False


def build_answer_payload(agent_id: str, answer: DisclosureAnswer) -> Dict[str, str]:
    """
    Corpul lui POST /api/disclosures (contracts/wire-contract.json, disclosure_answer).

    Vectorul pleacă doar la `ok`, oricum ar arăta răspunsul primit: un refuz care
    ar duce și un vector ar divulga tocmai ce a refuzat. Un `ok` incomplet e o
    greșeală a agentului și se oprește aici, fiindcă serverul l-ar respinge.
    """
    payload = {
        "agent_id": agent_id,
        "request_id": answer.request_id,
        "outcome": answer.outcome,
    }
    if answer.outcome == OK:
        if not answer.vector or not answer.extractor_version:
            raise ValueError("an ok answer needs a vector and an extractor version")
        payload["vector"] = base64.b64encode(answer.vector).decode("ascii")
        payload["extractor_version"] = answer.extractor_version
    return payload


class DisclosureResponder:
    """Răspunde la câte o cerere. Nu reîncearcă și nu trimite nimic."""

    def __init__(
        self,
        spool: EventSpool,
        max_tier: str,
        stop_event: StopSignal,
        logger: logging.Logger,
        memory_bytes: int = MEMORY_LIMIT_BYTES,
        timeout_seconds: float = TIMEOUT_SECONDS,
    ):
        # Un plafon necunoscut nu are voie să devină tăcut unul mai permisiv.
        if max_tier not in VALID_DISCLOSURE_MAX_TIERS:
            raise ValueError(f"Unknown disclosure tier ceiling: {max_tier!r}")
        self._spool = spool
        self._max_tier = max_tier
        self._memory_bytes = memory_bytes
        self._timeout_seconds = timeout_seconds
        self._stop_event = stop_event
        self._logger = logger

    def answer(self, request: DisclosureRequest) -> DisclosureAnswer:
        """
        Răspunsul la o cerere cu forma corectă.

        Ridică doar LimitedProcessStopped, când agentul se oprește în timpul
        calculului: atunci nu există un rezultat, iar cererea rămâne fără răspuns.
        """
        if not request.is_supported:
            return self._without_evidence(request, UNSUPPORTED)

        try:
            event = self._spool.find_reported(request.client_event_id, request.sha256)
        except EventSpoolError as error:
            # Nu e un refuz: agentul nu știe dacă a raportat fișierul.
            self._logger.error(
                "Cannot look up event %s for a disclosure request: %s",
                request.client_event_id,
                error,
            )
            return DisclosureAnswer(request.request_id, AGENT_ERROR)

        if event is None:
            # Contorul ajută la explicarea refuzului: evenimentul poate să fi fost
            # raportat, dar uitat înainte de termen, când s-a umplut tabela.
            self._logger.warning(
                "Event %s is not one the server can ask about "
                "(%d reported file(s) forgotten early so far).",
                request.client_event_id,
                self._spool.reported_removed_early(),
            )
            return self._without_evidence(request, REFUSED_UNKNOWN)

        if _TIER_ORDER.index(request.tier) > _TIER_ORDER.index(self._max_tier):
            return self._without_evidence(request, REFUSED_POLICY)

        evidence = compute_t1(
            event,
            self._memory_bytes,
            self._timeout_seconds,
            self._stop_event,
            self._logger,
        )
        return DisclosureAnswer(
            request.request_id,
            evidence.outcome,
            evidence.vector,
            evidence.extractor_version,
            evidence.access_denied,
        )

    def _without_evidence(
        self, request: DisclosureRequest, outcome: str
    ) -> DisclosureAnswer:
        self._logger.info(
            "Disclosure request %s for %s answered with %s (ceiling %s)",
            request.request_id,
            request.tier,
            outcome,
            self._max_tier,
        )
        return DisclosureAnswer(request.request_id, outcome)
