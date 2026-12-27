"""
Dispatcher de evenimente — consumatorul cozii persistente (store-and-forward).
==============================================================================

Rulează pe un thread dedicat și golește EventSpool către serverul EDR:

    1. Citește cele mai vechi evenimente din coadă (peek, fără ștergere).
    2. Pe rând, scrie pe disc că trimiterea unuia începe, apoi îl trimite
       prin transport (POST /api/events).
    3. Șterge fiecare eveniment DOAR după răspuns de succes (at-least-once).

Politica de erori — cheia întregii corecturi:

    AgentNotRegisteredError (HTTP 404 — serverul a pierdut agentul):
        Stare TEMPORARĂ. Evenimentele rămân în coadă, dispatcher-ul face
        backoff, iar heartbeat-ul existent va re-înregistra agentul (fie
        prin directiva 'reregister', fie prin propriul 404). După
        re-înregistrare, coada se golește de la sine. Nimic nu se pierde.

    TransportError (rețea căzută, timeout, 5xx):
        Stare temporară. Identic: evenimentele rămân în coadă și se
        reîncearcă cu exponential backoff + jitter (reutilizăm
        HeartbeatBackoffController, deci și aici evităm thundering herd).

    AuthenticationError (HTTP 401 — identitate nerecunoscută):
        Stare temporară din punctul de vedere al cozii. Evenimentele rămân
        pe disc, se face backoff, iar alarma escaladează pe timp scurs
        (services/auth_alarm.py). Vezi mai jos de ce NU e tratat ca fatal.

    IdentityMismatchError (HTTP 403 — cheie validă, dar a altui agent):
        Nu se repară singur, deci se raportează la ERROR de la prima
        apariție. Coada rămâne totuși intactă: evenimentele sunt reale și
        aparțin acestei mașini; doar credențiala e greșită.

    FatalTransportError (422 etc. — respins definitiv):
        Evenimentul respectiv nu va fi acceptat niciodată (ex: payload
        invalid). Este eliminat individual și logat ca eroare, altfel ar
        bloca la nesfârșit restul cozii (problema clasică "poison message").

    MalformedResponseError (2xx, dar corpul JSON nu e obiect):
        Evenimentul se consideră LIVRAT. Codul 2xx confirmă acceptarea, iar
        dispatcher-ul nu folosește corpul la nimic. Retrimiterea ar bloca
        coada în spatele unui eveniment pe care serverul îl are deja și ar
        produce duplicate. Cazul se loghează la WARNING. Un 2xx care nu e JSON
        deloc rămâne TransportError simplu: nu confirmă livrarea.

Răspunsurile la cererile de dovezi (contracts/PROTOCOL.md §6.4):
    Pleacă pe același fir, înaintea fiecărui eveniment. Puse în spatele unei cozi
    adunate într-o pană lungă, ar expira pe server. Firul unic înseamnă cel mult un
    mesaj al lui pe drum.

    Fiecare rută are pauza și alarma ei (services/delivery_route.py), deci cât una
    așteaptă, cealaltă continuă.

Din corpul unui răspuns se citește doar next_action (§6.6):
    `request_pending` înseamnă că serverul are o cerere pentru agent, iar ea vine
    prin heartbeat. Dispatcher-ul doar anunță. Orice altceva, inclusiv lipsa
    câmpului la un server mai vechi, nu cere nimic.

De ce eșecurile de autentificare NU golesc coada, nici măcar cu plafon:
    Criteriul de eliminare e „proprietate a mesajului". Un payload invalid e
    stricat oricând l-ai trimite; un 401 descrie relația agent–server la
    momentul cererii. Confundându-le, o cheie greșită timp de câteva minute ar
    fi șters ireversibil tot ce era în coadă, câte un eveniment pe rând.

    Consecința de securitate e și mai directă: dacă spargerea autentificării ar
    duce la ștergerea cozii, atunci pe un endpoint compromis „strică cheia" ar
    deveni o metodă de a face dovezile să dispară de la sine. Coada crește, și e
    corect să crească; plafonul general al spool-ului rămâne un pas separat, cu
    propriile lui compromisuri.
"""

import logging
import threading
import time
from typing import Any, Callable, Dict, Optional

from services.agent_credentials import AgentCredentials
from services.auth_alarm import (
    DEFAULT_FIRST_ALARM_SECONDS,
    DEFAULT_REPEAT_ALARM_SECONDS,
    AuthFailureAlarm,
)
from services.delivery_route import DeliveryRoute
from services.event_spool import EventSpool, EventSpoolError
from services.stop_signal import StopSignal
from services.transport import (
    AgentNotRegisteredError,
    AuthenticationError,
    FatalTransportError,
    IdentityMismatchError,
    MalformedResponseError,
    RequestGoneError,
    TransportError,
    send_disclosure_answer,
    send_event,
)


DEFAULT_BATCH_SIZE = 20
DEFAULT_IDLE_POLL_SECONDS = 2.0

_REQUEST_PENDING = "request_pending"

_EVENTS_MAX_DELAY_SECONDS = 300.0
# Serverul uită o cerere după 5 minute, deci o pauză la fel de lungă ar pierde
# răspunsul chiar dacă ruta și-a revenit.
_ANSWERS_MAX_DELAY_SECONDS = 60.0


class EventDispatcher(threading.Thread):
    """
    Thread-ul care livrează evenimentele din coada persistentă către server.

    Producătorul (watchdog) și consumatorul (acest thread) comunică exclusiv
    prin EventSpool; wake() este doar o optimizare de latență — fără ea,
    evenimentele noi ar fi preluate oricum la următorul ciclu de polling.
    """

    def __init__(
        self,
        spool: EventSpool,
        server_url: str,
        agent_id: str,
        stop_event: StopSignal,
        logger: Optional[logging.Logger] = None,
        batch_size: int = DEFAULT_BATCH_SIZE,
        idle_poll_seconds: float = DEFAULT_IDLE_POLL_SECONDS,
        credentials: Optional[AgentCredentials] = None,
        auth_alarm_first_seconds: float = DEFAULT_FIRST_ALARM_SECONDS,
        auth_alarm_repeat_seconds: float = DEFAULT_REPEAT_ALARM_SECONDS,
        clock: Callable[[], float] = time.monotonic,
        on_request_pending: Callable[[], None] = lambda: None,
    ):
        super().__init__(name="edr-event-dispatcher", daemon=True)

        self.spool = spool
        self.server_url = server_url
        self.stop_event = stop_event
        self.logger = logger or logging.getLogger(__name__)
        self.batch_size = batch_size
        self.idle_poll_seconds = idle_poll_seconds
        self._on_request_pending = on_request_pending

        # Obiectul, nu valoarea: cheia poate fi reemisă în timpul rulării (o
        # reînrolare declanșată de directiva 'reregister'), iar dispatcher-ul
        # trebuie să o vadă imediat. Citită o dată la construcție, ar fi rămas
        # blocat pe cea veche și ar fi luat 401 la nesfârșit.
        self.credentials = credentials

        self._wakeup = threading.Event()
        self._events = DeliveryRoute(
            "Event delivery",
            agent_id,
            _EVENTS_MAX_DELAY_SECONDS,
            AuthFailureAlarm(
                channel="Event delivery",
                first_alarm_seconds=auth_alarm_first_seconds,
                repeat_alarm_seconds=auth_alarm_repeat_seconds,
                logger=self.logger,
                clock=clock,
            ),
            self.logger,
            clock,
        )
        self._answers = DeliveryRoute(
            "Evidence delivery",
            agent_id,
            _ANSWERS_MAX_DELAY_SECONDS,
            AuthFailureAlarm(
                channel="Evidence delivery",
                first_alarm_seconds=auth_alarm_first_seconds,
                repeat_alarm_seconds=auth_alarm_repeat_seconds,
                logger=self.logger,
                clock=clock,
                consequence="Evidence requests from the server go unanswered.",
            ),
            self.logger,
            clock,
        )

    @property
    def agent_key(self) -> Optional[str]:
        """Cheia curentă, citită la fiecare cerere. Vezi nota din __init__."""
        return self.credentials.agent_key if self.credentials is not None else None

    def _reload_credentials(self, route: DeliveryRoute) -> None:
        """
        Recitește credențialele după un refuz, ca reîncercarea să poată reuși.

        Fără pasul ăsta, dispatcher-ul ar relua la nesfârșit cu exact aceeași
        credențială respinsă: singura cale prin care coada s-ar goli după o
        reparație ar fi repornirea procesului agent — adică fix ce nu vrem, cât
        timp firul de hashing și cel de observare rulează și produc evenimente.
        """
        if self.credentials is None:
            return

        if self.credentials.refresh_from_disk():
            self.logger.warning(
                "%s: credentials changed on disk and were picked up; "
                "the next delivery attempt will use them.",
                route.name,
            )

    def _describe_backlog(self) -> str:
        """
        Detaliul atașat alarmelor: cât s-a adunat pe disc între timp.

        Se calculează leneș, doar când o alarmă chiar se emite — o interogare a
        cozii la fiecare eșec ar fi cost pur.
        """
        pending = self._safe_pending_count()

        if pending < 0:
            return "The spool could not be queried for its depth."

        return f"{pending} event(s) are waiting in the local spool."

    def wake(self) -> None:
        """Trezește dispatcher-ul imediat (apelat de producător după enqueue)."""
        self._wakeup.set()

    def stop(self) -> None:
        """
        Deblochează orice așteptare internă pentru un shutdown responsiv.
        Oprirea efectivă este dictată de stop_event (partajat cu agentul).
        """
        self._wakeup.set()

    def run(self) -> None:
        self.logger.info(
            "Event dispatcher started. Pending events in spool: %d.",
            self._safe_pending_count(),
        )

        while not self.stop_event.is_set():
            try:
                dispatched_count = self._dispatch_batch()
            except EventSpoolError as error:
                self.logger.error("Event spool unavailable: %s", error)
                self._wait(self.idle_poll_seconds)
                continue

            if dispatched_count == 0 and not self.stop_event.is_set():
                self._wait(self.idle_poll_seconds)

        self.logger.info(
            "Event dispatcher stopped. Events left in spool for next run: %d.",
            self._safe_pending_count(),
        )

    def _dispatch_batch(self) -> int:
        """
        Trimite un lot de evenimente în ordinea cozii (FIFO).

        Returnează numărul de evenimente livrate cu succes. La prima eroare
        temporară se oprește lotul, iar evenimentele își așteaptă reîncercarea —
        ordinea lor este astfel păstrată. Răspunsurile pleacă și în acest timp.
        """
        self._dispatch_answers()
        if not self._events.is_due():
            return 0

        batch = self.spool.peek_batch(self.batch_size)
        if not batch:
            return 0

        sent_count = 0

        for row_id, event_payload in batch:
            self._dispatch_answers()
            if self.stop_event.is_set():
                break

            # Aici, nu pentru tot lotul la citire: dacă trimiterea se oprește la
            # primul eveniment, restul n-au plecat și nu trebuie să pară plecate.
            # Dacă marcajul nu se poate scrie, evenimentul nu pleacă: eroarea
            # ajunge la run(), iar el rămâne în coadă.
            self.spool.mark_dispatch_started(row_id)

            try:
                # try-ul interior nu e un except separat, deliberat: un 2xx cu
                # corp malformat trebuie să treacă prin EXACT aceeași cale de
                # succes ca un 2xx normal (mark_sent, contor, resetarea
                # backoff-ului și a alarmei). O copie a acestor linii într-o
                # ramură proprie s-ar putea desincroniza tăcut de original,
                # cum s-a întâmplat cu cele două căi de reînregistrare (#10, #11).
                try:
                    response = send_event(
                        self.server_url, event_payload, agent_key=self.agent_key
                    )
                except MalformedResponseError as error:
                    self.logger.warning(
                        "Spooled event id=%d accepted by server, but the response "
                        "body is unusable (%s). Treating it as delivered.",
                        row_id,
                        error,
                    )
                    response = None

                self.spool.mark_sent(row_id)
                sent_count += 1
                self._events.succeeded()
                self.logger.info(
                    "Dispatched spooled event id=%d (%s). Server response: %s",
                    row_id,
                    event_payload.get("event_type", "unknown"),
                    response,
                )
                self._follow_next_action(response)

            except FatalTransportError as error:
                # Respins definitiv (ex: 422 payload invalid). Eliminăm DOAR
                # acest eveniment, ca să nu blocheze restul cozii. Mesajul vine
                # după ștergere: dacă ea eșuează, evenimentul rămâne în coadă,
                # iar respingerea se loghează din nou la încercarea următoare.
                self.spool.mark_rejected(row_id)
                self.logger.error(
                    "Spooled event id=%d permanently rejected by server and dropped: %s",
                    row_id,
                    error,
                )

            except TransportError as error:
                # Coada rămâne intactă și lotul se oprește: următorul eveniment
                # ar pleca în aceleași condiții, deci ar produce doar încă un eșec.
                self._handle_temporary_failure(
                    self._events, error, f"spooled event id={row_id}"
                )
                self.spool.record_attempt(row_id)
                break

        return sent_count

    def _dispatch_answers(self) -> None:
        """
        Trimite răspunsurile la cererile de dovezi, în ordine.

        După un eșec temporar răspunsul rămâne în coadă, primul la rând.
        """
        while self._answers.is_due() and not self.stop_event.is_set():
            queued = self.spool.next_answer()
            if queued is None:
                break

            row_id, payload = queued
            label = (
                f"answer to disclosure request {payload.get('request_id')} "
                f"({payload.get('outcome')})"
            )
            try:
                response = send_disclosure_answer(
                    self.server_url, payload, agent_key=self.agent_key
                )
            except (MalformedResponseError, RequestGoneError) as error:
                # Încheiat în ambele cazuri: un 2xx confirmă primirea oricum ar
                # arăta corpul, iar la 410 nu mai așteaptă nimeni răspunsul.
                self.spool.finish_answer(row_id)
                self.logger.warning("Finished the %s: %s", label, error)
            except FatalTransportError as error:
                self.spool.finish_answer(row_id)
                self.logger.error("The %s was rejected and dropped: %s", label, error)
                continue
            except TransportError as error:
                self._handle_temporary_failure(self._answers, error, label)
                break
            else:
                self.spool.finish_answer(row_id)
                self.logger.info("Delivered the %s", label)
                self._follow_next_action(response)

            self._answers.succeeded()

    def _follow_next_action(self, response: Optional[Dict[str, Any]]) -> None:
        if response and response.get("next_action") == _REQUEST_PENDING:
            self._on_request_pending()

    def _handle_temporary_failure(
        self, route: DeliveryRoute, error: TransportError, message: str
    ) -> None:
        """Un eșec după care mesajul rămâne în coadă, iar ruta lui așteaptă."""
        backlog = self._describe_backlog if route is self._events else None

        if isinstance(error, AuthenticationError):
            self._reload_credentials(route)
            route.refused_identity(error, detail_provider=backlog)
        elif isinstance(error, IdentityMismatchError):
            # ERROR de la prima apariție: spre deosebire de 401, nu există
            # scenariu în care așteptarea repară singură problema. Mesajele
            # aparțin totuși acestei mașini, doar cheia e a alteia.
            self._reload_credentials(route)
            route.refused_identity(error, logging.ERROR, backlog)
        elif isinstance(error, AgentNotRegisteredError):
            # Bucla de heartbeat reînregistrează agentul.
            self.logger.warning(
                "Server does not recognize this agent (%s). The %s stays queued "
                "until re-registration completes.",
                error,
                message,
            )
        else:
            self.logger.warning("Could not dispatch %s: %s", message, error)

        route.failed()

    def _wait(self, timeout: float) -> None:
        """Așteaptă, dar se trezește imediat la wake() sau stop()."""
        self._wakeup.wait(timeout=timeout)
        self._wakeup.clear()

    def _safe_pending_count(self) -> int:
        try:
            return self.spool.pending_count()
        except EventSpoolError:
            return -1