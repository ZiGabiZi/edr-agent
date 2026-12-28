import logging
import signal
import threading
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler
from typing import Any, Dict, Callable, NamedTuple, Optional, TypeGuard
from uuid import uuid4
from pathlib import Path

from services.agent_credentials import AgentCredentials
from services.agent_identity import resolve_agent_id
from services.auth_alarm import (
    DEFAULT_FIRST_ALARM_SECONDS,
    DEFAULT_REPEAT_ALARM_SECONDS,
    AuthFailureAlarm,
)
from services.disclosure_answer import (
    DisclosureAnswer,
    DisclosureResponder,
    build_answer_payload,
)
from services.disclosure_intake import DisclosureIntake
from services.disclosure_worker import DisclosureWorker
from services.event_dispatcher import EventDispatcher
from services.event_spool import EventSpool, EventSpoolError
from services.file_event import FileEventCallback
from services.file_monitor import FileMonitor, FileMonitorError
from services.heartbeat_pace import HeartbeatPace
from services.incarnation import process_instance_id
from services.known_files import ChangeMarks
from services.backoff import HeartbeatBackoffController
from services.config_loader import ConfigError, load_config
from services.stop_signal import StopSignal
from services.system_info import collect_system_info
from services.transport import (
    AgentNotRegisteredError,
    AuthenticationError,
    FatalTransportError,
    IdentityConflictError,
    IdentityMismatchError,
    TransportError,
    check_server_health,
    register_agent,
    send_event,
    send_heartbeat,
)

_BASE_DIR = Path(__file__).resolve().parent
_LOG_FILE_PATH = _BASE_DIR / "agent.log"
_LOG_FILE_MAX_BYTES: int = 10 * 1024 * 1024
_LOG_FILE_BACKUP_COUNT: int = 5
_LOG_FORMAT = "%(asctime)s - [%(levelname)s] - %(message)s"


logger = logging.getLogger(__name__)

def configure_logging(
        log_file_path: Path = _LOG_FILE_PATH,
        level: int = logging.INFO,
) -> None:
    """
    Instalează jurnalizarea procesului: fișier rotativ + consolă.

    De ce nu la nivel de modul:
        `import agent` trebuie să fie inert. Configurarea executată la import
        deschidea agent.log din rădăcina repo-ului pentru *orice* proces care
        importă modulul, inclusiv colectarea testelor. Consecințele nu sunt
        cosmetice: handlerele se instalează pe root logger, deci prind
        înregistrările *oricărui* logger din proces — nu doar `agent.logger`,
        ci și cele din services/, care propagă implicit. O rulare de teste
        suficient de zgomotoasă poate împinge fișierul peste pragul de 10 MB
        și roti date forensice reale, iar pe Windows handle-ul rămâne deschis
        pe același fișier în care scrie un agent aflat în producție.

        Efectele de proces aparțin punctului de intrare, nu importului. De
        aceea funcția este apelată din main(), iar run_agent() rămâne apelabil
        din teste fără să atingă jurnalul operatorului.

    force=True:
        Procesul agent își asumă integral jurnalizarea. Fără el, basicConfig()
        nu face nimic dacă root logger-ul are deja un handler pus de altcineva
        (un wrapper de serviciu, o bibliotecă), iar rezultatul ar fi absența
        tăcută a lui agent.log — exact tipul de eșec pe care un agent EDR nu
        și-l permite. Tot force=True face funcția sigură la un al doilea apel:
        handlerele vechi sunt închise, nu duplicate.

    errors="backslashreplace":
        Un nume de fișier Windows poate conține un surogat nepereche, care nu
        se poate scrie în UTF-8. Implicit, linia care îl conține lipsea cu
        totul din agent.log și apărea doar pe consolă, tocmai la mesajele despre
        un fișier cu probleme. Acum surogatul se scrie ca text (\\ud800). E aici,
        nu la fiecare mesaj, ca un mesaj adăugat mai târziu să nu se poată pierde.
        """
    logging.basicConfig(
        level=level,
        format=_LOG_FORMAT,
        handlers=[
            RotatingFileHandler(
                log_file_path,
                maxBytes=_LOG_FILE_MAX_BYTES,
                backupCount=_LOG_FILE_BACKUP_COUNT,
                encoding="utf-8",
                errors="backslashreplace",
            ),
            logging.StreamHandler(),
        ],
        force=True,
    )


# ---------------------------------------------------------------------------
# Parametri pentru faza de startup (mai agresivi — serverul trebuie găsit rapid)
# ---------------------------------------------------------------------------

_STARTUP_BASE_DELAY_SECONDS: float = 5.0
_STARTUP_MAX_DELAY_SECONDS: float = 60.0
_STARTUP_WARN_AFTER_RETRIES: int = 15

def ensure_agent_instance_id(config: Dict[str, Any]) -> str:
    """
    Fixează în config incarnarea rulării curente și o returnează.

    Incarnarea e stabilită într-un singur loc, services/incarnation.py. De acolo
    o citesc atât funcția asta, care o pune în config pentru builderii de
    payload, cât și transportul, care o pune pe antetul de contabilizare. Toți
    builderii de payload doar *citesc* valoarea din config, niciodată nu o
    produc.

    Două proprietăți sunt obligatorii, iar ambele derivă din felul în care
    serverul interpretează câmpul:

      - stabilă pe durata unei rulări. Apelurile repetate întorc aceeași valoare,
        pentru că valoarea aparține procesului, nu apelului. Dacă fiecare apel ar
        genera un UUID nou, serverul ar vedea o repornire la fiecare heartbeat.

      - diferită între rulări. De aceea o valoare venită din config.json este
        ignorată deliberat: fiind fixă pe disc, ar fi identică la fiecare pornire,
        serverul n-ar mai observa nicio schimbare, iar detecția de repornire ar
        fi dezactivată permanent — exact eșecul tăcut pe care îl prevenim aici.
    """
    instance_id = process_instance_id()
    stale_instance_id = config.get("agent_instance_id")

    if stale_instance_id is not None and stale_instance_id != instance_id:
        logger.warning(
            "Ignoring agent_instance_id=%r found in configuration: the incarnation "
            "identifies the running process and is generated at startup. A fixed "
            "value on disk would be identical across runs and would permanently "
            "disable restart detection.",
            stale_instance_id,
        )

    config["agent_instance_id"] = instance_id
    return instance_id


def _require_agent_instance_id(config: Dict[str, Any]) -> str:
    """
    Citește incarnarea din config, refuzând absența ei.

    De ce eroare și nu None: o incarnare lipsă nu doar dezactivează detecția de
    repornire, ci transformă heartbeat-urile valide în date aruncate. Serverul
    sare complet peste ramura de repornire (`if instance_id is not None`) și
    evaluează doar secvența. Rularea nouă începe de la sequence=1, în timp ce pe
    server e memorat last_sequence de la rularea precedentă — de ordinul miilor
    după câteva ore. Fiecare heartbeat cade pe ramura `sequence < last_sequence`,
    e clasificat drept pachet reordonat și ignorat, fără ca last_sequence să
    avanseze. Agentul apare online (last_seen se actualizează necondiționat,
    înaintea oricărei ramificații), dar continuitatea nu mai e urmărită deloc
    până când contorul local ajunge din urmă valoarea de pe server.

    O excepție se vede la primul heartbeat. Tăcerea nu se vede niciodată.
    """
    instance_id = config.get("agent_instance_id")

    if not isinstance(instance_id, str) or not instance_id.strip():
        raise ValueError(
            f"agent_instance_id missing or empty in configuration "
            f"(got {instance_id!r}). The incarnation must be established with "
            f"ensure_agent_instance_id(config) before any payload is built."
        )

    return instance_id


# ---------------------------------------------------------------------------
# Funcții de construire a payload-urilor
# ---------------------------------------------------------------------------

def build_agent_registration_payload(
    config: Dict[str, Any],
    system_info: Dict[str, Any],
) -> Dict[str, Any]:
    """Construiește payload-ul trimis către server pentru înregistrarea agentului."""
    return {
        "agent_id": config.get("agent_id", "unknown_agent"),
        "hostname": system_info.get("hostname"),
        "operating_system": system_info.get("operating_system"),
        "ip_address": system_info.get("ip_address"),
        "agent_version": config.get("agent_version"),
        "machine_id_type": system_info.get("machine_id_type"),
        "machine_id_hash": system_info.get("machine_id_hash"),
        "architecture": system_info.get("architecture"),
        "os_architecture": system_info.get("os_architecture"),
    }


def build_startup_event_payload(config: Dict[str, Any]) -> Dict[str, Any]:
    """Construiește evenimentul inițial trimis de agent după pornire."""
    current_time = datetime.now(timezone.utc).isoformat()
    
    return {
        "client_event_id": str(uuid4()),
        "agent_id": config.get("agent_id", "unknown_agent"),
        "agent_instance_id": _require_agent_instance_id(config),
        "event_type": "agent_startup",
        "occurred_at": current_time,
        "description": f"Agent started successfully at {current_time}",
    }


def build_shutdown_event_payload(config: Dict[str, Any]) -> Dict[str, Any]:
    """Construiește evenimentul trimis la oprirea controlată a agentului."""
    current_time = datetime.now(timezone.utc).isoformat()

    return {
        "client_event_id": str(uuid4()),
        "agent_id": config.get("agent_id", "unknown_agent"),
        "agent_instance_id": _require_agent_instance_id(config),
        "event_type": "agent_shutdown",
        "occurred_at": current_time,
        "description": f"Agent stopped manually at {current_time}",
    }


# Vocabularul câmpului monitoring din heartbeat (contract v11). Orice valoare
# în afară de MONITORING_ACTIVE înseamnă că endpoint-ul NU e supravegheat
# complet. MONITORING_PARTIAL (v11): pipeline-ul merge, dar doar peste o parte
# din directoarele configurate (lipsă la pornire sau pierdute în rulare).
MONITORING_ACTIVE = "active"
MONITORING_PARTIAL = "partial"
MONITORING_SPOOL_UNAVAILABLE = "spool_unavailable"
MONITORING_MONITOR_UNAVAILABLE = "monitor_unavailable"
MONITORING_STOPPED = "stopped"


def assess_monitoring(
    event_spool: Optional[EventSpool],
    file_monitor: Optional[FileMonitor],
    event_dispatcher: Optional[EventDispatcher],
) -> str:
    """
    Răspunde la „supraveghează agentul ăsta ceva, acum?".

    Se apelează la fiecare heartbeat, nu o dată la pornire. Primele două
    stări se fixează la pornire, dar a treia apare oricând: un fir mort în
    pipeline oprește supravegherea fără nicio altă urmă, iar agentul rămâne
    "online" pe server.

    Dispecerul intră în verificare deși nu observă nimic: mort, evenimentele
    se strâng în spool și nu mai pleacă, iar pentru server endpoint-ul e la fel
    de orb. O pană de rețea NU ajunge aici — dispecerul rămâne viu în backoff.

    "partial" vine ultimul: un fir mort orbește toată zona, deci "stopped"
    are prioritate peste un director lipsă.
    """
    if event_spool is None:
        return MONITORING_SPOOL_UNAVAILABLE

    if file_monitor is None:
        return MONITORING_MONITOR_UNAVAILABLE

    if not file_monitor.pipeline_alive():
        return MONITORING_STOPPED

    if event_dispatcher is None or not event_dispatcher.is_alive():
        return MONITORING_STOPPED

    if not file_monitor.covers_all_directories():
        return MONITORING_PARTIAL

    return MONITORING_ACTIVE


def _monitoring_not_wired() -> str:
    """
    Implicitul buclei de heartbeat pornite fără pipeline de fișiere.

    Partea sigură, deliberat: o buclă care nu știe nimic despre monitor nu are
    voie să afirme "active". Un implicit "active" ar fi exact minciuna pe care
    câmpul există s-o oprească.
    """
    return MONITORING_MONITOR_UNAVAILABLE


def acknowledge_monitoring_delivery(
    file_monitor: Optional[FileMonitor], delivered_state: str
) -> None:
    """
    Serverul a primit un heartbeat cu delivered_state: zăvorul pierderilor
    se poate deschide.

    Doar pentru "partial". Starea asta e singura care raportează pierderile
    și singura care vine după evaluarea zăvorului (assess_monitoring cheamă
    covers_all_directories() ultimul). Un "stopped" livrat nu spune nimic
    despre pierderile din zăvor. Mai mult, evaluarea notată atunci poate veni
    de la un heartbeat mai vechi, care a eșuat.
    """
    if file_monitor is not None and delivered_state == MONITORING_PARTIAL:
        file_monitor.acknowledge_reported_losses()


def _no_monitoring_acknowledgement(delivered_state: str) -> None:
    """Perechea lui _monitoring_not_wired: fără monitor nu e zăvor de deschis."""


def _disclosures_not_wired(listed: Any) -> None:
    """Fără coada locală nu există fișiere raportate, deci nici ce răspunde."""


def build_heartbeat_payload(
    config: Dict[str, Any], sequence: int, monitoring: str
) -> Dict[str, Any]:
    """
    Construiește payload-ul unui heartbeat.

    Numele cheilor trebuie să corespundă *exact* câmpurilor din HeartbeatRequest
    de pe server (app/schemas/heartbeat.py). Pydantic aruncă la validare cheile
    pe care schema nu le declară, așa că o cheie scrisă greșit nu oprește nimic:
    câmpul rămâne pur și simplu None pe server, iar logica ce depinde de el
    (detecția de repornire prin schimbarea incarnării) nu se declanșează
    niciodată. Serverul loghează acum cheia necunoscută (app/schemas/wire.py),
    dar abia după ce payload-ul greșit a fost deja trimis într-o rulare reală.
    De aceea perechea (builder, schemă) rămâne acoperită de test, care o prinde
    la commit — vezi tests/test_heartbeat_payload.py.
    Incarnarea este citită strict (_require_agent_instance_id): un config fără
    ea oprește construcția payload-ului în loc să emită None. Motivul detaliat
    al acestei stricteți e documentat în _require_agent_instance_id.
    monitoring nu are valoare implicită din același motiv: un implicit
    "active" ar raporta supraveghere exact când ea lipsește (assess_monitoring).
    """
    return {
        "agent_instance_id": _require_agent_instance_id(config),
        "sequence": sequence,
        "agent_version": config.get("agent_version"),
        "monitoring": monitoring,
    }


def build_file_event_callback(
    spool: EventSpool,
    dispatcher: EventDispatcher,
) -> FileEventCallback:
    """
    Construiește callback-ul apelat de FileMonitor pentru fiecare eveniment de fișier.

    Callback-ul NU mai trimite pe rețea de pe thread-ul observer-ului watchdog:
    doar persistă evenimentul în coada locală și trezește dispatcher-ul.
    Consecințe:
      - un server picat sau un agent neînregistrat nu mai pierde evenimente —
        ele așteaptă pe disc până când livrarea redevine posibilă;
      - thread-ul observer-ului nu mai este blocat de timeout-uri HTTP (până
        la 5s per eveniment în implementarea anterioară).
    """
    def file_event_callback(
        event_payload: Dict[str, Any], marks: Optional[ChangeMarks]
    ) -> None:
        spool.enqueue(event_payload, marks)
        dispatcher.wake()

    return file_event_callback


def start_disclosure_worker(
    config: Dict[str, Any],
    spool: EventSpool,
    dispatcher: EventDispatcher,
    stop_event: StopSignal,
) -> DisclosureWorker:
    """
    Pornește firul care servește cererile de dovezi.

    Răspunsul trece prin coada de pe disc, ca evenimentele: serverul poate fi
    oprit exact când calculul s-a terminat.
    """
    def on_answer(answer: DisclosureAnswer) -> None:
        spool.enqueue_answer(build_answer_payload(config["agent_id"], answer))
        dispatcher.wake()

    worker = DisclosureWorker(
        DisclosureResponder(spool, config["disclosure_max_tier"], stop_event, logger),
        on_answer,
        stop_event,
        logger,
    )
    worker.start()
    return worker


def log_system_info(system_info: Dict[str, Any]) -> None:
    """Înregistrează în log informațiile colectate despre endpoint."""
    logger.info("Collected system information:")
    logger.info(f"  Hostname: {system_info.get('hostname')}")
    logger.info(f"  Operating system: {system_info.get('operating_system')}")
    logger.info(f"  IP address: {system_info.get('ip_address')}")
    logger.info(f"  Architecture: {system_info.get('architecture')}")
    logger.info(f"  OS architecture: {system_info.get('os_architecture')}")
    logger.info(f"  Machine ID type: {system_info.get('machine_id_type')}")
    logger.info(f"  Machine ID hash: {system_info.get('machine_id_hash')}")


# ---------------------------------------------------------------------------
# Faza de startup — rezistentă la serverul picat la pornirea agentului
# ---------------------------------------------------------------------------

def build_agent_credentials(config: Dict[str, Any]) -> AgentCredentials:
    """
    Construiește obiectul de credențiale și îl încarcă de pe disc.

    Căile pot fi mutate din config.json (agent_key_path, enrollment_secret_path)
    — util când agentul rulează ca serviciu și secretele trebuie să stea într-un
    director cu ACL propriu, nu lângă cod. Cheile absente înseamnă „folosește
    implicitul modulului", exact ca la reglajele fluxului de fișiere.
    """
    credentials = AgentCredentials(
        agent_key_path=config.get("agent_key_path"),
        enrollment_secret_path=config.get("enrollment_secret_path"),
        logger=logger,
    )
    credentials.load()

    return credentials


class AuthAlarmSettings(NamedTuple):
    """
    Pragurile alarmei de autentificare, citite din config.

    Tip propriu, nu Dict[str, float], pentru că valorile astea ajung în
    constructorul lui AuthFailureAlarm. Un dicționar despachetat acolo cu **
    promite type checker-ului „orice parametru al constructorului, cu valoare
    float" — inclusiv `clock`, care așteaptă un Callable[[], float]. Promisiunea
    e falsă și nu poate fi verificată: dicționarul e opac la momentul apelului,
    deci o cheie scrisă greșit ar deveni TypeError abia la rulare, în bucla de
    înregistrare a unui agent din producție.

    Cu un NamedTuple, fiecare câmp are tipul lui, iar apelul le trece pe nume.
    """

    first_alarm_seconds: float
    repeat_alarm_seconds: float


def _auth_alarm_settings(config: Dict[str, Any]) -> AuthAlarmSettings:
    """Pragurile alarmei de autentificare, cu implicitele modulului."""
    return AuthAlarmSettings(
        first_alarm_seconds=float(
            config.get("auth_alarm_first_seconds", DEFAULT_FIRST_ALARM_SECONDS)
        ),
        repeat_alarm_seconds=float(
            config.get("auth_alarm_repeat_seconds", DEFAULT_REPEAT_ALARM_SECONDS)
        ),
    )


def _build_auth_alarm(
    channel: str,
    config: Dict[str, Any],
    subject: str = "authentication",
    remedy: str = "Check the agent key, the server key store and the clock.",
) -> AuthFailureAlarm:
    """
    Construiește alarma unui canal, cu pragurile din config.

    Există ca cele două bucle care ridică alarme — înregistrarea și heartbeat-ul
    — să nu repete fiecare aceeași legare de parametri. EventDispatcher NU o
    folosește deliberat: el primește pragurile ca numere, deci rămâne
    independent de forma fișierului de configurare.
    """
    settings = _auth_alarm_settings(config)

    return AuthFailureAlarm(
        channel=channel,
        first_alarm_seconds=settings.first_alarm_seconds,
        repeat_alarm_seconds=settings.repeat_alarm_seconds,
        logger=logger,
        subject=subject,
        remedy=remedy,
    )


def _reload_credentials_after_auth_failure(
    credentials: Optional[AgentCredentials],
    channel: str,
) -> None:
    """
    Recitește credențialele de pe disc după un refuz de autentificare.

    Momentul e ales, nu întâmplător: un eșec de autentificare e singura situație
    în care recitirea are sens, și e exact situația în care operatorul tocmai a
    pus fișierul la locul lui sau a înlocuit o cheie greșită. În rest, discul nu
    are ce să spună în plus față de memorie.

    Se loghează doar când chiar s-a schimbat ceva. O linie la fiecare
    reîncercare ar îneca exact alarma care trebuie citită.
    """
    if credentials is None:
        return

    if credentials.refresh_from_disk():
        logger.warning(
            "%s: credentials changed on disk and were picked up; the next attempt "
            "will use them.",
            channel,
        )


def _adopt_issued_credentials(
    register_response: Dict[str, Any],
    credentials: Optional[AgentCredentials],
) -> None:
    """
    Preia cheia emisă de server, dacă înregistrarea a fost o înrolare.

    Absența lui agent_key din răspuns NU e o eroare: înseamnă că serverul a
    acceptat cererea pe baza cheii pe care agentul o are deja (re-înregistrare)
    și, deliberat, nu rotește nimic. O rotație la fiecare restart de server ar
    schimba credențialele întregului parc din reflex, iar fereastra în care o
    scriere pe disc eșuată lasă agentul fără cheie s-ar deschide la fel de des.

    Consumarea secretului de înrolare se face DUPĂ adoptarea cheii, numai pe
    calea asta și numai dacă cheia a ajuns efectiv pe disc: „prima folosire
    reușită" înseamnă o cheie care supraviețuiește repornirii, nu una ținută
    în memoria procesului curent.

    Distincția e singura care ține agentul recuperabil. O cheie doar în memorie
    plus un secret șters = la următoarea pornire nu mai există nicio
    credențială, agentul refuză orice trimitere și îngrașă spool-ul local până
    când vine cineva să pună un fișier cu mâna. Secretul păstrat rămâne, ce-i
    drept, o capabilitate permanentă de a cere o cheie, dar e prețul corect pe
    o mașină care tocmai a arătat că nu poate scrie în directorul de
    credențiale.
    """
    if credentials is None:
        return

    issued_key = register_response.get("agent_key")

    if not isinstance(issued_key, str) or not issued_key.strip():
        return

    if credentials.adopt_agent_key(issued_key.strip()):
        credentials.consume_enrollment_secret()
        return

    logger.error(
        "The enrollment secret was kept on disk because the issued key could "
        "not be persisted. It remains a standing capability to request a key, "
        "but it is also the only way this endpoint can enroll again after a "
        "restart. Remove it by hand once the key file is writable."
    )


def register_agent_with_retry(
    config: Dict[str, Any],
    server_url: str,
    system_info: Dict[str, Any],
    stop_event: StopSignal,
    warn_after_retries: int = _STARTUP_WARN_AFTER_RETRIES,
    credentials: Optional[AgentCredentials] = None,
) -> bool:
    """
    Încearcă repetat să contacteze serverul și să înregistreze agentul,
    folosind exponential backoff cu jitter hibrid.

    NU emite evenimentul agent_startup: acela este construit și pus în coada
    persistentă o singură dată per proces, în run_agent(). Funcția poate fi
    astfel apelată în siguranță și la reînregistrare (directiva 'reregister'
    sau HTTP 404 la heartbeat), fără a genera evenimente false de pornire.

    Parametrii de backoff pentru startup sunt deliberat mai agresivi decât cei
    din heartbeat_loop (bază 5s, plafon 60s vs. bază=interval, plafon=300s),
    deoarece înregistrarea este critică pentru funcționarea agentului, iar
    operatorul se poate afla în așteptare activă.

    Bucla NU abandonează niciodată din cauza numărului de încercări: un server
    inaccesibil este o stare tranzitorie normală (endpoint pornit înaintea
    serverului, rețea izolată, mentenanță), nu un motiv de oprire a agentului.
    Abandonul ar goli inutil endpoint-ul de monitorizare — run_agent() sare
    peste heartbeat_loop și intră direct în finally, oprind file monitor-ul,
    dispatcher-ul și spool-ul. Singurele ieșiri sunt FatalTransportError
    (payload respins definitiv — reîncercarea nu poate ajuta) și setarea
    stop_event (oprire cerută explicit).

    Eșecurile de AUTENTIFICARE nu mai sunt printre ieșiri, deși erau înainte,
    când 401/403 intrau în FatalTransportError. Motivul e ce se pierdea:
    run_agent() pornește spool-ul și file monitor-ul ÎNAINTE de înregistrare,
    deci un agent care abandonează aici oprește colectarea locală de evenimente
    din cauza unei chei greșite. Cu retry + alarmă, evenimentele se adună pe
    disc și pleacă singure în clipa în care credențiala e reparată — iar
    operatorul e anunțat că trebuie reparată.

    Credențiale:
        Se prezintă cheia existentă dacă există, altfel secretul de înrolare.
        La un răspuns care conține agent_key (adică o înrolare, nu o
        re-înregistrare), cheia e adoptată, scrisă pe disc, iar secretul de
        înrolare e consumat — prima folosire reușită e și ultima.

    Args:
        config: Configurația agentului.
        server_url: URL-ul serverului EDR.
        system_info: Informațiile despre sistem colectate la pornire.
        stop_event: Semnal de oprire (StopSignal) — funcția doar îl
            interoghează și așteaptă pe el; nu îl setează niciodată.
            Dacă este setat, bucla se încheie fără a mai reîncerca.
        warn_after_retries: Pragul de eșecuri consecutive după care se loghează
                    o singură dată un avertisment de posibilă configurare
                    greșită. NU limitează numărul de reîncercări.
        credentials: Credențialele agentului. None înseamnă „trimite fără
                    antete de autentificare" — util în teste; contra unui
                    server cu autentificare pornită produce 401 la nesfârșit.

    Returns:
        True dacă înregistrarea a reușit complet.
        False dacă oprirea a fost solicitată înainte de reușita înregistrării,
        sau dacă a apărut o eroare permanentă (FatalTransportError).
    """
    logger.info(
        "Attempting to connect to EDR server at %s (startup backoff: base=%.0fs, max=%.0fs)...",
        server_url,
        _STARTUP_BASE_DELAY_SECONDS,
        _STARTUP_MAX_DELAY_SECONDS,
    )

    backoff = HeartbeatBackoffController(
        agent_id=config["agent_id"],
        base_delay=_STARTUP_BASE_DELAY_SECONDS,
        max_delay=_STARTUP_MAX_DELAY_SECONDS,
        logger=logger,
        channel="Registration",
    )

    auth_alarm = _build_auth_alarm("Registration", config)
    conflict_alarm = _build_auth_alarm(
        "Registration",
        config,
        subject="identity registration",
        remedy=(
            "The agent_id is claimed by another machine. Free it on the server, "
            "or give this endpoint a different one by deleting its identity file "
            "or setting agent_id in config.json."
        ),
    )

    while not stop_event.is_set():
        try:
            health_response = check_server_health(server_url)
            logger.info(f"Server health response: {health_response}")

            agent_payload = build_agent_registration_payload(config, system_info)
            register_response = register_agent(
                server_url,
                agent_payload,
                agent_key=credentials.agent_key if credentials else None,
                enrollment_secret=(
                    credentials.enrollment_secret if credentials else None
                ),
                # Încarnarea nu se mai dă aici. Pleacă pe ANTET, nu în corp,
                # pentru că contractul interzice câmpul în payload-ul de
                # înregistrare: ar suprascrie baseline-ul de repornire înainte
                # ca heartbeat-ul să-l compare (vezi
                # wire-contract.json::agent_register_request.notes). Antetul îl
                # pune transportul, din încarnarea procesului, la fel ca la
                # orice altă cerere. Vezi build_incarnation_header().
            )
            # Răspunsul conține cheia în clar exact o dată în viața ei. Se
            # loghează doar cheile dicționarului, nu conținutul: un log rotativ
            # pe disc, citit de oricine poate citi agent.log, ar anula complet
            # rostul permisiunilor puse pe fișierul de cheie.
            logger.info(
                "Register response fields: %s", sorted(register_response.keys())
            )

            _adopt_issued_credentials(register_response, credentials)

            auth_alarm.record_success()
            backoff.record_success()
            return True

        except (AuthenticationError, IdentityMismatchError) as error:
            # NU se abandonează. Vezi docstring-ul: abandonul ar opri și
            # colectarea locală de evenimente, care merge deja.
            #
            # Recitirea de aici e ce face din reîncercare o cale de recuperare
            # reală: cazul obișnuit e un endpoint proaspăt instalat pe care
            # cineva tocmai a pus fișierul cu secretul de înrolare. Fără ea,
            # agentul ar reîncerca la nesfârșit cu aceleași credențiale
            # inexistente, iar singura ieșire ar fi repornirea procesului.
            _reload_credentials_after_auth_failure(credentials, "registration")
            auth_alarm.record_failure(
                str(error),
                attempt_level=(
                    logging.ERROR
                    if isinstance(error, IdentityMismatchError)
                    else logging.WARNING
                ),
            )
            stop_event.wait(timeout=backoff.record_failure())

        except IdentityConflictError as error:
            # Un conflict de NUME nu are voie sa opreasca colectarea locala.
            # Vezi IdentityConflictError: clasificat fatal, facea ca aceasta
            # functie sa intoarca False, iar run_agent sa sara peste heartbeat
            # direct in finally, oprind monitorul si spool-ul. Masina disparea
            # complet din consola, ceea ce nu se distinge de un endpoint oprit
            # sau compromis.
            #
            # ERROR de la prima aparitie, ca la 403: nu se repara singur, dar
            # se repara de un om, iar pana atunci evenimentele se aduna local.
            conflict_alarm.record_failure(str(error), attempt_level=logging.ERROR)
            stop_event.wait(timeout=backoff.record_failure())

        except FatalTransportError as error:
            logger.critical(f"Permanently rejected registration payload: {error}")
            logger.critical("Aborting startup loop. Manual intervention required.")
            return False

        except TransportError as error:
            logger.error(f"Startup connection failed: {error}")
            delay = backoff.record_failure()
            if backoff.consecutive_failures == warn_after_retries:
                logger.warning(
                    f"Agent failed to register after {warn_after_retries} attempts. "
                    "Possible misconfiguration. Continuing startup loop."
                )
            stop_event.wait(timeout=delay)

    logger.info("Startup loop exited: stop was requested before registration completed.")
    return False


# ---------------------------------------------------------------------------
# Bucla principală de heartbeat
# ---------------------------------------------------------------------------

# Cea mai rară cadență pe care o poate cere serverul: cât pauza maximă dintre
# reîncercări. Mai rar de atât, agentul nu s-ar mai deosebi de unul oprit.
MAX_HEARTBEAT_INTERVAL_SECONDS = 300


def _is_usable_heartbeat_interval(value: Any) -> TypeGuard[float]:
    """
    Decide dacă valoarea primită de la server poate deveni cadență de heartbeat.

    De ce nu e suficient isinstance(value, (int, float)):
        bool este subclasă de int în Python, deci isinstance(True, int) este
        True, iar True > 0 la fel. Un răspuns cu next_heartbeat_seconds: true
        trece verificarea și devine interval: stop_event.wait(timeout=True)
        așteaptă o secundă în loc de zece, iar backoff.base_delay ajunge 1.0,
        deci nici degradarea la cădere de rețea nu mai rărește traficul.
        Amplificarea nu e locală — valoarea vine de la server, deci tot parcul
        de agenți își schimbă cadența în același heartbeat.

    De ce există o limită de sus:
        Cu un interval uriaș, agentul ar tăcea zile întregi, deci serverul nu
        i-ar mai putea cere nimic. Un întreg de sute de cifre nici nu încape
        într-un float, iar excepția ar opri tot agentul. O valoare peste limită
        se ignoră, nu se taie la limită: cine a trimis-o nu e de crezut nici
        pentru 300 de secunde.

    De ce nu se bazează pe validarea serverului:
        Nu există. Agentul citește răspunsul cu dict.get(), fără niciun model
        (services/transport.py::send_heartbeat întoarce JSON-ul brut), iar pe
        server Pydantic în mod lax acceptă bool pentru un câmp int și îl
        coercionează tăcut la 1. Serverul actual trimite o constantă hardcodată,
        deci un `true` nu poate veni de la el azi; verificarea păzește restul —
        o versiune diferită de server, un proxy interpus, un server compromis.
        Canalul de comandă al unui agent EDR este o intrare neîncrezută.

    De ce TypeGuard și nu bool:
        response.get(...) are tipul `Any | None`, iar un predicat care întoarce
        bool nu spune nimic verificatorului de tipuri despre argumentul primit:
        după `current_interval = next_interval`, current_interval rămâne
        `Any | None`, iar float(current_interval) e semnalat ca posibil
        float(None) — în tot restul buclei, de la a doua iterație încolo.
        TypeGuard leagă rezultatul de tipul valorii verificate, deci îngustarea
        făcută aici se propagă în apelant. Este strict o adnotare: la rulare,
        funcția întoarce același bool. `float` acoperă și int-urile — în
        sistemul de tipuri, int este acceptat oriunde se cere float.
    """
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and 0 < value <= MAX_HEARTBEAT_INTERVAL_SECONDS
    )


def heartbeat_loop(
    config: Dict[str, Any],
    server_url: str,
    system_info: Dict[str, Any],
    heartbeat_interval_seconds: float,
    stop_event: StopSignal,
    credentials: Optional[AgentCredentials] = None,
    monitoring_state: Callable[[], str] = _monitoring_not_wired,
    monitoring_delivered: Callable[[str], None] = _no_monitoring_acknowledgement,
    receive_disclosure_requests: Callable[[Any], None] = _disclosures_not_wired,
    pace: Optional[HeartbeatPace] = None,
) -> None:
    """
    Rulează bucla principală a agentului cu exponential backoff și sleep responsiv.

    monitoring_state evaluează starea înainte de trimitere. monitoring_delivered
    primește starea doar după ce serverul a înregistrat heartbeat-ul. Un
    heartbeat eșuat sau unul la care serverul nu-l mai are pe agent în
    registru nu confirmă nimic, deci o pierdere de director raportată în el
    pleacă din nou cu heartbeat-ul următor.

    receive_disclosure_requests primește lista cererilor de dovezi, neverificată.
    Doar le pune la rând, deci nu întârzie heartbeat-ul.

    pace ține pauza normală, pe care alt fir o poate grăbi când serverul are o
    cerere. Fără el, pauza e mereu întreagă.

    Diferența față de implementarea anterioară cu time.sleep():
        stop_event.wait(timeout=N) are semantică identică cu time.sleep(N) în
        condiții normale, dar se trezește *imediat* dacă stop_event este setat
        (Ctrl+C sau SIGTERM). Agentul devine astfel responsiv la comenzi de
        oprire chiar și în mijlocul unui delay de 300 de secunde. Pauza normală
        așteaptă și o grăbire, deci acolo oprirea cerută de alt fir se vede în
        cel mult jumătate de secundă; Ctrl+C o întrerupe tot imediat.

    Comportament în stare normală:
        Agentul trimite un heartbeat la fiecare heartbeat_interval_seconds
        (valoarea locală implicită, folosită doar până la primul răspuns).
        La succes, dacă serverul indică next_heartbeat_seconds în răspuns,
        acea valoare înlocuiește intervalul curent — serverul dictează astfel
        cadența întregului parc de agenți dintr-un singur loc. Dacă serverul
        nu trimite o valoare validă, agentul păstrează ultimul interval cunoscut.

    Comportament la eșec (server indisponibil):
        Eșec 1 → delay ≈ interval curent × 1  (ex: ~10s)
        Eșec 2 → delay ≈ interval curent × 2  (ex: ~20s)
        Eșec 3 → delay ≈ interval curent × 4  (ex: ~40s)
        ...până la plafonul maxim de 300 de secunde.
        La recuperarea conexiunii, intervalul revine imediat la valoarea normală.
    """
    logger.info(
        f"Starting heartbeat loop with interval={heartbeat_interval_seconds} seconds."
    )

    current_interval = heartbeat_interval_seconds
    if pace is None:
        pace = HeartbeatPace(stop_event)

    """
        Contor de secvență per proces: pornește de la 1 la fiecare lansare a agentului
        și crește monoton cu fiecare *încercare* de heartbeat, inclusiv cu cele care
        eșuează. Serverul îl folosește ca semnal de continuitate a încercărilor: un gol
        înseamnă încercări care nu au ajuns, iar o valoare mai mică decât ultima
        cunoscută, la un agent fără incarnare, înseamnă continuitate negarantabilă.

        Ce NU măsoară: durata unei pene. Încercările sunt distanțate de backoff-ul
        exponențial de mai jos (services/backoff.py), deci într-o cădere lungă contorul
        crește de câteva ori, nu o dată la fiecare interval de heartbeat. Numărul de
        ferestre ratate este derivat pe server din propriul ceas (last_seen), tocmai
        pentru că acest contor nu îl poate purta.
    """
    heartbeat_sequence = 0

    backoff = HeartbeatBackoffController(
        agent_id=config["agent_id"],
        base_delay=float(current_interval),
        logger=logger,
        channel="Heartbeat",
    )

    auth_alarm = _build_auth_alarm("Heartbeat", config)

    # Doar pentru log: o schimbare de stare se scrie o dată, nu la fiecare
    # heartbeat. Serverul are propria evidență (agent_monitoring_changed).
    last_monitoring: Optional[str] = None

    while not stop_event.is_set():
        try:
            heartbeat_sequence += 1
            monitoring = monitoring_state()
            if monitoring != last_monitoring:
                if monitoring == MONITORING_ACTIVE:
                    logger.info("File monitoring state reported to server: %s.", monitoring)
                else:
                    logger.error(
                        "File monitoring is NOT active (%s). Reporting it to the "
                        "server with every heartbeat.",
                        monitoring,
                    )
                last_monitoring = monitoring
            heartbeat_payload = build_heartbeat_payload(
                config, heartbeat_sequence, monitoring
            )
            pace.starting()
            response = send_heartbeat(
                server_url,
                config["agent_id"],
                heartbeat_payload,
                agent_key=credentials.agent_key if credentials else None,
            )
            # Cererile de dovezi se repetă la fiecare heartbeat, iar valorile lor nu
            # intră în jurnal. Pe cele preluate le scrie DisclosureIntake, o dată.
            shown = {
                name: value
                for name, value in response.items()
                if name != "disclosure_requests"
            }
            logger.info(f"Heartbeat response: {shown}")
            auth_alarm.record_success()

            # "unregistered" ajunge pe server, dar acolo nu există agent pe
            # care să se înregistreze tranziția (app/routes/heartbeat.py).
            # Confirmarea așteaptă primul heartbeat de după reînregistrare.
            if response.get("status") != "unregistered":
                monitoring_delivered(monitoring)

            receive_disclosure_requests(response.get("disclosure_requests"))

            directive = response.get("directive")
            if not isinstance(directive, dict):
                logger.warning(
                    "Ignoring malformed directive from server (%r). Treating as no action.",
                    directive
                )
                directive = {}
            action = directive.get("action", "none")
            """
                Calea activă de re-înregistrare. Serverul semnalează un agent
                necunoscut prin HTTP 200 cu status="unregistered" și directiva de
                mai jos, nu prin 404 (app/routes/heartbeat.py), tocmai ca să poată
                transporta în același răspuns și next_heartbeat_seconds.
                
                Ramura AgentNotRegisteredError de mai jos face același lucru pe
                varianta cu 404. Orice schimbare aici trebuie oglindită acolo —
                cealaltă cale nu se execută contra serverului actual, deci o
                divergență nu ar apărea în nicio rulare reală (#11). Echivalența
                lor este verificată în tests/test_heartbeat_payload.py.
            """
            if action == "reregister":
                logger.warning(
                    "Server requested re-registration of agent. Restarting startup loop..."
                )
                registered = register_agent_with_retry(
                    config, server_url, system_info, stop_event, credentials=credentials
                )

                if not registered:
                    logger.info("Re-registration aborted due to stop request.")
                    break

            elif action == "update_ruleset":
                logger.info("Server requested ruleset update. Implement update logic here.")

            next_interval = response.get("next_heartbeat_seconds")
            if _is_usable_heartbeat_interval(next_interval):
                if next_interval != current_interval:
                    logger.info(
                        f"Server adjusted heartbeat cadence: {current_interval}s -> {next_interval}s."
                    )
                current_interval = next_interval
                backoff.base_delay = float(current_interval)

            # O valoare prezentă, dar inutilizabilă, nu e același lucru cu absența
            # ei: cineva a trimis ceva, iar agentul a decis să nu asculte. Fără
            # linia asta, decizia rămâne invizibilă, iar diferența dintre un server
            # care dictează greșit și unul care nu dictează deloc se vede abia din
            # capturi de trafic. None rămâne tăcut — absența câmpului e păzită de
            # testele de contract, nu de log.
            elif next_interval is not None:
                logger.warning(
                    "Ignoring unusable next_heartbeat_seconds from server (%r). "
                    "Keeping current cadence of %ss.",
                    next_interval,
                    current_interval,
                )

            backoff.record_success()
            pace.wait(current_interval)

        except (AuthenticationError, IdentityMismatchError) as error:
            # Bucla NU se oprește, deși înainte se oprea: 401/403 intrau în
            # FatalTransportError, iar ramura de mai jos face return, ceea ce
            # însemna „niciun heartbeat până la repornirea procesului". Cu
            # autentificarea pornită, o rotație de cheie prinsă la mijloc ar fi
            # scos definitiv endpoint-ul din consolă, iar operatorul ar fi văzut
            # o mașină moartă în loc de o credențială greșită.
            _reload_credentials_after_auth_failure(credentials, "Heartbeat")
            auth_alarm.record_failure(
                str(error),
                attempt_level=(
                    logging.ERROR
                    if isinstance(error, IdentityMismatchError)
                    else logging.WARNING
                ),
            )
            stop_event.wait(timeout=backoff.record_failure())

        except FatalTransportError as error:
            logger.critical(f"Permanently rejected heartbeat payload: {error}")
            logger.critical("Aborting heartbeat loop. Manual intervention required.")
            return

        # Plasă de siguranță, nu calea curentă: serverul actual nu întoarce
        # niciodată 404 la heartbeat, ci directiva "reregister" tratată mai sus.
        # Ramura acoperă un server de altă versiune, un proxy care întoarce 404
        # sau o rută inexistentă. Fiind inaccesibilă în rulările reale, se poate
        # desincroniza tăcut de calea activă — s-a întâmplat deja (#10) — așa că
        # echivalența celor două este fixată prin test, nu prin disciplină (#11).
        except AgentNotRegisteredError as error:
            logger.warning(
                "Server no longer recognizes this agent (%s). Re-registering...",
                error,
            )
            registered = register_agent_with_retry(
                config, server_url, system_info, stop_event, credentials=credentials
            )
            if not registered:
                logger.info("Re-registration failed or was aborted. Stopping heartbeat loop.")
                return

            # Serverul a răspuns și agentul este din nou cunoscut: seria de
            # eșecuri consecutive descrie capacitatea de a *ajunge* la server,
            # iar aceasta tocmai a fost demonstrată. record_failure() ar declara
            # aici un eșec inexistent și ar amâna următorul heartbeat cu un
            # multiplu al intervalului normal.
            backoff.record_success()
            logger.info(
                "Re-registration succeeded. Resuming normal heartbeat cadence in %.1fs.",
                current_interval,
            )
            pace.wait(current_interval)

        except TransportError as error:
            logger.error(f"Heartbeat transport error: {error}")
            delay = backoff.record_failure()
            stop_event.wait(timeout=delay)

# Traducerea dintre numele din config.json și parametrii lui FileMonitor.
#
# Cele două vocabulare sunt deliberat diferite: config-ul e citit de un
# operator și spune „ce reglez" cu unitatea în nume (hash_max_file_size_bytes),
# iar parametrul e citit de un programator, în contextul clasei care îl
# folosește (max_file_size_bytes pe hasher). Tabelul e singurul loc unde cele
# două se întâlnesc.
#
# Cheile trebuie să fie exact cele validate de config_loader — dacă cineva
# adaugă un reglaj într-un singur loc, cheia ori e validată și nefolosită, ori
# folosită și nevalidată. tests/test_file_pipeline_tuning.py păzește asta.
FILE_PIPELINE_CONFIG_TO_PARAMETER = {
    "settle_quiet_seconds": "quiet_seconds",
    "settle_max_wait_seconds": "max_wait_seconds",
    "release_poll_seconds": "release_poll_seconds",
    "shutdown_report_reserve_seconds": "report_reserve_seconds",
    "shutdown_hash_budget_seconds": "shutdown_budget_seconds",
    "hash_max_file_size_bytes": "max_file_size_bytes",
    "hash_queue_depth": "max_queue_depth",
    "hash_max_reintroductions": "max_reintroductions",
}


def start_file_monitoring(
    config: Dict[str, Any],
    event_callback: FileEventCallback,
) -> Optional[FileMonitor]:
    """
    Instanțiază și pornește FileMonitor pe baza configurației agentului.

    Dacă niciun director configurat nu este valid, monitorizarea nu poate porni,
    dar agentul continuă să funcționeze (heartbeat + evenimente de ciclu de viață).
    Returnează instanța pornită sau None dacă monitorizarea nu a putut porni.

    Reglajele fluxului de fișiere se pasează doar dacă sunt prezente în config.
    O cheie absentă NU devine None și nici o valoare implicită copiată aici: ea
    lipsește din apel, iar FileMonitor folosește implicitul modulului care
    deține reglajul. Așa, raționamentul care a ales valoarea rămâne într-un
    singur loc, lângă codul care o consumă.
    """
    tuning = {
        parameter: config[config_key]
        for config_key, parameter in FILE_PIPELINE_CONFIG_TO_PARAMETER.items()
        if config_key in config
    }

    if tuning:
        logger.info("File pipeline tuning from config: %s", tuning)

    monitor = FileMonitor(
        agent_id=config["agent_id"],
        agent_instance_id=_require_agent_instance_id(config),
        monitored_directories=config["monitored_directories"],
        recursive_monitoring=config["recursive_monitoring"],
        event_callback=event_callback,
        logger=logger,
        **tuning,
    )

    try:
        monitor.start()
        return monitor
    except FileMonitorError as error:
        logger.error(
            "File monitoring could not start: %s. "
            "Agent continues with heartbeat only and reports "
            "monitoring=monitor_unavailable.",
            error,
        )
        return None



# ---------------------------------------------------------------------------
# Orchestratorul principal
# ---------------------------------------------------------------------------

def run_agent() -> None:
    """
    Rulează agentul EDR în mod long-running.

    Gestionează ciclul complet de viață:
        1. Încărcarea configurației
        2. Colectarea informațiilor despre sistem
        3. Startup cu backoff (rezistent la serverul picat la pornire)
        4. Bucla de heartbeat cu backoff și sleep responsiv
        5. Shutdown controlat cu trimiterea evenimentului de oprire

    Semnale de oprire acceptate:
        - Ctrl+C (SIGINT / KeyboardInterrupt) — oprire manuală din consolă
        - SIGTERM — oprire prin serviciu de sistem (systemd, Task Scheduler)
          Notă: pe Windows, SIGTERM are suport limitat în afara mediilor POSIX.
          Pentru instalarea ca serviciu Windows nativ, se recomandă integrarea
          cu win32serviceutil.ServiceFramework.
    """
    config = None
    server_url = None
    file_monitor = None
    event_spool = None
    event_dispatcher = None
    disclosure_worker = None
    receive_disclosure_requests = _disclosures_not_wired
    credentials = None
    registered = False

    stop_event = threading.Event()
    pace = HeartbeatPace(stop_event)

    def request_shutdown(signum=None, frame=None) -> None:
        logger.info("Shutdown signal received. Stopping agent gracefully...")
        stop_event.set()

    signal.signal(signal.SIGTERM, request_shutdown)

    logger.info("Starting endpoint agent...")
    logger.info("Press CTRL+C to stop the agent manually.")

    try:
        config = load_config()
        logger.info("Agent instance id (this run): %s", ensure_agent_instance_id(config))

        # Înainte de spool și de dispatcher: amândouă au nevoie de obiectul de
        # credențiale, iar dispatcher-ul pornește înaintea înregistrării.
        credentials = build_agent_credentials(config)

        server_url = config["server_url"]
        heartbeat_interval_seconds = config["heartbeat_interval_seconds"]

        logger.info(f"Server URL: {server_url}")
        logger.info(f"Heartbeat interval: {heartbeat_interval_seconds} seconds")

        system_info = collect_system_info(server_url)
        log_system_info(system_info)

        # Identitatea se stabilește DUPĂ colectarea informațiilor de sistem,
        # pentru că derivarea are nevoie de hostname și de amprenta mașinii.
        # De aceea și linia de log care o anunță s-a mutat mai jos: înainte,
        # agent_id venea garantat din config.json și putea fi afișat imediat.
        resolve_agent_id(config, system_info)
        logger.info(f"Loaded configuration for agent_id={config['agent_id']}")

        try:
            event_spool = EventSpool(logger=logger)
        except EventSpoolError as error:
            logger.error(
                "Event spool could not be opened: %s. "
                "File monitoring disabled; agent continues with heartbeat only "
                "and reports monitoring=spool_unavailable.",
                error,
            )

        startup_event_payload = build_startup_event_payload(config)

        if event_spool is not None:
            alarm_settings = _auth_alarm_settings(config)
            event_dispatcher = EventDispatcher(
                spool=event_spool,
                server_url=server_url,
                agent_id=config["agent_id"],
                stop_event=stop_event,
                logger=logger,
                credentials=credentials,
                auth_alarm_first_seconds=alarm_settings.first_alarm_seconds,
                auth_alarm_repeat_seconds=alarm_settings.repeat_alarm_seconds,
                on_request_pending=pace.hurry,
            )
            event_spool.enqueue(startup_event_payload)
            event_dispatcher.start()
            file_monitor = start_file_monitoring(
                config,
                build_file_event_callback(event_spool, event_dispatcher),
            )
            disclosure_worker = start_disclosure_worker(
                config, event_spool, event_dispatcher, stop_event
            )
            receive_disclosure_requests = DisclosureIntake(
                event_spool, disclosure_worker, logger
            ).receive

        registered = register_agent_with_retry(
            config, server_url, system_info, stop_event, credentials=credentials
        )

        if registered:
            if event_spool is None:
                try:
                    send_event(
                        server_url,
                        startup_event_payload,
                        agent_key=credentials.agent_key,
                    )
                except TransportError as error:
                    logger.error(f"Could not send startup event directly: {error}")

            heartbeat_loop(
                config,
                server_url,
                system_info,
                heartbeat_interval_seconds,
                stop_event,
                credentials=credentials,
                # Variabilele nu se mai schimbă după acest punct; lambda le
                # citește doar ca să evalueze firele la fiecare heartbeat.
                monitoring_state=lambda: assess_monitoring(
                    event_spool, file_monitor, event_dispatcher
                ),
                monitoring_delivered=lambda state: acknowledge_monitoring_delivery(
                    file_monitor, state
                ),
                receive_disclosure_requests=receive_disclosure_requests,
                pace=pace,
            )



    except KeyboardInterrupt:
        logger.info("Agent stopped manually by user (Ctrl+C).")
        stop_event.set()

    except ConfigError as error:
        logger.error(f"Configuration error: {error}")

    except Exception:
        logger.exception("Unexpected error occurred:")

    finally:
        stop_event.set()
        # Trimitem evenimentul de shutdown indiferent de cum s-a oprit agentul,
        # atât timp cât avem suficientă configurație și serverul poate fi accesibil.
        # Fără garda is_running(), deliberat. Aceea cerea observer.is_alive():
        # dacă firul watchdog murea din orice motiv, oprirea era sărită cu
        # totul, iar firele releaser-ului și hasher-ului — daemon — mureau
        # odată cu procesul, în mijlocul a ce făceau. Nu expira niciun termen,
        # pentru că nu se intra niciodată în drenare. stop() și join() sunt
        # amândouă sigure dacă monitorul nu a pornit.
        producers_stopped = True

        if file_monitor is not None:
            file_monitor.stop()
            producers_stopped = file_monitor.join(timeout=5)

        if disclosure_worker is not None:
            disclosure_worker.stop()
            disclosure_worker.join(timeout=5)

            if disclosure_worker.is_alive():
                producers_stopped = False
                logger.error(
                    "Disclosure worker did not stop within its budget; it may "
                    "still be using the event spool."
                )

        if event_dispatcher is not None:
            event_dispatcher.stop()
            event_dispatcher.join(timeout=5)

            if event_dispatcher.is_alive():
                producers_stopped = False
                logger.error(
                    "Event dispatcher did not stop within its budget; it may "
                    "still be reading from the event spool."
                )

        if event_spool is not None:
            # Spool-ul se închide DOAR dacă nimeni nu-l mai folosește.
            #
            # close() închide conexiunea SQLite fără să întrebe pe nimeni dacă
            # mai are utilizatori. Cu un fir de hashing încă viu, următorul lui
            # enqueue() ridică ProgrammingError, iar în drenare fiecare payload
            # are exact o încercare — deci nu se pierde un eveniment, se pierde
            # toată coada rămasă, câte un ERROR pe rând. Drenarea, care există
            # tocmai ca să prevină pierderea la oprire, devine calea prin care
            # ea se produce.
            #
            # A NU închide e ieftin: SQLite își închide conexiunea la ieșirea
            # procesului, iar ce a fost comis e deja durabil. Renunțăm la o
            # închidere curată ca să nu pierdem coada.
            if producers_stopped:
                event_spool.close()
            else:
                logger.error(
                    "Leaving the event spool open: a producer thread is still "
                    "running and closing it now would drop everything it has "
                    "left to write."
                )


        if config and registered and config.get("agent_id") and server_url is not None:
            try:
                shutdown_payload = build_shutdown_event_payload(config)
                shutdown_response = send_event(
                    server_url,
                    shutdown_payload,
                    agent_key=credentials.agent_key if credentials else None,
                )
                logger.info(f"Shutdown event response: {shutdown_response}")

            except TransportError as error:
                logger.error(f"Could not send shutdown event: {error}")

            except Exception as e:
                logger.exception(f"Failed to generate or send shutdown event due to internal error: {e}")

        logger.info("Agent stopped.")

def main() -> None:
    """
    Punctul de intrare al procesului agent.

    Separarea față de run_agent() este deliberată. Aici stau efectele care
    aparțin procesului (jurnalizarea), acolo stă doar ciclul de viață al
    agentului. Testele apelează run_agent() direct (tests/test_agent_startup.py),
    deci orice efect de proces mutat înăuntru s-ar reproduce la fiecare rulare
    a suitei — inclusiv redeschiderea jurnalului de producție.

    Un wrapper de serviciu Windows (win32serviceutil) trebuie să apeleze main(),
    nu run_agent(), altfel serviciul rulează fără jurnal pe disc.
    """
    configure_logging()
    run_agent()

if __name__ == "__main__":
    main()