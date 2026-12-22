import json
import logging
import os
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse


logger = logging.getLogger(__name__)

REQUIRED_CONFIG_KEYS = ["server_url", "agent_version"]

# agent_id NU mai e obligatoriu. Scris fix în config.json, el se copia odată cu
# fișierul pe fiecare mașină nouă, iar a doua desfășurare revendica un nume deja
# legat de altă amprentă de mașină: serverul întorcea 409, agentul clasifica 409
# ca eroare fatală și se oprea la pornire. Absent, e derivat din hostname și
# amprenta mașinii și înghețat local — vezi services/agent_identity.py.
#
# Prezent, rămâne decizia operatorului și bate tot; se validează la fel ca
# înainte, ca șir nevid.
OPTIONAL_STRING_CONFIG_KEYS = ["agent_id"]

_BASE_DIR = Path(__file__).resolve().parent.parent
CONFIG_PATH = _BASE_DIR / "config.json"
DEFAULT_HEARTBEAT_INTERVAL_SECONDS = 10
DEFAULT_MONITORED_DIRECTORIES = [r"C:\EDR_Test"]
DEFAULT_RECURSIVE_MONITORING = True

# Reglajele fluxului de fișiere: observare -> stabilizare -> hashing -> oprire.
#
# Valorile implicite NU stau aici, deliberat. Ele trăiesc lângă codul care le
# folosește — services/settle_tracker.py, services/file_hasher.py,
# services/file_monitor.py — împreună cu raționamentul care le-a ales. O cheie
# absentă din config înseamnă „folosește implicitul modulului", iar
# start_file_monitoring o omite pur și simplu din apel. Copiate aici, ar fi
# devenit o a doua sursă de adevăr care se desincronizează tăcut, exact
# problema pe care contractul de fir o rezolvă pe cealaltă axă.
#
# Ce se validează aici e doar FORMA. Fără verificare, un "10" scris cu
# ghilimele sau un -1 ar călători nevalidat până într-o buclă de timp sau
# într-o comparație de dimensiune, unde eșecul nu mai seamănă deloc cu o
# eroare de configurare.
#
# Tabel, nu opt blocuri if: a noua reglare trebuie să coste o linie.
# (tipuri acceptate, zero permis)
FILE_PIPELINE_TUNABLES: Dict[str, Any] = {
    # Cât timp fără observații noi înseamnă „fișierul s-a liniștit".
    "settle_quiet_seconds": ((int, float), True),
    # Plafonul dur după care un fișier care încă se schimbă e raportat oricum.
    "settle_max_wait_seconds": ((int, float), True),
    # Cadența firului care golește tracker-ul. Zero ar fi busy-spin, nu reglaj.
    "release_poll_seconds": ((int, float), False),
    # Cât din bugetul de oprire se rezervă pentru raportare, după hashing.
    "shutdown_report_reserve_seconds": ((int, float), True),
    # Cât timp se mai calculează hash-uri după semnalul de oprire.
    "shutdown_hash_budget_seconds": ((int, float), True),
    # Peste atâția octeți fișierul nu se citește deloc (hash_status='too_large').
    # E parametrul pe care măsurătoarea octeți-divulgați-vs-always-upload chiar
    # vrea să-l varieze.
    "hash_max_file_size_bytes": ((int,), True),
    # Câte fișiere pot aștepta hashing simultan.
    "hash_queue_depth": ((int,), True),
    # De câte ori un fișier poate fi repus în așteptare după verificarea dublă.
    "hash_max_reintroductions": ((int,), True),
}

# Reglajele alarmei de autentificare — tabel SEPARAT de cel de mai sus, nu din
# comoditate: FILE_PIPELINE_TUNABLES e legat unu-la-unu de tabelul de traducere
# din agent.py (FILE_PIPELINE_CONFIG_TO_PARAMETER), iar echivalența celor două
# e păzită de test. O cheie de autentificare strecurată acolo ar fi picat testul
# fără să existe vreo problemă reală.
#
# Zero nu e permis pentru niciuna: un prag de zero ar însemna alarmă CRITICAL la
# prima cerere respinsă, adică exact zgomotul pe care escaladarea pe timp există
# ca să-l evite. Vezi services/auth_alarm.py.
AUTH_TUNABLES: Dict[str, Any] = {
    # După cât timp de eșec neîntrerupt se emite primul semnal CRITICAL.
    "auth_alarm_first_seconds": ((int, float), False),
    # La ce interval se repetă semnalul, cu adâncimea cozii, cât timp durează.
    "auth_alarm_repeat_seconds": ((int, float), False),
}

# Până la ce treaptă are voie agentul să răspundă când serverul îi cere dovezi
# despre un fișier (contracts/PROTOCOL.md §6.5). T3, conținutul întreg, se adaugă
# aici abia când agentul știe să-l trimită.
#
# Absentă, cheia înseamnă T0, nu ce știe versiunea instalată: altfel, o simplă
# actualizare ar extinde divulgarea pe mașini unde nimeni n-a hotărât asta. O
# valoare greșită oprește pornirea, fiindcă nu se poate ghici ce s-a vrut.
DISCLOSURE_MAX_TIER_KEY = "disclosure_max_tier"
VALID_DISCLOSURE_MAX_TIERS = ("T0", "T1")
DEFAULT_DISCLOSURE_MAX_TIER = "T0"

# Căile fișierelor de stare locală a mașinii: credențialele și identitatea.
# Nevalidate ca reglaje numerice, ci ca șiruri nevide. Valorile implicite stau
# lângă codul care le folosește (services/agent_credentials.py,
# services/agent_identity.py), iar o cheie absentă înseamnă „folosește
# implicitul modulului", exact ca la fluxul de fișiere.
#
# Toate trei descriu fișiere care NU se copiază între mașini, spre deosebire de
# config.json însuși — de aceea au căi configurabile: pe o instalare ca
# serviciu, starea locală poate trebui să stea într-un director propriu.
LOCAL_STATE_PATH_KEYS = (
    "agent_key_path",
    "enrollment_secret_path",
    "agent_id_path",
)


class ConfigError(Exception):
    """Eroare ridicată atunci când fișierul de configurare este invalid sau lipsește."""
    pass


def validate_config(config: Dict[str, Any]) -> None:
    """Validează prezența și tipul câmpurilor obligatorii."""
    if not isinstance(config, dict):
        raise ConfigError("Config file must contain a JSON object")

    missing_keys = []
    invalid_keys = []

    for field in REQUIRED_CONFIG_KEYS:
        if field not in config:
            missing_keys.append(field)
        elif not isinstance(config[field], str) or not config[field].strip():
            invalid_keys.append(field)

    for field in OPTIONAL_STRING_CONFIG_KEYS:
        # Absent e valid; prezent dar gol nu e. Un agent_id scris ca șir gol ar
        # trece mai departe și ar fi tratat ca absență abia în agent_identity,
        # după ce a mimat o decizie de operator care nu s-a luat.
        if field in config and (
            not isinstance(config[field], str) or not config[field].strip()
        ):
            invalid_keys.append(field)

    if "heartbeat_interval_seconds" in config:
        heartbeat_interval = config["heartbeat_interval_seconds"]

        if (
            not isinstance(heartbeat_interval, int)
            or isinstance(heartbeat_interval, bool)
            or heartbeat_interval <= 0
        ):
            invalid_keys.append("heartbeat_interval_seconds")

    if "recursive_monitoring" in config:
        recursive_monitoring = config["recursive_monitoring"]

        if not isinstance(recursive_monitoring, bool):
            invalid_keys.append("recursive_monitoring")

    for table in (FILE_PIPELINE_TUNABLES, AUTH_TUNABLES):
        for key, (accepted_types, zero_allowed) in table.items():
            if key not in config:
                continue

            value = config[key]

            # bool înaintea tipurilor: în Python bool e subclasă de int, deci un
            # true din JSON ar trece drept 1 și ar deveni o cadență de o secundă
            # sau o coadă de un fișier. Aceeași greșeală a fost deja reparată o
            # dată, pentru heartbeat_interval_seconds.
            if isinstance(value, bool) or not isinstance(value, accepted_types):
                invalid_keys.append(key)
                continue

            if value < 0 or (value == 0 and not zero_allowed):
                invalid_keys.append(key)

    for key in LOCAL_STATE_PATH_KEYS:
        if key not in config:
            continue

        value = config[key]

        # Un șir gol ar fi ajuns la Path(""), adică directorul curent — iar
        # agentul ar fi încercat să citească un secret dintr-un director și să
        # scrie unul peste el. Eșecul ar fi apărut ca IsADirectoryError, la
        # kilometri de cauză.
        if not isinstance(value, str) or not value.strip():
            invalid_keys.append(key)

    errors = []

    if missing_keys:
        errors.append(f"Missing required fields: {', '.join(missing_keys)}")

    if invalid_keys:
        errors.append(f"Invalid or empty values for fields: {', '.join(invalid_keys)}")

    if (
        DISCLOSURE_MAX_TIER_KEY in config
        and config[DISCLOSURE_MAX_TIER_KEY] not in VALID_DISCLOSURE_MAX_TIERS
    ):
        errors.append(
            f"{DISCLOSURE_MAX_TIER_KEY} must be one of: "
            f"{', '.join(VALID_DISCLOSURE_MAX_TIERS)}"
        )

    if errors:
        raise ConfigError(" | ".join(errors))


def validate_server_url(server_url: str) -> None:
    """Validează formatul adresei serverului EDR."""
    parsed = urlparse(server_url)

    if parsed.scheme not in ("http", "https"):
        raise ConfigError("server_url must start with http:// or https://")

    if not parsed.hostname:
        raise ConfigError("server_url must contain a valid hostname")
    
    try:
        _ = parsed.port
    except ValueError as error:
        raise ConfigError(f"Invalid port in server_url: {error}") from error

def validate_monitored_directories(directories: Any) -> List[str]:
    if not isinstance(directories, list) or not directories:
        raise ConfigError("monitored_directories must be a non-empty list of directory paths")
    valid_directories = []

    for index, directory in enumerate(directories):
        if not isinstance(directory, str) or not directory.strip():
            raise ConfigError(f"monitored_directories[{index}] must be a non-empty string")
        
        normalized_directory = os.path.normpath(
            os.path.expanduser(directory.strip())
        )

        if not Path(normalized_directory).is_absolute():
            raise ConfigError(
                f"monitored_directories[{index}] must be an absolute path: "
                f"{directory}"
                )
        valid_directories.append(normalized_directory)

    return valid_directories


def normalize_config(config: Dict[str, Any]) -> Dict[str, Any]:
    """Normalizează configurația și adaugă valori implicite unde este cazul."""
    normalized_config = dict(config)

    # agent_id poate lipsi: atunci e derivat si inghetat local la pornire,
    # de services/agent_identity.py. Aici doar se curata daca exista.
    if "agent_id" in normalized_config:
        normalized_config["agent_id"] = normalized_config["agent_id"].strip()
    normalized_config["server_url"] = normalized_config["server_url"].strip().rstrip("/")
    normalized_config["agent_version"] = normalized_config["agent_version"].strip()

    if "heartbeat_interval_seconds" not in normalized_config:
        normalized_config["heartbeat_interval_seconds"] = DEFAULT_HEARTBEAT_INTERVAL_SECONDS

    if "monitored_directories" not in normalized_config:
        normalized_config["monitored_directories"] = list(DEFAULT_MONITORED_DIRECTORIES)

    normalized_config["monitored_directories"] = validate_monitored_directories(
        normalized_config["monitored_directories"]
        )    

    if "recursive_monitoring" not in normalized_config:
        normalized_config["recursive_monitoring"] = DEFAULT_RECURSIVE_MONITORING

    if DISCLOSURE_MAX_TIER_KEY not in normalized_config:
        normalized_config[DISCLOSURE_MAX_TIER_KEY] = DEFAULT_DISCLOSURE_MAX_TIER
        # Lipsa e permisă, dar nu trebuie să treacă neobservată: serverul ar vedea
        # doar refuzuri, fără să se știe că vin dintr-o cheie uitată.
        logger.warning(
            "%s is missing from the configuration; using %s. The agent will "
            "refuse every request for evidence beyond that tier.",
            DISCLOSURE_MAX_TIER_KEY,
            DEFAULT_DISCLOSURE_MAX_TIER,
        )

    unique_directories = []
    seen_directories = set()

    for directory in normalized_config["monitored_directories"]:
        directory_key = os.path.normcase(directory)

        if directory_key not in seen_directories:
            unique_directories.append(directory)
            seen_directories.add(directory_key)

    normalized_config["monitored_directories"] = unique_directories

    return normalized_config


def load_config(config_path: Optional[Path] = None) -> Dict[str, Any]:
    """Citește, validează și normalizează configurația agentului."""
    config_path = Path(config_path) if config_path is not None else CONFIG_PATH
    
    if not config_path.exists():
        # Un clone proaspat nu are config.json: e ignorat deliberat, pentru ca
        # e fisierul masinii, nu al proiectului. Mesajul spune pasul urmator,
        # altfel eroarea arata ca un fisier pierdut, nu ca un pas de instalare
        # nefacut.
        example_path = config_path.with_name("config.example.json")
        if example_path.exists():
            raise ConfigError(
                f"Config file not found: {config_path}. Copy "
                f"{example_path.name} to {config_path.name} and set server_url "
                f"for this deployment."
            )
        raise ConfigError(f"Config file not found: {config_path}")

    try:
        with config_path.open("r", encoding="utf-8") as file:
            config = json.load(file)
    except json.JSONDecodeError as error:
        raise ConfigError(f"Invalid JSON format in {config_path}: {error}") from error
    except OSError as error:
        raise ConfigError(f"Could not read config file {config_path}: {error}") from error

    validate_config(config)
    normalized_config = normalize_config(config)
    validate_server_url(normalized_config["server_url"])

    return normalized_config