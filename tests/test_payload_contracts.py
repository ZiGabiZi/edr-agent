"""
Teste de contract pentru TOATE payload-urile emise de agent.

De ce există acest fișier:
    O cheie trimisă de agent și nedeclarată în schema serverului este aruncată la
    validare: agentul primește 200 OK, iar câmpul rămâne None. Bug-ul nu se
    manifestă ca eroare, ci ca date care lipsesc luni mai târziu, când cineva le
    caută. Serverul loghează acum cheia necunoscută (app/schemas/wire.py), dar
    logul apare abia când un payload greșit ajunge efectiv la el, într-o rulare
    reală. Testele de aici o prind mai devreme și mai tare: la commit, ca eșec de
    suită, nu ca linie într-un jurnal la care trebuie să te uiți.

    tests/test_heartbeat_payload.py acoperea doar build_heartbeat_payload, iar în
    acest timp build_startup_event_payload trimitea agent_instance_id și occurred_at
    către o schemă care nu le declara. Fișierul de față generalizează verificarea la
    toți builderii, ca a patra instanță a aceleiași greșeli să nu mai poată apărea.

    Numele de câmpuri nu mai sunt copiate de mână din codul serverului: vin din
    contracts/wire-contract.json, exemplarul local al contractului comis identic
    în ambele repo-uri. Serverul își validează modelele Pydantic față de același
    fișier, deci o redenumire acolo pică testele acolo — nu peste luni, aici.
"""

import logging
import os
import tempfile
import unittest

from watchdog.events import DirAttribEvent, FileAttribEvent, FileCreatedEvent

import agent
from services import disclosure_request, t1_evidence
from services import disclosure_answer as answers
from services.file_hasher import FileHasher
from services.file_monitor import (
    EDRFileEventHandler,
    SettleReleaser,
    build_file_event_payload,
    normalize_file_path,
)
from services.settle_tracker import SettleTracker
from tests.wire_contract import (
    CONTRACT,
    declared_fields,
    forbidden_fields,
    load_contract,
    required_fields,
    require_peer_repo,
)


# Câmpuri pe care contractul le cere, dar pe care nu le pune builder-ul: sunt
# adăugate mai jos în stivă, de stratul de transport. E o chestiune de stratificare
# internă a agentului, nu de protocol, deci nu are ce căuta în contract.
TRANSPORT_SUPPLIED_FIELDS = {
    # services/transport.py::send_heartbeat îl copiază din URL în corp.
    "heartbeat_request": frozenset({"agent_id"}),
}

# Blocurile imbricate și modelul din contract pe care fiecare îl țintește.
#
# Verificările generice de mai jos compară `set(payload)`, adică doar cheile de
# la primul nivel. Un bloc imbricat trece de ele oricum ar arăta pe dinăuntru:
# `measurements: {"settle_wat_ms": 12}` e un payload cu chei de prim nivel
# perfect valide, iar tipografia dinăuntru ajunge la server, unde Pydantic o
# aruncă și răspunde 200 OK. Exact bug-ul pe care fișierul ăsta există să-l
# prindă, doar cu un nivel mai jos.
NESTED_CONTRACT_MODELS = {
    "measurements": "event_measurements",
    "disclosure": "event_disclosure",
}


def _make_config() -> dict:
    return {
        "agent_id": "agent-test",
        "agent_instance_id": "11111111-2222-3333-4444-555555555555",
        "agent_version": "1.0.0",
    }


def _make_system_info() -> dict:
    return {
        "hostname": "HOST-TEST",
        "operating_system": "windows",
        "ip_address": "192.168.1.10",
        "architecture": "x64",
        "os_architecture": "x64",
        "machine_id_type": "hash",
        "machine_id_hash": "abcdef",
    }


def _all_builder_cases() -> list:
    """(nume builder, payload emis, modelul din contract pe care îl țintește)."""
    config = _make_config()

    return [
        (
            "build_agent_registration_payload",
            agent.build_agent_registration_payload(config, _make_system_info()),
            "agent_register_request",
        ),
        (
            "build_startup_event_payload",
            agent.build_startup_event_payload(config),
            "event_create_request",
        ),
        (
            "build_shutdown_event_payload",
            agent.build_shutdown_event_payload(config),
            "event_create_request",
        ),
        (
            "build_file_event_payload",
            build_file_event_payload("agent-test", "file_created", "C:/tmp/proba.txt", config["agent_instance_id"]),
            "event_create_request",
        ),
        (
            # Același builder, pe drumul tracker-ului: cu occurred_at explicit
            # și cu measurements. Fără acest caz, testele generice verifică
            # doar apelul cu argumente implicite, unde measurements nici nu
            # apare — deci cheia ar putea scăpa nedeclarată în contract.
            "build_file_event_payload[settled]",
            build_file_event_payload(
                "agent-test",
                "file_created",
                "C:/tmp/proba.txt",
                config["agent_instance_id"],
                occurred_at="2026-01-01T00:00:00+00:00",
                settle_wait_ms=1500,
            ),
            "event_create_request",
        ),
        (
            # Treaptă escaladată: singurul caz în care content_bytes e nenul.
            # Sistemul nu poate ajunge încă aici — T2 și T3 nu există — dar
            # contractul le declară deja, iar un câmp declarat și niciodată
            # exercitat e un câmp a cărui formă n-a fost verificată de nimeni.
            "build_file_event_payload[escaladat]",
            build_file_event_payload(
                "agent-test",
                "file_created",
                "C:/tmp/proba.txt",
                config["agent_instance_id"],
                tier="T3",
                content_bytes=143_000,
            ),
            "event_create_request",
        ),
        (
            "build_heartbeat_payload",
            agent.build_heartbeat_payload(config, sequence=1, monitoring="active"),
            "heartbeat_request",
        ),
        (
            "build_answer_payload[ok]",
            answers.build_answer_payload("agent-test", _answer(t1_evidence.OK)),
            "disclosure_answer",
        ),
        (
            "build_answer_payload[refuz]",
            answers.build_answer_payload(
                "agent-test", _answer(answers.REFUSED_POLICY)
            ),
            "disclosure_answer",
        ),
    ]


def _answer(outcome: str) -> answers.DisclosureAnswer:
    """Cu vector și versiune la orice rezultat, ca un refuz să le poată scăpa."""
    return answers.DisclosureAnswer(
        request_id="11111111-2222-3333-4444-555555555555",
        outcome=outcome,
        vector=b"\x01\x02\xff",
        extractor_version="1+a1b2c3d4e5f6+0f9e8d7c6b5a",
        access_denied=True,
    )


class PayloadContractTests(unittest.TestCase):
    """Fiecare builder trebuie să respecte modelul pe care îl țintește."""

    def test_no_builder_emits_a_key_the_server_would_silently_drop(self) -> None:
        for builder_name, payload, model_name in _all_builder_cases():
            with self.subTest(builder=builder_name):
                dropped = set(payload) - declared_fields(model_name)
                self.assertEqual(
                    dropped,
                    set(),
                    f"{builder_name} trimite chei nedeclarate de {model_name}: "
                    f"{sorted(dropped)}. Pydantic le aruncă la validare, agentul "
                    f"primește 200 OK, iar câmpurile rămân None pe server.",
                )

    def test_no_builder_emits_a_nested_key_the_server_would_silently_drop(self) -> None:
        """
        Aceeași verificare, coborâtă în blocurile imbricate.

        Fără ea, cazul `[escaladat]` de mai sus nu verifică nimic pe care cazul
        implicit să nu-l verifice deja: cheile lui de prim nivel sunt identice,
        deci singura lui afirmație ar fi că builder-ul nu aruncă. Contractul
        declară `event_measurements` și `event_disclosure` ca modele proprii
        tocmai ca să existe față de ce compara conținutul blocurilor.
        """
        for builder_name, payload, _ in _all_builder_cases():
            for nested_key, nested_model in NESTED_CONTRACT_MODELS.items():
                block = payload.get(nested_key)

                if block is None:
                    continue

                with self.subTest(builder=builder_name, block=nested_key):
                    dropped = set(block) - declared_fields(nested_model)
                    self.assertEqual(
                        dropped,
                        set(),
                        f"{builder_name} trimite chei nedeclarate de "
                        f"{nested_model}, în blocul '{nested_key}': "
                        f"{sorted(dropped)}. Pydantic le aruncă la validare, "
                        f"agentul primește 200 OK, iar câmpurile rămân None.",
                    )

                    missing = required_fields(nested_model) - set(block)
                    self.assertEqual(
                        missing,
                        set(),
                        f"{builder_name} omite câmpuri obligatorii în blocul "
                        f"'{nested_key}': {sorted(missing)}. Serverul răspunde "
                        f"422 și payload-ul se pierde întreg.",
                    )

    def test_every_builder_supplies_the_fields_the_contract_makes_mandatory(self) -> None:
        """
        Cealaltă direcție: o cheie *ștearsă* din builder lasă payload-ul un subset
        perfect valid ca formă. Dacă acea cheie e obligatorie, serverul răspunde 422
        și payload-ul se pierde întreg — la prima rulare, nu la deploy.
        """
        for builder_name, payload, model_name in _all_builder_cases():
            with self.subTest(builder=builder_name):
                carried = set(payload) | TRANSPORT_SUPPLIED_FIELDS.get(
                    model_name, frozenset()
                )
                missing = required_fields(model_name) - carried

                self.assertEqual(
                    missing,
                    set(),
                    f"{builder_name} nu trimite câmpuri obligatorii în "
                    f"{model_name}: {sorted(missing)}. Serverul răspunde 422 și "
                    f"payload-ul se pierde întreg.",
                )

    def test_no_builder_emits_a_field_the_contract_forbids(self) -> None:
        """
        Câmpurile interzise nu sunt curățenie: fiecare are în contract, la 'notes',
        invarianta pe care prezența lui o rupe. Vezi agent_instance_id în
        agent_register_request — trimis acolo, dezactivează complet detecția de
        repornire, fără nicio eroare vizibilă.
        """
        for builder_name, payload, model_name in _all_builder_cases():
            with self.subTest(builder=builder_name):
                emitted_forbidden = set(payload) & forbidden_fields(model_name)

                self.assertEqual(
                    emitted_forbidden,
                    set(),
                    f"{builder_name} emite câmpuri interzise de {model_name}: "
                    f"{sorted(emitted_forbidden)}. Motivul interdicției e în "
                    f"contract, la models.{model_name}.notes.",
                )

    def test_every_event_builder_reports_when_the_event_occurred(self) -> None:
        """
        Fără occurred_at, singura ordonare posibilă pe server este event_id, adică
        ordinea de livrare. Cu spool persistent, un eveniment produs în timpul unei
        pene de rețea se livrează după evenimente mai noi — deci ordinea de livrare
        contrazice ordinea reală exact în situațiile care contează.
        """
        config = _make_config()
        event_payloads = {
            "startup": agent.build_startup_event_payload(config),
            "shutdown": agent.build_shutdown_event_payload(config),
            "file": build_file_event_payload("agent-test", "file_created", "C:/tmp/proba.txt", config["agent_instance_id"]),
        }

        for name, payload in event_payloads.items():
            with self.subTest(event=name):
                self.assertTrue(
                    payload.get("occurred_at"),
                    f"Evenimentul '{name}' nu raportează momentul producerii.",
                )


class DisclosureContractTests(unittest.TestCase):
    """Cererea de dovezi și răspunsul la ea, față de contract."""

    def test_an_ok_answer_carries_exactly_the_evidence(self) -> None:
        self.assertEqual(
            answers.build_answer_payload("agent-test", _answer(t1_evidence.OK)),
            {
                "agent_id": "agent-test",
                "request_id": "11111111-2222-3333-4444-555555555555",
                "outcome": "ok",
                "vector": "AQL/",
                "extractor_version": "1+a1b2c3d4e5f6+0f9e8d7c6b5a",
            },
        )

    def test_any_other_answer_leaves_without_evidence(self) -> None:
        for outcome in _OUTCOMES - {t1_evidence.OK}:
            with self.subTest(outcome=outcome):
                payload = answers.build_answer_payload("agent-test", _answer(outcome))
                self.assertEqual(set(payload), {"agent_id", "request_id", "outcome"})

    def test_an_incomplete_ok_answer_is_not_sent(self) -> None:
        complete = _answer(t1_evidence.OK)
        for broken in (
            complete._replace(vector=None),
            complete._replace(vector=b""),
            complete._replace(extractor_version=None),
            complete._replace(extractor_version=""),
        ):
            with self.subTest(answer=broken):
                with self.assertRaises(ValueError):
                    answers.build_answer_payload("agent-test", broken)

    def test_every_outcome_is_in_the_contract(self) -> None:
        """Serverul respinge un rezultat pe care vocabularul nu-l are."""
        notes = CONTRACT["models"]["disclosure_answer"]["notes"]
        vocabulary = notes.split("vocabular inchis: ")[1].split(". ")[0]
        self.assertEqual(
            {name.strip(" '") for name in vocabulary.split(",")}, _OUTCOMES
        )

    def test_the_agent_reads_every_field_of_a_request(self) -> None:
        """Un câmp redenumit pe server ar ajunge la agent ca necunoscut."""
        unread = declared_fields("disclosure_request") - set(disclosure_request._FIELDS)
        self.assertEqual(unread, set())


_OUTCOMES = {
    t1_evidence.OK,
    t1_evidence.CONTENT_GONE,
    t1_evidence.CONTENT_CHANGED,
    t1_evidence.CONTENT_UNREADABLE,
    t1_evidence.AGENT_ERROR,
    answers.UNSUPPORTED,
    answers.REFUSED_UNKNOWN,
    answers.REFUSED_POLICY,
}


class LifecycleEventCorrelationTests(unittest.TestCase):
    """Evenimentele de ciclu de viață poartă incarnarea rulării curente."""

    def test_startup_and_shutdown_carry_the_same_incarnation(self) -> None:
        config = _make_config()

        startup = agent.build_startup_event_payload(config)
        shutdown = agent.build_shutdown_event_payload(config)

        self.assertEqual(startup["agent_instance_id"], config["agent_instance_id"])
        self.assertEqual(shutdown["agent_instance_id"], config["agent_instance_id"])

    def test_startup_matches_the_incarnation_reported_by_heartbeats(self) -> None:
        """
        Rostul întregii schimbări: un agent_startup trebuie să poată fi legat de
        rularea ale cărei heartbeat-uri raportează aceeași incarnare.
        """
        config = _make_config()

        startup = agent.build_startup_event_payload(config)
        heartbeat = agent.build_heartbeat_payload(config, sequence=1, monitoring="active")

        self.assertEqual(startup["agent_instance_id"], heartbeat["agent_instance_id"])


class RegistrationPayloadTests(unittest.TestCase):
    """Înregistrarea nu are voie să transporte incarnarea."""

    def test_registration_must_not_carry_the_incarnation(self) -> None:
        """
        Nu e o simplă curățenie: la repornire, înregistrarea rulează înaintea primului
        heartbeat, iar register_agent() de pe server face update() peste înregistrarea
        existentă. O incarnare trimisă la înregistrare ar suprascrie baseline-ul înainte
        ca heartbeat-ul să îl poată compara, iar restart_detected n-ar mai fi True
        niciodată. Dacă acest test cade, detecția de repornire e moartă — indiferent
        cât de corect arată codul din agent_service.

        Regula e codificată și în contract (forbidden), iar serverul o verifică pe
        modelul lui. Testul de față o păstrează pe payload-ul real al agentului.
        """
        payload = agent.build_agent_registration_payload(
            _make_config(), _make_system_info()
        )

        self.assertNotIn(
            "agent_instance_id",
            payload,
            "Incarnarea aparține exclusiv canalului de heartbeat.",
        )

    def test_the_contract_still_forbids_the_incarnation_at_registration(self) -> None:
        """
        Gardă pentru gardă: testul de mai sus își pierde sensul dacă cineva scoate
        interdicția din contract și adaugă câmpul în schema serverului. Payload-ul
        agentului ar rămâne curat, dar invarianta ar fi deja pierdută.
        """
        self.assertIn(
            "agent_instance_id",
            forbidden_fields("agent_register_request"),
            "Interdicția a dispărut din contract. Dacă e intenționat, citește mai "
            "întâi models.agent_register_request.notes: fără ea, restart_detected "
            "nu mai devine True niciodată.",
        )


class ContractSyncTests(unittest.TestCase):
    """
    Cele două exemplare ale contractului trebuie să fie identice.

    Contractul își câștigă rostul doar dacă ambele repo-uri validează *același*
    text. Un exemplar actualizat pe o singură parte readuce exact problema pe care
    fișierul o rezolvă — doar că mai greu de observat, pentru că acum arată ca un
    mecanism care funcționează.
    """

    def test_the_peer_repository_carries_the_same_contract(self) -> None:
        peer_repo = require_peer_repo(
            "sincronizarea celor două exemplare de contract"
        )
        peer_contract = load_contract(peer_repo)

        # Comparăm JSON-ul parsat, nu octeții: repo-urile sunt clonate și pe
        # Windows, și prin WSL, iar o diferență CRLF/LF ar produce eșecuri false
        # care n-au nicio legătură cu numele de pe fir.
        self.assertEqual(
            peer_contract.get("contract_version"),
            CONTRACT["contract_version"],
            f"Exemplarele de contract sunt la versiuni diferite (local "
            f"v{CONTRACT['contract_version']}, {peer_repo.name} "
            f"v{peer_contract.get('contract_version')}). Copiază versiunea nouă în "
            f"repo-ul rămas în urmă — până atunci, cele două părți validează reguli "
            f"diferite.",
        )

        # Aceeași versiune, conținut diferit: cineva a editat un exemplar fără să
        # incrementeze. Raportăm modelele care diferă, nu întregul JSON.
        local_models = CONTRACT["models"]
        peer_models = peer_contract["models"]
        differing_models = sorted(
            name
            for name in set(local_models) | set(peer_models)
            if local_models.get(name) != peer_models.get(name)
        )

        self.assertEqual(
            differing_models,
            [],
            f"Exemplarele au aceeași versiune, dar descriu diferit modelele: "
            f"{differing_models}. Un exemplar a fost editat fără să fie propagat.",
        )

        self.assertEqual(
            peer_contract,
            CONTRACT,
            "Exemplarele diferă în afara secțiunii 'models'.",
        )

class FileEventWiringTests(unittest.TestCase):
    """
    Între builder și watchdog nu mai stau două constructoare, ci un lanț cu trei
    etaje: handler → tracker → releaser → hasher → builder. Testul de contract
    verifică builder-ul izolat, deci o verigă care uită să paseze incarnarea
    trece neobservată — până la primul eveniment real de fișier.

    Emiterea este asincronă și trece prin hashing: on_created doar observă, iar
    payload-ul apare abia după ce fișierul s-a stabilizat ȘI a fost citit.
    Testul parcurge lanțul întreg, cu ceas fals și fișier real, exact cum îl
    parcurge un eveniment de producție.
    """

    def test_the_pipeline_stamps_events_with_the_running_incarnation(self) -> None:
        captured: list = []
        config = _make_config()
        fake_time = {"now": 1000.0}

        tracker = SettleTracker(
            quiet_seconds=1.0,
            clock=lambda: fake_time["now"],
            logger=logging.getLogger("test"),
        )
        hasher = FileHasher(
            tracker=tracker,
            event_callback=lambda payload, marks: captured.append(payload),
            agent_id=config["agent_id"],
            agent_instance_id=config["agent_instance_id"],
            logger=logging.getLogger("test"),
        )
        handler = EDRFileEventHandler(
            monitored_directories=["C:/tmp"],
            tracker=tracker,
            logger=logging.getLogger("test"),
        )
        releaser = SettleReleaser(
            tracker=tracker,
            hasher=hasher,
            logger=logging.getLogger("test"),
        )

        with tempfile.TemporaryDirectory() as directory:
            file_path = os.path.join(directory, "proba.txt")
            with open(file_path, "wb") as handle:
                handle.write(b"continut de proba")

            handler.on_created(FileCreatedEvent(file_path))

            # Imediat după observație nu se predă nimic: fișierul nu s-a liniștit.
            self.assertEqual(releaser.release_due_once(), 0)
            self.assertEqual(captured, [])

            fake_time["now"] += 1.5
            self.assertEqual(releaser.release_due_once(), 1)

            # Predat hasher-ului, dar încă neemis: hashing-ul e etajul următor.
            self.assertEqual(captured, [])
            self.assertEqual(hasher.process_once(), 1)

        self.assertEqual(len(captured), 1)
        self.assertEqual(
            captured[0]["agent_instance_id"], config["agent_instance_id"]
        )
        self.assertEqual(captured[0]["hash_status"], "ok")
        self.assertIn("sha256", captured[0])
        self.assertIn("settle_wait_ms", captured[0]["measurements"])
        self.assertIn("hash_duration_ms", captured[0]["measurements"])


class _RecordingTracker:
    def __init__(self) -> None:
        self.observed: list = []

    def observe(self, path: str, event_type: str) -> None:
        self.observed.append((path, event_type))


class AttribEventRoutingTests(unittest.TestCase):
    """
    watchdog 7.0 a introdus FileAttribEvent, livrat la on_attrib(), nu la
    on_modified(). Handler-ul agentului îl tratează ca modificare, cum îl
    trata watchdog 6.0.0 (file_monitor.py::EDRFileEventHandler.on_attrib).
    Rutarea trece prin dispatch(), adică prin calea reală a lui watchdog.
    """

    def setUp(self) -> None:
        self.tracker = _RecordingTracker()
        self.handler = EDRFileEventHandler(
            monitored_directories=["C:/tmp"],
            tracker=self.tracker,  # type: ignore[arg-type]
            logger=logging.getLogger("test"),
        )

    def test_a_file_attrib_event_is_observed_as_a_modification(self) -> None:
        self.handler.dispatch(FileAttribEvent("C:/tmp/copiat.bin"))
        self.assertEqual(
            self.tracker.observed,
            [(normalize_file_path("C:/tmp/copiat.bin"), "file_modified")],
        )

    def test_a_directory_attrib_event_is_ignored(self) -> None:
        self.handler.dispatch(DirAttribEvent("C:/tmp/subdirector"))
        self.assertEqual(self.tracker.observed, [])


if __name__ == "__main__":
    unittest.main()