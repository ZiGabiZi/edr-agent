"""
Cererea de dovezi primită de la server: forma ei și ce știe agentul să servească.
==================================================================================

Problema rezolvată:
    O cerere de dovezi duce la citirea unui fișier de pe mașină. Agentul nu
    presupune deci că mesajul e corect doar fiindcă vine de la server: poate fi
    stricat, dintr-o versiune mai nouă sau trimis de un server compromis.

Două răspunsuri diferite la „nu pot” (contracts/PROTOCOL.md §6.3):
    - formă greșită: read_request() întoarce None, iar cererea nu primește
      răspuns. Într-un mesaj greșit nici request_id nu e de încredere, deci un
      răspuns ar putea ajunge la altă cerere;
    - formă corectă, dar neimplementată (`is_supported` fals): cererea primește
      `unsupported`, iar serverul întreabă alt agent. Aici intră T2, T3 și T1
      cu regiuni.

Ce ajunge în jurnal:
    Doar numele câmpurilor, niciodată valorile. Și numele necunoscute vin din
    afară, deci sunt scrise cu repr() și tăiate: altfel, un nume cu un capăt de
    linie ar scrie un rând fals, iar unul uriaș ar umple jurnalul.
"""

import logging
import re
from typing import Any, List, NamedTuple, Optional, Tuple


TIERS: Tuple[str, ...] = ("T1", "T2", "T3")

# Forma canonică: 36 de caractere, cu cratime și litere mici. uuid.UUID() ar
# accepta și acolade, majuscule sau lipsa cratimelor, iar textul n-ar mai fi cel
# din tabela evenimentelor raportate.
_UUID_PATTERN = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_SHA256_PATTERN = re.compile(r"[0-9a-f]{64}")

_FIELDS = (
    "request_id",
    "client_event_id",
    "sha256",
    "tier",
    "confirmation",
    "regions",
)

_LOGGED_NAMES = 10
_LOGGED_NAME_LENGTH = 64


class DisclosureRequest(NamedTuple):
    request_id: str
    client_event_id: str
    sha256: str
    tier: str
    confirmation: bool
    regions: Optional[Tuple[str, ...]]

    @property
    def is_supported(self) -> bool:
        """Dacă agentul știe s-o servească. Altfel, răspunsul e `unsupported`."""
        return self.tier == "T1" and self.regions is None


def read_request(raw: Any, logger: logging.Logger) -> Optional[DisclosureRequest]:
    """Cererea, dacă are forma din contract; altfel None și un avertisment."""
    if not isinstance(raw, dict):
        logger.warning("Ignoring a disclosure request that is not a JSON object.")
        return None

    unknown = [name for name in raw if name not in _FIELDS]
    if unknown:
        logger.warning(
            "Disclosure request has %d unknown field(s), ignored: %s",
            len(unknown),
            ", ".join(
                repr(str(name)[:_LOGGED_NAME_LENGTH]) for name in unknown[:_LOGGED_NAMES]
            ),
        )

    malformed = _malformed_fields(raw)
    if malformed:
        logger.warning(
            "Ignoring a disclosure request with missing or malformed field(s): %s",
            ", ".join(malformed),
        )
        return None

    regions = raw.get("regions")
    return DisclosureRequest(
        request_id=raw["request_id"],
        client_event_id=raw["client_event_id"],
        sha256=raw["sha256"],
        tier=raw["tier"],
        confirmation=raw.get("confirmation", False),
        regions=None if regions is None else tuple(regions),
    )


def _malformed_fields(raw: dict) -> List[str]:
    """Numele câmpurilor care lipsesc sau nu au forma din contract."""
    regions = raw.get("regions")
    correct = {
        "request_id": _matches(_UUID_PATTERN, raw.get("request_id")),
        "client_event_id": _matches(_UUID_PATTERN, raw.get("client_event_id")),
        "sha256": _matches(_SHA256_PATTERN, raw.get("sha256")),
        "tier": raw.get("tier") in TIERS,
        # Absent înseamnă fals, dar null nu e boolean.
        "confirmation": isinstance(raw.get("confirmation", False), bool),
        "regions": regions is None or (
            isinstance(regions, list)
            and bool(regions)
            and all(isinstance(name, str) for name in regions)
        ),
    }
    return [name for name in _FIELDS if not correct[name]]


def _matches(pattern: "re.Pattern[str]", value: Any) -> bool:
    return isinstance(value, str) and pattern.fullmatch(value) is not None
