"""
Semnătura Authenticode, verificată la fel pe agent, pe server și pe gazdă.
==========================================================================

De ce nu API-ul Windows
-----------------------
Dacă agentul spune „nesemnat" și oracolul „semnat", agentul calculează la T1 un
scor cu 4 mai mare decât oracolul și poate închide `malițios` acolo unde
oracolul spune `nedetectat`: o alarmă la α = 1, exact punctul care promite
divergență zero. API-ul Windows depinde de mașină (magazinul de certificate și
actualizările lui) și nu există pe VM-ul Linux. signify, cu lista de
certificate mscerts înghețată la 28 august 2026, dă același răspuns peste tot.

Politica, fixă
--------------
- doar semnăturile încorporate în fișier (PROTOCOL §2.2): cea prin catalog
  depinde de mașină, nu de conținut;
- e de ajuns ca una dintre ele să fie validă;
- certificatul se judecă la ora contrasemnăturii de timp, dacă există; altfel,
  la data de referință, 31 august 2026, 00:00 UTC, ziua corpusului (PROTOCOL
  §2.2; o alegere a noastră, nu o regulă din literatură). signify folosește
  timestamp-ul dat doar când lipsește contrasemnătura;
- fără nicio cerere de rețea: allow_fetching=False, revocarea în modul
  soft-fail, deci o listă de revocare lipsă nu respinge semnătura.

Așa, același conținut dă același răspuns oricând și oriunde.

O semnătură încorporată care nu se poate citi (de exemplu tăiată) iese
UNSIGNED, nu UNREADABLE: signify sare implicit peste semnăturile pe care nu le
poate citi (ignore_parse_errors=True). UNREADABLE rămâne pentru fișierele pe
care signify nu le poate deschide deloc. Motorul folosește oricum doar VALID.
"""

import datetime
import io
from typing import Any, Dict

from signify.authenticode import AuthenticodeVerificationResult as Result
from signify.authenticode.signed_file.msi import SignedMsiFile
from signify.authenticode.signed_file.pe import SignedPEFile

from pdp.schema import Signature


REFERENCE_TIME = datetime.datetime(2026, 8, 31, 0, 0, tzinfo=datetime.timezone.utc)


def verification_policy() -> Dict[str, Any]:
    """Argumentele lui explain_verify. Un dicționar nou la fiecare apel, ca
    nimic din signify să nu poată modifica politica pentru apelul următor."""
    return {
        "signature_types": "embedded",
        "multi_verify_mode": "any",
        "verification_context_kwargs": {
            "timestamp": REFERENCE_TIME,
            "allow_fetching": False,
            "revocation_mode": "soft-fail",
        },
    }


# Codurile de pe fir nu urmează numerotarea enum-ului din signify, care se poate
# schimba între versiuni; corespondența e scrisă aici, explicit.
_RESULT_CODES = {
    Result.OK: Signature.VALID,
    Result.NOT_SIGNED: Signature.UNSIGNED,
    Result.INVALID_DIGEST: Signature.BAD_DIGEST,
    Result.INVALID_ADDITIONAL_HASH: Signature.BAD_DIGEST,
    Result.INCONSISTENT_DIGEST_ALGORITHM: Signature.BAD_DIGEST,
    Result.CERTIFICATE_ERROR: Signature.UNTRUSTED,
    Result.COUNTERSIGNER_ERROR: Signature.UNTRUSTED,
    Result.PARSE_ERROR: Signature.UNREADABLE,
    Result.VERIFY_ERROR: Signature.OTHER_ERROR,
    Result.UNKNOWN_ERROR: Signature.OTHER_ERROR,
}


def _verify(signed_file_class, data: bytes) -> Signature:
    try:
        signed_file = signed_file_class(io.BytesIO(data))
    except Exception:
        # signify n-a putut citi structura de care are nevoie semnătura.
        return Signature.UNREADABLE

    result, _ = signed_file.explain_verify(**verification_policy())

    return _RESULT_CODES.get(result, Signature.OTHER_ERROR)


def verify_pe(data: bytes) -> Signature:
    return _verify(SignedPEFile, data)


def verify_msi(data: bytes) -> Signature:
    return _verify(SignedMsiFile, data)
