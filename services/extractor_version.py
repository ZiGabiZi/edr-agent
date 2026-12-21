"""
Versiunea extractorului T1: cu ce cod s-a calculat un vector.
==============================================================

Problema rezolvată:
    Serverul poate compara doi vectori ai aceluiași fișier doar dacă i-a
    calculat același extractor. Codul din pdp/ nu e destul ca să se știe asta:
    bibliotecile lui citesc PE, OLE și semnăturile, iar mscerts e chiar lista
    de certificate de încredere. O altă versiune a lor poate da alt vector fără
    ca pdp/ să se schimbe.

Forma (contracts/PROTOCOL.md §6.3.1):
    schemă+cod+biblioteci, de exemplu 1+a1b2c3d4e5f6+0f9e8d7c6b5a

    Algoritmul e în contract, fiindcă serverul trebuie să obțină același text
    din propriile fișiere. Orice schimbare de aici se face întâi acolo.

De ce RECORD se citește direct:
    importlib.metadata sare pe tăcute peste fișierele din RECORD care nu mai
    sunt pe disc. O instalare incompletă ar primi astfel o versiune validă, dar
    alta decât a celorlalți, în loc de o eroare.

Limite:
    - Versiunea descrie fișierele de pe disc, deci trebuie calculată în procesul
      care calculează și vectorul. Altfel, un pachet actualizat între timp ar
      fi descris greșit.
    - Nu vede ce nu e în RECORD, nici bibliotecile sistemului de operare pe care
      le folosește oscrypto (CNG pe Windows, OpenSSL pe Linux).
    - E o afirmație a agentului: prinde două instalări diferite, nu un agent
      care minte.
"""

import csv
import hashlib
import sys
from importlib import metadata
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Iterable, List, NamedTuple, Optional, Sequence, Tuple

from pdp.schema import SCHEMA_VERSION


AGENT_ROOT = Path(__file__).resolve().parent.parent

# Tot ce importă pdp/, cu dependențele lor. Ordinea intră în amprentă.
LIBRARIES: Tuple[str, ...] = (
    "asn1crypto",
    "certvalidator",
    "mscerts",
    "olefile",
    "oscrypto",
    "pefile",
    "signify",
    "typing_extensions",
)

_SHORT_DIGITS = 12


class ExtractorVersionError(Exception):
    """Versiunea nu se poate calcula, deci un vector nu s-ar putea compara."""


class ExtractorVersion(NamedTuple):
    schema: int
    code: str        # SHA-256 hex al codului din pdp/
    libraries: str   # SHA-256 hex al bibliotecilor instalate

    def __str__(self) -> str:
        return (
            f"{self.schema}+{self.code[:_SHORT_DIGITS]}"
            f"+{self.libraries[:_SHORT_DIGITS]}"
        )


def extractor_version() -> ExtractorVersion:
    """Versiunea extractorului instalat acum. Recitește fișierele la fiecare apel."""
    return ExtractorVersion(SCHEMA_VERSION, code_fingerprint(), libraries_fingerprint())


def code_fingerprint(root: Path = AGENT_ROOT) -> str:
    """SHA-256 peste fișierele .py din pdp/, cu capetele de linie aduse la LF."""
    digest = hashlib.sha256()
    try:
        names = [
            path.relative_to(root).as_posix()
            for path in (root / "pdp").rglob("*.py")
            if "__pycache__" not in path.parts
        ]
        if not names:
            raise ExtractorVersionError(f"No extractor code found in {root / 'pdp'}")

        for name in _in_byte_order(names):
            text = (root / name).read_bytes().replace(b"\r\n", b"\n")
            _add(digest, name, content=text)
    except (OSError, ValueError) as error:
        raise ExtractorVersionError(f"Could not read the extractor code: {error}") from error

    return digest.hexdigest()


def libraries_fingerprint(
    libraries: Sequence[str] = LIBRARIES, search_path: Optional[List[str]] = None
) -> str:
    """
    SHA-256 peste fișierele instalate ale bibliotecilor.

    `search_path` înlocuiește sys.path; îl folosesc doar testele.
    """
    digest = hashlib.sha256()
    for library in libraries:
        try:
            distribution = _find(library, search_path)
            for name in _installed_files(library, distribution):
                content = Path(str(distribution.locate_file(name))).read_bytes()
                _add(digest, library, name, content=content)
        except (OSError, ValueError, csv.Error) as error:
            raise ExtractorVersionError(
                f"Could not read the installed files of {library}: {error}"
            ) from error

    return digest.hexdigest()


def _find(library: str, search_path: Optional[List[str]]) -> metadata.Distribution:
    path = sys.path if search_path is None else search_path
    for distribution in metadata.Distribution.discover(name=library, path=path):
        return distribution
    raise ExtractorVersionError(f"{library} is not installed")


def _installed_files(library: str, distribution: metadata.Distribution) -> List[str]:
    """Căile din RECORD care intră în amprentă, în ordinea ei."""
    record = distribution.read_text("RECORD")
    if record is None:
        raise ExtractorVersionError(f"{library} has no readable RECORD")

    names = set()
    for row in csv.reader(record.splitlines(), strict=True):
        # Fiecare rând are cale, amprentă și mărime:
        # https://packaging.python.org/en/latest/specifications/recording-installed-packages/
        if len(row) != 3 or not row[0]:
            raise ExtractorVersionError(f"{library} has a malformed RECORD row: {row!r}")
        name = row[0].replace("\\", "/")
        if _belongs_to_the_fingerprint(name):
            names.add(name)

    if not names:
        raise ExtractorVersionError(f"{library} lists no installed files in RECORD")
    return _in_byte_order(names)


def _belongs_to_the_fingerprint(name: str) -> bool:
    parts = PurePosixPath(name).parts
    outside_the_packages = (
        ".." in parts or name.startswith("/") or bool(PureWindowsPath(name).drive)
    )
    return not (
        outside_the_packages
        or "__pycache__" in parts
        or name.endswith(".pyc")
        or any(part.endswith(".dist-info") for part in parts)
    )


def _in_byte_order(names: Iterable[str]) -> List[str]:
    return sorted(names, key=lambda name: name.encode("utf-8"))


def _add(digest: "hashlib._Hash", *labels: str, content: bytes) -> None:
    """
    Adaugă un fișier: etichetele, lungimea și conținutul, separate prin NUL.

    Lungimea împiedică două împărțiri diferite ale acelorași octeți să dea
    aceeași amprentă.
    """
    for label in labels:
        digest.update(label.encode("utf-8") + b"\0")
    digest.update(str(len(content)).encode("ascii") + b"\0")
    digest.update(content)
