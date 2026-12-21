"""
Fixture-urile testelor pdp/: unde stau și cum se citesc.

Fixture-urile sunt construite de tests/pdp_fixtures/build_fixtures.py; niciunul
nu vine din corpus. Cele mai multe sunt fișiere comise; cele din
build_fixtures.IN_MEMORY se construiesc aici, la rulare, fără să atingă discul
(lnk_padded.lnk și minified.js, pe care Defender le ia drept malware).

Modulul nu importă pdp/: fiecare test își cheamă direct modulul pe care îl
verifică, iar testele vectorului întreg stau în test_pdp_extract.py.
"""

from pathlib import Path
from typing import List

from tests.pdp_fixtures import build_fixtures


FIXTURES = Path(__file__).resolve().parent / "pdp_fixtures"
EXPECTED_VECTORS = FIXTURES / "expected_vectors.json"
FIXTURE_BUILDER = "build_fixtures.py"


def fixture_paths() -> List[Path]:
    """Fixture-urile de pe disc, fără scriptul care le construiește, fără
    vectorii așteptați și fără fișierele ascunse (.gitattributes)."""
    return [
        path for path in sorted(FIXTURES.iterdir())
        if path.is_file()
        and not path.name.startswith(".")
        and path.suffix != ".json"
        and path.name != FIXTURE_BUILDER
    ]


def fixture_names() -> List[str]:
    """Toate fixture-urile: cele de pe disc și cele construite în memorie."""
    return sorted({path.name for path in fixture_paths()} | set(build_fixtures.IN_MEMORY))


def fixture(name: str) -> bytes:
    build = build_fixtures.IN_MEMORY.get(name)
    if build is not None:
        return build()
    return (FIXTURES / name).read_bytes()
