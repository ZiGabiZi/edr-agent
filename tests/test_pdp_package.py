"""
Pachetul pdp/ ca întreg: ce importă și dacă e identic cu exemplarul serverului.

- Importul lui pdp nu aduce yara: regulile rulează doar pe server, iar agentul
  nu are yara-python. Testul rulează într-un proces nou, ca modulele încărcate de
  alte teste să nu-l păcălească, și calculează câte un vector din fiecare familie,
  ca și importurile întârziate să treacă prin verificare.
- pdp/ folosește doar biblioteca standard, pefile, olefile și signify.
- pdp/ e identic în edr-agent și în edr-server, după modelul ContractSyncTests:
  agentul calculează vectorul la T1, serverul îl reface la T3, iar gazda
  calculează oracolul. Trei exemplare care diferă ar da trei verdicte.
"""

import ast
import subprocess
import sys
import unittest
from pathlib import Path

from tests.wire_contract import AGENT_REPO_ROOT, require_peer_repo


PACKAGE = "pdp"
ALLOWED_THIRD_PARTY = {"pefile", "olefile", "signify"}


def package_files(repo_root: Path) -> dict:
    """Fișierele pachetului, fără cache-uri: cale relativă → text cu LF."""
    root = repo_root / PACKAGE
    return {
        path.relative_to(root).as_posix(): path.read_bytes().replace(b"\r\n", b"\n")
        for path in sorted(root.rglob("*"))
        if path.is_file() and "__pycache__" not in path.parts and path.suffix != ".pyc"
    }


class IsolationTests(unittest.TestCase):
    def test_importing_and_using_pdp_does_not_bring_yara(self) -> None:
        script = (
            "import sys, pdp\n"
            "from tests.pdp_support import fixture\n"
            "for name in ('pe_suspect.exe', 'custom_actions.msi', 'lnk_padded.lnk',\n"
            "             'zip_nested.zip', 'tokens.ps1', 'smuggling.html'):\n"
            "    pdp.extract_vector(fixture(name), name.rsplit('.', 1)[1])\n"
            "print(sorted(m for m in sys.modules if m.split('.')[0] in ('yara', 'yara_x')))\n"
        )
        result = subprocess.run(
            [sys.executable, "-c", script],
            cwd=AGENT_REPO_ROOT, capture_output=True, text=True, timeout=120,
        )

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "[]")

    def test_only_the_declared_libraries_are_imported(self) -> None:
        stdlib = set(sys.stdlib_module_names)
        found = {}

        for path in sorted((AGENT_REPO_ROOT / PACKAGE).glob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    names = [alias.name for alias in node.names]
                elif isinstance(node, ast.ImportFrom) and node.level == 0:
                    names = [node.module or ""]
                else:
                    continue
                for name in names:
                    top = name.split(".")[0]
                    if top != PACKAGE and top not in stdlib:
                        found.setdefault(top, set()).add(path.name)

        self.assertLessEqual(
            set(found), ALLOWED_THIRD_PARTY,
            f"pdp/ importă biblioteci nedeclarate: {found}",
        )


class PackageSyncTests(unittest.TestCase):
    """Cele două exemplare ale lui pdp/ trebuie să fie identice, fișier cu fișier.

    Se compară după normalizarea CRLF/LF, ca la contract: repo-urile se clonează
    și pe Windows, și pe Linux. Octeții fixture-urilor nu sunt aici, ci în
    tests/pdp_fixtures, cu propriul .gitattributes.
    """

    def test_the_peer_repository_carries_the_same_package(self) -> None:
        peer_repo = require_peer_repo("sincronizarea celor două exemplare ale lui pdp/")

        if not (peer_repo / PACKAGE).is_dir():
            self.fail(
                f"{peer_repo.name} nu are pachetul {PACKAGE}/. Copiază-l din "
                f"edr-agent: agentul și serverul trebuie să calculeze același vector."
            )

        local = package_files(AGENT_REPO_ROOT)
        peer = package_files(peer_repo)

        self.assertEqual(
            sorted(set(local) ^ set(peer)), [],
            f"Fișiere prezente într-un singur exemplar al lui {PACKAGE}/.",
        )
        self.assertEqual(
            sorted(name for name in local if local[name] != peer[name]), [],
            f"Fișiere din {PACKAGE}/ care diferă între edr-agent și {peer_repo.name}: "
            f"un exemplar a fost editat fără să fie copiat în celălalt.",
        )


if __name__ == "__main__":
    unittest.main()
