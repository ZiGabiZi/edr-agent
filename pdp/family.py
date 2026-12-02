"""
Recunoașterea familiei de format și extensie_nepotrivita (4.6 A).
=================================================================

PROTOCOL §2.1 cere formatul recunoscut după conținut, nu după extensie. Pentru
PE, lnk, msi și arhive există semnături sigure în primii octeți. Textul n-are
una, deci scripturile și html se recunosc după extensie; consecința, declarată
la 4.6 A: la ele extensie_nepotrivita nu se poate aprinde.

Ordinea verificărilor contează doar la fișierele care ar putea avea două
semnături: un PE cu o arhivă lipită la final (un SFX) începe cu MZ, deci e PE.
"""

import io
import struct
from pathlib import PureWindowsPath
from typing import FrozenSet, Optional, Tuple

import olefile

from pdp.schema import Family, ScriptLanguage


# --- Listele de extensii de la 4.6 A ------------------------------------------

PE_EXTENSIONS: FrozenSet[str] = frozenset(
    "exe dll sys ocx cpl scr drv efi mui ax com pyd node".split()
)
MSI_EXTENSIONS: FrozenSet[str] = frozenset("msi msp mst msm".split())
LNK_EXTENSIONS: FrozenSet[str] = frozenset({"lnk"})
ARCHIVE_EXTENSIONS: FrozenSet[str] = frozenset(
    "zip jar msix appx msixbundle appxbundle nupkg vsix whl apk xpi "
    "docx xlsx pptx odt ods odp epub".split()
)

SCRIPT_LANGUAGES = {
    "ps1": ScriptLanguage.PS1,
    "bat": ScriptLanguage.BAT,
    "cmd": ScriptLanguage.CMD,
    "vbs": ScriptLanguage.VBS,
    "js": ScriptLanguage.JS,
    "hta": ScriptLanguage.HTA,
    "wsf": ScriptLanguage.WSF,
    "py": ScriptLanguage.PY,
}
HTML_EXTENSIONS: FrozenSet[str] = frozenset({"html", "htm"})

# „Alte familii cunoscute": documente și media, plus scripturile și html.
OTHER_KNOWN_EXTENSIONS: FrozenSet[str] = (
    frozenset(
        "pdf doc xls ppt rtf txt csv jpg jpeg png gif bmp ico "
        "mp3 mp4 avi mkv wav".split()
    )
    | frozenset(SCRIPT_LANGUAGES)
    | HTML_EXTENSIONS
)

_OWN_EXTENSIONS = {
    Family.PE: PE_EXTENSIONS,
    Family.MSI: MSI_EXTENSIONS,
    Family.LNK: LNK_EXTENSIONS,
    Family.ARCHIVE: ARCHIVE_EXTENSIONS,
}
_ALL_KNOWN_EXTENSIONS: FrozenSet[str] = (
    PE_EXTENSIONS | MSI_EXTENSIONS | LNK_EXTENSIONS | ARCHIVE_EXTENSIONS
    | OTHER_KNOWN_EXTENSIONS
)


def normalize_extension(extension: Optional[str]) -> str:
    """Extensia fără punct, cu litere mici; șirul gol când lipsește."""
    if not extension:
        return ""

    return extension.strip().lstrip(".").lower()


def extension_from_path(path: str) -> str:
    """Extensia unei căi de pe endpoint.

    Calea vine mereu de pe un agent Windows. Pe serverul Linux, Path ar fi
    PosixPath și ar citi „C:\\dir.v2\\fisier" ca un singur nume cu extensia
    „v2\\fisier". PureWindowsPath taie calea la fel pe ambele sisteme.
    """
    return normalize_extension(PureWindowsPath(path).suffix)


def extension_mismatch(family: Family, extension: str) -> bool:
    """extensie_nepotrivita: familia recunoscută din conținut e PE, msi, lnk sau
    arhivă, iar extensia aparține altei liste cunoscute. Fără extensie sau cu
    una necunoscută (tmp, dat, bin …), nu."""
    own = _OWN_EXTENSIONS.get(family)

    if own is None or not extension:
        return False

    return extension in _ALL_KNOWN_EXTENSIONS and extension not in own


# --- Semnăturile din conținut --------------------------------------------------

# lnk: HeaderSize = 0x4C și LinkCLSID 00021401-0000-0000-C000-000000000046
# (MS-SHLLINK §2.1), cu primele trei câmpuri ale GUID-ului little-endian.
LNK_HEADER_SIZE = 0x4C
LNK_CLSID = bytes.fromhex("0114020000000000c000000000000046")

OLE_MAGIC = bytes.fromhex("d0cf11e0a1b11ae1")
# CLSID-ul stocării rădăcină a unei baze Windows Installer.
MSI_ROOT_CLSID = "000C1084-0000-0000-C000-000000000046"

ZIP_MAGICS = (b"PK\x03\x04", b"PK\x05\x06")


def pe_header_offset(data: bytes) -> Optional[int]:
    """Offsetul semnăturii PE\\0\\0, dacă data începe cu un PE; altfel None.

    MZ la început, apoi PE\\0\\0 la offsetul din e_lfanew (0x3C). Merge și pe
    un început de fișier, cât timp antetul PE încape în el.
    """
    if len(data) < 0x40 or data[:2] != b"MZ":
        return None

    (e_lfanew,) = struct.unpack_from("<I", data, 0x3C)

    if e_lfanew + 4 > len(data) or data[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
        return None

    return e_lfanew


def is_lnk(data: bytes) -> bool:
    return (
        len(data) >= LNK_HEADER_SIZE
        and struct.unpack_from("<I", data, 0)[0] == LNK_HEADER_SIZE
        and data[4:20] == LNK_CLSID
    )


def open_ole(data: bytes) -> olefile.OleFileIO:
    """Deschide un container OLE din memorie. Un obiect fișier, nu bytes: olefile
    tratează un șir de octeți mai scurt de 1536 drept nume de fișier."""
    return olefile.OleFileIO(io.BytesIO(data))


def recognize(data: bytes, extension: str) -> Tuple[Family, bool]:
    """Familia fișierului și dacă structura recunoscută după semnătură e necitibilă.

    Al doilea element e True doar pentru un container OLE care nu se poate
    deschide: atunci nu se poate ști dacă e msi, iar familia rămâne OTHER.
    Celelalte familii își descoperă singure structura necitibilă, în extractor.
    """
    if pe_header_offset(data) is not None:
        return Family.PE, False

    if is_lnk(data):
        return Family.LNK, False

    if data[:8] == OLE_MAGIC:
        try:
            ole = open_ole(data)
        except Exception:
            # Orice eșec al lui olefile, cu aceeași versiune, e același pe agent
            # și pe server; îl transformăm în steag, nu în excepție.
            return Family.OTHER, True

        try:
            root = ole.root
            if root is not None and (root.clsid or "").upper() == MSI_ROOT_CLSID:
                return Family.MSI, False
        finally:
            ole.close()

        return Family.OTHER, False

    if data[:4] in ZIP_MAGICS:
        return Family.ARCHIVE, False

    if extension in SCRIPT_LANGUAGES:
        return Family.SCRIPT, False

    if extension in HTML_EXTENSIONS:
        return Family.HTML, False

    return Family.OTHER, False
