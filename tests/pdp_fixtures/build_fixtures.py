"""
Construiește fixture-urile testelor pdp/ și vectorii lor de referință.
======================================================================

Fixture-urile sunt fișiere mici, construite aici, octet cu octet, după
specificațiile formatelor. Niciunul nu vine din corpus și niciunul nu face ceva
dacă e deschis: tokenii din scripturi stau în comentarii sau în apeluri fără
efect, PE-urile au doar instrucțiuni RET, iar arhivele conțin text.

Fișierele se comit; scriptul rămâne ca dovadă a felului în care au fost făcute.
Rularea din nou produce aceiași octeți, cu o excepție: msi-ul, pe care Windows
Installer îl scrie cu un identificator de revizie aleator.

Fixture-urile din IN_MEMORY nu se scriu pe disc: testele le construiesc la
rulare (tests/pdp_support.py). Sunt cele pe care Microsoft Defender le-a luat
drept malware, deși nu fac nimic:

- lnk_padded.lnk, pe 2 decembrie 2026, ca Trojan:Win32/WinLNK.Q!MTB: umplutura
  cu caractere albe din argumente e chiar tehnica din CVE-2025-9491 pe care o
  descrie;
- minified.js, pe 21 decembrie 2026, ca Trojan:Script/ObfusScript.A!ml: imită un
  script minificat, cu eval, atob și fromCharCode.

Octeții sunt aceiași; doar nu mai există un fișier de șters.

Trei pași, fiecare cu interpretorul lui:

    .venv\\Scripts\\python.exe tests\\pdp_fixtures\\build_fixtures.py
    ..\\edr-server\\.venv\\Scripts\\python.exe tests\\pdp_fixtures\\build_fixtures.py --msi
    .venv\\Scripts\\python.exe tests\\pdp_fixtures\\build_fixtures.py --expected

Al doilea pas cere Python 3.12 pe Windows: msilib, din biblioteca standard, a
fost scos în 3.13. Folosește doar biblioteca standard și Windows Installer.
Al treilea scrie expected_vectors.json cu pdp/ curent; valorile se verifică de
om, câmp cu câmp, în tests/test_pdp_extractors.py, înainte de a fi comise.
"""

import base64
import hashlib
import json
import struct
import sys
import zipfile
import zlib
from pathlib import Path


HERE = Path(__file__).resolve().parent
EXPECTED_FILE = HERE / "expected_vectors.json"

# Data fixă din arhive, ca rularea din nou să dea aceiași octeți.
ZIP_DATE_TIME = (2026, 12, 1, 12, 0, 0)


def pseudo_random(seed: str, size: int) -> bytes:
    """Octeți cu entropie mare, deterministici: SHA-256 în mod contor."""
    out = bytearray()
    counter = 0

    while len(out) < size:
        out += hashlib.sha256(f"{seed}:{counter}".encode()).digest()
        counter += 1

    return bytes(out[:size])


# --- PE ----------------------------------------------------------------------

FILE_ALIGNMENT = 0x200
SECTION_ALIGNMENT = 0x1000

SCN_CODE = 0x00000020
SCN_INITIALIZED = 0x00000040
SCN_EXECUTE = 0x20000000
SCN_READ = 0x40000000
SCN_WRITE = 0x80000000


def _align(value: int, alignment: int) -> int:
    return (value + alignment - 1) // alignment * alignment


def import_table(rva: int, dll: str, functions) -> tuple:
    """Tabela de importuri a unei singure DLL, plasată la `rva`.

    Întoarce octeții, RVA-ul și dimensiunea directorului de importuri.
    """
    descriptors_size = 20 * 2
    thunks_size = 4 * (len(functions) + 1)
    ilt_rva = rva + descriptors_size
    iat_rva = ilt_rva + thunks_size
    names_rva = iat_rva + thunks_size

    hint_names = bytearray()
    name_rvas = []
    for function in functions:
        name_rvas.append(names_rva + len(hint_names))
        entry = struct.pack("<H", 0) + function.encode() + b"\x00"
        hint_names += entry + (b"\x00" if len(entry) % 2 else b"")

    dll_rva = names_rva + len(hint_names)
    thunks = struct.pack(f"<{len(functions) + 1}I", *name_rvas, 0)

    table = (
        struct.pack("<IIIII", ilt_rva, 0, 0, dll_rva, iat_rva)
        + bytes(20)
        + thunks
        + thunks
        + hint_names
        + dll.encode() + b"\x00"
    )

    return table, rva, descriptors_size


def build_pe(sections, entry_point: int, imports, *, dll: bool, overlay: bytes = b"") -> bytes:
    """Un PE32 minimal. sections: (nume, conținut, caracteristici) în ordine;
    imports: (indicele secțiunii, numele DLL-ului, funcțiile)."""
    headers_size = _align(0x40 + 4 + 20 + 224 + 40 * len(sections), FILE_ALIGNMENT)

    layout = []
    raw_pointer = headers_size
    virtual_address = SECTION_ALIGNMENT
    for name, content, characteristics in sections:
        raw_size = _align(len(content), FILE_ALIGNMENT)
        layout.append([name, bytearray(content), characteristics, virtual_address, raw_pointer, raw_size])
        raw_pointer += raw_size
        virtual_address += _align(max(len(content), 1), SECTION_ALIGNMENT)

    import_section, import_dll, import_functions = imports
    section = layout[import_section]
    table, import_rva, import_size = import_table(section[3], import_dll, import_functions)
    section[1][:len(table)] = table

    size_of_image = virtual_address
    data_directories = [(0, 0)] * 16
    data_directories[1] = (import_rva, import_size)

    dos_header = b"MZ" + bytes(0x3A) + struct.pack("<I", 0x40)
    coff = struct.pack(
        "<HHIIIHH", 0x014C, len(sections), 0, 0, 0, 224,
        0x2102 if dll else 0x0102,
    )
    optional = struct.pack(
        "<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII",
        0x10B, 14, 0,
        sum(s[5] for s in layout if s[2] & SCN_CODE),
        sum(s[5] for s in layout if s[2] & SCN_INITIALIZED),
        0, entry_point, SECTION_ALIGNMENT, 2 * SECTION_ALIGNMENT,
        0x10000000 if dll else 0x00400000, SECTION_ALIGNMENT, FILE_ALIGNMENT,
        6, 0, 0, 0, 6, 0, 0,
        size_of_image, headers_size, 0,
        2, 0x0140, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16,
    ) + b"".join(struct.pack("<II", rva, size) for rva, size in data_directories)

    section_table = b"".join(
        struct.pack(
            "<8sIIIIIIHHI", name.encode(), max(len(content), 1), va, raw_size,
            raw_ptr, 0, 0, 0, 0, characteristics,
        )
        for name, content, characteristics, va, raw_ptr, raw_size in layout
    )

    image = bytearray(dos_header + b"PE\x00\x00" + coff + optional + section_table)
    image += bytes(headers_size - len(image))

    for _, content, _, _, _, raw_size in layout:
        image += bytes(content) + bytes(raw_size - len(content))

    return bytes(image + overlay)


# 64 de valori, fiecare de 8 ori: entropia e exact 6 biți (6000 de miimi).
SIX_BIT_CODE = bytes(range(0xC0, 0x100)) * 8


def pe_suspect() -> bytes:
    """W+X, nume de ambalator, intrare în a doua secțiune de cod, secțiune cu
    entropie mare, trioul de injectare, anti-depanare și încărcare dinamică
    printre 6 importuri, overlay de 100 de octeți."""
    return build_pe(
        [
            (".text", SIX_BIT_CODE, SCN_CODE | SCN_EXECUTE | SCN_READ),
            ("UPX1", pseudo_random("pdp-pe-suspect", 4096),
             SCN_CODE | SCN_EXECUTE | SCN_READ | SCN_WRITE),
            (".idata", bytes(0x200), SCN_INITIALIZED | SCN_READ | SCN_WRITE),
        ],
        entry_point=0x2010,
        imports=(2, "KERNEL32.dll", [
            "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread",
            "CheckRemoteDebuggerPresent", "LoadLibraryA", "GetProcAddress",
        ]),
        dll=False,
        overlay=b"pdp-overlay-" * 8 + b"end!",
    )


def pe_plain() -> bytes:
    """Un DLL fără niciun semn: secțiuni obișnuite, intrarea în .text și
    IsDebuggerPresent, care nu trebuie să conteze ca anti-depanare."""
    return build_pe(
        [
            (".text", SIX_BIT_CODE, SCN_CODE | SCN_EXECUTE | SCN_READ),
            (".rdata", bytes(0x200), SCN_INITIALIZED | SCN_READ),
            (".data", bytes(0x200), SCN_INITIALIZED | SCN_READ | SCN_WRITE),
        ],
        entry_point=0x1000,
        imports=(1, "KERNEL32.dll", ["GetTickCount", "Sleep", "GetLastError", "IsDebuggerPresent"]),
        dll=True,
    )


# --- lnk (MS-SHLLINK) --------------------------------------------------------

LNK_CLSID = bytes.fromhex("0114020000000000c000000000000046")
MY_COMPUTER_CLSID = bytes.fromhex("e04fd020ea3a6910a2d808002b30309d")

HAS_LINK_TARGET_ID_LIST = 0x01
HAS_LINK_INFO = 0x02
HAS_RELATIVE_PATH = 0x08
HAS_ARGUMENTS = 0x20
IS_UNICODE = 0x80
HAS_EXP_STRING = 0x200

SW_SHOWNORMAL = 1
SW_SHOWMINNOACTIVE = 7


def lnk_header(flags: int, show_command: int) -> bytes:
    return struct.pack(
        "<I16sIIQQQIiIHHII", 0x4C, LNK_CLSID, flags, 0x20, 0, 0, 0, 0, 0,
        show_command, 0, 0, 0, 0,
    )


def lnk_string(text: str) -> bytes:
    return struct.pack("<H", len(text)) + text.encode("utf-16-le")


def id_item(content: bytes) -> bytes:
    return struct.pack("<H", len(content) + 2) + content


def file_entry(primary: str, long_name: str, *, folder: bool, version: int = 9) -> bytes:
    """Element de fișier din IDList, cu blocul de extensie 0xBEEF0004 (libfwsi)."""
    class_type = 0x31 if folder else 0x32
    name = primary.encode("ascii") + b"\x00"
    if len(name) % 2:
        name += b"\x00"

    extension = struct.pack("<IIIH", 0xBEEF0004, 0, 0, 0x2E)
    if version >= 7:
        extension += bytes(2 + 8 + 8)
    if version >= 3:
        extension += struct.pack("<H", 0)
    if version >= 9:
        extension += bytes(4)
    if version >= 8:
        extension += bytes(4)
    extension += long_name.encode("utf-16-le") + b"\x00\x00"
    extension += struct.pack("<H", 0x14)
    extension = struct.pack("<HH", len(extension) + 4, version) + extension

    body = struct.pack("<BBIIH", class_type, 0, 0, 0, 0x20 if not folder else 0x10) + name
    return id_item(body + extension)


def id_list(*items: bytes) -> bytes:
    content = b"".join(items) + b"\x00\x00"
    return struct.pack("<H", len(content)) + content


def id_list_root_and_volume() -> tuple:
    return (
        id_item(b"\x1f\x50" + MY_COMPUTER_CLSID),
        id_item(b"\x2f" + b"C:\\".ljust(22, b"\x00")),
    )


def link_info(local_base_path: str) -> bytes:
    volume_id = struct.pack("<IIII", 0x11, 3, 0x1234ABCD, 0x10) + b"\x00"
    header_size = 0x1C
    volume_offset = header_size
    base_offset = volume_offset + len(volume_id)
    base = local_base_path.encode("latin-1") + b"\x00"
    suffix_offset = base_offset + len(base)
    body = volume_id + base + b"\x00"
    size = header_size + len(body)
    return struct.pack(
        "<IIIIIII", size, header_size, 0x1, volume_offset, base_offset, 0, suffix_offset,
    ) + body


def environment_block(target: str) -> bytes:
    ansi = target.encode("latin-1").ljust(260, b"\x00")
    unicode = target.encode("utf-16-le").ljust(520, b"\x00")
    return struct.pack("<II", 0x314, 0xA0000001) + ansi + unicode


POWERSHELL_RELATIVE = r"..\..\..\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
# Umplutura din CVE-2025-9491: 300 de caractere albe înaintea comenzii.
PADDING = " " * 120 + "\t" * 20 + "\r\n" * 30 + " " * 100


def lnk_padded() -> bytes:
    """Ținta powershell.exe (cale relativă și variabilă de mediu), argumentele
    precedate de 300 de caractere albe, fereastra minimizată."""
    flags = HAS_RELATIVE_PATH | HAS_ARGUMENTS | IS_UNICODE | HAS_EXP_STRING
    return (
        lnk_header(flags, SW_SHOWMINNOACTIVE)
        + lnk_string(POWERSHELL_RELATIVE)
        + lnk_string(PADDING + "-NoProfile -Command Write-Output pdp-fixture")
        + environment_block(r"%windir%\System32\WindowsPowerShell\v1.0\powershell.exe")
        + bytes(4)
    )


def lnk_plain() -> bytes:
    """Un program obișnuit, descris în IDList (cu nume scurt și nume lung) și în
    LinkInfo; fără argumente."""
    flags = HAS_LINK_TARGET_ID_LIST | HAS_LINK_INFO | IS_UNICODE
    root, volume = id_list_root_and_volume()
    return (
        lnk_header(flags, SW_SHOWNORMAL)
        + id_list(
            root, volume,
            file_entry("Tools", "Tools", folder=True),
            file_entry("DOCUME~1.EXE", "Document Viewer.exe", folder=False),
        )
        + link_info(r"C:\Tools\Document Viewer.exe")
        + bytes(4)
    )


def lnk_idlist_interpreter() -> bytes:
    """Ținta doar în IDList: numele principal e cel scurt, POWERS~1.EXE, iar
    powershell.exe apare numai în blocul de extensie, versiunea 8."""
    flags = HAS_LINK_TARGET_ID_LIST | HAS_ARGUMENTS | IS_UNICODE
    root, volume = id_list_root_and_volume()
    return (
        lnk_header(flags, SW_SHOWNORMAL)
        + id_list(
            root, volume,
            file_entry("Windows", "Windows", folder=True),
            file_entry("POWERS~1.EXE", "powershell.exe", folder=False, version=8),
        )
        + lnk_string("-NoProfile")
        + bytes(4)
    )


# --- arhive -------------------------------------------------------------------

def _crc_table() -> list:
    table = []
    for value in range(256):
        for _ in range(8):
            value = (value >> 1) ^ 0xEDB88320 if value & 1 else value >> 1
        table.append(value)
    return table


_CRC_TABLE = _crc_table()


class ZipCrypto:
    """Criptarea tradițională PKWARE (APPNOTE §6.1), pentru o intrare criptată
    reală, pe care zipfile o poate decripta cu parola."""

    def __init__(self, password: bytes) -> None:
        self.keys = [0x12345678, 0x23456789, 0x34567890]
        for byte in password:
            self._update(byte)

    def _crc(self, crc: int, byte: int) -> int:
        return (crc >> 8) ^ _CRC_TABLE[(crc ^ byte) & 0xFF]

    def _update(self, byte: int) -> None:
        k0, k1, k2 = self.keys
        k0 = self._crc(k0, byte)
        k1 = ((k1 + (k0 & 0xFF)) * 134775813 + 1) & 0xFFFFFFFF
        k2 = self._crc(k2, k1 >> 24)
        self.keys = [k0, k1, k2]

    def encrypt(self, plain: bytes) -> bytes:
        out = bytearray()
        for byte in plain:
            temp = (self.keys[2] | 2) & 0xFFFF
            out.append(byte ^ ((temp * (temp ^ 1)) >> 8) & 0xFF)
            self._update(byte)
        return bytes(out)


def zip_encrypted() -> bytes:
    """O intrare stocată, criptată ZipCrypto cu parola „pdp"."""
    name = b"notes.txt"
    plain = b"pdp fixture: continut criptat, doar text.\n"
    crc = zlib.crc32(plain)
    header = pseudo_random("pdp-zip-header", 11) + bytes([crc >> 24])
    encrypted = ZipCrypto(b"pdp").encrypt(header + plain)
    dos_time, dos_date = 0x6000, 0x5D81   # 2026-12-01 12:00:00

    local = struct.pack(
        "<4sHHHHHIIIHH", b"PK\x03\x04", 20, 0x0001, 0, dos_time, dos_date,
        crc, len(encrypted), len(plain), len(name), 0,
    ) + name + encrypted
    central = struct.pack(
        "<4sHHHHHHIIIHHHHHII", b"PK\x01\x02", 20, 20, 0x0001, 0, dos_time, dos_date,
        crc, len(encrypted), len(plain), len(name), 0, 0, 0, 0, 0, 0,
    ) + name
    end = struct.pack(
        "<4sHHHHIIH", b"PK\x05\x06", 0, 0, 1, 1, len(central), len(local), 0,
    )
    return local + central + end


def _zip(entries) -> bytes:
    import io

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, content, method in entries:
            info = zipfile.ZipInfo(name, ZIP_DATE_TIME)
            info.compress_type = method
            info.external_attr = 0o644 << 16
            archive.writestr(info, content)
    return buffer.getvalue()


def zip_nested() -> bytes:
    """O arhivă în arhivă și un executabil după nume (conținutul e pe_plain)."""
    inner = _zip([("a.txt", b"pdp fixture: arhiva interioara\n", zipfile.ZIP_STORED)])
    return _zip([
        ("readme.txt", b"pdp fixture: " + b"text repetat " * 200, zipfile.ZIP_DEFLATED),
        ("inner/payload.zip", inner, zipfile.ZIP_STORED),
        ("bin/tool.exe", pe_plain(), zipfile.ZIP_DEFLATED),
    ])


def jar_app() -> bytes:
    """Manifest Java și o clasă (doar antetul CAFEBABE, nu bytecode real)."""
    return _zip([
        ("META-INF/", b"", zipfile.ZIP_STORED),
        ("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\r\nMain-Class: pdp.App\r\n\r\n", zipfile.ZIP_DEFLATED),
        ("pdp/App.class", b"\xca\xfe\xba\xbe" + bytes(60), zipfile.ZIP_DEFLATED),
    ])


# --- scripturi și html ------------------------------------------------------

ENCODED = base64.b64encode("Write-Output 'pdp'".encode("utf-16-le")).decode()

TOKENS_PS1 = f"""# fixture pdp: fiecare comentariu de mai jos contine un token numarat de extractor.
# Scriptul nu descarca si nu executa nimic: tokenii stau numai in comentarii.
# DownloadString
# Invoke-WebRequest
# iwr
# IEX
# Invoke-Expression
# powershell -enc {ENCODED}
# FromBase64String
# [char]112 [char]100
# -w hidden
Write-Output "pdp` fixture`t"
"""

CARETS_BAT = """@echo off
rem fixture pdp: evadari cu ^ in cmd
s^e^t ^m^s^g^=^p^d^p
e^c^h^o %msg%
"""

CHARS_VBS = """' fixture pdp: Execute si Chr, fara alt efect decat o fereastra de mesaj
Dim s
s = Chr(77) & Chr(115) & Chr(103) & Chr(66) & Chr(111) & Chr(120) & ChrW(32) & Chr(34) & Chr(112) & Chr(100) & Chr(112) & Chr(34)
Execute(s)
CreateObject("WScript.Shell").Run "notepad.exe", 0, False
"""

MINIFIED_JS = (
    "// fixture pdp\n"
    "var re = /a/; re.exec(\"a\");\n"
    "var s = String.fromCharCode(112, 100, 112, 32, 102, 105, 120, 116, 117, 114, 101);\n"
    "eval(\"1 + 1\");\n"
    "var b = atob(\"cGRw\");\n"
    + "".join(f"var a{index}=0;" for index in range(600))
    + "\n"
)

PLAIN_PY = """# fixture pdp
import base64
import sqlite3
from urllib.request import urlopen

conn = sqlite3.connect(":memory:")
cursor = conn.cursor()
cursor.execute("select 1")
exec("x = 1")
data = base64.b64decode("cGRw")
"""

UNICODE_PS1 = "# fixture pdp: diacritice ăîșțâ ĂÎȘȚÂ\r\nIEX 'Write-Output ok'\r\n"

PAYLOAD = base64.b64encode(b"pdp fixture " * 560).decode()
IMAGE = "A" * 12000

SMUGGLING_HTML = f"""<!doctype html>
<html><head><meta charset="utf-8"><title>pdp fixture</title></head>
<body>
<img alt="" src="data:image/png;base64,{IMAGE}">
<script>
// fixture pdp: construieste un fisier text si il ofera la descarcare
var payload = "{PAYLOAD}";
var blob = new Blob([atob(payload)], {{type: "text/plain"}});
var link = document.createElement("a");
link.href = URL.createObjectURL(blob);
link.download = "fixture.txt";
</script>
</body></html>
"""

PLAIN_HTML = """<html><head>
<script src="https://cdn.example.com/lib.js"></script>
<script>var x = 1;</script>
</head><body>
<a href="https://example.org/">extern</a> <a href="/local">local</a>
<iframe src="//example.net/frame"></iframe>
<form action="https://example.org/submit"><input name="q"></form>
</body></html>
"""


def fixtures() -> dict:
    return {
        "pe_suspect.exe": pe_suspect(),
        "pe_plain.dll": pe_plain(),
        "lnk_padded.lnk": lnk_padded(),
        "lnk_plain.lnk": lnk_plain(),
        "lnk_idlist_interpreter.lnk": lnk_idlist_interpreter(),
        "zip_encrypted.zip": zip_encrypted(),
        "zip_nested.zip": zip_nested(),
        "jar_app.jar": jar_app(),
        "tokens.ps1": TOKENS_PS1.encode(),
        "carets.bat": CARETS_BAT.encode(),
        "chars.vbs": CHARS_VBS.encode(),
        "minified.js": MINIFIED_JS.encode(),
        "plain.py": PLAIN_PY.encode(),
        "unicode.ps1": b"\xff\xfe" + UNICODE_PS1.encode("utf-16-le"),
        "smuggling.html": SMUGGLING_HTML.encode(),
        "plain.html": PLAIN_HTML.encode(),
    }


# Construite în memorie, niciodată scrise pe disc (vezi docstring-ul modulului).
IN_MEMORY = {
    "lnk_padded.lnk": lnk_padded,
    "minified.js": MINIFIED_JS.encode,
}


def build_msi() -> None:
    """custom_actions.msi: trei acțiuni personalizate (VBScript în tabelă, DLL
    din Binary, setarea unui director) și pe_plain.dll în tabela Binary."""
    # msilib a ieșit din biblioteca standard în Python 3.13.
    import msilib  # type: ignore[import-not-found]
    from msilib import schema  # type: ignore[import-not-found]

    path = HERE / "custom_actions.msi"
    database = msilib.init_database(
        str(path), schema, "pdp fixture", "{8F2A6C9E-3B1D-4E57-9A0B-2C4D6E8F1A3B}",
        "1.0.0", "pdp",
    )
    msilib.add_data(database, "Binary", [("HelperBin", msilib.Binary(str(HERE / "pe_plain.dll")))])
    msilib.add_data(database, "CustomAction", [
        ("ShowNote", 38, None, "Dim note"),
        ("RunHelper", 1, "HelperBin", "Entry"),
        ("SetInstallDir", 35, "TARGETDIR", "[ProgramFilesFolder]"),
    ])
    database.Commit()
    database.Close()


def fixture_paths() -> list:
    """Fixture-urile din folder: tot în afară de script, de vectorii așteptați
    și de fișierele ascunse (.gitattributes)."""
    return [
        path for path in sorted(HERE.iterdir())
        if path.is_file()
        and not path.name.startswith(".")
        and path.suffix not in {".json"}
        and path.name != Path(__file__).name
    ]


def write_expected() -> None:
    sys.path.insert(0, str(HERE.parents[1]))
    import pdp

    contents = {path.name: path.read_bytes() for path in fixture_paths()}
    contents.update({name: build() for name, build in IN_MEMORY.items()})

    expected = {}
    for name in sorted(contents):
        vector = pdp.extract_vector(contents[name], pdp.extension_from_path(name))
        decoded = pdp.decode_vector(vector)
        expected[name] = {
            "vector": vector.hex(),
            "family": decoded.family.name,
            "flags": decoded.flags,
            "general": dict(decoded.general),
            "block": dict(decoded.block),
        }

    EXPECTED_FILE.write_text(json.dumps(expected, indent=2) + "\n", encoding="utf-8")


def main() -> None:
    if "--msi" in sys.argv:
        build_msi()
    elif "--expected" in sys.argv:
        write_expected()
    else:
        for name, content in fixtures().items():
            if name not in IN_MEMORY:
                (HERE / name).write_bytes(content)

        with zipfile.ZipFile(HERE / "zip_encrypted.zip") as archive:
            assert archive.read("notes.txt", pwd=b"pdp").startswith(b"pdp fixture")


if __name__ == "__main__":
    main()
