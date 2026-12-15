"""
Blocul scripturilor: clasele de tokeni, evadarea, linia maximă.
===============================================================

Familia vine din extensie (ps1, bat, cmd, vbs, js, hta, wsf, py). Tokenii urcă
doar ca număr de apariții pe clasă, plafonat la 255; niciun șir nu pleacă din
fișier (PROTOCOL §2.1). Pragurile (de exemplu „cel puțin 10 coduri de
caractere" sau „peste 2%") stau în motor.

Cum se citește textul
---------------------
UTF-16 când fișierul are marca de ordine a octeților, altfel UTF-8, cu octeții
nevalizi înlocuiți. Marca UTF-8, dacă există, se scoate.

De ce re.ASCII
--------------
Comparațiile ignoră majusculele, fiindcă PowerShell, cmd și VBScript nu le
deosebesc de minuscule. Cu re.IGNORECASE în modul Unicode, câteva caractere
non-ASCII se potrivesc cu litere ASCII (semnul Kelvin cu „k"), iar tabelele
Unicode diferă între Python 3.12 (server) și 3.14 (agent). Cu re.ASCII, doar
literele ASCII își ignoră majusculele, iar \\b, \\w și \\s sunt numai ASCII:
același text dă aceleași numere pe ambele versiuni.

Tokenii care sunt nume de metodă
--------------------------------
eval(, exec(, Execute( și ExecuteGlobal( se numără doar când nu au un punct sau
o literă înainte. Altfel cursor.execute( din Python sau regex.exec( din JS ar
ieși „execuție dinamică".
"""

import re
from typing import Dict, Pattern, Tuple

from pdp import measures
from pdp.family import SCRIPT_LANGUAGES
from pdp.schema import DENSITY_SCALE, RATIO_SCALE, ScriptLanguage
from pdp.structure import BlockResult


TOKEN_CAP = 0xFF
LENGTH_CAP = 0xFFFF

_FLAGS = re.ASCII | re.IGNORECASE


def decode_text(data: bytes) -> str:
    if data.startswith(b"\xff\xfe"):
        return data[2:].decode("utf-16-le", "replace")

    if data.startswith(b"\xfe\xff"):
        return data[2:].decode("utf-16-be", "replace")

    if data.startswith(b"\xef\xbb\xbf"):
        data = data[3:]

    return data.decode("utf-8", "replace")


def _alternation(*patterns: str) -> Pattern[str]:
    return re.compile("|".join(f"(?:{pattern})" for pattern in patterns), _FLAGS)


def _prefixes(word: str, shortest: int = 1) -> str:
    """Toate prescurtările unui parametru PowerShell, de la `shortest` litere."""
    return "|".join(word[:length] for length in range(len(word), shortest - 1, -1))


# script_descarcare (ATT&CK T1105; LOLBAS pentru bitsadmin și certutil).
# Fără curl, wget și requests, folosite curent în scripturi benigne.
DOWNLOAD = _alternation(
    r"downloadstring", r"downloadfile", r"downloaddata",
    r"invoke-webrequest", r"\biwr\b", r"invoke-restmethod", r"\birm\b",
    r"start-bitstransfer", r"net\.webclient",
    r"\bbitsadmin(?:\.exe)?\b[^\r\n]*?[-/]transfer\b",
    r"\bcertutil(?:\.exe)?\b[^\r\n]*?[-/]urlcache\b",
    r"msxml2\.xmlhttp", r"microsoft\.xmlhttp", r"serverxmlhttp",
    r"winhttp\.winhttprequest",
    r"\burlopen\b", r"\burlretrieve\b",
)

# script_executie_dinamica (ATT&CK T1059).
DYNAMIC_EXEC = _alternation(
    r"\biex\b", r"invoke-expression", r"\[scriptblock\]::create",
    r"(?<![.\w])eval\s*\(", r"\bnew\s+function\s*\(",
    r"(?<![.\w])execute\s*\(", r"(?<![.\w])executeglobal\s*\(",
    r"(?<![.\w])exec\s*\(",
)

# script_codare, partea explicită (ATT&CK T1027; Bohannon și Holmes, 2017).
# -EncodedCommand și orice prescurtare a lui (-e, -ec, -enc …), urmate de cel
# puțin 16 caractere base64. Cu „/", PowerShell acceptă aceleași prescurtări,
# dar „/e" singur e și opțiunea lui xcopy și robocopy, deci se cere „/ec" sau
# mai mult.
ENCODING = _alternation(
    r"(?<![\w-])(?:-(?:ec|" + _prefixes("encodedcommand") + r")|/(?:ec|"
    + _prefixes("encodedcommand", shortest=2) + r"))\s+[\"']?[a-z0-9+/]{16,}={0,2}",
    r"frombase64string", r"\batob\s*\(", r"b64decode",
    r"\bcertutil(?:\.exe)?\b[^\r\n]*?[-/]decode(?:hex)?\b",
    r"#@~\^",
)

# script_codare, lanțurile de coduri de caractere: fiecare [char], Chr( și
# ChrW( contează o dată, iar String.fromCharCode cu numărul argumentelor lui.
CHAR_CAST = _alternation(r"\[char\]", r"\bchrw?\s*\(")
FROM_CHAR_CODE = re.compile(r"string\.fromcharcode\s*\(([^)]*)\)", _FLAGS)

# script_evaziune (ATT&CK T1562.001, T1564.003). Șirurile AMSI sunt scrise din
# două bucăți ca Defender să nu ia chiar extractorul drept unealtă de ocolire;
# expresia compilată le caută întregi.
EVASION = re.compile(
    "|".join(
        f"(?:{pattern})"
        for pattern in (
            r"(?<![\w-])[-/]w(?:" + _prefixes("indowstyle") + r")?\s+[\"']?hidden\b",
            "amsi" "utils", "amsi" "initfailed", "amsi" "scanbuffer",
            r"\bset-mppreference\b[^\r\n]*?-disable",
            r"\badd-mppreference\b[^\r\n]*?-exclusionpath",
            # WScript.Shell.Run cu fereastra 0, în VBScript și în JScript.
            r"\.run\b[^\r\n]*,\s*0\s*(?:,|\)|$)",
        )
    ),
    _FLAGS | re.MULTILINE,
)

# script_ofuscare: caracterul de evadare al limbajului.
ESCAPE_CHARACTERS = {
    ScriptLanguage.PS1: "`",
    ScriptLanguage.BAT: "^",
    ScriptLanguage.CMD: "^",
}

_WHITESPACE = " \t\n\r\v\f"
_LINE = re.compile(r"[^\r\n]+")


def _count(pattern: Pattern[str], text: str) -> int:
    return sum(1 for _ in pattern.finditer(text))


def char_code_count(text: str) -> int:
    count = _count(CHAR_CAST, text)

    for match in FROM_CHAR_CODE.finditer(text):
        count += sum(1 for argument in match.group(1).split(",") if argument.strip())

    return count


def escape_density(text: str, language: ScriptLanguage) -> int:
    """Caracterele de evadare din cele care nu-s spații, în zecimi de mie."""
    escape = ESCAPE_CHARACTERS.get(language)

    if escape is None:
        return 0

    visible = len(text) - sum(text.count(space) for space in _WHITESPACE)

    return measures.ratio(text.count(escape), visible, DENSITY_SCALE)


def longest_line(text: str) -> int:
    """Lungimea celei mai lungi linii, în caractere; liniile se despart la CR sau LF."""
    return max((len(match.group()) for match in _LINE.finditer(text)), default=0)


def non_ascii_ratio(text: str) -> int:
    ascii_count = len(text.encode("ascii", "ignore"))
    return measures.ratio(len(text) - ascii_count, len(text), RATIO_SCALE)


def extract(data: bytes, extension: str) -> BlockResult:
    language = SCRIPT_LANGUAGES[extension]
    text = decode_text(data)

    block: Dict[str, int] = {
        "language": language,
        "download_tokens": measures.cap(_count(DOWNLOAD, text), TOKEN_CAP),
        "dynamic_exec_tokens": measures.cap(_count(DYNAMIC_EXEC, text), TOKEN_CAP),
        "encoding_tokens": measures.cap(_count(ENCODING, text), TOKEN_CAP),
        "char_code_tokens": measures.cap(char_code_count(text), TOKEN_CAP),
        "evasion_tokens": measures.cap(_count(EVASION, text), TOKEN_CAP),
        "escape_density": escape_density(text, language),
        "longest_line": measures.cap(longest_line(text), LENGTH_CAP),
        "non_ascii_ratio": non_ascii_ratio(text),
    }

    return BlockResult(block, 0)
