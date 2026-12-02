"""
Blocul html: etichetele, contrabanda și cel mai lung bloc base64 (4.6 A).
=========================================================================

Familia vine din extensie (html, htm). Textul se citește ca la scripturi.

- html_contrabanda = Blob( și un declanșator de salvare: msSaveBlob sau
  msSaveOrOpenBlob, ori createObjectURL împreună cu atributul download. Vectorul
  duce cei patru biți separat; combinația o face motorul.
- html_blob_codat = cel mai lung șir base64 neîntrerupt, fără URI-urile
  data:image/ și data:font/ (imaginile și fonturile încorporate sunt benigne).
  Pragul de 8192 de caractere stă în motor.
- Numărătorile de etichete și de trimiteri externe sunt context (PROTOCOL §2.1).
"""

import re
from typing import Dict

from pdp import measures
from pdp.schema import (
    HTML_BLOB,
    HTML_CREATE_OBJECT_URL,
    HTML_DOWNLOAD_ATTRIBUTE,
    HTML_MS_SAVE,
)
from pdp.script import decode_text
from pdp.structure import BlockResult


COUNT_CAP = 0xFF
LENGTH_CAP = 0xFFFF

_FLAGS = re.ASCII | re.IGNORECASE

SCRIPT_TAG = re.compile(r"<script\b", _FLAGS)
IFRAME_TAG = re.compile(r"<iframe\b", _FLAGS)
FORM_TAG = re.compile(r"<form\b", _FLAGS)
# Un atribut src, href sau action cu o adresă absolută (http://, https:// sau //).
EXTERNAL_REFERENCE = re.compile(
    r"\b(?:src|href|action)\s*=\s*[\"']?\s*(?:https?:)?//", _FLAGS
)

BLOB = re.compile(r"\bblob\s*\(", _FLAGS)
MS_SAVE = re.compile(r"\bmssave(?:oropen)?blob\b", _FLAGS)
CREATE_OBJECT_URL = re.compile(r"\bcreateobjecturl\b", _FLAGS)
# Atributul download: în etichetă (<a … download>), din cod (a.download = …)
# sau prin setAttribute("download", …).
DOWNLOAD_ATTRIBUTE = re.compile(
    r"<a\b[^>]*?\sdownload\b|\.download\s*=(?!=)|setattribute\s*\(\s*[\"']download[\"']",
    _FLAGS,
)

# Rulările mai scurte de 64 de caractere nu pot fi blocuri codate de interes
# și ar însemna o potrivire pe aproape fiecare cuvânt din pagină.
BASE64_RUN = re.compile(r"[A-Za-z0-9+/]{64,}={0,2}")
# Ce precede imediat un URI de imagine sau de font: data:image/png;base64,
DATA_URI_PREFIX = re.compile(r"data:(?:image|font)/[^,\s\"'<>()]*,\s*\Z", _FLAGS)
_PREFIX_WINDOW = 256


def _count(pattern: re.Pattern, text: str) -> int:
    return measures.cap(sum(1 for _ in pattern.finditer(text)), COUNT_CAP)


def longest_base64_run(text: str) -> int:
    longest = 0

    for match in BASE64_RUN.finditer(text):
        length = match.end() - match.start()

        if length <= longest:
            continue

        prefix = text[max(0, match.start() - _PREFIX_WINDOW):match.start()]
        if DATA_URI_PREFIX.search(prefix):
            continue

        longest = length

    return measures.cap(longest, LENGTH_CAP)


def smuggling_flags(text: str) -> int:
    flags = 0

    if BLOB.search(text):
        flags |= HTML_BLOB
    if MS_SAVE.search(text):
        flags |= HTML_MS_SAVE
    if CREATE_OBJECT_URL.search(text):
        flags |= HTML_CREATE_OBJECT_URL
    if DOWNLOAD_ATTRIBUTE.search(text):
        flags |= HTML_DOWNLOAD_ATTRIBUTE

    return flags


def extract(data: bytes) -> BlockResult:
    text = decode_text(data)

    block: Dict[str, int] = {
        "script_tags": _count(SCRIPT_TAG, text),
        "iframe_tags": _count(IFRAME_TAG, text),
        "form_tags": _count(FORM_TAG, text),
        "external_references": _count(EXTERNAL_REFERENCE, text),
        "smuggling_flags": smuggling_flags(text),
        "longest_base64_run": longest_base64_run(text),
    }

    return BlockResult(block, 0)
