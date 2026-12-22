"""
Forma în care pleacă și se păstrează calea unui fișier.
========================================================

Problema rezolvată:
    Un nume de fișier Windows e un șir de unități UTF-16 și poate conține
    surogate nepereche (de exemplu U+D800), care nu se pot scrie în UTF-8. O
    asemenea cale nu intra nici în SQLite, nici în depozitul serverului, deci
    evenimentul fișierului se pierdea.

Soluția (contracts/wire-contract.json, notele lui event_create_request):
    - un surogat nepereche devine valoarea lui, între paranteze: <D800>;
    - un '<' din cale devine <003C>, întotdeauna. Altfel un fișier numit chiar
      <D800> s-ar confunda cu cel al cărui nume conține surogatul;
    - restul rămâne neschimbat. Windows refuză '<' în nume, deci căile obișnuite
      arată exact ca înainte.

Unde se folosește:
    Calea se codează când se construiește evenimentul. Coada, tabela fișierelor
    raportate și serverul văd doar forma codată. decode_path() e pentru agent,
    când redeschide un fișier raportat.
"""

import re
from typing import Any


_NEEDS_ENCODING = re.compile("[<\ud800-\udfff]")
_SEQUENCE = re.compile("<([0-9A-F]{4})>")


def encode_path(path: str) -> str:
    """Forma codată a unei căi: text care se poate scrie oricând în UTF-8."""
    # Trecerea prin UTF-16 unește jumătățile alăturate ale unei perechi. Pentru
    # Windows ele sunt un singur caracter, deci și forma codată trebuie să fie una.
    joined = path.encode("utf-16-le", "surrogatepass").decode(
        "utf-16-le", "surrogatepass"
    )
    return _NEEDS_ENCODING.sub(lambda match: f"<{ord(match[0]):04X}>", joined)


def decode_path(encoded: Any) -> str:
    """
    Calea reală, din forma codată.

    ValueError înseamnă un text pe care encode_path() nu îl putea produce: o
    secvență greșită, un '<' singur sau un surogat brut. Nu se ghicește ce a
    vrut să spună, fiindcă agentul ar putea deschide alt fișier.
    """
    if not isinstance(encoded, str):
        raise ValueError("the encoded path is not a string")

    path = _SEQUENCE.sub(lambda match: chr(int(match[1], 16)), encoded)

    # O cale are o singură formă codată, deci comparația prinde orice abatere.
    if encode_path(path) != encoded:
        raise ValueError("the path is not in the encoded form")

    return path
