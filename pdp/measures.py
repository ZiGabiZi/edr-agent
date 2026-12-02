"""
Măsurile numerice: histograma octeților, entropia și proporțiile.
=================================================================

De ce entropia se calculează fără virgulă mobilă
------------------------------------------------
Vectorul trebuie să iasă identic pe agent (Windows, Python 3.14) și pe server
(Linux, Python 3.12). math.log2 cheamă log2 din biblioteca C a sistemului, iar
MSVC și glibc nu garantează același rezultat în ultima zecimală. La o limită de
cuantificare, o diferență de 1 ulp schimbă un octet din vector, deci verdictul
din T1 n-ar mai fi cel pe care serverul îl recalculează la T3.

Aici log2 se calculează numai cu întregi: partea întreagă din lungimea în biți,
partea fracționară cu algoritmul clasic de ridicare la pătrat, pe 64 de biți
după virgulă. Întregii Python sunt exacți, deci rezultatul e același pe orice
mașină, prin construcție, nu prin noroc. Bonus: log2 al unei puteri a lui 2 e
exact, așa că o distribuție uniformă dă exact 8000 de miimi, nu 7999.

Rezultatul se trunchiază la miimi de bit (schema.ENTROPY_SCALE). Eroarea
calculului e sub 2^-60, deci trunchierea poate diferi de cea „adevărată" doar
pentru valori aflate la mai puțin de atât de o miime întreagă; și atunci, la
fel pe toate mașinile.

Entropia e Shannon pe octeți, pe 256 de clase (cele 256 de valori ale unui
octet), calculată exact. PROTOCOL §7 lasă metoda deschisă; a fost hotărâtă la B1.
"""

from collections import Counter
from typing import Iterable, List, Sequence, Tuple

from pdp.schema import ENTROPY_MAX, ENTROPY_SCALE, RATIO_SCALE


FRACTION_BITS = 64
_ONE = 1 << FRACTION_BITS
_TWO = 2 << FRACTION_BITS


def log2_fixed(value: int) -> int:
    """log2(value) × 2^64, trunchiat, calculat numai cu întregi. value ≥ 1."""
    if value < 1:
        raise ValueError(f"log2 e definit doar pentru valori ≥ 1, nu pentru {value}.")

    integer_part = value.bit_length() - 1

    # Mantisa value / 2^integer_part, în [1, 2), cu 64 de biți după virgulă.
    # Pentru valorile de aici (numărători de octeți, sub 2^64) deplasarea e exactă.
    if integer_part <= FRACTION_BITS:
        mantissa = value << (FRACTION_BITS - integer_part)
    else:
        mantissa = value >> (integer_part - FRACTION_BITS)

    result = integer_part << FRACTION_BITS
    bit = _ONE >> 1

    # log2(m) cu m în [1, 2): la fiecare pas m ← m², iar dacă m ≥ 2, bitul
    # curent al părții fracționare e 1 și m ← m / 2.
    while bit:
        mantissa = (mantissa * mantissa) >> FRACTION_BITS

        if mantissa >= _TWO:
            mantissa >>= 1
            result |= bit

        bit >>= 1

    return result


def byte_histogram(data: bytes) -> List[int]:
    """Numărul de apariții al fiecărei valori de octet, 0–255.

    Counter(bytes) e cea mai rapidă cale din biblioteca standard (măsurat:
    ~2,7 s pe 64 MiB, față de ~8,6 s cu 256 de bytes.count). Costul real pe
    endpoint se măsoară la pasul 4.8.
    """
    counts = Counter(data)
    return [counts.get(value, 0) for value in range(256)]


def add_histograms(histograms: Iterable[Sequence[int]]) -> List[int]:
    total = [0] * 256

    for histogram in histograms:
        for value in range(256):
            total[value] += histogram[value]

    return total


def entropy_millibits(histogram: Sequence[int]) -> int:
    """Entropia Shannon pe octet, în miimi de bit, din histograma pe 256 de clase.

    H = log2(n) − (1/n) · Σ c·log2(c), deci n·H = n·log2(n) − Σ c·log2(c).
    """
    total = sum(histogram)

    if total == 0:
        return 0

    scaled = total * log2_fixed(total) - sum(
        count * log2_fixed(count) for count in histogram if count
    )
    millibits = (scaled * ENTROPY_SCALE) // (total << FRACTION_BITS)

    return max(0, min(ENTROPY_MAX, millibits))


def ratio(part: int, total: int, scale: int = RATIO_SCALE) -> int:
    """part / total pe scara dată, trunchiat. 0 pentru un total nul."""
    if total <= 0:
        return 0

    return min(scale, (part * scale) // total)


def cap(value: int, maximum: int) -> int:
    """Plafonarea unui număr la domeniul câmpului său."""
    return max(0, min(value, maximum))


# Octeții tipăribili: ASCII 0x20–0x7E, plus TAB, LF și CR.
_PRINTABLE = tuple(range(0x20, 0x7F)) + (0x09, 0x0A, 0x0D)


def general_part(histogram: Sequence[int]) -> dict:
    """Partea generală a vectorului, pentru orice fișier (PROTOCOL §2.1)."""
    total = sum(histogram)
    part = {
        "entropy": entropy_millibits(histogram),
        "null_ratio": ratio(histogram[0], total),
        "printable_ratio": ratio(sum(histogram[value] for value in _PRINTABLE), total),
    }

    for nibble in range(16):
        part[f"hist_{nibble:x}"] = ratio(
            sum(histogram[nibble * 16:(nibble + 1) * 16]), total
        )

    return part


def disjoint_ranges(ranges: Iterable[Tuple[int, int]]) -> bool:
    """True dacă intervalele [start, end) nu se suprapun."""
    previous_end = -1

    for start, end in sorted(ranges):
        if start < previous_end:
            return False

        previous_end = max(previous_end, end)

    return True
