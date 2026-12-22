"""
Cât timp și câtă memorie cere vectorul T1 pe mașina asta.
=========================================================

La ce folosește:
    Procesul care calculează vectorul are o limită de memorie și un termen
    (services/limited_process.py), dar niciuna nu are încă o valoare. Prea mici,
    ar da agent_error pe fișiere obișnuite; prea mari, n-ar mai apăra mașina.
    Valorile se aleg din ce iese aici, pe o mașină ca endpoint-urile.

Ce rulează:
    Exact calculul agentului: run_limited() pornește procesul, iar în el
    t1_worker.compute() citește fișierul, îi verifică amprenta și îi calculează
    vectorul. Scriptul doar cronometrează părțile, din același proces.

Pe ce fișiere:
    - construite aici, pe rând, și șterse după măsurare: câte unul pe familie, la
      1 MiB, 20 MiB și la cea mai mare mărime pe care agentul o amprentează.
      Două sunt făcute anume să ceară multă memorie: `ps1_emoji`, unde un caracter
      în afara planului de bază face Python să țină tot textul pe 4 octeți de
      caracter, și `zip_intrari`, un director central plin de intrări minuscule;
    - cu --zona, și fișiere deja aflate pe mașină. Sunt doar citite. Din ele se
      notează extensia și mărimea, nu și numele sau calea.

Ce se notează pentru fiecare calcul:
    - totalul, văzut din agent, și părțile lui: pornirea procesului (cu tot cu
      importuri), citirea, amprenta, versiunea extractorului și vectorul;
    - vârful memoriei alocate (cea pe care o numără limita) și vârful de RAM;
    - cea mai mică memorie fizică liberă pe mașină cât a durat calculul;
    - dacă extractorul nu a putut citi structura. Fișierele construite sunt toate
      întregi, deci la ele semnul arată un calcul abandonat, de exemplu fiindcă
      memoria s-a terminat, nu unul reușit.

Limite:
    - Un calcul care trece de --termen se oprește singur și spune cât a folosit
      până atunci (`peste_termen`). Dacă o căutare îl ține ocupat încă un minut sau
      dacă îl oprește limita de memorie, se notează doar motivul.
    - Fișierele construite abia au fost scrise, deci sunt încă în cache: citirea
      lor e mai rapidă decât a unui fișier raportat acum câteva zile.
    - Agentul trebuie oprit: aici se măsoară calculul singur, nu și cât
      încetinește el restul agentului.

Rulare, din rădăcina lui edr-agent, pe clonă:
    .venv\\Scripts\\python tools\\masoara_t1.py --iesire t1-calcul.json --zona E:\\EDR_Stage
"""

import argparse
import base64
import ctypes
import hashlib
import json
import os
import platform
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, NamedTuple, Optional, Tuple

AGENT_DIR = Path(__file__).resolve().parent.parent
# Scriptul pornește din tools/, iar modulele agentului stau în rădăcină.
sys.path.insert(0, str(AGENT_DIR))

from services.limited_process import LimitedProcessError, run_limited  # noqa: E402
from services.path_encoding import encode_path  # noqa: E402

MIB = 1024 * 1024
FIXTURES = AGENT_DIR / "tests" / "pdp_fixtures"
STAGES = ("pornire_ms", "citire_ms", "amprenta_ms", "versiune_ms", "vector_ms")

# Din fișierele zonei se iau întâi cele mai mari, fiindcă ele cer limitele.
_LARGEST_FROM_ZONE = 10
_SAMPLE_SECONDS = 0.05

# Cât i se mai lasă unui calcul care a trecut de termen, ca să apuce să-și scrie
# memoria: o singură căutare într-un text mare îi poate ține ocupat interpretorul.
_REPORT_SECONDS = 60

# Luat de primul care scrie rezultatul și niciodată eliberat: un calcul terminat
# chiar la termen ar scrie altfel două.
_result_taken = threading.Lock()


class Sample(NamedTuple):
    """Un fișier de măsurat. `name` ajunge în rezultate, calea nu."""

    name: str
    path: str
    size: int
    sha256: str


# --- Fișierele construite ----------------------------------------------------------

def _repeated(block: bytes, size: int) -> Iterator[bytes]:
    """Exact `size` octeți din `block` repetat, în bucăți mici."""
    chunk = block * max(1, MIB // len(block))
    while size > 0:
        yield chunk[:size]
        size -= len(chunk)


def _padded(prefix: bytes, block: bytes, size: int) -> Iterator[bytes]:
    yield prefix
    yield from _repeated(block, size - len(prefix))


def _noise() -> bytes:
    """Octeți fără tipar, aceiași la fiecare rulare."""
    return b"".join(hashlib.sha256(b"%d" % n).digest() for n in range(MIB // 32))


def _zip_header(name: bytes, content_size: int) -> bytes:
    # APPNOTE §4.3.7, cu metoda 0 (stocat). Suma CRC rămâne 0: extractorul citește
    # doar directorul central, nu și conținutul.
    return struct.pack(
        "<4s5H3I2H",
        b"PK\x03\x04", 20, 0, 0, 0, 0x21, 0, content_size, content_size, len(name), 0,
    ) + name


def _zip_central(name: bytes, content_size: int) -> bytes:
    return struct.pack(
        "<4s6H3I5H2I",
        b"PK\x01\x02", 20, 20, 0, 0, 0, 0x21, 0, content_size, content_size,
        len(name), 0, 0, 0, 0, 0, 0,
    ) + name


def _zip_end(entries: int, central_size: int, central_offset: int) -> bytes:
    # Numărul de intrări are doar 16 biți; zipfile se ia după mărimea directorului.
    count = min(entries, 0xFFFF)
    return struct.pack(
        "<4s4H2IH", b"PK\x05\x06", 0, 0, count, count, central_size, central_offset, 0
    )


def _zip_one_entry(size: int) -> Iterator[bytes]:
    name = b"date.bin"
    overhead = len(_zip_header(name, 0) + _zip_central(name, 0) + _zip_end(1, 0, 0))
    content = size - overhead
    header, central = _zip_header(name, content), _zip_central(name, content)
    yield header
    yield from _repeated(_noise(), content)
    yield central + _zip_end(1, len(central), len(header) + content)


def _zip_many_entries(size: int) -> Iterator[bytes]:
    header, entry = _zip_header(b"a", 0), _zip_central(b"a", 0)
    entries = (size - len(header) - len(_zip_end(1, 0, 0))) // len(entry)
    yield header
    yield from _repeated(entry, entries * len(entry))
    yield _zip_end(entries, entries * len(entry), len(header))


_SCRIPT = b"$total = 0\r\nforeach ($n in 1..10) { $total += $n }\r\nWrite-Output $total\r\n"
_HTML = b"<p class=\"rand\">Un paragraf <a href=\"pagina.html\">obisnuit</a>.</p>\r\n"

# Numele spune familia; extensia e cea după care o recunoaște extractorul.
BUILDERS: Dict[str, Tuple[str, Callable[[int], Iterator[bytes]]]] = {
    "pe": (".exe", lambda size: _padded(
        (FIXTURES / "pe_plain.dll").read_bytes(), _noise(), size)),
    "ps1": (".ps1", lambda size: _padded(b"", _SCRIPT, size)),
    "ps1_emoji": (".ps1", lambda size: _padded(
        "# \U0001f600\r\n".encode("utf-8"), _SCRIPT, size)),
    "html": (".html", lambda size: _padded(b"<html><body>\r\n", _HTML, size)),
    "msi": (".msi", lambda size: _padded(
        (FIXTURES / "custom_actions.msi").read_bytes(), _noise(), size)),
    "zip": (".zip", _zip_one_entry),
    "zip_intrari": (".zip", _zip_many_entries),
}


def build(name: str, size: int, directory: Path) -> Sample:
    extension, content = BUILDERS[name]
    path = directory / f"{name}{extension}"
    digest = hashlib.sha256()
    with path.open("wb") as file:
        for chunk in content(size):
            file.write(chunk)
            digest.update(chunk)
    return Sample(name, str(path), path.stat().st_size, digest.hexdigest())


# --- Fișierele de pe mașină --------------------------------------------------------

def choose_from_zone(zone: Path, count: int, max_size: int) -> List[Tuple[int, str]]:
    """Cele mai mari fișiere din zonă, apoi altele, la distanțe egale ca rang."""
    found: List[Tuple[int, str]] = []
    for directory, _, names in os.walk(zone):
        for name in names:
            path = os.path.join(directory, name)
            try:
                size = os.stat(path).st_size
            except OSError:
                continue
            if size <= max_size:
                found.append((size, path))
    found.sort(reverse=True)
    largest = min(_LARGEST_FROM_ZONE, count)
    chosen, rest = found[:largest], found[largest:]
    wanted = min(count - len(chosen), len(rest))
    return chosen + [rest[n * len(rest) // wanted] for n in range(wanted)]


def sample_from_zone(path: str) -> Optional[Sample]:
    """Fișierul, cu amprenta de acum; None dacă nu se poate citi."""
    digest = hashlib.sha256()
    size = 0
    try:
        with open(path, "rb") as file:
            while chunk := file.read(MIB):
                digest.update(chunk)
                size += len(chunk)
    except OSError:
        return None
    extension = os.path.splitext(path)[1].lower()
    return Sample(f"zona{extension}", path, size, digest.hexdigest())


# --- Memoria -----------------------------------------------------------------------

class _ProcessMemory(ctypes.Structure):
    # https://learn.microsoft.com/en-us/windows/win32/api/psapi/ns-psapi-process_memory_counters
    _fields_ = [
        ("cb", ctypes.c_uint32),
        ("PageFaultCount", ctypes.c_uint32),
        ("PeakWorkingSetSize", ctypes.c_size_t),
        ("WorkingSetSize", ctypes.c_size_t),
        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
        ("PagefileUsage", ctypes.c_size_t),
        ("PeakPagefileUsage", ctypes.c_size_t),
    ]


class _SystemMemory(ctypes.Structure):
    # https://learn.microsoft.com/en-us/windows/win32/api/sysinfoapi/ns-sysinfoapi-memorystatusex
    _fields_ = [
        ("dwLength", ctypes.c_uint32),
        ("dwMemoryLoad", ctypes.c_uint32),
        ("ullTotalPhys", ctypes.c_uint64),
        ("ullAvailPhys", ctypes.c_uint64),
        ("ullTotalPageFile", ctypes.c_uint64),
        ("ullAvailPageFile", ctypes.c_uint64),
        ("ullTotalVirtual", ctypes.c_uint64),
        ("ullAvailVirtual", ctypes.c_uint64),
        ("ullAvailExtendedVirtual", ctypes.c_uint64),
    ]


def _own_peaks() -> Tuple[int, int]:
    """Vârful memoriei alocate și vârful de RAM ale procesului curent."""
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.GetCurrentProcess.restype = ctypes.c_void_p
    query = kernel32.K32GetProcessMemoryInfo
    query.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32]
    counters = _ProcessMemory(cb=ctypes.sizeof(_ProcessMemory))
    if not query(kernel32.GetCurrentProcess(), ctypes.byref(counters), counters.cb):
        raise ctypes.WinError(ctypes.get_last_error())
    return counters.PeakPagefileUsage, counters.PeakWorkingSetSize


def _system_memory() -> Tuple[int, int]:
    """Memoria fizică a mașinii: toată și cea liberă acum."""
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    status = _SystemMemory(dwLength=ctypes.sizeof(_SystemMemory))
    if not kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
        raise ctypes.WinError(ctypes.get_last_error())
    return status.ullTotalPhys, status.ullAvailPhys


class _FreeMemoryWatch(threading.Thread):
    """Ține minte cea mai mică memorie liberă văzută."""

    def __init__(self) -> None:
        super().__init__(daemon=True)
        self.lowest = _system_memory()[1]
        self._done = threading.Event()

    def run(self) -> None:
        while not self._done.wait(_SAMPLE_SECONDS):
            self.lowest = min(self.lowest, _system_memory()[1])

    def finish(self) -> int:
        self._done.set()
        self.join()
        return self.lowest


# --- Măsurarea ---------------------------------------------------------------------

def _timed(function: Callable, spent: Dict[str, int], stage: str) -> Callable:
    def wrapper(*arguments: Any) -> Any:
        started = time.perf_counter_ns()
        try:
            return function(*arguments)
        finally:
            spent[stage] = time.perf_counter_ns() - started
    return wrapper


def child() -> None:
    """Procesul separat: calculul adevărat, cu părțile cronometrate."""
    request = json.loads(sys.stdin.buffer.read())
    from pdp import decode_vector
    from pdp.schema import FLAG_UNREADABLE
    from services import t1_worker

    # Ceasul sistemului, fiindcă cel de început vine din alt proces.
    spent = {"pornire_ms": time.time_ns() - request["inceput_ns"]}
    worker: Any = t1_worker
    worker._read = _timed(worker._read, spent, "citire_ms")
    worker.extractor_version = _timed(worker.extractor_version, spent, "versiune_ms")
    worker.extract_vector = _timed(worker.extract_vector, spent, "vector_ms")

    late = threading.Timer(
        request["termen_s"], _report, ("peste_termen", spent, {}, True)
    )
    late.daemon = True
    late.start()

    started = time.perf_counter_ns()
    answer = worker.compute(request["file_path"], request["sha256"], request["file_size"])
    computed = time.perf_counter_ns() - started
    late.cancel()
    # Restul lui compute() e amprenta; codarea răspunsului e neglijabilă.
    spent["amprenta_ms"] = computed - sum(
        spent.get(stage, 0) for stage in ("citire_ms", "versiune_ms", "vector_ms")
    )
    details: Dict[str, Any] = {}
    if "vector" in answer:
        flags = decode_vector(base64.b64decode(answer["vector"])).flags
        details = {
            "structura_necitibila": bool(flags & FLAG_UNREADABLE),
            "versiunea_extractorului": answer["extractor_version"],
        }
    _report(answer["outcome"], spent, details, False)


def _report(
    outcome: str, spent: Dict[str, int], details: Dict[str, Any], leave: bool
) -> None:
    _result_taken.acquire()
    allocated, resident = _own_peaks()
    print(json.dumps({
        "rezultat": outcome,
        **details,
        **{stage: round(value / 1e6, 1) for stage, value in dict(spent).items()},
        "varf_alocat_mib": round(allocated / MIB, 1),
        "varf_ram_mib": round(resident / MIB, 1),
    }), flush=True)
    if leave:
        # Calculul rulează pe alt fir și nu se poate întrerupe altfel.
        os._exit(0)


def measure(sample: Sample, memory_bytes: int, timeout_seconds: float) -> Dict[str, Any]:
    row: Dict[str, Any] = {"fisier": sample.name, "marime": sample.size}
    watch = _FreeMemoryWatch()
    watch.start()
    started = time.perf_counter_ns()
    try:
        output = run_limited(
            [str(Path(__file__).resolve()), "--copil"],
            json.dumps({
                "file_path": encode_path(sample.path),
                "sha256": sample.sha256,
                "file_size": sample.size,
                "inceput_ns": time.time_ns(),
                "termen_s": timeout_seconds,
            }).encode("ascii"),
            memory_bytes,
            timeout_seconds + _REPORT_SECONDS,
            threading.Event(),
        )
        row.update(json.loads(output))
    except LimitedProcessError as error:
        # Doar ultimul rând: urma completă conține căi de pe mașină.
        reason = str(error).rstrip("'\"").replace("\\r", "").split("\\n")[-1]
        row.update({"rezultat": "esuat", "motiv": reason[-200:]})
    finally:
        lowest = watch.finish()
    row["total_ms"] = round((time.perf_counter_ns() - started) / 1e6, 1)
    row["ram_liber_minim_mib"] = round(lowest / MIB, 1)
    return row


def _commit() -> str:
    try:
        return subprocess.run(
            ["git", "describe", "--always", "--dirty"],
            cwd=AGENT_DIR, capture_output=True, text=True, check=True,
        ).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return "necunoscut"


def conditions() -> Dict[str, Any]:
    """Mașina pe care se măsoară și versiunea codului."""
    total, free = _system_memory()
    return {
        "agent": _commit(),
        "python": platform.python_version(),
        "windows": platform.version(),
        "procesoare": os.cpu_count(),
        "ram_mib": round(total / MIB),
        "ram_liber_la_inceput_mib": round(free / MIB),
    }


def _show(row: Dict[str, Any]) -> None:
    stages = " ".join(f"{row.get(stage, '-'):>9}" for stage in STAGES)
    print(
        f"{row['fisier']:<14}{row['marime'] / MIB:>8.1f}{row['total_ms']:>10} {stages}"
        f"{row.get('varf_alocat_mib', '-'):>9}{row['ram_liber_minim_mib']:>9}"
        f"  {row['rezultat']} {row.get('motiv', '')}"
        + ("structura necitibila" if row.get("structura_necitibila") else ""),
        flush=True,
    )


def main(arguments: Optional[List[str]] = None) -> None:
    parser = argparse.ArgumentParser(description=(__doc__ or "").strip().splitlines()[0])
    parser.add_argument("--iesire", type=Path, required=True, help="fișierul JSON cu rezultatele")
    parser.add_argument("--zona", type=Path, help="director cu fișiere reale, doar citite")
    parser.add_argument("--fisiere", type=int, default=30, help="câte se iau din zonă")
    parser.add_argument("--mib", type=int, default=200, help="cea mai mare mărime amprentată")
    parser.add_argument("--repetari", type=int, default=1)
    parser.add_argument("--memorie-mib", type=int, default=1536, help="limita procesului")
    parser.add_argument("--termen", type=float, default=60, help="termenul, în secunde")
    options = parser.parse_args(arguments)
    for name in ("fisiere", "mib", "repetari", "memorie_mib", "termen"):
        if getattr(options, name) <= 0:
            parser.error(f"--{name.replace('_', '-')} trebuie să fie pozitiv")
    if options.zona and not options.zona.is_dir():
        parser.error(f"{options.zona} nu e un director")
    if options.iesire.exists():
        parser.error(f"{options.iesire} există deja; alege alt nume")

    results: Dict[str, Any] = {
        "conditii": {
            **conditions(),
            "limita_mib": options.memorie_mib,
            "termen_s": options.termen,
        },
        "zona_necitite": 0,
        "calcule": [],
    }

    def record(sample: Sample) -> None:
        for repetition in range(1, options.repetari + 1):
            row = measure(sample, options.memorie_mib * MIB, options.termen)
            row["repetare"] = repetition
            results["calcule"].append(row)
            _show(row)
            # După fiecare calcul: o mașină rămasă fără memorie nu pierde restul.
            save()

    def save() -> None:
        options.iesire.write_text(
            json.dumps(results, ensure_ascii=False, indent=1) + "\n", encoding="utf-8"
        )

    save()
    print(json.dumps(results["conditii"], ensure_ascii=False))
    print(
        f"{'fisier':<14}{'MiB':>8}{'total_ms':>10} "
        + " ".join(f"{stage[:-3]:>9}" for stage in STAGES)
        + f"{'alocat':>9}{'liber':>9}  rezultat"
    )
    with tempfile.TemporaryDirectory(prefix="masoara_t1_") as directory:
        for mib in sorted({min(1, options.mib), min(20, options.mib), options.mib}):
            for name in BUILDERS:
                sample = build(name, mib * MIB, Path(directory))
                try:
                    record(sample)
                finally:
                    os.unlink(sample.path)

    if options.zona:
        for _, path in choose_from_zone(options.zona, options.fisiere, options.mib * MIB):
            real = sample_from_zone(path)
            if real is None:
                results["zona_necitite"] += 1
                save()
            else:
                record(real)

    failed = sum(row["rezultat"] != "ok" for row in results["calcule"])
    print(f"{len(results['calcule'])} calcule, {failed} fara vector. Scris: {options.iesire}")


if __name__ == "__main__":
    if sys.argv[1:] == ["--copil"]:
        child()
    else:
        main()
