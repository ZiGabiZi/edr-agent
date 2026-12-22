"""
Corecturile locale peste watchdog, fixate pe versiunea din requirements.txt.
=============================================================================

Sunt cinci: oprirea cititorului de director, lista de schimbări pe care o cere,
momentul în care le predă, ce se întâmplă când le pierde și cum le citește
numele. Toate privesc numai Windows.

Prima corectură: oprirea cititorului
------------------------------------
Pe Windows, watchdog 7.1.0 citește directorul pe un fir separat
(winapi.DirectoryChangeReader), blocat în ReadDirectoryChangesExW până apare o
schimbare. Oprirea îl trezește cu CancelIoEx și apoi îl așteaptă cu join() fără
termen. Firul își verifică însă steagul de oprire ÎNAINTE de citire: dacă
anularea sosește între verificare și intrarea în citire, nu găsește nicio
operație de anulat, iar firul intră în citire și rămâne acolo până la
următoarea schimbare din director. Oprirea așteaptă după el la nesfârșit.

Măsurat pe 19 noiembrie 2026: pe gazdă, o buclă de porniri și opriri ale unui
singur cititor, într-un director în care nu se schimbă nimic, s-a blocat după
aproximativ 1500 de cicluri; pe clona Endpoint01, testele de monitorizare s-au
blocat o dată din 25 de rulări. Cu corectura de aici, 10.000 de cicluri au
trecut, iar unul singur a avut nevoie de a doua anulare.

Consecința pentru agent ar fi o oprire care nu se mai termină: observer.stop()
oprește fiecare emitter, iar emitter-ul își oprește cititorul pe același fir.

Ce face corectura
-----------------
Aceeași oprire, cu o singură diferență: anularea se repetă, sub lacătul
cititorului, până când firul chiar s-a terminat. Lacătul e cel sub care firul
își golește handle-ul înainte să-l închidă, deci anularea nu atinge niciodată un
handle închis.

A doua corectură: cititorul nu mai cere schimbările datei de acces
-----------------------------------------------------------------
watchdog cere sistemului opt tipuri de schimbări (winapi.
WATCHDOG_FILE_NOTIFY_FLAGS), printre ele FILE_NOTIFY_CHANGE_LAST_ACCESS. O
citire nu schimbă conținutul, dar poate schimba data ultimului acces, iar
Windows o anunță ca FILE_ACTION_MODIFIED, ca pe o scriere. watchdog 7 o
clasifică drept atribute (data schimbării, mutată de redenumire, e mai nouă
decât data scrierii), iar agentul tratează atributele ca modificare
(file_monitor.py::EDRFileEventHandler.on_attrib). Rezultatul: agentul își
vedea propria citire. Amprentarea citea fișierul, data accesului se schimba, iar
fișierul revenea ca file_modified, cu aceeași amprentă.

Măsurat pe 23 noiembrie 2026, pe clona Endpoint01, în rularea de măsurătoare
2.5: fiecare din cele 400 de fișiere eliberate a dat file_created urmat de
file_modified, iar ordinea dublurilor era exact ordinea amprentării, fără
nicio inversiune. Apoi, cu agentul oprit, câte un cititor pe fiecare tip de
schimbare: un fișier citit a dat FILE_ACTION_MODIFIED pe LAST_ACCESS imediat
la citire, numai dacă data lui de acces era mai veche de o oră. Pentru
fișierele proaspete Windows nu actualizează data, de aceea probele cu fișiere
generate pe loc n-au arătat nimic. fsutil arăta DisableLastAccess = 2, adică
actualizarea ar fi trebuit să fie oprită, iar data tot s-a actualizat. Setarea
nu e deci o apărare.

Tipul acesta se scoate din listă și doar el. O schimbare de conținut schimbă
data scrierii sau mărimea, iar acelea rămân cerute (LAST_WRITE, SIZE), deci nu
se pierde nicio scriere. Rămân cerute și numele, atributele, securitatea și
data creării: corectura scoate exact sursa auto-observării, nu și alte
schimbări de metadate, pe care agentul le observa și înainte.

A treia corectură: schimbările se predau când sosesc, nu când se face liniște
----------------------------------------------------------------------------
DirectoryChangeReader.get_events() adună schimbările până când coada lui rămâne
goală o secundă întreagă (DEFAULT_EMITTER_TIMEOUT) și abia apoi le întoarce.
Cât timp ceva din zonă se schimbă mai des de o dată pe secundă, liniștea nu
vine, iar tracker-ul nu află de niciun fișier, nu doar de cel care face zgomot.
Plafonul lui de așteptare nu ajută: e după cititor, deci nu pornește. Firele
rămân vii, așa că heartbeat-ul raportează în continuare monitoring=active. Un
jurnal scris des ajunge ca să ascundă orice alt fișier, fără nicio intenție.

Măsurat pe 11 decembrie 2026, pe gazdă, cu FileMonitor real: lângă un fișier
rescris la fiecare 0,3 s, unul nou n-a fost raportat deloc în cele 25 s cât a
ținut scrierea, ci abia după ea. Fără zgomot era raportat după 2,3 s.

Corectura așteaptă doar prima schimbare, apoi ia tot ce e deja în coadă, fără
să mai aștepte. Liniștea o judecă numai SettleTracker, pe fiecare fișier și cu
plafon. O redenumire ale cărei jumătăți cad în două predări rămâne întreagă:
emitter-ul ține minte numele vechi între apeluri.

A patra corectură: o pierdere de notificări nu mai e tăcută
----------------------------------------------------------
Windows ține schimbările necitite într-un buffer. Dacă se umple, le aruncă pe
toate și întoarce zero octeți, iar watchdog pune în coadă un buffer gol, pe care
apoi îl sare fără nicio urmă. Dacă apelul pică (de exemplu cu
ERROR_NOTIFY_ENUM_DIR), firul cititorului moare, dar emitter-ul rămâne viu și
așteaptă la nesfârșit într-o coadă pe care n-o mai umple nimeni. În ambele
cazuri agentul raporta în continuare monitoring=active.

Măsurat pe 11 decembrie 2026, pe gazdă, cu cititorul neîncetinit: opt procese
care redenumesc fișiere cu nume lungi au umplut bufferul de 64.000 de octeți de
18 ori în 17 s, iar din 304 fișiere puse între timp 2 n-au fost văzute. Cu 1 MiB,
nicio depășire. După o eroare simulată a apelului, agentul n-a mai văzut niciun
fișier, nici după ciclul de recuperare a directoarelor.

Corectura are trei părți:
  - bufferul gol se numără (notification_overflows), iar moartea firului se
    poate întreba (reader_failure). FileMonitor le transformă pe amândouă în
    monitoring=partial, iar directorul cu cititorul mort e programat din nou;
  - pe discurile locale bufferul e de 1 MiB. Pe rețea rămâne cel din watchdog:
    peste 64 KB apelul pică acolo cu ERROR_INVALID_PARAMETER;
  - din buffer se copiază doar octeții primiți. watchdog îl copiază întreg la
    fiecare citire, ceea ce la 1 MiB costă 361 µs în loc de 1,7 µs.
Un buffer mai mare mută pragul, nu îl scoate. Fișierele pierdute nu se
recuperează: ar cere o scanare a directorului, care nu există încă.

A cincea corectură: un nume care nu e UTF-16 valid nu mai oprește observarea
---------------------------------------------------------------------------
Windows permite în numele fișierelor surogate nepereche (de exemplu U+D800).
watchdog decodează numele strict, deci un asemenea nume ridică
UnicodeDecodeError pe firul emitter-ului, iar firul moare. Directorul rămâne
neobservat până la următorul ciclu de recuperare, iar ce apare între timp nu mai
e raportat. Oricine poate scrie în zonă se putea ascunde așa: întâi un fișier cu
un asemenea nume, apoi cel care contează.

Măsurat pe 21 decembrie 2026, pe gazdă, cu FileMonitor real: după un fișier
numit U+D800 urmat de .exe, directorul a fost neobservat circa 9 s, iar un fișier
obișnuit scris la o secundă după el n-a mai fost raportat niciodată.

Corectura citește înregistrările la fel ca watchdog, dar păstrează surogatele în
nume, ca Python la listarea unui director, deci fișierul se poate deschide. Pe
fir calea pleacă în forma codată (services/path_encoding.py). Parcurgerea merge
din adresă în adresă; watchdog copia restul bufferului la fiecare înregistrare,
ceea ce la unul plin, de 1 MiB, dura 838 ms în loc de 17 ms.

De ce e fixată pe versiune
--------------------------
Corecturile înlocuiesc metode interne, în afară de a doua, care schimbă o
constantă a modulului winapi, citită la fiecare apel de ReadDirectoryChangesExW.
O altă versiune de watchdog poate avea alt cititor sau altă listă, deci se
aplică numai versiunii verificate, iar tests/test_watchdog_compat.py pică la
orice schimbare de versiune, ca să fie revăzute odată cu ea.
"""

import ctypes
import os
import queue
from datetime import datetime, timezone
from typing import Any, Iterator, Optional, Tuple

from watchdog.version import VERSION_STRING


PATCHED_WATCHDOG_VERSION = "7.1.0"

# Cât așteaptă oprirea între două anulări. Mic față de bugetul de oprire al
# agentului (secunde); de cele mai multe ori prima anulare ajunge.
_CANCEL_RETRY_SECONDS = 0.05

# Bufferul cititorului pe discurile locale. O schimbare ocupă în jur de 100 de
# octeți plus doi pentru fiecare caracter al căii relative, deci intră câteva
# mii. Memoria o ține și sistemul, câte un buffer pe director supravegheat.
LOCAL_BUFFER_SIZE = 1024 * 1024

# GetDriveTypeW: doar tipurile sigur locale primesc bufferul mare. Rețeaua,
# necunoscutul și orice altceva rămân la valoarea din watchdog.
_LOCAL_DRIVE_TYPES = frozenset({2, 3, 6})  # amovibil, fix, RAM

# Metodele din watchdog, păstrate de apply() înainte de înlocuire.
_original_init: Any = None
_original_run_inner: Any = None
_applied = False


def _stop_until_the_reader_exits(self) -> None:
    """Înlocuitorul lui winapi.DirectoryChangeReader.stop()."""
    from watchdog.observers import winapi

    with self._lock:
        if self._should_stop:
            return  # deja în curs de oprire, ca în original
        self._should_stop = True
        reader_thread = self._reader_thread
        if reader_thread is None:
            return  # n-a pornit niciodată
        self._reader_thread = None

    while True:
        with self._lock:
            if self._handle is not None:
                winapi._cancel_handle_io(self._handle)
        reader_thread.join(_CANCEL_RETRY_SECONDS)
        if not reader_thread.is_alive():
            return


class _ReceivedBytes:
    """Ce întoarce .raw la _ReaderBuffer: copiază doar felia cerută."""

    def __init__(self, buffer) -> None:
        self._buffer = buffer

    def __getitem__(self, received: slice) -> bytes:
        return ctypes.string_at(self._buffer, received.stop)


def _new_reader_buffer(size: int):
    """
    Un buffer ctypes obișnuit, cu un singur lucru schimbat: .raw[:n] citește n
    octeți, nu tot bufferul. Așa metoda din watchdog rămâne neatinsă.
    """

    class _ReaderBuffer(ctypes.c_char * size):
        pass

    # După crearea clasei, nu în corpul ei: ctypes pune propriul .raw pe orice
    # clasă de acest fel, peste cel scris acolo.
    setattr(_ReaderBuffer, "raw", property(_ReceivedBytes))

    return _ReaderBuffer()


def _drive_type(root: str) -> int:
    return ctypes.windll.kernel32.GetDriveTypeW(root)


def reader_buffer_size(path: str) -> int:
    """Mărimea bufferului pentru directorul dat, după volumul pe care stă."""
    from watchdog.observers import winapi

    # realpath, ca o legătură de pe un disc local spre rețea să conteze drept rețea.
    root = os.path.splitdrive(os.path.realpath(path))[0]

    if root and _drive_type(root + "\\") in _LOCAL_DRIVE_TYPES:
        return LOCAL_BUFFER_SIZE

    return winapi.BUFFER_SIZE


def _init_with_own_buffer(self, *args, **kwargs) -> None:
    """
    Învelișul lui winapi.DirectoryChangeReader.__init__(): pregătește bufferul.

    Aici, nu la prima citire: start() anunță că firul e gata înainte de ea, iar
    Windows ține minte schimbările abia de la primul apel. Orice lucru făcut
    între cele două lărgește intervalul în care schimbările se pierd.
    """
    _original_init(self, *args, **kwargs)
    self._edr_buffer = _new_reader_buffer(reader_buffer_size(self._path))


def _run_inner_with_own_buffer(self, handle, event_buffer, nbytes) -> None:
    """
    Învelișul lui winapi.DirectoryChangeReader._run_inner(): bufferul e al
    nostru, iar motivul pentru care moare firul se ține minte.
    """
    try:
        _original_run_inner(self, handle, self._edr_buffer, nbytes)
    except Exception as error:
        self._edr_failure = f"{type(error).__name__}: {error}"
        raise


def reader_failure(emitter) -> Optional[str]:
    """
    De ce a murit firul cititor al unui emitter; None dacă trăiește.

    None și când cititorul s-a oprit cu rost (stop() sau directorul șters) ori
    nu există deloc (alt sistem decât Windows): pe acelea le arată is_alive().
    """
    reader = getattr(emitter, "_reader", None)
    thread = getattr(reader, "_reader_thread", None)

    # ident None: firul e creat, dar încă nepornit.
    if reader is None or thread is None or thread.ident is None or thread.is_alive():
        return None

    failure = getattr(reader, "_edr_failure", None)

    if failure is None and reader._should_stop:
        return None

    return failure or "reader thread ended"


def notification_overflows(emitter) -> Tuple[int, Optional[str]]:
    """De câte ori a aruncat Windows notificările cititorului și când ultima oară."""
    reader = getattr(emitter, "_reader", None)
    return getattr(reader, "_edr_overflows", (0, None))


def _read_records(buffer: bytes, structure: Any) -> Iterator[Tuple[Any, str]]:
    """
    Înregistrările dintr-un buffer primit de la Windows, fiecare cu numele ei.

    Înregistrarea e o vedere peste buffer, deci se folosește doar cât se
    parcurge. Un surogat nepereche rămâne în nume așa cum l-a dat sistemul.
    """
    address = ctypes.cast(ctypes.c_char_p(buffer), ctypes.c_void_p).value or 0
    end = address + len(buffer)

    while address < end:
        record = structure.from_address(address)
        name = ctypes.string_at(
            address + structure.FileName.offset, record.FileNameLength
        )
        yield record, name.decode("utf-16-le", "surrogatepass")

        if record.NextEntryOffset <= 0:
            return
        address += record.NextEntryOffset


def _get_events_without_waiting_for_silence(self, timeout) -> list:
    """
    Înlocuitorul lui winapi.DirectoryChangeReader.get_events().

    Așteaptă cel mult timeout prima schimbare, apoi golește doar ce era deja în
    coadă. Numărul e citit o singură dată, ca o rafală care umple coada mai
    repede decât e golită să nu poată amâna predarea la nesfârșit.
    """
    from watchdog.observers import winapi

    try:
        buffers = [self._buf_queue.get(timeout=timeout)]
    except queue.Empty:
        return []

    # Emitter-ul e singurul consumator, deci ce s-a numărat e încă în coadă.
    for _ in range(self._buf_queue.qsize()):
        buffers.append(self._buf_queue.get_nowait())

    events = []
    for buffer, is_extended in buffers:
        if not buffer:
            # Semnalul de pornire, tot un buffer gol, îl consumă start(). Orice
            # alt buffer gol înseamnă notificări aruncate de sistem. Perechea se
            # înlocuiește întreagă, fiindcă o citește alt fir.
            count, _ = getattr(self, "_edr_overflows", (0, None))
            self._edr_overflows = (count + 1, datetime.now(timezone.utc).isoformat())
            continue

        structure = (
            winapi.FileNotifyExtendedInformation
            if is_extended
            else winapi.FileNotifyInformation
        )
        for record, src_path in _read_records(buffer, structure):
            # Doar formatul extins are datele din care se deosebesc atributele.
            is_attrib = (
                is_extended
                and record.Action == winapi.FILE_ACTION_MODIFIED
                and record.LastChangeTime > record.LastModificationTime
            )
            events.append(
                winapi.WinAPINativeEvent(record.Action, src_path, is_attrib=is_attrib)
            )

    return winapi._drop_case_only_rename_deletions(events)


def content_notify_flags() -> int:
    """
    Tipurile de schimbări pe care le cere agentul: cele din watchdog, fără data
    ultimului acces. Calculate din lista originală, nu scrise de mână, ca orice
    alt tip din ea să rămână cerut.
    """
    from watchdog.observers import winapi

    return winapi.WATCHDOG_FILE_NOTIFY_FLAGS & ~winapi.FILE_NOTIFY_CHANGE_LAST_ACCESS


def apply() -> bool:
    """
    Aplică cele cinci corecturi o singură dată. Întoarce True dacă sunt active.

    Pe alt sistem decât Windows cititorul nu există, deci nu e nimic de
    corectat. Pe altă versiune de watchdog nu se aplică nimic: testul de
    versiune pică și cere revizuirea.
    """
    global _applied, _original_init, _original_run_inner

    if os.name != "nt" or VERSION_STRING != PATCHED_WATCHDOG_VERSION:
        return False

    if not _applied:
        from watchdog.observers import winapi

        winapi.DirectoryChangeReader.stop = _stop_until_the_reader_exits
        winapi.DirectoryChangeReader.get_events = _get_events_without_waiting_for_silence
        winapi.WATCHDOG_FILE_NOTIFY_FLAGS = content_notify_flags()
        _original_init = winapi.DirectoryChangeReader.__init__
        winapi.DirectoryChangeReader.__init__ = _init_with_own_buffer
        _original_run_inner = winapi.DirectoryChangeReader._run_inner
        winapi.DirectoryChangeReader._run_inner = _run_inner_with_own_buffer
        _applied = True

    return True
