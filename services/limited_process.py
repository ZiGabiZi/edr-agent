"""
Un calcul într-un proces separat, cu limite pe care agentul le poate impune.
=============================================================================

Problema rezolvată:
    Extractorul T1 citește fișiere pe care le-a scris altcineva, poate chiar un
    atacator. Un fișier făcut anume poate bloca un parser, îi poate cere toată
    memoria sau îl poate opri brusc. Pe un fir al agentului, oricare din ele ar
    lua cu el și heartbeat-ul, și monitorizarea. Un fir nici nu se poate opri
    din afară; un proces, da.

Ce garantează run_limited():
    - memoria: sistemul refuză alocările peste limită, deci copilul rămâne fără
      memorie, nu mașina;
    - timpul: după termen, copilul e oprit;
    - oprirea: copilul nu trăiește mai mult decât agentul, nici când agentul e
      oprit forțat. Windows închide atunci handle-ul jobului, iar jobul își
      închide procesele;
    - ce trimite înapoi: cel mult MAX_OUTPUT_BYTES, ca un copil care scrie fără
      oprire să nu umple memoria agentului;
    - copilul nu poate porni alte procese și rulează cu prioritate mai mică
      decât agentul.

Cum se aplică limitele înainte de lucru:
    Copilul intră în job după ce a pornit, deci pentru câteva clipe nu are
    limite. De aceea datele i se trimit abia după ce e în job, iar codul lui
    trebuie să citească stdin până la capăt înainte să înceapă. Dacă agentul
    moare chiar între cele două, copilul primește o intrare goală și se termină.

De ce nu se pornește python.exe din .venv:
    Acela e doar un lansator care pornește interpretorul adevărat ca alt proces.
    În job ar intra lansatorul, iar limitele nu l-ar atinge pe cel care lucrează.
    Se pornește direct interpretorul de bază, cu __PYVENV_LAUNCHER__, la fel ca
    în multiprocessing/popen_spawn_win32.py din Python.

Limite:
    - Procesul are aceleași drepturi ca agentul. Limitele îl țin să nu consume
      mașina, nu îl închid într-un sandbox: un parser compromis ar putea citi
      ce poate citi și agentul.
    - Doar pe Windows, unde rulează agentul.
"""

import ctypes
import os
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import IO, Any, List, Sequence

from services.stop_signal import StopSignal


AGENT_ROOT = Path(__file__).resolve().parent.parent

# Un vector are câteva sute de octeți, deci marginea e largă.
MAX_OUTPUT_BYTES = 64 * 1024

# Cât se păstrează din stderr, pentru jurnal. Restul se citește și se aruncă;
# necitit, ar umple conducta și ar bloca un copil care altfel ar termina.
_KEPT_ERROR_BYTES = 2_000

# La cât timp se verifică semnalul de oprire. Terminarea copilului se vede imediat.
_STOP_CHECK_SECONDS = 0.05

_READ_BYTES = 64 * 1024


class LimitedProcessError(Exception):
    """Calculul nu a dat un rezultat. Mesajul spune de ce, pentru jurnal."""


class LimitedProcessStopped(LimitedProcessError):
    """Agentul se oprește. Nu e un eșec al calculului."""


def run_limited(
    arguments: Sequence[str],
    data: bytes,
    memory_bytes: int,
    timeout_seconds: float,
    stop_event: StopSignal,
) -> bytes:
    """
    Rulează Python cu `arguments`, îi dă `data` pe stdin și întoarce stdout.

    Orice alt sfârșit decât codul 0, în limite, ridică LimitedProcessError. La
    ieșirea din funcție, copilul e oprit în toate cazurile.
    """
    if sys.platform != "win32":
        raise LimitedProcessError("Limited processes are only supported on Windows")
    if stop_event.is_set():
        raise LimitedProcessStopped("The agent is stopping")

    deadline = time.monotonic() + timeout_seconds
    try:
        job = _Job(memory_bytes)
        try:
            with _start(arguments) as process:
                try:
                    job.assign(process)
                    return _exchange(
                        process, data, deadline, timeout_seconds, stop_event
                    )
                finally:
                    _stop(process)
        finally:
            job.close()
    except OSError as error:
        raise LimitedProcessError(f"Could not run the process: {error}") from error


def _start(arguments: Sequence[str]) -> "subprocess.Popen[bytes]":
    environment = dict(os.environ)
    executable = sys.executable
    if sys._base_executable != sys.executable:
        executable = sys._base_executable
        environment["__PYVENV_LAUNCHER__"] = sys.executable

    return subprocess.Popen(
        [executable, *arguments],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=AGENT_ROOT,
        env=environment,
        # Fără consolă: copilul nu primește Ctrl+C-ul agentului și nu are nevoie
        # de conhost.exe, un al doilea proces pe care jobul nu l-ar permite.
        creationflags=(
            subprocess.DETACHED_PROCESS | subprocess.BELOW_NORMAL_PRIORITY_CLASS
        ),
    )


def _stop(process: "subprocess.Popen[bytes]") -> None:
    """
    Oprește copilul, dacă mai rulează, și așteaptă să dispară.

    Un al doilea kill() ar strica așteptarea: refuzat de un proces care tocmai
    se închide, el îi notează codul de ieșire, iar wait() nu mai așteaptă nimic.
    """
    if process.poll() is None:
        process.kill()
        process.wait()


def _exchange(
    process: "subprocess.Popen[bytes]",
    data: bytes,
    deadline: float,
    timeout_seconds: float,
    stop_event: StopSignal,
) -> bytes:
    """Trimite datele, așteaptă sfârșitul și întoarce ce a scris copilul."""
    assert process.stdin and process.stdout and process.stderr
    # Fiecare conductă are firul ei: una plină sau goală l-ar bloca pe cel care
    # trebuie să urmărească termenul și oprirea.
    output = _Output(process.stdout)
    errors = _ErrorTail(process.stderr)
    writer = threading.Thread(target=_write, args=(process.stdin, data), daemon=True)
    threads = [output, errors, writer]
    for thread in threads:
        thread.start()

    try:
        while process.poll() is None:
            if stop_event.is_set():
                raise LimitedProcessStopped("The agent is stopping")
            if output.too_long:
                break
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise LimitedProcessError(f"Not finished after {timeout_seconds:g} s")
            try:
                process.wait(min(remaining, _STOP_CHECK_SECONDS))
            except subprocess.TimeoutExpired:
                pass
    finally:
        # Odată copilul oprit, conductele se închid, deci firele se termină.
        _stop(process)
        for thread in threads:
            thread.join()

    if output.too_long:
        raise LimitedProcessError(f"Wrote more than {MAX_OUTPUT_BYTES} bytes")
    if process.returncode != 0:
        # repr(), fiindcă textul poate conține bucăți din fișierul analizat, iar
        # un capăt de linie ar scrie în jurnal un rând fals.
        raise LimitedProcessError(
            f"Ended with code {process.returncode}: {errors.text()!r}"
        )
    return output.content


def _write(pipe: IO[bytes], data: bytes) -> None:
    try:
        with pipe:
            pipe.write(data)
    except OSError:
        # Copilul s-a terminat fără să citească tot. Codul lui de ieșire spune
        # dacă a fost o problemă.
        pass


class _Output(threading.Thread):
    """Citește stdout și se oprește când trece de limită."""

    def __init__(self, pipe: IO[bytes]):
        super().__init__(daemon=True)
        self._pipe = pipe
        self.content = b""
        self.too_long = False

    def run(self) -> None:
        with self._pipe:
            self.content = self._pipe.read(MAX_OUTPUT_BYTES + 1)
            self.too_long = len(self.content) > MAX_OUTPUT_BYTES


class _ErrorTail(threading.Thread):
    """Citește tot stderr, dar îi păstrează doar sfârșitul."""

    def __init__(self, pipe: IO[bytes]):
        super().__init__(daemon=True)
        self._pipe = pipe
        self._tail = b""

    def run(self) -> None:
        with self._pipe:
            while block := self._pipe.read1(_READ_BYTES):  # type: ignore[attr-defined]
                self._tail = (self._tail + block)[-_KEPT_ERROR_BYTES:]

    def text(self) -> str:
        return self._tail.decode("utf-8", errors="replace").strip()


# https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-jobobject_extended_limit_information
_EXTENDED_LIMIT_INFORMATION = 9
_LIMIT_ACTIVE_PROCESS = 0x0008
_LIMIT_PROCESS_MEMORY = 0x0100
_LIMIT_KILL_ON_JOB_CLOSE = 0x2000


class _BasicLimits(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_int64),
        ("PerJobUserTimeLimit", ctypes.c_int64),
        ("LimitFlags", ctypes.c_uint32),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", ctypes.c_uint32),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", ctypes.c_uint32),
        ("SchedulingClass", ctypes.c_uint32),
    ]


class _ExtendedLimits(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", _BasicLimits),
        ("IoInfo", ctypes.c_uint64 * 6),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]


class _Job:
    """
    Un Job Object pentru un singur proces.

    Handle-ul nu se moștenește, deci agentul e singurul care îl ține. Când se
    închide, oricum s-ar închide, Windows oprește procesul din job.
    """

    def __init__(self, memory_bytes: int):
        self._kernel32 = _load_kernel32()
        self._handle = self._kernel32.CreateJobObjectW(None, None)
        if not self._handle:
            raise ctypes.WinError(ctypes.get_last_error())

        limits = _ExtendedLimits()
        limits.BasicLimitInformation.LimitFlags = (
            _LIMIT_ACTIVE_PROCESS | _LIMIT_PROCESS_MEMORY | _LIMIT_KILL_ON_JOB_CLOSE
        )
        limits.BasicLimitInformation.ActiveProcessLimit = 1
        limits.ProcessMemoryLimit = memory_bytes
        if not self._kernel32.SetInformationJobObject(
            self._handle,
            _EXTENDED_LIMIT_INFORMATION,
            ctypes.byref(limits),
            ctypes.sizeof(limits),
        ):
            error = ctypes.WinError(ctypes.get_last_error())
            self.close()
            raise error

    def assign(self, process: "subprocess.Popen[bytes]") -> None:
        # Popen nu are o cale publică spre handle. Deschiderea lui după PID ar
        # merge, dar aici handle-ul e deja cel bun.
        handle = int(process._handle)  # type: ignore[attr-defined]
        if not self._kernel32.AssignProcessToJobObject(self._handle, handle):
            raise ctypes.WinError(ctypes.get_last_error())

    def close(self) -> None:
        self._kernel32.CloseHandle(self._handle)


def _load_kernel32() -> Any:
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    signatures: List[Any] = [
        (kernel32.CreateJobObjectW, ctypes.c_void_p, [ctypes.c_void_p, ctypes.c_wchar_p]),
        (
            kernel32.SetInformationJobObject,
            ctypes.c_int,
            [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32],
        ),
        (
            kernel32.AssignProcessToJobObject,
            ctypes.c_int,
            [ctypes.c_void_p, ctypes.c_void_p],
        ),
        (kernel32.CloseHandle, ctypes.c_int, [ctypes.c_void_p]),
    ]
    # Fără tipuri, ctypes ar trata handle-urile ca întregi de 32 de biți.
    for function, result, arguments in signatures:
        function.restype = result
        function.argtypes = arguments
    return kernel32
