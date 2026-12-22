"""
Procesul limitat: ce se întâmplă când calculul nu se termină cuminte.
======================================================================

De ce există testele acestea:
    Procesul separat există doar pentru cazurile rele: un parser blocat, unul
    care cere toată memoria, unul care moare. Dacă o limită nu s-ar aplica,
    nimic nu s-ar vedea până la primul fișier făcut anume. De aceea copiii de
    aici sunt procese reale, pornite cu limitele adevărate, nu dubluri.
"""

import ctypes
import os
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Optional, Sequence
from unittest.mock import patch

from services import limited_process
from services.limited_process import (
    AGENT_ROOT,
    MAX_OUTPUT_BYTES,
    LimitedProcessError,
    LimitedProcessStopped,
    run_limited,
)


_MIB = 1024 * 1024

# Ce trebuie să facă orice copil: citește tot, abia apoi lucrează.
_READ = "import sys, os, time\ndata = sys.stdin.buffer.read()\n"

_WRITE_PID = _READ + "open(data.decode(), 'w').write(str(os.getpid()))\n"


def _is_running(pid: int) -> bool:
    kernel32 = ctypes.WinDLL("kernel32")
    kernel32.OpenProcess.restype = ctypes.c_void_p
    kernel32.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    synchronize, still_running = 0x0010_0000, 0x102
    handle = kernel32.OpenProcess(synchronize, False, pid)
    if not handle:
        return False
    try:
        return kernel32.WaitForSingleObject(handle, 0) == still_running
    finally:
        kernel32.CloseHandle(handle)


@unittest.skipUnless(sys.platform == "win32", "Job Objects există doar pe Windows")
class LimitedProcessTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.pid_file = Path(directory.name) / "pid"
        self.stop = threading.Event()

    def run_child(
        self, script: str, data: bytes = b"", memory: int = 200 * _MIB, timeout: float = 20
    ) -> bytes:
        return run_limited(["-c", script], data, memory, timeout, self.stop)

    def child_pid(self, wait: float = 10) -> int:
        deadline = time.monotonic() + wait
        while time.monotonic() < deadline:
            if self.pid_file.exists() and (text := self.pid_file.read_text()):
                return int(text)
            time.sleep(0.01)
        self.fail("Copilul nu a pornit")

    def assert_gone(self, pid: int, wait: float = 0) -> None:
        deadline = time.monotonic() + wait
        while _is_running(pid) and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertFalse(_is_running(pid), "Copilul încă rulează")

    # Cazul bun

    def test_the_bytes_arrive_unchanged_both_ways(self) -> None:
        data = bytes(range(256)) * 200 + b"\r\n\x1a\n"
        self.assertEqual(self.run_child(_READ + "sys.stdout.buffer.write(data)", data), data)

    def test_the_output_may_fill_the_limit_exactly(self) -> None:
        script = _READ + f"sys.stdout.buffer.write(b'x' * {MAX_OUTPUT_BYTES})"
        self.assertEqual(len(self.run_child(script)), MAX_OUTPUT_BYTES)

    def test_the_child_uses_the_packages_and_the_code_of_the_agent(self) -> None:
        script = _READ + "import pefile, pdp\nprint(sys.prefix, pdp.__file__, sep='|', end='')"
        prefix, package = self.run_child(script).decode().split("|")
        self.assertEqual(prefix, sys.prefix)
        self.assertEqual(Path(package).parent, AGENT_ROOT / "pdp")

    def test_the_child_has_a_lower_priority(self) -> None:
        script = _READ + (
            "import ctypes\nk = ctypes.WinDLL('kernel32')\n"
            "k.GetCurrentProcess.restype = ctypes.c_void_p\n"
            "k.GetPriorityClass.argtypes = [ctypes.c_void_p]\n"
            "print(k.GetPriorityClass(k.GetCurrentProcess()), end='')"
        )
        self.assertEqual(
            int(self.run_child(script)), subprocess.BELOW_NORMAL_PRIORITY_CLASS
        )

    # Limitele

    def test_a_child_that_hangs_is_stopped_at_the_deadline(self) -> None:
        script = _WRITE_PID + "while True: pass"
        started = time.monotonic()
        with self.assertRaises(LimitedProcessError) as raised:
            self.run_child(script, str(self.pid_file).encode(), timeout=1.5)

        self.assertIn("Not finished after 1.5 s", str(raised.exception))
        self.assertGreaterEqual(time.monotonic() - started, 1.5)
        self.assertLess(time.monotonic() - started, 10)
        self.assert_gone(self.child_pid())

    def test_a_child_that_never_reads_does_not_block_the_agent(self) -> None:
        """Datele nu încap în conductă, deci scrierea lor rămâne blocată."""
        with self.assertRaises(LimitedProcessError) as raised:
            self.run_child("import time; time.sleep(60)", b"x" * _MIB, timeout=1)
        self.assertIn("Not finished", str(raised.exception))

    def test_memory_over_the_limit_is_refused(self) -> None:
        script = _READ + f"block = bytearray({150 * _MIB})\nprint(len(block), end='')"
        self.assertEqual(self.run_child(script, memory=300 * _MIB), b"%d" % (150 * _MIB))
        with self.assertRaises(LimitedProcessError) as raised:
            self.run_child(script, memory=100 * _MIB)
        self.assertIn("MemoryError", str(raised.exception))

    def test_endless_output_is_stopped_before_the_deadline(self) -> None:
        """Copilul trece peste eroarea conductei închise, deci nu moare singur."""
        script = _READ + (
            "while True:\n"
            "    try: os.write(1, b'x' * 65536)\n"
            "    except OSError: pass"
        )
        started = time.monotonic()
        with self.assertRaises(LimitedProcessError) as raised:
            self.run_child(script)
        self.assertIn(f"more than {MAX_OUTPUT_BYTES}", str(raised.exception))
        self.assertLess(time.monotonic() - started, 10)

    def test_one_byte_over_the_output_limit_is_an_error(self) -> None:
        """Și când copilul s-a terminat deja cu bine: un răspuns tăiat e greșit."""
        script = _READ + f"sys.stdout.buffer.write(b'x' * {MAX_OUTPUT_BYTES + 1})"
        with self.assertRaises(LimitedProcessError):
            self.run_child(script)

    def test_many_errors_do_not_block_a_child_that_succeeds(self) -> None:
        script = _READ + "sys.stderr.write('x' * 5_000_000)\nprint('gata', end='')"
        self.assertEqual(self.run_child(script), b"gata")

    def test_the_child_cannot_start_other_processes(self) -> None:
        script = _READ + (
            "import subprocess\n"
            "try: subprocess.Popen([sys.executable, '-c', ''])\n"
            "except OSError: print('refuzat', end='')"
        )
        self.assertEqual(self.run_child(script), b"refuzat")

    # Moartea neașteptată

    def test_a_sudden_death_is_an_error_even_after_a_complete_answer(self) -> None:
        script = _READ + "print('raspuns', flush=True)\nos._exit(3)"
        with self.assertRaises(LimitedProcessError) as raised:
            self.run_child(script)
        self.assertIn("Ended with code 3", str(raised.exception))

    def test_an_exception_is_reported_on_a_single_line(self) -> None:
        script = _READ + "sys.stderr.write('y' * 9000)\nraise ValueError('unu\\nfals')"
        with self.assertRaises(LimitedProcessError) as raised:
            self.run_child(script)
        self.assertIn("ValueError: unu", str(raised.exception))
        self.assertNotIn("\n", str(raised.exception))
        self.assertLess(len(str(raised.exception)), 3_000)

    def test_a_process_that_cannot_start_is_an_error(self) -> None:
        with patch.object(sys, "_base_executable", str(self.pid_file)):
            with self.assertRaises(LimitedProcessError):
                self.run_child(_READ)

    def test_limits_that_cannot_be_set_are_an_error(self) -> None:
        """Fără limită de memorie nu se pornește nimic."""
        with patch.object(limited_process, "_start") as start:
            with self.assertRaises(LimitedProcessError):
                self.run_child(_READ, memory=0)
        start.assert_not_called()

    def test_a_child_that_cannot_be_limited_receives_nothing(self) -> None:
        started: Optional[subprocess.Popen] = None

        def refuse(job: object, process: subprocess.Popen) -> None:
            nonlocal started
            started = process
            raise OSError("refuzat")

        with patch.object(limited_process._Job, "assign", refuse):
            with self.assertRaises(LimitedProcessError):
                self.run_child(_WRITE_PID, str(self.pid_file).encode())
        assert started is not None
        self.assertIsNotNone(started.poll())
        self.assertFalse(self.pid_file.exists())

    # Oprirea agentului

    def test_stopping_the_agent_stops_the_child(self) -> None:
        def stop_once_started() -> None:
            self.child_pid()
            self.stop.set()

        threading.Thread(target=stop_once_started, daemon=True).start()
        started = time.monotonic()
        with self.assertRaises(LimitedProcessStopped):
            self.run_child(_WRITE_PID + "time.sleep(60)", str(self.pid_file).encode())

        self.assertLess(time.monotonic() - started, 10)
        self.assert_gone(self.child_pid())

    def test_the_child_is_killed_only_once(self) -> None:
        """
        Al doilea kill() face ca wait() să se întoarcă înainte ca procesul să
        dispară. Se vede doar uneori, deci se numără apelurile.
        """
        start = limited_process._start
        kills = []

        def counting(arguments: Sequence[str]) -> "subprocess.Popen[bytes]":
            process = start(arguments)
            kill = process.kill
            process.kill = lambda: (kills.append(process.pid), kill())  # type: ignore
            return process

        with patch.object(limited_process, "_start", counting):
            with self.assertRaises(LimitedProcessError):
                self.run_child("import time; time.sleep(60)", timeout=0.2)
        self.assertEqual(len(kills), 1)

    def test_a_stopping_agent_starts_nothing(self) -> None:
        self.stop.set()
        with patch.object(limited_process, "_start") as start:
            with self.assertRaises(LimitedProcessStopped):
                self.run_child(_READ)
        start.assert_not_called()

    def test_a_killed_agent_takes_the_child_with_it(self) -> None:
        """Agentul nu mai apucă să ruleze nimic, deci oprirea e a sistemului."""
        script = _WRITE_PID + "time.sleep(60)"
        agent = subprocess.Popen(
            [
                sys.executable,
                "-c",
                "import os, threading\n"
                "from services.limited_process import run_limited\n"
                "print(os.getpid(), flush=True)\n"
                f"run_limited(['-c', {script!r}], {str(self.pid_file).encode()!r},"
                f" {200 * _MIB}, 60, threading.Event())",
            ],
            cwd=AGENT_ROOT,
            stdout=subprocess.PIPE,
        )
        with agent:
            assert agent.stdout is not None
            agent_pid = int(agent.stdout.readline())
            child = self.child_pid()
            self.assertTrue(_is_running(child))
            os.kill(agent_pid, signal.SIGTERM)   # pe Windows, TerminateProcess
            self.assert_gone(child, wait=10)


if __name__ == "__main__":
    unittest.main()
