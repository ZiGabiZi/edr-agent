"""
Semnătura Authenticode din pdp/: politica fixă din PROTOCOL §2.2, fără rețea.

Fixture-urile construite nu pot fi semnate valid (n-avem un certificat care să
ajungă la lista mscerts), deci semnătura validă se verifică pe un fișier al
gazdei: kernel32.dll, semnat încorporat de Microsoft. Testele acelea rulează
doar pe Windows; pe Linux se sar, iar restul rămâne valabil.
"""

import datetime
import os
import socket
import sys
import unittest
from pathlib import Path
from unittest import mock

from signify.authenticode import AuthenticodeVerificationResult

from pdp import signature
from pdp.schema import Signature
from tests.pdp_support import fixture


def _host_signed_file() -> Path:
    if sys.platform != "win32":
        raise unittest.SkipTest("semnătura validă se verifică pe un fișier Windows")

    path = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "kernel32.dll"
    if not path.is_file():
        raise unittest.SkipTest(f"{path} lipsește")

    return path


class PolicyTests(unittest.TestCase):
    def test_the_policy_is_the_one_decided_at_4_5(self) -> None:
        self.assertEqual(
            signature.verification_policy(),
            {
                "signature_types": "embedded",
                "multi_verify_mode": "any",
                "verification_context_kwargs": {
                    "timestamp": datetime.datetime(2026, 8, 31, tzinfo=datetime.timezone.utc),
                    "allow_fetching": False,
                    "revocation_mode": "soft-fail",
                },
            },
        )

    def test_every_call_gets_a_fresh_policy(self) -> None:
        first = signature.verification_policy()
        first["verification_context_kwargs"]["allow_fetching"] = True

        self.assertFalse(
            signature.verification_policy()["verification_context_kwargs"]["allow_fetching"]
        )

    def test_every_signify_result_has_a_wire_code(self) -> None:
        self.assertEqual(
            set(signature._RESULT_CODES), set(AuthenticodeVerificationResult)
        )


class UnsignedTests(unittest.TestCase):
    def test_the_fixtures_are_unsigned(self) -> None:
        for name, verify in (
            ("pe_plain.dll", signature.verify_pe),
            ("pe_suspect.exe", signature.verify_pe),
            ("custom_actions.msi", signature.verify_msi),
        ):
            with self.subTest(name=name):
                self.assertEqual(verify(fixture(name)), Signature.UNSIGNED)

    def test_a_file_signify_cannot_open_is_unreadable(self) -> None:
        self.assertEqual(signature.verify_msi(b"not an msi" * 100), Signature.UNREADABLE)


class HostSignedFileTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.data = _host_signed_file().read_bytes()

    def test_an_embedded_microsoft_signature_is_valid(self) -> None:
        self.assertEqual(signature.verify_pe(self.data), Signature.VALID)

    def test_a_single_changed_byte_breaks_the_digest(self) -> None:
        tampered = bytearray(self.data)
        tampered[len(tampered) // 3] ^= 0xFF

        self.assertEqual(signature.verify_pe(bytes(tampered)), Signature.BAD_DIGEST)

    def test_a_cut_signature_reads_as_unsigned(self) -> None:
        # signify sare peste o semnătură pe care n-o poate citi (vezi signature.py).
        self.assertEqual(signature.verify_pe(self.data[:-100]), Signature.UNSIGNED)

    def test_verification_never_touches_the_network(self) -> None:
        attempts = []

        def refuse(*args, **kwargs):
            attempts.append(args)
            raise OSError("pdp: rețeaua e interzisă în verificarea semnăturii")

        with mock.patch.object(socket.socket, "connect", refuse), \
                mock.patch.object(socket, "create_connection", refuse), \
                mock.patch.object(socket, "getaddrinfo", refuse):
            result = signature.verify_pe(self.data)

        self.assertEqual(result, Signature.VALID)
        self.assertEqual(attempts, [])


if __name__ == "__main__":
    unittest.main()
