"""
Cererea de dovezi: ce se acceptă, ce se ignoră și ce se spune că nu se știe.
=============================================================================

De ce există testele acestea:
    Mesajul vine din afară și duce la citirea unui fișier. O valoare greșită
    trebuie oprită aici, iar o cerere corectă, dar neimplementată, nu trebuie
    confundată cu una greșită: prima primește răspuns, a doua nu.
"""

import json
import logging
import unittest
from typing import Any, Dict, List, Optional
from uuid import uuid4

from services.disclosure_request import DisclosureRequest, read_request


_REQUEST_ID = "0b9f6d3e-5c1a-4f7e-9a2b-3c4d5e6f7a8b"
_EVENT_ID = "7d2c1b0a-1111-4222-8333-444455556666"
_SHA = "ab" * 32
_ABSENT = object()


def _request(**changes: Any) -> Dict[str, Any]:
    request: Dict[str, Any] = {
        "request_id": _REQUEST_ID,
        "client_event_id": _EVENT_ID,
        "sha256": _SHA,
        "tier": "T1",
    }
    request.update(changes)
    return {name: value for name, value in request.items() if value is not _ABSENT}


class DisclosureRequestTests(unittest.TestCase):
    def setUp(self) -> None:
        self.logger = logging.getLogger("tests.disclosure_request")

    def read_quietly(self, raw: Any) -> DisclosureRequest:
        with self.assertNoLogs(self.logger, level="WARNING"):
            request = read_request(raw, self.logger)
        assert request is not None
        return request

    def assert_malformed(self, raw: Any, field: Optional[str] = None) -> None:
        with self.assertLogs(self.logger, level="WARNING") as logs:
            self.assertIsNone(read_request(raw, self.logger))
        if field is not None:
            self.assertTrue(
                logs.records[-1].getMessage().endswith(f"field(s): {field}"),
                logs.output,
            )

    # Forma corectă

    def test_a_correct_request_is_read(self) -> None:
        self.assertEqual(
            self.read_quietly(_request()),
            DisclosureRequest(_REQUEST_ID, _EVENT_ID, _SHA, "T1", False, None),
        )

    def test_the_ids_made_by_python_are_accepted(self) -> None:
        request_id = str(uuid4())
        request = self.read_quietly(_request(request_id=request_id))
        self.assertEqual(request.request_id, request_id)

    def test_confirmation_is_kept(self) -> None:
        for value, expected in ((True, True), (False, False), (_ABSENT, False)):
            with self.subTest(value=value):
                request = self.read_quietly(_request(confirmation=value))
                self.assertIs(request.confirmation, expected)
                self.assertTrue(request.is_supported)

    def test_null_regions_are_the_same_as_none_sent(self) -> None:
        """Verificat pe JSON, forma în care chiar vine mesajul."""
        sent = json.loads(json.dumps(_request(regions=None)))
        self.assertIn("regions", sent)
        self.assertEqual(self.read_quietly(sent), self.read_quietly(_request()))
        self.assertTrue(self.read_quietly(sent).is_supported)

    # Corectă, dar neimplementată

    def test_what_the_agent_cannot_serve_is_not_malformed(self) -> None:
        cases: List[Dict[str, Any]] = [
            {"tier": "T2"},
            {"tier": "T3"},
            {"tier": "T2", "regions": ["headers"]},
            {"tier": "T1", "regions": ["headers"]},
            {"tier": "T1", "regions": ["headers", "overlay"], "confirmation": True},
        ]
        for changes in cases:
            with self.subTest(changes):
                request = self.read_quietly(_request(**changes))
                self.assertFalse(request.is_supported)
                self.assertEqual(request.request_id, _REQUEST_ID)
                self.assertEqual(request.tier, changes["tier"])
                self.assertEqual(
                    request.regions,
                    tuple(changes["regions"]) if "regions" in changes else None,
                )

    # Forma greșită

    def test_every_malformed_field_is_refused_and_named(self) -> None:
        wrong_ids = (
            _ABSENT, None, "", 7, True, [_REQUEST_ID],
            _REQUEST_ID.upper(),
            _REQUEST_ID.replace("-", ""),
            "{" + _REQUEST_ID + "}",
            "urn:uuid:" + _REQUEST_ID,
            _REQUEST_ID + "\n",
            " " + _REQUEST_ID,
            _REQUEST_ID[:-1],
            _REQUEST_ID + "0",
            "g" + _REQUEST_ID[1:],
            "٠" + _REQUEST_ID[1:],     # cifră arabă, pe care \d ar accepta-o
            _REQUEST_ID.replace("-", "", 1) + "-",
        )
        wrong: Dict[str, tuple] = {
            "request_id": wrong_ids,
            "client_event_id": wrong_ids,
            "sha256": (
                _ABSENT, None, "", 5, [_SHA], _SHA.upper(), _SHA[:-1], _SHA + "0",
                _SHA + "\n", "0x" + _SHA[2:], "g" + _SHA[1:], "٠" + _SHA[1:],
            ),
            "tier": (
                _ABSENT, None, "", "T0", "T4", "t1", " T1", "T1\n", 1, True, ["T1"],
                {"T1": 1},
            ),
            "confirmation": (None, 0, 1, "true", "", [], {}),
            "regions": (
                [], "headers", {}, {"headers": 1}, 1, False, 0, "", [1], [None],
                ["headers", 2], [["headers"]],
            ),
        }
        for field, values in wrong.items():
            for value in values:
                with self.subTest(field=field, value=value):
                    self.assert_malformed(_request(**{field: value}), field)

    def test_every_malformed_field_is_named_at_once(self) -> None:
        self.assert_malformed(
            _request(request_id=1, tier="T9", regions=[]), "request_id, tier, regions"
        )

    def test_malformed_wins_over_unsupported(self) -> None:
        self.assert_malformed(_request(tier="T3", sha256="x"), "sha256")

    def test_a_message_that_is_not_an_object_is_refused(self) -> None:
        for raw in (None, [], [_request()], "text", 3, True, {}):
            with self.subTest(raw=raw):
                self.assert_malformed(raw)

    # Jurnalul

    def test_unknown_fields_are_ignored_and_only_named(self) -> None:
        with self.assertLogs(self.logger, level="WARNING") as logs:
            request = read_request(_request(prioritate="secret-1"), self.logger)

        self.assertEqual(request, self.read_quietly(_request()))
        [line] = logs.output
        self.assertIn("1 unknown field(s), ignored: 'prioritate'", line)
        self.assertNotIn("secret-1", line)

    def test_the_received_values_never_reach_the_log(self) -> None:
        with self.assertLogs(self.logger, level="WARNING") as logs:
            read_request(
                {name: f"secret-{name}" for name in (*_request(), "regions", "altceva")},
                self.logger,
            )
        self.assertNotIn("secret", "".join(logs.output))

    def test_unknown_names_cannot_forge_or_flood_the_log(self) -> None:
        names = ["a\nERROR fals", "\ud800", "x" * 100_000, *map(str, range(1_000))]
        with self.assertLogs(self.logger, level="WARNING") as logs:
            read_request(_request(**dict.fromkeys(names, 1)), self.logger)

        [line] = logs.output
        self.assertIn("1003 unknown field(s)", line)
        self.assertNotIn("\n", line)
        self.assertLess(len(line), 1_000)
        line.encode("utf-8")


if __name__ == "__main__":
    unittest.main()
