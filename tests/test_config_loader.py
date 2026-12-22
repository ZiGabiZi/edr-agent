import json
import os
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict
from unittest.mock import patch

from services import config_loader


class ConfigLoaderPathTests(unittest.TestCase):
    def _write_config(self, path: Path, agent_id: str) -> None:
        path.write_text(
            json.dumps(
                {
                    "agent_id": agent_id,
                    "server_url": "http://127.0.0.1:8000",
                    "agent_version": "1.0.0",
                    "monitored_directories": [str(path.parent.resolve())],
                }
            ),
            encoding="utf-8",
        )

    def test_default_config_path_is_independent_of_working_directory(self) -> None:
        with tempfile.TemporaryDirectory() as config_dir, tempfile.TemporaryDirectory() as cwd:
            config_path = Path(config_dir) / "config.json"
            self._write_config(config_path, "installation-config")

            with patch.object(config_loader, "CONFIG_PATH", config_path):
                previous_cwd = Path.cwd()
                try:
                    os.chdir(cwd)
                    loaded = config_loader.load_config()
                finally:
                    os.chdir(previous_cwd)

            self.assertEqual(loaded["agent_id"], "installation-config")

    def test_explicit_config_path_still_overrides_default(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            config_path = Path(directory) / "custom.json"
            self._write_config(config_path, "explicit-config")

            loaded = config_loader.load_config(config_path)

            self.assertEqual(loaded["agent_id"], "explicit-config")


class DisclosureMaxTierTests(unittest.TestCase):
    def _load(self, **changes: Any) -> Dict[str, Any]:
        """Trece prin fișier, ca valorile să fie cele pe care le dă JSON-ul."""
        with tempfile.TemporaryDirectory() as directory:
            config = {
                "server_url": "http://127.0.0.1:8000",
                "agent_version": "1.0.0",
                "monitored_directories": [str(Path(directory).resolve())],
                **changes,
            }
            path = Path(directory) / "config.json"
            path.write_text(json.dumps(config), encoding="utf-8")
            return config_loader.load_config(path)

    def test_a_written_ceiling_is_used_without_a_warning(self) -> None:
        for tier in ("T0", "T1"):
            with self.subTest(tier=tier):
                with self.assertNoLogs(config_loader.logger, level="WARNING"):
                    loaded = self._load(disclosure_max_tier=tier)
                self.assertEqual(loaded["disclosure_max_tier"], tier)

    def test_a_missing_ceiling_means_t0_and_a_warning(self) -> None:
        with self.assertLogs(config_loader.logger, level="WARNING") as logs:
            loaded = self._load()
        self.assertEqual(loaded["disclosure_max_tier"], "T0")
        self.assertIn("disclosure_max_tier is missing", logs.output[0])

    def test_a_misspelled_key_does_not_raise_the_ceiling(self) -> None:
        with self.assertLogs(config_loader.logger, level="WARNING"):
            loaded = self._load(disclosure_max_teir="T1")
        self.assertEqual(loaded["disclosure_max_tier"], "T0")

    def test_any_other_value_is_a_configuration_error(self) -> None:
        wrong = (
            None, True, False, 0, 1, 1.0, "", " ", "t1", " T1", "T1 ", "T1\n",
            "T2", "T3", "T4", "T0,T1", [], ["T1"], {}, {"T1": True},
        )
        for value in wrong:
            with self.subTest(value=value):
                with self.assertRaises(config_loader.ConfigError) as raised:
                    self._load(disclosure_max_tier=value)
                self.assertIn(
                    "disclosure_max_tier must be one of: T0, T1", str(raised.exception)
                )

    def test_the_error_is_reported_together_with_the_others(self) -> None:
        with self.assertRaises(config_loader.ConfigError) as raised:
            self._load(disclosure_max_tier="T3", agent_version="")
        self.assertIn("agent_version", str(raised.exception))
        self.assertIn("disclosure_max_tier", str(raised.exception))


if __name__ == "__main__":
    unittest.main()