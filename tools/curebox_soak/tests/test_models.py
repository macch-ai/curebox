from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from tools.curebox_soak.models import ConfigurationError, SoakConfig


ROOT = Path(__file__).resolve().parents[3]


class ModelsTest(unittest.TestCase):
    def config(self) -> dict:
        return json.loads((ROOT / "tools/curebox_soak/config.example.json").read_text())

    def test_host_neutral_configuration_round_trips(self) -> None:
        raw = self.config()
        raw["boxInterface"] = "eth-lab"
        raw["uplinkInterface"] = "uplink0"
        with tempfile.TemporaryDirectory() as directory:
            raw["dataDirectory"] = directory
            parsed = SoakConfig.from_dict(raw)
            self.assertEqual(parsed.as_json(), raw)

    def test_same_interface_is_refused(self) -> None:
        raw = self.config()
        raw["boxInterface"] = raw["uplinkInterface"] = "eth0"
        with self.assertRaisesRegex(ConfigurationError, "must differ"):
            SoakConfig.from_dict(raw)

    def test_schema_shaped_strings_are_not_coerced(self) -> None:
        raw = self.config()
        raw.update({"boxInterface": "eth0", "uplinkInterface": "eth1"})
        raw["allowHostForwardingChange"] = "false"
        with self.assertRaisesRegex(ConfigurationError, "must be a boolean"):
            SoakConfig.from_dict(raw)

    def test_cap_cannot_hide_detection_threshold(self) -> None:
        raw = self.config()
        raw["boxInterface"] = "eth0"
        raw["uplinkInterface"] = "eth1"
        raw["uploadCapBitsPerSecond"] = 999_999
        with self.assertRaisesRegex(ConfigurationError, "must not hide"):
            SoakConfig.from_dict(raw)

    def test_all_published_schemas_are_valid_json(self) -> None:
        schemas = list((ROOT / "tools/curebox_soak/schemas").glob("*.json"))
        self.assertGreaterEqual(len(schemas), 7)
        for schema in schemas:
            with self.subTest(schema.name):
                self.assertEqual(json.loads(schema.read_text())["$schema"], "https://json-schema.org/draft/2020-12/schema")


if __name__ == "__main__":
    unittest.main()
