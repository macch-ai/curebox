from __future__ import annotations

import unittest

from tools.curebox_soak.cli import build_parser


class CliTest(unittest.TestCase):
    def test_status_accepts_versioned_json_interface(self) -> None:
        parsed = build_parser().parse_args(["status", "--json"])
        self.assertEqual(parsed.command, "status")
        self.assertTrue(parsed.json)


if __name__ == "__main__":
    unittest.main()
