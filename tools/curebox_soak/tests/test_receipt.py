from __future__ import annotations

import base64
import json
import unittest
from pathlib import Path

from tools.curebox_soak.receipt import load_trusted_keys, verify_receipt


ROOT = Path(__file__).resolve().parents[3]


def mutate(raw: str, mutation: str) -> str:
    parsed = json.loads(raw)
    if mutation == "flip-signature":
        signature = parsed["signature"]
        parsed["signature"] = ("B" if signature[0] == "A" else "A") + signature[1:]
    elif mutation == "extra-envelope-key":
        parsed["unexpected"] = True
    elif mutation == "extra-payload-key":
        payload = json.loads(base64.urlsafe_b64decode(parsed["payload"] + "=="))
        payload["unexpected"] = True
        parsed["payload"] = base64.urlsafe_b64encode(
            json.dumps(payload, separators=(",", ":")).encode()
        ).decode().rstrip("=")
    return json.dumps(parsed, separators=(",", ":"))


class ReceiptTest(unittest.TestCase):
    def test_shared_verifier_corpus(self) -> None:
        corpus = json.loads((ROOT / "test/fixtures/cure-mark/corpus.json").read_text())
        trusted = load_trusted_keys(ROOT)
        for fixture in corpus["cases"]:
            with self.subTest(fixture["name"]):
                raw = (ROOT / fixture["source"]).read_text()
                actual = verify_receipt(mutate(raw, fixture["mutation"]), trusted) is not None
                self.assertEqual(actual, fixture["valid"])

    def test_oversized_receipt_is_rejected_before_openssl(self) -> None:
        self.assertIsNone(verify_receipt(" " * (64 * 1024 + 1), {}))


if __name__ == "__main__":
    unittest.main()
