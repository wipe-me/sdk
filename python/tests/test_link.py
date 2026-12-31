import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1] / "src"))

from wipeme import (
    derive_custom_crypto_parameters,
    envelope_crypto_parameters,
    format_application_private_link,
    format_custom_private_link,
    format_private_link,
    normalize_base58,
    parse_application_private_link,
    parse_private_link,
)

FIXTURES = json.loads((Path(__file__).parents[2] / "fixtures/v1/application-links.json").read_text())
LINK_CASES = json.loads((Path(__file__).parents[2] / "fixtures/v1/link-cases.json").read_text())


class LinkTests(unittest.TestCase):
    def test_normalizes_separators(self):
        self.assertEqual(normalize_base58("1K7m-Q2xR 8VpC", 12), "1K7mQ2xR8VpC")

    def test_rejects_ambiguous_character(self):
        with self.assertRaises(ValueError):
            normalize_base58("0K7mQ2xR8VpC", 12)

    def test_round_trip(self):
        link = format_private_link("https://wipe.me", "1K7mQ2xR8VpC", "7YWHMfk9JCB7P4eG")
        self.assertEqual(link, "https://wipe.me/1K7m-Q2xR-8VpC#7YWH-Mfk9-JCB7-P4eG")
        self.assertEqual(parse_private_link(link), ("1K7mQ2xR8VpC", "7YWHMfk9JCB7P4eG"))

    def test_shared_private_link_cases(self):
        self.assertTrue(LINK_CASES["valid"] and LINK_CASES["invalid"])
        for case in LINK_CASES["valid"]:
            with self.subTest(link=case["link"]):
                self.assertEqual(parse_private_link(case["link"]), (case["message_id"], case["secret"]))
        for case in LINK_CASES["invalid"]:
            with self.subTest(value=case["value"]), self.assertRaises(ValueError):
                normalize_base58(case["value"], case["length"])

    def test_compact_automatic_vector(self):
        vector = FIXTURES["compactAutomatic"]
        parsed = parse_application_private_link(vector["url"])
        self.assertEqual((parsed.message_id, parsed.secret), (vector["publicMessageId"], vector["publicSecret"]))
        self.assertEqual(envelope_crypto_parameters(parsed), (vector["envelopeMessageId"], vector["envelopeSecret"]))
        self.assertEqual(format_application_private_link("https://wipe.me", vector["publicMessageId"], vector["publicSecret"]), vector["url"])

    def test_manual_passphrase_vector(self):
        vector = FIXTURES["manualPassphrase"]
        parsed = parse_application_private_link(vector["url"])
        self.assertTrue(parsed.custom_passphrase)
        self.assertEqual(derive_custom_crypto_parameters(vector["passphrase"], vector["publicMessageId"]),
                         (vector["envelopeMessageId"], vector["envelopeSecret"]))
        self.assertEqual(format_custom_private_link("https://wipe.me", vector["publicMessageId"]), vector["url"])

    def test_legacy_and_malformed_application_links(self):
        vector = FIXTURES["legacyAutomatic"]
        self.assertEqual(envelope_crypto_parameters(parse_application_private_link(vector["url"])),
                         (vector["messageId"], vector["secret"]))
        for bad in ("https://wipe.me/aB1-cD2#123-456-789-oab", "https://wipe.me/aB1-cD2-eF3#123-456-789-0ab", "https://wipe.me/aBc1-dEf2#secret"):
            with self.assertRaises(ValueError):
                parse_application_private_link(bad)


if __name__ == "__main__":
    unittest.main()
