
import tempfile
import unittest
from pathlib import Path

from scanner.main import scan_file


class TestSecretScanner(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.test_file = Path(self.temp_dir.name) / "sample.py"

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_detects_hardcoded_api_key(self):
        self.test_file.write_text(
            'API_' + 'KEY = "' + 'fake_test_key_123456789' + '"\n',
            encoding="utf-8",
        )

        findings = scan_file(self.test_file)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["rule_id"], "SEC002")
        self.assertEqual(findings[0]["line"], 1)

    def test_detects_hardcoded_password(self):
        self.test_file.write_text(
            'pass' + 'word = "' + 'fake_password_123' + '"\n',
            encoding="utf-8",
        )

        findings = scan_file(self.test_file)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["rule_id"], "SEC001")

    def test_clean_file_has_no_findings(self):
        self.test_file.write_text(
            'message = "Hello PR-Sentinel"\n',
            encoding="utf-8",
        )

        findings = scan_file(self.test_file)

        self.assertEqual(findings, [])

    def test_detects_private_key_header(self):
        self.test_file.write_text(
            "-----BEGIN " + "PRIVATE KEY-----\n",
            encoding="utf-8",
        )

        findings = scan_file(self.test_file)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["rule_id"], "SEC003")


if __name__ == "__main__":
    unittest.main()
