
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scanner.main import ScanError, scan_directory, scan_file


class TestSecretScanner(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name)
        self.test_file = self.root / "sample.py"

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

    def test_scans_dot_env_file(self):
        env_file = self.root / ".env"
        env_file.write_text(
            'API_' + 'KEY = "' + 'fake_test_key_123456789' + '"\n',
            encoding="utf-8",
        )
        findings = scan_directory(self.root)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["rule_id"], "SEC002")
        self.assertTrue(findings[0]["file"].endswith(".env"))

    def test_scans_env_local_file(self):
        env_file = self.root / ".env.local"
        env_file.write_text(
            'API_' + 'KEY = "' + 'fake_test_key_123456789' + '"\n',
            encoding="utf-8",
        )
        findings = scan_directory(self.root)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["rule_id"], "SEC002")
        self.assertTrue(findings[0]["file"].endswith(".env.local"))

    def test_scans_env_production_file(self):
        env_file = self.root / ".env.production"
        env_file.write_text(
            'API_' + 'KEY = "' + 'fake_test_key_123456789' + '"\n',
            encoding="utf-8",
        )
        findings = scan_directory(self.root)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["rule_id"], "SEC002")
        self.assertTrue(findings[0]["file"].endswith(".env.production"))

    def test_unreadable_file_raises_scan_error(self):
        with patch.object(
            Path,
            "read_text",
            side_effect=PermissionError("Access denied"),
        ):
            with self.assertRaisesRegex(
                ScanError,
                "Unable to read file",
            ):
                scan_file(self.test_file)


if __name__ == "__main__":
    unittest.main()
