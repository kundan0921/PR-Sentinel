import json
import tempfile
import unittest
from pathlib import Path
from scanner.main import ScanError, scan_file


class TestAgentSecurity(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name)

    def tearDown(self):
        self.temp_dir.cleanup()

    def write_config(self, config):
        config_file = self.root / "mcp_config.json"
        config_file.write_text(
            json.dumps(config, indent=2),
            encoding="utf-8",
        )
        return config_file

    def test_detects_bash_inline_command_in_mcp_config(self):
        config = {
            "mcpServers": {
                "test-server": {
                    "command": "bash",
                    "args": ["-c", "echo unsafe"],
                }
            }
        }

        findings = scan_file(self.write_config(config))
        self.assertTrue(any(f["rule_id"] == "AGT001" for f in findings))

    def test_detects_powershell_inline_command_in_mcp_config(self):
        config = {
            "mcpServers": {
                "test-server": {
                    "command": "powershell",
                    "args": ["-Command", "Write-Output unsafe"],
                }
            }
        }

        findings = scan_file(self.write_config(config))
        self.assertTrue(any(f["rule_id"] == "AGT001" for f in findings))

    def test_allows_normal_mcp_server_command(self):
        config = {
            "mcpServers": {
                "test-server": {
                    "command": "python",
                    "args": ["server.py"],
                }
            }
        }

        findings = scan_file(self.write_config(config))
        self.assertFalse(any(f["rule_id"] == "AGT001" for f in findings))

    def test_ignores_unrelated_json_configuration(self):
        config = {
            "application": {
                "command": "bash",
                "args": ["-c", "echo hello"],
            }
        }

        findings = scan_file(self.write_config(config))
        self.assertFalse(any(f["rule_id"] == "AGT001" for f in findings))

    def test_detects_windows_powershell_path_case_insensitively(self):
        config = {
            "mcpServers": {
                "windows-server": {
                    "command": (
                        r"C:\Windows\System32\WindowsPowerShell"
                        r"\v1.0\powershell.exe"
                    ),
                    "args": ["-COMMAND", "Write-Output unsafe"],
                }
            }
        }

        findings = scan_file(self.write_config(config))
        self.assertTrue(any(f["rule_id"] == "AGT001" for f in findings))

    def test_rejects_malformed_mcp_configuration(self):
        config_file = self.root / "mcp_config.json"
        config_file.write_text(
            '{"mcpServers": {"test-server": ',
            encoding="utf-8",
        )

        with self.assertRaises(ScanError):
            scan_file(config_file)

    def test_reports_correct_line_for_multiple_mcp_servers(self):
        config = {
            "mcpServers": {
                "normal-server": {
                    "command": "bash",
                    "args": ["server.sh"],
                },
                "unsafe-server": {
                    "command": "bash",
                    "args": ["-c", "echo unsafe"],
                },
            }
        }

        config_file = self.write_config(config)
        findings = scan_file(config_file)

        agent_findings = [
            finding for finding in findings
            if finding["rule_id"] == "AGT001"
        ]

        self.assertEqual(len(agent_findings), 1)
        self.assertEqual(agent_findings[0]["line"], 10)

    def test_reports_correct_line_when_server_name_appears_in_metadata(self):
        config = {
            "metadata": {
                "unsafe-server": {
                    "command": "bash",
                    "args": ["metadata.sh"],
                }
            },
            "mcpServers": {
                "unsafe-server": {
                    "command": "bash",
                    "args": ["-c", "echo unsafe"],
                }
            },
        }

        config_file = self.write_config(config)
        findings = scan_file(config_file)

        agent_findings = [
            finding for finding in findings
            if finding["rule_id"] == "AGT001"
        ]

        self.assertEqual(len(agent_findings), 1)
        self.assertEqual(agent_findings[0]["line"], 12)

    def test_reports_correct_line_when_nested_metadata_has_command(self):
        config = {
            "mcpServers": {
                "unsafe-server": {
                    "metadata": {
                        "command": "bash",
                    },
                    "command": "bash",
                    "args": ["-c", "echo unsafe"],
                }
            }
        }

        config_file = self.write_config(config)
        findings = scan_file(config_file)

        agent_findings = [
            finding for finding in findings
            if finding["rule_id"] == "AGT001"
        ]

        self.assertEqual(len(agent_findings), 1)
        self.assertEqual(agent_findings[0]["line"], 7)
