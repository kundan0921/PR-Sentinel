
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

    def write_claude_settings(self, config):
        settings_dir = self.root / ".claude"
        settings_dir.mkdir(exist_ok=True)

        config_file = settings_dir / "settings.json"
        config_file.write_text(
            json.dumps(config, indent=2),
            encoding="utf-8",
        )
        return config_file

    def get_findings_by_rule(self, findings, rule_id):
        return [
            finding for finding in findings
            if finding["rule_id"] == rule_id
        ]

    # AGT001 — MCP shell execution tests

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
        self.assertTrue(self.get_findings_by_rule(findings, "AGT001"))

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
        self.assertTrue(self.get_findings_by_rule(findings, "AGT001"))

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
        self.assertFalse(self.get_findings_by_rule(findings, "AGT001"))

    def test_ignores_unrelated_json_configuration(self):
        config = {
            "application": {
                "command": "bash",
                "args": ["-c", "echo hello"],
            }
        }

        findings = scan_file(self.write_config(config))
        self.assertFalse(self.get_findings_by_rule(findings, "AGT001"))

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
        self.assertTrue(self.get_findings_by_rule(findings, "AGT001"))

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

        findings = scan_file(self.write_config(config))
        agent_findings = self.get_findings_by_rule(findings, "AGT001")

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

        findings = scan_file(self.write_config(config))
        agent_findings = self.get_findings_by_rule(findings, "AGT001")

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

        findings = scan_file(self.write_config(config))
        agent_findings = self.get_findings_by_rule(findings, "AGT001")

        self.assertEqual(len(agent_findings), 1)
        self.assertEqual(agent_findings[0]["line"], 7)

    # AGT002 — Claude Code permission tests

    def test_detects_unrestricted_bash_allow_permission(self):
        config = {
            "permissions": {
                "allow": ["Bash"]
            }
        }

        findings = scan_file(self.write_claude_settings(config))
        agent_findings = self.get_findings_by_rule(findings, "AGT002")

        self.assertEqual(len(agent_findings), 1)
        self.assertIn("Bash", agent_findings[0]["description"])

    def test_detects_bash_wildcard_allow_permission(self):
        config = {
            "permissions": {
                "allow": ["Bash(*)"]
            }
        }

        findings = scan_file(self.write_claude_settings(config))
        self.assertTrue(self.get_findings_by_rule(findings, "AGT002"))

    def test_detects_all_tools_from_mcp_server_allow_permission(self):
        config = {
            "permissions": {
                "allow": ["mcp__github__*"]
            }
        }

        findings = scan_file(self.write_claude_settings(config))
        agent_findings = self.get_findings_by_rule(findings, "AGT002")

        self.assertEqual(len(agent_findings), 1)
        self.assertIn("github", agent_findings[0]["description"])

    def test_allows_scoped_bash_command_permission(self):
        config = {
            "permissions": {
                "allow": ["Bash(npm run test *)"]
            }
        }

        findings = scan_file(self.write_claude_settings(config))
        self.assertFalse(self.get_findings_by_rule(findings, "AGT002"))

    def test_allows_specific_mcp_tool_permission(self):
        config = {
            "permissions": {
                "allow": ["mcp__github__get_issue"]
            }
        }

        findings = scan_file(self.write_claude_settings(config))
        self.assertFalse(self.get_findings_by_rule(findings, "AGT002"))

    def test_ignores_global_wildcards_that_do_not_grant_access(self):
        config = {
            "permissions": {
                "allow": ["*", "mcp__*"]
            }
        }

        findings = scan_file(self.write_claude_settings(config))
        self.assertFalse(self.get_findings_by_rule(findings, "AGT002"))

    def test_ignores_deny_and_ask_permissions(self):
        config = {
            "permissions": {
                "deny": ["Bash", "mcp__github__*"],
                "ask": ["Bash(*)"]
            }
        }

        findings = scan_file(self.write_claude_settings(config))
        self.assertFalse(self.get_findings_by_rule(findings, "AGT002"))

    def test_ignores_unrelated_json_with_permission_like_values(self):
        config = {
            "application": {
                "allow": ["Bash", "mcp__github__*"]
            }
        }

        findings = scan_file(self.write_config(config))
        self.assertFalse(self.get_findings_by_rule(findings, "AGT002"))

    def test_reports_correct_line_for_broad_permission(self):
        config = {
            "permissions": {
                "allow": [
                    "Bash(npm run test *)",
                    "mcp__github__*",
                    "mcp__github__get_issue",
                ]
            }
        }

        findings = scan_file(self.write_claude_settings(config))
        agent_findings = self.get_findings_by_rule(findings, "AGT002")

        self.assertEqual(len(agent_findings), 1)
        self.assertEqual(agent_findings[0]["line"], 5)

    def test_rejects_malformed_claude_settings_with_permissions(self):
        settings_dir = self.root / ".claude"
        settings_dir.mkdir(exist_ok=True)

        config_file = settings_dir / "settings.json"
        config_file.write_text(
            '{"permissions": {"allow": ',
            encoding="utf-8",
        )

        with self.assertRaises(ScanError):
            scan_file(config_file)

    def test_reports_correct_line_when_permissions_keys_are_reordered(self):
        config = {
            "name": "test-project",
            "permissions": {
                "deny": ["Bash"],
                "ask": ["mcp__github__*"],
                "allow": [
                    "Bash",
                    "mcp__github__get_issue",
                ],
            },
        }

        findings = scan_file(self.write_claude_settings(config))
        agent_findings = self.get_findings_by_rule(findings, "AGT002")

        self.assertEqual(len(agent_findings), 1)
        self.assertEqual(agent_findings[0]["line"], 11)

if __name__ == "__main__":
    unittest.main()
