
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


    # AGT003 — MCP credential exposure tests

    def test_detects_github_token_in_mcp_environment(self):
        config = {
            "mcpServers": {
                "github": {
                    "command": "npx",
                    "args": ["github-mcp-server"],
                    "env": {
                        "GITHUB_TOKEN": "ghp_example_hardcoded_token"
                    },
                }
            }
        }

        findings = scan_file(self.write_config(config))
        agent_findings = self.get_findings_by_rule(findings, "AGT003")

        self.assertEqual(len(agent_findings), 1)

    def test_detects_aws_secret_access_key_in_mcp_environment(self):
        config = {
            "mcpServers": {
                "aws": {
                    "command": "node",
                    "args": ["server.js"],
                    "env": {
                        "AWS_SECRET_ACCESS_KEY": "example-hardcoded-secret"
                    },
                }
            }
        }

        findings = scan_file(self.write_config(config))
        agent_findings = self.get_findings_by_rule(findings, "AGT003")

        self.assertEqual(len(agent_findings), 1)

    def test_ignores_environment_variable_references(self):
        config = {
            "mcpServers": {
                "github": {
                    "command": "npx",
                    "env": {
                        "GITHUB_TOKEN": "${GITHUB_TOKEN}",
                        "AWS_SECRET_ACCESS_KEY": "${env:AWS_SECRET_ACCESS_KEY}",
                    },
                }
            }
        }

        findings = scan_file(self.write_config(config))
        self.assertFalse(self.get_findings_by_rule(findings, "AGT003"))

    def test_ignores_placeholder_credentials(self):
        config = {
            "mcpServers": {
                "github": {
                    "command": "npx",
                    "env": {
                        "GITHUB_TOKEN": "YOUR_GITHUB_TOKEN_HERE",
                        "AWS_SECRET_ACCESS_KEY": "REPLACE_ME",
                    },
                }
            }
        }

        findings = scan_file(self.write_config(config))
        self.assertFalse(self.get_findings_by_rule(findings, "AGT003"))

    def test_ignores_normal_environment_variables(self):
        config = {
            "mcpServers": {
                "test-server": {
                    "command": "node",
                    "env": {
                        "PORT": "3000",
                        "NODE_ENV": "production",
                        "PATH": "/usr/bin",
                    },
                }
            }
        }

        findings = scan_file(self.write_config(config))
        self.assertFalse(self.get_findings_by_rule(findings, "AGT003"))

    def test_ignores_unrelated_json_environment_values(self):
        config = {
            "application": {
                "env": {
                    "GITHUB_TOKEN": "example-hardcoded-token"
                }
            }
        }

        findings = scan_file(self.write_config(config))
        self.assertFalse(self.get_findings_by_rule(findings, "AGT003"))

    def test_reports_correct_line_for_mcp_credential(self):
        config = {
            "mcpServers": {
                "github": {
                    "command": "npx",
                    "env": {
                        "GITHUB_TOKEN": "ghp_example_hardcoded_token"
                    },
                }
            }
        }

        findings = scan_file(self.write_config(config))
        agent_findings = self.get_findings_by_rule(findings, "AGT003")

        self.assertEqual(len(agent_findings), 1)
        self.assertEqual(agent_findings[0]["line"], 6)

    def test_never_discloses_credential_value_in_finding(self):
        secret = "ghp_super_secret_example_12345"

        config = {
            "mcpServers": {
                "github": {
                    "command": "npx",
                    "env": {
                        "GITHUB_TOKEN": secret
                    },
                }
            }
        }

        findings = scan_file(self.write_config(config))
        agent_findings = self.get_findings_by_rule(findings, "AGT003")

        self.assertEqual(len(agent_findings), 1)
        self.assertNotIn(secret, str(agent_findings))


    def test_detects_api_key_in_mcp_json_environment(self):
        config = {
            "mcpServers": {
                "github": {
                    "command": "npx",
                    "env": {
                        "API_KEY": "example_api_key_value_123"
                    },
                }
            }
        }

        findings = scan_file(self.write_config(config))

        self.assertTrue(self.get_findings_by_rule(findings, "AGT003"))
        self.assertFalse(self.get_findings_by_rule(findings, "SEC002"))


    def test_detects_credentials_without_server_command(self):
        config = {
            "mcpServers": {
                "github": {
                    "env": {
                        "GITHUB_TOKEN": "ghp_example_hardcoded_token"
                    }
                }
            }
        }

        findings = scan_file(self.write_config(config))
        agent_findings = self.get_findings_by_rule(findings, "AGT003")

        self.assertEqual(len(agent_findings), 1)

    def test_detects_credentials_in_multiple_mcp_servers(self):
        config = {
            "mcpServers": {
                "github": {
                    "env": {
                        "GITHUB_TOKEN": "ghp_example_hardcoded_token"
                    }
                },
                "aws": {
                    "env": {
                        "AWS_SECRET_ACCESS_KEY": "example-hardcoded-secret"
                    }
                },
            }
        }

        findings = scan_file(self.write_config(config))
        agent_findings = self.get_findings_by_rule(findings, "AGT003")

        self.assertEqual(len(agent_findings), 2)
        self.assertIn("github", agent_findings[0]["description"])
        self.assertIn("aws", agent_findings[1]["description"])

    def test_ignores_environment_variable_reference_without_braces(self):
        config = {
            "mcpServers": {
                "github": {
                    "env": {
                        "GITHUB_TOKEN": "$GITHUB_TOKEN"
                    }
                }
            }
        }

        findings = scan_file(self.write_config(config))

        self.assertFalse(self.get_findings_by_rule(findings, "AGT003"))

    def test_ignores_empty_mcp_credential_values(self):
        config = {
            "mcpServers": {
                "github": {
                    "env": {
                        "GITHUB_TOKEN": "",
                        "API_KEY": "   ",
                    }
                }
            }
        }

        findings = scan_file(self.write_config(config))

        self.assertFalse(self.get_findings_by_rule(findings, "AGT003"))

if __name__ == "__main__":
    unittest.main()
