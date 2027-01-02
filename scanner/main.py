import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path


# Existing deterministic secret detection rules.
SECRET_PATTERNS = [
    (
        "SEC001",
        "Possible hardcoded password",
        re.compile(
            r"""(?i)\b(password|passwd|pwd)\b\s*[:=]\s*["'][^"']{4,}["']"""
        ),
        "Move the password to a secure environment variable or secret manager.",
    ),
    (
        "SEC002",
        "Possible hardcoded API key or access token",
        re.compile(
            r"""(?i)\b(api[_-]?key|access[_-]?token|auth[_-]?token)\b\s*[:=]\s*["'][^"']{8,}["']"""
        ),
        "Remove the hardcoded credential, rotate it if exposed, and use a secret manager.",
    ),
    (
        "SEC003",
        "Private key detected",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
        "Remove the private key from source control and rotate or revoke it if exposed.",
    ),
]


IGNORED_DIRS = {
    ".git",
    ".venv",
    "venv",
    "__pycache__",
    "node_modules",
    ".idea",
}


SUPPORTED_EXTENSIONS = {
    ".py", ".js", ".jsx", ".ts", ".tsx",
    ".json", ".yaml", ".yml", ".toml",
    ".env", ".txt", ".sh",
}


# Shells that can execute inline commands.
SHELL_EXECUTION_FLAGS = {
    "bash": {"-c", "--command"},
    "sh": {"-c", "--command"},
    "zsh": {"-c", "--command"},
    "dash": {"-c"},
    "ksh": {"-c", "--command"},
    "cmd": {"/c", "/k"},
    "powershell": {"-c", "-command", "-encodedcommand"},
    "pwsh": {"-c", "-command", "-encodedcommand"},
}


class ScanError(RuntimeError):
    """Raised when a file cannot be scanned reliably."""


def is_supported_file(file_path: Path) -> bool:
    """Check whether a file should be scanned."""
    filename = file_path.name.lower()

    is_env_file = filename == ".env" or filename.startswith(".env.")

    if not is_env_file and file_path.suffix.lower() not in SUPPORTED_EXTENSIONS:
        return False

    if any(part.lower() in IGNORED_DIRS for part in file_path.parts):
        return False

    return True



def find_json_command_line(
    content: str,
    server_name: str,
    command: str,
) -> int:
    """Find the top-level command property in a matching MCP server."""

    decoder = json.JSONDecoder()

    try:
        servers_match = re.search(
            r'"mcpServers"\s*:\s*\{',
            content,
        )

        if not servers_match:
            return 1

        position = servers_match.end()

        while position < len(content):
            while position < len(content) and (
                content[position].isspace()
                or content[position] == ","
            ):
                position += 1

            if position >= len(content) or content[position] == "}":
                return 1

            key, key_end = decoder.raw_decode(content, position)

            if not isinstance(key, str):
                return 1

            position = key_end

            while position < len(content) and content[position].isspace():
                position += 1

            if position >= len(content) or content[position] != ":":
                return 1

            position += 1

            while position < len(content) and content[position].isspace():
                position += 1

            value_start = position
            value, value_end = decoder.raw_decode(content, value_start)

            if key == server_name and isinstance(value, dict):
                server_position = value_start + 1

                while server_position < value_end:
                    while server_position < value_end and (
                        content[server_position].isspace()
                        or content[server_position] == ","
                    ):
                        server_position += 1

                    if (
                        server_position >= value_end
                        or content[server_position] == "}"
                    ):
                        break

                    property_start = server_position
                    property_name, property_end = decoder.raw_decode(
                        content,
                        server_position,
                    )

                    while (
                        property_end < value_end
                        and content[property_end].isspace()
                    ):
                        property_end += 1

                    if (
                        property_end >= value_end
                        or content[property_end] != ":"
                    ):
                        return 1

                    property_value_start = property_end + 1

                    while (
                        property_value_start < value_end
                        and content[property_value_start].isspace()
                    ):
                        property_value_start += 1

                    property_value, property_value_end = decoder.raw_decode(
                        content,
                        property_value_start,
                    )

                    if (
                        property_name == "command"
                        and property_value == command
                    ):
                        return (
                            content.count("\n", 0, property_start) + 1
                        )

                    server_position = property_value_end

                return 1

            position = value_end

    except (json.JSONDecodeError, ValueError):
        return 1

    return 1


def find_json_object_entries(content: str, object_start: int) -> list[tuple]:
    """Return JSON object properties with their source positions and values."""
    decoder = json.JSONDecoder()

    def skip_whitespace(position):
        while position < len(content) and content[position].isspace():
            position += 1
        return position

    position = skip_whitespace(object_start)

    if position >= len(content) or content[position] != "{":
        return []

    position += 1
    entries = []

    while position < len(content):
        position = skip_whitespace(position)

        if content[position] == "}":
            break

        if content[position] == ",":
            position += 1
            continue

        key_start = position
        key, key_end = decoder.raw_decode(content, position)

        if not isinstance(key, str):
            return []

        position = skip_whitespace(key_end)

        if position >= len(content) or content[position] != ":":
            return []

        value_start = skip_whitespace(position + 1)
        value, value_end = decoder.raw_decode(content, value_start)

        entries.append((key, key_start, value_start, value, value_end))
        position = value_end

    return entries


MCP_CREDENTIAL_ENV_NAMES = {
    "API_KEY",
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "GITLAB_TOKEN",
    "AWS_SECRET_ACCESS_KEY",
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "GOOGLE_API_KEY",
    "SLACK_BOT_TOKEN",
    "DATABASE_PASSWORD",
    "CLIENT_SECRET",
    "PRIVATE_KEY",
}

ENVIRONMENT_REFERENCE_PATTERN = re.compile(
    r"^(?:\$\{[^}]+\}|\$[A-Za-z_][A-Za-z0-9_]*|%[A-Za-z_][A-Za-z0-9_]*%)$"
)

CREDENTIAL_PLACEHOLDER_PATTERN = re.compile(
    r"^(?:YOUR_.+_HERE|REPLACE_ME|CHANGEME|CHANGE_ME|PLACEHOLDER|<[^>]+>)$",
    re.IGNORECASE,
)


def scan_mcp_env_credentials(
    content: str,
    file_path: Path,
    server_name: str,
    env_start: int,
) -> list[dict]:
    """Detect hardcoded credentials in an MCP server environment object."""
    findings = []

    entries = find_json_object_entries(content, env_start)

    for env_name, key_start, _, value, _ in entries:
        if not isinstance(env_name, str):
            continue

        normalized_name = env_name.upper()

        if normalized_name not in MCP_CREDENTIAL_ENV_NAMES:
            continue

        if not isinstance(value, str) or not value.strip():
            continue

        credential = value.strip()

        if ENVIRONMENT_REFERENCE_PATTERN.fullmatch(credential):
            continue

        if CREDENTIAL_PLACEHOLDER_PATTERN.fullmatch(credential):
            continue

        line = content.count("\n", 0, key_start) + 1

        findings.append({
            "rule_id": "AGT003",
            "description": (
                f"MCP server '{server_name}' contains a hardcoded "
                f"credential in environment variable '{env_name}'"
            ),
            "file": str(file_path),
            "line": line,
            "remediation": (
                "Remove the hardcoded credential from the MCP configuration. "
                "Supply it through a secure environment variable or secret "
                "manager, and rotate the exposed credential."
            ),
        })

    return findings


def scan_mcp_config(content: str, file_path: Path) -> list[dict]:
    """Detect unsafe shell execution and hardcoded credentials in MCP configs."""
    if file_path.suffix.lower() != ".json":
        return []

    try:
        config = json.loads(content)
    except json.JSONDecodeError as error:
        if re.search(r'"mcpServers"\s*:', content):
            raise ScanError(
                f"Invalid JSON in MCP configuration '{file_path}' "
                f"at line {error.lineno}, column {error.colno}: {error.msg}"
            ) from error

        return []

    if not isinstance(config, dict):
        return []

    servers = config.get("mcpServers")

    if not isinstance(servers, dict):
        return []

    findings = []

    root_entries = find_json_object_entries(content, 0)
    server_entries = []

    for key, _, value_start, value, _ in root_entries:
        if key == "mcpServers" and isinstance(value, dict):
            server_entries = find_json_object_entries(content, value_start)
            break

    for server_name, _, server_start, server_config, _ in server_entries:
        if not isinstance(server_config, dict):
            continue

        config_entries = find_json_object_entries(content, server_start)

        # AGT003: Check MCP environment variables independently
        # of the server command and arguments.
        for key, _, env_start, env, _ in config_entries:
            if key == "env" and isinstance(env, dict):
                findings.extend(
                  scan_mcp_env_credentials(
                        content,
                        file_path,
                        server_name,
                        env_start,
                    )
            )
        # AGT001: Existing inline shell execution detection.
        command = server_config.get("command")
        args = server_config.get("args", [])

        if not isinstance(command, str) or not isinstance(args, list):
            continue

        executable = re.split(r"[\\/]", command.strip())[-1].lower()

        if executable.endswith(".exe"):
            executable = executable[:-4]

        execution_flags = SHELL_EXECUTION_FLAGS.get(executable)

        if not execution_flags:
            continue

        if not all(isinstance(arg, str) for arg in args):
            continue

        normalized_args = {arg.lower() for arg in args}

        if not normalized_args.intersection(execution_flags):
            continue

        findings.append({
            "rule_id": "AGT001",
            "description": (
                f"MCP server '{server_name}' uses a shell with inline command execution"
            ),
            "file": str(file_path),
            "line": find_json_command_line(content, server_name, command),
            "remediation": (
                "Review this MCP server configuration. Prefer launching a trusted "
                "executable directly with explicit arguments. If shell execution "
                "is necessary, strictly validate inputs and restrict permissions."
            ),
        })

    return findings


def find_claude_allow_rule_lines(content: str) -> list[tuple[str, int]]:
    """Find each string rule and its line inside root permissions.allow."""
    decoder = json.JSONDecoder()
    position = 0

    def skip_whitespace(pos):
        while pos < len(content) and content[pos].isspace():
            pos += 1
        return pos

    position = skip_whitespace(position)

    if position >= len(content) or content[position] != "{":
        return []

    position += 1

    while position < len(content):
        position = skip_whitespace(position)

        if position < len(content) and content[position] == ",":
            position += 1
            continue

        if position >= len(content) or content[position] == "}":
            return []

        key, key_end = decoder.raw_decode(content, position)
        position = skip_whitespace(key_end)

        if position >= len(content) or content[position] != ":":
            return []

        value_start = skip_whitespace(position + 1)
        value, value_end = decoder.raw_decode(content, value_start)

        if key == "permissions" and isinstance(value, dict):
            permission_position = skip_whitespace(value_start + 1)

            while permission_position < value_end:
                permission_position = skip_whitespace(permission_position)

                if content[permission_position] == ",":
                    permission_position += 1
                    continue

                if content[permission_position] == "}":
                    break

                permission_key, permission_key_end = decoder.raw_decode(
                    content,
                    permission_position,
                )

                permission_position = skip_whitespace(permission_key_end)

                if content[permission_position] != ":":
                    return []

                rule_start = skip_whitespace(permission_position + 1)
                rule_value, rule_end = decoder.raw_decode(
                    content,
                    rule_start,
                )

                if permission_key == "allow" and isinstance(rule_value, list):
                    results = []
                    array_position = skip_whitespace(rule_start + 1)

                    for item in rule_value:
                        array_position = skip_whitespace(array_position)

                        if (
                            array_position < len(content)
                            and content[array_position] == ","
                        ):
                            array_position = skip_whitespace(
                                array_position + 1
                            )

                        item_start = array_position
                        parsed_item, item_end = decoder.raw_decode(
                            content,
                            item_start,
                        )

                        if isinstance(parsed_item, str):
                            line = content.count("\n", 0, item_start) + 1
                            results.append((parsed_item, line))

                        array_position = item_end

                    return results

                permission_position = rule_end

            return []

        position = value_end

    return []


def scan_claude_settings(content: str, file_path: Path) -> list[dict]:
    """Detect overly broad allow rules in Claude Code project settings."""

    if (
        file_path.parent.name != ".claude"
        or file_path.name not in {
            "settings.json",
            "settings.local.json",
        }
    ):
        return []

    try:
        config = json.loads(content)
    except json.JSONDecodeError as error:
        if re.search(r'"permissions"\s*:', content):
            raise ScanError(
                f"Invalid Claude Code settings JSON in '{file_path}' "
                f"at line {error.lineno}, column {error.colno}: {error.msg}"
            ) from error

        return []

    if not isinstance(config, dict):
        return []

    permissions = config.get("permissions")

    if not isinstance(permissions, dict):
        return []

    allow_rules = permissions.get("allow", [])

    if not isinstance(allow_rules, list):
        return []

    rule_lines = find_claude_allow_rule_lines(content)
    findings = []

    for rule, line in rule_lines:
        if rule not in allow_rules:
            continue

        is_unrestricted_bash = rule in {"Bash", "Bash(*)"}
        is_all_tools_from_mcp_server = (
            re.fullmatch(r"mcp__.+__\*", rule) is not None
        )

        if not (
            is_unrestricted_bash
            or is_all_tools_from_mcp_server
        ):
            continue

        if is_unrestricted_bash:
            description = (
                "Claude Code permission allows unrestricted Bash execution "
                f"through rule '{rule}'"
            )
        else:
            server_name = rule[len("mcp__"):-len("__*")]
            description = (
                f"Claude Code permission allows every tool from MCP server "
                f"'{server_name}' through rule '{rule}'"
            )

        findings.append({
            "rule_id": "AGT002",
            "description": description,
            "file": str(file_path),
            "line": line,
            "remediation": (
                "Replace broad tool permissions with narrowly scoped rules "
                "for the specific commands or MCP tools required. Remove "
                "unnecessary allow rules and use ask or deny rules where "
                "appropriate."
            ),
        })

    return findings


def scan_file(file_path: Path) -> list[dict]:
    """Scan one supported text file for potential security issues."""
    findings = []

    try:
        content = file_path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as error:
        raise ScanError(
            f"Unable to read file '{file_path}': {error}"
        ) from error

    # Existing secret detection.
    for line_number, line in enumerate(content.splitlines(), start=1):
        for rule_id, description, pattern, remediation in SECRET_PATTERNS:
            if pattern.search(line):
                findings.append({
                    "rule_id": rule_id,
                    "description": description,
                    "file": str(file_path),
                    "line": line_number,
                    "remediation": remediation,
                })

    # New AI-agent/MCP security detection.
    findings.extend(scan_mcp_config(content, file_path))
    findings.extend(scan_claude_settings(content, file_path))

    return findings


def scan_directory(root: Path) -> list[dict]:
    """Scan all supported files in a directory."""
    findings = []

    for file_path in root.rglob("*"):
        if file_path.is_file() and is_supported_file(file_path):
            findings.extend(scan_file(file_path))

    return findings


def get_changed_files(root: Path, base_revision: str) -> list[Path]:
    """Get added, copied, modified, renamed and type-changed files from Git."""
    command = [
        "git",
        "-c",
        f"safe.directory={root}",
        "-C",
        str(root),
        "diff",
        "--name-only",
        "-z",
        "--diff-filter=ACMRT",
        base_revision,
        "HEAD",
        "--",
    ]

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            check=True,
        )
    except FileNotFoundError:
        raise RuntimeError("Git is not installed or not available.")
    except subprocess.CalledProcessError as error:
        message = error.stderr.decode(errors="replace").strip()
        raise RuntimeError(f"Git diff failed: {message}")

    changed_paths = []

    for raw_path in result.stdout.split(b"\0"):
        if not raw_path:
            continue

        relative_path = Path(os.fsdecode(raw_path))
        absolute_path = (root / relative_path).resolve()

        if not absolute_path.is_relative_to(root):
            continue

        if absolute_path.is_file() and is_supported_file(relative_path):
            changed_paths.append(absolute_path)

    return changed_paths


def scan_changed_files(root: Path, base_revision: str) -> list[dict]:
    """Scan only files changed between the base revision and HEAD."""
    changed_files = get_changed_files(root, base_revision)
    findings = []

    print(f"PR-Sentinel: Checking {len(changed_files)} changed file(s).")

    for file_path in changed_files:
        findings.extend(scan_file(file_path))

    return findings


def main():
    parser = argparse.ArgumentParser(
        description="PR-Sentinel security scanner"
    )

    parser.add_argument(
        "root",
        nargs="?",
        default=".",
        help="Repository directory (default: current directory)",
    )

    parser.add_argument(
        "--base",
        help="Git base revision. When supplied, only changed files are scanned.",
    )

    args = parser.parse_args()
    root = Path(args.root).resolve()

    if not root.is_dir():
        print(f"Error: Directory not found: {root}")
        sys.exit(2)

    base_revision = (
        args.base or os.environ.get("CHAINGUARD_BASE_REVISION")
    )

    try:
        if base_revision:
            findings = scan_changed_files(root, base_revision)
            scan_mode = "changed files"
        else:
            findings = scan_directory(root)

            if args.root == ".":
                scan_mode = "full repository"
            else:
                scan_mode = f"directory: {root}"

    except RuntimeError as error:
        print(f"PR-Sentinel error: {error}")
        sys.exit(2)

    if findings:
        print(f"\nPR-Sentinel: Security issues detected ({scan_mode})")

        for finding in findings:
            print(
                f"{finding['file']}:{finding['line']} "
                f"[{finding['rule_id']}] {finding['description']}"
            )
            print(f"  Remediation: {finding['remediation']}")

        print(f"\nTotal findings: {len(findings)}")
        sys.exit(1)

    print(
        f"PR-Sentinel: No potential security issues detected ({scan_mode})."
    )
    sys.exit(0)


if __name__ == "__main__":
    main()
