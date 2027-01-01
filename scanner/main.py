
import argparse
import os
import re
import subprocess
import sys
from pathlib import Path

# Initial deterministic security rules.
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


def is_supported_file(file_path: Path) -> bool:
    """Check whether a file should be scanned."""
    filename = file_path.name.lower()

    # Support .env, .env.local, .env.production, etc.
    is_env_file = filename == ".env" or filename.startswith(".env.")

    # Support regular file extensions and environment files.
    if not is_env_file and file_path.suffix.lower() not in SUPPORTED_EXTENSIONS:
        return False

    # Skip dependency and generated directories.
    if any(part.lower() in IGNORED_DIRS for part in file_path.parts):
        return False

    return True



class ScanError(RuntimeError):
    """Raised when a file cannot be scanned reliably."""


def scan_file(file_path: Path) -> list[dict]:
    """Scan one text file for potential hardcoded secrets."""
    findings = []

    try:
        content = file_path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as error:
        raise ScanError(
            f"Unable to read file '{file_path}': {error}"
        ) from error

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

        # Do not allow paths outside the repository.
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
            scan_mode = "full repository"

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

    print(f"PR-Sentinel: No potential hardcoded secrets detected ({scan_mode}).")
    sys.exit(0)


if __name__ == "__main__":
    main()
