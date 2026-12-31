
import re
import sys
from pathlib import Path

# Initial rules for detecting potential hardcoded secrets.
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


def scan_file(file_path: Path) -> list[dict]:
    """Scan one text file for potential hardcoded secrets."""
    findings = []

    try:
        content = file_path.read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return findings

    for line_number, line in enumerate(content.splitlines(), start=1):
        for rule_id, description, pattern, remediation in SECRET_PATTERNS:
            if pattern.search(line):
                findings.append(
    {
        "rule_id": rule_id,
        "description": description,
        "file": str(file_path),
        "line": line_number,
        "remediation": remediation,
    }
)

    return findings


def scan_directory(root: Path) -> list[dict]:
    """Scan supported source files while skipping generated directories."""
    findings = []
    ignored_dirs = {
        ".git",
        ".venv",
        "venv",
        "__pycache__",
        "node_modules",
        ".idea",
    }
    supported_extensions = {
        ".py", ".js", ".jsx", ".ts", ".tsx",
        ".json", ".yaml", ".yml", ".toml",
        ".env", ".txt", ".sh",
    }

    for file_path in root.rglob("*"):
        if not file_path.is_file():
            continue

        if any(part in ignored_dirs for part in file_path.parts):
            continue

        if file_path.suffix.lower() not in supported_extensions:
            continue

        findings.extend(scan_file(file_path))

    return findings


def main():
    root = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(".")
    findings = scan_directory(root)

    if findings:
        print("PR-Sentinel: Potential security issues detected")

        for finding in findings:
            print(
                f"{finding['file']}:{finding['line']} "
                f"[{finding['rule_id']}] {finding['description']}"
            )
            print(f"   Remediation: {finding['remediation']}")
            
        print(f"\nTotal findings: {len(findings)}")
        sys.exit(1)

    print("PR-Sentinel: No potential hardcoded secrets detected.")
    sys.exit(0)


if __name__ == "__main__":
    main()
