"""Looks for passwords, keys and tokens in all files that git knows.

python -m checks.secret_scan

A line with the comment "not-a-secret" is skipped. The secret itself is never printed.
"""

import math
import re
import subprocess  # nosec B404
import sys
from collections import Counter
from pathlib import Path

ALLOW = "not-a-secret"
PATTERNS = {
    "private key": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    "AWS key": re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    "GitHub token": re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b"),
    "Google key": re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    "password in a link": re.compile(r"\b[a-z][a-z0-9+.-]*://[^\s/:@]+:[^\s/:@{$<]+@"),
}
ASSIGNMENT = re.compile(r"""(?i)(?:password|passwd|secret|token|api_?key)["']?\s*[:=]\s*["']([^"'\s]{12,})["']""")


def randomness(text):
    """Bits per character. Real keys look random, words and placeholders do not."""
    return -sum(n / len(text) * math.log2(n / len(text)) for n in Counter(text).values())


def scan_text(text):
    findings = []
    for number, line in enumerate(text.splitlines(), 1):
        if ALLOW in line:
            continue
        kinds = [kind for kind, pattern in PATTERNS.items() if pattern.search(line)]
        value = ASSIGNMENT.search(line)
        if not kinds and value and randomness(value[1]) >= 3.5:
            kinds = ["hard-coded secret"]
        findings += [(number, kind) for kind in kinds]
    return findings


def main():
    files = subprocess.run(["git", "ls-files", "-z"], capture_output=True, text=True, check=True).stdout  # nosec
    found = 0
    for name in filter(None, files.split("\0")):
        path = Path(name)
        if path.is_file():
            for number, kind in scan_text(path.read_text(encoding="utf-8", errors="ignore")):
                print("{0}:{1}: {2}".format(name, number, kind))
                found += 1
    print("{0} secrets found".format(found))
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
