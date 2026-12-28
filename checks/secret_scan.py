"""Looks for passwords, keys and tokens in all files that git knows.

python -m checks.secret_scan
python -m checks.secret_scan --history    (also everything that was ever committed)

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
    "GitLab token": re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}"),
    "npm token": re.compile(r"\bnpm_[A-Za-z0-9]{36}\b"),
    "Google key": re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    "Slack token": re.compile(r"\bxox[abeoprs]-[A-Za-z0-9-]{20,}"),
    "Stripe key": re.compile(r"\b[rs]k_live_[A-Za-z0-9]{20,}"),
    "AI service key": re.compile(r"\bsk-(?:ant|proj)-[A-Za-z0-9_-]{20,}"),
    "PyPI token": re.compile(r"\bpypi-[A-Za-z0-9_-]{50,}"),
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


def scan_history(log):
    """Secrets in lines that any commit added. A secret that was deleted later is still in the history."""
    findings, commit, name = [], "", ""
    for line in log.splitlines():
        if line.startswith("commit "):
            commit = line[7:15]
        elif line.startswith("+"):
            if line.startswith("+++ b/"):
                name = line[6:]
            findings += [(commit, name, kind) for _, kind in scan_text(line[1:])]
    return list(dict.fromkeys(findings))


def git(*args):
    return subprocess.run(["git", *args], capture_output=True, encoding="utf-8", errors="ignore", check=True).stdout  # nosec


def main():
    found = 0
    if "--history" in sys.argv[1:]:
        for commit, name, kind in scan_history(git("log", "--all", "-p", "-m", "--no-color", "--format=commit %H")):
            print("commit {0}, {1}: {2}".format(commit, name, kind))
            found += 1
    for name in filter(None, git("ls-files", "-z").split("\0")):
        path = Path(name)
        if path.is_file():
            for number, kind in scan_text(path.read_text(encoding="utf-8", errors="ignore")):
                print("{0}:{1}: {2}".format(name, number, kind))
                found += 1
    print("{0} secrets found".format(found))
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
