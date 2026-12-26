"""rules.py - what miftah looks for.

Two kinds of rule:

    pattern rules   a regex for a credential format that is recognisable on its
                    own: an AWS key id, a GitHub token, a private key block
    assignment rules  a regex for `name = value` where the value only matters if
                    it looks random, so the value is checked for entropy before
                    it counts

Every rule names what it found and how sure it is. Nothing here talks to the
network, and nothing decides whether a key is still live.
"""

import math
import re

# values that look like a secret but are documentation, examples or placeholders
PLACEHOLDERS = {
    "example", "examples", "changeme", "change-me", "your_key", "your-key",
    "your_api_key", "placeholder", "dummy", "redacted", "xxx", "xxxx",
    "todo", "fixme", "sample", "test", "testing", "fake", "not-a-real-key",
    "abcdefghijklmnop", "0123456789", "password", "secret", "none", "null",
}

RULE = [
    # name, severity, regex, group holding the value, needs entropy check
    ("aws-access-key-id", "high", r"\b(AKIA[0-9A-Z]{16})\b", 1, False),
    ("aws-secret-access-key", "high",
     r"(?i)aws_?secret_?access_?key\s*[:=]\s*['\"]?([A-Za-z0-9/+=]{40})['\"]?", 1, True),
    ("github-token", "high", r"\b(gh[pousr]_[A-Za-z0-9]{36,255})\b", 1, False),
    ("github-fine-grained-token", "high", r"\b(github_pat_[A-Za-z0-9_]{60,})\b", 1, False),
    ("slack-token", "high", r"\b(xox[baprs]-[A-Za-z0-9-]{10,250})\b", 1, False),
    ("slack-webhook", "medium",
     r"(https://hooks\.slack\.com/services/T[A-Za-z0-9_]+/B[A-Za-z0-9_]+/[A-Za-z0-9_]+)", 1, False),
    ("stripe-live-key", "high", r"\b(sk_live_[0-9a-zA-Z]{24,99})\b", 1, False),
    ("google-api-key", "medium", r"\b(AIza[0-9A-Za-z\-_]{35})\b", 1, False),
    ("sendgrid-key", "high", r"\b(SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})\b", 1, False),
    ("twilio-key", "high", r"\b(SK[0-9a-fA-F]{32})\b", 1, False),
    ("private-key-block", "high",
     r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----)", 1, False),
    ("jwt", "medium",
     r"\b(eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})\b", 1, False),
    ("basic-auth-in-url", "high", r"\b[a-z][a-z0-9+.-]*://[^\s:/@]+:([^\s:/@]{6,})@", 1, False),
    ("generic-secret-assignment", "medium",
     r"(?i)\b(?:api[_-]?key|apikey|secret[_-]?key|access[_-]?token|auth[_-]?token|"
     r"client[_-]?secret|password|passwd|pwd)\b\s*[:=]\s*['\"]([A-Za-z0-9_\-./+=]{16,128})['\"]",
     1, True),
]

COMPILED = [(name, severity, re.compile(pattern), group, entropy)
            for name, severity, pattern, group, entropy in RULE]

SKIP_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf", ".zip", ".gz",
    ".tar", ".woff", ".woff2", ".ttf", ".eot", ".so", ".dylib", ".dll", ".exe",
    ".pyc", ".class", ".jar", ".mp4", ".mp3", ".wav", ".lock",
}

SKIP_FILES = {"package-lock.json", "yarn.lock", "poetry.lock", "Cargo.lock", "go.sum"}

MAX_BYTES = 2 * 1024 * 1024


def entropy(text):
    """Shannon entropy in bits per character. Random-looking keys score high."""
    if not text:
        return 0.0
    counts = {}
    for char in text:
        counts[char] = counts.get(char, 0) + 1
    total = float(len(text))
    return -sum((count / total) * math.log(count / total, 2) for count in counts.values())


def looks_like_placeholder(value):
    lowered = value.lower()
    if lowered in PLACEHOLDERS:
        return True
    if any(word in lowered for word in ("example", "placeholder", "changeme", "your_", "xxxx")):
        return True
    if len(set(lowered)) <= 3:            # aaaa, 1111
        return True
    return False


def scan_text(text, path, min_entropy=3.0, allow=()):
    """Find every candidate in one file's text. Returns a list of findings."""
    findings = []
    lines = text.splitlines()
    for number, line in enumerate(lines, 1):
        if len(line) > 4000:
            continue
        for name, severity, pattern, group, needs_entropy in COMPILED:
            for match in pattern.finditer(line):
                value = match.group(group)
                if value is None:
                    continue
                if looks_like_placeholder(value):
                    continue
                if needs_entropy and entropy(value) < min_entropy:
                    continue
                if any(_allowed(path, item) for item in allow):
                    continue
                findings.append({
                    "rule": name,
                    "severity": severity,
                    "path": path,
                    "line": number,
                    "match": value,
                    "redacted": redact(value),
                    "column": match.start(group) + 1,
                    "entropy": round(entropy(value), 2),
                })
    return findings


def _allowed(path, pattern):
    import fnmatch
    return fnmatch.fnmatch(path, pattern)


def redact(value, keep=4):
    """Show enough to recognise it, not enough to use it."""
    if len(value) <= keep * 2:
        return value[0] + "*" * (len(value) - 1)
    return value[:keep] + "*" * (len(value) - keep * 2) + value[-keep:]
