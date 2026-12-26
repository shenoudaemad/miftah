"""scan.py - walk a working tree, or a git history, and report what looks secret.

Two modes:

    files    walk the directory, skip binaries, lock files and anything huge
    history  ask git for every commit's diff and scan the added lines, so a
             secret that was committed and then deleted is still found, with
             the commit it came from

Nothing is written and nothing leaves the machine.
"""

import os
import subprocess

import rules


def iter_files(root):
    """Every text file worth scanning under root."""
    for base, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in (".git", "node_modules", "__pycache__",
                                                      ".venv", "venv", "dist", "build"))
        for name in sorted(files):
            path = os.path.join(base, name)
            extension = os.path.splitext(name)[1].lower()
            if extension in rules.SKIP_EXTENSIONS or name in rules.SKIP_FILES:
                continue
            try:
                if os.path.getsize(path) > rules.MAX_BYTES:
                    continue
            except OSError:
                continue
            yield path


def scan_files(root, min_entropy=3.0, allow=()):
    findings = []
    scanned = 0
    for path in iter_files(root):
        try:
            with open(path, "r", encoding="utf-8", errors="strict") as fh:
                text = fh.read()
        except (OSError, UnicodeDecodeError):
            continue
        scanned += 1
        relative = os.path.relpath(path, root)
        findings.extend(rules.scan_text(text, relative, min_entropy, allow))
    return findings, scanned


def scan_history(root, min_entropy=3.0, allow=(), max_commits=None):
    """Scan the added lines of every commit, so deleted secrets are still caught."""
    command = ["git", "-C", root, "log", "--all", "-p", "--no-color",
               "--no-ext-diff", "--unified=0", "--format=commit %H %ad %s", "--date=short"]
    if max_commits:
        command.insert(4, "-n%d" % max_commits)
    try:
        output = subprocess.run(command, capture_output=True, text=True, timeout=600).stdout
    except (OSError, subprocess.SubprocessError):
        return [], 0

    findings = []
    commit = None
    path = None
    line_number = 0
    commits = set()
    for raw in output.splitlines():
        if raw.startswith("commit "):
            parts = raw.split(None, 3)
            commit = parts[1] if len(parts) > 1 else None
            if commit:
                commits.add(commit)
            continue
        if raw.startswith("+++ b/"):
            path = raw[6:]
            continue
        if raw.startswith("@@"):
            # @@ -a,b +c,d @@
            try:
                plus = raw.split("+", 1)[1].split(" ", 1)[0]
                line_number = int(plus.split(",")[0])
            except (IndexError, ValueError):
                line_number = 0
            continue
        if raw.startswith("+") and not raw.startswith("+++"):
            text = raw[1:]
            for finding in rules.scan_text(text, path or "?", min_entropy, allow):
                finding["line"] = line_number
                finding["commit"] = commit
                findings.append(finding)
            line_number += 1
        elif not raw.startswith("-"):
            line_number += 1
    return findings, len(commits)


def dedupe(findings):
    """The same secret found twice (same rule, same value, same place) counts once."""
    seen = set()
    out = []
    for finding in findings:
        key = (finding["rule"], finding["match"], finding.get("path"), finding.get("commit"))
        if key in seen:
            continue
        seen.add(key)
        out.append(finding)
    return out
