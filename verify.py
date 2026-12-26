"""verify.py - score miftah against a ground truth, and against gitleaks on the same corpus.

Four numbers, and none of them is "we agree with ourselves":

1.  recall and precision on a labelled corpus: 24 credentials planted across 8
    files of different kinds, plus 10 decoys that are not secrets (a documented
    example key, placeholders, a UUID, a commit hash, a test-mode key, the regex
    for a key, a doc URL, a token type name).

2.  the same corpus through gitleaks, scored against the same ground truth, so
    the table shows what each tool actually finds.

3.  a secret committed and then deleted: only a history scan can see it. Both
    tools are run on that repo.

4.  the decoys alone: what each tool reports on a directory that contains no
    secrets at all.

    python3 verify.py

gitleaks is downloaded next to this file for the comparison; it is not a
dependency of miftah.
"""

import json
import os
import subprocess
import sys

import corpus
import scan

HERE = os.path.dirname(os.path.abspath(__file__))
GITLEAKS = os.path.join(HERE, "gitleaks")


def run_gitleaks_dir(path):
    report = os.path.join(path, "..", "gitleaks-report.json")
    report = os.path.abspath(report)
    command = [GITLEAKS, "dir", path, "--report-format", "json", "--report-path", report,
               "--no-banner", "--exit-code", "0", "--redact"]
    proc = subprocess.run(command, capture_output=True, text=True, timeout=300)
    if not os.path.exists(report):
        return [], proc.stdout + proc.stderr
    with open(report, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    findings = []
    root = os.path.abspath(path).rstrip("/") + "/"
    for item in data:
        name = item.get("File", "")
        if name.startswith(root):
            name = name[len(root):]
        findings.append({"path": name, "line": int(item.get("StartLine") or 0),
                         "rule": item.get("RuleID", "")})
    return findings, ""


def run_gitleaks_history(path):
    report = os.path.abspath(os.path.join(path, "..", "gitleaks-history.json"))
    command = [GITLEAKS, "git", path, "--report-format", "json", "--report-path", report,
               "--no-banner", "--exit-code", "0", "--redact"]
    proc = subprocess.run(command, capture_output=True, text=True, timeout=300)
    if not os.path.exists(report):
        return [], proc.stdout + proc.stderr
    with open(report, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    return [{"path": item.get("File", ""), "line": int(item.get("StartLine") or 0),
             "rule": item.get("RuleID", "")} for item in data], ""


def score(found, truth):
    truth_set = {(path, line) for path, line, _ in truth}
    found_set = {(item["path"], item["line"]) for item in found}
    true_positives = len(truth_set & found_set)
    false_negatives = len(truth_set - found_set)
    false_positives = len(found_set - truth_set)
    recall = true_positives / float(len(truth_set)) if truth_set else 0.0
    precision = (true_positives / float(len(found_set))) if found_set else 0.0
    return true_positives, false_negatives, false_positives, recall, precision


def main():
    if not os.path.exists(GITLEAKS):
        print("gitleaks binary not found next to verify.py; run the download step first")
        return 2

    print("corpus: 24 planted credentials in 8 files, 10 decoys that are not secrets\n")
    root, truth = corpus.build(os.path.join("/tmp", "miftah-corpus"))

    mine, files = scan.scan_files(root)
    mine = scan.dedupe(mine)
    tp, fn, fp, recall, precision = score(mine, truth)
    print("miftah")
    print("  files scanned %d, findings %d" % (files, len(mine)))
    print("  recall %d/%d (%.0f%%), false positives %d, precision %.0f%%"
          % (tp, len(truth), recall * 100, fp, precision * 100))

    theirs, error = run_gitleaks_dir(root)
    if error:
        print("  gitleaks said: %s" % error.strip()[:200])
    tp2, fn2, fp2, recall2, precision2 = score(theirs, truth)
    print("gitleaks %s" % (subprocess.run([GITLEAKS, "version"], capture_output=True, text=True).stdout.strip()))
    print("  findings %d" % len(theirs))
    print("  recall %d/%d (%.0f%%), false positives %d, precision %.0f%%"
          % (tp2, len(truth), recall2 * 100, fp2, precision2 * 100))

    only_mine = sorted({(f["path"], f["line"]) for f in mine} - {(f["path"], f["line"]) for f in theirs})
    only_theirs = sorted({(f["path"], f["line"]) for f in theirs} - {(f["path"], f["line"]) for f in mine})
    print("\nwhere the two disagree")
    print("  found only by miftah: %s" % (only_mine or "none"))
    print("  found only by gitleaks: %s" % (only_theirs or "none"))

    # ---- history
    history_root, history_truth = corpus.build_history(os.path.join("/tmp", "miftah-history"))
    history_findings, commits = scan.scan_history(history_root)
    history_findings = scan.dedupe(history_findings)
    found_paths = {(f["path"], f["rule"]) for f in history_findings}
    caught = any(path == "config.py" for path, _rule in found_paths)
    theirs_history, _ = run_gitleaks_history(history_root)
    theirs_caught = any(item["path"].endswith("config.py") for item in theirs_history)
    print("\nsecret committed and then deleted (%d commits)" % commits)
    print("  miftah --history found it: %s (%d findings)" % ("yes" if caught else "no", len(history_findings)))
    print("  gitleaks git found it:     %s (%d findings)" % ("yes" if theirs_caught else "no", len(theirs_history)))

    # ---- decoys only
    decoy_root = os.path.join("/tmp", "miftah-decoys")
    os.makedirs(decoy_root, exist_ok=True)
    with open(os.path.join(decoy_root, "notes.md"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(corpus.DECOYS) + "\n")
    decoy_findings, _ = scan.scan_files(decoy_root)
    decoy_gitleaks, _ = run_gitleaks_dir(decoy_root)
    print("\nA file with only decoys and no secrets")
    print("  miftah findings:   %d" % len(decoy_findings))
    print("  gitleaks findings: %d" % len(decoy_gitleaks))

    ok = (recall == 1.0 and fp == 0 and caught and theirs_caught)
    print()
    print("miftah finds every planted secret: %s" % ("yes" if recall == 1.0 else "no"))
    print("miftah reports nothing on the decoys: %s" % ("yes" if fp == 0 and not decoy_findings else "no"))
    print("history scan catches the deleted secret: %s" % ("yes" if caught else "no"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
