#!/usr/bin/env python3
"""miftah - find credentials that leaked into a repo or its history.

    miftah scan PATH                 scan the files under PATH
    miftah scan PATH --history       scan every commit's added lines instead
    miftah scan PATH --json          machine readable findings
    miftah scan PATH --sarif FILE    write SARIF for a code scanning dashboard
    miftah scan PATH --allow 'tests/*' --min-entropy 3.5

Exit code is 1 when anything was found, so it can gate a commit hook or CI.
Values are printed redacted; `--show-values` prints them in full, which you
should only do on your own machine.

Standard library only.
"""

import argparse
import json
import os
import sys

import rules
import scan

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2}


def print_findings(findings, show_values=False, colour=True):
    def paint(text, code):
        return "\x1b[%sm%s\x1b[0m" % (code, text) if colour else text

    for finding in sorted(findings, key=lambda f: (SEVERITY_ORDER.get(f["severity"], 9),
                                                   f["path"], f["line"])):
        where = "%s:%d" % (finding["path"], finding["line"])
        if finding.get("commit"):
            where += " (%s)" % finding["commit"][:8]
        value = finding["match"] if show_values else finding["redacted"]
        colour_code = "31" if finding["severity"] == "high" else "33"
        print("%s  %-26s %s" % (paint(finding["severity"], colour_code), finding["rule"], where))
        print("    %s" % value)
    print()
    print("%d finding%s" % (len(findings), "" if len(findings) == 1 else "s"))


def sarif(findings, root):
    results = []
    for finding in findings:
        results.append({
            "ruleId": finding["rule"],
            "level": "error" if finding["severity"] == "high" else "warning",
            "message": {"text": "%s found in %s" % (finding["rule"], finding["path"])},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": finding["path"]},
                    "region": {"startLine": finding["line"], "startColumn": finding["column"]},
                }
            }],
            "partialFingerprints": {"miftah/v1": "%s:%s:%d" % (finding["rule"], finding["path"],
                                                               finding["line"])},
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "miftah", "version": "1.0.0",
                                "informationUri": "https://github.com/shenoudaemad/miftah"}},
            "originalUriBaseIds": {"SRCROOT": {"uri": "file://%s/" % os.path.abspath(root)}},
            "results": results,
        }],
    }


def main(argv=None):
    ap = argparse.ArgumentParser(prog="miftah", description="find leaked credentials")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="scan a directory or its git history")
    s.add_argument("path")
    s.add_argument("--history", action="store_true", help="scan every commit instead of the tree")
    s.add_argument("--json", action="store_true")
    s.add_argument("--sarif", metavar="FILE")
    s.add_argument("--allow", action="append", default=[], metavar="GLOB")
    s.add_argument("--min-entropy", type=float, default=3.0)
    s.add_argument("--max-commits", type=int)
    s.add_argument("--show-values", action="store_true")
    s.add_argument("--no-color", action="store_true")
    args = ap.parse_args(argv)

    if not os.path.isdir(args.path):
        print("not a directory: %s" % args.path, file=sys.stderr)
        return 2

    if args.cmd == "scan":
        if args.history:
            findings, count = scan.scan_history(args.path, args.min_entropy, args.allow,
                                                args.max_commits)
            findings = scan.dedupe(findings)
            label = "%d commits" % count
        else:
            findings, count = scan.scan_files(args.path, args.min_entropy, args.allow)
            label = "%d files" % count
        if args.sarif:
            with open(args.sarif, "w", encoding="utf-8") as fh:
                json.dump(sarif(findings, args.path), fh, indent=1)
            print("wrote %s (%d findings)" % (args.sarif, len(findings)))
        if args.json:
            print(json.dumps({"path": args.path, "scanned": count, "scanned_label": label,
                              "findings": findings}, indent=1))
        else:
            print("miftah: %s, %s" % (args.path, label))
            print_findings(findings, args.show_values, not args.no_color and sys.stdout.isatty())
        return 1 if findings else 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
