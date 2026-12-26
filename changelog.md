# changelog

## 1.0.0 — 2026-12-26

First release.

- `scan` over a working tree, `--history` over `git log -p`, `--json` and `--sarif` output, `--allow` file, `--min-entropy`, `--show-values`.
- 14 credential rules, Shannon entropy floor, placeholder filter, redaction to first and last four characters.
- Exit code 1 on findings.
- `corpus.py` and `verify.py`: 24 planted credentials across 8 files and 10 decoys, scored against gitleaks 8.28.0 on the same corpus.
