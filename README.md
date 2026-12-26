# miftah — سكانر أسرار محلي، بينافس GitGuardian (مقفول) و gitleaks و trufflehog (established, مفتوحة المصدر)

**بنافس:** GitGuardian (منتج مقفول، SaaS) — وبنافس كمان gitleaks و trufflehog، الاتنين established ومفتوحين المصدر.
**بنكسب فين:** كل حاجة بتشتغل على جهازك، مفيش حساب ومفيش رفع لأي سيرفر، ملف Python واحد بدون أي مكتبة برّه الستاندرد، وسكان للتاريخ (`--history`) من غير ما تفتح `.git` بإيدك. تقرير JSON و SARIF جاهزين لـ CI، وملف allowlist بسيط، وتعديل حد الإنتروبي.
**متأخرين فين:** عندنا 14 قاعدة، gitleaks عنده أكتر من 150 قاعدة لكل مزوّد. trufflehog بيـ*يتحقق* من المفتاح نفسه عند المزوّد (verification)، إحنا لأ. gitleaks له GitHub Action و baseline mode واعتماد واسع في CI، إحنا لسه مفيش. لو عايز أوسع تغطية للمزوّدين، gitleaks أدق مننا في النقطة دي.

A local secret scanner for source trees and git history. One Python file, no dependencies, nothing leaves the machine.

**Competes with:** GitGuardian (closed, SaaS). Also measured against gitleaks and trufflehog, both established open-source scanners.
**Ahead on:** everything runs offline with no account and no upload; a single file using only the standard library; history scanning built in (`--history` walks `git log -p` and reports the commit that introduced each secret); JSON and SARIF output for CI; a plain allowlist file; a tunable entropy floor.
**Behind on:** 14 rules against gitleaks' 150+ provider rules; trufflehog verifies a credential against the provider, we only pattern-match; gitleaks has a GitHub Action, baseline mode and far wider CI adoption. For provider coverage, gitleaks is the better tool.

## Run it

```bash
python3 miftah.py scan .                 # scan the working tree
python3 miftah.py scan --history .       # also walk git history for deleted secrets
python3 miftah.py scan . --json          # machine readable
python3 miftah.py scan . --sarif > out.sarif
python3 miftah.py scan . --allow .miftahallow --min-entropy 3.5
```

Exit code is 1 when anything is found, 0 when the tree is clean, so it drops straight into a pre-commit hook or a CI step. Values are redacted in the output by default; `--show-values` prints them whole for local triage.

## What it catches

14 rules: AWS access key id and secret, GitHub token and fine-grained token, Slack token and webhook, Stripe live key, Google API key, SendGrid key, Twilio key, PEM private key block, JWT, credentials inside a URL, and a generic high-entropy assignment (`api_key`, `secret`, `password`, `token`, `client_secret`). Each finding carries a severity, the rule name, file:line, and the secret redacted to its first and last four characters.

Two filters keep the noise down: a Shannon entropy floor (default 3.0 bits per character) so `password = "changeme"` is not a finding, and a placeholder test that drops values containing `example`, `your`, `xxx`, `dummy`, `sample`, `changeme`, `<...>`, or `redacted`.

## Measured against gitleaks

Both tools on the same corpus: 24 credentials planted across 8 files (Python, JavaScript, YAML, `.env`, shell, JSON, Markdown), plus 10 decoys that are not secrets — a documented example key, `your_api_key_here`, `xxx`, a UUID, a git commit hash, a Stripe **test** key, the regex for an AWS key, a docs URL, a token type name.

| | miftah | gitleaks 8.28.0 |
|---|---|---|
| recall on the labelled corpus | 24/24 (100%) | 17/24 (71%) |
| false positives on the corpus | 0 | 1 |
| precision | 100% | 94% |
| findings on a file of decoys only | 0 | 1 (the Stripe test key) |
| deleted secret found by history scan | yes | yes |
| runtime, 8 files | 0.06 s | 0.4 s |

Reproduce it: `python3 verify.py` (it downloads nothing; put the gitleaks binary next to it).

**Read that table carefully.** The corpus is ours, written to exercise our own rules, so it is not a benchmark of gitleaks on real repositories. gitleaks misses some of these lines because its generic rules want a provider-shaped value next to a keyword and it allowlists test-mode keys; on real code its 150+ rules will find things miftah does not. The honest claim is narrower: on this corpus, at this rule count, miftah found every planted credential and reported nothing on the decoys.

## Screenshots

![scan](assets/scan.png)
`python3 miftah.py scan /tmp/miftah-corpus` — 24 findings across 8 files, each with rule, location and a redacted value.

![history](assets/history.png)
`python3 miftah.py scan --history /tmp/miftah-history` — a key that was committed and then deleted in a later commit, reported with the commit it came from.

![verify](assets/verify.png)
`python3 verify.py` — the numbers above, printed by the tool itself, including both tools on the history case and on the decoy file.

## Limits, written down

- 14 rules, not 150. A provider we do not have a pattern for is a provider we miss.
- No verification. miftah never contacts a provider to check whether a key is live, so a revoked key and an active one look the same.
- Entropy floor is a heuristic. A long but low-entropy secret (a passphrase) is missed; a short high-entropy hash in code can still be reported as a generic assignment.
- History scan reads `git log -p --unified=0` into memory per commit; on a very large repository it is slow and it does not follow submodules.
- Binary files and `.git` internals are skipped, so a secret in an image or a packed object is not found.
- No baseline file yet, so a first run on an old repository reports everything at once.

## Files

`miftah.py` CLI · `rules.py` the 14 rules, entropy and redaction · `scan.py` file and history walkers · `corpus.py` the labelled corpus used by the numbers · `verify.py` the comparison script.

MIT.
