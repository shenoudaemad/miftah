"""corpus.py - build a labelled corpus: secrets we planted, and decoys that only look like secrets.

The point is to have a ground truth. Every planted credential is recorded with
its file and line, so a scan can be scored as recall (how many planted ones were
found) and precision (how many findings were not planted). The decoys are the
things that make a scanner look good on paper and useless in practice: a
documented example key, a placeholder, a UUID, a content hash, a test-mode key.
"""

import os
import random
import shutil
import subprocess
import tempfile

def _values(seed=17):
    """Correct-length credentials, generated so the corpus never drifts from the rules."""
    rng = random.Random(seed)
    upper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    alnum = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
    secret_chars = alnum + "/+="
    hex_chars = "0123456789abcdef"
    b64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-"
    pick = lambda alphabet, count: "".join(rng.choice(alphabet) for _ in range(count))

    aws_id = lambda: "AKIA" + pick(upper + "0123456789", 16)
    aws_secret = lambda: pick(secret_chars, 40)
    github = lambda: "ghp_" + pick(alnum, 36)
    github_fine = lambda: "github_pat_" + pick(alnum, 22) + "_" + pick(alnum, 59)
    slack = lambda prefix: "%s-%s-%s-%s" % (prefix, pick("0123456789", 10),
                                            pick("0123456789", 10), pick(alnum, 24))
    stripe = lambda: "sk_live_" + pick(alnum, 24)
    google = lambda: "AIza" + pick(alnum + "-_", 35)
    sendgrid = lambda: "SG." + pick(alnum + "-_", 22) + "." + pick(alnum + "-_", 43)
    twilio = lambda: "SK" + pick(hex_chars, 32)
    jwt = lambda: "eyJ" + pick(b64, 20) + "." + "eyJ" + pick(b64, 24) + "." + pick(b64, 30)

    return [
        ("aws-access-key-id", 'AWS_KEY = "%s"' % aws_id()),
        ("aws-secret-access-key", 'aws_secret_access_key = "%s"' % aws_secret()),
        ("github-token", 'token = "%s"' % github()),
        ("github-fine-grained-token", 'GH = "%s"' % github_fine()),
        ("slack-token", 'slack = "%s"' % slack("xoxb")),
        ("slack-webhook", 'hook = "https://hooks.slack.com/services/T0%s/B0%s/%s"'
         % (pick(upper + "0123456789", 8), pick(upper + "0123456789", 8), pick(alnum, 24))),
        ("stripe-live-key", 'STRIPE = "%s"' % stripe()),
        ("google-api-key", 'GOOGLE = "%s"' % google()),
        ("sendgrid-key", 'SENDGRID = "%s"' % sendgrid()),
        ("twilio-key", 'TWILIO = "%s"' % twilio()),
        ("private-key-block", "-----BEGIN RSA PRIVATE KEY-----"),
        ("jwt", 'BEARER = "%s"' % jwt()),
        ("basic-auth-in-url", 'DB = "postgres://admin:%s@db.internal:5432/prod"' % pick(alnum, 16)),
        ("generic-secret-assignment", 'client_secret = "%s"' % pick(alnum, 32)),
        ("generic-secret-assignment", 'api_key = "%s"' % pick(alnum, 24)),
        ("aws-access-key-id", 'SECOND_AWS = "%s"' % aws_id()),
        ("github-token", 'DEPLOY_TOKEN = "gho_%s"' % pick(alnum, 36)),
        ("slack-token", 'notify = "%s"' % slack("xoxp")),
        ("stripe-live-key", 'PAYMENTS = "%s"' % stripe()),
        ("google-api-key", 'MAPS = "%s"' % google()),
        ("generic-secret-assignment", 'password = "%s"' % pick(alnum, 18)),
        ("private-key-block", "-----BEGIN OPENSSH PRIVATE KEY-----"),
        ("jwt", 'SESSION = "%s"' % jwt()),
        ("aws-secret-access-key", 'aws_secret_access_key = "%s"' % aws_secret()),
    ]


PLANTED = _values()

DECOYS = [
    'example_key = "AKIAIOSFODNN7EXAMPLE"',          # the key AWS uses in its own docs
    'api_key = "your_api_key_here"',                 # placeholder
    'password = "changeme"',
    'secret = "xxxxxxxxxxxxxxxxxxxx"',
    'request_id = "550e8400-e29b-41d4-a716-446655440000"',   # a uuid
    'commit_sha = "9f2a4b6c8d0e1f3a5b7c9d1e3f5a7b9c0d2e4f6a"',  # a hash
    'stripe_test = "sk_test_51H8mQ2pLx4Tv8Rz1Bn6Ws3Yd"',      # test mode key
    'pattern = "AKIA[0-9A-Z]{16}"',                  # the regex itself
    'docs_url = "https://hooks.slack.com/services/EXAMPLE"',
    'token_type = "bearer"',
]

FILES = {
    "src/settings.py": PLANTED[0:4] + DECOYS[0:3],
    "deploy/.env": PLANTED[4:8] + DECOYS[3:5],
    "src/api/client.js": PLANTED[8:11] + DECOYS[5:7],
    "config/app.yaml": PLANTED[11:14] + DECOYS[7:9],
    "README.md": PLANTED[14:16] + DECOYS[9:10],
    "scripts/backup.sh": PLANTED[16:19],
    "src/legacy/config.py": PLANTED[19:22],
    "tests/fixtures/sample.json": PLANTED[22:24],
}


def build(root=None):
    """Write the corpus and return (root, ground truth list of (path, line, label))."""
    root = root or tempfile.mkdtemp(prefix="miftah-corpus-")
    if os.path.isdir(root):
        shutil.rmtree(root)
    os.makedirs(root)
    truth = []
    rng = random.Random(4)
    for relative, items in FILES.items():
        path = os.path.join(root, relative)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        lines = ["# generated for the miftah verification corpus", ""]
        for item in items:
            if isinstance(item, str):
                label, line = "decoy", item
            else:
                label, line = item
            if rng.random() < 0.5:
                lines.append("import os")
            lines.append(line)
            if label != "decoy":
                truth.append((relative, len(lines), label))
            lines.append("")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
    return root, truth


def build_history(root=None):
    """A repo where a secret is committed and then deleted: only history shows it."""
    root = root or tempfile.mkdtemp(prefix="miftah-history-")
    if os.path.isdir(root):
        shutil.rmtree(root)
    os.makedirs(root)
    run = lambda command: subprocess.run(command, cwd=root, capture_output=True, text=True)

    run(["git", "init", "-q", "-b", "main"])
    run(["git", "config", "user.email", "test@example.com"])
    run(["git", "config", "user.name", "test"])
    with open(os.path.join(root, "app.py"), "w") as fh:
        fh.write("def main():\n    return 1\n")
    run(["git", "add", "."])
    run(["git", "commit", "-qm", "first"])
    # the leak: a key committed, then removed in the next commit
    with open(os.path.join(root, "config.py"), "w") as fh:
        fh.write('AWS_KEY = "AKIA4T7ZQ2M5XJ9PLW3R"\n')
    run(["git", "add", "."])
    run(["git", "commit", "-qm", "add config"])
    os.remove(os.path.join(root, "config.py"))
    run(["git", "add", "-A"])
    run(["git", "commit", "-qm", "remove config"])
    return root, [("config.py", 1, "aws-access-key-id")]


if __name__ == "__main__":
    path, truth = build()
    print(path, len(truth), "planted secrets")
