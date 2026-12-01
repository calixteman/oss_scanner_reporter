# oss_scanner_reporter

`file_bmo_bug.py` files OSS Scanner findings as bugs on
[Bugzilla](https://bugzilla.mozilla.org), one bug per finding, and keeps them in sync with
the GitHub issues and pull requests about them.

It needs Python 3.10 or later and nothing outside the standard library.

## Input

A finding is a directory named after its id (`ANT-2026-0NQAZHXL`) holding:

- `REPORT.md`, the report; its header gives the id, severity and title.
- `repro` and `repro.d/`, the reproducer; they are attached as `<id>-reproducer.zip`.
- `patches/`, which is never attached.

`--id` files one finding, found recursively under `--root`. `--all` files every direct
subdirectory of `--root` that is named after a finding id, so a scan archive with
`low/`, `medium/`, `bugs-not-security/` and `already-public-upstream/` takes one run per
directory.

## Credentials

- Bugzilla: a file with an
  [API key](https://bugzilla.mozilla.org/userprefs.cgi?tab=apikey), `--token-file`
  (default `~/.bz`).
- GitHub: a file with a token, `--github-token-file`. The search works without one, but
  at 10 instead of 30 requests a minute, and `--link-github` needs one. For repositories
  of an organization that enforces SAML SSO, the token must be authorized for it.

Process substitution keeps tokens off the disk, e.g. `--token-file <(pass show bugzilla)`.

## Repositories

`--github-repo` selects the settings of a known repository; options given explicitly
override them. An unknown repository needs `--product` and `--component`.

| Repository | Product :: Component | Meta bug | Security group | Triage | PDFs |
|---|---|---|---|---|---|
| `mozilla/pdf.js` (default) | Firefox :: PDF Viewer | 2085716 | product default | no | yes |
| `mozilla/neqo` | Core :: Networking | 2099551 | `network-core-security` | yes | no |
| `mozilla/nss-rs` | NSS :: Libraries | 2093917 | `network-core-security` | yes | no |
| `mozilla/happy-eyeballs` | Core :: Networking: HTTP | 2099549 | `network-core-security` | yes | no |
Without `--github-repo`, the `mozilla/pdf.js` settings apply but GitHub is not queried.
New repositories are added to `GITHUB_REPOS` in `file_bmo_bug.py`.

## What gets filed

- Summary `[<id>] <title>`; the description is the report without "Suggested fix",
  "Running the reproducer" and sentences about attached patches, with the paths of the
  scanner's container rewritten.
- With `--security`, the bug is in the security group and blocks the meta bug.
  `--keyword` adds keywords, e.g. `--keyword sec-other` for findings that are not
  vulnerabilities but are kept confidential.
- See Also: the GitHub issues and PRs whose description contains the finding id, and the
  PR or issue a report names after "Already public upstream." ("Related upstream" ones
  are not about the finding and are not added).
- Triage: with See Also issues or PRs, `[necko-triaged]` in the whiteboard and P3/S3.
- Attachments: the reproducer, and for pdf.js the PDFs it generates (see below).
- Resolution (`--close`, on by default): RESOLVED FIXED if a See Also PR is merged,
  RESOLVED WONTFIX if all See Also issues and PRs are closed, with a comment saying why.
- `--link-github` appends `Bugzilla: <bug URL>` to the descriptions of the GitHub issues
  and PRs that contain the finding id, or posts it as a comment where the token may not
  edit the description. Comments notify the issue's or PR's subscribers.

## Reruns

A finding whose `[<id>]` is in a bug summary already is not filed again. Instead, the bug
gets what it lacks: the meta bug, keywords, See Also URLs, attachments by file name, the
triage tag (priority and severity only while unset), the resolution (only while the bug
is open) and the GitHub description lines or comments. Nothing it has is changed or removed, so a run
can be repeated after an interruption or when upstream state changes.

## Examples

Preview, without filing (no Bugzilla key needed, so it does not know which findings are
filed already):

```sh
python3 -I file_bmo_bug.py --all --root findings/low --github-repo mozilla/neqo \
    --github-token-file <(...) --security --link-github --dry-run
```

File the security findings of a scan, then the confidential non-security ones:

```sh
for d in low medium already-public-upstream; do
    python3 -u -I file_bmo_bug.py --all --root findings/$d --github-repo mozilla/neqo \
        --github-token-file <(...) --token-file <(...) --security --link-github
done 2>&1 | tee file.log

python3 -u -I file_bmo_bug.py --all --root findings/bugs-not-security \
    --github-repo mozilla/neqo --github-token-file <(...) --token-file <(...) \
    --security --keyword sec-other --link-github 2>&1 | tee file.log
```

`-u` makes the log show progress while piped. A run reports failed findings, carries on
with the next and exits non-zero at the end.

## Reproducers and PDFs

With `--pdf` (the default only for pdf.js), the reproducer is run to collect the PDFs it
writes, in a child process that blocks every external program except `openssl` and the
Python scripts in `repro.d/`. That sandbox is Python-level only: reproducers are
untrusted code, so run the tool in a throwaway VM when generating PDFs. Bugs that exist
already get no new PDFs.

## Tests

```sh
python3 -m unittest test_file_bmo_bug
```
