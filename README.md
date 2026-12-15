# DevPilot

A lightweight, offline-first repository health auditor for Python 3.10+.

DevPilot helps maintainers identify missing project documentation and potential exposed credentials without uploading source code or printing secret values.

## Quick start

```sh
git clone https://github.com/aaryandadhwal58-design/devpilot.git
cd devpilot
python -m pip install .
devpilot .
```

No third-party runtime dependencies. You can also run `python devpilot.py .` without installing.

## Features

- Checks README, license, contribution and security documentation.
- Flags common GitHub token, AWS key ID and private-key patterns.
- Reports relative paths and line numbers, not matched credentials.
- Discovers common root-level dependency manifests.
- Outputs JSON suitable for automation.

```sh
devpilot /path/to/project --fail-on-findings
python -m unittest discover -s tests -v
```

The optional flag exits with status 1 when potential secrets are found.

## HTML reports and exclusions

```sh
devpilot . --format html --exclude 'tests/*' > /tmp/devpilot-report.html
```

Open the report in a browser. Repeat `--exclude` for additional relative path globs. Write reports outside the scanned directory.

## Limitations

This is an early-stage heuristic scanner, not a vulnerability database or a comprehensive security audit. False positives and false negatives are possible. Binary, non-UTF-8 and large files (over 1 MB) are skipped, as are common build directories and symlinks. Git history is not scanned. Dependency manifests are identified, not analyzed for vulnerabilities.

## Contribute

See [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md) and [ROADMAP.md](ROADMAP.md).

## License

MIT — see LICENSE.
