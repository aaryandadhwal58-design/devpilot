"""Local, read-only repository health audit."""
import argparse
import json
import re
from pathlib import Path

RULES = {
    "private-key": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    "github-token": re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"),
    "aws-key-id": re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
}
SKIP = {".git", ".venv", "venv", "node_modules", "__pycache__", "dist", "build"}

def audit(root):
    root = Path(root).resolve()
    if not root.is_dir():
        raise ValueError("Expected a directory")
    names = {p.name.lower() for p in root.iterdir()}
    checks = {name: any(n == name or n.startswith(name + ".") for n in names)
              for name in ("readme", "license", "contributing", "security")}
    findings = []
    skipped = 0
    import os
    for directory, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in SKIP and not (Path(directory)/d).is_symlink())
        for name in sorted(files):
            path = Path(directory)/name
            try:
                if path.is_symlink() or not path.is_file() or path.stat().st_size > 1000000:
                    skipped += 1
                    continue
                data = path.read_bytes()
                if b"\x00" in data:
                    skipped += 1
                    continue
                for number, line in enumerate(data.decode("utf-8").splitlines(), 1):
                    for rule, pattern in RULES.items():
                        if pattern.search(line):
                            findings.append({"path": path.relative_to(root).as_posix(), "line": number, "rule": rule})
            except (OSError, UnicodeError):
                skipped += 1
    return {"checks": checks, "findings": findings, "skipped_files": skipped,
            "dependency_manifests": sorted(n for n in names if n in {"pyproject.toml", "requirements.txt", "package.json", "cargo.toml", "go.mod"})}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", nargs="?", default=".")
    parser.add_argument("--fail-on-findings", action="store_true")
    args = parser.parse_args()
    try:
        result = audit(args.path)
    except ValueError as exc:
        parser.error(str(exc))
    print(json.dumps(result, indent=2))
    return int(args.fail_on_findings and bool(result["findings"]))

if __name__ == "__main__":
    raise SystemExit(main())
