"""Local, read-only repository health audit."""
import argparse
import json
import fnmatch
import html
import re
from pathlib import Path

RULES = {
    "private-key": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    "github-token": re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"),
    "aws-key-id": re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
}
SKIP = {".git", ".venv", "venv", "node_modules", "__pycache__", "dist", "build"}

def audit(root, exclude=()):
    root = Path(root).resolve()
    if not root.is_dir():
        raise ValueError("Expected a directory")
    names = {p.name.lower() for p in root.iterdir()}
    checks = {name: any(n == name or n.startswith(name + ".") for n in names)
              for name in ("readme", "license", "contributing", "security")}
    def excluded(path):
        relative = path.relative_to(root).as_posix()
        return any(fnmatch.fnmatchcase(relative, pattern) for pattern in exclude)
    findings = []
    skipped = 0
    import os
    for directory, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in SKIP and not (Path(directory)/d).is_symlink() and not excluded(Path(directory)/d))
        for name in sorted(files):
            path = Path(directory)/name
            try:
                if excluded(path) or path.is_symlink() or not path.is_file() or path.stat().st_size > 1000000:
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

def render_html(result):
    escape = lambda value: html.escape(str(value), quote=True)
    checks = "".join(f"<li>{escape(name)}: {'Present' if present else 'Missing'}</li>"
                     for name, present in result["checks"].items())
    rows = "".join(f"<tr><td>{escape(f['path'])}</td><td>{escape(f['line'])}</td><td>{escape(f['rule'])}</td></tr>"
                   for f in result["findings"])
    manifests = ", ".join(escape(n) for n in result["dependency_manifests"]) or "None"
    return ("<!doctype html><html lang='en'><meta charset='utf-8'><title>DevPilot audit</title>"
            "<style>body{font:16px system-ui;max-width:900px;margin:40px auto;padding:16px}td,th{padding:10px;border-bottom:1px solid #aaa}table{width:100%;text-align:left}</style>"
            f"<h1>DevPilot audit</h1><p>{len(result['findings'])} potential findings; {result['skipped_files']} skipped files.</p>"
            f"<h2>Repository health</h2><ul>{checks}</ul><p>Manifests: {manifests}</p>"
            f"<h2>Potential secrets</h2><table><thead><tr><th>Path</th><th>Line</th><th>Rule</th></tr></thead><tbody>{rows}</tbody></table>"
            "<p>Heuristic results are not proof of security.</p></html>")

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", nargs="?", default=".")
    parser.add_argument("--fail-on-findings", action="store_true")
    parser.add_argument("--exclude", action="append", default=[], help="Exclude relative path glob; repeatable")
    parser.add_argument("--format", choices=["json", "html"], default="json")
    args = parser.parse_args()
    try:
        result = audit(args.path, args.exclude)
    except ValueError as exc:
        parser.error(str(exc))
    print(render_html(result) if args.format == "html" else json.dumps(result, indent=2))
    return int(args.fail_on_findings and bool(result["findings"]))

if __name__ == "__main__":
    raise SystemExit(main())
