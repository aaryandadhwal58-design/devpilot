import tempfile
import unittest
from pathlib import Path
from devpilot import audit, render_html

class AuditTests(unittest.TestCase):
    def test_health_and_redaction(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "README.md").write_text("hello")
            token = "ghp_" + "a" * 36
            (root / "config.txt").write_text(token)
            result = audit(root)
            self.assertTrue(result["checks"]["readme"])
            self.assertEqual(result["findings"], [{"path": "config.txt", "line": 1, "rule": "github-token"}])
            self.assertNotIn(token, str(result))

    def test_skip_git(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / ".git").mkdir()
            (root / ".git" / "config").write_text("ghp_" + "a" * 36)
            self.assertEqual(audit(root)["findings"], [])

    def test_exclusions_and_html(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "ignore.txt").write_text("ghp_" + "a" * 36)
            self.assertEqual(audit(root, ["*.txt"])["findings"], [])
        report = render_html({"checks": {}, "findings": [{"path": "<script>", "line": 1, "rule": "test"}], "skipped_files": 0, "dependency_manifests": []})
        self.assertIn("&lt;script&gt;", report)
        self.assertNotIn("<script>", report)

    def test_invalid_path(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(ValueError):
                audit(Path(directory) / "missing")

if __name__ == "__main__":
    unittest.main()
