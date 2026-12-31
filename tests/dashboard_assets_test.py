"""Build-time asset embedding rejects unsafe synthetic input."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "embed-dashboard.py"


class DashboardAssets(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="agentguard-assets-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.dist = self.root / "dist"
        (self.dist / "assets").mkdir(parents=True)
        (self.dist / "index.html").write_text(
            '<html><head><title>Test</title><script type="module" src="/assets/index-aa.js"></script>'
            '<link rel="stylesheet" href="/assets/index-bb.css"></head><body><div id="root"></div></body></html>',
            encoding="utf-8")
        (self.dist / "assets/index-aa.js").write_text("void 0;", encoding="utf-8")
        (self.dist / "assets/index-bb.css").write_text("body {}", encoding="utf-8")

    def embed(self, path=None):
        return subprocess.run([sys.executable, "-I", "-S", "-B", str(SCRIPT),
                               str(path or self.dist), str(self.root / "out.hpp")],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10).returncode

    def test_valid_and_external_reference(self):
        self.assertEqual(self.embed(), 0)
        index = self.dist / "index.html"
        index.write_text('<html><script src="https://example.invalid/x.js"></script></html>', encoding="utf-8")
        self.assertNotEqual(self.embed(), 0)

    def test_symlink_file_and_ancestor(self):
        asset = self.dist / "assets/index-aa.js"
        asset.unlink()
        asset.symlink_to(self.dist / "index.html")
        self.assertNotEqual(self.embed(), 0)
        alias = self.root / "alias"
        alias.symlink_to(self.dist, target_is_directory=True)
        self.assertNotEqual(self.embed(alias), 0)

    def test_unexpected_entries_and_types(self):
        extra = self.dist / "assets/index-cc.js"
        extra.write_text("void 0;", encoding="utf-8")
        self.assertNotEqual(self.embed(), 0)
        extra.unlink()
        (self.dist / "assets/index-bb.css").rename(self.dist / "assets/index-bb.js")
        self.assertNotEqual(self.embed(), 0)


if __name__ == "__main__":
    unittest.main()
