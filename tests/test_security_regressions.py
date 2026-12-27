# Copyright © 2026 Devin B. Royal. All Rights Reserved.
import os, sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent / "src"))
from core.qualification_engine import ProjectQualifier, TestRunner

class SecurityRegressions(unittest.TestCase):
    def _proj(self, code):
        d = tempfile.mkdtemp()
        Path(d, "main.py").write_text(code)
        Path(d, "requirements.txt").write_text("flask>=2.0\n")
        Path(d, "README.md").write_text("# x\n")
        Path(d, "LICENSE").write_text("All Rights Reserved\n")
        return d
    def test_g06_fails_on_hardcoded_secret(self):
        # constructed at runtime so this test file itself has no literal secret
        code = "api_" + "key = '" + "A"*16 + "'\n"
        d = self._proj(code)
        r = ProjectQualifier().qualify(d, "x", run_tests=False, output_dir=tempfile.mkdtemp())
        g06 = [g for g in r.gates if g.gate_id == "G06"][0]
        self.assertEqual(g06.status, "FAILED")
    def test_g06_passes_clean(self):
        d = self._proj("def f():\n    return 1\n")
        r = ProjectQualifier().qualify(d, "x", run_tests=False, output_dir=tempfile.mkdtemp())
        g06 = [g for g in r.gates if g.gate_id == "G06"][0]
        self.assertEqual(g06.status, "PASSED")
    def test_safe_name_blocks_traversal(self):
        self.assertNotIn("/", ProjectQualifier._safe_name("../../etc/passwd"))
        self.assertNotIn("..", ProjectQualifier._safe_name("../../etc"))
    def test_custom_command_never_executed(self):
        d = self._proj("def f():\n    return 1\n")
        marker = Path(d) / "pwned"
        TestRunner().run(d, command=f"touch {marker}")
        self.assertFalse(marker.exists())
if __name__ == "__main__":
    unittest.main()
# Copyright © 2026 Devin B. Royal. All Rights Reserved.
