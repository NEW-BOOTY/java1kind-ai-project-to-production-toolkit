# Copyright © Devin B. Royal. All Rights Reserved.
"""
JAVA1KIND™ AI Project-to-Production Toolkit — Test Suite
Product ID: J1K-APT-014
"""

import json
import os
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))
from core.qualification_engine import (
    GateStatus,
    ProjectInventoryBuilder,
    ProjectQualifier,
    SBOMGenerator,
)


class TestProjectInventoryBuilder(unittest.TestCase):

    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()

    def _write(self, path, content):
        full = os.path.join(self.tmpdir, path)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        Path(full).write_text(textwrap.dedent(content))

    def test_counts_source_and_test_files(self):
        self._write("src/app.py", "def main(): pass\n")
        self._write("tests/test_app.py", "def test_main(): pass\n")
        builder = ProjectInventoryBuilder()
        inv = builder.build(self.tmpdir)
        self.assertGreater(inv.source_files, 0)
        self.assertTrue(inv.has_tests)

    def test_detects_readme_and_license(self):
        self._write("README.md", "# Project\n")
        self._write("LICENSE", "MIT License\nPermission is hereby granted\n")
        self._write("app.py", "pass\n")
        builder = ProjectInventoryBuilder()
        inv = builder.build(self.tmpdir)
        self.assertTrue(inv.has_readme)
        self.assertTrue(inv.has_license)
        self.assertEqual(inv.detected_license, "MIT")

    def test_detects_placeholder_todos(self):
        self._write("app.py", textwrap.dedent("""
        def process():
            # TODO: implement this
            raise NotImplementedError
        """))
        builder = ProjectInventoryBuilder()
        inv = builder.build(self.tmpdir)
        self.assertGreater(len(inv.placeholder_findings), 0)

    def test_no_placeholders_in_clean_code(self):
        self._write("app.py", textwrap.dedent("""
        def add(a: int, b: int) -> int:
            return a + b
        def multiply(a: int, b: int) -> int:
            return a * b
        """))
        builder = ProjectInventoryBuilder()
        inv = builder.build(self.tmpdir)
        self.assertEqual(len(inv.placeholder_findings), 0)

    def test_parses_requirements_txt(self):
        self._write("requirements.txt", "flask>=3.0\nrequests>=2.31\nsqlalchemy>=2.0\n")
        self._write("app.py", "pass\n")
        builder = ProjectInventoryBuilder()
        inv = builder.build(self.tmpdir)
        self.assertEqual(len(inv.dependencies), 3)
        dep_names = [d.name for d in inv.dependencies]
        self.assertIn("flask", dep_names)

    def test_ignores_node_modules(self):
        self._write("node_modules/lodash/index.js", "// ignored\n")
        self._write("app.py", "pass\n")
        builder = ProjectInventoryBuilder()
        inv = builder.build(self.tmpdir)
        # node_modules should not count toward source files
        self.assertEqual(inv.source_files, 1)


class TestSBOMGenerator(unittest.TestCase):

    def test_generates_cyclonedx_sbom(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(os.path.join(tmp, "requirements.txt")).write_text("flask>=3.0\nrequests>=2.31\n")
            Path(os.path.join(tmp, "app.py")).write_text("pass\n")
            builder = ProjectInventoryBuilder()
            inv = builder.build(tmp)
            gen = SBOMGenerator()
            sbom = gen.generate(inv, "TestApp", "1.0.0")
            self.assertEqual(sbom["bomFormat"], "CycloneDX")
            self.assertIn("components", sbom)
            self.assertEqual(sbom["metadata"]["component"]["name"], "TestApp")

    def test_sbom_includes_all_dependencies(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(os.path.join(tmp, "requirements.txt")).write_text("flask>=3.0\nrequests>=2.31\nsqlalchemy>=2.0\n")
            Path(os.path.join(tmp, "app.py")).write_text("pass\n")
            builder = ProjectInventoryBuilder()
            inv = builder.build(tmp)
            gen = SBOMGenerator()
            sbom = gen.generate(inv, "TestApp")
            self.assertEqual(len(sbom["components"]), 3)


class TestProjectQualifier(unittest.TestCase):

    def _make_qualified_project(self, tmpdir):
        """Create a minimal project that should pass qualification."""
        Path(os.path.join(tmpdir, "app.py")).write_text(textwrap.dedent("""
        def add(a: int, b: int) -> int:
            return a + b
        """))
        Path(os.path.join(tmpdir, "requirements.txt")).write_text("flask>=3.0\n")
        Path(os.path.join(tmpdir, "README.md")).write_text("# Test App\n")
        Path(os.path.join(tmpdir, "LICENSE")).write_text("MIT License\nPermission is hereby granted\n")
        Path(os.path.join(tmpdir, "tests")).mkdir(exist_ok=True)
        Path(os.path.join(tmpdir, "tests", "test_app.py")).write_text(textwrap.dedent("""
        import sys
        import os
        sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        from app import add
        def test_add():
            assert add(1, 2) == 3
        def test_add_negatives():
            assert add(-1, -1) == -2
        """))

    def test_qualifies_complete_project(self):
        with tempfile.TemporaryDirectory() as proj_dir:
            with tempfile.TemporaryDirectory() as out_dir:
                self._make_qualified_project(proj_dir)
                qualifier = ProjectQualifier()
                report = qualifier.qualify(
                    proj_dir, project_name="TestApp", version="1.0.0",
                    run_tests=True, generate_sbom=True,
                    generate_package=False, output_dir=out_dir,
                )
                self.assertIsNotNone(report)
                self.assertIn(report.disposition, [
                    "COMMERCIAL_RELEASE_READY",
                    "CUSTOMER_EVALUATION_READY",
                    "INCOMPLETE_NOT_FOR_SALE",
                ])
                # README and LICENSE should pass
                g_readme = next(g for g in report.gates if g.gate_id == "G16")
                self.assertEqual(g_readme.status, GateStatus.PASSED.value)
                g_license = next(g for g in report.gates if g.gate_id == "G08")
                self.assertEqual(g_license.status, GateStatus.PASSED.value)

    def test_incomplete_project_gets_incomplete_disposition(self):
        with tempfile.TemporaryDirectory() as proj_dir:
            with tempfile.TemporaryDirectory() as out_dir:
                # Minimal project — no README, no LICENSE, no tests
                Path(os.path.join(proj_dir, "app.py")).write_text(
                    "# TODO: implement\nraise NotImplementedError\n"
                )
                qualifier = ProjectQualifier()
                report = qualifier.qualify(
                    proj_dir, run_tests=False, generate_package=False, output_dir=out_dir
                )
                # Should NOT be classified as commercial ready
                self.assertNotEqual(report.disposition, "COMMERCIAL_RELEASE_READY")

    def test_saves_qualification_report_json(self):
        with tempfile.TemporaryDirectory() as proj_dir:
            with tempfile.TemporaryDirectory() as out_dir:
                Path(os.path.join(proj_dir, "app.py")).write_text("pass\n")
                qualifier = ProjectQualifier()
                report = qualifier.qualify(
                    proj_dir, project_name="TestProject", run_tests=False,
                    generate_package=False, output_dir=out_dir
                )
                report_files = list(Path(out_dir).glob("*qualification-report.json"))
                self.assertGreater(len(report_files), 0)
                data = json.loads(report_files[0].read_text())
                self.assertEqual(data["product_id"], "J1K-APT-014")
                self.assertIn("disposition", data)

    def test_all_gates_have_status(self):
        with tempfile.TemporaryDirectory() as proj_dir:
            with tempfile.TemporaryDirectory() as out_dir:
                Path(os.path.join(proj_dir, "app.py")).write_text("x = 1\n")
                qualifier = ProjectQualifier()
                report = qualifier.qualify(
                    proj_dir, run_tests=False, generate_package=False, output_dir=out_dir
                )
                valid_statuses = {s.value for s in GateStatus}
                for gate in report.gates:
                    self.assertIn(gate.status, valid_statuses, f"Gate {gate.gate_id} has invalid status: {gate.status}")


if __name__ == "__main__":
    unittest.main(verbosity=2)

# Copyright © Devin B. Royal. All Rights Reserved.
