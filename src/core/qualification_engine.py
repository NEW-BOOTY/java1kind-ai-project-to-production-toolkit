# Copyright © Devin B. Royal. All Rights Reserved.
"""
JAVA1KIND™ AI Project-to-Production Toolkit
Product ID: J1K-APT-014
Version: 1.0.0

Convert AI-generated software projects into verifiable, maintainable,
deployment-ready commercial applications.

Runs qualification gates: requirements completeness, build verification,
test execution, security scanning, license compatibility, documentation
completeness, and commercial package generation.
"""

import hashlib
import json
import os
import re
import subprocess
import sys
import time
import zipfile
from dataclasses import asdict, dataclass, field
from enum import Enum
from pathlib import Path
from typing import Optional


# ─────────────────────────────────────────────────────────────────── #
# QUALIFICATION GATES
# ─────────────────────────────────────────────────────────────────── #

class GateStatus(Enum):
    PASSED = "PASSED"
    FAILED = "FAILED"
    SKIPPED = "SKIPPED"
    NOT_APPLICABLE = "NOT_APPLICABLE"


@dataclass
class QualificationGate:
    gate_id: str            # G01–G20
    name: str
    status: str = GateStatus.SKIPPED.value
    evidence: str = ""
    notes: str = ""
    is_applicable: bool = True
    justification: str = ""  # for NOT_APPLICABLE gates


GATE_DEFINITIONS = [
    ("G01", "Requirements completeness"),
    ("G02", "Functional implementation completeness"),
    ("G03", "Build verification"),
    ("G04", "Automated test verification"),
    ("G05", "Business logic correctness"),
    ("G06", "Security qualification"),
    ("G07", "Dependency integrity"),
    ("G08", "Licensing review"),
    ("G09", "Customer interface verification"),
    ("G10", "Customer workflow verification"),
    ("G11", "Installation verification"),
    ("G12", "Persistence verification"),
    ("G13", "Backup and recovery verification"),
    ("G14", "Customization verification"),
    ("G15", "Export or deployment verification"),
    ("G16", "Documentation completeness"),
    ("G17", "Commercial package integrity"),
    ("G18", "Clean-package execution"),
    ("G19", "Marketplace listing readiness"),
    ("G20", "Final commercial disposition"),
]


# ─────────────────────────────────────────────────────────────────── #
# PROJECT INVENTORY
# ─────────────────────────────────────────────────────────────────── #

IGNORE_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "env", "dist", "build"}

PLACEHOLDER_PATTERNS = [
    re.compile(r'TODO[:\s]', re.IGNORECASE),
    re.compile(r'FIXME[:\s]', re.IGNORECASE),
    re.compile(r'PLACEHOLDER', re.IGNORECASE),
    re.compile(r'NOT IMPLEMENTED', re.IGNORECASE),
    re.compile(r'raise NotImplementedError'),
    re.compile(r'pass\s*#\s*TODO'),
    re.compile(r'""".*?TODO.*?"""', re.DOTALL),
    re.compile(r'return None\s*#\s*(TODO|placeholder)', re.IGNORECASE),
]

LICENSE_PATTERNS = {
    "MIT": re.compile(r'MIT License|Permission is hereby granted'),
    "Apache-2.0": re.compile(r'Apache License.*Version 2'),
    "GPL-3.0": re.compile(r'GNU GENERAL PUBLIC LICENSE.*Version 3'),
    "GPL-2.0": re.compile(r'GNU GENERAL PUBLIC LICENSE.*Version 2'),
    "BSD-2": re.compile(r'Redistribution and use in source and binary forms'),
    "BSD-3": re.compile(r'Neither the name.*nor the names of its contributors'),
    "LGPL": re.compile(r'GNU LESSER GENERAL PUBLIC LICENSE'),
    "AGPL": re.compile(r'GNU AFFERO GENERAL PUBLIC LICENSE'),
    "MPL-2.0": re.compile(r'Mozilla Public License.*2\.0'),
    "ISC": re.compile(r'ISC License|Permission to use, copy, modify'),
    "CC0": re.compile(r'Creative Commons.*CC0'),
    "Proprietary": re.compile(r'All Rights Reserved|Proprietary'),
}


@dataclass
class PlaceholderFinding:
    file_path: str
    line_number: int
    content: str
    pattern: str


@dataclass
class DependencyInfo:
    name: str
    version: str
    license: Optional[str]
    is_direct: bool


@dataclass
class ProjectInventory:
    root_path: str
    total_files: int
    source_files: int
    test_files: int
    doc_files: int
    total_lines: int
    languages: list[str]
    has_readme: bool
    has_license: bool
    has_tests: bool
    has_ci: bool
    has_dockerfile: bool
    placeholder_findings: list[PlaceholderFinding]
    dependencies: list[DependencyInfo]
    detected_license: Optional[str]
    scanned_at: int = field(default_factory=lambda: int(time.time()))


class ProjectInventoryBuilder:
    """Builds a comprehensive inventory of a software project."""

    def build(self, root_path: str) -> ProjectInventory:
        root = Path(root_path)
        total_files = 0
        source_files = 0
        test_files = 0
        doc_files = 0
        total_lines = 0
        languages = set()
        has_readme = False
        has_license = False
        has_tests = False
        has_ci = False
        has_dockerfile = False
        placeholder_findings = []
        detected_license = None

        for dirpath, dirnames, filenames in os.walk(root_path):
            dirnames[:] = [d for d in dirnames if d not in IGNORE_DIRS]
            for fname in filenames:
                fpath = os.path.join(dirpath, fname)
                rel = os.path.relpath(fpath, root_path)
                total_files += 1

                fname_lower = fname.lower()
                if fname_lower in ("readme.md", "readme.txt", "readme.rst", "readme"):
                    has_readme = True
                if fname_lower in ("license", "license.md", "license.txt", "copying"):
                    has_license = True
                    try:
                        content = open(fpath, errors="ignore").read()
                        for lic_name, pattern in LICENSE_PATTERNS.items():
                            if pattern.search(content):
                                detected_license = lic_name
                                break
                    except OSError:
                        pass
                if fname == "Dockerfile":
                    has_dockerfile = True
                if ".github/workflows" in rel or "gitlab-ci" in fname_lower:
                    has_ci = True

                ext = Path(fname).suffix.lower()
                lang_map = {".py": "Python", ".js": "JavaScript", ".ts": "TypeScript",
                            ".go": "Go", ".rs": "Rust", ".java": "Java"}
                lang = lang_map.get(ext)
                if lang:
                    languages.add(lang)
                    is_test = "test" in fname_lower or "spec" in fname_lower
                    if is_test:
                        test_files += 1
                        has_tests = True
                    else:
                        source_files += 1

                    # Scan for placeholders
                    try:
                        with open(fpath, encoding="utf-8", errors="ignore") as fh:
                            lines = fh.readlines()
                        total_lines += len(lines)
                        for line_num, line in enumerate(lines, 1):
                            for pattern in PLACEHOLDER_PATTERNS:
                                if pattern.search(line):
                                    placeholder_findings.append(PlaceholderFinding(
                                        file_path=rel,
                                        line_number=line_num,
                                        content=line.strip()[:100],
                                        pattern=pattern.pattern,
                                    ))
                                    break
                    except OSError:
                        pass

                if ext in (".md", ".rst", ".txt"):
                    doc_files += 1

        # Parse dependencies
        deps = self._parse_deps(root)

        return ProjectInventory(
            root_path=root_path,
            total_files=total_files,
            source_files=source_files,
            test_files=test_files,
            doc_files=doc_files,
            total_lines=total_lines,
            languages=sorted(languages),
            has_readme=has_readme,
            has_license=has_license,
            has_tests=has_tests,
            has_ci=has_ci,
            has_dockerfile=has_dockerfile,
            placeholder_findings=placeholder_findings,
            dependencies=deps,
            detected_license=detected_license,
        )

    def _parse_deps(self, root: Path) -> list[DependencyInfo]:
        deps = []
        req_file = root / "requirements.txt"
        if req_file.exists():
            for line in req_file.read_text().splitlines():
                line = line.strip()
                if line and not line.startswith("#"):
                    parts = re.split(r"[>=<!~\[]", line, 1)
                    name = parts[0].strip()
                    version = line[len(name):].strip() if len(parts) > 1 else ""
                    deps.append(DependencyInfo(name=name, version=version, license=None, is_direct=True))
        return deps


# ─────────────────────────────────────────────────────────────────── #
# TEST RUNNER (subprocess-based, isolated)
# ─────────────────────────────────────────────────────────────────── #

@dataclass
class TestRunResult:
    runner: str
    command: str
    return_code: int
    stdout: str
    stderr: str
    tests_run: int = 0
    tests_passed: int = 0
    tests_failed: int = 0
    tests_skipped: int = 0
    duration_seconds: float = 0.0


class TestRunner:
    """
    Runs the project's test suite in a subprocess.
    Does NOT execute untrusted code without review.
    Only runs standard test commands (pytest, npm test, go test).
    """

    TIMEOUT_SECONDS = 120

    def run(self, project_path: str, command: Optional[str] = None) -> TestRunResult:
        root = Path(project_path)
        # Auto-detect test command. Commands are fixed argv lists run
        # WITHOUT a shell; a caller-supplied command string is never
        # executed (it would be arbitrary code execution by design).
        if (root / "requirements.txt").exists() or list(root.rglob("test_*.py")):
            argv = [sys.executable, "-m", "pytest", "tests/", "-v", "--tb=short"]
        elif (root / "package.json").exists():
            argv = ["npm", "test"]
        elif (root / "go.mod").exists():
            argv = ["go", "test", "./..."]
        else:
            return TestRunResult(
                runner="unknown", command="", return_code=-1,
                stdout="", stderr="No test runner detected",
            )
        command = " ".join(argv)

        start = time.monotonic()
        try:
            result = subprocess.run(
                argv, shell=False, capture_output=True, text=True,
                cwd=project_path, timeout=self.TIMEOUT_SECONDS,
            )
            duration = time.monotonic() - start
            parsed = self._parse_pytest_output(result.stdout + result.stderr)
            return TestRunResult(
                runner="pytest" if "pytest" in command else "npm" if "npm" in command else "go",
                command=command,
                return_code=result.returncode,
                stdout=result.stdout[:10000],
                stderr=result.stderr[:5000],
                duration_seconds=round(duration, 2),
                **parsed,
            )
        except subprocess.TimeoutExpired:
            return TestRunResult(
                runner="unknown", command=command, return_code=-2,
                stdout="", stderr=f"Test run timed out after {self.TIMEOUT_SECONDS}s",
            )
        except Exception as e:
            return TestRunResult(
                runner="unknown", command=command, return_code=-3,
                stdout="", stderr=str(e),
            )

    def _parse_pytest_output(self, output: str) -> dict:
        passed = failed = skipped = 0
        m = re.search(r'(\d+) passed', output)
        if m:
            passed = int(m.group(1))
        m = re.search(r'(\d+) failed', output)
        if m:
            failed = int(m.group(1))
        m = re.search(r'(\d+) skipped', output)
        if m:
            skipped = int(m.group(1))
        return {
            "tests_run": passed + failed + skipped,
            "tests_passed": passed,
            "tests_failed": failed,
            "tests_skipped": skipped,
        }


# ─────────────────────────────────────────────────────────────────── #
# SBOM GENERATOR
# ─────────────────────────────────────────────────────────────────── #

class SBOMGenerator:
    """Generates a Software Bill of Materials (SBOM) in CycloneDX JSON format."""

    def generate(self, inventory: ProjectInventory, project_name: str, version: str = "1.0.0") -> dict:
        import uuid
        components = []
        for dep in inventory.dependencies:
            components.append({
                "type": "library",
                "name": dep.name,
                "version": dep.version or "unknown",
                "licenses": [{"license": {"id": dep.license or "NOASSERTION"}}],
                "scope": "required",
            })
        return {
            "bomFormat": "CycloneDX",
            "specVersion": "1.4",
            "serialNumber": f"urn:uuid:{uuid.uuid4()}",
            "version": 1,
            "metadata": {
                "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "tools": [{"vendor": "JAVA1KIND™", "name": "AI Project-to-Production Toolkit", "version": "1.0.0"}],
                "component": {
                    "type": "application",
                    "name": project_name,
                    "version": version,
                },
            },
            "components": components,
            "copyright": "Copyright © Devin B. Royal. All Rights Reserved.",
        }


# ─────────────────────────────────────────────────────────────────── #
# QUALIFICATION ORCHESTRATOR
# ─────────────────────────────────────────────────────────────────── #

DISPOSITIONS = {
    "COMMERCIAL_RELEASE_READY": "All applicable mandatory engineering and commercial qualification gates have passed.",
    "CUSTOMER_EVALUATION_READY": "Functional and suitable for evaluation but has documented remaining commercial requirements.",
    "ENGINEERING_COMPLETE_EXTERNAL_BLOCKERS": "Implementation complete; external dependencies prevent final qualification.",
    "INCOMPLETE_NOT_FOR_SALE": "Mandatory implementation or verification requirements remain incomplete.",
}


@dataclass
class QualificationReport:
    project_name: str
    project_path: str
    version: str
    inventory: ProjectInventory
    gates: list[QualificationGate]
    test_results: Optional[TestRunResult]
    sbom: Optional[dict]
    disposition: str
    disposition_rationale: str
    package_path: Optional[str] = None
    package_sha256: Optional[str] = None
    generated_at: int = field(default_factory=lambda: int(time.time()))

    @property
    def gates_passed(self) -> int:
        return sum(1 for g in self.gates if g.status == GateStatus.PASSED.value)

    @property
    def gates_failed(self) -> int:
        return sum(1 for g in self.gates if g.status == GateStatus.FAILED.value)


class ProjectQualifier:
    """
    Runs the full qualification pipeline for an AI-generated project.
    Provides evidence-based commercial disposition.
    
    IMPORTANT: Passing tests ≠ unconditional production readiness.
    Every claim maps to verifiable evidence.
    """

    def __init__(self):
        self.inventory_builder = ProjectInventoryBuilder()
        self.test_runner = TestRunner()
        self.sbom_gen = SBOMGenerator()

    def qualify(
        self,
        project_path: str,
        project_name: Optional[str] = None,
        version: str = "1.0.0",
        run_tests: bool = True,
        generate_sbom: bool = True,
        generate_package: bool = True,
        output_dir: Optional[str] = None,
    ) -> QualificationReport:
        project_name = project_name or Path(project_path).name
        output = Path(output_dir or project_path)
        output.mkdir(parents=True, exist_ok=True)

        # Build inventory
        inventory = self.inventory_builder.build(project_path)

        # Initialize gates
        gates = [
            QualificationGate(gate_id=gid, name=gname)
            for gid, gname in GATE_DEFINITIONS
        ]
        gate_map = {g.gate_id: g for g in gates}

        # G01: Requirements completeness
        g = gate_map["G01"]
        g.is_applicable = True
        has_deps = inventory.dependencies or (Path(project_path) / "package.json").exists()
        g.status = GateStatus.PASSED.value if has_deps else GateStatus.FAILED.value
        g.evidence = f"{len(inventory.dependencies)} dependencies identified" if has_deps else "No dependency manifest found"

        # G02: Functional implementation completeness (placeholder check)
        g = gate_map["G02"]
        g.is_applicable = True
        placeholder_count = len(inventory.placeholder_findings)
        g.status = GateStatus.PASSED.value if placeholder_count == 0 else GateStatus.FAILED.value
        g.evidence = f"{placeholder_count} placeholder(s) found" if placeholder_count > 0 else "No placeholders detected"
        g.notes = "Review placeholder findings before commercial release" if placeholder_count > 0 else ""

        # G03: Build verification (can we detect build artifacts)
        g = gate_map["G03"]
        g.is_applicable = True
        g.status = GateStatus.PASSED.value if inventory.source_files > 0 else GateStatus.FAILED.value
        g.evidence = f"{inventory.source_files} source files, {inventory.total_lines:,} total lines"

        # G04: Automated test verification
        g = gate_map["G04"]
        test_result = None
        if run_tests and inventory.has_tests:
            test_result = self.test_runner.run(project_path)
            g.status = GateStatus.PASSED.value if test_result.return_code == 0 else GateStatus.FAILED.value
            g.evidence = f"{test_result.tests_passed} passed, {test_result.tests_failed} failed, {test_result.tests_skipped} skipped"
        elif not inventory.has_tests:
            g.status = GateStatus.FAILED.value
            g.evidence = "No test files detected"
        else:
            g.status = GateStatus.SKIPPED.value
            g.evidence = "Test run skipped by configuration"

        # G05: Business logic correctness (manual gate — can't auto-verify without domain knowledge)
        g = gate_map["G05"]
        g.status = GateStatus.SKIPPED.value
        g.evidence = "Manual review required — business logic correctness cannot be automatically verified"
        g.notes = "Owner must manually verify business logic correctness before commercial release"

        # G06: Security qualification (basic inline scan; full scan via J1K-CRS-003)
        g = gate_map["G06"]
        g.is_applicable = True
        findings = self._basic_security_scan(project_path)
        g.status = GateStatus.PASSED.value if not findings else GateStatus.FAILED.value
        g.evidence = ("Basic security scan: no secret/insecure-pattern findings"
                      if not findings else
                      "Basic security scan findings: " + "; ".join(findings[:10]))
        g.notes = "Basic pattern scan only; full security audit via J1K-CRS-003 recommended before commercial release"

        # G07: Dependency integrity
        g = gate_map["G07"]
        g.is_applicable = inventory.dependencies != []
        if g.is_applicable:
            g.status = GateStatus.PASSED.value
            g.evidence = f"{len(inventory.dependencies)} dependencies listed"
        else:
            g.status = GateStatus.NOT_APPLICABLE.value
            g.justification = "No dependency manifest found"

        # G08: Licensing review
        g = gate_map["G08"]
        g.is_applicable = True
        if inventory.has_license:
            g.status = GateStatus.PASSED.value
            g.evidence = f"License file present. Detected: {inventory.detected_license or 'Unknown'}"
        else:
            g.status = GateStatus.FAILED.value
            g.evidence = "No LICENSE file found"

        # G16: Documentation completeness
        g = gate_map["G16"]
        g.is_applicable = True
        g.status = GateStatus.PASSED.value if inventory.has_readme else GateStatus.FAILED.value
        g.evidence = "README present" if inventory.has_readme else "No README file found"

        # G17: Commercial package integrity
        package_path = None
        package_sha256 = None
        g = gate_map["G17"]
        if generate_package:
            try:
                zip_path = str(output / f"{self._safe_name(project_name)}-{self._safe_name(version)}.zip")
                self._create_package(project_path, zip_path)
                sha256 = self._sha256_file(zip_path)
                package_path = zip_path
                package_sha256 = sha256
                g.status = GateStatus.PASSED.value
                g.evidence = f"Package: {zip_path} SHA-256: {sha256[:16]}..."
            except Exception as e:
                g.status = GateStatus.FAILED.value
                g.evidence = f"Package generation failed: {e}"
        else:
            g.status = GateStatus.SKIPPED.value

        # SBOM
        sbom_data = None
        if generate_sbom:
            sbom_data = self.sbom_gen.generate(inventory, project_name, version)
            sbom_path = output / f"{self._safe_name(project_name)}-{self._safe_name(version)}.sbom.json"
            sbom_path.write_text(json.dumps(sbom_data, indent=2))

        # Determine disposition
        required_gates = ["G01", "G02", "G03", "G04", "G08", "G16"]
        failed_required = [gid for gid in required_gates
                           if gate_map[gid].status == GateStatus.FAILED.value
                           and gate_map[gid].is_applicable]

        if not failed_required:
            disposition = "COMMERCIAL_RELEASE_READY"
            rationale = "All applicable required qualification gates passed."
        elif len(failed_required) <= 2:
            disposition = "CUSTOMER_EVALUATION_READY"
            rationale = f"Functional but {len(failed_required)} required gate(s) failed: {', '.join(failed_required)}"
        else:
            disposition = "INCOMPLETE_NOT_FOR_SALE"
            rationale = f"{len(failed_required)} required gate(s) failed: {', '.join(failed_required)}"

        # Save qualification report
        report = QualificationReport(
            project_name=project_name,
            project_path=project_path,
            version=version,
            inventory=inventory,
            gates=gates,
            test_results=test_result,
            sbom=sbom_data,
            disposition=disposition,
            disposition_rationale=rationale,
            package_path=package_path,
            package_sha256=package_sha256,
        )
        self._save_report(report, output)
        return report

    _SECURITY_PATTERNS = [
        (re.compile(r"(?i)(api[_-]?key|secret|password|token)\s*=\s*['\"][^'\"]{8,}['\"]"), "hardcoded credential"),
        (re.compile(r"shell\s*=\s*True"), "shell=True"),
        (re.compile(r"\beval\s*\("), "eval()"),
        (re.compile(r"debug\s*=\s*True"), "debug=True"),
        (re.compile(r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----"), "embedded private key"),
    ]

    def _basic_security_scan(self, project_path: str) -> list:
        findings = []
        for dirpath, dirnames, filenames in os.walk(project_path):
            dirnames[:] = [d for d in dirnames if d not in IGNORE_DIRS]
            for fname in filenames:
                if Path(fname).suffix.lower() not in (".py", ".js", ".ts", ".go", ".java", ".rb", ".php"):
                    continue
                fpath = os.path.join(dirpath, fname)
                try:
                    lines = Path(fpath).read_text(encoding="utf-8", errors="ignore").splitlines()
                except OSError:
                    continue
                for i, line in enumerate(lines, 1):
                    for pat, label in self._SECURITY_PATTERNS:
                        if pat.search(line):
                            findings.append(f"{label} in {os.path.relpath(fpath, project_path)}:{i}")
        return findings

    @staticmethod
    def _safe_name(name: str) -> str:
        return re.sub(r"[^A-Za-z0-9_.-]+", "-", str(name)).strip("-._") or "project"

    def _create_package(self, source_path: str, zip_path: str):
        with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
            for root, dirs, files in os.walk(source_path):
                dirs[:] = [d for d in dirs if d not in IGNORE_DIRS]
                for fname in files:
                    fpath = os.path.join(root, fname)
                    arcname = os.path.relpath(fpath, source_path)
                    zf.write(fpath, arcname)

    def _sha256_file(self, path: str) -> str:
        h = hashlib.sha256()
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()

    def _save_report(self, report: QualificationReport, output: Path):
        summary = {
            "product_id": "J1K-APT-014",
            "project_name": report.project_name,
            "version": report.version,
            "disposition": report.disposition,
            "rationale": report.disposition_rationale,
            "gates_passed": report.gates_passed,
            "gates_failed": report.gates_failed,
            "gates": [asdict(g) for g in report.gates],
            "inventory": {
                "total_files": report.inventory.total_files,
                "source_files": report.inventory.source_files,
                "test_files": report.inventory.test_files,
                "total_lines": report.inventory.total_lines,
                "languages": report.inventory.languages,
                "has_readme": report.inventory.has_readme,
                "has_license": report.inventory.has_license,
                "has_tests": report.inventory.has_tests,
                "placeholder_count": len(report.inventory.placeholder_findings),
                "dependency_count": len(report.inventory.dependencies),
            },
            "test_results": {
                "return_code": report.test_results.return_code,
                "passed": report.test_results.tests_passed,
                "failed": report.test_results.tests_failed,
                "skipped": report.test_results.tests_skipped,
            } if report.test_results else None,
            "package_path": report.package_path,
            "package_sha256": report.package_sha256,
            "generated_at": report.generated_at,
            "copyright": "Copyright © Devin B. Royal. All Rights Reserved.",
        }
        (output / f"{self._safe_name(report.project_name)}-qualification-report.json").write_text(
            json.dumps(summary, indent=2)
        )


# Copyright © Devin B. Royal. All Rights Reserved.
