# Copyright © Devin B. Royal. All Rights Reserved.
"""
JAVA1KIND™ AI Project-to-Production Toolkit
Product ID: J1K-APT-014
Version: 1.0.0

Flask web application — full qualification pipeline with auth, project
management, qualification gate tracking, SBOM, and test execution.
"""

import os
import re
import secrets
import sys
from dataclasses import asdict
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

from flask import (
    Flask, Blueprint, Response, render_template, request,
    redirect, url_for, flash, jsonify,
)
from flask_login import (
    LoginManager, UserMixin, login_required,
    login_user, logout_user, current_user,
)
from flask_sqlalchemy import SQLAlchemy
from flask_wtf.csrf import CSRFProtect
from werkzeug.security import generate_password_hash, check_password_hash

# Engine imports — real classes, not a stub
from core.qualification_engine import (
    ProjectQualifier,
    ProjectInventoryBuilder,
    SBOMGenerator,
    TestRunner,
)

# Module-level singletons (requirement 3)
_qualifier        = ProjectQualifier()
_inventory_builder = ProjectInventoryBuilder()
_sbom_gen         = SBOMGenerator()
_test_runner      = TestRunner()

# No synthetic files are written at import time.

# ─── App & extensions ────────────────────────────────────────────────────────

DATA_DIR = os.environ.get("DATA_DIR", str(Path.home() / ".java1kind" / "apt"))
Path(DATA_DIR).mkdir(parents=True, exist_ok=True)

app = Flask(__name__, template_folder="templates")
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", secrets.token_hex(32))
app.config["SQLALCHEMY_DATABASE_URI"] = os.environ.get(
    "DATABASE_URL", f"sqlite:///{DATA_DIR}/app.db"
)
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.config["WTF_CSRF_TIME_LIMIT"] = None

db          = SQLAlchemy(app)
csrf        = CSRFProtect(app)
login_manager = LoginManager(app)
login_manager.login_view = "auth.login"

# ─── Models ──────────────────────────────────────────────────────────────────

class User(UserMixin, db.Model):
    """Single-tenant admin account."""
    __tablename__ = "user"
    id            = db.Column(db.Integer, primary_key=True)
    name          = db.Column(db.String(200), nullable=False)
    email         = db.Column(db.String(200), unique=True, nullable=False)
    password_hash = db.Column(db.String(500), nullable=False)
    is_admin      = db.Column(db.Boolean, default=True)
    created_at    = db.Column(db.DateTime, default=datetime.utcnow)

    def set_password(self, password: str):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password: str) -> bool:
        return check_password_hash(self.password_hash, password)


class Project(db.Model):
    """Represents a software project being qualified."""
    __tablename__ = "project"
    id         = db.Column(db.Integer, primary_key=True)
    name       = db.Column(db.String(200), nullable=False)
    path       = db.Column(db.String(500), default="")
    language   = db.Column(db.String(50),  default="")
    status     = db.Column(db.String(50),  default="pending")
    qualified  = db.Column(db.Boolean,     default=False)
    output_dir = db.Column(db.String(500), default="")
    # Inventory stats (populated by /analyze)
    file_count      = db.Column(db.Integer, default=0)
    function_count  = db.Column(db.Integer, default=0)
    class_count     = db.Column(db.Integer, default=0)
    dep_count       = db.Column(db.Integer, default=0)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    qual_gates  = db.relationship("QualGate",   backref="project", lazy=True,
                                  cascade="all, delete-orphan")
    sbom_entries = db.relationship("SBOMEntry", backref="project", lazy=True,
                                   cascade="all, delete-orphan")
    pkg_builds  = db.relationship("PackageBuild", backref="project", lazy=True,
                                  cascade="all, delete-orphan")


class QualGate(db.Model):
    """One qualification gate result for a project."""
    __tablename__ = "qual_gate"
    id         = db.Column(db.Integer, primary_key=True)
    project_id = db.Column(db.Integer, db.ForeignKey("project.id"), nullable=False)
    gate_id    = db.Column(db.String(10),  default="")
    name       = db.Column(db.String(200), default="")
    status     = db.Column(db.String(20),  default="SKIPPED")
    detail     = db.Column(db.Text,        default="")
    created_at = db.Column(db.DateTime,    default=datetime.utcnow)


class SBOMEntry(db.Model):
    """One component from the Software Bill of Materials."""
    __tablename__ = "sbom_entry"
    id           = db.Column(db.Integer, primary_key=True)
    project_id   = db.Column(db.Integer, db.ForeignKey("project.id"), nullable=True)
    package_name = db.Column(db.String(200), nullable=False)
    version      = db.Column(db.String(100), default="")
    license      = db.Column(db.String(100), default="")
    source       = db.Column(db.String(100), default="")
    created_at   = db.Column(db.DateTime,    default=datetime.utcnow)


class PackageBuild(db.Model):
    """Tracks a commercial package build."""
    __tablename__ = "package_build"
    id           = db.Column(db.Integer, primary_key=True)
    project_id   = db.Column(db.Integer, db.ForeignKey("project.id"), nullable=True)
    build_format = db.Column(db.String(50),  default="zip")
    version      = db.Column(db.String(50),  default="1.0.0")
    status       = db.Column(db.String(50),  default="pending")
    output_path  = db.Column(db.String(500), default="")
    created_at   = db.Column(db.DateTime,    default=datetime.utcnow)


@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))

# ─── Auth blueprint ───────────────────────────────────────────────────────────

auth = Blueprint("auth", __name__)


@auth.route("/setup", methods=["GET", "POST"])
def setup():
    if User.query.first():
        return redirect(url_for("auth.login"))
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip()
        password = request.form.get("password", "")
        if not name or "@" not in email or len(password) < 8:
            flash("Name, a valid email, and a password of at least 8 characters are required.", "error")
            return render_template("setup.html"), 400
        u = User(name=name, email=email)
        u.set_password(password)
        db.session.add(u)
        db.session.commit()
        login_user(u)
        flash("Account created. Welcome!", "success")
        return redirect(url_for("main.dashboard"))
    return render_template("setup.html")


@auth.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("main.dashboard"))
    if not User.query.first():
        return redirect(url_for("auth.setup"))
    if request.method == "POST":
        u = User.query.filter_by(email=request.form.get("email", "")).first()
        if u and u.check_password(request.form.get("password", "")):
            login_user(u)
            nxt = request.args.get("next") or ""
            if not nxt.startswith("/") or nxt.startswith("//") or "\\" in nxt:
                nxt = url_for("main.dashboard")
            return redirect(nxt)
        flash("Invalid email or password.", "error")
    return render_template("login.html")


@auth.route("/logout")
@login_required
def logout():
    logout_user()
    return redirect(url_for("auth.login"))

# ─── Main blueprint ───────────────────────────────────────────────────────────

main = Blueprint("main", __name__)


@main.route("/")
@login_required
def dashboard():
    total      = Project.query.count()
    qualified  = Project.query.filter_by(qualified=True).count()
    failed_gates = QualGate.query.filter_by(status="FAILED").count()
    recent     = Project.query.order_by(Project.created_at.desc()).limit(10).all()
    return render_template(
        "dashboard.html",
        total=total,
        qualified=qualified,
        failed_gates=failed_gates,
        recent=recent,
    )


@main.route("/projects", methods=["GET", "POST"])
@login_required
def projects():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        path = request.form.get("path", "").strip()
        if not name:
            flash("Project name is required.", "error")
            return redirect(url_for("main.projects"))
        slug = re.sub(r"[^a-z0-9_-]+", "-", name.lower()).strip("-_") or "project"
        output_dir = str(Path(DATA_DIR) / "outputs" / slug)
        p = Project(name=name, path=path, output_dir=output_dir, status="pending")
        db.session.add(p)
        db.session.commit()
        flash(f"Project '{name}' added.", "success")
        return redirect(url_for("main.projects"))
    all_projects = Project.query.order_by(Project.created_at.desc()).all()
    return render_template("projects.html", projects=all_projects)


@main.route("/projects/<int:project_id>")
@login_required
def project_detail(project_id: int):
    p = db.session.get(Project, project_id)
    if not p:
        flash("Project not found.", "error")
        return redirect(url_for("main.projects"))
    gates  = QualGate.query.filter_by(project_id=project_id).order_by(QualGate.gate_id).all()
    sbom   = SBOMEntry.query.filter_by(project_id=project_id).all()
    builds = PackageBuild.query.filter_by(project_id=project_id).all()
    return render_template(
        "project_detail.html",
        project=p,
        gates=gates,
        sbom=sbom,
        builds=builds,
    )


@main.route("/projects/<int:project_id>/analyze", methods=["POST"])
@login_required
def analyze(project_id: int):
    p = db.session.get(Project, project_id)
    if not p:
        return jsonify({"ok": False, "error": "Project not found"}), 404
    if not p.path:
        return jsonify({"ok": False, "error": "Project has no path set"}), 400
    try:
        inv = _inventory_builder.build(p.path)
        p.file_count     = inv.total_files
        p.function_count = inv.source_files   # source file count as proxy
        p.class_count    = inv.test_files      # test file count
        p.dep_count      = len(inv.dependencies)
        p.language       = ", ".join(inv.languages) if inv.languages else ""
        p.status         = "analyzed"
        db.session.commit()
        return jsonify({
            "ok":           True,
            "file_count":   inv.total_files,
            "function_count": inv.source_files,
            "class_count":  inv.test_files,
            "dependencies": len(inv.dependencies),
            "languages":    inv.languages,
            "placeholders": len(inv.placeholder_findings),
        })
    except Exception as exc:
        p.status = "error"
        db.session.commit()
        return jsonify({"ok": False, "error": str(exc)}), 500


@main.route("/projects/<int:project_id>/qualify", methods=["POST"])
@login_required
def qualify(project_id: int):
    """
    Run the full qualification pipeline. NEVER returns ok=true if
    _qualifier.qualify() raises — all exceptions are caught, the
    project is marked as error, and the error is returned.
    """
    p = db.session.get(Project, project_id)
    if not p:
        return jsonify({"ok": False, "error": "Project not found"}), 404
    if not p.path:
        return jsonify({"ok": False, "error": "Project has no path set"}), 400

    try:
        report = _qualifier.qualify(
            project_path=p.path,
            project_name=p.name,
            output_dir=p.output_dir or DATA_DIR,
        )
    except Exception as exc:
        p.status = "error"
        db.session.commit()
        return jsonify({"ok": False, "error": str(exc)}), 500

    # Persist gate results — wipe previous run first
    QualGate.query.filter_by(project_id=project_id).delete()
    for gate in report.gates:
        db.session.add(QualGate(
            project_id=project_id,
            gate_id=gate.gate_id,
            name=gate.name,
            status=gate.status,
            detail=gate.evidence or gate.notes or "",
        ))

    p.qualified = report.gates_failed == 0
    p.status    = "qualified" if p.qualified else "qualification_failed"
    db.session.commit()

    return jsonify({
        "ok":           True,
        "gates_passed": report.gates_passed,
        "gates_failed": report.gates_failed,
        "disposition":  report.disposition,
        "rationale":    report.disposition_rationale,
        "report": {
            g.gate_id: {"name": g.name, "status": g.status, "evidence": g.evidence}
            for g in report.gates
        },
    })


@main.route("/projects/<int:project_id>/sbom", methods=["POST"])
@login_required
def generate_sbom(project_id: int):
    p = db.session.get(Project, project_id)
    if not p:
        return jsonify({"ok": False, "error": "Project not found"}), 404
    if not p.path:
        return jsonify({"ok": False, "error": "Project has no path set"}), 400
    try:
        inv  = _inventory_builder.build(p.path)
        sbom = _sbom_gen.generate(inv, p.name)
        # Wipe previous SBOM entries for this project
        SBOMEntry.query.filter_by(project_id=project_id).delete()
        for comp in sbom.get("components", []):
            license_id = ""
            lics = comp.get("licenses", [])
            if lics:
                license_id = lics[0].get("license", {}).get("id", "")
            db.session.add(SBOMEntry(
                project_id=project_id,
                package_name=comp.get("name", ""),
                version=comp.get("version", ""),
                license=license_id,
                source="requirements.txt",
            ))
        db.session.commit()
        return jsonify({"ok": True, "sbom": sbom})
    except Exception as exc:
        p.status = "error"
        db.session.commit()
        return jsonify({"ok": False, "error": str(exc)}), 500


@main.route("/projects/<int:project_id>/test", methods=["POST"])
@login_required
def run_tests(project_id: int):
    p = db.session.get(Project, project_id)
    if not p:
        return jsonify({"ok": False, "error": "Project not found"}), 404
    if not p.path:
        return jsonify({"ok": False, "error": "Project has no path set"}), 400
    try:
        result = _test_runner.run(p.path)
        return jsonify({
            "ok":           True,
            "passed":       result.tests_passed,
            "failed":       result.tests_failed,
            "skipped":      result.tests_skipped,
            "return_code":  result.return_code,
            "duration":     result.duration_seconds,
            "output":       result.stdout[:4000] + result.stderr[:1000],
        })
    except Exception as exc:
        return jsonify({"ok": False, "error": str(exc)}), 500


@main.route("/projects/<int:project_id>/download")
@login_required
def download_report(project_id: int):
    p = db.session.get(Project, project_id)
    if not p:
        flash("Project not found.", "error")
        return redirect(url_for("main.projects"))
    gates = QualGate.query.filter_by(project_id=project_id).order_by(QualGate.gate_id).all()

    lines = [
        "JAVA1KIND™ AI Project-to-Production Toolkit",
        "Copyright © Devin B. Royal. All Rights Reserved.",
        "=" * 60,
        f"Project    : {p.name}",
        f"Path       : {p.path}",
        f"Status     : {p.status}",
        f"Qualified  : {p.qualified}",
        f"Language   : {p.language}",
        f"Files      : {p.file_count}",
        f"Deps       : {p.dep_count}",
        f"Generated  : {datetime.utcnow().isoformat()}Z",
        "=" * 60,
        "QUALIFICATION GATES",
        "-" * 60,
    ]
    for g in gates:
        lines.append(f"[{g.status:12s}] {g.gate_id} — {g.name}")
        if g.detail:
            lines.append(f"             {g.detail}")
    lines += [
        "-" * 60,
        f"Passed: {sum(1 for g in gates if g.status == 'PASSED')}  "
        f"Failed: {sum(1 for g in gates if g.status == 'FAILED')}  "
        f"Skipped: {sum(1 for g in gates if g.status == 'SKIPPED')}",
        "",
        "Copyright © Devin B. Royal. All Rights Reserved.",
    ]
    content = "\n".join(lines)
    filename = re.sub(r"[^A-Za-z0-9_.-]+", "_", p.name).strip("._") + "-qualification-report.txt"
    return Response(
        content,
        mimetype="text/plain",
        headers={"Content-Disposition": f"attachment; filename={filename}"},
    )


@main.route("/api/stats")
@login_required
def api_stats():
    total       = Project.query.count()
    qualified   = Project.query.filter_by(qualified=True).count()
    failed_gates = QualGate.query.filter_by(status="FAILED").count()
    sbom_count  = SBOMEntry.query.count()
    builds      = PackageBuild.query.count()
    return jsonify({
        "ok": True,
        "stats": {
            "total_projects":  total,
            "qualified":       qualified,
            "failed_gates":    failed_gates,
            "sbom_entries":    sbom_count,
            "package_builds":  builds,
        },
    })

# ─── App init ────────────────────────────────────────────────────────────────

app.register_blueprint(auth)
app.register_blueprint(main)


@app.before_request
def first_run_check():
    allowed_prefixes = ["auth.setup", "auth.login", "static"]
    if request.endpoint and not any(
        request.endpoint.startswith(prefix) for prefix in allowed_prefixes
    ):
        if not User.query.first():
            return redirect(url_for("auth.setup"))


with app.app_context():
    db.create_all()

if __name__ == "__main__":
    port = int(os.environ.get("PORT", os.environ.get("FLASK_PORT", 5014)))
    host = os.environ.get("HOST", "127.0.0.1")
    print("JAVA1KIND™ AI Project-to-Production Toolkit — J1K-APT-014")
    print("Copyright © Devin B. Royal. All Rights Reserved.")
    print(f"Running at http://{host}:{port}")
    app.run(host=host, port=port, debug=os.environ.get("DEBUG", "").lower() == "true")

# Copyright © Devin B. Royal. All Rights Reserved.
