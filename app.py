"""Admin module for the Academic Project Lifecycle Management System."""
import math
import os
import re
import csv
import io
import shutil
import hmac
import secrets
import time
from datetime import date
from functools import wraps
from pathlib import Path
from uuid import uuid4

import pymysql
from dotenv import load_dotenv
from flask import Flask, Response, abort, flash, redirect, render_template, request, send_from_directory, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

# Always load the configuration stored next to this application.  `override=True`
# also prevents an empty Windows environment variable from masking .env values.
load_dotenv(dotenv_path=Path(__file__).with_name(".env"), override=True)


def create_app():
    app = Flask(__name__)
    secret_key = os.getenv("SECRET_KEY")
    if not secret_key:
        raise RuntimeError("SECRET_KEY must be set in .env before the application can start.")
    login_attempts = {}
    app.config.update(
        SECRET_KEY=secret_key,
        MYSQL_HOST=os.getenv("MYSQL_HOST", "127.0.0.1"),
        MYSQL_PORT=int(os.getenv("MYSQL_PORT", "3306")),
        MYSQL_USER=os.getenv("MYSQL_USER", "root"),
        MYSQL_PASSWORD=os.getenv("MYSQL_PASSWORD", ""),
        MYSQL_DATABASE=os.getenv("MYSQL_DATABASE", "academic_project_lifecycle"),
        UPLOAD_FOLDER=Path(__file__).with_name("uploads"),
        MAX_CONTENT_LENGTH=10 * 1024 * 1024,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.getenv("SESSION_COOKIE_SECURE", "false").lower() == "true",
    )

    def get_db():
        return pymysql.connect(
            host=app.config["MYSQL_HOST"], port=app.config["MYSQL_PORT"],
            user=app.config["MYSQL_USER"], password=app.config["MYSQL_PASSWORD"],
            database=app.config["MYSQL_DATABASE"], charset="utf8mb4",
            cursorclass=pymysql.cursors.DictCursor, autocommit=False,
            client_flag=pymysql.constants.CLIENT.FOUND_ROWS,
        )

    def signed_in_as(roles):
        """Validate the session against the current account state in the database."""
        user_id = session.get("user_id")
        if not user_id or session.get("role") not in roles:
            return False
        connection = get_db()
        try:
            with connection.cursor() as cursor:
                cursor.execute("SELECT role, status FROM users WHERE user_id=%s", (user_id,))
                user = cursor.fetchone()
            return bool(user and user["role"] in roles and user["status"] == "active")
        finally:
            connection.close()

    def require_active_account(roles, message):
        if signed_in_as(roles):
            return None
        session.clear()
        flash(message, "error")
        return redirect(url_for("login"))

    def csrf_token():
        return session.setdefault("_csrf_token", secrets.token_urlsafe(32))

    app.jinja_env.globals["csrf_token"] = csrf_token

    @app.before_request
    def check_csrf_token():
        if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
            submitted = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token")
            expected = session.get("_csrf_token")
            if not expected or not submitted or not hmac.compare_digest(expected, submitted):
                abort(400, "Invalid or missing form security token. Refresh the page and try again.")

    @app.after_request
    def add_csrf_token_to_forms(response):
        """Render a token inside every POST form, including multipart uploads.

        Keeping this at the application boundary covers every role-specific
        template and prevents an overlooked form from becoming unusable.
        """
        if response.mimetype == "text/html":
            token = csrf_token()
            field = f'<input type="hidden" name="csrf_token" value="{token}">'
            response.set_data(re.sub(
                r'(<form\b(?=[^>]*\bmethod\s*=\s*(?:["\']post["\']|post\b))[^>]*>)',
                lambda match: match.group(1) + field,
                response.get_data(as_text=True),
                flags=re.IGNORECASE,
            ))
        return response

    @app.errorhandler(413)
    def upload_too_large(_error):
        flash("Upload is too large. The maximum file size is 10 MB.", "error")
        return redirect(request.referrer or url_for("login"))

    def admin_required(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            denied = require_active_account({"admin"}, "Your administrator account is no longer active. Please sign in with an active account.")
            if denied:
                return denied
            if session.get("force_password_change"):
                return redirect(url_for("account_settings"))
            if session.get("role") != "admin":
                flash("Please sign in as an administrator.", "error")
                return redirect(url_for("login"))
            return view(*args, **kwargs)
        return wrapped

    def student_required(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            denied = require_active_account({"student"}, "Your student account is no longer active. Please sign in with an active account.")
            if denied:
                return denied
            if session.get("force_password_change"):
                return redirect(url_for("account_settings"))
            if session.get("role") != "student":
                flash("Please sign in as a student.", "error")
                return redirect(url_for("login"))
            return view(*args, **kwargs)
        return wrapped

    def teacher_required(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            denied = require_active_account({"teacher"}, "Your faculty account is no longer active. Please sign in with an active account.")
            if denied:
                return denied
            if session.get("force_password_change"):
                return redirect(url_for("account_settings"))
            if session.get("role") != "teacher":
                flash("Please sign in as a faculty guide.", "error")
                return redirect(url_for("login"))
            return view(*args, **kwargs)
        return wrapped

    def teacher_project(connection, teacher_id, project_id):
        with connection.cursor() as cursor:
            cursor.execute("""
                SELECT p.*, pg.group_id, pg.group_name, pg.cycle_id, c.cycle_name,
                       guide.name AS guide_name, guide.email AS guide_email
                FROM projects p JOIN project_groups pg ON pg.group_id = p.group_id
                JOIN project_cycles c ON c.cycle_id = pg.cycle_id
                LEFT JOIN users guide ON guide.user_id = pg.guide_id
                WHERE p.project_id = %s AND pg.guide_id = %s AND p.archived_at IS NULL
            """, (project_id, teacher_id))
            project = cursor.fetchone()
        return project

    def account_required(view):
        """Require any signed-in account for shared profile and password settings."""
        @wraps(view)
        def wrapped(*args, **kwargs):
            denied = require_active_account({"admin", "teacher", "student"}, "Your account is no longer active. Please sign in with an active account.")
            if denied:
                return denied
            return view(*args, **kwargs)
        return wrapped

    def current_student_group(connection, student_id):
        """Return the student's most relevant current group, if one exists."""
        with connection.cursor() as cursor:
            cursor.execute("""
                SELECT pg.group_id, pg.group_name, pg.status AS group_status,
                       c.cycle_id, c.cycle_name, c.semester, c.start_date, c.end_date, c.status AS cycle_status,
                       guide.user_id AS guide_id, guide.name AS guide_name, guide.email AS guide_email
                FROM group_members gm
                JOIN project_groups pg ON pg.group_id = gm.group_id
                JOIN project_cycles c ON c.cycle_id = pg.cycle_id
                LEFT JOIN users guide ON guide.user_id = pg.guide_id
                WHERE gm.student_id = %s
                  AND ((c.status IN ('setup', 'active') AND c.end_date >= CURDATE()) OR c.status = 'completed')
                ORDER BY (c.status IN ('setup', 'active') AND c.end_date >= CURDATE()) DESC,
                         (c.status = 'active') DESC, c.end_date DESC
                LIMIT 1
            """, (student_id,))
            return cursor.fetchone()

    def group_project(connection, group_id):
        with connection.cursor() as cursor:
            cursor.execute("""
                SELECT p.*, guide.name AS guide_name, guide.email AS guide_email
                FROM projects p
                JOIN project_groups pg ON pg.group_id = p.group_id
                LEFT JOIN users guide ON guide.user_id = pg.guide_id
                WHERE p.group_id = %s AND p.archived_at IS NULL
            """, (group_id,))
            return cursor.fetchone()

    def group_archived_project(connection, group_id):
        with connection.cursor() as cursor:
            cursor.execute("SELECT * FROM projects WHERE group_id = %s AND archived_at IS NOT NULL", (group_id,))
            return cursor.fetchone()

    def student_context(connection, student_id):
        """Return the current group and project that belong to this student."""
        group = current_student_group(connection, student_id)
        return group, group_project(connection, group["group_id"]) if group else None

    def student_archived_project(connection, group):
        return group_archived_project(connection, group["group_id"]) if group else None

    def project_module_plan_is_approved(connection, project_id):
        with connection.cursor() as cursor:
            cursor.execute("""
                SELECT decision FROM module_plan_reviews
                WHERE project_id = %s
                ORDER BY reviewed_at DESC, plan_review_id DESC LIMIT 1
            """, (project_id,))
            review = cursor.fetchone()
        return bool(review and review["decision"] == "approved")

    def finalization_gaps(connection, project_id, cycle_id):
        """Return the evidence still required before a project can be finalized."""
        gaps = []
        with connection.cursor() as cursor:
            if not project_module_plan_is_approved(connection, project_id):
                gaps.append("approved module plan")
            cursor.execute("""SELECT COUNT(*) AS total,
                SUM(status <> 'completed') AS incomplete
                FROM project_modules WHERE project_id=%s""", (project_id,))
            modules = cursor.fetchone()
            if not modules["total"] or modules["incomplete"]:
                gaps.append("all modules completed")
            cursor.execute("""SELECT COUNT(*) AS total FROM document_types dt
                WHERE dt.cycle_id=%s AND dt.required=TRUE AND COALESCE((
                    SELECT d.status FROM documents d
                    WHERE d.project_id=%s AND d.document_type_id=dt.document_type_id
                    ORDER BY d.version_number DESC LIMIT 1), 'missing') <> 'reviewed'""",
                           (cycle_id, project_id))
            if cursor.fetchone()["total"]:
                gaps.append("all required documents reviewed")
            cursor.execute("""SELECT COUNT(*) AS total FROM review_schedules rs
                WHERE rs.cycle_id=%s AND NOT EXISTS (
                    SELECT 1 FROM project_reviews pr
                    WHERE pr.project_id=%s AND pr.schedule_id=rs.schedule_id
                      AND pr.status IN ('reviewed','satisfactory'))""", (cycle_id, project_id))
            if cursor.fetchone()["total"]:
                gaps.append("all scheduled reviews recorded")
            cursor.execute("""SELECT COUNT(*) AS total FROM viva_checklist_items vci
                WHERE vci.active=TRUE AND NOT EXISTS (
                    SELECT 1 FROM project_checklist_status pcs
                    WHERE pcs.project_id=%s AND pcs.checklist_item_id=vci.checklist_item_id
                      AND pcs.status='completed')""", (project_id,))
            if cursor.fetchone()["total"]:
                gaps.append("all viva checklist items verified")
        return gaps

    def student_group_member_ids(connection, group_id):
        with connection.cursor() as cursor:
            cursor.execute("SELECT student_id FROM group_members WHERE group_id = %s", (group_id,))
            return {row["student_id"] for row in cursor.fetchall()}

    def allowed_upload(filename):
        return "." in filename and filename.rsplit(".", 1)[1].lower() in {"pdf", "doc", "docx", "ppt", "pptx", "txt", "png", "jpg", "jpeg"}

    def skill_terms(value):
        """Normalize comma-separated student or module skills for simple matching."""
        return {term for term in re.findall(r"[a-z0-9+#.]{2,}", (value or "").lower())}

    def create_skill_balanced_groups(cursor, cycle, students):
        """Create size-balanced groups while spreading overlapping skills where possible."""
        student_count = len(students)
        group_count = max(math.ceil(student_count / cycle["maximum_group_size"]),
                          student_count // cycle["preferred_group_size"], 1)
        base_size, remainder = divmod(student_count, group_count)
        targets = [base_size + (1 if number < remainder else 0) for number in range(group_count)]
        groups = []
        for number, target_size in enumerate(targets, start=1):
            cursor.execute("INSERT INTO project_groups (cycle_id,group_name) VALUES (%s,%s)",
                           (cycle["cycle_id"], f"Group {number}"))
            groups.append({"group_id": cursor.lastrowid, "target_size": target_size, "skills": set(), "members": []})
        # Students with a wider skill set are placed first, making diversity decisions more useful.
        for student in sorted(students, key=lambda row: (-len(skill_terms(row.get("skills"))), row["student_id"])):
            terms = skill_terms(student.get("skills"))
            candidates = [group for group in groups if len(group["members"]) < group["target_size"]]
            group = min(candidates, key=lambda item: (len(terms & item["skills"]), len(item["members"]), item["group_id"]))
            cursor.execute("INSERT INTO group_members (group_id,student_id) VALUES (%s,%s)",
                           (group["group_id"], student["student_id"]))
            group["members"].append(student["student_id"])
            group["skills"].update(terms)
        return group_count

    def student_module(connection, student_id, module_id):
        """Fetch a module only when it belongs to the student's current project."""
        group, project = student_context(connection, student_id)
        if not group or not project:
            return group, project, None
        with connection.cursor() as cursor:
            cursor.execute("""SELECT pm.*, vm.current_progress_percentage, vm.display_status
                FROM project_modules pm JOIN vw_module_current_progress vm ON vm.module_id=pm.module_id
                WHERE pm.module_id=%s AND pm.project_id=%s""", (module_id, project["project_id"]))
            module = cursor.fetchone()
        if not module:
            return group, project, None
        return group, project, module

    def final_review_details(connection, project_id, cycle_id):
        """Read-only evidence shown on both student and faculty final-review sheets."""
        with connection.cursor() as cursor:
            cursor.execute("""SELECT vm.module_name, vm.current_progress_percentage, vm.display_status,
                    assignments.assigned_names FROM vw_module_current_progress vm
                LEFT JOIN (SELECT ma.module_id, GROUP_CONCAT(u.name ORDER BY u.name SEPARATOR ', ') AS assigned_names
                    FROM module_assignments ma JOIN users u ON u.user_id=ma.student_id GROUP BY ma.module_id
                ) assignments ON assignments.module_id=vm.module_id
                WHERE vm.project_id=%s ORDER BY vm.deadline, vm.module_name""", (project_id,))
            modules = cursor.fetchall()
            cursor.execute("""SELECT dt.document_name, dt.required, latest.version_number, latest.status, latest.uploaded_at
                FROM document_types dt LEFT JOIN documents latest ON latest.document_id=(
                    SELECT d.document_id FROM documents d WHERE d.project_id=%s AND d.document_type_id=dt.document_type_id
                    ORDER BY d.version_number DESC LIMIT 1)
                WHERE dt.cycle_id=%s ORDER BY dt.required DESC, dt.document_name""", (project_id, cycle_id))
            documents = cursor.fetchall()
            cursor.execute("""SELECT COUNT(*) AS total, SUM(pcs.status='completed') AS completed FROM viva_checklist_items vci
                LEFT JOIN project_checklist_status pcs ON pcs.checklist_item_id=vci.checklist_item_id AND pcs.project_id=%s
                WHERE vci.active=TRUE""", (project_id,))
            readiness = cursor.fetchone()
            cursor.execute("""SELECT fr.result_status, fr.result_text, fr.published_at, u.name AS teacher_name
                FROM final_results fr JOIN users u ON u.user_id=fr.teacher_id WHERE fr.project_id=%s""", (project_id,))
            final_result = cursor.fetchone()
        readiness["completed"] = readiness["completed"] or 0
        readiness["percentage"] = round(readiness["completed"] * 100 / readiness["total"]) if readiness["total"] else 0
        return modules, documents, readiness, final_result

    def proposal_terms(title, keywords, description):
        """A deliberately simple token set for the project's similarity warning."""
        text = " ".join(part or "" for part in (title, keywords, description)).lower()
        ignored = {"a", "an", "and", "for", "in", "of", "on", "the", "to", "with"}
        return {word for word in re.findall(r"[a-z0-9]{3,}", text) if word not in ignored}

    def create_similarity_alerts(connection, project_id, title, keywords, description):
        """Flag potentially similar projects for teacher review; never reject automatically."""
        new_terms = proposal_terms(title, keywords, description)
        if not new_terms:
            return
        with connection.cursor() as cursor:
            cursor.execute("""
                SELECT project_id, title, keywords, description
                FROM projects
                WHERE project_id <> %s AND status <> 'rejected'
            """, (project_id,))
            candidates = cursor.fetchall()
            for candidate in candidates:
                candidate_terms = proposal_terms(candidate["title"], candidate["keywords"], candidate["description"])
                union = new_terms | candidate_terms
                score = round((len(new_terms & candidate_terms) / len(union)) * 100, 2) if union else 0
                if score >= 35:
                    cursor.execute("""
                        INSERT INTO similarity_alerts (new_project_id, similar_project_id, match_score, status)
                        VALUES (%s, %s, %s, 'pending')
                        ON DUPLICATE KEY UPDATE match_score = VALUES(match_score),
                                                status = 'pending',
                                                created_at = CURRENT_TIMESTAMP
                    """, (project_id, candidate["project_id"], score))

    def require_cycle(connection, cycle_id):
        with connection.cursor() as cursor:
            cursor.execute("SELECT * FROM project_cycles WHERE cycle_id = %s", (cycle_id,))
            cycle = cursor.fetchone()
        if not cycle:
            abort(404)
        return cycle

    def is_date_within_cycle(cycle, value):
        """Return whether an ISO date belongs to the cycle's inclusive date range."""
        try:
            candidate = date.fromisoformat(value) if isinstance(value, str) else value
            start = date.fromisoformat(str(cycle["start_date"]))
            end = date.fromisoformat(str(cycle["end_date"]))
        except (TypeError, ValueError):
            return False
        return start <= candidate <= end

    @app.route("/")
    def index():
        if session.get("role") == "admin":
            return redirect(url_for("dashboard"))
        if session.get("role") == "student":
            return redirect(url_for("student_dashboard"))
        if session.get("role") == "teacher":
            return redirect(url_for("teacher_dashboard"))
        return redirect(url_for("login"))

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if session.get("role") == "admin":
            return redirect(url_for("dashboard"))
        if session.get("role") == "student":
            return redirect(url_for("student_dashboard"))
        if session.get("role") == "teacher":
            return redirect(url_for("teacher_dashboard"))
        if request.method == "POST":
            email = request.form.get("email", "").strip().lower()
            password = request.form.get("password", "")
            attempt_key = (request.remote_addr, email)
            now = time.monotonic()
            attempt = login_attempts.get(attempt_key)
            if attempt and now - attempt["first"] > 900:
                login_attempts.pop(attempt_key, None)
                attempt = None
            if attempt and attempt["count"] >= 5:
                remaining = max(1, int(900 - (now - attempt["first"])) // 60 + 1)
                flash(f"Too many unsuccessful sign-in attempts. Try again in about {remaining} minute(s).", "error")
                return render_template("login.html")
            connection = get_db()
            try:
                with connection.cursor() as cursor:
                    cursor.execute(
                        "SELECT user_id, name, email, password_hash, role, status, force_password_change FROM users WHERE email = %s",
                        (email,),
                    )
                    user = cursor.fetchone()
            finally:
                connection.close()
            if not user or user["status"] != "active" or not check_password_hash(user["password_hash"], password):
                if attempt:
                    attempt["count"] += 1
                else:
                    login_attempts[attempt_key] = {"count": 1, "first": now}
                flash("Invalid email or password.", "error")
            elif user["force_password_change"]:
                login_attempts.pop(attempt_key, None)
                session.clear()
                session.update(user_id=user["user_id"], name=user["name"], role=user["role"], force_password_change=True)
                flash("Your administrator reset your password. Please choose a new password before continuing.", "error")
                return redirect(url_for("account_settings"))
            elif user["role"] == "admin":
                login_attempts.pop(attempt_key, None)
                session.clear()
                session.update(user_id=user["user_id"], name=user["name"], role=user["role"])
                return redirect(url_for("dashboard"))
            elif user["role"] == "student":
                login_attempts.pop(attempt_key, None)
                session.clear()
                session.update(user_id=user["user_id"], name=user["name"], role=user["role"])
                return redirect(url_for("student_dashboard"))
            else:
                login_attempts.pop(attempt_key, None)
                session.clear()
                session.update(user_id=user["user_id"], name=user["name"], role=user["role"])
                return redirect(url_for("teacher_dashboard"))
        return render_template("login.html")

    @app.post("/logout")
    def logout():
        session.clear()
        return redirect(url_for("login"))

    @app.route("/admin")
    @admin_required
    def dashboard():
        connection = get_db()
        try:
            with connection.cursor() as cursor:
                cursor.execute("SELECT COUNT(*) AS total FROM users WHERE role = 'student' AND status = 'active'")
                student_count = cursor.fetchone()["total"]
                cursor.execute("SELECT COUNT(*) AS total FROM users WHERE role = 'teacher' AND status = 'active'")
                teacher_count = cursor.fetchone()["total"]
                cursor.execute("SELECT COUNT(*) AS total FROM project_cycles WHERE status = 'active'")
                active_cycle_count = cursor.fetchone()["total"]
                cursor.execute("""SELECT COUNT(*) AS total FROM project_groups pg
                    JOIN project_cycles c ON c.cycle_id=pg.cycle_id WHERE c.status='active' AND c.end_date >= CURDATE()""")
                group_count = cursor.fetchone()["total"]
                cursor.execute("""SELECT COUNT(*) AS total FROM projects p JOIN project_groups pg ON pg.group_id=p.group_id
                    JOIN project_cycles c ON c.cycle_id=pg.cycle_id WHERE c.status='active' AND c.end_date >= CURDATE() AND p.archived_at IS NULL""")
                project_count = cursor.fetchone()["total"]
                cursor.execute("""SELECT COUNT(*) AS total FROM projects p JOIN project_groups pg ON pg.group_id=p.group_id
                    JOIN project_cycles c ON c.cycle_id=pg.cycle_id WHERE c.status='active' AND c.end_date >= CURDATE() AND p.archived_at IS NULL AND p.status='approved'""")
                approved_project_count = cursor.fetchone()["total"]
                cursor.execute("""SELECT COUNT(*) AS total FROM projects p JOIN project_groups pg ON pg.group_id=p.group_id
                    JOIN project_cycles c ON c.cycle_id=pg.cycle_id WHERE c.status='active' AND c.end_date >= CURDATE() AND p.archived_at IS NULL AND p.status='submitted'""")
                pending_proposal_count = cursor.fetchone()["total"]
                # Completed projects are retained as academic records after their
                # cycle ends, so this is intentionally an all-time (non-archived)
                # count rather than a current-cycle metric.
                cursor.execute("""SELECT COUNT(*) AS total FROM projects p
                    WHERE p.archived_at IS NULL AND p.status='completed'""")
                completed_project_count = cursor.fetchone()["total"]
                cursor.execute("""SELECT COUNT(*) AS total FROM vw_module_current_progress vm
                    JOIN projects p ON p.project_id=vm.project_id JOIN project_groups pg ON pg.group_id=p.group_id
                    JOIN project_cycles c ON c.cycle_id=pg.cycle_id
                    WHERE vm.display_status='delayed' AND c.status='active' AND c.end_date >= CURDATE() AND p.archived_at IS NULL""")
                delayed_module_count = cursor.fetchone()["total"]
                cursor.execute("""SELECT COUNT(*) AS total FROM review_schedules rs JOIN project_cycles c ON c.cycle_id=rs.cycle_id
                    WHERE rs.scheduled_date >= CURDATE() AND c.status='active' AND c.end_date >= CURDATE()""")
                upcoming_review_count = cursor.fetchone()["total"]
                cursor.execute("""
                    SELECT c.cycle_id, c.cycle_name, c.start_date, c.end_date, c.status,
                           COUNT(DISTINCT cs.student_id) AS enrolled_students,
                           COUNT(DISTINCT pg.group_id) AS groups_count
                    FROM project_cycles c
                    LEFT JOIN cycle_students cs ON cs.cycle_id = c.cycle_id AND cs.status = 'enrolled'
                    LEFT JOIN project_groups pg ON pg.cycle_id = c.cycle_id
                    GROUP BY c.cycle_id
                    ORDER BY c.start_date DESC
                    LIMIT 6
                """)
                cycles = cursor.fetchall()
        finally:
            connection.close()
        return render_template("dashboard.html", student_count=student_count, teacher_count=teacher_count,
                               active_cycle_count=active_cycle_count, group_count=group_count, project_count=project_count,
                               approved_project_count=approved_project_count, pending_proposal_count=pending_proposal_count,
                               completed_project_count=completed_project_count, delayed_module_count=delayed_module_count,
                               upcoming_review_count=upcoming_review_count, cycles=cycles)

    @app.route("/student")
    @student_required
    def student_dashboard():
        connection = get_db()
        try:
            group, project = student_context(connection, session["user_id"])
            reviews = []
            members = []
            modules = []
            upcoming_reviews = []
            document_summary = {"total": 0, "reviewed": 0}
            readiness = {"total": 0, "completed": 0, "percentage": 0}
            final_review = None
            similarity_alerts = []
            archived_project = None
            if group:
                with connection.cursor() as cursor:
                    cursor.execute("""
                        SELECT u.name, u.email
                        FROM group_members gm JOIN users u ON u.user_id = gm.student_id
                        WHERE gm.group_id = %s ORDER BY u.name
                    """, (group["group_id"],))
                    members = cursor.fetchall()
                    cursor.execute("""
                        SELECT rs.review_name, rs.scheduled_date, pr.project_review_id, pr.status AS review_status
                        FROM review_schedules rs
                        LEFT JOIN project_reviews pr ON pr.schedule_id = rs.schedule_id AND pr.project_id = %s
                        WHERE rs.cycle_id = %s
                        ORDER BY rs.scheduled_date
                    """, (project["project_id"] if project else 0, group["cycle_id"]))
                    upcoming_reviews = cursor.fetchall()
                    if project:
                        cursor.execute("""
                            SELECT pr.decision, pr.remarks, pr.reviewed_at, u.name AS teacher_name
                            FROM project_proposal_reviews pr JOIN users u ON u.user_id = pr.teacher_id
                            WHERE pr.project_id = %s ORDER BY pr.reviewed_at DESC, pr.proposal_review_id DESC
                        """, (project["project_id"],))
                        reviews = cursor.fetchall()
                        cursor.execute("""
                            SELECT module_id, module_name, deadline, status, current_progress_percentage, display_status
                            FROM vw_module_current_progress WHERE project_id = %s ORDER BY deadline IS NULL, deadline, module_name
                        """, (project["project_id"],))
                        modules = cursor.fetchall()
                        cursor.execute("""
                            SELECT COUNT(*) AS total, SUM(CASE WHEN latest.status = 'reviewed' THEN 1 ELSE 0 END) AS reviewed
                            FROM document_types dt
                            LEFT JOIN documents latest ON latest.document_id = (
                                SELECT d.document_id FROM documents d
                                WHERE d.project_id = %s AND d.document_type_id = dt.document_type_id
                                ORDER BY d.version_number DESC LIMIT 1
                            )
                            WHERE dt.cycle_id = %s AND dt.required = TRUE
                        """, (project["project_id"], group["cycle_id"]))
                        document_summary = cursor.fetchone()
                        cursor.execute("""
                            SELECT COUNT(*) AS total, SUM(CASE WHEN pcs.status = 'completed' THEN 1 ELSE 0 END) AS completed
                            FROM viva_checklist_items vci
                            LEFT JOIN project_checklist_status pcs
                              ON pcs.checklist_item_id = vci.checklist_item_id AND pcs.project_id = %s
                            WHERE vci.active = TRUE
                        """, (project["project_id"],))
                        readiness = cursor.fetchone()
                        readiness["percentage"] = round((readiness["completed"] or 0) * 100 / readiness["total"]) if readiness["total"] else 0
                        cursor.execute("""
                            SELECT status, remarks, reviewed_at FROM final_reviews
                            WHERE project_id = %s ORDER BY reviewed_at DESC, final_review_id DESC LIMIT 1
                        """, (project["project_id"],))
                        final_review = cursor.fetchone()
                        cursor.execute("""
                            SELECT sa.match_score, sa.status, p.title AS similar_title
                            FROM similarity_alerts sa JOIN projects p ON p.project_id = sa.similar_project_id
                            WHERE sa.new_project_id = %s ORDER BY sa.match_score DESC
                        """, (project["project_id"],))
                        similarity_alerts = cursor.fetchall()
                    else:
                        archived_project = group_archived_project(connection, group["group_id"])
        finally:
            connection.close()
        for review in upcoming_reviews:
            if review["project_review_id"]:
                review["reminder"] = review["review_status"].replace("_", " ").title()
            else:
                days = (review["scheduled_date"] - date.today()).days
                review["reminder"] = "Overdue" if days < 0 else "Due today" if days == 0 else f"Due in {days} day(s)"
        return render_template("student_dashboard.html", group=group, project=project, members=members, reviews=reviews,
                               modules=modules, upcoming_reviews=upcoming_reviews, document_summary=document_summary,
                               readiness=readiness, final_review=final_review, similarity_alerts=similarity_alerts,
                               archived_project=archived_project)

    @app.get("/student/history")
    @student_required
    def student_project_history():
        """Show completed work separately from the student's current workspace."""
        connection = get_db()
        try:
            with connection.cursor() as cursor:
                cursor.execute("""SELECT p.project_id, p.title, p.status, c.cycle_name, c.semester,
                       c.start_date, c.end_date, pg.group_name, fr.result_status, fr.published_at
                    FROM group_members gm
                    JOIN project_groups pg ON pg.group_id=gm.group_id
                    JOIN project_cycles c ON c.cycle_id=pg.cycle_id
                    JOIN projects p ON p.group_id=pg.group_id AND p.archived_at IS NULL
                    LEFT JOIN final_results fr ON fr.project_id=p.project_id
                    WHERE gm.student_id=%s AND c.status='completed'
                    ORDER BY c.end_date DESC, p.project_id DESC""", (session["user_id"],))
                projects = cursor.fetchall()
        finally:
            connection.close()
        return render_template("student_project_history.html", projects=projects)

    @app.get("/student/history/<int:project_id>")
    @student_required
    def student_completed_project(project_id):
        """Read-only view of a completed project that belongs to the student."""
        connection = get_db()
        try:
            with connection.cursor() as cursor:
                cursor.execute("""SELECT p.*, pg.group_id, pg.group_name, c.cycle_id, c.cycle_name, c.semester,
                       c.start_date, c.end_date, guide.name AS guide_name
                    FROM group_members gm
                    JOIN project_groups pg ON pg.group_id=gm.group_id
                    JOIN project_cycles c ON c.cycle_id=pg.cycle_id
                    JOIN projects p ON p.group_id=pg.group_id AND p.archived_at IS NULL
                    LEFT JOIN users guide ON guide.user_id=pg.guide_id
                    WHERE gm.student_id=%s AND p.project_id=%s AND c.status='completed'""",
                    (session["user_id"], project_id))
                project = cursor.fetchone()
                if not project:
                    abort(404)
                cursor.execute("""SELECT vm.*, assignments.assigned_names FROM vw_module_current_progress vm
                    LEFT JOIN (SELECT ma.module_id, GROUP_CONCAT(u.name ORDER BY u.name SEPARATOR ', ') AS assigned_names
                        FROM module_assignments ma JOIN users u ON u.user_id=ma.student_id GROUP BY ma.module_id
                    ) assignments ON assignments.module_id=vm.module_id
                    WHERE vm.project_id=%s ORDER BY vm.deadline, vm.module_name""", (project_id,))
                modules = cursor.fetchall()
                cursor.execute("""SELECT rs.review_name, rs.scheduled_date, pr.review_date, pr.status,
                       pr.progress_summary, pr.remarks, pr.confirmed_at
                    FROM review_schedules rs LEFT JOIN project_reviews pr
                      ON pr.schedule_id=rs.schedule_id AND pr.project_id=%s
                    WHERE rs.cycle_id=%s ORDER BY rs.scheduled_date""", (project_id, project["cycle_id"]))
                reviews = cursor.fetchall()
                cursor.execute("""SELECT fr.result_status, fr.result_text, fr.published_at, u.name AS teacher_name
                    FROM final_results fr JOIN users u ON u.user_id=fr.teacher_id WHERE fr.project_id=%s""", (project_id,))
                final_result = cursor.fetchone()
                cursor.execute("""SELECT COUNT(*) AS total, SUM(pcs.status='completed') AS completed
                    FROM viva_checklist_items vci LEFT JOIN project_checklist_status pcs
                      ON pcs.checklist_item_id=vci.checklist_item_id AND pcs.project_id=%s
                    WHERE vci.active=TRUE""", (project_id,))
                readiness = cursor.fetchone()
        finally:
            connection.close()
        readiness["completed"] = readiness["completed"] or 0
        readiness["percentage"] = round(readiness["completed"] * 100 / readiness["total"]) if readiness["total"] else 0
        return render_template("student_completed_project.html", project=project, modules=modules, reviews=reviews,
                               final_result=final_result, readiness=readiness)

    @app.route("/student/proposal", methods=["GET", "POST"])
    @student_required
    def student_proposal():
        connection = get_db()
        group = project = None
        editable = is_archived = False
        try:
            group = current_student_group(connection, session["user_id"])
            if not group:
                flash("You are not assigned to a current project group.", "error")
                return redirect(url_for("student_dashboard"))
            with connection.cursor() as cursor:
                cursor.execute("SELECT * FROM projects WHERE group_id = %s", (group["group_id"],))
                project = cursor.fetchone()

            is_archived = bool(project and project["archived_at"])
            editable = not is_archived and (project is None or project["status"] in ("changes_required", "rejected"))
            if request.method == "POST":
                title = request.form.get("title", "").strip()
                description = request.form.get("description", "").strip()
                category = request.form.get("category", "").strip() or None
                keywords = request.form.get("keywords", "").strip() or None
                if is_archived:
                    flash("This project has been archived by the administrator. It must be permanently deleted from the archive before a new proposal can be submitted.", "error")
                elif group["group_status"] != "finalized":
                    flash("Your administrator must finalize the group before a proposal can be submitted.", "error")
                elif not group["guide_id"]:
                    flash("Your administrator must allocate a guide before you can submit a proposal.", "error")
                elif not editable:
                    flash("This proposal is waiting for review and cannot be edited now.", "error")
                elif not title or not description:
                    flash("Project title and description are required.", "error")
                else:
                    with connection.cursor() as cursor:
                        if project:
                            cursor.execute("""
                                UPDATE projects
                                SET title = %s, description = %s, category = %s, keywords = %s,
                                    status = 'submitted', submitted_at = CURRENT_TIMESTAMP, approved_at = NULL
                                WHERE project_id = %s
                            """, (title, description, category, keywords, project["project_id"]))
                            project_id = project["project_id"]
                        else:
                            cursor.execute("""
                                INSERT INTO projects (group_id, title, description, category, keywords)
                                VALUES (%s, %s, %s, %s, %s)
                            """, (group["group_id"], title, description, category, keywords))
                            project_id = cursor.lastrowid
                    create_similarity_alerts(connection, project_id, title, keywords, description)
                    connection.commit()
                    flash("Proposal submitted. Your guide will review it; a similarity warning never rejects it automatically.", "success")
                    return redirect(url_for("student_dashboard"))
        except pymysql.MySQLError as exc:
            connection.rollback()
            flash(f"The proposal could not be saved: {exc.args[1]}", "error")
        finally:
            connection.close()
        return render_template("proposal.html", group=group, project=project, editable=editable, is_archived=is_archived)

    @app.route("/student/profile", methods=["GET", "POST"])
    @student_required
    def student_profile():
        connection = get_db()
        try:
            if request.method == "POST":
                action = request.form.get("action")
                if action == "phone":
                    phone = request.form.get("phone_number", "").strip() or None
                    with connection.cursor() as cursor:
                        cursor.execute("UPDATE users SET phone_number = %s WHERE user_id = %s", (phone, session["user_id"]))
                    connection.commit()
                    flash("Phone number updated.", "success")
                elif action == "skills":
                    skills = request.form.get("skills", "").strip() or None
                    with connection.cursor() as cursor:
                        cursor.execute("UPDATE users SET skills=%s WHERE user_id=%s", (skills, session["user_id"]))
                    connection.commit()
                    flash("Your skills were updated. They can be used for team and task suggestions.", "success")
                elif action == "password":
                    current_password = request.form.get("current_password", "")
                    new_password = request.form.get("new_password", "")
                    with connection.cursor() as cursor:
                        cursor.execute("SELECT password_hash FROM users WHERE user_id = %s", (session["user_id"],))
                        user = cursor.fetchone()
                    if not user or not check_password_hash(user["password_hash"], current_password):
                        flash("Your current password is incorrect.", "error")
                    elif len(new_password) < 8:
                        flash("Your new password must contain at least 8 characters.", "error")
                    else:
                        with connection.cursor() as cursor:
                            cursor.execute("UPDATE users SET password_hash = %s, force_password_change = FALSE WHERE user_id = %s",
                                           (generate_password_hash(new_password), session["user_id"]))
                        connection.commit()
                        flash("Password updated.", "success")
                return redirect(url_for("student_profile"))
            with connection.cursor() as cursor:
                cursor.execute("""
                    SELECT name, email, phone_number, skills, role, status, created_at
                    FROM users WHERE user_id = %s
                """, (session["user_id"],))
                user = cursor.fetchone()
        finally:
            connection.close()
        return render_template("student_profile.html", user=user)

    @app.route("/student/modules")
    @student_required
    def student_modules():
        connection = get_db()
        try:
            group, project = student_context(connection, session["user_id"])
            archived_project = student_archived_project(connection, group)
            modules, plan_reviews = [], []
            plan_approved = False
            if project:
                plan_approved = project_module_plan_is_approved(connection, project["project_id"])
                with connection.cursor() as cursor:
                    cursor.execute("""
                        SELECT vm.*, assignments.assigned_names
                        FROM vw_module_current_progress vm
                        LEFT JOIN (
                            SELECT ma.module_id, GROUP_CONCAT(u.name ORDER BY u.name SEPARATOR ', ') AS assigned_names
                            FROM module_assignments ma JOIN users u ON u.user_id = ma.student_id
                            GROUP BY ma.module_id
                        ) assignments ON assignments.module_id = vm.module_id
                        WHERE vm.project_id = %s
                        ORDER BY vm.deadline IS NULL, vm.deadline, vm.module_name
                    """, (project["project_id"],))
                    modules = cursor.fetchall()
                    cursor.execute("""
                        SELECT decision, remarks, reviewed_at, u.name AS teacher_name
                        FROM module_plan_reviews mpr JOIN users u ON u.user_id = mpr.teacher_id
                        WHERE mpr.project_id = %s ORDER BY reviewed_at DESC, plan_review_id DESC
                    """, (project["project_id"],))
                    plan_reviews = cursor.fetchall()
        finally:
            connection.close()
        can_edit_plan = bool(project and project["status"] == "approved" and not plan_approved)
        return render_template("student_modules.html", group=group, project=project, modules=modules,
                               plan_reviews=plan_reviews, plan_approved=plan_approved, can_edit_plan=can_edit_plan,
                               archived_project=archived_project)

    @app.post("/student/modules/create")
    @student_required
    def create_module():
        connection = get_db()
        try:
            group, project = student_context(connection, session["user_id"])
            if not project or project["status"] != "approved":
                flash("Modules can be planned only after the project proposal is approved.", "error")
            elif project_module_plan_is_approved(connection, project["project_id"]):
                flash("The approved module plan cannot be changed directly. Use a change request.", "error")
            else:
                module_name = request.form.get("module_name", "").strip()
                description = request.form.get("description", "").strip() or None
                required_skills = request.form.get("required_skills", "").strip() or None
                start_text = request.form.get("planned_start_date", "")
                deadline_text = request.form.get("deadline", "")
                try:
                    planned_start = date.fromisoformat(start_text) if start_text else None
                    deadline = date.fromisoformat(deadline_text) if deadline_text else None
                    valid_dates = (
                        not (planned_start and deadline and deadline < planned_start)
                        and (not planned_start or group["start_date"] <= planned_start <= group["end_date"])
                        and (not deadline or group["start_date"] <= deadline <= group["end_date"])
                    )
                except ValueError:
                    valid_dates = False
                if not module_name or not valid_dates:
                    flash("Enter a module name and dates that fall within the project cycle.", "error")
                else:
                    with connection.cursor() as cursor:
                        cursor.execute("""
                            INSERT INTO project_modules (project_id, module_name, description, required_skills, planned_start_date, deadline)
                            VALUES (%s, %s, %s, %s, %s, %s)
                        """, (project["project_id"], module_name, description, required_skills, planned_start, deadline))
                    connection.commit()
                    flash("Module added to the plan.", "success")
        except pymysql.err.IntegrityError:
            connection.rollback()
            flash("A module with this name already exists in the project.", "error")
        finally:
            connection.close()
        return redirect(url_for("student_modules"))

    @app.route("/student/modules/<int:module_id>")
    @student_required
    def student_module_detail(module_id):
        connection = get_db()
        try:
            group, project, module = student_module(connection, session["user_id"], module_id)
            if not module:
                flash("This module is unavailable because you are no longer assigned to its project.", "error")
                return redirect(url_for("student_dashboard"))
            with connection.cursor() as cursor:
                cursor.execute("""
                    SELECT ma.student_id, u.name, u.email FROM module_assignments ma
                    JOIN users u ON u.user_id = ma.student_id WHERE ma.module_id = %s ORDER BY u.name
                """, (module_id,))
                assignments = cursor.fetchall()
                cursor.execute("""
                    SELECT mpu.progress_percentage, mpu.progress_note, mpu.created_at, u.name AS updated_by_name
                    FROM module_progress_updates mpu JOIN users u ON u.user_id = mpu.updated_by
                    WHERE mpu.module_id = %s ORDER BY mpu.created_at DESC, mpu.update_id DESC
                """, (module_id,))
                progress_updates = cursor.fetchall()
                cursor.execute("""
                    SELECT mr.decision, mr.remarks, mr.reviewed_at, u.name AS teacher_name
                    FROM module_reviews mr JOIN users u ON u.user_id = mr.teacher_id
                    WHERE mr.module_id = %s ORDER BY mr.reviewed_at DESC, mr.module_review_id DESC
                """, (module_id,))
                module_reviews = cursor.fetchall()
                cursor.execute("""
                    SELECT u.user_id, u.name, u.email FROM group_members gm JOIN users u ON u.user_id = gm.student_id
                    WHERE gm.group_id = %s ORDER BY u.name
                """, (group["group_id"],))
                members = cursor.fetchall()
            assigned_ids = {assignment["student_id"] for assignment in assignments}
            assigned_to_me = session["user_id"] in assigned_ids
            plan_approved = project_module_plan_is_approved(connection, project["project_id"]) or project["status"] == "completed"
        finally:
            connection.close()
        return render_template("student_module_detail.html", group=group, project=project, module=module,
                               assignments=assignments, assigned_ids=assigned_ids, assigned_to_me=assigned_to_me,
                               progress_updates=progress_updates, module_reviews=module_reviews, members=members,
                               plan_approved=plan_approved)

    @app.route("/student/modules/<int:module_id>/edit", methods=["GET", "POST"])
    @student_required
    def edit_module(module_id):
        connection = get_db()
        try:
            group, project, module = student_module(connection, session["user_id"], module_id)
            if not module:
                flash("This module is unavailable because you are no longer assigned to its project.", "error")
                return redirect(url_for("student_dashboard"))
            plan_approved = project_module_plan_is_approved(connection, project["project_id"])
            if request.method == "POST":
                if project["status"] == "completed":
                    flash("This completed project is read-only.", "error")
                elif plan_approved:
                    flash("The module plan is approved. Request this change from your guide instead.", "error")
                elif request.form.get("action") == "delete":
                    with connection.cursor() as cursor:
                        cursor.execute("DELETE FROM project_modules WHERE module_id = %s", (module_id,))
                    connection.commit()
                    flash("Module deleted.", "success")
                    return redirect(url_for("student_modules"))
                else:
                    name = request.form.get("module_name", "").strip()
                    description = request.form.get("description", "").strip() or None
                    required_skills = request.form.get("required_skills", "").strip() or None
                    start_text, deadline_text = request.form.get("planned_start_date", ""), request.form.get("deadline", "")
                    try:
                        planned_start = date.fromisoformat(start_text) if start_text else None
                        deadline = date.fromisoformat(deadline_text) if deadline_text else None
                        valid_dates = (
                            not (planned_start and deadline and deadline < planned_start)
                            and (not planned_start or group["start_date"] <= planned_start <= group["end_date"])
                            and (not deadline or group["start_date"] <= deadline <= group["end_date"])
                        )
                    except ValueError:
                        valid_dates = False
                    if not name or not valid_dates:
                        flash("Enter a module name and dates that fall within the project cycle.", "error")
                    else:
                        with connection.cursor() as cursor:
                            cursor.execute("""
                                UPDATE project_modules SET module_name = %s, description = %s, required_skills = %s,
                                    planned_start_date = %s, deadline = %s WHERE module_id = %s
                            """, (name, description, required_skills, planned_start, deadline, module_id))
                        connection.commit()
                        flash("Module plan updated.", "success")
                        return redirect(url_for("student_module_detail", module_id=module_id))
        finally:
            connection.close()
        return render_template("module_form.html", group=group, project=project, module=module, plan_approved=plan_approved)

    @app.post("/student/modules/<int:module_id>/assignments")
    @student_required
    def update_module_assignments(module_id):
        connection = get_db()
        try:
            group, project, _module = student_module(connection, session["user_id"], module_id)
            if not _module:
                flash("This module is unavailable because you are no longer assigned to its project.", "error")
                return redirect(url_for("student_dashboard"))
            selected_ids = {int(user_id) for user_id in request.form.getlist("student_ids") if user_id.isdigit()}
            if project["status"] == "completed":
                flash("This completed project is read-only.", "error")
            elif project_module_plan_is_approved(connection, project["project_id"]):
                flash("The approved plan cannot be reassigned directly. Submit a reassignment request.", "error")
            elif not selected_ids.issubset(student_group_member_ids(connection, group["group_id"])):
                flash("A module can be assigned only to members of your group.", "error")
            else:
                with connection.cursor() as cursor:
                    cursor.execute("DELETE FROM module_assignments WHERE module_id = %s", (module_id,))
                    for student_id in selected_ids:
                        cursor.execute("INSERT INTO module_assignments (module_id, student_id) VALUES (%s, %s)",
                                       (module_id, student_id))
                connection.commit()
                flash("Module assignments updated.", "success")
        finally:
            connection.close()
        return redirect(url_for("student_module_detail", module_id=module_id))

    @app.post("/student/modules/<int:module_id>/progress")
    @student_required
    def add_module_progress(module_id):
        # Progress is now derived from the module lifecycle. Keep this route as
        # a safe compatibility redirect for existing bookmarked forms.
        flash("Progress is calculated automatically from the module status. Start the module, then submit it to your guide for review.", "error")
        return redirect(url_for("student_module_detail", module_id=module_id))

    @app.post("/student/modules/<int:module_id>/start")
    @student_required
    def start_module(module_id):
        connection = get_db()
        try:
            _group, _project, module = student_module(connection, session["user_id"], module_id)
            if not module:
                flash("This module is unavailable because you are no longer assigned to its project.", "error")
                return redirect(url_for("student_dashboard"))
            if _project["status"] == "completed":
                flash("This completed project is read-only.", "error")
                return redirect(url_for("student_module_detail", module_id=module_id))
            if not project_module_plan_is_approved(connection, _project["project_id"]):
                flash("Wait for your guide to approve the module plan before starting module work.", "error")
                return redirect(url_for("student_module_detail", module_id=module_id))
            with connection.cursor() as cursor:
                cursor.execute("SELECT 1 FROM module_assignments WHERE module_id = %s AND student_id = %s",
                               (module_id, session["user_id"]))
                assigned_to_me = cursor.fetchone()
            if not assigned_to_me:
                flash("Only a student assigned to this module can start it.", "error")
            elif module["status"] == "submitted_for_review":
                flash("This module is with the guide for review. Wait for feedback before updating it again.", "error")
            elif module["status"] == "completed":
                flash("This module is already completed.", "error")
            else:
                with connection.cursor() as cursor:
                    if module["status"] in ("pending", "changes_required", "delayed"):
                        cursor.execute("UPDATE project_modules SET status = 'in_progress' WHERE module_id = %s", (module_id,))
                connection.commit()
                flash("Module marked in progress. Submit it to your guide when the work is complete.", "success")
        finally:
            connection.close()
        return redirect(url_for("student_module_detail", module_id=module_id))

    @app.post("/student/modules/<int:module_id>/submit-review")
    @student_required
    def submit_module_for_review(module_id):
        connection = get_db()
        try:
            _group, _project, module = student_module(connection, session["user_id"], module_id)
            if not module:
                flash("This module is unavailable because you are no longer assigned to its project.", "error")
                return redirect(url_for("student_dashboard"))
            if _project["status"] == "completed":
                flash("This completed project is read-only.", "error")
                return redirect(url_for("student_module_detail", module_id=module_id))
            if not project_module_plan_is_approved(connection, _project["project_id"]):
                flash("Wait for your guide to approve the module plan before submitting module work.", "error")
                return redirect(url_for("student_module_detail", module_id=module_id))
            with connection.cursor() as cursor:
                cursor.execute("SELECT 1 FROM module_assignments WHERE module_id=%s AND student_id=%s",
                               (module_id, session["user_id"]))
                assigned_to_me = cursor.fetchone()
            if not assigned_to_me:
                flash("Only a student assigned to this module can submit it for guide review.", "error")
            elif module["status"] == "completed":
                flash("This module is already marked completed.", "error")
            elif module["status"] != "in_progress":
                flash("Start the module before submitting it to the guide for review.", "error")
            else:
                with connection.cursor() as cursor:
                    cursor.execute("UPDATE project_modules SET status = 'submitted_for_review' WHERE module_id = %s", (module_id,))
                connection.commit()
                flash("Module submitted to the guide for review.", "success")
        finally:
            connection.close()
        return redirect(url_for("student_module_detail", module_id=module_id))

    @app.route("/student/change-requests", methods=["GET", "POST"])
    @student_required
    def student_change_requests():
        connection = get_db()
        try:
            group, project = student_context(connection, session["user_id"])
            modules, requests = [], []
            if not project:
                flash("A project proposal must be approved before change requests can be created.", "error")
                return redirect(url_for("student_dashboard"))
            with connection.cursor() as cursor:
                cursor.execute("SELECT module_id, module_name, status FROM project_modules WHERE project_id = %s ORDER BY module_name",
                               (project["project_id"],))
                modules = cursor.fetchall()
            if request.method == "POST":
                if project["status"] == "completed":
                    flash("This completed project is read-only.", "error")
                    return redirect(url_for("student_change_requests"))
                request_type = request.form.get("request_type", "")
                module_id = request.form.get("module_id", type=int)
                reason = request.form.get("reason", "").strip()
                requested_student_ids = {int(user_id) for user_id in request.form.getlist("requested_student_ids") if user_id.isdigit()}
                valid_types = {"reassign"}
                valid_module_ids = {module["module_id"] for module in modules}
                modules_by_id = {module["module_id"]: module for module in modules}
                if request_type not in valid_types or not reason:
                    flash("Choose a module reassignment and provide a reason.", "error")
                elif module_id is not None and module_id not in valid_module_ids:
                    flash("Select a module from your own project.", "error")
                elif request_type == "reassign" and (module_id is None or not requested_student_ids):
                    flash("Choose a module and at least one proposed responsible student for reassignment.", "error")
                elif request_type == "reassign" and modules_by_id[module_id]["status"] not in {"pending", "in_progress", "changes_required", "delayed"}:
                    flash("Submitted or completed modules cannot be reassigned. Ask the guide to return the work for corrections first if a change is required.", "error")
                elif request_type == "reassign" and not requested_student_ids.issubset(student_group_member_ids(connection, group["group_id"])):
                    flash("A reassignment request can name only current members of your group.", "error")
                else:
                    with connection.cursor() as cursor:
                        cursor.execute("""
                            INSERT INTO change_requests (project_id, module_id, requested_by, request_type, reason)
                            VALUES (%s, %s, %s, %s, %s)
                        """, (project["project_id"], module_id, session["user_id"], request_type, reason))
                        request_id = cursor.lastrowid
                        if request_type == "reassign":
                            for student_id in requested_student_ids:
                                cursor.execute("INSERT INTO change_request_assignment_targets (request_id,student_id) VALUES (%s,%s)",
                                               (request_id, student_id))
                    connection.commit()
                    flash("Change request sent to the guide.", "success")
                    return redirect(url_for("student_change_requests"))
            with connection.cursor() as cursor:
                cursor.execute("""
                    SELECT cr.*, pm.module_name, targets.target_names FROM change_requests cr
                    LEFT JOIN project_modules pm ON pm.module_id = cr.module_id
                    LEFT JOIN (SELECT crat.request_id, GROUP_CONCAT(u.name ORDER BY u.name SEPARATOR ', ') AS target_names
                        FROM change_request_assignment_targets crat JOIN users u ON u.user_id=crat.student_id
                        GROUP BY crat.request_id) targets ON targets.request_id=cr.request_id
                    WHERE cr.project_id = %s ORDER BY cr.created_at DESC, cr.request_id DESC
                """, (project["project_id"],))
                requests = cursor.fetchall()
                cursor.execute("""SELECT u.user_id,u.name,u.email FROM group_members gm
                    JOIN users u ON u.user_id=gm.student_id WHERE gm.group_id=%s ORDER BY u.name""", (group["group_id"],))
                members = cursor.fetchall()
        finally:
            connection.close()
        return render_template("change_requests.html", group=group, project=project, modules=modules, requests=requests, members=members)

    @app.route("/student/reviews")
    @student_required
    def student_reviews():
        connection = get_db()
        try:
            group, project = student_context(connection, session["user_id"])
            archived_project = student_archived_project(connection, group)
            schedule_rows = []
            if group:
                with connection.cursor() as cursor:
                    cursor.execute("""
                        SELECT rs.review_name, rs.scheduled_date, rs.description, pr.review_date, pr.status,
                               pr.progress_summary, pr.remarks, pr.confirmed_at, u.name AS teacher_name
                        FROM review_schedules rs
                        LEFT JOIN project_reviews pr ON pr.schedule_id = rs.schedule_id AND pr.project_id = %s
                        LEFT JOIN users u ON u.user_id = pr.teacher_id
                        WHERE rs.cycle_id = %s ORDER BY rs.scheduled_date
                    """, (project["project_id"] if project else 0, group["cycle_id"]))
                    schedule_rows = cursor.fetchall()
        finally:
            connection.close()
        for review in schedule_rows:
            review["days_until"] = (review["scheduled_date"] - date.today()).days
        return render_template("student_reviews.html", group=group, project=project, reviews=schedule_rows,
                               archived_project=archived_project)

    @app.route("/student/documents")
    @student_required
    def student_documents():
        connection = get_db()
        try:
            group, project = student_context(connection, session["user_id"])
            archived_project = student_archived_project(connection, group)
            document_types = []
            if group and project:
                with connection.cursor() as cursor:
                    cursor.execute("""
                        SELECT document_type_id, document_name, required
                        FROM document_types WHERE cycle_id = %s ORDER BY document_name
                    """, (group["cycle_id"],))
                    document_types = cursor.fetchall()
                    for document_type in document_types:
                        cursor.execute("""
                            SELECT d.document_id, d.version_number, d.file_path, d.status, d.uploaded_at,
                                   u.name AS uploaded_by_name
                            FROM documents d JOIN users u ON u.user_id = d.uploaded_by
                            WHERE d.project_id = %s AND d.document_type_id = %s
                            ORDER BY d.version_number DESC
                        """, (project["project_id"], document_type["document_type_id"]))
                        document_type["versions"] = cursor.fetchall()
                        cursor.execute("""
                            SELECT dr.document_id, dr.decision, dr.remarks, dr.reviewed_at, u.name AS teacher_name
                            FROM document_reviews dr JOIN users u ON u.user_id = dr.teacher_id
                            WHERE dr.document_id IN (
                                SELECT document_id FROM documents WHERE project_id = %s AND document_type_id = %s
                            ) ORDER BY dr.reviewed_at DESC, dr.document_review_id DESC
                        """, (project["project_id"], document_type["document_type_id"]))
                        document_type["reviews"] = cursor.fetchall()
        finally:
            connection.close()
        return render_template("student_documents.html", group=group, project=project, document_types=document_types,
                               archived_project=archived_project)

    @app.post("/student/documents/upload")
    @student_required
    def upload_document():
        connection = get_db()
        saved_file = None
        try:
            group, project = student_context(connection, session["user_id"])
            document_type_id = request.form.get("document_type_id", type=int)
            upload = request.files.get("document")
            if not group or not project:
                flash("You need a current project before uploading documents.", "error")
            elif project["status"] == "completed":
                flash("Completed project records are read-only; documents cannot be uploaded.", "error")
            elif not document_type_id or not upload or not upload.filename:
                flash("Choose a document type and a file to upload.", "error")
            elif not allowed_upload(upload.filename):
                flash("Allowed files: PDF, Word, PowerPoint, text, PNG, and JPG.", "error")
            else:
                with connection.cursor() as cursor:
                    cursor.execute("""
                        SELECT document_name FROM document_types
                        WHERE document_type_id = %s AND cycle_id = %s
                    """, (document_type_id, group["cycle_id"]))
                    document_type = cursor.fetchone()
                if not document_type:
                    flash("Choose a document type from your own project cycle.", "error")
                else:
                    original_name = secure_filename(upload.filename)
                    file_name = f"{uuid4().hex}_{original_name}"
                    relative_dir = Path(str(project["project_id"])) / str(document_type_id)
                    destination_dir = app.config["UPLOAD_FOLDER"] / relative_dir
                    destination_dir.mkdir(parents=True, exist_ok=True)
                    destination = destination_dir / file_name
                    upload.save(destination)
                    saved_file = destination
                    with connection.cursor() as cursor:
                        cursor.execute("""
                            SELECT COALESCE(MAX(version_number), 0) + 1 AS next_version
                            FROM documents WHERE project_id = %s AND document_type_id = %s
                        """, (project["project_id"], document_type_id))
                        version = cursor.fetchone()["next_version"]
                        cursor.execute("""
                            INSERT INTO documents (project_id, document_type_id, version_number, file_path, uploaded_by)
                            VALUES (%s, %s, %s, %s, %s)
                        """, (project["project_id"], document_type_id, version, str(relative_dir / file_name).replace("\\", "/"), session["user_id"]))
                    connection.commit()
                    saved_file = None
                    flash(f"{document_type['document_name']} version {version} uploaded for review.", "success")
        except pymysql.MySQLError as exc:
            connection.rollback()
            flash(f"The document could not be saved: {exc.args[1]}", "error")
        finally:
            connection.close()
            if saved_file and saved_file.exists():
                saved_file.unlink()
        return redirect(url_for("student_documents"))

    @app.get("/student/documents/<int:document_id>/download")
    @student_required
    def download_document(document_id):
        connection = get_db()
        try:
            _group, project = student_context(connection, session["user_id"])
            if not project:
                abort(404)
            with connection.cursor() as cursor:
                cursor.execute("SELECT file_path FROM documents WHERE document_id = %s AND project_id = %s",
                               (document_id, project["project_id"]))
                document = cursor.fetchone()
        finally:
            connection.close()
        if not document:
            abort(404)
        return send_from_directory(app.config["UPLOAD_FOLDER"], document["file_path"], as_attachment=True)

    @app.route("/student/viva", methods=["GET", "POST"])
    @student_required
    def student_viva():
        connection = get_db()
        try:
            group, project = student_context(connection, session["user_id"])
            questions, checklist_items = [], []
            if not project:
                flash("Your project must be approved before viva preparation is available.", "error")
                return redirect(url_for("student_dashboard"))
            if request.method == "POST":
                if project["status"] == "completed":
                    flash("This completed project is read-only.", "error")
                    return redirect(url_for("student_viva"))
                question_id = request.form.get("question_id", type=int)
                practice_status = request.form.get("status")
                if practice_status not in ("not_practiced", "practiced"):
                    abort(400)
                with connection.cursor() as cursor:
                    cursor.execute("""
                        SELECT 1 FROM viva_questions vq
                        WHERE vq.question_id = %s
                          AND (vq.project_id IS NULL OR vq.project_id = %s)
                          AND (vq.module_id IS NULL OR vq.module_id IN (
                              SELECT ma.module_id FROM module_assignments ma WHERE ma.student_id = %s
                          ))
                    """, (question_id, project["project_id"], session["user_id"]))
                    allowed = cursor.fetchone()
                    if allowed:
                        cursor.execute("""
                            INSERT INTO viva_practice (question_id, student_id, status, practiced_at)
                            VALUES (%s, %s, %s, IF(%s = 'practiced', CURRENT_TIMESTAMP, NULL))
                            ON DUPLICATE KEY UPDATE status = VALUES(status), practiced_at = VALUES(practiced_at)
                        """, (question_id, session["user_id"], practice_status, practice_status))
                        connection.commit()
                        flash("Viva-practice status updated.", "success")
                return redirect(url_for("student_viva"))
            with connection.cursor() as cursor:
                cursor.execute("""
                    SELECT vq.question_id, vq.question_text, vq.answer_text, vq.question_type, pm.module_name,
                           COALESCE(vp.status, 'not_practiced') AS practice_status
                    FROM viva_questions vq
                    LEFT JOIN project_modules pm ON pm.module_id = vq.module_id
                    LEFT JOIN viva_practice vp ON vp.question_id = vq.question_id AND vp.student_id = %s
                    WHERE (vq.project_id IS NULL OR vq.project_id = %s)
                      AND (vq.module_id IS NULL OR vq.module_id IN (
                          SELECT ma.module_id FROM module_assignments ma WHERE ma.student_id = %s
                      ))
                    ORDER BY vq.question_type, pm.module_name, vq.question_id
                """, (session["user_id"], project["project_id"], session["user_id"]))
                questions = cursor.fetchall()
                cursor.execute("""
                    SELECT vci.item_name, vci.description, COALESCE(pcs.status, 'pending') AS status
                    FROM viva_checklist_items vci
                    LEFT JOIN project_checklist_status pcs
                      ON pcs.checklist_item_id = vci.checklist_item_id AND pcs.project_id = %s
                    WHERE vci.active = TRUE ORDER BY vci.checklist_item_id
                """, (project["project_id"],))
                checklist_items = cursor.fetchall()
        finally:
            connection.close()
        completed = sum(item["status"] == "completed" for item in checklist_items)
        readiness = round(completed * 100 / len(checklist_items)) if checklist_items else 0
        return render_template("student_viva.html", group=group, project=project, questions=questions,
                               checklist_items=checklist_items, readiness=readiness)

    @app.get("/student/resources")
    @student_required
    def student_resources():
        connection = get_db()
        try:
            with connection.cursor() as cursor:
                cursor.execute("""SELECT title,description,resource_url,resource_type,created_at
                    FROM learning_resources WHERE active=TRUE ORDER BY created_at DESC,resource_id DESC""")
                resources = cursor.fetchall()
        finally:
            connection.close()
        return render_template("student_resources.html", resources=resources)

    @app.get("/student/final-result")
    @student_required
    def student_final_result():
        connection = get_db()
        try:
            group, project = student_context(connection, session["user_id"])
            if not project:
                flash("No final result is available until your group has a project.", "error")
                return redirect(url_for("student_dashboard"))
            with connection.cursor() as cursor:
                cursor.execute("""SELECT fr.result_status,fr.result_text,fr.published_at,u.name AS teacher_name
                    FROM final_results fr JOIN users u ON u.user_id=fr.teacher_id
                    WHERE fr.project_id=%s""", (project["project_id"],))
                result = cursor.fetchone()
        finally:
            connection.close()
        return render_template("student_final_result.html", group=group, project=project, result=result)

    @app.get("/student/final-review")
    @student_required
    def student_final_review():
        connection = get_db()
        try:
            group, project = student_context(connection, session["user_id"])
            if not project:
                flash("No current project review sheet is available.", "error")
                return redirect(url_for("student_dashboard"))
            with connection.cursor() as cursor:
                cursor.execute("""
                    SELECT u.name FROM group_members gm JOIN users u ON u.user_id = gm.student_id
                    WHERE gm.group_id = %s ORDER BY u.name
                """, (group["group_id"],))
                members = cursor.fetchall()
                cursor.execute("""
                    SELECT rs.review_name, rs.scheduled_date, pr.review_date, pr.status, pr.remarks, pr.confirmed_at
                    FROM review_schedules rs LEFT JOIN project_reviews pr
                      ON pr.schedule_id = rs.schedule_id AND pr.project_id = %s
                    WHERE rs.cycle_id = %s ORDER BY rs.scheduled_date
                """, (project["project_id"], group["cycle_id"]))
                reviews = cursor.fetchall()
                cursor.execute("""
                    SELECT fr.status, fr.remarks, fr.reviewed_at, u.name AS teacher_name
                    FROM final_reviews fr JOIN users u ON u.user_id = fr.teacher_id
                    WHERE fr.project_id = %s ORDER BY fr.reviewed_at DESC, fr.final_review_id DESC LIMIT 1
                """, (project["project_id"],))
                final_review = cursor.fetchone()
            modules, documents, readiness, final_result = final_review_details(connection, project["project_id"], group["cycle_id"])
        finally:
            connection.close()
        return render_template("final_review_sheet.html", group=group, project=project, members=members,
                               reviews=reviews, final_review=final_review, modules=modules, documents=documents,
                               readiness=readiness, final_result=final_result)

    @app.route("/admin/users", methods=["GET", "POST"])
    @admin_required
    def users():
        if request.method == "POST":
            name = request.form.get("name", "").strip()
            email = request.form.get("email", "").strip().lower()
            password = request.form.get("password", "")
            role = request.form.get("role", "")
            skills = request.form.get("skills", "").strip() or None
            if not name or not email or len(password) < 8 or role not in ("student", "teacher"):
                flash("Enter a name, valid email, role, and a password of at least 8 characters.", "error")
            else:
                connection = get_db()
                try:
                    with connection.cursor() as cursor:
                        cursor.execute(
                            "INSERT INTO users (name, email, skills, password_hash, role, force_password_change) VALUES (%s, %s, %s, %s, %s, TRUE)",
                            (name, email, skills, generate_password_hash(password), role),
                        )
                    connection.commit()
                    flash(f"{role.title()} account created.", "success")
                    return redirect(url_for("users"))
                except pymysql.err.IntegrityError:
                    connection.rollback()
                    flash("That email address is already registered.", "error")
                finally:
                    connection.close()

        role_filter = request.args.get("role", "")
        search = request.args.get("q", "").strip()
        connection = get_db()
        try:
            with connection.cursor() as cursor:
                sql = "SELECT user_id, name, email, role, status, created_at FROM users WHERE role <> 'admin'"
                params = []
                if role_filter in ("student", "teacher"):
                    sql += " AND role = %s"
                    params.append(role_filter)
                if search:
                    sql += " AND (name LIKE %s OR email LIKE %s)"
                    params.extend([f"%{search}%", f"%{search}%"])
                sql += " ORDER BY role, name"
                cursor.execute(sql, params)
                people = cursor.fetchall()
        finally:
            connection.close()
        return render_template("users.html", people=people, role_filter=role_filter, search=search)

    @app.post("/admin/users/<int:user_id>/toggle-status")
    @admin_required
    def toggle_user_status(user_id):
        connection = get_db()
        try:
            with connection.cursor() as cursor:
                cursor.execute("""
                    UPDATE users SET status = IF(status = 'active', 'inactive', 'active')
                    WHERE user_id = %s AND role <> 'admin'
                """, (user_id,))
                changed = cursor.rowcount
            connection.commit()
        finally:
            connection.close()
        flash("Account status updated." if changed else "Account was not found.", "success" if changed else "error")
        return redirect(url_for("users", role=request.args.get("role", "")))

    @app.route("/admin/users/<int:user_id>/edit", methods=["GET", "POST"])
    @admin_required
    def edit_user(user_id):
        connection = get_db()
        try:
            with connection.cursor() as cursor:
                cursor.execute("SELECT user_id,name,email,role,status,phone_number,skills FROM users WHERE user_id=%s AND role <> 'admin'", (user_id,))
                person = cursor.fetchone()
                if not person:
                    abort(404)
                if request.method == "POST":
                    name=request.form.get("name","").strip(); email=request.form.get("email","").strip().lower()
                    role=request.form.get("role",""); phone=request.form.get("phone_number","").strip() or None; skills=request.form.get("skills","").strip() or None
                    reset_password=request.form.get("reset_password", "")
                    if not name or not email or role not in {"student","teacher"}:
                        flash("Enter a valid name, email, and role.", "error")
                    elif reset_password and len(reset_password) < 8:
                        flash("A temporary password must contain at least 8 characters.", "error")
                    else:
                        if role != person["role"]:
                            cursor.execute("""SELECT EXISTS(
                                SELECT 1 FROM cycle_students WHERE student_id=%s
                                UNION SELECT 1 FROM cycle_teachers WHERE teacher_id=%s
                                UNION SELECT 1 FROM group_members WHERE student_id=%s
                                UNION SELECT 1 FROM project_groups WHERE guide_id=%s
                            ) AS has_academic_records""", (user_id, user_id, user_id, user_id))
                            if cursor.fetchone()["has_academic_records"]:
                                flash("This role is locked because the account is already linked to a project cycle or group.", "error")
                                return render_template("edit_user.html", person=person)
                        if reset_password:
                            cursor.execute("UPDATE users SET name=%s,email=%s,role=%s,phone_number=%s,skills=%s,password_hash=%s,force_password_change=TRUE WHERE user_id=%s", (name,email,role,phone,skills,generate_password_hash(reset_password),user_id))
                        else:
                            cursor.execute("UPDATE users SET name=%s,email=%s,role=%s,phone_number=%s,skills=%s WHERE user_id=%s", (name,email,role,phone,skills,user_id))
                        connection.commit(); flash("Account updated.", "success")
                        return redirect(url_for("users", role=role))
        except pymysql.err.IntegrityError:
            connection.rollback(); flash("That email address is already used.", "error")
        finally:
            connection.close()
        return render_template("edit_user.html", person=person)

    @app.post("/admin/users/<int:user_id>/delete")
    @admin_required
    def delete_user(user_id):
        connection = get_db()
        try:
            with connection.cursor() as cursor:
                cursor.execute("DELETE FROM users WHERE user_id=%s AND role <> 'admin'", (user_id,))
                removed=cursor.rowcount
            connection.commit()
            flash("Account deleted." if removed else "Account was not found.", "success" if removed else "error")
        except pymysql.MySQLError:
            connection.rollback()
            flash("This account has project records, so it was kept to protect academic data. Deactivate it instead.", "error")
        finally:
            connection.close()
        return redirect(url_for("users", role=request.args.get("role", "")))

    @app.route("/admin/cycles", methods=["GET", "POST"])
    @admin_required
    def cycles():
        if request.method == "POST":
            name = request.form.get("cycle_name", "").strip()
            semester = request.form.get("semester", "").strip() or None
            valid_semesters = {f"Semester {number}" for number in range(1, 13)}
            try:
                start_date = date.fromisoformat(request.form.get("start_date", ""))
                end_date = date.fromisoformat(request.form.get("end_date", ""))
                preferred = int(request.form.get("preferred_group_size", "3"))
                maximum = int(request.form.get("maximum_group_size", "4"))
                valid = bool(name) and semester in valid_semesters and end_date >= start_date and preferred > 0 and maximum >= preferred
            except ValueError:
                valid = False
            if not valid:
                flash("Choose a semester and provide valid dates and group sizes (maximum must be at least preferred).", "error")
            else:
                connection = get_db()
                try:
                    with connection.cursor() as cursor:
                        cursor.execute("""
                            INSERT INTO project_cycles (cycle_name, semester, start_date, end_date, preferred_group_size, maximum_group_size)
                            VALUES (%s, %s, %s, %s, %s, %s)
                        """, (name, semester, start_date, end_date, preferred, maximum))
                    connection.commit()
                    flash("Project cycle created.", "success")
                    return redirect(url_for("cycles"))
                except pymysql.err.IntegrityError:
                    connection.rollback()
                    flash("Could not create the project cycle.", "error")
                finally:
                    connection.close()

        connection = get_db()
        try:
            with connection.cursor() as cursor:
                cursor.execute("""
                    SELECT c.*, COUNT(DISTINCT cs.student_id) AS student_count,
                           COUNT(DISTINCT pg.group_id) AS group_count
                    FROM project_cycles c
                    LEFT JOIN cycle_students cs ON cs.cycle_id = c.cycle_id AND cs.status = 'enrolled'
                    LEFT JOIN project_groups pg ON pg.cycle_id = c.cycle_id
                    GROUP BY c.cycle_id ORDER BY c.start_date DESC
                """)
                cycle_list = cursor.fetchall()
        finally:
            connection.close()
        return render_template("cycles.html", cycles=cycle_list)

    @app.route("/admin/cycles/<int:cycle_id>")
    @admin_required
    def cycle_detail(cycle_id):
        connection = get_db()
        try:
            cycle = require_cycle(connection, cycle_id)
            with connection.cursor() as cursor:
                cursor.execute("""
                    SELECT u.user_id, u.name, u.email, cs.status
                    FROM cycle_students cs JOIN users u ON u.user_id = cs.student_id
                    WHERE cs.cycle_id = %s ORDER BY u.name
                """, (cycle_id,))
                enrolled_students = cursor.fetchall()
                cursor.execute("""
                    SELECT u.user_id, u.name, u.email, ct.status, COUNT(pg.group_id) AS workload
                    FROM cycle_teachers ct JOIN users u ON u.user_id = ct.teacher_id
                    LEFT JOIN project_groups pg ON pg.guide_id=u.user_id AND pg.cycle_id=ct.cycle_id
                    WHERE ct.cycle_id = %s GROUP BY u.user_id,ct.status ORDER BY u.name
                """, (cycle_id,))
                enrolled_teachers = cursor.fetchall()
                cursor.execute("""
                    SELECT u.user_id, u.name, u.email FROM users u
                    WHERE u.role = 'student' AND u.status = 'active'
                      AND (u.user_id NOT IN (SELECT student_id FROM cycle_students WHERE cycle_id = %s)
                           OR u.user_id IN (SELECT student_id FROM cycle_students WHERE cycle_id = %s AND status = 'withdrawn'))
                      AND NOT EXISTS (
                          SELECT 1 FROM cycle_students other_cs
                          JOIN project_cycles other_c ON other_c.cycle_id = other_cs.cycle_id
                          WHERE other_cs.student_id = u.user_id AND other_cs.status = 'enrolled'
                            AND other_c.status IN ('setup', 'active') AND other_c.end_date >= CURDATE() AND other_cs.cycle_id <> %s
                      )
                    ORDER BY u.name
                """, (cycle_id, cycle_id, cycle_id))
                available_students = cursor.fetchall()
                cursor.execute("""
                    SELECT cs.student_id AS user_id,u.name,u.email FROM cycle_students cs
                    JOIN users u ON u.user_id=cs.student_id
                    WHERE cs.cycle_id=%s AND cs.status='enrolled' AND u.status='active'
                      AND NOT EXISTS (SELECT 1 FROM group_members gm JOIN project_groups pg ON pg.group_id=gm.group_id
                                      WHERE pg.cycle_id=cs.cycle_id AND gm.student_id=cs.student_id)
                    ORDER BY u.name
                """, (cycle_id,))
                replacement_students = cursor.fetchall()
                cursor.execute("""
                    SELECT user_id, name, email FROM users WHERE role = 'teacher' AND status = 'active'
                    AND (user_id NOT IN (SELECT teacher_id FROM cycle_teachers WHERE cycle_id = %s)
                         OR user_id IN (SELECT teacher_id FROM cycle_teachers WHERE cycle_id = %s AND status = 'inactive'))
                    ORDER BY name
                """, (cycle_id, cycle_id))
                available_teachers = cursor.fetchall()
                cursor.execute("""
                    SELECT pg.group_id, pg.group_name, pg.status, pg.guide_id, u.name AS guide_name,
                           COUNT(gm.student_id) AS member_count,
                           GROUP_CONCAT(m.name ORDER BY m.name SEPARATOR ', ') AS member_names
                    FROM project_groups pg
                    LEFT JOIN users u ON u.user_id = pg.guide_id
                    LEFT JOIN group_members gm ON gm.group_id = pg.group_id
                    LEFT JOIN users m ON m.user_id = gm.student_id
                    WHERE pg.cycle_id = %s
                    GROUP BY pg.group_id
                    ORDER BY pg.group_name
                """, (cycle_id,))
                groups = cursor.fetchall()
                cursor.execute("SELECT * FROM review_schedules WHERE cycle_id=%s ORDER BY scheduled_date", (cycle_id,))
                review_schedules = cursor.fetchall()
                cursor.execute("SELECT * FROM document_types WHERE cycle_id=%s ORDER BY document_name", (cycle_id,))
                document_types = cursor.fetchall()
        finally:
            connection.close()
        return render_template("cycle_detail.html", cycle=cycle, enrolled_students=enrolled_students,
                               enrolled_teachers=enrolled_teachers, available_students=available_students,
                               replacement_students=replacement_students, available_teachers=available_teachers, groups=groups, review_schedules=review_schedules,
                               document_types=document_types)

    @app.post("/admin/cycles/<int:cycle_id>/settings")
    @admin_required
    def cycle_settings(cycle_id):
        connection = get_db()
        try:
            cycle = require_cycle(connection, cycle_id)
            action = request.form.get("action")
            saved = False
            with connection.cursor() as cursor:
                if action == "review":
                    name = request.form.get("review_name", "").strip(); scheduled = request.form.get("scheduled_date", "")
                    if not name or not is_date_within_cycle(cycle, scheduled):
                        flash("Enter a review name and a date within this project cycle.", "error")
                        return redirect(url_for("cycle_detail", cycle_id=cycle_id))
                    cursor.execute("INSERT INTO review_schedules (cycle_id,review_name,scheduled_date,description) VALUES (%s,%s,%s,%s)", (cycle_id,name,scheduled,request.form.get("description","").strip() or None))
                    saved = True
                elif action == "document":
                    name = request.form.get("document_name", "").strip()
                    if name:
                        cursor.execute("INSERT INTO document_types (cycle_id,document_name,required) VALUES (%s,%s,%s)", (cycle_id,name,request.form.get("required") == "on"))
                        saved = True
                elif action == "status":
                    status = request.form.get("status")
                    if status in {"setup","active","completed"}:
                        if status in {"setup", "active"}:
                            cursor.execute("""SELECT 1 FROM cycle_students cs
                                JOIN cycle_students other_cs ON other_cs.student_id=cs.student_id
                                JOIN project_cycles other_c ON other_c.cycle_id=other_cs.cycle_id
                                WHERE cs.cycle_id=%s AND cs.status='enrolled' AND other_cs.status='enrolled'
                                  AND other_cs.cycle_id<>%s AND other_c.status IN ('setup','active') AND other_c.end_date >= CURDATE() LIMIT 1""", (cycle_id, cycle_id))
                            if cursor.fetchone():
                                flash("This cycle cannot be activated because it would give a student two current projects.", "error")
                                return redirect(url_for("cycle_detail", cycle_id=cycle_id))
                        cursor.execute("UPDATE project_cycles SET status=%s WHERE cycle_id=%s", (status,cycle_id))
                        saved = True
                elif action == "review_update":
                    schedule_id=request.form.get("schedule_id",type=int); name=request.form.get("review_name","").strip(); scheduled=request.form.get("scheduled_date","")
                    if not schedule_id or not name or not is_date_within_cycle(cycle, scheduled):
                        flash("Enter a review name and a date within this project cycle.", "error")
                        return redirect(url_for("cycle_detail", cycle_id=cycle_id))
                    cursor.execute("UPDATE review_schedules SET review_name=%s,scheduled_date=%s,description=%s WHERE schedule_id=%s AND cycle_id=%s", (name,scheduled,request.form.get("description","").strip() or None,schedule_id,cycle_id))
                    saved = cursor.rowcount > 0
                elif action == "review_delete":
                    cursor.execute("DELETE FROM review_schedules WHERE schedule_id=%s AND cycle_id=%s", (request.form.get("schedule_id",type=int),cycle_id))
                    saved = cursor.rowcount > 0
                elif action == "document_update":
                    document_id=request.form.get("document_type_id",type=int); name=request.form.get("document_name","").strip()
                    if document_id and name:
                        cursor.execute("UPDATE document_types SET document_name=%s,required=%s WHERE document_type_id=%s AND cycle_id=%s", (name,request.form.get("required")=="on",document_id,cycle_id))
                        saved = cursor.rowcount > 0
                elif action == "document_delete":
                    cursor.execute("DELETE FROM document_types WHERE document_type_id=%s AND cycle_id=%s", (request.form.get("document_type_id",type=int),cycle_id))
                    saved = cursor.rowcount > 0
                elif action == "cycle_edit":
                    name=request.form.get("cycle_name","").strip(); semester=request.form.get("semester","").strip() or None
                    valid_semesters = {f"Semester {number}" for number in range(1, 13)}
                    start=request.form.get("start_date",""); end=request.form.get("end_date","")
                    try:
                        start_date=date.fromisoformat(start); end_date=date.fromisoformat(end)
                        preferred=int(request.form.get("preferred_group_size","0")); maximum=int(request.form.get("maximum_group_size","0"))
                    except ValueError:
                        start_date=end_date=None; preferred=maximum=0
                    if not name or semester not in valid_semesters or not start_date or not end_date or end_date < start_date or preferred<=0 or maximum<preferred:
                        flash("Choose a semester and use valid start/end dates and group sizes.", "error")
                        return redirect(url_for("cycle_detail", cycle_id=cycle_id))
                    cursor.execute("""SELECT COUNT(*) AS total FROM review_schedules WHERE cycle_id=%s
                        AND (scheduled_date < %s OR scheduled_date > %s)""", (cycle_id,start_date,end_date))
                    review_conflicts=cursor.fetchone()["total"]
                    cursor.execute("""SELECT COUNT(*) AS total FROM project_modules pm JOIN projects p ON p.project_id=pm.project_id
                        JOIN project_groups pg ON pg.group_id=p.group_id WHERE pg.cycle_id=%s
                        AND ((pm.planned_start_date IS NOT NULL AND (pm.planned_start_date < %s OR pm.planned_start_date > %s))
                          OR (pm.deadline IS NOT NULL AND (pm.deadline < %s OR pm.deadline > %s)))""", (cycle_id,start_date,end_date,start_date,end_date))
                    module_conflicts=cursor.fetchone()["total"]
                    if review_conflicts or module_conflicts:
                        flash("Update the existing review or module dates before changing this cycle's date range.", "error")
                        return redirect(url_for("cycle_detail", cycle_id=cycle_id))
                    cursor.execute("UPDATE project_cycles SET cycle_name=%s,semester=%s,start_date=%s,end_date=%s,preferred_group_size=%s,maximum_group_size=%s WHERE cycle_id=%s", (name,semester,start_date,end_date,preferred,maximum,cycle_id))
                    saved = cursor.rowcount > 0
            connection.commit()
            if saved:
                flash("Cycle settings saved.", "success")
            else:
                flash("No cycle setting was changed. Check the submitted details.", "error")
        except pymysql.MySQLError as exc:
            connection.rollback(); flash(f"Could not save setting: {exc.args[1]}", "error")
        finally:
            connection.close()
        return redirect(url_for("cycle_detail", cycle_id=cycle_id))

    @app.post("/admin/cycles/<int:cycle_id>/delete")
    @admin_required
    def delete_cycle(cycle_id):
        """Permanently remove one cycle and all of its academic setup data.

        User accounts are deliberately not touched, so the same students and
        guides can be enrolled in a freshly created cycle afterwards.
        """
        connection = get_db()
        project_ids = []
        try:
            cycle = require_cycle(connection, cycle_id)
            with connection.cursor() as cursor:
                cursor.execute("""SELECT p.project_id FROM projects p
                    JOIN project_groups pg ON pg.group_id=p.group_id WHERE pg.cycle_id=%s""", (cycle_id,))
                project_ids = [row["project_id"] for row in cursor.fetchall()]

                # Deleting projects first lets their foreign-key cascades remove
                # modules, reviews, documents, viva data, and related records.
                cursor.execute("""DELETE p FROM projects p
                    JOIN project_groups pg ON pg.group_id=p.group_id WHERE pg.cycle_id=%s""", (cycle_id,))
                cursor.execute("DELETE FROM group_members WHERE group_id IN (SELECT group_id FROM project_groups WHERE cycle_id=%s)", (cycle_id,))
                cursor.execute("DELETE FROM project_groups WHERE cycle_id=%s", (cycle_id,))
                cursor.execute("DELETE FROM cycle_students WHERE cycle_id=%s", (cycle_id,))
                cursor.execute("DELETE FROM cycle_teachers WHERE cycle_id=%s", (cycle_id,))
                cursor.execute("DELETE FROM project_cycles WHERE cycle_id=%s", (cycle_id,))
            connection.commit()
        except pymysql.MySQLError as exc:
            connection.rollback()
            flash(f"The project cycle could not be deleted: {exc.args[1]}", "error")
            return redirect(url_for("cycle_detail", cycle_id=cycle_id))
        finally:
            connection.close()

        # File removal follows the successful database transaction. Failure to
        # remove an unused local folder never breaks the completed deletion.
        leftover_files = False
        for project_id in project_ids:
            project_upload_folder = app.config["UPLOAD_FOLDER"] / str(project_id)
            if project_upload_folder.exists():
                try:
                    shutil.rmtree(project_upload_folder)
                except OSError:
                    leftover_files = True
        message = f"Project cycle '{cycle['cycle_name']}' and its academic setup were permanently deleted. User accounts were kept."
        if leftover_files:
            message += " Some unused upload files could not be removed."
        flash(message, "success" if not leftover_files else "error")
        return redirect(url_for("cycles"))

    @app.post("/admin/cycles/<int:cycle_id>/enroll")
    @admin_required
    def enroll_in_cycle(cycle_id):
        person_type = request.form.get("person_type")
        ids = request.form.getlist("user_ids")
        target = {"student": ("cycle_students", "student_id"), "teacher": ("cycle_teachers", "teacher_id")}.get(person_type)
        if not target or not ids:
            flash("Choose at least one person to enroll.", "error")
            return redirect(url_for("cycle_detail", cycle_id=cycle_id))
        table, column = target
        connection = get_db()
        try:
            target_cycle = require_cycle(connection, cycle_id)
            enrolled_count = 0
            blocked_students = []
            invalid_accounts = 0
            with connection.cursor() as cursor:
                for user_id in ids:
                    cursor.execute("SELECT 1 FROM users WHERE user_id=%s AND role=%s AND status='active'", (user_id, person_type))
                    if not cursor.fetchone():
                        invalid_accounts += 1
                        continue
                    if person_type == "student":
                        if target_cycle["status"] in {"setup", "active"}:
                            cursor.execute("""
                                SELECT c.cycle_name FROM cycle_students cs
                                JOIN project_cycles c ON c.cycle_id=cs.cycle_id
                                WHERE cs.student_id=%s AND cs.status='enrolled'
                                  AND c.status IN ('setup','active') AND c.end_date >= CURDATE() AND c.cycle_id<>%s LIMIT 1
                            """, (user_id, cycle_id))
                            other_cycle = cursor.fetchone()
                            if other_cycle:
                                blocked_students.append(other_cycle["cycle_name"])
                                continue
                        cursor.execute("""INSERT INTO cycle_students (cycle_id,student_id,status) VALUES (%s,%s,'enrolled')
                            ON DUPLICATE KEY UPDATE status='enrolled'""", (cycle_id,user_id))
                    else:
                        cursor.execute("""INSERT INTO cycle_teachers (cycle_id,teacher_id,status) VALUES (%s,%s,'active')
                            ON DUPLICATE KEY UPDATE status='active'""", (cycle_id,user_id))
                    enrolled_count += 1
            connection.commit()
            if enrolled_count:
                flash(f"{enrolled_count} {person_type}(s) enrolled in this cycle.", "success")
            if blocked_students:
                flash(f"{len(blocked_students)} student(s) were not enrolled because they already belong to an active project cycle.", "error")
            if invalid_accounts:
                flash(f"{invalid_accounts} selection(s) were ignored because the account is inactive or has the wrong role.", "error")
        except pymysql.err.IntegrityError:
            connection.rollback()
            flash("One or more selected accounts are already enrolled.", "error")
        finally:
            connection.close()
        return redirect(url_for("cycle_detail", cycle_id=cycle_id))

    @app.post("/admin/cycles/<int:cycle_id>/withdraw")
    @admin_required
    def withdraw_from_cycle(cycle_id):
        person_type=request.form.get("person_type"); user_id=request.form.get("user_id", type=int)
        if person_type not in {"student","teacher"} or not user_id:
            abort(400)
        connection=get_db()
        try:
            cycle = require_cycle(connection,cycle_id)
            if cycle["status"] == "completed":
                flash("Completed cycles are historical records and cannot be changed. Create a new cycle for further work.", "error")
                return redirect(url_for("cycle_detail", cycle_id=cycle_id))
            with connection.cursor() as cursor:
                if person_type == "student":
                    # An administrator may explicitly remove a student even after a
                    # project begins. Remove only live task ownership first; keep
                    # submitted progress, documents, and change requests as audit history.
                    cursor.execute("""DELETE ma FROM module_assignments ma
                        JOIN project_modules pm ON pm.module_id=ma.module_id
                        JOIN projects p ON p.project_id=pm.project_id
                        JOIN project_groups pg ON pg.group_id=p.group_id
                        WHERE pg.cycle_id=%s AND ma.student_id=%s AND pm.status<>'completed'""", (cycle_id, user_id))
                    removed_assignments = cursor.rowcount
                    cursor.execute("DELETE gm FROM group_members gm JOIN project_groups pg ON pg.group_id=gm.group_id WHERE pg.cycle_id=%s AND gm.student_id=%s", (cycle_id,user_id))
                    removed_membership = cursor.rowcount
                    cursor.execute("UPDATE cycle_students SET status='withdrawn' WHERE cycle_id=%s AND student_id=%s", (cycle_id,user_id))
                    # Keep completed assignments as academic history. Live modules
                    # left without an owner must return to plan review.
                    cursor.execute("""SELECT DISTINCT p.project_id, pg.guide_id
                        FROM projects p
                        JOIN project_groups pg ON pg.group_id=p.group_id
                        JOIN project_modules pm ON pm.project_id=p.project_id
                        WHERE pg.cycle_id=%s AND pm.status<>'completed'
                          AND NOT EXISTS (SELECT 1 FROM module_assignments ma WHERE ma.module_id=pm.module_id)""", (cycle_id,))
                    affected_projects = cursor.fetchall()
                    cursor.execute("""UPDATE project_modules pm
                        JOIN projects p ON p.project_id=pm.project_id
                        JOIN project_groups pg ON pg.group_id=p.group_id
                        SET pm.status='changes_required'
                        WHERE pg.cycle_id=%s AND pm.status<>'completed'
                          AND NOT EXISTS (SELECT 1 FROM module_assignments ma WHERE ma.module_id=pm.module_id)""", (cycle_id,))
                    unassigned_modules = cursor.rowcount
                    for affected_project in affected_projects:
                        if affected_project["guide_id"]:
                            cursor.execute("""INSERT INTO module_plan_reviews (project_id,teacher_id,decision,remarks)
                                VALUES (%s,%s,'changes_required',%s)""",
                                (affected_project["project_id"], affected_project["guide_id"],
                                 "A team member withdrew. Reassign the unassigned module work and submit the revised plan for review."))
                    # A project with no remaining members cannot continue. Keep
                    # its history, but pause its work until a replacement joins
                    # and the team resubmits for guide approval.
                    cursor.execute("""SELECT p.project_id FROM projects p JOIN project_groups pg ON pg.group_id=p.group_id
                        WHERE pg.cycle_id=%s AND p.status<>'completed' AND NOT EXISTS
                          (SELECT 1 FROM group_members gm WHERE gm.group_id=pg.group_id)""", (cycle_id,))
                    empty_project_ids = [row["project_id"] for row in cursor.fetchall()]
                    for empty_project_id in empty_project_ids:
                        cursor.execute("UPDATE projects SET status='changes_required', approved_at=NULL WHERE project_id=%s", (empty_project_id,))
                        cursor.execute("""UPDATE project_modules SET status='changes_required'
                            WHERE project_id=%s AND status<>'completed'""", (empty_project_id,))
                    withdrawal_message = (
                        f"Student withdrawn and removed from {removed_assignments} module assignment(s)."
                        if removed_membership else
                        "Student withdrawn from the cycle. They were not assigned to a group."
                    )
                    if empty_project_ids:
                        withdrawal_message += " The now-empty project is paused; add a replacement student, then resubmit the proposal for guide approval."
                    elif unassigned_modules:
                        withdrawal_message += f" {unassigned_modules} unassigned module(s) now require a revised plan and guide approval."
                else:
                    cursor.execute("""SELECT 1 FROM projects p JOIN project_groups pg ON pg.group_id=p.group_id
                        WHERE pg.cycle_id=%s AND pg.guide_id=%s""", (cycle_id,user_id))
                    if cursor.fetchone():
                        flash("This guide is linked to a submitted project and cannot be withdrawn from this cycle.", "error")
                        return redirect(url_for("cycle_detail", cycle_id=cycle_id))
                    cursor.execute("UPDATE project_groups SET guide_id=NULL WHERE cycle_id=%s AND guide_id=%s", (cycle_id,user_id))
                    cursor.execute("UPDATE cycle_teachers SET status='inactive' WHERE cycle_id=%s AND teacher_id=%s", (cycle_id,user_id))
            connection.commit(); flash(withdrawal_message if person_type == "student" else f"{person_type.title()} withdrawn from this cycle.", "success")
        finally:
            connection.close()
        return redirect(url_for("cycle_detail",cycle_id=cycle_id))

    @app.post("/admin/cycles/<int:cycle_id>/groups")
    @admin_required
    def manage_groups(cycle_id):
        action=request.form.get("action")
        connection=get_db()
        try:
            cycle=require_cycle(connection,cycle_id)
            with connection.cursor() as cursor:
                if action == "rename":
                    group_id=request.form.get("group_id",type=int); name=request.form.get("group_name","").strip()
                    if name:
                        cursor.execute("UPDATE project_groups SET group_name=%s WHERE group_id=%s AND cycle_id=%s", (name,group_id,cycle_id))
                elif action == "move":
                    student_id=request.form.get("student_id",type=int); target_group_id=request.form.get("target_group_id",type=int)
                    if not student_id or not target_group_id:
                        abort(400)
                    cursor.execute("SELECT COUNT(*) AS total FROM projects p JOIN project_groups pg ON pg.group_id=p.group_id WHERE pg.cycle_id=%s", (cycle_id,))
                    if cursor.fetchone()["total"]:
                        flash("Students cannot be moved after a project proposal exists. Keep project membership fixed or create a new cycle.", "error")
                        return redirect(url_for("cycle_detail", cycle_id=cycle_id))
                    cursor.execute("SELECT group_id,status FROM project_groups WHERE group_id=%s AND cycle_id=%s", (target_group_id,cycle_id))
                    target_group = cursor.fetchone()
                    if not target_group:
                        abort(404)
                    if target_group["status"] == "finalized":
                        flash("Groups are finalized and cannot be changed. Create a new cycle for a different group arrangement.", "error")
                        return redirect(url_for("cycle_detail", cycle_id=cycle_id))
                    cursor.execute("""SELECT gm.group_id,pg.status FROM group_members gm JOIN project_groups pg ON pg.group_id=gm.group_id
                        WHERE pg.cycle_id=%s AND gm.student_id=%s""", (cycle_id, student_id))
                    current_group = cursor.fetchone()
                    if not current_group:
                        flash("This student is not currently assigned to a group in this cycle.", "error")
                        return redirect(url_for("cycle_detail", cycle_id=cycle_id))
                    if current_group["group_id"] == target_group_id:
                        flash("The student is already in that group.", "error")
                        return redirect(url_for("cycle_detail", cycle_id=cycle_id))
                    if current_group["status"] == "finalized":
                        flash("Groups are finalized and cannot be changed. Create a new cycle for a different group arrangement.", "error")
                        return redirect(url_for("cycle_detail", cycle_id=cycle_id))
                    cursor.execute("SELECT COUNT(*) AS total FROM group_members WHERE group_id=%s", (target_group_id,))
                    if cursor.fetchone()["total"] >= cycle["maximum_group_size"]:
                        flash(f"The selected group already has the maximum of {cycle['maximum_group_size']} students.", "error")
                        return redirect(url_for("cycle_detail", cycle_id=cycle_id))
                    cursor.execute("DELETE gm FROM group_members gm JOIN project_groups pg ON pg.group_id=gm.group_id WHERE pg.cycle_id=%s AND gm.student_id=%s", (cycle_id,student_id))
                    cursor.execute("INSERT INTO group_members (group_id,student_id) VALUES (%s,%s)", (target_group_id,student_id))
                elif action == "replacement":
                    student_id=request.form.get("student_id",type=int); target_group_id=request.form.get("target_group_id",type=int)
                    if not student_id or not target_group_id:
                        abort(400)
                    if cycle["status"] != "active":
                        flash("Replacement students can be added only while a project cycle is active.", "error")
                        return redirect(url_for("cycle_detail", cycle_id=cycle_id))
                    cursor.execute("SELECT group_id FROM project_groups WHERE group_id=%s AND cycle_id=%s", (target_group_id,cycle_id))
                    if not cursor.fetchone():
                        abort(404)
                    cursor.execute("SELECT COUNT(*) AS total FROM group_members WHERE group_id=%s", (target_group_id,))
                    if cursor.fetchone()["total"] >= cycle["maximum_group_size"]:
                        flash(f"The selected group already has the maximum of {cycle['maximum_group_size']} students.", "error")
                        return redirect(url_for("cycle_detail", cycle_id=cycle_id))
                    cursor.execute("""SELECT 1 FROM cycle_students cs JOIN users u ON u.user_id=cs.student_id
                        WHERE cs.cycle_id=%s AND cs.student_id=%s AND cs.status='enrolled' AND u.role='student' AND u.status='active'""", (cycle_id,student_id))
                    if not cursor.fetchone():
                        flash("Choose an active student enrolled in this project cycle.", "error")
                        return redirect(url_for("cycle_detail", cycle_id=cycle_id))
                    cursor.execute("""SELECT 1 FROM group_members gm JOIN project_groups pg ON pg.group_id=gm.group_id
                        WHERE pg.cycle_id=%s AND gm.student_id=%s""", (cycle_id,student_id))
                    if cursor.fetchone():
                        flash("This student is already assigned to a group in this cycle.", "error")
                        return redirect(url_for("cycle_detail", cycle_id=cycle_id))
                    cursor.execute("""SELECT 1 FROM cycle_students cs JOIN project_cycles c ON c.cycle_id=cs.cycle_id
                        WHERE cs.student_id=%s AND cs.status='enrolled' AND cs.cycle_id<>%s AND c.status IN ('setup','active') AND c.end_date >= CURDATE()""", (student_id,cycle_id))
                    if cursor.fetchone():
                        flash("This student already belongs to another current project cycle.", "error")
                        return redirect(url_for("cycle_detail", cycle_id=cycle_id))
                    cursor.execute("INSERT INTO group_members (group_id,student_id) VALUES (%s,%s)", (target_group_id,student_id))
                    flash("Replacement student added. The guide must assign them to appropriate modules.", "success")
                elif action == "finalize":
                    cursor.execute("UPDATE project_groups SET status='finalized' WHERE cycle_id=%s", (cycle_id,))
                elif action == "regenerate":
                    cursor.execute("SELECT COUNT(*) AS total FROM projects p JOIN project_groups pg ON pg.group_id=p.group_id WHERE pg.cycle_id=%s", (cycle_id,))
                    if cursor.fetchone()["total"]:
                        flash("Groups cannot be regenerated after proposals exist.", "error")
                        return redirect(url_for("cycle_detail",cycle_id=cycle_id))
                    cursor.execute("SELECT COUNT(*) AS total FROM project_groups WHERE cycle_id=%s AND status='finalized'", (cycle_id,))
                    if cursor.fetchone()["total"]:
                        flash("Finalized groups cannot be regenerated. Start a new cycle to create a different group arrangement.", "error")
                        return redirect(url_for("cycle_detail", cycle_id=cycle_id))
                    cursor.execute("DELETE FROM project_groups WHERE cycle_id=%s", (cycle_id,))
                    cursor.execute("""SELECT cs.student_id,u.skills FROM cycle_students cs JOIN users u ON u.user_id=cs.student_id
                        WHERE cs.cycle_id=%s AND cs.status='enrolled' AND u.status='active' ORDER BY u.name,cs.student_id""", (cycle_id,))
                    students = cursor.fetchall()
                    if not students:
                        flash("Enroll active students before regenerating groups.", "error")
                        return redirect(url_for("cycle_detail", cycle_id=cycle_id))
                    create_skill_balanced_groups(cursor, cycle, students)
                else: abort(400)
            connection.commit(); flash("Group settings updated.", "success")
        except pymysql.MySQLError as exc:
            connection.rollback(); flash(f"Group update could not be saved: {exc.args[1]}", "error")
        finally:
            connection.close()
        return redirect(url_for("cycle_detail",cycle_id=cycle_id))

    @app.post("/admin/cycles/<int:cycle_id>/form-groups")
    @admin_required
    def form_groups(cycle_id):
        connection = get_db()
        try:
            cycle = require_cycle(connection, cycle_id)
            with connection.cursor() as cursor:
                cursor.execute("SELECT COUNT(*) AS total FROM project_groups WHERE cycle_id = %s", (cycle_id,))
                if cursor.fetchone()["total"]:
                    flash("Groups already exist for this cycle. Edit them manually rather than overwriting them.", "error")
                    return redirect(url_for("cycle_detail", cycle_id=cycle_id))
                cursor.execute("""
                    SELECT cs.student_id, u.skills FROM cycle_students cs JOIN users u ON u.user_id = cs.student_id
                    WHERE cs.cycle_id = %s AND cs.status = 'enrolled' AND u.status = 'active'
                    ORDER BY u.name, cs.student_id
                """, (cycle_id,))
                students = cursor.fetchall()
                if not students:
                    flash("Enroll active students before forming groups.", "error")
                    return redirect(url_for("cycle_detail", cycle_id=cycle_id))
                group_count = create_skill_balanced_groups(cursor, cycle, students)
            connection.commit()
            flash(f"Created {group_count} balanced proposed group(s).", "success")
        except pymysql.MySQLError as exc:
            connection.rollback()
            flash(f"Groups could not be formed: {exc.args[1]}", "error")
        finally:
            connection.close()
        return redirect(url_for("cycle_detail", cycle_id=cycle_id))

    @app.post("/admin/groups/<int:group_id>/guide")
    @admin_required
    def assign_guide(group_id):
        guide_id = request.form.get("guide_id", type=int)
        connection = get_db()
        try:
            with connection.cursor() as cursor:
                cursor.execute("SELECT cycle_id FROM project_groups WHERE group_id = %s", (group_id,))
                group = cursor.fetchone()
                if not group:
                    abort(404)
                cursor.execute("SELECT 1 FROM projects WHERE group_id=%s", (group_id,))
                if cursor.fetchone():
                    flash("The guide cannot be changed after this group has submitted a project.", "error")
                    return redirect(url_for("cycle_detail", cycle_id=group["cycle_id"]))
                if guide_id is not None:
                    cursor.execute("""
                        SELECT 1 FROM cycle_teachers WHERE cycle_id = %s AND teacher_id = %s AND status = 'active'
                    """, (group["cycle_id"], guide_id))
                    if not cursor.fetchone():
                        flash("Select a teacher enrolled in this project cycle.", "error")
                        return redirect(url_for("cycle_detail", cycle_id=group["cycle_id"]))
                cursor.execute("UPDATE project_groups SET guide_id = %s WHERE group_id = %s", (guide_id, group_id))
            connection.commit()
            flash("Guide allocation updated.", "success")
            cycle_id = group["cycle_id"]
        finally:
            connection.close()
        return redirect(url_for("cycle_detail", cycle_id=cycle_id))

    @app.route("/account", methods=["GET", "POST"])
    @account_required
    def account_settings():
        connection = get_db()
        try:
            if request.method == "POST":
                current_password = request.form.get("current_password", "")
                new_password = request.form.get("new_password", "")
                with connection.cursor() as cursor:
                    cursor.execute("SELECT password_hash FROM users WHERE user_id=%s", (session["user_id"],))
                    account = cursor.fetchone()
                    if not account or not check_password_hash(account["password_hash"], current_password):
                        flash("Your current password is incorrect.", "error")
                    elif len(new_password) < 8:
                        flash("Your new password must contain at least 8 characters.", "error")
                    else:
                        cursor.execute("UPDATE users SET password_hash=%s, force_password_change=FALSE WHERE user_id=%s", (generate_password_hash(new_password), session["user_id"]))
                        session.pop("force_password_change", None)
                        connection.commit()
                        flash("Password updated.", "success")
                return redirect(url_for("account_settings"))
            with connection.cursor() as cursor:
                cursor.execute("SELECT name,email,role,phone_number,created_at FROM users WHERE user_id=%s", (session["user_id"],))
                account = cursor.fetchone()
        finally:
            connection.close()
        return render_template("account_settings.html", account=account)

    @app.get("/admin/monitoring")
    @admin_required
    def admin_monitoring():
        connection = get_db()
        try:
            with connection.cursor() as cursor:
                cursor.execute("""
                    SELECT p.project_id,p.title,p.status,pg.group_name,c.cycle_name,u.name AS guide_name,
                           COUNT(DISTINCT pm.module_id) AS module_count,
                           COUNT(DISTINCT CASE WHEN pm.status='completed' THEN pm.module_id END) AS completed_modules,
                           COUNT(DISTINCT CASE WHEN vm.display_status='delayed' THEN vm.module_id END) AS delayed_modules,
                           COUNT(DISTINCT CASE WHEN latest.status='reviewed' THEN latest.document_id END) AS reviewed_documents
                    FROM projects p JOIN project_groups pg ON pg.group_id=p.group_id
                    JOIN project_cycles c ON c.cycle_id=pg.cycle_id LEFT JOIN users u ON u.user_id=pg.guide_id
                    LEFT JOIN project_modules pm ON pm.project_id=p.project_id
                    LEFT JOIN vw_module_current_progress vm ON vm.module_id=pm.module_id
                    LEFT JOIN documents latest ON latest.project_id=p.project_id AND latest.document_id IN (
                      SELECT MAX(d2.document_id) FROM documents d2 WHERE d2.project_id=p.project_id GROUP BY d2.document_type_id)
                    WHERE p.archived_at IS NULL
                    GROUP BY p.project_id ORDER BY c.start_date DESC,p.updated_at DESC
                """)
                projects = cursor.fetchall()
        finally:
            connection.close()
        return render_template("admin_monitoring.html", projects=projects)

    @app.post("/admin/projects/<int:project_id>/archive")
    @admin_required
    def archive_project(project_id):
        connection = get_db()
        try:
            with connection.cursor() as cursor:
                cursor.execute("""UPDATE projects SET archived_at=CURRENT_TIMESTAMP, archived_by=%s
                    WHERE project_id=%s AND archived_at IS NULL""", (session["user_id"], project_id))
                archived = cursor.rowcount
            connection.commit()
            flash("Project moved to the archive. It can be restored or permanently deleted there." if archived else "Project was not found or is already archived.", "success" if archived else "error")
        finally:
            connection.close()
        return redirect(url_for("admin_monitoring"))

    @app.route("/admin/projects/archive", methods=["GET", "POST"])
    @admin_required
    def archived_projects():
        connection = get_db()
        try:
            if request.method == "POST":
                project_id = request.form.get("project_id", type=int)
                action = request.form.get("action")
                with connection.cursor() as cursor:
                    cursor.execute("SELECT project_id FROM projects WHERE project_id=%s AND archived_at IS NOT NULL", (project_id,))
                    project = cursor.fetchone()
                    if not project:
                        flash("Archived project was not found.", "error")
                    elif action == "restore":
                        cursor.execute("UPDATE projects SET archived_at=NULL, archived_by=NULL WHERE project_id=%s", (project_id,))
                        connection.commit()
                        flash("Project restored to its group.", "success")
                    elif action == "delete":
                        cursor.execute("DELETE FROM projects WHERE project_id=%s AND archived_at IS NOT NULL", (project_id,))
                        deleted = cursor.rowcount
                        connection.commit()
                        if deleted:
                            project_upload_folder = app.config["UPLOAD_FOLDER"] / str(project_id)
                            if project_upload_folder.exists():
                                shutil.rmtree(project_upload_folder)
                            flash("Archived project permanently deleted.", "success")
                        else:
                            flash("Project could not be deleted.", "error")
                    else:
                        flash("Unknown archive action.", "error")
                return redirect(url_for("archived_projects"))
            with connection.cursor() as cursor:
                cursor.execute("""SELECT p.project_id,p.title,p.status,p.archived_at,pg.group_name,c.cycle_name,u.name AS archived_by_name
                    FROM projects p JOIN project_groups pg ON pg.group_id=p.group_id JOIN project_cycles c ON c.cycle_id=pg.cycle_id
                    LEFT JOIN users u ON u.user_id=p.archived_by WHERE p.archived_at IS NOT NULL
                    ORDER BY p.archived_at DESC""")
                projects = cursor.fetchall()
        except pymysql.MySQLError:
            connection.rollback()
            flash("The archive action could not be completed.", "error")
            return redirect(url_for("archived_projects"))
        finally:
            connection.close()
        return render_template("archived_projects.html", projects=projects)

    @app.get("/admin/search")
    @admin_required
    def admin_search():
        query = request.args.get("q", "").strip()
        matches = []
        if query:
            needle = f"%{query}%"
            connection = get_db()
            try:
                with connection.cursor() as cursor:
                    cursor.execute("""
                        SELECT 'Person' AS result_type, name AS title, CONCAT(role, ' · ', email) AS detail, user_id AS result_id
                        FROM users WHERE name LIKE %s OR email LIKE %s
                        UNION ALL
                        SELECT 'Project', title, status, project_id FROM projects WHERE title LIKE %s OR description LIKE %s
                        UNION ALL
                        SELECT 'Group', group_name, 'Project group', group_id FROM project_groups WHERE group_name LIKE %s
                        ORDER BY result_type,title LIMIT 100
                    """, (needle,needle,needle,needle,needle))
                    matches = cursor.fetchall()
            finally:
                connection.close()
        return render_template("admin_search.html", query=query, matches=matches)

    @app.get("/admin/reports/<report_name>")
    @admin_required
    def admin_report(report_name):
        reports = {
            "students": ("students_report.csv", "SELECT name,email,status,created_at FROM users WHERE role='student' ORDER BY name"),
            "faculty": ("faculty_report.csv", "SELECT name,email,status,created_at FROM users WHERE role='teacher' ORDER BY name"),
            "groups": ("groups_report.csv", "SELECT c.cycle_name,pg.group_name,COALESCE(u.name,'Unassigned') AS guide,pg.status FROM project_groups pg JOIN project_cycles c ON c.cycle_id=pg.cycle_id LEFT JOIN users u ON u.user_id=pg.guide_id ORDER BY c.cycle_name,pg.group_name"),
            "projects": ("projects_report.csv", "SELECT p.title,p.status,pg.group_name,c.cycle_name FROM projects p JOIN project_groups pg ON pg.group_id=p.group_id JOIN project_cycles c ON c.cycle_id=pg.cycle_id ORDER BY c.cycle_name,p.title"),
            "reviews": ("reviews_report.csv", "SELECT p.title,rs.review_name,rs.scheduled_date,pr.status,pr.remarks FROM review_schedules rs LEFT JOIN project_reviews pr ON pr.schedule_id=rs.schedule_id LEFT JOIN projects p ON p.project_id=pr.project_id ORDER BY rs.scheduled_date"),
            "documents": ("documentation_report.csv", "SELECT p.title,dt.document_name,d.version_number,d.status,d.uploaded_at FROM documents d JOIN projects p ON p.project_id=d.project_id JOIN document_types dt ON dt.document_type_id=d.document_type_id ORDER BY p.title,dt.document_name,d.version_number"),
        }
        if report_name not in reports:
            abort(404)
        filename, sql = reports[report_name]
        connection = get_db()
        try:
            with connection.cursor() as cursor:
                cursor.execute(sql); rows=cursor.fetchall()
        finally:
            connection.close()
        def csv_safe(value):
            value = str(value) if value is not None else ""
            return "'" + value if value[:1] in {"=", "+", "-", "@"} else value

        output = io.StringIO(); writer = csv.writer(output)
        if rows:
            writer.writerow([csv_safe(key) for key in rows[0].keys()])
            writer.writerows([[csv_safe(value) for value in row.values()] for row in rows])
        return Response(output.getvalue(), mimetype="text/csv", headers={"Content-Disposition": f"attachment; filename={filename}"})

    @app.route("/admin/resources", methods=["GET", "POST"])
    @admin_required
    def admin_resources():
        connection = get_db()
        try:
            if request.method == "POST":
                action=request.form.get("action")
                saved = False
                with connection.cursor() as cursor:
                    if action == "create":
                        title=request.form.get("title","").strip(); url=request.form.get("resource_url","").strip()
                        resource_type=request.form.get("resource_type","link")
                        if title and url and resource_type in {"link","document","video","other"}:
                            cursor.execute("""INSERT INTO learning_resources (title,description,resource_url,resource_type,active,created_by)
                                VALUES (%s,%s,%s,%s,%s,%s)""", (title,request.form.get("description","").strip() or None,url,resource_type,request.form.get("active")=="on",session["user_id"]))
                            saved = True
                    elif action == "update":
                        resource_id=request.form.get("resource_id",type=int); title=request.form.get("title","").strip(); url=request.form.get("resource_url","").strip()
                        resource_type=request.form.get("resource_type","link")
                        if resource_id and title and url and resource_type in {"link","document","video","other"}:
                            cursor.execute("""UPDATE learning_resources SET title=%s,description=%s,resource_url=%s,resource_type=%s,active=%s
                                WHERE resource_id=%s""", (title,request.form.get("description","").strip() or None,url,resource_type,request.form.get("active")=="on",resource_id))
                            saved = cursor.rowcount > 0
                    elif action == "delete":
                        cursor.execute("DELETE FROM learning_resources WHERE resource_id=%s", (request.form.get("resource_id",type=int),))
                        saved = cursor.rowcount > 0
                connection.commit()
                flash("Learning resources updated." if saved else "No learning resource was changed. Check the submitted details.", "success" if saved else "error")
                return redirect(url_for("admin_resources"))
            with connection.cursor() as cursor:
                cursor.execute("""SELECT lr.*,u.name AS created_by_name FROM learning_resources lr
                    JOIN users u ON u.user_id=lr.created_by ORDER BY lr.created_at DESC,lr.resource_id DESC""")
                resources=cursor.fetchall()
        finally:
            connection.close()
        return render_template("admin_resources.html", resources=resources)

    @app.route("/admin/support-requests", methods=["GET", "POST"])
    @admin_required
    def admin_support_requests():
        connection=get_db()
        try:
            if request.method == "POST":
                request_id=request.form.get("support_request_id",type=int); status=request.form.get("status")
                saved = False
                if request_id and status in {"open","resolved","closed"}:
                    with connection.cursor() as cursor:
                        cursor.execute("""UPDATE faculty_support_requests SET status=%s,admin_response=%s,responded_at=CURRENT_TIMESTAMP
                            WHERE support_request_id=%s""", (status,request.form.get("admin_response","").strip() or None,request_id))
                        saved = cursor.rowcount > 0
                    connection.commit()
                flash("Faculty support request updated." if saved else "No support request was changed. Check the submitted details.", "success" if saved else "error")
                return redirect(url_for("admin_support_requests"))
            with connection.cursor() as cursor:
                cursor.execute("""SELECT fsr.*,u.name AS teacher_name,u.email AS teacher_email FROM faculty_support_requests fsr
                    JOIN users u ON u.user_id=fsr.teacher_id ORDER BY (fsr.status='open') DESC,fsr.created_at DESC""")
                requests=cursor.fetchall()
        finally:
            connection.close()
        return render_template("admin_support_requests.html", requests=requests)

    @app.route("/faculty")
    @teacher_required
    def teacher_dashboard():
        connection = get_db()
        try:
            with connection.cursor() as cursor:
                cursor.execute("""
                    SELECT p.project_id, p.title, p.status, ap.title AS archived_title, pg.group_name, c.cycle_name,
                           COUNT(DISTINCT pm.module_id) AS module_count,
                           SUM(pm.status = 'submitted_for_review') AS pending_modules
                    FROM project_groups pg JOIN project_cycles c ON c.cycle_id = pg.cycle_id
                    LEFT JOIN projects p ON p.group_id = pg.group_id AND p.archived_at IS NULL
                    LEFT JOIN projects ap ON ap.group_id = pg.group_id AND ap.archived_at IS NOT NULL
                    LEFT JOIN project_modules pm ON pm.project_id = p.project_id
                    WHERE pg.guide_id = %s GROUP BY pg.group_id, p.project_id, ap.project_id ORDER BY c.start_date DESC, pg.group_name
                """, (session["user_id"],))
                projects = cursor.fetchall()
                cursor.execute("""SELECT COUNT(*) AS total FROM documents d JOIN projects p ON p.project_id=d.project_id
                    JOIN project_groups pg ON pg.group_id=p.group_id WHERE pg.guide_id=%s AND p.archived_at IS NULL AND d.status='pending_review'""", (session["user_id"],))
                pending_documents = cursor.fetchone()["total"]
                cursor.execute("""SELECT rs.review_name, rs.scheduled_date, p.title FROM review_schedules rs
                    JOIN project_groups pg ON pg.cycle_id=rs.cycle_id JOIN projects p ON p.group_id=pg.group_id
                    WHERE pg.guide_id=%s AND p.archived_at IS NULL AND rs.scheduled_date >= CURDATE() ORDER BY rs.scheduled_date LIMIT 5""", (session["user_id"],))
                upcoming_reviews = cursor.fetchall()
        finally:
            connection.close()
        return render_template("faculty_dashboard.html", projects=projects, pending_documents=pending_documents,
                               upcoming_reviews=upcoming_reviews)

    @app.route("/faculty/support-requests", methods=["GET", "POST"])
    @teacher_required
    def teacher_support_requests():
        connection=get_db()
        try:
            if request.method == "POST":
                subject=request.form.get("subject","").strip(); message=request.form.get("message","").strip()
                if subject and message:
                    with connection.cursor() as cursor:
                        cursor.execute("INSERT INTO faculty_support_requests (teacher_id,subject,message) VALUES (%s,%s,%s)", (session["user_id"],subject,message))
                    connection.commit(); flash("Support request sent to the administrator.","success")
                    return redirect(url_for("teacher_support_requests"))
                flash("Enter both a subject and a message.","error")
            with connection.cursor() as cursor:
                cursor.execute("""SELECT * FROM faculty_support_requests WHERE teacher_id=%s
                    ORDER BY created_at DESC,support_request_id DESC""", (session["user_id"],))
                requests=cursor.fetchall()
        finally:
            connection.close()
        return render_template("faculty_support_requests.html", requests=requests)

    @app.route("/faculty/projects/<int:project_id>", methods=["GET", "POST"])
    @teacher_required
    def teacher_project_detail(project_id):
        connection = get_db()
        plan_approved = False
        completion_gaps = []
        try:
            project = teacher_project(connection, session["user_id"], project_id)
            if not project:
                flash("This project is unavailable because it was archived or deleted by the administrator.", "error")
                return redirect(url_for("teacher_dashboard"))
            if request.method == "POST":
                if project["status"] == "completed":
                    flash("This project is completed and its recorded proposal, modules, reviews, and result are read-only.", "error")
                    return redirect(url_for("teacher_project_detail", project_id=project_id))
                action = request.form.get("action")
                decision = request.form.get("decision")
                remarks = request.form.get("remarks", "").strip() or None
                success_message = "Faculty decision saved."
                saved = False
                validation_error = False
                with connection.cursor() as cursor:
                    if action == "proposal" and decision in {"approved", "changes_required", "rejected"}:
                        if project["status"] == "submitted":
                            cursor.execute("INSERT INTO project_proposal_reviews (project_id, teacher_id, decision, remarks) VALUES (%s,%s,%s,%s)", (project_id, session["user_id"], decision, remarks))
                            cursor.execute("UPDATE projects SET status=%s, approved_at=IF(%s='approved',CURRENT_TIMESTAMP,NULL) WHERE project_id=%s", (decision, decision, project_id))
                            saved = True
                        else:
                            flash("This proposal has already been decided. The students must resubmit it before another proposal review.", "error")
                            validation_error = True
                    elif action == "reopen_proposal":
                        if project["status"] != "approved":
                            flash("Only an approved proposal can be reopened for revision.", "error")
                            validation_error = True
                        elif not remarks:
                            flash("Explain the revision required before reopening this proposal.", "error")
                            validation_error = True
                        else:
                            # Reopening sends the proposal back through the normal student
                            # revision and faculty re-review process. A scope change also
                            # invalidates any earlier module-plan approval.
                            cursor.execute("INSERT INTO project_proposal_reviews (project_id, teacher_id, decision, remarks) VALUES (%s,%s,'changes_required',%s)", (project_id, session["user_id"], remarks))
                            cursor.execute("UPDATE projects SET status='changes_required', approved_at=NULL WHERE project_id=%s", (project_id,))
                            cursor.execute("SELECT COUNT(*) AS total FROM project_modules WHERE project_id=%s", (project_id,))
                            if cursor.fetchone()["total"]:
                                cursor.execute("INSERT INTO module_plan_reviews (project_id, teacher_id, decision, remarks) VALUES (%s,%s,'changes_required',%s)", (project_id, session["user_id"], "Proposal revision requested; review the module plan again after the revised proposal is approved."))
                            success_message = "Proposal reopened for student revision. It will return to you for a new review after resubmission."
                            saved = True
                    elif action == "plan" and decision in {"approved", "changes_required"}:
                        cursor.execute("SELECT COUNT(*) AS total FROM project_modules WHERE project_id=%s", (project_id,))
                        module_total = cursor.fetchone()["total"]
                        if project["status"] != "approved":
                            flash("Approve the current proposal before reviewing its module plan.", "error")
                            validation_error = True
                        elif project_module_plan_is_approved(connection, project_id):
                            flash("The module plan is already approved. Use a change request if its scope or assignments need to change.", "error")
                            validation_error = True
                        elif not module_total:
                            flash("The students must add at least one module before you can review the module plan.", "error")
                            validation_error = True
                        elif decision == "approved":
                            cursor.execute("""SELECT COUNT(*) AS total FROM project_modules pm
                                WHERE pm.project_id=%s AND NOT EXISTS
                                  (SELECT 1 FROM module_assignments ma WHERE ma.module_id=pm.module_id)""", (project_id,))
                            if cursor.fetchone()["total"]:
                                flash("Assign at least one student to every module before approving the module plan.", "error")
                                validation_error = True
                            else:
                                cursor.execute("INSERT INTO module_plan_reviews (project_id, teacher_id, decision, remarks) VALUES (%s,%s,%s,%s)", (project_id, session["user_id"], decision, remarks))
                                saved = True
                        else:
                            cursor.execute("INSERT INTO module_plan_reviews (project_id, teacher_id, decision, remarks) VALUES (%s,%s,%s,%s)", (project_id, session["user_id"], decision, remarks))
                            saved = True
                    elif action == "module" and decision in {"completed", "changes_required"}:
                        module_id = request.form.get("module_id", type=int)
                        cursor.execute("SELECT status FROM project_modules WHERE module_id=%s AND project_id=%s", (module_id, project_id))
                        module_record = cursor.fetchone()
                        if not module_record:
                            flash("That module is not part of this project.", "error")
                            validation_error = True
                        elif module_record["status"] == "completed":
                            flash("A completed module is part of the academic record and cannot be changed.", "error")
                            validation_error = True
                        elif not project_module_plan_is_approved(connection, project_id):
                            flash("Approve the module plan before completing module work.", "error")
                            validation_error = True
                        elif decision == "completed" and module_record["status"] != "submitted_for_review":
                            flash("A module can be completed only after the assigned student submits it for guide review.", "error")
                            validation_error = True
                        else:
                            cursor.execute("INSERT INTO module_reviews (module_id,teacher_id,decision,remarks) VALUES (%s,%s,%s,%s)", (module_id,session["user_id"],decision,remarks))
                            cursor.execute("UPDATE project_modules SET status=%s WHERE module_id=%s", (decision,module_id))
                            saved = True
                    elif action == "document" and decision in {"reviewed", "changes_required"}:
                        document_id = request.form.get("document_id", type=int)
                        cursor.execute("SELECT 1 FROM documents WHERE document_id=%s AND project_id=%s", (document_id,project_id))
                        if cursor.fetchone():
                            cursor.execute("INSERT INTO document_reviews (document_id,teacher_id,decision,remarks) VALUES (%s,%s,%s,%s)", (document_id,session["user_id"],decision,remarks))
                            cursor.execute("UPDATE documents SET status=%s WHERE document_id=%s", (decision,document_id))
                            saved = True
                    elif action == "change" and decision in {"approved", "rejected"}:
                        request_id = request.form.get("request_id", type=int)
                        cursor.execute("""SELECT cr.request_type,cr.module_id,pm.status AS module_status
                            FROM change_requests cr LEFT JOIN project_modules pm ON pm.module_id=cr.module_id
                            WHERE cr.request_id=%s AND cr.project_id=%s AND cr.status='pending'""", (request_id,project_id))
                        change_request = cursor.fetchone()
                        if not change_request:
                            flash("That change request is no longer pending.", "error")
                            validation_error = True
                        elif (decision == "approved" and change_request["request_type"] == "reassign"
                              and change_request["module_status"] in {"pending", "in_progress", "changes_required", "delayed"}):
                            cursor.execute("SELECT student_id FROM change_request_assignment_targets WHERE request_id=%s", (request_id,))
                            target_ids = {row["student_id"] for row in cursor.fetchall()}
                            cursor.execute("SELECT student_id FROM group_members WHERE group_id=%s", (project["group_id"],))
                            current_member_ids = {row["student_id"] for row in cursor.fetchall()}
                            cursor.execute("SELECT 1 FROM project_modules WHERE module_id=%s AND project_id=%s", (change_request["module_id"], project_id))
                            if not target_ids or not target_ids.issubset(current_member_ids) or not cursor.fetchone():
                                flash("The requested reassignment is no longer valid because its module or team membership changed.", "error")
                                validation_error = True
                            else:
                                cursor.execute("DELETE FROM module_assignments WHERE module_id=%s", (change_request["module_id"],))
                                for student_id in target_ids:
                                    cursor.execute("INSERT INTO module_assignments (module_id,student_id) VALUES (%s,%s)", (change_request["module_id"],student_id))
                                cursor.execute("UPDATE change_requests SET status='approved',teacher_remark=%s,decided_at=CURRENT_TIMESTAMP WHERE request_id=%s", (remarks,request_id))
                                success_message = "Reassignment approved and applied to the module."
                                saved = True
                        elif decision == "approved" and change_request["request_type"] == "reassign":
                            flash("A submitted or completed module cannot be reassigned. Return it for corrections first if work must change.", "error")
                            validation_error = True
                        elif decision == "approved":
                            flash("Only structured reassignment requests can be approved. Reject this older request and create a reassignment request if appropriate.", "error")
                            validation_error = True
                        else:
                            cursor.execute("UPDATE change_requests SET status=%s,teacher_remark=%s,decided_at=CURRENT_TIMESTAMP WHERE request_id=%s AND project_id=%s", (decision,remarks,request_id,project_id))
                            saved = cursor.rowcount > 0
                            if decision == "approved":
                                success_message = "Change request approved. Complete the authorised module, scope, or deadline change from its management screen."
                    elif action == "final" and decision in {"ready", "corrections_required"}:
                        gaps = finalization_gaps(connection, project_id, project["cycle_id"])
                        if decision == "ready" and gaps:
                            flash("Final review cannot be recorded yet. Complete: " + ", ".join(gaps) + ".", "error")
                            validation_error = True
                        else:
                            cursor.execute("INSERT INTO final_reviews (project_id,teacher_id,status,remarks) VALUES (%s,%s,%s,%s)", (project_id,session["user_id"],decision,remarks))
                            cursor.execute("UPDATE projects SET status=%s WHERE project_id=%s", ("ready_for_examination" if decision == "ready" else "corrections_required",project_id))
                            saved = True
                    elif action == "result" and decision in {"published", "withheld"}:
                        gaps = finalization_gaps(connection, project_id, project["cycle_id"])
                        result_text = request.form.get("result_text", "").strip()
                        if project["status"] != "ready_for_examination":
                            flash("Record a successful final review before saving a final result.", "error")
                            validation_error = True
                        elif gaps:
                            flash("Final result cannot be saved yet. Complete: " + ", ".join(gaps) + ".", "error")
                            validation_error = True
                        elif not result_text:
                            flash("Enter the final result message before saving.", "error")
                            validation_error = True
                        else:
                            cursor.execute("""INSERT INTO final_results (project_id,teacher_id,result_status,result_text,published_at)
                                VALUES (%s,%s,%s,%s,IF(%s='published',CURRENT_TIMESTAMP,NULL))
                                ON DUPLICATE KEY UPDATE teacher_id=VALUES(teacher_id),result_status=VALUES(result_status),
                                result_text=VALUES(result_text),published_at=VALUES(published_at)""",
                                (project_id,session["user_id"],decision,result_text,decision))
                            if decision == "published":
                                cursor.execute("UPDATE projects SET status='completed' WHERE project_id=%s", (project_id,))
                            saved = True
                    elif action == "review":
                        schedule_id = request.form.get("schedule_id", type=int)
                        review_status = request.form.get("review_status")
                        if review_status in {"reviewed", "corrections_required", "satisfactory"}:
                            cursor.execute("SELECT 1 FROM review_schedules WHERE schedule_id=%s AND cycle_id=%s", (schedule_id, project["cycle_id"]))
                            if cursor.fetchone():
                                cursor.execute("""INSERT INTO project_reviews (project_id,schedule_id,teacher_id,review_date,status,progress_summary,remarks,confirmed_at)
                                    VALUES (%s,%s,%s,CURDATE(),%s,%s,%s,CURRENT_TIMESTAMP)
                                    ON DUPLICATE KEY UPDATE teacher_id=VALUES(teacher_id),review_date=VALUES(review_date),status=VALUES(status),progress_summary=VALUES(progress_summary),remarks=VALUES(remarks),confirmed_at=CURRENT_TIMESTAMP""", (project_id,schedule_id,session["user_id"],review_status,request.form.get("summary","").strip() or None,remarks))
                                saved = True
                            else:
                                flash("That review schedule does not belong to this project cycle.", "error")
                                validation_error = True
                    elif action == "checklist":
                        item_id = request.form.get("item_id", type=int)
                        cursor.execute("SELECT 1 FROM viva_checklist_items WHERE checklist_item_id=%s AND active=TRUE", (item_id,))
                        if cursor.fetchone():
                            cursor.execute("""INSERT INTO project_checklist_status (project_id,checklist_item_id,status,verified_by)
                                VALUES (%s,%s,'completed',%s) ON DUPLICATE KEY UPDATE status='completed',verified_by=VALUES(verified_by)""", (project_id,item_id,session["user_id"]))
                            saved = True
                        else:
                            flash("That checklist item is not available.", "error")
                            validation_error = True
                connection.commit()
                if saved:
                    flash(success_message, "success")
                elif not validation_error:
                    flash("No faculty decision was saved. Check the submitted details.", "error")
                return redirect(url_for("teacher_project_detail", project_id=project_id))
            with connection.cursor() as cursor:
                cursor.execute("SELECT u.user_id,u.name,u.email,u.skills FROM group_members gm JOIN users u ON u.user_id=gm.student_id WHERE gm.group_id=%s ORDER BY u.name", (project["group_id"],)); members=cursor.fetchall()
                cursor.execute("""SELECT vm.*, assignments.assigned_ids, assignments.assigned_names
                    FROM vw_module_current_progress vm
                    LEFT JOIN (
                        SELECT ma.module_id, GROUP_CONCAT(ma.student_id) AS assigned_ids,
                               GROUP_CONCAT(u.name ORDER BY u.name SEPARATOR ', ') AS assigned_names
                        FROM module_assignments ma JOIN users u ON u.user_id=ma.student_id
                        GROUP BY ma.module_id
                    ) assignments ON assignments.module_id=vm.module_id
                    WHERE vm.project_id=%s ORDER BY vm.deadline""", (project_id,)); modules=cursor.fetchall()
                cursor.execute("SELECT d.*,dt.document_name FROM documents d JOIN document_types dt ON dt.document_type_id=d.document_type_id WHERE d.project_id=%s ORDER BY d.uploaded_at DESC", (project_id,)); documents=cursor.fetchall()
                cursor.execute("""SELECT cr.*, targets.target_names FROM change_requests cr
                    LEFT JOIN (SELECT crat.request_id, GROUP_CONCAT(u.name ORDER BY u.name SEPARATOR ', ') AS target_names
                      FROM change_request_assignment_targets crat JOIN users u ON u.user_id=crat.student_id
                      GROUP BY crat.request_id) targets ON targets.request_id=cr.request_id
                    WHERE cr.project_id=%s AND cr.status='pending' ORDER BY cr.created_at DESC""", (project_id,)); changes=cursor.fetchall()
                cursor.execute("""SELECT rs.*, pr.status AS review_status, pr.progress_summary, pr.remarks AS review_remarks
                    FROM review_schedules rs LEFT JOIN project_reviews pr
                      ON pr.schedule_id=rs.schedule_id AND pr.project_id=%s
                    WHERE rs.cycle_id=%s ORDER BY rs.scheduled_date""", (project_id, project["cycle_id"])); schedules=cursor.fetchall()
                cursor.execute("SELECT sa.*,p.title AS similar_title FROM similarity_alerts sa JOIN projects p ON p.project_id=sa.similar_project_id WHERE sa.new_project_id=%s", (project_id,)); alerts=cursor.fetchall()
                cursor.execute("SELECT checklist_item_id,item_name,description FROM viva_checklist_items WHERE active=TRUE ORDER BY checklist_item_id"); checklist=cursor.fetchall()
                cursor.execute("SELECT decision,remarks,reviewed_at FROM project_proposal_reviews WHERE project_id=%s ORDER BY reviewed_at DESC", (project_id,)); proposal_history=cursor.fetchall()
                cursor.execute("SELECT result_status,result_text,published_at FROM final_results WHERE project_id=%s", (project_id,)); final_result=cursor.fetchone()
                plan_approved = project_module_plan_is_approved(connection, project_id)
                completion_gaps = finalization_gaps(connection, project_id, project["cycle_id"])
        finally:
            connection.close()
        assignments_by_module = {
            module["module_id"]: {int(student_id) for student_id in (module["assigned_ids"] or "").split(",") if student_id}
            for module in modules
        }
        return render_template("faculty_project.html", project=project, members=members, modules=modules, documents=documents,
                               changes=changes, schedules=schedules, alerts=alerts, checklist=checklist,
                               proposal_history=proposal_history, assignments_by_module=assignments_by_module,
                               final_result=final_result, proposal_review_allowed=project["status"] == "submitted",
                               proposal_reopen_allowed=project["status"] == "approved",
                               plan_review_allowed=project["status"] == "approved",
                               plan_approved=plan_approved,
                               completion_gaps=completion_gaps,
                               project_locked=project["status"] == "completed")

    @app.post("/faculty/projects/<int:project_id>/modules/<int:module_id>/assignments")
    @teacher_required
    def teacher_module_assignments(project_id, module_id):
        connection=get_db()
        try:
            project=teacher_project(connection,session["user_id"],project_id)
            if not project:
                flash("This project is unavailable because it was archived or deleted by the administrator.", "error")
                return redirect(url_for("teacher_dashboard"))
            if project["status"] == "completed":
                flash("Assignments cannot be changed after a project is completed.", "error")
                return redirect(url_for("teacher_project_detail", project_id=project_id))
            if project_module_plan_is_approved(connection, project_id):
                flash("The approved plan cannot be reassigned directly. Use a student change request and approve it from the project workspace.", "error")
                return redirect(url_for("teacher_project_detail", project_id=project_id))
            selected={int(student_id) for student_id in request.form.getlist("student_ids") if student_id.isdigit()}
            with connection.cursor() as cursor:
                cursor.execute("SELECT student_id FROM group_members WHERE group_id=%s", (project["group_id"],))
                member_ids={row["student_id"] for row in cursor.fetchall()}
                cursor.execute("SELECT status FROM project_modules WHERE module_id=%s AND project_id=%s", (module_id,project_id))
                module_record=cursor.fetchone()
                if not module_record:
                    abort(404)
                if module_record["status"] == "completed":
                    flash("Completed module assignments are part of the academic record and cannot be changed.", "error")
                    return redirect(url_for("teacher_project_detail", project_id=project_id))
                if not selected.issubset(member_ids):
                    flash("One or more selected students are no longer members of this group. Refresh the project workspace and assign current members only.", "error")
                    return redirect(url_for("teacher_project_detail", project_id=project_id))
                cursor.execute("DELETE FROM module_assignments WHERE module_id=%s", (module_id,))
                for student_id in selected:
                    cursor.execute("INSERT INTO module_assignments (module_id,student_id) VALUES (%s,%s)", (module_id,student_id))
            connection.commit(); flash("Faculty module assignments saved.","success")
        finally:
            connection.close()
        return redirect(url_for("teacher_project_detail",project_id=project_id))

    @app.get("/faculty/documents/<int:document_id>/download")
    @teacher_required
    def teacher_download_document(document_id):
        connection=get_db()
        try:
            with connection.cursor() as cursor:
                cursor.execute("""SELECT d.file_path FROM documents d JOIN projects p ON p.project_id=d.project_id
                    JOIN project_groups pg ON pg.group_id=p.group_id WHERE d.document_id=%s AND pg.guide_id=%s""", (document_id,session["user_id"]))
                document=cursor.fetchone()
        finally:
            connection.close()
        if not document: abort(404)
        return send_from_directory(app.config["UPLOAD_FOLDER"],document["file_path"],as_attachment=True)

    @app.route("/faculty/projects/<int:project_id>/viva-questions", methods=["GET", "POST"])
    @teacher_required
    def teacher_viva_questions(project_id):
        connection=get_db()
        try:
            project=teacher_project(connection,session["user_id"],project_id)
            if not project:
                flash("This project is unavailable because it was archived or deleted by the administrator.", "error")
                return redirect(url_for("teacher_dashboard"))
            if request.method == "POST":
                action=request.form.get("action"); question_id=request.form.get("question_id",type=int)
                saved = False
                with connection.cursor() as cursor:
                    if action in {"add","update"}:
                        question=request.form.get("question_text","").strip(); answer=request.form.get("answer_text","").strip() or None; question_type=request.form.get("question_type")
                        module_id=request.form.get("module_id",type=int) or None
                        cursor.execute("SELECT 1 FROM project_modules WHERE module_id=%s AND project_id=%s", (module_id,project_id)) if module_id else None
                        if question and question_type in {"general","module_based"} and (not module_id or cursor.fetchone()):
                            if action == "add":
                                cursor.execute("INSERT INTO viva_questions (project_id,module_id,teacher_id,question_text,answer_text,question_type) VALUES (%s,%s,%s,%s,%s,%s)", (project_id,module_id,session["user_id"],question,answer,question_type))
                                saved = True
                            else:
                                cursor.execute("UPDATE viva_questions SET module_id=%s,question_text=%s,answer_text=%s,question_type=%s WHERE question_id=%s AND project_id=%s AND teacher_id=%s", (module_id,question,answer,question_type,question_id,project_id,session["user_id"]))
                                saved = cursor.rowcount > 0
                    elif action == "delete":
                        cursor.execute("DELETE FROM viva_questions WHERE question_id=%s AND project_id=%s AND teacher_id=%s", (question_id,project_id,session["user_id"]))
                        saved = cursor.rowcount > 0
                connection.commit()
                flash("Viva questions updated." if saved else "No viva question was changed. Check the submitted details.", "success" if saved else "error")
                return redirect(url_for("teacher_viva_questions",project_id=project_id))
            with connection.cursor() as cursor:
                cursor.execute("SELECT module_id,module_name FROM project_modules WHERE project_id=%s ORDER BY module_name",(project_id,)); modules=cursor.fetchall()
                cursor.execute("SELECT vq.*,pm.module_name FROM viva_questions vq LEFT JOIN project_modules pm ON pm.module_id=vq.module_id WHERE vq.project_id=%s AND vq.teacher_id=%s ORDER BY vq.created_at DESC",(project_id,session["user_id"])); questions=cursor.fetchall()
        finally:
            connection.close()
        return render_template("faculty_questions.html",project=project,modules=modules,questions=questions)

    @app.get("/faculty/projects/<int:project_id>/final-review-sheet")
    @teacher_required
    def teacher_final_review_sheet(project_id):
        connection=get_db()
        try:
            project=teacher_project(connection,session["user_id"],project_id)
            if not project:
                flash("This project is unavailable because it was archived or deleted by the administrator.", "error")
                return redirect(url_for("teacher_dashboard"))
            with connection.cursor() as cursor:
                cursor.execute("SELECT u.name FROM group_members gm JOIN users u ON u.user_id=gm.student_id WHERE gm.group_id=%s ORDER BY u.name",(project["group_id"],)); members=cursor.fetchall()
                cursor.execute("SELECT rs.review_name,rs.scheduled_date,pr.review_date,pr.status,pr.remarks,pr.confirmed_at FROM review_schedules rs LEFT JOIN project_reviews pr ON pr.schedule_id=rs.schedule_id AND pr.project_id=%s WHERE rs.cycle_id=%s ORDER BY rs.scheduled_date",(project_id,project["cycle_id"])); reviews=cursor.fetchall()
                cursor.execute("SELECT fr.status,fr.remarks,fr.reviewed_at,u.name AS teacher_name FROM final_reviews fr JOIN users u ON u.user_id=fr.teacher_id WHERE fr.project_id=%s ORDER BY fr.reviewed_at DESC LIMIT 1",(project_id,)); final_review=cursor.fetchone()
            modules, documents, readiness, final_result = final_review_details(connection, project_id, project["cycle_id"])
        finally:
            connection.close()
        return render_template("final_review_sheet.html",group=project,project=project,members=members,reviews=reviews,final_review=final_review,
                               modules=modules,documents=documents,readiness=readiness,final_result=final_result)

    return app


if __name__ == "__main__":
    # Local development server: disabling the reloader avoids a second process
    # being spawned and keeps the desktop-browser connection stable.
    create_app().run(host="127.0.0.1", port=5000, debug=False)
