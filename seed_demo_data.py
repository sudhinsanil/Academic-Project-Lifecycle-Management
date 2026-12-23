"""Create a safe, self-contained showcase for the Faculty Demo account.

It deliberately changes only the cycle named DEMO_CYCLE. Running it again
resets that one demonstration cycle and recreates the same five examples; it
does not change real users, cycles, groups, or projects.
"""

from pathlib import Path

import pymysql
from werkzeug.security import generate_password_hash

from app import create_app


app = create_app()
DEMO_CYCLE = "Faculty Project Showcase - Semester 5"
SETUP_CYCLE = "Faculty Project Showcase - Semester 6 Setup"
COMPLETED_CYCLE = "Faculty Project Showcase - Semester 4 Completed"
LEGACY_DEMO_CYCLE = "MCA Mini Project 2026 - Demo"
FACULTY = ("Faculty Demo", "faculty.demo@academic.local", "Faculty@123", "teacher")
STUDENTS = (
    ("Student Demo One", "student1.demo@academic.local", "Student@123", "student"),
    ("Student Demo Two", "student2.demo@academic.local", "Student@123", "student"),
    ("Student Demo Three", "student3.demo@academic.local", "Student@123", "student"),
    ("Student Demo Four", "student4.demo@academic.local", "Student@123", "student"),
    ("Student Demo Five", "student5.demo@academic.local", "Student@123", "student"),
    ("Student Demo Six", "student6.demo@academic.local", "Student@123", "student"),
    ("Student Demo Seven", "student7.demo@academic.local", "Student@123", "student"),
    ("Student Demo Eight", "student8.demo@academic.local", "Student@123", "student"),
)

SHOWCASE_SKILLS = (
    "Python, SQL, requirements analysis",
    "Flask, MySQL, analytics",
    "Python, Flask, MySQL, workflow design",
    "UX research, documentation, testing",
    "JavaScript, API design, testing",
    "Python, documentation, presentation",
    "Flask, SQL, testing, presentation",
    "Python, Flask, MySQL, quality assurance",
)


def connection():
    return pymysql.connect(
        host=app.config["MYSQL_HOST"], port=app.config["MYSQL_PORT"],
        user=app.config["MYSQL_USER"], password=app.config["MYSQL_PASSWORD"],
        database=app.config["MYSQL_DATABASE"], charset="utf8mb4",
        cursorclass=pymysql.cursors.DictCursor, autocommit=False,
    )


def get_or_create_user(cursor, name, email, password, role):
    cursor.execute("SELECT user_id FROM users WHERE email=%s", (email,))
    row = cursor.fetchone()
    if row:
        return row["user_id"]
    cursor.execute(
        "INSERT INTO users (name,email,password_hash,role,status) VALUES (%s,%s,%s,%s,'active')",
        (name, email, generate_password_hash(password), role),
    )
    return cursor.lastrowid


def remove_cycle_contents(cursor, cycle_id):
    """Remove dependent records belonging only to a previous showcase cycle."""
    cursor.execute("""DELETE p FROM projects p
        JOIN project_groups pg ON pg.group_id=p.group_id WHERE pg.cycle_id=%s""", (cycle_id,))
    cursor.execute("DELETE FROM group_members WHERE group_id IN (SELECT group_id FROM project_groups WHERE cycle_id=%s)", (cycle_id,))
    cursor.execute("DELETE FROM project_groups WHERE cycle_id=%s", (cycle_id,))
    cursor.execute("DELETE FROM cycle_students WHERE cycle_id=%s", (cycle_id,))
    cursor.execute("DELETE FROM cycle_teachers WHERE cycle_id=%s", (cycle_id,))
    cursor.execute("DELETE FROM review_schedules WHERE cycle_id=%s", (cycle_id,))
    cursor.execute("DELETE FROM document_types WHERE cycle_id=%s", (cycle_id,))


def create_group(cursor, cycle_id, faculty_id, student_id, name, status="finalized"):
    cursor.execute("""INSERT INTO project_groups (cycle_id,group_name,guide_id,status)
        VALUES (%s,%s,%s,%s)""", (cycle_id, name, faculty_id, status))
    group_id = cursor.lastrowid
    cursor.execute("INSERT INTO group_members (group_id,student_id) VALUES (%s,%s)", (group_id, student_id))
    return group_id


def create_project(cursor, group_id, title, description, keywords, status, faculty_id, review_remarks=None):
    cursor.execute("""INSERT INTO projects (group_id,title,description,category,keywords,status,approved_at)
        VALUES (%s,%s,%s,'Web application',%s,%s,NULL)""", (group_id, title, description, keywords, status))
    project_id = cursor.lastrowid
    if status == "approved":
        cursor.execute("UPDATE projects SET approved_at=CURRENT_TIMESTAMP WHERE project_id=%s", (project_id,))
    if review_remarks:
        decision = "approved" if status in {"approved", "completed"} else "changes_required"
        cursor.execute("""INSERT INTO project_proposal_reviews (project_id,teacher_id,decision,remarks)
            VALUES (%s,%s,%s,%s)""", (project_id, faculty_id, decision, review_remarks))
    return project_id


def main():
    db = connection()
    try:
        with db.cursor() as cursor:
            faculty_id = get_or_create_user(cursor, *FACULTY)
            student_ids = [get_or_create_user(cursor, *student) for student in STUDENTS]
            for student_id, skills in zip(student_ids, SHOWCASE_SKILLS):
                cursor.execute("UPDATE users SET skills=%s WHERE user_id=%s", (skills, student_id))

            # Replace the legacy one-project demo or a previous run of this showcase.
            cursor.execute("""SELECT cycle_id FROM project_cycles
                WHERE cycle_name IN (%s,%s,%s,%s)""", (DEMO_CYCLE, SETUP_CYCLE, COMPLETED_CYCLE, LEGACY_DEMO_CYCLE))
            for row in cursor.fetchall():
                remove_cycle_contents(cursor, row["cycle_id"])
                cursor.execute("DELETE FROM project_cycles WHERE cycle_id=%s", (row["cycle_id"],))

            cursor.execute("""INSERT INTO project_cycles
                (cycle_name,semester,start_date,end_date,preferred_group_size,maximum_group_size,status)
                VALUES (%s,5,'2026-10-01','2026-12-31',2,3,'active')""", (DEMO_CYCLE,))
            cycle_id = cursor.lastrowid
            cursor.execute("INSERT INTO cycle_teachers (cycle_id,teacher_id,status) VALUES (%s,%s,'active')", (cycle_id, faculty_id))
            # Only the five students assigned to showcase groups are enrolled
            # in this active cycle. The setup and completed examples use their
            # own accounts so no student has overlapping live enrolments.
            for student_id in (*student_ids[:5], student_ids[7]):
                cursor.execute("INSERT INTO cycle_students (cycle_id,student_id,status) VALUES (%s,%s,'enrolled')", (cycle_id, student_id))

            group_ids = [
                create_group(cursor, cycle_id, faculty_id, student_id, name)
                for student_id, name in zip(student_ids, (
                    "Similarity Candidate A", "Similarity Candidate B", "Active Modules", "Revision Requested", "Setup - Proposal Pending",
                ))
            ]
            # A two-person team lets the faculty demonstrate shared work and a
            # pending reassignment without placing a student in two groups.
            cursor.execute("INSERT INTO group_members (group_id,student_id) VALUES (%s,%s)", (group_ids[2], student_ids[7]))

            first = create_project(
                cursor, group_ids[0], "Smart Campus Attendance Analytics",
                "A web application that records attendance, highlights at-risk students, and gives faculty timely attendance analytics.",
                "attendance, analytics, student dashboard, Flask", "submitted", faculty_id,
            )
            second = create_project(
                cursor, group_ids[1], "Smart Campus Attendance and Analytics Portal",
                "A faculty web portal for attendance tracking, student risk alerts, and attendance analytics dashboards.",
                "attendance, analytics, faculty portal, Flask", "submitted", faculty_id,
            )
            active = create_project(
                cursor, group_ids[2], "Academic Project Lifecycle Manager",
                "An approved project workspace for project proposals, module assignments, reviews, documents, and progress monitoring.",
                "project management, Flask, MySQL, workflow", "approved", faculty_id,
                "Proposal approved for implementation. All modules have been assigned.",
            )
            create_project(
                cursor, group_ids[3], "Student Wellbeing Support Portal",
                "A student support platform for appointment requests, wellbeing resources, and private support follow-up.",
                "student support, wellbeing, appointments", "changes_required", faculty_id,
                "Please add a clearer privacy approach and a phased delivery plan before resubmitting.",
            )

            # Both similar proposals have a visible alert, so either workspace can demonstrate the feature.
            cursor.execute("""INSERT INTO similarity_alerts (new_project_id,similar_project_id,match_score,status)
                VALUES (%s,%s,84.00,'pending'),(%s,%s,84.00,'pending')""", (first, second, second, first))

            module_ids = {}
            for name, description, skills, start, deadline, status in (
                ("Requirements and design", "Define requirements, user flows, and the initial database design.", "analysis, SQL", "2026-10-02", "2026-10-20", "completed"),
                ("Core implementation", "Build the project, group, module, and review workflow.", "Flask, Python, MySQL", "2026-10-21", "2026-11-20", "in_progress"),
                ("Testing and final report", "Test the workflow and prepare the final report and presentation.", "testing, documentation", "2026-11-21", "2026-12-15", "pending"),
            ):
                cursor.execute("""INSERT INTO project_modules
                    (project_id,module_name,description,required_skills,planned_start_date,deadline,status)
                    VALUES (%s,%s,%s,%s,%s,%s,%s)""", (active, name, description, skills, start, deadline, status))
                module_id = cursor.lastrowid
                module_ids[name] = module_id
                cursor.execute("INSERT INTO module_assignments (module_id,student_id) VALUES (%s,%s)", (module_id, student_ids[2]))
            cursor.execute("""INSERT INTO module_plan_reviews (project_id,teacher_id,decision,remarks)
                VALUES (%s,%s,'approved','Module plan approved; continue with the assigned work.')""", (active, faculty_id))
            cursor.execute("""INSERT INTO change_requests (project_id,module_id,requested_by,request_type,reason)
                VALUES (%s,%s,%s,'reassign','Please move responsibility for testing and the final report to the teammate with testing and quality-assurance skills.')""",
                (active, module_ids["Testing and final report"], student_ids[2]))
            change_request_id = cursor.lastrowid
            cursor.execute("INSERT INTO change_request_assignment_targets (request_id,student_id) VALUES (%s,%s)",
                           (change_request_id, student_ids[7]))

            for review_name, review_date, description in (
                ("Review 1", "2026-11-05", "Initial implementation review"),
                ("Review 2", "2026-12-02", "Progress and testing review"),
            ):
                cursor.execute("""INSERT INTO review_schedules (cycle_id,review_name,scheduled_date,description)
                    VALUES (%s,%s,%s,%s)""", (cycle_id, review_name, review_date, description))
                if review_name == "Review 1":
                    schedule_id = cursor.lastrowid
                    cursor.execute("""INSERT INTO project_reviews
                        (project_id,schedule_id,teacher_id,review_date,status,progress_summary,remarks,confirmed_at)
                        VALUES (%s,%s,%s,'2026-10-24','satisfactory','Requirements and design module completed.','Proceed with core implementation.',CURRENT_TIMESTAMP)""",
                        (active, schedule_id, faculty_id))

            # A setup cycle demonstrates the administrator's starting point:
            # enrolment and group formation are present, but students have not
            # submitted a proposal yet.
            cursor.execute("""INSERT INTO project_cycles
                (cycle_name,semester,start_date,end_date,preferred_group_size,maximum_group_size,status)
                VALUES (%s,6,'2027-01-05','2027-04-30',1,1,'setup')""", (SETUP_CYCLE,))
            setup_cycle_id = cursor.lastrowid
            cursor.execute("INSERT INTO cycle_teachers (cycle_id,teacher_id,status) VALUES (%s,%s,'active')", (setup_cycle_id, faculty_id))
            cursor.execute("INSERT INTO cycle_students (cycle_id,student_id,status) VALUES (%s,%s,'enrolled')", (setup_cycle_id, student_ids[5]))
            create_group(cursor, setup_cycle_id, faculty_id, student_ids[5], "Setup Group - Awaiting Proposal", "proposed")

            # A completed cycle demonstrates the end of the lifecycle without
            # interfering with the active showcase or current student work.
            cursor.execute("""INSERT INTO project_cycles
                (cycle_name,semester,start_date,end_date,preferred_group_size,maximum_group_size,status)
                VALUES (%s,4,'2026-01-06','2026-05-30',1,1,'completed')""", (COMPLETED_CYCLE,))
            completed_cycle_id = cursor.lastrowid
            cursor.execute("INSERT INTO cycle_teachers (cycle_id,teacher_id,status) VALUES (%s,%s,'active')", (completed_cycle_id, faculty_id))
            cursor.execute("INSERT INTO cycle_students (cycle_id,student_id,status) VALUES (%s,%s,'enrolled')", (completed_cycle_id, student_ids[6]))
            completed_group = create_group(cursor, completed_cycle_id, faculty_id, student_ids[6], "Completed Lifecycle Group", "completed")
            completed_project = create_project(
                cursor, completed_group, "Campus Event Management System",
                "A completed web application for event proposals, registrations, announcements, and reporting.",
                "events, registrations, reporting, Flask", "completed", faculty_id,
                "Proposal approved and successfully completed through final review.",
            )
            # Small, real local text submissions make the completed final sheet
            # demonstrate document evidence without pointing to missing files.
            for document_name, content in (
                ("Project Report", "Completed showcase project report."),
                ("Presentation", "Completed showcase final presentation notes."),
            ):
                cursor.execute("INSERT INTO document_types (cycle_id,document_name,required) VALUES (%s,%s,TRUE)",
                               (completed_cycle_id, document_name))
                document_type_id = cursor.lastrowid
                relative_dir = Path(str(completed_project)) / str(document_type_id)
                file_name = f"showcase_{document_name.lower().replace(' ', '_')}.txt"
                destination = app.config["UPLOAD_FOLDER"] / relative_dir / file_name
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_text(content, encoding="utf-8")
                cursor.execute("""INSERT INTO documents
                    (project_id,document_type_id,version_number,file_path,uploaded_by,status)
                    VALUES (%s,%s,1,%s,%s,'reviewed')""",
                    (completed_project, document_type_id, str(relative_dir / file_name).replace("\\", "/"), student_ids[6]))
                document_id = cursor.lastrowid
                cursor.execute("""INSERT INTO document_reviews (document_id,teacher_id,decision,remarks)
                    VALUES (%s,%s,'reviewed','Reviewed and accepted for the final submission.')""",
                    (document_id, faculty_id))
            for name, description, start, deadline in (
                ("Planning and requirements", "Completed event workflow and requirements analysis.", "2026-01-10", "2026-02-10"),
                ("Application development", "Completed registration, event, and reporting features.", "2026-02-11", "2026-04-10"),
                ("Testing and delivery", "Completed testing, presentation, and final delivery.", "2026-04-11", "2026-05-20"),
            ):
                cursor.execute("""INSERT INTO project_modules
                    (project_id,module_name,description,required_skills,planned_start_date,deadline,status)
                    VALUES (%s,%s,%s,'Python, Flask, MySQL',%s,%s,'completed')""",
                    (completed_project, name, description, start, deadline))
                module_id = cursor.lastrowid
                cursor.execute("INSERT INTO module_assignments (module_id,student_id) VALUES (%s,%s)", (module_id, student_ids[6]))
            cursor.execute("""INSERT INTO review_schedules (cycle_id,review_name,scheduled_date,description)
                VALUES (%s,'Final Review','2026-05-22','Completed showcase final review')""", (completed_cycle_id,))
            final_schedule_id = cursor.lastrowid
            cursor.execute("""INSERT INTO project_reviews
                (project_id,schedule_id,teacher_id,review_date,status,progress_summary,remarks,confirmed_at)
                VALUES (%s,%s,%s,'2026-05-22','satisfactory','All modules, testing, and final presentation completed.','Approved for final result.',CURRENT_TIMESTAMP)""",
                (completed_project, final_schedule_id, faculty_id))
            cursor.execute("""INSERT INTO viva_questions
                (project_id,module_id,teacher_id,question_text,answer_text,question_type)
                VALUES (%s,NULL,%s,'How does the system protect event registration data?','It validates access, uses role-based workflow checks, and stores data in a controlled database.','general')""",
                (completed_project, faculty_id))
            question_id = cursor.lastrowid
            cursor.execute("""INSERT INTO viva_practice (question_id,student_id,status,practiced_at)
                VALUES (%s,%s,'practiced','2026-05-20 10:30:00')""", (question_id, student_ids[6]))
            cursor.execute("""INSERT INTO final_results
                (project_id,teacher_id,result_status,result_text,published_at)
                VALUES (%s,%s,'published','Completed successfully: all modules, review, viva practice, and final presentation are recorded.','2026-05-30 12:00:00')""",
                (completed_project, faculty_id))
            cursor.execute("""INSERT INTO final_reviews (project_id,teacher_id,status,remarks)
                VALUES (%s,%s,'ready','Final review completed; project accepted for examination.')""",
                (completed_project, faculty_id))
            cursor.execute("SELECT checklist_item_id FROM viva_checklist_items WHERE active=TRUE")
            for item in cursor.fetchall():
                cursor.execute("""INSERT INTO project_checklist_status
                    (project_id,checklist_item_id,status,verified_by)
                    VALUES (%s,%s,'completed',%s)""", (completed_project, item["checklist_item_id"], faculty_id))

        db.commit()
        print(f"Created faculty showcase cycle {cycle_id} with five groups.")
        print("Faculty: faculty.demo@academic.local / Faculty@123")
        print("Students: student1.demo@academic.local through student7.demo@academic.local / Student@123")
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


if __name__ == "__main__":
    main()
