# Admin Module

This Flask application implements the Academic Project Lifecycle Management System for administrators, faculty guides, and students. Administrators can:

- create student and teacher accounts;
- activate or deactivate those accounts;
- create academic project cycles;
- enroll students and teachers in a cycle;
- form balanced proposed groups; and
- allocate a cycle teacher as each group's guide.

Students can sign in, see their group and guide, submit a proposal, plan and assign modules, post progress, submit documents, request changes, track reviews, and practice viva questions. Faculty guides can sign in to review proposals and module plans, monitor and mark modules, review documents, handle change requests, record scheduled reviews, verify viva readiness, and publish a final decision. A simple keyword similarity check creates an alert for the guide; it never rejects a proposal automatically.

## Run it

1. Import `../academic_project_lifecycle.sql` into MySQL 8.0 or later.
   If you already created the database before the latest feature update, run
   `../additional_features_upgrade.sql` once as well. It adds learning resources,
   faculty support requests, viva answers, final-result publishing, and the
   password-reset safeguard, and the recoverable project archive without
   removing existing data.
2. In this `admin_module` folder, create a `.env` file by copying `.env.example`, then enter your MySQL password and a strong `SECRET_KEY`.
3. Install the packages with `pip install -r requirements.txt`. The included
   `cryptography` package supports MySQL 8's default password authentication.
4. Run `python seed_admin.py` once to create the first administrator account.
5. Start the module with `python app.py`, then open `http://127.0.0.1:5000`.

On Windows, double-click `RESTART_UPDATED_PROJECT.bat` in this folder. It closes only the old server using local port 5000, then starts the `app.py` stored beside it, which includes the Admin, Faculty/Guide, and Student modules.

## View every role quickly

The application intentionally shows only the pages allowed for the account that is signed in. Run `python seed_demo_data.py` once to create a linked faculty guide, three students, an active cycle, a finalized group, document requirements, review dates, and a submitted proposal. The script prints the demo sign-in details. It never changes your existing accounts or project records.

The module intentionally does not overwrite groups after they have been created. This protects any manually adjusted memberships. Once a project is submitted, its group membership and guide are locked so the project always belongs to the same people. The SQL schema also enforces that active, enrolled students are placed in only one group per cycle and that a group does not exceed the configured maximum size.
