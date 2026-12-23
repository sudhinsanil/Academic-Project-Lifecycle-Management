# Academic Project Lifecycle Management System

A web-based academic project management platform built with **Python Flask and MySQL** to manage the complete lifecycle of student projects — from group formation and proposal submission to progress tracking, reviews and final evaluation.

## Overview

The system provides a centralized platform for administrators, faculty guides and students to coordinate and manage academic projects.

It uses role-based access to ensure that each user can access the features and information relevant to their responsibilities.

## User Roles & Features

### 1. Admin
- Create and manage student and faculty accounts.
- Activate and deactivate user accounts.
- Create and manage academic project cycles.
- Enroll students and faculty into project cycles.
- Form balanced student groups.
- Allocate faculty guides to project groups.

### 2. Faculty / Guide
- Review and approve project proposals.
- Review student module plans.
- Monitor project development and progress.
- Evaluate individual modules.
- Review submitted documents.
- Handle student change requests.
- Schedule and record project reviews.
- Verify viva readiness.
- Publish final project decisions.

### 3. Student
- View assigned project groups and faculty guides.
- Submit project proposals.
- Plan and assign project modules.
- Update project progress.
- Submit project documents.
- Request changes and track reviews.
- Access learning resources.
- Practice viva questions and submit answers.
- View project history and evaluation updates.

## Key Features

- **Role-Based Access Control:** Separate interfaces and permissions for administrators, faculty and students.
- **Group Management:** Balanced group formation and faculty guide allocation.
- **Project Proposal Management:** Proposal submission, review and feedback.
- **Similarity Alerts:** Keyword-based similarity checking alerts the faculty guide about potentially similar proposals instead of automatically rejecting them.
- **Module Tracking:** Monitor project tasks, assignments and development progress.
- **Document Management:** Submit and review project-related documents.
- **Review Management:** Track scheduled reviews and feedback.
- **Viva Preparation:** Practice questions and manage viva-related activities.
- **Final Evaluation:** Faculty can publish final project decisions.

## Technology Stack

| Component | Technology |
|---|---|
| Backend | Python, Flask |
| Database | MySQL |
| Database Connectivity | PyMySQL |
| Frontend | HTML, CSS, JavaScript |
| Configuration | Python dotenv |
| Authentication Support | Cryptography |

## Project Structure

```text
Academic-Project-Lifecycle-Management/
│
├── database/
│   ├── academic_project_lifecycle.sql
│   └── additional_features_upgrade.sql
│
├── static/
│   ├── css/
│   ├── js/
│   └── images/
│
├── templates/
│
├── app.py
├── seed_admin.py
├── seed_demo_data.py
├── requirements.txt
├── .env.example
├── .gitignore
├── README.md
└── START_UPDATED_PROJECT.bat
```

*The static subfolders shown above are illustrative; the actual folder structure may differ.*

## Installation and Setup

### Prerequisites

- Python 3.10 or later
- MySQL 8.0 or later
- Git

### 1. Clone the repository

```bash
git clone https://github.com/sudhinsanil/Academic-Project-Lifecycle-Management.git
```

```bash
cd Academic-Project-Lifecycle-Management
```

### 2. Set up the database

Open MySQL Workbench and execute:

```text
database/academic_project_lifecycle.sql
```

If you are upgrading an existing database created before the latest feature update, execute this migration once:

```text
database/additional_features_upgrade.sql
```

### 3. Configure environment variables

Create a `.env` file using `.env.example` as the template.

Add your own MySQL credentials and a strong Flask `SECRET_KEY`.

**Never upload your `.env` file or database passwords to GitHub.**

### 4. Create a virtual environment

```bash
python -m venv .venv
```

Activate it on Windows:

```powershell
.venv\Scripts\activate
```

### 5. Install dependencies

```bash
pip install -r requirements.txt
```

### 6. Create the administrator account

```bash
python seed_admin.py
```

Run this once to initialize the first administrator account.

### 7. Start the application

```bash
python app.py
```

Open your browser:

```text
http://127.0.0.1:5000
```

## Demo Environment

To explore the application with sample users and project data, run:

```bash
python seed_demo_data.py
```

The script creates demonstration records for the administrator, faculty and student workflows. It prints the demo login details after execution.

## Project Workflow

```text
Admin Creates Project Cycle
          |
          v
Student Group Formation
          |
          v
Faculty Guide Allocation
          |
          v
Project Proposal Submission
          |
          v
Proposal Review
          |
          v
Module Planning & Development
          |
          v
Progress Tracking & Reviews
          |
          v
Document Submission
          |
          v
Viva Preparation & Evaluation
          |
          v
Final Project Decision
```

## Important Design Considerations

- The application uses role-based access to restrict pages and operations.
- Existing group memberships are protected from unintended overwrites.
- Once a project is submitted, its group membership and faculty guide are locked.
- Database constraints prevent an active enrolled student from being assigned to multiple groups in the same project cycle.
- Group size limits are enforced at the database level.

## Author

**Sudhin Sanil**

GitHub: [@sudhinsanil](https://github.com/sudhinsanil)

---

*Academic Project Lifecycle Management System — Built to simplify and organize academic project coordination.*