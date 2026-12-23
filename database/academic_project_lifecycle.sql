-- Academic Project Lifecycle Management System
-- Initial MySQL 8.0+ schema import
-- Run this file once in MySQL Workbench / phpMyAdmin.

CREATE DATABASE IF NOT EXISTS academic_project_lifecycle
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;
USE academic_project_lifecycle;

CREATE TABLE users (
  user_id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  name VARCHAR(150) NOT NULL,
  email VARCHAR(255) NOT NULL,
  phone_number VARCHAR(25) NULL,
  skills TEXT NULL,
  password_hash VARCHAR(255) NOT NULL,
  role ENUM('admin','teacher','student') NOT NULL,
  status ENUM('active','inactive') NOT NULL DEFAULT 'active',
  force_password_change BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE KEY uq_users_email (email),
  KEY idx_users_role_status (role, status)
) ENGINE=InnoDB;

CREATE TABLE project_cycles (
  cycle_id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  cycle_name VARCHAR(200) NOT NULL,
  start_date DATE NOT NULL,
  end_date DATE NOT NULL,
  preferred_group_size TINYINT UNSIGNED NOT NULL DEFAULT 3,
  maximum_group_size TINYINT UNSIGNED NOT NULL DEFAULT 4,
  status ENUM('setup','active','completed') NOT NULL DEFAULT 'setup',
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT chk_cycle_dates CHECK (end_date >= start_date),
  CONSTRAINT chk_group_sizes CHECK (preferred_group_size > 0 AND maximum_group_size >= preferred_group_size)
) ENGINE=InnoDB;

CREATE TABLE cycle_students (
  cycle_student_id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  cycle_id BIGINT UNSIGNED NOT NULL,
  student_id BIGINT UNSIGNED NOT NULL,
  status ENUM('enrolled','withdrawn') NOT NULL DEFAULT 'enrolled',
  enrolled_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE KEY uq_cycle_student (cycle_id, student_id),
  CONSTRAINT fk_cycle_students_cycle FOREIGN KEY (cycle_id) REFERENCES project_cycles(cycle_id),
  CONSTRAINT fk_cycle_students_user FOREIGN KEY (student_id) REFERENCES users(user_id)
) ENGINE=InnoDB;

CREATE TABLE cycle_teachers (
  cycle_teacher_id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  cycle_id BIGINT UNSIGNED NOT NULL,
  teacher_id BIGINT UNSIGNED NOT NULL,
  status ENUM('active','inactive') NOT NULL DEFAULT 'active',
  UNIQUE KEY uq_cycle_teacher (cycle_id, teacher_id),
  CONSTRAINT fk_cycle_teachers_cycle FOREIGN KEY (cycle_id) REFERENCES project_cycles(cycle_id),
  CONSTRAINT fk_cycle_teachers_user FOREIGN KEY (teacher_id) REFERENCES users(user_id)
) ENGINE=InnoDB;

CREATE TABLE project_groups (
  group_id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  cycle_id BIGINT UNSIGNED NOT NULL,
  group_name VARCHAR(100) NOT NULL,
  guide_id BIGINT UNSIGNED NULL,
  status ENUM('proposed','finalized','completed') NOT NULL DEFAULT 'proposed',
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE KEY uq_group_name_per_cycle (cycle_id, group_name),
  KEY idx_groups_guide (guide_id),
  CONSTRAINT fk_groups_cycle FOREIGN KEY (cycle_id) REFERENCES project_cycles(cycle_id),
  CONSTRAINT fk_groups_guide FOREIGN KEY (guide_id) REFERENCES users(user_id)
) ENGINE=InnoDB;

CREATE TABLE group_members (
  group_member_id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  group_id BIGINT UNSIGNED NOT NULL,
  student_id BIGINT UNSIGNED NOT NULL,
  joined_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE KEY uq_group_student (group_id, student_id),
  KEY idx_group_members_student (student_id),
  CONSTRAINT fk_group_members_group FOREIGN KEY (group_id) REFERENCES project_groups(group_id) ON DELETE CASCADE,
  CONSTRAINT fk_group_members_user FOREIGN KEY (student_id) REFERENCES users(user_id)
) ENGINE=InnoDB;

DELIMITER $$
CREATE TRIGGER trg_group_members_before_insert
BEFORE INSERT ON group_members
FOR EACH ROW
BEGIN
  DECLARE v_cycle_id BIGINT UNSIGNED;
  DECLARE v_maximum_size TINYINT UNSIGNED;
  DECLARE v_member_count INT UNSIGNED;

  SELECT pg.cycle_id, pc.maximum_group_size
    INTO v_cycle_id, v_maximum_size
    FROM project_groups pg
    JOIN project_cycles pc ON pc.cycle_id = pg.cycle_id
   WHERE pg.group_id = NEW.group_id;

  IF NOT EXISTS (SELECT 1 FROM users WHERE user_id = NEW.student_id AND role = 'student' AND status = 'active') THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'A group member must be an active student.';
  END IF;

  IF NOT EXISTS (SELECT 1 FROM cycle_students
                 WHERE cycle_id = v_cycle_id AND student_id = NEW.student_id AND status = 'enrolled') THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Student is not enrolled in this project cycle.';
  END IF;

  IF EXISTS (SELECT 1
             FROM group_members gm
             JOIN project_groups pg ON pg.group_id = gm.group_id
             WHERE gm.student_id = NEW.student_id AND pg.cycle_id = v_cycle_id) THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'A student can belong to only one group in a project cycle.';
  END IF;

  SELECT COUNT(*) INTO v_member_count FROM group_members WHERE group_id = NEW.group_id;
  IF v_member_count >= v_maximum_size THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'This group has reached the maximum group size.';
  END IF;
END$$

CREATE TRIGGER trg_project_groups_before_insert
BEFORE INSERT ON project_groups
FOR EACH ROW
BEGIN
  IF NEW.guide_id IS NOT NULL AND
     NOT EXISTS (SELECT 1 FROM users WHERE user_id = NEW.guide_id AND role = 'teacher' AND status = 'active') THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'The assigned guide must be an active teacher.';
  END IF;
END$$

CREATE TRIGGER trg_project_groups_before_update
BEFORE UPDATE ON project_groups
FOR EACH ROW
BEGIN
  IF NEW.guide_id IS NOT NULL AND
     NOT EXISTS (SELECT 1 FROM users WHERE user_id = NEW.guide_id AND role = 'teacher' AND status = 'active') THEN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'The assigned guide must be an active teacher.';
  END IF;
END$$
DELIMITER ;

CREATE TABLE projects (
  project_id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  group_id BIGINT UNSIGNED NOT NULL,
  title VARCHAR(300) NOT NULL,
  description TEXT NOT NULL,
  category VARCHAR(100) NULL,
  keywords VARCHAR(500) NULL,
  status ENUM('submitted','changes_required','approved','rejected','pending_final_review','corrections_required','ready_for_examination','completed') NOT NULL DEFAULT 'submitted',
  submitted_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  approved_at DATETIME NULL,
  archived_at DATETIME NULL,
  archived_by BIGINT UNSIGNED NULL,
  updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  UNIQUE KEY uq_project_group (group_id),
  KEY idx_projects_status (status),
  CONSTRAINT fk_projects_group FOREIGN KEY (group_id) REFERENCES project_groups(group_id),
  CONSTRAINT fk_projects_archived_by FOREIGN KEY (archived_by) REFERENCES users(user_id)
) ENGINE=InnoDB;

CREATE TABLE project_proposal_reviews (
  proposal_review_id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  project_id BIGINT UNSIGNED NOT NULL,
  teacher_id BIGINT UNSIGNED NOT NULL,
  decision ENUM('approved','changes_required','rejected') NOT NULL,
  remarks TEXT NULL,
  reviewed_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  KEY idx_proposal_reviews_project (project_id),
  CONSTRAINT fk_proposal_reviews_project FOREIGN KEY (project_id) REFERENCES projects(project_id) ON DELETE CASCADE,
  CONSTRAINT fk_proposal_reviews_teacher FOREIGN KEY (teacher_id) REFERENCES users(user_id)
) ENGINE=InnoDB;

CREATE TABLE similarity_alerts (
  alert_id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  new_project_id BIGINT UNSIGNED NOT NULL,
  similar_project_id BIGINT UNSIGNED NOT NULL,
  match_score DECIMAL(5,2) NOT NULL,
  status ENUM('pending','reviewed','dismissed') NOT NULL DEFAULT 'pending',
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE KEY uq_similarity_pair (new_project_id, similar_project_id),
  CONSTRAINT chk_similarity_score CHECK (match_score >= 0 AND match_score <= 100),
  CONSTRAINT chk_different_projects CHECK (new_project_id <> similar_project_id),
  CONSTRAINT fk_similarity_new FOREIGN KEY (new_project_id) REFERENCES projects(project_id) ON DELETE CASCADE,
  CONSTRAINT fk_similarity_existing FOREIGN KEY (similar_project_id) REFERENCES projects(project_id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE project_modules (
  module_id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  project_id BIGINT UNSIGNED NOT NULL,
  module_name VARCHAR(200) NOT NULL,
  description TEXT NULL,
  required_skills TEXT NULL,
  planned_start_date DATE NULL,
  deadline DATE NULL,
  status ENUM('pending','in_progress','submitted_for_review','changes_required','completed','delayed') NOT NULL DEFAULT 'pending',
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE KEY uq_module_name_per_project (project_id, module_name),
  CONSTRAINT chk_module_dates CHECK (deadline IS NULL OR planned_start_date IS NULL OR deadline >= planned_start_date),
  CONSTRAINT fk_modules_project FOREIGN KEY (project_id) REFERENCES projects(project_id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE module_assignments (
  assignment_id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  module_id BIGINT UNSIGNED NOT NULL,
  student_id BIGINT UNSIGNED NOT NULL,
  assigned_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE KEY uq_module_student (module_id, student_id),
  CONSTRAINT fk_assignments_module FOREIGN KEY (module_id) REFERENCES project_modules(module_id) ON DELETE CASCADE,
  CONSTRAINT fk_assignments_student FOREIGN KEY (student_id) REFERENCES users(user_id)
) ENGINE=InnoDB;

CREATE TABLE module_plan_reviews (
  plan_review_id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  project_id BIGINT UNSIGNED NOT NULL,
  teacher_id BIGINT UNSIGNED NOT NULL,
  decision ENUM('approved','changes_required') NOT NULL,
  remarks TEXT NULL,
  reviewed_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_plan_reviews_project FOREIGN KEY (project_id) REFERENCES projects(project_id) ON DELETE CASCADE,
  CONSTRAINT fk_plan_reviews_teacher FOREIGN KEY (teacher_id) REFERENCES users(user_id)
) ENGINE=InnoDB;

CREATE TABLE module_progress_updates (
  update_id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  module_id BIGINT UNSIGNED NOT NULL,
  updated_by BIGINT UNSIGNED NOT NULL,
  progress_percentage TINYINT UNSIGNED NOT NULL,
  progress_note TEXT NOT NULL,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT chk_progress_range CHECK (progress_percentage <= 100),
  CONSTRAINT fk_progress_module FOREIGN KEY (module_id) REFERENCES project_modules(module_id) ON DELETE CASCADE,
  CONSTRAINT fk_progress_student FOREIGN KEY (updated_by) REFERENCES users(user_id)
) ENGINE=InnoDB;

CREATE TABLE module_reviews (
  module_review_id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  module_id BIGINT UNSIGNED NOT NULL,
  teacher_id BIGINT UNSIGNED NOT NULL,
  decision ENUM('completed','changes_required') NOT NULL,
  remarks TEXT NULL,
  reviewed_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_module_reviews_module FOREIGN KEY (module_id) REFERENCES project_modules(module_id) ON DELETE CASCADE,
  CONSTRAINT fk_module_reviews_teacher FOREIGN KEY (teacher_id) REFERENCES users(user_id)
) ENGINE=InnoDB;

CREATE TABLE change_requests (
  request_id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  project_id BIGINT UNSIGNED NOT NULL,
  module_id BIGINT UNSIGNED NULL,
  requested_by BIGINT UNSIGNED NOT NULL,
  request_type ENUM('add','remove','modify','reassign','extension') NOT NULL,
  reason TEXT NOT NULL,
  status ENUM('pending','approved','rejected') NOT NULL DEFAULT 'pending',
  teacher_remark TEXT NULL,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  decided_at DATETIME NULL,
  CONSTRAINT fk_change_project FOREIGN KEY (project_id) REFERENCES projects(project_id) ON DELETE CASCADE,
  CONSTRAINT fk_change_module FOREIGN KEY (module_id) REFERENCES project_modules(module_id) ON DELETE SET NULL,
  CONSTRAINT fk_change_student FOREIGN KEY (requested_by) REFERENCES users(user_id)
) ENGINE=InnoDB;

CREATE TABLE review_schedules (
  schedule_id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  cycle_id BIGINT UNSIGNED NOT NULL,
  review_name VARCHAR(100) NOT NULL,
  scheduled_date DATE NOT NULL,
  description TEXT NULL,
  UNIQUE KEY uq_schedule_name_per_cycle (cycle_id, review_name),
  CONSTRAINT fk_schedules_cycle FOREIGN KEY (cycle_id) REFERENCES project_cycles(cycle_id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE project_reviews (
  project_review_id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  project_id BIGINT UNSIGNED NOT NULL,
  schedule_id BIGINT UNSIGNED NOT NULL,
  teacher_id BIGINT UNSIGNED NOT NULL,
  review_date DATE NOT NULL,
  status ENUM('reviewed','corrections_required','satisfactory') NOT NULL,
  progress_summary TEXT NULL,
  remarks TEXT NULL,
  confirmed_at DATETIME NULL,
  UNIQUE KEY uq_project_scheduled_review (project_id, schedule_id),
  CONSTRAINT fk_project_reviews_project FOREIGN KEY (project_id) REFERENCES projects(project_id) ON DELETE CASCADE,
  CONSTRAINT fk_project_reviews_schedule FOREIGN KEY (schedule_id) REFERENCES review_schedules(schedule_id),
  CONSTRAINT fk_project_reviews_teacher FOREIGN KEY (teacher_id) REFERENCES users(user_id)
) ENGINE=InnoDB;

CREATE TABLE document_types (
  document_type_id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  cycle_id BIGINT UNSIGNED NOT NULL,
  document_name VARCHAR(150) NOT NULL,
  required BOOLEAN NOT NULL DEFAULT TRUE,
  UNIQUE KEY uq_document_type_per_cycle (cycle_id, document_name),
  CONSTRAINT fk_document_types_cycle FOREIGN KEY (cycle_id) REFERENCES project_cycles(cycle_id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE documents (
  document_id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  project_id BIGINT UNSIGNED NOT NULL,
  document_type_id BIGINT UNSIGNED NOT NULL,
  version_number INT UNSIGNED NOT NULL DEFAULT 1,
  file_path VARCHAR(1000) NOT NULL,
  uploaded_by BIGINT UNSIGNED NOT NULL,
  status ENUM('pending_review','changes_required','reviewed') NOT NULL DEFAULT 'pending_review',
  uploaded_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE KEY uq_document_version (project_id, document_type_id, version_number),
  CONSTRAINT chk_document_version CHECK (version_number > 0),
  CONSTRAINT fk_documents_project FOREIGN KEY (project_id) REFERENCES projects(project_id) ON DELETE CASCADE,
  CONSTRAINT fk_documents_type FOREIGN KEY (document_type_id) REFERENCES document_types(document_type_id),
  CONSTRAINT fk_documents_uploader FOREIGN KEY (uploaded_by) REFERENCES users(user_id)
) ENGINE=InnoDB;

CREATE TABLE document_reviews (
  document_review_id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  document_id BIGINT UNSIGNED NOT NULL,
  teacher_id BIGINT UNSIGNED NOT NULL,
  decision ENUM('reviewed','changes_required') NOT NULL,
  remarks TEXT NULL,
  reviewed_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_document_reviews_document FOREIGN KEY (document_id) REFERENCES documents(document_id) ON DELETE CASCADE,
  CONSTRAINT fk_document_reviews_teacher FOREIGN KEY (teacher_id) REFERENCES users(user_id)
) ENGINE=InnoDB;

CREATE TABLE learning_resources (
  resource_id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  title VARCHAR(250) NOT NULL,
  description TEXT NULL,
  resource_url VARCHAR(1000) NOT NULL,
  resource_type ENUM('link','document','video','other') NOT NULL DEFAULT 'link',
  active BOOLEAN NOT NULL DEFAULT TRUE,
  created_by BIGINT UNSIGNED NOT NULL,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  CONSTRAINT fk_resources_admin FOREIGN KEY (created_by) REFERENCES users(user_id)
) ENGINE=InnoDB;

CREATE TABLE faculty_support_requests (
  support_request_id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  teacher_id BIGINT UNSIGNED NOT NULL,
  subject VARCHAR(250) NOT NULL,
  message TEXT NOT NULL,
  status ENUM('open','resolved','closed') NOT NULL DEFAULT 'open',
  admin_response TEXT NULL,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  responded_at DATETIME NULL,
  CONSTRAINT fk_support_teacher FOREIGN KEY (teacher_id) REFERENCES users(user_id)
) ENGINE=InnoDB;

CREATE TABLE viva_questions (
  question_id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  project_id BIGINT UNSIGNED NULL,
  module_id BIGINT UNSIGNED NULL,
  teacher_id BIGINT UNSIGNED NOT NULL,
  question_text TEXT NOT NULL,
  answer_text TEXT NULL,
  question_type ENUM('general','module_based') NOT NULL,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_viva_project FOREIGN KEY (project_id) REFERENCES projects(project_id) ON DELETE CASCADE,
  CONSTRAINT fk_viva_module FOREIGN KEY (module_id) REFERENCES project_modules(module_id) ON DELETE CASCADE,
  CONSTRAINT fk_viva_teacher FOREIGN KEY (teacher_id) REFERENCES users(user_id)
) ENGINE=InnoDB;

CREATE TABLE viva_practice (
  practice_id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  question_id BIGINT UNSIGNED NOT NULL,
  student_id BIGINT UNSIGNED NOT NULL,
  status ENUM('not_practiced','practiced') NOT NULL DEFAULT 'not_practiced',
  practiced_at DATETIME NULL,
  UNIQUE KEY uq_viva_practice (question_id, student_id),
  CONSTRAINT fk_practice_question FOREIGN KEY (question_id) REFERENCES viva_questions(question_id) ON DELETE CASCADE,
  CONSTRAINT fk_practice_student FOREIGN KEY (student_id) REFERENCES users(user_id)
) ENGINE=InnoDB;

CREATE TABLE viva_checklist_items (
  checklist_item_id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  item_name VARCHAR(200) NOT NULL,
  description TEXT NULL,
  active BOOLEAN NOT NULL DEFAULT TRUE,
  UNIQUE KEY uq_checklist_item_name (item_name)
) ENGINE=InnoDB;

CREATE TABLE project_checklist_status (
  checklist_status_id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  project_id BIGINT UNSIGNED NOT NULL,
  checklist_item_id BIGINT UNSIGNED NOT NULL,
  status ENUM('pending','completed') NOT NULL DEFAULT 'pending',
  verified_by BIGINT UNSIGNED NULL,
  updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  UNIQUE KEY uq_project_checklist_item (project_id, checklist_item_id),
  CONSTRAINT fk_checklist_project FOREIGN KEY (project_id) REFERENCES projects(project_id) ON DELETE CASCADE,
  CONSTRAINT fk_checklist_item FOREIGN KEY (checklist_item_id) REFERENCES viva_checklist_items(checklist_item_id),
  CONSTRAINT fk_checklist_verifier FOREIGN KEY (verified_by) REFERENCES users(user_id)
) ENGINE=InnoDB;

CREATE TABLE final_reviews (
  final_review_id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  project_id BIGINT UNSIGNED NOT NULL,
  teacher_id BIGINT UNSIGNED NOT NULL,
  status ENUM('corrections_required','ready') NOT NULL,
  remarks TEXT NULL,
  reviewed_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  KEY idx_final_reviews_project (project_id),
  CONSTRAINT fk_final_reviews_project FOREIGN KEY (project_id) REFERENCES projects(project_id) ON DELETE CASCADE,
  CONSTRAINT fk_final_reviews_teacher FOREIGN KEY (teacher_id) REFERENCES users(user_id)
) ENGINE=InnoDB;

CREATE TABLE final_results (
  result_id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  project_id BIGINT UNSIGNED NOT NULL,
  teacher_id BIGINT UNSIGNED NOT NULL,
  result_status ENUM('published','withheld') NOT NULL DEFAULT 'withheld',
  result_text TEXT NULL,
  published_at DATETIME NULL,
  updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  UNIQUE KEY uq_final_result_project (project_id),
  CONSTRAINT fk_result_project FOREIGN KEY (project_id) REFERENCES projects(project_id) ON DELETE CASCADE,
  CONSTRAINT fk_result_teacher FOREIGN KEY (teacher_id) REFERENCES users(user_id)
) ENGINE=InnoDB;

-- Useful read-only views for dashboards and the printable final review sheet.
CREATE VIEW vw_module_current_progress AS
SELECT m.module_id,
       m.project_id,
       m.module_name,
       m.status,
       m.deadline,
       CASE m.status
         WHEN 'pending' THEN 0
         WHEN 'in_progress' THEN 50
         WHEN 'submitted_for_review' THEN 90
         WHEN 'completed' THEN 100
         WHEN 'changes_required' THEN 50
         WHEN 'delayed' THEN 50
         ELSE 0
       END AS current_progress_percentage,
       CASE WHEN m.deadline < CURDATE() AND m.status <> 'completed' THEN 'delayed'
            ELSE m.status END AS display_status
FROM project_modules m;

CREATE VIEW vw_final_review_sheet AS
SELECT p.project_id,
       p.title AS project_title,
       pg.group_name,
       c.cycle_name,
       guide.name AS guide_name,
       rs.review_name,
       rs.scheduled_date,
       pr.review_date,
       pr.status AS review_status,
       pr.remarks,
       pr.confirmed_at
FROM projects p
JOIN project_groups pg ON pg.group_id = p.group_id
JOIN project_cycles c ON c.cycle_id = pg.cycle_id
LEFT JOIN users guide ON guide.user_id = pg.guide_id
LEFT JOIN review_schedules rs ON rs.cycle_id = c.cycle_id
LEFT JOIN project_reviews pr ON pr.project_id = p.project_id AND pr.schedule_id = rs.schedule_id;

-- Starter viva-readiness checklist. Safe to keep as fixed system-wide defaults.
INSERT INTO viva_checklist_items (item_name, description) VALUES
  ('Project Modules Completed', 'All planned modules have been completed.'),
  ('Documentation Reviewed', 'Required documents have been reviewed by the guide.'),
  ('PPT Ready', 'Presentation slides are ready for the viva.'),
  ('Demo Ready', 'The project demonstration is ready.'),
  ('Required Reviews Attended', 'All official scheduled reviews have been recorded.');
