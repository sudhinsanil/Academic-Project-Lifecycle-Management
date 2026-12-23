-- Additional feature upgrade: learning resources, faculty support requests,
-- viva answers, and published final results. Compatible with MySQL 5.7+.
USE academic_project_lifecycle;

-- Require a user to choose their own password after an administrator creates
-- or resets the account. The check keeps this safe to run more than once.
SET @upgrade_sql = (
  SELECT IF(COUNT(*) = 0,
    'ALTER TABLE users ADD COLUMN force_password_change BOOLEAN NOT NULL DEFAULT FALSE AFTER status',
    'SELECT ''force_password_change already exists'' AS message')
  FROM information_schema.columns
  WHERE table_schema = DATABASE() AND table_name = 'users' AND column_name = 'force_password_change'
);
PREPARE upgrade_statement FROM @upgrade_sql;
EXECUTE upgrade_statement;
DEALLOCATE PREPARE upgrade_statement;

SET @upgrade_sql = (
  SELECT IF(COUNT(*) = 0,
    'ALTER TABLE projects ADD COLUMN archived_at DATETIME NULL AFTER approved_at',
    'SELECT ''archived_at already exists'' AS message')
  FROM information_schema.columns
  WHERE table_schema = DATABASE() AND table_name = 'projects' AND column_name = 'archived_at'
);
PREPARE upgrade_statement FROM @upgrade_sql;
EXECUTE upgrade_statement;
DEALLOCATE PREPARE upgrade_statement;

SET @upgrade_sql = (
  SELECT IF(COUNT(*) = 0,
    'ALTER TABLE projects ADD COLUMN archived_by BIGINT UNSIGNED NULL AFTER archived_at',
    'SELECT ''archived_by already exists'' AS message')
  FROM information_schema.columns
  WHERE table_schema = DATABASE() AND table_name = 'projects' AND column_name = 'archived_by'
);
PREPARE upgrade_statement FROM @upgrade_sql;
EXECUTE upgrade_statement;
DEALLOCATE PREPARE upgrade_statement;

SET @upgrade_sql = (
  SELECT IF(COUNT(*) = 0,
    'ALTER TABLE viva_questions ADD COLUMN answer_text TEXT NULL AFTER question_text',
    'SELECT ''answer_text already exists'' AS message')
  FROM information_schema.columns
  WHERE table_schema = DATABASE() AND table_name = 'viva_questions' AND column_name = 'answer_text'
);
PREPARE upgrade_statement FROM @upgrade_sql;
EXECUTE upgrade_statement;
DEALLOCATE PREPARE upgrade_statement;

SET @upgrade_sql = (
  SELECT IF(COUNT(*) = 0,
    'ALTER TABLE users ADD COLUMN skills TEXT NULL',
    'SELECT ''skills already exists'' AS message')
  FROM information_schema.columns
  WHERE table_schema = DATABASE() AND table_name = 'users' AND column_name = 'skills'
);
PREPARE upgrade_statement FROM @upgrade_sql;
EXECUTE upgrade_statement;
DEALLOCATE PREPARE upgrade_statement;

SET @upgrade_sql = (
  SELECT IF(COUNT(*) = 0,
    'ALTER TABLE project_modules ADD COLUMN required_skills TEXT NULL AFTER description',
    'SELECT ''required_skills already exists'' AS message')
  FROM information_schema.columns
  WHERE table_schema = DATABASE() AND table_name = 'project_modules' AND column_name = 'required_skills'
);
PREPARE upgrade_statement FROM @upgrade_sql;
EXECUTE upgrade_statement;
DEALLOCATE PREPARE upgrade_statement;

CREATE TABLE IF NOT EXISTS learning_resources (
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

CREATE TABLE IF NOT EXISTS faculty_support_requests (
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

CREATE TABLE IF NOT EXISTS final_results (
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

-- Targets selected by students for a module reassignment request. Keeping this
-- separate from free-text reasons lets a guide approve and apply a validated
-- reassignment without guessing who should receive the work.
CREATE TABLE IF NOT EXISTS change_request_assignment_targets (
  request_id BIGINT UNSIGNED NOT NULL,
  student_id BIGINT UNSIGNED NOT NULL,
  PRIMARY KEY (request_id, student_id),
  CONSTRAINT fk_change_target_request FOREIGN KEY (request_id)
    REFERENCES change_requests(request_id) ON DELETE CASCADE,
  CONSTRAINT fk_change_target_student FOREIGN KEY (student_id)
    REFERENCES users(user_id)
) ENGINE=InnoDB;

-- Progress is lifecycle-based rather than manually entered: planning (0%),
-- active work (50%), submitted to guide (90%), and guide-completed (100%).
CREATE OR REPLACE VIEW vw_module_current_progress AS
SELECT m.module_id, m.project_id, m.module_name, m.status, m.deadline,
       CASE m.status
         WHEN 'pending' THEN 0
         WHEN 'in_progress' THEN 50
         WHEN 'submitted_for_review' THEN 90
         WHEN 'completed' THEN 100
         WHEN 'changes_required' THEN 50
         WHEN 'delayed' THEN 50
         ELSE 0
       END AS current_progress_percentage,
       CASE
         WHEN m.deadline < CURDATE() AND m.status <> 'completed' THEN 'delayed'
         ELSE m.status
       END AS display_status
FROM project_modules m;
