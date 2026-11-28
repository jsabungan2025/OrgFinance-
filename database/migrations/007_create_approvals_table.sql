CREATE TABLE approvals (
  approval_id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  transaction_id INT UNSIGNED NOT NULL,
  reviewer_id INT UNSIGNED NOT NULL,
  approval_level ENUM('president','auditor','adviser') NOT NULL,
  decision ENUM('approved','rejected') NOT NULL,
  remarks TEXT NULL,
  reviewed_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  INDEX idx_approvals_transaction (transaction_id),
  INDEX idx_approvals_reviewer (reviewer_id),
  CONSTRAINT fk_approvals_transaction FOREIGN KEY (transaction_id) REFERENCES transactions(transaction_id) ON DELETE CASCADE,
  CONSTRAINT fk_approvals_reviewer FOREIGN KEY (reviewer_id) REFERENCES users(user_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
