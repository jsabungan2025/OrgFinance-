
-- =============================================
-- ORGFINANCE
-- Migration: 010_create_login_attempts_table
-- Description: Track login attempts for security
-- =============================================

CREATE TABLE IF NOT EXISTS `login_attempts` (

    `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,

    `user_id` INT UNSIGNED DEFAULT NULL,

    `identifier` VARCHAR(255) NOT NULL,

    `ip_address` VARCHAR(45) DEFAULT NULL,

    `user_agent` TEXT DEFAULT NULL,

    `is_successful` TINYINT(1) NOT NULL DEFAULT 0,

    `attempted_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,

    PRIMARY KEY (`id`),

    INDEX `idx_login_identifier` (`identifier`),

    INDEX `idx_login_ip` (`ip_address`),

    INDEX `idx_login_user_id` (`user_id`),

    INDEX `idx_login_attempted_at` (`attempted_at`),

    INDEX `idx_login_security_check`
        (`identifier`, `ip_address`, `attempted_at`)

) ENGINE=InnoDB
DEFAULT CHARSET=utf8mb4
COLLATE=utf8mb4_unicode_ci;

-- =============================================
-- END OF MIGRATION
-- =============================================
