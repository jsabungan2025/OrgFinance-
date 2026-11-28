<?php
/**
 * ==========================================
 * ORGFINANCE - DATABASE CONFIGURATION
 * ==========================================
 *
 * Supports:
 * - Local development
 * - InfinityFree hosting
 * - MySQL / MariaDB
 * - Secure error handling
 * - UTF-8 database connections
 */

// Prevent unnecessary reconnection if already connected.
if (!isset($conn) || !($conn instanceof mysqli)) {

    // ==========================================
    // ENVIRONMENT
    // ==========================================

    // Default to production for public hosting.
    $appEnv = strtolower(trim((string) (getenv('APP_ENV') ?: 'production')));

    $isProduction = ($appEnv === 'production');

    // ==========================================
    // DATABASE CONFIGURATION
    // ==========================================

    /*
     * Production:
     * Replace these empty fallback values with
     * your actual InfinityFree database details.
     *
     * Local development defaults are only used
     * when APP_ENV=development.
     */

    $host = getenv('DB_HOST') ?: (
    $isProduction ? '' : 'localhost'
);

    $database = getenv  ('DB_NAME') ?: (
    $isProduction ? '' : 'orgfinance_db'
    );

    $username = getenv('DB_USER') ?: (
    $isProduction ? '' : 'root'
    );

    $password = getenv('DB_PASS') ?: '';



    // ==========================================
    // VALIDATE DATABASE CONFIGURATION
    // ==========================================

    if (
        $host === '' ||
        $database === '' ||
        $username === ''
    ) {
        error_log(
            '[OrgFinance] Database configuration is incomplete.'
        );

        http_response_code(500);

        exit(
            'Database configuration error. Please contact the administrator.'
        );
    }

    // ==========================================
    // MYSQLI VALIDATION
    // ==========================================

    if (!extension_loaded('mysqli')) {

        error_log(
            '[OrgFinance] MySQLi extension is not available.'
        );

        http_response_code(500);

        exit(
            'Database service is unavailable. Please contact the administrator.'
        );
    }

    // ==========================================
    // MYSQLI ERROR HANDLING
    // ==========================================

    mysqli_report(
        MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT
    );

    // ==========================================
    // DATABASE CONNECTION
    // ==========================================

    try {

        $conn = mysqli_init();

        if ($conn === false) {
            throw new RuntimeException(
                'Unable to initialize MySQL connection.'
            );
        }

        // Connection timeout: 5 seconds
        $conn->options(
            MYSQLI_OPT_CONNECT_TIMEOUT,
            5
        );

        // Connect to database
        $conn->real_connect(
            $host,
            $username,
            $password,
            $database
        );

        // Set database character encoding
        $conn->set_charset('utf8mb4');

    } catch (Throwable $e) {

        // Log the actual error privately.
        error_log(
            '[OrgFinance Database Error] ' . $e->getMessage()
        );

        // Never expose database details publicly.
        http_response_code(500);

        exit(
            'A database connection error occurred. Please try again later.'
        );
    }
}