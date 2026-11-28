
<?php
/**
 * ==========================================
 * ORGFINANCE - APPLICATION CONFIGURATION
 * ==========================================
 *
 * Central configuration for:
 * - Application name
 * - Environment
 * - Base URL
 * - Application paths
 * - Timezone
 *
 * Supports local development and shared hosting.
 */

// ==========================================
// ENVIRONMENT
// ==========================================

$appEnv = strtolower(
    trim((string) (getenv('APP_ENV') ?: 'production'))
);

// ==========================================
// APPLICATION NAME
// ==========================================

$appName = 'OrgFinance';

// ==========================================
// TIMEZONE
// ==========================================

$appTimezone = 'Asia/Manila';

if (!@date_default_timezone_set($appTimezone)) {
    error_log('[OrgFinance] Failed to set application timezone.');
}

// ==========================================
// APPLICATION DIRECTORY
// ==========================================

$appRoot = realpath(__DIR__ . '/..');

if ($appRoot === false) {
    error_log('[OrgFinance] Application root could not be resolved.');

    http_response_code(500);
    exit('Application configuration error.');
}

// ==========================================
// APPLICATION URL
// ==========================================

/*
 * Optionally set APP_URL in your hosting environment.
 *
 * Example:
 * https://orgfinance-management.infy.click
 *
 * If the application is installed inside a subfolder:
 * https://example.com/OrgFinance
 *
 * Leave APP_URL unset to auto-detect the
 * installation directory from DOCUMENT_ROOT.
 */

$appUrl = rtrim(
    trim((string) (getenv('APP_URL') ?: '')),
    '/'
);

if ($appUrl === '') {

    $isHttps =
        (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
        ||
        (
            isset($_SERVER['SERVER_PORT'])
            && (string) $_SERVER['SERVER_PORT'] === '443'
        );

    $scheme = $isHttps ? 'https' : 'http';

    $host = $_SERVER['HTTP_HOST'] ?? '';

    // Remove invalid host characters.
    $host = preg_replace('/[^a-zA-Z0-9.\-:\[\]]/', '', $host);

    $documentRoot = isset($_SERVER['DOCUMENT_ROOT'])
        ? realpath($_SERVER['DOCUMENT_ROOT'])
        : false;

    if ($host !== '') {

        $basePath = '';

        if ($documentRoot !== false) {

            $normalizedRoot = str_replace(
                '\\',
                '/',
                $appRoot
            );

            $normalizedDocumentRoot = str_replace(
                '\\',
                '/',
                $documentRoot
            );

            if (
                strpos(
                    $normalizedRoot,
                    $normalizedDocumentRoot
                ) === 0
            ) {

                $basePath = substr(
                    $normalizedRoot,
                    strlen($normalizedDocumentRoot)
                );
            }
        }

        $basePath = '/' . trim($basePath, '/');

        if ($basePath === '/') {
            $basePath = '';
        }

        $appUrl = $scheme . '://' . $host . $basePath;
    }
}

// ==========================================
// APPLICATION CONSTANTS
// ==========================================

if (!defined('APP_NAME')) {
    define('APP_NAME', $appName);
}

if (!defined('APP_ENV')) {
    define('APP_ENV', $appEnv);
}

if (!defined('APP_ROOT')) {
    define('APP_ROOT', $appRoot);
}

if (!defined('APP_URL')) {
    define('APP_URL', $appUrl);
}

if (!defined('APP_TIMEZONE')) {
    define('APP_TIMEZONE', $appTimezone);
}

if (!defined('APP_IS_PRODUCTION')) {
    define(
        'APP_IS_PRODUCTION',
        APP_ENV === 'production'
    );
}

// ==========================================
// APPLICATION CONFIGURATION ARRAY
// ==========================================

$appConfig = [
    'name'        => APP_NAME,
    'environment'  => APP_ENV,
    'url'         => APP_URL,
    'root'        => APP_ROOT,
    'timezone'     => APP_TIMEZONE,
    'production'   => APP_IS_PRODUCTION,
];
