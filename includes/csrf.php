
<?php
/**
 * ==========================================
 * ORGFINANCE - CSRF PROTECTION
 * ==========================================
 *
 * Protects forms and POST requests against
 * Cross-Site Request Forgery (CSRF).
 */

require_once __DIR__ . '/session.php';

// ==========================================
// GENERATE CSRF TOKEN
// ==========================================

if (!function_exists('generateCsrfToken')) {

    function generateCsrfToken(): string
    {
        if (session_status() !== PHP_SESSION_ACTIVE) {

            throw new RuntimeException(
                'An active session is required to generate a CSRF token.'
            );
        }

        if (
            !isset($_SESSION['csrf_token']) ||
            !is_string($_SESSION['csrf_token']) ||
            !preg_match(
                '/\A[a-f0-9]{64}\z/',
                $_SESSION['csrf_token']
            )
        ) {

            $_SESSION['csrf_token'] = bin2hex(
                random_bytes(32)
            );
        }

        return $_SESSION['csrf_token'];
    }
}

// ==========================================
// GET CSRF TOKEN
// ==========================================

if (!function_exists('getCsrfToken')) {

    function getCsrfToken(): string
    {
        return generateCsrfToken();
    }
}

// ==========================================
// VERIFY CSRF TOKEN
// ==========================================

if (!function_exists('verifyCsrfToken')) {

    function verifyCsrfToken(?string $token): bool
    {
        if (session_status() !== PHP_SESSION_ACTIVE) {
            return false;
        }

        if (
            !is_string($token) ||
            $token === '' ||
            strlen($token) !== 64 ||
            !ctype_xdigit($token)
        ) {
            return false;
        }

        $sessionToken = $_SESSION['csrf_token'] ?? null;

        if (
            !is_string($sessionToken) ||
            strlen($sessionToken) !== 64 ||
            !ctype_xdigit($sessionToken)
        ) {
            return false;
        }

        return hash_equals(
            $sessionToken,
            $token
        );
    }
}

// ==========================================
// REQUIRE VALID CSRF TOKEN
// ==========================================

if (!function_exists('requireCsrfToken')) {

    function requireCsrfToken(): void
    {
        if (session_status() !== PHP_SESSION_ACTIVE) {

            http_response_code(403);

            exit('Security session is unavailable.');
        }

        $method = strtoupper(
            (string) ($_SERVER['REQUEST_METHOD'] ?? '')
        );

        if ($method !== 'POST') {

            http_response_code(405);

            header('Allow: POST');

            exit('Method not allowed.');
        }

        $submittedToken = $_POST['csrf_token'] ?? null;

        if (
            !is_string($submittedToken) ||
            !verifyCsrfToken($submittedToken)
        ) {

            http_response_code(403);

            exit(
                'Invalid security token. Please refresh the page and try again.'
            );
        }
    }
}

// ==========================================
// REGENERATE CSRF TOKEN
// ==========================================

if (!function_exists('regenerateCsrfToken')) {

    function regenerateCsrfToken(): string
    {
        if (session_status() !== PHP_SESSION_ACTIVE) {

            throw new RuntimeException(
                'An active session is required to regenerate a CSRF token.'
            );
        }

        if (function_exists('refreshCsrfToken')) {

            return refreshCsrfToken();
        }

        $_SESSION['csrf_token'] = bin2hex(
            random_bytes(32)
        );

        return $_SESSION['csrf_token'];
    }
}

// ==========================================
// CSRF HIDDEN INPUT
// ==========================================

if (!function_exists('csrfField')) {

    function csrfField(): string
    {
        $token = htmlspecialchars(
            generateCsrfToken(),
            ENT_QUOTES | ENT_SUBSTITUTE,
            'UTF-8'
        );

        return
            '<input type="hidden" name="csrf_token" value="' .
            $token .
            '">';
    }
}

?>
