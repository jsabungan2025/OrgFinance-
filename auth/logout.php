
<?php

require_once __DIR__ . '/../includes/session.php';

// ==========================================
// ORGFINANCE SECURE LOGOUT
// ==========================================

// ==========================================
// ALLOW POST REQUESTS ONLY
// ==========================================

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {

    http_response_code(405);
    header('Allow: POST');

    exit('Method not allowed.');
}

// ==========================================
// VALIDATE CSRF TOKEN
// ==========================================

$submittedToken = $_POST['csrf_token'] ?? null;

if (
    !is_string($submittedToken) ||
    !validateCsrfToken($submittedToken)
) {

    http_response_code(403);

    exit(
        'Invalid security token. Please refresh the page and try again.'
    );
}

// ==========================================
// PREVENT CACHED AUTHENTICATED PAGES
// ==========================================

header(
    'Cache-Control: no-store, no-cache, must-revalidate, max-age=0'
);

header('Pragma: no-cache');
header('Expires: 0');

// ==========================================
// CLEAR SESSION DATA
// ==========================================

$_SESSION = [];

// ==========================================
// REMOVE SESSION COOKIE
// ==========================================

if (ini_get('session.use_cookies')) {

    $params = session_get_cookie_params();

    setcookie(
        session_name(),
        '',
        [
            'expires' => time() - 42000,
            'path' => $params['path'],
            'domain' => $params['domain'],
            'secure' => $params['secure'],
            'httponly' => $params['httponly'],
            'samesite' => $params['samesite'] ?? 'Lax'
        ]
    );
}

// ==========================================
// CLOSE SESSION BEFORE DESTROYING
// ==========================================

if (session_status() === PHP_SESSION_ACTIVE) {

    session_write_close();

}

// ==========================================
// DESTROY SERVER-SIDE SESSION
// ==========================================

if (session_status() === PHP_SESSION_NONE) {

    // The session was already closed.
    // Do not start another session just to destroy it.

} else {

    session_destroy();

}

// ==========================================
// REDIRECT TO LOGIN
// ==========================================

header('Location: login.php');
exit;

