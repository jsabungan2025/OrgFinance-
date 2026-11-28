
<?php

// =============================================
// ORGFINANCE SECURE SESSION CONFIGURATION
// =============================================

if (session_status() === PHP_SESSION_NONE) {

    // Prevent uninitialized session IDs.
    ini_set('session.use_strict_mode', '1');

    // Allow session IDs through cookies only.
    ini_set('session.use_only_cookies', '1');
    ini_set('session.use_trans_sid', '0');

    // Prevent session IDs from being exposed in URLs.
    ini_set('session.use_cookies', '1');

    // Custom session name.
    session_name('ORGFINANCE_SESSION');

    // Detect HTTPS.
    $isSecure = (
        isset($_SERVER['HTTPS']) &&
        $_SERVER['HTTPS'] !== '' &&
        strtolower($_SERVER['HTTPS']) !== 'off'
    );

    // Configure secure session cookies.
    session_set_cookie_params([
        'lifetime' => 0,
        'path' => '/',
        'secure' => $isSecure,
        'httponly' => true,
        'samesite' => 'Lax'
    ]);

    // Start session.
    if (!session_start()) {
        throw new RuntimeException(
            'Unable to start the session.'
        );
    }
}

// =============================================
// SESSION INVALIDATION
// =============================================

function invalidateUserSession(): void
{
    if (session_status() !== PHP_SESSION_ACTIVE) {
        return;
    }

    $_SESSION = [];

    if (ini_get('session.use_cookies')) {
        $params = session_get_cookie_params();
        setcookie(session_name(), '', [
            'expires' => time() - 42000,
            'path' => $params['path'],
            'domain' => $params['domain'],
            'secure' => $params['secure'],
            'httponly' => $params['httponly'],
            'samesite' => $params['samesite'] ?? 'Lax'
        ]);
    }


    session_destroy();
}


// =============================================
// SESSION ID REGENERATION
// =============================================

function regenerateSecureSession(): void
{
    if (session_status() !== PHP_SESSION_ACTIVE) {
        throw new RuntimeException(
            'Cannot regenerate an inactive session.'
        );
    }

    // Regenerate session ID to prevent session fixation.
    if (!session_regenerate_id(true)) {
        throw new RuntimeException(
            'Unable to regenerate the session ID.'
        );
    }

    // Generate a fresh CSRF token after authentication.
    $_SESSION['csrf_token'] = bin2hex(
        random_bytes(32)
    );
}

// =============================================
// CSRF TOKEN GENERATION
// =============================================

if (session_status() === PHP_SESSION_ACTIVE) {

    if (
        !isset($_SESSION['csrf_token']) ||
        !is_string($_SESSION['csrf_token']) ||
        $_SESSION['csrf_token'] === ''
    ) {
        $_SESSION['csrf_token'] = bin2hex(
            random_bytes(32)
        );
    }

}

// =============================================
// CSRF TOKEN VALIDATION
// =============================================

function validateCsrfToken($token): bool
{
    if (
        session_status() !== PHP_SESSION_ACTIVE ||
        !isset($_SESSION['csrf_token']) ||
        !is_string($_SESSION['csrf_token']) ||
        !is_string($token) ||
        $token === ''
    ) {
        return false;
    }

    return hash_equals(
        $_SESSION['csrf_token'],
        $token
    );
}

// =============================================
// CSRF TOKEN REFRESH
// =============================================

function refreshCsrfToken(): string
{
    if (session_status() !== PHP_SESSION_ACTIVE) {
        throw new RuntimeException(
            'Cannot refresh CSRF token without an active session.'
        );
    }

    $_SESSION['csrf_token'] = bin2hex(
        random_bytes(32)
    );

    return $_SESSION['csrf_token'];
}

?>
