
<?php
/**
 * ==========================================
 * ORGFINANCE - SECURE LOGIN
 * ==========================================
 * Login using User Code OR Email.
 *
 * Failed login protection:
 * 3 attempts = 1-minute lockout
 * 6 attempts = 1-minute lockout
 * 9 attempts = 24-hour lockout
 *
 * Successful login resets failed attempts.
 * Remember Me remembers username/email for 30 days.
 * Password recovery has been removed.
 * ==========================================
 */

require_once __DIR__ . '/../includes/session.php';
require_once __DIR__ . '/../config/database.php';

date_default_timezone_set('Asia/Manila');

$timezone = new DateTimeZone('Asia/Manila');

// ==========================================
// VERIFY DATABASE CONNECTION
// ==========================================

if (!isset($conn) || !($conn instanceof mysqli)) {
    error_log('[OrgFinance] Database connection is unavailable.');
    http_response_code(500);
    exit('Unable to connect to the database. Please try again later.');
}

// ==========================================
// REDIRECT ALREADY AUTHENTICATED USERS
// ==========================================

$existingUserId = filter_var(
    $_SESSION['user_id'] ?? null,
    FILTER_VALIDATE_INT,
    ['options' => ['min_range' => 1]]
);

if ($existingUserId !== false) {
    header('Location: ../dashboard.php');
    exit;
}

// ==========================================
// INITIALIZE CSRF TOKEN
// ==========================================

if (
    !isset($_SESSION['csrf_token']) ||
    !is_string($_SESSION['csrf_token']) ||
    $_SESSION['csrf_token'] === ''
) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

$csrfToken = $_SESSION['csrf_token'];

$error = '';
$oldUserCode = '';

// ==========================================
// LOAD REMEMBERED USERNAME OR EMAIL
// ==========================================

if (
    isset($_COOKIE['orgfinance_remembered_user']) &&
    is_string($_COOKIE['orgfinance_remembered_user'])
) {
    $rememberedUser = trim($_COOKIE['orgfinance_remembered_user']);

    if (
        $rememberedUser !== '' &&
        strlen($rememberedUser) <= 150
    ) {
        $oldUserCode = $rememberedUser;
    }
}

// ==========================================
// HELPER: CREATE LOGIN ATTEMPT RECORD
// ==========================================

function orgPrepareLoginAttempt(
    mysqli $conn,
    string $userCode,
    string $ipAddress,
    string $today
): void {
    $stmt = $conn->prepare(
        "INSERT IGNORE INTO login_attempts
        (
            user_code,
            ip_address,
            failed_attempts,
            locked_until,
            attempt_date,
            last_failed_at
        )
        VALUES (?, ?, 0, NULL, ?, NULL)"
    );

    try {
        $stmt->bind_param('sss', $userCode, $ipAddress, $today);
        $stmt->execute();
    } finally {
        $stmt->close();
    }
}

// ==========================================
// HELPER: CHECK LOGIN LOCKOUT
// ==========================================

function orgGetLoginLockout(
    mysqli $conn,
    string $userCode,
    string $ipAddress
): ?string {

    $timezone = new DateTimeZone('Asia/Manila');
    $now = new DateTimeImmutable('now', $timezone);

    $today = $now->format('Y-m-d');
    $nowString = $now->format('Y-m-d H:i:s');

    orgPrepareLoginAttempt($conn, $userCode, $ipAddress, $today);

    $conn->begin_transaction();

    try {
        $stmt = $conn->prepare(
            "SELECT failed_attempts, locked_until, attempt_date
             FROM login_attempts
             WHERE user_code = ?
             AND ip_address = ?
             LIMIT 1
             FOR UPDATE"
        );

        try {
            $stmt->bind_param('ss', $userCode, $ipAddress);
            $stmt->execute();

            $stmt->bind_result(
                $attempts,
                $lockedUntil,
                $attemptDate
            );

            if (!$stmt->fetch()) {
                throw new RuntimeException('Login attempt record not found.');
            }
        } finally {
            $stmt->close();
        }

        $attempts = (int) $attempts;

        // Reset attempts when the calendar day changes.
        if ($attemptDate !== $today) {
            $attempts = 0;
            $lockedUntil = null;

            $stmt = $conn->prepare(
                "UPDATE login_attempts
                 SET failed_attempts = 0,
                     locked_until = NULL,
                     attempt_date = ?,
                     last_failed_at = NULL
                 WHERE user_code = ?
                 AND ip_address = ?"
            );

            try {
                $stmt->bind_param('sss', $today, $userCode, $ipAddress);
                $stmt->execute();
            } finally {
                $stmt->close();
            }
        }

        // Reset the 24-hour lockout after it expires.
        elseif (
            $attempts >= 9 &&
            ($lockedUntil === null || $lockedUntil <= $nowString)
        ) {
            $attempts = 0;
            $lockedUntil = null;

            $stmt = $conn->prepare(
                "UPDATE login_attempts
                 SET failed_attempts = 0,
                     locked_until = NULL,
                     attempt_date = ?,
                     last_failed_at = NULL
                 WHERE user_code = ?
                 AND ip_address = ?"
            );

            try {
                $stmt->bind_param('sss', $today, $userCode, $ipAddress);
                $stmt->execute();
            } finally {
                $stmt->close();
            }
        }

        $conn->commit();

        if ($lockedUntil !== null && $lockedUntil > $nowString) {
            $expiry = new DateTimeImmutable($lockedUntil, $timezone);

            $remaining = max(
                1,
                $expiry->getTimestamp() - $now->getTimestamp()
            );

            if ($remaining >= 3600) {
                $hours = (int) ceil($remaining / 3600);

                return "Too many failed login attempts. Please try again in approximately {$hours} hour(s).";
            }

            $minutes = (int) ceil($remaining / 60);

            return "Too many failed login attempts. Please try again in approximately {$minutes} minute(s).";
        }

        return null;

    } catch (Throwable $e) {
        if ($conn->in_transaction) {
            $conn->rollback();
        }

        throw $e;
    }
}

// ==========================================
// HELPER: RECORD FAILED LOGIN
// ==========================================

function orgRecordFailedLogin(
    mysqli $conn,
    string $userCode,
    string $ipAddress
): ?string {

    $timezone = new DateTimeZone('Asia/Manila');
    $now = new DateTimeImmutable('now', $timezone);

    $today = $now->format('Y-m-d');
    $nowString = $now->format('Y-m-d H:i:s');

    orgPrepareLoginAttempt($conn, $userCode, $ipAddress, $today);

    $conn->begin_transaction();

    try {
        $stmt = $conn->prepare(
            "SELECT failed_attempts, locked_until, attempt_date
             FROM login_attempts
             WHERE user_code = ?
             AND ip_address = ?
             LIMIT 1
             FOR UPDATE"
        );

        try {
            $stmt->bind_param('ss', $userCode, $ipAddress);
            $stmt->execute();

            $stmt->bind_result(
                $attempts,
                $lockedUntil,
                $attemptDate
            );

            if (!$stmt->fetch()) {
                throw new RuntimeException('Login attempt record not found.');
            }
        } finally {
            $stmt->close();
        }

        $attempts = (int) $attempts;

        if ($attemptDate !== $today) {
            $attempts = 0;
            $lockedUntil = null;
        }

        // Do not add attempts while a lockout is active.
        if ($lockedUntil !== null && $lockedUntil > $nowString) {
            $conn->commit();

            return 'Your login is temporarily locked. Please wait before trying again.';
        }

        // Start a new sequence after the 24-hour lockout expires.
        if ($attempts >= 9) {
            $attempts = 0;
            $lockedUntil = null;
        }

        $attempts++;

        $newLock = null;
        $message = null;

        if ($attempts === 3) {
            $newLock = $now->modify('+1 minute');
            $message = 'Three incorrect login attempts. Please wait 1 minute before trying again.';
        } elseif ($attempts === 6) {
            $newLock = $now->modify('+1 minute');
            $message = 'Six incorrect login attempts. Please wait 1 minute before trying again.';
        } elseif ($attempts >= 9) {
            $newLock = $now->modify('+24 hours');
            $message = 'You have reached 9 failed login attempts. Login is locked for 24 hours.';
        }

        $newLockString = $newLock
            ? $newLock->format('Y-m-d H:i:s')
            : null;

        $stmt = $conn->prepare(
            "UPDATE login_attempts
             SET failed_attempts = ?,
                 locked_until = ?,
                 attempt_date = ?,
                 last_failed_at = ?
             WHERE user_code = ?
             AND ip_address = ?"
        );

        try {
            $stmt->bind_param(
                'isssss',
                $attempts,
                $newLockString,
                $today,
                $nowString,
                $userCode,
                $ipAddress
            );

            $stmt->execute();
        } finally {
            $stmt->close();
        }

        $conn->commit();

        return $message;

    } catch (Throwable $e) {
        if ($conn->in_transaction) {
            $conn->rollback();
        }

        throw $e;
    }
}

// ==========================================
// PRESERVE USER INPUT
// ==========================================

if (isset($_POST['user_code']) && is_string($_POST['user_code'])) {
    $oldUserCode = substr(trim($_POST['user_code']), 0, 150);
}

// ==========================================
// PROCESS LOGIN
// ==========================================

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    $submittedToken = $_POST['csrf_token'] ?? null;

    if (
        !is_string($submittedToken) ||
        !validateCsrfToken($submittedToken)
    ) {
        $error = 'Invalid request. Please refresh the page and try again.';
    } else {

        $rawIdentifier = $_POST['user_code'] ?? null;
        $password = $_POST['password'] ?? null;

        if (!is_string($rawIdentifier) || !is_string($password)) {
            $error = 'Invalid username, email, or password.';
        } else {

            $identifier = trim($rawIdentifier);

            if (
                $identifier === '' ||
                strlen($identifier) > 150 ||
                $password === '' ||
                strlen($password) > 4096
            ) {
                $error = 'Invalid username, email, or password.';
            } else {

                // User codes are normalized to uppercase.
                // Email addresses are left unchanged.
                if (strpos($identifier, '@') === false) {
                    $identifier = strtoupper($identifier);
                }

                $ipAddress = $_SERVER['REMOTE_ADDR'] ?? '';

                if (
                    !is_string($ipAddress) ||
                    filter_var($ipAddress, FILTER_VALIDATE_IP) === false
                ) {
                    $error = 'Unable to verify your connection. Please try again.';
                } else {

                    try {

                        // ==================================
                        // FIND USER BY USER CODE OR EMAIL
                        // ==================================

                        $user = null;

                        $stmt = $conn->prepare(
                            "SELECT
                                user_id,
                                user_code,
                                full_name,
                                email,
                                password_hash,
                                role,
                                account_status
                             FROM users
                             WHERE user_code = ?
                                OR email = ?
                             LIMIT 1"
                        );

                        try {
                            $stmt->bind_param('ss', $identifier, $identifier);
                            $stmt->execute();

                            $stmt->bind_result(
                                $dbUserId,
                                $dbUserCode,
                                $dbFullName,
                                $dbEmail,
                                $dbPasswordHash,
                                $dbRole,
                                $dbAccountStatus
                            );

                            if ($stmt->fetch()) {
                                $user = [
                                    'user_id' => $dbUserId,
                                    'user_code' => $dbUserCode,
                                    'full_name' => $dbFullName,
                                    'email' => $dbEmail,
                                    'password_hash' => $dbPasswordHash,
                                    'role' => $dbRole,
                                    'account_status' => $dbAccountStatus
                                ];
                            }
                        } finally {
                            $stmt->close();
                        }

                        // ==================================
                        // CREATE LOCKOUT IDENTIFIER
                        // ==================================

                        if (
                            is_array($user) &&
                            !empty($user['user_code'])
                        ) {
                            $lockoutUserCode = (string) $user['user_code'];
                        } else {
                            // Keep unknown identifiers within VARCHAR(20).
                            $lockoutUserCode = 'X' . substr(
                                hash('sha256', strtolower($identifier)),
                                0,
                                19
                            );
                        }

                        // ==================================
                        // CHECK LOCKOUT
                        // ==================================

                        $lockoutMessage = orgGetLoginLockout(
                            $conn,
                            $lockoutUserCode,
                            $ipAddress
                        );

                        if ($lockoutMessage !== null) {
                            $error = $lockoutMessage;
                        } else {

                            // ==================================
                            // VERIFY PASSWORD
                            // ==================================

                            $credentialsValid = (
                                is_array($user) &&
                                isset($user['password_hash']) &&
                                is_string($user['password_hash']) &&
                                password_verify(
                                    $password,
                                    $user['password_hash']
                                )
                            );

                            // ==================================
                            // VERIFY ACCOUNT STATUS
                            // ==================================

                            $accountActive = (
                                is_array($user) &&
                                isset($user['account_status']) &&
                                strtolower(trim((string) $user['account_status'])) === 'active'
                            );

                            if (!$credentialsValid || !$accountActive) {

                                $lockoutMessage = orgRecordFailedLogin(
                                    $conn,
                                    $lockoutUserCode,
                                    $ipAddress
                                );

                                $error = $lockoutMessage !== null
                                    ? $lockoutMessage
                                    : 'Invalid username, email, or password.';

                            } else {

                                // ==================================
                                // VALIDATE USER INFORMATION
                                // ==================================

                                $userId = filter_var(
                                    $user['user_id'],
                                    FILTER_VALIDATE_INT,
                                    ['options' => ['min_range' => 1]]
                                );

                                $userRole = strtolower(
                                    trim((string) $user['role'])
                                );

                                $validRoles = [
                                    'president',
                                    'adviser',
                                    'treasurer',
                                    'auditor',
                                    'member'
                                ];

                                $validUserInformation = (
                                    $userId !== false &&
                                    is_string($user['user_code']) &&
                                    trim($user['user_code']) !== '' &&
                                    is_string($user['full_name']) &&
                                    is_string($user['email']) &&
                                    in_array($userRole, $validRoles, true)
                                );

                                if (!$validUserInformation) {
                                    $error = 'Invalid account information. Please contact the administrator.';
                                } else {

                                    // ==================================
                                    // RESET FAILED ATTEMPTS
                                    // ==================================

                                    $stmt = $conn->prepare(
                                        "DELETE FROM login_attempts
                                         WHERE user_code = ?
                                         AND ip_address = ?"
                                    );

                                    try {
                                        $stmt->bind_param(
                                            'ss',
                                            $lockoutUserCode,
                                            $ipAddress
                                        );

                                        $stmt->execute();
                                    } finally {
                                        $stmt->close();
                                    }

                                    // ==================================
                                    // REMEMBER USERNAME OR EMAIL
                                    // ==================================

                                    $rememberMe = (
                                        isset($_POST['remember_me']) &&
                                        $_POST['remember_me'] === '1'
                                    );

                                    $cookieSecure = (
                                        isset($_SERVER['HTTPS']) &&
                                        $_SERVER['HTTPS'] !== '' &&
                                        strtolower((string) $_SERVER['HTTPS']) !== 'off'
                                    );

                                    if ($rememberMe) {
                                        setcookie(
                                            'orgfinance_remembered_user',
                                            $identifier,
                                            [
                                                'expires' => time() + (30 * 24 * 60 * 60),
                                                'path' => '/',
                                                'secure' => $cookieSecure,
                                                'httponly' => true,
                                                'samesite' => 'Lax'
                                            ]
                                        );
                                    } else {
                                        setcookie(
                                            'orgfinance_remembered_user',
                                            '',
                                            [
                                                'expires' => time() - 3600,
                                                'path' => '/',
                                                'secure' => $cookieSecure,
                                                'httponly' => true,
                                                'samesite' => 'Lax'
                                            ]
                                        );
                                    }

                                    // ==================================
                                    // REGENERATE SESSION
                                    // ==================================

                                    regenerateSecureSession();

                                    // ==================================
                                    // STORE SESSION INFORMATION
                                    // ==================================

                                    $_SESSION['user_id'] = (int) $userId;
                                    $_SESSION['user_code'] = (string) $user['user_code'];
                                    $_SESSION['full_name'] = (string) $user['full_name'];
                                    $_SESSION['email'] = (string) $user['email'];
                                    $_SESSION['role'] = $userRole;
                                    $_SESSION['login_time'] = time();

                                    // ==================================
                                    // REDIRECT TO DASHBOARD
                                    // ==================================

                                    header('Location: ../dashboard.php');
                                    exit;
                                }
                            }
                        }

                    } catch (Throwable $e) {

                        error_log(
                            '[OrgFinance Login Error] ' . $e->getMessage()
                        );

                        $error = 'Unable to process login right now. Please try again.';
                    }
                }
            }
        }
    }
}

// ==========================================
// ESCAPE OUTPUT
// ==========================================

$escape = static function ($value): string {
    return htmlspecialchars(
        (string) $value,
        ENT_QUOTES | ENT_SUBSTITUTE,
        'UTF-8'
    );
};

?>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <meta name="description" content="OrgFinance Organization Financial Management System">
    <title>Login | OrgFinance</title>

    <style>
        :root {
            --navy: #102846;
            --navy2: #183b62;
            --gold: #d9ad5c;
            --white: #fff;
            --ink: #243247;
            --muted: #718096;
            --line: #dce3ec;
            --danger: #b42318;
        }

        * {
            box-sizing: border-box;
            margin: 0;
            padding: 0;
            font-family: Inter, Arial, Helvetica, sans-serif;
        }

        body {
            min-height: 100vh;
            padding: 34px;
            display: flex;
            align-items: center;
            justify-content: center;
            background:
                radial-gradient(circle at 8% 10%, rgba(217,173,92,.13), transparent 27%),
                linear-gradient(135deg, #eef2f7, #f8fafc);
            color: var(--ink);
        }

        body.intro-running { overflow: hidden; }

        .login-shell {
            width: min(1120px, 100%);
            min-height: 650px;
            display: grid;
            grid-template-columns: 1.02fr .98fr;
            background: var(--white);
            border: 1px solid rgba(16,40,70,.08);
            border-radius: 26px;
            overflow: hidden;
            box-shadow: 0 28px 80px rgba(16,40,70,.14);
            opacity: 1;
            transform: translateY(0);
            transition: opacity .7s ease, transform .7s ease;
        }

        body.intro-running .login-shell {
            opacity: 0;
            visibility: hidden;
            transform: translateY(24px);
        }

        /* LEFT BRAND PANEL */

        .brand-panel {
            position: relative;
            isolation: isolate;
            overflow: hidden;
            padding: 58px 54px;
            display: flex;
            flex-direction: column;
            justify-content: space-between;
            color: #fff;
            background: linear-gradient(145deg,#102846 0%,#173a60 62%,#0b1d33 100%);
        }

        .brand-panel:before,
        .brand-panel:after {
            content: "";
            position: absolute;
            z-index: -1;
            border: 1px solid rgba(217,173,92,.22);
            border-radius: 50%;
        }

        .brand-panel:before {
            width: 440px;
            height: 440px;
            right: -190px;
            top: -170px;
        }

        .brand-panel:after {
            width: 340px;
            height: 340px;
            left: -190px;
            bottom: -150px;
        }

        .brand-top {
            display: flex;
            align-items: center;
            gap: 16px;
        }

        .brand-logo {
            width: 76px;
            height: 76px;
            object-fit: contain;
            background: #fff;
            border-radius: 17px;
            padding: 7px;
            box-shadow: 0 8px 24px rgba(0,0,0,.16);
        }

        .brand-name {
            font-size: 27px;
            font-weight: 800;
            letter-spacing: -.7px;
        }

        .brand-name span { color: var(--gold); }

        .brand-tagline {
            margin-top: 5px;
            color: rgba(255,255,255,.72);
            font-size: 11px;
            letter-spacing: 1.3px;
            text-transform: uppercase;
        }

        .welcome-copy { margin-top: 55px; }

        .welcome-copy .eyebrow {
            color: var(--gold);
            font-size: 11px;
            font-weight: 800;
            letter-spacing: 2.6px;
            text-transform: uppercase;
        }

        .welcome-copy h1 {
            max-width: 430px;
            margin: 15px 0 18px;
            font-size: clamp(34px,4vw,48px);
            line-height: 1.12;
            letter-spacing: -1.4px;
        }

        .welcome-copy p {
            max-width: 410px;
            color: rgba(255,255,255,.76);
            font-size: 14px;
            line-height: 1.9;
        }

        /* FINANCIAL ILLUSTRATION */

        .finance-art {
            position: relative;
            height: 205px;
            margin: 25px auto 10px;
            width: min(390px,100%);
        }

        .art-orbit {
            position: absolute;
            width: 190px;
            height: 190px;
            border: 1px solid rgba(244,229,189,.24);
            border-radius: 50%;
            left: 50%;
            top: 8px;
            transform: translateX(-50%);
        }

        .art-orbit:before,
        .art-orbit:after {
            content: "";
            position: absolute;
            border: 1px solid rgba(244,229,189,.16);
            border-radius: 50%;
            inset: 18px;
        }

        .art-orbit:after { inset: 38px; }

        .art-sheet {
            position: absolute;
            left: 50%;
            top: 30px;
            width: 126px;
            height: 155px;
            transform: translateX(-50%) rotate(5deg);
            border-radius: 10px;
            background: #fffdf7;
            box-shadow: 0 18px 35px rgba(0,0,0,.25);
            padding: 20px 15px;
            color: var(--navy);
        }

        .art-sheet strong {
            display: block;
            font-size: 12px;
            letter-spacing: .5px;
        }

        .art-sheet small {
            display: block;
            margin-top: 5px;
            color: #8290a2;
            font-size: 7px;
            letter-spacing: 1px;
        }

        .art-rule {
            height: 1px;
            background: #e1e5eb;
            margin: 13px 0;
        }

        .art-line {
            height: 5px;
            border-radius: 8px;
            background: #e7ebf0;
            margin: 8px 0;
        }

        .art-line:nth-of-type(3) { width: 72%; }
        .art-line:nth-of-type(4) { width: 88%; }
        .art-line:nth-of-type(5) { width: 58%; }

        .art-coin {
            position: absolute;
            right: 42px;
            bottom: 17px;
            width: 57px;
            height: 57px;
            border-radius: 50%;
            display: grid;
            place-items: center;
            background: linear-gradient(145deg,#f5d98e,#c89537);
            border: 5px solid rgba(255,255,255,.2);
            color: #684812;
            font-size: 25px;
            font-weight: 800;
            box-shadow: 0 10px 25px rgba(0,0,0,.2);
        }

        .brand-foot {
            color: rgba(255,255,255,.54);
            font-size: 11px;
            letter-spacing: .3px;
        }

        /* RIGHT LOGIN PANEL */

        .form-panel {
            padding: 62px clamp(30px,5vw,70px);
            display: flex;
            flex-direction: column;
            justify-content: center;
        }

        .form-heading .mini-label {
            color: #b18435;
            font-size: 11px;
            font-weight: 800;
            letter-spacing: 2px;
            text-transform: uppercase;
        }

        .form-heading h2 {
            margin-top: 12px;
            color: var(--navy);
            font-size: 34px;
            letter-spacing: -.8px;
        }

        .form-heading p {
            margin-top: 10px;
            color: var(--muted);
            font-size: 14px;
            line-height: 1.7;
        }

        .error-message {
            margin-top: 22px;
            padding: 12px 14px;
            border-radius: 10px;
            background: #fef3f2;
            color: var(--danger);
            border: 1px solid #fecdc7;
            font-size: 13px;
            line-height: 1.6;
        }

        form { margin-top: 32px; }

        .form-group { margin-bottom: 21px; }

        .form-group label {
            display: block;
            margin-bottom: 9px;
            color: #344258;
            font-size: 13px;
            font-weight: 700;
        }

        .input-wrapper { position: relative; }

        .form-control {
            display: block;
            width: 100%;
            height: 52px;
            padding: 0 16px;
            border: 1px solid var(--line);
            border-radius: 12px;
            background: #fbfcfe;
            color: var(--ink);
            font-size: 14px;
            outline: none;
            transition: border-color .2s, box-shadow .2s, background .2s;
        }

        .form-control::placeholder { color: #a0aaba; }

        .form-control:focus {
            border-color: var(--gold);
            background: #fff;
            box-shadow: 0 0 0 4px rgba(217,173,92,.15);
        }

        .password-input { padding-right: 52px; }

        .toggle-password {
            position: absolute;
            right: 12px;
            top: 50%;
            transform: translateY(-50%);
            border: 0;
            background: transparent;
            color: #758196;
            cursor: pointer;
            padding: 7px;
            border-radius: 7px;
            display: flex;
        }

        .toggle-password:hover {
            color: var(--navy);
            background: #f0f3f7;
        }

        .toggle-password svg {
            width: 20px;
            height: 20px;
        }

        .form-options {
            display: flex;
            align-items: center;
            justify-content: flex-start;
            gap: 12px;
            margin: 3px 0 25px;
            font-size: 12px;
        }

        .remember-option {
            display: flex;
            align-items: center;
            gap: 8px;
            color: #586579;
            cursor: pointer;
        }

        .remember-option input {
            width: 15px;
            height: 15px;
            accent-color: var(--navy);
        }

        .login-button {
            width: 100%;
            height: 53px;
            border: 0;
            border-radius: 12px;
            background: linear-gradient(110deg,var(--navy),var(--navy2));
            color: #fff;
            font-size: 14px;
            font-weight: 800;
            letter-spacing: .3px;
            cursor: pointer;
            box-shadow: 0 9px 20px rgba(16,40,70,.16);
            transition: transform .2s, box-shadow .2s, filter .2s;
        }

        .login-button:hover {
            transform: translateY(-2px);
            box-shadow: 0 13px 25px rgba(16,40,70,.22);
            filter: brightness(1.12);
        }

        .login-button:active { transform: translateY(0); }

        .secure-note {
            display: flex;
            justify-content: center;
            align-items: center;
            gap: 7px;
            margin-top: 24px;
            color: #8993a2;
            font-size: 11px;
        }

        .secure-note svg {
            width: 14px;
            height: 14px;
            color: #b18435;
        }

        .form-footer {
            margin-top: 37px;
            padding-top: 20px;
            border-top: 1px solid #edf0f4;
            text-align: center;
            color: #98a1ae;
            font-size: 11px;
            line-height: 1.7;
        }

        button:focus-visible,
        input:focus-visible {
            outline: 3px solid var(--gold);
            outline-offset: 3px;
        }

        /* ======================================
           INTRO ANIMATION
        ====================================== */

        .intro-scene {
            position: fixed;
            inset: 0;
            z-index: 1000;
            display: flex;
            align-items: center;
            justify-content: center;
            overflow: hidden;
            padding: 24px;
            background:
                radial-gradient(circle at 50% 38%,rgba(56,91,133,.48),transparent 42%),
                linear-gradient(145deg,#091525,#142b4a 58%,#071321);
            opacity: 1;
            visibility: visible;
            transition: opacity .8s ease, visibility .8s ease;
        }

        .intro-scene.is-finished {
            opacity: 0;
            visibility: hidden;
            pointer-events: none;
        }

        .intro-content {
            position: relative;
            width: min(420px,100%);
            height: 390px;
            display: flex;
            align-items: center;
            justify-content: center;
            perspective: 900px;
        }

        .intro-caption {
            position: absolute;
            bottom: 12px;
            left: 0;
            right: 0;
            color: rgba(255,255,255,.82);
            text-align: center;
            font-size: 12px;
            letter-spacing: 2px;
            text-transform: uppercase;
            animation: captionPulse 1.5s ease-in-out infinite;
        }

        /* ======================================
           BRIEFCASE BODY
        ====================================== */

        .briefcase {
            position: absolute;
            z-index: 2;
            top: 132px;
            width: 250px;
            height: 166px;
            border: 3px solid #c9973c;
            border-radius: 16px 16px 21px 21px;
            background: linear-gradient(145deg,#25466d,#102641 70%);
            box-shadow:
                0 24px 55px rgba(0,0,0,.42),
                inset 0 2px 5px rgba(255,255,255,.15);
            transform-origin: center bottom;
            animation: caseEnter .75s cubic-bezier(.2,.8,.2,1) both;
        }

        .briefcase:before {
            content: "";
            position: absolute;
            top: -34px;
            left: 77px;
            width: 90px;
            height: 31px;
            border: 8px solid #c9973c;
            border-bottom: 0;
            border-radius: 13px 13px 0 0;
        }

        .briefcase:after {
            content: "";
            position: absolute;
            top: 0;
            left: 0;
            right: 0;
            height: 9px;
            border-radius: 12px 12px 0 0;
            background: rgba(255,255,255,.13);
        }

        /* ======================================
           RECEIPT - STARTS INSIDE BRIEFCASE
        ====================================== */

        .receipt {
            position: absolute;
            z-index: 2;
            left: 50%;
            bottom: 15px;
            width: 176px;
            min-height: 230px;
            padding: 22px 15px 18px;
            color: #23344b;
            text-align: center;
            background: #fffdf7;
            box-shadow: 0 12px 35px rgba(0,0,0,.28);
            clip-path: polygon(
                0 0,100% 0,100% 97%,
                94% 100%,88% 97%,82% 100%,
                76% 97%,70% 100%,64% 97%,
                58% 100%,52% 97%,46% 100%,
                40% 97%,34% 100%,28% 97%,
                22% 100%,16% 97%,10% 100%,
                4% 97%,0 100%
            );
            opacity: 0;
            transform: translate(-50%, 125px) scale(.82);
            transform-origin: center bottom;
            animation: receiptRise 1.15s cubic-bezier(.18,.78,.25,1) 2.95s forwards;
        }

        .receipt-brand {
            color: #142b4a;
            font-size: 17px;
            font-weight: 800;
            letter-spacing: -.5px;
        }

        .receipt-brand span { color: #2563eb; }

        .receipt-line {
            height: 1px;
            margin: 12px 0;
            background: #d9dee7;
        }

        .receipt-label {
            font-size: 8px;
            letter-spacing: 2px;
            color: #718096;
        }

        .receipt-title {
            margin-top: 8px;
            font-size: 13px;
            font-weight: 800;
            letter-spacing: 1px;
        }

        .receipt-skeleton {
            height: 5px;
            margin: 10px auto 0;
            border-radius: 5px;
            background: #e4e8ee;
        }

        .receipt-skeleton:nth-of-type(6) { width: 85%; }
        .receipt-skeleton:nth-of-type(7) { width: 65%; }
        .receipt-skeleton:nth-of-type(8) { width: 76%; }

        .receipt-stamp {
            display: inline-block;
            margin-top: 17px;
            padding: 5px 10px;
            border: 1px solid #d2a64e;
            color: #9b7024;
            font-size: 8px;
            font-weight: 800;
            letter-spacing: 1.5px;
            transform: rotate(-5deg);
        }

        /* ======================================
           BRIEFCASE FRONT PANEL
           Keeps the receipt inside the case
           until it rises above the opening.
        ====================================== */

        .case-front {
            position: absolute;
            z-index: 4;
            left: -3px;
            right: -3px;
            bottom: -3px;
            height: 72px;
            border: 3px solid #c9973c;
            border-top: 3px solid #d9ad5c;
            border-radius: 0 0 17px 17px;
            background: linear-gradient(145deg,#25466d,#102641 80%);
            box-shadow:
                inset 0 3px 5px rgba(255,255,255,.12),
                0 -2px 5px rgba(0,0,0,.12);
            pointer-events: none;
        }

        .case-front:after {
            content: "";
            position: absolute;
            top: 0;
            left: 50%;
            width: 38px;
            height: 4px;
            transform: translateX(-50%);
            border-radius: 0 0 5px 5px;
            background: #d9ad5c;
        }

        /* ======================================
           BRIEFCASE LID
        ====================================== */

        .case-lid {
            position: absolute;
            z-index: 5;
            left: -3px;
            right: -3px;
            top: -3px;
            height: 73px;
            border: 3px solid #d9ad5c;
            border-radius: 14px 14px 5px 5px;
            background: linear-gradient(145deg,#315982,#183453);
            transform-origin: 50% 0;
            animation: caseOpen .9s cubic-bezier(.4,0,.2,1) 2.15s forwards;
            box-shadow: inset 0 3px 5px rgba(255,255,255,.14);
            transform-style: preserve-3d;
            backface-visibility: visible;
        }

        /* ======================================
           REALISTIC GOLD PADLOCK
        ====================================== */

        .case-lock {
            position: absolute;
            z-index: 7;
            left: 50%;
            top: 48px;
            width: 34px;
            height: 43px;
            transform: translateX(-50%);
            transform-origin: center center;
            animation: lockFall .55s cubic-bezier(.55,.05,.8,.4) 1.60s forwards;
        }

        /* Moving lock shackle */

        .lock-shackle {
            position: absolute;
            z-index: 1;
            left: 7px;
            top: 0;
            width: 20px;
            height: 23px;
            border: 5px solid #f0c76f;
            border-bottom: 0;
            border-radius: 13px 13px 0 0;
            transform-origin: 50% 100%;
            animation: unlockShackle .55s cubic-bezier(.2,.7,.3,1) 1.00s forwards;
        }

        /* Gold lock body */

        .lock-body {
            position: absolute;
            z-index: 2;
            left: 0;
            bottom: 0;
            width: 34px;
            height: 27px;
            display: flex;
            align-items: center;
            justify-content: center;
            border: 2px solid #d9a642;
            border-radius: 6px;
            background: linear-gradient(145deg,#f7d77f,#bd8428);
            box-shadow:
                inset 0 2px 4px rgba(255,255,255,.45),
                0 3px 7px rgba(0,0,0,.25);
        }

        /* Lock keyhole */

        .lock-keyhole {
            position: relative;
            width: 6px;
            height: 9px;
            border-radius: 5px 5px 3px 3px;
            background: #80551c;
        }

        .lock-keyhole:after {
            content: "";
            position: absolute;
            left: 1px;
            bottom: -3px;
            width: 4px;
            height: 5px;
            background: #80551c;
        }

        /* ======================================
           ANIMATION KEYFRAMES
        ====================================== */

        @keyframes caseEnter {
            from {
                opacity: 0;
                transform: translateY(35px) scale(.78);
            }

            to {
                opacity: 1;
                transform: translateY(0) scale(1);
            }
        }

        /* Shackle lifts to release the lock */

        @keyframes unlockShackle {
            0% {
                transform: rotate(0deg) translateY(0);
            }

            45% {
                transform: rotate(-25deg) translateY(-3px);
            }

            100% {
                transform: rotate(-48deg) translateY(-8px);
            }
        }

        /* Entire unlocked padlock drops away */

        @keyframes lockFall {
            0% {
                opacity: 1;
                transform: translateX(-50%) translateY(0) rotate(0deg);
            }

            20% {
                opacity: 1;
                transform: translateX(-50%) translateY(-3px) rotate(-7deg);
            }

            65% {
                opacity: .8;
                transform: translateX(-50%) translateY(28px) rotate(13deg);
            }

            100% {
                opacity: 0;
                transform: translateX(-50%) translateY(75px) rotate(25deg);
                visibility: hidden;
            }
        }

        /* Briefcase lid opens after lock disappears */

        @keyframes caseOpen {
            0% {
                transform: rotateX(0);
            }

            15% {
                transform: rotateX(-5deg);
            }

            100% {
                transform: rotateX(112deg);
            }
        }

        /* Receipt rises from inside the briefcase */

        @keyframes receiptRise {
            0% {
                opacity: 0;
                transform: translate(-50%, 125px) scale(.82);
            }

            15% {
                opacity: 1;
            }

            60% {
                opacity: 1;
                transform: translate(-50%, -12px) scale(1.03);
            }

            82% {
                opacity: 1;
                transform: translate(-50%, -2px) scale(.99);
            }

            100% {
                opacity: 1;
                transform: translate(-50%, 0) scale(1);
            }
        }

        @keyframes captionPulse {
            0%,100% {
                opacity: .65;
            }

            50% {
                opacity: 1;
            }
        }

        /* ======================================
           TABLET
        ====================================== */

        @media (max-width:850px) {
            body { padding: 20px; }

            .login-shell {
                max-width: 650px;
                grid-template-columns: 1fr;
            }

            .brand-panel {
                padding: 36px 40px 28px;
                min-height: 390px;
            }

            .brand-top { gap: 13px; }
            .brand-logo { width: 62px; height: 62px; }
            .brand-name { font-size: 24px; }
            .welcome-copy { margin-top: 35px; }
            .welcome-copy h1 { font-size: 36px; }

            .finance-art {
                height: 145px;
                margin: 5px auto 0;
                transform: scale(.76);
                transform-origin: top center;
            }

            .form-panel { padding: 44px 50px 38px; }
        }

        /* ======================================
           MOBILE
        ====================================== */

        @media (max-width:520px) {
            body {
                padding: 0;
                align-items: stretch;
                background: #fff;
            }

            .login-shell {
                min-height: 100vh;
                border: 0;
                border-radius: 0;
                box-shadow: none;
            }

            .brand-panel {
                padding: 27px 25px 20px;
                min-height: 330px;
            }

            .brand-logo {
                width: 53px;
                height: 53px;
                border-radius: 13px;
            }

            .brand-name { font-size: 21px; }
            .brand-tagline { font-size: 9px; }
            .welcome-copy { margin-top: 27px; }
            .welcome-copy h1 { font-size: 31px; margin: 10px 0; }

            .welcome-copy p {
                font-size: 12px;
                line-height: 1.7;
            }

            .finance-art {
                height: 110px;
                transform: scale(.58);
                transform-origin: top center;
                margin: 0 auto -10px;
            }

            .brand-foot { font-size: 10px; }
            .form-panel { padding: 37px 25px 28px; }
            .form-heading h2 { font-size: 29px; }

            .form-heading p { font-size: 13px; }
            form { margin-top: 25px; }
            .form-options { font-size: 11px; }
            .form-footer { margin-top: 27px; }
            .intro-content { height: 350px; transform: scale(.88); }
        }

        /* ======================================
           REDUCED MOTION ACCESSIBILITY
        ====================================== */

        @media (prefers-reduced-motion:reduce) {
            .intro-scene,
            .briefcase,
            .case-lid,
            .case-lock,
            .lock-shackle,
            .receipt,
            .intro-caption,
            .login-shell {
                animation: none !important;
                transition: none !important;
            }

            .intro-scene { display: none; }

            body.intro-running .login-shell {
                opacity: 1;
                visibility: visible;
                transform: none;
            }
        }
    </style>
</head>

<body<?= ($_SERVER['REQUEST_METHOD'] === 'GET' && empty($error)) ? ' class="intro-running"' : ''; ?>>

<?php if ($_SERVER['REQUEST_METHOD'] === 'GET' && empty($error)): ?>
<div class="intro-scene" id="introScene" aria-label="OrgFinance briefcase unlocking animation">
    <div class="intro-content">

        <!-- BRIEFCASE -->

        <div class="briefcase" aria-hidden="true">

            <!-- RECEIPT STARTS INSIDE THE BRIEFCASE -->

            <div class="receipt">
                <div class="receipt-brand">Org<span>Finance</span></div>
                <div class="receipt-line"></div>
                <div class="receipt-label">ORGANIZATION FINANCE</div>
                <div class="receipt-title">SECURE ACCESS</div>
                <div class="receipt-skeleton"></div>
                <div class="receipt-skeleton"></div>
                <div class="receipt-skeleton"></div>
                <div class="receipt-stamp">AUTHORIZED USERS</div>
            </div>

            <!-- BRIEFCASE FRONT PANEL -->

            <div class="case-front"></div>

            <!-- OPENING LID -->

            <div class="case-lid"></div>

            <!-- REALISTIC PADLOCK -->

            <div class="case-lock">
                <span class="lock-shackle"></span>

                <span class="lock-body">
                    <span class="lock-keyhole"></span>
                </span>
            </div>

        </div>

        <div class="intro-caption">
            Your organization. Your finances. Securely managed.
        </div>

    </div>
</div>
<?php endif; ?>

<main class="login-shell">

    <!-- LEFT BRAND SECTION -->

    <section class="brand-panel" aria-label="About OrgFinance">
        <div>
            <div class="brand-top">
                <img
                    src="../assets/images/orgfinance-logo.png"
                    alt="OrgFinance Logo"
                    class="brand-logo"
                >

                <div>
                    <div class="brand-name">Org<span>Finance</span></div>
                    <div class="brand-tagline">Financial Management System</div>
                </div>
            </div>

            <div class="welcome-copy">
                <div class="eyebrow">Welcome to OrgFinance</div>

                <h1>
                    Smarter finances.<br>
                    Stronger organization.
                </h1>

                <p>
                    Manage your organization's funds with confidence.
                    Keep financial records organized, monitor transactions,
                    and support transparent financial decisions in one
                    secure system.
                </p>
            </div>

            <div class="finance-art" aria-hidden="true">
                <div class="art-orbit"></div>

                <div class="art-sheet">
                    <strong>OrgFinance</strong>
                    <small>FINANCIAL SUMMARY</small>
                    <div class="art-rule"></div>
                    <div class="art-line"></div>
                    <div class="art-line"></div>
                    <div class="art-line"></div>
                    <div class="art-rule"></div>
                    <div class="art-line"></div>
                </div>

                <div class="art-coin">₱</div>
            </div>
        </div>

        <div class="brand-foot">
            Organization Financial Management System · Secure access
        </div>
    </section>

    <!-- RIGHT LOGIN SECTION -->

    <section class="form-panel" aria-label="Sign in">
        <div class="form-heading">
            <div class="mini-label">Member Portal</div>
            <h2>Welcome Back!</h2>

            <p>
                Sign in to access your OrgFinance account and manage
                your organization's finances.
            </p>
        </div>

        <?php if (!empty($error)): ?>
            <div class="error-message" role="alert">
                <?= $escape($error); ?>
            </div>
        <?php endif; ?>

        <form method="POST" action="" autocomplete="on">
            <input
                type="hidden"
                name="csrf_token"
                value="<?= $escape($csrfToken); ?>"
            >

            <!-- USER CODE OR EMAIL -->

            <div class="form-group">
                <label for="user_code">Username or Email</label>

                <input
                    type="text"
                    id="user_code"
                    name="user_code"
                    class="form-control"
                    placeholder="Enter your username or email"
                    autocomplete="username"
                    maxlength="150"
                    value="<?= $escape($oldUserCode); ?>"
                    required
                    autofocus
                >
            </div>

            <!-- PASSWORD -->

            <div class="form-group">
                <label for="password">Password</label>

                <div class="input-wrapper">
                    <input
                        type="password"
                        id="password"
                        name="password"
                        class="form-control password-input"
                        placeholder="Enter your password"
                        autocomplete="current-password"
                        required
                    >

                    <button
                        type="button"
                        class="toggle-password"
                        id="togglePassword"
                        aria-label="Show password"
                        title="Show password"
                    >
                        <svg
                            id="eyeIcon"
                            xmlns="http://www.w3.org/2000/svg"
                            viewBox="0 0 24 24"
                            fill="none"
                            stroke="currentColor"
                            stroke-width="2"
                            stroke-linecap="round"
                            stroke-linejoin="round"
                            aria-hidden="true"
                        >
                            <path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12z"/>
                            <circle cx="12" cy="12" r="3"/>
                            <path id="eyeSlash" d="M3 3l18 18"/>
                        </svg>
                    </button>
                </div>
            </div>

            <!-- REMEMBER ME -->

            <div class="form-options">
                <label class="remember-option">
                    <input
                        type="checkbox"
                        name="remember_me"
                        value="1"
                        <?= (
                            (
                                isset($_POST['remember_me']) &&
                                $_POST['remember_me'] === '1'
                            ) ||
                            (
                                $_SERVER['REQUEST_METHOD'] === 'GET' &&
                                !empty($oldUserCode)
                            )
                        ) ? 'checked' : ''; ?>
                    >
                    Remember Me
                </label>
            </div>

            <button type="submit" class="login-button">
                Sign In
            </button>
        </form>

        <div class="secure-note">
            <svg
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                stroke-width="2"
                stroke-linecap="round"
                stroke-linejoin="round"
                aria-hidden="true"
            >
                <rect x="3" y="10" width="18" height="11" rx="2"/>
                <path d="M7 10V7a5 5 0 0 1 10 0v3"/>
            </svg>

            Your account information is protected.
        </div>

        <div class="form-footer">
            &copy; <?= date('Y'); ?> OrgFinance. All Rights Reserved.
        </div>
    </section>
</main>

<script>
(() => {
    // ======================================
    // SHOW / HIDE PASSWORD
    // ======================================

    const passwordInput = document.getElementById('password');
    const togglePassword = document.getElementById('togglePassword');
    const eyeSlash = document.getElementById('eyeSlash');

    if (passwordInput && togglePassword) {
        togglePassword.addEventListener('click', () => {
            const show = passwordInput.type === 'password';

            passwordInput.type = show ? 'text' : 'password';

            if (eyeSlash) {
                eyeSlash.style.opacity = show ? '0' : '1';
            }

            togglePassword.setAttribute(
                'aria-label',
                show ? 'Hide password' : 'Show password'
            );

            togglePassword.setAttribute(
                'title',
                show ? 'Hide password' : 'Show password'
            );
        });
    }

    // ======================================
    // BRIEFCASE INTRO ANIMATION
    // ======================================

    const scene = document.getElementById('introScene');

    if (scene) {
        // Animation sequence:
        // 1. Briefcase enters.
        // 2. Padlock shackle unlocks.
        // 3. Padlock drops and disappears.
        // 4. Briefcase lid opens.
        // 5. Receipt rises from inside the briefcase.
        // 6. Intro scene fades away.

        window.setTimeout(() => {
            scene.classList.add('is-finished');
            document.body.classList.remove('intro-running');

            window.setTimeout(() => {
                scene.remove();
            }, 850);

        }, 4900);
    }
})();
</script>

</body>
</html>
