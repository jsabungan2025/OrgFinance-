
<?php

require_once __DIR__ . '/../config/database.php';
require_once __DIR__ . '/../includes/session.php';
require_once __DIR__ . '/../includes/user_code.php';

// ==========================================
// ORGFINANCE INITIAL SETUP
// ==========================================

$setupKey = getenv('ORGFINANCE_SETUP_KEY');

if (!is_string($setupKey) || $setupKey === '') {
    http_response_code(404);
    exit('Initial setup is disabled.');
}

// ==========================================
// REQUEST METHOD VALIDATION
// ==========================================

$requestMethod = $_SERVER['REQUEST_METHOD'] ?? 'GET';

if (!in_array($requestMethod, ['GET', 'POST'], true)) {
    http_response_code(405);
    header('Allow: GET, POST');
    exit('Method not allowed.');
}

// ==========================================
// INITIALIZE VARIABLES
// ==========================================

$message = '';
$messageType = '';
$fullName = '';
$email = '';
$setupCompleted = false;

// ==========================================
// VERIFY SETUP KEY AND CSRF ON POST
// ==========================================

if ($requestMethod === 'POST') {

    $submittedSetupKey = $_POST['setup_key'] ?? null;

    if (
        !is_string($submittedSetupKey) ||
        !hash_equals($setupKey, $submittedSetupKey)
    ) {
        http_response_code(403);
        exit('Invalid setup key.');
    }

    $submittedCsrf = $_POST['csrf_token'] ?? null;

    if (
        !is_string($submittedCsrf) ||
        !validateCsrfToken($submittedCsrf)
    ) {
        http_response_code(403);
        exit('Invalid security token. Please refresh the page.');
    }
}

// ==========================================
// DATABASE SETUP CHECK
// ==========================================

$setupLockAcquired = false;
$userCodeLock = null;
$transactionStarted = false;
$stmt = null;

$lockName = 'orgfinance_initial_setup';

try {

    // ======================================
    // ACQUIRE GLOBAL SETUP LOCK
    // ======================================

    if ($requestMethod === 'POST') {

        $lockResult = null;

        $lockStmt = $conn->prepare(
            'SELECT GET_LOCK(?, 10)'
        );

        try {

            $lockStmt->bind_param('s', $lockName);
            $lockStmt->execute();
            $lockStmt->bind_result($lockResult);
            $lockStmt->fetch();

        } finally {

            $lockStmt->close();

        }

        if ((int) $lockResult !== 1) {
            throw new RuntimeException(
                'Unable to acquire initial setup lock.'
            );
        }

        $setupLockAcquired = true;
    }

    // ======================================
    // CHECK EXISTING USERS
    // ======================================

    $result = $conn->query(
        'SELECT COUNT(*) AS total FROM users'
    );

    try {

        $row = $result->fetch_assoc();

    } finally {

        $result->free();

    }

    if ((int) ($row['total'] ?? 0) > 0) {

        $setupCompleted = true;

        if ($requestMethod === 'POST') {

            http_response_code(403);

            $message = 'Initial setup has already been completed.';
            $messageType = 'error';

        }

    } elseif ($requestMethod === 'POST') {

        // ==================================
        // VALIDATE FORM INPUT
        // ==================================

        $rawName = $_POST['full_name'] ?? null;
        $rawEmail = $_POST['email'] ?? null;
        $password = $_POST['password'] ?? null;
        $confirmPassword = $_POST['confirm_password'] ?? null;

        if (
            !is_string($rawName) ||
            !is_string($rawEmail) ||
            !is_string($password) ||
            !is_string($confirmPassword)
        ) {

            $message = 'Invalid form information.';
            $messageType = 'error';

        } else {

            $fullName = trim($rawName);
            $email = strtolower(trim($rawEmail));

            // ==================================
            // VALIDATE FULL NAME
            // ==================================

            if (
                $fullName === '' ||
                strlen($fullName) > 150
            ) {

                $message = 'Please enter a valid full name.';
                $messageType = 'error';

            // ==================================
            // VALIDATE EMAIL
            // ==================================

            } elseif (
                strlen($email) > 254 ||
                !filter_var($email, FILTER_VALIDATE_EMAIL)
            ) {

                $message = 'Please enter a valid email address.';
                $messageType = 'error';

            // ==================================
            // VALIDATE PASSWORD
            // ==================================

            } elseif (strlen($password) < 12) {

                $message = 'Password must contain at least 12 characters.';
                $messageType = 'error';

            } elseif (strlen($password) > 4096) {

                $message = 'Password is too long.';
                $messageType = 'error';

            } elseif ($password !== $confirmPassword) {

                $message = 'Passwords do not match.';
                $messageType = 'error';

            } else {

                // ==================================
                // HASH PASSWORD
                // ==================================

                $passwordHash = password_hash(
                    $password,
                    PASSWORD_DEFAULT
                );

                if (!is_string($passwordHash)) {

                    $message = 'Unable to secure the password.';
                    $messageType = 'error';

                } else {

                    // ==================================
                    // START DATABASE TRANSACTION
                    // ==================================

                    $conn->begin_transaction();
                    $transactionStarted = true;

                    // ==================================
                    // GENERATE TREASURER USER CODE
                    // ==================================

                    $codeResult = acquireUserCode(
                        $conn,
                        'treasurer'
                    );

                    if (
                        !is_array($codeResult) ||
                        !isset($codeResult['code']) ||
                        !is_string($codeResult['code']) ||
                        $codeResult['code'] === '' ||
                        !isset($codeResult['lock']) ||
                        !is_string($codeResult['lock']) ||
                        $codeResult['lock'] === ''
                    ) {

                        throw new RuntimeException(
                            'Unable to generate user code.'
                        );

                    }

                    $userCode = $codeResult['code'];
                    $userCodeLock = $codeResult['lock'];

                    // ==================================
                    // INSERT INITIAL TREASURER
                    // ==================================

                    $stmt = $conn->prepare(
                        "INSERT INTO users (
                            user_code,
                            full_name,
                            email,
                            password_hash,
                            role,
                            account_status
                        ) VALUES (?, ?, ?, ?, 'treasurer', 'active')"
                    );

                    $stmt->bind_param(
                        'ssss',
                        $userCode,
                        $fullName,
                        $email,
                        $passwordHash
                    );

                    $stmt->execute();

                    // ==================================
                    // COMMIT TRANSACTION
                    // ==================================

                    $conn->commit();
                    $transactionStarted = false;

                    // ==================================
                    // MARK SETUP AS COMPLETED
                    // ==================================

                    $setupCompleted = true;

                    $message =
                        'Treasurer account created successfully. ' .
                        'Your Organization User ID is: ' .
                        $userCode;

                    $messageType = 'success';

                    $fullName = '';
                    $email = '';

                    // Generate a fresh CSRF token.
                    refreshCsrfToken();

                }

            }

        }

    }

} catch (Throwable $e) {

    // ======================================
    // ROLLBACK IF NECESSARY
    // ======================================

    if ($transactionStarted) {

        try {

            $conn->rollback();

        } catch (Throwable $rollbackError) {

            error_log(
                '[OrgFinance Setup] Rollback failed.'
            );

        }

    }

    error_log(
        '[OrgFinance Setup Error] ' .
        $e->getMessage()
    );

    $message =
        'Unable to create the initial account. ' .
        'Please try again or contact the administrator.';

    $messageType = 'error';

} finally {

    // ======================================
    // CLOSE INSERT STATEMENT
    // ======================================

    if ($stmt instanceof mysqli_stmt) {
        $stmt->close();
    }

    // ======================================
    // RELEASE USER CODE LOCK
    // ======================================

    if (
        is_string($userCodeLock) &&
        $userCodeLock !== ''
    ) {

        try {

            releaseUserCodeLock(
                $conn,
                $userCodeLock
            );

        } catch (Throwable $e) {

            error_log(
                '[OrgFinance Setup] User-code lock release failed.'
            );

        }

    }

    // ======================================
    // RELEASE GLOBAL SETUP LOCK
    // ======================================

    if ($setupLockAcquired) {

        try {

            $releaseStmt = $conn->prepare(
                'SELECT RELEASE_LOCK(?)'
            );

            try {

                $releaseStmt->bind_param(
                    's',
                    $lockName
                );

                $releaseStmt->execute();

            } finally {

                $releaseStmt->close();

            }

        } catch (Throwable $e) {

            error_log(
                '[OrgFinance Setup] Initial setup lock release failed.'
            );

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

    <meta
        name="viewport"
        content="width=device-width, initial-scale=1.0"
    >

    <meta
        name="robots"
        content="noindex, nofollow"
    >

    <title>OrgFinance Initial Setup</title>

    <style>

        * {
            box-sizing: border-box;
        }

        body {
            margin: 0;
            padding: 25px;
            min-height: 100vh;
            display: flex;
            justify-content: center;
            align-items: center;
            background: #F3F6FA;
            font-family: Arial, Helvetica, sans-serif;
            color: #263247;
        }

        .container {
            width: 100%;
            max-width: 480px;
            background: #FFFFFF;
            padding: 32px;
            border-radius: 14px;
            box-shadow: 0 10px 35px rgba(20, 43, 74, 0.10);
        }

        h1 {
            color: #142B4A;
            font-size: 25px;
            margin: 0 0 10px;
        }

        .subtitle {
            color: #718096;
            font-size: 13px;
            line-height: 1.6;
            margin-bottom: 25px;
        }

        .form-group {
            margin-bottom: 18px;
        }

        label {
            display: block;
            margin-bottom: 8px;
            font-size: 13px;
            font-weight: bold;
        }

        input {
            width: 100%;
            padding: 12px;
            border: 1px solid #D8E0EA;
            border-radius: 8px;
            font-size: 14px;
        }

        input:focus {
            outline: 2px solid #2563EB;
            border-color: #2563EB;
        }

        button {
            width: 100%;
            padding: 14px;
            border: none;
            border-radius: 8px;
            background: #142B4A;
            color: #FFFFFF;
            font-weight: bold;
            cursor: pointer;
            font-size: 14px;
        }

        button:hover {
            background: #2563EB;
        }

        .message {
            padding: 13px;
            border-radius: 8px;
            margin-bottom: 20px;
            font-size: 13px;
            line-height: 1.6;
            overflow-wrap: anywhere;
        }

        .success {
            color: #166534;
            background: #DCFCE7;
            border: 1px solid #BBF7D0;
        }

        .error {
            color: #B42318;
            background: #FEF3F2;
            border: 1px solid #FECDCA;
        }

        .notice {
            margin-top: 20px;
            font-size: 12px;
            color: #718096;
            line-height: 1.6;
        }

    </style>

</head>

<body>

<div class="container">

    <h1>OrgFinance Initial Setup</h1>

    <p class="subtitle">
        Create the initial Treasurer account for your
        Organization Financial Management System.
    </p>

    <?php if ($message !== ''): ?>

        <div
            class="message <?= $messageType === 'success' ? 'success' : 'error'; ?>"
            role="alert"
        >
            <?= $escape($message); ?>
        </div>

    <?php endif; ?>

    <?php if (!$setupCompleted): ?>

        <form method="POST" autocomplete="off">

            <input
                type="hidden"
                name="csrf_token"
                value="<?= $escape($_SESSION['csrf_token'] ?? ''); ?>"
            >

            <div class="form-group">

                <label for="setup_key">
                    Setup Secret Key
                </label>

                <input
                    type="password"
                    id="setup_key"
                    name="setup_key"
                    required
                    autocomplete="off"
                >

            </div>

            <div class="form-group">

                <label for="full_name">
                    Full Name
                </label>

                <input
                    type="text"
                    id="full_name"
                    name="full_name"
                    maxlength="150"
                    value="<?= $escape($fullName); ?>"
                    required
                >

            </div>

            <div class="form-group">

                <label for="email">
                    Email Address
                </label>

                <input
                    type="email"
                    id="email"
                    name="email"
                    maxlength="254"
                    value="<?= $escape($email); ?>"
                    required
                >

            </div>

            <div class="form-group">

                <label for="password">
                    Password (minimum 12 characters)
                </label>

                <input
                    type="password"
                    id="password"
                    name="password"
                    minlength="12"
                    maxlength="4096"
                    autocomplete="new-password"
                    required
                >

            </div>

            <div class="form-group">

                <label for="confirm_password">
                    Confirm Password
                </label>

                <input
                    type="password"
                    id="confirm_password"
                    name="confirm_password"
                    minlength="12"
                    maxlength="4096"
                    autocomplete="new-password"
                    required
                >

            </div>

            <button type="submit">
                Create Treasurer Account
            </button>

        </form>

    <?php endif; ?>

    <p class="notice">
        Security notice: Disable and remove the initial setup
        page after creating the first account.
    </p>

</div>

</body>
</html>
