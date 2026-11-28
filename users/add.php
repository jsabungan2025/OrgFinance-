
<?php

require_once __DIR__ . '/../includes/session.php';
require_once __DIR__ . '/../config/database.php';
require_once __DIR__ . '/../includes/auth.php';
require_once __DIR__ . '/../includes/user_code.php';

// ==========================================
// AUTHENTICATION
// ==========================================

requireActiveAccount($conn);

$userId = filter_var(
    $_SESSION['user_id'] ?? null,
    FILTER_VALIDATE_INT,
    ['options' => ['min_range' => 1]]
);

if ($userId === false) {
    header('Location: ../auth/login.php');
    exit;
}

// ==========================================
// VERIFY CURRENT DATABASE ROLE
// ==========================================

try {

    $roleStmt = $conn->prepare(
        "SELECT role, account_status
         FROM users
         WHERE user_id = ?
         LIMIT 1"
    );

    try {

        $roleStmt->bind_param('i', $userId);
        $roleStmt->execute();

        $roleStmt->bind_result(
            $databaseRole,
            $databaseStatus
        );

        $userExists = $roleStmt->fetch();

    } finally {

        $roleStmt->close();

    }

} catch (Throwable $e) {

    error_log(
        '[OrgFinance Add User Role Check] ' .
        $e->getMessage()
    );

    http_response_code(500);
    exit('Unable to verify account permissions.');

}

if (
    !$userExists ||
    !is_string($databaseStatus) ||
    strtolower(trim($databaseStatus)) !== 'active'
) {

    invalidateUserSession();

    header('Location: ../auth/login.php');
    exit;

}

$currentRole = strtolower(
    trim((string) $databaseRole)
);

// Keep the session role synchronized with the database.
$_SESSION['role'] = $currentRole;

// ==========================================
// ROLE PERMISSIONS
// ==========================================

if (!in_array($currentRole, ['adviser', 'president'], true)) {

    http_response_code(403);
    exit('You are not authorized to create user accounts.');

}

// ==========================================
// ALLOWED ACCOUNT ROLES
// ==========================================

if ($currentRole === 'adviser') {

    $allowed_roles = [
        'president',
        'adviser',
        'treasurer',
        'auditor',
        'member'
    ];

} else {

    $allowed_roles = [
        'president',
        'treasurer',
        'auditor',
        'member'
    ];

}

// ==========================================
// ROLE LABELS
// ==========================================

$roleLabels = [
    'president' => 'President',
    'adviser'   => 'Faculty Adviser',
    'treasurer' => 'Treasurer',
    'auditor'   => 'Auditor',
    'member'    => 'Member'
];

// ==========================================
// CSRF TOKEN
// ==========================================

if (
    !isset($_SESSION['csrf_token']) ||
    !is_string($_SESSION['csrf_token']) ||
    !preg_match('/^[a-f0-9]{64}$/', $_SESSION['csrf_token'])
) {

    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));

}

$csrfToken = $_SESSION['csrf_token'];

// ==========================================
// FORM VARIABLES
// ==========================================

$full_name = '';
$email = '';
$role = '';

$error = '';
$success = '';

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

// ==========================================
// PROCESS FORM SUBMISSION
// ==========================================

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    // ======================================
    // CSRF VALIDATION
    // ======================================

    $submittedToken = $_POST['csrf_token'] ?? null;

    if (
        !is_string($submittedToken) ||
        !validateCsrfToken($submittedToken)
    ) {

        $error = 'Invalid request. Please refresh the page and try again.';

    } else {

        // ==================================
        // READ INPUT
        // ==================================

        $rawFullName = $_POST['full_name'] ?? null;
        $rawEmail = $_POST['email'] ?? null;
        $password = $_POST['password'] ?? null;
        $rawRole = $_POST['role'] ?? null;

        if (
            !is_string($rawFullName) ||
            !is_string($rawEmail) ||
            !is_string($password) ||
            !is_string($rawRole)
        ) {

            $error = 'Invalid form submission. Please try again.';

        } else {

            $full_name = trim($rawFullName);
            $email = strtolower(trim($rawEmail));
            $role = strtolower(trim($rawRole));

            // ==================================
            // REQUIRED FIELDS
            // ==================================

            if (
                $full_name === '' ||
                $email === '' ||
                $password === '' ||
                $role === ''
            ) {

                $error = 'Please complete all required fields.';

            }

            // ==================================
            // NAME VALIDATION
            // ==================================

            elseif (
                preg_match('/[\x00-\x1F\x7F]/', $full_name) ||
                (
                    function_exists('mb_strlen')
                        ? mb_strlen($full_name, 'UTF-8')
                        : strlen($full_name)
                ) < 2 ||
                (
                    function_exists('mb_strlen')
                        ? mb_strlen($full_name, 'UTF-8')
                        : strlen($full_name)
                ) > 150
            ) {

                $error = 'Full name must contain between 2 and 150 characters.';

            }

            // ==================================
            // EMAIL VALIDATION
            // ==================================

            elseif (
                strlen($email) > 150 ||
                !filter_var($email, FILTER_VALIDATE_EMAIL)
            ) {

                $error = 'Please enter a valid email address. Maximum length is 150 characters.';

            }

            // ==================================
            // PASSWORD VALIDATION
            // ==================================

            elseif (
                strlen($password) < 12 ||
                strlen($password) > 4096
            ) {

                $error = 'Password must contain at least 12 characters and must not exceed 4096 characters.';

            }

            // ==================================
            // ROLE VALIDATION
            // ==================================

            elseif (!in_array($role, $allowed_roles, true)) {

                $error = 'You are not authorized to create an account with this role.';

            }

            else {

                // ==================================
                // CHECK DUPLICATE EMAIL
                // ==================================

                try {

                    $checkEmail = $conn->prepare(
                        "SELECT user_id
                         FROM users
                         WHERE email = ?
                         LIMIT 1"
                    );

                    try {

                        $checkEmail->bind_param(
                            's',
                            $email
                        );

                        $checkEmail->execute();
                        $checkEmail->store_result();

                        $duplicate = (
                            $checkEmail->num_rows > 0
                        );

                    } finally {

                        $checkEmail->close();

                    }

                    if ($duplicate) {

                        $error = 'An account with this email address already exists.';

                    }

                } catch (Throwable $e) {

                    error_log(
                        '[OrgFinance Add User Email Check] ' .
                        $e->getMessage()
                    );

                    $error = 'Unable to validate the email address. Please try again.';

                }

                // ==================================
                // CREATE USER ACCOUNT
                // ==================================

                if ($error === '') {

                    $generated = null;
                    $stmt = null;
                    $transactionStarted = false;

                    try {

                        // ==================================
                        // HASH PASSWORD
                        // ==================================

                        $passwordHash = password_hash(
                            $password,
                            PASSWORD_DEFAULT
                        );

                        if (!is_string($passwordHash)) {

                            throw new RuntimeException(
                                'Password hashing failed.'
                            );

                        }

                        // ==================================
                        // BEGIN TRANSACTION
                        // ==================================

                        $conn->begin_transaction();
                        $transactionStarted = true;

                        // ==================================
                        // GENERATE USER CODE
                        // ==================================

                        $generated = acquireUserCode(
                            $conn,
                            $role
                        );

                        if (
                            !is_array($generated) ||
                            !isset($generated['code']) ||
                            !is_string($generated['code']) ||
                            $generated['code'] === '' ||
                            strlen($generated['code']) > 20 ||
                            !isset($generated['lock']) ||
                            !is_string($generated['lock']) ||
                            $generated['lock'] === ''
                        ) {

                            throw new RuntimeException(
                                'Invalid user code generation result.'
                            );

                        }

                        $userCode = $generated['code'];

                        // ==================================
                        // INSERT USER
                        // ==================================

                        $stmt = $conn->prepare(
                            "INSERT INTO users (
                                user_code,
                                full_name,
                                email,
                                password_hash,
                                role,
                                account_status
                            ) VALUES (?, ?, ?, ?, ?, 'active')"
                        );

                        $stmt->bind_param(
                            'sssss',
                            $userCode,
                            $full_name,
                            $email,
                            $passwordHash,
                            $role
                        );

                        $stmt->execute();

                        // ==================================
                        // COMMIT TRANSACTION
                        // ==================================

                        $conn->commit();
                        $transactionStarted = false;

                        // ==================================
                        // SUCCESS
                        // ==================================

                        $success =
                            'Account successfully created. User ID: ' .
                            $userCode;

                        $full_name = '';
                        $email = '';
                        $role = '';

                        // ==================================
                        // RENEW CSRF TOKEN
                        // ==================================

                        refreshCsrfToken();

                    } catch (Throwable $e) {

                        // ==================================
                        // ROLLBACK
                        // ==================================

                        if ($transactionStarted) {

                            try {

                                $conn->rollback();

                            } catch (Throwable $rollbackError) {

                                error_log(
                                    '[OrgFinance Add User] Rollback failed.'
                                );

                            }

                        }

                        error_log(
                            '[OrgFinance Add User Error] ' .
                            $e->getMessage()
                        );

                        // ==================================
                        // HANDLE DUPLICATE EMAIL
                        // ==================================

                        if (
                            $e instanceof mysqli_sql_exception &&
                            (int) $e->getCode() === 1062
                        ) {

                            $error = 'The email address or generated User ID already exists. Please try again.';

                        } else {

                            $error = 'Account creation failed. Please try again.';

                        }

                    } finally {

                        // ==================================
                        // CLOSE INSERT STATEMENT
                        // ==================================

                        if ($stmt instanceof mysqli_stmt) {

                            $stmt->close();

                        }

                        // ==================================
                        // RELEASE USER CODE LOCK
                        // ==================================

                        if (
                            is_array($generated) &&
                            isset($generated['lock']) &&
                            is_string($generated['lock']) &&
                            $generated['lock'] !== ''
                        ) {

                            try {

                                releaseUserCodeLock(
                                    $conn,
                                    $generated['lock']
                                );

                            } catch (Throwable $lockError) {

                                error_log(
                                    '[OrgFinance Add User] Lock release failed.'
                                );

                            }

                        }

                    }

                }

            }

        }

    }

}

// ==========================================
// FINAL CSRF TOKEN
// ==========================================

$csrfToken = $_SESSION['csrf_token'] ?? '';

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
        name="description"
        content="Create a new OrgFinance user account."
    >

    <title>Add User | OrgFinance</title>

    <link
        rel="stylesheet"
        href="../assets/css/style.css?v=3"
    >

    <style>

        /* ==========================================
           ADD USER CONTAINER
        ========================================== */

        .add-user-container {
            width: 100%;
            max-width: 850px;
            margin: 30px auto;
            padding: 20px;
        }

        /* ==========================================
           ADD USER CARD
        ========================================== */

        .add-user-card {
            background: #ffffff;
            border-radius: 14px;
            padding: 30px;
            box-shadow: 0 4px 18px rgba(0, 0, 0, 0.07);
        }

        /* ==========================================
           PAGE HEADING
        ========================================== */

        .page-heading {
            margin-bottom: 25px;
        }

        .page-heading h1 {
            margin: 0 0 8px;
            font-size: 27px;
            color: #1f2937;
        }

        .page-heading p {
            margin: 0;
            color: #6b7280;
            font-size: 14px;
        }

        /* ==========================================
           FORM GROUPS
        ========================================== */

        .form-group {
            margin-bottom: 20px;
        }

        .form-group label {
            display: block;
            margin-bottom: 8px;
            font-weight: 600;
            color: #374151;
        }

        .form-group input,
        .form-group select {
            width: 100%;
            padding: 12px 14px;
            border: 1px solid #d1d5db;
            border-radius: 8px;
            font-size: 14px;
            box-sizing: border-box;
            background: #ffffff;
        }

        .form-group input:focus,
        .form-group select:focus {
            outline: none;
            border-color: #2563eb;
            box-shadow: 0 0 0 3px rgba(37, 99, 235, 0.12);
        }

        /* ==========================================
           FORM ACTIONS
        ========================================== */

        .form-actions {
            display: flex;
            gap: 12px;
            margin-top: 25px;
            flex-wrap: wrap;
        }

        .btn-submit,
        .btn-cancel {
            display: inline-block;
            padding: 12px 22px;
            border-radius: 8px;
            text-decoration: none;
            font-size: 14px;
            font-weight: 600;
            cursor: pointer;
            border: none;
            text-align: center;
        }

        .btn-submit {
            background: #2563eb;
            color: #ffffff;
        }

        .btn-submit:hover {
            background: #1d4ed8;
        }

        .btn-cancel {
            background: #e5e7eb;
            color: #374151;
        }

        .btn-cancel:hover {
            background: #d1d5db;
        }

        /* ==========================================
           ALERT MESSAGES
        ========================================== */

        .alert {
            padding: 13px 16px;
            border-radius: 8px;
            margin-bottom: 20px;
            font-size: 14px;
            line-height: 1.6;
        }

        .alert-error {
            background: #fee2e2;
            color: #991b1b;
            border: 1px solid #fecaca;
        }

        .alert-success {
            background: #dcfce7;
            color: #166534;
            border: 1px solid #bbf7d0;
        }

        /* ==========================================
           ROLE NOTE
        ========================================== */

        .role-note {
            margin-top: 7px;
            font-size: 12px;
            color: #6b7280;
        }

        /* ==========================================
           ACCESSIBILITY
        ========================================== */

        button:focus-visible,
        a:focus-visible,
        input:focus-visible,
        select:focus-visible {
            outline: 3px solid #e8b84c;
            outline-offset: 3px;
        }

        /* ==========================================
           RESPONSIVE DESIGN
        ========================================== */

        @media (max-width: 600px) {

            .add-user-container {
                padding: 12px;
            }

            .add-user-card {
                padding: 20px;
            }

            .page-heading h1 {
                font-size: 23px;
            }

            .form-actions {
                flex-direction: column;
            }

            .btn-submit,
            .btn-cancel {
                width: 100%;
                box-sizing: border-box;
            }

        }

    </style>

</head>

<body>

<div class="add-user-container">

    <div class="add-user-card">

        <!-- ======================================
             PAGE HEADING
        ======================================= -->

        <div class="page-heading">

            <h1>Add New User</h1>

            <p>
                Create a new OrgFinance account.
            </p>

        </div>

        <!-- ======================================
             ERROR MESSAGE
        ======================================= -->

        <?php if ($error !== ''): ?>

            <div
                class="alert alert-error"
                role="alert"
            >

                <?= $escape($error); ?>

            </div>

        <?php endif; ?>

        <!-- ======================================
             SUCCESS MESSAGE
        ======================================= -->

        <?php if ($success !== ''): ?>

            <div
                class="alert alert-success"
                role="status"
            >

                <?= $escape($success); ?>

            </div>

        <?php endif; ?>

        <!-- ======================================
             ADD USER FORM
        ======================================= -->

        <form
            method="POST"
            action="add.php"
            autocomplete="off"
        >

            <!-- CSRF TOKEN -->

            <input
                type="hidden"
                name="csrf_token"
                value="<?= $escape($csrfToken); ?>"
            >

            <!-- FULL NAME -->

            <div class="form-group">

                <label for="full_name">
                    Full Name
                </label>

                <input
                    type="text"
                    id="full_name"
                    name="full_name"
                    placeholder="Enter full name"
                    value="<?= $escape($full_name); ?>"
                    minlength="2"
                    maxlength="150"
                    autocomplete="name"
                    required
                >

            </div>

            <!-- EMAIL ADDRESS -->

            <div class="form-group">

                <label for="email">
                    Email Address
                </label>

                <input
                    type="email"
                    id="email"
                    name="email"
                    placeholder="Enter email address"
                    value="<?= $escape($email); ?>"
                    maxlength="150"
                    autocomplete="email"
                    required
                >

            </div>

            <!-- PASSWORD -->

            <div class="form-group">

                <label for="password">
                    Password
                </label>

                <input
                    type="password"
                    id="password"
                    name="password"
                    placeholder="Enter password (minimum 12 characters)"
                    minlength="12"
                    maxlength="4096"
                    autocomplete="new-password"
                    required
                >

                <p class="role-note">
                    Use at least 12 characters for a stronger password.
                </p>

            </div>

            <!-- ACCOUNT ROLE -->

            <div class="form-group">

                <label for="role">
                    Account Role
                </label>

                <select
                    id="role"
                    name="role"
                    required
                >

                    <option value="">
                        Select Account Role
                    </option>

                    <?php foreach ($allowed_roles as $allowedRole): ?>

                        <option
                            value="<?= $escape($allowedRole); ?>"
                            <?= $role === $allowedRole ? 'selected' : ''; ?>
                        >

                            <?= $escape($roleLabels[$allowedRole]); ?>

                        </option>

                    <?php endforeach; ?>

                </select>

                <p class="role-note">
                    Available roles depend on your account permissions.
                </p>

            </div>

            <!-- FORM BUTTONS -->

            <div class="form-actions">

                <button
                    type="submit"
                    class="btn-submit"
                >

                    Create Account

                </button>

                <a
                    href="index.php"
                    class="btn-cancel"
                >

                    Cancel

                </a>

            </div>

        </form>

    </div>

</div>

</body>
</html>
