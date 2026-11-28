
<?php

require_once __DIR__ . '/../includes/session.php';
require_once __DIR__ . '/../config/database.php';
require_once __DIR__ . '/../includes/auth.php';
require_once __DIR__ . '/../includes/user_code.php';

requireActiveAccount($conn);

// ==========================================
// AUTHENTICATION
// ==========================================

$currentUserId = filter_var(
    $_SESSION['user_id'] ?? null,
    FILTER_VALIDATE_INT,
    ['options' => ['min_range' => 1]]
);

if ($currentUserId === false || $currentUserId === null) {
    header('Location: ../auth/login.php');
    exit;
}

// ==========================================
// ESCAPE OUTPUT
// ==========================================

$e = static function ($value): string {
    return htmlspecialchars(
        (string) $value,
        ENT_QUOTES | ENT_SUBSTITUTE,
        'UTF-8'
    );
};

// ==========================================
// VARIABLES
// ==========================================

$message = '';
$error = '';
$listError = '';

$formName = '';
$formEmail = '';
$formRole = '';

$result = null;

// ==========================================
// VERIFY CURRENT ADMINISTRATOR
// ==========================================

try {

    $actorStmt = $conn->prepare(
        'SELECT role, account_status
         FROM users
         WHERE user_id = ?
         LIMIT 1'
    );

    try {
        $actorStmt->bind_param('i', $currentUserId);
        $actorStmt->execute();

        $actorStmt->bind_result(
            $databaseRole,
            $databaseStatus
        );

        $actorExists = $actorStmt->fetch();

    } finally {
        $actorStmt->close();
    }

    if (
        !$actorExists ||
        $databaseStatus !== 'active' ||
        !in_array(
            $databaseRole,
            ['president', 'adviser'],
            true
        )
    ) {
        invalidateUserSession();
        header('Location: ../auth/login.php');
        exit;
    }

    // Synchronize session role with database.
    $_SESSION['role'] = $databaseRole;

    $currentRole = $databaseRole;

} catch (Throwable $exception) {

    error_log(
        '[OrgFinance User Management Access Error] ' .
        $exception->getMessage()
    );

    http_response_code(500);
    exit('Unable to verify your account. Please try again later.');
}

// ==========================================
// ROLE PERMISSIONS
// ==========================================

$isAdviser = ($currentRole === 'adviser');
$isPresident = ($currentRole === 'president');

$canManageUsers = true;

if ($isAdviser) {

    $allowedRoles = [
        'president',
        'adviser',
        'treasurer',
        'auditor',
        'member'
    ];

} else {

    $allowedRoles = [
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

$csrfToken = (
    isset($_SESSION['csrf_token']) &&
    is_string($_SESSION['csrf_token'])
)
    ? $_SESSION['csrf_token']
    : '';

// ==========================================
// NOTIFICATION MESSAGES
// ==========================================

$successMessages = [
    'added'       => 'User account created successfully.',
    'updated'     => 'User account updated successfully.',
    'deactivated' => 'User account deactivated successfully.'
];

$errorMessages = [
    'access_denied'          => 'You are not authorized to perform this action.',
    'invalid_token'          => 'Invalid security token. Please refresh the page.',
    'invalid_user'           => 'Invalid user account selected.',
    'user_not_found'         => 'The selected user account could not be found.',
    'already_inactive'       => 'This account is already inactive.',
    'cannot_deactivate_self' => 'You cannot deactivate your own account.',
    'deactivation_failed'    => 'Unable to deactivate the selected account.',
    'last_adviser'           => 'You cannot deactivate the last active Faculty Adviser account.',
    'invalid_role'           => 'The selected account has an invalid role.',
    'system_error'           => 'A system error occurred. Please try again.'
];

// ==========================================
// READ NOTIFICATIONS
// ==========================================

if (
    isset($_GET['added']) &&
    $_GET['added'] === '1'
) {
    $message = $successMessages['added'];

} elseif (
    isset($_GET['updated']) &&
    $_GET['updated'] === '1'
) {
    $message = $successMessages['updated'];

} elseif (
    isset($_GET['deactivated']) &&
    $_GET['deactivated'] === '1'
) {
    $message = $successMessages['deactivated'];
}

if (
    isset($_GET['error']) &&
    is_string($_GET['error']) &&
    isset($errorMessages[$_GET['error']])
) {
    $error = $errorMessages[$_GET['error']];
}

// ==========================================
// CREATE NEW USER
// ==========================================

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    // ==========================================
    // CSRF VALIDATION
    // ==========================================

    $submittedToken = $_POST['csrf_token'] ?? null;

    if (
        !is_string($submittedToken) ||
        !validateCsrfToken($submittedToken)
    ) {
        $error = 'Invalid request. Please refresh the page.';

    } else {

        // ==========================================
        // READ FORM INPUT
        // ==========================================

        $rawName = $_POST['full_name'] ?? null;
        $rawEmail = $_POST['email'] ?? null;
        $rawRole = $_POST['role'] ?? null;
        $password = $_POST['password'] ?? null;

        if (
            !is_string($rawName) ||
            !is_string($rawEmail) ||
            !is_string($rawRole) ||
            !is_string($password)
        ) {
            $error = 'Invalid form input.';

        } else {

            $formName = trim($rawName);
            $formEmail = strtolower(trim($rawEmail));
            $formRole = strtolower(trim($rawRole));

            // ==========================================
            // VALIDATE FULL NAME
            // ==========================================

            if (
                $formName === '' ||
                preg_match('/[\x00-\x1F\x7F]/', $formName)
            ) {
                $error = 'Please enter a valid full name.';

            } else {

                $nameLength = function_exists('mb_strlen')
                    ? mb_strlen($formName, 'UTF-8')
                    : preg_match_all('/./us', $formName);

                if (
                    $nameLength === false ||
                    $nameLength < 2 ||
                    $nameLength > 150
                ) {
                    $error = 'Full name must contain between 2 and 150 characters.';
                }
            }

            // ==========================================
            // VALIDATE EMAIL
            // ==========================================

            if ($error === '') {

                if (
                    $formEmail === '' ||
                    strlen($formEmail) > 150 ||
                    !filter_var($formEmail, FILTER_VALIDATE_EMAIL)
                ) {
                    $error = 'Please enter a valid email address. Maximum length is 150 characters.';
                }
            }

            // ==========================================
            // VALIDATE PASSWORD
            // ==========================================

            if ($error === '') {

                if (
                    strlen($password) < 12 ||
                    strlen($password) > 4096
                ) {
                    $error = 'Password must contain at least 12 characters and must not exceed 4096 characters.';
                }
            }

            // ==========================================
            // VALIDATE ROLE
            // ==========================================

            if ($error === '') {

                if (!in_array($formRole, $allowedRoles, true)) {
                    $error = 'You are not authorized to create an account with this role.';
                }
            }

            // ==========================================
            // CHECK DUPLICATE EMAIL
            // ==========================================

            if ($error === '') {

                try {

                    $check = $conn->prepare(
                        'SELECT user_id
                         FROM users
                         WHERE email = ?
                         LIMIT 1'
                    );

                    try {

                        $check->bind_param('s', $formEmail);
                        $check->execute();
                        $check->store_result();

                        $duplicate = ($check->num_rows > 0);

                    } finally {
                        $check->close();
                    }

                    if ($duplicate) {

                        $error = 'That email address is already registered.';

                    } else {

                        // ==========================================
                        // GENERATE CODE AND CREATE ACCOUNT
                        // ==========================================

                        $generated = null;
                        $stmt = null;
                        $transactionStarted = false;
                        $creationSucceeded = false;

                        try {

                            // Acquire unique user code.
                            $generated = acquireUserCode(
                                $conn,
                                $formRole
                            );

                            if (
                                !is_array($generated) ||
                                !isset($generated['code']) ||
                                !isset($generated['lock']) ||
                                !is_string($generated['code']) ||
                                !is_string($generated['lock'])
                            ) {
                                throw new RuntimeException(
                                    'User code generation returned invalid data.'
                                );
                            }

                            $userCode = $generated['code'];

                            // Hash password.
                            $passwordHash = password_hash(
                                $password,
                                PASSWORD_DEFAULT
                            );

                            if ($passwordHash === false) {
                                throw new RuntimeException(
                                    'Password hashing failed.'
                                );
                            }

                            // Start transaction.
                            $conn->begin_transaction();
                            $transactionStarted = true;

                            // Insert account.
                            $stmt = $conn->prepare(
                                "INSERT INTO users
                                (
                                    user_code,
                                    full_name,
                                    email,
                                    password_hash,
                                    role,
                                    account_status
                                )
                                VALUES (?, ?, ?, ?, ?, 'active')"
                            );

                            try {

                                $stmt->bind_param(
                                    'sssss',
                                    $userCode,
                                    $formName,
                                    $formEmail,
                                    $passwordHash,
                                    $formRole
                                );

                                $stmt->execute();

                            } finally {

                                $stmt->close();
                                $stmt = null;

                            }

                            // Commit only after successful insertion.
                            $conn->commit();
                            $transactionStarted = false;

                            $creationSucceeded = true;

                        } catch (Throwable $exception) {

                            if ($transactionStarted) {

                                try {
                                    $conn->rollback();
                                    $transactionStarted = false;

                                } catch (Throwable $rollbackError) {

                                    error_log(
                                        '[OrgFinance User Creation Rollback Error] ' .
                                        $rollbackError->getMessage()
                                    );
                                }
                            }

                            throw $exception;

                        } finally {

                            if ($stmt instanceof mysqli_stmt) {

                                try {
                                    $stmt->close();
                                } catch (Throwable $closeError) {
                                    error_log(
                                        '[OrgFinance User Statement Close Error] ' .
                                        $closeError->getMessage()
                                    );
                                }
                            }

                            // Always release generated user-code lock.
                            if (
                                is_array($generated) &&
                                isset($generated['lock']) &&
                                is_string($generated['lock'])
                            ) {

                                try {

                                    releaseUserCodeLock(
                                        $conn,
                                        $generated['lock']
                                    );

                                } catch (Throwable $lockError) {

                                    error_log(
                                        '[OrgFinance User Code Lock Error] ' .
                                        $lockError->getMessage()
                                    );
                                }
                            }
                        }

                        if ($creationSucceeded) {

                            // Prevent duplicate submissions on refresh.
                            header('Location: index.php?added=1');
                            exit;
                        }
                    }

                } catch (Throwable $exception) {

                    error_log(
                        '[OrgFinance User Creation Error] ' .
                        $exception->getMessage()
                    );

                    $error = 'Unable to create the account. The email address or generated user ID may already exist. Please try again.';
                }
            }
        }
    }
}

// ==========================================
// RETRIEVE EXISTING USERS
// ==========================================

try {

    $result = $conn->query(
        'SELECT
            user_id,
            user_code,
            full_name,
            email,
            role,
            account_status
         FROM users
         ORDER BY user_id DESC'
    );

} catch (Throwable $exception) {

    error_log(
        '[OrgFinance User Retrieval Error] ' .
        $exception->getMessage()
    );

    $listError = 'Unable to retrieve user accounts. Please try again later.';
}

// ==========================================
// FINAL CSRF TOKEN
// ==========================================

$csrfToken = (
    isset($_SESSION['csrf_token']) &&
    is_string($_SESSION['csrf_token'])
)
    ? $_SESSION['csrf_token']
    : '';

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
        content="Manage OrgFinance user accounts."
    >

    <title>User Management | OrgFinance</title>

    <link
        rel="stylesheet"
        href="../assets/css/style.css?v=3"
    >

    <style>

        /* ==========================================
           MANAGEMENT PAGE
        ========================================== */

        .management-page {
            max-width: 1250px;
            margin: 0 auto;
            padding: 25px;
        }

        /* ==========================================
           PAGE HEADING
        ========================================== */

        .page-heading {
            display: flex;
            justify-content: space-between;
            align-items: center;
            gap: 15px;
            margin-bottom: 25px;
        }

        .page-heading h1 {
            color: #172554;
            font-size: 26px;
            margin: 0 0 7px;
        }

        .page-heading p {
            color: #64748b;
            margin: 0;
            font-size: 14px;
        }

        .back-btn,
        .create-btn,
        .action-btn {
            display: inline-flex;
            align-items: center;
            justify-content: center;
            border-radius: 8px;
            text-decoration: none;
            font-weight: 600;
            cursor: pointer;
            transition: .2s;
        }

        .back-btn {
            background: #fff;
            color: #334155;
            border: 1px solid #cbd5e1;
            padding: 11px 17px;
            font-size: 14px;
        }

        .back-btn:hover {
            background: #f1f5f9;
        }

        /* ==========================================
           NOTIFICATIONS
        ========================================== */

        .notice {
            padding: 14px 17px;
            border-radius: 9px;
            margin-bottom: 20px;
            font-size: 14px;
            font-weight: 500;
            line-height: 1.6;
        }

        .notice-success {
            color: #166534;
            background: #dcfce7;
            border: 1px solid #bbf7d0;
        }

        .notice-error {
            color: #991b1b;
            background: #fee2e2;
            border: 1px solid #fecaca;
        }

        /* ==========================================
           MANAGEMENT CARD
        ========================================== */

        .management-card {
            background: #fff;
            border: 1px solid #e2e8f0;
            border-radius: 13px;
            padding: 25px;
            margin-bottom: 25px;
            box-shadow: 0 4px 15px rgba(15,23,42,.04);
        }

        .card-heading {
            margin-bottom: 22px;
            padding-bottom: 15px;
            border-bottom: 1px solid #e2e8f0;
        }

        .card-heading h2 {
            font-size: 19px;
            color: #172554;
            margin: 0 0 5px;
        }

        .card-heading p {
            color: #64748b;
            font-size: 13px;
            margin: 0;
        }

        /* ==========================================
           CREATE USER FORM
        ========================================== */

        .user-form-grid {
            display: grid;
            grid-template-columns: repeat(2, minmax(0, 1fr));
            gap: 20px;
        }

        .form-group {
            display: flex;
            flex-direction: column;
            gap: 8px;
        }

        .form-group label {
            color: #334155;
            font-size: 13px;
            font-weight: 600;
        }

        .form-group input,
        .form-group select {
            width: 100%;
            box-sizing: border-box;
            padding: 12px 13px;
            border: 1px solid #cbd5e1;
            border-radius: 8px;
            background: #fff;
            color: #1e293b;
            font-size: 14px;
            outline: none;
        }

        .form-group input:focus,
        .form-group select:focus {
            border-color: #2563eb;
            box-shadow: 0 0 0 3px rgba(37,99,235,.12);
        }

        .form-help {
            color: #94a3b8;
            font-size: 12px;
        }

        .create-btn {
            background: #1d4ed8;
            color: #fff;
            border: none;
            padding: 12px 20px;
            font-size: 14px;
            margin-top: 22px;
        }

        .create-btn:hover {
            background: #1e40af;
        }

        /* ==========================================
           USER TABLE
        ========================================== */

        .table-wrapper {
            width: 100%;
            overflow-x: auto;
        }

        .users-table {
            width: 100%;
            border-collapse: collapse;
            min-width: 850px;
        }

        .users-table th {
            background: #f8fafc;
            color: #64748b;
            text-align: left;
            padding: 14px 15px;
            font-size: 12px;
            text-transform: uppercase;
            letter-spacing: .4px;
            border-bottom: 1px solid #e2e8f0;
        }

        .users-table td {
            padding: 15px;
            color: #334155;
            font-size: 13px;
            border-bottom: 1px solid #f1f5f9;
            vertical-align: middle;
        }

        .users-table tr:hover td {
            background: #f8fafc;
        }

        .user-name {
            font-weight: 600;
            color: #172554;
        }

        .user-code {
            font-weight: 700;
            color: #1d4ed8;
            white-space: nowrap;
        }

        /* ==========================================
           ROLE AND STATUS BADGES
        ========================================== */

        .role-badge,
        .status-badge {
            display: inline-block;
            padding: 6px 11px;
            border-radius: 20px;
            font-size: 11px;
            font-weight: 700;
            white-space: nowrap;
        }

        .role-badge {
            background: #dbeafe;
            color: #1d4ed8;
        }

        .status-active {
            background: #dcfce7;
            color: #15803d;
        }

        .status-inactive {
            background: #fee2e2;
            color: #b91c1c;
        }

        /* ==========================================
           ACTION BUTTONS
        ========================================== */

        .action-buttons {
            display: flex;
            align-items: center;
            gap: 7px;
            white-space: nowrap;
        }

        .action-btn {
            border: none;
            padding: 7px 11px;
            font-size: 12px;
        }

        .edit-btn {
            background: #dbeafe;
            color: #1d4ed8;
        }

        .edit-btn:hover {
            background: #bfdbfe;
        }

        .deactivate-btn {
            background: #fee2e2;
            color: #b91c1c;
        }

        .deactivate-btn:hover {
            background: #fecaca;
        }

        .action-buttons form {
            margin: 0;
        }

        /* ==========================================
           EMPTY TABLE AND ERROR
        ========================================== */

        .empty-users {
            text-align: center;
            padding: 35px 15px;
            color: #94a3b8;
        }

        .empty-users strong {
            display: block;
            color: #475569;
            margin-bottom: 5px;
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

        @media (max-width: 700px) {

            .management-page {
                padding: 18px;
            }

            .page-heading {
                align-items: flex-start;
                flex-direction: column;
            }

            .user-form-grid {
                grid-template-columns: 1fr;
            }

            .management-card {
                padding: 18px;
            }

        }

    </style>

</head>

<body>

<div class="main-content">

    <!-- MAIN HEADER -->

    <header class="topbar">

        <h2>User Management</h2>

    </header>

    <div class="management-page">

        <!-- PAGE HEADING -->

        <section class="page-heading">

            <div>

                <h1>User Management</h1>

                <p>
                    Create and manage OrgFinance user accounts.
                </p>

            </div>

            <a
                href="../dashboard.php"
                class="back-btn"
            >
                ← Back to Dashboard
            </a>

        </section>

        <!-- SUCCESS MESSAGE -->

        <?php if ($message !== ''): ?>

            <div
                class="notice notice-success"
                role="status"
            >

                ✓ <?= $e($message); ?>

            </div>

        <?php endif; ?>

        <!-- ERROR MESSAGE -->

        <?php if ($error !== ''): ?>

            <div
                class="notice notice-error"
                role="alert"
            >

                ⚠ <?= $e($error); ?>

            </div>

        <?php endif; ?>

        <!-- CREATE USER FORM -->

        <section class="management-card">

            <div class="card-heading">

                <h2>Create New User</h2>

                <p>
                    Register a new member or organization officer.
                </p>

            </div>

            <form
                method="POST"
                action="index.php"
                autocomplete="off"
            >

                <input
                    type="hidden"
                    name="csrf_token"
                    value="<?= $e($csrfToken); ?>"
                >

                <div class="user-form-grid">

                    <!-- FULL NAME -->

                    <div class="form-group">

                        <label for="full_name">
                            Full Name
                        </label>

                        <input
                            type="text"
                            id="full_name"
                            name="full_name"
                            minlength="2"
                            maxlength="150"
                            placeholder="Enter full name"
                            value="<?= $e($formName); ?>"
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
                            maxlength="150"
                            placeholder="Enter email address"
                            value="<?= $e($formEmail); ?>"
                            autocomplete="email"
                            required
                        >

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
                                Select Role
                            </option>

                            <?php foreach ($allowedRoles as $allowedRole): ?>

                                <option
                                    value="<?= $e($allowedRole); ?>"
                                    <?= $formRole === $allowedRole ? 'selected' : ''; ?>
                                >

                                    <?= $e($roleLabels[$allowedRole]); ?>

                                </option>

                            <?php endforeach; ?>

                        </select>

                    </div>

                    <!-- PASSWORD -->

                    <div class="form-group">

                        <label for="password">
                            Account Password
                        </label>

                        <input
                            type="password"
                            id="password"
                            name="password"
                            minlength="12"
                            maxlength="4096"
                            placeholder="Create a secure password"
                            autocomplete="new-password"
                            required
                        >

                        <span class="form-help">
                            Minimum of 12 characters.
                        </span>

                    </div>

                </div>

                <!-- SUBMIT BUTTON -->

                <button
                    type="submit"
                    class="create-btn"
                >

                    + Create Account

                </button>

            </form>

        </section>

        <!-- REGISTERED USERS -->

        <section class="management-card">

            <div class="card-heading">

                <h2>Registered Users</h2>

                <p>
                    View all accounts registered in OrgFinance.
                </p>

            </div>

            <div class="table-wrapper">

                <table class="users-table">

                    <thead>

                        <tr>

                            <th>User ID</th>
                            <th>User</th>
                            <th>Email Address</th>
                            <th>Role</th>
                            <th>Status</th>

                            <?php if ($canManageUsers): ?>

                                <th>Actions</th>

                            <?php endif; ?>

                        </tr>

                    </thead>

                    <tbody>

                        <!-- DATABASE ERROR -->

                        <?php if ($listError !== ''): ?>

                            <tr>

                                <td colspan="<?= $canManageUsers ? 6 : 5; ?>">

                                    <div class="empty-users">

                                        <strong>
                                            Unable to load users
                                        </strong>

                                        <?= $e($listError); ?>

                                    </div>

                                </td>

                            </tr>

                        <!-- NO USERS -->

                        <?php elseif ($result === null || $result->num_rows === 0): ?>

                            <tr>

                                <td colspan="<?= $canManageUsers ? 6 : 5; ?>">

                                    <div class="empty-users">

                                        <strong>
                                            No users found
                                        </strong>

                                        Registered accounts will appear here.

                                    </div>

                                </td>

                            </tr>

                        <!-- DISPLAY USERS -->

                        <?php else: ?>

                            <?php while ($user = $result->fetch_assoc()): ?>

                                <?php

                                $userRole = strtolower(
                                    trim((string) $user['role'])
                                );

                                $accountStatus = strtolower(
                                    trim((string) $user['account_status'])
                                );

                                $statusClass = (
                                    $accountStatus === 'active'
                                ) ? 'status-active' : 'status-inactive';

                                ?>

                                <tr>

                                    <!-- USER CODE -->

                                    <td class="user-code">

                                        <?= $e(
                                            $user['user_code'] ?? 'Not assigned'
                                        ); ?>

                                    </td>

                                    <!-- FULL NAME -->

                                    <td>

                                        <span class="user-name">

                                            <?= $e($user['full_name']); ?>

                                        </span>

                                    </td>

                                    <!-- EMAIL -->

                                    <td>

                                        <?= $e($user['email']); ?>

                                    </td>

                                    <!-- ROLE -->

                                    <td>

                                        <span class="role-badge">

                                            <?= $e(
                                                $roleLabels[$userRole]
                                                ?? ucfirst($userRole)
                                            ); ?>

                                        </span>

                                    </td>

                                    <!-- ACCOUNT STATUS -->

                                    <td>

                                        <span class="status-badge <?= $statusClass; ?>">

                                            <?= $e(ucfirst($accountStatus)); ?>

                                        </span>

                                    </td>

                                    <!-- ACTIONS: PRESIDENT AND ADVISER -->

                                    <?php if ($canManageUsers): ?>

                                        <td>

                                            <div class="action-buttons">

                                                <?php

                                                // President cannot manage Faculty Adviser accounts.
                                                $canManageThisUser = (
                                                    $isAdviser ||
                                                    $userRole !== 'adviser'
                                                );

                                                ?>

                                                <?php if ($canManageThisUser): ?>

                                                    <?php if ($accountStatus === 'active'): ?>

                                                        <!-- EDIT -->

                                                        <a
                                                            href="edit.php?id=<?= (int) $user['user_id']; ?>"
                                                            class="action-btn edit-btn"
                                                        >
                                                            Edit
                                                        </a>

                                                        <!-- DEACTIVATE -->

                                                        <?php if ((int) $user['user_id'] !== $currentUserId): ?>

                                                            <form
                                                                method="POST"
                                                                action="deactivate.php"
                                                                onsubmit="return confirm('Are you sure you want to deactivate this account?');"
                                                            >

                                                                <input
                                                                    type="hidden"
                                                                    name="csrf_token"
                                                                    value="<?= $e($csrfToken); ?>"
                                                                >

                                                                <input
                                                                    type="hidden"
                                                                    name="user_id"
                                                                    value="<?= (int) $user['user_id']; ?>"
                                                                >

                                                                <button
                                                                    type="submit"
                                                                    class="action-btn deactivate-btn"
                                                                >
                                                                    Deactivate
                                                                </button>

                                                            </form>

                                                        <?php endif; ?>

                                                    <?php else: ?>

                                                        <span class="status-badge status-inactive">
                                                            Inactive
                                                        </span>

                                                    <?php endif; ?>

                                                <?php else: ?>

                                                    <span class="form-help">
                                                        Restricted
                                                    </span>

                                                <?php endif; ?>

                                            </div>

                                        </td>

                                    <?php endif; ?>

                                </tr>

                            <?php endwhile; ?>

                        <?php endif; ?>

                    </tbody>

                </table>

            </div>

        </section>

    </div>

</div>

</body>
</html>
