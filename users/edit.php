
<?php

require_once __DIR__ . '/../includes/session.php';
require_once __DIR__ . '/../config/database.php';
require_once __DIR__ . '/../includes/auth.php';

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
// FORM VARIABLES
// ==========================================

$error = '';
$user = null;

$full_name = '';
$email = '';
$role = '';
$password = '';

$existingRole = '';

$e = static function ($value): string {
    return htmlspecialchars(
        (string) $value,
        ENT_QUOTES | ENT_SUBSTITUTE,
        'UTF-8'
    );
};

// ==========================================
// VALIDATE TARGET USER ID
// ==========================================

$user_id = filter_input(INPUT_GET, 'id', FILTER_VALIDATE_INT);

if ($user_id === false || $user_id === null || $user_id <= 0) {
    header('Location: index.php?error=invalid_user');
    exit;
}

// ==========================================
// ROLE LABELS
// ==========================================

$roleLabels = [
    'adviser'   => 'Faculty Adviser',
    'president' => 'President',
    'treasurer' => 'Treasurer',
    'auditor'   => 'Auditor',
    'member'    => 'Member'
];

// ==========================================
// RETRIEVE CURRENT ACTOR FROM DATABASE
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
        $actorStmt->bind_result($databaseRole, $databaseStatus);

        $actorExists = $actorStmt->fetch();

    } finally {
        $actorStmt->close();
    }

    if (
        !$actorExists ||
        $databaseStatus !== 'active' ||
        !in_array($databaseRole, ['president', 'adviser'], true)
    ) {
        invalidateUserSession();
        header('Location: ../auth/login.php');
        exit;
    }

    // Keep session role synchronized with the database.
    $_SESSION['role'] = $databaseRole;

    $currentRole = $databaseRole;
    $isAdviser = ($currentRole === 'adviser');
    $isPresident = ($currentRole === 'president');

    // ==========================================
    // ALLOWED ROLES
    // ==========================================

    if ($isAdviser) {
        $allowedRoles = [
            'adviser',
            'president',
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
    // RETRIEVE TARGET USER
    // ==========================================

    $stmt = $conn->prepare(
        'SELECT user_id, full_name, email, role
         FROM users
         WHERE user_id = ?
         LIMIT 1'
    );

    try {
        $stmt->bind_param('i', $user_id);
        $stmt->execute();

        $stmt->bind_result(
            $targetUserId,
            $targetFullName,
            $targetEmail,
            $targetRole
        );

        $targetExists = $stmt->fetch();

        if ($targetExists) {
            $user = [
                'user_id' => $targetUserId,
                'full_name' => $targetFullName,
                'email' => $targetEmail,
                'role' => $targetRole
            ];
        }

    } finally {
        $stmt->close();
    }

    if (!$user) {
        header('Location: index.php?error=user_not_found');
        exit;
    }

    $existingRole = strtolower(trim((string) $user['role']));

    // ==========================================
    // CHECK TARGET ROLE
    // ==========================================

    if (!isset($roleLabels[$existingRole])) {
        header('Location: index.php?error=invalid_role');
        exit;
    }

    // President cannot manage Faculty Adviser accounts.
    if ($isPresident && $existingRole === 'adviser') {
        header('Location: index.php?error=access_denied');
        exit;
    }

    if (!in_array($existingRole, $allowedRoles, true)) {
        header('Location: index.php?error=access_denied');
        exit;
    }

    // ==========================================
    // INITIAL FORM VALUES
    // ==========================================

    $full_name = (string) $user['full_name'];
    $email = (string) $user['email'];
    $role = $existingRole;

    // ==========================================
    // PROCESS FORM SUBMISSION
    // ==========================================

    if ($_SERVER['REQUEST_METHOD'] === 'POST') {

        $submittedToken = $_POST['csrf_token'] ?? null;

        if (
            !is_string($submittedToken) ||
            !validateCsrfToken($submittedToken)
        ) {
            $error = 'Invalid security token. Please refresh the page and try again.';

        } else {

            $rawFullName = $_POST['full_name'] ?? null;
            $rawEmail = $_POST['email'] ?? null;
            $rawRole = $_POST['role'] ?? null;
            $rawPassword = $_POST['password'] ?? null;

            if (
                !is_string($rawFullName) ||
                !is_string($rawEmail) ||
                !is_string($rawRole) ||
                !is_string($rawPassword)
            ) {
                $error = 'Invalid form input. Please try again.';

            } else {

                $full_name = trim($rawFullName);
                $email = strtolower(trim($rawEmail));
                $role = strtolower(trim($rawRole));
                $password = $rawPassword;

                // ==========================================
                // VALIDATE FULL NAME
                // ==========================================

                if (
                    $full_name === '' ||
                    preg_match('/[\x00-\x1F\x7F]/', $full_name)
                ) {
                    $error = 'Please enter a valid full name.';

                } else {

                    $nameLength = function_exists('mb_strlen')
                        ? mb_strlen($full_name, 'UTF-8')
                        : preg_match_all('/./us', $full_name);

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
                        $email === '' ||
                        strlen($email) > 150 ||
                        !filter_var($email, FILTER_VALIDATE_EMAIL)
                    ) {
                        $error = 'Please enter a valid email address. Maximum length is 150 characters.';
                    }
                }

                // ==========================================
                // VALIDATE ROLE
                // ==========================================

                if ($error === '') {
                    if (!in_array($role, $allowedRoles, true)) {
                        $error = 'You are not authorized to assign this account role.';
                    }
                }

                // ==========================================
                // PREVENT SELF ROLE MODIFICATION
                // ==========================================

                if (
                    $error === '' &&
                    (int) $user_id === (int) $currentUserId &&
                    $role !== $existingRole
                ) {
                    $error = 'You cannot change your own account role.';
                }

                // ==========================================
                // VALIDATE PASSWORD
                // ==========================================

                if ($error === '') {
                    if (
                        $password !== '' &&
                        strlen($password) < 12
                    ) {
                        $error = 'Password must be at least 12 characters.';
                    } elseif (strlen($password) > 4096) {
                        $error = 'Password is too long.';
                    }
                }

                // ==========================================
                // CHECK DUPLICATE EMAIL
                // ==========================================

                if ($error === '') {

                    $check = $conn->prepare(
                        'SELECT user_id
                         FROM users
                         WHERE email = ?
                           AND user_id != ?
                         LIMIT 1'
                    );

                    try {
                        $check->bind_param('si', $email, $user_id);
                        $check->execute();
                        $check->store_result();

                        $duplicate = ($check->num_rows > 0);

                    } finally {
                        $check->close();
                    }

                    if ($duplicate) {
                        $error = 'That email address is already registered.';
                    }
                }

                // ==========================================
                // UPDATE USER ACCOUNT
                // ==========================================

                if ($error === '') {

                    $passwordHash = null;

                    if ($password !== '') {
                        $passwordHash = password_hash(
                            $password,
                            PASSWORD_DEFAULT
                        );

                        if ($passwordHash === false) {
                            throw new RuntimeException(
                                'Password hashing failed.'
                            );
                        }
                    }

                    $conn->begin_transaction();

                    try {

                        if ($password !== '') {

                            $update = $conn->prepare(
                                'UPDATE users
                                 SET full_name = ?,
                                     email = ?,
                                     role = ?,
                                     password_hash = ?
                                 WHERE user_id = ?'
                            );

                            try {
                                $update->bind_param(
                                    'ssssi',
                                    $full_name,
                                    $email,
                                    $role,
                                    $passwordHash,
                                    $user_id
                                );

                                $update->execute();

                            } finally {
                                $update->close();
                            }

                        } else {

                            $update = $conn->prepare(
                                'UPDATE users
                                 SET full_name = ?,
                                     email = ?,
                                     role = ?
                                 WHERE user_id = ?'
                            );

                            try {
                                $update->bind_param(
                                    'sssi',
                                    $full_name,
                                    $email,
                                    $role,
                                    $user_id
                                );

                                $update->execute();

                            } finally {
                                $update->close();
                            }
                        }

                        $conn->commit();

                    } catch (Throwable $exception) {
                        $conn->rollback();
                        throw $exception;
                    }

                    // Update this session if the user edited their own details.
                    if ((int) $user_id === (int) $currentUserId) {
                        $_SESSION['full_name'] = $full_name;
                        $_SESSION['email'] = $email;
                        $_SESSION['role'] = $role;
                    }

                    refreshCsrfToken();

                    header('Location: index.php?updated=1');
                    exit;
                }
            }
        }
    }

} catch (Throwable $exception) {

    error_log(
        '[OrgFinance User Edit Error] ' .
        $exception->getMessage()
    );

    $error = 'A system error occurred. Please try again later.';
}

// ==========================================
// PRESERVE SAFE FORM VALUES
// ==========================================

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    if (
        isset($_POST['full_name']) &&
        is_string($_POST['full_name'])
    ) {
        $full_name = trim($_POST['full_name']);
    }

    if (
        isset($_POST['email']) &&
        is_string($_POST['email'])
    ) {
        $email = trim($_POST['email']);
    }

    if (
        isset($_POST['role']) &&
        is_string($_POST['role']) &&
        in_array(
            strtolower(trim($_POST['role'])),
            $allowedRoles ?? [],
            true
        )
    ) {
        $role = strtolower(trim($_POST['role']));
    }
}

// ==========================================
// CSRF TOKEN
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

    <meta name="viewport" content="width=device-width, initial-scale=1.0">

    <meta
        name="description"
        content="Edit OrgFinance user account information."
    >

    <title>Edit User | OrgFinance</title>

    <link
        rel="stylesheet"
        href="../assets/css/style.css?v=3"
    >

    <style>
        .edit-user-container {
            width: 100%;
            max-width: 850px;
            margin: 30px auto;
            padding: 20px;
        }

        .topbar {
            display: flex;
            justify-content: space-between;
            align-items: center;
            gap: 15px;
            flex-wrap: wrap;
            margin-bottom: 25px;
        }

        .topbar h2 {
            margin: 0;
            color: #142b4a;
            font-size: 25px;
        }

        .back-link {
            display: inline-block;
            padding: 10px 15px;
            background: #e5e7eb;
            color: #374151;
            border-radius: 8px;
            text-decoration: none;
            font-size: 13px;
            font-weight: 600;
        }

        .back-link:hover {
            background: #d1d5db;
        }

        .edit-user-card {
            background: #ffffff;
            padding: 30px;
            border-radius: 14px;
            box-shadow: 0 4px 18px rgba(0, 0, 0, 0.07);
        }

        .form-group {
            margin-bottom: 20px;
        }

        .form-group label {
            display: block;
            margin-bottom: 8px;
            color: #374151;
            font-size: 14px;
            font-weight: 600;
        }

        .form-group input,
        .form-group select {
            width: 100%;
            padding: 12px 14px;
            border: 1px solid #d1d5db;
            border-radius: 8px;
            background: #ffffff;
            color: #263247;
            font-size: 14px;
            box-sizing: border-box;
        }

        .form-group input:focus,
        .form-group select:focus {
            outline: none;
            border-color: #2563eb;
            box-shadow: 0 0 0 3px rgba(37, 99, 235, 0.12);
        }

        .form-group small {
            display: block;
            margin-top: 8px;
            color: #718096;
            font-size: 12px;
            line-height: 1.6;
        }

        .form-actions {
            display: flex;
            gap: 12px;
            flex-wrap: wrap;
            margin-top: 25px;
        }

        .btn-save,
        .btn-cancel {
            display: inline-block;
            padding: 12px 22px;
            border: none;
            border-radius: 8px;
            font-size: 14px;
            font-weight: 600;
            text-align: center;
            text-decoration: none;
            cursor: pointer;
        }

        .btn-save {
            background: #142b4a;
            color: #ffffff;
        }

        .btn-save:hover {
            background: #2563eb;
        }

        .btn-cancel {
            background: #e5e7eb;
            color: #374151;
        }

        .btn-cancel:hover {
            background: #d1d5db;
        }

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

        button:focus-visible,
        a:focus-visible,
        input:focus-visible,
        select:focus-visible {
            outline: 3px solid #e8b84c;
            outline-offset: 3px;
        }

        @media (max-width: 600px) {
            .edit-user-container {
                padding: 12px;
            }

            .edit-user-card {
                padding: 20px;
            }

            .topbar {
                align-items: flex-start;
                flex-direction: column;
            }

            .topbar h2 {
                font-size: 22px;
            }

            .form-actions {
                flex-direction: column;
            }

            .btn-save,
            .btn-cancel {
                width: 100%;
                box-sizing: border-box;
            }
        }
    </style>
</head>

<body>

<div class="edit-user-container">

    <header class="topbar">
        <h2>Edit User Account</h2>

        <a href="index.php" class="back-link">
            Back to User Management
        </a>
    </header>

    <section class="content">

        <?php if ($error !== ''): ?>
            <div class="alert alert-error" role="alert">
                <?= $e($error); ?>
            </div>
        <?php endif; ?>

        <div class="edit-user-card">

            <form
                method="POST"
                action="edit.php?id=<?= (int) $user_id; ?>"
                autocomplete="off"
            >

                <input
                    type="hidden"
                    name="csrf_token"
                    value="<?= $e($csrfToken); ?>"
                >

                <div class="form-group">
                    <label for="full_name">Full Name</label>

                    <input
                        type="text"
                        id="full_name"
                        name="full_name"
                        maxlength="150"
                        minlength="2"
                        value="<?= $e($full_name); ?>"
                        autocomplete="name"
                        required
                    >
                </div>

                <div class="form-group">
                    <label for="email">Email Address</label>

                    <input
                        type="email"
                        id="email"
                        name="email"
                        maxlength="150"
                        value="<?= $e($email); ?>"
                        autocomplete="email"
                        required
                    >
                </div>

                <div class="form-group">
                    <label for="role">Account Role</label>

                    <?php if ((int) $user_id === (int) $currentUserId): ?>

                        <select id="role" disabled>
                            <option value="<?= $e($existingRole); ?>" selected>
                                <?= $e($roleLabels[$existingRole] ?? $existingRole); ?>
                            </option>
                        </select>

                        <input
                            type="hidden"
                            name="role"
                            value="<?= $e($existingRole); ?>"
                        >

                        <small>
                            You may update your account details, but you cannot change your own role.
                        </small>

                    <?php else: ?>

                        <select id="role" name="role" required>

                            <?php foreach ($allowedRoles as $availableRole): ?>

                                <option
                                    value="<?= $e($availableRole); ?>"
                                    <?= $role === $availableRole ? 'selected' : ''; ?>
                                >
                                    <?= $e($roleLabels[$availableRole]); ?>
                                </option>

                            <?php endforeach; ?>

                        </select>

                    <?php endif; ?>
                </div>

                <div class="form-group">
                    <label for="password">New Password</label>

                    <input
                        type="password"
                        id="password"
                        name="password"
                        minlength="12"
                        maxlength="4096"
                        autocomplete="new-password"
                    >

                    <small>
                        Leave this field blank to keep the current password.
                        If changing the password, use at least 12 characters.
                    </small>
                </div>

                <div class="form-actions">

                    <button type="submit" class="btn-save">
                        Save Changes
                    </button>

                    <a href="index.php" class="btn-cancel">
                        Cancel
                    </a>

                </div>

            </form>

        </div>

    </section>

</div>

</body>
</html>
