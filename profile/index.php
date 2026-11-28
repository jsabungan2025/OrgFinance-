
<?php

require_once __DIR__ . '/../includes/session.php';
require_once __DIR__ . '/../config/database.php';
require_once __DIR__ . '/../includes/auth.php';
require_once __DIR__ . '/../includes/csrf.php';

requireActiveAccount($conn);

// ==========================================
// AUTHENTICATION
// ==========================================

$user_id = getCurrentUserId();

if ($user_id === null) {
    header('Location: ../auth/login.php');
    exit;
}

// ==========================================
// INITIALIZE
// ==========================================

$error = '';
$success = '';

// ==========================================
// HELPER FUNCTIONS
// ==========================================

function profileEscape($value): string
{
    return htmlspecialchars(
        (string) ($value ?? ''),
        ENT_QUOTES | ENT_SUBSTITUTE,
        'UTF-8'
    );
}

function displayRole($role): string
{
    $roles = [
        'president' => 'President',
        'adviser' => 'Faculty Adviser',
        'treasurer' => 'Treasurer',
        'auditor' => 'Auditor',
        'member' => 'Member'
    ];

    $role = strtolower(trim((string) $role));

    return $roles[$role] ?? 'Unknown Role';
}

// ==========================================
// FETCH USER INFORMATION
// ==========================================

try {

    $stmt = $conn->prepare("
        SELECT
            user_id,
            full_name,
            email,
            role,
            account_status
        FROM users
        WHERE user_id = ?
        LIMIT 1
    ");

    $stmt->bind_param('i', $user_id);
    $stmt->execute();

    $result = $stmt->get_result();
    $user = $result->fetch_assoc();

    $stmt->close();

    if (!$user) {
        invalidateUserSession();

        header('Location: ../auth/login.php');
        exit;
    }

} catch (Throwable $e) {

    error_log('[OrgFinance Profile Fetch] ' . $e->getMessage());

    http_response_code(500);
    exit('Unable to load your profile right now. Please try again later.');
}

// ==========================================
// UPDATE PROFILE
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
        $error = 'Invalid request. Please refresh the page and try again.';
    }

    // ==========================================
    // INPUT VALIDATION
    // ==========================================

    if ($error === '') {

        $full_name = $_POST['full_name'] ?? null;
        $email = $_POST['email'] ?? null;

        if (!is_string($full_name) || !is_string($email)) {

            $error = 'Invalid input. Please try again.';

        } else {

            $full_name = trim($full_name);
            $email = strtolower(trim($email));

            // Full name validation.
            if (
                mb_strlen($full_name, 'UTF-8') < 2 ||
                mb_strlen($full_name, 'UTF-8') > 150 ||
                preg_match(
                    "/^[\p{L}\p{M}\s.'-]+$/u",
                    $full_name
                ) !== 1
            ) {
                $error = 'Please enter a valid full name (2–150 characters).';
            }

            // Email validation.
            elseif (
                $email === '' ||
                strlen($email) > 150 ||
                filter_var($email, FILTER_VALIDATE_EMAIL) === false
            ) {
                $error = 'Please enter a valid email address (maximum 150 characters).';
            }
        }
    }

    // ==========================================
    // CHECK DUPLICATE EMAIL
    // ==========================================

    if ($error === '') {

        try {

            $check = $conn->prepare("
                SELECT user_id
                FROM users
                WHERE email = ?
                  AND user_id != ?
                LIMIT 1
            ");

            $check->bind_param('si', $email, $user_id);
            $check->execute();

            $duplicate = $check->get_result()->num_rows > 0;

            $check->close();

            if ($duplicate) {
                $error = 'This email address is already being used by another account.';
            }

        } catch (Throwable $e) {

            error_log('[OrgFinance Profile Email Check] ' . $e->getMessage());

            $error = 'Unable to verify your email address right now. Please try again.';
        }
    }

    // ==========================================
    // UPDATE DATABASE
    // ==========================================

    if ($error === '') {

        try {

            $update = $conn->prepare("
                UPDATE users
                SET full_name = ?,
                    email = ?
                WHERE user_id = ?
                LIMIT 1
            ");

            $update->bind_param(
                'ssi',
                $full_name,
                $email,
                $user_id
            );

            $update->execute();
            $update->close();

            // Update session.
            $_SESSION['full_name'] = $full_name;
            $_SESSION['email'] = $email;

            // Update displayed data.
            $user['full_name'] = $full_name;
            $user['email'] = $email;

            // Refresh CSRF token.
            refreshCsrfToken();

            $success = 'Your profile has been updated successfully.';

        } catch (mysqli_sql_exception $e) {

            error_log('[OrgFinance Profile Update] ' . $e->getMessage());

            if ((int) $e->getCode() === 1062) {
                $error = 'This email address is already being used.';
            } else {
                $error = 'Unable to update your profile. Please try again.';
            }

        } catch (Throwable $e) {

            error_log('[OrgFinance Profile Update] ' . $e->getMessage());

            $error = 'Unable to update your profile. Please try again.';
        }
    }
}

// ==========================================
// PROFILE DISPLAY DATA
// ==========================================

$displayName = $user['full_name'];
$displayEmail = $user['email'];
$displayRoleName = displayRole($user['role']);
$displayStatus = strtolower(trim($user['account_status']));

$initial = mb_substr(
    trim($displayName),
    0,
    1,
    'UTF-8'
);

$statusClass = match ($displayStatus) {
    'active' => 'active',
    'inactive' => 'inactive',
    'suspended' => 'suspended',
    default => 'unknown'
};

$statusLabel = ucfirst($displayStatus);

$csrfToken = generateCsrfToken();

?>

<!DOCTYPE html>
<html lang="en">

<head>

    <meta charset="UTF-8">

    <meta
        name="viewport"
        content="width=device-width, initial-scale=1.0"
    >

    <title>My Profile | OrgFinance</title>

    <style>

        * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
            font-family: Arial, Helvetica, sans-serif;
        }

        body {
            min-height: 100vh;
            background: #f4f6f9;
            color: #202b45;
        }

        .navbar {
            background: #202b45;
            color: white;
            padding: 18px 6%;
            display: flex;
            justify-content: space-between;
            align-items: center;
            gap: 15px;
        }

        .navbar h2 {
            font-size: 21px;
        }

        .navbar a {
            color: white;
            text-decoration: none;
            font-size: 14px;
        }

        .navbar a:hover {
            color: #e8b84c;
        }

        .container {
            max-width: 900px;
            margin: 40px auto;
            padding: 0 20px;
        }

        .page-header {
            margin-bottom: 25px;
        }

        .page-header h1 {
            font-size: 28px;
            margin-bottom: 8px;
        }

        .page-header p {
            color: #718096;
            font-size: 14px;
            line-height: 1.6;
        }

        .profile-card {
            background: white;
            border: 1px solid #e5e7eb;
            border-radius: 14px;
            padding: 32px;
            box-shadow: 0 5px 20px rgba(32, 43, 69, 0.05);
        }

        .profile-heading {
            display: flex;
            align-items: center;
            gap: 18px;
            margin-bottom: 30px;
            padding-bottom: 25px;
            border-bottom: 1px solid #eaecf0;
        }

        .profile-avatar {
            width: 72px;
            height: 72px;
            flex-shrink: 0;
            border-radius: 50%;
            background: #fcebec;
            color: #9f202b;
            display: flex;
            justify-content: center;
            align-items: center;
            font-size: 28px;
            font-weight: bold;
        }

        .profile-heading h2 {
            font-size: 21px;
            margin-bottom: 7px;
            overflow-wrap: anywhere;
        }

        .profile-heading p {
            color: #718096;
            font-size: 13px;
        }

        .message {
            padding: 14px 16px;
            border-radius: 8px;
            font-size: 14px;
            line-height: 1.5;
            margin-bottom: 22px;
        }

        .error {
            background: #fff0f0;
            color: #b42318;
            border: 1px solid #fecdca;
        }

        .success {
            background: #ecfdf3;
            color: #027a48;
            border: 1px solid #abefc6;
        }

        .form-group {
            margin-bottom: 23px;
        }

        .form-group label {
            display: block;
            font-size: 14px;
            font-weight: 600;
            margin-bottom: 9px;
            color: #344054;
        }

        .form-control {
            width: 100%;
            padding: 13px 14px;
            border: 1px solid #d0d5dd;
            border-radius: 8px;
            font-size: 14px;
            outline: none;
            color: #202b45;
            background: white;
        }

        .form-control:focus {
            border-color: #9f202b;
            box-shadow: 0 0 0 3px rgba(159, 32, 43, 0.10);
        }

        .readonly-field {
            background: #f2f4f7;
            color: #667085;
            cursor: not-allowed;
        }

        .status {
            display: inline-flex;
            align-items: center;
            padding: 7px 13px;
            border-radius: 20px;
            font-size: 12px;
            font-weight: bold;
        }

        .status.active {
            background: #ecfdf3;
            color: #027a48;
        }

        .status.inactive {
            background: #f2f4f7;
            color: #475467;
        }

        .status.suspended {
            background: #fff0f0;
            color: #b42318;
        }

        .status.unknown {
            background: #fff7e6;
            color: #8a5a00;
        }

        .button-group {
            display: flex;
            flex-wrap: wrap;
            gap: 12px;
            margin-top: 10px;
        }

        .button {
            display: inline-flex;
            justify-content: center;
            align-items: center;
            padding: 13px 22px;
            background: #9f202b;
            color: white;
            border: none;
            border-radius: 8px;
            font-size: 14px;
            font-weight: bold;
            text-decoration: none;
            cursor: pointer;
            transition: .2s;
        }

        .button:hover {
            background: #811923;
            transform: translateY(-1px);
        }

        .button.secondary {
            background: #202b45;
        }

        .button.secondary:hover {
            background: #354563;
        }

        .footer {
            text-align: center;
            color: #98a2b3;
            font-size: 12px;
            margin: 30px 0;
        }

        button:focus-visible,
        input:focus-visible,
        a:focus-visible {
            outline: 3px solid #e8b84c;
            outline-offset: 3px;
        }

        @media (max-width: 600px) {

            .navbar {
                padding: 16px 5%;
            }

            .navbar h2 {
                font-size: 18px;
            }

            .navbar a {
                font-size: 12px;
            }

            .container {
                margin: 25px auto;
                padding: 0 14px;
            }

            .page-header h1 {
                font-size: 24px;
            }

            .profile-card {
                padding: 22px;
            }

            .profile-heading {
                gap: 14px;
            }

            .profile-avatar {
                width: 58px;
                height: 58px;
                font-size: 23px;
            }

            .profile-heading h2 {
                font-size: 18px;
            }

            .button-group {
                flex-direction: column;
            }

            .button {
                width: 100%;
            }
        }

    </style>

</head>

<body>

    <!-- NAVBAR -->

    <div class="navbar">

        <h2>OrgFinance</h2>

        <a href="../dashboard.php">
            &larr; Back to Dashboard
        </a>

    </div>

    <!-- MAIN CONTENT -->

    <div class="container">

        <div class="page-header">

            <h1>My Profile</h1>

            <p>
                View and manage your personal account information.
            </p>

        </div>

        <div class="profile-card">

            <!-- PROFILE HEADER -->

            <div class="profile-heading">

                <div class="profile-avatar">
                    <?= profileEscape($initial) ?>
                </div>

                <div>

                    <h2>
                        <?= profileEscape($displayName) ?>
                    </h2>

                    <p>
                        <?= profileEscape($displayRoleName) ?>
                    </p>

                </div>

            </div>

            <!-- ALERTS -->

            <?php if ($error !== ''): ?>

                <div class="message error" role="alert">
                    <?= profileEscape($error) ?>
                </div>

            <?php endif; ?>

            <?php if ($success !== ''): ?>

                <div class="message success" role="status">
                    <?= profileEscape($success) ?>
                </div>

            <?php endif; ?>

            <!-- PROFILE FORM -->

            <form method="POST" action="">

                <input
                    type="hidden"
                    name="csrf_token"
                    value="<?= profileEscape($csrfToken) ?>"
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
                        class="form-control"
                        value="<?= profileEscape($user['full_name']) ?>"
                        minlength="2"
                        maxlength="150"
                        autocomplete="name"
                        required
                    >

                </div>

                <!-- EMAIL -->

                <div class="form-group">

                    <label for="email">
                        Email Address
                    </label>

                    <input
                        type="email"
                        id="email"
                        name="email"
                        class="form-control"
                        value="<?= profileEscape($user['email']) ?>"
                        maxlength="150"
                        autocomplete="email"
                        required
                    >

                </div>

                <!-- ROLE -->

                <div class="form-group">

                    <label for="role">
                        Account Role
                    </label>

                    <input
                        type="text"
                        id="role"
                        class="form-control readonly-field"
                        value="<?= profileEscape($displayRoleName) ?>"
                        readonly
                    >

                </div>

                <!-- ACCOUNT STATUS -->

                <div class="form-group">

                    <label>
                        Account Status
                    </label>

                    <div>

                        <span class="status <?= profileEscape($statusClass) ?>">
                            <?= profileEscape($statusLabel) ?>
                        </span>

                    </div>

                </div>

                <!-- BUTTONS -->

                <div class="button-group">

                    <button
                        type="submit"
                        class="button"
                    >
                        Save Changes
                    </button>

                    <a
                        href="../dashboard.php"
                        class="button secondary"
                    >
                        Cancel
                    </a>

                </div>

            </form>

        </div>

        <!-- FOOTER -->

        <div class="footer">

            &copy; <?= date('Y') ?> OrgFinance.
            All Rights Reserved.

        </div>

    </div>

</body>

</html>
