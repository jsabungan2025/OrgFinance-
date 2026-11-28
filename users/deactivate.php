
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
// POST REQUEST ONLY
// ==========================================

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    header('Location: index.php');
    exit;
}

// ==========================================
// CSRF VALIDATION
// ==========================================

$submittedToken = $_POST['csrf_token'] ?? null;

if (
    !is_string($submittedToken) ||
    !validateCsrfToken($submittedToken)
) {
    header('Location: index.php?error=invalid_token');
    exit;
}

// ==========================================
// VALIDATE TARGET USER ID
// ==========================================

$rawUserId = $_POST['user_id'] ?? null;

if (!is_string($rawUserId)) {
    header('Location: index.php?error=invalid_user');
    exit;
}

$user_id = filter_var(
    $rawUserId,
    FILTER_VALIDATE_INT,
    ['options' => ['min_range' => 1]]
);

if ($user_id === false || $user_id === null) {
    header('Location: index.php?error=invalid_user');
    exit;
}

// ==========================================
// PREVENT SELF-DEACTIVATION
// ==========================================

if ((int) $user_id === (int) $currentUserId) {
    header('Location: index.php?error=cannot_deactivate_self');
    exit;
}

// ==========================================
// TRANSACTION CONTROL
// ==========================================

$transactionStarted = false;

try {

    // ==========================================
    // BEGIN TRANSACTION
    // ==========================================

    $conn->begin_transaction();
    $transactionStarted = true;

    // ==========================================
    // LOCK ACTIVE ADVISER RECORDS
    // ==========================================
    // Lock adviser rows before checking the count.
    // This helps prevent concurrent requests from
    // removing the last active adviser.
    // ==========================================

    $adviserCheck = $conn->prepare(
        "SELECT user_id
         FROM users
         WHERE role = 'adviser'
           AND account_status = 'active'
         ORDER BY user_id ASC
         FOR UPDATE"
    );

    $activeAdviserIds = [];

    try {

        $adviserCheck->execute();
        $adviserCheck->bind_result($adviserId);

        while ($adviserCheck->fetch()) {
            $activeAdviserIds[] = (int) $adviserId;
        }

    } finally {
        $adviserCheck->close();
    }

    // ==========================================
    // VERIFY CURRENT ADMINISTRATOR
    // ==========================================

    $adminCheck = $conn->prepare(
        'SELECT role, account_status
         FROM users
         WHERE user_id = ?
         LIMIT 1
         FOR UPDATE'
    );

    try {

        $adminCheck->bind_param('i', $currentUserId);
        $adminCheck->execute();

        $adminCheck->bind_result(
            $databaseRole,
            $databaseStatus
        );

        $adminExists = $adminCheck->fetch();

    } finally {
        $adminCheck->close();
    }

    if (
        !$adminExists ||
        $databaseStatus !== 'active' ||
        !in_array(
            $databaseRole,
            ['president', 'adviser'],
            true
        )
    ) {
        $conn->rollback();
        $transactionStarted = false;

        invalidateUserSession();

        header('Location: ../auth/login.php');
        exit;
    }

    // Use the current database role, not a stale session value.
    $currentRole = $databaseRole;

    $_SESSION['role'] = $databaseRole;

    $isPresident = ($currentRole === 'president');
    $isAdviser = ($currentRole === 'adviser');

    // ==========================================
    // RETRIEVE TARGET USER
    // ==========================================

    $targetCheck = $conn->prepare(
        'SELECT role, account_status
         FROM users
         WHERE user_id = ?
         LIMIT 1
         FOR UPDATE'
    );

    try {

        $targetCheck->bind_param('i', $user_id);
        $targetCheck->execute();

        $targetCheck->bind_result(
            $targetRole,
            $targetStatus
        );

        $targetExists = $targetCheck->fetch();

    } finally {
        $targetCheck->close();
    }

    // ==========================================
    // CHECK TARGET USER
    // ==========================================

    if (!$targetExists) {

        $conn->rollback();
        $transactionStarted = false;

        header('Location: index.php?error=user_not_found');
        exit;
    }

    $allowedTargetRoles = [
        'adviser',
        'president',
        'treasurer',
        'auditor',
        'member'
    ];

    if (!in_array($targetRole, $allowedTargetRoles, true)) {

        $conn->rollback();
        $transactionStarted = false;

        header('Location: index.php?error=invalid_role');
        exit;
    }

    // ==========================================
    // PRESIDENT RESTRICTION
    // ==========================================
    // A President cannot deactivate a Faculty Adviser.
    // ==========================================

    if ($isPresident && $targetRole === 'adviser') {

        $conn->rollback();
        $transactionStarted = false;

        header('Location: index.php?error=access_denied');
        exit;
    }

    // ==========================================
    // CHECK ACCOUNT STATUS
    // ==========================================

    if ($targetStatus !== 'active') {

        $conn->rollback();
        $transactionStarted = false;

        header('Location: index.php?error=already_inactive');
        exit;
    }

    // ==========================================
    // PROTECT LAST ACTIVE ADVISER
    // ==========================================

    if (
        $targetRole === 'adviser' &&
        count($activeAdviserIds) <= 1
    ) {

        $conn->rollback();
        $transactionStarted = false;

        header('Location: index.php?error=last_adviser');
        exit;
    }

    // ==========================================
    // DEACTIVATE ACCOUNT
    // ==========================================

    $update = $conn->prepare(
        "UPDATE users
         SET account_status = 'inactive'
         WHERE user_id = ?
           AND account_status = 'active'"
    );

    try {

        $update->bind_param('i', $user_id);
        $update->execute();

        $deactivated = ($update->affected_rows === 1);

    } finally {
        $update->close();
    }

    // ==========================================
    // VERIFY UPDATE
    // ==========================================

    if (!$deactivated) {

        $conn->rollback();
        $transactionStarted = false;

        header('Location: index.php?error=deactivation_failed');
        exit;
    }

    // ==========================================
    // COMMIT TRANSACTION
    // ==========================================

    $conn->commit();
    $transactionStarted = false;

    // ==========================================
    // SUCCESS REDIRECT
    // ==========================================

    header('Location: index.php?deactivated=1');
    exit;

} catch (Throwable $exception) {

    // ==========================================
    // ROLLBACK IF NECESSARY
    // ==========================================

    if ($transactionStarted) {

        try {
            $conn->rollback();
            $transactionStarted = false;

        } catch (Throwable $rollbackError) {

            error_log(
                '[OrgFinance Deactivation Rollback Error] ' .
                $rollbackError->getMessage()
            );
        }
    }

    // ==========================================
    // LOG INTERNAL ERROR
    // ==========================================

    error_log(
        '[OrgFinance User Deactivation Error] ' .
        $exception->getMessage()
    );

    // ==========================================
    // GENERIC ERROR REDIRECT
    // ==========================================

    header('Location: index.php?error=deactivation_failed');
    exit;
}
