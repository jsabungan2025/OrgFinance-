
<?php

require_once __DIR__ . '/../includes/session.php';
require_once __DIR__ . '/../config/database.php';
require_once __DIR__ . '/../includes/auth.php';
requireActiveAccount($conn);

// ==========================================
// ORGFINANCE TRANSACTION REJECTION
// ==========================================

// ==========================================
// APPROVAL WORKFLOW
// ==========================================

$approvalWorkflow = [
    'president' => 'pending_president',
    'auditor' => 'pending_auditor',
    'adviser' => 'pending_adviser'
];

// ==========================================
// AUTHENTICATION AND ROLE VALIDATION
// ==========================================

if (
    !isset($_SESSION['user_id']) ||
    !isset($_SESSION['role'])
) {
    header('Location: ../auth/login.php');
    exit;
}

$userId = filter_var(
    $_SESSION['user_id'],
    FILTER_VALIDATE_INT,
    ['options' => ['min_range' => 1]]
);

$role = strtolower(trim((string) $_SESSION['role']));

if (
    $userId === false ||
    !isset($approvalWorkflow[$role])
) {
    header('Location: ../dashboard.php');
    exit;
}

$currentStatus = $approvalWorkflow[$role];

// ==========================================
// REQUEST METHOD VALIDATION
// ==========================================

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    header('Location: index.php');
    exit;
}

// ==========================================
// CSRF VALIDATION
// ==========================================

$csrfToken = $_POST['csrf_token'] ?? null;

if (
    !is_string($csrfToken) ||
    $csrfToken === '' ||
    !validateCsrfToken($csrfToken)
) {
    header('Location: index.php?result=invalid');
    exit;
}

// ==========================================
// INPUT VALIDATION
// ==========================================

// Validate transaction ID.

$rawTransactionId = $_POST['transaction_id'] ?? null;

if (
    !is_string($rawTransactionId) &&
    !is_int($rawTransactionId)
) {
    header('Location: index.php?result=invalid');
    exit;
}

$transactionId = filter_var(
    $rawTransactionId,
    FILTER_VALIDATE_INT,
    ['options' => ['min_range' => 1]]
);

if ($transactionId === false) {
    header('Location: index.php?result=invalid');
    exit;
}

// Validate rejection remarks.

$remarks = $_POST['remarks'] ?? '';

if (!is_string($remarks)) {
    header('Location: index.php?result=invalid');
    exit;
}

$remarks = trim($remarks);

// Rejection requires a reason.

if ($remarks === '' || strlen($remarks) > 5000) {
    header('Location: index.php?result=invalid');
    exit;
}

// ==========================================
// PROCESS REJECTION
// ==========================================

$transactionStarted = false;

try {

    // ======================================
    // BEGIN DATABASE TRANSACTION
    // ======================================

    $conn->begin_transaction();
    $transactionStarted = true;

    // ======================================
    // LOCK TRANSACTION RECORD
    // ======================================

    $check = $conn->prepare(
        'SELECT transaction_id, status
         FROM transactions
         WHERE transaction_id = ?
         FOR UPDATE'
    );

    $check->bind_param('i', $transactionId);
    $check->execute();

    $queryResult = $check->get_result();
    $transaction = $queryResult->fetch_assoc();

    $check->close();

    // ======================================
    // VERIFY CURRENT APPROVAL STAGE
    // ======================================

    if (
        !$transaction ||
        $transaction['status'] !== $currentStatus
    ) {
        throw new DomainException(
            'This transaction is no longer awaiting your review.'
        );
    }

    // ======================================
    // SAVE REJECTION RECORD
    // ======================================

    $decision = 'rejected';

    $approvalStmt = $conn->prepare(
        'INSERT INTO approvals
        (
            transaction_id,
            reviewer_id,
            approval_level,
            decision,
            remarks,
            reviewed_at
        )
        VALUES (?, ?, ?, ?, ?, NOW())'
    );

    $approvalStmt->bind_param(
        'iisss',
        $transactionId,
        $userId,
        $role,
        $decision,
        $remarks
    );

    $approvalStmt->execute();
    $approvalStmt->close();

    // ======================================
    // UPDATE TRANSACTION STATUS
    // ======================================

    $newStatus = 'rejected';

    $update = $conn->prepare(
        'UPDATE transactions
         SET status = ?,
             rejection_reason = ?
         WHERE transaction_id = ?
           AND status = ?'
    );

    $update->bind_param(
        'ssis',
        $newStatus,
        $remarks,
        $transactionId,
        $currentStatus
    );

    $update->execute();

    if ($update->affected_rows !== 1) {
        $update->close();

        throw new DomainException(
            'This transaction could not be rejected.'
        );
    }

    $update->close();

    // ======================================
    // COMMIT DATABASE CHANGES
    // ======================================

    $conn->commit();
    $transactionStarted = false;

    // ======================================
    // REFRESH CSRF TOKEN
    // ======================================

    refreshCsrfToken();

    // ======================================
    // SUCCESS REDIRECT
    // ======================================

    $conn->close();

    header('Location: index.php?result=rejected');
    exit;

} catch (DomainException $e) {

    if ($transactionStarted) {
        $conn->rollback();
        $transactionStarted = false;
    }

    $conn->close();

    header('Location: index.php?result=stale');
    exit;

} catch (Throwable $e) {

    if ($transactionStarted) {
        $conn->rollback();
        $transactionStarted = false;
    }

    error_log(
        '[OrgFinance Rejection Error] ' . $e->getMessage()
    );

    $conn->close();

    header('Location: index.php?result=failed');
    exit;
}

?>
