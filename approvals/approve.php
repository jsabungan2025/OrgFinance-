
<?php

require_once __DIR__ . '/../includes/session.php';
require_once __DIR__ . '/../config/database.php';
require_once __DIR__ . '/../includes/auth.php';
requireActiveAccount($conn);

// ==========================================
// ORGFINANCE TRANSACTION APPROVAL
// ==========================================

// ==========================================
// APPROVAL WORKFLOW
// ==========================================

$approvalWorkflow = [
    'president' => [
        'current' => 'pending_president',
        'next' => 'pending_auditor'
    ],
    'auditor' => [
        'current' => 'pending_auditor',
        'next' => 'pending_adviser'
    ],
    'adviser' => [
        'current' => 'pending_adviser',
        'next' => 'approved'
    ]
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

$currentStatus = $approvalWorkflow[$role]['current'];
$nextStatus = $approvalWorkflow[$role]['next'];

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

// Validate remarks.

$remarks = $_POST['remarks'] ?? '';

if (!is_string($remarks)) {
    header('Location: index.php?result=invalid');
    exit;
}

$remarks = trim($remarks);

if (strlen($remarks) > 5000) {
    header('Location: index.php?result=invalid');
    exit;
}

// ==========================================
// PROCESS APPROVAL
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
    // SAVE APPROVAL RECORD
    // ======================================

    $decision = 'approved';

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

    $update = $conn->prepare(
        'UPDATE transactions
         SET status = ?,
             rejection_reason = NULL
         WHERE transaction_id = ?
           AND status = ?'
    );

    $update->bind_param(
        'sis',
        $nextStatus,
        $transactionId,
        $currentStatus
    );

    $update->execute();

    if ($update->affected_rows !== 1) {
        $update->close();

        throw new DomainException(
            'This transaction could not be updated.'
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

    header('Location: index.php?result=approved');
    exit;

} catch (DomainException $e) {

    // Roll back if the transaction is still active.

    if ($transactionStarted) {
        $conn->rollback();
        $transactionStarted = false;
    }

    $conn->close();

    header('Location: index.php?result=stale');
    exit;

} catch (Throwable $e) {

    // Roll back if the transaction is still active.

    if ($transactionStarted) {
        $conn->rollback();
        $transactionStarted = false;
    }

    error_log(
        '[OrgFinance Approval Error] ' . $e->getMessage()
    );

    $conn->close();

    header('Location: index.php?result=failed');
    exit;
}

?>
