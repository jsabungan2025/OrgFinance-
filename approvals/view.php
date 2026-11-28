
<?php

require_once __DIR__ . '/../includes/session.php';
require_once __DIR__ . '/../config/database.php';
require_once __DIR__ . '/../includes/auth.php';
requireActiveAccount($conn);

// ==========================================
// AUTHENTICATION AND ROLE PERMISSIONS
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

$allowedRoles = [
    'president',
    'auditor',
    'adviser'
];

if (
    $userId === false ||
    !in_array($role, $allowedRoles, true)
) {
    header('Location: ../dashboard.php');
    exit;
}

// ==========================================
// CSRF TOKEN
// ==========================================

$csrfToken = $_SESSION['csrf_token'] ?? '';

if (!is_string($csrfToken)) {
    $csrfToken = '';
}

// ==========================================
// VALIDATE TRANSACTION ID
// ==========================================

$rawTransactionId = $_GET['id'] ?? null;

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

// ==========================================
// HELPER FUNCTIONS
// ==========================================

function approvalViewEscape($value): string
{
    return htmlspecialchars(
        (string) ($value ?? ''),
        ENT_QUOTES,
        'UTF-8'
    );
}

function approvalViewFormatAmount($amount): string
{
    return '₱' . number_format((float) $amount, 2);
}

function approvalViewFormatStatus($status): string
{
    return ucwords(
        str_replace('_', ' ', (string) $status)
    );
}

function approvalViewFormatDate(
    $date,
    string $format = 'F d, Y'
): string {

    if (
        !is_string($date) ||
        trim($date) === ''
    ) {
        return 'Not available';
    }

    $timestamp = strtotime($date);

    if ($timestamp === false) {
        return 'Not available';
    }

    return date($format, $timestamp);
}

// ==========================================
// LOAD TRANSACTION DETAILS
// ==========================================

$transaction = null;
$approvals = [];

$loadError = false;
$notFound = false;

try {

    // ======================================
    // GET TRANSACTION INFORMATION
    // ======================================

    $stmt = $conn->prepare(
        'SELECT
            t.transaction_id,
            t.user_id,
            t.category_id,
            t.budget_id,
            t.transaction_type,
            t.amount,
            t.description,
            t.transaction_date,
            t.status,
            t.rejection_reason,
            t.created_at,
            t.updated_at,

            c.category_name,
            c.category_type,

            u.full_name,
            u.user_code,

            b.budget_name

        FROM transactions t

        LEFT JOIN categories c
            ON t.category_id = c.category_id

        LEFT JOIN users u
            ON t.user_id = u.user_id

        LEFT JOIN budgets b
            ON t.budget_id = b.budget_id

        WHERE t.transaction_id = ?

        LIMIT 1'
    );

    $stmt->bind_param('i', $transactionId);
    $stmt->execute();

    $queryResult = $stmt->get_result();

    $transaction = $queryResult->fetch_assoc();

    $stmt->close();

    if (!$transaction) {

        $notFound = true;

    } else {

        // ==================================
        // LOAD APPROVAL HISTORY
        // ==================================

        $historyStmt = $conn->prepare(
            'SELECT
                a.approval_id,
                a.transaction_id,
                a.reviewer_id,
                a.approval_level,
                a.decision,
                a.remarks,
                a.reviewed_at,

                u.full_name,
                u.user_code

            FROM approvals a

            LEFT JOIN users u
                ON a.reviewer_id = u.user_id

            WHERE a.transaction_id = ?

            ORDER BY
                a.reviewed_at ASC,
                a.approval_id ASC'
        );

        $historyStmt->bind_param('i', $transactionId);
        $historyStmt->execute();

        $historyResult = $historyStmt->get_result();

        while ($row = $historyResult->fetch_assoc()) {
            $approvals[] = $row;
        }

        $historyStmt->close();
    }

} catch (Throwable $e) {

    error_log(
        '[OrgFinance Approval View Error] ' . $e->getMessage()
    );

    $loadError = true;

}

// ==========================================
// CLOSE DATABASE CONNECTION
// ==========================================

$conn->close();

// ==========================================
// HANDLE MISSING TRANSACTION
// ==========================================

if ($notFound && !$loadError) {
    header('Location: index.php?result=invalid');
    exit;
}

// ==========================================
// DETERMINE AVAILABLE ACTIONS
// ==========================================

$canReview = false;

$reviewStatuses = [
    'president' => 'pending_president',
    'auditor' => 'pending_auditor',
    'adviser' => 'pending_adviser'
];

if (
    !$loadError &&
    !$notFound &&
    isset($reviewStatuses[$role]) &&
    isset($transaction['status']) &&
    $transaction['status'] === $reviewStatuses[$role] &&
    $csrfToken !== ''
) {
    $canReview = true;
}

// ==========================================
// TRANSACTION TYPE AND STATUS STYLING
// ==========================================

$typeClass = (
    $transaction['transaction_type'] ?? ''
) === 'income' ? 'income' : 'expense';

$status = $transaction['status'] ?? '';

$statusClass = match ($status) {
    'approved' => 'approved',
    'rejected' => 'rejected',
    default => 'pending'
};

?>

<!DOCTYPE html>
<html lang="en">

<head>

    <meta charset="UTF-8">

    <meta name="viewport" content="width=device-width, initial-scale=1.0">

    <title>Transaction Details | OrgFinance</title>

    <link rel="stylesheet" href="../assets/css/style.css">

    <style>

        * {
            box-sizing: border-box;
        }

        body {
            margin: 0;
            background: #f4f6fb;
            color: #243247;
            font-family: Arial, Helvetica, sans-serif;
        }

        .page-container {
            width: 100%;
            max-width: 1150px;
            margin: 35px auto;
            padding: 0 20px;
        }

        /* PAGE HEADER */

        .page-header {
            display: flex;
            justify-content: space-between;
            align-items: center;
            gap: 15px;
            flex-wrap: wrap;
            margin-bottom: 25px;
        }

        .page-header h1 {
            margin: 0 0 7px;
            color: #183153;
            font-size: 27px;
        }

        .page-header p {
            margin: 0;
            color: #718096;
            font-size: 14px;
        }

        /* BUTTONS */

        .btn {
            display: inline-block;
            border: none;
            border-radius: 7px;
            padding: 11px 17px;
            font-size: 13px;
            font-weight: bold;
            text-decoration: none;
            cursor: pointer;
            transition: 0.2s;
        }

        .btn-back {
            background: #e5eaf2;
            color: #34445e;
        }

        .btn-back:hover {
            background: #d5dce8;
        }

        .btn-approve {
            background: #16834a;
            color: white;
        }

        .btn-approve:hover {
            background: #116b3b;
        }

        .btn-reject {
            background: #c83e4d;
            color: white;
        }

        .btn-reject:hover {
            background: #a92d3b;
        }

        /* CARDS */

        .card {
            background: white;
            border-radius: 12px;
            padding: 25px;
            margin-bottom: 22px;
            box-shadow: 0 3px 12px rgba(20, 40, 70, 0.06);
        }

        .card h2 {
            margin: 0 0 22px;
            color: #183153;
            font-size: 19px;
            border-bottom: 1px solid #edf0f5;
            padding-bottom: 14px;
        }

        /* DETAILS */

        .details-grid {
            display: grid;
            grid-template-columns: repeat(2, minmax(0, 1fr));
            gap: 22px;
        }

        .detail-item {
            min-width: 0;
        }

        .detail-label {
            display: block;
            color: #8792a4;
            font-size: 12px;
            font-weight: bold;
            text-transform: uppercase;
            letter-spacing: 0.5px;
            margin-bottom: 7px;
        }

        .detail-value {
            color: #26364d;
            font-size: 15px;
            font-weight: 600;
            overflow-wrap: anywhere;
        }

        .amount {
            color: #183153;
            font-size: 25px;
            font-weight: bold;
        }

        /* BADGES */

        .badge {
            display: inline-block;
            border-radius: 20px;
            padding: 6px 12px;
            font-size: 11px;
            font-weight: bold;
            text-transform: uppercase;
        }

        .income {
            background: #e1f5e9;
            color: #16834a;
        }

        .expense {
            background: #fde8e9;
            color: #c83e4d;
        }

        .pending {
            background: #fff3d6;
            color: #946200;
        }

        .approved {
            background: #e1f5e9;
            color: #16834a;
        }

        .rejected {
            background: #fde8e9;
            color: #c83e4d;
        }

        .description {
            white-space: pre-wrap;
            line-height: 1.7;
            font-weight: normal;
        }

        /* REJECTION REASON */

        .rejection-box {
            background: #fff1f1;
            border-left: 4px solid #c83e4d;
            border-radius: 6px;
            padding: 15px;
            color: #8d2935;
            line-height: 1.6;
            overflow-wrap: anywhere;
            white-space: pre-wrap;
        }

        /* APPROVAL HISTORY */

        .history-item {
            position: relative;
            padding: 0 0 25px 28px;
            border-left: 2px solid #e5eaf2;
            margin-left: 7px;
        }

        .history-item:last-child {
            border-left-color: transparent;
            padding-bottom: 0;
        }

        .history-dot {
            position: absolute;
            left: -7px;
            top: 0;
            width: 12px;
            height: 12px;
            border-radius: 50%;
            background: #b7c3d5;
        }

        .history-dot.approved {
            background: #16834a;
        }

        .history-dot.rejected {
            background: #c83e4d;
        }

        .history-title {
            color: #26364d;
            font-size: 14px;
            font-weight: bold;
            margin-bottom: 7px;
        }

        .history-meta {
            color: #8792a4;
            font-size: 12px;
            line-height: 1.6;
        }

        .history-remarks {
            margin-top: 10px;
            padding: 12px;
            border-radius: 7px;
            background: #f5f7fa;
            color: #4c5b70;
            font-size: 13px;
            line-height: 1.6;
            white-space: pre-wrap;
            overflow-wrap: anywhere;
        }

        .empty-history {
            padding: 18px;
            background: #f5f7fa;
            color: #718096;
            border-radius: 8px;
            text-align: center;
            font-size: 14px;
        }

        /* REVIEW ACTIONS */

        .action-card {
            display: flex;
            justify-content: space-between;
            align-items: flex-start;
            flex-wrap: wrap;
            gap: 20px;
        }

        .action-card p {
            color: #718096;
            font-size: 13px;
            margin: 5px 0 0;
        }

        .action-buttons {
            display: flex;
            align-items: flex-start;
            gap: 12px;
            flex-wrap: wrap;
            width: 100%;
        }

        .action-form {
            flex: 1;
            min-width: 220px;
        }

        .action-form textarea {
            display: block;
            width: 100%;
            min-height: 90px;
            margin-bottom: 10px;
            padding: 10px;
            border: 1px solid #dce2eb;
            border-radius: 7px;
            font-family: inherit;
            font-size: 13px;
            resize: vertical;
        }

        .action-form textarea:focus {
            outline: none;
            border-color: #3b82f6;
            box-shadow: 0 0 0 3px rgba(59, 130, 246, 0.12);
        }

        .action-form button {
            width: 100%;
        }

        .action-form label {
            display: block;
            margin-bottom: 7px;
            font-size: 12px;
            font-weight: bold;
            color: #34445e;
        }

        /* ERRORS */

        .error-box {
            padding: 18px;
            border-radius: 8px;
            background: #fde8e9;
            color: #a92d3b;
            margin-bottom: 20px;
        }

        /* RESPONSIVE */

        @media (max-width: 650px) {

            .page-container {
                margin: 20px auto;
                padding: 0 12px;
            }

            .details-grid {
                grid-template-columns: 1fr;
                gap: 18px;
            }

            .card {
                padding: 18px;
            }

            .page-header h1 {
                font-size: 23px;
            }

            .action-card {
                align-items: flex-start;
            }

            .action-buttons {
                flex-direction: column;
            }

            .action-form {
                width: 100%;
                min-width: 0;
            }

        }

    </style>

</head>

<body>

<div class="page-container">

    <!-- PAGE HEADER -->

    <div class="page-header">

        <div>
            <h1>Transaction Details</h1>

            <p>
                Review the transaction information and approval history.
            </p>
        </div>

        <a href="index.php" class="btn btn-back">
            Back to Approvals
        </a>

    </div>

    <?php if ($loadError): ?>

        <div class="error-box">
            Unable to load transaction details. Please try again later.
        </div>

    <?php else: ?>

        <!-- TRANSACTION INFORMATION -->

        <div class="card">

            <h2>
                Transaction #<?= approvalViewEscape($transaction['transaction_id']) ?>
            </h2>

            <div class="details-grid">

                <div class="detail-item">

                    <span class="detail-label">
                        Transaction Type
                    </span>

                    <span class="badge <?= approvalViewEscape($typeClass) ?>">
                        <?= approvalViewEscape(ucfirst($transaction['transaction_type'])) ?>
                    </span>

                </div>

                <div class="detail-item">

                    <span class="detail-label">
                        Transaction Status
                    </span>

                    <span class="badge <?= approvalViewEscape($statusClass) ?>">
                        <?= approvalViewEscape(approvalViewFormatStatus($status)) ?>
                    </span>

                </div>

                <div class="detail-item">

                    <span class="detail-label">
                        Amount
                    </span>

                    <div class="amount">
                        <?= approvalViewEscape(approvalViewFormatAmount($transaction['amount'])) ?>
                    </div>

                </div>

                <div class="detail-item">

                    <span class="detail-label">
                        Transaction Date
                    </span>

                    <div class="detail-value">
                        <?= approvalViewEscape(
                            approvalViewFormatDate($transaction['transaction_date'])
                        ) ?>
                    </div>

                </div>

                <div class="detail-item">

                    <span class="detail-label">
                        Category
                    </span>

                    <div class="detail-value">
                        <?= approvalViewEscape(
                            $transaction['category_name'] ?: 'Category unavailable'
                        ) ?>
                    </div>

                </div>

                <div class="detail-item">

                    <span class="detail-label">
                        Category Type
                    </span>

                    <div class="detail-value">
                        <?= approvalViewEscape(
                            $transaction['category_type']
                                ? ucfirst($transaction['category_type'])
                                : 'Not available'
                        ) ?>
                    </div>

                </div>

                <div class="detail-item">

                    <span class="detail-label">
                        Budget
                    </span>

                    <div class="detail-value">
                        <?= approvalViewEscape(
                            $transaction['budget_name'] ?: 'No budget assigned'
                        ) ?>
                    </div>

                </div>

                <div class="detail-item">

                    <span class="detail-label">
                        Recorded By
                    </span>

                    <div class="detail-value">
                        <?= approvalViewEscape(
                            $transaction['full_name'] ?: 'Unknown user'
                        ) ?>
                    </div>

                    <small>
                        <?= approvalViewEscape(
                            $transaction['user_code'] ?: 'No user code'
                        ) ?>
                    </small>

                </div>

                <div class="detail-item">

                    <span class="detail-label">
                        Date Recorded
                    </span>

                    <div class="detail-value">
                        <?= approvalViewEscape(
                            approvalViewFormatDate(
                                $transaction['created_at'],
                                'F d, Y h:i A'
                            )
                        ) ?>
                    </div>

                </div>

                <div class="detail-item">

                    <span class="detail-label">
                        Last Updated
                    </span>

                    <div class="detail-value">
                        <?= approvalViewEscape(
                            approvalViewFormatDate(
                                $transaction['updated_at'],
                                'F d, Y h:i A'
                            )
                        ) ?>
                    </div>

                </div>

            </div>

            <div style="margin-top: 25px;">

                <span class="detail-label">
                    Description
                </span>

                <div class="detail-value description">
                    <?= approvalViewEscape($transaction['description']) ?>
                </div>

            </div>

        </div>

        <!-- REJECTION REASON -->

        <?php if (
            $status === 'rejected' &&
            !empty($transaction['rejection_reason'])
        ): ?>

            <div class="card">

                <h2>Rejection Reason</h2>

                <div class="rejection-box">
                    <?= approvalViewEscape($transaction['rejection_reason']) ?>
                </div>

            </div>

        <?php endif; ?>

        <!-- APPROVAL HISTORY -->

        <div class="card">

            <h2>Approval History</h2>

            <?php if (empty($approvals)): ?>

                <div class="empty-history">
                    No approval records have been created for this transaction yet.
                </div>

            <?php else: ?>

                <?php foreach ($approvals as $approval): ?>

                    <?php

                    $decisionClass = match ($approval['decision']) {
                        'approved' => 'approved',
                        'rejected' => 'rejected',
                        default => ''
                    };

                    ?>

                    <div class="history-item">

                        <div class="history-dot <?= approvalViewEscape($decisionClass) ?>"></div>

                        <div class="history-title">

                            <?= approvalViewEscape(
                                ucfirst($approval['approval_level'])
                            ) ?>

                            -

                            <?= approvalViewEscape(
                                ucfirst($approval['decision'])
                            ) ?>

                        </div>

                        <div class="history-meta">

                            Reviewer:

                            <?= approvalViewEscape(
                                $approval['full_name'] ?: 'Unknown reviewer'
                            ) ?>

                            <?php if (!empty($approval['user_code'])): ?>

                                (<?= approvalViewEscape($approval['user_code']) ?>)

                            <?php endif; ?>

                            <br>

                            Reviewed:

                            <?= approvalViewEscape(
                                approvalViewFormatDate(
                                    $approval['reviewed_at'],
                                    'F d, Y h:i A'
                                )
                            ) ?>

                        </div>

                        <?php if (!empty($approval['remarks'])): ?>

                            <div class="history-remarks">
                                <?= approvalViewEscape($approval['remarks']) ?>
                            </div>

                        <?php endif; ?>

                    </div>

                <?php endforeach; ?>

            <?php endif; ?>

        </div>

        <!-- REVIEW ACTIONS -->

        <?php if ($canReview): ?>

            <div class="card action-card">

                <div>

                    <strong>Action Required</strong>

                    <p>
                        This transaction is awaiting your review.
                    </p>

                </div>

                <div class="action-buttons">

                    <!-- APPROVE FORM -->

                    <form
                        action="approve.php"
                        method="POST"
                        class="action-form"
                    >

                        <input
                            type="hidden"
                            name="csrf_token"
                            value="<?= approvalViewEscape($csrfToken) ?>"
                        >

                        <input
                            type="hidden"
                            name="transaction_id"
                            value="<?= approvalViewEscape($transaction['transaction_id']) ?>"
                        >

                        <label>
                            Approval
                        </label>

                        <button
                            type="submit"
                            class="btn btn-approve"
                            onclick="return confirm('Are you sure you want to approve this transaction?');"
                        >
                            ✓ Approve Transaction
                        </button>

                    </form>

                    <!-- REJECT FORM -->

                    <form
                        action="reject.php"
                        method="POST"
                        class="action-form"
                    >

                        <input
                            type="hidden"
                            name="csrf_token"
                            value="<?= approvalViewEscape($csrfToken) ?>"
                        >

                        <input
                            type="hidden"
                            name="transaction_id"
                            value="<?= approvalViewEscape($transaction['transaction_id']) ?>"
                        >

                        <label for="remarks">
                            Rejection Reason
                        </label>

                        <textarea
                            id="remarks"
                            name="remarks"
                            rows="3"
                            maxlength="5000"
                            required
                            placeholder="Explain why this transaction is being rejected..."
                        ></textarea>

                        <button
                            type="submit"
                            class="btn btn-reject"
                            onclick="return confirm('Are you sure you want to reject this transaction?');"
                        >
                            ✕ Reject Transaction
                        </button>

                    </form>

                </div>

            </div>

        <?php endif; ?>

    <?php endif; ?>

</div>

</body>
</html>
