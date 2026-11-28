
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

$approvalRoles = [
    'president' => [
        'status' => 'pending_president',
        'next' => 'pending_auditor',
        'description' => 'You are responsible for the initial review of transactions. Approved transactions will be forwarded to the Auditor.'
    ],
    'auditor' => [
        'status' => 'pending_auditor',
        'next' => 'pending_adviser',
        'description' => 'You are responsible for auditing transactions approved by the President. Approved transactions will be forwarded to the Adviser.'
    ],
    'adviser' => [
        'status' => 'pending_adviser',
        'next' => 'approved',
        'description' => 'You are responsible for the final review of transactions. Approved transactions will receive their final approved status.'
    ]
];

if (
    $userId === false ||
    !isset($approvalRoles[$role])
) {
    header('Location: ../dashboard.php');
    exit;
}

$currentStatus = $approvalRoles[$role]['status'];
$roleDescription = $approvalRoles[$role]['description'];

// ==========================================
// CSRF TOKEN
// ==========================================

$csrfToken = $_SESSION['csrf_token'] ?? '';

if (!is_string($csrfToken)) {
    $csrfToken = '';
}

$csrfReady = ($csrfToken !== '');

// ==========================================
// NOTIFICATIONS
// ==========================================

$message = '';
$error = '';

$result = $_GET['result'] ?? '';

if (!is_string($result)) {
    $result = '';
}

$successMessages = [
    'approved' => 'Transaction approved successfully.',
    'rejected' => 'Transaction rejected successfully.'
];

$errorMessages = [
    'invalid' => 'Invalid request. Please try again.',
    'failed' => 'Unable to process the transaction. Please try again.',
    'stale' => 'This transaction is no longer awaiting your review.'
];

if (isset($successMessages[$result])) {
    $message = $successMessages[$result];
}

if (isset($errorMessages[$result])) {
    $error = $errorMessages[$result];
}

if (!$csrfReady) {
    $error = 'Your security token is unavailable. Please refresh the page or log in again.';
}

// ==========================================
// HELPER FUNCTIONS
// ==========================================

function approvalEscape($value): string
{
    return htmlspecialchars(
        (string) ($value ?? ''),
        ENT_QUOTES,
        'UTF-8'
    );
}

function approvalFormatDate($date): string
{
    if (!is_string($date) || trim($date) === '') {
        return 'Not available';
    }

    $timestamp = strtotime($date);

    if ($timestamp === false) {
        return 'Not available';
    }

    return date('M d, Y', $timestamp);
}

// ==========================================
// LOAD PENDING TRANSACTIONS
// ==========================================

$pendingTransactions = [];
$pendingCount = 0;

try {

    $stmt = $conn->prepare(
        'SELECT
            t.transaction_id,
            t.transaction_type,
            t.amount,
            t.description,
            t.transaction_date,
            t.status,
            c.category_name,
            u.full_name

         FROM transactions t

         LEFT JOIN categories c
            ON t.category_id = c.category_id

         LEFT JOIN users u
            ON t.user_id = u.user_id

         WHERE t.status = ?

         ORDER BY
            t.transaction_date ASC,
            t.transaction_id ASC'
    );

    $stmt->bind_param('s', $currentStatus);
    $stmt->execute();

    $queryResult = $stmt->get_result();

    while ($row = $queryResult->fetch_assoc()) {
        $pendingTransactions[] = $row;
    }

    $pendingCount = count($pendingTransactions);

    $stmt->close();

} catch (Throwable $e) {

    error_log(
        '[OrgFinance Approval List Error] ' . $e->getMessage()
    );

    $error = 'Unable to load pending transactions. Please try again later.';

}

// ==========================================
// CLOSE DATABASE CONNECTION
// ==========================================

$conn->close();

?>

<!DOCTYPE html>
<html lang="en">

<head>

    <meta charset="UTF-8">

    <meta name="viewport" content="width=device-width, initial-scale=1.0">

    <title>Transaction Approvals | OrgFinance</title>

    <link rel="stylesheet" href="../assets/css/style.css">

    <style>

        .approval-page {
            width: 100%;
            max-width: 1500px;
            margin: 0 auto;
        }

        /* PAGE HEADER */

        .page-heading {
            display: flex;
            justify-content: space-between;
            align-items: center;
            flex-wrap: wrap;
            gap: 15px;
            margin-bottom: 25px;
        }

        .breadcrumb {
            margin-bottom: 8px;
            font-size: 13px;
            color: #718096;
        }

        .breadcrumb a {
            color: #2563eb;
            text-decoration: none;
        }

        .page-heading h2 {
            margin: 0 0 6px;
            color: #1e293b;
            font-size: 25px;
            font-weight: 700;
        }

        .page-heading p {
            margin: 0;
            color: #64748b;
            font-size: 14px;
        }

        .back-link {
            display: inline-flex;
            align-items: center;
            gap: 7px;
            padding: 10px 16px;
            border: 1px solid #e2e8f0;
            border-radius: 8px;
            background: #fff;
            color: #334155;
            text-decoration: none;
            font-size: 13px;
            font-weight: 600;
        }

        .back-link:hover {
            background: #f8fafc;
        }

        /* NOTIFICATIONS */

        .notification {
            padding: 14px 18px;
            margin-bottom: 20px;
            border-radius: 9px;
            font-size: 14px;
            font-weight: 500;
        }

        .notification.success {
            background: #ecfdf5;
            color: #047857;
            border: 1px solid #a7f3d0;
        }

        .notification.error {
            background: #fef2f2;
            color: #b91c1c;
            border: 1px solid #fecaca;
        }

        /* SUMMARY */

        .approval-summary {
            display: grid;
            grid-template-columns: 1fr 2fr;
            gap: 18px;
            margin-bottom: 25px;
        }

        .summary-card {
            display: flex;
            justify-content: space-between;
            align-items: center;
            gap: 15px;
            padding: 23px;
            border: 1px solid #e5eaf1;
            border-radius: 12px;
            background: #fff;
            box-shadow: 0 2px 8px rgba(15, 23, 42, .035);
        }

        .summary-card h3 {
            margin: 0 0 7px;
            color: #64748b;
            font-size: 13px;
            font-weight: 600;
        }

        .summary-card h2 {
            margin: 0;
            color: #1e293b;
            font-size: 29px;
        }

        .summary-icon {
            display: flex;
            align-items: center;
            justify-content: center;
            width: 45px;
            height: 45px;
            border-radius: 10px;
            background: #fef3c7;
            color: #b45309;
            font-size: 21px;
        }

        .role-card {
            padding: 23px;
            border: 1px solid #bfdbfe;
            border-radius: 12px;
            background: #eff6ff;
        }

        .role-card h3 {
            margin: 0 0 7px;
            color: #1e40af;
            font-size: 15px;
        }

        .role-card p {
            margin: 0;
            color: #475569;
            font-size: 13px;
            line-height: 1.6;
        }

        /* SECTION HEADING */

        .section-heading {
            display: flex;
            justify-content: space-between;
            align-items: center;
            flex-wrap: wrap;
            gap: 12px;
            margin-bottom: 20px;
        }

        .section-heading h3 {
            margin: 0 0 6px;
            color: #1e293b;
            font-size: 18px;
        }

        .section-heading p {
            margin: 0;
            color: #64748b;
            font-size: 13px;
        }

        .pending-badge {
            display: inline-block;
            padding: 6px 12px;
            border-radius: 20px;
            background: #fef3c7;
            color: #92400e;
            font-size: 11px;
            font-weight: 700;
        }

        /* TRANSACTION CARDS */

        .approval-card {
            padding: 23px;
            margin-bottom: 18px;
            border: 1px solid #e5eaf1;
            border-radius: 12px;
            background: #fff;
            box-shadow: 0 2px 8px rgba(15, 23, 42, .035);
        }

        .transaction-header {
            display: flex;
            justify-content: space-between;
            align-items: center;
            flex-wrap: wrap;
            gap: 12px;
            padding-bottom: 17px;
            margin-bottom: 18px;
            border-bottom: 1px solid #f1f5f9;
        }

        .transaction-header h4 {
            margin: 0;
            color: #1e293b;
            font-size: 16px;
        }

        .transaction-number {
            color: #2563eb;
            font-weight: 700;
        }

        .pending-label {
            padding: 6px 11px;
            border-radius: 20px;
            background: #fef3c7;
            color: #92400e;
            font-size: 11px;
            font-weight: 700;
        }

        .transaction-details {
            display: grid;
            grid-template-columns: repeat(3, minmax(0, 1fr));
            gap: 18px;
            margin-bottom: 20px;
        }

        .detail-item {
            min-width: 0;
        }

        .detail-label {
            display: block;
            margin-bottom: 6px;
            color: #94a3b8;
            font-size: 11px;
            font-weight: 700;
            text-transform: uppercase;
            letter-spacing: .4px;
        }

        .detail-value {
            color: #334155;
            font-size: 13px;
            font-weight: 600;
            overflow-wrap: anywhere;
        }

        .description-box {
            padding: 15px;
            margin-bottom: 20px;
            border-radius: 9px;
            background: #f8fafc;
        }

        .description-box .detail-label {
            margin-bottom: 7px;
        }

        .description-box p {
            margin: 0;
            color: #475569;
            font-size: 13px;
            line-height: 1.6;
            overflow-wrap: anywhere;
        }

        .type-badge {
            display: inline-block;
            padding: 5px 10px;
            border-radius: 20px;
            font-size: 11px;
            font-weight: 700;
        }

        .income-badge {
            background: #dcfce7;
            color: #15803d;
        }

        .expense-badge {
            background: #fee2e2;
            color: #b91c1c;
        }

        .amount-value {
            color: #1e293b;
            font-size: 17px;
            font-weight: 700;
        }

        /* APPROVAL FORM */

        .approval-form {
            padding-top: 18px;
            border-top: 1px solid #f1f5f9;
        }

        .approval-form label {
            display: block;
            margin-bottom: 8px;
            color: #334155;
            font-size: 13px;
            font-weight: 600;
        }

        .approval-form textarea {
            width: 100%;
            min-height: 85px;
            box-sizing: border-box;
            padding: 12px 14px;
            border: 1px solid #dbe2ea;
            border-radius: 8px;
            outline: none;
            resize: vertical;
            font-family: inherit;
            font-size: 13px;
            transition: border-color .2s, box-shadow .2s;
        }

        .approval-form textarea:focus {
            border-color: #3b82f6;
            box-shadow: 0 0 0 3px rgba(59, 130, 246, .12);
        }

        .form-hint {
            display: block;
            margin-top: 7px;
            color: #94a3b8;
            font-size: 11px;
        }

        .approval-actions {
            display: flex;
            justify-content: flex-end;
            align-items: center;
            flex-wrap: wrap;
            gap: 10px;
            margin-top: 17px;
        }

        .action-btn {
            display: inline-flex;
            justify-content: center;
            align-items: center;
            gap: 7px;
            padding: 11px 20px;
            border: none;
            border-radius: 8px;
            color: #fff;
            font-size: 13px;
            font-weight: 600;
            cursor: pointer;
            transition: background .2s;
        }

        .action-btn:disabled {
            opacity: .5;
            cursor: not-allowed;
        }

        .approve-btn {
            background: #16a34a;
        }

        .approve-btn:hover:not(:disabled) {
            background: #15803d;
        }

        .reject-btn {
            background: #dc2626;
        }

        .reject-btn:hover:not(:disabled) {
            background: #b91c1c;
        }

        .view-btn {
            display: inline-flex;
            justify-content: center;
            align-items: center;
            gap: 7px;
            padding: 11px 17px;
            border: 1px solid #bfdbfe;
            border-radius: 8px;
            background: #eff6ff;
            color: #1d4ed8;
            font-size: 13px;
            font-weight: 600;
            text-decoration: none;
            transition: background .2s;
        }

        .view-btn:hover {
            background: #dbeafe;
        }

        /* EMPTY STATE */

        .empty-state {
            padding: 65px 20px;
            border: 1px solid #e5eaf1;
            border-radius: 12px;
            background: #fff;
            text-align: center;
        }

        .empty-icon {
            display: flex;
            align-items: center;
            justify-content: center;
            width: 65px;
            height: 65px;
            margin: 0 auto 18px;
            border-radius: 50%;
            background: #dcfce7;
            color: #15803d;
            font-size: 29px;
        }

        .empty-state h3 {
            margin: 0 0 8px;
            color: #1e293b;
            font-size: 18px;
        }

        .empty-state p {
            margin: 0;
            color: #94a3b8;
            font-size: 13px;
        }

        /* RESPONSIVE */

        @media (max-width: 850px) {

            .approval-summary {
                grid-template-columns: 1fr;
            }

            .transaction-details {
                grid-template-columns: repeat(2, minmax(0, 1fr));
            }

        }

        @media (max-width: 600px) {

            .page-heading {
                align-items: flex-start;
            }

            .approval-card {
                padding: 17px;
            }

            .transaction-details {
                grid-template-columns: 1fr;
                gap: 15px;
            }

            .approval-actions {
                flex-direction: column;
                align-items: stretch;
            }

            .action-btn,
            .view-btn {
                width: 100%;
                box-sizing: border-box;
                text-align: center;
            }

        }

    </style>

</head>

<body>

<div class="main-content">

    <section class="content approval-page">

        <!-- PAGE HEADER -->

        <div class="page-heading">

            <div>

                <div class="breadcrumb">
                    <a href="../dashboard.php">Dashboard</a>
                    / Transaction Approvals
                </div>

                <h2>Transaction Approvals</h2>

                <p>
                    Review and manage financial transactions submitted for approval.
                </p>

            </div>

            <a href="../dashboard.php" class="back-link">
                ← Back to Dashboard
            </a>

        </div>

        <!-- NOTIFICATIONS -->

        <?php if ($message): ?>

            <div class="notification success">
                ✓ <?= approvalEscape($message) ?>
            </div>

        <?php endif; ?>

        <?php if ($error): ?>

            <div class="notification error">
                ⚠ <?= approvalEscape($error) ?>
            </div>

        <?php endif; ?>

        <!-- APPROVAL SUMMARY -->

        <section class="approval-summary">

            <div class="summary-card">

                <div>

                    <h3>Pending Transactions</h3>

                    <h2>
                        <?= number_format($pendingCount) ?>
                    </h2>

                </div>

                <div class="summary-icon">
                    ◷
                </div>

            </div>

            <div class="role-card">

                <h3>
                    <?= approvalEscape(ucfirst($role)) ?> Approval Level
                </h3>

                <p>
                    <?= approvalEscape($roleDescription) ?>
                </p>

            </div>

        </section>

        <!-- PENDING TRANSACTIONS -->

        <section>

            <div class="section-heading">

                <div>

                    <h3>Pending Transactions</h3>

                    <p>
                        Review each transaction carefully before making a decision.
                    </p>

                </div>

                <span class="pending-badge">
                    <?= number_format($pendingCount) ?> Awaiting Review
                </span>

            </div>

            <?php if ($pendingCount > 0): ?>

                <?php foreach ($pendingTransactions as $transaction): ?>

                    <?php

                        $transactionId = (int) $transaction['transaction_id'];

                        $transactionType = strtolower(
                            trim((string) $transaction['transaction_type'])
                        );

                        $typeClass = $transactionType === 'income'
                            ? 'income-badge'
                            : 'expense-badge';

                    ?>

                    <div class="approval-card">

                        <!-- TRANSACTION HEADER -->

                        <div class="transaction-header">

                            <h4>
                                Transaction
                                <span class="transaction-number">
                                    #<?= $transactionId ?>
                                </span>
                            </h4>

                            <span class="pending-label">
                                Pending Review
                            </span>

                        </div>

                        <!-- TRANSACTION DETAILS -->

                        <div class="transaction-details">

                            <div class="detail-item">

                                <span class="detail-label">
                                    Category
                                </span>

                                <span class="detail-value">
                                    <?= approvalEscape(
                                        $transaction['category_name'] ?: 'Category unavailable'
                                    ) ?>
                                </span>

                            </div>

                            <div class="detail-item">

                                <span class="detail-label">
                                    Transaction Type
                                </span>

                                <span class="type-badge <?= approvalEscape($typeClass) ?>">
                                    <?= approvalEscape(ucfirst($transactionType)) ?>
                                </span>

                            </div>

                            <div class="detail-item">

                                <span class="detail-label">
                                    Amount
                                </span>

                                <span class="amount-value">
                                    ₱<?= number_format((float) $transaction['amount'], 2) ?>
                                </span>

                            </div>

                            <div class="detail-item">

                                <span class="detail-label">
                                    Transaction Date
                                </span>

                                <span class="detail-value">
                                    <?= approvalEscape(
                                        approvalFormatDate($transaction['transaction_date'])
                                    ) ?>
                                </span>

                            </div>

                            <div class="detail-item">

                                <span class="detail-label">
                                    Submitted By
                                </span>

                                <span class="detail-value">
                                    <?= approvalEscape(
                                        $transaction['full_name'] ?: 'Unknown user'
                                    ) ?>
                                </span>

                            </div>

                        </div>

                        <!-- DESCRIPTION -->

                        <div class="description-box">

                            <span class="detail-label">
                                Transaction Description
                            </span>

                            <p>
                                <?= nl2br(approvalEscape($transaction['description'])) ?>
                            </p>

                        </div>

                        <!-- APPROVAL FORM -->

                        <form
                            method="POST"
                            action="index.php"
                            class="approval-form"
                        >

                            <input
                                type="hidden"
                                name="csrf_token"
                                value="<?= approvalEscape($csrfToken) ?>"
                            >

                            <input
                                type="hidden"
                                name="transaction_id"
                                value="<?= $transactionId ?>"
                            >

                            <label for="remarks-<?= $transactionId ?>">
                                Review Remarks
                            </label>

                            <textarea
                                id="remarks-<?= $transactionId ?>"
                                name="remarks"
                                maxlength="5000"
                                placeholder="Enter comments or reason for rejection..."
                            ></textarea>

                            <span class="form-hint">
                                Remarks are optional when approving but required when rejecting.
                            </span>

                            <div class="approval-actions">

                                <!-- VIEW DETAILS -->

                                <a
                                    href="view.php?id=<?= $transactionId ?>"
                                    class="view-btn"
                                >
                                    View Details
                                </a>

                                <!-- REJECT -->

                                <button
                                    type="submit"
                                    formaction="reject.php"
                                    class="action-btn reject-btn"
                                    <?= !$csrfReady ? 'disabled' : '' ?>
                                    onclick="return confirm('Are you sure you want to reject this transaction?');"
                                >
                                    ✕ Reject Transaction
                                </button>

                                <!-- APPROVE -->

                                <button
                                    type="submit"
                                    formaction="approve.php"
                                    class="action-btn approve-btn"
                                    <?= !$csrfReady ? 'disabled' : '' ?>
                                    onclick="return confirm('Are you sure you want to approve this transaction?');"
                                >
                                    ✓ Approve Transaction
                                </button>

                            </div>

                        </form>

                    </div>

                <?php endforeach; ?>

            <?php else: ?>

                <div class="empty-state">

                    <div class="empty-icon">
                        ✓
                    </div>

                    <h3>All Caught Up!</h3>

                    <p>
                        There are currently no transactions awaiting your approval.
                    </p>

                </div>

            <?php endif; ?>

        </section>

        <!-- FOOTER -->

        <div style="
            display:flex;
            justify-content:space-between;
            align-items:center;
            flex-wrap:wrap;
            gap:10px;
            padding:20px 0;
            color:#94a3b8;
            font-size:12px;
        ">

            <span>
                OrgFinance Transaction Approval System
            </span>

            <a
                href="../dashboard.php"
                style="color:#2563eb;text-decoration:none;font-weight:600;"
            >
                Return to Dashboard →
            </a>

        </div>

    </section>

</div>

</body>
</html>
