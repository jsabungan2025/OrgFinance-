
<?php

require_once __DIR__ . '/../includes/session.php';
require_once __DIR__ . '/../config/database.php';
require_once __DIR__ . '/../includes/auth.php';
requireActiveAccount($conn);

// ==========================================
// AUTHENTICATION AND ROLE PERMISSIONS
// ==========================================

if (!isset($_SESSION['user_id'], $_SESSION['role'])) {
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
    'treasurer',
    'president',
    'auditor',
    'adviser',
    'member'
];

if ($userId === false || !in_array($role, $allowedRoles, true)) {
    header('Location: ../dashboard.php');
    exit;
}

// ==========================================
// HELPER FUNCTIONS
// ==========================================

function escapeHtml($value): string
{
    return htmlspecialchars(
        (string) $value,
        ENT_QUOTES | ENT_SUBSTITUTE,
        'UTF-8'
    );
}

function formatDateValue($value, string $format): string
{
    if (empty($value)) {
        return 'Not available';
    }

    $timestamp = strtotime((string) $value);

    if ($timestamp === false) {
        return 'Not available';
    }

    return date($format, $timestamp);
}

// ==========================================
// VALIDATE TRANSACTION ID
// ==========================================

$transactionIdRaw = $_GET['id'] ?? '';

if (!is_string($transactionIdRaw)) {
    http_response_code(400);
    exit('Invalid transaction ID.');
}

$transactionId = filter_var(
    $transactionIdRaw,
    FILTER_VALIDATE_INT,
    ['options' => ['min_range' => 1]]
);

if ($transactionId === false) {
    http_response_code(400);
    exit('Invalid transaction ID.');
}

// ==========================================
// LOAD TRANSACTION DETAILS
// ==========================================

try {

    $stmt = $conn->prepare(
        "SELECT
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
            b.budget_name,
            u.full_name
         FROM transactions t
         LEFT JOIN categories c
            ON t.category_id = c.category_id
         LEFT JOIN users u
            ON t.user_id = u.user_id
         LEFT JOIN budgets b
            ON t.budget_id = b.budget_id
         WHERE t.transaction_id = ?
         LIMIT 1"
    );

    $stmt->bind_param('i', $transactionId);
    $stmt->execute();

    $result = $stmt->get_result();
    $transaction = $result->fetch_assoc();

    $stmt->close();

} catch (mysqli_sql_exception $e) {

    error_log(
        '[OrgFinance Transaction View Error] ' . $e->getMessage()
    );

    http_response_code(500);
    exit('Unable to load transaction details. Please try again later.');
}

// ==========================================
// CHECK TRANSACTION EXISTENCE
// ==========================================

if (!$transaction) {

    http_response_code(404);

    ?>
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <title>Transaction Not Found | OrgFinance</title>

        <style>
            body {
                font-family: Arial, sans-serif;
                background: #f4f6fa;
                display: flex;
                justify-content: center;
                align-items: center;
                min-height: 100vh;
                margin: 0;
                color: #253449;
            }

            .message {
                background: #fff;
                padding: 35px;
                border-radius: 12px;
                text-align: center;
                max-width: 420px;
                box-shadow: 0 5px 20px rgba(20,45,75,.07);
            }

            a {
                display: inline-block;
                margin-top: 15px;
                padding: 11px 18px;
                background: #173b68;
                color: white;
                text-decoration: none;
                border-radius: 6px;
            }
        </style>
    </head>

    <body>
        <div class="message">
            <h2>Transaction Not Found</h2>
            <p>The transaction you requested does not exist.</p>
            <a href="index.php">Back to Transactions</a>
        </div>
    </body>
    </html>
    <?php

    exit;
}

// ==========================================
// PREPARE DISPLAY VALUES
// ==========================================

$status = strtolower(
    trim((string) $transaction['status'])
);

$statusClass = 'status-default';

if (strpos($status, 'pending') !== false) {
    $statusClass = 'status-pending';
} elseif ($status === 'approved') {
    $statusClass = 'status-approved';
} elseif ($status === 'rejected') {
    $statusClass = 'status-rejected';
}

$transactionType = strtolower(
    trim((string) $transaction['transaction_type'])
);

$typeClass = $transactionType === 'income'
    ? 'type-income'
    : 'type-expense';

$typeLabel = ucfirst($transactionType);

$statusLabel = ucwords(
    str_replace('_', ' ', $status)
);

$formattedDate = formatDateValue(
    $transaction['transaction_date'],
    'F d, Y'
);

$createdAt = formatDateValue(
    $transaction['created_at'],
    'F d, Y h:i A'
);

$updatedAt = formatDateValue(
    $transaction['updated_at'],
    'F d, Y h:i A'
);

// ==========================================
// EDITING PERMISSION
// ==========================================

// Only the Treasurer can edit a transaction
// while it is pending President approval.

$canEdit = (
    $role === 'treasurer' &&
    $status === 'pending_president'
);

$roleLabel = ucfirst($role);

?>

<!DOCTYPE html>
<html lang="en">

<head>

    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">

    <title>Transaction Details | OrgFinance</title>

    <link rel="stylesheet" href="../assets/css/style.css">

    <style>

        .transaction-page {
            width: 100%;
            max-width: 1100px;
            margin: 0 auto;
        }

        .page-heading {
            display: flex;
            justify-content: space-between;
            align-items: center;
            flex-wrap: wrap;
            gap: 15px;
            margin-bottom: 25px;
        }

        .page-heading h2 {
            margin: 0 0 6px;
            font-size: 25px;
            font-weight: 700;
            color: #1e293b;
        }

        .page-heading p {
            margin: 0;
            color: #718096;
            font-size: 14px;
        }

        .breadcrumb {
            font-size: 13px;
            color: #718096;
            margin-bottom: 8px;
        }

        .breadcrumb a {
            color: #2563eb;
            text-decoration: none;
        }

        .breadcrumb a:hover {
            text-decoration: underline;
        }

        .header-actions {
            display: flex;
            align-items: center;
            gap: 10px;
            flex-wrap: wrap;
        }

        .action-btn {
            display: inline-flex;
            justify-content: center;
            align-items: center;
            gap: 7px;
            padding: 11px 17px;
            border-radius: 8px;
            text-decoration: none;
            font-size: 13px;
            font-weight: 600;
            border: 1px solid transparent;
            transition: .2s;
        }

        .back-btn {
            background: #fff;
            border-color: #e2e8f0;
            color: #334155;
        }

        .back-btn:hover {
            background: #f8fafc;
        }

        .edit-btn {
            background: #2563eb;
            color: #fff;
        }

        .edit-btn:hover {
            background: #1d4ed8;
        }

        .transaction-card {
            background: #fff;
            border: 1px solid #e5eaf1;
            border-radius: 12px;
            padding: 25px;
            margin-bottom: 22px;
            box-shadow: 0 2px 8px rgba(15,23,42,.035);
        }

        .card-heading {
            display: flex;
            justify-content: space-between;
            align-items: center;
            flex-wrap: wrap;
            gap: 12px;
            margin-bottom: 23px;
            padding-bottom: 17px;
            border-bottom: 1px solid #e2e8f0;
        }

        .card-heading h3 {
            margin: 0;
            color: #1e293b;
            font-size: 18px;
        }

        .transaction-number {
            color: #2563eb;
            font-size: 13px;
            font-weight: 700;
        }

        .detail-grid {
            display: grid;
            grid-template-columns: repeat(2, minmax(0, 1fr));
            gap: 24px;
        }

        .detail-item {
            min-width: 0;
        }

        .detail-item.full-width {
            grid-column: 1 / -1;
        }

        .detail-label {
            display: block;
            margin-bottom: 8px;
            color: #94a3b8;
            font-size: 11px;
            font-weight: 700;
            text-transform: uppercase;
            letter-spacing: .6px;
        }

        .detail-value {
            color: #1e293b;
            font-size: 14px;
            font-weight: 600;
            line-height: 1.6;
            overflow-wrap: anywhere;
        }

        .description-box {
            padding: 16px;
            background: #f8fafc;
            border: 1px solid #e2e8f0;
            border-radius: 8px;
            color: #475569;
            font-size: 14px;
            line-height: 1.7;
            white-space: pre-wrap;
            overflow-wrap: anywhere;
        }

        .amount-value {
            font-size: 25px;
            font-weight: 800;
            color: #1e293b;
        }

        .type-badge,
        .status-badge {
            display: inline-block;
            padding: 6px 12px;
            border-radius: 20px;
            font-size: 11px;
            font-weight: 700;
        }

        .type-income {
            background: #dcfce7;
            color: #15803d;
        }

        .type-expense {
            background: #fee2e2;
            color: #b91c1c;
        }

        .status-pending {
            background: #fef3c7;
            color: #92400e;
        }

        .status-approved {
            background: #dcfce7;
            color: #166534;
        }

        .status-rejected {
            background: #fee2e2;
            color: #991b1b;
        }

        .status-default {
            background: #e2e8f0;
            color: #475569;
        }

        .approval-notice {
            padding: 17px 19px;
            border-radius: 9px;
            margin-bottom: 22px;
            font-size: 13px;
            line-height: 1.6;
        }

        .approval-notice strong {
            display: block;
            margin-bottom: 5px;
        }

        .notice-pending {
            background: #fffbeb;
            border: 1px solid #fde68a;
            color: #92400e;
        }

        .notice-approved {
            background: #ecfdf5;
            border: 1px solid #a7f3d0;
            color: #047857;
        }

        .notice-rejected {
            background: #fef2f2;
            border: 1px solid #fecaca;
            color: #b91c1c;
        }

        .notice-default {
            background: #f1f5f9;
            border: 1px solid #e2e8f0;
            color: #475569;
        }

        .rejection-box {
            padding: 16px;
            background: #fff7f7;
            border: 1px solid #fecaca;
            border-radius: 8px;
            color: #991b1b;
            font-size: 14px;
            line-height: 1.7;
            white-space: pre-wrap;
            overflow-wrap: anywhere;
        }

        .metadata {
            display: grid;
            grid-template-columns: repeat(2, minmax(0, 1fr));
            gap: 15px;
        }

        .metadata-item {
            padding: 14px;
            background: #f8fafc;
            border: 1px solid #e2e8f0;
            border-radius: 8px;
        }

        .metadata-item span {
            display: block;
            color: #94a3b8;
            font-size: 11px;
            font-weight: 700;
            text-transform: uppercase;
            margin-bottom: 7px;
        }

        .metadata-item strong {
            color: #475569;
            font-size: 13px;
        }

        @media (max-width: 768px) {

            .detail-grid,
            .metadata {
                grid-template-columns: 1fr;
            }

            .detail-item.full-width {
                grid-column: auto;
            }

            .transaction-card {
                padding: 18px;
            }

            .page-heading {
                align-items: flex-start;
            }

            .header-actions {
                width: 100%;
            }

            .action-btn {
                flex: 1;
            }

            .amount-value {
                font-size: 22px;
            }
        }

    </style>

</head>

<body>

<div class="main-content">

    <section class="content transaction-page">

        <!-- PAGE HEADER -->

        <div class="page-heading">

            <div>

                <div class="breadcrumb">
                    <a href="../dashboard.php">Dashboard</a>
                    /
                    <a href="index.php">Transactions</a>
                    /
                    Transaction Details
                </div>

                <h2>Transaction Details</h2>

                <p>
                    Review the complete information and approval status
                    of this transaction.
                </p>

            </div>

            <div class="header-actions">

                <a href="index.php" class="action-btn back-btn">
                    ← Back to Transactions
                </a>

                <?php if ($canEdit): ?>

                    <a
                        href="edit.php?id=<?php echo (int) $transaction['transaction_id']; ?>"
                        class="action-btn edit-btn"
                    >
                        ✎ Edit Transaction
                    </a>

                <?php endif; ?>

            </div>

        </div>

        <!-- APPROVAL STATUS NOTICE -->

        <?php if ($status === 'pending_president'): ?>

            <div class="approval-notice notice-pending">

                <strong>Pending President Approval</strong>

                This transaction is awaiting President approval.

                <?php if ($role === 'treasurer'): ?>
                    The Treasurer can still edit its information at this stage.
                <?php else: ?>
                    You can view this transaction, but editing is restricted to the Treasurer.
                <?php endif; ?>

            </div>

        <?php elseif (strpos($status, 'pending') === 0): ?>

            <div class="approval-notice notice-pending">

                <strong>Approval in Progress</strong>

                This transaction is currently undergoing the approval process.
                Editing is restricted at this stage.

            </div>

        <?php elseif ($status === 'approved'): ?>

            <div class="approval-notice notice-approved">

                <strong>Transaction Approved</strong>

                This transaction has received approval.

            </div>

        <?php elseif ($status === 'rejected'): ?>

            <div class="approval-notice notice-rejected">

                <strong>Transaction Rejected</strong>

                This transaction was rejected during the approval process.

            </div>

        <?php else: ?>

            <div class="approval-notice notice-default">

                <strong>Transaction Status</strong>

                Current status: <?php echo escapeHtml($statusLabel); ?>

            </div>

        <?php endif; ?>

        <!-- TRANSACTION INFORMATION -->

        <div class="transaction-card">

            <div class="card-heading">

                <h3>Transaction Information</h3>

                <span class="transaction-number">
                    #<?php echo (int) $transaction['transaction_id']; ?>
                </span>

            </div>

            <div class="detail-grid">

                <div class="detail-item">

                    <span class="detail-label">Transaction Type</span>

                    <div class="detail-value">
                        <span class="type-badge <?php echo escapeHtml($typeClass); ?>">
                            <?php echo escapeHtml($typeLabel); ?>
                        </span>
                    </div>

                </div>

                <div class="detail-item">

                    <span class="detail-label">Approval Status</span>

                    <div class="detail-value">
                        <span class="status-badge <?php echo escapeHtml($statusClass); ?>">
                            <?php echo escapeHtml($statusLabel); ?>
                        </span>
                    </div>

                </div>

                <div class="detail-item">

                    <span class="detail-label">Transaction Amount</span>

                    <div class="detail-value amount-value">
                        ₱<?php echo number_format((float) $transaction['amount'], 2); ?>
                    </div>

                </div>

                <div class="detail-item">

                    <span class="detail-label">Transaction Date</span>

                    <div class="detail-value">
                        <?php echo escapeHtml($formattedDate); ?>
                    </div>

                </div>

                <div class="detail-item">

                    <span class="detail-label">Category</span>

                    <div class="detail-value">
                        <?php
                        echo $transaction['category_name'] !== null
                            ? escapeHtml($transaction['category_name'])
                            : 'Category unavailable';
                        ?>
                    </div>

                </div>

                <div class="detail-item">

                    <span class="detail-label">Related Budget</span>

                    <div class="detail-value">
                        <?php
                        echo $transaction['budget_name'] !== null
                            ? escapeHtml($transaction['budget_name'])
                            : 'No budget assigned';
                        ?>
                    </div>

                </div>

                <div class="detail-item">

                    <span class="detail-label">Recorded By</span>

                    <div class="detail-value">
                        <?php
                        echo $transaction['full_name'] !== null
                            ? escapeHtml($transaction['full_name'])
                            : 'User unavailable';
                        ?>
                    </div>

                </div>

                <div class="detail-item">

                    <span class="detail-label">User ID</span>

                    <div class="detail-value">
                        #<?php echo (int) $transaction['user_id']; ?>
                    </div>

                </div>

                <div class="detail-item full-width">

                    <span class="detail-label">Transaction Description</span>

                    <div class="description-box"><?php
                        echo escapeHtml($transaction['description']);
                    ?></div>

                </div>

            </div>

        </div>

        <!-- REJECTION REASON -->

        <?php if (
            $transaction['rejection_reason'] !== null &&
            trim((string) $transaction['rejection_reason']) !== ''
        ): ?>

            <div class="transaction-card">

                <div class="card-heading">
                    <h3>Rejection Information</h3>
                </div>

                <span class="detail-label">Rejection Reason</span>

                <div class="rejection-box"><?php
                    echo escapeHtml($transaction['rejection_reason']);
                ?></div>

            </div>

        <?php endif; ?>

        <!-- RECORD HISTORY -->

        <div class="transaction-card">

            <div class="card-heading">
                <h3>Record Information</h3>
            </div>

            <div class="metadata">

                <div class="metadata-item">

                    <span>Transaction ID</span>

                    <strong>
                        #<?php echo (int) $transaction['transaction_id']; ?>
                    </strong>

                </div>

                <div class="metadata-item">

                    <span>Created At</span>

                    <strong>
                        <?php echo escapeHtml($createdAt); ?>
                    </strong>

                </div>

                <div class="metadata-item">

                    <span>Last Updated</span>

                    <strong>
                        <?php echo escapeHtml($updatedAt); ?>
                    </strong>

                </div>

                <div class="metadata-item">

                    <span>Your Role</span>

                    <strong>
                        <?php echo escapeHtml($roleLabel); ?>
                    </strong>

                </div>

                <div class="metadata-item">

                    <span>Editing Permission</span>

                    <strong>
                        <?php echo $canEdit
                            ? 'Editing Allowed'
                            : 'Editing Restricted'; ?>
                    </strong>

                </div>

            </div>

        </div>

    </section>

</div>

</body>
</html>
