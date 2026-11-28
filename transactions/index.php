
<?php

require_once __DIR__ . '/../includes/session.php';
require_once __DIR__ . '/../config/database.php';
require_once __DIR__ . '/../includes/auth.php';
requireActiveAccount($conn);

// ==========================================
// AUTHENTICATION AND ROLE PERMISSIONS
// ==========================================

$allowedRoles = [
    'treasurer',
    'president',
    'auditor',
    'adviser',
    'member'
];

if (
    !isset($_SESSION['user_id']) ||
    !isset($_SESSION['role'])
) {
    header('Location: ../auth/login.php');
    exit;
}

$userId = (int) $_SESSION['user_id'];
$role = strtolower(trim((string) $_SESSION['role']));

if ($userId <= 0 || !in_array($role, $allowedRoles, true)) {
    header('Location: ../dashboard.php');
    exit;
}

// Only the Treasurer can add or edit transactions.
$isTreasurer = ($role === 'treasurer');

// ==========================================
// HELPER FUNCTION
// ==========================================

function escapeHtml($value): string
{
    return htmlspecialchars(
        (string) $value,
        ENT_QUOTES | ENT_SUBSTITUTE,
        'UTF-8'
    );
}

// ==========================================
// LOAD TRANSACTIONS
// ==========================================

try {

    $transactions = $conn->query(
        "SELECT
            t.transaction_id,
            t.transaction_type,
            t.amount,
            t.description,
            t.transaction_date,
            t.status,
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
         ORDER BY t.transaction_id DESC"
    );

} catch (mysqli_sql_exception $e) {

    error_log('[OrgFinance Transaction List Error] ' . $e->getMessage());

    http_response_code(500);
    exit('Unable to load transactions. Please try again later.');
}

$totalRecords = $transactions->num_rows;

?>

<!DOCTYPE html>
<html lang="en">

<head>

    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">

    <title>Transaction Management | OrgFinance</title>

    <link rel="stylesheet" href="../assets/css/style.css">

    <style>

        .transaction-page {
            width: 100%;
            max-width: 1500px;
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
            transition: .2s;
            white-space: nowrap;
        }

        .back-btn {
            background: #fff;
            border: 1px solid #e2e8f0;
            color: #334155;
        }

        .back-btn:hover {
            background: #f8fafc;
        }

        .add-btn {
            background: #2563eb;
            color: #fff;
            border: 1px solid #2563eb;
        }

        .add-btn:hover {
            background: #1d4ed8;
        }

        .transaction-card {
            background: #fff;
            border: 1px solid #e5eaf1;
            border-radius: 12px;
            padding: 25px;
            margin-bottom: 25px;
            box-shadow: 0 2px 8px rgba(15, 23, 42, .035);
        }

        .table-heading {
            display: flex;
            justify-content: space-between;
            align-items: center;
            flex-wrap: wrap;
            gap: 12px;
            margin-bottom: 20px;
        }

        .card-heading h3 {
            margin: 0 0 6px;
            font-size: 18px;
            color: #1e293b;
        }

        .card-heading p {
            margin: 0;
            font-size: 13px;
            color: #64748b;
        }

        .record-count {
            padding: 6px 12px;
            background: #eff6ff;
            color: #2563eb;
            border-radius: 20px;
            font-size: 12px;
            font-weight: 600;
        }

        .table-wrapper {
            width: 100%;
            overflow-x: auto;
        }

        .transaction-table {
            width: 100%;
            min-width: 1150px;
            border-collapse: collapse;
        }

        .transaction-table th {
            padding: 14px 15px;
            background: #f8fafc;
            color: #64748b;
            text-align: left;
            font-size: 11px;
            font-weight: 700;
            text-transform: uppercase;
            letter-spacing: .5px;
            white-space: nowrap;
            border-bottom: 1px solid #e2e8f0;
        }

        .transaction-table td {
            padding: 15px;
            border-bottom: 1px solid #f1f5f9;
            color: #475569;
            font-size: 13px;
            vertical-align: middle;
        }

        .transaction-table tbody tr:hover {
            background: #f8fafc;
        }

        .transaction-id {
            font-weight: 700;
            color: #2563eb !important;
            white-space: nowrap;
        }

        .transaction-description {
            max-width: 220px;
            color: #1e293b !important;
            font-weight: 500;
            overflow-wrap: anywhere;
        }

        .type-badge,
        .status-badge {
            display: inline-block;
            padding: 5px 10px;
            border-radius: 20px;
            font-size: 11px;
            font-weight: 700;
            white-space: nowrap;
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

        .amount {
            font-weight: 700;
            color: #1e293b !important;
            white-space: nowrap;
        }

        .action-group {
            display: flex;
            align-items: center;
            gap: 7px;
        }

        .table-action {
            display: inline-flex;
            justify-content: center;
            align-items: center;
            padding: 7px 11px;
            border-radius: 6px;
            text-decoration: none;
            font-size: 11px;
            font-weight: 700;
            white-space: nowrap;
            transition: .2s;
        }

        .view-action {
            background: #eff6ff;
            color: #2563eb;
        }

        .view-action:hover {
            background: #dbeafe;
        }

        .edit-action {
            background: #fef3c7;
            color: #92400e;
        }

        .edit-action:hover {
            background: #fde68a;
        }

        .empty-state {
            padding: 55px 20px !important;
            text-align: center;
            color: #94a3b8 !important;
        }

        .empty-state strong {
            display: block;
            color: #475569;
            margin-bottom: 7px;
            font-size: 15px;
        }

        .empty-state a {
            display: inline-block;
            margin-top: 12px;
            color: #2563eb;
            font-weight: 600;
            text-decoration: none;
        }

        .filter-container {
            display: flex;
            gap: 10px;
            flex-wrap: wrap;
            margin-bottom: 18px;
        }

        .filter-container input,
        .filter-container select {
            padding: 10px 12px;
            border: 1px solid #dbe2ea;
            border-radius: 8px;
            background: #fff;
            color: #334155;
            font-size: 13px;
            outline: none;
        }

        .filter-container input {
            flex: 1;
            min-width: 200px;
        }

        .filter-container select:focus,
        .filter-container input:focus {
            border-color: #3b82f6;
            box-shadow: 0 0 0 3px rgba(59, 130, 246, .10);
        }

        .no-results {
            display: none;
            padding: 30px;
            text-align: center;
            color: #94a3b8;
            font-size: 13px;
        }

        @media (max-width: 768px) {

            .transaction-card {
                padding: 18px;
            }

            .page-heading {
                align-items: flex-start;
            }

            .header-actions {
                width: 100%;
            }

            .header-actions .action-btn {
                flex: 1;
            }

            .filter-container {
                flex-direction: column;
            }

            .filter-container input,
            .filter-container select {
                width: 100%;
                box-sizing: border-box;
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
                    / Transaction Management
                </div>

                <h2>Transaction Management</h2>

                <p>
                    Monitor and view organization financial transactions.
                </p>

            </div>

            <div class="header-actions">

                <a href="../dashboard.php" class="action-btn back-btn">
                    ← Dashboard
                </a>

                <?php if ($isTreasurer): ?>

                    <a href="add.php" class="action-btn add-btn">
                        + Add Transaction
                    </a>

                <?php endif; ?>

            </div>

        </div>

        <!-- TRANSACTION LIST -->

        <div class="transaction-card">

            <div class="table-heading">

                <div class="card-heading">

                    <h3>Recorded Transactions</h3>

                    <p>
                        View transaction records, approval status, and available actions.
                    </p>

                </div>

                <span class="record-count">
                    <?php echo (int) $totalRecords; ?> Records
                </span>

            </div>

            <!-- SEARCH AND FILTER -->

            <div class="filter-container">

                <input
                    type="search"
                    id="transactionSearch"
                    placeholder="Search description, category, or recorded by..."
                    aria-label="Search transactions"
                >

                <select id="typeFilter" aria-label="Filter by transaction type">
                    <option value="">All Types</option>
                    <option value="income">Income</option>
                    <option value="expense">Expense</option>
                </select>

                <select id="statusFilter" aria-label="Filter by transaction status">
                    <option value="">All Statuses</option>
                    <option value="pending">Pending</option>
                    <option value="approved">Approved</option>
                    <option value="rejected">Rejected</option>
                </select>

            </div>

            <div class="table-wrapper">

                <table class="transaction-table">

                    <thead>

                        <tr>
                            <th>ID</th>
                            <th>Date</th>
                            <th>Description</th>
                            <th>Category</th>
                            <th>Budget</th>
                            <th>Type</th>
                            <th>Amount</th>
                            <th>Recorded By</th>
                            <th>Status</th>
                            <th>Actions</th>
                        </tr>

                    </thead>

                    <tbody id="transactionTableBody">

                        <?php if ($totalRecords > 0): ?>

                            <?php while ($transaction = $transactions->fetch_assoc()): ?>

                                <?php

                                $status = strtolower(
                                    trim((string) $transaction['status'])
                                );

                                if (strpos($status, 'pending') !== false) {
                                    $statusClass = 'status-pending';
                                    $statusFilterValue = 'pending';
                                } elseif ($status === 'approved') {
                                    $statusClass = 'status-approved';
                                    $statusFilterValue = 'approved';
                                } elseif ($status === 'rejected') {
                                    $statusClass = 'status-rejected';
                                    $statusFilterValue = 'rejected';
                                } else {
                                    $statusClass = 'status-default';
                                    $statusFilterValue = 'other';
                                }

                                $type = strtolower(
                                    trim((string) $transaction['transaction_type'])
                                );

                                $typeClass = $type === 'income'
                                    ? 'type-income'
                                    : 'type-expense';

                                // Only the Treasurer can edit pending transactions.
                                $canEdit = (
                                    $isTreasurer &&
                                    $status === 'pending_president'
                                );

                                $transactionDate = strtotime(
                                    (string) $transaction['transaction_date']
                                );

                                ?>

                                <tr
                                    data-type="<?php echo escapeHtml($type); ?>"
                                    data-status="<?php echo escapeHtml($statusFilterValue); ?>"
                                >

                                    <td class="transaction-id">
                                        #<?php echo (int) $transaction['transaction_id']; ?>
                                    </td>

                                    <td>
                                        <?php
                                        echo $transactionDate !== false
                                            ? escapeHtml(date('M d, Y', $transactionDate))
                                            : '—';
                                        ?>
                                    </td>

                                    <td class="transaction-description">
                                        <?php echo escapeHtml($transaction['description']); ?>
                                    </td>

                                    <td>
                                        <?php
                                        echo $transaction['category_name'] !== null
                                            ? escapeHtml($transaction['category_name'])
                                            : '—';
                                        ?>
                                    </td>

                                    <td>
                                        <?php
                                        echo $transaction['budget_name'] !== null
                                            ? escapeHtml($transaction['budget_name'])
                                            : '—';
                                        ?>
                                    </td>

                                    <td>
                                        <span class="type-badge <?php echo escapeHtml($typeClass); ?>">
                                            <?php echo escapeHtml(ucfirst($type)); ?>
                                        </span>
                                    </td>

                                    <td class="amount">
                                        ₱<?php echo number_format((float) $transaction['amount'], 2); ?>
                                    </td>

                                    <td>
                                        <?php
                                        echo $transaction['full_name'] !== null
                                            ? escapeHtml($transaction['full_name'])
                                            : '—';
                                        ?>
                                    </td>

                                    <td>
                                        <span class="status-badge <?php echo escapeHtml($statusClass); ?>">
                                            <?php
                                            echo escapeHtml(
                                                ucwords(str_replace('_', ' ', $status))
                                            );
                                            ?>
                                        </span>
                                    </td>

                                    <td>

                                        <div class="action-group">

                                            <a
                                                href="view.php?id=<?php echo (int) $transaction['transaction_id']; ?>"
                                                class="table-action view-action"
                                            >
                                                View
                                            </a>

                                            <?php if ($canEdit): ?>

                                                <a
                                                    href="edit.php?id=<?php echo (int) $transaction['transaction_id']; ?>"
                                                    class="table-action edit-action"
                                                >
                                                    Edit
                                                </a>

                                            <?php endif; ?>

                                        </div>

                                    </td>

                                </tr>

                            <?php endwhile; ?>

                        <?php else: ?>

                            <tr>

                                <td colspan="10" class="empty-state">

                                    <strong>No Transactions Found</strong>

                                    There are currently no recorded transactions.

                                    <?php if ($isTreasurer): ?>

                                        <br>

                                        <a href="add.php">
                                            + Record Your First Transaction
                                        </a>

                                    <?php endif; ?>

                                </td>

                            </tr>

                        <?php endif; ?>

                    </tbody>

                </table>

                <div class="no-results" id="noResults">
                    No transactions match your search or selected filters.
                </div>

            </div>

        </div>

    </section>

</div>

<!-- SEARCH AND FILTER SCRIPT -->

<script>

document.addEventListener('DOMContentLoaded', function () {

    const searchInput = document.getElementById('transactionSearch');
    const typeFilter = document.getElementById('typeFilter');
    const statusFilter = document.getElementById('statusFilter');

    const tableBody = document.getElementById('transactionTableBody');
    const noResults = document.getElementById('noResults');

    function filterTransactions() {

        const searchValue = searchInput.value.toLowerCase().trim();
        const selectedType = typeFilter.value;
        const selectedStatus = statusFilter.value;

        const rows = tableBody.querySelectorAll('tr[data-type]');

        let visibleCount = 0;

        rows.forEach(function (row) {

            const rowText = row.textContent.toLowerCase();

            const rowType = row.dataset.type;
            const rowStatus = row.dataset.status;

            const matchesSearch = rowText.includes(searchValue);

            const matchesType =
                selectedType === '' || rowType === selectedType;

            const matchesStatus =
                selectedStatus === '' || rowStatus === selectedStatus;

            const visible =
                matchesSearch && matchesType && matchesStatus;

            row.style.display = visible ? '' : 'none';

            if (visible) {
                visibleCount++;
            }

        });

        noResults.style.display =
            rows.length > 0 && visibleCount === 0 ? 'block' : 'none';

    }

    searchInput.addEventListener('input', filterTransactions);
    typeFilter.addEventListener('change', filterTransactions);
    statusFilter.addEventListener('change', filterTransactions);

});

</script>

</body>
</html>
