
<?php
require_once __DIR__ . '/../includes/session.php';
require_once __DIR__ . '/../config/database.php';
require_once __DIR__ . '/../includes/auth.php';
require_once __DIR__ . '/../includes/validation.php';

requireActiveAccount($conn);

// ==========================================
// AUTHENTICATION AND DATABASE ROLE CHECK
// ==========================================

$userId = filter_var(
    $_SESSION['user_id'] ?? null,
    FILTER_VALIDATE_INT
);

if (!$userId || $userId < 1) {
    header('Location: ../auth/login.php');
    exit;
}

try {
    $actor = $conn->prepare("
        SELECT role, account_status
        FROM users
        WHERE user_id = ?
        LIMIT 1
    ");

    if (!$actor) {
        throw new RuntimeException('Unable to verify account.');
    }

    $actor->bind_param('i', $userId);
    $actor->execute();
    $actor->bind_result($databaseRole, $accountStatus);

    $actorExists = $actor->fetch();
    $actor->close();

    if (
        !$actorExists ||
        $databaseRole !== 'treasurer' ||
        $accountStatus !== 'active'
    ) {
        http_response_code(403);
        exit('Access denied. Treasurer access is required.');
    }

    // Keep the session role synchronized with the database.
    $_SESSION['role'] = $databaseRole;

} catch (Throwable $e) {
    error_log('[OrgFinance Budget Authentication] ' . $e->getMessage());
    http_response_code(500);
    exit('Unable to verify your account. Please try again later.');
}

// ==========================================
// HELPER FUNCTIONS
// ==========================================

function budgetEscape($value): string
{
    return htmlspecialchars(
        (string)$value,
        ENT_QUOTES | ENT_SUBSTITUTE,
        'UTF-8'
    );
}

function budgetStringLength(string $value): int
{
    if (function_exists('mb_strlen')) {
        return mb_strlen($value, 'UTF-8');
    }

    $count = preg_match_all('/./us', $value, $matches);

    return $count === false ? strlen($value) : $count;
}

function getBudgetStatus(float $utilization): array
{
    if ($utilization >= 100) {
        return ['label' => 'Exceeded', 'class' => 'status-exceeded'];
    }

    if ($utilization >= 80) {
        return ['label' => 'Nearly Exhausted', 'class' => 'status-warning'];
    }

    return ['label' => 'Within Budget', 'class' => 'status-healthy'];
}

function isValidBudgetAmount(string $amount): bool
{
    if (!preg_match(
        '/^(?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d{1,2})?$/',
        $amount
    )) {
        return false;
    }

    $normalized = str_replace(',', '', $amount);
    $parts = explode('.', $normalized, 2);

    $whole = ltrim($parts[0], '0');
    $whole = $whole === '' ? '0' : $whole;

    $decimal = str_pad($parts[1] ?? '', 2, '0');

    if ($whole === '0' && $decimal === '00') {
        return false;
    }

    if (strlen($whole) > 10) {
        return false;
    }

    if (
        strlen($whole) === 10 &&
        strcmp($whole, '9999999999') > 0
    ) {
        return false;
    }

    return true;
}

// ==========================================
// INITIALIZE PAGE VALUES
// ==========================================

$message = '';
$error = '';

if (!empty($_SESSION['budget_success'])) {
    $message = (string)$_SESSION['budget_success'];
    unset($_SESSION['budget_success']);
}

$budgetNameValue = '';
$categoryIdValue = '';
$fiscalYearValue = date('Y');
$allocatedAmountValue = '';

$categories = [];
$budgets = [];

$totalBudgets = 0;
$totalAllocated = 0.0;
$totalSpent = 0.0;
$totalRemaining = 0.0;

$exceededCount = 0;
$warningCount = 0;
$healthyCount = 0;

// ==========================================
// CREATE NEW BUDGET
// ==========================================

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    $budgetNameValue = trim((string)($_POST['budget_name'] ?? ''));
    $categoryIdValue = trim((string)($_POST['category_id'] ?? ''));
    $fiscalYearValue = trim((string)($_POST['fiscal_year'] ?? ''));
    $allocatedAmountValue = trim((string)($_POST['allocated_amount'] ?? ''));

    if (!validateCsrfToken($_POST['csrf_token'] ?? null)) {

        $error = 'Invalid request. Please refresh the page and try again.';

    } else {

        $categoryId = filter_var(
            $categoryIdValue,
            FILTER_VALIDATE_INT
        );

        $fiscalYear = filter_var(
            $fiscalYearValue,
            FILTER_VALIDATE_INT
        );

        $validAmount = isValidBudgetAmount($allocatedAmountValue);

        $normalizedAmount = str_replace(',', '', $allocatedAmountValue);

        if (
            $budgetNameValue === '' ||
            budgetStringLength($budgetNameValue) > 150
        ) {
            $error = 'Budget name is required and must not exceed 150 characters.';

        } elseif (
            $categoryId === false ||
            $categoryId === null ||
            $categoryId < 1
        ) {
            $error = 'Please select a valid category.';

        } elseif (
            $fiscalYear === false ||
            $fiscalYear === null ||
            $fiscalYear < 2000 ||
            $fiscalYear > 2100
        ) {
            $error = 'Please enter a fiscal year between 2000 and 2100.';

        } elseif (!$validAmount) {
            $error = 'Please enter a valid positive amount with up to two decimal places.';

        } else {

            try {
                // Only expense categories may have spending budgets.
                $categoryCheck = $conn->prepare("
                    SELECT category_id
                    FROM categories
                    WHERE category_id = ?
                      AND category_type = 'expense'
                    LIMIT 1
                ");

                if (!$categoryCheck) {
                    throw new RuntimeException('Unable to prepare category validation.');
                }

                $categoryCheck->bind_param('i', $categoryId);
                $categoryCheck->execute();
                $categoryCheck->bind_result($verifiedCategoryId);

                $categoryExists = $categoryCheck->fetch();
                $categoryCheck->close();

                if (!$categoryExists) {

                    $error = 'The selected category is invalid or is not an expense category.';

                } else {

                    $insert = $conn->prepare("
                        INSERT INTO budgets (
                            category_id,
                            budget_name,
                            fiscal_year,
                            allocated_amount
                        )
                        VALUES (?, ?, ?, ?)
                    ");

                    if (!$insert) {
                        throw new RuntimeException('Unable to prepare budget creation.');
                    }

                    $insert->bind_param(
                        'isis',
                        $categoryId,
                        $budgetNameValue,
                        $fiscalYear,
                        $normalizedAmount
                    );

                    $insert->execute();

                    if ($insert->affected_rows !== 1) {
                        $insert->close();
                        throw new RuntimeException('Budget creation did not complete.');
                    }

                    $insert->close();

                    $_SESSION['budget_success'] = 'Budget created successfully.';

                    refreshCsrfToken();

                    header('Location: index.php');
                    exit;
                }

            } catch (Throwable $e) {

                error_log(
                    '[OrgFinance Budget Creation Error] ' .
                    $e->getMessage()
                );

                $error = 'Unable to create budget. Please try again.';

            }
        }
    }
}

// ==========================================
// LOAD EXPENSE CATEGORIES
// ==========================================

try {

    $categoryResult = $conn->query("
        SELECT
            category_id,
            category_name,
            category_type
        FROM categories
        WHERE category_type = 'expense'
        ORDER BY category_name ASC
    ");

    if (!$categoryResult) {
        throw new RuntimeException('Unable to load categories.');
    }

    while ($category = $categoryResult->fetch_assoc()) {
        $categories[] = $category;
    }

    $categoryResult->free();

    // ==========================================
    // LOAD BUDGETS AND APPROVED EXPENSES
    // ==========================================

    $budgetSql = "
        SELECT
            b.budget_id,
            b.budget_name,
            b.fiscal_year,
            b.allocated_amount,
            c.category_name,
            c.category_type,
            COALESCE(SUM(t.amount), 0) AS actual_spending

        FROM budgets b

        INNER JOIN categories c
            ON c.category_id = b.category_id

        LEFT JOIN transactions t
            ON t.budget_id = b.budget_id
            AND t.status = 'approved'
            AND t.transaction_type = 'expense'
            AND t.transaction_date >= CONCAT(b.fiscal_year, '-01-01')
            AND t.transaction_date < CONCAT(b.fiscal_year + 1, '-01-01')

        GROUP BY
            b.budget_id,
            b.budget_name,
            b.fiscal_year,
            b.allocated_amount,
            c.category_name,
            c.category_type

        ORDER BY
            b.fiscal_year DESC,
            b.budget_id DESC
    ";

    $budgetResult = $conn->query($budgetSql);

    if (!$budgetResult) {
        throw new RuntimeException('Unable to load budget records.');
    }

    while ($budget = $budgetResult->fetch_assoc()) {

        $allocated = (float)$budget['allocated_amount'];
        $spent = (float)$budget['actual_spending'];

        $remaining = $allocated - $spent;

        $utilization = $allocated > 0
            ? ($spent / $allocated) * 100
            : 0;

        $status = getBudgetStatus($utilization);

        $budget['allocated_amount'] = $allocated;
        $budget['actual_spending'] = $spent;
        $budget['remaining_amount'] = $remaining;
        $budget['utilization'] = $utilization;
        $budget['status_label'] = $status['label'];
        $budget['status_class'] = $status['class'];

        $budgets[] = $budget;

        $totalBudgets++;
        $totalAllocated += $allocated;
        $totalSpent += $spent;
        $totalRemaining += $remaining;

        if ($utilization >= 100) {
            $exceededCount++;
        } elseif ($utilization >= 80) {
            $warningCount++;
        } else {
            $healthyCount++;
        }
    }

    $budgetResult->free();

} catch (Throwable $e) {

    error_log(
        '[OrgFinance Budget Loading Error] ' .
        $e->getMessage()
    );

    http_response_code(500);
    exit('Unable to load budget information. Please try again later.');
}

$overallUtilization = $totalAllocated > 0
    ? ($totalSpent / $totalAllocated) * 100
    : 0;

?>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Budget Management | OrgFinance</title>
    <link rel="stylesheet" href="../assets/css/style.css">

    <style>
        * { box-sizing: border-box; }

        .budget-page {
            max-width: 1500px;
            margin: 0 auto;
        }

        .budget-heading {
            display: flex;
            justify-content: space-between;
            align-items: center;
            flex-wrap: wrap;
            gap: 15px;
            margin-bottom: 25px;
        }

        .budget-heading h2 {
            margin: 0 0 6px;
            color: #172b4d;
            font-size: 26px;
        }

        .budget-heading p,
        .breadcrumb {
            color: #718096;
            font-size: 14px;
        }

        .budget-heading p { margin: 0; }

        .breadcrumb {
            margin-bottom: 12px;
            font-size: 13px;
        }

        .breadcrumb a {
            color: #2563eb;
            text-decoration: none;
        }

        .back-link {
            display: inline-flex;
            padding: 10px 16px;
            border: 1px solid #dbe3ef;
            border-radius: 8px;
            background: #fff;
            color: #334155;
            text-decoration: none;
            font-size: 13px;
            font-weight: 600;
        }

        .budget-alert {
            padding: 14px 17px;
            margin-bottom: 20px;
            border-radius: 9px;
            font-size: 14px;
        }

        .budget-alert.success {
            color: #166534;
            background: #dcfce7;
            border: 1px solid #bbf7d0;
        }

        .budget-alert.error {
            color: #991b1b;
            background: #fee2e2;
            border: 1px solid #fecaca;
        }

        .budget-summary-grid {
            display: grid;
            grid-template-columns: repeat(4, minmax(0, 1fr));
            gap: 17px;
            margin-bottom: 25px;
        }

        .summary-card {
            position: relative;
            overflow: hidden;
            padding: 21px;
            background: #fff;
            border: 1px solid #e5eaf1;
            border-radius: 12px;
            box-shadow: 0 3px 12px rgba(15,23,42,.04);
        }

        .summary-card::before {
            content: "";
            position: absolute;
            left: 0;
            top: 0;
            width: 4px;
            height: 100%;
        }

        .summary-card.blue::before { background: #2563eb; }
        .summary-card.green::before { background: #16a34a; }
        .summary-card.red::before { background: #dc2626; }
        .summary-card.purple::before { background: #9333ea; }

        .summary-label {
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 15px;
        }

        .summary-label p {
            margin: 0;
            color: #64748b;
            font-size: 12px;
            font-weight: 600;
        }

        .summary-icon {
            display: flex;
            align-items: center;
            justify-content: center;
            width: 36px;
            height: 36px;
            border-radius: 9px;
            font-size: 17px;
        }

        .blue .summary-icon { background: #dbeafe; color: #1d4ed8; }
        .green .summary-icon { background: #dcfce7; color: #15803d; }
        .red .summary-icon { background: #fee2e2; color: #b91c1c; }
        .purple .summary-icon { background: #f3e8ff; color: #7e22ce; }

        .summary-card h3 {
            margin: 0;
            color: #1e293b;
            font-size: clamp(19px, 2vw, 25px);
            overflow-wrap: anywhere;
        }

        .summary-description {
            margin: 9px 0 0;
            color: #94a3b8;
            font-size: 11px;
        }

        .budget-card {
            padding: 24px;
            margin-bottom: 24px;
            background: #fff;
            border: 1px solid #e5eaf1;
            border-radius: 13px;
            box-shadow: 0 3px 12px rgba(15,23,42,.04);
        }

        .budget-card-header {
            display: flex;
            align-items: center;
            gap: 13px;
            margin-bottom: 22px;
        }

        .budget-icon {
            width: 44px;
            height: 44px;
            display: flex;
            align-items: center;
            justify-content: center;
            flex-shrink: 0;
            border-radius: 11px;
            background: #eff6ff;
            color: #2563eb;
            font-size: 21px;
        }

        .budget-card-header h3 {
            margin: 0 0 4px;
            color: #1e293b;
            font-size: 18px;
        }

        .budget-card-header p {
            margin: 0;
            color: #718096;
            font-size: 13px;
        }

        .budget-form {
            display: grid;
            grid-template-columns: repeat(2, minmax(0, 1fr));
            gap: 20px;
        }

        .form-group {
            display: flex;
            flex-direction: column;
            gap: 8px;
        }

        .form-group.full-width { grid-column: 1 / -1; }

        .form-group label {
            color: #334155;
            font-size: 13px;
            font-weight: 600;
        }

        .form-group input,
        .form-group select {
            width: 100%;
            min-height: 45px;
            padding: 11px 13px;
            border: 1px solid #cbd5e1;
            border-radius: 8px;
            background: #fff;
            color: #334155;
            font: inherit;
            font-size: 14px;
        }

        .form-group input:focus,
        .form-group select:focus {
            outline: none;
            border-color: #3b82f6;
            box-shadow: 0 0 0 3px rgba(59,130,246,.12);
        }

        .form-hint {
            color: #64748b;
            font-size: 12px;
            line-height: 1.5;
        }

        .budget-note {
            display: flex;
            gap: 10px;
            padding: 13px 15px;
            background: #f8fafc;
            border: 1px solid #e2e8f0;
            border-radius: 8px;
            color: #475569;
            font-size: 12px;
            line-height: 1.6;
        }

        .save-button {
            display: inline-flex;
            justify-content: center;
            align-items: center;
            gap: 8px;
            width: fit-content;
            min-height: 44px;
            padding: 11px 22px;
            border: none;
            border-radius: 8px;
            background: #2563eb;
            color: #fff;
            font-size: 14px;
            font-weight: 600;
            cursor: pointer;
        }

        .save-button:hover { background: #1d4ed8; }

        .table-header {
            display: flex;
            justify-content: space-between;
            align-items: center;
            flex-wrap: wrap;
            gap: 10px;
            margin-bottom: 18px;
        }

        .table-header h3 {
            margin: 0 0 5px;
            color: #1e293b;
            font-size: 18px;
        }

        .table-header p {
            margin: 0;
            color: #718096;
            font-size: 13px;
        }

        .budget-count {
            padding: 6px 11px;
            border-radius: 20px;
            background: #eff6ff;
            color: #1d4ed8;
            font-size: 12px;
            font-weight: 600;
        }

        .budget-table-wrapper { width: 100%; overflow-x: auto; }

        .budget-table {
            width: 100%;
            min-width: 1050px;
            border-collapse: collapse;
        }

        .budget-table th {
            padding: 14px 13px;
            background: #f8fafc;
            color: #64748b;
            text-align: left;
            text-transform: uppercase;
            letter-spacing: .4px;
            font-size: 11px;
            border-bottom: 1px solid #e2e8f0;
            white-space: nowrap;
        }

        .budget-table td {
            padding: 15px 13px;
            color: #334155;
            font-size: 12px;
            border-bottom: 1px solid #edf1f5;
            vertical-align: middle;
        }

        .budget-table tbody tr:hover { background: #f8fafc; }

        .budget-id { color: #2563eb; font-weight: 700; }
        .budget-name { color: #1e293b; font-weight: 600; }
        .category-name { color: #475569; }

        .type-badge,
        .status-badge {
            display: inline-flex;
            padding: 5px 10px;
            border-radius: 20px;
            font-size: 10px;
            font-weight: 700;
        }

        .type-badge.expense {
            background: #fee2e2;
            color: #991b1b;
        }

        .fiscal-year {
            display: inline-block;
            padding: 5px 9px;
            border-radius: 6px;
            background: #f1f5f9;
            color: #475569;
            font-size: 11px;
            font-weight: 600;
        }

        .money { color: #1e293b; font-weight: 700; white-space: nowrap; }
        .spent-amount { color: #b45309; }
        .remaining-positive { color: #15803d; }
        .remaining-negative { color: #b91c1c; }

        .utilization-cell { min-width: 130px; }

        .utilization-top {
            display: flex;
            justify-content: space-between;
            gap: 8px;
            margin-bottom: 7px;
            color: #475569;
            font-size: 11px;
            font-weight: 700;
        }

        .progress-track {
            width: 100%;
            height: 8px;
            overflow: hidden;
            border-radius: 20px;
            background: #e2e8f0;
        }

        .progress-fill {
            height: 100%;
            border-radius: 20px;
        }

        .progress-fill.healthy { background: #16a34a; }
        .progress-fill.warning { background: #f59e0b; }
        .progress-fill.exceeded { background: #dc2626; }

        .status-healthy { background: #dcfce7; color: #166534; }
        .status-warning { background: #fef3c7; color: #92400e; }
        .status-exceeded { background: #fee2e2; color: #991b1b; }

        .empty-state {
            padding: 45px 20px !important;
            text-align: center !important;
        }

        .empty-state strong {
            display: block;
            margin-bottom: 6px;
            color: #334155;
            font-size: 15px;
        }

        .empty-state span { color: #94a3b8; font-size: 13px; }

        .status-guide {
            display: flex;
            flex-wrap: wrap;
            gap: 17px;
            margin-top: 18px;
            padding: 14px;
            background: #f8fafc;
            border: 1px solid #e2e8f0;
            border-radius: 8px;
        }

        .status-guide-item {
            display: flex;
            align-items: center;
            gap: 7px;
            color: #64748b;
            font-size: 11px;
        }

        .status-dot { width: 9px; height: 9px; border-radius: 50%; }
        .dot-healthy { background: #16a34a; }
        .dot-warning { background: #f59e0b; }
        .dot-exceeded { background: #dc2626; }

        .budget-footer {
            padding: 10px 0;
            color: #94a3b8;
            text-align: center;
            font-size: 12px;
        }

        @media (max-width: 1100px) {
            .budget-summary-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
        }

        @media (max-width: 768px) {
            .budget-heading h2 { font-size: 22px; }
            .budget-card { padding: 18px; }
            .budget-form { grid-template-columns: 1fr; }
            .form-group.full-width { grid-column: auto; }
            .save-button { width: 100%; }
        }

        @media (max-width: 480px) {
            .budget-summary-grid { grid-template-columns: 1fr; }
            .budget-card { padding: 15px; }
            .budget-heading { flex-direction: column; align-items: flex-start; }
            .back-link { width: 100%; justify-content: center; }
            .status-guide { flex-direction: column; gap: 10px; }
        }
    </style>
</head>

<body>

<div class="main-content">
    <section class="content budget-page">

        <div class="budget-heading">
            <div>
                <div class="breadcrumb">
                    <a href="../dashboard.php">Dashboard</a>
                    / Budget Management
                </div>

                <h2>Budget Management</h2>

                <p>
                    Create, organize, and monitor organizational budget allocations.
                </p>
            </div>

            <a href="../dashboard.php" class="back-link">
                &larr; Back to Dashboard
            </a>
        </div>

        <?php if ($message): ?>
            <div class="budget-alert success" role="status">
                ✓ <?= budgetEscape($message) ?>
            </div>
        <?php endif; ?>

        <?php if ($error): ?>
            <div class="budget-alert error" role="alert">
                ! <?= budgetEscape($error) ?>
            </div>
        <?php endif; ?>

        <!-- SUMMARY CARDS -->

        <section class="budget-summary-grid">

            <div class="summary-card blue">
                <div class="summary-label">
                    <p>Total Budgets</p>
                    <span class="summary-icon">▤</span>
                </div>
                <h3><?= number_format($totalBudgets) ?></h3>
                <p class="summary-description">Total budget allocations</p>
            </div>

            <div class="summary-card green">
                <div class="summary-label">
                    <p>Total Allocated</p>
                    <span class="summary-icon">₱</span>
                </div>
                <h3>₱<?= number_format($totalAllocated, 2) ?></h3>
                <p class="summary-description">Combined allocated budget</p>
            </div>

            <div class="summary-card red">
                <div class="summary-label">
                    <p>Actual Spending</p>
                    <span class="summary-icon">↘</span>
                </div>
                <h3>₱<?= number_format($totalSpent, 2) ?></h3>
                <p class="summary-description">Approved expenses linked to budgets</p>
            </div>

            <div class="summary-card purple">
                <div class="summary-label">
                    <p>Remaining Allocation</p>
                    <span class="summary-icon">◷</span>
                </div>
                <h3>₱<?= number_format($totalRemaining, 2) ?></h3>
                <p class="summary-description">Allocation minus approved spending</p>
            </div>

        </section>

        <!-- OVERALL UTILIZATION -->

        <section class="budget-card">

            <div class="budget-card-header">
                <div class="budget-icon">%</div>
                <div>
                    <h3>Overall Budget Utilization</h3>
                    <p>Combined spending compared with total allocated budgets.</p>
                </div>
            </div>

            <div class="utilization-top">
                <span>Overall utilization</span>
                <span><?= number_format($overallUtilization, 2) ?>%</span>
            </div>

            <div class="progress-track">
                <div
                    class="progress-fill <?= $overallUtilization >= 100 ? 'exceeded' : ($overallUtilization >= 80 ? 'warning' : 'healthy') ?>"
                    style="width: <?= min(100, max(0, $overallUtilization)) ?>%;"
                ></div>
            </div>

            <div class="status-guide">
                <div class="status-guide-item">
                    <span class="status-dot dot-healthy"></span>
                    Within Budget: Below 80%
                </div>
                <div class="status-guide-item">
                    <span class="status-dot dot-warning"></span>
                    Nearly Exhausted: 80% to 99.99%
                </div>
                <div class="status-guide-item">
                    <span class="status-dot dot-exceeded"></span>
                    Exceeded: 100% or higher
                </div>
            </div>

            <div class="status-guide">
                <div class="status-guide-item">
                    <strong><?= number_format($healthyCount) ?></strong>
                    Within budget
                </div>
                <div class="status-guide-item">
                    <strong><?= number_format($warningCount) ?></strong>
                    Nearly exhausted
                </div>
                <div class="status-guide-item">
                    <strong><?= number_format($exceededCount) ?></strong>
                    Exceeded
                </div>
            </div>

        </section>

        <!-- CREATE BUDGET -->

        <section class="budget-card">

            <div class="budget-card-header">
                <div class="budget-icon">₱</div>
                <div>
                    <h3>Create New Budget</h3>
                    <p>Enter the details of the budget allocation below.</p>
                </div>
            </div>

            <form method="POST" class="budget-form" id="budgetForm">

                <input
                    type="hidden"
                    name="csrf_token"
                    value="<?= budgetEscape($_SESSION['csrf_token'] ?? '') ?>"
                >

                <div class="form-group full-width">
                    <label for="budget_name">Budget Name</label>
                    <input
                        type="text"
                        id="budget_name"
                        name="budget_name"
                        maxlength="150"
                        placeholder="Example: Annual Operating Budget"
                        value="<?= budgetEscape($budgetNameValue) ?>"
                        required
                    >
                    <span class="form-hint">
                        Provide a clear and descriptive name for this budget.
                    </span>
                </div>

                <div class="form-group">
                    <label for="category_id">Expense Category</label>
                    <select name="category_id" id="category_id" required>
                        <option value="">Select Expense Category</option>

                        <?php foreach ($categories as $category): ?>
                            <option
                                value="<?= (int)$category['category_id'] ?>"
                                <?= (string)$categoryIdValue === (string)$category['category_id'] ? 'selected' : '' ?>
                            >
                                <?= budgetEscape($category['category_name']) ?>
                            </option>
                        <?php endforeach; ?>

                    </select>
                    <span class="form-hint">
                        Only expense categories can be assigned to spending budgets.
                    </span>
                </div>

                <div class="form-group">
                    <label for="fiscal_year">Fiscal Year</label>
                    <input
                        type="number"
                        id="fiscal_year"
                        name="fiscal_year"
                        min="2000"
                        max="2100"
                        value="<?= budgetEscape($fiscalYearValue) ?>"
                        required
                    >
                    <span class="form-hint">
                        Enter a fiscal year between 2000 and 2100.
                    </span>
                </div>

                <div class="form-group full-width">
                    <label for="allocated_amount">Allocated Amount (₱)</label>
                    <input
                        type="text"
                        id="allocated_amount"
                        name="allocated_amount"
                        inputmode="decimal"
                        autocomplete="off"
                        placeholder="Example: 50,000.00"
                        value="<?= budgetEscape($allocatedAmountValue) ?>"
                        required
                    >
                    <span class="form-hint">
                        Enter a positive amount with up to two decimal places.
                    </span>
                </div>

                <div class="form-group full-width">
                    <div class="budget-note">
                        <span>ℹ</span>
                        <span>
                            <strong>Reminder:</strong>
                            Actual spending is calculated from approved expense
                            transactions linked to this budget and matching its
                            fiscal year. Pending and rejected transactions are excluded.
                        </span>
                    </div>
                </div>

                <div class="form-group full-width">
                    <button type="submit" class="save-button">
                        <span>＋</span>
                        Save Budget
                    </button>
                </div>

            </form>

        </section>

        <!-- EXISTING BUDGETS -->

        <section class="budget-card">

            <div class="table-header">
                <div>
                    <h3>Existing Budgets</h3>
                    <p>Review allocations, actual spending, and remaining balances.</p>
                </div>

                <span class="budget-count">
                    <?= number_format($totalBudgets) ?> Record(s)
                </span>
            </div>

            <div class="budget-table-wrapper">

                <table class="budget-table">

                    <thead>
                        <tr>
                            <th>ID</th>
                            <th>Budget Name</th>
                            <th>Category</th>
                            <th>Type</th>
                            <th>Fiscal Year</th>
                            <th>Allocated</th>
                            <th>Actual Spending</th>
                            <th>Remaining</th>
                            <th>Utilization</th>
                            <th>Status</th>
                        </tr>
                    </thead>

                    <tbody>

                        <?php if (!empty($budgets)): ?>

                            <?php foreach ($budgets as $budget): ?>

                                <?php
                                $progressClass = 'healthy';

                                if ($budget['utilization'] >= 100) {
                                    $progressClass = 'exceeded';
                                } elseif ($budget['utilization'] >= 80) {
                                    $progressClass = 'warning';
                                }

                                $remainingClass = $budget['remaining_amount'] >= 0
                                    ? 'remaining-positive'
                                    : 'remaining-negative';
                                ?>

                                <tr>
                                    <td>
                                        <span class="budget-id">
                                            #<?= (int)$budget['budget_id'] ?>
                                        </span>
                                    </td>

                                    <td>
                                        <span class="budget-name">
                                            <?= budgetEscape($budget['budget_name']) ?>
                                        </span>
                                    </td>

                                    <td>
                                        <span class="category-name">
                                            <?= budgetEscape($budget['category_name']) ?>
                                        </span>
                                    </td>

                                    <td>
                                        <span class="type-badge expense">
                                            Expense
                                        </span>
                                    </td>

                                    <td>
                                        <span class="fiscal-year">
                                            <?= (int)$budget['fiscal_year'] ?>
                                        </span>
                                    </td>

                                    <td class="money">
                                        ₱<?= number_format($budget['allocated_amount'], 2) ?>
                                    </td>

                                    <td class="money spent-amount">
                                        ₱<?= number_format($budget['actual_spending'], 2) ?>
                                    </td>

                                    <td class="money <?= $remainingClass ?>">
                                        ₱<?= number_format($budget['remaining_amount'], 2) ?>
                                    </td>

                                    <td class="utilization-cell">
                                        <div class="utilization-top">
                                            <span>
                                                <?= number_format($budget['utilization'], 2) ?>%
                                            </span>
                                        </div>

                                        <div class="progress-track">
                                            <div
                                                class="progress-fill <?= $progressClass ?>"
                                                style="width: <?= min(100, max(0, $budget['utilization'])) ?>%;"
                                            ></div>
                                        </div>
                                    </td>

                                    <td>
                                        <span class="status-badge <?= budgetEscape($budget['status_class']) ?>">
                                            <?= budgetEscape($budget['status_label']) ?>
                                        </span>
                                    </td>
                                </tr>

                            <?php endforeach; ?>

                        <?php else: ?>

                            <tr>
                                <td colspan="10" class="empty-state">
                                    <strong>No budgets have been created yet</strong>
                                    <span>Create your first budget using the form above.</span>
                                </td>
                            </tr>

                        <?php endif; ?>

                    </tbody>
                </table>

            </div>

        </section>

        <div class="budget-footer">
            OrgFinance &mdash; Budget Management
        </div>

    </section>
</div>

<script>
document.addEventListener('DOMContentLoaded', function () {

    const amountInput = document.getElementById('allocated_amount');
    const budgetForm = document.getElementById('budgetForm');

    if (!amountInput || !budgetForm) {
        return;
    }

    function formatAmount(value, forceDecimals = false) {

        let cleaned = value.replace(/[^\d.]/g, '');
        const decimalPosition = cleaned.indexOf('.');

        let wholePart = decimalPosition >= 0
            ? cleaned.substring(0, decimalPosition)
            : cleaned;

        let decimalPart = decimalPosition >= 0
            ? cleaned.substring(decimalPosition + 1).replace(/\./g, '')
            : '';

        decimalPart = decimalPart.substring(0, 2);
        wholePart = wholePart.replace(/^0+(?=\d)/, '');
        wholePart = wholePart.replace(/\B(?=(\d{3})+(?!\d))/g, ',');

        if (forceDecimals && wholePart !== '') {
            decimalPart = decimalPart.padEnd(2, '0');
            return wholePart + '.' + decimalPart;
        }

        if (decimalPosition >= 0) {
            return wholePart + '.' + decimalPart;
        }

        return wholePart;
    }

    amountInput.addEventListener('input', function () {

        const cursorPosition = this.selectionStart;
        const oldValue = this.value;
        const formattedValue = formatAmount(oldValue);

        this.value = formattedValue;

        const difference = formattedValue.length - oldValue.length;
        const newPosition = Math.max(0, cursorPosition + difference);

        this.setSelectionRange(newPosition, newPosition);
    });

    amountInput.addEventListener('blur', function () {
        if (this.value.trim() !== '') {
            this.value = formatAmount(this.value, true);
        }
    });

    if (amountInput.value.trim() !== '') {
        amountInput.value = formatAmount(amountInput.value, true);
    }

    budgetForm.addEventListener('submit', function () {
        amountInput.value = amountInput.value.replace(/,/g, '');
    });

});
</script>

<?php
$conn->close();
?>

</body>
</html>
