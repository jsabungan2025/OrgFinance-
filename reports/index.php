
<?php

require_once __DIR__ . '/../includes/session.php';
require_once __DIR__ . '/../config/database.php';
require_once __DIR__ . '/../includes/auth.php';
requireActiveAccount($conn);

// ==========================================
// AUTHENTICATION
// ==========================================

if (!isset($_SESSION['user_id'])) {
    header('Location: ../auth/login.php');
    exit;
}

// ==========================================
// HELPER FUNCTIONS
// ==========================================

function reportEscape($value): string
{
    return htmlspecialchars((string)$value, ENT_QUOTES, 'UTF-8');
}

function isValidReportDate(string $value): bool
{
    if ($value === '') {
        return true;
    }

    $date = DateTime::createFromFormat('!Y-m-d', $value);
    $errors = DateTime::getLastErrors();

    return $date !== false
        && ($errors === false || (
            $errors['warning_count'] === 0 &&
            $errors['error_count'] === 0
        ))
        && $date->format('Y-m-d') === $value;
}

function bindReportFilters(
    mysqli_stmt $stmt,
    string $dateFrom,
    string $dateTo,
    int $categoryId
): void {
    $stmt->bind_param(
        'ssssii',
        $dateFrom,
        $dateFrom,
        $dateTo,
        $dateTo,
        $categoryId,
        $categoryId
    );
}

// ==========================================
// FILTERS
// ==========================================

$dateFrom = trim($_GET['date_from'] ?? '');
$dateTo = trim($_GET['date_to'] ?? '');

$categoryId = filter_var(
    $_GET['category_id'] ?? '0',
    FILTER_VALIDATE_INT
);

if ($categoryId === false || $categoryId < 0) {
    $categoryId = 0;
}

$period = $_GET['period'] ?? 'monthly';

if (!in_array($period, ['monthly', 'yearly'], true)) {
    $period = 'monthly';
}

$filterError = '';

if (!isValidReportDate($dateFrom) || !isValidReportDate($dateTo)) {
    $filterError = 'Please enter valid dates.';
    $dateFrom = '';
    $dateTo = '';
}

if (
    $dateFrom !== '' &&
    $dateTo !== '' &&
    $dateFrom > $dateTo
) {
    $filterError = 'The start date cannot be later than the end date.';
    $dateFrom = '';
    $dateTo = '';
}

// ==========================================
// LOAD REPORT DATA
// ==========================================

try {

    // --------------------------------------
    // CATEGORY OPTIONS
    // --------------------------------------

    $categories = [];

    $categoryOptionsResult = $conn->query("
        SELECT category_id, category_name
        FROM categories
        ORDER BY category_name ASC
    ");

    while ($category = $categoryOptionsResult->fetch_assoc()) {
        $categories[] = $category;
    }

    // --------------------------------------
    // FINANCIAL SUMMARY
    // Approved transactions only
    // --------------------------------------

    $summarySql = "
        SELECT
            COALESCE(SUM(
                CASE
                    WHEN transaction_type = 'income'
                    THEN amount
                    ELSE 0
                END
            ), 0) AS total_income,

            COALESCE(SUM(
                CASE
                    WHEN transaction_type = 'expense'
                    THEN amount
                    ELSE 0
                END
            ), 0) AS total_expenses,

            COUNT(*) AS approved_count

        FROM transactions

        WHERE status = 'approved'

        AND (? = '' OR transaction_date >= ?)
        AND (? = '' OR transaction_date <= ?)
        AND (? = 0 OR category_id = ?)
    ";

    $summaryStmt = $conn->prepare($summarySql);

    bindReportFilters(
        $summaryStmt,
        $dateFrom,
        $dateTo,
        $categoryId
    );

    $summaryStmt->execute();

    $summary = $summaryStmt->get_result()->fetch_assoc();

    $summaryStmt->close();

    $totalIncome = (float)$summary['total_income'];
    $totalExpenses = (float)$summary['total_expenses'];
    $balance = $totalIncome - $totalExpenses;
    $approvedCount = (int)$summary['approved_count'];

    // --------------------------------------
    // APPROVED TOTALS BY CATEGORY
    // --------------------------------------

    $categorySql = "
        SELECT
            c.category_name,
            t.transaction_type,
            COALESCE(SUM(t.amount), 0) AS category_total

        FROM transactions t

        INNER JOIN categories c
            ON t.category_id = c.category_id

        WHERE t.status = 'approved'

        AND (? = '' OR t.transaction_date >= ?)
        AND (? = '' OR t.transaction_date <= ?)
        AND (? = 0 OR t.category_id = ?)

        GROUP BY
            c.category_id,
            c.category_name,
            t.transaction_type

        ORDER BY
            c.category_name ASC,
            t.transaction_type ASC
    ";

    $categoryStmt = $conn->prepare($categorySql);

    bindReportFilters(
        $categoryStmt,
        $dateFrom,
        $dateTo,
        $categoryId
    );

    $categoryStmt->execute();

    $categoryResult = $categoryStmt->get_result();

    $categoryRows = [];

    while ($row = $categoryResult->fetch_assoc()) {
        $categoryRows[] = $row;
    }

    $categoryStmt->close();

    // --------------------------------------
    // MONTHLY OR YEARLY BREAKDOWN
    // --------------------------------------

    if ($period === 'yearly') {
        $periodExpression = "YEAR(t.transaction_date)";
        $periodLabel = "Year";
    } else {
        $periodExpression = "DATE_FORMAT(t.transaction_date, '%Y-%m')";
        $periodLabel = "Month";
    }

    $periodSql = "
        SELECT
            {$periodExpression} AS report_period,

            COALESCE(SUM(
                CASE
                    WHEN t.transaction_type = 'income'
                    THEN t.amount
                    ELSE 0
                END
            ), 0) AS period_income,

            COALESCE(SUM(
                CASE
                    WHEN t.transaction_type = 'expense'
                    THEN t.amount
                    ELSE 0
                END
            ), 0) AS period_expenses,

            COUNT(*) AS period_count

        FROM transactions t

        WHERE t.status = 'approved'

        AND (? = '' OR t.transaction_date >= ?)
        AND (? = '' OR t.transaction_date <= ?)
        AND (? = 0 OR t.category_id = ?)

        GROUP BY report_period

        ORDER BY report_period DESC
    ";

    $periodStmt = $conn->prepare($periodSql);

    bindReportFilters(
        $periodStmt,
        $dateFrom,
        $dateTo,
        $categoryId
    );

    $periodStmt->execute();

    $periodResult = $periodStmt->get_result();

    $periodRows = [];

    while ($row = $periodResult->fetch_assoc()) {
        $periodRows[] = $row;
    }

    $periodStmt->close();

} catch (Throwable $e) {

    error_log('[OrgFinance Reports Error] ' . $e->getMessage());

    http_response_code(500);

    exit('Unable to load financial reports. Please try again later.');
}

// ==========================================
// FILTER DISPLAY
// ==========================================

$selectedCategoryName = 'All Categories';

foreach ($categories as $category) {
    if ((int)$category['category_id'] === $categoryId) {
        $selectedCategoryName = $category['category_name'];
        break;
    }
}

$reportGenerated = date('F d, Y h:i A');

?>

<!DOCTYPE html>
<html lang="en">

<head>

    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">

    <title>Financial Reports | OrgFinance</title>

    <link rel="stylesheet" href="../assets/css/style.css">

    <style>

        .report-page {
            width: 100%;
            max-width: 1500px;
            margin: 0 auto;
        }

        /* PAGE HEADING */

        .page-heading {
            display: flex;
            justify-content: space-between;
            align-items: center;
            flex-wrap: wrap;
            gap: 15px;
            margin-bottom: 28px;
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

        .heading-actions {
            display: flex;
            align-items: center;
            flex-wrap: wrap;
            gap: 10px;
        }

        .back-link,
        .print-button {
            display: inline-flex;
            align-items: center;
            justify-content: center;
            gap: 7px;
            padding: 10px 16px;
            border-radius: 8px;
            font-size: 13px;
            font-weight: 600;
            cursor: pointer;
            text-decoration: none;
        }

        .back-link {
            background: #fff;
            border: 1px solid #e2e8f0;
            color: #334155;
        }

        .back-link:hover {
            background: #f8fafc;
        }

        .print-button {
            background: #2563eb;
            border: 1px solid #2563eb;
            color: #fff;
        }

        .print-button:hover {
            background: #1d4ed8;
        }

        /* NOTICE */

        .report-notice {
            display: flex;
            align-items: center;
            gap: 12px;
            padding: 15px 18px;
            margin-bottom: 25px;
            border-radius: 10px;
            background: #eff6ff;
            border: 1px solid #bfdbfe;
            color: #1e40af;
            font-size: 13px;
        }

        .notice-icon {
            font-size: 20px;
        }

        /* FILTERS */

        .filter-card {
            padding: 23px;
            margin-bottom: 25px;
            background: #fff;
            border: 1px solid #e5eaf1;
            border-radius: 12px;
            box-shadow: 0 2px 8px rgba(15, 23, 42, .035);
        }

        .filter-heading {
            margin-bottom: 18px;
        }

        .filter-heading h3 {
            margin: 0 0 5px;
            color: #1e293b;
            font-size: 17px;
        }

        .filter-heading p {
            margin: 0;
            color: #64748b;
            font-size: 13px;
        }

        .filter-grid {
            display: grid;
            grid-template-columns: repeat(4, minmax(0, 1fr));
            gap: 15px;
            align-items: end;
        }

        .filter-group label {
            display: block;
            margin-bottom: 7px;
            color: #475569;
            font-size: 12px;
            font-weight: 700;
        }

        .filter-group input,
        .filter-group select {
            width: 100%;
            min-height: 42px;
            padding: 10px 12px;
            border: 1px solid #cbd5e1;
            border-radius: 7px;
            background: #fff;
            color: #334155;
            font-size: 13px;
            box-sizing: border-box;
        }

        .filter-group input:focus,
        .filter-group select:focus {
            outline: none;
            border-color: #2563eb;
            box-shadow: 0 0 0 3px rgba(37, 99, 235, .10);
        }

        .filter-actions {
            display: flex;
            gap: 9px;
            margin-top: 18px;
        }

        .filter-button,
        .reset-button {
            display: inline-flex;
            align-items: center;
            justify-content: center;
            min-height: 40px;
            padding: 9px 17px;
            border-radius: 7px;
            font-size: 13px;
            font-weight: 600;
            text-decoration: none;
            cursor: pointer;
        }

        .filter-button {
            background: #2563eb;
            border: 1px solid #2563eb;
            color: #fff;
        }

        .filter-button:hover {
            background: #1d4ed8;
        }

        .reset-button {
            background: #fff;
            border: 1px solid #cbd5e1;
            color: #475569;
        }

        .reset-button:hover {
            background: #f8fafc;
        }

        .filter-error {
            margin-bottom: 18px;
            padding: 11px 14px;
            border: 1px solid #fecaca;
            border-radius: 7px;
            background: #fef2f2;
            color: #b91c1c;
            font-size: 13px;
        }

        /* SUMMARY CARDS */

        .summary-grid {
            display: grid;
            grid-template-columns: repeat(4, minmax(0, 1fr));
            gap: 18px;
            margin-bottom: 28px;
        }

        .summary-card {
            position: relative;
            overflow: hidden;
            padding: 23px;
            background: #fff;
            border: 1px solid #e5eaf1;
            border-radius: 12px;
            box-shadow: 0 2px 8px rgba(15, 23, 42, .035);
        }

        .summary-card::after {
            content: "";
            position: absolute;
            top: 0;
            left: 0;
            width: 4px;
            height: 100%;
        }

        .income-card::after {
            background: #16a34a;
        }

        .expense-card::after {
            background: #dc2626;
        }

        .balance-card::after {
            background: #2563eb;
        }

        .count-card::after {
            background: #9333ea;
        }

        .summary-label {
            display: flex;
            justify-content: space-between;
            align-items: center;
            gap: 8px;
            margin-bottom: 17px;
        }

        .summary-label p {
            margin: 0;
            color: #64748b;
            font-size: 13px;
            font-weight: 600;
        }

        .summary-icon {
            display: flex;
            align-items: center;
            justify-content: center;
            width: 38px;
            height: 38px;
            border-radius: 9px;
            font-size: 18px;
        }

        .income-icon {
            background: #dcfce7;
            color: #15803d;
        }

        .expense-icon {
            background: #fee2e2;
            color: #b91c1c;
        }

        .balance-icon {
            background: #dbeafe;
            color: #1d4ed8;
        }

        .count-icon {
            background: #f3e8ff;
            color: #7e22ce;
        }

        .summary-card h2 {
            margin: 0;
            color: #1e293b;
            font-size: clamp(20px, 2vw, 27px);
            font-weight: 700;
            overflow-wrap: anywhere;
        }

        .summary-description {
            margin: 10px 0 0;
            color: #94a3b8;
            font-size: 12px;
        }

        /* REPORT TABLES */

        .report-card {
            padding: 25px;
            margin-bottom: 25px;
            background: #fff;
            border: 1px solid #e5eaf1;
            border-radius: 12px;
            box-shadow: 0 2px 8px rgba(15, 23, 42, .035);
        }

        .report-card-heading {
            display: flex;
            justify-content: space-between;
            align-items: center;
            flex-wrap: wrap;
            gap: 12px;
            margin-bottom: 22px;
        }

        .report-card-heading h3 {
            margin: 0 0 6px;
            color: #1e293b;
            font-size: 18px;
        }

        .report-card-heading p {
            margin: 0;
            color: #64748b;
            font-size: 13px;
        }

        .approved-badge {
            display: inline-block;
            padding: 6px 12px;
            border-radius: 20px;
            background: #dcfce7;
            color: #166534;
            font-size: 11px;
            font-weight: 700;
        }

        .table-wrapper {
            width: 100%;
            overflow-x: auto;
        }

        .report-table {
            width: 100%;
            min-width: 600px;
            border-collapse: collapse;
        }

        .report-table th {
            padding: 14px 16px;
            background: #f8fafc;
            border-bottom: 1px solid #e2e8f0;
            color: #64748b;
            text-align: left;
            font-size: 11px;
            font-weight: 700;
            text-transform: uppercase;
            letter-spacing: .5px;
            white-space: nowrap;
        }

        .report-table td {
            padding: 15px 16px;
            border-bottom: 1px solid #f1f5f9;
            color: #475569;
            font-size: 13px;
        }

        .report-table tbody tr:hover {
            background: #f8fafc;
        }

        .category-name {
            color: #1e293b !important;
            font-weight: 600;
        }

        .type-badge {
            display: inline-block;
            padding: 5px 11px;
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

        .amount-cell {
            color: #1e293b !important;
            font-weight: 700;
            white-space: nowrap;
        }

        .positive-amount {
            color: #15803d !important;
        }

        .negative-amount {
            color: #b91c1c !important;
        }

        .empty-state {
            padding: 50px 20px !important;
            text-align: center;
            color: #94a3b8 !important;
        }

        .empty-state strong {
            display: block;
            margin-bottom: 6px;
            color: #475569;
            font-size: 15px;
        }

        .report-meta {
            margin-bottom: 16px;
            color: #64748b;
            font-size: 12px;
        }

        /* FOOTER */

        .report-footer {
            display: flex;
            justify-content: space-between;
            align-items: center;
            flex-wrap: wrap;
            gap: 12px;
            padding: 15px 0;
            color: #94a3b8;
            font-size: 12px;
        }

        .dashboard-link {
            color: #2563eb;
            text-decoration: none;
            font-weight: 600;
        }

        .dashboard-link:hover {
            text-decoration: underline;
        }

        /* RESPONSIVE */

        @media (max-width: 1100px) {
            .summary-grid {
                grid-template-columns: repeat(2, minmax(0, 1fr));
            }

            .filter-grid {
                grid-template-columns: repeat(2, minmax(0, 1fr));
            }
        }

        @media (max-width: 600px) {

            .summary-grid {
                grid-template-columns: 1fr;
                gap: 13px;
            }

            .filter-grid {
                grid-template-columns: 1fr;
            }

            .summary-card {
                padding: 20px;
            }

            .report-card,
            .filter-card {
                padding: 17px;
            }

            .page-heading {
                align-items: flex-start;
            }

            .heading-actions {
                width: 100%;
            }

            .heading-actions a,
            .heading-actions button {
                flex: 1;
            }

            .report-notice {
                align-items: flex-start;
            }

            .report-footer {
                align-items: flex-start;
                flex-direction: column;
            }

            .filter-actions {
                flex-direction: column;
            }

            .filter-actions a,
            .filter-actions button {
                width: 100%;
                box-sizing: border-box;
            }

        }

        /* PRINT */

        @media print {

            @page {
                size: A4 portrait;
                margin: 15mm;
            }

            body {
                background: #fff !important;
                color: #000 !important;
            }

            .main-content {
                margin: 0 !important;
                padding: 0 !important;
            }

            .report-page {
                max-width: none;
                width: 100%;
            }

            .heading-actions,
            .filter-card,
            .dashboard-link,
            .back-link,
            .print-button {
                display: none !important;
            }

            .report-notice,
            .summary-card,
            .report-card {
                box-shadow: none !important;
                break-inside: avoid;
            }

            .summary-grid {
                grid-template-columns: repeat(2, 1fr);
                gap: 10px;
            }

            .summary-card,
            .report-card {
                border: 1px solid #d1d5db;
            }

            .table-wrapper {
                overflow: visible;
            }

            .report-table {
                min-width: 0;
            }

            .report-table th,
            .report-table td {
                padding: 8px;
                font-size: 10px;
            }

            .report-footer {
                border-top: 1px solid #ddd;
            }

        }

    </style>

</head>

<body>

<div class="main-content">

    <section class="content report-page">

        <!-- PAGE HEADING -->

        <div class="page-heading">

            <div>

                <div class="breadcrumb">
                    <a href="../dashboard.php">Dashboard</a>
                    / Financial Reports
                </div>

                <h2>Financial Reports</h2>

                <p>Monitor the financial performance of your organization.</p>

            </div>

            <div class="heading-actions">

                <button
                    type="button"
                    class="print-button"
                    onclick="window.print()"
                >
                    🖨 Print Report
                </button>

                <a href="../dashboard.php" class="back-link">
                    ← Back to Dashboard
                </a>

            </div>

        </div>

        <!-- REPORT NOTICE -->

        <div class="report-notice">

            <span class="notice-icon">ⓘ</span>

            <div>
                <strong>Approved Transactions Only</strong>
                <br>
                All financial figures shown in this report are calculated
                from approved transactions. Pending and rejected transactions
                are excluded.
            </div>

        </div>

        <!-- FILTERS -->

        <section class="filter-card">

            <div class="filter-heading">

                <h3>Filter Financial Reports</h3>

                <p>
                    Select a date range and category to customize your report.
                </p>

            </div>

            <?php if ($filterError !== ''): ?>

                <div class="filter-error">
                    <?= reportEscape($filterError) ?>
                </div>

            <?php endif; ?>

            <form method="GET" action="index.php">

                <div class="filter-grid">

                    <div class="filter-group">

                        <label for="date_from">Start Date</label>

                        <input
                            type="date"
                            id="date_from"
                            name="date_from"
                            value="<?= reportEscape($dateFrom) ?>"
                        >

                    </div>

                    <div class="filter-group">

                        <label for="date_to">End Date</label>

                        <input
                            type="date"
                            id="date_to"
                            name="date_to"
                            value="<?= reportEscape($dateTo) ?>"
                        >

                    </div>

                    <div class="filter-group">

                        <label for="category_id">Category</label>

                        <select
                            id="category_id"
                            name="category_id"
                        >

                            <option value="0">All Categories</option>

                            <?php foreach ($categories as $category): ?>

                                <option
                                    value="<?= (int)$category['category_id'] ?>"
                                    <?= $categoryId === (int)$category['category_id'] ? 'selected' : '' ?>
                                >
                                    <?= reportEscape($category['category_name']) ?>
                                </option>

                            <?php endforeach; ?>

                        </select>

                    </div>

                    <div class="filter-group">

                        <label for="period">Financial Breakdown</label>

                        <select id="period" name="period">

                            <option
                                value="monthly"
                                <?= $period === 'monthly' ? 'selected' : '' ?>
                            >
                                Monthly
                            </option>

                            <option
                                value="yearly"
                                <?= $period === 'yearly' ? 'selected' : '' ?>
                            >
                                Yearly
                            </option>

                        </select>

                    </div>

                </div>

                <div class="filter-actions">

                    <button type="submit" class="filter-button">
                        Apply Filters
                    </button>

                    <a href="index.php" class="reset-button">
                        Reset Filters
                    </a>

                </div>

            </form>

        </section>

        <!-- FINANCIAL SUMMARY -->

        <section class="summary-grid">

            <div class="summary-card income-card">

                <div class="summary-label">

                    <p>Total Approved Income</p>

                    <span class="summary-icon income-icon">↗</span>

                </div>

                <h2>
                    ₱<?= number_format($totalIncome, 2) ?>
                </h2>

                <p class="summary-description">
                    Total approved organization income
                </p>

            </div>

            <div class="summary-card expense-card">

                <div class="summary-label">

                    <p>Total Approved Expenses</p>

                    <span class="summary-icon expense-icon">↘</span>

                </div>

                <h2>
                    ₱<?= number_format($totalExpenses, 2) ?>
                </h2>

                <p class="summary-description">
                    Total approved organization expenses
                </p>

            </div>

            <div class="summary-card balance-card">

                <div class="summary-label">

                    <p>Available Balance</p>

                    <span class="summary-icon balance-icon">₱</span>

                </div>

                <h2>
                    ₱<?= number_format($balance, 2) ?>
                </h2>

                <p class="summary-description">
                    Income minus approved expenses
                </p>

            </div>

            <div class="summary-card count-card">

                <div class="summary-label">

                    <p>Approved Transactions</p>

                    <span class="summary-icon count-icon">▤</span>

                </div>

                <h2>
                    <?= number_format($approvedCount) ?>
                </h2>

                <p class="summary-description">
                    Total approved financial records
                </p>

            </div>

        </section>

        <!-- CATEGORY REPORT -->

        <section class="report-card">

            <div class="report-card-heading">

                <div>

                    <h3>Approved Transactions by Category</h3>

                    <p>
                        Financial breakdown of approved income and expenses
                        by category.
                    </p>

                </div>

                <span class="approved-badge">
                    ✓ Approved Records
                </span>

            </div>

            <div class="report-meta">
                Selected category: <?= reportEscape($selectedCategoryName) ?>
            </div>

            <div class="table-wrapper">

                <table class="report-table">

                    <thead>

                        <tr>
                            <th>Category</th>
                            <th>Transaction Type</th>
                            <th>Total Amount</th>
                        </tr>

                    </thead>

                    <tbody>

                        <?php if (!empty($categoryRows)): ?>

                            <?php foreach ($categoryRows as $row): ?>

                                <?php
                                    $typeClass = $row['transaction_type'] === 'income'
                                        ? 'income-badge'
                                        : 'expense-badge';
                                ?>

                                <tr>

                                    <td class="category-name">
                                        <?= reportEscape($row['category_name']) ?>
                                    </td>

                                    <td>

                                        <span class="type-badge <?= $typeClass ?>">
                                            <?= reportEscape(ucfirst($row['transaction_type'])) ?>
                                        </span>

                                    </td>

                                    <td class="amount-cell">
                                        ₱<?= number_format((float)$row['category_total'], 2) ?>
                                    </td>

                                </tr>

                            <?php endforeach; ?>

                        <?php else: ?>

                            <tr>

                                <td colspan="3" class="empty-state">

                                    <strong>No Financial Records Available</strong>

                                    No approved transactions match the selected filters.

                                </td>

                            </tr>

                        <?php endif; ?>

                    </tbody>

                </table>

            </div>

        </section>

        <!-- MONTHLY / YEARLY REPORT -->

        <section class="report-card">

            <div class="report-card-heading">

                <div>

                    <h3>
                        <?= $period === 'yearly' ? 'Yearly' : 'Monthly' ?>
                        Financial Breakdown
                    </h3>

                    <p>
                        Approved income, expenses, and balance for each
                        <?= $period === 'yearly' ? 'year' : 'month' ?>.
                    </p>

                </div>

                <span class="approved-badge">
                    ✓ Approved Records
                </span>

            </div>

            <div class="table-wrapper">

                <table class="report-table">

                    <thead>

                        <tr>
                            <th><?= reportEscape($periodLabel) ?></th>
                            <th>Total Income</th>
                            <th>Total Expenses</th>
                            <th>Net Balance</th>
                            <th>Transactions</th>
                        </tr>

                    </thead>

                    <tbody>

                        <?php if (!empty($periodRows)): ?>

                            <?php foreach ($periodRows as $row): ?>

                                <?php
                                    $periodIncome = (float)$row['period_income'];
                                    $periodExpenses = (float)$row['period_expenses'];
                                    $periodBalance = $periodIncome - $periodExpenses;

                                    if ($period === 'monthly') {
                                        $displayPeriod = date(
                                            'F Y',
                                            strtotime($row['report_period'] . '-01')
                                        );
                                    } else {
                                        $displayPeriod = $row['report_period'];
                                    }
                                ?>

                                <tr>

                                    <td class="category-name">
                                        <?= reportEscape($displayPeriod) ?>
                                    </td>

                                    <td class="amount-cell positive-amount">
                                        ₱<?= number_format($periodIncome, 2) ?>
                                    </td>

                                    <td class="amount-cell negative-amount">
                                        ₱<?= number_format($periodExpenses, 2) ?>
                                    </td>

                                    <td class="amount-cell <?= $periodBalance >= 0 ? 'positive-amount' : 'negative-amount' ?>">
                                        ₱<?= number_format($periodBalance, 2) ?>
                                    </td>

                                    <td>
                                        <?= number_format((int)$row['period_count']) ?>
                                    </td>

                                </tr>

                            <?php endforeach; ?>

                        <?php else: ?>

                            <tr>

                                <td colspan="5" class="empty-state">

                                    <strong>No Periodic Records Available</strong>

                                    No approved transactions match the selected filters.

                                </td>

                            </tr>

                        <?php endif; ?>

                    </tbody>

                </table>

            </div>

        </section>

        <!-- FOOTER -->

        <div class="report-footer">

            <span>
                OrgFinance Financial Reporting System
                <br>
                Generated: <?= reportEscape($reportGenerated) ?>
            </span>

            <a href="../dashboard.php" class="dashboard-link">
                Return to Dashboard →
            </a>

        </div>

    </section>

</div>

<?php
$conn->close();
?>

</body>
</html>
