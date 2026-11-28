<?php

require_once __DIR__ . '/includes/session.php';
require_once __DIR__ . '/config/database.php';
require_once __DIR__ . '/includes/auth.php';
requireActiveAccount($conn);

// ==========================================
// AUTHENTICATION
// ==========================================

if (!isset($_SESSION['user_id'])) {
    header('Location: auth/login.php');
    exit;
}

$userId = (int) $_SESSION['user_id'];

$role = strtolower(trim((string) ($_SESSION['role'] ?? 'member')));

$fullName = trim((string) ($_SESSION['full_name'] ?? 'User'));

if ($fullName === '') {
    $fullName = 'User';
}

// ==========================================
// CSRF TOKEN
// ==========================================

if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

$csrfToken = $_SESSION['csrf_token'];

// ==========================================
// HELPERS
// ==========================================

$escape = static function ($value): string {
    return htmlspecialchars(
        (string) $value,
        ENT_QUOTES | ENT_SUBSTITUTE,
        'UTF-8'
    );
};

$formatCurrency = static function ($amount): string {
    return '₱' . number_format((float) $amount, 2);
};

$jsonForScript = static function ($value): string {
    $json = json_encode(
        $value,
        JSON_HEX_TAG
        | JSON_HEX_APOS
        | JSON_HEX_AMP
        | JSON_HEX_QUOT
        | JSON_INVALID_UTF8_SUBSTITUTE
    );

    return $json !== false ? $json : '[]';
};

// ==========================================
// ROLE INFORMATION
// ==========================================

$roleNames = [
    'treasurer' => 'Treasurer',
    'president' => 'President',
    'auditor'   => 'Auditor',
    'adviser'   => 'Adviser',
    'member'    => 'Member',
];

$roleName = $roleNames[$role] ?? ucfirst($role);

// ==========================================
// ROLE-BASED PERMISSIONS
// ==========================================

// President and Adviser can manage users.
$canManageUsers = in_array(
    $role,
    ['president', 'adviser'],
    true
);

// Treasurer manages financial records.
$canManageTransactions = ($role === 'treasurer');

// President, Auditor, and Adviser can approve transactions.
$canApproveTransactions = in_array(
    $role,
    ['president', 'auditor', 'adviser'],
    true
);

// All authenticated roles can view financial reports.
$canViewReports = true;

// All authenticated roles can view transactions.
// Members have read-only access.
$canViewTransactions = true;

$isMember = ($role === 'member');

// ==========================================
// DASHBOARD VARIABLES
// ==========================================

$totalIncome = 0;
$totalExpenses = 0;
$availableBalance = 0;

$pendingCount = 0;
$approvedCount = 0;

$recentTransactions = [];

$monthlyLabels = [];
$monthlyIncome = [];
$monthlyExpenses = [];

$dashboardError = false;

// ==========================================
// MONTH DEFINITIONS
// ==========================================

$monthNames = [
    1  => 'January',
    2  => 'February',
    3  => 'March',
    4  => 'April',
    5  => 'May',
    6  => 'June',
    7  => 'July',
    8  => 'August',
    9  => 'September',
    10 => 'October',
    11 => 'November',
    12 => 'December',
];

// Initialize all twelve months.
// This ensures the chart always displays January to December.

foreach ($monthNames as $monthNumber => $monthName) {

    $monthlyLabels[] = $monthName;
    $monthlyIncome[] = 0;
    $monthlyExpenses[] = 0;

}

// ==========================================
// FINANCIAL SUMMARY
// ==========================================

try {

    $summarySql = "
        SELECT

            COALESCE(
                SUM(
                    CASE
                        WHEN transaction_type = 'income'
                        THEN amount
                        ELSE 0
                    END
                ),
                0
            ) AS total_income,

            COALESCE(
                SUM(
                    CASE
                        WHEN transaction_type = 'expense'
                        THEN amount
                        ELSE 0
                    END
                ),
                0
            ) AS total_expenses

        FROM transactions

        WHERE status = 'approved'
    ";

    $summaryResult = $conn->query($summarySql);

    if ($summaryResult) {

        $summary = $summaryResult->fetch_assoc();

        $totalIncome = (float) (
            $summary['total_income'] ?? 0
        );

        $totalExpenses = (float) (
            $summary['total_expenses'] ?? 0
        );

        $availableBalance = $totalIncome - $totalExpenses;

    }

} catch (Throwable $e) {

    error_log(
        'Dashboard summary error: ' . $e->getMessage()
    );

    $dashboardError = true;

}

// ==========================================
// PENDING TRANSACTIONS
// ==========================================

try {

    $pendingSql = "
        SELECT COUNT(*) AS pending_count

        FROM transactions

        WHERE status IN (
            'pending_president',
            'pending_auditor',
            'pending_adviser'
        )
    ";

    $pendingResult = $conn->query($pendingSql);

    if ($pendingResult) {

        $pendingData = $pendingResult->fetch_assoc();

        $pendingCount = (int) (
            $pendingData['pending_count'] ?? 0
        );

    }

} catch (Throwable $e) {

    error_log(
        'Dashboard pending error: ' . $e->getMessage()
    );

    $dashboardError = true;

}

// ==========================================
// APPROVED TRANSACTIONS
// ==========================================

try {

    $approvedSql = "
        SELECT COUNT(*) AS approved_count

        FROM transactions

        WHERE status = 'approved'
    ";

    $approvedResult = $conn->query($approvedSql);

    if ($approvedResult) {

        $approvedData = $approvedResult->fetch_assoc();

        $approvedCount = (int) (
            $approvedData['approved_count'] ?? 0
        );

    }

} catch (Throwable $e) {

    error_log(
        'Dashboard approved error: ' . $e->getMessage()
    );

    $dashboardError = true;

}

// ==========================================
// RECENT TRANSACTIONS
// ==========================================

// All authenticated roles can view transactions.
// Members can only view them through read-only pages.
//
// Actual editing and deletion permissions must also
// be enforced inside the transaction management pages.

try {

    $recentSql = "
        SELECT
            transaction_id,
            transaction_type,
            amount,
            description,
            transaction_date,
            status

        FROM transactions

        ORDER BY
            transaction_date DESC,
            transaction_id DESC

        LIMIT 6
    ";

    $recentResult = $conn->query($recentSql);

    if ($recentResult) {

        while ($row = $recentResult->fetch_assoc()) {

            $recentTransactions[] = $row;

        }

    }

} catch (Throwable $e) {

    error_log(
        'Dashboard recent transactions error: ' . $e->getMessage()
    );

    $dashboardError = true;

}

// ==========================================
// MONTHLY FINANCIAL ANALYTICS
// ==========================================

try {

    $monthlySql = "
        SELECT

            MONTH(transaction_date) AS month_number,

            COALESCE(
                SUM(
                    CASE
                        WHEN transaction_type = 'income'
                        THEN amount
                        ELSE 0
                    END
                ),
                0
            ) AS income_total,

            COALESCE(
                SUM(
                    CASE
                        WHEN transaction_type = 'expense'
                        THEN amount
                        ELSE 0
                    END
                ),
                0
            ) AS expense_total

        FROM transactions

        WHERE status = 'approved'

          AND YEAR(transaction_date) = YEAR(CURDATE())

        GROUP BY MONTH(transaction_date)

        ORDER BY MONTH(transaction_date)
    ";

    $monthlyResult = $conn->query($monthlySql);

    if ($monthlyResult) {

        while ($row = $monthlyResult->fetch_assoc()) {

            $monthNumber = (int) $row['month_number'];

            // Convert month number to zero-based array index.
            $index = $monthNumber - 1;

            if ($index >= 0 && $index < 12) {

                $monthlyIncome[$index] = (float) (
                    $row['income_total']
                );

                $monthlyExpenses[$index] = (float) (
                    $row['expense_total']
                );

            }

        }

    }

} catch (Throwable $e) {

    error_log(
        'Dashboard monthly chart error: ' . $e->getMessage()
    );

    $dashboardError = true;

}

// ==========================================
// TRANSACTION DISPLAY
// ==========================================

$statusLabels = [
    'pending_president' => 'Pending President',
    'pending_auditor'   => 'Pending Auditor',
    'pending_adviser'   => 'Pending Adviser',
    'approved'          => 'Approved',
    'rejected'          => 'Rejected',
];

$statusClasses = [
    'pending_president' => 'pending',
    'pending_auditor'   => 'pending',
    'pending_adviser'   => 'pending',
    'approved'          => 'approved',
    'rejected'          => 'rejected',
];

$typeLabels = [
    'income'  => 'Income',
    'expense' => 'Expense',
];

// ==========================================
// NAVIGATION
// ==========================================

$navigation = [

    [
        'label' => 'Dashboard',
        'url'   => 'dashboard.php',
        'icon'  => '⌂',
        'show'  => true,
    ],

    [
        'label' => 'User Management',
        'url'   => 'users/index.php',
        'icon'  => '♙',
        'show'  => $canManageUsers,
    ],

    [
        'label' => 'Category Management',
        'url'   => 'categories/index.php',
        'icon'  => '▤',
        'show'  => $canManageTransactions,
    ],

    [
        'label' => 'Transaction Management',
        'url'   => 'transactions/index.php',
        'icon'  => '⇄',
        'show'  => $canViewTransactions,
    ],

    [
        'label' => 'Budget Management',
        'url'   => 'budgets/index.php',
        'icon'  => '▣',
        'show'  => $canManageTransactions,
    ],

    [
        'label' => 'Receipt Management',
        'url'   => 'receipts/index.php',
        'icon'  => '▧',
        'show'  => $canManageTransactions,
    ],

    [
        'label' => 'Transaction Approvals',
        'url'   => 'approvals/index.php',
        'icon'  => '✓',
        'show'  => $canApproveTransactions,
    ],

    [
        'label' => 'Financial Reports',
        'url'   => 'reports/index.php',
        'icon'  => '▥',
        'show'  => $canViewReports,
    ],

    [
        'label' => 'My Profile',
        'url'   => 'account/profile.php',
        'icon'  => '⚙',
        'show'  => true,
    ],

];

// ==========================================
// DATE DISPLAY
// ==========================================

$currentDate = date('F d, Y');
$currentYear = date('Y');

?>

<!DOCTYPE html>
<html lang="en">

<head>

    <meta charset="UTF-8">

    <meta
        name="viewport"
        content="width=device-width, initial-scale=1.0"
    >

    <meta
        name="description"
        content="OrgFinance Organizational Financial Management Dashboard"
    >

    <title>Dashboard | OrgFinance</title>

    <link
        rel="stylesheet"
        href="assets/css/style.css"
    >

    <style>

        :root {
            --navy: #14243b;
            --navy-light: #203854;
            --gold: #d5a940;
            --gold-light: #f4df9b;
            --white: #ffffff;
            --bg: #f4f6f9;
            --text: #26364a;
            --muted: #7a8798;
            --border: #e6eaf0;
            --green: #1b8c61;
            --red: #c74444;
        }

        * {
            box-sizing: border-box;
        }

        body {
            margin: 0;
            font-family: Arial, Helvetica, sans-serif;
            background: var(--bg);
            color: var(--text);
        }

        /* ==================================
           MAIN LAYOUT
        ================================== */

        .layout {
            display: flex;
            min-height: 100vh;
        }

        /* ==================================
           SIDEBAR
        ================================== */

        .sidebar {
            width: 255px;
            background: var(--navy);
            color: white;
            padding: 24px 16px;
            display: flex;
            flex-direction: column;
            flex-shrink: 0;
        }

        .brand {
            display: flex;
            align-items: center;
            gap: 12px;
            padding: 5px 10px 28px;
            border-bottom: 1px solid rgba(255,255,255,.12);
            margin-bottom: 25px;
        }

        .brand img {
            width: 44px;
            height: 44px;
            object-fit: contain;
        }

        .brand-text h2 {
            font-size: 19px;
            margin: 0;
            color: white;
        }

        .brand-text span {
            font-size: 11px;
            color: var(--gold-light);
            letter-spacing: 1px;
        }

        .nav-label {
            font-size: 10px;
            color: #aab8c9;
            text-transform: uppercase;
            letter-spacing: 1.5px;
            margin: 0 10px 12px;
        }

        .navigation {
            display: flex;
            flex-direction: column;
            gap: 5px;
        }

        .navigation a {
            display: flex;
            align-items: center;
            gap: 12px;
            padding: 12px;
            border-radius: 8px;
            color: #dce5ef;
            text-decoration: none;
            font-size: 13px;
            transition: background .2s, color .2s;
        }

        .navigation a:hover {
            background: var(--navy-light);
            color: white;
        }

        .navigation a.active {
            background: var(--gold);
            color: var(--navy);
            font-weight: bold;
        }

        .nav-icon {
            width: 22px;
            text-align: center;
            font-size: 17px;
        }

        .sidebar-bottom {
            margin-top: auto;
            padding-top: 25px;
        }

        .user-box {
            padding: 13px;
            background: rgba(255,255,255,.07);
            border-radius: 10px;
            margin-bottom: 12px;
        }

        .user-box strong {
            display: block;
            font-size: 13px;
            margin-bottom: 5px;
        }

        .user-box span {
            font-size: 11px;
            color: var(--gold-light);
        }

        .logout-btn {
            display: block;
            width: 100%;
            border: 1px solid rgba(255,255,255,.15);
            background: transparent;
            color: white;
            padding: 11px;
            border-radius: 8px;
            cursor: pointer;
        }

        .logout-btn:hover {
            background: rgba(255,255,255,.08);
        }

        /* ==================================
           MAIN CONTENT
        ================================== */

        .main-content {
            flex: 1;
            min-width: 0;
            padding: 28px 35px;
        }

        .topbar {
            display: flex;
            align-items: center;
            justify-content: space-between;
            margin-bottom: 28px;
            gap: 15px;
        }

        .topbar h1 {
            margin: 0;
            font-size: 25px;
            color: var(--navy);
        }

        .topbar-date {
            color: var(--muted);
            font-size: 13px;
        }

        /* ==================================
           WELCOME SECTION
        ================================== */

        .welcome {
            background: linear-gradient(
                120deg,
                #14243b,
                #294667
            );

            padding: 28px;
            border-radius: 15px;
            color: white;
            margin-bottom: 25px;
            position: relative;
            overflow: hidden;
        }

        .welcome::after {
            content: "";
            position: absolute;
            width: 170px;
            height: 170px;
            right: -40px;
            top: -55px;
            border-radius: 50%;
            border: 28px solid rgba(213,169,64,.13);
        }

        .welcome h2 {
            margin: 0 0 8px;
            font-size: 23px;
        }

        .welcome p {
            margin: 0;
            font-size: 13px;
            color: #d5dfeb;
            max-width: 600px;
            line-height: 1.6;
        }

        .welcome-role {
            display: inline-block;
            margin-top: 15px;
            background: var(--gold);
            color: var(--navy);
            padding: 6px 11px;
            border-radius: 20px;
            font-size: 11px;
            font-weight: bold;
        }

        /* ==================================
           SUMMARY CARDS
        ================================== */

        .summary-grid {
            display: grid;
            grid-template-columns: repeat(3, minmax(0, 1fr));
            gap: 18px;
            margin-bottom: 25px;
        }

        .summary-card {
            background: white;
            border-radius: 13px;
            padding: 22px;
            border: 1px solid var(--border);
            box-shadow: 0 3px 12px rgba(20,36,59,.03);
        }

        .summary-card.balance {
            border-top: 4px solid var(--gold);
        }

        .summary-card.pending {
            border-top: 4px solid #e4a13c;
        }

        .summary-card.approved {
            border-top: 4px solid var(--green);
        }

        .card-label {
            color: var(--muted);
            font-size: 12px;
            margin-bottom: 12px;
        }

        .card-value {
            font-size: 25px;
            font-weight: bold;
            color: var(--navy);
            word-break: break-word;
        }

        .card-footer {
            font-size: 11px;
            color: var(--muted);
            margin-top: 10px;
        }

        /* ==================================
           PANELS
        ================================== */

        .panel {
            background: white;
            border: 1px solid var(--border);
            border-radius: 13px;
            margin-bottom: 22px;
            overflow: hidden;
        }

        .panel-header {
            padding: 18px 22px;
            border-bottom: 1px solid var(--border);
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 12px;
        }

        .panel-header h3 {
            margin: 0;
            font-size: 16px;
            color: var(--navy);
        }

        .panel-header a {
            color: #997319;
            text-decoration: none;
            font-size: 12px;
            font-weight: bold;
        }

        .panel-body {
            padding: 0;
        }

        /* ==================================
           RECENT ACTIVITIES
        ================================== */

        .activity-row {
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 15px;
            padding: 16px 22px;
            border-bottom: 1px solid #f0f2f5;
        }

        .activity-row:last-child {
            border-bottom: none;
        }

        .activity-info {
            min-width: 0;
        }

        .activity-description {
            font-size: 13px;
            font-weight: bold;
            color: var(--text);
            margin-bottom: 5px;
            overflow-wrap: anywhere;
        }

        .activity-meta {
            font-size: 11px;
            color: var(--muted);
        }

        .activity-right {
            text-align: right;
            flex-shrink: 0;
        }

        .activity-amount {
            font-size: 13px;
            font-weight: bold;
            margin-bottom: 7px;
        }

        .income-amount {
            color: var(--green);
        }

        .expense-amount {
            color: var(--red);
        }

        /* ==================================
           STATUS BADGES
        ================================== */

        .status {
            display: inline-block;
            padding: 5px 9px;
            border-radius: 20px;
            font-size: 10px;
            font-weight: bold;
        }

        .status.pending {
            background: #fff3dc;
            color: #996516;
        }

        .status.approved {
            background: #e3f5ed;
            color: #19784f;
        }

        .status.rejected {
            background: #fde9e9;
            color: #b43737;
        }

        /* ==================================
           EMPTY AND ERROR STATES
        ================================== */

        .empty-state {
            padding: 40px 20px;
            text-align: center;
            color: var(--muted);
            font-size: 13px;
        }

        .error-message {
            margin-bottom: 20px;
            padding: 13px 16px;
            background: #fff0f0;
            color: #a33333;
            border: 1px solid #f3d0d0;
            border-radius: 9px;
            font-size: 13px;
        }

        /* ==================================
           QUICK LINKS
        ================================== */

        .quick-links {
            display: grid;
            grid-template-columns: repeat(3, minmax(0, 1fr));
            gap: 15px;
            margin-bottom: 22px;
        }

        .quick-link {
            background: white;
            padding: 18px;
            border: 1px solid var(--border);
            border-radius: 11px;
            text-decoration: none;
            color: var(--navy);
            transition: transform .2s, box-shadow .2s;
        }

        .quick-link:hover {
            transform: translateY(-2px);
            box-shadow: 0 5px 15px rgba(20,36,59,.07);
        }

        .quick-link strong {
            display: block;
            font-size: 13px;
            margin-bottom: 6px;
        }

        .quick-link span {
            font-size: 11px;
            color: var(--muted);
        }

        /* ==================================
           CHART
        ================================== */

        .chart-container {
            position: relative;
            height: 350px;
            width: 100%;
        }

        /* ==================================
           RESPONSIVE DESIGN
        ================================== */

        @media (max-width: 1050px) {

            .sidebar {
                width: 220px;
            }

            .main-content {
                padding: 25px;
            }

            .summary-grid {
                grid-template-columns: repeat(2, minmax(0, 1fr));
            }

            .summary-card.balance {
                grid-column: 1 / -1;
            }

        }

        @media (max-width: 760px) {

            .layout {
                flex-direction: column;
            }

            .sidebar {
                width: 100%;
                padding: 15px;
            }

            .brand {
                margin-bottom: 15px;
                padding-bottom: 15px;
            }

            .navigation {
                display: grid;
                grid-template-columns: repeat(2, minmax(0, 1fr));
            }

            .navigation a {
                font-size: 12px;
                padding: 10px;
            }

            .sidebar-bottom {
                margin-top: 15px;
                padding-top: 10px;
            }

            .main-content {
                padding: 20px 15px;
            }

            .summary-grid {
                grid-template-columns: 1fr;
            }

            .summary-card.balance {
                grid-column: auto;
            }

            .quick-links {
                grid-template-columns: 1fr;
            }

            .topbar {
                align-items: flex-start;
                flex-direction: column;
            }

            .activity-row {
                padding: 14px;
            }

            .chart-container {
                height: 280px;
            }

        }

        @media (max-width: 420px) {

            .navigation {
                grid-template-columns: 1fr;
            }

            .card-value {
                font-size: 22px;
            }

            .welcome {
                padding: 22px;
            }

            .welcome h2 {
                font-size: 20px;
            }

            .activity-row {
                align-items: flex-start;
                flex-direction: column;
            }

            .activity-right {
                text-align: left;
            }

        }

    </style>

</head>

<body>

<div class="layout">

    <!-- ==================================
         SIDEBAR
    ================================== -->

    <aside class="sidebar">

        <div class="brand">

            <img
                src="assets/images/orgfinance-logo.png"
                alt="OrgFinance Logo"
            >

            <div class="brand-text">

                <h2>OrgFinance</h2>

                <span>FINANCIAL MANAGEMENT</span>

            </div>

        </div>

        <p class="nav-label">Main Menu</p>

        <nav class="navigation">

            <?php foreach ($navigation as $item): ?>

                <?php if ($item['show']): ?>

                    <a
                        href="<?= $escape($item['url']) ?>"
                        class="<?= $item['label'] === 'Dashboard' ? 'active' : '' ?>"
                        <?= $item['label'] === 'Dashboard' ? 'aria-current="page"' : '' ?>
                    >

                        <span class="nav-icon">
                            <?= $escape($item['icon']) ?>
                        </span>

                        <span>
                            <?= $escape($item['label']) ?>
                        </span>

                    </a>

                <?php endif; ?>

            <?php endforeach; ?>

        </nav>

        <!-- USER INFORMATION -->

        <div class="sidebar-bottom">

            <div class="user-box">

                <strong>
                    <?= $escape($fullName) ?>
                </strong>

                <span>
                    <?= $escape($roleName) ?>
                </span>

            </div>

            <!-- LOGOUT -->

            <form
                action="auth/logout.php"
                method="POST"
            >

                <input
                    type="hidden"
                    name="csrf_token"
                    value="<?= $escape($csrfToken) ?>"
                >

                <button
                    type="submit"
                    class="logout-btn"
                >
                    Logout
                </button>

            </form>

        </div>

    </aside>

    <!-- ==================================
         MAIN CONTENT
    ================================== -->

    <main class="main-content">

        <!-- TOP BAR -->

        <div class="topbar">

            <h1>Dashboard</h1>

            <div class="topbar-date">
                <?= $escape($currentDate) ?>
            </div>

        </div>

        <!-- ==================================
             WELCOME SECTION
        ================================== -->

        <section class="welcome">

            <h2>
                Welcome, <?= $escape($fullName) ?>!
            </h2>

            <p>
                Welcome to OrgFinance. Monitor organizational finances,
                track transactions, manage budgets, and review financial
                activities in one place.
            </p>

            <span class="welcome-role">
                <?= $escape($roleName) ?> Account
            </span>

        </section>

        <!-- DATABASE ERROR -->

        <?php if ($dashboardError): ?>

            <div class="error-message">

                Some dashboard information could not be loaded.

                Please check the database connection and try again.

            </div>

        <?php endif; ?>

        <!-- ==================================
             FINANCIAL SUMMARY CARDS
        ================================== -->

        <section class="summary-grid">

            <!-- AVAILABLE BALANCE -->

            <div class="summary-card balance">

                <div class="card-label">
                    Available Balance
                </div>

                <div class="card-value">
                    <?= $escape($formatCurrency($availableBalance)) ?>
                </div>

                <div class="card-footer">
                    Approved income minus approved expenses
                </div>

            </div>

            <!-- PENDING TRANSACTIONS -->

            <div class="summary-card pending">

                <div class="card-label">
                    Pending Transactions
                </div>

                <div class="card-value">
                    <?= number_format($pendingCount) ?>
                </div>

                <div class="card-footer">
                    Awaiting approval
                </div>

            </div>

            <!-- APPROVED TRANSACTIONS -->

            <div class="summary-card approved">

                <div class="card-label">
                    Approved Transactions
                </div>

                <div class="card-value">
                    <?= number_format($approvedCount) ?>
                </div>

                <div class="card-footer">
                    Successfully approved
                </div>

            </div>

        </section>

        <!-- ==================================
             ROLE-BASED QUICK LINKS
        ================================== -->

        <section class="quick-links">

            <?php if ($canManageTransactions): ?>

                <!-- TREASURER -->

                <a
                    href="transactions/add.php"
                    class="quick-link"
                >

                    <strong>＋ Add Transaction</strong>

                    <span>
                        Record new income or expenses
                    </span>

                </a>

                <a
                    href="budgets/index.php"
                    class="quick-link"
                >

                    <strong>▣ Manage Budgets</strong>

                    <span>
                        Monitor allocated budgets
                    </span>

                </a>

                <a
                    href="receipts/index.php"
                    class="quick-link"
                >

                    <strong>▧ Manage Receipts</strong>

                    <span>
                        Review financial documents
                    </span>

                </a>

            <?php elseif ($canApproveTransactions): ?>

                <!-- PRESIDENT, AUDITOR, ADVISER -->

                <a
                    href="approvals/index.php"
                    class="quick-link"
                >

                    <strong>✓ Review Transactions</strong>

                    <span>
                        Review transactions awaiting your approval
                    </span>

                </a>

                <a
                    href="reports/index.php"
                    class="quick-link"
                >

                    <strong>▥ Financial Reports</strong>

                    <span>
                        View financial summaries
                    </span>

                </a>

                <a
                    href="account/profile.php"
                    class="quick-link"
                >

                    <strong>⚙ My Profile</strong>

                    <span>
                        Update account information
                    </span>

                </a>

            <?php else: ?>

                <!-- MEMBERS -->

                <a
                    href="transactions/index.php"
                    class="quick-link"
                >

                    <strong>⇄ View Transactions</strong>

                    <span>
                        Browse financial transactions (Read-only)
                    </span>

                </a>

                <a
                    href="reports/index.php"
                    class="quick-link"
                >

                    <strong>▥ Financial Reports</strong>

                    <span>
                        View organizational financial reports
                    </span>

                </a>

                <a
                    href="account/profile.php"
                    class="quick-link"
                >

                    <strong>⚙ My Profile</strong>

                    <span>
                        Update account information
                    </span>

                </a>

            <?php endif; ?>

        </section>

        <!-- ==================================
             RECENT FINANCIAL ACTIVITIES
        ================================== -->

        <section class="panel">

            <div class="panel-header">

                <h3>Recent Financial Activities</h3>

                <a href="transactions/index.php">
                    View Transactions →
                </a>

            </div>

            <div class="panel-body">

                <?php if (empty($recentTransactions)): ?>

                    <div class="empty-state">

                        <p>
                            No financial transactions recorded yet.
                        </p>

                    </div>

                <?php else: ?>

                    <?php foreach ($recentTransactions as $transaction): ?>

                        <?php

                        $type = (string) $transaction['transaction_type'];

                        $status = (string) $transaction['status'];

                        $statusLabel = $statusLabels[$status]
                            ?? ucfirst($status);

                        $statusClass = $statusClasses[$status]
                            ?? 'pending';

                        $typeLabel = $typeLabels[$type]
                            ?? ucfirst($type);

                        $amountClass = $type === 'income'
                            ? 'income-amount'
                            : ($type === 'expense' ? 'expense-amount' : '');

                        $amountPrefix = $type === 'income'
                            ? '+ '
                            : ($type === 'expense' ? '- ' : '');

                        $description = trim(
                            (string) ($transaction['description'] ?? '')
                        );

                        if ($description === '') {

                            $description = 'Transaction #'
                                . (int) $transaction['transaction_id'];

                        }

                        $transactionDate = strtotime(
                            (string) $transaction['transaction_date']
                        );

                        $formattedDate = $transactionDate !== false
                            ? date('M d, Y', $transactionDate)
                            : 'Date unavailable';

                        ?>

                        <div class="activity-row">

                            <div class="activity-info">

                                <div class="activity-description">

                                    <?= $escape($description) ?>

                                </div>

                                <div class="activity-meta">

                                    <?= $escape($typeLabel) ?>

                                    &middot;

                                    <?= $escape($formattedDate) ?>

                                </div>

                            </div>

                            <div class="activity-right">

                                <div class="activity-amount <?= $escape($amountClass) ?>">

                                    <?= $escape($amountPrefix) ?>

                                    <?= $escape(
                                        $formatCurrency($transaction['amount'])
                                    ) ?>

                                </div>

                                <span class="status <?= $escape($statusClass) ?>">

                                    <?= $escape($statusLabel) ?>

                                </span>

                            </div>

                        </div>

                    <?php endforeach; ?>

                <?php endif; ?>

            </div>

        </section>

        <!-- ==================================
             FINANCIAL SUMMARY
        ================================== -->

        <section class="panel">

            <div class="panel-header">

                <h3>Financial Summary</h3>

                <a href="reports/index.php">
                    View Reports →
                </a>

            </div>

            <div class="panel-body">

                <!-- TOTAL INCOME -->

                <div class="activity-row">

                    <div class="activity-info">

                        <div class="activity-description">
                            Total Approved Income
                        </div>

                        <div class="activity-meta">
                            All approved income transactions
                        </div>

                    </div>

                    <div class="activity-right">

                        <div class="activity-amount income-amount">

                            + <?= $escape(
                                $formatCurrency($totalIncome)
                            ) ?>

                        </div>

                    </div>

                </div>

                <!-- TOTAL EXPENSES -->

                <div class="activity-row">

                    <div class="activity-info">

                        <div class="activity-description">
                            Total Approved Expenses
                        </div>

                        <div class="activity-meta">
                            All approved expense transactions
                        </div>

                    </div>

                    <div class="activity-right">

                        <div class="activity-amount expense-amount">

                            - <?= $escape(
                                $formatCurrency($totalExpenses)
                            ) ?>

                        </div>

                    </div>

                </div>

                <!-- AVAILABLE BALANCE -->

                <div class="activity-row">

                    <div class="activity-info">

                        <div class="activity-description">
                            Net Available Balance
                        </div>

                        <div class="activity-meta">
                            Approved income minus expenses
                        </div>

                    </div>

                    <div class="activity-right">

                        <div class="activity-amount">

                            <?= $escape(
                                $formatCurrency($availableBalance)
                            ) ?>

                        </div>

                    </div>

                </div>

            </div>

        </section>

        <!-- ==================================
             FINANCIAL ANALYTICS
        ================================== -->

        <section class="panel">

            <div class="panel-header">

                <h3>Financial Analytics</h3>

                <span style="font-size:12px;color:#7a8798;">

                    <?= $escape($currentYear) ?> Overview

                </span>

            </div>

            <div class="panel-body" style="padding:20px;">

                <div class="chart-container">

                    <canvas id="monthlyFinancialChart"></canvas>

                </div>

            </div>

        </section>

        <!-- ==================================
             FOOTER
        ================================== -->

        <footer
            style="
                text-align:center;
                color:#98a2b3;
                font-size:11px;
                padding:10px 0 20px;
            "
        >

            OrgFinance &copy; <?= $escape($currentYear) ?>

            — Financial Management System

        </footer>

    </main>

</div>

<!-- ==================================
     CHART.JS
================================== -->

<script src="https://cdn.jsdelivr.net/npm/chart.js"></script>

<script>

document.addEventListener('DOMContentLoaded', function () {

    const chartElement = document.getElementById(
        'monthlyFinancialChart'
    );

    if (!chartElement) {
        return;
    }

    // PHP DATA

    const labels = <?= $jsonForScript($monthlyLabels) ?>;

    const incomeData = <?= $jsonForScript($monthlyIncome) ?>;

    const expenseData = <?= $jsonForScript($monthlyExpenses) ?>;

    // CHECK CHART.JS

    if (typeof Chart === 'undefined') {

        console.error('Chart.js failed to load.');

        return;

    }

    // FINANCIAL CHART

    new Chart(chartElement, {

        type: 'bar',

        data: {

            labels: labels,

            datasets: [

                {

                    label: 'Income',

                    data: incomeData,

                    backgroundColor: '#1b8c61',

                    borderRadius: 6,

                    barPercentage: 0.65

                },

                {

                    label: 'Expenses',

                    data: expenseData,

                    backgroundColor: '#c74444',

                    borderRadius: 6,

                    barPercentage: 0.65

                }

            ]

        },

        options: {

            responsive: true,

            maintainAspectRatio: false,

            plugins: {

                legend: {

                    position: 'top'

                },

                tooltip: {

                    callbacks: {

                        label: function (context) {

                            const value = Number(
                                context.raw || 0
                            );

                            return context.dataset.label + ': ₱' +

                                value.toLocaleString('en-PH', {

                                    minimumFractionDigits: 2,

                                    maximumFractionDigits: 2

                                });

                        }

                    }

                }

            },

            scales: {

                x: {

                    grid: {

                        display: false

                    }

                },

                y: {

                    beginAtZero: true,

                    ticks: {

                        callback: function (value) {

                            return '₱' +

                                Number(value).toLocaleString('en-PH');

                        }

                    }

                }

            }

        }

    });

});

</script>

</body>

</html>