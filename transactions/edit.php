
<?php

require_once __DIR__ . '/../includes/session.php';
require_once __DIR__ . '/../config/database.php';
require_once __DIR__ . '/../includes/auth.php';

requireActiveAccount($conn);

// ==========================================
// AUTHENTICATION
// ==========================================

$userId = filter_var(
    $_SESSION['user_id'] ?? null,
    FILTER_VALIDATE_INT,
    ['options' => ['min_range' => 1]]
);

if ($userId === false || $userId === null) {
    header('Location: ../auth/login.php');
    exit;
}

try {
    $userStmt = $conn->prepare(
        "SELECT role, account_status
         FROM users
         WHERE user_id = ?
         LIMIT 1"
    );

    $userStmt->bind_param('i', $userId);
    $userStmt->execute();
    $userStmt->bind_result($currentRole, $accountStatus);

    $userFound = $userStmt->fetch();
    $userStmt->close();

    if (
        !$userFound ||
        $accountStatus !== 'active' ||
        $currentRole !== 'treasurer'
    ) {
        header('Location: ../dashboard.php');
        exit;
    }

    $_SESSION['role'] = $currentRole;

} catch (Throwable $e) {
    error_log('[OrgFinance Edit Authentication Error] ' . $e->getMessage());
    http_response_code(500);
    exit('Unable to verify your account. Please try again later.');
}

// ==========================================
// HELPER FUNCTIONS
// ==========================================

if (!function_exists('escapeHtml')) {
    function escapeHtml($value): string
    {
        return htmlspecialchars(
            (string) $value,
            ENT_QUOTES | ENT_SUBSTITUTE,
            'UTF-8'
        );
    }
}

if (!function_exists('transactionStringLength')) {
    function transactionStringLength(string $value): int
    {
        if (function_exists('mb_strlen')) {
            return mb_strlen($value, 'UTF-8');
        }

        $length = preg_match_all('/./us', $value, $matches);

        return $length === false ? strlen($value) : $length;
    }
}

// ==========================================
// VALIDATE TRANSACTION ID
// ==========================================

$transactionIdRaw = $_GET['id'] ?? $_POST['transaction_id'] ?? '';

if (
    !is_string($transactionIdRaw) &&
    !is_int($transactionIdRaw)
) {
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
// INITIALIZE FORM VALUES
// ==========================================

$errors = [];

$transactionType = 'expense';
$categoryId = '';
$budgetId = '';
$amount = '';
$description = '';
$transactionDate = '';

$successMessage = (
    isset($_GET['updated']) &&
    $_GET['updated'] === '1'
)
    ? 'Transaction successfully updated.'
    : '';

// ==========================================
// LOAD TRANSACTION
// ==========================================

$transaction = null;

try {
    $transactionStmt = $conn->prepare(
        "SELECT
            transaction_id,
            category_id,
            budget_id,
            transaction_type,
            amount,
            description,
            transaction_date,
            status
         FROM transactions
         WHERE transaction_id = ?
         LIMIT 1"
    );

    $transactionStmt->bind_param('i', $transactionId);
    $transactionStmt->execute();

    $transactionStmt->bind_result(
        $loadedTransactionId,
        $loadedCategoryId,
        $loadedBudgetId,
        $loadedTransactionType,
        $loadedAmount,
        $loadedDescription,
        $loadedTransactionDate,
        $loadedStatus
    );

    if ($transactionStmt->fetch()) {
        $transaction = [
            'transaction_id' => $loadedTransactionId,
            'category_id' => $loadedCategoryId,
            'budget_id' => $loadedBudgetId,
            'transaction_type' => $loadedTransactionType,
            'amount' => $loadedAmount,
            'description' => $loadedDescription,
            'transaction_date' => $loadedTransactionDate,
            'status' => $loadedStatus
        ];
    }

    $transactionStmt->close();

} catch (Throwable $e) {
    error_log('[OrgFinance Edit Load Error] ' . $e->getMessage());
    http_response_code(500);
    exit('Unable to load the transaction.');
}

if (!$transaction) {
    http_response_code(404);
    exit('Transaction not found. <a href="index.php">Back to Transactions</a>');
}

if ($transaction['status'] !== 'pending_president') {
    http_response_code(403);
    exit('Only transactions pending President approval can be edited. <a href="index.php">Back to Transactions</a>');
}

// ==========================================
// POPULATE FORM
// ==========================================

$transactionType = (string) $transaction['transaction_type'];
$categoryId = (string) $transaction['category_id'];
$budgetId = $transaction['budget_id'] === null
    ? ''
    : (string) $transaction['budget_id'];

$amount = (string) $transaction['amount'];
$description = (string) $transaction['description'];
$transactionDate = (string) $transaction['transaction_date'];

// ==========================================
// PROCESS FORM
// ==========================================

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    $postedToken = $_POST['csrf_token'] ?? null;

    if (
        !is_string($postedToken) ||
        !validateCsrfToken($postedToken)
    ) {
        $errors[] = 'Your session token is invalid or expired. Please refresh the page.';
    }

    $transactionType = $_POST['transaction_type'] ?? '';
    $categoryIdRaw = $_POST['category_id'] ?? '';
    $budgetIdRaw = $_POST['budget_id'] ?? '';
    $amount = $_POST['amount'] ?? '';
    $description = $_POST['description'] ?? '';
    $transactionDate = $_POST['transaction_date'] ?? '';

    $fields = [
        'transactionType',
        'categoryIdRaw',
        'budgetIdRaw',
        'amount',
        'description',
        'transactionDate'
    ];

    foreach ($fields as $fieldName) {
        if (!is_string($$fieldName)) {
            $$fieldName = '';
        }

        $$fieldName = trim($$fieldName);
    }

    if (!in_array($transactionType, ['income', 'expense'], true)) {
        $errors[] = 'Please select a valid transaction type.';
    }

    $categoryId = filter_var(
        $categoryIdRaw,
        FILTER_VALIDATE_INT,
        ['options' => ['min_range' => 1]]
    );

    if ($categoryId === false) {
        $errors[] = 'Please select a valid category.';
        $categoryId = 0;
    }

    $budgetId = null;

    if ($budgetIdRaw !== '') {
        $validatedBudgetId = filter_var(
            $budgetIdRaw,
            FILTER_VALIDATE_INT,
            ['options' => ['min_range' => 1]]
        );

        if ($validatedBudgetId === false) {
            $errors[] = 'Please select a valid budget.';
        } else {
            $budgetId = $validatedBudgetId;
        }
    }

    if (
        $amount === '' ||
        !preg_match('/^\d{1,10}(?:\.\d{1,2})?$/', $amount)
    ) {
        $errors[] = 'Enter a valid amount with up to 10 whole-number digits and 2 decimal places.';
    } elseif ((float) $amount <= 0) {
        $errors[] = 'The amount must be greater than zero.';
    }

    if ($description === '') {
        $errors[] = 'Please enter a transaction description.';
    } elseif (transactionStringLength($description) > 1000) {
        $errors[] = 'The description must not exceed 1,000 characters.';
    }

    if (!preg_match('/^\d{4}-\d{2}-\d{2}$/', $transactionDate)) {
        $errors[] = 'Please enter a valid transaction date.';
    } else {
        $dateParts = explode('-', $transactionDate);

        if (
            count($dateParts) !== 3 ||
            !checkdate(
                (int) $dateParts[1],
                (int) $dateParts[2],
                (int) $dateParts[0]
            )
        ) {
            $errors[] = 'The selected transaction date is invalid.';
        }
    }

    // ======================================
    // SAVE CHANGES
    // ======================================

    if (empty($errors)) {

        $transactionStarted = false;

        try {
            $conn->begin_transaction();
            $transactionStarted = true;

            // Lock and verify transaction status.
            $lockStmt = $conn->prepare(
                "SELECT status
                 FROM transactions
                 WHERE transaction_id = ?
                 FOR UPDATE"
            );

            $lockStmt->bind_param('i', $transactionId);
            $lockStmt->execute();
            $lockStmt->bind_result($lockedStatus);

            $transactionExists = $lockStmt->fetch();
            $lockStmt->close();

            if (!$transactionExists) {
                throw new RuntimeException('The transaction no longer exists.');
            }

            if ($lockedStatus !== 'pending_president') {
                throw new RuntimeException('This transaction can no longer be edited.');
            }

            // Verify category.
            $categoryStmt = $conn->prepare(
                "SELECT category_id
                 FROM categories
                 WHERE category_id = ?
                   AND category_type = ?
                 LIMIT 1"
            );

            $categoryStmt->bind_param('is', $categoryId, $transactionType);
            $categoryStmt->execute();
            $categoryStmt->bind_result($verifiedCategoryId);

            $categoryExists = $categoryStmt->fetch();
            $categoryStmt->close();

            if (!$categoryExists) {
                throw new RuntimeException('The selected category does not match the transaction type.');
            }

            // Verify optional budget.
            if ($budgetId !== null) {
                $budgetStmt = $conn->prepare(
                    "SELECT budget_id
                     FROM budgets
                     WHERE budget_id = ?
                       AND category_id = ?
                     LIMIT 1"
                );

                $budgetStmt->bind_param('ii', $budgetId, $categoryId);
                $budgetStmt->execute();
                $budgetStmt->bind_result($verifiedBudgetId);

                $budgetExists = $budgetStmt->fetch();
                $budgetStmt->close();

                if (!$budgetExists) {
                    throw new RuntimeException('The selected budget does not belong to the chosen category.');
                }
            }

            // Convert empty budget to SQL NULL.
            $budgetIdForUpdate = $budgetId ?? 0;

            $updateStmt = $conn->prepare(
                "UPDATE transactions
                 SET
                    category_id = ?,
                    budget_id = NULLIF(?, 0),
                    transaction_type = ?,
                    amount = ?,
                    description = ?,
                    transaction_date = ?
                 WHERE transaction_id = ?
                   AND status = 'pending_president'"
            );

            $updateStmt->bind_param(
                'iissssi',
                $categoryId,
                $budgetIdForUpdate,
                $transactionType,
                $amount,
                $description,
                $transactionDate,
                $transactionId
            );

            $updateStmt->execute();
            $updateStmt->close();

            $conn->commit();
            $transactionStarted = false;

            refreshCsrfToken();

            header(
                'Location: edit.php?id=' .
                urlencode((string) $transactionId) .
                '&updated=1'
            );
            exit;

        } catch (RuntimeException $e) {

            if ($transactionStarted) {
                try {
                    $conn->rollback();
                } catch (Throwable $rollbackError) {
                    error_log('[OrgFinance Rollback Error] ' . $rollbackError->getMessage());
                }
            }

            $errors[] = $e->getMessage();

        } catch (Throwable $e) {

            if ($transactionStarted) {
                try {
                    $conn->rollback();
                } catch (Throwable $rollbackError) {
                    error_log('[OrgFinance Rollback Error] ' . $rollbackError->getMessage());
                }
            }

            error_log('[OrgFinance Update Error] ' . $e->getMessage());
            $errors[] = 'Unable to update the transaction. Please try again.';
        }
    }
}

// ==========================================
// LOAD CATEGORIES
// ==========================================

$categories = [];

try {
    $categoryQuery = $conn->query(
        "SELECT category_id, category_name, category_type
         FROM categories
         ORDER BY category_name ASC"
    );

    while ($row = $categoryQuery->fetch_assoc()) {
        $categories[] = $row;
    }

    $categoryQuery->free();

} catch (Throwable $e) {
    error_log('[OrgFinance Category Error] ' . $e->getMessage());
    $errors[] = 'Unable to load categories.';
}

// ==========================================
// LOAD BUDGETS
// ==========================================

$budgets = [];

try {
    $budgetQuery = $conn->query(
        "SELECT budget_id, budget_name, category_id
         FROM budgets
         ORDER BY budget_name ASC"
    );

    while ($row = $budgetQuery->fetch_assoc()) {
        $budgets[] = $row;
    }

    $budgetQuery->free();

} catch (Throwable $e) {
    error_log('[OrgFinance Budget Error] ' . $e->getMessage());
    $errors[] = 'Unable to load budgets.';
}

// ==========================================
// CSRF TOKEN
// ==========================================

$csrfToken = $_SESSION['csrf_token'] ?? '';

if (!is_string($csrfToken) || $csrfToken === '') {
    $errors[] = 'Your security token is unavailable. Please refresh the page.';
}

?>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">

    <title>Edit Transaction | OrgFinance</title>

    <style>
        :root {
            --primary: #173b68;
            --primary-dark: #102c50;
            --primary-light: #eaf1f9;
            --gold: #d9a441;
            --background: #f4f6fa;
            --white: #ffffff;
            --text: #253449;
            --muted: #738095;
            --border: #dfe5ed;
            --danger: #c0392b;
            --success: #218c55;
            --shadow: 0 5px 20px rgba(20,45,75,.07);
        }

        * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }

        body {
            font-family: Arial, Helvetica, sans-serif;
            background: var(--background);
            color: var(--text);
            min-height: 100vh;
        }

        .topbar {
            background: var(--primary);
            color: white;
            padding: 18px 5%;
            display: flex;
            justify-content: space-between;
            align-items: center;
            flex-wrap: wrap;
            gap: 12px;
        }

        .brand {
            font-size: 21px;
            font-weight: 800;
        }

        .brand span {
            color: var(--gold);
        }

        .topbar-label {
            font-size: 13px;
            color: #dce6f3;
        }

        .container {
            width: min(900px, 92%);
            margin: 35px auto;
        }

        .breadcrumb {
            font-size: 13px;
            color: var(--muted);
            margin-bottom: 18px;
        }

        .breadcrumb a {
            color: var(--primary);
            text-decoration: none;
            font-weight: 700;
        }

        .page-heading {
            margin-bottom: 22px;
        }

        .page-heading h1 {
            color: var(--primary);
            font-size: 28px;
            margin-bottom: 8px;
        }

        .page-heading p {
            color: var(--muted);
            font-size: 14px;
            line-height: 1.6;
        }

        .form-card {
            background: white;
            border-radius: 12px;
            box-shadow: var(--shadow);
            border: 1px solid var(--border);
            overflow: hidden;
        }

        .card-header {
            background: var(--primary);
            color: white;
            padding: 20px 25px;
            border-bottom: 4px solid var(--gold);
        }

        .card-header h2 {
            font-size: 18px;
            margin-bottom: 5px;
        }

        .card-header p {
            color: #dce6f3;
            font-size: 13px;
        }

        .form-content {
            padding: 28px;
        }

        .alert {
            padding: 14px 16px;
            border-radius: 7px;
            margin-bottom: 20px;
            font-size: 14px;
            line-height: 1.5;
        }

        .alert-success {
            background: #e9f7ef;
            border: 1px solid #b7e4c7;
            color: #176b3b;
        }

        .alert-error {
            background: #fff0ef;
            border: 1px solid #f2c3bf;
            color: #9f3026;
        }

        .alert-error ul {
            padding-left: 20px;
            margin-top: 5px;
        }

        .form-grid {
            display: grid;
            grid-template-columns: repeat(2, minmax(0, 1fr));
            gap: 22px;
        }

        .form-group {
            display: flex;
            flex-direction: column;
            gap: 8px;
        }

        .full-width {
            grid-column: 1 / -1;
        }

        label {
            font-size: 13px;
            font-weight: 700;
            color: var(--text);
        }

        .required {
            color: var(--danger);
        }

        input,
        select,
        textarea {
            width: 100%;
            border: 1px solid var(--border);
            border-radius: 7px;
            padding: 12px 13px;
            font-family: inherit;
            font-size: 14px;
            color: var(--text);
            background: white;
            outline: none;
        }

        input:focus,
        select:focus,
        textarea:focus {
            border-color: var(--primary);
            box-shadow: 0 0 0 3px rgba(23,59,104,.1);
        }

        textarea {
            min-height: 115px;
            resize: vertical;
            line-height: 1.5;
        }

        .field-help {
            font-size: 12px;
            color: var(--muted);
            line-height: 1.4;
        }

        .type-options {
            display: grid;
            grid-template-columns: 1fr 1fr;
            gap: 12px;
        }

        .type-option input {
            position: absolute;
            opacity: 0;
            width: 1px;
            height: 1px;
        }

        .type-option label {
            display: block;
            padding: 14px;
            border: 1px solid var(--border);
            border-radius: 8px;
            text-align: center;
            cursor: pointer;
            background: white;
        }

        .type-option input:checked + label {
            background: var(--primary-light);
            border: 2px solid var(--primary);
            color: var(--primary);
        }

        .type-option.income input:checked + label {
            background: #e9f7ef;
            border-color: #218c55;
            color: #176b3b;
        }

        .type-option.expense input:checked + label {
            background: #fff0ef;
            border-color: #c0392b;
            color: #9f3026;
        }

        .type-option label strong {
            display: block;
            font-size: 14px;
            margin-bottom: 4px;
        }

        .type-option label span {
            display: block;
            font-size: 11px;
            font-weight: 400;
        }

        .approval-note {
            margin-top: 20px;
            padding: 13px 15px;
            background: #fff8e8;
            border: 1px solid #f1dfb4;
            border-radius: 7px;
            color: #795817;
            font-size: 12px;
            line-height: 1.5;
        }

        .approval-note strong {
            display: block;
            margin-bottom: 4px;
        }

        .form-actions {
            display: flex;
            justify-content: flex-end;
            gap: 12px;
            margin-top: 28px;
            padding-top: 22px;
            border-top: 1px solid var(--border);
            flex-wrap: wrap;
        }

        .btn {
            display: inline-flex;
            justify-content: center;
            align-items: center;
            padding: 12px 20px;
            border-radius: 7px;
            text-decoration: none;
            border: none;
            cursor: pointer;
            font-size: 13px;
            font-weight: 700;
        }

        .btn-primary {
            background: var(--primary);
            color: white;
        }

        .btn-primary:hover {
            background: var(--primary-dark);
        }

        .btn-secondary {
            background: #edf0f5;
            color: var(--text);
        }

        .footer {
            text-align: center;
            color: var(--muted);
            font-size: 12px;
            padding: 25px 10px;
        }

        @media (max-width: 650px) {
            .container {
                margin: 25px auto;
            }

            .page-heading h1 {
                font-size: 23px;
            }

            .form-content {
                padding: 20px;
            }

            .form-grid {
                grid-template-columns: 1fr;
                gap: 18px;
            }

            .full-width {
                grid-column: auto;
            }

            .form-actions {
                flex-direction: column-reverse;
            }

            .form-actions .btn {
                width: 100%;
            }
        }
    </style>
</head>

<body>

<header class="topbar">
    <div class="brand">Org<span>Finance</span></div>
    <div class="topbar-label">Treasurer Transaction Management</div>
</header>

<main class="container">

    <div class="breadcrumb">
        <a href="../dashboard.php">Dashboard</a>
        &nbsp; / &nbsp;
        <a href="index.php">Transactions</a>
        &nbsp; / &nbsp;
        Edit Transaction
    </div>

    <div class="page-heading">
        <h1>Edit Transaction</h1>
        <p>Update the details of a transaction awaiting President approval.</p>
    </div>

    <section class="form-card">

        <div class="card-header">
            <h2>Transaction Information</h2>
            <p>Review and update the transaction details.</p>
        </div>

        <div class="form-content">

            <?php if ($successMessage !== ''): ?>
                <div class="alert alert-success">
                    <?php echo escapeHtml($successMessage); ?>
                </div>
            <?php endif; ?>

            <?php if (!empty($errors)): ?>
                <div class="alert alert-error">
                    <strong>Please review the following:</strong>
                    <ul>
                        <?php foreach ($errors as $error): ?>
                            <li><?php echo escapeHtml($error); ?></li>
                        <?php endforeach; ?>
                    </ul>
                </div>
            <?php endif; ?>

            <form
                method="POST"
                action="edit.php?id=<?php echo (int) $transactionId; ?>"
            >

                <input
                    type="hidden"
                    name="transaction_id"
                    value="<?php echo (int) $transactionId; ?>"
                >

                <input
                    type="hidden"
                    name="csrf_token"
                    value="<?php echo escapeHtml($csrfToken); ?>"
                >

                <div class="form-grid">

                    <div class="form-group full-width">
                        <label>
                            Transaction Type
                            <span class="required">*</span>
                        </label>

                        <div class="type-options">

                            <div class="type-option income">
                                <input
                                    type="radio"
                                    id="income"
                                    name="transaction_type"
                                    value="income"
                                    <?php echo $transactionType === 'income' ? 'checked' : ''; ?>
                                    required
                                >

                                <label for="income">
                                    <strong>Income</strong>
                                    <span>Money received by the organization</span>
                                </label>
                            </div>

                            <div class="type-option expense">
                                <input
                                    type="radio"
                                    id="expense"
                                    name="transaction_type"
                                    value="expense"
                                    <?php echo $transactionType === 'expense' ? 'checked' : ''; ?>
                                    required
                                >

                                <label for="expense">
                                    <strong>Expense</strong>
                                    <span>Money spent by the organization</span>
                                </label>
                            </div>

                        </div>
                    </div>

                    <div class="form-group">
                        <label for="category_id">
                            Category <span class="required">*</span>
                        </label>

                        <select name="category_id" id="category_id" required>
                            <option value="">Select Category</option>

                            <?php foreach ($categories as $category): ?>
                                <option
                                    value="<?php echo (int) $category['category_id']; ?>"
                                    data-type="<?php echo escapeHtml($category['category_type']); ?>"
                                    <?php echo (string) $categoryId === (string) $category['category_id'] ? 'selected' : ''; ?>
                                >
                                    <?php echo escapeHtml($category['category_name']); ?>
                                </option>
                            <?php endforeach; ?>

                        </select>

                        <span class="field-help">
                            Select a category matching the transaction type.
                        </span>
                    </div>

                    <div class="form-group">
                        <label for="budget_id">Related Budget</label>

                        <select name="budget_id" id="budget_id">
                            <option value="">No Budget Selected</option>

                            <?php foreach ($budgets as $budget): ?>
                                <option
                                    value="<?php echo (int) $budget['budget_id']; ?>"
                                    data-category="<?php echo (int) $budget['category_id']; ?>"
                                    <?php echo (string) $budgetId === (string) $budget['budget_id'] ? 'selected' : ''; ?>
                                >
                                    <?php echo escapeHtml($budget['budget_name']); ?>
                                </option>
                            <?php endforeach; ?>

                        </select>

                        <span class="field-help">
                            Optional. Select a budget related to the category.
                        </span>
                    </div>

                    <div class="form-group">
                        <label for="amount">
                            Amount <span class="required">*</span>
                        </label>

                        <input
                            type="number"
                            name="amount"
                            id="amount"
                            min="0.01"
                            max="9999999999.99"
                            step="0.01"
                            value="<?php echo escapeHtml($amount); ?>"
                            placeholder="Enter amount"
                            required
                        >
                    </div>

                    <div class="form-group">
                        <label for="transaction_date">
                            Transaction Date <span class="required">*</span>
                        </label>

                        <input
                            type="date"
                            name="transaction_date"
                            id="transaction_date"
                            value="<?php echo escapeHtml($transactionDate); ?>"
                            required
                        >
                    </div>

                    <div class="form-group full-width">
                        <label for="description">
                            Description <span class="required">*</span>
                        </label>

                        <textarea
                            name="description"
                            id="description"
                            maxlength="1000"
                            placeholder="Enter the details or purpose of this transaction..."
                            required
                        ><?php echo escapeHtml($description); ?></textarea>

                        <span class="field-help">
                            Provide a clear explanation of the transaction.
                        </span>
                    </div>

                </div>

                <div class="approval-note">
                    <strong>Approval Notice</strong>
                    This transaction is currently pending President approval.
                    Changes can only be saved while it remains in this status.
                </div>

                <div class="form-actions">

                    <a href="index.php" class="btn btn-secondary">
                        Cancel
                    </a>

                    <button type="submit" class="btn btn-primary">
                        Save Changes
                    </button>

                </div>

            </form>

        </div>
    </section>

</main>

<footer class="footer">
    &copy; <?php echo date('Y'); ?> OrgFinance. All rights reserved.
</footer>

<script>
document.addEventListener('DOMContentLoaded', function () {

    const typeInputs = document.querySelectorAll(
        'input[name="transaction_type"]'
    );

    const categorySelect = document.getElementById('category_id');
    const budgetSelect = document.getElementById('budget_id');

    const originalCategoryOptions = Array.from(
        categorySelect.options
    ).slice(1);

    const originalBudgetOptions = Array.from(
        budgetSelect.options
    ).slice(1);

    function updateCategories() {

        const selectedType = document.querySelector(
            'input[name="transaction_type"]:checked'
        );

        if (!selectedType) {
            return;
        }

        const currentCategory = categorySelect.value;

        categorySelect.innerHTML =
            '<option value="">Select Category</option>';

        originalCategoryOptions.forEach(function (option) {
            if (option.dataset.type === selectedType.value) {
                categorySelect.appendChild(option.cloneNode(true));
            }
        });

        const categoryExists = Array.from(
            categorySelect.options
        ).some(function (option) {
            return option.value === currentCategory;
        });

        categorySelect.value = categoryExists ? currentCategory : '';

        updateBudgets();
    }

    function updateBudgets() {

        const selectedCategory = categorySelect.value;
        const currentBudget = budgetSelect.value;

        budgetSelect.innerHTML =
            '<option value="">No Budget Selected</option>';

        originalBudgetOptions.forEach(function (option) {
            if (
                selectedCategory !== '' &&
                option.dataset.category === selectedCategory
            ) {
                budgetSelect.appendChild(option.cloneNode(true));
            }
        });

        const budgetExists = Array.from(
            budgetSelect.options
        ).some(function (option) {
            return option.value === currentBudget;
        });

        budgetSelect.value = budgetExists ? currentBudget : '';
    }

    typeInputs.forEach(function (input) {
        input.addEventListener('change', updateCategories);
    });

    categorySelect.addEventListener('change', updateBudgets);

    updateCategories();
});
</script>

</body>
</html>
