
<?php

require_once __DIR__ . '/../includes/session.php';
require_once __DIR__ . '/../config/database.php';
require_once __DIR__ . '/../includes/auth.php';

mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);

requireActiveAccount($conn);

// ==========================================
// AUTHENTICATION AND ACCESS CONTROL
// ==========================================

$currentRole = strtolower(
    trim((string) ($_SESSION['role'] ?? ''))
);

if (
    !isset($_SESSION['user_id']) ||
    $currentRole !== 'treasurer'
) {
    header('Location: ../dashboard.php');
    exit;
}

$currentUserId = filter_var(
    $_SESSION['user_id'],
    FILTER_VALIDATE_INT,
    ['options' => ['min_range' => 1]]
);

if ($currentUserId === false) {
    header('Location: ../auth/login.php');
    exit;
}

// ==========================================
// FORM VARIABLES
// ==========================================

$message = '';
$error = '';

$categoryNameValue = '';
$categoryTypeValue = '';
$descriptionValue = '';

$result = false;

// ==========================================
// CSRF TOKEN INITIALIZATION
// ==========================================

if (
    !isset($_SESSION['csrf_token']) ||
    !is_string($_SESSION['csrf_token']) ||
    $_SESSION['csrf_token'] === ''
) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

// ==========================================
// CATEGORY CODE LOCK
// ==========================================

function acquireCategoryCodeLock($conn): bool
{
    $lockName = 'orgfinance_category_code_sequence';

    $stmt = $conn->prepare('SELECT GET_LOCK(?, 10)');

    try {
        $stmt->bind_param('s', $lockName);
        $stmt->execute();

        $stmt->bind_result($lockStatus);
        $stmt->fetch();

        return (int) $lockStatus === 1;

    } finally {
        $stmt->close();
    }
}

// ==========================================
// RELEASE CATEGORY CODE LOCK
// ==========================================

function releaseCategoryCodeLock($conn): void
{
    $lockName = 'orgfinance_category_code_sequence';

    try {
        $stmt = $conn->prepare('SELECT RELEASE_LOCK(?)');

        try {
            $stmt->bind_param('s', $lockName);
            $stmt->execute();
        } finally {
            $stmt->close();
        }

    } catch (Throwable $e) {

        error_log(
            '[OrgFinance Category Lock Release Error] ' .
            $e->getMessage()
        );
    }
}

// ==========================================
// GENERATE NEXT SHARED CATEGORY CODE
// ==========================================

function generateCategoryCode($conn, string $categoryType): string
{
    if (!in_array($categoryType, ['income', 'expense'], true)) {
        throw new InvalidArgumentException(
            'Invalid category type.'
        );
    }

    $prefix = ($categoryType === 'expense') ? 'E' : 'I';

    $sql = "
        SELECT COALESCE(
            MAX(CAST(SUBSTRING(category_code, 2) AS UNSIGNED)),
            0
        )
        FROM categories
        WHERE category_code REGEXP '^[IE][0-9]+$'
    ";

    $stmt = $conn->prepare($sql);

    try {
        $stmt->execute();

        $stmt->bind_result($lastNumber);
        $stmt->fetch();

    } finally {
        $stmt->close();
    }

    $nextNumber = ((int) $lastNumber) + 1;

    return $prefix . str_pad(
        (string) $nextNumber,
        4,
        '0',
        STR_PAD_LEFT
    );
}

// ==========================================
// ADD NEW CATEGORY
// ==========================================

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    // ==========================================
    // RETRIEVE FORM INPUTS SAFELY
    // ==========================================

    $rawCategoryName = $_POST['category_name'] ?? null;
    $rawCategoryType = $_POST['category_type'] ?? null;
    $rawDescription = $_POST['description'] ?? '';

    if (
        !is_string($rawCategoryName) ||
        !is_string($rawCategoryType) ||
        !is_string($rawDescription)
    ) {

        $error = 'Invalid form input. Please try again.';

    } else {

        $categoryNameValue = trim($rawCategoryName);
        $categoryTypeValue = strtolower(trim($rawCategoryType));
        $descriptionValue = trim($rawDescription);

        // ==========================================
        // CSRF VALIDATION
        // ==========================================

        $submittedToken = $_POST['csrf_token'] ?? null;

        if (
            !is_string($submittedToken) ||
            !validateCsrfToken($submittedToken)
        ) {

            $error = 'Invalid request. Please refresh the page and try again.';

        }

        // ==========================================
        // VALIDATE CATEGORY NAME
        // ==========================================

        elseif (
            $categoryNameValue === '' ||
            mb_strlen($categoryNameValue, 'UTF-8') > 100
        ) {

            $error = 'Category name is required and must not exceed 100 characters.';

        }

        // ==========================================
        // VALIDATE CATEGORY TYPE
        // ==========================================

        elseif (!in_array(
            $categoryTypeValue,
            ['income', 'expense'],
            true
        )) {

            $error = 'Please select a valid category type.';

        }

        // ==========================================
        // INSERT NEW CATEGORY
        // ==========================================

        else {

            $lockAcquired = false;

            try {

                // ==========================================
                // ACQUIRE SHARED CODE LOCK
                // ==========================================

                $lockAcquired = acquireCategoryCodeLock($conn);

                if (!$lockAcquired) {
                    throw new RuntimeException(
                        'Could not acquire category sequence lock.'
                    );
                }

                // ==========================================
                // GENERATE CATEGORY CODE
                // ==========================================

                $categoryCode = generateCategoryCode(
                    $conn,
                    $categoryTypeValue
                );

                // ==========================================
                // INSERT CATEGORY
                // ==========================================

                $stmt = $conn->prepare("
                    INSERT INTO categories (
                        category_code,
                        category_name,
                        category_type,
                        description
                    )
                    VALUES (?, ?, ?, ?)
                ");

                try {

                    $stmt->bind_param(
                        'ssss',
                        $categoryCode,
                        $categoryNameValue,
                        $categoryTypeValue,
                        $descriptionValue
                    );

                    $stmt->execute();

                } finally {

                    $stmt->close();

                }

                // ==========================================
                // SUCCESS MESSAGE
                // ==========================================

                $message = 'Category added successfully. Generated ID: ' .
                    $categoryCode;

                // ==========================================
                // CLEAR FORM
                // ==========================================

                $categoryNameValue = '';
                $categoryTypeValue = '';
                $descriptionValue = '';

                // ==========================================
                // REFRESH CSRF TOKEN
                // ==========================================

                $_SESSION['csrf_token'] = bin2hex(random_bytes(32));

            } catch (Throwable $e) {

                error_log(
                    '[OrgFinance Add Category Error] ' .
                    $e->getMessage()
                );

                $error = 'Unable to add category. Please try again.';

            } finally {

                if ($lockAcquired) {
                    releaseCategoryCodeLock($conn);
                }
            }
        }
    }
}

// ==========================================
// RETRIEVE CATEGORIES
// ==========================================

try {

    $result = $conn->query("
        SELECT
            category_id,
            category_code,
            category_name,
            category_type,
            description,
            created_at
        FROM categories
        ORDER BY category_id ASC
    ");

} catch (Throwable $e) {

    error_log(
        '[OrgFinance Category Retrieval Error] ' .
        $e->getMessage()
    );

    $error = 'Unable to retrieve categories. Please check your database configuration.';
}

// ==========================================
// DISPLAY HELPER
// ==========================================

$e = static function ($value): string {
    return htmlspecialchars(
        (string) $value,
        ENT_QUOTES | ENT_SUBSTITUTE,
        'UTF-8'
    );
};

// ==========================================
// CURRENT CSRF TOKEN
// ==========================================

$csrfToken = (
    isset($_SESSION['csrf_token']) &&
    is_string($_SESSION['csrf_token'])
)
    ? $_SESSION['csrf_token']
    : '';

?>

<!DOCTYPE html>
<html lang="en">

<head>

    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">

    <title>Category Management | OrgFinance</title>

    <link rel="stylesheet" href="../assets/css/style.css">

    <style>

        .category-page {
            max-width: 1250px;
            margin: 0 auto;
        }

        .category-heading {
            display: flex;
            justify-content: space-between;
            align-items: center;
            flex-wrap: wrap;
            gap: 15px;
            margin-bottom: 25px;
        }

        .category-heading h2 {
            margin: 0 0 6px;
            color: #172b4d;
            font-size: 26px;
        }

        .category-heading p {
            margin: 0;
            color: #718096;
            font-size: 14px;
        }

        .breadcrumb {
            margin-bottom: 12px;
            color: #718096;
            font-size: 13px;
        }

        .breadcrumb a {
            color: #2563eb;
            text-decoration: none;
        }

        .breadcrumb a:hover {
            text-decoration: underline;
        }

        .back-link {
            display: inline-flex;
            align-items: center;
            gap: 7px;
            padding: 10px 16px;
            border: 1px solid #dbe3ef;
            border-radius: 8px;
            background: #fff;
            color: #334155;
            text-decoration: none;
            font-size: 13px;
            font-weight: 600;
            transition: .2s;
        }

        .back-link:hover {
            background: #f1f5f9;
            border-color: #94a3b8;
        }

        .category-alert {
            padding: 14px 17px;
            margin-bottom: 20px;
            border-radius: 9px;
            font-size: 14px;
            display: flex;
            align-items: center;
            gap: 10px;
        }

        .category-alert.success {
            color: #166534;
            background: #dcfce7;
            border: 1px solid #bbf7d0;
        }

        .category-alert.error {
            color: #991b1b;
            background: #fee2e2;
            border: 1px solid #fecaca;
        }

        .category-card {
            padding: 24px;
            margin-bottom: 24px;
            background: #fff;
            border: 1px solid #e5eaf1;
            border-radius: 13px;
            box-shadow: 0 3px 12px rgba(15, 23, 42, .04);
        }

        .category-card-header {
            display: flex;
            align-items: center;
            gap: 13px;
            margin-bottom: 22px;
        }

        .category-icon {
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

        .category-card-header h3 {
            margin: 0 0 4px;
            color: #1e293b;
            font-size: 18px;
        }

        .category-card-header p {
            margin: 0;
            color: #718096;
            font-size: 13px;
        }

        .category-form {
            display: grid;
            grid-template-columns: repeat(2, minmax(0, 1fr));
            gap: 20px;
        }

        .form-group {
            display: flex;
            flex-direction: column;
            gap: 8px;
        }

        .form-group.full-width {
            grid-column: 1 / -1;
        }

        .form-group label {
            color: #334155;
            font-size: 13px;
            font-weight: 600;
        }

        .form-group input,
        .form-group select,
        .form-group textarea {
            width: 100%;
            padding: 12px 13px;
            border: 1px solid #cbd5e1;
            border-radius: 8px;
            background: #fff;
            color: #334155;
            font-family: inherit;
            font-size: 14px;
            box-sizing: border-box;
            transition: .2s;
        }

        .form-group input,
        .form-group select {
            min-height: 45px;
        }

        .form-group textarea {
            min-height: 110px;
            resize: vertical;
        }

        .form-group input:focus,
        .form-group select:focus,
        .form-group textarea:focus {
            outline: none;
            border-color: #3b82f6;
            box-shadow: 0 0 0 3px rgba(59, 130, 246, .12);
        }

        .form-hint {
            color: #64748b;
            font-size: 12px;
            line-height: 1.5;
        }

        .category-note {
            display: flex;
            align-items: flex-start;
            gap: 10px;
            padding: 13px 15px;
            background: #f8fafc;
            border: 1px solid #e2e8f0;
            border-radius: 8px;
            color: #475569;
            font-size: 12px;
            line-height: 1.6;
        }

        .category-note strong {
            color: #334155;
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
            transition: .2s;
        }

        .save-button:hover {
            background: #1d4ed8;
            transform: translateY(-1px);
        }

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

        .category-count {
            padding: 6px 11px;
            border-radius: 20px;
            background: #eff6ff;
            color: #1d4ed8;
            font-size: 12px;
            font-weight: 600;
        }

        .category-table-wrapper {
            width: 100%;
            overflow-x: auto;
        }

        .category-table {
            width: 100%;
            min-width: 800px;
            border-collapse: collapse;
        }

        .category-table th {
            padding: 14px 15px;
            background: #f8fafc;
            color: #64748b;
            text-align: left;
            text-transform: uppercase;
            letter-spacing: .4px;
            font-size: 11px;
            font-weight: 700;
            border-bottom: 1px solid #e2e8f0;
        }

        .category-table td {
            padding: 15px;
            color: #334155;
            font-size: 13px;
            border-bottom: 1px solid #edf1f5;
            vertical-align: middle;
        }

        .category-table tbody tr:hover {
            background: #f8fafc;
        }

        .category-table tbody tr:last-child td {
            border-bottom: none;
        }

        .category-id {
            display: inline-flex;
            align-items: center;
            justify-content: center;
            min-width: 65px;
            padding: 7px 11px;
            border-radius: 7px;
            background: #eff6ff;
            color: #2563eb;
            font-weight: 800;
            letter-spacing: .4px;
            font-size: 12px;
        }

        .category-id.income {
            background: #dcfce7;
            color: #166534;
        }

        .category-id.expense {
            background: #fee2e2;
            color: #991b1b;
        }

        .category-name {
            color: #1e293b;
            font-weight: 600;
        }

        .type-badge {
            display: inline-flex;
            align-items: center;
            padding: 5px 10px;
            border-radius: 20px;
            font-size: 11px;
            font-weight: 700;
        }

        .type-badge.income {
            background: #dcfce7;
            color: #166534;
        }

        .type-badge.expense {
            background: #fee2e2;
            color: #991b1b;
        }

        .category-description {
            display: block;
            max-width: 260px;
            color: #64748b;
            line-height: 1.5;
            overflow-wrap: anywhere;
        }

        .created-date {
            white-space: nowrap;
            color: #64748b;
        }

        .empty-state {
            padding: 45px 20px !important;
            text-align: center !important;
        }

        .empty-state-icon {
            display: block;
            margin-bottom: 12px;
            color: #94a3b8;
            font-size: 35px;
        }

        .empty-state strong {
            display: block;
            margin-bottom: 6px;
            color: #334155;
            font-size: 15px;
        }

        .empty-state span {
            color: #94a3b8;
            font-size: 13px;
        }

        .category-footer {
            padding: 10px 0;
            color: #94a3b8;
            text-align: center;
            font-size: 12px;
        }

        @media (max-width: 768px) {

            .category-heading h2 {
                font-size: 22px;
            }

            .category-card {
                padding: 18px;
            }

            .category-form {
                grid-template-columns: 1fr;
            }

            .form-group.full-width {
                grid-column: auto;
            }

            .save-button {
                width: 100%;
            }
        }

        @media (max-width: 480px) {

            .category-card {
                padding: 15px;
            }

            .category-heading {
                flex-direction: column;
                align-items: flex-start;
            }

            .back-link {
                width: 100%;
                justify-content: center;
                box-sizing: border-box;
            }
        }

    </style>

</head>

<body>

<div class="main-content">

    <section class="content category-page">

        <div class="category-heading">

            <div>

                <div class="breadcrumb">
                    <a href="../dashboard.php">Dashboard</a>
                    / Category Management
                </div>

                <h2>Category Management</h2>

                <p>
                    Organize income and expense categories for financial transactions.
                </p>

            </div>

            <a href="../dashboard.php" class="back-link">
                &larr; Back to Dashboard
            </a>

        </div>

        <?php if ($message !== ''): ?>

            <div class="category-alert success" role="status">
                <span>✓</span>
                <?= $e($message); ?>
            </div>

        <?php endif; ?>

        <?php if ($error !== ''): ?>

            <div class="category-alert error" role="alert">
                <span>!</span>
                <?= $e($error); ?>
            </div>

        <?php endif; ?>

        <!-- ADD NEW CATEGORY -->

        <div class="category-card">

            <div class="category-card-header">

                <div class="category-icon">▦</div>

                <div>
                    <h3>Add New Category</h3>

                    <p>
                        Create a category for classifying organizational transactions.
                    </p>
                </div>

            </div>

            <form method="POST" class="category-form">

                <input
                    type="hidden"
                    name="csrf_token"
                    value="<?= $e($csrfToken); ?>"
                >

                <div class="form-group">

                    <label for="category_name">Category Name</label>

                    <input
                        type="text"
                        id="category_name"
                        name="category_name"
                        placeholder="Example: Membership Fee"
                        maxlength="100"
                        value="<?= $e($categoryNameValue); ?>"
                        required
                    >

                    <span class="form-hint">
                        Enter a clear and recognizable category name.
                    </span>

                </div>

                <div class="form-group">

                    <label for="category_type">Category Type</label>

                    <select
                        name="category_type"
                        id="category_type"
                        required
                    >

                        <option value="">Select Type</option>

                        <option
                            value="income"
                            <?= $categoryTypeValue === 'income' ? 'selected' : ''; ?>
                        >
                            Income
                        </option>

                        <option
                            value="expense"
                            <?= $categoryTypeValue === 'expense' ? 'selected' : ''; ?>
                        >
                            Expense
                        </option>

                    </select>

                    <span class="form-hint">
                        Choose whether the category represents income or expenses.
                    </span>

                </div>

                <div class="form-group full-width">

                    <label for="description">Description</label>

                    <textarea
                        name="description"
                        id="description"
                        placeholder="Enter category description..."
                    ><?= $e($descriptionValue); ?></textarea>

                    <span class="form-hint">
                        Provide additional information about this category (optional).
                    </span>

                </div>

                <div class="form-group full-width">

                    <div class="category-note">

                        <span>ℹ</span>

                        <span>
                            <strong>Category ID Format:</strong>
                            Income and Expense share one continuous number sequence.
                            For example: I0001, E0002, I0003, E0004.
                        </span>

                    </div>

                </div>

                <div class="form-group full-width">

                    <button type="submit" class="save-button">
                        <span>＋</span>
                        Add Category
                    </button>

                </div>

            </form>

        </div>

        <!-- EXISTING CATEGORIES -->

        <div class="category-card">

            <div class="table-header">

                <div>

                    <h3>Existing Categories</h3>

                    <p>
                        View all income and expense categories registered in the system.
                    </p>

                </div>

                <span class="category-count">
                    <?= $result ? (int) $result->num_rows : 0; ?> Record(s)
                </span>

            </div>

            <div class="category-table-wrapper">

                <table class="category-table">

                    <thead>

                        <tr>
                            <th>Category ID</th>
                            <th>Category Name</th>
                            <th>Type</th>
                            <th>Description</th>
                            <th>Date Created</th>
                        </tr>

                    </thead>

                    <tbody>

                        <?php if ($result && $result->num_rows > 0): ?>

                            <?php while ($category = $result->fetch_assoc()): ?>

                                <?php

                                    $typeClass = strtolower(
                                        trim((string) $category['category_type'])
                                    );

                                    if (!in_array(
                                        $typeClass,
                                        ['income', 'expense'],
                                        true
                                    )) {
                                        $typeClass = '';
                                    }

                                    $description = trim(
                                        (string) ($category['description'] ?? '')
                                    );

                                ?>

                                <tr>

                                    <td>

                                        <span class="category-id <?= $e($typeClass); ?>">
                                            <?= $e($category['category_code'] ?? ''); ?>
                                        </span>

                                    </td>

                                    <td>

                                        <span class="category-name">
                                            <?= $e($category['category_name']); ?>
                                        </span>

                                    </td>

                                    <td>

                                        <span class="type-badge <?= $e($typeClass); ?>">
                                            <?= $e(ucfirst((string) $category['category_type'])); ?>
                                        </span>

                                    </td>

                                    <td>

                                        <span class="category-description">
                                            <?= $description !== ''
                                                ? $e($description)
                                                : 'No description provided'; ?>
                                        </span>

                                    </td>

                                    <td>

                                        <span class="created-date">
                                            <?= $e($category['created_at'] ?? ''); ?>
                                        </span>

                                    </td>

                                </tr>

                            <?php endwhile; ?>

                        <?php else: ?>

                            <tr>

                                <td colspan="5" class="empty-state">

                                    <span class="empty-state-icon">📂</span>

                                    <strong>No categories found</strong>

                                    <span>
                                        Add your first category using the form above.
                                    </span>

                                </td>

                            </tr>

                        <?php endif; ?>

                    </tbody>

                </table>

            </div>

        </div>

        <div class="category-footer">
            OrgFinance &mdash; Category Management
        </div>

    </section>

</div>

</body>
</html>
