
<?php

require_once __DIR__ . '/../includes/session.php';
require_once __DIR__ . '/../config/database.php';
require_once __DIR__ . '/../includes/auth.php';
requireActiveAccount($conn);

// ==========================================
// AUTHENTICATION AND ROLE PERMISSIONS
// ==========================================

if (
    !isset($_SESSION['user_id'], $_SESSION['role']) ||
    $_SESSION['role'] !== 'treasurer'
) {
    header('Location: ../dashboard.php');
    exit;
}

// ==========================================
// HELPER FUNCTIONS
// ==========================================

function receiptEscape($value): string
{
    return htmlspecialchars((string)$value, ENT_QUOTES, 'UTF-8');
}

// ==========================================
// INITIAL VALUES
// ==========================================

$message = '';
$error = '';

$uploadDirectory = __DIR__ . '/../uploads/receipts/';

$allowedTypes = [
    'application/pdf' => 'pdf',
    'image/jpeg' => 'jpg',
    'image/png' => 'png'
];

$maxFileSize = 5 * 1024 * 1024;

// ==========================================
// PROCESS RECEIPT UPLOAD
// ==========================================

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    $transactionId = filter_var(
        $_POST['transaction_id'] ?? null,
        FILTER_VALIDATE_INT
    );

    if (!validateCsrfToken($_POST['csrf_token'] ?? null)) {

        $error = 'Invalid request. Please refresh the page and try again.';

    } elseif (
        !$transactionId ||
        !isset($_FILES['receipt'])
    ) {

        $error = 'Please select a valid transaction and receipt.';

    } else {

        $file = $_FILES['receipt'];

        if ($file['error'] !== UPLOAD_ERR_OK) {

            $error = match ($file['error']) {
                UPLOAD_ERR_INI_SIZE,
                UPLOAD_ERR_FORM_SIZE => 'The uploaded file exceeds the allowed size.',
                UPLOAD_ERR_PARTIAL => 'The file was only partially uploaded.',
                UPLOAD_ERR_NO_FILE => 'Please select a receipt file.',
                default => 'The file upload failed. Please try again.'
            };

        } elseif (
            !is_uploaded_file($file['tmp_name']) ||
            $file['size'] <= 0 ||
            $file['size'] > $maxFileSize
        ) {

            $error = 'The file must be valid and must not exceed 5 MB.';

        } else {

            try {

                // Verify transaction exists.
                $check = $conn->prepare("
                    SELECT transaction_id
                    FROM transactions
                    WHERE transaction_id = ?
                    LIMIT 1
                ");

                $check->bind_param('i', $transactionId);
                $check->execute();

                $transactionExists = $check->get_result()->num_rows > 0;

                $check->close();

                if (!$transactionExists) {

                    $error = 'The selected transaction does not exist.';

                } else {

                    // Validate actual file MIME type.
                    $finfo = new finfo(FILEINFO_MIME_TYPE);
                    $mime = $finfo->file($file['tmp_name']);

                    if (!isset($allowedTypes[$mime])) {

                        $error = 'Only PDF, JPG, and PNG files are allowed.';

                    } elseif (!is_dir($uploadDirectory) || !is_writable($uploadDirectory)) {

                        $error = 'The receipt upload folder is unavailable. Please contact the administrator.';

                    } else {

                        $extension = $allowedTypes[$mime];

                        // Sanitize original filename.
                        $originalName = basename(
                            str_replace('\\', '/', $file['name'])
                        );

                        $originalName = preg_replace(
                            '/[\x00-\x1F\x7F]/u',
                            '',
                            $originalName
                        );

                        $originalName = trim($originalName);

                        if ($originalName === '') {
                            $originalName = 'receipt.' . $extension;
                        }

                        // Prevent excessively long original filenames.
                        $originalName = substr($originalName, 0, 250);

                        // Generate unpredictable stored filename.
                        $storedName = bin2hex(random_bytes(32)) . '.' . $extension;

                        $relativePath = 'uploads/receipts/' . $storedName;
                        $destination = $uploadDirectory . $storedName;

                        if (move_uploaded_file($file['tmp_name'], $destination)) {

                            try {

                                $userId = (int)$_SESSION['user_id'];

                                $stmt = $conn->prepare("
                                    INSERT INTO receipts (
                                        transaction_id,
                                        uploaded_by,
                                        file_name,
                                        file_path
                                    )
                                    VALUES (?, ?, ?, ?)
                                ");

                                $stmt->bind_param(
                                    'iiss',
                                    $transactionId,
                                    $userId,
                                    $originalName,
                                    $relativePath
                                );

                                $stmt->execute();
                                $stmt->close();

                                $message = 'Receipt uploaded successfully.';

                                refreshCsrfToken();

                            } catch (Throwable $e) {

                                if (is_file($destination)) {
                                    unlink($destination);
                                }

                                throw $e;
                            }

                        } else {

                            $error = 'Unable to save the uploaded receipt file.';

                        }
                    }
                }

            } catch (Throwable $e) {

                error_log(
                    '[OrgFinance Receipt Upload Error] ' .
                    $e->getMessage()
                );

                $error = 'Unable to upload receipt. Please try again.';
            }
        }
    }
}

// ==========================================
// LOAD TRANSACTIONS
// ==========================================

$transactions = [];
$receipts = [];

try {

    $transactionResult = $conn->query("
        SELECT
            transaction_id,
            description,
            amount,
            transaction_date,
            transaction_type,
            status
        FROM transactions
        ORDER BY transaction_id DESC
    ");

    while ($transaction = $transactionResult->fetch_assoc()) {
        $transactions[] = $transaction;
    }

    // ==========================================
    // LOAD RECEIPTS
    // ==========================================

    $receiptResult = $conn->query("
        SELECT
            r.receipt_id,
            r.file_name,
            r.uploaded_at,
            t.transaction_id,
            t.description,
            u.full_name
        FROM receipts r
        INNER JOIN transactions t
            ON r.transaction_id = t.transaction_id
        INNER JOIN users u
            ON r.uploaded_by = u.user_id
        ORDER BY r.receipt_id DESC
    ");

    while ($receipt = $receiptResult->fetch_assoc()) {
        $receipts[] = $receipt;
    }

} catch (Throwable $e) {

    error_log(
        '[OrgFinance Receipt Loading Error] ' .
        $e->getMessage()
    );

    http_response_code(500);
    exit('Unable to load receipt information. Please try again later.');
}

?>

<!DOCTYPE html>
<html lang="en">

<head>

    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">

    <title>Receipt Management | OrgFinance</title>

    <link rel="stylesheet" href="../assets/css/style.css">

    <style>

        .receipt-page {
            max-width: 1350px;
            margin: 0 auto;
        }

        .receipt-heading {
            display: flex;
            justify-content: space-between;
            align-items: center;
            flex-wrap: wrap;
            gap: 15px;
            margin-bottom: 25px;
        }

        .receipt-heading h2 {
            margin: 0 0 6px;
            color: #172b4d;
            font-size: 26px;
        }

        .receipt-heading p {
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
        }

        .back-link:hover {
            background: #f1f5f9;
        }

        .receipt-alert {
            padding: 14px 17px;
            margin-bottom: 20px;
            border-radius: 9px;
            font-size: 14px;
        }

        .receipt-alert.success {
            color: #166534;
            background: #dcfce7;
            border: 1px solid #bbf7d0;
        }

        .receipt-alert.error {
            color: #991b1b;
            background: #fee2e2;
            border: 1px solid #fecaca;
        }

        .receipt-card {
            background: #fff;
            border: 1px solid #e5eaf1;
            border-radius: 13px;
            padding: 24px;
            margin-bottom: 24px;
            box-shadow: 0 3px 12px rgba(15, 23, 42, .04);
        }

        .receipt-card-header {
            display: flex;
            align-items: center;
            gap: 13px;
            margin-bottom: 22px;
        }

        .receipt-icon {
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

        .receipt-card-header h3 {
            margin: 0 0 4px;
            color: #1e293b;
            font-size: 18px;
        }

        .receipt-card-header p {
            margin: 0;
            color: #718096;
            font-size: 13px;
        }

        .receipt-form {
            display: grid;
            grid-template-columns: 1fr 1fr;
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

        .form-group select,
        .form-group input[type="file"] {
            width: 100%;
            min-height: 45px;
            padding: 11px 13px;
            border: 1px solid #cbd5e1;
            border-radius: 8px;
            background: #fff;
            color: #334155;
            font-family: inherit;
            font-size: 14px;
            box-sizing: border-box;
        }

        .form-group select:focus,
        .form-group input:focus {
            outline: none;
            border-color: #3b82f6;
            box-shadow: 0 0 0 3px rgba(59, 130, 246, .12);
        }

        .form-hint {
            color: #64748b;
            font-size: 12px;
            line-height: 1.5;
        }

        .upload-guidelines {
            display: flex;
            flex-wrap: wrap;
            gap: 10px;
            padding: 13px 15px;
            background: #f8fafc;
            border: 1px solid #e2e8f0;
            border-radius: 8px;
            color: #475569;
            font-size: 12px;
        }

        .upload-button {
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

        .upload-button:hover {
            background: #1d4ed8;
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

        .receipt-count {
            padding: 6px 11px;
            border-radius: 20px;
            background: #eff6ff;
            color: #1d4ed8;
            font-size: 12px;
            font-weight: 600;
        }

        .receipt-table-wrapper {
            width: 100%;
            overflow-x: auto;
        }

        .receipt-table {
            width: 100%;
            border-collapse: collapse;
            min-width: 1000px;
        }

        .receipt-table th {
            padding: 14px 15px;
            background: #f8fafc;
            color: #64748b;
            text-align: left;
            text-transform: uppercase;
            letter-spacing: .4px;
            font-size: 11px;
            font-weight: 700;
            border-bottom: 1px solid #e2e8f0;
            white-space: nowrap;
        }

        .receipt-table td {
            padding: 15px;
            color: #334155;
            font-size: 13px;
            border-bottom: 1px solid #edf1f5;
            vertical-align: middle;
        }

        .receipt-table tbody tr:hover {
            background: #f8fafc;
        }

        .receipt-id {
            color: #2563eb;
            font-weight: 700;
        }

        .transaction-reference {
            display: block;
            margin-bottom: 4px;
            color: #1e293b;
            font-weight: 600;
        }

        .transaction-description {
            display: block;
            max-width: 240px;
            color: #64748b;
            overflow-wrap: anywhere;
        }

        .file-name {
            display: inline-flex;
            align-items: center;
            gap: 7px;
            max-width: 210px;
            color: #475569;
            overflow-wrap: anywhere;
        }

        .uploaded-by {
            font-weight: 500;
        }

        .upload-date {
            white-space: nowrap;
            color: #64748b;
        }

        .receipt-actions {
            display: flex;
            align-items: center;
            gap: 7px;
        }

        .action-link {
            display: inline-flex;
            align-items: center;
            justify-content: center;
            padding: 7px 11px;
            border-radius: 6px;
            text-decoration: none;
            font-size: 11px;
            font-weight: 700;
            white-space: nowrap;
        }

        .view-link {
            color: #1d4ed8;
            background: #dbeafe;
        }

        .view-link:hover {
            background: #bfdbfe;
        }

        .download-link {
            color: #166534;
            background: #dcfce7;
        }

        .download-link:hover {
            background: #bbf7d0;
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

        .receipt-footer {
            padding: 10px 0;
            color: #94a3b8;
            text-align: center;
            font-size: 12px;
        }

        @media (max-width: 768px) {
            .receipt-heading h2 {
                font-size: 22px;
            }

            .receipt-card {
                padding: 18px;
            }

            .receipt-form {
                grid-template-columns: 1fr;
            }

            .form-group.full-width {
                grid-column: auto;
            }

            .upload-button {
                width: 100%;
            }
        }

        @media (max-width: 480px) {
            .receipt-card {
                padding: 15px;
            }

            .receipt-heading {
                flex-direction: column;
                align-items: flex-start;
            }

            .back-link {
                width: 100%;
                justify-content: center;
                box-sizing: border-box;
            }

            .upload-guidelines {
                flex-direction: column;
            }
        }

    </style>

</head>

<body>

<div class="main-content">

    <section class="content receipt-page">

        <div class="receipt-heading">

            <div>

                <div class="breadcrumb">
                    <a href="../dashboard.php">Dashboard</a>
                    / Receipt Management
                </div>

                <h2>Receipt Management</h2>

                <p>
                    Upload, view, and download supporting documents
                    for financial transactions.
                </p>

            </div>

            <a href="../dashboard.php" class="back-link">
                &larr; Back to Dashboard
            </a>

        </div>

        <?php if ($message): ?>
            <div class="receipt-alert success" role="status">
                ✓ <?= receiptEscape($message) ?>
            </div>
        <?php endif; ?>

        <?php if ($error): ?>
            <div class="receipt-alert error" role="alert">
                ! <?= receiptEscape($error) ?>
            </div>
        <?php endif; ?>

        <!-- UPLOAD RECEIPT -->

        <div class="receipt-card">

            <div class="receipt-card-header">

                <div class="receipt-icon">📄</div>

                <div>
                    <h3>Upload Receipt</h3>
                    <p>
                        Attach a receipt or supporting document to a transaction.
                    </p>
                </div>

            </div>

            <form
                method="POST"
                enctype="multipart/form-data"
                class="receipt-form"
                id="receiptForm"
            >

                <input
                    type="hidden"
                    name="csrf_token"
                    value="<?= receiptEscape($_SESSION['csrf_token']) ?>"
                >

                <div class="form-group full-width">

                    <label for="transaction_id">Select Transaction</label>

                    <select
                        name="transaction_id"
                        id="transaction_id"
                        required
                    >

                        <option value="">Choose a transaction...</option>

                        <?php foreach ($transactions as $transaction): ?>

                            <option value="<?= (int)$transaction['transaction_id'] ?>">

                                #<?= (int)$transaction['transaction_id'] ?>
                                -
                                <?= receiptEscape($transaction['description']) ?>
                                -
                                ₱<?= number_format((float)$transaction['amount'], 2) ?>
                                -
                                <?= receiptEscape(ucfirst($transaction['status'])) ?>

                            </option>

                        <?php endforeach; ?>

                    </select>

                    <span class="form-hint">
                        Select the financial transaction associated with this receipt.
                    </span>

                </div>

                <div class="form-group full-width">

                    <label for="receipt">Select Receipt File</label>

                    <input
                        type="file"
                        name="receipt"
                        id="receipt"
                        accept=".pdf,.jpg,.jpeg,.png"
                        required
                    >

                    <span class="form-hint" id="file-name-hint">
                        No file selected.
                    </span>

                </div>

                <div class="form-group full-width">

                    <div class="upload-guidelines">
                        <span>✓ PDF files</span>
                        <span>✓ JPG / JPEG images</span>
                        <span>✓ PNG images</span>
                        <span>Maximum size: 5 MB</span>
                    </div>

                </div>

                <div class="form-group full-width">

                    <button type="submit" class="upload-button">
                        ↑ Upload Receipt
                    </button>

                </div>

            </form>

        </div>

        <!-- UPLOADED RECEIPTS -->

        <div class="receipt-card">

            <div class="table-header">

                <div>
                    <h3>Uploaded Receipts</h3>
                    <p>
                        View or download receipts submitted to the system.
                    </p>
                </div>

                <span class="receipt-count">
                    <?= number_format(count($receipts)) ?> Record(s)
                </span>

            </div>

            <div class="receipt-table-wrapper">

                <table class="receipt-table">

                    <thead>
                        <tr>
                            <th>Receipt ID</th>
                            <th>Transaction</th>
                            <th>File Name</th>
                            <th>Uploaded By</th>
                            <th>Upload Date</th>
                            <th>Actions</th>
                        </tr>
                    </thead>

                    <tbody>

                        <?php if (!empty($receipts)): ?>

                            <?php foreach ($receipts as $receipt): ?>

                                <tr>

                                    <td>
                                        <span class="receipt-id">
                                            #<?= (int)$receipt['receipt_id'] ?>
                                        </span>
                                    </td>

                                    <td>

                                        <span class="transaction-reference">
                                            Transaction #<?= (int)$receipt['transaction_id'] ?>
                                        </span>

                                        <span class="transaction-description">
                                            <?= receiptEscape($receipt['description']) ?>
                                        </span>

                                    </td>

                                    <td>
                                        <span class="file-name">
                                            📎 <?= receiptEscape($receipt['file_name']) ?>
                                        </span>
                                    </td>

                                    <td>
                                        <span class="uploaded-by">
                                            <?= receiptEscape($receipt['full_name']) ?>
                                        </span>
                                    </td>

                                    <td>
                                        <span class="upload-date">
                                            <?= receiptEscape($receipt['uploaded_at'] ?? '') ?>
                                        </span>
                                    </td>

                                    <td>

                                        <div class="receipt-actions">

                                            <a
                                                href="view.php?id=<?= (int)$receipt['receipt_id'] ?>"
                                                class="action-link view-link"
                                                target="_blank"
                                                rel="noopener"
                                            >
                                                View
                                            </a>

                                            <a
                                                href="download.php?id=<?= (int)$receipt['receipt_id'] ?>"
                                                class="action-link download-link"
                                            >
                                                Download
                                            </a>

                                        </div>

                                    </td>

                                </tr>

                            <?php endforeach; ?>

                        <?php else: ?>

                            <tr>
                                <td colspan="6" class="empty-state">

                                    <span class="empty-state-icon">📂</span>

                                    <strong>No receipts uploaded yet</strong>

                                    <span>
                                        Uploaded receipts will appear here.
                                    </span>

                                </td>
                            </tr>

                        <?php endif; ?>

                    </tbody>

                </table>

            </div>

        </div>

        <div class="receipt-footer">
            OrgFinance &mdash; Receipt Management
        </div>

    </section>

</div>

<script>

document.addEventListener('DOMContentLoaded', function () {

    const receiptInput = document.getElementById('receipt');
    const fileNameHint = document.getElementById('file-name-hint');
    const receiptForm = document.getElementById('receiptForm');

    if (!receiptInput || !fileNameHint || !receiptForm) {
        return;
    }

    receiptInput.addEventListener('change', function () {

        if (this.files.length > 0) {

            const file = this.files[0];
            const sizeMB = (file.size / (1024 * 1024)).toFixed(2);

            fileNameHint.textContent =
                file.name + ' (' + sizeMB + ' MB)';

        } else {

            fileNameHint.textContent = 'No file selected.';

        }

    });

    receiptForm.addEventListener('submit', function (event) {

        if (!receiptInput.files.length) {
            event.preventDefault();
            alert('Please select a receipt file.');
            return;
        }

        const file = receiptInput.files[0];

        if (file.size > 5 * 1024 * 1024) {
            event.preventDefault();
            alert('The file must not exceed 5 MB.');
        }

    });

});

</script>

</body>
</html>

<?php
$conn->close();
?>
