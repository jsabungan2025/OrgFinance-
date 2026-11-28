
<?php
require_once __DIR__ . '/../includes/session.php';
require_once __DIR__ . '/../config/database.php';
require_once __DIR__ . '/../includes/auth.php';
requireActiveAccount($conn);

// ==========================================
// AUTHENTICATION AND PERMISSIONS
// ==========================================

if (
    !isset($_SESSION['user_id']) ||
    !isset($_SESSION['role']) ||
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
    return htmlspecialchars((string) $value, ENT_QUOTES, 'UTF-8');
}

// ==========================================
// VALIDATE RECEIPT ID
// ==========================================

$receiptId = filter_input(INPUT_GET, 'id', FILTER_VALIDATE_INT);

if (!$receiptId || $receiptId < 1) {
    http_response_code(400);
    exit('Invalid receipt ID.');
}

// ==========================================
// FETCH RECEIPT DETAILS
// ==========================================

$stmt = $conn->prepare("
    SELECT
        r.receipt_id,
        r.transaction_id,
        r.file_name,
        r.file_path,
        r.uploaded_at,
        u.full_name AS uploader_name,
        t.transaction_type,
        t.amount,
        t.description,
        t.transaction_date
    FROM receipts r
    LEFT JOIN users u ON r.uploaded_by = u.user_id
    LEFT JOIN transactions t ON r.transaction_id = t.transaction_id
    WHERE r.receipt_id = ?
    LIMIT 1
");

$stmt->bind_param("i", $receiptId);
$stmt->execute();

$result = $stmt->get_result();
$receipt = $result->fetch_assoc();
$stmt->close();

if (!$receipt) {
    http_response_code(404);
    exit('Receipt not found.');
}

// ==========================================
// VALIDATE FILE PATH
// ==========================================

$storedPath = str_replace('\\', '/', $receipt['file_path']);
$fileError = null;
$filePath = null;
$mimeType = null;

if (!preg_match(
    '~^uploads/receipts/([a-f0-9]{32}|[a-f0-9]{64})\.(pdf|jpg|jpeg|png)$~i',
    $storedPath
)) {
    $fileError = 'Invalid receipt file path.';
} else {
    $uploadDirectory = realpath(__DIR__ . '/../uploads/receipts');
    $filePath = realpath(__DIR__ . '/../' . $storedPath);

    if (
        $uploadDirectory === false ||
        $filePath === false ||
        !is_file($filePath) ||
        !is_readable($filePath) ||
        !str_starts_with(
            $filePath,
            $uploadDirectory . DIRECTORY_SEPARATOR
        )
    ) {
        $fileError = 'Receipt file could not be found.';
    } else {
        $finfo = new finfo(FILEINFO_MIME_TYPE);
        $mimeType = $finfo->file($filePath);

        $allowedTypes = [
            'image/jpeg' => ['jpg', 'jpeg'],
            'image/png' => ['png'],
            'application/pdf' => ['pdf']
        ];

        $extension = strtolower(pathinfo($filePath, PATHINFO_EXTENSION));

        if (
            !isset($allowedTypes[$mimeType]) ||
            !in_array($extension, $allowedTypes[$mimeType], true)
        ) {
            $fileError = 'The receipt file format does not match its contents.';
        }
    }
}

// ==========================================
// PREPARE VIEW AND DOWNLOAD URLS
// ==========================================

$isImage = isset($mimeType) &&
    in_array($mimeType, ['image/jpeg', 'image/png'], true);

$isPdf = $mimeType === 'application/pdf';

$downloadUrl = 'download.php?id=' . (int) $receiptId;

$viewUrl = 'download.php?id=' . (int) $receiptId . '&mode=view';

// ==========================================
// DISPLAY RECEIPT
// ==========================================
?>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">

    <title>View Receipt | OrgFinance</title>

    <style>
        * {
            box-sizing: border-box;
        }

        body {
            margin: 0;
            padding: 30px;
            background: #f4f6fa;
            color: #263445;
            font-family: Arial, sans-serif;
        }

        .container {
            max-width: 1100px;
            margin: auto;
        }

        .header {
            display: flex;
            justify-content: space-between;
            align-items: center;
            flex-wrap: wrap;
            gap: 15px;
            margin-bottom: 25px;
        }

        h1 {
            margin: 0;
            color: #173b68;
        }

        .button {
            display: inline-block;
            padding: 11px 18px;
            border-radius: 7px;
            text-decoration: none;
            color: white;
            font-weight: bold;
            background: #17477e;
            margin: 3px;
        }

        .button.download {
            background: #198754;
        }

        .details,
        .preview {
            background: white;
            padding: 25px;
            margin-bottom: 22px;
            border-radius: 12px;
            box-shadow: 0 3px 12px rgba(0,0,0,.06);
        }

        .details-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
            gap: 20px;
        }

        .detail-label {
            display: block;
            color: #718096;
            font-size: 13px;
            margin-bottom: 6px;
        }

        .detail-value {
            font-weight: bold;
            overflow-wrap: anywhere;
        }

        .preview {
            text-align: center;
        }

        .preview img {
            display: block;
            max-width: 100%;
            max-height: 750px;
            width: auto;
            height: auto;
            margin: auto;
            object-fit: contain;
            background: #fff;
        }

        .pdf-frame {
            width: 100%;
            height: 750px;
            border: none;
        }

        .error {
            padding: 20px;
            border-radius: 8px;
            color: #842029;
            background: #f8d7da;
        }

        @media(max-width: 600px) {
            body {
                padding: 15px;
            }

            .details,
            .preview {
                padding: 18px;
            }

            .pdf-frame {
                height: 550px;
            }
        }
    </style>
</head>

<body>

<div class="container">

    <!-- HEADER -->
    <div class="header">

        <h1>Receipt Details</h1>

        <div>
            <a href="index.php" class="button">
                Back to Receipts
            </a>

            <a href="<?= receiptEscape($downloadUrl) ?>"
               class="button download">
                Download
            </a>
        </div>

    </div>

    <!-- RECEIPT INFORMATION -->
    <div class="details">

        <h2>Receipt Information</h2>

        <div class="details-grid">

            <div>
                <span class="detail-label">Receipt ID</span>
                <span class="detail-value">
                    #<?= (int) $receipt['receipt_id'] ?>
                </span>
            </div>

            <div>
                <span class="detail-label">Transaction ID</span>
                <span class="detail-value">
                    #<?= (int) $receipt['transaction_id'] ?>
                </span>
            </div>

            <div>
                <span class="detail-label">File Name</span>
                <span class="detail-value">
                    <?= receiptEscape($receipt['file_name']) ?>
                </span>
            </div>

            <div>
                <span class="detail-label">Uploaded By</span>
                <span class="detail-value">
                    <?= receiptEscape($receipt['uploader_name'] ?? 'Unknown') ?>
                </span>
            </div>

            <div>
                <span class="detail-label">Upload Date</span>
                <span class="detail-value">
                    <?= receiptEscape($receipt['uploaded_at']) ?>
                </span>
            </div>

            <div>
                <span class="detail-label">Transaction Type</span>
                <span class="detail-value">
                    <?= receiptEscape(
                        ucfirst($receipt['transaction_type'] ?? 'Unknown')
                    ) ?>
                </span>
            </div>

            <div>
                <span class="detail-label">Amount</span>
                <span class="detail-value">
                    ₱<?= number_format((float) ($receipt['amount'] ?? 0), 2) ?>
                </span>
            </div>

            <div>
                <span class="detail-label">Transaction Date</span>
                <span class="detail-value">
                    <?= receiptEscape(
                        $receipt['transaction_date'] ?? 'N/A'
                    ) ?>
                </span>
            </div>

        </div>

        <div style="margin-top:20px;">

            <span class="detail-label">Description</span>

            <span class="detail-value">
                <?= receiptEscape(
                    $receipt['description'] ?? 'No description'
                ) ?>
            </span>

        </div>

    </div>

    <!-- RECEIPT PREVIEW -->
    <div class="preview">

        <h2>Receipt Preview</h2>

        <?php if ($fileError !== null): ?>

            <div class="error">
                <?= receiptEscape($fileError) ?>
            </div>

        <?php elseif ($isImage): ?>

            <img
                src="<?= receiptEscape($viewUrl) ?>"
                alt="Uploaded receipt"
            >

        <?php elseif ($isPdf): ?>

            <iframe
                class="pdf-frame"
                src="<?= receiptEscape($viewUrl) ?>"
                title="Receipt PDF"
            ></iframe>

        <?php else: ?>

            <div class="error">
                Preview is unavailable for this file.
                Please download it instead.
            </div>

        <?php endif; ?>

    </div>

</div>

</body>
</html>
