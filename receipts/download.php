
<?php
require_once __DIR__ . '/../includes/session.php';
require_once __DIR__ . '/../config/database.php';
require_once __DIR__ . '/../includes/auth.php';
requireActiveAccount($conn);

// ==========================================
// AUTHENTICATION
// ==========================================

if (
    !isset($_SESSION['user_id']) ||
    !isset($_SESSION['role']) ||
    $_SESSION['role'] !== 'treasurer'
) {
    http_response_code(403);
    exit('Access denied.');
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
// DETERMINE RESPONSE MODE
// ==========================================

$mode = $_GET['mode'] ?? 'download';

$isInline = ($mode === 'view');

// ==========================================
// FETCH RECEIPT
// ==========================================

$stmt = $conn->prepare("
    SELECT file_name, file_path
    FROM receipts
    WHERE receipt_id = ?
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
// VALIDATE STORED PATH
// ==========================================

$storedPath = str_replace('\\', '/', $receipt['file_path']);

if (!preg_match(
    '~^uploads/receipts/([a-f0-9]{32}|[a-f0-9]{64})\.(pdf|jpg|jpeg|png)$~i',
    $storedPath
)) {
    http_response_code(403);
    exit('Invalid receipt file path.');
}

// ==========================================
// VERIFY FILE LOCATION
// ==========================================

$receiptDirectory = realpath(__DIR__ . '/../uploads/receipts');
$filePath = realpath(__DIR__ . '/../' . $storedPath);

if (
    $receiptDirectory === false ||
    $filePath === false ||
    !is_file($filePath) ||
    !is_readable($filePath) ||
    !str_starts_with(
        $filePath,
        $receiptDirectory . DIRECTORY_SEPARATOR
    )
) {
    http_response_code(404);
    exit('Receipt file not found.');
}

// ==========================================
// DETECT MIME TYPE
// ==========================================

$finfo = new finfo(FILEINFO_MIME_TYPE);
$mimeType = $finfo->file($filePath);

$allowedTypes = [
    'image/jpeg' => ['jpg', 'jpeg'],
    'image/png'  => ['png'],
    'application/pdf' => ['pdf']
];

$extension = strtolower(pathinfo($filePath, PATHINFO_EXTENSION));

if (
    !isset($allowedTypes[$mimeType]) ||
    !in_array($extension, $allowedTypes[$mimeType], true)
) {
    http_response_code(415);
    exit('Unsupported receipt file format.');
}

// ==========================================
// PREPARE SAFE FILE NAME
// ==========================================

$fileName = basename($receipt['file_name']);

$fileName = preg_replace(
    '/[^a-zA-Z0-9._ -]/',
    '_',
    $fileName
);

if ($fileName === '' || $fileName === '.' || $fileName === '..') {
    $fileName = 'receipt.' . $extension;
}

// ==========================================
// SEND FILE
// ==========================================

// Remove accidental output before sending binary file.
while (ob_get_level() > 0) {
    ob_end_clean();
}

header('Content-Type: ' . $mimeType);
header('Content-Length: ' . filesize($filePath));
header('X-Content-Type-Options: nosniff');
header('Cache-Control: private, no-store, no-cache, must-revalidate');
header('Pragma: no-cache');

if ($isInline) {
    header(
        'Content-Disposition: inline; filename="' .
        str_replace('"', '', $fileName) . '"'
    );
} else {
    header(
        'Content-Disposition: attachment; filename="' .
        str_replace('"', '', $fileName) . '"'
    );
}

readfile($filePath);
exit;
