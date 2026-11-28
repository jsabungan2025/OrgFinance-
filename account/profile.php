
<?php

require_once __DIR__ . '/../includes/session.php';
require_once __DIR__ . '/../config/database.php';
require_once __DIR__ . '/../includes/auth.php';
require_once __DIR__ . '/../includes/csrf.php';

requireActiveAccount($conn);

// ==========================================
// AUTHENTICATION
// ==========================================

$user_id = getCurrentUserId();

if ($user_id === null || $user_id <= 0) {
    header('Location: ../auth/login.php');
    exit;
}

// ==========================================
// INITIALIZE
// ==========================================

$error = '';
$success = '';

$uploadDir = __DIR__ . '/../uploads/profile/';
$uploadUrl = '../uploads/profile/';
$maxFileSize = 2 * 1024 * 1024;

$allowedTypes = [
    'image/jpeg' => 'jpg',
    'image/png'  => 'png',
    'image/webp' => 'webp'
];

// ==========================================
// HANDLE PROFILE PICTURE UPLOAD
// ==========================================

if ($_SERVER['REQUEST_METHOD'] === 'POST') {

    $token = $_POST['csrf_token'] ?? null;

    if (!is_string($token) || !validateCsrfToken($token)) {

        $error = 'Invalid request. Please refresh the page and try again.';

    } elseif (
        !isset($_FILES['profile_picture']) ||
        !is_array($_FILES['profile_picture'])
    ) {

        $error = 'Please select a profile picture.';

    } else {

        $file = $_FILES['profile_picture'];

        if ($file['error'] === UPLOAD_ERR_NO_FILE) {

            $error = 'Please select a profile picture.';

        } elseif ($file['error'] !== UPLOAD_ERR_OK) {

            $error = 'The upload failed. Please try again.';

        } elseif (
            !isset($file['size']) ||
            !is_numeric($file['size']) ||
            (int) $file['size'] <= 0 ||
            (int) $file['size'] > $maxFileSize
        ) {

            $error = 'The image must be greater than 0 bytes and must not exceed 2 MB.';

        } elseif (
            empty($file['tmp_name']) ||
            !is_uploaded_file($file['tmp_name'])
        ) {

            $error = 'Invalid uploaded file.';

        } else {

            try {

                // Verify actual MIME type.
                $finfo = new finfo(FILEINFO_MIME_TYPE);
                $mimeType = $finfo->file($file['tmp_name']);

                $imageInfo = getimagesize($file['tmp_name']);

                if (
                    !isset($allowedTypes[$mimeType]) ||
                    $imageInfo === false
                ) {

                    $error = 'Only valid JPG, PNG, and WEBP images are allowed.';

                } elseif (
                    $imageInfo[0] <= 0 ||
                    $imageInfo[1] <= 0 ||
                    $imageInfo[0] > 4000 ||
                    $imageInfo[1] > 4000
                ) {

                    $error = 'Image dimensions must not exceed 4000 x 4000 pixels.';

                } else {

                    // Create upload folder if necessary.
                    if (
                        !is_dir($uploadDir) &&
                        !mkdir($uploadDir, 0755, true) &&
                        !is_dir($uploadDir)
                    ) {
                        throw new RuntimeException(
                            'Unable to create profile upload directory.'
                        );
                    }

                    if (!is_writable($uploadDir)) {
                        throw new RuntimeException(
                            'Profile upload directory is not writable.'
                        );
                    }

                    // Decode image.
                    $image = false;

                    switch ($mimeType) {

                        case 'image/jpeg':
                            $image = imagecreatefromjpeg($file['tmp_name']);
                            break;

                        case 'image/png':
                            $image = imagecreatefrompng($file['tmp_name']);
                            break;

                        case 'image/webp':
                            if (function_exists('imagecreatefromwebp')) {
                                $image = imagecreatefromwebp($file['tmp_name']);
                            }
                            break;
                    }

                    if ($image === false) {

                        $error = 'Unable to process this image. Please select another image.';

                    } else {

                        // Generate random filename.
                        $extension = $allowedTypes[$mimeType];

                        $filename = bin2hex(random_bytes(16))
                            . '.' . $extension;

                        $destination = $uploadDir . $filename;
                        $picturePath = $uploadUrl . $filename;

                        // Re-encode image to remove original metadata
                        // and reduce risk from malicious image files.
                        $saved = false;

                        switch ($mimeType) {

                            case 'image/jpeg':
                                $saved = imagejpeg($image, $destination, 85);
                                break;

                            case 'image/png':
                                $saved = imagepng($image, $destination, 6);
                                break;

                            case 'image/webp':
                                if (function_exists('imagewebp')) {
                                    $saved = imagewebp($image, $destination, 85);
                                }
                                break;
                        }

                        imagedestroy($image);

                        if (!$saved || !is_file($destination)) {

                            if (is_file($destination)) {
                                @unlink($destination);
                            }

                            $error = 'Unable to save the image. Please try again.';

                        } else {

                            // Get existing profile picture.
                            $oldStmt = $conn->prepare("
                                SELECT profile_picture
                                FROM users
                                WHERE user_id = ?
                                LIMIT 1
                            ");

                            $oldStmt->bind_param('i', $user_id);
                            $oldStmt->execute();

                            $oldResult = $oldStmt->get_result();
                            $oldUser = $oldResult->fetch_assoc();

                            $oldStmt->close();

                            $oldPicturePath = $oldUser['profile_picture'] ?? null;

                            if (!$oldUser) {

                                @unlink($destination);

                                $error = 'User account not found.';

                            } else {

                                // Update database.
                                $updateStmt = $conn->prepare("
                                    UPDATE users
                                    SET profile_picture = ?
                                    WHERE user_id = ?
                                    LIMIT 1
                                ");

                                $updateStmt->bind_param(
                                    'si',
                                    $picturePath,
                                    $user_id
                                );

                                $updateStmt->execute();
                                $updateStmt->close();

                                // Delete previous picture only if it
                                // resolves inside the upload directory.
                                if (!empty($oldPicturePath)) {

                                    $oldFilename = basename(
                                        str_replace(
                                            '\\',
                                            '/',
                                            $oldPicturePath
                                        )
                                    );

                                    $oldFile = $uploadDir . $oldFilename;

                                    $baseDirectory = realpath($uploadDir);
                                    $resolvedOldFile = realpath($oldFile);
                                    $resolvedNewFile = realpath($destination);

                                    if (
                                        $baseDirectory !== false &&
                                        $resolvedOldFile !== false &&
                                        $resolvedNewFile !== false &&
                                        is_file($resolvedOldFile) &&
                                        strpos(
                                            $resolvedOldFile,
                                            $baseDirectory . DIRECTORY_SEPARATOR
                                        ) === 0 &&
                                        $resolvedOldFile !== $resolvedNewFile
                                    ) {
                                        @unlink($resolvedOldFile);
                                    }
                                }

                                $success = 'Profile picture updated successfully.';

                                // Refresh CSRF token.
                                refreshCsrfToken();
                            }
                        }
                    }
                }

            } catch (Throwable $e) {

                error_log(
                    '[OrgFinance Profile Picture Upload] '
                    . $e->getMessage()
                );

                $error = 'An error occurred while uploading your picture. Please try again.';
            }
        }
    }
}

// ==========================================
// GET USER INFORMATION
// ==========================================

try {

    $stmt = $conn->prepare("
        SELECT
            user_id,
            user_code,
            full_name,
            email,
            role,
            account_status,
            created_at,
            profile_picture
        FROM users
        WHERE user_id = ?
        LIMIT 1
    ");

    $stmt->bind_param('i', $user_id);
    $stmt->execute();

    $result = $stmt->get_result();
    $user = $result->fetch_assoc();

    $stmt->close();

} catch (Throwable $e) {

    error_log('[OrgFinance Profile Fetch] ' . $e->getMessage());

    http_response_code(500);
    exit('Unable to load your profile right now. Please try again later.');
}

if (!$user) {
    invalidateUserSession();
    header('Location: ../auth/login.php');
    exit;
}

// ==========================================
// HELPER
// ==========================================

function e($value): string
{
    return htmlspecialchars(
        (string) ($value ?? ''),
        ENT_QUOTES | ENT_SUBSTITUTE,
        'UTF-8'
    );
}

// ==========================================
// PROFILE DATA
// ==========================================

$role = ucwords(str_replace('_', ' ', $user['role'] ?? ''));

$status = ucfirst($user['account_status'] ?? '');

$fullName = $user['full_name'] ?? 'User';

$initials = mb_substr(
    trim($fullName),
    0,
    1,
    'UTF-8'
);

$memberSince = !empty($user['created_at'])
    ? date('F d, Y', strtotime($user['created_at']))
    : 'Not available';

$profilePicture = $user['profile_picture'] ?? '';

$userCode = !empty($user['user_code'])
    ? $user['user_code']
    : 'Not assigned';

$isActive = ($user['account_status'] ?? '') === 'active';

$csrfToken = generateCsrfToken();

?>

<!DOCTYPE html>
<html lang="en">

<head>

    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">

    <title>My Profile | OrgFinance</title>

    <link rel="stylesheet" href="../assets/css/style.css?v=20">

    <style>

/* =========================================
   PROFILE PAGE
========================================= */

.profile-page {
    max-width: 1150px;
    margin: 0 auto;
}

.page-heading {
    margin-bottom: 25px;
}

.page-heading h1 {
    color: #142B4A;
    font-size: 25px;
    font-weight: 700;
    margin-bottom: 5px;
}

.page-heading p {
    color: #748197;
    font-size: 13px;
}

/* =========================================
   SIDEBAR BRAND
========================================= */

.sidebar-brand {
    display: flex;
    align-items: center;
    gap: 12px;
    margin-bottom: 35px;
    padding: 5px 8px;
}

.sidebar-brand img {
    width: 48px;
    height: 48px;
    object-fit: contain;
    background: #FFFFFF;
    padding: 4px;
    border-radius: 10px;
}

.sidebar-brand-text {
    color: #FFFFFF;
    font-size: 20px;
    font-weight: 700;
    letter-spacing: .3px;
}

.sidebar-brand-text span {
    color: #E8B84C;
}

/* =========================================
   PROFILE HEADER
========================================= */

.profile-header {
    display: flex;
    align-items: center;
    gap: 25px;
    background: #FFFFFF;
    padding: 30px;
    margin-bottom: 24px;
    border: 1px solid #E1E7EF;
    border-radius: 14px;
    box-shadow: 0 3px 12px rgba(20,43,74,.04);
}

.profile-photo-wrapper {
    position: relative;
    width: 115px;
    height: 115px;
    flex-shrink: 0;
}

.profile-photo {
    width: 115px;
    height: 115px;
    border-radius: 50%;
    background: #142B4A;
    color: #FFFFFF;
    display: flex;
    align-items: center;
    justify-content: center;
    font-size: 38px;
    font-weight: 700;
    overflow: hidden;
    border: 4px solid #EEF2F7;
    box-shadow: 0 0 0 1px #D8E1EB;
}

.profile-photo img {
    width: 100%;
    height: 100%;
    object-fit: cover;
}

.photo-change-button {
    position: absolute;
    bottom: 0;
    right: 0;
    width: 36px;
    height: 36px;
    border-radius: 50%;
    border: 3px solid #FFFFFF;
    background: #E8B84C;
    color: #142B4A;
    display: flex;
    align-items: center;
    justify-content: center;
    cursor: pointer;
    transition: .2s ease;
}

.photo-change-button:hover {
    background: #D6A633;
    transform: scale(1.08);
}

.photo-change-button svg {
    width: 17px;
    height: 17px;
}

.profile-header-details {
    flex: 1;
    min-width: 0;
}

.profile-header-details h2 {
    font-size: 23px;
    font-weight: 700;
    color: #142B4A;
    margin-bottom: 3px;
    overflow-wrap: anywhere;
}

.profile-email {
    color: #748197;
    font-size: 13px;
    margin-bottom: 12px;
    overflow-wrap: anywhere;
}

.profile-badges {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 8px;
}

.profile-badge {
    display: inline-flex;
    align-items: center;
    padding: 6px 12px;
    border-radius: 30px;
    font-size: 11px;
    font-weight: 700;
}

.role-badge {
    background: #E8EEF6;
    color: #1E416D;
}

.status-active {
    background: #EAF7EE;
    color: #15803D;
}

.status-inactive {
    background: #FEF2F2;
    color: #DC2626;
}

.status-suspended {
    background: #FFF0F0;
    color: #B42318;
}

/* =========================================
   PROFILE CARD
========================================= */

.profile-card {
    background: #FFFFFF;
    padding: 27px;
    margin-bottom: 24px;
    border: 1px solid #E1E7EF;
    border-radius: 14px;
    box-shadow: 0 3px 12px rgba(20,43,74,.04);
}

.profile-card-header {
    display: flex;
    align-items: center;
    gap: 12px;
    padding-bottom: 18px;
    margin-bottom: 24px;
    border-bottom: 1px solid #E8EDF3;
}

.profile-card-header-icon {
    width: 42px;
    height: 42px;
    background: #E8EEF6;
    color: #142B4A;
    display: flex;
    align-items: center;
    justify-content: center;
    border-radius: 10px;
}

.profile-card-header-icon svg {
    width: 20px;
    height: 20px;
}

.profile-card-header h3 {
    color: #142B4A;
    font-size: 16px;
    font-weight: 700;
}

.profile-card-header p {
    color: #748197;
    font-size: 12px;
    margin-top: 2px;
}

.profile-info-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 25px 35px;
}

.info-item {
    min-width: 0;
}

.info-item label {
    display: block;
    color: #748197;
    font-size: 12px;
    font-weight: 500;
    margin-bottom: 7px;
}

.info-item p {
    color: #263247;
    font-size: 14px;
    font-weight: 600;
    overflow-wrap: anywhere;
}

.user-code {
    color: #2563EB !important;
    letter-spacing: .5px;
}

/* =========================================
   ACCOUNT INFORMATION
========================================= */

.account-details-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 15px;
}

.account-detail-item {
    padding: 17px;
    background: #F7F9FC;
    border: 1px solid #E8EDF3;
    border-radius: 10px;
}

.account-detail-item label {
    display: block;
    font-size: 11px;
    color: #748197;
    margin-bottom: 5px;
}

.account-detail-item p {
    color: #142B4A;
    font-weight: 700;
    font-size: 13px;
}

/* =========================================
   ACTIONS
========================================= */

.profile-actions {
    display: flex;
    flex-wrap: wrap;
    gap: 12px;
    margin-top: 25px;
}

.profile-action {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 8px;
    padding: 11px 18px;
    border-radius: 8px;
    border: 1px solid transparent;
    font-size: 13px;
    font-weight: 600;
    text-decoration: none;
    cursor: pointer;
    transition: .2s ease;
}

.profile-action-primary {
    background: #142B4A;
    color: #FFFFFF;
}

.profile-action-primary:hover {
    background: #1E416D;
    transform: translateY(-1px);
}

.profile-action-secondary {
    background: #FFFFFF;
    color: #142B4A;
    border-color: #D5DEE8;
}

.profile-action-secondary:hover {
    background: #F3F6FA;
}

/* =========================================
   ALERTS
========================================= */

.profile-message {
    padding: 14px 17px;
    border-radius: 9px;
    margin-bottom: 20px;
    font-size: 13px;
}

.profile-message-success {
    color: #166534;
    background: #EAF7EE;
    border: 1px solid #C7E9D1;
}

.profile-message-error {
    color: #991B1B;
    background: #FEF2F2;
    border: 1px solid #FECACA;
}

/* =========================================
   PHOTO MODAL
========================================= */

.photo-modal {
    display: none;
    position: fixed;
    inset: 0;
    z-index: 9999;
    background: rgba(15, 23, 42, .55);
    align-items: center;
    justify-content: center;
    padding: 20px;
}

.photo-modal.show {
    display: flex;
}

.photo-modal-content {
    width: 100%;
    max-width: 460px;
    background: #FFFFFF;
    padding: 28px;
    border-radius: 16px;
    box-shadow: 0 20px 60px rgba(0,0,0,.18);
    animation: modalFade .2s ease;
}

@keyframes modalFade {
    from {
        opacity: 0;
        transform: translateY(10px);
    }
    to {
        opacity: 1;
        transform: translateY(0);
    }
}

.photo-modal-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    margin-bottom: 8px;
}

.photo-modal-header h3 {
    color: #142B4A;
    font-size: 18px;
}

.photo-modal-close {
    border: none;
    background: transparent;
    color: #748197;
    font-size: 25px;
    line-height: 1;
    cursor: pointer;
}

.photo-modal-close:hover {
    color: #142B4A;
}

.photo-modal-description {
    color: #748197;
    font-size: 12px;
    margin-bottom: 22px;
}

.photo-preview-container {
    display: flex;
    flex-direction: column;
    align-items: center;
    margin-bottom: 22px;
}

.photo-preview {
    width: 130px;
    height: 130px;
    border-radius: 50%;
    background: #E8EEF6;
    color: #142B4A;
    display: flex;
    align-items: center;
    justify-content: center;
    overflow: hidden;
    font-size: 35px;
    font-weight: 700;
    border: 4px solid #F3F6FA;
    box-shadow: 0 0 0 1px #D5DEE8;
}

.photo-preview img {
    width: 100%;
    height: 100%;
    object-fit: cover;
}

.photo-file-input {
    width: 100%;
    margin-bottom: 12px;
    padding: 12px;
    background: #F7F9FC;
    border: 1px dashed #CBD5E1;
    border-radius: 8px;
}

.photo-upload-note {
    color: #748197;
    font-size: 11px;
    line-height: 1.6;
    margin-bottom: 18px;
}

.photo-modal-actions {
    display: flex;
    gap: 10px;
}

.photo-modal-actions button {
    flex: 1;
}

.photo-submit-button {
    background: #142B4A;
    color: #FFFFFF;
}

.photo-submit-button:hover {
    background: #1E416D;
}

.photo-cancel-button {
    background: #F1F5F9;
    color: #334155;
    border: 1px solid #D5DEE8;
}

.photo-cancel-button:hover {
    background: #E2E8F0;
}

/* =========================================
   RESPONSIVE
========================================= */

@media (max-width: 850px) {
    .profile-header {
        padding: 24px;
    }

    .profile-info-grid {
        gap: 22px;
    }
}

@media (max-width: 650px) {
    .profile-header {
        flex-direction: column;
        align-items: flex-start;
        padding: 22px;
        gap: 17px;
    }

    .profile-photo-wrapper,
    .profile-photo {
        width: 95px;
        height: 95px;
    }

    .profile-photo {
        font-size: 32px;
    }

    .profile-header-details h2 {
        font-size: 20px;
    }

    .profile-info-grid,
    .account-details-grid {
        grid-template-columns: 1fr;
        gap: 18px;
    }

    .profile-card {
        padding: 20px;
    }

    .profile-actions {
        flex-direction: column;
    }

    .profile-action {
        width: 100%;
    }

    .photo-modal-content {
        padding: 22px;
    }

    .photo-modal-actions {
        flex-direction: column;
    }
}

    </style>

</head>

<body>

<div class="dashboard-layout">

    <!-- SIDEBAR -->
    <aside class="sidebar">

        <div class="sidebar-brand">

            <img
                src="../assets/images/orgfinance-logo.png"
                alt="OrgFinance Logo"
            >

            <div class="sidebar-brand-text">
                Org<span>Finance</span>
            </div>

        </div>

        <nav>

            <p class="nav-label">Main Menu</p>

            <a href="../dashboard.php" class="nav-item">
                Dashboard
            </a>

            <p class="nav-label">Account</p>

            <a href="index.php" class="nav-item active">
                My Profile
            </a>

        </nav>

    </aside>

    <!-- MAIN CONTENT -->
    <main class="main-content">

        <header class="topbar">

            <h2>My Profile</h2>

            <div class="user-profile">
                <strong><?= e($fullName) ?></strong>
                <small><?= e($role) ?></small>
            </div>

        </header>

        <div class="profile-page">

            <!-- PAGE HEADING -->
            <section class="page-heading">

                <h1>Account Overview</h1>

                <p>
                    View your account information and manage your profile.
                </p>

            </section>

            <!-- SUCCESS MESSAGE -->
            <?php if ($success): ?>

                <div class="profile-message profile-message-success" role="status">
                    <?= e($success) ?>
                </div>

            <?php endif; ?>

            <!-- ERROR MESSAGE -->
            <?php if ($error): ?>

                <div class="profile-message profile-message-error" role="alert">
                    <?= e($error) ?>
                </div>

            <?php endif; ?>

            <!-- PROFILE HEADER -->
            <section class="profile-header">

                <!-- PROFILE PHOTO -->
                <div class="profile-photo-wrapper">

                    <div class="profile-photo" id="mainProfilePhoto">

                        <?php if (!empty($profilePicture)): ?>

                            <img
                                src="<?= e($profilePicture) ?>"
                                alt="Profile picture"
                                id="currentProfileImage"
                            >

                        <?php else: ?>

                            <?= e($initials) ?>

                        <?php endif; ?>

                    </div>

                    <button
                        type="button"
                        class="photo-change-button"
                        onclick="openPhotoModal()"
                        aria-label="Change profile picture"
                        title="Change profile picture"
                    >

                        <svg
                            xmlns="http://www.w3.org/2000/svg"
                            viewBox="0 0 24 24"
                            fill="none"
                            stroke="currentColor"
                            stroke-width="2"
                            stroke-linecap="round"
                            stroke-linejoin="round"
                        >

                            <path d="M14 4h-4l-2 3H4a2 2 0 0 0-2 2v9a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2V9a2 2 0 0 a0-2h-4l-2-3z"/>

                            <circle cx="12" cy="13" r="3"/>

                        </svg>

                    </button>

                </div>

                <!-- USER DETAILS -->
                <div class="profile-header-details">

                    <h2><?= e($fullName) ?></h2>

                    <p class="profile-email">
                        <?= e($user['email']) ?>
                    </p>

                    <div class="profile-badges">

                        <span class="profile-badge role-badge">
                            <?= e($role) ?>
                        </span>

                        <span class="profile-badge <?= $isActive ? 'status-active' : 'status-inactive' ?>">
                            <?= e($status) ?> Account
                        </span>

                    </div>

                </div>

            </section>

            <!-- PERSONAL INFORMATION -->
            <section class="profile-card">

                <div class="profile-card-header">

                    <div class="profile-card-header-icon">

                        <svg
                            xmlns="http://www.w3.org/2000/svg"
                            viewBox="0 0 24 24"
                            fill="none"
                            stroke="currentColor"
                            stroke-width="2"
                            stroke-linecap="round"
                            stroke-linejoin="round"
                        >

                            <circle cx="12" cy="8" r="4"/>
                            <path d="M5 20a7 7 0 0 1 14 0"/>

                        </svg>

                    </div>

                    <div>

                        <h3>Personal Information</h3>
                        <p>Your registered account information</p>

                    </div>

                </div>

                <div class="profile-info-grid">

                    <div class="info-item">

                        <label>Full Name</label>
                        <p><?= e($fullName) ?></p>

                    </div>

                    <div class="info-item">

                        <label>Email Address</label>
                        <p><?= e($user['email']) ?></p>

                    </div>

                    <div class="info-item">

                        <label>Organization User Code</label>

                        <p class="user-code">
                            <?= e($userCode) ?>
                        </p>

                    </div>

                    <div class="info-item">

                        <label>Account Role</label>
                        <p><?= e($role) ?></p>

                    </div>

                </div>

            </section>

            <!-- ACCOUNT INFORMATION -->
            <section class="profile-card">

                <div class="profile-card-header">

                    <div class="profile-card-header-icon">

                        <svg
                            xmlns="http://www.w3.org/2000/svg"
                            viewBox="0 0 24 24"
                            fill="none"
                            stroke="currentColor"
                            stroke-width="2"
                            stroke-linecap="round"
                            stroke-linejoin="round"
                        >

                            <rect x="3" y="4" width="18" height="17" rx="2"/>
                            <path d="M16 2v4"/>
                            <path d="M8 2v4"/>
                            <path d="M3 10h18"/>

                        </svg>

                    </div>

                    <div>

                        <h3>Account Information</h3>
                        <p>Account status and membership details</p>

                    </div>

                </div>

                <div class="account-details-grid">

                    <div class="account-detail-item">

                        <label>Account Status</label>
                        <p><?= e($status) ?></p>

                    </div>

                    <div class="account-detail-item">

                        <label>Member Since</label>
                        <p><?= e($memberSince) ?></p>

                    </div>

                </div>

                <div class="profile-actions">

                    <a
                        href="../dashboard.php"
                        class="profile-action profile-action-primary"
                    >
                        &larr; Back to Dashboard
                    </a>

                </div>

            </section>

        </div>

    </main>

</div>

<!-- CHANGE PROFILE PHOTO MODAL -->

<div
    class="photo-modal"
    id="photoModal"
    aria-hidden="true"
>

    <div
        class="photo-modal-content"
        role="dialog"
        aria-modal="true"
        aria-labelledby="photoModalTitle"
    >

        <div class="photo-modal-header">

            <h3 id="photoModalTitle">
                Change Profile Picture
            </h3>

            <button
                type="button"
                class="photo-modal-close"
                onclick="closePhotoModal()"
                aria-label="Close"
            >
                &times;
            </button>

        </div>

        <p class="photo-modal-description">
            Choose a photo to personalize your OrgFinance account.
        </p>

        <div class="photo-preview-container">

            <div class="photo-preview" id="photoPreview">

                <?php if (!empty($profilePicture)): ?>

                    <img
                        src="<?= e($profilePicture) ?>"
                        alt="Current profile picture preview"
                    >

                <?php else: ?>

                    <?= e($initials) ?>

                <?php endif; ?>

            </div>

        </div>

        <!-- UPLOAD FORM -->

        <form
            method="POST"
            enctype="multipart/form-data"
            id="photoUploadForm"
        >

            <input
                type="hidden"
                name="csrf_token"
                value="<?= e($csrfToken) ?>"
            >

            <input
                type="file"
                name="profile_picture"
                id="profile_picture"
                class="photo-file-input"
                accept="image/jpeg,image/png,image/webp"
                required
            >

            <p class="photo-upload-note">
                JPG, PNG, or WEBP only. Maximum file size is 2 MB.
                Choose a clear square image for the best appearance.
            </p>

            <div class="photo-modal-actions">

                <button
                    type="button"
                    class="profile-action photo-cancel-button"
                    onclick="closePhotoModal()"
                >
                    Cancel
                </button>

                <button
                    type="submit"
                    class="profile-action photo-submit-button"
                >
                    Save Profile Picture
                </button>

            </div>

        </form>

    </div>

</div>

<script>

// ==========================================
// PROFILE PHOTO MODAL
// ==========================================

const photoModal = document.getElementById('photoModal');
const photoInput = document.getElementById('profile_picture');
const photoPreview = document.getElementById('photoPreview');

function openPhotoModal() {
    photoModal.classList.add('show');
    photoModal.setAttribute('aria-hidden', 'false');
    document.body.style.overflow = 'hidden';
}

function closePhotoModal() {
    photoModal.classList.remove('show');
    photoModal.setAttribute('aria-hidden', 'true');
    document.body.style.overflow = '';
}

photoModal.addEventListener('click', function(event) {

    if (event.target === photoModal) {
        closePhotoModal();
    }

});

document.addEventListener('keydown', function(event) {

    if (
        event.key === 'Escape' &&
        photoModal.classList.contains('show')
    ) {
        closePhotoModal();
    }

});

// ==========================================
// IMAGE PREVIEW
// ==========================================

photoInput.addEventListener('change', function() {

    const file = this.files[0];

    if (!file) {
        return;
    }

    const allowedTypes = [
        'image/jpeg',
        'image/png',
        'image/webp'
    ];

    if (!allowedTypes.includes(file.type)) {
        alert('Please select a JPG, PNG, or WEBP image.');
        this.value = '';
        return;
    }

    if (file.size > 2 * 1024 * 1024) {
        alert('The image must not exceed 2 MB.');
        this.value = '';
        return;
    }

    const reader = new FileReader();

    reader.onload = function(event) {

        photoPreview.innerHTML = '';

        const img = document.createElement('img');

        img.src = event.target.result;
        img.alt = 'Selected profile picture preview';

        photoPreview.appendChild(img);

    };

    reader.readAsDataURL(file);

});

</script>

</body>
</html>
