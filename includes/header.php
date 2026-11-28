
<?php
/**
 * ==========================================
 * ORGFINANCE - SHARED HEADER
 * ==========================================
 *
 * Displays:
 * - Organization branding
 * - Application name
 * - Current user name
 * - Current user role
 *
 */

// ==========================================
// LOAD SESSION
// ==========================================

require_once __DIR__ . '/session.php';

// ==========================================
// LOAD APPLICATION CONFIGURATION
// ==========================================

$appConfigPath = __DIR__ . '/../config/app.php';

if (is_file($appConfigPath)) {
    require_once $appConfigPath;
}

// ==========================================
// USER INFORMATION
// ==========================================

$rawHeaderUserName = $_SESSION['full_name'] ?? 'User';

if (!is_string($rawHeaderUserName)) {
    $rawHeaderUserName = 'User';
}

$headerUserName = trim($rawHeaderUserName);

if ($headerUserName === '') {
    $headerUserName = 'User';
}

// Limit unusually long displayed names.
if (function_exists('mb_substr')) {
    $headerUserName = mb_substr(
        $headerUserName,
        0,
        100,
        'UTF-8'
    );
} else {
    $headerUserName = substr(
        $headerUserName,
        0,
        100
    );
}

// ==========================================
// USER ROLE
// ==========================================

$rawHeaderUserRole = $_SESSION['role'] ?? 'member';

if (!is_string($rawHeaderUserRole)) {
    $rawHeaderUserRole = '';
}

$headerUserRole = strtolower(
    trim($rawHeaderUserRole)
);

// ==========================================
// ROLE LABELS
// ==========================================

$headerRoleLabels = [
    'president' => 'President',
    'adviser'   => 'Faculty Adviser',
    'treasurer' => 'Treasurer',
    'auditor'   => 'Auditor',
    'member'    => 'Member'
];

$headerDisplayRole = $headerRoleLabels[$headerUserRole]
    ?? 'User';

// ==========================================
// APPLICATION BRANDING
// ==========================================

$headerAppName = defined('APP_NAME')
    ? APP_NAME
    : 'OrgFinance';

$headerAppDescription =
    'Organization Financial Management System';

// ==========================================
// ESCAPE OUTPUT
// ==========================================

$headerUserName = htmlspecialchars(
    $headerUserName,
    ENT_QUOTES | ENT_SUBSTITUTE,
    'UTF-8'
);

$headerDisplayRole = htmlspecialchars(
    $headerDisplayRole,
    ENT_QUOTES | ENT_SUBSTITUTE,
    'UTF-8'
);

$headerAppName = htmlspecialchars(
    $headerAppName,
    ENT_QUOTES | ENT_SUBSTITUTE,
    'UTF-8'
);

$headerAppDescription = htmlspecialchars(
    $headerAppDescription,
    ENT_QUOTES | ENT_SUBSTITUTE,
    'UTF-8'
);

// ==========================================
// LOGO PATH
// ==========================================

$headerLogoPath = '../assets/images/orgfinance-logo.png';

?>

<header class="orgfinance-header">

    <!-- BRAND -->
    <div class="orgfinance-header-left">

        <div class="orgfinance-logo">

            <img
                src="<?= htmlspecialchars(
                    $headerLogoPath,
                    ENT_QUOTES | ENT_SUBSTITUTE,
                    'UTF-8'
                ); ?>"
                alt="OrgFinance Logo"
                onerror="this.style.display='none'; this.nextElementSibling.style.display='flex';"
            >

            <span
                class="logo-symbol"
                style="display:none;"
                aria-hidden="true"
            >
                OF
            </span>

        </div>

        <div class="orgfinance-brand">

            <h2><?= $headerAppName; ?></h2>

            <p><?= $headerAppDescription; ?></p>

        </div>

    </div>

    <!-- USER INFORMATION -->
    <div class="orgfinance-header-right">

        <div class="orgfinance-user-info">

            <span class="orgfinance-user-name">
                <?= $headerUserName; ?>
            </span>

            <span class="orgfinance-user-role">
                <?= $headerDisplayRole; ?>
            </span>

        </div>

    </div>

</header>

<style>

/* ==========================================
   ORGFINANCE HEADER
========================================== */

.orgfinance-header {
    width: 100%;
    min-height: 75px;
    padding: 12px 25px;
    box-sizing: border-box;

    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 20px;

    background: #ffffff;
    border-bottom: 1px solid #e2e8f0;
    box-shadow: 0 2px 8px rgba(15, 23, 42, 0.04);

    position: relative;
    z-index: 10;
}

/* ==========================================
   BRAND
========================================== */

.orgfinance-header-left {
    display: flex;
    align-items: center;
    gap: 12px;

    min-width: 0;
}

.orgfinance-logo {
    width: 43px;
    height: 43px;
    min-width: 43px;

    border-radius: 10px;

    display: flex;
    justify-content: center;
    align-items: center;

    background: #1e3a8a;
    color: #ffffff;

    overflow: hidden;
}

.orgfinance-logo img {
    width: 100%;
    height: 100%;
    object-fit: contain;
    padding: 3px;
}

.logo-symbol {
    width: 100%;
    height: 100%;

    justify-content: center;
    align-items: center;

    font-weight: 800;
    font-size: 15px;
    letter-spacing: -1px;
}

.orgfinance-brand {
    min-width: 0;
}

.orgfinance-brand h2 {
    margin: 0;

    color: #172554;
    font-size: 19px;
    font-weight: 800;
}

.orgfinance-brand p {
    margin: 4px 0 0;

    color: #64748b;
    font-size: 11px;
}

/* ==========================================
   USER INFORMATION
========================================== */

.orgfinance-header-right {
    display: flex;
    align-items: center;
    justify-content: flex-end;

    min-width: 0;
}

.orgfinance-user-info {
    display: flex;
    flex-direction: column;
    align-items: flex-end;
    gap: 4px;

    max-width: 220px;
}

.orgfinance-user-name {
    color: #172554;
    font-size: 14px;
    font-weight: 700;

    overflow-wrap: anywhere;
    text-align: right;
}

.orgfinance-user-role {
    color: #64748b;
    font-size: 12px;
    text-align: right;
}

/* ==========================================
   RESPONSIVE DESIGN
========================================== */

@media (max-width: 600px) {

    .orgfinance-header {
        padding: 12px 15px;
        gap: 10px;
    }

    .orgfinance-header-left {
        gap: 9px;
    }

    .orgfinance-brand h2 {
        font-size: 16px;
    }

    .orgfinance-brand p {
        font-size: 10px;
    }

    .orgfinance-logo {
        width: 38px;
        height: 38px;
        min-width: 38px;
    }

    .orgfinance-user-info {
        max-width: 125px;
    }

    .orgfinance-user-name {
        font-size: 12px;
    }

    .orgfinance-user-role {
        font-size: 11px;
    }
}

@media (max-width: 360px) {

    .orgfinance-header {
        padding: 10px;
    }

    .orgfinance-brand p {
        display: none;
    }

    .orgfinance-user-info {
        max-width: 105px;
    }
}

</style>
