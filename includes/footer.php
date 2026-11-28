
<?php
/**
 * ==========================================
 * ORGFINANCE - SHARED FOOTER
 * ==========================================
 */

// ==========================================
// CURRENT YEAR
// ==========================================

$currentYear = date('Y');

// ==========================================
// APPLICATION NAME
// ==========================================

$footerAppName = defined('APP_NAME')
    ? APP_NAME
    : 'OrgFinance';

// Escape output.
$footerAppName = htmlspecialchars(
    (string) $footerAppName,
    ENT_QUOTES | ENT_SUBSTITUTE,
    'UTF-8'
);

$footerYear = htmlspecialchars(
    (string) $currentYear,
    ENT_QUOTES | ENT_SUBSTITUTE,
    'UTF-8'
);

?>

<footer class="main-footer">

    <div class="footer-content">

        <!-- BRAND -->
        <div class="footer-brand">

            <strong><?= $footerAppName; ?></strong>

            <span>
                Organization Financial Management System
            </span>

        </div>

        <!-- FOOTER INFORMATION -->
        <div class="footer-info">

            <p>
                &copy; <?= $footerYear; ?>
                <?= $footerAppName; ?>. All rights reserved.
            </p>

            <p>
                Financial transparency and accountability.
            </p>

        </div>

    </div>

</footer>

<style>

/* ==========================================
   MAIN FOOTER
========================================== */

.main-footer {
    width: 100%;
    box-sizing: border-box;

    margin-top: 35px;
    padding: 22px 25px;

    background: #ffffff;
    border-top: 1px solid #e2e8f0;
}

/* ==========================================
   FOOTER CONTENT
========================================== */

.footer-content {
    width: 100%;
    max-width: 1250px;

    margin: 0 auto;

    display: flex;
    justify-content: space-between;
    align-items: center;

    flex-wrap: wrap;
    gap: 15px;
}

/* ==========================================
   FOOTER BRAND
========================================== */

.footer-brand {
    display: flex;
    flex-direction: column;
    gap: 5px;
}

.footer-brand strong {
    color: #172554;
    font-size: 16px;
    font-weight: 800;
}

.footer-brand span {
    color: #64748b;
    font-size: 12px;
}

/* ==========================================
   FOOTER INFORMATION
========================================== */

.footer-info {
    text-align: right;
}

.footer-info p {
    margin: 4px 0;

    color: #64748b;
    font-size: 12px;
    line-height: 1.5;
}

/* ==========================================
   RESPONSIVE DESIGN
========================================== */

@media (max-width: 600px) {

    .main-footer {
        padding: 20px 15px;
    }

    .footer-content {
        flex-direction: column;
        align-items: flex-start;
        gap: 12px;
    }

    .footer-info {
        text-align: left;
    }

}

</style>
