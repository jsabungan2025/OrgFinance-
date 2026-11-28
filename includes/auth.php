
<?php
/**
 * ==========================================
 * ORGFINANCE - AUTHENTICATION & AUTHORIZATION
 * ==========================================
 *
 * Handles:
 * - Login session validation
 * - Current user information
 * - Role-based access control
 * - Account status verification
 * - Transaction approval permissions
 */

require_once __DIR__ . '/session.php';

// ==========================================
// LOGIN URL
// ==========================================

if (!function_exists('orgFinanceLoginUrl')) {

    function orgFinanceLoginUrl(): string
    {
        // Prefer the configured application URL.
        if (defined('APP_URL') && APP_URL !== '') {
            return rtrim(APP_URL, '/') . '/auth/login.php';
        }

        $scriptName = str_replace(
            '\\',
            '/',
            (string) ($_SERVER['SCRIPT_NAME'] ?? '')
        );

        $segments = array_values(
            array_filter(
                explode('/', trim($scriptName, '/')),
                'strlen'
            )
        );

        $appDirectories = [
            'account',
            'approvals',
            'assets',
            'auth',
            'budgets',
            'categories',
            'config',
            'database',
            'includes',
            'logs',
            'profile',
            'receipts',
            'reports',
            'transactions',
            'uploads',
            'users'
        ];

        $rootFiles = [
            'index.php',
            'dashboard.php'
        ];

        $basePath = '';

        if (isset($segments[1])) {

            if (
                in_array(
                    strtolower($segments[1]),
                    $appDirectories,
                    true
                ) ||
                in_array(
                    strtolower($segments[1]),
                    $rootFiles,
                    true
                )
            ) {
                $basePath = '/' . $segments[0];
            }

        } elseif (
            isset($segments[0]) &&
            in_array(
                strtolower($segments[0]),
                $appDirectories,
                true
            )
        ) {
            $basePath = '';
        }

        return rtrim($basePath, '/') . '/auth/login.php';
    }
}

// ==========================================
// GET CURRENT USER ID
// ==========================================

if (!function_exists('getCurrentUserId')) {

    function getCurrentUserId(): ?int
    {
        if (session_status() !== PHP_SESSION_ACTIVE) {
            return null;
        }

        $userId = filter_var(
            $_SESSION['user_id'] ?? null,
            FILTER_VALIDATE_INT,
            [
                'options' => [
                    'min_range' => 1
                ]
            ]
        );

        return $userId === false
            ? null
            : (int) $userId;
    }
}

// ==========================================
// GET CURRENT USER ROLE
// ==========================================

if (!function_exists('getCurrentUserRole')) {

    function getCurrentUserRole(): ?string
    {
        if (session_status() !== PHP_SESSION_ACTIVE) {
            return null;
        }

        $role = strtolower(
            trim((string) ($_SESSION['role'] ?? ''))
        );

        $allowedRoles = [
            'president',
            'adviser',
            'treasurer',
            'auditor',
            'member'
        ];

        return in_array(
            $role,
            $allowedRoles,
            true
        ) ? $role : null;
    }
}

// ==========================================
// CHECK AUTHENTICATION
// ==========================================

if (!function_exists('isLoggedIn')) {

    function isLoggedIn(): bool
    {
        return getCurrentUserId() !== null;
    }
}

// ==========================================
// REQUIRE AUTHENTICATION
// ==========================================

if (!function_exists('requireLogin')) {

    function requireLogin(): void
    {
        if (!isLoggedIn()) {

            header(
                'Location: ' . orgFinanceLoginUrl()
            );

            exit;
        }

        if (getCurrentUserRole() === null) {

            invalidateUserSession();

            header(
                'Location: ' . orgFinanceLoginUrl()
            );

            exit;
        }
    }
}

// ==========================================
// CHECK USER ROLE
// ==========================================

if (!function_exists('hasRole')) {

    function hasRole(string ...$roles): bool
    {
        $currentRole = getCurrentUserRole();

        if ($currentRole === null) {
            return false;
        }

        $normalizedRoles = array_map(
            static function ($role) {
                return strtolower(trim($role));
            },
            $roles
        );

        $allowedRoles = [
            'president',
            'adviser',
            'treasurer',
            'auditor',
            'member'
        ];

        foreach ($normalizedRoles as $role) {

            if (
                !in_array(
                    $role,
                    $allowedRoles,
                    true
                )
            ) {
                continue;
            }

            if ($currentRole === $role) {
                return true;
            }
        }

        return false;
    }
}

// ==========================================
// REQUIRE SPECIFIC ROLE
// ==========================================

if (!function_exists('requireRole')) {

    function requireRole(string ...$roles): void
    {
        requireLogin();

        if (!hasRole(...$roles)) {

            http_response_code(403);

            exit(
                'Access denied. You do not have permission to access this page.'
            );
        }
    }
}

// ==========================================
// CHECK ACCOUNT STATUS
// ==========================================

if (!function_exists('isAccountActive')) {

    function isAccountActive(mysqli $conn): bool
    {
        $userId = getCurrentUserId();

        if ($userId === null) {
            return false;
        }

        $stmt = null;

        try {

            $stmt = $conn->prepare(
                "SELECT account_status
                 FROM users
                 WHERE user_id = ?
                 LIMIT 1"
            );

            $stmt->bind_param(
                'i',
                $userId
            );

            $stmt->execute();

            $stmt->bind_result($accountStatus);

            if (!$stmt->fetch()) {
                return false;
            }

            return strtolower(
                trim((string) $accountStatus)
            ) === 'active';

        } catch (Throwable $exception) {

            error_log(
                '[OrgFinance Authentication Error] ' .
                $exception->getMessage()
            );

            return false;

        } finally {

            if ($stmt instanceof mysqli_stmt) {
                $stmt->close();
            }
        }
    }
}

// ==========================================
// REQUIRE ACTIVE ACCOUNT
// ==========================================

if (!function_exists('requireActiveAccount')) {

    function requireActiveAccount(mysqli $conn): void
    {
        requireLogin();

        if (!isAccountActive($conn)) {

            invalidateUserSession();

            header(
                'Location: ' .
                orgFinanceLoginUrl() .
                '?error=account_inactive'
            );

            exit;
        }
    }
}

// ==========================================
// ROLE PERMISSION HELPERS
// ==========================================

if (!function_exists('canManageUsers')) {

    function canManageUsers(): bool
    {
        return hasRole(
            'president',
            'adviser'
        );
    }
}

if (!function_exists('canManageTransactions')) {

    function canManageTransactions(): bool
    {
        return hasRole('treasurer');
    }
}

if (!function_exists('canManageBudgets')) {

    function canManageBudgets(): bool
    {
        return hasRole('treasurer');
    }
}

if (!function_exists('canManageCategories')) {

    function canManageCategories(): bool
    {
        return hasRole('treasurer');
    }
}

if (!function_exists('canReviewTransactions')) {

    function canReviewTransactions(): bool
    {
        return hasRole(
            'president',
            'auditor',
            'adviser'
        );
    }
}

if (!function_exists('canViewReports')) {

    function canViewReports(): bool
    {
        return hasRole(
            'president',
            'adviser',
            'treasurer',
            'auditor',
            'member'
        );
    }
}

// ==========================================
// TRANSACTION APPROVAL PERMISSION
// ==========================================

if (!function_exists('canApproveTransaction')) {

    function canApproveTransaction(string $status): bool
    {
        $role = getCurrentUserRole();

        $status = strtolower(trim($status));

        $approvalPermissions = [
            'president' => 'pending_president',
            'auditor'   => 'pending_auditor',
            'adviser'   => 'pending_adviser'
        ];

        return isset($approvalPermissions[$role])
            && $approvalPermissions[$role] === $status;
    }
}

?>
