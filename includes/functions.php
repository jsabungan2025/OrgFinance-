
<?php
/**
 * ==========================================
 * ORGFINANCE - GENERAL FUNCTIONS
 * ==========================================
 *
 * Shared helper functions for:
 * - HTML escaping
 * - Safe redirects
 * - Request input handling
 * - ID validation
 * - Currency and date formatting
 * - Email validation
 * - User roles
 * - Account status
 * - Reference generation
 */

// ==========================================
// ESCAPE HTML OUTPUT
// ==========================================

if (!function_exists('of_escape')) {

    function of_escape($value): string
    {
        return htmlspecialchars(
            (string) ($value ?? ''),
            ENT_QUOTES | ENT_SUBSTITUTE,
            'UTF-8'
        );
    }
}

// ==========================================
// REDIRECT TO ANOTHER PAGE
// ==========================================

if (!function_exists('of_redirect')) {

    function of_redirect(string $url): void
    {
        if (headers_sent()) {

            error_log(
                '[OrgFinance] Redirect failed because headers were already sent.'
            );

            throw new RuntimeException(
                'Cannot redirect because headers have already been sent.'
            );
        }

        // Only allow local relative paths or HTTP(S) URLs.
        $url = trim($url);

        if (
            $url === '' ||
            preg_match('/[\r\n]/', $url) ||
            preg_match('/^\s*javascript:/i', $url)
        ) {
            throw new InvalidArgumentException(
                'Invalid redirect URL.'
            );
        }

        header('Location: ' . $url, true, 302);
        exit;
    }
}

// ==========================================
// GET POST STRING
// ==========================================

if (!function_exists('of_post_string')) {

    function of_post_string(
        string $key,
        string $default = ''
    ): string {

        $value = $_POST[$key] ?? $default;

        if (!is_string($value)) {
            return $default;
        }

        return trim($value);
    }
}

// ==========================================
// GET GET STRING
// ==========================================

if (!function_exists('of_get_string')) {

    function of_get_string(
        string $key,
        string $default = ''
    ): string {

        $value = $_GET[$key] ?? $default;

        if (!is_string($value)) {
            return $default;
        }

        return trim($value);
    }
}

// ==========================================
// VALIDATE POSITIVE INTEGER
// ==========================================

if (!function_exists('of_valid_id')) {

    function of_valid_id($value): ?int
    {
        if (
            !is_string($value) &&
            !is_int($value)
        ) {
            return null;
        }

        $id = filter_var(
            $value,
            FILTER_VALIDATE_INT,
            [
                'options' => [
                    'min_range' => 1
                ]
            ]
        );

        return $id === false
            ? null
            : (int) $id;
    }
}

// ==========================================
// FORMAT CURRENCY
// ==========================================

if (!function_exists('of_format_currency')) {

    function of_format_currency($amount): string
    {
        if (
            !is_numeric($amount) ||
            !is_finite((float) $amount)
        ) {
            $amount = 0;
        }

        return '₱' . number_format(
            (float) $amount,
            2,
            '.',
            ','
        );
    }
}

// ==========================================
// FORMAT DATE
// ==========================================

if (!function_exists('of_format_date')) {

    function of_format_date(
        ?string $date,
        string $format = 'M d, Y'
    ): string {

        if (
            $date === null ||
            trim($date) === ''
        ) {
            return '—';
        }

        try {

            $dateObject = new DateTimeImmutable($date);

            return $dateObject->format($format);

        } catch (Throwable $exception) {

            return '—';
        }
    }
}

// ==========================================
// FORMAT DATETIME
// ==========================================

if (!function_exists('of_format_datetime')) {

    function of_format_datetime(?string $datetime): string
    {
        return of_format_date(
            $datetime,
            'M d, Y h:i A'
        );
    }
}

// ==========================================
// VALIDATE EMAIL ADDRESS
// ==========================================

if (!function_exists('of_valid_email')) {

    function of_valid_email(string $email): bool
    {
        $email = trim($email);

        return (
            $email !== '' &&
            strlen($email) <= 150 &&
            filter_var(
                $email,
                FILTER_VALIDATE_EMAIL
            ) !== false
        );
    }
}

// ==========================================
// VALIDATE DATE
// ==========================================

if (!function_exists('of_valid_date')) {

    function of_valid_date(string $date): bool
    {
        if (
            !preg_match(
                '/^\d{4}-\d{2}-\d{2}$/',
                $date
            )
        ) {
            return false;
        }

        $dateObject = DateTimeImmutable::createFromFormat(
            '!Y-m-d',
            $date
        );

        $errors = DateTimeImmutable::getLastErrors();

        return (
            $dateObject !== false &&
            (
                $errors === false ||
                (
                    $errors['warning_count'] === 0 &&
                    $errors['error_count'] === 0
                )
            ) &&
            $dateObject->format('Y-m-d') === $date
        );
    }
}

// ==========================================
// NORMALIZE USER ROLE
// ==========================================

if (!function_exists('of_normalize_role')) {

    function of_normalize_role(string $role): string
    {
        return strtolower(trim($role));
    }
}

// ==========================================
// GET ROLE DISPLAY NAME
// ==========================================

if (!function_exists('of_role_label')) {

    function of_role_label(string $role): string
    {
        $roles = [
            'president' => 'President',
            'adviser'   => 'Faculty Adviser',
            'treasurer' => 'Treasurer',
            'auditor'   => 'Auditor',
            'member'    => 'Member'
        ];

        $role = of_normalize_role($role);

        return $roles[$role] ?? 'Unknown Role';
    }
}

// ==========================================
// VALIDATE ACCOUNT STATUS
// ==========================================

if (!function_exists('of_is_active')) {

    function of_is_active(string $status): bool
    {
        return strtolower(
            trim($status)
        ) === 'active';
    }
}

// ==========================================
// GENERATE RANDOM REFERENCE
// ==========================================

if (!function_exists('of_generate_reference')) {

    function of_generate_reference(
        string $prefix = 'OF'
    ): string {

        $prefix = preg_replace(
            '/[^A-Za-z0-9_-]/',
            '',
            $prefix
        );

        if ($prefix === '') {
            $prefix = 'OF';
        }

        return $prefix . '-' .
            strtoupper(
                bin2hex(random_bytes(6))
            );
    }
}

// ==========================================
// CHECK REQUEST METHOD
// ==========================================

if (!function_exists('of_is_post')) {

    function of_is_post(): bool
    {
        return (
            strtoupper(
                (string) ($_SERVER['REQUEST_METHOD'] ?? '')
            ) === 'POST'
        );
    }
}

// ==========================================
// GET CURRENT USER ID
// ==========================================

if (!function_exists('of_current_user_id')) {

    function of_current_user_id(): ?int
    {
        if (session_status() !== PHP_SESSION_ACTIVE) {
            return null;
        }

        return of_valid_id(
            $_SESSION['user_id'] ?? null
        );
    }
}

// ==========================================
// GET CURRENT USER ROLE
// ==========================================

if (!function_exists('of_current_user_role')) {

    function of_current_user_role(): ?string
    {
        if (session_status() !== PHP_SESSION_ACTIVE) {
            return null;
        }

        $role = of_normalize_role(
            (string) ($_SESSION['role'] ?? '')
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

?>
