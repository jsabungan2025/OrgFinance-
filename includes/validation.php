
<?php

/**
 * ==========================================
 * ORGFINANCE INPUT VALIDATION
 * ==========================================
 *
 * Centralized validation functions.
 *
 * IMPORTANT:
 * These functions validate input only.
 * Always combine them with authorization,
 * CSRF protection, and prepared SQL statements.
 */

// ==========================================
// INTERNAL STRING LENGTH HELPER
// ==========================================

if (!function_exists('ofValidationStringLength')) {

    function ofValidationStringLength(string $value): int
    {
        if (function_exists('mb_strlen')) {
            return mb_strlen($value, 'UTF-8');
        }

        // UTF-8-safe fallback when mbstring is unavailable.
        $result = preg_match_all('/./us', $value);

        return $result === false ? -1 : $result;
    }
}


// ==========================================
// VALIDATE REQUIRED STRING
// ==========================================

if (!function_exists('validateRequiredString')) {

    function validateRequiredString(
        $value,
        int $minLength = 1,
        int $maxLength = 255
    ): bool {

        if (
            !is_string($value) ||
            $minLength < 0 ||
            $maxLength < $minLength
        ) {
            return false;
        }

        $value = trim($value);

        $length = ofValidationStringLength($value);

        if ($length < 0) {
            return false;
        }

        return (
            $length >= $minLength &&
            $length <= $maxLength
        );
    }
}


// ==========================================
// VALIDATE FULL NAME
// ==========================================

if (!function_exists('validateFullName')) {

    function validateFullName($name): bool
    {
        if (!is_string($name)) {
            return false;
        }

        $name = trim($name);

        $length = ofValidationStringLength($name);

        if ($length < 2 || $length > 150) {
            return false;
        }

        return preg_match(
            "/^[\p{L}\p{M}\s.'-]+$/u",
            $name
        ) === 1;
    }
}


// ==========================================
// VALIDATE EMAIL
// ==========================================

if (!function_exists('validateEmail')) {

    function validateEmail($email): bool
    {
        if (!is_string($email)) {
            return false;
        }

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
// VALIDATE PASSWORD
// ==========================================

if (!function_exists('validatePassword')) {

    function validatePassword($password): bool
    {
        return (
            is_string($password) &&
            strlen($password) >= 12 &&
            strlen($password) <= 4096
        );
    }
}


// ==========================================
// VALIDATE POSITIVE INTEGER
// ==========================================

if (!function_exists('validatePositiveInteger')) {

    function validatePositiveInteger($value): bool
    {
        if (
            !is_string($value) &&
            !is_int($value)
        ) {
            return false;
        }

        return filter_var(
            $value,
            FILTER_VALIDATE_INT,
            [
                'options' => [
                    'min_range' => 1
                ]
            ]
        ) !== false;
    }
}


// ==========================================
// VALIDATE NON-NEGATIVE INTEGER
// ==========================================

if (!function_exists('validateNonNegativeInteger')) {

    function validateNonNegativeInteger($value): bool
    {
        if (
            !is_string($value) &&
            !is_int($value)
        ) {
            return false;
        }

        return filter_var(
            $value,
            FILTER_VALIDATE_INT,
            [
                'options' => [
                    'min_range' => 0
                ]
            ]
        ) !== false;
    }
}


// ==========================================
// VALIDATE MONEY AMOUNT
// ==========================================

if (!function_exists('validateMoneyAmount')) {

    function validateMoneyAmount($amount): bool
    {
        if (
            !is_string($amount) &&
            !is_int($amount) &&
            !is_float($amount)
        ) {
            return false;
        }

        if (is_float($amount) && !is_finite($amount)) {
            return false;
        }

        $amount = trim((string) $amount);

        if ($amount === '') {
            return false;
        }

        /*
         * Accepted examples:
         * 100
         * 100.50
         * 1,000
         * 1,000.50
         *
         * Rejected examples:
         * 1,00
         * 100.999
         * -100
         * 1,000abc
         */

        $pattern =
            '/^(?:[0-9]+|[0-9]{1,3}(?:,[0-9]{3})+)' .
            '(?:\.[0-9]{1,2})?$/';

        if (preg_match($pattern, $amount) !== 1) {
            return false;
        }

        $normalized = str_replace(',', '', $amount);

        $parts = explode('.', $normalized);

        // DECIMAL(12,2): maximum 10 integer digits.
        if (strlen($parts[0]) > 10) {
            return false;
        }

        // Financial amounts must be greater than zero.
        return (float) $normalized > 0;
    }
}


// ==========================================
// VALIDATE DATE
// ==========================================

if (!function_exists('validateDate')) {

    function validateDate($date): bool
    {
        if (!is_string($date) || $date === '') {
            return false;
        }

        $dateObject = DateTimeImmutable::createFromFormat(
            '!Y-m-d',
            $date
        );

        $errors = DateTimeImmutable::getLastErrors();

        return (
            $dateObject !== false &&
            ($errors === false ||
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
// VALIDATE DATE AND TIME
// ==========================================

if (!function_exists('validateDateTime')) {

    function validateDateTime($datetime): bool
    {
        if (!is_string($datetime) || $datetime === '') {
            return false;
        }

        $dateObject = DateTimeImmutable::createFromFormat(
            '!Y-m-d H:i:s',
            $datetime
        );

        $errors = DateTimeImmutable::getLastErrors();

        return (
            $dateObject !== false &&
            ($errors === false ||
                (
                    $errors['warning_count'] === 0 &&
                    $errors['error_count'] === 0
                )
            ) &&
            $dateObject->format('Y-m-d H:i:s') === $datetime
        );
    }
}


// ==========================================
// VALIDATE USER ROLE
// ==========================================

if (!function_exists('validateUserRole')) {

    function validateUserRole($role): bool
    {
        if (!is_string($role)) {
            return false;
        }

        $allowedRoles = [
            'president',
            'adviser',
            'treasurer',
            'auditor',
            'member'
        ];

        return in_array(
            strtolower(trim($role)),
            $allowedRoles,
            true
        );
    }
}


// ==========================================
// VALIDATE ACCOUNT STATUS
// ==========================================

if (!function_exists('validateAccountStatus')) {

    function validateAccountStatus($status): bool
    {
        if (!is_string($status)) {
            return false;
        }

        $allowedStatuses = [
            'active',
            'inactive',
            'suspended'
        ];

        return in_array(
            strtolower(trim($status)),
            $allowedStatuses,
            true
        );
    }
}


// ==========================================
// VALIDATE TRANSACTION TYPE
// ==========================================

if (!function_exists('validateTransactionType')) {

    function validateTransactionType($type): bool
    {
        if (!is_string($type)) {
            return false;
        }

        $allowedTypes = [
            'income',
            'expense'
        ];

        return in_array(
            strtolower(trim($type)),
            $allowedTypes,
            true
        );
    }
}


// ==========================================
// VALIDATE TRANSACTION STATUS
// ==========================================

if (!function_exists('validateTransactionStatus')) {

    function validateTransactionStatus($status): bool
    {
        if (!is_string($status)) {
            return false;
        }

        $allowedStatuses = [
            'pending_president',
            'pending_auditor',
            'pending_adviser',
            'approved',
            'rejected'
        ];

        return in_array(
            strtolower(trim($status)),
            $allowedStatuses,
            true
        );
    }
}


// ==========================================
// VALIDATE REMARKS
// ==========================================

if (!function_exists('validateRemarks')) {

    function validateRemarks($remarks): bool
    {
        if (!is_string($remarks)) {
            return false;
        }

        $remarks = trim($remarks);

        $length = ofValidationStringLength($remarks);

        return (
            $length >= 0 &&
            $length <= 5000
        );
    }
}


// ==========================================
// VALIDATE CATEGORY NAME
// ==========================================

if (!function_exists('validateCategoryName')) {

    function validateCategoryName($name): bool
    {
        return validateRequiredString(
            $name,
            2,
            100
        );
    }
}


// ==========================================
// VALIDATE BUDGET NAME
// ==========================================

if (!function_exists('validateBudgetName')) {

    function validateBudgetName($name): bool
    {
        return validateRequiredString(
            $name,
            2,
            150
        );
    }
}


// ==========================================
// VALIDATE FISCAL YEAR
// ==========================================

if (!function_exists('validateFiscalYear')) {

    function validateFiscalYear($year): bool
    {
        if (
            !is_string($year) &&
            !is_int($year)
        ) {
            return false;
        }

        $year = filter_var(
            $year,
            FILTER_VALIDATE_INT
        );

        return (
            $year !== false &&
            $year >= 2000 &&
            $year <= 2100
        );
    }
}


// ==========================================
// VALIDATE FILE EXTENSION
// ==========================================

if (!function_exists('validateFileExtension')) {

    function validateFileExtension(
        string $filename,
        array $allowedExtensions
    ): bool {

        $extension = strtolower(
            pathinfo(
                $filename,
                PATHINFO_EXTENSION
            )
        );

        if ($extension === '') {
            return false;
        }

        $allowedExtensions = array_map(
            static function ($item): string {
                return strtolower(
                    ltrim((string) $item, '.')
                );
            },
            $allowedExtensions
        );

        return in_array(
            $extension,
            $allowedExtensions,
            true
        );
    }
}


// ==========================================
// VALIDATE UPLOADED FILE
// ==========================================

if (!function_exists('validateUploadedFile')) {

    function validateUploadedFile(
        array $file,
        array $allowedExtensions,
        int $maxSize = 5242880
    ): bool {

        // Validate maximum size.
        if ($maxSize <= 0) {
            return false;
        }

        // Validate required upload fields.
        if (
            !isset(
                $file['error'],
                $file['size'],
                $file['name'],
                $file['tmp_name']
            )
        ) {
            return false;
        }

        // Validate upload error.
        if (
            !is_int($file['error']) ||
            $file['error'] !== UPLOAD_ERR_OK
        ) {
            return false;
        }

        // Validate size field.
        if (
            !is_numeric($file['size']) ||
            (float) $file['size'] <= 0 ||
            (float) $file['size'] > $maxSize
        ) {
            return false;
        }

        // Validate filename and temporary path.
        if (
            !is_string($file['name']) ||
            !is_string($file['tmp_name']) ||
            $file['name'] === '' ||
            $file['tmp_name'] === ''
        ) {
            return false;
        }

        // Confirm that PHP received a genuine upload.
        if (!is_uploaded_file($file['tmp_name'])) {
            return false;
        }

        // Validate extension.
        if (
            !validateFileExtension(
                $file['name'],
                $allowedExtensions
            )
        ) {
            return false;
        }

        // Verify actual temporary file size.
        $actualSize = filesize($file['tmp_name']);

        if (
            $actualSize === false ||
            $actualSize <= 0 ||
            $actualSize > $maxSize
        ) {
            return false;
        }

        // Fileinfo is required for MIME validation.
        if (!class_exists('finfo')) {
            return false;
        }

        try {

            $finfo = new finfo(FILEINFO_MIME_TYPE);

            $mimeType = $finfo->file(
                $file['tmp_name']
            );

            if (!is_string($mimeType)) {
                return false;
            }

            $extension = strtolower(
                pathinfo(
                    $file['name'],
                    PATHINFO_EXTENSION
                )
            );

            // Extension-to-MIME allowlist.
            $allowedMimeTypes = [
                'jpg'  => ['image/jpeg'],
                'jpeg' => ['image/jpeg'],
                'png'  => ['image/png'],
                'gif'  => ['image/gif'],
                'webp' => ['image/webp'],
                'pdf'  => ['application/pdf']
            ];

            // Reject extensions without a known MIME mapping.
            if (!isset($allowedMimeTypes[$extension])) {
                return false;
            }

            // Verify the actual file MIME type.
            if (
                !in_array(
                    $mimeType,
                    $allowedMimeTypes[$extension],
                    true
                )
            ) {
                return false;
            }

            // Additional image validation.
            if (
                in_array(
                    $extension,
                    ['jpg', 'jpeg', 'png', 'gif', 'webp'],
                    true
                )
            ) {

                if (
                    @getimagesize($file['tmp_name']) === false
                ) {
                    return false;
                }
            }

            return true;

        } catch (Throwable $exception) {

            error_log(
                '[OrgFinance File Validation Error] ' .
                $exception->getMessage()
            );

            return false;
        }
    }
}

?>
