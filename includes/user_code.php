
<?php
/**
 * =============================================
 * ORGFINANCE - USER CODE GENERATOR
 * =============================================
 *
 * Generates unique, role-based user codes.
 *
 * IMPORTANT:
 * 1. Acquire the lock before generating a code.
 * 2. Keep the lock while inserting the user.
 * 3. Release the lock after the INSERT succeeds
 *    or fails.
 * 4. Use the SAME mysqli connection throughout.
 */

// =============================================
// LOAD APPLICATION CONFIGURATION
// =============================================

$appConfigPath = __DIR__ . '/../config/app.php';

if (is_file($appConfigPath)) {
    require_once $appConfigPath;
}

// =============================================
// ACQUIRE USER CODE LOCK AND GENERATE CODE
// =============================================

if (!function_exists('acquireUserCode')) {

    function acquireUserCode(mysqli $conn, string $role): array
    {
        $prefixes = [
            'president' => 'P',
            'adviser'   => 'FA',
            'auditor'   => 'A',
            'treasurer' => 'T',
            'member'    => 'S'
        ];

        // Normalize role.
        $role = strtolower(trim($role));

        // Validate role.
        if (!isset($prefixes[$role])) {
            throw new InvalidArgumentException(
                'Invalid user role.'
            );
        }

        // =====================================
        // GENERATE DAILY CODE PREFIX
        // =====================================

        $timezoneName = defined('APP_TIMEZONE')
            ? APP_TIMEZONE
            : date_default_timezone_get();

        try {
            $timezone = new DateTimeZone($timezoneName);
        } catch (Throwable $e) {
            throw new RuntimeException(
                'The application timezone is invalid.',
                0,
                $e
            );
        }

        $date = new DateTimeImmutable('now', $timezone);

        $base = $prefixes[$role] . $date->format('ymd');

        // MySQL named lock.
        $lockName = 'orgfinance_user_' . $base;

        $lockAcquired = false;
        $lockStmt = null;
        $stmt = null;

        try {

            // =================================
            // ACQUIRE MYSQL NAMED LOCK
            // =================================

            $lockStmt = $conn->prepare(
                'SELECT GET_LOCK(?, 10)'
            );

            $lockStmt->bind_param('s', $lockName);
            $lockStmt->execute();
            $lockStmt->bind_result($lockResult);

            $fetched = $lockStmt->fetch();

            if ($fetched !== true || (int)$lockResult !== 1) {
                throw new RuntimeException(
                    'Unable to generate a user code. Please try again.'
                );
            }

            $lockAcquired = true;

            $lockStmt->close();
            $lockStmt = null;

            // =================================
            // FIND EXISTING USER CODES
            // =================================

            $stmt = $conn->prepare(
                "SELECT user_code
                 FROM users
                 WHERE user_code LIKE CONCAT(?, '%')"
            );

            $stmt->bind_param('s', $base);
            $stmt->execute();
            $stmt->bind_result($existingCode);

            $highestSequence = 0;

            $pattern = '/^' .
                preg_quote($base, '/') .
                '([0-9]{3})$/';

            while ($stmt->fetch()) {

                if (
                    !is_string($existingCode) ||
                    !preg_match(
                        $pattern,
                        $existingCode,
                        $matches
                    )
                ) {
                    throw new RuntimeException(
                        'An existing user code has an invalid format. ' .
                        'Please check the users table.'
                    );
                }

                $sequence = (int)$matches[1];

                if ($sequence > $highestSequence) {
                    $highestSequence = $sequence;
                }
            }

            $stmt->close();
            $stmt = null;

            // =================================
            // GENERATE NEXT SEQUENCE
            // =================================

            $nextNumber = $highestSequence + 1;

            if ($nextNumber > 999) {
                throw new RuntimeException(
                    'The daily user code limit has been reached.'
                );
            }

            $userCode = $base . str_pad(
                (string)$nextNumber,
                3,
                '0',
                STR_PAD_LEFT
            );

            // =================================
            // RETURN CODE AND LOCK
            // =================================

            // IMPORTANT:
            // Do not release the lock here.
            // The caller must release it after
            // the corresponding user INSERT.

            return [
                'code' => $userCode,
                'lock' => $lockName
            ];

        } catch (Throwable $e) {

            // Close any remaining statements.
            if ($stmt instanceof mysqli_stmt) {
                try {
                    $stmt->close();
                } catch (Throwable $closeError) {
                    error_log(
                        '[OrgFinance] User code statement close error: ' .
                        $closeError->getMessage()
                    );
                }
            }

            if ($lockStmt instanceof mysqli_stmt) {
                try {
                    $lockStmt->close();
                } catch (Throwable $closeError) {
                    error_log(
                        '[OrgFinance] Lock statement close error: ' .
                        $closeError->getMessage()
                    );
                }
            }

            // Release lock if it was acquired.
            if ($lockAcquired) {
                try {
                    releaseUserCodeLock($conn, $lockName);
                } catch (Throwable $releaseError) {
                    error_log(
                        '[OrgFinance] User code lock release error: ' .
                        $releaseError->getMessage()
                    );
                }
            }

            throw $e;
        }
    }
}

// =============================================
// RELEASE USER CODE LOCK
// =============================================

if (!function_exists('releaseUserCodeLock')) {

    function releaseUserCodeLock(
        mysqli $conn,
        string $lockName
    ): void {

        if ($lockName === '') {
            throw new InvalidArgumentException(
                'Invalid user code lock name.'
            );
        }

        $stmt = $conn->prepare(
            'SELECT RELEASE_LOCK(?)'
        );

        try {

            $stmt->bind_param('s', $lockName);
            $stmt->execute();
            $stmt->bind_result($releaseResult);

            $fetched = $stmt->fetch();

            if ($fetched !== true || (int)$releaseResult !== 1) {
                error_log(
                    '[OrgFinance] User code lock was not released: ' .
                    $lockName
                );
            }

        } finally {
            $stmt->close();
        }
    }
}
?>
