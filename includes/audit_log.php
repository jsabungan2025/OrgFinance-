
<?php
/**
 * ==========================================
 * ORGFINANCE - AUDIT LOG
 * ==========================================
 *
 * Records important activities performed
 * by authenticated users.
 *
 * Compatible with audit_logs table:
 * - user_id
 * - action
 * - description
 * - ip_address
 *
 */

// ==========================================
// RECORD USER ACTIVITY
// ==========================================

if (!function_exists('logAuditAction')) {

    function logAuditAction(
        mysqli $conn,
        int $userId,
        string $action,
        string $description = ''
    ): bool {

        // ==========================================
        // VALIDATE USER ID
        // ==========================================

        if ($userId <= 0) {
            error_log(
                '[OrgFinance Audit Log] Invalid user ID.'
            );

            return false;
        }

        // ==========================================
        // VALIDATE ACTION
        // ==========================================

        $action = trim($action);
        $description = trim($description);

        if ($action === '') {
            error_log(
                '[OrgFinance Audit Log] Activity name is required.'
            );

            return false;
        }

        // Keep action within database column limit.
        if (strlen($action) > 100) {
            $action = substr($action, 0, 100);
        }

        // ==========================================
        // VALIDATE IP ADDRESS
        // ==========================================

        $ipAddress = $_SERVER['REMOTE_ADDR'] ?? null;

        if (
            !is_string($ipAddress) ||
            filter_var(
                $ipAddress,
                FILTER_VALIDATE_IP
            ) === false
        ) {
            $ipAddress = null;
        }

        // ==========================================
        // INSERT AUDIT RECORD
        // ==========================================

        $stmt = null;

        try {

            $stmt = $conn->prepare(
                "INSERT INTO audit_logs
                (
                    user_id,
                    action,
                    description,
                    ip_address
                )
                VALUES (?, ?, ?, ?)"
            );

            $stmt->bind_param(
                'isss',
                $userId,
                $action,
                $description,
                $ipAddress
            );

            $stmt->execute();

            return ($stmt->affected_rows === 1);

        } catch (Throwable $exception) {

            // Do not expose database errors to users.
            error_log(
                '[OrgFinance Audit Log Error] ' .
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
// RECORD CURRENT USER ACTIVITY
// ==========================================

if (!function_exists('logCurrentUserAction')) {

    function logCurrentUserAction(
        mysqli $conn,
        string $action,
        string $description = ''
    ): bool {

        // ==========================================
        // CHECK SESSION
        // ==========================================

        if (session_status() !== PHP_SESSION_ACTIVE) {
            return false;
        }

        // ==========================================
        // GET CURRENT USER ID
        // ==========================================

        $userId = filter_var(
            $_SESSION['user_id'] ?? null,
            FILTER_VALIDATE_INT,
            [
                'options' => [
                    'min_range' => 1
                ]
            ]
        );

        if ($userId === false) {
            return false;
        }

        // ==========================================
        // SAVE AUDIT RECORD
        // ==========================================

        return logAuditAction(
            $conn,
            (int) $userId,
            $action,
            $description
        );
    }
}

?>
