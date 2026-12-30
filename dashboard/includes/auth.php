<?php
/**
 * NexTLD Session, CSRF, and RBAC Helpers
 */

declare(strict_types=1);

function start_secure_session(): void
{
    if (session_status() === PHP_SESSION_NONE) {
        session_set_cookie_params([
            'lifetime' => 0,
            'path'     => '/',
            'httponly' => true,
            'samesite' => 'Lax',
        ]);
        session_start();
    }
}

function csrf_token(): string
{
    start_secure_session();
    if (empty($_SESSION['csrf_token'])) {
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['csrf_token'];
}

function verify_csrf(): bool
{
    start_secure_session();
    $submitted = (string) ($_POST['csrf_token'] ?? '');
    $expected = (string) ($_SESSION['csrf_token'] ?? '');
    return $submitted !== '' && $expected !== '' && hash_equals($expected, $submitted);
}

function current_user(): ?array
{
    start_secure_session();
    return $_SESSION['user'] ?? null;
}

function has_users_configured(?PDO $pdo): bool
{
    if ($pdo === null) {
        return false;
    }
    try {
        return ((int) $pdo->query("SELECT COUNT(*) FROM users")->fetchColumn()) > 0;
    } catch (PDOException $ex) {
        return false;
    }
}

function record_audit_log(?PDO $pdo, string $action, ?string $target = null, ?string $details = null): void
{
    if ($pdo === null) {
        return;
    }
    $user = current_user();
    try {
        $stmt = $pdo->prepare(
            "INSERT INTO audit_logs (user_id, username, action, target, ip_address, details)
             VALUES (?, ?, ?, ?, ?, ?)"
        );
        $stmt->execute([
            $user['id'] ?? null,
            $user['username'] ?? 'anonymous',
            $action,
            $target,
            $_SERVER['REMOTE_ADDR'] ?? null,
            $details,
        ]);
    } catch (PDOException $ex) {
        // Ignore if audit_logs table is not yet initialized
    }
}
