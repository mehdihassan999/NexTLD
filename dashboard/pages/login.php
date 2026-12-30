<?php
$authError = '';
if ($pdo !== null && $_SERVER['REQUEST_METHOD'] === 'POST' && verify_csrf()) {
    $username = trim((string) ($_POST['username'] ?? ''));
    $password = (string) ($_POST['password'] ?? '');
    $stmt = $pdo->prepare(
        "SELECT u.id, u.username, u.password_hash, u.is_active, r.role_name
         FROM users u
         JOIN roles r ON r.id = u.role_id
         WHERE u.username = ? LIMIT 1"
    );
    $stmt->execute([$username]);
    $row = $stmt->fetch();
    if ($row && $row['is_active'] && password_verify($password, $row['password_hash'])) {
        $_SESSION['user'] = [
            'id'       => (int) $row['id'],
            'username' => $row['username'],
            'role'     => $row['role_name'],
        ];
        $pdo->prepare("UPDATE users SET last_login_at = UTC_TIMESTAMP() WHERE id = ?")->execute([$row['id']]);
        record_audit_log($pdo, 'user_login', $row['username']);
        header('Location: index.php?page=dashboard');
        exit;
    }
    $authError = 'Invalid username or password.';
}
?>

<section class="card" style="max-width: 420px; margin: 2rem auto;">
    <div class="card-header">
        <h2>Sign In to NexTLD</h2>
    </div>
    <?php if ($authError !== ''): ?>
        <div class="alert alert-warning" style="margin-bottom: 1rem;"><?= e($authError) ?></div>
    <?php endif; ?>
    <form method="post" action="index.php?page=login" class="settings-form">
        <input type="hidden" name="csrf_token" value="<?= e(csrf_token()) ?>">
        <div class="form-group">
            <label for="username">Username</label>
            <input id="username" name="username" type="text" required>
        </div>
        <div class="form-group">
            <label for="password">Password</label>
            <input id="password" name="password" type="password" required>
        </div>
        <button type="submit" class="btn btn-primary">Sign In</button>
    </form>
</section>
