<?php
$scans = [];
$errors = [];

if ($pdo !== null) {
    $scans = $pdo->query(
        "SELECT id, scan_type, source_name, domains_discovered, domains_checked, domains_succeeded, domains_failed, status, started_at, completed_at, notes
         FROM scan_history
         ORDER BY started_at DESC
         LIMIT 50"
    )->fetchAll();

    $errors = $pdo->query(
        "SELECT id, module, domain_name, error_type, message, created_at
         FROM error_logs
         ORDER BY created_at DESC
         LIMIT 50"
    )->fetchAll();
}
?>

<section class="card">
    <div class="card-header">
        <h2>Scan History</h2>
    </div>
    <div class="table-wrap">
        <table>
            <thead>
                <tr>
                    <th>ID</th>
                    <th>Type</th>
                    <th>Discovered</th>
                    <th>Checked</th>
                    <th>Succeeded</th>
                    <th>Failed</th>
                    <th>Status</th>
                    <th>Started</th>
                    <th>Completed</th>
                </tr>
            </thead>
            <tbody>
                <?php if (empty($scans)): ?>
                    <tr><td colspan="9" class="empty-cell">No scan runs recorded yet.</td></tr>
                <?php else: ?>
                    <?php foreach ($scans as $s): ?>
                        <tr>
                            <td>#<?= (int) $s['id'] ?></td>
                            <td><?= e($s['scan_type']) ?></td>
                            <td><?= (int) $s['domains_discovered'] ?></td>
                            <td><?= (int) $s['domains_checked'] ?></td>
                            <td class="text-success"><?= (int) $s['domains_succeeded'] ?></td>
                            <td class="text-danger"><?= (int) $s['domains_failed'] ?></td>
                            <td><span class="badge <?= $s['status'] === 'completed' ? 'badge-success' : 'badge-danger' ?>"><?= e($s['status']) ?></span></td>
                            <td><?= e($s['started_at']) ?></td>
                            <td><?= e($s['completed_at'] ?? '—') ?></td>
                        </tr>
                    <?php endforeach; ?>
                <?php endif; ?>
            </tbody>
        </table>
    </div>
</section>

<section class="card">
    <div class="card-header">
        <h2>Recent Error Logs</h2>
    </div>
    <div class="table-wrap">
        <table>
            <thead>
                <tr>
                    <th>Time</th>
                    <th>Module</th>
                    <th>Domain</th>
                    <th>Type</th>
                    <th>Message</th>
                </tr>
            </thead>
            <tbody>
                <?php if (empty($errors)): ?>
                    <tr><td colspan="5" class="empty-cell">No errors logged.</td></tr>
                <?php else: ?>
                    <?php foreach ($errors as $err): ?>
                        <tr>
                            <td><?= e($err['created_at']) ?></td>
                            <td><code><?= e($err['module']) ?></code></td>
                            <td><?= e($err['domain_name'] ?? '—') ?></td>
                            <td><span class="badge badge-danger"><?= e($err['error_type'] ?? 'error') ?></span></td>
                            <td><?= e($err['message']) ?></td>
                        </tr>
                    <?php endforeach; ?>
                <?php endif; ?>
            </tbody>
        </table>
    </div>
</section>
