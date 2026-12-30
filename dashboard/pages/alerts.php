<?php
if ($pdo !== null && $_SERVER['REQUEST_METHOD'] === 'POST' && verify_csrf()) {
    $alertId = (int) ($_POST['alert_id'] ?? 0);
    $action = (string) ($_POST['alert_action'] ?? '');
    $user = current_user();
    $actor = $user['username'] ?? 'analyst';

    if ($alertId > 0 && $action === 'acknowledge') {
        $stmt = $pdo->prepare(
            "UPDATE alerts SET status = 'acknowledged', acknowledged_by = ?, acknowledged_at = UTC_TIMESTAMP() WHERE id = ?"
        );
        $stmt->execute([$actor, $alertId]);
        record_audit_log($pdo, 'acknowledge_alert', "alert:{$alertId}");
    } elseif ($alertId > 0 && $action === 'resolve') {
        $stmt = $pdo->prepare(
            "UPDATE alerts SET status = 'resolved', resolved_at = UTC_TIMESTAMP() WHERE id = ?"
        );
        $stmt->execute([$alertId]);
        record_audit_log($pdo, 'resolve_alert', "alert:{$alertId}");
    }
}

$alerts = [];
if ($pdo !== null) {
    $alerts = $pdo->query(
        "SELECT a.*, d.domain_name
         FROM alerts a
         LEFT JOIN domains d ON d.id = a.domain_id
         ORDER BY a.created_at DESC
         LIMIT 200"
    )->fetchAll();
}
?>

<section class="card">
    <div class="card-header">
        <h2>Security &amp; Expiry Alerts</h2>
    </div>
    <div class="table-wrap">
        <table>
            <thead>
                <tr>
                    <th>Severity</th>
                    <th>Domain</th>
                    <th>Title</th>
                    <th>Message</th>
                    <th>Status</th>
                    <th>Created</th>
                    <th>Action</th>
                </tr>
            </thead>
            <tbody>
                <?php if (empty($alerts)): ?>
                    <tr><td colspan="7" class="empty-cell">No alerts generated yet.</td></tr>
                <?php else: ?>
                    <?php foreach ($alerts as $a): ?>
                        <tr>
                            <td><?= severity_badge($a['severity']) ?></td>
                            <td>
                                <?php if ($a['domain_id']): ?>
                                    <a href="index.php?page=domain_details&id=<?= (int) $a['domain_id'] ?>"><?= e($a['domain_name']) ?></a>
                                <?php else: ?>
                                    —
                                <?php endif; ?>
                            </td>
                            <td><?= e($a['title']) ?></td>
                            <td><?= e($a['message']) ?></td>
                            <td><span class="badge badge-muted"><?= e($a['status']) ?></span></td>
                            <td><?= e($a['created_at']) ?></td>
                            <td>
                                <?php if ($a['status'] !== 'resolved'): ?>
                                    <form method="post" action="index.php?page=alerts" style="display:flex;gap:0.25rem;">
                                        <input type="hidden" name="csrf_token" value="<?= e(csrf_token()) ?>">
                                        <input type="hidden" name="alert_id" value="<?= (int) $a['id'] ?>">
                                        <?php if ($a['status'] === 'open'): ?>
                                            <button name="alert_action" value="acknowledge" class="btn btn-sm" type="submit">Ack</button>
                                        <?php endif; ?>
                                        <button name="alert_action" value="resolve" class="btn btn-sm btn-primary" type="submit">Resolve</button>
                                    </form>
                                <?php else: ?>
                                    <span class="meta-line">Resolved</span>
                                <?php endif; ?>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                <?php endif; ?>
            </tbody>
        </table>
    </div>
</section>
