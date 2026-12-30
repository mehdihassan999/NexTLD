<?php
$sevFilter = trim($_GET['severity'] ?? '');
$statusFilter = trim($_GET['status'] ?? '');

if ($pdo !== null && $_SERVER['REQUEST_METHOD'] === 'POST' && verify_csrf()) {
    $findingId = (int) ($_POST['finding_id'] ?? 0);
    $newStatus = (string) ($_POST['new_status'] ?? 'open');
    if ($findingId > 0 && in_array($newStatus, ['open', 'resolved', 'false_positive'], true)) {
        $upd = $pdo->prepare("UPDATE security_findings SET status = ? WHERE id = ?");
        $upd->execute([$newStatus, $findingId]);
        record_audit_log($pdo, 'update_finding_status', "finding:{$findingId}", "status={$newStatus}");
    }
}

$findings = [];
if ($pdo !== null) {
    $where = [];
    $params = [];
    if ($sevFilter !== '') {
        $where[] = "sf.severity = ?";
        $params[] = $sevFilter;
    }
    if ($statusFilter !== '') {
        $where[] = "sf.status = ?";
        $params[] = $statusFilter;
    }
    $whereSql = $where ? ('WHERE ' . implode(' AND ', $where)) : '';

    $stmt = $pdo->prepare(
        "SELECT sf.*, d.domain_name
         FROM security_findings sf
         JOIN domains d ON d.id = sf.domain_id
         {$whereSql}
         ORDER BY sf.risk_score DESC, sf.last_detected_at DESC
         LIMIT 200"
    );
    $stmt->execute($params);
    $findings = $stmt->fetchAll();
}
?>

<section class="card">
    <form class="filter-bar" method="get" action="index.php">
        <input type="hidden" name="page" value="findings">
        <select name="severity">
            <option value="">All Severities</option>
            <?php foreach (['critical', 'high', 'medium', 'low', 'informational'] as $sev): ?>
                <option value="<?= e($sev) ?>" <?= $sevFilter === $sev ? 'selected' : '' ?>><?= e(ucfirst($sev)) ?></option>
            <?php endforeach; ?>
        </select>
        <select name="status">
            <option value="">All Statuses</option>
            <?php foreach (['open', 'resolved', 'false_positive'] as $st): ?>
                <option value="<?= e($st) ?>" <?= $statusFilter === $st ? 'selected' : '' ?>><?= e($st) ?></option>
            <?php endforeach; ?>
        </select>
        <button type="submit" class="btn btn-primary">Filter</button>
    </form>

    <div class="table-wrap">
        <table>
            <thead>
                <tr>
                    <th>Severity</th>
                    <th>Score</th>
                    <th>Domain</th>
                    <th>Title</th>
                    <th>Category</th>
                    <th>Verification</th>
                    <th>Confidence</th>
                    <th>Status</th>
                    <th>Action</th>
                </tr>
            </thead>
            <tbody>
                <?php if (empty($findings)): ?>
                    <tr><td colspan="9" class="empty-cell">No security findings recorded yet.</td></tr>
                <?php else: ?>
                    <?php foreach ($findings as $f): ?>
                        <tr>
                            <td><?= severity_badge($f['severity']) ?></td>
                            <td><?= e((string) $f['risk_score']) ?></td>
                            <td><a href="index.php?page=domain_details&id=<?= (int) $f['domain_id'] ?>"><?= e($f['domain_name']) ?></a></td>
                            <td title="<?= e($f['description']) ?>"><?= e($f['title']) ?></td>
                            <td><code><?= e($f['category']) ?></code></td>
                            <td><?= e($f['verification_status']) ?></td>
                            <td><?= e($f['confidence']) ?></td>
                            <td><span class="badge badge-muted"><?= e($f['status']) ?></span></td>
                            <td>
                                <form method="post" action="index.php?page=findings" style="display:flex;gap:0.25rem;">
                                    <input type="hidden" name="csrf_token" value="<?= e(csrf_token()) ?>">
                                    <input type="hidden" name="finding_id" value="<?= (int) $f['id'] ?>">
                                    <select name="new_status" class="btn-sm">
                                        <option value="open" <?= $f['status'] === 'open' ? 'selected' : '' ?>>open</option>
                                        <option value="resolved" <?= $f['status'] === 'resolved' ? 'selected' : '' ?>>resolved</option>
                                        <option value="false_positive" <?= $f['status'] === 'false_positive' ? 'selected' : '' ?>>false_positive</option>
                                    </select>
                                    <button type="submit" class="btn btn-sm">Save</button>
                                </form>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                <?php endif; ?>
            </tbody>
        </table>
    </div>
</section>
