<?php
$window = $_GET['window'] ?? '30d';
$validWindows = [
    '24h'     => ['title' => 'Expiring Within 24 Hours', 'statuses' => ['expiring_24h']],
    '7d'      => ['title' => 'Expiring Within 7 Days',   'statuses' => ['expiring_24h', 'expiring_7d']],
    '30d'     => ['title' => 'Expiring Within 30 Days',  'statuses' => ['expiring_24h', 'expiring_7d', 'expiring_30d']],
    'expired' => ['title' => 'Already Expired Domains',  'statuses' => ['expired']],
];
if (!array_key_exists($window, $validWindows)) {
    $window = '30d';
}

$meta = $validWindows[$window];
$rows = [];

if ($pdo !== null) {
    $placeholders = implode(',', array_fill(0, count($meta['statuses']), '?'));
    $stmt = $pdo->prepare(
        "SELECT d.id, d.domain_name, t.tld_name, d.registrar, d.expiration_date, d.days_remaining, d.expiry_status, d.last_checked_at
         FROM domains d
         LEFT JOIN tlds t ON d.tld_id = t.id
         WHERE d.expiry_status IN ({$placeholders})
           AND d.expiration_date IS NOT NULL
         ORDER BY d.expiration_date ASC
         LIMIT 200"
    );
    $stmt->execute($meta['statuses']);
    $rows = $stmt->fetchAll();
}
?>

<div class="tab-bar">
    <a class="tab <?= $window === '30d' ? 'active' : '' ?>" href="index.php?page=expiring&window=30d">Within 30 Days</a>
    <a class="tab <?= $window === '7d' ? 'active' : '' ?>" href="index.php?page=expiring&window=7d">Within 7 Days</a>
    <a class="tab <?= $window === '24h' ? 'active' : '' ?>" href="index.php?page=expiring&window=24h">Within 24 Hours</a>
    <a class="tab <?= $window === 'expired' ? 'active' : '' ?>" href="index.php?page=expiring&window=expired">Expired</a>
</div>

<section class="card">
    <div class="card-header">
        <h2><?= e($meta['title']) ?></h2>
        <span class="meta-line"><?= count($rows) ?> verified domain(s)</span>
    </div>
    <div class="table-wrap">
        <table>
            <thead>
                <tr>
                    <th>Domain</th>
                    <th>TLD</th>
                    <th>Registrar</th>
                    <th>Expiration Date (UTC)</th>
                    <th>Days Remaining</th>
                    <th>Status</th>
                    <th>Last Checked</th>
                </tr>
            </thead>
            <tbody>
                <?php if (empty($rows)): ?>
                    <tr><td colspan="7" class="empty-cell">No domains match this expiration window.</td></tr>
                <?php else: ?>
                    <?php foreach ($rows as $row): ?>
                        <tr>
                            <td><a href="index.php?page=domain_details&id=<?= (int) $row['id'] ?>"><?= e($row['domain_name']) ?></a></td>
                            <td>.<?= e($row['tld_name'] ?? '—') ?></td>
                            <td><?= e($row['registrar'] ?? '—') ?></td>
                            <td><?= e($row['expiration_date']) ?></td>
                            <td><?= (int) $row['days_remaining'] ?></td>
                            <td><?= expiry_badge($row['expiry_status']) ?></td>
                            <td><?= e($row['last_checked_at'] ?? '—') ?></td>
                        </tr>
                    <?php endforeach; ?>
                <?php endif; ?>
            </tbody>
        </table>
    </div>
</section>
