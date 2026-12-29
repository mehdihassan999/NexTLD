<?php
$stats = [
    'total_domains'   => 0,
    'analyzed'        => 0,
    'expiring_30d'    => 0,
    'expiring_7d'     => 0,
    'expired'         => 0,
    'supported_tlds'  => 0,
    'rdap_success'    => 0,
    'rdap_failed'     => 0,
];
$expiringSoon = [];
$recentScans = [];

if ($pdo !== null) {
    $stats['total_domains'] = (int) $pdo->query("SELECT COUNT(*) FROM domains")->fetchColumn();
    $stats['analyzed'] = (int) $pdo->query("SELECT COUNT(*) FROM domains WHERE rdap_status = 'success'")->fetchColumn();
    $stats['expiring_30d'] = (int) $pdo->query("SELECT COUNT(*) FROM domains WHERE expiry_status IN ('expiring_24h','expiring_7d','expiring_30d')")->fetchColumn();
    $stats['expiring_7d'] = (int) $pdo->query("SELECT COUNT(*) FROM domains WHERE expiry_status IN ('expiring_24h','expiring_7d')")->fetchColumn();
    $stats['expired'] = (int) $pdo->query("SELECT COUNT(*) FROM domains WHERE expiry_status = 'expired'")->fetchColumn();
    $stats['supported_tlds'] = (int) $pdo->query("SELECT COUNT(*) FROM tlds WHERE rdap_supported = 1")->fetchColumn();
    $stats['rdap_success'] = (int) $pdo->query("SELECT COUNT(*) FROM rdap_records WHERE lookup_success = 1")->fetchColumn();
    $stats['rdap_failed'] = (int) $pdo->query("SELECT COUNT(*) FROM rdap_records WHERE lookup_success = 0")->fetchColumn();

    $expiringSoon = $pdo->query(
        "SELECT d.id, d.domain_name, t.tld_name, d.registrar, d.expiration_date, d.days_remaining, d.expiry_status
         FROM domains d
         LEFT JOIN tlds t ON d.tld_id = t.id
         WHERE d.expiry_status IN ('expiring_24h','expiring_7d','expiring_30d','expired')
         ORDER BY d.expiration_date ASC
         LIMIT 10"
    )->fetchAll();

    $recentScans = $pdo->query(
        "SELECT id, scan_type, source_name, domains_discovered, domains_checked, domains_succeeded, domains_failed, status, started_at
         FROM scan_history
         ORDER BY started_at DESC
         LIMIT 5"
    )->fetchAll();
}
?>

<div class="kpi-grid">
    <div class="kpi-card">
        <div class="kpi-label">Total Discovered Domains</div>
        <div class="kpi-value"><?= number_format($stats['total_domains']) ?></div>
    </div>
    <div class="kpi-card">
        <div class="kpi-label">Successfully Analyzed</div>
        <div class="kpi-value text-success"><?= number_format($stats['analyzed']) ?></div>
    </div>
    <div class="kpi-card">
        <div class="kpi-label">Expiring Within 30 Days</div>
        <div class="kpi-value text-info"><?= number_format($stats['expiring_30d']) ?></div>
    </div>
    <div class="kpi-card">
        <div class="kpi-label">Expiring Within 7 Days</div>
        <div class="kpi-value text-warning"><?= number_format($stats['expiring_7d']) ?></div>
    </div>
    <div class="kpi-card">
        <div class="kpi-label">Expired Domains</div>
        <div class="kpi-value text-danger"><?= number_format($stats['expired']) ?></div>
    </div>
    <div class="kpi-card">
        <div class="kpi-label">RDAP-Supported TLDs</div>
        <div class="kpi-value"><?= number_format($stats['supported_tlds']) ?></div>
    </div>
    <div class="kpi-card">
        <div class="kpi-label">RDAP Lookups (Success)</div>
        <div class="kpi-value text-success"><?= number_format($stats['rdap_success']) ?></div>
    </div>
    <div class="kpi-card">
        <div class="kpi-label">RDAP Lookups (Failed)</div>
        <div class="kpi-value text-danger"><?= number_format($stats['rdap_failed']) ?></div>
    </div>
</div>

<div class="grid-2">
    <section class="card">
        <div class="card-header">
            <h2>Priority Expiring &amp; Expired Domains</h2>
            <a href="index.php?page=expiring&window=30d" class="btn btn-sm">View All</a>
        </div>
        <div class="table-wrap">
            <table>
                <thead>
                    <tr>
                        <th>Domain</th>
                        <th>Registrar</th>
                        <th>Expiration (UTC)</th>
                        <th>Days</th>
                        <th>Status</th>
                    </tr>
                </thead>
                <tbody>
                    <?php if (empty($expiringSoon)): ?>
                        <tr><td colspan="5" class="empty-cell">No expiring domains recorded yet.</td></tr>
                    <?php else: ?>
                        <?php foreach ($expiringSoon as $row): ?>
                            <tr>
                                <td><a href="index.php?page=domain_details&id=<?= (int) $row['id'] ?>"><?= e($row['domain_name']) ?></a></td>
                                <td><?= e($row['registrar'] ?? '—') ?></td>
                                <td><?= e($row['expiration_date'] ?? '—') ?></td>
                                <td><?= $row['days_remaining'] !== null ? (int) $row['days_remaining'] : '—' ?></td>
                                <td><?= expiry_badge($row['expiry_status']) ?></td>
                            </tr>
                        <?php endforeach; ?>
                    <?php endif; ?>
                </tbody>
            </table>
        </div>
    </section>

    <section class="card">
        <div class="card-header">
            <h2>Recent Scan Activity</h2>
            <a href="index.php?page=scans" class="btn btn-sm">Full History</a>
        </div>
        <div class="table-wrap">
            <table>
                <thead>
                    <tr>
                        <th>Type</th>
                        <th>Discovered</th>
                        <th>Checked</th>
                        <th>Status</th>
                        <th>Started</th>
                    </tr>
                </thead>
                <tbody>
                    <?php if (empty($recentScans)): ?>
                        <tr><td colspan="5" class="empty-cell">No scans recorded yet.</td></tr>
                    <?php else: ?>
                        <?php foreach ($recentScans as $scan): ?>
                            <tr>
                                <td><?= e($scan['scan_type']) ?></td>
                                <td><?= (int) $scan['domains_discovered'] ?></td>
                                <td><?= (int) $scan['domains_checked'] ?></td>
                                <td><span class="badge <?= $scan['status'] === 'completed' ? 'badge-success' : 'badge-warning' ?>"><?= e($scan['status']) ?></span></td>
                                <td><?= e($scan['started_at']) ?></td>
                            </tr>
                        <?php endforeach; ?>
                    <?php endif; ?>
                </tbody>
            </table>
        </div>
    </section>
</div>
