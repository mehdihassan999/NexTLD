<?php
$stats = [
    'total_domains'   => 0,
    'analyzed'        => 0,
    'expiring_30d'    => 0,
    'expiring_7d'     => 0,
    'expired'         => 0,
    'open_findings'   => 0,
    'critical_high'   => 0,
    'open_alerts'     => 0,
];
$expiryChart = ['expired' => 0, 'critical' => 0, 'high' => 0, 'upcoming' => 0, 'healthy' => 0, 'unknown' => 0];
$sevChart = ['critical' => 0, 'high' => 0, 'medium' => 0, 'low' => 0, 'informational' => 0];
$expiringSoon = [];
$recentAlerts = [];

if ($pdo !== null) {
    $stats['total_domains'] = (int) $pdo->query("SELECT COUNT(*) FROM domains")->fetchColumn();
    $stats['analyzed'] = (int) $pdo->query("SELECT COUNT(*) FROM domains WHERE rdap_status = 'success'")->fetchColumn();
    $stats['expiring_30d'] = (int) $pdo->query("SELECT COUNT(*) FROM domains WHERE expiry_status IN ('critical','high','upcoming')")->fetchColumn();
    $stats['expiring_7d'] = (int) $pdo->query("SELECT COUNT(*) FROM domains WHERE expiry_status = 'critical'")->fetchColumn();
    $stats['expired'] = (int) $pdo->query("SELECT COUNT(*) FROM domains WHERE expiry_status = 'expired'")->fetchColumn();
    $stats['open_findings'] = (int) $pdo->query("SELECT COUNT(*) FROM security_findings WHERE status = 'open'")->fetchColumn();
    $stats['critical_high'] = (int) $pdo->query("SELECT COUNT(*) FROM security_findings WHERE status = 'open' AND severity IN ('critical','high')")->fetchColumn();
    $stats['open_alerts'] = (int) $pdo->query("SELECT COUNT(*) FROM alerts WHERE status = 'open'")->fetchColumn();

    foreach ($pdo->query("SELECT expiry_status, COUNT(*) AS cnt FROM domains GROUP BY expiry_status")->fetchAll() as $row) {
        if (isset($expiryChart[$row['expiry_status']])) {
            $expiryChart[$row['expiry_status']] = (int) $row['cnt'];
        }
    }
    foreach ($pdo->query("SELECT severity, COUNT(*) AS cnt FROM security_findings WHERE status = 'open' GROUP BY severity")->fetchAll() as $row) {
        if (isset($sevChart[$row['severity']])) {
            $sevChart[$row['severity']] = (int) $row['cnt'];
        }
    }

    $expiringSoon = $pdo->query(
        "SELECT d.id, d.domain_name, d.registrar, d.expiration_date, d.days_remaining, d.expiry_status
         FROM domains d
         WHERE d.expiry_status IN ('critical','high','upcoming','expired')
         ORDER BY d.expiration_date ASC
         LIMIT 8"
    )->fetchAll();

    $recentAlerts = $pdo->query(
        "SELECT a.id, a.severity, a.title, a.status, a.created_at, d.domain_name, a.domain_id
         FROM alerts a
         LEFT JOIN domains d ON d.id = a.domain_id
         ORDER BY a.created_at DESC
         LIMIT 8"
    )->fetchAll();
}
?>

<div class="kpi-grid">
    <div class="kpi-card"><div class="kpi-label">Total Discovered Domains</div><div class="kpi-value"><?= number_format($stats['total_domains']) ?></div></div>
    <div class="kpi-card"><div class="kpi-label">Domains Scanned (RDAP)</div><div class="kpi-value text-success"><?= number_format($stats['analyzed']) ?></div></div>
    <div class="kpi-card"><div class="kpi-label">Expiring Within 30 Days</div><div class="kpi-value text-info"><?= number_format($stats['expiring_30d']) ?></div></div>
    <div class="kpi-card"><div class="kpi-label">Critical Expiry (0–7d)</div><div class="kpi-value text-warning"><?= number_format($stats['expiring_7d']) ?></div></div>
    <div class="kpi-card"><div class="kpi-label">Expired Domains</div><div class="kpi-value text-danger"><?= number_format($stats['expired']) ?></div></div>
    <div class="kpi-card"><div class="kpi-label">Open Security Findings</div><div class="kpi-value"><?= number_format($stats['open_findings']) ?></div></div>
    <div class="kpi-card"><div class="kpi-label">Critical &amp; High Findings</div><div class="kpi-value text-danger"><?= number_format($stats['critical_high']) ?></div></div>
    <div class="kpi-card"><div class="kpi-label">Open Alerts</div><div class="kpi-value text-warning"><?= number_format($stats['open_alerts']) ?></div></div>
</div>

<div class="grid-2">
    <section class="card">
        <div class="card-header"><h2>Domain Expiry Distribution</h2></div>
        <canvas id="expiryChart" height="190"></canvas>
    </section>
    <section class="card">
        <div class="card-header"><h2>Open Findings by Severity</h2></div>
        <canvas id="severityChart" height="190"></canvas>
    </section>
</div>

<div class="grid-2">
    <section class="card">
        <div class="card-header">
            <h2>Priority Expiring &amp; Expired Domains</h2>
            <a href="index.php?page=expiring&window=30d" class="btn btn-sm">View All</a>
        </div>
        <div class="table-wrap">
            <table>
                <thead><tr><th>Domain</th><th>Registrar</th><th>Expiration</th><th>Days</th><th>Status</th></tr></thead>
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
            <h2>Recent Alerts</h2>
            <a href="index.php?page=alerts" class="btn btn-sm">Manage Alerts</a>
        </div>
        <div class="table-wrap">
            <table>
                <thead><tr><th>Severity</th><th>Domain</th><th>Title</th><th>Status</th></tr></thead>
                <tbody>
                    <?php if (empty($recentAlerts)): ?>
                        <tr><td colspan="4" class="empty-cell">No alerts generated yet.</td></tr>
                    <?php else: ?>
                        <?php foreach ($recentAlerts as $a): ?>
                            <tr>
                                <td><?= severity_badge($a['severity']) ?></td>
                                <td><?= $a['domain_name'] ? e($a['domain_name']) : '—' ?></td>
                                <td><?= e($a['title']) ?></td>
                                <td><span class="badge badge-muted"><?= e($a['status']) ?></span></td>
                            </tr>
                        <?php endforeach; ?>
                    <?php endif; ?>
                </tbody>
            </table>
        </div>
    </section>
</div>

<script>
window.NEXTLD_CHARTS = {
    expiry: <?= json_encode(array_values($expiryChart)) ?>,
    expiryLabels: ['Expired', 'Critical (0-7d)', 'High (8-15d)', 'Upcoming (16-30d)', 'Healthy (>30d)', 'Unknown'],
    severity: <?= json_encode(array_values($sevChart)) ?>,
    severityLabels: ['Critical', 'High', 'Medium', 'Low', 'Informational']
};
</script>
