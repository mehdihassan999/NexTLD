<?php
$tldRows = [];
if ($pdo !== null) {
    $tldRows = $pdo->query(
        "SELECT t.tld_name, t.rdap_server, t.rdap_supported,
                COUNT(d.id) AS domain_count,
                SUM(CASE WHEN d.expiry_status IN ('expiring_24h','expiring_7d','expiring_30d') THEN 1 ELSE 0 END) AS expiring_count,
                SUM(CASE WHEN d.expiry_status = 'expired' THEN 1 ELSE 0 END) AS expired_count
         FROM tlds t
         LEFT JOIN domains d ON d.tld_id = t.id
         GROUP BY t.id, t.tld_name, t.rdap_server, t.rdap_supported
         ORDER BY domain_count DESC, t.tld_name ASC
         LIMIT 250"
    )->fetchAll();
}
?>

<section class="card">
    <div class="card-header">
        <h2>TLD Coverage &amp; Statistics</h2>
        <span class="meta-line"><?= count($tldRows) ?> TLD(s) shown</span>
    </div>
    <div class="table-wrap">
        <table>
            <thead>
                <tr>
                    <th>TLD</th>
                    <th>RDAP Supported</th>
                    <th>RDAP Server</th>
                    <th>Domains</th>
                    <th>Expiring (30d)</th>
                    <th>Expired</th>
                </tr>
            </thead>
            <tbody>
                <?php if (empty($tldRows)): ?>
                    <tr><td colspan="6" class="empty-cell">No TLDs synced yet. Run a scan to populate IANA RDAP TLDs.</td></tr>
                <?php else: ?>
                    <?php foreach ($tldRows as $row): ?>
                        <tr>
                            <td><a href="index.php?page=domains&tld=<?= urlencode($row['tld_name']) ?>">.<?= e($row['tld_name']) ?></a></td>
                            <td>
                                <?php if ($row['rdap_supported']): ?>
                                    <span class="badge badge-success">Yes</span>
                                <?php else: ?>
                                    <span class="badge badge-muted">No</span>
                                <?php endif; ?>
                            </td>
                            <td><code><?= e($row['rdap_server'] ?? '—') ?></code></td>
                            <td><?= (int) $row['domain_count'] ?></td>
                            <td><?= (int) $row['expiring_count'] ?></td>
                            <td><?= (int) $row['expired_count'] ?></td>
                        </tr>
                    <?php endforeach; ?>
                <?php endif; ?>
            </tbody>
        </table>
    </div>
</section>
