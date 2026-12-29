<?php
$domainId = (int) ($_GET['id'] ?? 0);
$domainParam = trim($_GET['domain'] ?? '');

$domain = null;
$nameservers = [];
$statuses = [];
$sources = [];
$history = [];
$latestRdap = null;

if ($pdo !== null && ($domainId > 0 || $domainParam !== '')) {
    if ($domainId > 0) {
        $stmt = $pdo->prepare(
            "SELECT d.*, t.tld_name, t.rdap_server
             FROM domains d
             LEFT JOIN tlds t ON d.tld_id = t.id
             WHERE d.id = ?"
        );
        $stmt->execute([$domainId]);
    } else {
        $stmt = $pdo->prepare(
            "SELECT d.*, t.tld_name, t.rdap_server
             FROM domains d
             LEFT JOIN tlds t ON d.tld_id = t.id
             WHERE d.domain_name = ?"
        );
        $stmt->execute([strtolower($domainParam)]);
    }
    $domain = $stmt->fetch() ?: null;

    if ($domain !== null) {
        $id = (int) $domain['id'];

        $nsStmt = $pdo->prepare("SELECT nameserver FROM domain_nameservers WHERE domain_id = ? ORDER BY nameserver");
        $nsStmt->execute([$id]);
        $nameservers = $nsStmt->fetchAll(PDO::FETCH_COLUMN);

        $stStmt = $pdo->prepare("SELECT status_value FROM domain_statuses WHERE domain_id = ? ORDER BY status_value");
        $stStmt->execute([$id]);
        $statuses = $stStmt->fetchAll(PDO::FETCH_COLUMN);

        $srcStmt = $pdo->prepare(
            "SELECT ds.name, ds.source_type, dsrc.discovered_at
             FROM domain_sources dsrc
             JOIN discovery_sources ds ON ds.id = dsrc.source_id
             WHERE dsrc.domain_id = ?"
        );
        $srcStmt->execute([$id]);
        $sources = $srcStmt->fetchAll();

        $histStmt = $pdo->prepare(
            "SELECT field_name, old_value, new_value, changed_at
             FROM domain_history
             WHERE domain_id = ?
             ORDER BY changed_at DESC
             LIMIT 30"
        );
        $histStmt->execute([$id]);
        $history = $histStmt->fetchAll();

        $rdapStmt = $pdo->prepare(
            "SELECT rdap_server, http_status, raw_json, lookup_success, error_type, error_message, checked_at
             FROM rdap_records
             WHERE domain_id = ?
             ORDER BY checked_at DESC
             LIMIT 1"
        );
        $rdapStmt->execute([$id]);
        $latestRdap = $rdapStmt->fetch() ?: null;
    }
}
?>

<?php if ($domain === null): ?>
    <section class="card">
        <p>Domain not found. <a href="index.php?page=domains">Return to All Domains</a>.</p>
    </section>
<?php else: ?>
    <section class="card">
        <div class="card-header">
            <h2><?= e($domain['domain_name']) ?></h2>
            <div>
                <?= expiry_badge($domain['expiry_status']) ?>
                <?= rdap_badge($domain['rdap_status']) ?>
            </div>
        </div>
        <div class="detail-grid">
            <div><strong>TLD:</strong> .<?= e($domain['tld_name'] ?? '—') ?></div>
            <div><strong>Registrar:</strong> <?= e($domain['registrar'] ?? '—') ?></div>
            <div><strong>Registration Date:</strong> <?= e($domain['registration_date'] ?? '—') ?></div>
            <div><strong>Expiration Date:</strong> <?= e($domain['expiration_date'] ?? '—') ?></div>
            <div><strong>Last Updated:</strong> <?= e($domain['last_updated_date'] ?? '—') ?></div>
            <div><strong>Days Remaining:</strong> <?= $domain['days_remaining'] !== null ? (int) $domain['days_remaining'] : '—' ?></div>
            <div><strong>Last Checked:</strong> <?= e($domain['last_checked_at'] ?? 'Never') ?></div>
            <div><strong>Next Scheduled Check:</strong> <?= e($domain['next_check_at'] ?? '—') ?></div>
        </div>
    </section>

    <div class="grid-2">
        <section class="card">
            <h3>Nameservers</h3>
            <?php if (empty($nameservers)): ?>
                <p class="meta-line">No nameservers recorded.</p>
            <?php else: ?>
                <ul class="pill-list">
                    <?php foreach ($nameservers as $ns): ?>
                        <li><code><?= e($ns) ?></code></li>
                    <?php endforeach; ?>
                </ul>
            <?php endif; ?>

            <h3 style="margin-top: 1.25rem;">EPP / RDAP Statuses</h3>
            <?php if (empty($statuses)): ?>
                <p class="meta-line">No status flags recorded.</p>
            <?php else: ?>
                <ul class="pill-list">
                    <?php foreach ($statuses as $st): ?>
                        <li><span class="badge badge-muted"><?= e($st) ?></span></li>
                    <?php endforeach; ?>
                </ul>
            <?php endif; ?>
        </section>

        <section class="card">
            <h3>Discovery Sources</h3>
            <?php if (empty($sources)): ?>
                <p class="meta-line">No source attribution recorded.</p>
            <?php else: ?>
                <table>
                    <thead><tr><th>Source</th><th>Type</th><th>Discovered</th></tr></thead>
                    <tbody>
                        <?php foreach ($sources as $src): ?>
                            <tr>
                                <td><?= e($src['name']) ?></td>
                                <td><?= e($src['source_type']) ?></td>
                                <td><?= e($src['discovered_at']) ?></td>
                            </tr>
                        <?php endforeach; ?>
                    </tbody>
                </table>
            <?php endif; ?>
        </section>
    </div>

    <section class="card">
        <h3>Historical Changes</h3>
        <table>
            <thead><tr><th>Field</th><th>Old Value</th><th>New Value</th><th>Changed At</th></tr></thead>
            <tbody>
                <?php if (empty($history)): ?>
                    <tr><td colspan="4" class="empty-cell">No historical changes recorded yet.</td></tr>
                <?php else: ?>
                    <?php foreach ($history as $h): ?>
                        <tr>
                            <td><code><?= e($h['field_name']) ?></code></td>
                            <td><?= e($h['old_value'] ?? '—') ?></td>
                            <td><?= e($h['new_value'] ?? '—') ?></td>
                            <td><?= e($h['changed_at']) ?></td>
                        </tr>
                    <?php endforeach; ?>
                <?php endif; ?>
            </tbody>
        </table>
    </section>

    <?php if ($latestRdap !== null): ?>
        <section class="card">
            <div class="card-header">
                <h3>Latest RDAP Record (<?= e($latestRdap['checked_at']) ?>)</h3>
                <button type="button" class="btn btn-sm" data-toggle-target="rawJsonBox">Toggle Raw JSON</button>
            </div>
            <p class="meta-line">
                Server: <code><?= e($latestRdap['rdap_server'] ?? '—') ?></code> |
                HTTP Status: <?= e((string) ($latestRdap['http_status'] ?? '—')) ?>
                <?php if (!$latestRdap['lookup_success']): ?>
                    | Error: <span class="text-danger"><?= e($latestRdap['error_message'] ?? 'Unknown') ?></span>
                <?php endif; ?>
            </p>
            <pre id="rawJsonBox" class="json-box hidden"><?= e($latestRdap['raw_json'] ?? 'No raw JSON stored.') ?></pre>
        </section>
    <?php endif; ?>
<?php endif; ?>
