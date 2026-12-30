<?php
$domainId = (int) ($_GET['id'] ?? 0);
$domainParam = trim($_GET['domain'] ?? '');
$tab = $_GET['tab'] ?? 'overview';
$validTabs = ['overview', 'registration', 'dns', 'dnssec', 'email', 'tls', 'findings', 'changes', 'scans'];
if (!in_array($tab, $validTabs, true)) {
    $tab = 'overview';
}

$domain = null;
$nameservers = [];
$statuses = [];
$sources = [];
$dnsRecords = [];
$dnssec = null;
$emailSec = null;
$dkimSelectors = [];
$tlsCerts = [];
$findings = [];
$changes = [];
$rdapHistory = [];

if ($pdo !== null && ($domainId > 0 || $domainParam !== '')) {
    $stmt = $domainId > 0
        ? $pdo->prepare("SELECT d.*, t.tld_name, t.rdap_server FROM domains d LEFT JOIN tlds t ON d.tld_id = t.id WHERE d.id = ?")
        : $pdo->prepare("SELECT d.*, t.tld_name, t.rdap_server FROM domains d LEFT JOIN tlds t ON d.tld_id = t.id WHERE d.domain_name = ?");
    $stmt->execute([$domainId > 0 ? $domainId : strtolower($domainParam)]);
    $domain = $stmt->fetch() ?: null;

    if ($domain !== null) {
        $id = (int) $domain['id'];
        $q = function (string $sql) use ($pdo, $id): array {
            $s = $pdo->prepare($sql);
            $s->execute([$id]);
            return $s->fetchAll();
        };

        $nameservers = array_column($q("SELECT nameserver FROM domain_nameservers WHERE domain_id = ? ORDER BY nameserver"), 'nameserver');
        $statuses = array_column($q("SELECT status_value FROM domain_statuses WHERE domain_id = ? ORDER BY status_value"), 'status_value');
        $sources = $q("SELECT ds.name, ds.source_type, dsrc.discovered_at FROM domain_sources dsrc JOIN discovery_sources ds ON ds.id = dsrc.source_id WHERE dsrc.domain_id = ?");
        $dnsRecords = $q("SELECT record_type, record_value, ttl, priority, observed_at FROM dns_records WHERE domain_id = ? ORDER BY observed_at DESC, record_type ASC LIMIT 100");
        $dnssec = $q("SELECT * FROM dnssec_results WHERE domain_id = ? ORDER BY checked_at DESC LIMIT 1")[0] ?? null;
        $emailSec = $q("SELECT * FROM email_security WHERE domain_id = ? ORDER BY checked_at DESC LIMIT 1")[0] ?? null;
        $dkimSelectors = $q("SELECT * FROM dkim_selectors WHERE domain_id = ? ORDER BY checked_at DESC LIMIT 20");
        $tlsCerts = $q("SELECT * FROM tls_certificates WHERE domain_id = ? ORDER BY checked_at DESC LIMIT 10");
        $findings = $q("SELECT * FROM security_findings WHERE domain_id = ? ORDER BY risk_score DESC LIMIT 100");
        $changes = $q("SELECT * FROM domain_changes WHERE domain_id = ? ORDER BY first_observed_at DESC LIMIT 100");
        $rdapHistory = $q("SELECT rdap_server, http_status, raw_json, lookup_success, error_type, error_message, checked_at FROM rdap_records WHERE domain_id = ? ORDER BY checked_at DESC LIMIT 10");
    }
}
?>

<?php if ($domain === null): ?>
    <section class="card"><p>Domain not found. <a href="index.php?page=domains">Return to Domain Inventory</a>.</p></section>
<?php else: ?>
    <?php $baseUrl = 'index.php?page=domain_details&id=' . (int) $domain['id']; ?>
    <section class="card">
        <div class="card-header">
            <h2><?= e($domain['domain_name']) ?></h2>
            <div style="display:flex;gap:0.5rem;">
                <?= expiry_badge($domain['expiry_status']) ?>
                <?= severity_badge($domain['overall_risk'] ?? 'informational') ?>
                <?= rdap_badge($domain['rdap_status']) ?>
            </div>
        </div>
        <div class="tab-bar">
            <?php
            $tabLabels = [
                'overview' => '1. Overview', 'registration' => '2. Registration', 'dns' => '3. DNS Records',
                'dnssec' => '4. DNS Security', 'email' => '5. Email Security', 'tls' => '6. TLS Certificates',
                'findings' => '7. Security Findings', 'changes' => '8. Change History', 'scans' => '9. Scan History',
            ];
            foreach ($tabLabels as $key => $label): ?>
                <a class="tab <?= $tab === $key ? 'active' : '' ?>" href="<?= e($baseUrl . '&tab=' . $key) ?>"><?= e($label) ?></a>
            <?php endforeach; ?>
        </div>
    </section>

    <?php if ($tab === 'overview'): ?>
        <section class="card">
            <div class="detail-grid">
                <div><strong>TLD:</strong> .<?= e($domain['tld_name'] ?? '—') ?></div>
                <div><strong>Registrar:</strong> <?= e($domain['registrar'] ?? '—') ?></div>
                <div><strong>Expiration Date:</strong> <?= e($domain['expiration_date'] ?? '—') ?></div>
                <div><strong>Days Remaining:</strong> <?= $domain['days_remaining'] !== null ? (int) $domain['days_remaining'] : '—' ?></div>
                <div><strong>Overall Risk:</strong> <?= severity_badge($domain['overall_risk'] ?? 'informational') ?> (<?= e((string) ($domain['risk_score'] ?? '0')) ?>)</div>
                <div><strong>Last Checked:</strong> <?= e($domain['last_checked_at'] ?? 'Never') ?></div>
            </div>
        </section>
    <?php elseif ($tab === 'registration'): ?>
        <section class="card">
            <h3>RDAP Registration Metadata</h3>
            <div class="detail-grid" style="margin-bottom:1rem;">
                <div><strong>Registrar:</strong> <?= e($domain['registrar'] ?? '—') ?></div>
                <div><strong>Registered:</strong> <?= e($domain['registration_date'] ?? '—') ?></div>
                <div><strong>Expires:</strong> <?= e($domain['expiration_date'] ?? '—') ?></div>
                <div><strong>Last Updated:</strong> <?= e($domain['last_updated_date'] ?? '—') ?></div>
            </div>
            <h4>Nameservers</h4>
            <ul class="pill-list"><?php foreach ($nameservers as $ns): ?><li><code><?= e($ns) ?></code></li><?php endforeach; ?></ul>
            <h4 style="margin-top:1rem;">EPP / RDAP Statuses</h4>
            <ul class="pill-list"><?php foreach ($statuses as $st): ?><li><span class="badge badge-muted"><?= e($st) ?></span></li><?php endforeach; ?></ul>
            <h4 style="margin-top:1rem;">Discovery Sources</h4>
            <ul><?php foreach ($sources as $s): ?><li><?= e($s['name']) ?> (<?= e($s['source_type']) ?>)</li><?php endforeach; ?></ul>
        </section>
    <?php elseif ($tab === 'dns'): ?>
        <section class="card">
            <h3>Collected DNS Records</h3>
            <table>
                <thead><tr><th>Type</th><th>Value</th><th>TTL</th><th>Priority</th><th>Observed</th></tr></thead>
                <tbody>
                    <?php if (empty($dnsRecords)): ?><tr><td colspan="5" class="empty-cell">No DNS records stored.</td></tr>
                    <?php else: foreach ($dnsRecords as $r): ?>
                        <tr><td><code><?= e($r['record_type']) ?></code></td><td><code><?= e($r['record_value']) ?></code></td><td><?= e((string) $r['ttl']) ?></td><td><?= e((string) ($r['priority'] ?? '—')) ?></td><td><?= e($r['observed_at']) ?></td></tr>
                    <?php endforeach; endif; ?>
                </tbody>
            </table>
        </section>
    <?php elseif ($tab === 'dnssec'): ?>
        <section class="card">
            <h3>DNSSEC &amp; AXFR Assessment</h3>
            <?php if (!$dnssec): ?><p class="meta-line">No DNSSEC assessment stored yet.</p>
            <?php else: ?>
                <div class="detail-grid">
                    <div><strong>DNSSEC Enabled:</strong> <?= $dnssec['dnssec_enabled'] ? 'Yes' : 'No' ?></div>
                    <div><strong>Validation Status:</strong> <?= e($dnssec['validation_status']) ?></div>
                    <div><strong>AXFR Status:</strong> <?= e($dnssec['axfr_status']) ?></div>
                    <div><strong>Algorithms:</strong> <?= e($dnssec['algorithms'] ?? '—') ?></div>
                </div>
            <?php endif; ?>
        </section>
    <?php elseif ($tab === 'email'): ?>
        <section class="card">
            <h3>Email Authentication (SPF, DKIM, DMARC, MTA-STS, TLS-RPT)</h3>
            <?php if (!$emailSec): ?><p class="meta-line">No email security assessment stored yet.</p>
            <?php else: ?>
                <div class="detail-grid">
                    <div><strong>Posture Grade:</strong> <?= e($emailSec['posture_grade']) ?></div>
                    <div><strong>SPF Lookups:</strong> <?= (int) $emailSec['spf_lookup_count'] ?>/10 (<?= e($emailSec['spf_all_mechanism'] ?? 'none') ?>)</div>
                    <div><strong>DMARC Policy:</strong> <?= e($emailSec['dmarc_policy'] ?? 'missing') ?></div>
                    <div><strong>MTA-STS / TLS-RPT:</strong> <?= $emailSec['mta_sts_present'] ? 'MTA-STS' : 'No MTA-STS' ?> / <?= $emailSec['tls_rpt_present'] ? 'TLS-RPT' : 'No TLS-RPT' ?></div>
                </div>
            <?php endif; ?>
        </section>
    <?php elseif ($tab === 'tls'): ?>
        <section class="card">
            <h3>TLS Certificates</h3>
            <table>
                <thead><tr><th>Common Name</th><th>Issuer</th><th>Key</th><th>Expires</th><th>Status</th><th>Chain</th></tr></thead>
                <tbody>
                    <?php if (empty($tlsCerts)): ?><tr><td colspan="6" class="empty-cell">No TLS certificates recorded.</td></tr>
                    <?php else: foreach ($tlsCerts as $c): ?>
                        <tr><td><?= e($c['common_name'] ?? '—') ?></td><td><?= e($c['issuer'] ?? '—') ?></td><td><?= e(($c['key_algorithm'] ?? '') . ' ' . ($c['key_size'] ?? '')) ?></td><td><?= e($c['not_after'] ?? '—') ?></td><td><?= expiry_badge($c['expiry_status']) ?></td><td><?= $c['chain_valid'] ? 'Valid' : 'Invalid' ?></td></tr>
                    <?php endforeach; endif; ?>
                </tbody>
            </table>
        </section>
    <?php elseif ($tab === 'findings'): ?>
        <section class="card">
            <h3>Security Findings</h3>
            <table>
                <thead><tr><th>Severity</th><th>Score</th><th>Title</th><th>Verification</th><th>Remediation</th></tr></thead>
                <tbody>
                    <?php if (empty($findings)): ?><tr><td colspan="5" class="empty-cell">No security findings for this domain.</td></tr>
                    <?php else: foreach ($findings as $f): ?>
                        <tr><td><?= severity_badge($f['severity']) ?></td><td><?= e((string) $f['risk_score']) ?></td><td><?= e($f['title']) ?></td><td><?= e($f['verification_status']) ?></td><td><?= e($f['remediation'] ?? '') ?></td></tr>
                    <?php endforeach; endif; ?>
                </tbody>
            </table>
        </section>
    <?php elseif ($tab === 'changes'): ?>
        <section class="card">
            <h3>Configuration Change Timeline</h3>
            <table>
                <thead><tr><th>Category</th><th>Previous</th><th>New</th><th>Suspicious</th><th>First Observed</th></tr></thead>
                <tbody>
                    <?php if (empty($changes)): ?><tr><td colspan="5" class="empty-cell">No configuration changes detected yet.</td></tr>
                    <?php else: foreach ($changes as $ch): ?>
                        <tr><td><code><?= e($ch['change_category']) ?></code></td><td><?= e($ch['previous_value'] ?? '—') ?></td><td><?= e($ch['new_value'] ?? '—') ?></td><td><?= $ch['is_suspicious'] ? '<span class="badge badge-danger">Yes</span>' : 'No' ?></td><td><?= e($ch['first_observed_at']) ?></td></tr>
                    <?php endforeach; endif; ?>
                </tbody>
            </table>
        </section>
    <?php elseif ($tab === 'scans'): ?>
        <section class="card">
            <h3>RDAP Lookup History</h3>
            <table>
                <thead><tr><th>Checked At</th><th>Server</th><th>HTTP</th><th>Success</th><th>Error</th></tr></thead>
                <tbody>
                    <?php if (empty($rdapHistory)): ?><tr><td colspan="5" class="empty-cell">No RDAP lookups recorded.</td></tr>
                    <?php else: foreach ($rdapHistory as $r): ?>
                        <tr><td><?= e($r['checked_at']) ?></td><td><code><?= e($r['rdap_server'] ?? '—') ?></code></td><td><?= e((string) ($r['http_status'] ?? '—')) ?></td><td><?= $r['lookup_success'] ? 'Yes' : 'No' ?></td><td><?= e($r['error_message'] ?? '—') ?></td></tr>
                    <?php endforeach; endif; ?>
                </tbody>
            </table>
        </section>
    <?php endif; ?>
<?php endif; ?>
