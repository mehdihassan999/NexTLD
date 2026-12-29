<?php
$savedMessage = '';
$errorMessage = '';
$defaults = [
    'scan_interval_seconds'  => '3600',
    'recheck_interval_hours' => '24',
    'rdap_rate_limit_delay'  => '1.5',
    'batch_check_limit'      => '50',
    'discovery_tlds'         => 'com,org,net,info,biz,io,dev,app,pk',
];

if ($pdo !== null && $_SERVER['REQUEST_METHOD'] === 'POST') {
    $scanInterval = max(60, (int) ($_POST['scan_interval_seconds'] ?? $defaults['scan_interval_seconds']));
    $recheckHours = max(1, (int) ($_POST['recheck_interval_hours'] ?? $defaults['recheck_interval_hours']));
    $rateDelayRaw = trim((string) ($_POST['rdap_rate_limit_delay'] ?? $defaults['rdap_rate_limit_delay']));
    $rateDelay = is_numeric($rateDelayRaw) ? max(0.0, (float) $rateDelayRaw) : (float) $defaults['rdap_rate_limit_delay'];
    $batchLimit = max(1, min(1000, (int) ($_POST['batch_check_limit'] ?? $defaults['batch_check_limit'])));

    $rawTlds = explode(',', (string) ($_POST['discovery_tlds'] ?? $defaults['discovery_tlds']));
    $cleanTlds = [];
    foreach ($rawTlds as $t) {
        $norm = ltrim(strtolower(trim($t)), '.');
        if ($norm !== '' && preg_match('/^[a-z0-9-]{2,63}$/', $norm)) {
            $cleanTlds[$norm] = $norm;
        }
    }

    if (empty($cleanTlds)) {
        $errorMessage = 'Please provide at least one valid TLD (letters, digits, or hyphens).';
    } else {
        $validated = [
            'scan_interval_seconds'  => (string) $scanInterval,
            'recheck_interval_hours' => (string) $recheckHours,
            'rdap_rate_limit_delay'  => (string) $rateDelay,
            'batch_check_limit'      => (string) $batchLimit,
            'discovery_tlds'         => implode(',', array_values($cleanTlds)),
        ];

        $stmt = $pdo->prepare(
            "INSERT INTO system_settings (setting_key, setting_value)
             VALUES (?, ?)
             ON DUPLICATE KEY UPDATE setting_value = VALUES(setting_value)"
        );
        foreach ($validated as $key => $val) {
            $stmt->execute([$key, $val]);
        }
        $savedMessage = 'Settings validated and saved to database.';
    }
}

$current = $defaults;
if ($pdo !== null) {
    $rows = $pdo->query("SELECT setting_key, setting_value FROM system_settings")->fetchAll();
    foreach ($rows as $r) {
        $current[$r['setting_key']] = $r['setting_value'];
    }
}
?>

<?php if ($errorMessage !== ''): ?>
    <div class="alert alert-warning"><?= e($errorMessage) ?></div>
<?php endif; ?>

<?php if ($savedMessage !== ''): ?>
    <div class="alert alert-success"><?= e($savedMessage) ?></div>
<?php endif; ?>

<section class="card">
    <div class="card-header">
        <h2>Scanner &amp; Monitoring Settings</h2>
    </div>
    <form method="post" action="index.php?page=settings" class="settings-form">
        <div class="form-group">
            <label for="scan_interval_seconds">Scan Interval (seconds)</label>
            <input id="scan_interval_seconds" name="scan_interval_seconds" type="number" min="60" value="<?= e($current['scan_interval_seconds']) ?>">
        </div>
        <div class="form-group">
            <label for="recheck_interval_hours">Domain Recheck Interval (hours)</label>
            <input id="recheck_interval_hours" name="recheck_interval_hours" type="number" min="1" value="<?= e($current['recheck_interval_hours']) ?>">
        </div>
        <div class="form-group">
            <label for="rdap_rate_limit_delay">RDAP Rate-Limit Delay (seconds)</label>
            <input id="rdap_rate_limit_delay" name="rdap_rate_limit_delay" type="text" value="<?= e($current['rdap_rate_limit_delay']) ?>">
        </div>
        <div class="form-group">
            <label for="batch_check_limit">Batch Check Limit</label>
            <input id="batch_check_limit" name="batch_check_limit" type="number" min="1" value="<?= e($current['batch_check_limit']) ?>">
        </div>
        <div class="form-group">
            <label for="discovery_tlds">Default Discovery TLDs (comma-separated)</label>
            <input id="discovery_tlds" name="discovery_tlds" type="text" value="<?= e($current['discovery_tlds']) ?>">
        </div>
        <button type="submit" class="btn btn-primary">Save Settings</button>
    </form>
</section>
