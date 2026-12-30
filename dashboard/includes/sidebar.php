<?php
$navItems = [
    ['page' => 'dashboard', 'label' => 'Overview',          'icon' => '&#9635;'],
    ['page' => 'domains',   'label' => 'Domain Inventory',  'icon' => '&#127760;'],
    ['page' => 'expiring',  'label' => 'Expiring (30d)',    'icon' => '&#9200;', 'extra' => '&window=30d', 'match' => '30d'],
    ['page' => 'expiring',  'label' => 'High Risk (8-15d)', 'icon' => '&#9888;', 'extra' => '&window=15d', 'match' => '15d'],
    ['page' => 'expiring',  'label' => 'Critical (0-7d)',   'icon' => '&#128293;', 'extra' => '&window=7d', 'match' => '7d'],
    ['page' => 'expiring',  'label' => 'Expired Domains',   'icon' => '&#10060;', 'extra' => '&window=expired', 'match' => 'expired'],
    ['page' => 'findings',  'label' => 'Security Findings', 'icon' => '&#128737;'],
    ['page' => 'alerts',    'label' => 'Alerts',            'icon' => '&#128276;'],
    ['page' => 'tlds',      'label' => 'TLD Statistics',    'icon' => '&#128202;'],
    ['page' => 'sources',   'label' => 'Discovery Sources', 'icon' => '&#128269;'],
    ['page' => 'scans',     'label' => 'Scan History',      'icon' => '&#128196;'],
    ['page' => 'settings',  'label' => 'System Settings',   'icon' => '&#9881;'],
];
$activeWindow = $_GET['window'] ?? '30d';
?>
<aside class="sidebar" id="sidebar">
    <div class="brand">
        <div class="brand-logo">NT</div>
        <div>
            <div class="brand-name">NexTLD</div>
            <div class="brand-tag">Discover. Analyze. Monitor.</div>
        </div>
    </div>
    <nav class="nav-menu">
        <?php foreach ($navItems as $item):
            $isActive = ($currentPage === $item['page']);
            if ($isActive && isset($item['match'])) {
                $isActive = ($activeWindow === $item['match']);
            }
            $href = 'index.php?page=' . urlencode($item['page']) . ($item['extra'] ?? '');
        ?>
            <a href="<?= e($href) ?>" class="nav-link <?= $isActive ? 'active' : '' ?>">
                <span class="nav-icon"><?= $item['icon'] ?></span>
                <span><?= e($item['label']) ?></span>
            </a>
        <?php endforeach; ?>
    </nav>
</aside>
