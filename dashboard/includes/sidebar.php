<?php
$navItems = [
    ['page' => 'dashboard', 'label' => 'Overview',          'icon' => '&#9635;'],
    ['page' => 'domains',   'label' => 'All Domains',       'icon' => '&#127760;'],
    ['page' => 'expiring',  'label' => 'Expiring (30d)',    'icon' => '&#9200;', 'extra' => '&window=30d', 'match' => '30d'],
    ['page' => 'expiring',  'label' => 'Expiring (7d)',     'icon' => '&#9888;', 'extra' => '&window=7d',  'match' => '7d'],
    ['page' => 'expiring',  'label' => 'Expiring (24h)',    'icon' => '&#9889;', 'extra' => '&window=24h', 'match' => '24h'],
    ['page' => 'expiring',  'label' => 'Expired Domains',   'icon' => '&#10060;','extra' => '&window=expired', 'match' => 'expired'],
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
