<?php
/**
 * NexTLD Dashboard Front Controller
 */

declare(strict_types=1);

require_once __DIR__ . '/includes/db.php';

$pdo = get_db();

$allowedPages = [
    'dashboard'      => 'Overview',
    'domains'        => 'All Discovered Domains',
    'expiring'       => 'Expiration Monitoring',
    'domain_details' => 'Domain Details',
    'tlds'           => 'TLD Statistics',
    'sources'        => 'Discovery Sources',
    'scans'          => 'Scan History & Logs',
    'settings'       => 'System Settings',
];

$currentPage = $_GET['page'] ?? 'dashboard';
if (!array_key_exists($currentPage, $allowedPages)) {
    $currentPage = 'dashboard';
}

$pageTitle = $allowedPages[$currentPage];
$pageFile = __DIR__ . '/pages/' . $currentPage . '.php';

require __DIR__ . '/includes/header.php';
if (is_file($pageFile)) {
    require $pageFile;
} else {
    echo '<div class="card"><p>Page not found.</p></div>';
}
require __DIR__ . '/includes/footer.php';
