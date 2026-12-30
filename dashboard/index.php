<?php
/**
 * NexTLD Dashboard Front Controller
 */

declare(strict_types=1);

require_once __DIR__ . '/includes/db.php';
require_once __DIR__ . '/includes/auth.php';

start_secure_session();
$pdo = get_db();

$allowedPages = [
    'dashboard'      => 'Overview',
    'domains'        => 'All Discovered Domains',
    'expiring'       => 'Expiration Monitoring',
    'domain_details' => 'Domain Details',
    'findings'       => 'Security Findings',
    'alerts'         => 'Security Alerts',
    'tlds'           => 'TLD Statistics',
    'sources'        => 'Discovery Sources',
    'scans'          => 'Scan History & Logs',
    'settings'       => 'System Settings',
    'login'          => 'Sign In',
];

$currentPage = $_GET['page'] ?? 'dashboard';
if ($currentPage === 'logout') {
    $_SESSION = [];
    session_destroy();
    header('Location: index.php?page=login');
    exit;
}

if (!array_key_exists($currentPage, $allowedPages)) {
    $currentPage = 'dashboard';
}

if ($currentPage !== 'login' && has_users_configured($pdo) && current_user() === null) {
    $currentPage = 'login';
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
