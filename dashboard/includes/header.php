<?php
/** @var string $pageTitle */
/** @var string $currentPage */
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title><?= e($pageTitle ?? 'NexTLD — Global Domain Intelligence Platform') ?></title>
    <link rel="stylesheet" href="public/css/style.css">
    <script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.3/dist/chart.umd.min.js"></script>
</head>
<body>
<div class="app-shell">
    <?php require __DIR__ . '/sidebar.php'; ?>
    <div class="main-wrapper">
        <header class="topbar">
            <div class="topbar-left">
                <button id="sidebarToggle" class="icon-btn" type="button" aria-label="Toggle Menu">&#9776;</button>
                <h1 class="page-heading"><?= e($pageTitle ?? 'Overview') ?></h1>
            </div>
            <div style="display:flex;align-items:center;gap:0.65rem;">
                <form class="topbar-search" action="index.php" method="get">
                    <input type="hidden" name="page" value="domains">
                    <input type="search" name="q" placeholder="Search domain (e.g. example.com)..." value="<?= e($_GET['q'] ?? '') ?>">
                    <button type="submit" class="btn btn-primary btn-sm">Search</button>
                </form>
                <button id="themeToggle" class="btn btn-sm" type="button" title="Toggle Dark/Light Theme">Theme</button>
                <?php if (current_user() !== null): ?>
                    <a href="index.php?page=logout" class="btn btn-sm">Logout (<?= e(current_user()['username']) ?>)</a>
                <?php endif; ?>
            </div>
        </header>
        <main class="content">
            <?php if ($pdo === null): ?>
                <div class="alert alert-warning">
                    <strong>Database Not Connected:</strong> Unable to connect to MySQL. Check <code>.env</code> credentials and run
                    <code>.\venv\Scripts\python.exe main.py --init-db</code>.
                </div>
            <?php endif; ?>
