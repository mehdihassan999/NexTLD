<?php
$q = trim($_GET['q'] ?? '');
$tldFilter = trim($_GET['tld'] ?? '');
$statusFilter = trim($_GET['status'] ?? '');
$pageNum = max(1, (int) ($_GET['p'] ?? 1));
$perPage = 25;
$offset = ($pageNum - 1) * $perPage;

$domains = [];
$totalCount = 0;
$tldOptions = [];

if ($pdo !== null) {
    $tldOptions = $pdo->query("SELECT tld_name FROM tlds ORDER BY tld_name ASC")->fetchAll(PDO::FETCH_COLUMN);

    $where = [];
    $params = [];

    if ($q !== '') {
        $where[] = "(d.domain_name LIKE ? OR d.registrar LIKE ?)";
        $like = '%' . $q . '%';
        $params[] = $like;
        $params[] = $like;
    }
    if ($tldFilter !== '') {
        $where[] = "t.tld_name = ?";
        $params[] = $tldFilter;
    }
    if ($statusFilter !== '') {
        $where[] = "d.expiry_status = ?";
        $params[] = $statusFilter;
    }

    $whereSql = $where ? ('WHERE ' . implode(' AND ', $where)) : '';

    $countStmt = $pdo->prepare(
        "SELECT COUNT(*) FROM domains d LEFT JOIN tlds t ON d.tld_id = t.id {$whereSql}"
    );
    $countStmt->execute($params);
    $totalCount = (int) $countStmt->fetchColumn();

    $listStmt = $pdo->prepare(
        "SELECT d.id, d.domain_name, t.tld_name, d.registrar, d.expiration_date, d.days_remaining, d.expiry_status, d.rdap_status, d.last_checked_at
         FROM domains d
         LEFT JOIN tlds t ON d.tld_id = t.id
         {$whereSql}
         ORDER BY d.updated_at DESC
         LIMIT {$perPage} OFFSET {$offset}"
    );
    $listStmt->execute($params);
    $domains = $listStmt->fetchAll();
}

$totalPages = max(1, (int) ceil($totalCount / $perPage));
?>

<section class="card">
    <form class="filter-bar" method="get" action="index.php">
        <input type="hidden" name="page" value="domains">
        <input type="search" name="q" placeholder="Search domain or registrar..." value="<?= e($q) ?>">
        <select name="tld">
            <option value="">All TLDs</option>
            <?php foreach ($tldOptions as $tld): ?>
                <option value="<?= e($tld) ?>" <?= $tldFilter === $tld ? 'selected' : '' ?>>.<?= e($tld) ?></option>
            <?php endforeach; ?>
        </select>
        <select name="status">
            <option value="">All Expiry Statuses</option>
            <?php foreach (['expiring_24h', 'expiring_7d', 'expiring_30d', 'expired', 'active', 'unknown'] as $st): ?>
                <option value="<?= e($st) ?>" <?= $statusFilter === $st ? 'selected' : '' ?>><?= e($st) ?></option>
            <?php endforeach; ?>
        </select>
        <button type="submit" class="btn btn-primary">Filter</button>
        <a href="index.php?page=domains" class="btn">Reset</a>
    </form>

    <p class="meta-line">Showing <?= count($domains) ?> of <?= number_format($totalCount) ?> discovered domains.</p>

    <div class="table-wrap">
        <table>
            <thead>
                <tr>
                    <th>Domain</th>
                    <th>TLD</th>
                    <th>Registrar</th>
                    <th>Expiration (UTC)</th>
                    <th>Days Left</th>
                    <th>Expiry Status</th>
                    <th>RDAP</th>
                    <th>Last Checked</th>
                </tr>
            </thead>
            <tbody>
                <?php if (empty($domains)): ?>
                    <tr><td colspan="8" class="empty-cell">No matching domains found.</td></tr>
                <?php else: ?>
                    <?php foreach ($domains as $row): ?>
                        <tr>
                            <td><a href="index.php?page=domain_details&id=<?= (int) $row['id'] ?>"><?= e($row['domain_name']) ?></a></td>
                            <td>.<?= e($row['tld_name'] ?? '—') ?></td>
                            <td><?= e($row['registrar'] ?? '—') ?></td>
                            <td><?= e($row['expiration_date'] ?? '—') ?></td>
                            <td><?= $row['days_remaining'] !== null ? (int) $row['days_remaining'] : '—' ?></td>
                            <td><?= expiry_badge($row['expiry_status']) ?></td>
                            <td><?= rdap_badge($row['rdap_status']) ?></td>
                            <td><?= e($row['last_checked_at'] ?? 'Never') ?></td>
                        </tr>
                    <?php endforeach; ?>
                <?php endif; ?>
            </tbody>
        </table>
    </div>

    <?php if ($totalPages > 1): ?>
        <div class="pagination">
            <?php for ($i = 1; $i <= min($totalPages, 15); $i++): ?>
                <a class="page-link <?= $i === $pageNum ? 'active' : '' ?>"
                   href="index.php?page=domains&q=<?= urlencode($q) ?>&tld=<?= urlencode($tldFilter) ?>&status=<?= urlencode($statusFilter) ?>&p=<?= $i ?>">
                    <?= $i ?>
                </a>
            <?php endfor; ?>
        </div>
    <?php endif; ?>
</section>
