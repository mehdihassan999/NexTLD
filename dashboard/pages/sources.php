<?php
$sources = [];
if ($pdo !== null) {
    $sources = $pdo->query(
        "SELECT ds.id, ds.name, ds.source_type, ds.description, ds.is_active, ds.created_at,
                COUNT(dsrc.domain_id) AS domain_count
         FROM discovery_sources ds
         LEFT JOIN domain_sources dsrc ON dsrc.source_id = ds.id
         GROUP BY ds.id, ds.name, ds.source_type, ds.description, ds.is_active, ds.created_at
         ORDER BY domain_count DESC, ds.name ASC"
    )->fetchAll();
}
?>

<div class="alert alert-info">
    <strong>Coverage Transparency:</strong> NexTLD discovers domains from publicly accessible sources (such as Certificate Transparency logs and public datasets).
    It does not claim to discover every registered domain worldwide; each domain retains explicit source attribution.
</div>

<section class="card">
    <div class="card-header">
        <h2>Configured Discovery Sources</h2>
    </div>
    <div class="table-wrap">
        <table>
            <thead>
                <tr>
                    <th>Source Name</th>
                    <th>Type</th>
                    <th>Domains Attributed</th>
                    <th>Status</th>
                    <th>Created</th>
                </tr>
            </thead>
            <tbody>
                <?php if (empty($sources)): ?>
                    <tr><td colspan="5" class="empty-cell">No discovery sources recorded yet.</td></tr>
                <?php else: ?>
                    <?php foreach ($sources as $src): ?>
                        <tr>
                            <td><?= e($src['name']) ?></td>
                            <td><code><?= e($src['source_type']) ?></code></td>
                            <td><?= number_format((int) $src['domain_count']) ?></td>
                            <td>
                                <?= $src['is_active'] ? '<span class="badge badge-success">Active</span>' : '<span class="badge badge-muted">Inactive</span>' ?>
                            </td>
                            <td><?= e($src['created_at']) ?></td>
                        </tr>
                    <?php endforeach; ?>
                <?php endif; ?>
            </tbody>
        </table>
    </div>
</section>
