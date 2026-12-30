<?php
/**
 * NexTLD Dashboard Database & Security Helpers
 */

declare(strict_types=1);

function load_env_file(string $path): array
{
    $vars = [];
    if (!is_file($path)) {
        return $vars;
    }

    $lines = file($path, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
    if ($lines === false) {
        return $vars;
    }

    foreach ($lines as $line) {
        $trimmed = trim($line);
        if ($trimmed === '' || str_starts_with($trimmed, '#')) {
            continue;
        }
        $parts = explode('=', $trimmed, 2);
        if (count($parts) === 2) {
            $key = trim($parts[0]);
            $val = trim($parts[1]);
            $vars[$key] = trim($val, "\"'");
        }
    }
    return $vars;
}

function get_db(): ?PDO
{
    static $pdo = null;
    static $attempted = false;

    if ($attempted) {
        return $pdo;
    }
    $attempted = true;

    $env = load_env_file(dirname(__DIR__, 2) . DIRECTORY_SEPARATOR . '.env');
    $host = $env['DB_HOST'] ?? getenv('DB_HOST') ?: '127.0.0.1';
    $port = $env['DB_PORT'] ?? getenv('DB_PORT') ?: '3306';
    $name = $env['DB_NAME'] ?? getenv('DB_NAME') ?: 'nextld';
    $user = $env['DB_USER'] ?? getenv('DB_USER') ?: 'root';
    $pass = $env['DB_PASSWORD'] ?? (getenv('DB_PASSWORD') !== false ? getenv('DB_PASSWORD') : '');

    $dsn = "mysql:host={$host};port={$port};dbname={$name};charset=utf8mb4";

    try {
        $pdo = new PDO($dsn, $user, $pass, [
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
            PDO::ATTR_EMULATE_PREPARES => false,
        ]);
    } catch (PDOException $ex) {
        $pdo = null;
    }

    return $pdo;
}

function e(?string $value): string
{
    return htmlspecialchars((string) ($value ?? ''), ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function expiry_badge(string $status): string
{
    $map = [
        'expired'      => ['Expired', 'badge-danger'],
        'critical'     => ['Critical (0-7d)', 'badge-danger'],
        'high'         => ['High (8-15d)', 'badge-warning'],
        'upcoming'     => ['Upcoming (16-30d)', 'badge-info'],
        'healthy'      => ['Healthy (>30d)', 'badge-success'],
        'unknown'      => ['Unknown', 'badge-muted'],
    ];
    [$label, $cls] = $map[$status] ?? [ucfirst($status), 'badge-muted'];
    return '<span class="badge ' . $cls . '">' . e($label) . '</span>';
}

function severity_badge(string $severity): string
{
    $sev = strtolower($severity);
    $cls = match ($sev) {
        'critical', 'high' => 'badge-danger',
        'medium'           => 'badge-warning',
        'low'              => 'badge-info',
        default            => 'badge-muted',
    };
    return '<span class="badge ' . $cls . '">' . e(ucfirst($sev)) . '</span>';
}

function rdap_badge(string $status): string
{
    if ($status === 'success') {
        return '<span class="badge badge-success">Success</span>';
    }
    if ($status === 'pending') {
        return '<span class="badge badge-muted">Pending</span>';
    }
    return '<span class="badge badge-danger">' . e($status) . '</span>';
}
