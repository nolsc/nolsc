<?php
// SPDX-License-Identifier: GPL-3.0-or-later
$uri = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH);
$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';

$counterFile = sys_get_temp_dir() . '/nolsc_php_counter.txt';
if ($uri === '/_reset') {
    @unlink($counterFile);
    header('Content-Type: application/json');
    header('X-LiteSpeed-Cache-Control: no-cache');
    echo json_encode(['ok' => true]);
    exit;
}

if ($method === 'POST' && $uri === '/purge') {
    $tag = $_GET['tag'] ?? 'php-home';
    header('Content-Type: application/json');
    header('X-LiteSpeed-Purge: public,tag=' . $tag);
    echo json_encode(['purged_tag' => $tag]);
    exit;
}

if ($uri === '/echo-ip') {
    header('Content-Type: application/json');
    header('Cache-Control: no-store');
    echo json_encode([
        'x_real_ip' => $_SERVER['HTTP_X_REAL_IP'] ?? null,
        'x_forwarded_for' => $_SERVER['HTTP_X_FORWARDED_FOR'] ?? null,
        'x_forwarded_proto' => $_SERVER['HTTP_X_FORWARDED_PROTO'] ?? null,
        'request_scheme' => $_SERVER['REQUEST_SCHEME'] ?? null,
        'https' => $_SERVER['HTTPS'] ?? null,
        'remote_addr' => $_SERVER['REMOTE_ADDR'] ?? null,
    ]);
    exit;
}

$count = 1;
if (file_exists($counterFile)) {
    $count = ((int) file_get_contents($counterFile)) + 1;
}
file_put_contents($counterFile, (string) $count, LOCK_EX);

if ($uri === '/esi-page') {
    header('Content-Type: text/html; charset=utf-8');
    header('X-LiteSpeed-Cache-Control: public,max-age=600,esi=on');
    header('X-LiteSpeed-Tag: php-esi');
    echo "<div id='php-outer'>PHP Outer #{$count} adv=" . ($_SERVER['LSCACHE_ADV_CACHE'] ?? '0') . "</div>";
    echo "<div id='php-hole'><esi:include src='/esi-frag' /></div>";
    echo str_repeat('P', 300);
    exit;
}

if ($uri === '/esi-page-nocache') {
    header('Content-Type: text/html; charset=utf-8');
    header('X-LiteSpeed-Cache-Control: no-cache,esi=on');
    header('X-LiteSpeed-Tag: php-esi-nocache');
    echo "<div id='php-outer-nc'>PHP OuterNC #{$count}</div>";
    echo "<div id='php-hole-nc'><esi:include src='/esi-frag' /></div>";
    echo str_repeat('N', 300);
    exit;
}

if ($uri === '/esi-frag') {
    header('Content-Type: text/html; charset=utf-8');
    header('X-LiteSpeed-Cache-Control: no-cache');
    echo "PHP_DYNAMIC_HOLE#{$count}";
    exit;
}

header('Content-Type: application/json');
header('X-LiteSpeed-Cache-Control: public,max-age=60');
header('X-LiteSpeed-Tag: php-home,php-page');

echo json_encode([
    'uri' => $uri,
    'render_count' => $count,
    'lscache_adv_cache' => $_SERVER['LSCACHE_ADV_CACHE'] ?? null,
    'http_x_lscache' => $_SERVER['HTTP_X_LSCACHE'] ?? null,
    'pad' => str_repeat('F', 300),
]);
