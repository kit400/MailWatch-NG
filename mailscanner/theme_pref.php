<?php

/*
 * MailWatch for MailScanner / EFA-NG
 * Lightweight AJAX endpoint to persist user theme preference (auto / light / dark)
 */

require_once __DIR__ . '/functions.php';
require __DIR__ . '/login.function.php';

header('Content-Type: application/json; charset=UTF-8');
header('Cache-Control: no-store, no-cache, must-revalidate');

if ('POST' !== strtoupper($_SERVER['REQUEST_METHOD'] ?? 'GET')) {
    http_response_code(405);
    echo json_encode(['ok' => false, 'error' => 'Method not allowed']);
    dbclose();
    exit;
}

$raw = file_get_contents('php://input');
$data = json_decode((string)$raw, true);
if (!is_array($data)) {
    $data = $_POST;
}

$token = (string)($data['token'] ?? '');
if ($token === '' || !isset($_SESSION['token']) || !hash_equals((string)$_SESSION['token'], $token)) {
    http_response_code(403);
    echo json_encode(['ok' => false, 'error' => 'Invalid security token']);
    dbclose();
    exit;
}

$mode = strtolower(trim((string)($data['theme'] ?? 'auto')));
if ($mode === 'default' || $mode === 'system') {
    $mode = 'auto';
}
$username = (string)($_SESSION['myusername'] ?? '');
$isCustom = false;
if (strpos($mode, 'custom:') === 0) {
    $slug = substr($mode, 7);
    if (!preg_match('/^[a-z0-9\-]{2,64}$/', $slug) || $username === '' || mw_get_user_custom_theme($username, $slug) === null) {
        http_response_code(400);
        echo json_encode(['ok' => false, 'error' => 'Custom theme not found for this user']);
        dbclose();
        exit;
    }
    $isCustom = true;
} elseif (!in_array($mode, ['auto', 'light', 'dark'], true)) {
    http_response_code(400);
    echo json_encode(['ok' => false, 'error' => 'Invalid theme value']);
    dbclose();
    exit;
}

if ($username !== '') {
    mw_ensure_user_custom_themes_table();
    $prefs = get_user_preferences($username);
    $prefs['theme'] = $mode;
    save_user_preferences($username, $prefs);
}

$cookieParams = session_get_cookie_params();
$isHttps = (isset($_SERVER['HTTPS']) && 'on' === $_SERVER['HTTPS'])
    || (isset($_SERVER['HTTP_X_FORWARDED_PROTO']) && 'https' === $_SERVER['HTTP_X_FORWARDED_PROTO']);
setcookie('MW_THEME', $mode, [
    'expires' => time() + 31536000,
    'path' => $cookieParams['path'] ?: '/',
    'domain' => $cookieParams['domain'] ?: '',
    'secure' => $isHttps,
    'httponly' => false,
    'samesite' => 'Lax',
]);
$_COOKIE['MW_THEME'] = $mode;

echo json_encode(['ok' => true, 'theme' => $mode, 'reload' => $isCustom]);
dbclose();
