<?php

/*
 * MailWatch for MailScanner / EFA-NG
 * CSRF-protected AJAX endpoint to manage personal Favorite Tools ("My Tools" menu)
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

$raw = (string)file_get_contents('php://input', false, null, 0, 4096);
$data = json_decode($raw, true);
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

$username = (string)($_SESSION['myusername'] ?? '');
$userType = (string)($_SESSION['user_type'] ?? 'U');
if ($username === '') {
    http_response_code(401);
    echo json_encode(['ok' => false, 'error' => 'Authentication required']);
    dbclose();
    exit;
}

$action = strtolower(trim((string)($data['action'] ?? 'toggle')));
if ($action === 'clear') {
    mw_save_user_favorite_tool_ids($username, []);
    echo json_encode(['ok' => true, 'ids' => [], 'items' => [], 'count' => 0]);
    dbclose();
    exit;
}

$toolId = strtolower(trim((string)($data['tool_id'] ?? '')));
$res = mw_toggle_user_favorite_tool($username, $toolId, $userType);
if (!$res['ok']) {
    http_response_code(400);
}
echo json_encode($res, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
dbclose();
