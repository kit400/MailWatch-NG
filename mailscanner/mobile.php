<?php

/*
 * MailWatch for MailScanner / EFA-NG
 * Copyright (C) 2026 EFA-NG Project (https://efa-ng.space.ua)
 *
 * Lightweight Mobile Frontend (PWA-ready) for Users, Domain Admins & Admins
 * - View last 10+ emails with instant search & quarantine filter
 * - 1-tap Release, Release & Learn Ham, Allow/Block Sender, Safe Preview
 * - Live Gateway Health & Alerts Monitor tab for Administrators
 */

require_once __DIR__ . '/functions.php';

// Serve PWA manifest without requiring authentication (Apache blocks direct *.json access)
if (isset($_GET['manifest']) && $_GET['manifest'] === '1') {
    header('Content-Type: application/manifest+json; charset=UTF-8');
    header('Cache-Control: public, max-age=86400');
    echo json_encode([
        'name' => 'EFA-NG MailWatch Mobile',
        'short_name' => 'EFA-NG Mail',
        'description' => 'Fast mobile quarantine triage, 1-tap email release, and gateway health monitor for EFA-NG.',
        'start_url' => 'mobile.php',
        'scope' => './',
        'display' => 'standalone',
        'background_color' => '#0f172a',
        'theme_color' => '#1e40af',
        'icons' => [
            ['src' => 'images/favicon.png', 'sizes' => '192x192', 'type' => 'image/png'],
        ],
    ], JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT);
    exit;
}

require __DIR__ . '/login.function.php';

$userType = (string)($_SESSION['user_type'] ?? 'U');
$isAdmin = ($userType === 'A');
$isDomainAdmin = ($userType === 'D');
$username = (string)($_SESSION['myusername'] ?? 'User');
$fullname = (string)($_SESSION['fullname'] ?? $username);
$globalFilter = !empty($_SESSION['global_filter']) ? (string)$_SESSION['global_filter'] : '(1=0)';
$listsEnabled = defined('LISTS') && LISTS === true;
$useSA = (true === get_conf_truefalse('UseSpamAssassin'));

// -----------------------------------------------------------------------------
// Helper Functions
// -----------------------------------------------------------------------------

function mob_json(array $data, int $code = 200): void
{
    http_response_code($code);
    header('Content-Type: application/json; charset=UTF-8');
    header('Cache-Control: no-store, no-cache, must-revalidate');
    echo json_encode($data, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    dbclose();
    exit;
}

function mob_safe_msgid(string $raw): string
{
    $id = trim($raw);
    if ($id === '' || !preg_match('/^[A-Za-z0-9._\-]{4,64}$/', $id)) {
        return '';
    }
    return $id;
}

function mob_fetch_message_row(string $msgid, string $globalFilter): ?array
{
    $safeId = safe_value($msgid);
    $sql = "
        SELECT
            id, hostname, date, time, timestamp, clientip,
            from_address, from_domain, to_address, to_domain,
            subject, size, sascore, isspam, ishighspam,
            virusinfected, nameinfected, otherinfected,
            quarantined, released, salearn, isfp,
            spamreport, headers
        FROM maillog
        WHERE id = '{$safeId}' AND ({$globalFilter})
        LIMIT 1
    ";
    $res = dbquery($sql);
    if (!$res || $res->num_rows < 1) {
        return null;
    }
    $row = $res->fetch_assoc();
    return is_array($row) ? $row : null;
}

function mob_parse_sa_rules(string $spamreport): array
{
    if ($spamreport === '') {
        return [];
    }
    $rules = [];
    if (preg_match_all('/\b([A-Z][A-Z0-9_]{2,45})\s+(-?\d+(?:\.\d+)?)/', $spamreport, $m, PREG_SET_ORDER)) {
        foreach ($m as $hit) {
            $rules[] = ['name' => $hit[1], 'score' => (float)$hit[2]];
        }
    }
    usort($rules, static function ($a, $b) {
        return abs($b['score']) <=> abs($a['score']);
    });
    return array_slice($rules, 0, 12);
}

function mob_extract_safe_preview(array $list): string
{
    if (empty($list)) {
        return '';
    }
    $targetPath = '';
    foreach ($list as $item) {
        if (!empty($item['path']) && is_readable($item['path']) && preg_match('/message\/rfc822/i', (string)($item['type'] ?? ''))) {
            $targetPath = (string)$item['path'];
            break;
        }
    }
    if ($targetPath === '' && !empty($list[0]['path']) && is_readable($list[0]['path'])) {
        $targetPath = (string)$list[0]['path'];
    }
    if ($targetPath === '') {
        return '';
    }
    $raw = @file_get_contents($targetPath, false, null, 0, 65536);
    if ($raw === false || $raw === '') {
        return '';
    }
    // Split headers & body
    $parts = preg_split("/\r?\n\r?\n/", $raw, 2);
    $body = isset($parts[1]) ? (string)$parts[1] : '';
    if ($body === '') {
        return '';
    }
    // Attempt simple plain-text part extraction for multipart messages
    if (preg_match('/Content-Type:\s*text\/plain[^\r\n]*\r?\n(?:[^\r\n]+\r?\n)*\r?\n(.*?)(?:\r?\n--|\z)/is', $body, $pm)) {
        $candidate = $pm[1];
        if (preg_match('/Content-Transfer-Encoding:\s*base64/i', $pm[0])) {
            $dec = base64_decode(preg_replace('/\s+/', '', $candidate), true);
            if ($dec !== false) {
                $candidate = $dec;
            }
        } elseif (preg_match('/Content-Transfer-Encoding:\s*quoted-printable/i', $pm[0])) {
            $candidate = quoted_printable_decode($candidate);
        }
        $body = $candidate;
    } else {
        // Strip MIME boundaries & tags safely
        $body = preg_replace('/^--[A-Za-z0-9\'()+_,\-.\/:=? ]+--?\s*$/m', '', $body);
        $body = strip_tags($body);
    }
    $body = preg_replace('/[\x00-\x08\x0B\x0C\x0E-\x1F]/', '', $body);
    $body = preg_replace("/[ \t]+/", ' ', $body);
    $body = preg_replace("/\r?\n{3,}/", "\n\n", trim($body));
    if (function_exists('mb_substr')) {
        $body = mb_substr($body, 0, 1200, 'UTF-8');
    } else {
        $body = substr($body, 0, 1200);
    }
    return $body;
}

function mob_can_user_release_row(array $row, string $userType): bool
{
    if ((int)($row['quarantined'] ?? 0) !== 1) {
        return false;
    }
    $isDangerous = ((int)($row['virusinfected'] ?? 0) > 0)
        || ((int)($row['nameinfected'] ?? 0) > 0)
        || ((int)($row['otherinfected'] ?? 0) > 0);
    if ($isDangerous && $userType !== 'A') {
        return false;
    }
    return true;
}

function mob_read_json_file(string $path): array
{
    if (!is_readable($path)) {
        return [];
    }
    $raw = @file_get_contents($path);
    if ($raw === false) {
        return [];
    }
    $d = json_decode($raw, true);
    return is_array($d) ? $d : [];
}

function mob_format_row_card(array $r, string $userType): array
{
    $isVirus = ((int)$r['virusinfected'] > 0) || ((int)$r['nameinfected'] > 0) || ((int)$r['otherinfected'] > 0);
    $isHighSpam = ((int)$r['ishighspam'] > 0);
    $isSpam = ((int)$r['isspam'] > 0);
    $isBlacklisted = ((int)($r['spamblacklisted'] ?? 0) > 0);
    $isQuar = ((int)$r['quarantined'] === 1);
    $isReleased = ((int)$r['released'] === 1);

    if ($isVirus) {
        $status = 'virus';
        $statusLabel = 'VIRUS';
    } elseif ($isReleased) {
        $status = 'released';
        $statusLabel = 'RELEASED';
    } elseif ($isHighSpam) {
        $status = 'highspam';
        $statusLabel = 'HIGH SPAM';
    } elseif ($isSpam) {
        $status = 'spam';
        $statusLabel = 'SPAM';
    } elseif ($isBlacklisted) {
        $status = 'highspam';
        $statusLabel = 'BLOCKED';
    } else {
        $status = 'clean';
        $statusLabel = 'CLEAN';
    }

    return [
        'id' => (string)$r['id'],
        'date' => (string)$r['date'],
        'time' => substr((string)$r['time'], 0, 5),
        'from' => (string)($r['from_address'] !== '' ? $r['from_address'] : '(empty sender)'),
        'to' => (string)$r['to_address'],
        'subject' => (string)($r['subject'] !== '' ? $r['subject'] : '(no subject)'),
        'size' => formatSize((int)$r['size']),
        'score' => round((float)$r['sascore'], 2),
        'status' => $status,
        'status_label' => $statusLabel,
        'quarantined' => $isQuar,
        'released' => $isReleased,
        'dangerous' => $isVirus,
        'can_release' => mob_can_user_release_row($r, $userType),
        'salearn' => (int)$r['salearn'],
    ];
}

// -----------------------------------------------------------------------------
// AJAX JSON API Endpoint (inside mobile.php?api=1)
// -----------------------------------------------------------------------------
if (isset($_GET['api']) && $_GET['api'] === '1') {
    $method = strtoupper($_SERVER['REQUEST_METHOD'] ?? 'GET');

    // GET: Fetch recent messages list
    if ($method === 'GET') {
        $action = (string)($_GET['action'] ?? 'list');

        if ($action === 'list') {
            $filterMode = (string)($_GET['filter'] ?? 'blocked');
            $limit = max(10, min(100, (int)($_GET['limit'] ?? 10)));
            $search = trim((string)($_GET['q'] ?? ''));

            $blockedCond = '(isspam > 0 OR ishighspam > 0 OR virusinfected > 0 OR nameinfected > 0 OR otherinfected > 0 OR spamblacklisted > 0)';

            $where = ["({$globalFilter})"];
            if ($filterMode === 'blocked' || $filterMode === 'quarantine') {
                $where[] = "{$blockedCond} AND released = 0";
            } elseif ($filterMode === 'clean') {
                $where[] = 'isspam = 0 AND ishighspam = 0 AND virusinfected = 0 AND nameinfected = 0 AND otherinfected = 0 AND spamblacklisted = 0';
            } elseif ($filterMode === 'released') {
                $where[] = 'released = 1';
            }
            if ($search !== '') {
                $s = safe_value($search);
                $where[] = "(from_address LIKE '%{$s}%' OR to_address LIKE '%{$s}%' OR subject LIKE '%{$s}%' OR clientip LIKE '%{$s}%')";
            }

            $whereSql = implode(' AND ', $where);
            $sql = "
                SELECT
                    id, date, time, clientip, from_address, to_address,
                    subject, size, sascore, isspam, ishighspam,
                    virusinfected, nameinfected, otherinfected, spamblacklisted,
                    quarantined, released, salearn
                FROM maillog
                WHERE {$whereSql}
                ORDER BY timestamp DESC
                LIMIT {$limit}
            ";
            $res = dbquery($sql);
            $items = [];
            if ($res) {
                while ($row = $res->fetch_assoc()) {
                    $items[] = mob_format_row_card($row, $userType);
                }
            }

            // Quick counts for badges (today)
            $cntSql = "
                SELECT
                    COUNT(*) AS today_total,
                    SUM(CASE WHEN {$blockedCond} AND released = 0 THEN 1 ELSE 0 END) AS today_quar,
                    SUM(CASE WHEN isspam > 0 OR ishighspam > 0 THEN 1 ELSE 0 END) AS today_spam,
                    SUM(CASE WHEN virusinfected > 0 THEN 1 ELSE 0 END) AS today_virus
                FROM maillog
                WHERE date = CURDATE() AND ({$globalFilter})
            ";
            $cntRes = dbquery($cntSql);
            $cntRow = ($cntRes && $cntRes->num_rows > 0) ? $cntRes->fetch_assoc() : [];

            mob_json([
                'ok' => true,
                'items' => $items,
                'counts' => [
                    'today_total' => (int)($cntRow['today_total'] ?? 0),
                    'today_quar' => (int)($cntRow['today_quar'] ?? 0),
                    'today_spam' => (int)($cntRow['today_spam'] ?? 0),
                    'today_virus' => (int)($cntRow['today_virus'] ?? 0),
                ],
            ]);
        }

        if ($action === 'preview') {
            $msgid = mob_safe_msgid((string)($_GET['id'] ?? ''));
            if ($msgid === '') {
                mob_json(['ok' => false, 'error' => 'Invalid message ID'], 400);
            }
            $row = mob_fetch_message_row($msgid, $globalFilter);
            if (!$row) {
                mob_json(['ok' => false, 'error' => 'Message not found or access denied'], 404);
            }

            $auth = parse_email_auth_results(
                (string)($row['headers'] ?? ''),
                (string)($row['spamreport'] ?? ''),
                (string)($row['clientip'] ?? ''),
                (string)($row['from_address'] ?? ''),
                (string)($row['from_domain'] ?? '')
            );
            $ctiHit = mw_threat_intel_lookup_ip((string)($row['clientip'] ?? ''));
            $saRules = mob_parse_sa_rules((string)($row['spamreport'] ?? ''));

            $snippet = '';
            if ((int)$row['quarantined'] === 1) {
                // Safe non-fatal check for quarantine file
                $qList = @quarantine_list_items(safe_value($msgid), false, $globalFilter);
                if (is_array($qList) && !empty($qList)) {
                    $snippet = mob_extract_safe_preview($qList);
                }
            }

            mob_json([
                'ok' => true,
                'card' => mob_format_row_card($row, $userType),
                'detail' => [
                    'clientip' => (string)($row['clientip'] ?? ''),
                    'hostname' => (string)($row['hostname'] ?? ''),
                    'auth' => [
                        'spf' => strtoupper((string)($auth['spf']['status'] ?? 'none')),
                        'dkim' => strtoupper((string)($auth['dkim']['status'] ?? 'none')),
                        'dmarc' => strtoupper((string)($auth['dmarc']['status'] ?? 'none')),
                    ],
                    'cti' => $ctiHit,
                    'sa_rules' => $saRules,
                    'snippet' => $snippet,
                    'detail_url' => 'detail.php?token=' . urlencode((string)$_SESSION['token']) . '&id=' . urlencode($msgid),
                ],
            ]);
        }

        if ($action === 'health') {
            if (!$isAdmin) {
                mob_json(['ok' => false, 'error' => 'Admin access required'], 403);
            }
            $alertsSt = mob_read_json_file('/var/lib/httpd/efa-alerts.status.json');
            $tiSt = mob_read_json_file('/var/lib/httpd/efa-threatintel.status.json');
            mob_json([
                'ok' => true,
                'alerts' => $alertsSt,
                'threat_intel' => $tiSt,
            ]);
        }

        mob_json(['ok' => false, 'error' => 'Unknown action'], 400);
    }

    // POST: State-changing actions (CSRF protected)
    if ($method === 'POST') {
        $rawBody = file_get_contents('php://input');
        $req = json_decode((string)$rawBody, true);
        if (!is_array($req)) {
            $req = $_POST;
        }
        if (false === checkToken((string)($req['token'] ?? '')) || false === checkFormToken('/mobile.php token', (string)($req['formtoken'] ?? ''))) {
            mob_json(['ok' => false, 'error' => 'Session expired. Please refresh the page.'], 403);
        }

        $action = (string)($req['action'] ?? '');

        if ($action === 'release' || $action === 'release_ham' || $action === 'learn_ham' || $action === 'learn_spam') {
            $msgid = mob_safe_msgid((string)($req['id'] ?? ''));
            if ($msgid === '') {
                mob_json(['ok' => false, 'error' => 'Invalid message ID'], 400);
            }
            $row = mob_fetch_message_row($msgid, $globalFilter);
            if (!$row) {
                mob_json(['ok' => false, 'error' => 'Message not found or access denied'], 404);
            }
            if ((int)$row['quarantined'] !== 1) {
                mob_json(['ok' => false, 'error' => 'This message is not stored in quarantine'], 400);
            }

            $qList = quarantine_list_items(safe_value($msgid), false, $globalFilter);
            if (!is_array($qList) || empty($qList)) {
                mob_json(['ok' => false, 'error' => 'Quarantine file not found on disk'], 404);
            }

            $messages = [];
            $ok = true;

            if ($action === 'release' || $action === 'release_ham') {
                if (!mob_can_user_release_row($row, $userType)) {
                    mob_json(['ok' => false, 'error' => 'Only administrators may release virus or dangerous attachments'], 403);
                }
                global $error;
                $error = false;
                $toAddr = (string)($row['to_address'] ?? '');
                $relMsg = quarantine_release($qList, [-1], $toAddr, false, $globalFilter);
                if ($error) {
                    $ok = false;
                    $messages[] = strip_tags((string)$relMsg);
                } else {
                    $messages[] = 'Released to ' . $toAddr;
                }
            }

            if ($ok && ($action === 'release_ham' || $action === 'learn_ham' || $action === 'learn_spam')) {
                $learnType = ($action === 'learn_spam') ? 'spam' : 'ham';
                $lMsg = quarantine_learn($qList, [-1], $learnType, false, $globalFilter);
                $messages[] = 'Learned as ' . strtoupper($learnType);
            }

            $fresh = mob_fetch_message_row($msgid, $globalFilter);
            mob_json([
                'ok' => $ok,
                'message' => implode(' • ', $messages),
                'card' => $fresh ? mob_format_row_card($fresh, $userType) : null,
            ], $ok ? 200 : 400);
        }

        if ($action === 'allow_sender' || $action === 'block_sender') {
            if (!$listsEnabled) {
                mob_json(['ok' => false, 'error' => 'Allowlist/Blocklist is disabled'], 403);
            }
            $msgid = mob_safe_msgid((string)($req['id'] ?? ''));
            $row = $msgid !== '' ? mob_fetch_message_row($msgid, $globalFilter) : null;
            if (!$row) {
                mob_json(['ok' => false, 'error' => 'Message not found or access denied'], 404);
            }
            $fromAddr = trim((string)($row['from_address'] ?? ''));
            if ($fromAddr === '' || !filter_var($fromAddr, FILTER_VALIDATE_EMAIL)) {
                mob_json(['ok' => false, 'error' => 'Cannot add empty or invalid sender address'], 400);
            }

            $toAddr = 'default';
            $toDomain = 'default';
            if ($userType === 'U') {
                $toAddr = $username;
                $parts = explode('@', $username, 2);
                $toDomain = isset($parts[1]) ? strtolower($parts[1]) : '';
            } elseif ($userType === 'D') {
                $msgDom = strtolower((string)($row['to_domain'] ?? ''));
                $allowedDoms = array_map('strtolower', (array)($_SESSION['global_array'] ?? []));
                if ($msgDom !== '' && in_array($msgDom, $allowedDoms, true)) {
                    $toAddr = $msgDom;
                    $toDomain = $msgDom;
                } elseif (!empty($allowedDoms)) {
                    $toAddr = $allowedDoms[0];
                    $toDomain = $allowedDoms[0];
                } else {
                    mob_json(['ok' => false, 'error' => 'No authorized domain scope found'], 403);
                }
            }

            $table = ($action === 'allow_sender') ? 'whitelist' : 'blacklist';
            $label = ($action === 'allow_sender') ? 'Allowlist' : 'Blocklist';
            $sql = "REPLACE INTO {$table} (to_address, to_domain, from_address) VALUES ('"
                . safe_value($toAddr) . "', '" . safe_value($toDomain) . "', '" . safe_value($fromAddr) . "')";
            dbquery($sql);
            audit_log(sprintf('Mobile UI: Added %s to %s for %s', $fromAddr, $label, $toAddr));

            mob_json([
                'ok' => true,
                'message' => "Added {$fromAddr} to {$label} ({$toAddr})",
            ]);
        }

        if ($action === 'run_health_check') {
            if (!$isAdmin) {
                mob_json(['ok' => false, 'error' => 'Admin access required'], 403);
            }
            $reqId = bin2hex(random_bytes(8));
            $pending = '/var/lib/httpd/efa-alerts.pending.json';
            $tmp = $pending . '.tmp.' . $reqId;
            $body = json_encode(['request_id' => $reqId, 'action' => 'run_check_now', 'payload' => []]);
            $oldUmask = umask(0077);
            $w = @file_put_contents($tmp, $body);
            umask($oldUmask);
            if ($w === false || !@rename($tmp, $pending)) {
                @unlink($tmp);
                mob_json(['ok' => false, 'error' => 'Could not queue health check'], 500);
            }
            $deadline = microtime(true) + 15;
            while (microtime(true) < $deadline) {
                usleep(200000);
                $st = mob_read_json_file('/var/lib/httpd/efa-alerts.status.json');
                if (($st['last_request_id'] ?? '') === $reqId) {
                    mob_json(['ok' => true, 'message' => 'Health check refreshed', 'alerts' => $st]);
                }
            }
            mob_json(['ok' => false, 'error' => 'Health check timed out'], 504);
        }

        mob_json(['ok' => false, 'error' => 'Unknown action'], 400);
    }
}

$token = (string)($_SESSION['token'] ?? '');
$formToken = generateFormToken('/mobile.php token');
$preferMobile = (!empty($_COOKIE['mw_prefer_mobile']) && $_COOKIE['mw_prefer_mobile'] === '1');
$roleLabel = $isAdmin ? 'Admin' : ($isDomainAdmin ? 'Domain Admin' : 'User');
$alertsInit = $isAdmin ? mob_read_json_file('/var/lib/httpd/efa-alerts.status.json') : [];
$tiInit = $isAdmin ? mob_read_json_file('/var/lib/httpd/efa-threatintel.status.json') : [];
?>
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<?php echo mw_theme_bootstrap_script(); ?>
<meta name="theme-color" content="#1e3a8a">
<meta name="apple-mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-status-bar-style" content="black-translucent">
<meta name="apple-mobile-web-app-title" content="EFA-NG Mail">
<link rel="manifest" href="mobile.php?manifest=1">
<link rel="shortcut icon" href="images/favicon.png">
<link rel="apple-touch-icon" href="images/favicon.png">
<title>EFA-NG Mobile — <?php echo htmlspecialchars($fullname); ?></title>
<style>
:root {
  --bg: #f1f5f9;
  --surface: #ffffff;
  --surface-2: #f8fafc;
  --border: #e2e8f0;
  --text: #0f172a;
  --muted: #64748b;
  --brand: #2563eb;
  --brand-dark: #1d4ed8;
  --ok: #059669;
  --ok-bg: #dcfce7;
  --warn: #d97706;
  --warn-bg: #fef3c7;
  --err: #dc2626;
  --err-bg: #fee2e2;
  --info: #2563eb;
  --info-bg: #dbeafe;
  --shadow: 0 1px 3px rgba(15, 23, 42, 0.08);
}
[data-theme="dark"] {
  --bg: #0b1120;
  --surface: #131c31;
  --surface-2: #1a2540;
  --border: #253352;
  --text: #f1f5f9;
  --muted: #94a3b8;
  --brand: #3b82f6;
  --brand-dark: #2563eb;
  --ok: #34d399;
  --ok-bg: rgba(16, 185, 129, 0.16);
  --warn: #fbbf24;
  --warn-bg: rgba(245, 158, 11, 0.16);
  --err: #f87171;
  --err-bg: rgba(239, 68, 68, 0.18);
  --info: #60a5fa;
  --info-bg: rgba(59, 130, 246, 0.18);
  --shadow: 0 2px 6px rgba(0, 0, 0, 0.35);
}
* { box-sizing: border-box; -webkit-tap-highlight-color: transparent; }
html, body {
  margin: 0; padding: 0; background: var(--bg); color: var(--text);
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif;
  font-size: 15px; line-height: 1.4;
}
body { padding-bottom: calc(74px + env(safe-area-inset-bottom, 0px)); }

/* Top App Bar */
.m-topbar {
  position: sticky; top: 0; z-index: 40;
  background: linear-gradient(135deg, #1e3a8a, #1d4ed8);
  color: #fff;
  padding: calc(10px + env(safe-area-inset-top, 0px)) 14px 10px 14px;
  display: flex; align-items: center; justify-content: space-between; gap: 10px;
  box-shadow: 0 2px 8px rgba(0,0,0,0.18);
}
.m-brand { display: flex; align-items: center; gap: 8px; min-width: 0; }
.m-brand-logo {
  width: 30px; height: 30px; border-radius: 8px;
  background: rgba(255,255,255,0.18); display: flex; align-items: center; justify-content: center;
  font-weight: 800; font-size: 14px; flex-shrink: 0;
}
.m-brand-txt { min-width: 0; }
.m-brand-title { font-weight: 700; font-size: 15px; line-height: 1.15; }
.m-brand-sub { font-size: 11px; opacity: 0.85; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; max-width: 190px; }
.m-top-actions { display: flex; align-items: center; gap: 6px; }
.m-icon-btn {
  width: 38px; height: 38px; border-radius: 10px; border: none;
  background: rgba(255,255,255,0.15); color: #fff; font-size: 17px;
  display: flex; align-items: center; justify-content: center; cursor: pointer;
}
.m-icon-btn:active { background: rgba(255,255,255,0.28); transform: scale(0.95); }

.m-container { max-width: 680px; margin: 0 auto; padding: 12px 12px 20px 12px; }

/* Admin Health Strip */
.m-health-strip {
  display: grid; grid-template-columns: repeat(4, 1fr); gap: 6px; margin-bottom: 10px;
}
.m-hs-chip {
  background: var(--surface); border: 1px solid var(--border); border-radius: 10px;
  padding: 7px 6px; text-align: center; cursor: pointer; box-shadow: var(--shadow);
}
.m-hs-val { font-size: 14px; font-weight: 800; line-height: 1.15; }
.m-hs-lbl { font-size: 10px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.03em; margin-top: 2px; }

/* Search & Filter Chips */
.m-search-box {
  display: flex; gap: 8px; margin-bottom: 10px;
}
.m-search-input {
  flex: 1; height: 42px; padding: 0 12px; border-radius: 10px;
  border: 1px solid var(--border); background: var(--surface); color: var(--text);
  font-size: 14px; outline: none;
}
.m-search-input:focus { border-color: var(--brand); }
.m-chips {
  display: flex; gap: 6px; overflow-x: auto; padding-bottom: 6px; margin-bottom: 8px;
  scrollbar-width: none;
}
.m-chips::-webkit-scrollbar { display: none; }
.m-chip {
  flex-shrink: 0; padding: 7px 13px; border-radius: 999px; border: 1px solid var(--border);
  background: var(--surface); color: var(--muted); font-size: 12.5px; font-weight: 600;
  cursor: pointer;
}
.m-chip.active { background: var(--brand); border-color: var(--brand); color: #fff; }

/* Email Cards */
.m-card-list { display: flex; flex-direction: column; gap: 9px; }
.m-card {
  background: var(--surface); border: 1px solid var(--border); border-radius: 12px;
  padding: 12px 12px 11px 14px; box-shadow: var(--shadow); position: relative;
  overflow: hidden; border-left: 4px solid var(--ok);
}
.m-card.st-spam { border-left-color: var(--warn); }
.m-card.st-highspam, .m-card.st-virus { border-left-color: var(--err); }
.m-card.st-released { border-left-color: var(--info); }

.m-card-top { display: flex; align-items: center; justify-content: space-between; gap: 8px; margin-bottom: 4px; }
.m-card-from {
  font-weight: 700; font-size: 13.5px; white-space: nowrap; overflow: hidden;
  text-overflow: ellipsis; flex: 1; min-width: 0;
}
.m-card-time { font-size: 11.5px; color: var(--muted); white-space: nowrap; font-variant-numeric: tabular-nums; }
.m-card-subj {
  font-size: 14px; font-weight: 500; margin-bottom: 5px;
  display: -webkit-box; -webkit-line-clamp: 2; -webkit-box-orient: vertical; overflow: hidden;
}
.m-card-to {
  font-size: 11.5px; color: var(--muted); margin-bottom: 6px;
  white-space: nowrap; overflow: hidden; text-overflow: ellipsis;
}
.m-card-foot { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
.m-badges { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
.m-pill {
  display: inline-flex; align-items: center; padding: 2px 8px; border-radius: 999px;
  font-size: 10.5px; font-weight: 700; letter-spacing: 0.02em;
}
.m-pill-clean, .m-pill-ok { background: var(--ok-bg); color: var(--ok); }
.m-pill-spam, .m-pill-warn { background: var(--warn-bg); color: var(--warn); }
.m-pill-highspam, .m-pill-virus, .m-pill-err { background: var(--err-bg); color: var(--err); }
.m-pill-released, .m-pill-info { background: var(--info-bg); color: var(--info); }
.m-meta-txt { font-size: 11.5px; color: var(--muted); font-variant-numeric: tabular-nums; }

.m-btn-release {
  min-height: 36px; padding: 6px 13px; border-radius: 8px; border: none;
  background: #059669; color: #fff; font-size: 12.5px; font-weight: 700;
  cursor: pointer; display: inline-flex; align-items: center; gap: 5px;
}
.m-btn-release:active { background: #047857; transform: scale(0.97); }
.m-btn-release:disabled { opacity: 0.55; cursor: wait; }

.m-load-more {
  width: 100%; height: 44px; margin-top: 12px; border-radius: 10px;
  border: 1px solid var(--border); background: var(--surface); color: var(--brand);
  font-size: 13.5px; font-weight: 700; cursor: pointer;
}
.m-empty {
  text-align: center; padding: 36px 18px; color: var(--muted); font-size: 14px;
  background: var(--surface); border-radius: 12px; border: 1px solid var(--border);
}

/* Bottom Navigation Bar */
.m-bottom-nav {
  position: fixed; bottom: 0; left: 0; right: 0; z-index: 50;
  background: var(--surface); border-top: 1px solid var(--border);
  padding: 6px 6px calc(6px + env(safe-area-inset-bottom, 0px)) 6px;
  display: flex; justify-content: space-around; align-items: center;
  box-shadow: 0 -2px 10px rgba(0,0,0,0.08);
}
.m-nav-btn {
  flex: 1; display: flex; flex-direction: column; align-items: center; justify-content: center;
  gap: 2px; padding: 4px 2px; border: none; background: transparent; color: var(--muted);
  font-size: 11px; font-weight: 600; cursor: pointer; text-decoration: none;
}
.m-nav-btn.active { color: var(--brand); }
.m-nav-icon { font-size: 19px; line-height: 1.1; }

/* Slide-Up Bottom Sheet */
.m-backdrop {
  position: fixed; inset: 0; z-index: 80; background: rgba(2, 6, 23, 0.6);
  display: none; align-items: flex-end; justify-content: center;
}
.m-backdrop.open { display: flex; }
.m-sheet {
  width: 100%; max-width: 680px; max-height: 88vh; overflow-y: auto;
  background: var(--surface); border-radius: 18px 18px 0 0;
  padding: 12px 16px calc(20px + env(safe-area-inset-bottom, 0px)) 16px;
  box-shadow: 0 -8px 30px rgba(0,0,0,0.3);
}
.m-sheet-handle {
  width: 40px; height: 4px; border-radius: 999px; background: var(--border);
  margin: 0 auto 12px auto;
}
.m-sheet-hdr { display: flex; justify-content: space-between; align-items: flex-start; gap: 10px; margin-bottom: 10px; }
.m-sheet-title { font-size: 16px; font-weight: 700; margin: 0; word-break: break-word; }
.m-sheet-close {
  width: 34px; height: 34px; border-radius: 999px; border: none;
  background: var(--surface-2); color: var(--text); font-size: 18px; cursor: pointer; flex-shrink: 0;
}
.m-kv { font-size: 12.5px; margin-bottom: 5px; word-break: break-word; }
.m-kv strong { color: var(--muted); font-weight: 600; margin-right: 4px; }
.m-snippet {
  background: var(--surface-2); border: 1px solid var(--border); border-radius: 10px;
  padding: 10px 12px; font-size: 12.5px; white-space: pre-wrap; word-break: break-word;
  max-height: 200px; overflow-y: auto; margin: 10px 0; font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
}
.m-rules { display: flex; flex-wrap: wrap; gap: 5px; margin: 8px 0 12px 0; }
.m-rule-tag {
  font-size: 11px; font-family: monospace; padding: 2px 7px; border-radius: 6px;
  background: var(--surface-2); border: 1px solid var(--border);
}
.m-actions-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 8px; margin-top: 12px; }
.m-act-btn {
  min-height: 44px; padding: 9px 10px; border-radius: 10px; border: none;
  font-size: 13px; font-weight: 700; cursor: pointer; text-align: center;
  text-decoration: none; display: flex; align-items: center; justify-content: center; gap: 5px;
}
.m-act-primary { background: #059669; color: #fff; }
.m-act-blue { background: #2563eb; color: #fff; }
.m-act-warn { background: var(--warn-bg); color: var(--warn); border: 1px solid var(--border); }
.m-act-danger { background: var(--err-bg); color: var(--err); border: 1px solid var(--border); }
.m-act-neutral { background: var(--surface-2); color: var(--text); border: 1px solid var(--border); }
.m-act-full { grid-column: 1 / -1; }

/* Panels (Health / Settings) */
.m-panel { display: none; }
.m-panel.active { display: block; }
.m-box {
  background: var(--surface); border: 1px solid var(--border); border-radius: 12px;
  padding: 14px; margin-bottom: 12px; box-shadow: var(--shadow);
}
.m-box h3 { margin: 0 0 10px 0; font-size: 14.5px; font-weight: 700; display: flex; justify-content: space-between; align-items: center; }
.m-row-item {
  display: flex; align-items: center; justify-content: space-between; gap: 8px;
  padding: 8px 0; border-bottom: 1px solid var(--border); font-size: 13px;
}
.m-row-item:last-child { border-bottom: none; padding-bottom: 0; }

/* Toast */
.m-toast {
  position: fixed; left: 50%; bottom: calc(80px + env(safe-area-inset-bottom, 0px));
  transform: translateX(-50%) translateY(20px); opacity: 0; pointer-events: none;
  z-index: 120; background: #0f172a; color: #fff; padding: 10px 16px;
  border-radius: 999px; font-size: 13px; font-weight: 600; max-width: 92vw;
  box-shadow: 0 6px 20px rgba(0,0,0,0.3); transition: all 0.2s ease;
}
.m-toast.show { opacity: 1; transform: translateX(-50%) translateY(0); }
.m-toast.ok { background: #059669; }
.m-toast.err { background: #dc2626; }
</style>
</head>
<body>

<header class="m-topbar">
  <div class="m-brand">
    <div class="m-brand-logo">🛡️</div>
    <div class="m-brand-txt">
      <div class="m-brand-title">EFA-NG Mobile</div>
      <div class="m-brand-sub"><?php echo htmlspecialchars($username); ?> &bull; <?php echo htmlspecialchars($roleLabel); ?></div>
    </div>
  </div>
  <div class="m-top-actions">
    <button type="button" class="m-icon-btn" onclick="refreshActiveTab()" title="Refresh" aria-label="Refresh">↻</button>
    <button type="button" class="m-icon-btn" id="themeBtn" onclick="toggleTheme()" title="Toggle Dark/Light Theme" aria-label="Theme">🌙</button>
  </div>
</header>

<main class="m-container">

  <!-- MAIL / QUARANTINE PANEL -->
  <section id="panelMail" class="m-panel active">
    <?php if ($isAdmin): ?>
    <div class="m-health-strip" onclick="switchTab('health')">
      <div class="m-hs-chip">
        <div class="m-hs-val" id="hsSvc">—</div>
        <div class="m-hs-lbl">Services</div>
      </div>
      <div class="m-hs-chip">
        <div class="m-hs-val" id="hsQueue">—</div>
        <div class="m-hs-lbl">Queue</div>
      </div>
      <div class="m-hs-chip">
        <div class="m-hs-val" id="hsSpam">—</div>
        <div class="m-hs-lbl">Spam 24h</div>
      </div>
      <div class="m-hs-chip">
        <div class="m-hs-val" id="hsQuar">—</div>
        <div class="m-hs-lbl">Blocked 24h</div>
      </div>
    </div>
    <?php endif; ?>

    <div class="m-search-box">
      <input type="search" id="searchInput" class="m-search-input" placeholder="Search sender, subject<?php echo $isAdmin ? ', recipient or IP' : ''; ?>..." onkeydown="if(event.key==='Enter'){reloadMail();}">
      <button type="button" class="m-act-btn m-act-blue" style="min-height:42px; padding:0 14px;" onclick="reloadMail()">Go</button>
    </div>

    <div class="m-chips" id="filterChips">
      <button type="button" class="m-chip active" data-filter="blocked" onclick="setFilter('blocked')">Blocked</button>
      <button type="button" class="m-chip" data-filter="all" onclick="setFilter('all')">All (Last 10)</button>
      <button type="button" class="m-chip" data-filter="clean" onclick="setFilter('clean')">Clean</button>
      <button type="button" class="m-chip" data-filter="released" onclick="setFilter('released')">Released</button>
    </div>

    <div id="mailList" class="m-card-list">
      <div class="m-empty">Loading blocked emails...</div>
    </div>

    <button type="button" id="loadMoreBtn" class="m-load-more" style="display:none;" onclick="loadMore()">Load 10 More Emails</button>
  </section>

  <?php if ($isAdmin): ?>
  <!-- ADMIN HEALTH PANEL -->
  <section id="panelHealth" class="m-panel">
    <div class="m-box">
      <h3>
        <span>Gateway Health Overview</span>
        <button type="button" class="m-act-btn m-act-blue" style="min-height:34px; padding:4px 12px; font-size:12px;" id="btnRunHealth" onclick="runHealthCheck()">Run Check</button>
      </h3>
      <div id="healthSummary">Loading health metrics...</div>
    </div>
    <div class="m-box">
      <h3><span>Critical Services</span></h3>
      <div id="healthServices">—</div>
    </div>
    <div class="m-box">
      <h3><span>TLS Certificates</span></h3>
      <div id="healthCerts">—</div>
    </div>
    <div class="m-box">
      <h3><span>Community Threat Intelligence</span></h3>
      <div id="healthCti">—</div>
    </div>
  </section>
  <?php endif; ?>

  <!-- SETTINGS PANEL -->
  <section id="panelSettings" class="m-panel">
    <div class="m-box">
      <h3><span>Mobile Preferences</span></h3>
      <div class="m-row-item">
        <div>
          <strong>Always open Mobile View after login</strong>
          <div style="font-size:12px; color:var(--muted);">Saves a cookie on this device only</div>
        </div>
        <input type="checkbox" id="preferMobileChk" <?php echo $preferMobile ? 'checked' : ''; ?> onchange="setPreferMobile(this.checked)" style="width:22px; height:22px;">
      </div>
      <div class="m-row-item">
        <div>
          <strong>Theme (Auto / Light / Dark)</strong>
          <div style="font-size:12px; color:var(--muted);" id="mobileThemeDesc">Follows system theme automatically</div>
        </div>
        <select id="mobileThemeSelect" onchange="applyThemeMode(this.value, true)" style="padding:7px 10px; border-radius:8px; border:1px solid var(--border); background:var(--surface-2); color:var(--text); font-size:13px; font-weight:600;">
          <option value="auto">🖥️ Auto</option>
          <option value="light">☀️ Light</option>
          <option value="dark">🌙 Dark</option>
        </select>
      </div>
      <div class="m-row-item">
        <div>
          <strong>Add to Home Screen (PWA)</strong>
          <div style="font-size:12px; color:var(--muted);">Use your browser's Share &rarr; Add to Home Screen</div>
        </div>
        <span class="m-pill m-pill-info">READY</span>
      </div>
    </div>

    <div class="m-box">
      <h3><span>Account &amp; Navigation</span></h3>
      <div class="m-kv"><strong>User:</strong> <?php echo htmlspecialchars($username); ?> (<?php echo htmlspecialchars($roleLabel); ?>)</div>
      <div class="m-kv"><strong>Version:</strong> EFA-NG / MailWatch <?php echo htmlspecialchars(mailwatch_version()); ?></div>
      <div class="m-actions-grid" style="margin-top:12px;">
        <a href="status.php" class="m-act-btn m-act-blue" onclick="switchToDesktop(event)">Full Desktop UI</a>
        <a href="logout.php" class="m-act-btn m-act-danger">Logout</a>
      </div>
    </div>
  </section>

</main>

<!-- Bottom Navigation -->
<nav class="m-bottom-nav">
  <button type="button" class="m-nav-btn active" id="navQuar" onclick="switchTab('blocked')">
    <span class="m-nav-icon">🛡️</span>
    <span>Blocked</span>
  </button>
  <button type="button" class="m-nav-btn" id="navMail" onclick="switchTab('mail')">
    <span class="m-nav-icon">📥</span>
    <span>All Mail</span>
  </button>
  <?php if ($isAdmin): ?>
  <button type="button" class="m-nav-btn" id="navHealth" onclick="switchTab('health')">
    <span class="m-nav-icon">🩺</span>
    <span>Health</span>
  </button>
  <?php endif; ?>
  <button type="button" class="m-nav-btn" id="navSettings" onclick="switchTab('settings')">
    <span class="m-nav-icon">⚙️</span>
    <span>Menu</span>
  </button>
</nav>

<!-- Slide-Up Message Detail & Quick Actions Sheet -->
<div class="m-backdrop" id="detailBackdrop" onclick="if(event.target===this) closeSheet();">
  <div class="m-sheet">
    <div class="m-sheet-handle"></div>
    <div class="m-sheet-hdr">
      <h3 class="m-sheet-title" id="shSubject">Loading...</h3>
      <button type="button" class="m-sheet-close" onclick="closeSheet()" aria-label="Close">&times;</button>
    </div>
    <div id="shBody"></div>
  </div>
</div>

<div class="m-toast" id="toast"></div>

<script>
const CFG = {
  token: <?php echo json_encode($token); ?>,
  formtoken: <?php echo json_encode($formToken); ?>,
  isAdmin: <?php echo $isAdmin ? 'true' : 'false'; ?>,
  isDomainAdmin: <?php echo $isDomainAdmin ? 'true' : 'false'; ?>,
  listsEnabled: <?php echo $listsEnabled ? 'true' : 'false'; ?>,
  useSA: <?php echo $useSA ? 'true' : 'false'; ?>,
  alertsInit: <?php echo json_encode($alertsInit); ?>,
  tiInit: <?php echo json_encode($tiInit); ?>
};

let state = {
  tab: 'blocked',
  filter: 'blocked',
  limit: 10,
  items: []
};

function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}

function showToast(msg, type = 'ok') {
  const el = document.getElementById('toast');
  el.textContent = msg;
  el.className = 'm-toast show ' + type;
  clearTimeout(el._t);
  el._t = setTimeout(() => { el.className = 'm-toast'; }, 3200);
}

const SERVER_THEME_MODE = <?php echo json_encode(mw_get_user_theme_mode()); ?>;
const sysDarkMql = window.matchMedia ? window.matchMedia('(prefers-color-scheme: dark)') : null;

function resolveThemeMode(mode) {
  if (mode === 'light' || mode === 'dark') return mode;
  return (sysDarkMql && sysDarkMql.matches) ? 'dark' : 'light';
}

function applyThemeMode(mode, persist = false) {
  if (mode !== 'light' && mode !== 'dark') mode = 'auto';
  const resolved = resolveThemeMode(mode);
  document.documentElement.setAttribute('data-theme', resolved);
  document.documentElement.setAttribute('data-theme-mode', mode);
  document.documentElement.style.colorScheme = resolved;
  const btn = document.getElementById('themeBtn');
  if (btn) {
    btn.textContent = mode === 'auto' ? '🖥️' : (resolved === 'dark' ? '🌙' : '☀️');
    btn.title = 'Theme: ' + (mode === 'auto' ? 'Auto (' + (resolved === 'dark' ? 'Dark' : 'Light') + ')' : (resolved === 'dark' ? 'Dark' : 'Light'));
  }
  const sel = document.getElementById('mobileThemeSelect');
  if (sel && sel.value !== mode) sel.value = mode;
  const desc = document.getElementById('mobileThemeDesc');
  if (desc) {
    desc.textContent = mode === 'auto'
      ? ('Auto — System is ' + (resolved === 'dark' ? 'Dark' : 'Light'))
      : (mode === 'dark' ? 'Locked to Dark theme' : 'Locked to Light theme');
  }
  try {
    localStorage.setItem('mw_theme_mode', mode);
    if (mode === 'auto') localStorage.removeItem('mw_mobile_theme');
    else localStorage.setItem('mw_mobile_theme', mode);
  } catch (e) {}
  document.cookie = 'MW_THEME=' + mode + '; path=/; max-age=' + (86400 * 365) + '; SameSite=Lax';
  if (persist) {
    fetch('theme_pref.php', {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ theme: mode, token: CFG.token })
    }).catch(() => {});
    showToast('Theme: ' + (mode === 'auto' ? 'Auto (System)' : (mode === 'dark' ? 'Dark' : 'Light')));
  }
}

function toggleTheme() {
  const cur = document.documentElement.getAttribute('data-theme-mode') || 'auto';
  const next = cur === 'auto' ? 'dark' : (cur === 'dark' ? 'light' : 'auto');
  applyThemeMode(next, true);
}

(function initTheme() {
  applyThemeMode(SERVER_THEME_MODE || 'auto', false);
  if (sysDarkMql) {
    const onSys = () => {
      if ((document.documentElement.getAttribute('data-theme-mode') || 'auto') === 'auto') {
        applyThemeMode('auto', false);
      }
    };
    if (typeof sysDarkMql.addEventListener === 'function') sysDarkMql.addEventListener('change', onSys);
    else if (typeof sysDarkMql.addListener === 'function') sysDarkMql.addListener(onSys);
  }
})();

function setPreferMobile(val) {
  document.cookie = 'mw_prefer_mobile=' + (val ? '1' : '0') + '; path=/; max-age=' + (86400 * 365) + '; SameSite=Lax';
  document.cookie = 'mw_view_pref=' + (val ? 'mobile' : 'desktop') + '; path=/; max-age=' + (86400 * 30) + '; SameSite=Lax';
  showToast(val ? 'Mobile View set as default on this device' : 'Desktop View restored as default');
}

function switchToDesktop(e) {
  if (e) e.preventDefault();
  document.cookie = 'mw_view_pref=desktop; path=/; max-age=' + (86400 * 30) + '; SameSite=Lax';
  document.cookie = 'mw_prefer_mobile=0; path=/; max-age=' + (86400 * 365) + '; SameSite=Lax';
  window.location.href = 'status.php';
}

function switchTab(tab) {
  state.tab = tab;
  document.querySelectorAll('.m-panel').forEach(p => p.classList.remove('active'));
  document.querySelectorAll('.m-nav-btn').forEach(b => b.classList.remove('active'));

  if (tab === 'mail' || tab === 'blocked' || tab === 'quarantine') {
    const isBlocked = (tab === 'blocked' || tab === 'quarantine');
    document.getElementById('panelMail').classList.add('active');
    document.getElementById(isBlocked ? 'navQuar' : 'navMail').classList.add('active');
    setFilter(isBlocked ? 'blocked' : 'all', false);
  } else if (tab === 'health' && CFG.isAdmin) {
    document.getElementById('panelHealth').classList.add('active');
    document.getElementById('navHealth').classList.add('active');
    loadHealth();
  } else {
    document.getElementById('panelSettings').classList.add('active');
    document.getElementById('navSettings').classList.add('active');
  }
}

function setFilter(f, updateNav = true) {
  state.filter = f;
  state.limit = 10;
  document.querySelectorAll('#filterChips .m-chip').forEach(c => {
    c.classList.toggle('active', c.getAttribute('data-filter') === f);
  });
  if (updateNav && (state.tab === 'mail' || state.tab === 'blocked' || state.tab === 'quarantine')) {
    const isBlocked = (f === 'blocked' || f === 'quarantine');
    document.getElementById('navMail').classList.toggle('active', !isBlocked);
    document.getElementById('navQuar').classList.toggle('active', isBlocked);
  }
  reloadMail();
}

function loadMore() {
  state.limit = Math.min(100, state.limit + 10);
  reloadMail();
}

function refreshActiveTab() {
  if (state.tab === 'health' && CFG.isAdmin) loadHealth();
  else reloadMail();
}

async function reloadMail() {
  const q = document.getElementById('searchInput').value.trim();
  const url = 'mobile.php?api=1&action=list&filter=' + encodeURIComponent(state.filter)
    + '&limit=' + state.limit + '&q=' + encodeURIComponent(q);
  try {
    const r = await fetch(url, { credentials: 'same-origin' });
    const d = await r.json();
    if (!d.ok) { showToast(d.error || 'Failed to load messages', 'err'); return; }
    state.items = d.items || [];
    renderMailList();
    if (CFG.isAdmin && d.counts) {
      document.getElementById('hsSpam').textContent = d.counts.today_spam;
      document.getElementById('hsQuar').textContent = d.counts.today_quar;
    }
  } catch (e) {
    showToast('Network error loading emails', 'err');
  }
}

function renderMailList() {
  const box = document.getElementById('mailList');
  const moreBtn = document.getElementById('loadMoreBtn');
  if (!state.items.length) {
    box.innerHTML = '<div class="m-empty">No emails match this filter.</div>';
    moreBtn.style.display = 'none';
    return;
  }
  moreBtn.style.display = (state.items.length >= state.limit && state.limit < 100) ? 'block' : 'none';

  box.innerHTML = state.items.map(m => {
    const showTo = CFG.isAdmin || CFG.isDomainAdmin;
    const relBtn = (m.can_release && !m.released)
      ? `<button type="button" class="m-btn-release" onclick="event.stopPropagation(); quickAction('${esc(m.id)}', 'release', this, ${m.dangerous ? 'true' : 'false'})">✓ Release</button>`
      : '';
    return `
      <article class="m-card st-${esc(m.status)}" data-id="${esc(m.id)}" onclick="openPreview('${esc(m.id)}')">
        <div class="m-card-top">
          <div class="m-card-from">${esc(m.from)}</div>
          <div class="m-card-time">${esc(m.date)} ${esc(m.time)}</div>
        </div>
        <div class="m-card-subj">${esc(m.subject)}</div>
        ${showTo ? `<div class="m-card-to">To: ${esc(m.to)}</div>` : ''}
        <div class="m-card-foot">
          <div class="m-badges">
            <span class="m-pill m-pill-${esc(m.status)}">${esc(m.status_label)}</span>
            ${CFG.useSA ? `<span class="m-meta-txt">SA ${m.score.toFixed(1)}</span>` : ''}
            <span class="m-meta-txt">${esc(m.size)}</span>
          </div>
          ${relBtn}
        </div>
      </article>
    `;
  }).join('');
}

async function quickAction(id, action, btnEl, isDangerous = false) {
  if (isDangerous && (action === 'release' || action === 'release_ham')) {
    if (!confirm('WARNING: This email contains a virus or dangerous attachment. Release anyway?')) return;
  }
  if (btnEl) btnEl.disabled = true;
  try {
    const r = await fetch('mobile.php?api=1', {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token: CFG.token, formtoken: CFG.formtoken, action, id })
    });
    const d = await r.json();
    if (!d.ok) {
      showToast(d.error || d.message || 'Action failed', 'err');
      if (btnEl) btnEl.disabled = false;
      return;
    }
    showToast(d.message || 'Done!', 'ok');
    if (d.card) {
      const idx = state.items.findIndex(x => x.id === id);
      if (idx >= 0) state.items[idx] = d.card;
      renderMailList();
    }
    if (document.getElementById('detailBackdrop').classList.contains('open')) {
      openPreview(id);
    }
  } catch (e) {
    showToast('Network error', 'err');
    if (btnEl) btnEl.disabled = false;
  }
}

async function openPreview(id) {
  const bd = document.getElementById('detailBackdrop');
  document.getElementById('shSubject').textContent = 'Loading message...';
  document.getElementById('shBody').innerHTML = '<div style="padding:18px 0; color:var(--muted);">Fetching details...</div>';
  bd.classList.add('open');

  try {
    const r = await fetch('mobile.php?api=1&action=preview&id=' + encodeURIComponent(id), { credentials: 'same-origin' });
    const d = await r.json();
    if (!d.ok) {
      document.getElementById('shBody').innerHTML = `<div style="color:var(--err);">${esc(d.error || 'Error')}</div>`;
      return;
    }
    const c = d.card;
    const det = d.detail;
    document.getElementById('shSubject').textContent = c.subject;

    let ctiHtml = '';
    if (det.cti) {
      ctiHtml = `<div style="margin:6px 0;"><span class="m-pill m-pill-err">🛡️ Community Threat Intel: Tier ${det.cti.tier} (conf ${Number(det.cti.confidence).toFixed(2)})</span></div>`;
    }
    const authPill = (lbl, st) => {
      const cls = st === 'PASS' ? 'm-pill-ok' : (st === 'FAIL' || st === 'SOFTFAIL' ? 'm-pill-err' : 'm-pill-info');
      return `<span class="m-pill ${cls}">${lbl}: ${esc(st)}</span>`;
    };
    const rulesHtml = (det.sa_rules && det.sa_rules.length)
      ? `<div class="m-rules">${det.sa_rules.map(x => `<span class="m-rule-tag">${esc(x.name)} (${x.score >= 0 ? '+' : ''}${x.score.toFixed(1)})</span>`).join('')}</div>`
      : '';
    const snippetHtml = det.snippet
      ? `<div class="m-snippet">${esc(det.snippet)}</div>`
      : `<div style="font-size:12px; color:var(--muted); margin:8px 0;">${c.quarantined ? 'No plain-text preview available.' : 'Message was delivered (not stored in quarantine).'}</div>`;

    let acts = [];
    if (c.can_release) {
      acts.push(`<button type="button" class="m-act-btn m-act-primary" onclick="quickAction('${esc(c.id)}','release',this,${c.dangerous?'true':'false'})">✓ Release</button>`);
      acts.push(`<button type="button" class="m-act-btn m-act-blue" onclick="quickAction('${esc(c.id)}','release_ham',this,${c.dangerous?'true':'false'})">✓ Release + Ham</button>`);
    }
    if (CFG.listsEnabled) {
      acts.push(`<button type="button" class="m-act-btn m-act-neutral" onclick="quickAction('${esc(c.id)}','allow_sender',this)">🛡️ Allow Sender</button>`);
      acts.push(`<button type="button" class="m-act-btn m-act-danger" onclick="quickAction('${esc(c.id)}','block_sender',this)">🚫 Block Sender</button>`);
    }
    if (c.quarantined && (CFG.isAdmin || CFG.isDomainAdmin)) {
      acts.push(`<button type="button" class="m-act-btn m-act-warn" onclick="quickAction('${esc(c.id)}','learn_spam',this)">Learn Spam</button>`);
      acts.push(`<button type="button" class="m-act-btn m-act-neutral" onclick="quickAction('${esc(c.id)}','learn_ham',this)">Learn Ham</button>`);
    }
    acts.push(`<a href="${esc(det.detail_url)}" class="m-act-btn m-act-neutral m-act-full">Open Full Desktop Detail &rarr;</a>`);

    document.getElementById('shBody').innerHTML = `
      <div class="m-kv"><strong>From:</strong> ${esc(c.from)}</div>
      <div class="m-kv"><strong>To:</strong> ${esc(c.to)}</div>
      <div class="m-kv"><strong>Date:</strong> ${esc(c.date)} ${esc(c.time)} &bull; <strong>Size:</strong> ${esc(c.size)} &bull; <strong>SA:</strong> ${c.score.toFixed(2)}</div>
      ${det.clientip ? `<div class="m-kv"><strong>Sender IP:</strong> <code>${esc(det.clientip)}</code></div>` : ''}
      <div class="m-badges" style="margin:8px 0;">
        <span class="m-pill m-pill-${esc(c.status)}">${esc(c.status_label)}</span>
        ${authPill('SPF', det.auth.spf)}
        ${authPill('DKIM', det.auth.dkim)}
        ${authPill('DMARC', det.auth.dmarc)}
      </div>
      ${ctiHtml}
      ${rulesHtml}
      ${snippetHtml}
      <div class="m-actions-grid">${acts.join('')}</div>
    `;
  } catch (e) {
    document.getElementById('shBody').innerHTML = '<div style="color:var(--err);">Network error fetching details.</div>';
  }
}

function closeSheet() {
  document.getElementById('detailBackdrop').classList.remove('open');
}

function renderHealthData(al, ti) {
  if (!CFG.isAdmin) return;
  const h = (al && al.health) ? al.health : {};
  const svc = h.services || {};
  const mq = h.mailq || {};
  const tls = h.tls || {};
  const dk = h.disk || {};
  const upd = h.updates || {};

  // Update top strip
  const mon = svc.total_monitored || 0;
  const dn = svc.down_count || 0;
  const hsSvc = document.getElementById('hsSvc');
  hsSvc.textContent = mon ? ((mon - dn) + '/' + mon) : '—';
  hsSvc.style.color = dn > 0 ? 'var(--err)' : 'var(--ok)';

  const hsQueue = document.getElementById('hsQueue');
  hsQueue.textContent = (mq.total !== undefined) ? mq.total : '—';
  hsQueue.style.color = (mq.status === 'critical') ? 'var(--err)' : (mq.status === 'warning' ? 'var(--warn)' : 'var(--ok)');

  // Summary box
  const sumEl = document.getElementById('healthSummary');
  if (sumEl) {
    sumEl.innerHTML = `
      <div class="m-row-item"><span>Postfix Queue</span><span><strong>${mq.total ?? '—'}</strong> (def: ${mq.deferred ?? 0})</span></div>
      <div class="m-row-item"><span>Disk Max Used</span><span><strong>${dk.max_used_pct ?? '—'}%</strong></span></div>
      <div class="m-row-item"><span>EFA-NG Version</span><span><code>${esc(upd.local_version || al.efa_version || '—')}</code> (latest: ${esc(upd.remote_version || '—')})</span></div>
      <div class="m-row-item"><span>Last Check</span><span style="font-size:12px; color:var(--muted);">${esc(h.checked_at || 'never')}</span></div>
    `;
  }

  // Services
  const svcEl = document.getElementById('healthServices');
  if (svcEl && Array.isArray(svc.services)) {
    svcEl.innerHTML = svc.services.map(s => {
      const pill = !s.monitored ? '<span class="m-pill m-pill-info">OFF</span>'
        : (s.ok ? '<span class="m-pill m-pill-ok">UP</span>' : '<span class="m-pill m-pill-err">DOWN</span>');
      return `<div class="m-row-item"><code>${esc(s.name)}</code>${pill}</div>`;
    }).join('');
  }

  // TLS
  const tlsEl = document.getElementById('healthCerts');
  if (tlsEl && Array.isArray(tls.certs)) {
    tlsEl.innerHTML = tls.certs.length ? tls.certs.map(c => {
      const cls = c.status === 'critical' ? 'm-pill-err' : (c.status === 'warning' ? 'm-pill-warn' : 'm-pill-ok');
      return `<div class="m-row-item"><div><strong>${esc(c.label)}</strong><div style="font-size:11px;color:var(--muted);">${esc(c.not_after)}</div></div><span class="m-pill ${cls}">${c.days_left !== null ? c.days_left + 'd' : '?'}</span></div>`;
    }).join('') : '<div style="color:var(--muted);font-size:13px;">No certificates found.</div>';
  }

  // CTI
  const ctiEl = document.getElementById('healthCti');
  if (ctiEl) {
    const lf = (ti && ti.local_feed) ? ti.local_feed : {};
    ctiEl.innerHTML = `
      <div class="m-row-item"><span>Mode</span><code>${esc((ti && ti.mode) || 'unknown')}</code></div>
      <div class="m-row-item"><span>Feed Signature</span>${(ti && ti.feed_signature_ok) ? '<span class="m-pill m-pill-ok">Ed25519 OK</span>' : '<span class="m-pill m-pill-warn">NOT SYNCED</span>'}</div>
      <div class="m-row-item"><span>Active Feed IPs</span><strong>${lf.total ?? 0}</strong></div>
    `;
  }
}

async function loadHealth() {
  if (!CFG.isAdmin) return;
  try {
    const r = await fetch('mobile.php?api=1&action=health', { credentials: 'same-origin' });
    const d = await r.json();
    if (d.ok) renderHealthData(d.alerts, d.threat_intel);
  } catch (e) {}
}

async function runHealthCheck() {
  const btn = document.getElementById('btnRunHealth');
  btn.disabled = true;
  btn.textContent = 'Running...';
  try {
    const r = await fetch('mobile.php?api=1', {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token: CFG.token, formtoken: CFG.formtoken, action: 'run_health_check' })
    });
    const d = await r.json();
    if (d.ok) {
      showToast('Health check updated', 'ok');
      renderHealthData(d.alerts, CFG.tiInit);
    } else {
      showToast(d.error || 'Health check failed', 'err');
    }
  } catch (e) {
    showToast('Network error', 'err');
  } finally {
    btn.disabled = false;
    btn.textContent = 'Run Check';
  }
}

// Initial load
if (CFG.isAdmin) renderHealthData(CFG.alertsInit, CFG.tiInit);
reloadMail();
</script>
</body>
</html>
<?php
dbclose();
