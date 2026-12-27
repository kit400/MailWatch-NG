<?php

/*
 * MailWatch for MailScanner
 * Copyright (C) 2003-2026 MailWatch Team
 *
 * DCC (Distributed Checksum Clearinghouses) Management UI
 * Privilege-separated via /var/lib/httpd/efa-dcc.pending.json + efa-dcc-apply.path
 */

require_once __DIR__ . '/functions.php';
require __DIR__ . '/login.function.php';

// Only Administrators can manage DCC settings
if ('A' !== ($_SESSION['user_type'] ?? 'U')) {
    header('Location: index.php');
    exit;
}

define('EFA_DCC_PENDING_PATH', '/var/lib/httpd/efa-dcc.pending.json');
define('EFA_DCC_STATUS_PATH', '/var/lib/httpd/efa-dcc.status.json');

function efa_dcc_read_status()
{
    if (!is_readable(EFA_DCC_STATUS_PATH)) {
        return null;
    }
    $raw = @file_get_contents(EFA_DCC_STATUS_PATH);
    if ($raw === false || $raw === '') {
        return null;
    }
    $data = json_decode($raw, true);
    return is_array($data) ? $data : null;
}

function efa_dcc_submit_action($action, array $payload = [], $maxWaitCycles = 60)
{
    $reqId = bin2hex(random_bytes(8));
    $body = json_encode([
        'request_id' => $reqId,
        'action' => $action,
        'payload' => $payload,
    ], JSON_UNESCAPED_SLASHES) . "\n";

    $tmpPath = EFA_DCC_PENDING_PATH . '.tmp.' . getmypid() . '.' . $reqId;
    $oldUmask = umask(0077);
    $fp = @fopen($tmpPath, 'wb');
    umask($oldUmask);
    if ($fp === false) {
        return [
            'applied' => false,
            'ok' => false,
            'message' => 'Could not create pending request file in /var/lib/httpd/.',
            'status' => efa_dcc_read_status(),
        ];
    }
    @chmod($tmpPath, 0600);
    $written = fwrite($fp, $body);
    fclose($fp);

    if ($written === false || !@rename($tmpPath, EFA_DCC_PENDING_PATH)) {
        @unlink($tmpPath);
        return [
            'applied' => false,
            'ok' => false,
            'message' => 'Could not write pending request to ' . EFA_DCC_PENDING_PATH . '.',
            'status' => efa_dcc_read_status(),
        ];
    }

    // Wait up to ~12-20 seconds (lint + mailscanner reload can take several seconds)
    $applied = false;
    $statusData = null;
    for ($i = 0; $i < $maxWaitCycles; $i++) {
        usleep(250000);
        clearstatcache(true, EFA_DCC_PENDING_PATH);
        clearstatcache(true, EFA_DCC_STATUS_PATH);
        if (!file_exists(EFA_DCC_PENDING_PATH)) {
            $statusData = efa_dcc_read_status();
            if (is_array($statusData) && (($statusData['last_request_id'] ?? '') === $reqId)) {
                $applied = true;
                break;
            }
        }
    }

    if ($statusData === null) {
        $statusData = efa_dcc_read_status();
    }

    if ($applied && is_array($statusData)) {
        if (!empty($statusData['last_ok'])) {
            return [
                'applied' => true,
                'ok' => true,
                'message' => (string)($statusData['last_message'] ?? 'Operation completed successfully.'),
                'status' => $statusData,
            ];
        }
        return [
            'applied' => true,
            'ok' => false,
            'message' => (string)($statusData['last_error'] ?? 'Backend reported an error.'),
            'status' => $statusData,
        ];
    }

    return [
        'applied' => false,
        'ok' => false,
        'message' => 'Request queued, but efa-dcc-apply.path is still applying or not active. Check: systemctl status efa-dcc-apply.path',
        'status' => $statusData,
    ];
}

$message = '';
$messageType = 'success';
$status = efa_dcc_read_status();

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $action = (string)($_POST['action'] ?? '');
    if (false === checkFormToken('/dcc.php form token', $_POST['formtoken'] ?? '')) {
        $message = 'Security token invalid or expired. Please try again.';
        $messageType = 'error';
    } else {
        $adminUser = $_SESSION['myusername'] ?? 'admin';
        if ($action === 'refresh_status') {
            $res = efa_dcc_submit_action('refresh_status', [], 40);
            $status = $res['status'] ?? $status;
            $message = htmlspecialchars($res['message']);
            $messageType = $res['ok'] ? 'success' : ($res['applied'] ? 'error' : 'warning');
        } elseif ($action === 'test_dcc') {
            $res = efa_dcc_submit_action('test_dcc', [], 80);
            $status = $res['status'] ?? $status;
            $message = htmlspecialchars($res['message']);
            $messageType = $res['ok'] ? 'success' : ($res['applied'] ? 'error' : 'warning');
        } elseif ($action === 'clean_logs') {
            $res = efa_dcc_submit_action('clean_logs', [], 40);
            $status = $res['status'] ?? $status;
            $message = htmlspecialchars($res['message']);
            $messageType = $res['ok'] ? 'success' : ($res['applied'] ? 'error' : 'warning');
            if ($res['ok']) {
                audit_log('Cleaned /var/dcc/log dump files', $adminUser);
            }
        } elseif ($action === 'update_settings') {
            $enabled = isset($_POST['dcc_enabled']);
            $timeout = max(3, min(30, (int)($_POST['dcc_timeout'] ?? 10)));
            $logAt = strtoupper(trim((string)($_POST['dcc_log_at'] ?? 'NEVER')));
            $addHeader = isset($_POST['dcc_add_header']);
            $poolMode = ((string)($_POST['pool_mode'] ?? 'default') === 'custom') ? 'custom' : 'default';
            $customHost = trim((string)($_POST['custom_host'] ?? ''));
            $customCid = trim((string)($_POST['custom_client_id'] ?? ''));
            $customPw = (string)($_POST['custom_password'] ?? '');

            $res = efa_dcc_submit_action('update_settings', [
                'enabled' => $enabled,
                'dcc_timeout' => $timeout,
                'dcc_log_at' => $logAt,
                'dcc_add_header' => $addHeader,
                'pool_mode' => $poolMode,
                'custom_host' => $customHost,
                'custom_client_id' => $customCid,
                'custom_password' => $customPw,
            ], 80);
            $status = $res['status'] ?? $status;
            $message = htmlspecialchars($res['message']);
            $messageType = $res['ok'] ? 'success' : ($res['applied'] ? 'error' : 'warning');
            if ($res['ok']) {
                audit_log(
                    sprintf(
                        'Updated DCC settings (enabled=%s, timeout=%ds, log_at=%s, pool=%s)',
                        $enabled ? 'on' : 'off',
                        $timeout,
                        $logAt,
                        $poolMode
                    ),
                    $adminUser
                );
            }
        } elseif ($action === 'update_scores') {
            $rawScores = $_POST['scores'] ?? [];
            $cleanScores = [];
            if (is_array($rawScores)) {
                foreach ($rawScores as $k => $v) {
                    if (is_numeric($v)) {
                        $cleanScores[(string)$k] = round(max(-10.0, min(15.0, (float)$v)), 2);
                    }
                }
            }
            $res = efa_dcc_submit_action('update_scores', ['scores' => $cleanScores], 80);
            $status = $res['status'] ?? $status;
            $message = htmlspecialchars($res['message']);
            $messageType = $res['ok'] ? 'success' : ($res['applied'] ? 'error' : 'warning');
            if ($res['ok']) {
                audit_log('Updated DCC & Digest SpamAssassin scores', $adminUser);
            }
        } elseif ($action === 'add_whitelist') {
            $wlType = trim((string)($_POST['wl_type'] ?? 'ip'));
            $wlValue = trim((string)($_POST['wl_value'] ?? ''));
            $wlComment = trim((string)($_POST['wl_comment'] ?? ''));
            $res = efa_dcc_submit_action('add_whitelist', [
                'type' => $wlType,
                'value' => $wlValue,
                'comment' => $wlComment,
            ], 60);
            $status = $res['status'] ?? $status;
            $message = htmlspecialchars($res['message']);
            $messageType = $res['ok'] ? 'success' : ($res['applied'] ? 'error' : 'warning');
            if ($res['ok']) {
                audit_log("Added DCC whitelist entry ({$wlType}: {$wlValue})", $adminUser);
            }
        } elseif ($action === 'delete_whitelist') {
            $wlType = trim((string)($_POST['target_type'] ?? ''));
            $wlValue = trim((string)($_POST['target_value'] ?? ''));
            $res = efa_dcc_submit_action('delete_whitelist', [
                'type' => $wlType,
                'value' => $wlValue,
            ], 60);
            $status = $res['status'] ?? $status;
            $message = htmlspecialchars($res['message']);
            $messageType = $res['ok'] ? 'success' : ($res['applied'] ? 'error' : 'warning');
            if ($res['ok']) {
                audit_log("Removed DCC whitelist entry ({$wlType}: {$wlValue})", $adminUser);
            }
        }
    }
}

$runtime = is_array($status['runtime'] ?? null) ? $status['runtime'] : [];
$settings = is_array($status['settings'] ?? null) ? $status['settings'] : [];
$servers = is_array($status['servers'] ?? null) ? $status['servers'] : [];
$rules = is_array($status['rules'] ?? null) ? $status['rules'] : [];
$whitelist = is_array($status['whitelist'] ?? null) ? $status['whitelist'] : [];
$lastTest = is_array($status['last_test'] ?? null) ? $status['last_test'] : null;

$adccActive = !empty($runtime['adcc_active']);
$pluginEnabled = !empty($runtime['plugin_enabled']);
$socketExists = !empty($runtime['socket_exists']);
$logFiles = (int)($runtime['log_files'] ?? 0);
$logBytes = (int)($runtime['log_bytes'] ?? 0);
$workingServers = (int)($runtime['working_servers'] ?? 0);
$totalServers = (int)($runtime['total_servers'] ?? 0);
$avgRtt = $runtime['average_ms'] ?? null;

$dccEnabled = isset($settings['enabled']) ? !empty($settings['enabled']) : ($adccActive && $pluginEnabled);
$dccTimeout = (int)($settings['dcc_timeout'] ?? 10);
$dccLogAt = (string)($settings['dcc_log_at'] ?? 'NEVER');
$dccAddHeader = !empty($settings['dcc_add_header']);
$poolMode = (string)($settings['pool_mode'] ?? 'default');
$customHost = (string)($settings['custom_host'] ?? '');
$customCid = (string)($settings['custom_client_id'] ?? '');
$customHasPw = !empty($settings['custom_has_password']);

$formToken = generateFormToken('/dcc.php form token');

$wlTypeLabels = [
    'ip' => 'IP / CIDR',
    'env_from' => 'Envelope From',
    'from' => 'Header From',
    'env_to' => 'Envelope To',
    'mail_host' => 'Mail Host / Domain',
    'list_id' => 'List-ID Header',
];

html_start('DCC Management', 0, false, false);
?>

<style>
.dcc-summary-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(185px, 1fr));
    gap: 12px;
    margin-bottom: 18px;
}
.dcc-stat-box {
    background: var(--bg-card, #ffffff);
    border: 1px solid var(--border-color, #e2e8f0);
    border-radius: 10px;
    padding: 13px 15px;
    display: flex;
    flex-direction: column;
    gap: 4px;
}
.dcc-stat-label {
    font-size: 11px;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    color: var(--text-muted, #64748b);
    font-weight: 600;
}
.dcc-stat-val {
    font-size: 15px;
    font-weight: 700;
    color: var(--text-primary, #0f172a);
}
.dcc-stat-sub {
    font-size: 11px;
    color: var(--text-muted, #64748b);
}
.dcc-card {
    background: var(--bg-card, #ffffff);
    border: 1px solid var(--border-color, #e2e8f0);
    border-radius: 12px;
    padding: 18px 20px;
    margin-bottom: 18px;
}
.dcc-card-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 10px;
    margin-bottom: 14px;
    padding-bottom: 10px;
    border-bottom: 1px solid var(--border-color, #e2e8f0);
}
.dcc-card-title {
    margin: 0;
    font-size: 16px;
    font-weight: 700;
    color: var(--text-primary, #0f172a);
}
.dcc-card-desc {
    margin: 2px 0 0 0;
    font-size: 12px;
    color: var(--text-muted, #64748b);
}
.dcc-pill {
    display: inline-block;
    padding: 2px 9px;
    border-radius: 999px;
    font-size: 11px;
    font-weight: 700;
}
.dcc-pill-ok { background: #dcfce7; color: #166534; }
.dcc-pill-err { background: #fee2e2; color: #991b1b; }
.dcc-pill-warn { background: #fef3c7; color: #92400e; }
.dcc-pill-info { background: #dbeafe; color: #1e40af; }
.dcc-pill-muted { background: #e2e8f0; color: #475569; }
.dcc-btn {
    border: 1px solid transparent;
    border-radius: 7px;
    padding: 7px 13px;
    font-size: 12px;
    font-weight: 600;
    cursor: pointer;
    display: inline-flex;
    align-items: center;
    gap: 5px;
    text-decoration: none;
}
.dcc-btn-primary { background: #2563eb; color: #fff; }
.dcc-btn-primary:hover { background: #1d4ed8; }
.dcc-btn-teal { background: #0f766e; color: #fff; }
.dcc-btn-teal:hover { background: #115e59; }
.dcc-btn-secondary {
    background: var(--bg-subtle, #f1f5f9);
    color: var(--text-primary, #0f172a);
    border-color: var(--border-color, #cbd5e1);
}
.dcc-btn-danger { background: #dc2626; color: #fff; }
.dcc-btn-sm { padding: 4px 9px; font-size: 11px; }
.dcc-table {
    width: 100%;
    border-collapse: collapse;
    font-size: 13px;
}
.dcc-table th, .dcc-table td {
    padding: 9px 8px;
    border-bottom: 1px solid var(--border-color, #e2e8f0);
    text-align: left;
    vertical-align: middle;
}
.dcc-table th {
    font-size: 11px;
    text-transform: uppercase;
    letter-spacing: 0.04em;
    color: var(--text-muted, #64748b);
}
.dcc-input {
    width: 100%;
    box-sizing: border-box;
    padding: 7px 10px;
    border: 1px solid var(--border-color, #cbd5e1);
    border-radius: 6px;
    background: var(--bg-input, #ffffff);
    color: var(--text-primary, #0f172a);
    font-size: 13px;
}
.dcc-input-mono {
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
}
.dcc-score-input {
    width: 82px;
    padding: 5px 7px;
    border: 1px solid var(--border-color, #cbd5e1);
    border-radius: 6px;
    background: var(--bg-input, #ffffff);
    color: var(--text-primary, #0f172a);
    font-weight: 700;
    font-size: 13px;
    text-align: right;
}
.dcc-two-col {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(400px, 1fr));
    gap: 18px;
}
.dcc-toggle-row {
    display: flex;
    align-items: flex-start;
    gap: 10px;
    padding: 10px 12px;
    border: 1px solid var(--border-color, #e2e8f0);
    border-radius: 8px;
    margin-bottom: 10px;
    background: var(--bg-subtle, #f8fafc);
}
.dcc-toggle-row input[type="checkbox"] {
    margin-top: 3px;
    transform: scale(1.15);
}
.dcc-hint {
    font-size: 12px;
    color: var(--text-muted, #64748b);
    margin-top: 2px;
    line-height: 1.45;
}
.dcc-field label {
    display: block;
    font-size: 12px;
    font-weight: 600;
    color: var(--text-primary, #0f172a);
    margin-bottom: 4px;
}
.dcc-grid-2 {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(190px, 1fr));
    gap: 10px;
    margin-bottom: 12px;
}
.dcc-grid-3 {
    display: grid;
    grid-template-columns: 1.1fr 1.6fr 1.6fr auto;
    gap: 10px;
    align-items: end;
    padding: 12px;
    border-radius: 8px;
    background: var(--bg-subtle, #f8fafc);
    border: 1px dashed var(--border-color, #cbd5e1);
    margin-bottom: 14px;
}
.settings-alert-warning {
    background: #fffbeb;
    border: 1px solid #f59e0b;
    color: #92400e;
}
</style>

<div class="settings-container">
    <div class="settings-header" style="justify-content: space-between; flex-wrap: wrap; gap: 12px;">
        <div style="display: flex; align-items: center; gap: 14px;">
            <div class="settings-header-icon">🧪</div>
            <div>
                <h2>DCC (Distributed Checksum Clearinghouses) Management</h2>
                <p class="settings-subtitle">Control <code>adcc.service</code> (<code>dccifd</code>), SpamAssassin DCC/Digest scoring, server pool selection, and local <code>/var/dcc/whiteclnt</code> exclusions.</p>
            </div>
        </div>
        <div style="display: flex; gap: 8px; flex-wrap: wrap;">
            <a href="rep_dcc_stats.php" class="dcc-btn dcc-btn-primary">📊 Effectiveness Stats</a>
            <form method="post" action="dcc.php" style="margin: 0;">
                <input type="hidden" name="formtoken" value="<?php echo htmlspecialchars($formToken); ?>">
                <input type="hidden" name="action" value="test_dcc">
                <button type="submit" class="dcc-btn dcc-btn-teal">🔍 Test DCC Live</button>
            </form>
            <form method="post" action="dcc.php" style="margin: 0;">
                <input type="hidden" name="formtoken" value="<?php echo htmlspecialchars($formToken); ?>">
                <input type="hidden" name="action" value="refresh_status">
                <button type="submit" class="dcc-btn dcc-btn-secondary">↻ Refresh Status</button>
            </form>
        </div>
    </div>

    <?php if (!empty($message)): ?>
        <div class="settings-alert settings-alert-<?php echo htmlspecialchars($messageType); ?>">
            <div><?php echo ($messageType === 'success' ? '✅ ' : ($messageType === 'warning' ? '⚠️ ' : '❌ ')) . $message; ?></div>
        </div>
    <?php endif; ?>

    <?php if ($status === null): ?>
        <div class="settings-alert settings-alert-warning">
            <div>⚠️ Status file <code>/var/lib/httpd/efa-dcc.status.json</code> has not been initialized yet. Run <code>sudo /usr/sbin/eFa-DCC --init-defaults</code> and ensure <code>efa-dcc-apply.path</code> is active.</div>
        </div>
    <?php endif; ?>

    <!-- KPI Cards -->
    <div class="dcc-summary-grid">
        <div class="dcc-stat-box">
            <span class="dcc-stat-label">DCC Service (adcc)</span>
            <span class="dcc-stat-val">
                <?php if ($adccActive && $pluginEnabled): ?>
                    <span class="dcc-pill dcc-pill-ok">ACTIVE</span>
                <?php elseif ($adccActive || $pluginEnabled): ?>
                    <span class="dcc-pill dcc-pill-warn">PARTIAL</span>
                <?php else: ?>
                    <span class="dcc-pill dcc-pill-muted">DISABLED</span>
                <?php endif; ?>
            </span>
            <span class="dcc-stat-sub">SA Plugin: <?php echo $pluginEnabled ? 'loaded' : 'disabled'; ?></span>
        </div>

        <div class="dcc-stat-box">
            <span class="dcc-stat-label">dccifd UNIX Socket</span>
            <span class="dcc-stat-val">
                <?php if ($socketExists): ?>
                    <span class="dcc-pill dcc-pill-ok">READY</span>
                <?php else: ?>
                    <span class="dcc-pill dcc-pill-muted">MISSING</span>
                <?php endif; ?>
            </span>
            <span class="dcc-stat-sub">/var/dcc/dccifd (timeout: <?php echo $dccTimeout; ?>s)</span>
        </div>

        <div class="dcc-stat-box">
            <span class="dcc-stat-label">Working DCC Servers</span>
            <span class="dcc-stat-val">
                <?php if ($workingServers > 0): ?>
                    <span class="dcc-pill dcc-pill-ok"><?php echo $workingServers; ?> / <?php echo $totalServers; ?> OK</span>
                <?php else: ?>
                    <span class="dcc-pill dcc-pill-err">0 / <?php echo $totalServers; ?></span>
                <?php endif; ?>
            </span>
            <span class="dcc-stat-sub">Avg RTT: <?php echo $avgRtt !== null ? ($avgRtt . ' ms') : 'N/A'; ?> (UDP 6277)</span>
        </div>

        <div class="dcc-stat-box">
            <span class="dcc-stat-label">Message Dump Logs</span>
            <span class="dcc-stat-val" style="display:flex; align-items:center; justify-content:space-between; gap:6px;">
                <span><?php echo number_format($logFiles); ?> files</span>
                <?php if ($logFiles > 0): ?>
                    <form method="post" action="dcc.php" style="margin:0;">
                        <input type="hidden" name="formtoken" value="<?php echo htmlspecialchars($formToken); ?>">
                        <input type="hidden" name="action" value="clean_logs">
                        <button type="submit" class="dcc-btn dcc-btn-secondary dcc-btn-sm">🧹 Clean</button>
                    </form>
                <?php endif; ?>
            </span>
            <span class="dcc-stat-sub">DCCIFD_LOG_AT=<?php echo htmlspecialchars($dccLogAt); ?> &bull; <?php echo round($logBytes / 1024, 1); ?> KB</span>
        </div>

        <div class="dcc-stat-box">
            <span class="dcc-stat-label">Server Pool</span>
            <span class="dcc-stat-val"><?php echo $poolMode === 'custom' ? 'Custom Server' : 'Public Pool'; ?></span>
            <span class="dcc-stat-sub"><?php echo $poolMode === 'custom' && $customHost !== '' ? htmlspecialchars($customHost) : 'dcc1..5.dcc-servers.net'; ?></span>
        </div>

        <div class="dcc-stat-box">
            <span class="dcc-stat-label">Local Whitelist</span>
            <span class="dcc-stat-val"><?php echo count($whitelist); ?> entries</span>
            <span class="dcc-stat-sub">/var/dcc/whiteclnt (managed)</span>
        </div>
    </div>

    <?php if ($lastTest !== null): ?>
        <div class="settings-alert <?php echo !empty($lastTest['ok']) ? 'settings-alert-success' : 'settings-alert-error'; ?>" style="margin-bottom: 18px;">
            <div>
                <strong>Last Live DCC Test (<?php echo htmlspecialchars((string)($lastTest['tested_at'] ?? '')); ?>):</strong>
                <?php echo !empty($lastTest['ok']) ? '✅ ' : '❌ '; ?>
                <?php echo htmlspecialchars((string)($lastTest['detail'] ?? '')); ?>
                <?php if (!empty($lastTest['header'])): ?>
                    <br><code style="font-size: 12px;"><?php echo htmlspecialchars((string)$lastTest['header']); ?></code>
                    <span style="font-size: 11.5px; opacity: 0.85;">(<?php echo (int)($lastTest['latency_ms'] ?? 0); ?> ms)</span>
                <?php endif; ?>
            </div>
        </div>
    <?php endif; ?>

    <!-- Top Two Columns: Service Settings + Score Tuning -->
    <div class="dcc-two-col">
        <!-- Card 1: Service & Pool Settings -->
        <div class="dcc-card">
            <div class="dcc-card-header">
                <div>
                    <h3 class="dcc-card-title">DCC Service &amp; Server Pool</h3>
                    <p class="dcc-card-desc">Manages <code>adcc.service</code>, <code>/var/dcc/dcc_conf</code>, <code>v310.pre</code>, and <code>spamassassin.conf</code>.</p>
                </div>
            </div>

            <form method="post" action="dcc.php" autocomplete="off">
                <input type="hidden" name="formtoken" value="<?php echo htmlspecialchars($formToken); ?>">
                <input type="hidden" name="action" value="update_settings">

                <label class="dcc-toggle-row">
                    <input type="checkbox" name="dcc_enabled" value="1" <?php echo $dccEnabled ? 'checked' : ''; ?>>
                    <div>
                        <strong>Enable DCC Bulk Mail Checking</strong>
                        <div class="dcc-hint">Runs <code>adcc.service</code> (<code>dccifd</code>) and loads <code>Mail::SpamAssassin::Plugin::DCC</code>. Requires outbound UDP port <code>6277</code>.</div>
                    </div>
                </label>

                <div class="dcc-grid-2">
                    <div class="dcc-field">
                        <label for="dcc_timeout">SpamAssassin Timeout (sec)</label>
                        <input type="number" id="dcc_timeout" name="dcc_timeout" class="dcc-input" min="3" max="30" value="<?php echo $dccTimeout; ?>">
                    </div>
                    <div class="dcc-field">
                        <label for="dcc_log_at">Message Dump Logging (<code>DCCIFD_LOG_AT</code>)</label>
                        <select id="dcc_log_at" name="dcc_log_at" class="dcc-input">
                            <?php
                            $logOpts = [
                                'NEVER' => 'NEVER (Recommended — no body dumps)',
                                'MANY' => 'MANY (Bulk messages only)',
                                '50' => '50+ copies',
                                '20' => '20+ copies',
                                '5' => '5+ copies (Legacy default — high disk I/O)',
                            ];
                            foreach ($logOpts as $lv => $ll) {
                                $sel = ($dccLogAt === $lv) ? ' selected' : '';
                                echo '<option value="' . htmlspecialchars($lv) . '"' . $sel . '>' . htmlspecialchars($ll) . '</option>';
                            }
                            ?>
                        </select>
                    </div>
                </div>

                <label class="dcc-toggle-row">
                    <input type="checkbox" name="dcc_add_header" value="1" <?php echo $dccAddHeader ? 'checked' : ''; ?>>
                    <div>
                        <strong>Add <code>X-DCC-*-Metrics</code> Header to Messages</strong>
                        <div class="dcc-hint">Optional diagnostic header visible in message source (*View Mail*). Disabled by default for cleaner headers.</div>
                    </div>
                </label>

                <div class="dcc-field" style="margin-bottom: 10px;">
                    <label for="pool_mode">DCC Server Pool</label>
                    <select id="pool_mode" name="pool_mode" class="dcc-input" onchange="dccToggleCustomPool(this.value)">
                        <option value="default" <?php echo $poolMode === 'default' ? 'selected' : ''; ?>>Default Public Pool (dcc1..5.dcc-servers.net, anonymous, up to ~100k/day)</option>
                        <option value="custom" <?php echo $poolMode === 'custom' ? 'selected' : ''; ?>>Custom / Commercial DCC Server (Private ID &amp; Password)</option>
                    </select>
                </div>

                <div id="dccCustomPoolBox" style="display: <?php echo $poolMode === 'custom' ? 'block' : 'none'; ?>; padding: 12px; border-radius: 8px; background: var(--bg-subtle, #f8fafc); border: 1px dashed var(--border-color, #cbd5e1); margin-bottom: 12px;">
                    <div class="dcc-field" style="margin-bottom: 8px;">
                        <label for="custom_host">Custom Server Hostname or IP *</label>
                        <input type="text" id="custom_host" name="custom_host" class="dcc-input dcc-input-mono" value="<?php echo htmlspecialchars($customHost); ?>" placeholder="dcc.example.com">
                    </div>
                    <div class="dcc-grid-2" style="margin-bottom: 0;">
                        <div class="dcc-field">
                            <label for="custom_client_id">Client ID (optional)</label>
                            <input type="text" id="custom_client_id" name="custom_client_id" class="dcc-input dcc-input-mono" value="<?php echo htmlspecialchars($customCid); ?>" placeholder="e.g. 12345">
                        </div>
                        <div class="dcc-field">
                            <label for="custom_password">Client Password <?php echo $customHasPw ? '<span class="dcc-pill dcc-pill-ok">Stored</span>' : ''; ?></label>
                            <input type="password" id="custom_password" name="custom_password" class="dcc-input dcc-input-mono" placeholder="<?php echo $customHasPw ? 'Leave blank to keep stored' : 'Enter password'; ?>">
                        </div>
                    </div>
                </div>

                <button type="submit" class="dcc-btn dcc-btn-primary">Save &amp; Apply DCC Settings</button>
            </form>
        </div>

        <!-- Card 2: SpamAssassin Score Tuning -->
        <div class="dcc-card">
            <div class="dcc-card-header">
                <div>
                    <h3 class="dcc-card-title">SpamAssassin DCC &amp; Digest Scores</h3>
                    <p class="dcc-card-desc">Written to <code>/etc/mail/spamassassin/98_efa_dcc_tuning.cf</code> with automatic <code>spamassassin --lint</code> validation &amp; rollback.</p>
                </div>
                <div style="display: flex; gap: 6px;">
                    <button type="button" class="dcc-btn dcc-btn-secondary dcc-btn-sm" onclick="dccApplyPreset('recommended')">⭐ EFA-NG Recommended</button>
                    <button type="button" class="dcc-btn dcc-btn-secondary dcc-btn-sm" onclick="dccApplyPreset('default')">↺ SA Defaults</button>
                </div>
            </div>

            <form method="post" action="dcc.php">
                <input type="hidden" name="formtoken" value="<?php echo htmlspecialchars($formToken); ?>">
                <input type="hidden" name="action" value="update_scores">

                <table class="dcc-table" style="margin-bottom: 14px;">
                    <thead>
                        <tr>
                            <th>Rule</th>
                            <th>Description</th>
                            <th style="width: 95px; text-align: right;">Score</th>
                        </tr>
                    </thead>
                    <tbody>
                        <?php foreach ($rules as $r):
                            $rn = (string)$r['rule'];
                            $sc = (float)$r['score'];
                            $rec = (float)$r['recommended'];
                            $def = (float)$r['sa_default'];
                        ?>
                        <tr>
                            <td class="dcc-input-mono" style="font-weight: 700; font-size: 12px;"><?php echo htmlspecialchars($rn); ?></td>
                            <td>
                                <div style="font-size: 12px;"><?php echo htmlspecialchars((string)$r['description']); ?></div>
                                <div style="font-size: 10.5px; color: var(--text-muted, #64748b);">Recommended: <?php echo sprintf('%.2f', $rec); ?> &bull; SA Default: <?php echo sprintf('%.2f', $def); ?></div>
                            </td>
                            <td style="text-align: right;">
                                <input type="number" step="0.05" min="-10" max="15"
                                       class="dcc-score-input"
                                       name="scores[<?php echo htmlspecialchars($rn); ?>]"
                                       data-rec="<?php echo sprintf('%.2f', $rec); ?>"
                                       data-def="<?php echo sprintf('%.2f', $def); ?>"
                                       value="<?php echo sprintf('%.2f', $sc); ?>">
                            </td>
                        </tr>
                        <?php endforeach; ?>
                    </tbody>
                </table>

                <button type="submit" class="dcc-btn dcc-btn-primary">Save &amp; Validate Scores (SA Lint)</button>
            </form>
        </div>
    </div>

    <!-- Card 3: Local DCC Whitelist (/var/dcc/whiteclnt) -->
    <div class="dcc-card">
        <div class="dcc-card-header">
            <div>
                <h3 class="dcc-card-title">Local DCC Whitelist (<code>/var/dcc/whiteclnt</code>)</h3>
                <p class="dcc-card-desc">Exclude trusted IPs, newsletters, monitoring alerts, or DMARC report relays from <code>DCC_CHECK</code> without disabling DCC globally.</p>
            </div>
        </div>

        <form method="post" action="dcc.php" class="dcc-grid-3" autocomplete="off">
            <input type="hidden" name="formtoken" value="<?php echo htmlspecialchars($formToken); ?>">
            <input type="hidden" name="action" value="add_whitelist">

            <div class="dcc-field">
                <label for="wl_type">Match Type</label>
                <select id="wl_type" name="wl_type" class="dcc-input">
                    <?php foreach ($wlTypeLabels as $tk => $tl): ?>
                        <option value="<?php echo htmlspecialchars($tk); ?>"><?php echo htmlspecialchars($tl); ?></option>
                    <?php endforeach; ?>
                </select>
            </div>
            <div class="dcc-field">
                <label for="wl_value">Value *</label>
                <input type="text" id="wl_value" name="wl_value" class="dcc-input dcc-input-mono" placeholder="e.g. 203.0.113.10 or mail.example.com" required maxlength="254">
            </div>
            <div class="dcc-field">
                <label for="wl_comment">Comment (optional)</label>
                <input type="text" id="wl_comment" name="wl_comment" class="dcc-input" placeholder="e.g. Trusted newsletter / Monitoring" maxlength="160">
            </div>
            <div>
                <button type="submit" class="dcc-btn dcc-btn-primary">➕ Add Entry</button>
            </div>
        </form>

        <?php if (empty($whitelist)): ?>
            <p class="dcc-hint" style="margin: 6px 0;">No custom DCC whitelist entries configured yet.</p>
        <?php else: ?>
            <table class="dcc-table">
                <thead>
                    <tr>
                        <th style="width: 150px;">Type</th>
                        <th>Value</th>
                        <th>Comment</th>
                        <th style="width: 165px;">Added</th>
                        <th style="width: 90px;">Action</th>
                    </tr>
                </thead>
                <tbody>
                    <?php foreach ($whitelist as $w):
                        $wt = (string)($w['type'] ?? '');
                        $wv = (string)($w['value'] ?? '');
                    ?>
                    <tr>
                        <td><span class="dcc-pill dcc-pill-info"><?php echo htmlspecialchars($wlTypeLabels[$wt] ?? $wt); ?></span></td>
                        <td class="dcc-input-mono" style="font-weight: 600;"><?php echo htmlspecialchars($wv); ?></td>
                        <td><?php echo htmlspecialchars((string)($w['comment'] ?? '')); ?></td>
                        <td style="font-size: 11.5px; color: var(--text-muted, #64748b);"><?php echo htmlspecialchars((string)($w['added_at'] ?? '')); ?></td>
                        <td>
                            <form method="post" action="dcc.php" style="margin: 0;" onsubmit="return confirm('Remove whitelist entry?');">
                                <input type="hidden" name="formtoken" value="<?php echo htmlspecialchars($formToken); ?>">
                                <input type="hidden" name="action" value="delete_whitelist">
                                <input type="hidden" name="target_type" value="<?php echo htmlspecialchars($wt); ?>">
                                <input type="hidden" name="target_value" value="<?php echo htmlspecialchars($wv); ?>">
                                <button type="submit" class="dcc-btn dcc-btn-danger dcc-btn-sm">Delete</button>
                            </form>
                        </td>
                    </tr>
                    <?php endforeach; ?>
                </tbody>
            </table>
        <?php endif; ?>
    </div>

    <!-- Card 4: Live DCC Servers (cdcc info) -->
    <div class="dcc-card">
        <div class="dcc-card-header">
            <div>
                <h3 class="dcc-card-title">Live DCC Servers (<code>cdcc info</code>)</h3>
                <p class="dcc-card-desc">Real-time reachability, RTT latency, and active server selection from <code>/var/dcc/map</code>.</p>
            </div>
            <?php if (!empty($status['updated_at'])): ?>
                <span class="dcc-stat-sub">Updated: <?php echo htmlspecialchars((string)$status['updated_at']); ?></span>
            <?php endif; ?>
        </div>

        <?php if (empty($servers)): ?>
            <p class="dcc-hint">No DCC servers reported by <code>cdcc info</code>. <?php echo !empty($status['cdcc_error']) ? htmlspecialchars((string)$status['cdcc_error']) : ''; ?></p>
        <?php else: ?>
            <div style="overflow-x: auto;">
                <table class="dcc-table">
                    <thead>
                        <tr>
                            <th>Pool</th>
                            <th>Server IP</th>
                            <th>Name / ID</th>
                            <th>Status</th>
                            <th style="text-align: right;">OK %</th>
                            <th style="text-align: right;">RTT (ms)</th>
                            <th style="text-align: right;">Queue (ms)</th>
                        </tr>
                    </thead>
                    <tbody>
                        <?php foreach ($servers as $srv):
                            $ok = !empty($srv['working']);
                            $sel = !empty($srv['selected']);
                        ?>
                        <tr>
                            <td class="dcc-input-mono" style="font-size: 12px;"><?php echo htmlspecialchars((string)($srv['pool'] ?? '')); ?></td>
                            <td class="dcc-input-mono" style="font-weight: <?php echo $sel ? '700' : '500'; ?>;">
                                <?php echo htmlspecialchars((string)($srv['ip'] ?? '')); ?>
                                <?php if ($sel): ?>
                                    <span class="dcc-pill dcc-pill-info" style="margin-left: 4px;">PRIMARY</span>
                                <?php endif; ?>
                            </td>
                            <td style="font-size: 12px;">
                                <?php echo htmlspecialchars((string)($srv['name'] ?? '')); ?>
                                <?php if (!empty($srv['server_id'])): ?>
                                    <span style="color: var(--text-muted, #64748b);">(ID <?php echo htmlspecialchars((string)$srv['server_id']); ?>)</span>
                                <?php endif; ?>
                            </td>
                            <td>
                                <?php if ($ok): ?>
                                    <span class="dcc-pill dcc-pill-ok">WORKING</span>
                                <?php else: ?>
                                    <span class="dcc-pill dcc-pill-muted">NOT ANSWERING</span>
                                <?php endif; ?>
                            </td>
                            <td style="text-align: right;"><?php echo $ok ? ((int)$srv['ok_pct'] . '%') : '—'; ?></td>
                            <td style="text-align: right; font-weight: <?php echo $ok ? '600' : '400'; ?>;"><?php echo $srv['rtt_ms'] !== null ? number_format((float)$srv['rtt_ms'], 1) : '—'; ?></td>
                            <td style="text-align: right;"><?php echo $srv['queue_ms'] !== null ? (int)$srv['queue_ms'] : '—'; ?></td>
                        </tr>
                        <?php endforeach; ?>
                    </tbody>
                </table>
            </div>
        <?php endif; ?>
    </div>
</div>

<script>
function dccToggleCustomPool(val) {
    var box = document.getElementById('dccCustomPoolBox');
    if (box) box.style.display = (val === 'custom') ? 'block' : 'none';
}

function dccApplyPreset(mode) {
    var inputs = document.querySelectorAll('.dcc-score-input');
    for (var i = 0; i < inputs.length; i++) {
        var val = (mode === 'recommended') ? inputs[i].getAttribute('data-rec') : inputs[i].getAttribute('data-def');
        if (val !== null) inputs[i].value = val;
    }
}
</script>

<?php
html_end();
dbclose();
