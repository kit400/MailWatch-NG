<?php

/*
 * MailWatch for MailScanner
 * Copyright (C) 2003-2026 MailWatch Team
 *
 * SASL Authentication & Virtual User Manager (Postfix + Dovecot Auth-Only)
 */

require_once __DIR__ . '/functions.php';
require __DIR__ . '/login.function.php';

// Only Administrators can manage SASL authentication and users
if ('A' !== ($_SESSION['user_type'] ?? 'U')) {
    header('Location: index.php');
    exit;
}

define('EFA_SASL_PENDING_PATH', '/var/lib/httpd/efa-sasl.pending.json');
define('EFA_SASL_STATUS_PATH', '/var/lib/httpd/efa-sasl.status.json');

function efa_sasl_read_status()
{
    if (!is_readable(EFA_SASL_STATUS_PATH)) {
        return null;
    }
    $raw = @file_get_contents(EFA_SASL_STATUS_PATH);
    if ($raw === false || $raw === '') {
        return null;
    }
    $data = json_decode($raw, true);
    return is_array($data) ? $data : null;
}

function efa_sasl_submit_action($action, array $payload = [])
{
    $reqId = bin2hex(random_bytes(8));
    $body = json_encode([
        'request_id' => $reqId,
        'action' => $action,
        'payload' => $payload,
    ], JSON_UNESCAPED_SLASHES) . "\n";

    $tmpPath = EFA_SASL_PENDING_PATH . '.tmp.' . getmypid() . '.' . $reqId;
    $oldUmask = umask(0077);
    $fp = @fopen($tmpPath, 'wb');
    umask($oldUmask);
    if ($fp === false) {
        return [
            'applied' => false,
            'ok' => false,
            'message' => 'Could not create pending request file in /var/lib/httpd/. Check directory permissions.',
            'status' => efa_sasl_read_status(),
        ];
    }
    @chmod($tmpPath, 0600);
    $written = fwrite($fp, $body);
    fclose($fp);

    if ($written === false || !@rename($tmpPath, EFA_SASL_PENDING_PATH)) {
        @unlink($tmpPath);
        return [
            'applied' => false,
            'ok' => false,
            'message' => 'Could not write pending request to ' . EFA_SASL_PENDING_PATH . '.',
            'status' => efa_sasl_read_status(),
        ];
    }

    // Wait up to 7 seconds for efa-sasl-apply.path -> efa-sasl-apply.service to process
    $applied = false;
    $statusData = null;
    for ($i = 0; $i < 35; $i++) {
        usleep(200000);
        clearstatcache(true, EFA_SASL_PENDING_PATH);
        clearstatcache(true, EFA_SASL_STATUS_PATH);
        if (!file_exists(EFA_SASL_PENDING_PATH)) {
            $statusData = efa_sasl_read_status();
            if (is_array($statusData) && (($statusData['last_request_id'] ?? '') === $reqId)) {
                $applied = true;
                break;
            }
        }
    }

    if ($statusData === null) {
        $statusData = efa_sasl_read_status();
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
        'message' => 'Request queued, but efa-sasl-apply.path did not respond in time. Verify with: systemctl status efa-sasl-apply.path',
        'status' => $statusData,
    ];
}

$message = '';
$messageType = 'success';
$status = efa_sasl_read_status();

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $action = (string)($_POST['action'] ?? '');
    if (false === checkFormToken('/sasl.php form token', $_POST['formtoken'] ?? '')) {
        $message = 'Security token invalid or expired. Please try again.';
        $messageType = 'error';
    } else {
        $adminUser = $_SESSION['myusername'] ?? 'admin';
        if ($action === 'refresh_status') {
            $res = efa_sasl_submit_action('refresh_status', []);
            $status = $res['status'] ?? $status;
            $message = htmlspecialchars($res['message']);
            $messageType = $res['ok'] ? 'success' : ($res['applied'] ? 'error' : 'warning');
        } elseif ($action === 'add_user') {
            $username = trim((string)($_POST['username'] ?? ''));
            $password = (string)($_POST['password'] ?? '');
            $comment = trim((string)($_POST['comment'] ?? ''));
            $senders = trim((string)($_POST['allowed_senders'] ?? ''));

            if (!preg_match('/^[a-zA-Z0-9][a-zA-Z0-9._@+\-]{1,127}$/', $username)) {
                $message = 'Invalid username. Use 2–128 characters (letters, digits, ., _, -, +, @).';
                $messageType = 'error';
            } elseif (strlen($password) < 8 || strlen($password) > 256) {
                $message = 'Password must be between 8 and 256 characters.';
                $messageType = 'error';
            } else {
                $res = efa_sasl_submit_action('add_user', [
                    'username' => $username,
                    'password' => $password,
                    'comment' => $comment,
                    'allowed_senders' => $senders,
                ]);
                $status = $res['status'] ?? $status;
                $message = htmlspecialchars($res['message']);
                $messageType = $res['ok'] ? 'success' : ($res['applied'] ? 'error' : 'warning');
                if ($res['ok']) {
                    audit_log('Added SASL user: ' . $username, $adminUser);
                }
            }
        } elseif ($action === 'edit_user') {
            $username = trim((string)($_POST['edit_username'] ?? ''));
            $password = (string)($_POST['edit_password'] ?? '');
            $comment = trim((string)($_POST['edit_comment'] ?? ''));
            $senders = trim((string)($_POST['edit_allowed_senders'] ?? ''));

            if ($username === '') {
                $message = 'Username is required.';
                $messageType = 'error';
            } elseif ($password !== '' && (strlen($password) < 8 || strlen($password) > 256)) {
                $message = 'New password must be between 8 and 256 characters (or leave empty to keep current password).';
                $messageType = 'error';
            } else {
                $payload = [
                    'username' => $username,
                    'comment' => $comment,
                    'allowed_senders' => $senders,
                ];
                if ($password !== '') {
                    $payload['password'] = $password;
                }
                $res = efa_sasl_submit_action('edit_user', $payload);
                $status = $res['status'] ?? $status;
                $message = htmlspecialchars($res['message']);
                $messageType = $res['ok'] ? 'success' : ($res['applied'] ? 'error' : 'warning');
                if ($res['ok']) {
                    audit_log('Updated SASL user: ' . $username . ($password !== '' ? ' (password changed)' : ''), $adminUser);
                }
            }
        } elseif ($action === 'toggle_user') {
            $username = trim((string)($_POST['target_username'] ?? ''));
            $newEnabled = ((string)($_POST['target_enabled'] ?? '0')) === '1';
            if ($username !== '') {
                $res = efa_sasl_submit_action('toggle_user', [
                    'username' => $username,
                    'enabled' => $newEnabled,
                ]);
                $status = $res['status'] ?? $status;
                $message = htmlspecialchars($res['message']);
                $messageType = $res['ok'] ? 'success' : ($res['applied'] ? 'error' : 'warning');
                if ($res['ok']) {
                    audit_log(($newEnabled ? 'Enabled' : 'Disabled') . ' SASL user: ' . $username, $adminUser);
                }
            }
        } elseif ($action === 'delete_user') {
            $username = trim((string)($_POST['target_username'] ?? ''));
            if ($username !== '') {
                $res = efa_sasl_submit_action('delete_user', ['username' => $username]);
                $status = $res['status'] ?? $status;
                $message = htmlspecialchars($res['message']);
                $messageType = $res['ok'] ? 'success' : ($res['applied'] ? 'error' : 'warning');
                if ($res['ok']) {
                    audit_log('Deleted SASL user: ' . $username, $adminUser);
                }
            }
        } elseif ($action === 'update_inbound_settings') {
            $subEnabled = isset($_POST['submission_enabled']);
            $p25Enabled = isset($_POST['port25_sasl_enabled']);
            $enforceSender = isset($_POST['enforce_sender_login']);
            $res = efa_sasl_submit_action('update_inbound_settings', [
                'submission_enabled' => $subEnabled,
                'port25_sasl_enabled' => $p25Enabled,
                'enforce_sender_login' => $enforceSender,
            ]);
            $status = $res['status'] ?? $status;
            $message = htmlspecialchars($res['message']);
            $messageType = $res['ok'] ? 'success' : ($res['applied'] ? 'error' : 'warning');
            if ($res['ok']) {
                audit_log(
                    sprintf(
                        'Updated inbound SASL settings (submission=%s, port25=%s, sender_match=%s)',
                        $subEnabled ? 'on' : 'off',
                        $p25Enabled ? 'on' : 'off',
                        $enforceSender ? 'on' : 'off'
                    ),
                    $adminUser
                );
            }
        } elseif ($action === 'update_outbound_settings') {
            $outEnabled = isset($_POST['outbound_enabled']);
            $relayhost = trim((string)($_POST['outbound_relayhost'] ?? ''));
            $outUser = trim((string)($_POST['outbound_username'] ?? ''));
            $outPass = (string)($_POST['outbound_password'] ?? '');
            $res = efa_sasl_submit_action('update_outbound_settings', [
                'outbound_enabled' => $outEnabled,
                'outbound_relayhost' => $relayhost,
                'outbound_username' => $outUser,
                'outbound_password' => $outPass,
            ]);
            $status = $res['status'] ?? $status;
            $message = htmlspecialchars($res['message']);
            $messageType = $res['ok'] ? 'success' : ($res['applied'] ? 'error' : 'warning');
            if ($res['ok']) {
                audit_log(
                    sprintf(
                        'Updated outbound smarthost SASL (enabled=%s, relayhost=%s)',
                        $outEnabled ? 'on' : 'off',
                        $relayhost !== '' ? $relayhost : 'none'
                    ),
                    $adminUser
                );
            }
        }
    }
}

$runtime = is_array($status['runtime'] ?? null) ? $status['runtime'] : [];
$settings = is_array($status['settings'] ?? null) ? $status['settings'] : [];
$users = is_array($status['users'] ?? null) ? $status['users'] : [];

$subEnabled = !empty($settings['submission_enabled']);
$p25Enabled = !empty($settings['port25_sasl_enabled']);
$enforceSender = !empty($settings['enforce_sender_login']);
$outEnabled = !empty($settings['outbound_enabled']);
$outRelay = (string)($settings['outbound_relayhost'] ?? '');
$outUser = (string)($settings['outbound_username'] ?? '');
$outHasPass = !empty($settings['outbound_has_password']);

$dovecotActive = !empty($runtime['dovecot_active']);
$postfixActive = !empty($runtime['postfix_active']);
$socketExists = !empty($runtime['socket_exists']);
$port587Open = !empty($runtime['port587_listening']);
$activeUsers = (int)($runtime['active_users'] ?? 0);
$totalUsers = (int)($runtime['total_users'] ?? count($users));

$formToken = generateFormToken('/sasl.php form token');
$serverHost = $_SERVER['SERVER_NAME'] ?? gethostname();

html_start('SASL Authentication & Users', 0, false, false);
?>

<style>
.sasl-summary-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(185px, 1fr));
    gap: 12px;
    margin-bottom: 18px;
}
.sasl-stat-box {
    background: var(--bg-card, #ffffff);
    border: 1px solid var(--border-color, #e2e8f0);
    border-radius: 10px;
    padding: 13px 15px;
    display: flex;
    flex-direction: column;
    gap: 4px;
}
.sasl-stat-label {
    font-size: 11px;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    color: var(--text-muted, #64748b);
    font-weight: 600;
}
.sasl-stat-val {
    font-size: 15px;
    font-weight: 700;
    color: var(--text-primary, #0f172a);
}
.sasl-stat-sub {
    font-size: 11px;
    color: var(--text-muted, #64748b);
}
.sasl-card {
    background: var(--bg-card, #ffffff);
    border: 1px solid var(--border-color, #e2e8f0);
    border-radius: 12px;
    padding: 18px 20px;
    margin-bottom: 18px;
}
.sasl-card-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    margin-bottom: 14px;
    padding-bottom: 10px;
    border-bottom: 1px solid var(--border-color, #e2e8f0);
}
.sasl-card-title {
    margin: 0;
    font-size: 16px;
    font-weight: 700;
    color: var(--text-primary, #0f172a);
}
.sasl-card-desc {
    margin: 2px 0 0 0;
    font-size: 12px;
    color: var(--text-muted, #64748b);
}
.sasl-pill {
    display: inline-block;
    padding: 2px 9px;
    border-radius: 999px;
    font-size: 11px;
    font-weight: 700;
}
.sasl-pill-ok { background: #dcfce7; color: #166534; }
.sasl-pill-err { background: #fee2e2; color: #991b1b; }
.sasl-pill-warn { background: #fef3c7; color: #92400e; }
.sasl-pill-muted { background: #e2e8f0; color: #475569; }
.sasl-form-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
    gap: 12px;
    margin-bottom: 12px;
}
.sasl-field label {
    display: block;
    font-size: 12px;
    font-weight: 600;
    color: var(--text-primary, #0f172a);
    margin-bottom: 4px;
}
.sasl-input {
    width: 100%;
    box-sizing: border-box;
    padding: 8px 10px;
    border: 1px solid var(--border-color, #cbd5e1);
    border-radius: 6px;
    background: var(--bg-input, #ffffff);
    color: var(--text-primary, #0f172a);
    font-size: 13px;
}
.sasl-input-mono {
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
}
.sasl-pw-row {
    display: flex;
    gap: 6px;
}
.sasl-pw-row input {
    flex: 1;
}
.sasl-btn {
    border: 1px solid transparent;
    border-radius: 7px;
    padding: 7px 13px;
    font-size: 12px;
    font-weight: 600;
    cursor: pointer;
    display: inline-flex;
    align-items: center;
    gap: 5px;
}
.sasl-btn-primary { background: #2563eb; color: #fff; }
.sasl-btn-primary:hover { background: #1d4ed8; }
.sasl-btn-secondary {
    background: var(--bg-subtle, #f1f5f9);
    color: var(--text-primary, #0f172a);
    border-color: var(--border-color, #cbd5e1);
}
.sasl-btn-secondary:hover { filter: brightness(0.96); }
.sasl-btn-warn { background: #f59e0b; color: #fff; }
.sasl-btn-warn:hover { background: #d97706; }
.sasl-btn-danger { background: #dc2626; color: #fff; }
.sasl-btn-danger:hover { background: #b91c1c; }
.sasl-btn-sm { padding: 4px 9px; font-size: 11px; }
.sasl-table {
    width: 100%;
    border-collapse: collapse;
    font-size: 13px;
}
.sasl-table th, .sasl-table td {
    padding: 10px 8px;
    border-bottom: 1px solid var(--border-color, #e2e8f0);
    text-align: left;
    vertical-align: middle;
}
.sasl-table th {
    font-size: 11px;
    text-transform: uppercase;
    letter-spacing: 0.04em;
    color: var(--text-muted, #64748b);
}
.sasl-actions {
    display: flex;
    gap: 6px;
    flex-wrap: wrap;
}
.sasl-toggle-row {
    display: flex;
    align-items: flex-start;
    gap: 10px;
    padding: 10px 12px;
    border: 1px solid var(--border-color, #e2e8f0);
    border-radius: 8px;
    margin-bottom: 10px;
    background: var(--bg-subtle, #f8fafc);
}
.sasl-toggle-row input[type="checkbox"] {
    margin-top: 3px;
    transform: scale(1.15);
}
.sasl-hint {
    font-size: 12px;
    color: var(--text-muted, #64748b);
    margin-top: 2px;
    line-height: 1.45;
}
.sasl-client-box {
    margin-top: 12px;
    padding: 12px 14px;
    border-radius: 8px;
    background: var(--bg-subtle, #f8fafc);
    border: 1px dashed var(--border-color, #cbd5e1);
    font-size: 12px;
    line-height: 1.6;
}
.sasl-add-box {
    padding: 14px;
    border-radius: 8px;
    background: var(--bg-subtle, #f8fafc);
    border: 1px dashed var(--border-color, #cbd5e1);
    margin-bottom: 16px;
}
.sasl-two-col {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(380px, 1fr));
    gap: 18px;
}
.sasl-modal-backdrop {
    display: none;
    position: fixed;
    inset: 0;
    background: rgba(15, 23, 42, 0.55);
    z-index: 9999;
    align-items: center;
    justify-content: center;
    padding: 16px;
}
.sasl-modal-backdrop.is-open { display: flex; }
.sasl-modal {
    background: var(--bg-card, #ffffff);
    border: 1px solid var(--border-color, #e2e8f0);
    border-radius: 12px;
    max-width: 480px;
    width: 100%;
    padding: 20px;
    box-shadow: 0 20px 50px rgba(0, 0, 0, 0.25);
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
            <div class="settings-header-icon">🔐</div>
            <div>
                <h2>SASL Authentication &amp; Virtual Users</h2>
                <p class="settings-subtitle">Manage Postfix Submission (587/TLS) authentication via Dovecot auth-only virtual users (SHA512-CRYPT) and outbound smarthost SASL.</p>
            </div>
        </div>
        <form method="post" action="sasl.php" style="margin: 0;">
            <input type="hidden" name="formtoken" value="<?php echo htmlspecialchars($formToken); ?>">
            <input type="hidden" name="action" value="refresh_status">
            <button type="submit" class="sasl-btn sasl-btn-secondary">↻ Refresh Status</button>
        </form>
    </div>

    <?php if (!empty($message)): ?>
        <div class="settings-alert settings-alert-<?php echo htmlspecialchars($messageType); ?>">
            <div><?php echo ($messageType === 'success' ? '✅ ' : ($messageType === 'warning' ? '⚠️ ' : '❌ ')) . $message; ?></div>
        </div>
    <?php endif; ?>

    <?php if ($status === null): ?>
        <div class="settings-alert settings-alert-warning">
            <div>⚠️ Status file <code>/var/lib/httpd/efa-sasl.status.json</code> has not been initialized yet. Run <code>sudo /usr/sbin/eFa-SASL --init-defaults</code> and ensure <code>efa-sasl-apply.path</code> is enabled.</div>
        </div>
    <?php endif; ?>

    <!-- Live Runtime KPI Cards -->
    <div class="sasl-summary-grid">
        <div class="sasl-stat-box">
            <span class="sasl-stat-label">Submission (587/TLS)</span>
            <span class="sasl-stat-val">
                <?php if ($subEnabled && $port587Open): ?>
                    <span class="sasl-pill sasl-pill-ok">ENABLED &amp; LISTENING</span>
                <?php elseif ($subEnabled): ?>
                    <span class="sasl-pill sasl-pill-warn">ENABLED (NOT LISTENING)</span>
                <?php else: ?>
                    <span class="sasl-pill sasl-pill-muted">DISABLED</span>
                <?php endif; ?>
            </span>
            <span class="sasl-stat-sub">STARTTLS required before AUTH</span>
        </div>

        <div class="sasl-stat-box">
            <span class="sasl-stat-label">Dovecot Auth Provider</span>
            <span class="sasl-stat-val">
                <?php if ($dovecotActive): ?>
                    <span class="sasl-pill sasl-pill-ok">ACTIVE</span>
                <?php else: ?>
                    <span class="sasl-pill sasl-pill-muted">STOPPED</span>
                <?php endif; ?>
            </span>
            <span class="sasl-stat-sub">Auth-only (0 IMAP/POP3 ports)</span>
        </div>

        <div class="sasl-stat-box">
            <span class="sasl-stat-label">Postfix Auth Socket</span>
            <span class="sasl-stat-val">
                <?php if ($socketExists): ?>
                    <span class="sasl-pill sasl-pill-ok">READY</span>
                <?php else: ?>
                    <span class="sasl-pill sasl-pill-muted">INACTIVE</span>
                <?php endif; ?>
            </span>
            <span class="sasl-stat-sub">private/auth (Postfix: <?php echo $postfixActive ? 'active' : 'stopped'; ?>)</span>
        </div>

        <div class="sasl-stat-box">
            <span class="sasl-stat-label">Virtual SASL Users</span>
            <span class="sasl-stat-val"><?php echo $activeUsers; ?> active / <?php echo $totalUsers; ?> total</span>
            <span class="sasl-stat-sub">SHA512-CRYPT passwd-file</span>
        </div>

        <div class="sasl-stat-box">
            <span class="sasl-stat-label">Port 25 SASL</span>
            <span class="sasl-stat-val">
                <?php if ($p25Enabled): ?>
                    <span class="sasl-pill sasl-pill-warn">ENABLED</span>
                <?php else: ?>
                    <span class="sasl-pill sasl-pill-muted">DISABLED</span>
                <?php endif; ?>
            </span>
            <span class="sasl-stat-sub">Sender match: <?php echo $enforceSender ? 'ON' : 'OFF'; ?></span>
        </div>

        <div class="sasl-stat-box">
            <span class="sasl-stat-label">Outbound Smarthost</span>
            <span class="sasl-stat-val">
                <?php if ($outEnabled): ?>
                    <span class="sasl-pill sasl-pill-ok">ENABLED</span>
                <?php else: ?>
                    <span class="sasl-pill sasl-pill-muted">DISABLED</span>
                <?php endif; ?>
            </span>
            <span class="sasl-stat-sub"><?php echo $outEnabled && $outRelay !== '' ? htmlspecialchars($outRelay) : 'Direct MX delivery'; ?></span>
        </div>
    </div>

    <!-- Card 1: Virtual SASL Users -->
    <div class="sasl-card">
        <div class="sasl-card-header">
            <div>
                <h3 class="sasl-card-title">SASL Virtual Users</h3>
                <p class="sasl-card-desc">Isolated SMTP credentials stored in <code>/etc/dovecot/efa-sasl-users</code> (no Linux system accounts created; PAM disabled).</p>
            </div>
            <?php if (!empty($status['updated_at'])): ?>
                <span class="sasl-stat-sub">Updated: <?php echo htmlspecialchars((string)$status['updated_at']); ?></span>
            <?php endif; ?>
        </div>

        <!-- Add User Form -->
        <form method="post" action="sasl.php" class="sasl-add-box" autocomplete="off">
            <input type="hidden" name="formtoken" value="<?php echo htmlspecialchars($formToken); ?>">
            <input type="hidden" name="action" value="add_user">
            <div style="font-weight: 700; font-size: 13px; margin-bottom: 10px;">➕ Add New SASL User</div>
            <div class="sasl-form-grid">
                <div class="sasl-field">
                    <label for="add_username">Username *</label>
                    <input type="text" id="add_username" name="username" class="sasl-input sasl-input-mono" placeholder="relay@example.com or scanner-01" required maxlength="128">
                </div>
                <div class="sasl-field">
                    <label for="add_password">Password * (min 8 chars)</label>
                    <div class="sasl-pw-row">
                        <input type="password" id="add_password" name="password" class="sasl-input sasl-input-mono" placeholder="Enter or generate password" required minlength="8" maxlength="256">
                        <button type="button" class="sasl-btn sasl-btn-secondary" title="Show/Hide" onclick="saslTogglePw('add_password')">👁</button>
                        <button type="button" class="sasl-btn sasl-btn-secondary" title="Generate strong password" onclick="saslGenPw('add_password')">🎲</button>
                        <button type="button" class="sasl-btn sasl-btn-secondary" title="Copy password" onclick="saslCopyPw('add_password', this)">📋</button>
                    </div>
                </div>
                <div class="sasl-field">
                    <label for="add_senders">Allowed Senders (optional)</label>
                    <input type="text" id="add_senders" name="allowed_senders" class="sasl-input sasl-input-mono" placeholder="noreply@example.com, @example.com">
                </div>
                <div class="sasl-field">
                    <label for="add_comment">Comment / Device</label>
                    <input type="text" id="add_comment" name="comment" class="sasl-input" placeholder="e.g. Office MFP / ERP App" maxlength="200">
                </div>
            </div>
            <button type="submit" class="sasl-btn sasl-btn-primary">Add SASL User</button>
        </form>

        <!-- Users Table -->
        <?php if (empty($users)): ?>
            <p class="sasl-hint" style="margin: 8px 0;">No SASL users configured yet. Add your first user above or via <code>eFa-Configure</code> → <em>Mail Settings → SASL Authentication &amp; User Management</em>.</p>
        <?php else: ?>
            <div style="overflow-x: auto;">
                <table class="sasl-table">
                    <thead>
                        <tr>
                            <th>Username</th>
                            <th>Status</th>
                            <th>Allowed Senders</th>
                            <th>Comment</th>
                            <th>Updated</th>
                            <th style="width: 240px;">Actions</th>
                        </tr>
                    </thead>
                    <tbody>
                        <?php foreach ($users as $u):
                            $uname = (string)($u['username'] ?? '');
                            $uEnabled = !empty($u['enabled']);
                            $uSendersArr = is_array($u['allowed_senders'] ?? null) ? $u['allowed_senders'] : [];
                            $uSendersStr = implode(', ', $uSendersArr);
                            $uComment = (string)($u['comment'] ?? '');
                            $uUpdated = (string)($u['updated_at'] ?? '');
                        ?>
                        <tr>
                            <td class="sasl-input-mono" style="font-weight: 600;"><?php echo htmlspecialchars($uname); ?></td>
                            <td>
                                <?php if ($uEnabled): ?>
                                    <span class="sasl-pill sasl-pill-ok">ACTIVE</span>
                                <?php else: ?>
                                    <span class="sasl-pill sasl-pill-muted">DISABLED</span>
                                <?php endif; ?>
                            </td>
                            <td class="sasl-input-mono" style="font-size: 12px;"><?php echo $uSendersStr !== '' ? htmlspecialchars($uSendersStr) : '<span style="color: var(--text-muted, #64748b);">(default)</span>'; ?></td>
                            <td><?php echo htmlspecialchars($uComment); ?></td>
                            <td style="font-size: 12px; color: var(--text-muted, #64748b);"><?php echo htmlspecialchars($uUpdated); ?></td>
                            <td>
                                <div class="sasl-actions">
                                    <button type="button" class="sasl-btn sasl-btn-secondary sasl-btn-sm"
                                        data-user="<?php echo htmlspecialchars($uname, ENT_QUOTES); ?>"
                                        data-senders="<?php echo htmlspecialchars($uSendersStr, ENT_QUOTES); ?>"
                                        data-comment="<?php echo htmlspecialchars($uComment, ENT_QUOTES); ?>"
                                        onclick="saslOpenEditModal(this)">🔑 Edit / PW</button>

                                    <form method="post" action="sasl.php" style="margin: 0; display: inline;">
                                        <input type="hidden" name="formtoken" value="<?php echo htmlspecialchars($formToken); ?>">
                                        <input type="hidden" name="action" value="toggle_user">
                                        <input type="hidden" name="target_username" value="<?php echo htmlspecialchars($uname); ?>">
                                        <input type="hidden" name="target_enabled" value="<?php echo $uEnabled ? '0' : '1'; ?>">
                                        <button type="submit" class="sasl-btn <?php echo $uEnabled ? 'sasl-btn-warn' : 'sasl-btn-primary'; ?> sasl-btn-sm">
                                            <?php echo $uEnabled ? 'Disable' : 'Enable'; ?>
                                        </button>
                                    </form>

                                    <form method="post" action="sasl.php" style="margin: 0; display: inline;" onsubmit="return confirm('Delete SASL user ' + <?php echo json_encode($uname); ?> + '?');">
                                        <input type="hidden" name="formtoken" value="<?php echo htmlspecialchars($formToken); ?>">
                                        <input type="hidden" name="action" value="delete_user">
                                        <input type="hidden" name="target_username" value="<?php echo htmlspecialchars($uname); ?>">
                                        <button type="submit" class="sasl-btn sasl-btn-danger sasl-btn-sm">Delete</button>
                                    </form>
                                </div>
                            </td>
                        </tr>
                        <?php endforeach; ?>
                    </tbody>
                </table>
            </div>
        <?php endif; ?>
    </div>

    <!-- Bottom Two-Column Grid: Inbound Settings & Outbound Smarthost -->
    <div class="sasl-two-col">
        <!-- Card 2: Inbound SASL Settings -->
        <div class="sasl-card">
            <div class="sasl-card-header">
                <div>
                    <h3 class="sasl-card-title">Inbound SASL (Submission &amp; Postfix)</h3>
                    <p class="sasl-card-desc">Control how authorized mail clients, scanners, and applications relay through EFA-NG.</p>
                </div>
            </div>

            <form method="post" action="sasl.php">
                <input type="hidden" name="formtoken" value="<?php echo htmlspecialchars($formToken); ?>">
                <input type="hidden" name="action" value="update_inbound_settings">

                <label class="sasl-toggle-row">
                    <input type="checkbox" name="submission_enabled" value="1" <?php echo $subEnabled ? 'checked' : ''; ?>>
                    <div>
                        <strong>Enable Submission Port 587 (STARTTLS + SASL)</strong>
                        <div class="sasl-hint">Recommended. Starts Dovecot in auth-only mode (0 IMAP/POP3 ports) and enables Postfix <code>submission</code> on TCP/587 with mandatory TLS encryption before authentication.</div>
                    </div>
                </label>

                <label class="sasl-toggle-row">
                    <input type="checkbox" name="enforce_sender_login" value="1" <?php echo $enforceSender ? 'checked' : ''; ?>>
                    <div>
                        <strong>Enforce Sender-Login Match (<code>reject_sender_login_mismatch</code>)</strong>
                        <div class="sasl-hint">Restricts each authenticated user to only send from their own email username or explicitly listed <em>Allowed Senders</em> (<code>lmdb:/etc/postfix/sasl_sender_login</code>).</div>
                    </div>
                </label>

                <label class="sasl-toggle-row">
                    <input type="checkbox" name="port25_sasl_enabled" value="1" <?php echo $p25Enabled ? 'checked' : ''; ?>>
                    <div>
                        <strong>Enable SASL on Port 25 (Legacy SMTP)</strong>
                        <div class="sasl-hint">Not recommended on public MX servers (exposes AUTH to brute-force scanners on port 25). Enable only for legacy devices that cannot use port 587.</div>
                    </div>
                </label>

                <button type="submit" class="sasl-btn sasl-btn-primary">Save Inbound Settings</button>
            </form>

            <div class="sasl-client-box">
                <strong>Client Configuration Reference:</strong><br>
                SMTP Server: <code><?php echo htmlspecialchars($serverHost); ?></code> &bull; Port: <code>587</code> &bull; Security: <code>STARTTLS</code> &bull; Auth: <code>PLAIN / LOGIN</code><br>
                <span style="color: var(--text-muted, #64748b);">Firewall note: If <code>eFa-Firewall</code> or <code>firewalld</code> is enabled, remember to allow TCP port <strong>587</strong> from your authorized client IPs/subnets.</span>
            </div>
        </div>

        <!-- Card 3: Outbound Smarthost SASL -->
        <div class="sasl-card">
            <div class="sasl-card-header">
                <div>
                    <h3 class="sasl-card-title">Outbound Smarthost SASL</h3>
                    <p class="sasl-card-desc">Authenticate EFA-NG as a client when relaying outbound mail via an upstream smarthost (<code>lmdb:/etc/postfix/sasl_passwd</code>, <code>0600</code>).</p>
                </div>
            </div>

            <form method="post" action="sasl.php" autocomplete="off">
                <input type="hidden" name="formtoken" value="<?php echo htmlspecialchars($formToken); ?>">
                <input type="hidden" name="action" value="update_outbound_settings">

                <label class="sasl-toggle-row">
                    <input type="checkbox" name="outbound_enabled" value="1" <?php echo $outEnabled ? 'checked' : ''; ?>>
                    <div>
                        <strong>Enable Outbound Smarthost SASL Authentication</strong>
                        <div class="sasl-hint">Sets Postfix <code>relayhost</code>, <code>smtp_sasl_auth_enable = yes</code>, and <code>smtp_sasl_password_maps = lmdb:/etc/postfix/sasl_passwd</code>.</div>
                    </div>
                </label>

                <div class="sasl-field" style="margin-bottom: 10px;">
                    <label for="outbound_relayhost">Relay Host</label>
                    <input type="text" id="outbound_relayhost" name="outbound_relayhost" class="sasl-input sasl-input-mono" value="<?php echo htmlspecialchars($outRelay); ?>" placeholder="[smtp.example.com]:587">
                </div>

                <div class="sasl-field" style="margin-bottom: 10px;">
                    <label for="outbound_username">Smarthost Username</label>
                    <input type="text" id="outbound_username" name="outbound_username" class="sasl-input sasl-input-mono" value="<?php echo htmlspecialchars($outUser); ?>" placeholder="smtp-user@example.com">
                </div>

                <div class="sasl-field" style="margin-bottom: 14px;">
                    <label for="outbound_password">
                        Smarthost Password
                        <?php if ($outHasPass): ?>
                            <span class="sasl-pill sasl-pill-ok" style="margin-left: 6px;">Stored</span>
                        <?php endif; ?>
                    </label>
                    <div class="sasl-pw-row">
                        <input type="password" id="outbound_password" name="outbound_password" class="sasl-input sasl-input-mono" placeholder="<?php echo $outHasPass ? 'Leave blank to keep existing password' : 'Enter smarthost password'; ?>">
                        <button type="button" class="sasl-btn sasl-btn-secondary" title="Show/Hide" onclick="saslTogglePw('outbound_password')">👁</button>
                    </div>
                </div>

                <button type="submit" class="sasl-btn sasl-btn-primary">Save Outbound Settings</button>
            </form>
        </div>
    </div>
</div>

<!-- Edit User / Change Password Modal -->
<div id="saslEditModal" class="sasl-modal-backdrop" onclick="if (event.target === this) saslCloseEditModal();">
    <div class="sasl-modal">
        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 14px;">
            <h3 style="margin: 0; font-size: 16px;">Edit SASL User: <span id="editModalTitle" class="sasl-input-mono"></span></h3>
            <button type="button" class="sasl-btn sasl-btn-secondary sasl-btn-sm" onclick="saslCloseEditModal()">✕</button>
        </div>
        <form method="post" action="sasl.php" autocomplete="off">
            <input type="hidden" name="formtoken" value="<?php echo htmlspecialchars($formToken); ?>">
            <input type="hidden" name="action" value="edit_user">
            <input type="hidden" id="edit_username" name="edit_username" value="">

            <div class="sasl-field" style="margin-bottom: 12px;">
                <label for="edit_password">New Password (leave blank to keep current)</label>
                <div class="sasl-pw-row">
                    <input type="password" id="edit_password" name="edit_password" class="sasl-input sasl-input-mono" placeholder="Leave blank to keep unchanged" maxlength="256">
                    <button type="button" class="sasl-btn sasl-btn-secondary" title="Show/Hide" onclick="saslTogglePw('edit_password')">👁</button>
                    <button type="button" class="sasl-btn sasl-btn-secondary" title="Generate strong password" onclick="saslGenPw('edit_password')">🎲</button>
                    <button type="button" class="sasl-btn sasl-btn-secondary" title="Copy password" onclick="saslCopyPw('edit_password', this)">📋</button>
                </div>
            </div>

            <div class="sasl-field" style="margin-bottom: 12px;">
                <label for="edit_allowed_senders">Allowed Senders (comma-separated)</label>
                <input type="text" id="edit_allowed_senders" name="edit_allowed_senders" class="sasl-input sasl-input-mono" placeholder="user@example.com, @example.com">
            </div>

            <div class="sasl-field" style="margin-bottom: 16px;">
                <label for="edit_comment">Comment / Device</label>
                <input type="text" id="edit_comment" name="edit_comment" class="sasl-input" maxlength="200">
            </div>

            <div style="display: flex; justify-content: flex-end; gap: 8px;">
                <button type="button" class="sasl-btn sasl-btn-secondary" onclick="saslCloseEditModal()">Cancel</button>
                <button type="submit" class="sasl-btn sasl-btn-primary">Save Changes</button>
            </div>
        </form>
    </div>
</div>

<script>
function saslTogglePw(id) {
    var el = document.getElementById(id);
    if (!el) return;
    el.type = (el.type === 'password') ? 'text' : 'password';
}

function saslGenPw(id) {
    var el = document.getElementById(id);
    if (!el) return;
    var lowers = 'abcdefghijklmnopqrstuvwxyz';
    var uppers = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
    var digits = '0123456789';
    var syms = '!@#$%^&*-_=+';
    var all = lowers + uppers + digits + syms;
    var buf = new Uint32Array(20);
    window.crypto.getRandomValues(buf);
    var chars = [
        lowers[buf[0] % lowers.length],
        uppers[buf[1] % uppers.length],
        digits[buf[2] % digits.length],
        syms[buf[3] % syms.length]
    ];
    for (var i = 4; i < 20; i++) {
        chars.push(all[buf[i] % all.length]);
    }
    // Fisher-Yates shuffle
    var shuf = new Uint32Array(chars.length);
    window.crypto.getRandomValues(shuf);
    for (var j = chars.length - 1; j > 0; j--) {
        var k = shuf[j] % (j + 1);
        var tmp = chars[j];
        chars[j] = chars[k];
        chars[k] = tmp;
    }
    el.value = chars.join('');
    el.type = 'text';
}

function saslCopyPw(id, btn) {
    var el = document.getElementById(id);
    if (!el || !el.value) return;
    if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(el.value).then(function() {
            var old = btn.textContent;
            btn.textContent = '✓';
            setTimeout(function() { btn.textContent = old; }, 1200);
        });
    }
}

function saslOpenEditModal(btn) {
    document.getElementById('editModalTitle').textContent = btn.getAttribute('data-user') || '';
    document.getElementById('edit_username').value = btn.getAttribute('data-user') || '';
    document.getElementById('edit_allowed_senders').value = btn.getAttribute('data-senders') || '';
    document.getElementById('edit_comment').value = btn.getAttribute('data-comment') || '';
    var pw = document.getElementById('edit_password');
    pw.value = '';
    pw.type = 'password';
    document.getElementById('saslEditModal').classList.add('is-open');
}

function saslCloseEditModal() {
    document.getElementById('saslEditModal').classList.remove('is-open');
}
</script>

<?php
html_end();
dbclose();
