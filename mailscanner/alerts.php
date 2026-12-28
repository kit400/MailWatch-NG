<?php

/*
 * MailWatch for MailScanner / EFA-NG
 * Copyright (C) 2026 EFA-NG Project (https://efa-ng.space.ua)
 *
 * Admin Alerting & Health Monitor UI (Telegram Bot / Webhook / Email)
 * Privilege-separated via systemd path activation (zero sudo, SELinux Enforcing)
 */

require_once __DIR__ . '/functions.php';
require __DIR__ . '/login.function.php';

if ('A' !== ($_SESSION['user_type'] ?? '')) {
    header('Location: login.php');
    exit;
}

define('EFA_ALERTS_PENDING', '/var/lib/httpd/efa-alerts.pending.json');
define('EFA_ALERTS_STATUS', '/var/lib/httpd/efa-alerts.status.json');

function alerts_read_status(): array
{
    if (!is_readable(EFA_ALERTS_STATUS)) {
        return [];
    }
    $raw = @file_get_contents(EFA_ALERTS_STATUS);
    if ($raw === false) {
        return [];
    }
    $dec = json_decode($raw, true);
    return is_array($dec) ? $dec : [];
}

function alerts_dispatch_action(string $action, array $payload = [], int $timeoutSec = 20): array
{
    $reqId = bin2hex(random_bytes(8));
    $body = json_encode([
        'request_id' => $reqId,
        'action' => $action,
        'payload' => $payload,
        'requested_at' => gmdate('c'),
    ], JSON_UNESCAPED_SLASHES);

    $tmp = EFA_ALERTS_PENDING . '.tmp.' . $reqId;
    $oldUmask = umask(0077);
    $okWrite = @file_put_contents($tmp, $body);
    umask($oldUmask);

    if ($okWrite === false || !@rename($tmp, EFA_ALERTS_PENDING)) {
        @unlink($tmp);
        return ['ok' => false, 'message' => 'Failed to write request to /var/lib/httpd/efa-alerts.pending.json. Check permissions.'];
    }

    $deadline = microtime(true) + $timeoutSec;
    while (microtime(true) < $deadline) {
        usleep(150000);
        $st = alerts_read_status();
        if (($st['last_request_id'] ?? '') === $reqId) {
            return [
                'ok' => !empty($st['last_ok']),
                'message' => (string)($st['last_message'] ?? 'Operation completed.'),
                'status' => $st,
            ];
        }
    }

    return [
        'ok' => false,
        'message' => 'Request queued, but efa-alerts-apply.path did not respond within ' . $timeoutSec . 's. Verify systemd unit is active.',
        'status' => alerts_read_status(),
    ];
}

$flashSuccess = '';
$flashError = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (false === checkToken($_POST['token'] ?? '') || false === checkFormToken('/alerts.php token', $_POST['formtoken'] ?? '')) {
        header('Location: login.php?error=pagetimeout');
        exit;
    }

    $act = (string)($_POST['alert_action'] ?? '');
    if ($act === 'update_settings') {
        $unitsRaw = isset($_POST['svc_units']) && is_array($_POST['svc_units']) ? $_POST['svc_units'] : [];
        $units = array_values(array_map('strval', $unitsRaw));

        $payload = [
            'enabled' => isset($_POST['alerts_enabled']),
            'hostname_label' => trim((string)($_POST['hostname_label'] ?? '')),
            'cooldown_minutes' => (int)($_POST['cooldown_minutes'] ?? 60),
            'critical_cooldown_minutes' => (int)($_POST['critical_cooldown_minutes'] ?? 15),
            'send_recovery' => isset($_POST['send_recovery']),
            'channels' => [
                'telegram' => [
                    'enabled' => isset($_POST['tg_enabled']),
                    'bot_token' => trim((string)($_POST['tg_bot_token'] ?? '')),
                    'clear_token' => isset($_POST['tg_clear_token']),
                    'chat_id' => trim((string)($_POST['tg_chat_id'] ?? '')),
                    'thread_id' => trim((string)($_POST['tg_thread_id'] ?? '')),
                ],
                'webhook' => [
                    'enabled' => isset($_POST['wh_enabled']),
                    'url' => trim((string)($_POST['wh_url'] ?? '')),
                    'preset' => (string)($_POST['wh_preset'] ?? 'generic'),
                    'secret' => trim((string)($_POST['wh_secret'] ?? '')),
                    'clear_secret' => isset($_POST['wh_clear_secret']),
                    'auth_header' => trim((string)($_POST['wh_auth_header'] ?? '')),
                    'clear_auth_header' => isset($_POST['wh_clear_auth_header']),
                ],
                'email' => [
                    'enabled' => isset($_POST['email_enabled']),
                    'to' => trim((string)($_POST['email_to'] ?? '')),
                    'from' => trim((string)($_POST['email_from'] ?? '')),
                ],
            ],
            'checks' => [
                'services' => [
                    'enabled' => isset($_POST['chk_services_enabled']),
                    'units' => $units,
                    'check_dccifd' => isset($_POST['chk_dccifd']),
                ],
                'mailq' => [
                    'enabled' => isset($_POST['chk_mailq_enabled']),
                    'warn_count' => (int)($_POST['mailq_warn'] ?? 50),
                    'crit_count' => (int)($_POST['mailq_crit'] ?? 200),
                    'deferred_age_warn_min' => (int)($_POST['mailq_age_warn'] ?? 120),
                ],
                'tls' => [
                    'enabled' => isset($_POST['chk_tls_enabled']),
                    'warn_days' => (int)($_POST['tls_warn_days'] ?? 14),
                    'crit_days' => (int)($_POST['tls_crit_days'] ?? 5),
                ],
                'spam_storm' => [
                    'enabled' => isset($_POST['chk_spam_enabled']),
                    'window_minutes' => (int)($_POST['spam_window'] ?? 60),
                    'min_spam_count' => (int)($_POST['spam_min_count'] ?? 50),
                    'spam_rate_pct' => (float)($_POST['spam_rate_pct'] ?? 70.0),
                    'spike_multiplier' => (float)($_POST['spam_spike_mult'] ?? 3.0),
                    'virus_count_crit' => (int)($_POST['virus_crit'] ?? 5),
                ],
                'disk' => [
                    'enabled' => isset($_POST['chk_disk_enabled']),
                    'warn_pct' => (int)($_POST['disk_warn_pct'] ?? 85),
                    'crit_pct' => (int)($_POST['disk_crit_pct'] ?? 95),
                ],
                'updates' => [
                    'enabled' => isset($_POST['chk_updates_enabled']),
                    'check_interval_hours' => (int)($_POST['updates_interval_h'] ?? 6),
                ],
            ],
        ];
        $res = alerts_dispatch_action('update_settings', $payload);
        if ($res['ok']) {
            $flashSuccess = $res['message'];
            audit_log('Updated Admin Alerts & Health Monitor settings');
        } else {
            $flashError = $res['message'];
        }
    } elseif ($act === 'run_check_now') {
        $res = alerts_dispatch_action('run_check_now', [], 25);
        if ($res['ok']) {
            $flashSuccess = $res['message'];
        } else {
            $flashError = $res['message'];
        }
    } elseif ($act === 'test_channel') {
        $ch = (string)($_POST['test_target'] ?? 'all');
        $res = alerts_dispatch_action('test_channel', ['channel' => $ch], 20);
        if ($res['ok']) {
            $flashSuccess = 'Test alert dispatched: ' . $res['message'];
            audit_log('Sent test admin alert via ' . $ch);
        } else {
            $flashError = 'Test alert failed: ' . $res['message'];
        }
    } elseif ($act === 'clear_history') {
        $res = alerts_dispatch_action('clear_history');
        if ($res['ok']) {
            $flashSuccess = $res['message'];
        } else {
            $flashError = $res['message'];
        }
    }
}

$status = alerts_read_status();
$cfg = is_array($status['config'] ?? null) ? $status['config'] : [];
$health = is_array($status['health'] ?? null) ? $status['health'] : [];
$history = is_array($status['history'] ?? null) ? $status['history'] : [];
$activeAlerts = is_array($status['active_alerts'] ?? null) ? $status['active_alerts'] : [];

$chTg = $cfg['channels']['telegram'] ?? [];
$chWh = $cfg['channels']['webhook'] ?? [];
$chEm = $cfg['channels']['email'] ?? [];
$chkSvc = $cfg['checks']['services'] ?? [];
$chkMq = $cfg['checks']['mailq'] ?? [];
$chkTls = $cfg['checks']['tls'] ?? [];
$chkSpam = $cfg['checks']['spam_storm'] ?? [];
$chkDisk = $cfg['checks']['disk'] ?? [];
$chkUpd = $cfg['checks']['updates'] ?? [];

$hSvc = $health['services'] ?? [];
$hMq = $health['mailq'] ?? [];
$hTls = $health['tls'] ?? [];
$hSpam = $health['spam_storm'] ?? [];
$hDisk = $health['disk'] ?? [];
$hUpd = $health['updates'] ?? [];

$token = (string)($_SESSION['token'] ?? '');
$formToken = generateFormToken('/alerts.php token');

html_start('Admin Alerts & Health Monitor', 0, false, false);

function alerts_status_color(string $st): string
{
    switch ($st) {
        case 'critical': return '#dc2626';
        case 'warning':  return '#d97706';
        case 'info':     return '#2563eb';
        case 'resolved': return '#059669';
        case 'ok':       return '#059669';
        default:         return '#64748b';
    }
}

function alerts_pill(string $st, string $label = ''): string
{
    $lbl = $label !== '' ? $label : strtoupper($st);
    $map = [
        'ok'       => 'background:#dcfce7;color:#166534;',
        'resolved' => 'background:#dcfce7;color:#166534;',
        'warning'  => 'background:#fef3c7;color:#92400e;',
        'critical' => 'background:#fee2e2;color:#991b1b;',
        'info'     => 'background:#dbeafe;color:#1e40af;',
        'update'   => 'background:#dbeafe;color:#1e40af;',
    ];
    $css = $map[$st] ?? 'background:#f1f5f9;color:#475569;';
    return '<span style="display:inline-block;padding:2px 8px;border-radius:999px;font-size:10.5px;font-weight:700;' . $css . '">' . htmlspecialchars($lbl) . '</span>';
}
?>

<style>
.al-wrap { max-width: 1360px; margin: 14px auto; padding: 0 12px; }
.al-header {
    display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px;
    background: var(--bg-card, #fff); border: 1px solid var(--border-color, #e2e8f0);
    border-radius: 10px; padding: 14px 18px; margin-bottom: 14px;
}
.al-kpi-grid {
    display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr));
    gap: 12px; margin-bottom: 16px;
}
.al-kpi {
    background: var(--bg-card, #fff); border: 1px solid var(--border-color, #e2e8f0);
    border-radius: 10px; padding: 13px 15px; display: flex; flex-direction: column; gap: 4px;
}
.al-kpi-lbl { font-size: 11px; text-transform: uppercase; letter-spacing: 0.04em; color: var(--text-muted, #64748b); font-weight: 700; display:flex; justify-content:space-between; align-items:center; }
.al-kpi-val { font-size: 21px; font-weight: 700; color: var(--text-primary, #0f172a); line-height: 1.2; }
.al-kpi-sub { font-size: 11.5px; color: var(--text-muted, #64748b); }
.al-grid-3 { display: grid; grid-template-columns: repeat(auto-fit, minmax(340px, 1fr)); gap: 14px; margin-bottom: 16px; }
.al-grid-2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(420px, 1fr)); gap: 14px; margin-bottom: 16px; }
.al-card {
    background: var(--bg-card, #fff); border: 1px solid var(--border-color, #e2e8f0);
    border-radius: 10px; padding: 16px 18px;
}
.al-card h3 { margin: 0 0 10px 0; font-size: 14.5px; font-weight: 700; color: var(--text-primary, #0f172a); display:flex; align-items:center; justify-content:space-between; gap:8px; }
.al-field { margin-bottom: 10px; }
.al-field label { display: block; font-size: 12px; font-weight: 600; color: var(--text-secondary, #334155); margin-bottom: 4px; }
.al-field input[type="text"], .al-field input[type="password"], .al-field input[type="number"], .al-field input[type="url"], .al-field select {
    width: 100%; box-sizing: border-box; padding: 7px 10px; border: 1px solid #cbd5e1;
    border-radius: 6px; font-size: 12.5px; background: var(--bg-input, #fff); color: var(--text-primary, #0f172a);
}
.al-row { display: grid; grid-template-columns: repeat(auto-fit, minmax(120px, 1fr)); gap: 10px; }
.al-btn {
    display: inline-flex; align-items: center; gap: 6px; padding: 7px 14px; border-radius: 7px;
    border: none; cursor: pointer; font-size: 12.5px; font-weight: 600; text-decoration: none;
}
.al-btn-primary { background: #2563eb; color: #fff; }
.al-btn-primary:hover { background: #1d4ed8; }
.al-btn-secondary { background: #f1f5f9; color: #1e293b; border: 1px solid #cbd5e1; }
.al-btn-secondary:hover { background: #e2e8f0; }
.al-btn-danger { background: #fee2e2; color: #991b1b; border: 1px solid #fecaca; }
.al-svc-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(175px, 1fr)); gap: 6px; margin-top: 8px; }
.al-svc-item {
    display: flex; align-items: center; justify-content: space-between; gap: 6px;
    padding: 5px 8px; border-radius: 6px; border: 1px solid #e2e8f0; font-size: 11.5px;
    background: var(--bg-subtle, #f8fafc);
}
.al-flash-ok { background:#ecfdf5; border:1px solid #a7f3d0; color:#065f46; padding:10px 14px; border-radius:8px; margin-bottom:14px; font-size:13px; font-weight:600; }
.al-flash-err { background:#fef2f2; border:1px solid #fecaca; color:#991b1b; padding:10px 14px; border-radius:8px; margin-bottom:14px; font-size:13px; font-weight:600; }
.al-table { width: 100%; border-collapse: collapse; font-size: 12px; }
.al-table th, .al-table td { padding: 7px 9px; border-bottom: 1px solid #e2e8f0; text-align: left; }
.al-table th { font-size: 11px; text-transform: uppercase; color: #64748b; background: #f8fafc; }
.al-hint { font-size: 11px; color: #64748b; margin-top: 3px; }
</style>

<div class="al-wrap">

  <!-- Header Bar -->
  <div class="al-header">
    <div>
      <h2 style="margin:0; font-size:18px; display:flex; align-items:center; gap:8px;">
        <span>Admin Alerts &amp; Health Monitor</span>
        <?php echo mw_new_badge('6.2.0'); ?>
      </h2>
      <div style="font-size:12px; color:#64748b; margin-top:3px;">
        Proactive Telegram Bot, Webhook (Slack/Discord/Teams/JSON), and Email alerting for critical services, Postfix queue, TLS certificates, spam/virus storms, disk usage, and EFA-NG updates.
      </div>
    </div>
    <div style="display:flex; align-items:center; gap:8px; flex-wrap:wrap;">
      <span style="font-size:12px; color:#64748b;">
        5-min Timer: <?php echo !empty($status['timer_active']) ? alerts_pill('ok', 'ACTIVE') : alerts_pill('warning', 'INACTIVE'); ?>
      </span>
      <?php if (!empty($health['checked_at'])): ?>
        <span style="font-size:11.5px; color:#64748b;">Last Check: <code><?php echo htmlspecialchars((string)$health['checked_at']); ?></code></span>
      <?php endif; ?>
      <form method="POST" style="margin:0;">
        <input type="hidden" name="token" value="<?php echo htmlspecialchars($token); ?>">
        <input type="hidden" name="formtoken" value="<?php echo htmlspecialchars($formToken); ?>">
        <input type="hidden" name="alert_action" value="run_check_now">
        <button type="submit" class="al-btn al-btn-primary">Run Health Check Now</button>
      </form>
    </div>
  </div>

  <?php if ($flashSuccess !== ''): ?>
    <div class="al-flash-ok"><?php echo htmlspecialchars($flashSuccess); ?></div>
  <?php endif; ?>
  <?php if ($flashError !== ''): ?>
    <div class="al-flash-err"><?php echo htmlspecialchars($flashError); ?></div>
  <?php endif; ?>

  <?php if (empty($status)): ?>
    <div class="al-flash-err">Status file <code>/var/lib/httpd/efa-alerts.status.json</code> not initialized yet. Run <code>eFa-Alerts --init-defaults</code> and enable <code>efa-alerts-apply.path</code>.</div>
  <?php endif; ?>

  <!-- Live Health KPI Cards -->
  <div class="al-kpi-grid">
    <div class="al-kpi">
      <div class="al-kpi-lbl">
        <span>Critical Services</span>
        <?php echo alerts_pill((string)($hSvc['status'] ?? 'ok')); ?>
      </div>
      <div class="al-kpi-val" style="color:<?php echo alerts_status_color((string)($hSvc['status'] ?? 'ok')); ?>;">
        <?php
        $mon = (int)($hSvc['total_monitored'] ?? 0);
        $dn = (int)($hSvc['down_count'] ?? 0);
        echo ($mon - $dn) . ' / ' . $mon;
        ?>
      </div>
      <div class="al-kpi-sub">
        <?php echo $dn > 0 ? ('Down: ' . htmlspecialchars(implode(', ', (array)($hSvc['down_units'] ?? [])))) : 'All monitored services active'; ?>
      </div>
    </div>

    <div class="al-kpi">
      <div class="al-kpi-lbl">
        <span>Postfix Queue</span>
        <?php echo alerts_pill((string)($hMq['status'] ?? 'ok')); ?>
      </div>
      <div class="al-kpi-val" style="color:<?php echo alerts_status_color((string)($hMq['status'] ?? 'ok')); ?>;">
        <?php echo number_format((int)($hMq['total'] ?? 0)); ?>
      </div>
      <div class="al-kpi-sub">
        Deferred: <?php echo (int)($hMq['deferred'] ?? 0); ?> &bull; Active: <?php echo (int)($hMq['active'] ?? 0); ?> &bull; Oldest: <?php echo (int)($hMq['oldest_deferred_min'] ?? 0); ?>m
      </div>
    </div>

    <div class="al-kpi">
      <div class="al-kpi-lbl">
        <span>TLS Certificates</span>
        <?php echo alerts_pill((string)($hTls['status'] ?? 'ok')); ?>
      </div>
      <div class="al-kpi-val" style="color:<?php echo alerts_status_color((string)($hTls['status'] ?? 'ok')); ?>;">
        <?php echo isset($hTls['min_days_left']) && $hTls['min_days_left'] !== null ? ((int)$hTls['min_days_left'] . 'd') : '—'; ?>
      </div>
      <div class="al-kpi-sub">
        Min days left across <?php echo count((array)($hTls['certs'] ?? [])); ?> discovered cert(s)
      </div>
    </div>

    <div class="al-kpi">
      <div class="al-kpi-lbl">
        <span>Spam / Virus (<?php echo (int)($hSpam['window_minutes'] ?? 60); ?>m)</span>
        <?php echo alerts_pill((string)($hSpam['status'] ?? 'ok')); ?>
      </div>
      <div class="al-kpi-val" style="color:<?php echo alerts_status_color((string)($hSpam['status'] ?? 'ok')); ?>;">
        <?php echo number_format((int)($hSpam['spam_count'] ?? 0)); ?> / <?php echo number_format((int)($hSpam['total_messages'] ?? 0)); ?>
      </div>
      <div class="al-kpi-sub">
        Spam: <?php echo number_format((float)($hSpam['spam_rate_pct'] ?? 0), 1); ?>% (7d avg <?php echo number_format((float)($hSpam['baseline_avg'] ?? 0), 1); ?>) &bull; Virus: <?php echo (int)($hSpam['virus_count'] ?? 0); ?>
      </div>
    </div>

    <div class="al-kpi">
      <div class="al-kpi-lbl">
        <span>Disk Usage</span>
        <?php echo alerts_pill((string)($hDisk['status'] ?? 'ok')); ?>
      </div>
      <div class="al-kpi-val" style="color:<?php echo alerts_status_color((string)($hDisk['status'] ?? 'ok')); ?>;">
        <?php echo number_format((float)($hDisk['max_used_pct'] ?? 0), 1); ?>%
      </div>
      <div class="al-kpi-sub">
        Thresholds: Warn <?php echo (int)($chkDisk['warn_pct'] ?? 85); ?>% / Crit <?php echo (int)($chkDisk['crit_pct'] ?? 95); ?>%
      </div>
    </div>

    <div class="al-kpi">
      <div class="al-kpi-lbl">
        <span>EFA-NG Version</span>
        <?php echo !empty($hUpd['update_available']) ? alerts_pill('update', 'UPDATE') : alerts_pill('ok', 'CURRENT'); ?>
      </div>
      <div class="al-kpi-val" style="font-size:18px;">
        <?php echo htmlspecialchars((string)($hUpd['local_version'] ?? ($status['efa_version'] ?? '—'))); ?>
      </div>
      <div class="al-kpi-sub">
        Latest: <?php echo htmlspecialchars((string)($hUpd['remote_version'] ?? '—')); ?>
      </div>
    </div>
  </div>

  <!-- Main Settings Form -->
  <form method="POST" id="alertsConfigForm">
    <input type="hidden" name="token" value="<?php echo htmlspecialchars($token); ?>">
    <input type="hidden" name="formtoken" value="<?php echo htmlspecialchars($formToken); ?>">
    <input type="hidden" name="alert_action" value="update_settings">

    <!-- Global Behavior -->
    <div class="al-card" style="margin-bottom:14px;">
      <h3>
        <span>Global Alerting Settings</span>
        <label style="font-size:12.5px; font-weight:600; display:flex; align-items:center; gap:6px; cursor:pointer;">
          <input type="checkbox" name="alerts_enabled" <?php echo !empty($cfg['enabled']) ? 'checked' : ''; ?>>
          Enable Proactive Alerting
        </label>
      </h3>
      <div class="al-row">
        <div class="al-field">
          <label>Hostname Label (optional override)</label>
          <input type="text" name="hostname_label" value="<?php echo htmlspecialchars((string)($cfg['hostname_label'] ?? '')); ?>" placeholder="<?php echo htmlspecialchars((string)($status['hostname'] ?? 'mailgw.example.com')); ?>">
        </div>
        <div class="al-field">
          <label>Warning Repeat Cooldown (min)</label>
          <input type="number" name="cooldown_minutes" min="5" max="1440" value="<?php echo (int)($cfg['cooldown_minutes'] ?? 60); ?>">
        </div>
        <div class="al-field">
          <label>Critical Repeat Cooldown (min)</label>
          <input type="number" name="critical_cooldown_minutes" min="5" max="1440" value="<?php echo (int)($cfg['critical_cooldown_minutes'] ?? 15); ?>">
        </div>
        <div class="al-field" style="display:flex; align-items:flex-end; padding-bottom:6px;">
          <label style="display:flex; align-items:center; gap:6px; cursor:pointer; margin:0;">
            <input type="checkbox" name="send_recovery" <?php echo !empty($cfg['send_recovery']) ? 'checked' : ''; ?>>
            Send <strong>RESOLVED</strong> recovery alerts
          </label>
        </div>
      </div>
    </div>

    <!-- 3 Delivery Channels -->
    <div class="al-grid-3">
      <!-- Telegram Bot -->
      <div class="al-card">
        <h3>
          <span>Telegram Bot</span>
          <label style="font-size:12px; font-weight:600; display:flex; align-items:center; gap:5px; cursor:pointer;">
            <input type="checkbox" name="tg_enabled" <?php echo !empty($chTg['enabled']) ? 'checked' : ''; ?>> Enabled
          </label>
        </h3>
        <div class="al-field">
          <label>Bot Token <?php if (!empty($chTg['bot_token_set'])): ?><span style="color:#059669;">(Saved: <?php echo htmlspecialchars((string)$chTg['bot_token_masked']); ?>)</span><?php endif; ?></label>
          <input type="password" name="tg_bot_token" autocomplete="new-password" placeholder="<?php echo !empty($chTg['bot_token_set']) ? 'Leave blank to keep saved token' : '123456789:ABCdef...'; ?>">
          <?php if (!empty($chTg['bot_token_set'])): ?>
            <label style="font-size:11px; color:#64748b; margin-top:4px; font-weight:400;">
              <input type="checkbox" name="tg_clear_token"> Clear saved bot token
            </label>
          <?php endif; ?>
        </div>
        <div class="al-row">
          <div class="al-field">
            <label>Chat ID</label>
            <input type="text" name="tg_chat_id" value="<?php echo htmlspecialchars((string)($chTg['chat_id'] ?? '')); ?>" placeholder="-1001234567890">
          </div>
          <div class="al-field">
            <label>Topic / Thread ID (optional)</label>
            <input type="text" name="tg_thread_id" value="<?php echo htmlspecialchars((string)($chTg['thread_id'] ?? '')); ?>" placeholder="e.g. 3">
          </div>
        </div>
        <div style="margin-top:8px;">
          <button type="button" class="al-btn al-btn-secondary" onclick="submitChannelTest('telegram')">Test Telegram</button>
        </div>
      </div>

      <!-- Webhook -->
      <div class="al-card">
        <h3>
          <span>Webhook (Slack / Discord / Teams / JSON)</span>
          <label style="font-size:12px; font-weight:600; display:flex; align-items:center; gap:5px; cursor:pointer;">
            <input type="checkbox" name="wh_enabled" <?php echo !empty($chWh['enabled']) ? 'checked' : ''; ?>> Enabled
          </label>
        </h3>
        <div class="al-row">
          <div class="al-field" style="grid-column: span 2;">
            <label>Webhook URL</label>
            <input type="url" name="wh_url" value="<?php echo htmlspecialchars((string)($chWh['url'] ?? '')); ?>" placeholder="https://hooks.slack.com/services/...">
          </div>
          <div class="al-field">
            <label>Payload Format</label>
            <select name="wh_preset">
              <?php
              $curPreset = (string)($chWh['preset'] ?? 'generic');
              foreach (['generic' => 'Generic JSON', 'slack' => 'Slack', 'discord' => 'Discord', 'teams' => 'Microsoft Teams'] as $pk => $pl) {
                  echo '<option value="' . $pk . '"' . ($curPreset === $pk ? ' selected' : '') . '>' . $pl . '</option>';
              }
              ?>
            </select>
          </div>
        </div>
        <div class="al-row">
          <div class="al-field">
            <label>HMAC Secret <?php echo !empty($chWh['secret_set']) ? '<span style="color:#059669;">(Saved)</span>' : '(optional)'; ?></label>
            <input type="password" name="wh_secret" autocomplete="new-password" placeholder="<?php echo !empty($chWh['secret_set']) ? 'Leave blank to keep' : 'X-EFA-Signature HMAC'; ?>">
          </div>
          <div class="al-field">
            <label>Auth Header <?php echo !empty($chWh['auth_header_set']) ? '<span style="color:#059669;">(Saved)</span>' : '(optional)'; ?></label>
            <input type="password" name="wh_auth_header" autocomplete="new-password" placeholder="<?php echo !empty($chWh['auth_header_set']) ? 'Leave blank to keep' : 'Bearer ...'; ?>">
          </div>
        </div>
        <div style="margin-top:8px;">
          <button type="button" class="al-btn al-btn-secondary" onclick="submitChannelTest('webhook')">Test Webhook</button>
        </div>
      </div>

      <!-- Email -->
      <div class="al-card">
        <h3>
          <span>Email (Local Postfix)</span>
          <label style="font-size:12px; font-weight:600; display:flex; align-items:center; gap:5px; cursor:pointer;">
            <input type="checkbox" name="email_enabled" <?php echo !empty($chEm['enabled']) ? 'checked' : ''; ?>> Enabled
          </label>
        </h3>
        <div class="al-field">
          <label>Recipient Email Address(es)</label>
          <input type="text" name="email_to" value="<?php echo htmlspecialchars((string)($chEm['to'] ?? '')); ?>" placeholder="admin@example.com, noc@example.com">
          <div class="al-hint">Comma-separated list of administrator email addresses.</div>
        </div>
        <div class="al-field">
          <label>From Address (optional)</label>
          <input type="text" name="email_from" value="<?php echo htmlspecialchars((string)($chEm['from'] ?? '')); ?>" placeholder="efa-alerts@<?php echo htmlspecialchars((string)($status['hostname'] ?? 'example.com')); ?>">
        </div>
        <div style="margin-top:8px;">
          <button type="button" class="al-btn al-btn-secondary" onclick="submitChannelTest('email')">Test Email</button>
        </div>
      </div>
    </div>

    <!-- Alert Rules & Thresholds -->
    <div class="al-grid-2">
      <!-- Critical Services Watchdog -->
      <div class="al-card">
        <h3>
          <span>Critical Services Watchdog</span>
          <label style="font-size:12px; font-weight:600; display:flex; align-items:center; gap:5px; cursor:pointer;">
            <input type="checkbox" name="chk_services_enabled" <?php echo !empty($chkSvc['enabled']) ? 'checked' : ''; ?>> Enabled
          </label>
        </h3>
        <div class="al-hint">Only services that are <code>enabled</code> in systemd (or enabled DCC) trigger alerts; disabled optional services are ignored.</div>
        <div class="al-svc-grid">
          <?php
          $selectedUnits = is_array($chkSvc['units'] ?? null) ? $chkSvc['units'] : [];
          $svcStateMap = [];
          foreach ((array)($hSvc['services'] ?? []) as $sv) {
              $svcStateMap[(string)$sv['name']] = $sv;
          }
          $allUnits = ['postfix', 'mailscanner', 'msmilter', 'clamd@scan', 'mariadb', 'httpd', 'php-fpm', 'unbound', 'opendkim', 'opendmarc', 'dovecot'];
          foreach ($allUnits as $u):
              $sv = $svcStateMap[$u] ?? null;
              $badge = '';
              if ($sv) {
                  if (!$sv['monitored']) {
                      $badge = alerts_pill('other', 'OFF');
                  } elseif ($sv['ok']) {
                      $badge = alerts_pill('ok', 'UP');
                  } else {
                      $badge = alerts_pill('critical', 'DOWN');
                  }
              }
          ?>
          <label class="al-svc-item" style="cursor:pointer;">
            <span><input type="checkbox" name="svc_units[]" value="<?php echo htmlspecialchars($u); ?>" <?php echo in_array($u, $selectedUnits, true) ? 'checked' : ''; ?>> <?php echo htmlspecialchars($u); ?></span>
            <?php echo $badge; ?>
          </label>
          <?php endforeach; ?>
          <?php
          $dccSv = $svcStateMap['dccifd'] ?? null;
          $dccBadge = $dccSv ? (!$dccSv['monitored'] ? alerts_pill('other', 'OFF') : ($dccSv['ok'] ? alerts_pill('ok', 'UP') : alerts_pill('critical', 'DOWN'))) : '';
          ?>
          <label class="al-svc-item" style="cursor:pointer;">
            <span><input type="checkbox" name="chk_dccifd" <?php echo !empty($chkSvc['check_dccifd']) ? 'checked' : ''; ?>> dccifd</span>
            <?php echo $dccBadge; ?>
          </label>
        </div>
      </div>

      <!-- Postfix Mail Queue & Disk -->
      <div class="al-card">
        <h3>
          <span>Postfix Queue &amp; Disk Space</span>
        </h3>
        <div style="margin-bottom:12px; padding-bottom:12px; border-bottom:1px solid #e2e8f0;">
          <label style="font-size:12.5px; font-weight:700; display:flex; align-items:center; gap:6px; margin-bottom:8px; cursor:pointer;">
            <input type="checkbox" name="chk_mailq_enabled" <?php echo !empty($chkMq['enabled']) ? 'checked' : ''; ?>> Postfix Queue Monitor
          </label>
          <div class="al-row">
            <div class="al-field"><label>Warning Queue (&ge;)</label><input type="number" name="mailq_warn" min="1" value="<?php echo (int)($chkMq['warn_count'] ?? 50); ?>"></div>
            <div class="al-field"><label>Critical Queue (&ge;)</label><input type="number" name="mailq_crit" min="2" value="<?php echo (int)($chkMq['crit_count'] ?? 200); ?>"></div>
            <div class="al-field"><label>Oldest Deferred (min)</label><input type="number" name="mailq_age_warn" min="10" value="<?php echo (int)($chkMq['deferred_age_warn_min'] ?? 120); ?>"></div>
          </div>
        </div>
        <div>
          <label style="font-size:12.5px; font-weight:700; display:flex; align-items:center; gap:6px; margin-bottom:8px; cursor:pointer;">
            <input type="checkbox" name="chk_disk_enabled" <?php echo !empty($chkDisk['enabled']) ? 'checked' : ''; ?>> Disk Space Monitor
          </label>
          <div class="al-row">
            <div class="al-field"><label>Warning Used %</label><input type="number" name="disk_warn_pct" min="50" max="98" value="<?php echo (int)($chkDisk['warn_pct'] ?? 85); ?>"></div>
            <div class="al-field"><label>Critical Used %</label><input type="number" name="disk_crit_pct" min="55" max="99" value="<?php echo (int)($chkDisk['crit_pct'] ?? 95); ?>"></div>
          </div>
          <?php if (!empty($hDisk['mounts'])): ?>
            <div style="font-size:11.5px; color:#475569; margin-top:4px;">
              <?php foreach ((array)$hDisk['mounts'] as $m): ?>
                <span style="margin-right:12px;"><code><?php echo htmlspecialchars((string)$m['path']); ?></code>: <strong><?php echo number_format((float)$m['used_pct'], 1); ?>%</strong> (<?php echo number_format((float)$m['free_gb'], 1); ?> GB free)</span>
              <?php endforeach; ?>
            </div>
          <?php endif; ?>
        </div>
      </div>

      <!-- Spam & Virus Storm + EFA Updates -->
      <div class="al-card">
        <h3><span>Spam / Virus Storm &amp; EFA-NG Releases</span></h3>
        <div style="margin-bottom:12px; padding-bottom:12px; border-bottom:1px solid #e2e8f0;">
          <label style="font-size:12.5px; font-weight:700; display:flex; align-items:center; gap:6px; margin-bottom:8px; cursor:pointer;">
            <input type="checkbox" name="chk_spam_enabled" <?php echo !empty($chkSpam['enabled']) ? 'checked' : ''; ?>> Spam &amp; Virus Storm Detector
          </label>
          <div class="al-row">
            <div class="al-field"><label>Window (min)</label><input type="number" name="spam_window" min="10" max="360" value="<?php echo (int)($chkSpam['window_minutes'] ?? 60); ?>"></div>
            <div class="al-field"><label>Min Spam Count</label><input type="number" name="spam_min_count" min="5" value="<?php echo (int)($chkSpam['min_spam_count'] ?? 50); ?>"></div>
            <div class="al-field"><label>Spam Ratio (%)</label><input type="number" step="1" name="spam_rate_pct" min="10" max="100" value="<?php echo (float)($chkSpam['spam_rate_pct'] ?? 70); ?>"></div>
            <div class="al-field"><label>7d Spike (x)</label><input type="number" step="0.5" name="spam_spike_mult" min="1.5" max="20" value="<?php echo (float)($chkSpam['spike_multiplier'] ?? 3.0); ?>"></div>
            <div class="al-field"><label>Virus Crit (&ge;)</label><input type="number" name="virus_crit" min="1" value="<?php echo (int)($chkSpam['virus_count_crit'] ?? 5); ?>"></div>
          </div>
        </div>
        <div>
          <label style="font-size:12.5px; font-weight:700; display:flex; align-items:center; gap:6px; margin-bottom:8px; cursor:pointer;">
            <input type="checkbox" name="chk_updates_enabled" <?php echo !empty($chkUpd['enabled']) ? 'checked' : ''; ?>> Notify on New EFA-NG Release
          </label>
          <div class="al-row">
            <div class="al-field"><label>Check Interval (hours)</label><input type="number" name="updates_interval_h" min="1" max="168" value="<?php echo (int)($chkUpd['check_interval_hours'] ?? 6); ?>"></div>
            <div class="al-field"><label>Last Checked</label><input type="text" disabled value="<?php echo htmlspecialchars((string)($hUpd['checked_at'] ?? 'never')); ?>"></div>
          </div>
        </div>
      </div>

      <!-- TLS Certificate Monitor -->
      <div class="al-card">
        <h3>
          <span>TLS Certificate Expiry Monitor</span>
          <label style="font-size:12px; font-weight:600; display:flex; align-items:center; gap:5px; cursor:pointer;">
            <input type="checkbox" name="chk_tls_enabled" <?php echo !empty($chkTls['enabled']) ? 'checked' : ''; ?>> Enabled
          </label>
        </h3>
        <div class="al-row" style="margin-bottom:8px;">
          <div class="al-field"><label>Warning (&le; days)</label><input type="number" name="tls_warn_days" min="2" max="180" value="<?php echo (int)($chkTls['warn_days'] ?? 14); ?>"></div>
          <div class="al-field"><label>Critical (&le; days)</label><input type="number" name="tls_crit_days" min="0" max="90" value="<?php echo (int)($chkTls['crit_days'] ?? 5); ?>"></div>
        </div>
        <?php if (!empty($hTls['certs'])): ?>
          <table class="al-table">
            <thead><tr><th>Service / Cert</th><th>Expires</th><th style="text-align:right;">Days</th><th>Status</th></tr></thead>
            <tbody>
              <?php foreach ((array)$hTls['certs'] as $c): ?>
              <tr>
                <td>
                  <strong><?php echo htmlspecialchars((string)$c['label']); ?></strong>
                  <div style="font-size:10.5px; color:#64748b; font-family:monospace;"><?php echo htmlspecialchars((string)$c['path']); ?></div>
                </td>
                <td style="font-family:monospace; font-size:11px;"><?php echo htmlspecialchars((string)$c['not_after']); ?></td>
                <td style="text-align:right; font-weight:700;"><?php echo $c['days_left'] !== null ? (int)$c['days_left'] : '—'; ?></td>
                <td><?php echo alerts_pill((string)$c['status']); ?></td>
              </tr>
              <?php endforeach; ?>
            </tbody>
          </table>
        <?php else: ?>
          <div class="al-hint">No TLS certificates discovered yet.</div>
        <?php endif; ?>
      </div>
    </div>

    <div style="display:flex; justify-content:flex-end; gap:10px; margin-bottom:18px;">
      <button type="submit" class="al-btn al-btn-primary" style="padding:9px 20px; font-size:13.5px;">Save All Alert Settings</button>
    </div>
  </form>

  <!-- Hidden form for per-channel test button -->
  <form method="POST" id="testChannelForm" style="display:none;">
    <input type="hidden" name="token" value="<?php echo htmlspecialchars($token); ?>">
    <input type="hidden" name="formtoken" value="<?php echo htmlspecialchars($formToken); ?>">
    <input type="hidden" name="alert_action" value="test_channel">
    <input type="hidden" name="test_target" id="testTargetInput" value="all">
  </form>

  <!-- Alert History Log -->
  <div class="al-card">
    <h3>
      <span>Recent Alert &amp; Notification History (<?php echo count($history); ?>)</span>
      <?php if (!empty($history)): ?>
      <form method="POST" style="margin:0;" onsubmit="return confirm('Clear alert history log?');">
        <input type="hidden" name="token" value="<?php echo htmlspecialchars($token); ?>">
        <input type="hidden" name="formtoken" value="<?php echo htmlspecialchars($formToken); ?>">
        <input type="hidden" name="alert_action" value="clear_history">
        <button type="submit" class="al-btn al-btn-danger" style="padding:4px 10px; font-size:11.5px;">Clear History</button>
      </form>
      <?php endif; ?>
    </h3>
    <?php if (empty($history)): ?>
      <div style="padding:14px; text-align:center; color:#64748b; font-size:12.5px;">
        No alerts have been dispatched yet. Configure a channel above and click <strong>Test</strong> to verify delivery.
      </div>
    <?php else: ?>
      <div style="overflow-x:auto;">
        <table class="al-table">
          <thead>
            <tr>
              <th style="width:150px;">Timestamp (UTC)</th>
              <th style="width:90px;">Severity</th>
              <th style="width:100px;">Category</th>
              <th>Alert &amp; Details</th>
              <th style="width:220px;">Delivery Channels</th>
            </tr>
          </thead>
          <tbody>
            <?php foreach ($history as $h): ?>
            <tr>
              <td style="font-family:monospace; font-size:11px; white-space:nowrap;"><?php echo htmlspecialchars((string)($h['timestamp'] ?? '')); ?></td>
              <td><?php echo alerts_pill((string)($h['severity'] ?? 'info')); ?></td>
              <td style="font-family:monospace; font-size:11.5px;"><?php echo htmlspecialchars((string)($h['category'] ?? '')); ?></td>
              <td>
                <strong><?php echo htmlspecialchars((string)($h['title'] ?? '')); ?></strong>
                <div style="font-size:11.5px; color:#475569; margin-top:2px;"><?php echo htmlspecialchars((string)($h['message'] ?? '')); ?></div>
              </td>
              <td style="font-size:11px;">
                <?php
                $chs = is_array($h['channels'] ?? null) ? $h['channels'] : [];
                if (empty($chs)) {
                    echo '<span style="color:#94a3b8;">none enabled</span>';
                } else {
                    foreach ($chs as $cn => $cr) {
                        $ok = !empty($cr['ok']);
                        $titleTip = htmlspecialchars((string)($cr['message'] ?? ''), ENT_QUOTES);
                        echo '<span title="' . $titleTip . '" style="display:inline-block;margin:1px 3px 1px 0;padding:1px 6px;border-radius:4px;font-weight:700;'
                            . ($ok ? 'background:#dcfce7;color:#166534;' : 'background:#fee2e2;color:#991b1b;')
                            . '">' . htmlspecialchars(strtoupper((string)$cn)) . ': ' . ($ok ? 'OK' : 'FAIL') . '</span>';
                    }
                }
                ?>
              </td>
            </tr>
            <?php endforeach; ?>
          </tbody>
        </table>
      </div>
    <?php endif; ?>
  </div>

</div>

<script>
function submitChannelTest(ch) {
    document.getElementById('testTargetInput').value = ch;
    document.getElementById('testChannelForm').submit();
}
</script>

<?php
html_end();
dbclose();
