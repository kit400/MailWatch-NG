<?php

/*
 * MailWatch for MailScanner / EFA-NG
 * Copyright (C) 2026 EFA-NG Project (https://efa-ng.space.ua)
 *
 * Community Threat Intelligence & Shared Reputation Management UI
 * Privilege-separated via systemd path activation (zero sudo, SELinux Enforcing)
 */

require_once __DIR__ . '/functions.php';
require __DIR__ . '/login.function.php';

if ('A' !== ($_SESSION['user_type'] ?? '')) {
    header('Location: login.php');
    exit;
}

define('EFA_TI_PENDING', '/var/lib/httpd/efa-threatintel.pending.json');
define('EFA_TI_STATUS', '/var/lib/httpd/efa-threatintel.status.json');

function ti_read_status(): array
{
    if (!is_readable(EFA_TI_STATUS)) {
        return [];
    }
    $raw = @file_get_contents(EFA_TI_STATUS);
    if ($raw === false) {
        return [];
    }
    $dec = json_decode($raw, true);
    return is_array($dec) ? $dec : [];
}

function ti_dispatch_action(string $action, array $payload = [], int $timeoutSec = 18): array
{
    $reqId = bin2hex(random_bytes(8));
    $body = json_encode([
        'request_id' => $reqId,
        'action' => $action,
        'payload' => $payload,
        'requested_at' => gmdate('c'),
    ], JSON_UNESCAPED_SLASHES);

    $tmp = EFA_TI_PENDING . '.tmp.' . $reqId;
    $oldUmask = umask(0077);
    $okWrite = @file_put_contents($tmp, $body);
    umask($oldUmask);

    if ($okWrite === false || !@rename($tmp, EFA_TI_PENDING)) {
        @unlink($tmp);
        return ['ok' => false, 'message' => 'Failed to queue request to /var/lib/httpd/efa-threatintel.pending.json. Check permissions.'];
    }

    // Wait for efa-threatintel-apply.service to process and update status JSON
    $deadline = microtime(true) + $timeoutSec;
    while (microtime(true) < $deadline) {
        usleep(150000);
        $st = ti_read_status();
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
        'message' => 'Request queued, but efa-threatintel-apply.path did not respond within ' . $timeoutSec . 's. Verify systemd unit is active.',
        'status' => ti_read_status(),
    ];
}

$flashSuccess = '';
$flashError = '';
$previewPayload = null;
$lookupResult = null;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (false === checkToken($_POST['token'] ?? '') || false === checkFormToken('/threat_intel.php token', $_POST['formtoken'] ?? '')) {
        header('Location: login.php?error=pagetimeout');
        exit;
    }

    $act = (string)($_POST['ti_action'] ?? '');
    if ($act === 'update_settings') {
        $mode = (string)($_POST['mode'] ?? 'bidirectional');
        $validModes = ['bidirectional', 'consume_only', 'share_only', 'disabled'];
        if (!in_array($mode, $validModes, true)) {
            $mode = 'bidirectional';
        }
        $res = ti_dispatch_action('update_settings', [
            'mode' => $mode,
            'share_metrics' => isset($_POST['share_metrics']),
            'min_spam_score' => (float)($_POST['min_spam_score'] ?? 8.0),
            'tier_scores' => [
                'med' => (float)($_POST['score_med'] ?? 1.0),
                'high' => (float)($_POST['score_high'] ?? 2.2),
                'crit' => (float)($_POST['score_crit'] ?? 3.5),
            ],
        ]);
        if ($res['ok']) {
            $flashSuccess = $res['message'];
            audit_log("Updated Community Threat Intelligence settings (mode=$mode)");
        } else {
            $flashError = $res['message'];
        }
    } elseif ($act === 'sync_now') {
        $res = ti_dispatch_action('sync_now', [], 25);
        if ($res['ok']) {
            $flashSuccess = $res['message'];
            audit_log('Triggered manual Community Threat Intelligence sync');
        } else {
            $flashError = $res['message'];
        }
    } elseif ($act === 'preview_payload') {
        $res = ti_dispatch_action('preview_payload', [], 15);
        if ($res['ok']) {
            $flashSuccess = $res['message'];
            $previewPayload = $res['status']['preview_payload'] ?? null;
        } else {
            $flashError = $res['message'];
        }
    } elseif ($act === 'lookup_ip') {
        $ipQ = trim((string)($_POST['lookup_ip'] ?? ''));
        if (filter_var($ipQ, FILTER_VALIDATE_IP) === false) {
            $flashError = 'Please enter a valid IPv4 or IPv6 address.';
        } else {
            $res = ti_dispatch_action('lookup_ip', ['ip' => $ipQ], 10);
            $lookupResult = $res['status']['lookup_result'] ?? null;
            if (!$res['ok']) {
                $flashError = $res['message'];
            }
        }
    } elseif ($act === 'reset_node') {
        $res = ti_dispatch_action('reset_node', [], 12);
        if ($res['ok']) {
            $flashSuccess = $res['message'];
            audit_log('Rotated anonymous Community Threat Intelligence Node ID');
        } else {
            $flashError = $res['message'];
        }
    }
}

$st = ti_read_status();
$mode = (string)($st['mode'] ?? 'bidirectional');
$shareMetrics = isset($st['share_metrics']) ? (bool)$st['share_metrics'] : true;
$minScore = (float)($st['min_spam_score'] ?? 8.0);
$scores = is_array($st['tier_scores'] ?? null) ? $st['tier_scores'] : ['med' => 1.0, 'high' => 2.2, 'crit' => 3.5];
$localFeed = is_array($st['local_feed'] ?? null) ? $st['local_feed'] : ['total' => 0, 'tier1' => 0, 'tier2' => 0, 'tier3' => 0];
$localHits = is_array($st['local_hits'] ?? null) ? $st['local_hits'] : ['hits_7d' => 0, 'hits_30d' => 0, 'med_30d' => 0, 'high_30d' => 0, 'crit_30d' => 0];
$hubStats = is_array($st['hub_stats'] ?? null) ? $st['hub_stats'] : [];
$formToken = generateFormToken('/threat_intel.php token');
$sessToken = (string)($_SESSION['token'] ?? '');

$modeMeta = [
    'bidirectional' => ['label' => 'Bidirectional (Share & Protect)', 'color' => '#059669', 'bg' => '#ecfdf5', 'border' => '#a7f3d0'],
    'consume_only'  => ['label' => 'Consume Only (Protect Only)',     'color' => '#0284c7', 'bg' => '#f0f9ff', 'border' => '#bae6fd'],
    'share_only'    => ['label' => 'Share Only (Contribute Only)',    'color' => '#d97706', 'bg' => '#fffbeb', 'border' => '#fde68a'],
    'disabled'      => ['label' => 'Disabled (Opted Out)',            'color' => '#64748b', 'bg' => '#f1f5f9', 'border' => '#cbd5e1'],
];
$curMeta = $modeMeta[$mode] ?? $modeMeta['bidirectional'];

html_start('Community Threat Intelligence', 0, false, false);
?>

<style>
.ti-wrap { max-width: 1320px; margin: 12px auto 36px auto; padding: 0 12px; box-sizing: border-box; }
.ti-hero {
    display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 14px;
    background: #fff; border: 1px solid #e2e8f0; border-radius: 12px; padding: 16px 22px; margin-bottom: 16px;
    box-shadow: 0 1px 3px rgba(0,0,0,0.04);
}
.ti-hero-left { display: flex; align-items: center; gap: 14px; }
.ti-hero-icon {
    width: 46px; height: 46px; border-radius: 11px;
    background: linear-gradient(135deg, #2563eb 0%, #0f766e 100%);
    color: #fff; display: flex; align-items: center; justify-content: center; font-size: 22px;
}
.ti-kpi-grid {
    display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 12px; margin-bottom: 18px;
}
.ti-kpi-card {
    background: #fff; border: 1px solid #e2e8f0; border-radius: 10px; padding: 14px 16px;
    display: flex; flex-direction: column; gap: 4px; box-shadow: 0 1px 2px rgba(0,0,0,0.04);
}
.ti-kpi-label { font-size: 11px; text-transform: uppercase; letter-spacing: 0.05em; color: #64748b; font-weight: 700; }
.ti-kpi-val { font-size: 20px; font-weight: 800; color: #0f172a; line-height: 1.2; }
.ti-kpi-sub { font-size: 11.5px; color: #64748b; }

.ti-grid-2 { display: grid; grid-template-columns: 1.35fr 1fr; gap: 16px; margin-bottom: 18px; }
@media (max-width: 960px) { .ti-grid-2 { grid-template-columns: 1fr; } }

.ti-card {
    background: #fff; border: 1px solid #e2e8f0; border-radius: 12px; overflow: hidden;
    box-shadow: 0 1px 3px rgba(0,0,0,0.04); margin-bottom: 16px;
}
.ti-card-head {
    padding: 13px 18px; background: #f8fafc; border-bottom: 1px solid #e2e8f0;
    font-size: 14px; font-weight: 700; color: #0f172a; display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 8px;
}
.ti-card-body { padding: 18px; }
.ti-mode-option {
    display: flex; align-items: flex-start; gap: 10px; padding: 10px 12px;
    border: 1px solid #e2e8f0; border-radius: 8px; margin-bottom: 8px; cursor: pointer;
    transition: all 0.15s ease;
}
.ti-mode-option:hover { background: #f8fafc; border-color: #94a3b8; }
.ti-mode-option.is-active { background: #eff6ff; border-color: #3b82f6; }
.ti-score-grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 10px; margin-top: 8px; }
.ti-input {
    width: 100%; box-sizing: border-box; padding: 7px 10px; border: 1px solid #cbd5e1;
    border-radius: 6px; font-size: 13px; color: #0f172a;
}
.ti-btn {
    display: inline-flex; align-items: center; gap: 6px; padding: 8px 14px; border-radius: 7px;
    font-size: 12.5px; font-weight: 700; cursor: pointer; border: 1px solid transparent; text-decoration: none;
}
.ti-btn-primary { background: #2563eb; color: #fff; }
.ti-btn-primary:hover { background: #1d4ed8; }
.ti-btn-teal { background: #0f766e; color: #fff; }
.ti-btn-teal:hover { background: #115e59; }
.ti-btn-secondary { background: #f1f5f9; color: #334155; border-color: #cbd5e1; }
.ti-btn-secondary:hover { background: #e2e8f0; }
.ti-alert { padding: 12px 16px; border-radius: 8px; margin-bottom: 14px; font-size: 13px; font-weight: 500; }
.ti-alert-ok { background: #ecfdf5; border: 1px solid #a7f3d0; color: #065f46; }
.ti-alert-err { background: #fef2f2; border: 1px solid #fecaca; color: #991b1b; }
.ti-privacy-box {
    background: #f0f9ff; border: 1px solid #bae6fd; border-radius: 10px; padding: 13px 16px;
    margin-bottom: 16px; font-size: 12.5px; color: #0c4a6e; display: flex; justify-content: space-between;
    align-items: center; flex-wrap: wrap; gap: 12px;
}
.ti-pre {
    background: #0f172a; color: #86efac; padding: 14px; border-radius: 8px; font-size: 12px;
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    max-height: 360px; overflow: auto; margin: 0;
}
</style>

<div class="ti-wrap">

  <!-- Hero -->
  <div class="ti-hero">
    <div class="ti-hero-left">
      <div class="ti-hero-icon">🌐</div>
      <div>
        <h1 style="margin:0; font-size:19px; font-weight:800; color:#0f172a; display:flex; align-items:center; gap:8px; flex-wrap:wrap;">
          Community Threat Intelligence
          <?php echo mw_new_badge('6.1.0'); ?>
        </h1>
        <p style="margin:3px 0 0 0; font-size:12px; color:#64748b;">
          Shared anonymized spam IP reputation &amp; rule-effectiveness network for EFA-NG (Ed25519-signed local SpamAssassin feed, zero DNS latency).
        </p>
      </div>
    </div>
    <div style="display:flex; align-items:center; gap:10px; flex-wrap:wrap;">
      <span style="padding:6px 12px; border-radius:999px; font-size:12px; font-weight:700; color:<?php echo $curMeta['color']; ?>; background:<?php echo $curMeta['bg']; ?>; border:1px solid <?php echo $curMeta['border']; ?>;">
        ● <?php echo htmlspecialchars($curMeta['label']); ?>
      </span>
      <form method="post" action="threat_intel.php" style="display:inline;">
        <input type="hidden" name="token" value="<?php echo htmlspecialchars($sessToken); ?>">
        <input type="hidden" name="formtoken" value="<?php echo htmlspecialchars($formToken); ?>">
        <input type="hidden" name="ti_action" value="sync_now">
        <button type="submit" class="ti-btn ti-btn-teal">↻ Sync Now</button>
      </form>
    </div>
  </div>

  <?php if ($flashSuccess !== ''): ?>
    <div class="ti-alert ti-alert-ok"><strong>✔</strong> <?php echo htmlspecialchars($flashSuccess); ?></div>
  <?php endif; ?>
  <?php if ($flashError !== ''): ?>
    <div class="ti-alert ti-alert-err"><strong>✖</strong> <?php echo htmlspecialchars($flashError); ?></div>
  <?php endif; ?>
  <?php if (!empty($st['last_error']) && $flashError === ''): ?>
    <div class="ti-alert ti-alert-err"><strong>⚠ Last Sync Warning:</strong> <?php echo htmlspecialchars((string)$st['last_error']); ?></div>
  <?php endif; ?>

  <!-- Zero-PII Transparency Banner -->
  <div class="ti-privacy-box">
    <div style="max-width:860px; line-height:1.45;">
      <strong>🔒 Zero-PII Privacy Guarantee:</strong>
      Only external spam/virus/FP <strong>IP addresses</strong>, hit counts, and standard rule tags are shared using a random anonymous UUIDv4.
      <strong>Never shared:</strong> recipients, sender emails, local domains, subjects, headers, message bodies, or allowlisted/RFC1918 IPs. You can opt out anytime below.
    </div>
    <form method="post" action="threat_intel.php" style="display:inline;">
      <input type="hidden" name="token" value="<?php echo htmlspecialchars($sessToken); ?>">
      <input type="hidden" name="formtoken" value="<?php echo htmlspecialchars($formToken); ?>">
      <input type="hidden" name="ti_action" value="preview_payload">
      <button type="submit" class="ti-btn ti-btn-secondary">🔍 Preview Next Payload</button>
    </form>
  </div>

  <!-- KPI Cards -->
  <div class="ti-kpi-grid">
    <div class="ti-kpi-card">
      <span class="ti-kpi-label">Local Feed Reputation IPs</span>
      <span class="ti-kpi-val" style="color:#2563eb;"><?php echo number_format((int)$localFeed['total']); ?></span>
      <span class="ti-kpi-sub">T1 Med: <?php echo (int)$localFeed['tier1']; ?> &bull; T2 High: <?php echo (int)$localFeed['tier2']; ?> &bull; T3 Crit: <?php echo (int)$localFeed['tier3']; ?></span>
    </div>

    <div class="ti-kpi-card">
      <span class="ti-kpi-label">Feed Integrity (Ed25519)</span>
      <span class="ti-kpi-val" style="color:<?php echo !empty($st['feed_signature_ok']) ? '#059669' : '#d97706'; ?>;">
        <?php echo !empty($st['feed_signature_ok']) ? '✔ Verified' : 'Pending Sync'; ?>
      </span>
      <span class="ti-kpi-sub">SA Plugin: <strong><?php echo !empty($st['sa_conf_active']) ? 'Active' : 'Disabled'; ?></strong> &bull; <?php echo htmlspecialchars((string)($st['last_sync_at'] ?: 'never synced')); ?></span>
    </div>

    <div class="ti-kpi-card">
      <span class="ti-kpi-label">Local SpamAssassin Hits</span>
      <span class="ti-kpi-val" style="color:#dc2626;"><?php echo number_format((int)$localHits['hits_30d']); ?></span>
      <span class="ti-kpi-sub">Last 30d (7d: <?php echo number_format((int)$localHits['hits_7d']); ?>) &bull; M:<?php echo (int)$localHits['med_30d']; ?> H:<?php echo (int)$localHits['high_30d']; ?> C:<?php echo (int)$localHits['crit_30d']; ?></span>
    </div>

    <div class="ti-kpi-card">
      <span class="ti-kpi-label">Signals Contributed</span>
      <span class="ti-kpi-val" style="color:#7c3aed;"><?php echo number_format((int)($st['total_reports_sent'] ?? 0)); ?></span>
      <span class="ti-kpi-sub" style="font-family:monospace; font-size:10.5px;">Node: <?php echo htmlspecialchars($st['node_id'] ? substr((string)$st['node_id'], 0, 18) . '…' : '(not registered yet)'); ?></span>
    </div>

    <div class="ti-kpi-card">
      <span class="ti-kpi-label">Global EFA-NG Network</span>
      <span class="ti-kpi-val" style="color:#0f766e;"><?php echo number_format((int)($hubStats['active_nodes_7d'] ?? 0)); ?> nodes</span>
      <span class="ti-kpi-sub">24h signals: <?php echo number_format((int)($hubStats['signals_24h']['spam_and_virus'] ?? 0)); ?> spam &bull; <?php echo number_format((int)($hubStats['signals_24h']['false_positives'] ?? 0)); ?> FP</span>
    </div>
  </div>

  <?php if ($previewPayload !== null): ?>
  <div class="ti-card">
    <div class="ti-card-head">
      <span>🔍 Next Telemetry Payload Preview (Dry-Run — Nothing Sent)</span>
      <span style="font-size:11.5px; color:#64748b;"><?php echo count($previewPayload['indicators'] ?? []); ?> IP indicator(s)</span>
    </div>
    <div class="ti-card-body">
      <pre class="ti-pre"><?php echo htmlspecialchars((string)json_encode($previewPayload, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES)); ?></pre>
    </div>
  </div>
  <?php endif; ?>

  <div class="ti-grid-2">
    <!-- Left: Settings Form -->
    <div class="ti-card">
      <div class="ti-card-head">
        <span>⚙️ Participation Mode &amp; SpamAssassin Scoring</span>
        <span style="font-size:11.5px; color:#64748b;">Hub: <code>efa-ng.space.ua</code></span>
      </div>
      <div class="ti-card-body">
        <form method="post" action="threat_intel.php">
          <input type="hidden" name="token" value="<?php echo htmlspecialchars($sessToken); ?>">
          <input type="hidden" name="formtoken" value="<?php echo htmlspecialchars($formToken); ?>">
          <input type="hidden" name="ti_action" value="update_settings">

          <label class="ti-mode-option <?php echo $mode === 'bidirectional' ? 'is-active' : ''; ?>">
            <input type="radio" name="mode" value="bidirectional" <?php echo $mode === 'bidirectional' ? 'checked' : ''; ?>>
            <div>
              <strong>Bidirectional — Share &amp; Protect (Recommended Default)</strong>
              <div style="font-size:11.5px; color:#64748b;">Contributes anonymized spam/FP IP indicators and scores inbound mail against the verified community feed.</div>
            </div>
          </label>

          <label class="ti-mode-option <?php echo $mode === 'consume_only' ? 'is-active' : ''; ?>">
            <input type="radio" name="mode" value="consume_only" <?php echo $mode === 'consume_only' ? 'checked' : ''; ?>>
            <div>
              <strong>Consume Only — Protect Without Sharing</strong>
              <div style="font-size:11.5px; color:#64748b;">Downloads the signed community feed for local SpamAssassin scoring; uploads zero telemetry.</div>
            </div>
          </label>

          <label class="ti-mode-option <?php echo $mode === 'share_only' ? 'is-active' : ''; ?>">
            <input type="radio" name="mode" value="share_only" <?php echo $mode === 'share_only' ? 'checked' : ''; ?>>
            <div>
              <strong>Share Only — Contribute Telemetry Only</strong>
              <div style="font-size:11.5px; color:#64748b;">Shares anonymized spam/FP indicators to help the community; does not add SpamAssassin scores locally.</div>
            </div>
          </label>

          <label class="ti-mode-option <?php echo $mode === 'disabled' ? 'is-active' : ''; ?>">
            <input type="radio" name="mode" value="disabled" <?php echo $mode === 'disabled' ? 'checked' : ''; ?>>
            <div>
              <strong>Disabled (Opt-Out)</strong>
              <div style="font-size:11.5px; color:#64748b;">Completely disables outbound sync and removes community SpamAssassin scoring rules.</div>
            </div>
          </label>

          <div style="margin:14px 0; padding:10px 12px; background:#f8fafc; border:1px solid #e2e8f0; border-radius:8px;">
            <label style="display:flex; align-items:center; gap:8px; cursor:pointer; font-size:12.5px; font-weight:600; color:#1e293b;">
              <input type="checkbox" name="share_metrics" value="1" <?php echo $shareMetrics ? 'checked' : ''; ?>>
              Share daily anonymized rule-effectiveness counts (SA / RBL / DCC hit totals)
            </label>
            <div style="font-size:11.5px; color:#64748b; margin-top:4px; margin-left:22px;">
              Helps the EFA-NG team tune default RBL, DCC, and SpamAssassin scores based on real-world accuracy.
            </div>
          </div>

          <div style="margin-bottom:14px;">
            <label style="display:block; font-size:12px; font-weight:700; color:#334155; margin-bottom:4px;">Minimum SA Score for Reporting Spam IPs</label>
            <input type="number" step="0.5" min="4" max="30" name="min_spam_score" value="<?php echo htmlspecialchars(number_format($minScore, 1, '.', '')); ?>" class="ti-input" style="max-width:160px;">
            <span style="font-size:11.5px; color:#64748b; margin-left:8px;">Only high-confidence spam (default 8.0) or virus/manual spam is reported.</span>
          </div>

          <div style="margin-bottom:16px;">
            <label style="display:block; font-size:12px; font-weight:700; color:#334155; margin-bottom:4px;">SpamAssassin Rule Scores (Validated via <code>spamassassin --lint</code>)</label>
            <div class="ti-score-grid">
              <div>
                <div style="font-size:11px; color:#64748b; font-weight:600; margin-bottom:3px;"><code>EFA_COMM_MED</code> (Tier 1)</div>
                <input type="number" step="0.1" min="0" max="10" name="score_med" value="<?php echo htmlspecialchars(number_format((float)($scores['med'] ?? 1.0), 2, '.', '')); ?>" class="ti-input">
              </div>
              <div>
                <div style="font-size:11px; color:#64748b; font-weight:600; margin-bottom:3px;"><code>EFA_COMM_HIGH</code> (Tier 2)</div>
                <input type="number" step="0.1" min="0" max="10" name="score_high" value="<?php echo htmlspecialchars(number_format((float)($scores['high'] ?? 2.2), 2, '.', '')); ?>" class="ti-input">
              </div>
              <div>
                <div style="font-size:11px; color:#64748b; font-weight:600; margin-bottom:3px;"><code>EFA_COMM_CRIT</code> (Tier 3)</div>
                <input type="number" step="0.1" min="0" max="10" name="score_crit" value="<?php echo htmlspecialchars(number_format((float)($scores['crit'] ?? 3.5), 2, '.', '')); ?>" class="ti-input">
              </div>
            </div>
          </div>

          <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:10px;">
            <button type="submit" class="ti-btn ti-btn-primary">💾 Save &amp; Apply Settings</button>
          </div>
        </form>
      </div>
    </div>

    <!-- Right: IP Lookup + Anti-Poisoning Info + Identity -->
    <div>
      <div class="ti-card">
        <div class="ti-card-head">🔎 Local Reputation IP Lookup</div>
        <div class="ti-card-body">
          <form method="post" action="threat_intel.php" style="display:flex; gap:8px;">
            <input type="hidden" name="token" value="<?php echo htmlspecialchars($sessToken); ?>">
            <input type="hidden" name="formtoken" value="<?php echo htmlspecialchars($formToken); ?>">
            <input type="hidden" name="ti_action" value="lookup_ip">
            <input type="text" name="lookup_ip" class="ti-input" placeholder="e.g. 203.0.113.45" required value="<?php echo htmlspecialchars((string)($_POST['lookup_ip'] ?? '')); ?>">
            <button type="submit" class="ti-btn ti-btn-secondary">Check</button>
          </form>

          <?php if ($lookupResult !== null): ?>
            <div style="margin-top:12px; padding:10px 12px; border-radius:8px; font-size:12.5px; <?php echo !empty($lookupResult['found']) ? 'background:#fef2f2; border:1px solid #fecaca; color:#991b1b;' : 'background:#f0fdf4; border:1px solid #bbf7d0; color:#166534;'; ?>">
              <?php if (!empty($lookupResult['found'])): ?>
                <strong>⚠ Listed: <?php echo htmlspecialchars((string)$lookupResult['ip']); ?></strong><br>
                Tier: <strong><?php echo htmlspecialchars((string)$lookupResult['tier_label']); ?></strong> &bull;
                Confidence: <strong><?php echo htmlspecialchars((string)$lookupResult['confidence']); ?></strong> &bull;
                Reporting Nodes: <strong><?php echo (int)$lookupResult['nodes']; ?></strong><br>
                Expires: <?php echo htmlspecialchars((string)$lookupResult['expires_at']); ?>
              <?php else: ?>
                <strong>✔ Not Listed:</strong> <code><?php echo htmlspecialchars((string)$lookupResult['ip']); ?></code> is clean in the local community feed.
              <?php endif; ?>
            </div>
          <?php endif; ?>
        </div>
      </div>

      <div class="ti-card">
        <div class="ti-card-head">🛡️ Anti-Poisoning &amp; Safety Architecture</div>
        <div class="ti-card-body" style="font-size:12.5px; color:#334155; line-height:1.55;">
          <ul style="margin:0; padding-left:18px;">
            <li><strong>Multi-Node Quorum:</strong> Unknown nodes cannot list an IP alone; requires corroboration from distinct <code>/24</code> networks.</li>
            <li><strong>Major ESP Guard:</strong> Google, Microsoft 365, Apple iCloud, Proton &amp; core DNS CIDRs are protected from auto-listing.</li>
            <li><strong>False-Positive Veto:</strong> Local Quarantine <em>Release</em> / <em>Learn Ham</em> sends FP feedback; 2+ FP vetoes immediately delist an IP.</li>
            <li><strong>Automatic Decay (48–72h TTL):</strong> Stale IPs expire automatically to avoid blocking reassigned addresses.</li>
            <li><strong>Zero Network I/O at Scan Time:</strong> SpamAssassin reads local SQLite (<code>&lt;0.3 ms</code>) verified via Ed25519 signature.</li>
          </ul>
        </div>
      </div>

      <div class="ti-card">
        <div class="ti-card-head">🆔 Anonymous Node Identity</div>
        <div class="ti-card-body" style="font-size:12.5px; color:#334155;">
          <div style="margin-bottom:10px;">
            Node UUID: <code style="font-weight:700;"><?php echo htmlspecialchars((string)($st['node_id'] ?: '(unregistered — will register on first sync)')); ?></code>
          </div>
          <form method="post" action="threat_intel.php" onsubmit="return confirm('Reset anonymous Node ID? A new random UUIDv4 will be generated on the next sync.');">
            <input type="hidden" name="token" value="<?php echo htmlspecialchars($sessToken); ?>">
            <input type="hidden" name="formtoken" value="<?php echo htmlspecialchars($formToken); ?>">
            <input type="hidden" name="ti_action" value="reset_node">
            <button type="submit" class="ti-btn ti-btn-secondary">🔄 Rotate Node ID</button>
          </form>
        </div>
      </div>
    </div>
  </div>

</div>

<?php
html_end();
dbclose();
