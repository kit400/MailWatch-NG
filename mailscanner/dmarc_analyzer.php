<?php

/*
 * MailWatch for MailScanner - DMARC Aggregate Report Analyzer
 * Copyright (C) 2026 EFA-NG Project (https://efa-ng.space.ua)
 *
 * This program is free software; you can redistribute it and/or modify it under the terms of the GNU General Public
 * License as published by the Free Software Foundation; either version 2 of the License, or (at your option) any later
 * version.
 */

require_once __DIR__ . '/functions.php';
require_once __DIR__ . '/dmarc_parser.inc.php';
require __DIR__ . '/login.function.php';

dbconn();

$userType = $_SESSION['user_type'] ?? 'U';
$isAdminOrDomain = in_array($userType, ['A', 'D'], true);
$globalFilter = !empty($_SESSION['global_filter']) ? $_SESSION['global_filter'] : '(1=0)';

// Handle standalone HTML download before any output
if (
    $_SERVER['REQUEST_METHOD'] === 'POST'
    && isset($_POST['action'])
    && $_POST['action'] === 'download_html'
) {
    if (
        false === checkToken($_POST['token'] ?? '')
        || false === checkFormToken('/dmarc_analyzer.php token', $_POST['formtoken'] ?? '')
    ) {
        header('Location: login.php?error=pagetimeout');
        exit;
    }

    if (!empty($_SESSION['dmarc_last_export']['html'])) {
        $fname = $_SESSION['dmarc_last_export']['filename'] ?? ('dmarc-report-' . gmdate('Ymd-His') . '.html');
        $fname = preg_replace('/[^a-zA-Z0-9._-]/', '_', $fname);
        header('Content-Type: text/html; charset=UTF-8');
        header('Content-Disposition: attachment; filename="' . $fname . '"');
        header('X-Content-Type-Options: nosniff');
        echo $_SESSION['dmarc_last_export']['html'];
        dbclose();
        exit;
    }
}

$reports = [];
$errors = [];
$warnings = [];
$sourceMessage = null;
$activeSourceLabel = '';

// Mode 1: Direct call from detail.php / viewmail.php (?id=<msgid>&token=...[&part=<mime_id>])
$getId = isset($_GET['id']) ? deepSanitizeInput($_GET['id'], 'url') : '';
$getPart = isset($_GET['part']) ? deepSanitizeInput($_GET['part'], 'mimepart') : null;
if ($getPart !== null && !validateInput($getPart, 'mimepart')) {
    $getPart = null;
}

if ($getId !== '') {
    $token = $_GET['token'] ?? '';
    if (false === checkToken($token)) {
        header('Location: login.php?error=pagetimeout');
        exit;
    }
    $extracted = dmarc_extract_from_message($getId, $globalFilter, $getPart);
    $sourceMessage = $extracted['message'];
    if ($extracted['error'] !== null) {
        $errors[] = $extracted['error'];
    } else {
        $reports = $extracted['reports'];
        $activeSourceLabel = 'Message ' . $getId;
        audit_log('DMARC Analyzer: analyzed message ' . $getId . ' (' . count($reports) . ' report(s))');
    }
} elseif (!$isAdminOrDomain) {
    // Non-admin/non-domain users can only analyze specific messages they have access to
    html_start('DMARC Report Analyzer', 0, false, false);
    echo '<div class="error" style="max-width:800px;margin:24px auto;padding:16px;">Access denied: DMARC Report Analyzer standalone tool is restricted to Administrators and Domain Administrators.</div>';
    html_end();
    dbclose();
    exit;
}

// Mode 2: File upload (single or multiple .xml / .gz / .zip)
if (
    $_SERVER['REQUEST_METHOD'] === 'POST'
    && isset($_POST['action'])
    && $_POST['action'] === 'upload'
) {
    if (!$isAdminOrDomain) {
        header('HTTP/1.1 403 Forbidden');
        exit('Forbidden');
    }
    if (
        false === checkToken($_POST['token'] ?? '')
        || false === checkFormToken('/dmarc_analyzer.php token', $_POST['formtoken'] ?? '')
    ) {
        header('Location: login.php?error=pagetimeout');
        exit;
    }

    if (empty($_FILES['dmarc_files']['name']) || (is_array($_FILES['dmarc_files']['name']) && $_FILES['dmarc_files']['name'][0] === '')) {
        $errors[] = 'Please select at least one .xml, .gz, or .zip DMARC report file.';
    } else {
        $names = (array)$_FILES['dmarc_files']['name'];
        $tmpNames = (array)$_FILES['dmarc_files']['tmp_name'];
        $fileErrors = (array)$_FILES['dmarc_files']['error'];
        $fileSizes = (array)$_FILES['dmarc_files']['size'];

        $uploadedNames = [];
        for ($i = 0, $n = count($names); $i < $n; $i++) {
            $fn = basename((string)$names[$i]);
            if ($fileErrors[$i] !== UPLOAD_ERR_OK) {
                $warnings[] = 'Upload error for "' . htmlspecialchars($fn, ENT_QUOTES, 'UTF-8') . '" (code ' . (int)$fileErrors[$i] . ').';
                continue;
            }
            if ((int)$fileSizes[$i] > DMARC_MAX_UPLOAD_BYTES) {
                $warnings[] = 'File "' . htmlspecialchars($fn, ENT_QUOTES, 'UTF-8') . '" exceeds the 5 MB limit.';
                continue;
            }
            $bytes = @file_get_contents($tmpNames[$i]);
            if ($bytes === false || $bytes === '') {
                $warnings[] = 'Could not read uploaded file "' . htmlspecialchars($fn, ENT_QUOTES, 'UTF-8') . '".';
                continue;
            }

            $xmlItems = dmarc_extract_xml_from_bytes($bytes, $fn);
            if (empty($xmlItems)) {
                $warnings[] = 'No XML content found inside "' . htmlspecialchars($fn, ENT_QUOTES, 'UTF-8') . '".';
                continue;
            }

            $parsedAny = false;
            foreach ($xmlItems as $item) {
                $parsed = dmarc_parse_xml($item['xml'], $item['filename']);
                if ($parsed !== null) {
                    $reports[] = $parsed;
                    $parsedAny = true;
                }
            }
            if (!$parsedAny) {
                $warnings[] = 'File "' . htmlspecialchars($fn, ENT_QUOTES, 'UTF-8') . '" did not contain a valid RFC 7489 DMARC aggregate <feedback> XML.';
            } else {
                $uploadedNames[] = $fn;
            }
        }

        if (!empty($reports)) {
            $activeSourceLabel = count($uploadedNames) === 1
                ? 'Uploaded file: ' . $uploadedNames[0]
                : count($uploadedNames) . ' uploaded files';
            audit_log('DMARC Analyzer: analyzed ' . count($reports) . ' uploaded report(s)');
        } elseif (empty($errors)) {
            $errors[] = 'No valid DMARC aggregate reports could be parsed from the uploaded file(s).';
        }
    }
}

// Mode 3: Analyze multiple selected messages from Recent DMARC Reports table
if (
    $_SERVER['REQUEST_METHOD'] === 'POST'
    && isset($_POST['action'])
    && $_POST['action'] === 'analyze_messages'
) {
    if (!$isAdminOrDomain) {
        header('HTTP/1.1 403 Forbidden');
        exit('Forbidden');
    }
    if (
        false === checkToken($_POST['token'] ?? '')
        || false === checkFormToken('/dmarc_analyzer.php token', $_POST['formtoken'] ?? '')
    ) {
        header('Location: login.php?error=pagetimeout');
        exit;
    }

    $selectedIds = isset($_POST['msg_ids']) && is_array($_POST['msg_ids']) ? $_POST['msg_ids'] : [];
    $selectedIds = array_slice(array_unique($selectedIds), 0, 25);

    if (empty($selectedIds)) {
        $errors[] = 'Please select at least one DMARC report message from the list.';
    } else {
        $okMsgs = 0;
        foreach ($selectedIds as $rawId) {
            $mid = deepSanitizeInput((string)$rawId, 'url');
            if (!validateInput($mid, 'msgid')) {
                continue;
            }
            $ext = dmarc_extract_from_message($mid, $globalFilter, null);
            if (!empty($ext['reports'])) {
                foreach ($ext['reports'] as $rep) {
                    $reports[] = $rep;
                }
                $okMsgs++;
            } elseif ($ext['error'] !== null) {
                $warnings[] = 'Message ' . htmlspecialchars($mid, ENT_QUOTES, 'UTF-8') . ': ' . htmlspecialchars($ext['error'], ENT_QUOTES, 'UTF-8');
            }
        }

        if (!empty($reports)) {
            $activeSourceLabel = $okMsgs . ' merged MailWatch message(s)';
            audit_log('DMARC Analyzer: merged ' . count($reports) . ' report(s) from ' . $okMsgs . ' message(s)');
        } else {
            $errors[] = 'None of the selected messages contained a readable DMARC XML attachment in quarantine.';
        }
    }
}

// Enrich IPs & prepare aggregate summary + standalone HTML export cache
$aggregate = null;
if (!empty($reports)) {
    dmarc_enrich_ips($reports, true, 40);
    $aggregate = dmarc_aggregate_reports($reports);

    $exportDomain = !empty($aggregate['domains']) ? $aggregate['domains'][0] : 'dmarc';
    $exportHtml = dmarc_render_standalone_html($reports, $aggregate);
    $_SESSION['dmarc_last_export'] = [
        'filename' => 'dmarc-report-' . preg_replace('/[^a-zA-Z0-9.-]/', '_', $exportDomain) . '-' . gmdate('Ymd-His') . '.html',
        'html' => $exportHtml,
    ];
}

// Fetch recent DMARC report messages from maillog for quick selection (Admin / Domain Admin)
$recentDmarcMessages = [];
if ($isAdminOrDomain) {
    $sqlRecent = "SELECT id, DATE_FORMAT(timestamp, '%Y-%m-%d %H:%i') AS ts, from_address, to_address, subject, quarantined
        FROM maillog
        WHERE (" . $globalFilter . ")
          AND (subject LIKE '%Report Domain:%' OR subject LIKE '%Report-ID:%')
        ORDER BY timestamp DESC
        LIMIT 30";
    $resRecent = dbquery($sqlRecent);
    if ($resRecent) {
        while ($r = $resRecent->fetch_assoc()) {
            $recentDmarcMessages[] = $r;
        }
    }
}

$formToken = generateFormToken('/dmarc_analyzer.php token');
$csrfToken = $_SESSION['token'] ?? '';

html_start('DMARC Report Analyzer', 0, false, false);
?>
<style>
.dmarc-wrap { max-width: 1380px; margin: 12px auto 40px; padding: 0 12px; box-sizing: border-box; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
.dmarc-hero { display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 14px; background: #fff; border: 1px solid #e2e8f0; border-radius: 12px; padding: 16px 22px; margin-bottom: 18px; box-shadow: 0 1px 3px rgba(0,0,0,.04); }
.dmarc-hero-left { display: flex; align-items: center; gap: 12px; }
.dmarc-hero-icon { width: 44px; height: 44px; border-radius: 10px; background: linear-gradient(135deg, #1e3a8a, #1f6cb0); color: #fff; display: flex; align-items: center; justify-content: center; font-size: 20px; }
.dmarc-hero-title { margin: 0; font-size: 19px; font-weight: 700; color: #0f172a; }
.dmarc-hero-sub { font-size: 12px; color: #64748b; margin-top: 2px; }
.dmarc-actions { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }

.dmarc-btn { display: inline-flex; align-items: center; gap: 6px; padding: 8px 14px; border-radius: 8px; font-size: 13px; font-weight: 600; cursor: pointer; border: 1px solid transparent; text-decoration: none; transition: all .15s; }
.dmarc-btn-primary { background: #1f6cb0; color: #fff; }
.dmarc-btn-primary:hover { background: #17548c; color: #fff; }
.dmarc-btn-secondary { background: #f8fafc; color: #334155; border-color: #cbd5e1; }
.dmarc-btn-secondary:hover { background: #f1f5f9; color: #0f172a; }
.dmarc-btn-success { background: #15803d; color: #fff; }
.dmarc-btn-success:hover { background: #166534; color: #fff; }

.dmarc-alert { padding: 12px 16px; border-radius: 10px; margin-bottom: 14px; font-size: 13px; border: 1px solid; }
.dmarc-alert-err { background: #fef2f2; border-color: #fecaca; color: #991b1b; }
.dmarc-alert-warn { background: #fffbeb; border-color: #fde68a; color: #92400e; }

.dmarc-card { background: #fff; border: 1px solid #e2e8f0; border-radius: 12px; margin-bottom: 18px; overflow: hidden; box-shadow: 0 1px 3px rgba(0,0,0,.04); }
.dmarc-card-hdr { display: flex; justify-content: space-between; align-items: center; padding: 13px 18px; background: #f8fafc; border-bottom: 1px solid #e2e8f0; font-weight: 700; font-size: 14px; color: #0f172a; }
.dmarc-card-body { padding: 18px; }

.dmarc-dropzone { border: 2px dashed #cbd5e1; border-radius: 10px; padding: 18px 20px; background: #f8fafc; transition: all .15s; }
.dmarc-dropzone.dragover { border-color: #1f6cb0; background: #eff6ff; }
.dmarc-upload-row { display: flex; flex-wrap: wrap; align-items: center; gap: 12px; justify-content: space-between; }
.dmarc-file-input { flex: 1 1 320px; padding: 8px 10px; background: #fff; border: 1px solid #cbd5e1; border-radius: 8px; font-size: 13px; color: #0f172a; cursor: pointer; }
.dmarc-file-list { margin-top: 10px; font-size: 12px; color: #334155; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }

.dmarc-kpi-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(165px, 1fr)); gap: 12px; margin-bottom: 16px; }
.dmarc-kpi { background: #fff; border: 1px solid #e2e8f0; border-radius: 10px; padding: 14px 16px; }
.dmarc-kpi-lbl { font-size: 11px; text-transform: uppercase; letter-spacing: .04em; color: #64748b; font-weight: 600; }
.dmarc-kpi-val { font-size: 22px; font-weight: 700; color: #0f172a; margin-top: 4px; }
.dmarc-kpi-val.ok { color: #15803d; }
.dmarc-kpi-val.bad { color: #b91c1c; }

.dmarc-progress { height: 10px; background: #fee2e2; border-radius: 999px; overflow: hidden; margin-bottom: 18px; }
.dmarc-progress-fill { height: 100%; background: linear-gradient(90deg, #16a34a, #22c55e); transition: width .3s; }

.dmarc-toolbar { display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 10px; padding: 12px 16px; border-bottom: 1px solid #e2e8f0; background: #fcfcfd; }
.dmarc-tabs { display: flex; gap: 6px; }
.dmarc-tab { padding: 6px 12px; border-radius: 7px; font-size: 12px; font-weight: 600; cursor: pointer; border: 1px solid #cbd5e1; background: #fff; color: #475569; }
.dmarc-tab.active { background: #1f6cb0; color: #fff; border-color: #1f6cb0; }
.dmarc-search { padding: 7px 12px; border: 1px solid #cbd5e1; border-radius: 8px; font-size: 13px; width: 280px; max-width: 100%; }

.dmarc-table-wrap { overflow-x: auto; }
.dmarc-table { width: 100%; border-collapse: collapse; font-size: 13px; }
.dmarc-table th, .dmarc-table td { padding: 10px 12px; border-bottom: 1px solid #e2e8f0; text-align: left; vertical-align: top; }
.dmarc-table th { background: #f8fafc; font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: .04em; color: #475569; }
.dmarc-table tr.row-fail { background: #fef2f2; }
.dmarc-table tr:hover { background: #f8fafc; }
.dmarc-table tr.row-fail:hover { background: #fee2e2; }

.dmarc-pill { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; white-space: nowrap; }
.dmarc-pill-pass { background: #dcfce7; color: #15803d; }
.dmarc-pill-fail { background: #fee2e2; color: #b91c1c; }
.dmarc-pill-warn { background: #fef3c7; color: #b45309; }
.dmarc-pill-neutral { background: #e2e8f0; color: #334155; }
.dmarc-sub { font-size: 11px; color: #64748b; margin-top: 3px; line-height: 1.4; }
.dmarc-mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; }
.dmarc-raw-xml { background: #0f172a; color: #e2e8f0; padding: 14px; border-radius: 8px; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; overflow-x: auto; max-height: 420px; white-space: pre; }

@media print {
  .noprint, .dmarc-upload-section, .dmarc-recent-section, .dmarc-toolbar, .dmarc-raw-section { display: none !important; }
  .dmarc-wrap { max-width: 100%; margin: 0; padding: 0; }
  .dmarc-card { box-shadow: none; break-inside: avoid; }
}
</style>

<div class="dmarc-wrap">
  <!-- Header -->
  <div class="dmarc-hero">
    <div class="dmarc-hero-left">
      <div class="dmarc-hero-icon">📊</div>
      <div>
        <h2 class="dmarc-hero-title">DMARC Aggregate Report Analyzer</h2>
        <div class="dmarc-hero-sub">
          RFC 7489 XML / GZ / ZIP parser &amp; HTML report generator
          <?php if ($activeSourceLabel !== ''): ?>
            &nbsp;&bull;&nbsp;<strong><?= htmlspecialchars($activeSourceLabel, ENT_QUOTES, 'UTF-8') ?></strong>
          <?php endif; ?>
        </div>
      </div>
    </div>
    <div class="dmarc-actions noprint">
      <?php if ($sourceMessage !== null): ?>
        <a class="dmarc-btn dmarc-btn-secondary" href="detail.php?token=<?= urlencode($csrfToken) ?>&amp;id=<?= urlencode($sourceMessage->id) ?>">← Back to Message</a>
      <?php endif; ?>
      <?php if ($aggregate !== null): ?>
        <form action="dmarc_analyzer.php" method="post" style="display:inline;">
          <input type="hidden" name="token" value="<?= htmlspecialchars($csrfToken, ENT_QUOTES, 'UTF-8') ?>">
          <input type="hidden" name="formtoken" value="<?= htmlspecialchars($formToken, ENT_QUOTES, 'UTF-8') ?>">
          <input type="hidden" name="action" value="download_html">
          <button type="submit" class="dmarc-btn dmarc-btn-success">⬇ Download HTML Report</button>
        </form>
        <button type="button" class="dmarc-btn dmarc-btn-secondary" onclick="window.dmarcExportCsv()">⬇ Export CSV</button>
        <button type="button" class="dmarc-btn dmarc-btn-secondary" onclick="window.print()">🖨 Print / PDF</button>
      <?php endif; ?>
      <?php if ($isAdminOrDomain): ?>
        <a class="dmarc-btn dmarc-btn-secondary" href="other.php">Tools &amp; Links</a>
      <?php endif; ?>
    </div>
  </div>

  <!-- Alerts -->
  <?php foreach ($errors as $err): ?>
    <div class="dmarc-alert dmarc-alert-err"><strong>✖ Error:</strong> <?= htmlspecialchars($err, ENT_QUOTES, 'UTF-8') ?></div>
  <?php endforeach; ?>
  <?php foreach ($warnings as $warn): ?>
    <div class="dmarc-alert dmarc-alert-warn"><strong>⚠ Notice:</strong> <?= $warn ?></div>
  <?php endforeach; ?>

  <!-- Parsed Report Output -->
  <?php if ($aggregate !== null): ?>
    <?php
      $passPct = $aggregate['pass_rate'];
      $failPct = $aggregate['total_messages'] > 0 ? round(100 - $passPct, 1) : 0;
    ?>
    <!-- KPIs -->
    <div class="dmarc-kpi-grid">
      <div class="dmarc-kpi">
        <div class="dmarc-kpi-lbl">Total Messages</div>
        <div class="dmarc-kpi-val"><?= number_format($aggregate['total_messages']) ?></div>
      </div>
      <div class="dmarc-kpi">
        <div class="dmarc-kpi-lbl">DMARC Pass</div>
        <div class="dmarc-kpi-val ok"><?= number_format($aggregate['pass_count']) ?> <span style="font-size:14px;">(<?= $passPct ?>%)</span></div>
      </div>
      <div class="dmarc-kpi">
        <div class="dmarc-kpi-lbl">DMARC Fail</div>
        <div class="dmarc-kpi-val <?= $aggregate['fail_count'] > 0 ? 'bad' : 'ok' ?>"><?= number_format($aggregate['fail_count']) ?> <span style="font-size:14px;">(<?= $failPct ?>%)</span></div>
      </div>
      <div class="dmarc-kpi">
        <div class="dmarc-kpi-lbl">DKIM Aligned</div>
        <div class="dmarc-kpi-val"><?= number_format($aggregate['dkim_pass_count']) ?></div>
      </div>
      <div class="dmarc-kpi">
        <div class="dmarc-kpi-lbl">SPF Aligned</div>
        <div class="dmarc-kpi-val"><?= number_format($aggregate['spf_pass_count']) ?></div>
      </div>
      <div class="dmarc-kpi">
        <div class="dmarc-kpi-lbl">Disposition (N / Q / R)</div>
        <div class="dmarc-kpi-val" style="font-size:16px;padding-top:4px;"><?= number_format($aggregate['disp_none']) ?> / <?= number_format($aggregate['disp_quarantine']) ?> / <?= number_format($aggregate['disp_reject']) ?></div>
      </div>
      <div class="dmarc-kpi">
        <div class="dmarc-kpi-lbl">Unique Source IPs</div>
        <div class="dmarc-kpi-val"><?= number_format($aggregate['unique_ips']) ?></div>
      </div>
    </div>

    <div class="dmarc-progress" title="DMARC Pass Rate: <?= $passPct ?>%">
      <div class="dmarc-progress-fill" style="width: <?= $passPct ?>%;"></div>
    </div>

    <!-- Metadata & Published Policy -->
    <div class="dmarc-card">
      <div class="dmarc-card-hdr">
        <span>📋 Report Metadata &amp; Published Policy (<?= count($reports) ?> report<?= count($reports) === 1 ? '' : 's' ?>)</span>
      </div>
      <div class="dmarc-table-wrap">
        <table class="dmarc-table">
          <thead>
            <tr>
              <th>Reporting Organization</th>
              <th>Policy Domain</th>
              <th>Report ID</th>
              <th>Date Range (UTC)</th>
              <th>Published Policy</th>
              <th>Source</th>
            </tr>
          </thead>
          <tbody>
            <?php foreach ($reports as $rep): $m = $rep['metadata']; $p = $rep['policy']; ?>
            <tr>
              <td>
                <strong><?= htmlspecialchars($m['org_name'], ENT_QUOTES, 'UTF-8') ?></strong>
                <?php if ($m['email'] !== ''): ?>
                  <div class="dmarc-sub"><?= htmlspecialchars($m['email'], ENT_QUOTES, 'UTF-8') ?></div>
                <?php endif; ?>
              </td>
              <td><strong><?= htmlspecialchars($p['domain'], ENT_QUOTES, 'UTF-8') ?></strong></td>
              <td><span class="dmarc-mono"><?= htmlspecialchars($m['report_id'], ENT_QUOTES, 'UTF-8') ?></span></td>
              <td class="dmarc-mono"><?= htmlspecialchars($m['date_begin_str'], ENT_QUOTES, 'UTF-8') ?><br><?= htmlspecialchars($m['date_end_str'], ENT_QUOTES, 'UTF-8') ?></td>
              <td>
                <span class="dmarc-pill <?= $p['p'] === 'reject' ? 'dmarc-pill-pass' : ($p['p'] === 'quarantine' ? 'dmarc-pill-warn' : 'dmarc-pill-neutral') ?>">p=<?= htmlspecialchars($p['p'], ENT_QUOTES, 'UTF-8') ?></span>
                <?php if ($p['sp'] !== ''): ?>
                  <span class="dmarc-pill dmarc-pill-neutral">sp=<?= htmlspecialchars($p['sp'], ENT_QUOTES, 'UTF-8') ?></span>
                <?php endif; ?>
                <div class="dmarc-sub dmarc-mono">adkim=<?= htmlspecialchars($p['adkim'], ENT_QUOTES, 'UTF-8') ?> &middot; aspf=<?= htmlspecialchars($p['aspf'], ENT_QUOTES, 'UTF-8') ?> &middot; pct=<?= (int)$p['pct'] ?>%</div>
              </td>
              <td>
                <span class="dmarc-mono"><?= htmlspecialchars($rep['source_name'], ENT_QUOTES, 'UTF-8') ?></span>
                <?php if (!empty($rep['message_id'])): ?>
                  <div class="dmarc-sub"><a href="detail.php?token=<?= urlencode($csrfToken) ?>&amp;id=<?= urlencode($rep['message_id']) ?>">View msg</a></div>
                <?php endif; ?>
              </td>
            </tr>
            <?php endforeach; ?>
          </tbody>
        </table>
      </div>
    </div>

    <!-- Records Table -->
    <div class="dmarc-card">
      <div class="dmarc-card-hdr">
        <span>🔍 Authentication Records (<?= count($aggregate['records']) ?> row<?= count($aggregate['records']) === 1 ? '' : 's' ?>)</span>
        <span id="dmarcRowCounter" style="font-size:12px;font-weight:500;color:#64748b;"></span>
      </div>
      <div class="dmarc-toolbar noprint">
        <div class="dmarc-tabs">
          <button type="button" class="dmarc-tab active" data-filter="all" onclick="window.dmarcSetFilter('all', this)">All (<?= count($aggregate['records']) ?>)</button>
          <button type="button" class="dmarc-tab" data-filter="fail" onclick="window.dmarcSetFilter('fail', this)">DMARC Fail Only</button>
          <button type="button" class="dmarc-tab" data-filter="pass" onclick="window.dmarcSetFilter('pass', this)">DMARC Pass Only</button>
        </div>
        <input type="text" id="dmarcSearchInput" class="dmarc-search" placeholder="Search IP, PTR, domain, selector, ASN..." oninput="window.dmarcApplyFilters()">
      </div>
      <div class="dmarc-table-wrap">
        <table class="dmarc-table" id="dmarcRecordsTable">
          <thead>
            <tr>
              <th>Source IP / PTR / GeoIP</th>
              <th style="text-align:right;">Count</th>
              <th>DMARC</th>
              <th>Disposition</th>
              <th>DKIM (Alignment &amp; Auth)</th>
              <th>SPF (Alignment &amp; Auth)</th>
              <th>Identifiers</th>
              <th>Override Reason</th>
            </tr>
          </thead>
          <tbody>
            <?php foreach ($aggregate['records'] as $r): ?>
            <tr class="<?= $r['dmarc_pass'] ? 'dmarc-rec-pass' : 'row-fail dmarc-rec-fail' ?>" data-status="<?= $r['dmarc_pass'] ? 'pass' : 'fail' ?>">
              <td>
                <strong class="dmarc-mono"><?= htmlspecialchars($r['source_ip'], ENT_QUOTES, 'UTF-8') ?></strong>
                <?php if ($r['ptr'] !== ''): ?>
                  <div class="dmarc-sub dmarc-mono"><?= htmlspecialchars($r['ptr'], ENT_QUOTES, 'UTF-8') ?></div>
                <?php endif; ?>
                <?php if ($r['country'] !== '' || $r['asn'] !== ''): ?>
                  <div class="dmarc-sub"><?= htmlspecialchars(trim($r['country'] . ($r['asn'] !== '' ? ' · ' . $r['asn'] : '')), ENT_QUOTES, 'UTF-8') ?></div>
                <?php endif; ?>
              </td>
              <td style="text-align:right;font-weight:700;"><?= number_format($r['count']) ?></td>
              <td>
                <span class="dmarc-pill <?= $r['dmarc_pass'] ? 'dmarc-pill-pass' : 'dmarc-pill-fail' ?>"><?= $r['dmarc_pass'] ? '✔ PASS' : '✖ FAIL' ?></span>
              </td>
              <td>
                <?php
                  $dc = ($r['disposition'] === 'reject') ? 'dmarc-pill-fail' : (($r['disposition'] === 'quarantine') ? 'dmarc-pill-warn' : 'dmarc-pill-neutral');
                ?>
                <span class="dmarc-pill <?= $dc ?>"><?= strtoupper(htmlspecialchars($r['disposition'], ENT_QUOTES, 'UTF-8')) ?></span>
              </td>
              <td>
                <span class="dmarc-pill <?= $r['dkim_aligned'] === 'pass' ? 'dmarc-pill-pass' : 'dmarc-pill-fail' ?>">Aligned: <?= strtoupper(htmlspecialchars($r['dkim_aligned'], ENT_QUOTES, 'UTF-8')) ?></span>
                <?php foreach ($r['auth_dkim'] as $d): ?>
                  <div class="dmarc-sub dmarc-mono">
                    <?= htmlspecialchars($d['domain'], ENT_QUOTES, 'UTF-8') ?><?= $d['selector'] !== '' ? ' (s=' . htmlspecialchars($d['selector'], ENT_QUOTES, 'UTF-8') . ')' : '' ?>:
                    <strong><?= htmlspecialchars($d['result'], ENT_QUOTES, 'UTF-8') ?></strong>
                  </div>
                <?php endforeach; ?>
              </td>
              <td>
                <span class="dmarc-pill <?= $r['spf_aligned'] === 'pass' ? 'dmarc-pill-pass' : 'dmarc-pill-fail' ?>">Aligned: <?= strtoupper(htmlspecialchars($r['spf_aligned'], ENT_QUOTES, 'UTF-8')) ?></span>
                <?php foreach ($r['auth_spf'] as $s): ?>
                  <div class="dmarc-sub dmarc-mono">
                    <?= htmlspecialchars($s['domain'], ENT_QUOTES, 'UTF-8') ?> (<?= htmlspecialchars($s['scope'], ENT_QUOTES, 'UTF-8') ?>):
                    <strong><?= htmlspecialchars($s['result'], ENT_QUOTES, 'UTF-8') ?></strong>
                  </div>
                <?php endforeach; ?>
              </td>
              <td>
                <div class="dmarc-mono"><?= htmlspecialchars($r['header_from'], ENT_QUOTES, 'UTF-8') ?></div>
                <?php if ($r['envelope_from'] !== ''): ?>
                  <div class="dmarc-sub dmarc-mono">mfrom: <?= htmlspecialchars($r['envelope_from'], ENT_QUOTES, 'UTF-8') ?></div>
                <?php endif; ?>
                <?php if (count($reports) > 1): ?>
                  <div class="dmarc-sub">org: <?= htmlspecialchars($r['org_name'], ENT_QUOTES, 'UTF-8') ?></div>
                <?php endif; ?>
              </td>
              <td>
                <?php if (!empty($r['reasons'])): ?>
                  <?php foreach ($r['reasons'] as $reason): ?>
                    <span class="dmarc-pill dmarc-pill-warn"><?= htmlspecialchars($reason['type'], ENT_QUOTES, 'UTF-8') ?></span>
                    <?php if ($reason['comment'] !== ''): ?>
                      <div class="dmarc-sub"><?= htmlspecialchars($reason['comment'], ENT_QUOTES, 'UTF-8') ?></div>
                    <?php endif; ?>
                  <?php endforeach; ?>
                <?php else: ?>
                  <span style="color:#94a3b8;">—</span>
                <?php endif; ?>
              </td>
            </tr>
            <?php endforeach; ?>
          </tbody>
        </table>
      </div>
    </div>

    <!-- Raw XML Viewer -->
    <div class="dmarc-card dmarc-raw-section noprint">
      <div class="dmarc-card-hdr" style="cursor:pointer;" onclick="var b=document.getElementById('dmarcRawBody'); b.style.display=(b.style.display==='none'?'block':'none');">
        <span>📄 Raw DMARC XML (<?= count($reports) ?> file<?= count($reports) === 1 ? '' : 's' ?>)</span>
        <span style="font-size:12px;color:#64748b;">Click to toggle</span>
      </div>
      <div class="dmarc-card-body" id="dmarcRawBody" style="display:none;">
        <?php foreach ($reports as $idx => $rep): ?>
          <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px;<?= $idx > 0 ? 'margin-top:16px;' : '' ?>">
            <strong class="dmarc-mono"><?= htmlspecialchars($rep['source_name'], ENT_QUOTES, 'UTF-8') ?></strong>
            <button type="button" class="dmarc-btn dmarc-btn-secondary" style="padding:4px 10px;font-size:12px;" onclick="window.dmarcCopyXml(<?= $idx ?>)">📋 Copy XML</button>
          </div>
          <pre class="dmarc-raw-xml" id="dmarcXmlPre<?= $idx ?>"><?= htmlspecialchars($rep['raw_xml'], ENT_QUOTES, 'UTF-8') ?></pre>
        <?php endforeach; ?>
      </div>
    </div>
  <?php endif; ?>

  <!-- Upload Card (Admin / Domain Admin) -->
  <?php if ($isAdminOrDomain): ?>
  <div class="dmarc-card dmarc-upload-section noprint">
    <div class="dmarc-card-hdr">
      <span>📤 Upload DMARC Report File(s) (.xml, .gz, .xml.gz, .zip)</span>
    </div>
    <div class="dmarc-card-body">
      <form action="dmarc_analyzer.php" method="post" enctype="multipart/form-data" id="dmarcUploadForm">
        <input type="hidden" name="token" value="<?= htmlspecialchars($csrfToken, ENT_QUOTES, 'UTF-8') ?>">
        <input type="hidden" name="formtoken" value="<?= htmlspecialchars($formToken, ENT_QUOTES, 'UTF-8') ?>">
        <input type="hidden" name="action" value="upload">
        <div class="dmarc-dropzone" id="dmarcDropzone">
          <div style="margin-bottom:10px;">
            <label for="dmarcFilesInput" style="font-weight:600;color:#1e293b;display:block;">Select DMARC report file(s) or drag &amp; drop them here:</label>
            <div style="font-size:12px;color:#64748b;margin-top:2px;">Supports single or multiple <code>.xml</code>, <code>.gz</code>, <code>.xml.gz</code>, and <code>.zip</code> files (max 5 MB each)</div>
          </div>
          <div class="dmarc-upload-row">
            <input type="file" name="dmarc_files[]" id="dmarcFilesInput" class="dmarc-file-input" accept=".xml,.gz,.gzip,.zip,application/xml,text/xml,application/gzip,application/zip" multiple required>
            <button type="submit" class="dmarc-btn dmarc-btn-primary">📊 Analyze Uploaded File(s)</button>
          </div>
          <div class="dmarc-file-list" id="dmarcSelectedFiles"></div>
        </div>
      </form>
    </div>
  </div>

  <!-- Recent DMARC Reports in MailWatch DB -->
  <div class="dmarc-card dmarc-recent-section noprint">
    <div class="dmarc-card-hdr">
      <span>📬 Recent DMARC Reports in MailWatch (<?= count($recentDmarcMessages) ?>)</span>
    </div>
    <?php if (empty($recentDmarcMessages)): ?>
      <div class="dmarc-card-body" style="color:#64748b;font-size:13px;">No recent messages with "Report Domain:" or "Report-ID:" in Subject were found in your accessible mail logs.</div>
    <?php else: ?>
      <form action="dmarc_analyzer.php" method="post" id="dmarcMergeForm">
        <input type="hidden" name="token" value="<?= htmlspecialchars($csrfToken, ENT_QUOTES, 'UTF-8') ?>">
        <input type="hidden" name="formtoken" value="<?= htmlspecialchars($formToken, ENT_QUOTES, 'UTF-8') ?>">
        <input type="hidden" name="action" value="analyze_messages">
        <div class="dmarc-table-wrap">
          <table class="dmarc-table">
            <thead>
              <tr>
                <th style="width:34px;text-align:center;"><input type="checkbox" onclick="document.querySelectorAll('.dmarc-msg-cb').forEach(c=>c.checked=this.checked);"></th>
                <th>Date/Time</th>
                <th>From</th>
                <th>To</th>
                <th>Subject</th>
                <th style="text-align:right;">Action</th>
              </tr>
            </thead>
            <tbody>
              <?php foreach ($recentDmarcMessages as $rm): ?>
              <tr>
                <td style="text-align:center;"><input type="checkbox" class="dmarc-msg-cb" name="msg_ids[]" value="<?= htmlspecialchars($rm['id'], ENT_QUOTES, 'UTF-8') ?>"></td>
                <td class="dmarc-mono" style="white-space:nowrap;"><?= htmlspecialchars($rm['ts'], ENT_QUOTES, 'UTF-8') ?></td>
                <td class="dmarc-mono"><?= htmlspecialchars($rm['from_address'], ENT_QUOTES, 'UTF-8') ?></td>
                <td class="dmarc-mono"><?= htmlspecialchars($rm['to_address'], ENT_QUOTES, 'UTF-8') ?></td>
                <td><?= htmlspecialchars($rm['subject'], ENT_QUOTES, 'UTF-8') ?></td>
                <td style="text-align:right;white-space:nowrap;">
                  <a class="dmarc-btn dmarc-btn-primary" style="padding:4px 10px;font-size:12px;" href="dmarc_analyzer.php?token=<?= urlencode($csrfToken) ?>&amp;id=<?= urlencode($rm['id']) ?>">📊 Analyze</a>
                  <a class="dmarc-btn dmarc-btn-secondary" style="padding:4px 10px;font-size:12px;" href="detail.php?token=<?= urlencode($csrfToken) ?>&amp;id=<?= urlencode($rm['id']) ?>">Details</a>
                </td>
              </tr>
              <?php endforeach; ?>
            </tbody>
          </table>
        </div>
        <div style="padding:12px 16px;background:#f8fafc;border-top:1px solid #e2e8f0;display:flex;justify-content:space-between;align-items:center;">
          <span style="font-size:12px;color:#64748b;">Select multiple reports to generate a combined HTML summary (up to 25).</span>
          <button type="submit" class="dmarc-btn dmarc-btn-primary">📊 Analyze Selected (Merge)</button>
        </div>
      </form>
    <?php endif; ?>
  </div>
  <?php endif; ?>
</div>

<script>
(function() {
  'use strict';

  var currentFilter = 'all';

  window.dmarcSetFilter = function(f, btn) {
    currentFilter = f;
    document.querySelectorAll('.dmarc-tab').forEach(function(b) { b.classList.remove('active'); });
    if (btn) btn.classList.add('active');
    window.dmarcApplyFilters();
  };

  window.dmarcApplyFilters = function() {
    var table = document.getElementById('dmarcRecordsTable');
    if (!table) return;
    var q = (document.getElementById('dmarcSearchInput').value || '').toLowerCase().trim();
    var rows = table.querySelectorAll('tbody tr');
    var shown = 0;
    rows.forEach(function(tr) {
      var st = tr.getAttribute('data-status');
      var okStatus = (currentFilter === 'all' || st === currentFilter);
      var okSearch = (!q || tr.innerText.toLowerCase().indexOf(q) !== -1);
      var vis = okStatus && okSearch;
      tr.style.display = vis ? '' : 'none';
      if (vis) shown++;
    });
    var counter = document.getElementById('dmarcRowCounter');
    if (counter) counter.textContent = 'Showing ' + shown + ' of ' + rows.length;
  };

  window.dmarcExportCsv = function() {
    var table = document.getElementById('dmarcRecordsTable');
    if (!table) return;
    var esc = function(s) {
      s = String(s || '').replace(/\s+/g, ' ').trim();
      if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
      return '"' + s.replace(/"/g, '""') + '"';
    };
    var csv = '\uFEFFSource IP / Info,Count,DMARC,Disposition,DKIM,SPF,Identifiers,Override Reason\r\n';
    table.querySelectorAll('tbody tr').forEach(function(tr) {
      if (tr.style.display === 'none') return;
      var cols = [];
      tr.querySelectorAll('td').forEach(function(td) { cols.push(esc(td.innerText)); });
      csv += cols.join(',') + '\r\n';
    });
    var blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    var a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = 'dmarc_records_' + (new Date().toISOString().slice(0, 10)) + '.csv';
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
  };

  window.dmarcCopyXml = function(idx) {
    var pre = document.getElementById('dmarcXmlPre' + idx);
    if (!pre) return;
    var text = pre.textContent || '';
    if (navigator.clipboard && window.isSecureContext) {
      navigator.clipboard.writeText(text);
    } else {
      var ta = document.createElement('textarea');
      ta.value = text;
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      document.body.removeChild(ta);
    }
  };

  // Drag & Drop upload handling
  var dz = document.getElementById('dmarcDropzone');
  var fi = document.getElementById('dmarcFilesInput');
  var fl = document.getElementById('dmarcSelectedFiles');

  function updateFileList() {
    if (!fi || !fl) return;
    if (!fi.files || fi.files.length === 0) {
      fl.textContent = '';
      return;
    }
    var names = [];
    for (var i = 0; i < fi.files.length; i++) {
      names.push(fi.files[i].name + ' (' + Math.ceil(fi.files[i].size / 1024) + ' KB)');
    }
    fl.textContent = 'Selected: ' + names.join(', ');
  }

  if (fi) {
    fi.addEventListener('change', updateFileList);
  }
  if (dz && fi) {
    ['dragenter', 'dragover'].forEach(function(ev) {
      dz.addEventListener(ev, function(e) { e.preventDefault(); dz.classList.add('dragover'); });
    });
    ['dragleave', 'drop'].forEach(function(ev) {
      dz.addEventListener(ev, function(e) { e.preventDefault(); dz.classList.remove('dragover'); });
    });
    dz.addEventListener('drop', function(e) {
      if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files.length > 0) {
        fi.files = e.dataTransfer.files;
        updateFileList();
      }
    });
  }

  window.dmarcApplyFilters();
})();
</script>
<?php
html_end();
dbclose();
