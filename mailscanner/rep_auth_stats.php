<?php

/*
 * MailWatch for MailScanner
 * Copyright (C) 2003-2026 MailWatch Team
 *
 * SPF / DKIM / DMARC Email Authentication Statistics Report
 */

require_once __DIR__ . '/filter.inc.php';
require_once __DIR__ . '/functions.php';

// Authentication checking
require __DIR__ . '/login.function.php';

$reportTitle = __('authstats14', false) ?: 'SPF / DKIM / DMARC Authentication';
$filter = html_start($reportTitle, 0, false, true);

$msgView = isset($_GET['view']) ? deepSanitizeInput($_GET['view'], 'url') : 'all_fail';
$validViews = ['all_fail', 'dmarc_fail', 'spf_fail', 'dkim_fail', 'ham_fail'];
if (!in_array($msgView, $validViews, true)) {
    $msgView = 'all_fail';
}

$t0 = microtime(true);
$filterSql = $filter->CreateSQL();
$spamCond = MailWatchMetrics::sqlSpam();

// SQL predicates combining Authentication-Results headers + SpamAssassin rules
$spfPass = "(headers LIKE '%spf=pass%' OR spamreport LIKE '%SPF_PASS%')";
$spfFail = "(headers LIKE '%spf=fail%' OR spamreport LIKE '%SPF_FAIL%')";
$spfSoft = "(headers LIKE '%spf=softfail%' OR spamreport LIKE '%SPF_SOFTFAIL%')";
$spfNone = "(NOT {$spfPass} AND NOT {$spfFail} AND NOT {$spfSoft})";

$dkimPass = "(headers LIKE '%dkim=pass%' OR spamreport LIKE '%DKIM_VALID_AU%' OR spamreport LIKE '%DKIM_VALID %')";
$dkimFail = "(NOT {$dkimPass} AND (headers LIKE '%dkim=fail%' OR spamreport LIKE '%DKIM_INVALID%'))";
$dkimNone = "(NOT {$dkimPass} AND NOT {$dkimFail})";

$dmarcPass = "(headers LIKE '%dmarc=pass%' OR spamreport LIKE '%DMARC_PASS%')";
$dmarcFail = "(NOT {$dmarcPass} AND (headers LIKE '%dmarc=fail%' OR spamreport LIKE '%DMARC_REJECT%' OR spamreport LIKE '%DMARC_QUAR%'))";
$dmarcNone = "(NOT {$dmarcPass} AND NOT {$dmarcFail})";

$anyFail = "({$spfFail} OR {$dkimFail} OR {$dmarcFail})";
$triplePass = "({$spfPass} AND {$dkimPass} AND {$dmarcPass})";

// 1. Single-pass daily + overall aggregate KPI query (avoids scanning `headers` twice)
$aggSql = "
SELECT
  date,
  COUNT(*) AS total_msgs,
  SUM(CASE WHEN {$spamCond} THEN 1 ELSE 0 END) AS total_spam,
  SUM(CASE WHEN {$spfPass} THEN 1 ELSE 0 END) AS spf_pass,
  SUM(CASE WHEN {$spfSoft} THEN 1 ELSE 0 END) AS spf_soft,
  SUM(CASE WHEN {$spfFail} THEN 1 ELSE 0 END) AS spf_fail,
  SUM(CASE WHEN {$dkimPass} THEN 1 ELSE 0 END) AS dkim_pass,
  SUM(CASE WHEN {$dkimFail} THEN 1 ELSE 0 END) AS dkim_fail,
  SUM(CASE WHEN {$dmarcPass} THEN 1 ELSE 0 END) AS dmarc_pass,
  SUM(CASE WHEN {$dmarcFail} THEN 1 ELSE 0 END) AS dmarc_fail,
  SUM(CASE WHEN {$triplePass} THEN 1 ELSE 0 END) AS triple_pass,
  SUM(CASE WHEN {$anyFail} THEN 1 ELSE 0 END) AS any_fail,
  SUM(CASE WHEN {$anyFail} AND ({$spamCond}) THEN 1 ELSE 0 END) AS fail_spam,
  SUM(CASE WHEN {$anyFail} AND NOT ({$spamCond}) THEN 1 ELSE 0 END) AS fail_ham
FROM maillog
WHERE 1=1
{$filterSql}
GROUP BY date
ORDER BY date DESC
";
$aggRes = dbquery($aggSql);

$totalMsgs = 0;
$totalSpam = 0;
$cSpfPass = 0;
$cSpfSoft = 0;
$cSpfFail = 0;
$cDkimPass = 0;
$cDkimFail = 0;
$cDmarcPass = 0;
$cDmarcFail = 0;
$cTriplePass = 0;
$cAnyFail = 0;
$cFailSpam = 0;
$cFailHam = 0;
$trendRows = [];

if ($aggRes) {
    while ($r = $aggRes->fetch_assoc()) {
        $totalMsgs += (int)$r['total_msgs'];
        $totalSpam += (int)$r['total_spam'];
        $cSpfPass += (int)$r['spf_pass'];
        $cSpfSoft += (int)$r['spf_soft'];
        $cSpfFail += (int)$r['spf_fail'];
        $cDkimPass += (int)$r['dkim_pass'];
        $cDkimFail += (int)$r['dkim_fail'];
        $cDmarcPass += (int)$r['dmarc_pass'];
        $cDmarcFail += (int)$r['dmarc_fail'];
        $cTriplePass += (int)$r['triple_pass'];
        $cAnyFail += (int)$r['any_fail'];
        $cFailSpam += (int)$r['fail_spam'];
        $cFailHam += (int)$r['fail_ham'];
        if (count($trendRows) < 30) {
            $trendRows[] = [
                'date' => $r['date'],
                'spf_pass' => (int)$r['spf_pass'],
                'dkim_pass' => (int)$r['dkim_pass'],
                'dmarc_pass' => (int)$r['dmarc_pass'],
                'auth_fail' => (int)$r['any_fail'],
            ];
        }
    }
}
$trendRows = array_reverse($trendRows);

$cSpfNone = max(0, $totalMsgs - $cSpfPass - $cSpfSoft - $cSpfFail);
$cDkimNone = max(0, $totalMsgs - $cDkimPass - $cDkimFail);
$cDmarcNone = max(0, $totalMsgs - $cDmarcPass - $cDmarcFail);

$pct = static function ($n, $d) {
    return $d > 0 ? round(($n / $d) * 100, 1) : 0.0;
};

// 3. Top sender domains with authentication failures
$domSql = "
SELECT
  LOWER(from_domain) AS dom,
  COUNT(*) AS total,
  SUM(CASE WHEN {$spamCond} THEN 1 ELSE 0 END) AS spam,
  SUM(CASE WHEN NOT ({$spamCond}) THEN 1 ELSE 0 END) AS ham,
  SUM(CASE WHEN {$spfFail} THEN 1 ELSE 0 END) AS spf_fail,
  SUM(CASE WHEN {$spfSoft} THEN 1 ELSE 0 END) AS spf_soft,
  SUM(CASE WHEN {$dkimFail} THEN 1 ELSE 0 END) AS dkim_fail,
  SUM(CASE WHEN {$dmarcFail} THEN 1 ELSE 0 END) AS dmarc_fail,
  SUM(CASE WHEN {$anyFail} THEN 1 ELSE 0 END) AS any_fail
FROM maillog
WHERE from_domain IS NOT NULL AND from_domain <> ''
{$filterSql}
GROUP BY LOWER(from_domain)
HAVING any_fail > 0
ORDER BY any_fail DESC, total DESC
LIMIT 30
";
$domRes = dbquery($domSql);
$failDomains = [];
if ($domRes) {
    while ($r = $domRes->fetch_assoc()) {
        $failDomains[] = $r;
    }
}

// 4. Recent messages with auth failures
$recentCond = "AND {$anyFail}";
if ($msgView === 'dmarc_fail') {
    $recentCond = "AND {$dmarcFail}";
} elseif ($msgView === 'spf_fail') {
    $recentCond = "AND ({$spfFail} OR {$spfSoft})";
} elseif ($msgView === 'dkim_fail') {
    $recentCond = "AND {$dkimFail}";
} elseif ($msgView === 'ham_fail') {
    $recentCond = "AND NOT ({$spamCond}) AND {$anyFail}";
}

$recentSql = "
SELECT
  id, date, time, from_address, to_address, subject, sascore,
  CASE WHEN {$spamCond} THEN 1 ELSE 0 END AS is_spam_flag,
  CASE WHEN {$spfPass} THEN 'pass' WHEN {$spfFail} THEN 'fail' WHEN {$spfSoft} THEN 'softfail' ELSE 'none' END AS spf_st,
  CASE WHEN {$dkimPass} THEN 'pass' WHEN {$dkimFail} THEN 'fail' ELSE 'none' END AS dkim_st,
  CASE WHEN {$dmarcPass} THEN 'pass' WHEN {$dmarcFail} THEN 'fail' ELSE 'none' END AS dmarc_st
FROM maillog
WHERE 1=1
{$filterSql}
{$recentCond}
ORDER BY timestamp DESC
LIMIT 25
";
$recentRes = dbquery($recentSql);
$recentMessages = [];
if ($recentRes) {
    while ($r = $recentRes->fetch_assoc()) {
        $recentMessages[] = $r;
    }
}

$elapsed = round(microtime(true) - $t0, 3);
$exportFileName = 'auth_failing_domains_' . date('Ymd') . '.csv';
?>

<style>
.auth-kpi-grid { display:grid; grid-template-columns:repeat(auto-fit, minmax(195px, 1fr)); gap:12px; margin:10px 0 18px 0; }
.auth-kpi-card { background:var(--bg-card,#fff); border:1px solid var(--border-color,#e2e8f0); border-radius:10px; padding:14px 16px; box-shadow:0 1px 2px rgba(0,0,0,0.04); display:flex; flex-direction:column; gap:4px; }
.auth-kpi-label { font-size:11px; text-transform:uppercase; letter-spacing:0.05em; color:var(--text-muted,#64748b); font-weight:600; }
.auth-kpi-val { font-size:21px; font-weight:700; color:var(--text-primary,#0f172a); line-height:1.2; }
.auth-kpi-sub { font-size:11.5px; color:var(--text-muted,#64748b); }
.auth-charts-grid { display:grid; grid-template-columns:repeat(auto-fit, minmax(420px, 1fr)); gap:16px; margin-bottom:18px; }
.auth-chart-card { background:var(--bg-card,#fff); border:1px solid var(--border-color,#e2e8f0); border-radius:10px; padding:14px 16px; box-shadow:0 1px 2px rgba(0,0,0,0.04); }
.auth-chart-title { font-size:13.5px; font-weight:700; color:var(--text-primary,#0f172a); margin:0 0 10px 0; }
.auth-pill { display:inline-block; padding:2px 7px; border-radius:999px; font-size:10.5px; font-weight:700; text-transform:uppercase; }
.auth-pill-pass { background:#dcfce7; color:#166534; }
.auth-pill-fail { background:#fee2e2; color:#991b1b; }
.auth-pill-softfail { background:#fef3c7; color:#92400e; }
.auth-pill-none { background:#e2e8f0; color:#475569; }
.auth-search-input { padding:5px 10px; border:1px solid #cbd5e1; border-radius:6px; font-size:12px; width:220px; background:var(--bg-input,#fff); color:var(--text-primary,#0f172a); }
</style>

<div class="report-controls-bar" style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:10px; margin:10px 0 14px 0; background:#fff; padding:12px 16px; border-radius:8px; border:1px solid #e2e8f0; box-shadow:0 1px 2px rgba(0,0,0,0.04);">
  <div style="font-weight:700; color:#1e293b; font-size:14px; display:flex; align-items:center; gap:8px;">
    <span>🔐 <?php echo htmlspecialchars($reportTitle); ?></span>
    <span style="font-size:11.5px; color:#64748b; font-weight:normal;">
      (<?php echo number_format($totalMsgs); ?> messages &bull; <?php echo $elapsed; ?>s)
    </span>
  </div>
  <div style="display:flex; gap:8px; align-items:center;">
    <?php if ('A' === ($_SESSION['user_type'] ?? '') || 'D' === ($_SESSION['user_type'] ?? '')): ?>
      <a href="dmarc_analyzer.php" style="text-decoration:none; background:#0f766e; color:#fff; padding:5px 11px; border-radius:6px; font-size:11.5px; font-weight:600;">📊 DMARC XML Analyzer</a>
    <?php endif; ?>
  </div>
</div>

<!-- KPI Summary Cards -->
<div class="auth-kpi-grid">
  <div class="auth-kpi-card">
    <span class="auth-kpi-label">SPF Pass Rate</span>
    <span class="auth-kpi-val" style="color:#059669;"><?php echo $pct($cSpfPass, $totalMsgs); ?>%</span>
    <span class="auth-kpi-sub"><?php echo number_format($cSpfPass); ?> pass &bull; <?php echo number_format($cSpfSoft); ?> softfail &bull; <?php echo number_format($cSpfFail); ?> fail</span>
  </div>

  <div class="auth-kpi-card">
    <span class="auth-kpi-label">DKIM Valid Rate</span>
    <span class="auth-kpi-val" style="color:#0284c7;"><?php echo $pct($cDkimPass, $totalMsgs); ?>%</span>
    <span class="auth-kpi-sub"><?php echo number_format($cDkimPass); ?> valid &bull; <?php echo number_format($cDkimFail); ?> invalid &bull; <?php echo number_format($cDkimNone); ?> unsigned</span>
  </div>

  <div class="auth-kpi-card">
    <span class="auth-kpi-label">DMARC Pass Rate</span>
    <span class="auth-kpi-val" style="color:#7c3aed;"><?php echo $pct($cDmarcPass, $totalMsgs); ?>%</span>
    <span class="auth-kpi-sub"><?php echo number_format($cDmarcPass); ?> pass &bull; <?php echo number_format($cDmarcFail); ?> fail &bull; <?php echo number_format($cDmarcNone); ?> none</span>
  </div>

  <div class="auth-kpi-card">
    <span class="auth-kpi-label">Full Triple Pass</span>
    <span class="auth-kpi-val" style="color:#0f766e;"><?php echo $pct($cTriplePass, $totalMsgs); ?>%</span>
    <span class="auth-kpi-sub"><?php echo number_format($cTriplePass); ?> msgs passed SPF + DKIM + DMARC</span>
  </div>

  <div class="auth-kpi-card">
    <span class="auth-kpi-label">Auth Failures (Any)</span>
    <span class="auth-kpi-val" style="color:#dc2626;"><?php echo number_format($cAnyFail); ?></span>
    <span class="auth-kpi-sub"><?php echo number_format($cFailSpam); ?> spam &bull; <strong><?php echo number_format($cFailHam); ?> ham</strong> (partner check)</span>
  </div>

  <div class="auth-kpi-card">
    <span class="auth-kpi-label">Failing Sender Domains</span>
    <span class="auth-kpi-val" style="color:#b45309;"><?php echo count($failDomains); ?><?php echo count($failDomains) >= 30 ? '+' : ''; ?></span>
    <span class="auth-kpi-sub">Domains with SPF/DKIM/DMARC failures</span>
  </div>
</div>

<!-- Charts Row -->
<?php if ($totalMsgs > 0): ?>
<div class="auth-charts-grid">
  <div class="auth-chart-card">
    <h4 class="auth-chart-title">📈 Daily Authentication Trend (Last <?php echo count($trendRows); ?> Days)</h4>
    <div id="authTrendChart" style="width:100%; height:310px;"></div>
  </div>
  <div class="auth-chart-card">
    <h4 class="auth-chart-title">🛡️ Protocol Verification Breakdown (SPF / DKIM / DMARC)</h4>
    <div id="authProtoChart" style="width:100%; height:310px;"></div>
  </div>
</div>

<script src="js/echarts.min.js"></script>
<script>
(function() {
    if (typeof echarts === 'undefined') return;

    var el1 = document.getElementById('authTrendChart');
    if (el1) {
        var c1 = echarts.init(el1);
        c1.setOption({
            tooltip: { trigger: 'axis' },
            legend: { bottom: 0, textStyle: { fontSize: 11 } },
            grid: { top: 14, left: 48, right: 16, bottom: 42 },
            xAxis: { type: 'category', data: <?php echo json_encode(array_column($trendRows, 'date')); ?>, axisLabel: { fontSize: 10 } },
            yAxis: { type: 'value', axisLabel: { fontSize: 10 } },
            series: [
                { name: 'DMARC Pass', type: 'line', smooth: true, itemStyle: { color: '#7c3aed' }, data: <?php echo json_encode(array_map('intval', array_column($trendRows, 'dmarc_pass'))); ?> },
                { name: 'DKIM Valid', type: 'line', smooth: true, itemStyle: { color: '#0284c7' }, data: <?php echo json_encode(array_map('intval', array_column($trendRows, 'dkim_pass'))); ?> },
                { name: 'SPF Pass', type: 'line', smooth: true, itemStyle: { color: '#10b981' }, data: <?php echo json_encode(array_map('intval', array_column($trendRows, 'spf_pass'))); ?> },
                { name: 'Any Auth Fail', type: 'bar', itemStyle: { color: 'rgba(239,68,68,0.65)' }, data: <?php echo json_encode(array_map('intval', array_column($trendRows, 'auth_fail'))); ?> }
            ]
        });
        window.addEventListener('resize', function() { c1.resize(); });
    }

    var el2 = document.getElementById('authProtoChart');
    if (el2) {
        var c2 = echarts.init(el2);
        c2.setOption({
            tooltip: { trigger: 'axis', axisPointer: { type: 'shadow' } },
            legend: { bottom: 0, textStyle: { fontSize: 11 } },
            grid: { top: 16, left: 68, right: 20, bottom: 42 },
            xAxis: { type: 'value', axisLabel: { fontSize: 10 } },
            yAxis: { type: 'category', data: ['DMARC', 'DKIM', 'SPF'], axisLabel: { fontSize: 12, fontWeight: 'bold' } },
            series: [
                { name: 'Pass / Valid', type: 'bar', stack: 'p', itemStyle: { color: '#10b981' }, data: [<?php echo $cDmarcPass; ?>, <?php echo $cDkimPass; ?>, <?php echo $cSpfPass; ?>] },
                { name: 'Softfail', type: 'bar', stack: 'p', itemStyle: { color: '#f59e0b' }, data: [0, 0, <?php echo $cSpfSoft; ?>] },
                { name: 'Fail / Invalid', type: 'bar', stack: 'p', itemStyle: { color: '#dc2626' }, data: [<?php echo $cDmarcFail; ?>, <?php echo $cDkimFail; ?>, <?php echo $cSpfFail; ?>] },
                { name: 'None / Unsigned', type: 'bar', stack: 'p', itemStyle: { color: '#cbd5e1' }, data: [<?php echo $cDmarcNone; ?>, <?php echo $cDkimNone; ?>, <?php echo $cSpfNone; ?>] }
            ]
        });
        window.addEventListener('resize', function() { c2.resize(); });
    }
})();
</script>
<?php endif; ?>

<!-- Top Failing Sender Domains -->
<div class="report-table-wrapper" style="margin-bottom: 20px;">
  <div class="report-table-toolbar" style="flex-wrap:wrap; gap:8px;">
    <div class="report-table-toolbar-title">
      <span>⚠️</span> Top Sender Domains with Authentication Failures
      <span class="report-table-toolbar-count" id="authDomCount">(<?php echo count($failDomains); ?> domains)</span>
    </div>
    <div style="display:flex; gap:8px; align-items:center;">
      <input type="search" class="auth-search-input" placeholder="🔍 Filter domain..." oninput="filterAuthDomains(this.value)">
      <button type="button" class="btn-report-export" onclick="exportTableToCSV(document.getElementById('authDomainsTable'), '<?php echo htmlspecialchars($exportFileName); ?>')">
        <span>⬇</span> <?php echo __('export_csv', false) ?: 'Export CSV'; ?>
      </button>
    </div>
  </div>
  <?php if (empty($failDomains)): ?>
    <p class="center" style="padding:18px; color:#64748b;">No sender domains with SPF/DKIM/DMARC failures in this filter.</p>
  <?php else: ?>
  <table class="reportTable" id="authDomainsTable">
    <thead>
      <tr>
        <th style="width:42px; text-align:center;">#</th>
        <th>Sender Domain (click to inspect)</th>
        <th style="text-align:right;">Total</th>
        <th style="text-align:right;">Any Fail</th>
        <th style="width:125px; text-align:center;">Fail Rate</th>
        <th style="text-align:right;">SPF Fail / Soft</th>
        <th style="text-align:right;">DKIM Fail</th>
        <th style="text-align:right;">DMARC Fail</th>
        <th style="text-align:right;">Spam</th>
        <th style="text-align:right;">Ham</th>
      </tr>
    </thead>
    <tbody>
      <?php $rank = 1; foreach ($failDomains as $d):
          $tot = (int)$d['total'];
          $af = (int)$d['any_fail'];
          $failRate = $tot > 0 ? round(($af / $tot) * 100, 1) : 0.0;
          $drillUrl = mw_drilldown_url('from_domain', '=', (string)$d['dom']);
      ?>
      <tr data-search="<?php echo htmlspecialchars(strtolower((string)$d['dom']), ENT_QUOTES); ?>">
        <td style="text-align:center; font-weight:600; color:#64748b;"><?php echo $rank++; ?></td>
        <td>
          <a href="<?php echo $drillUrl; ?>" style="font-family:monospace; font-weight:700; color:#1d4ed8; text-decoration:none;" title="View messages from <?php echo htmlspecialchars((string)$d['dom']); ?>">
            <?php echo htmlspecialchars((string)$d['dom']); ?>
          </a>
        </td>
        <td style="text-align:right; font-weight:600;"><?php echo number_format($tot); ?></td>
        <td style="text-align:right; font-weight:700; color:#dc2626;"><?php echo number_format($af); ?></td>
        <td style="text-align:center;">
          <div style="background:#f1f5f9; border-radius:4px; height:15px; width:100%; position:relative; overflow:hidden;">
            <div style="background:<?php echo $failRate >= 80 ? '#dc2626' : '#f59e0b'; ?>; height:100%; width:<?php echo min(100, $failRate); ?>%; border-radius:4px;"></div>
            <span style="position:absolute; top:0; left:0; right:0; font-size:10px; font-weight:700; color:#1e293b; line-height:15px;"><?php echo $failRate; ?>%</span>
          </div>
        </td>
        <td style="text-align:right; color:#b45309;"><?php echo number_format((int)$d['spf_fail']); ?> / <?php echo number_format((int)$d['spf_soft']); ?></td>
        <td style="text-align:right; color:#dc2626;"><?php echo number_format((int)$d['dkim_fail']); ?></td>
        <td style="text-align:right; color:#7c3aed; font-weight:600;"><?php echo number_format((int)$d['dmarc_fail']); ?></td>
        <td style="text-align:right; color:#dc2626;"><?php echo number_format((int)$d['spam']); ?></td>
        <td style="text-align:right; color:#059669; font-weight:600;"><?php echo number_format((int)$d['ham']); ?></td>
      </tr>
      <?php endforeach; ?>
    </tbody>
  </table>
  <?php endif; ?>
</div>

<!-- Recent Failing Messages -->
<div class="report-table-wrapper">
  <div class="report-table-toolbar" style="flex-wrap:wrap; gap:8px;">
    <div class="report-table-toolbar-title">
      <span>✉️</span> Recent Messages with Authentication Failures
      <span class="report-table-toolbar-count">(showing <?php echo count($recentMessages); ?>)</span>
    </div>
    <div style="display:flex; gap:5px; flex-wrap:wrap;">
      <?php
      $tabs = [
          'all_fail' => 'All Auth Fails',
          'dmarc_fail' => 'DMARC Fail',
          'spf_fail' => 'SPF Fail / Softfail',
          'dkim_fail' => 'DKIM Fail',
          'ham_fail' => 'Ham w/ Auth Fail (Partner Check)',
      ];
      foreach ($tabs as $tk => $tl) {
          $st = ($msgView === $tk) ? 'background:#2563eb; color:#fff;' : 'background:#f1f5f9; color:#475569;';
          echo '<a href="?view=' . htmlspecialchars($tk) . '" style="text-decoration:none; padding:4px 10px; border-radius:6px; font-size:11px; font-weight:600; ' . $st . '">' . htmlspecialchars($tl) . '</a>';
      }
      ?>
    </div>
  </div>
  <?php if (empty($recentMessages)): ?>
    <p class="center" style="padding:18px; color:#64748b;">No messages matched this authentication filter.</p>
  <?php else: ?>
  <table class="reportTable">
    <thead>
      <tr>
        <th style="width:130px;">Date / Time</th>
        <th>From</th>
        <th>To</th>
        <th>Subject</th>
        <th style="width:65px; text-align:center;">SPF</th>
        <th style="width:65px; text-align:center;">DKIM</th>
        <th style="width:68px; text-align:center;">DMARC</th>
        <th style="width:65px; text-align:right;">Score</th>
        <th style="width:72px; text-align:center;">Class</th>
      </tr>
    </thead>
    <tbody>
      <?php foreach ($recentMessages as $m):
          $detailUrl = 'detail.php?token=' . urlencode((string)$_SESSION['token']) . '&amp;id=' . urlencode((string)$m['id']);
          $isSpam = !empty($m['is_spam_flag']);
      ?>
      <tr>
        <td style="font-size:11.5px; white-space:nowrap;">
          <a href="<?php echo $detailUrl; ?>" style="font-weight:600; text-decoration:none; color:#2563eb;"><?php echo htmlspecialchars($m['date'] . ' ' . $m['time']); ?></a>
        </td>
        <td style="font-size:11.5px; max-width:190px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;" title="<?php echo htmlspecialchars((string)$m['from_address']); ?>"><?php echo htmlspecialchars((string)$m['from_address']); ?></td>
        <td style="font-size:11.5px; max-width:165px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;" title="<?php echo htmlspecialchars((string)$m['to_address']); ?>"><?php echo htmlspecialchars((string)$m['to_address']); ?></td>
        <td style="font-size:12px; max-width:230px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;" title="<?php echo htmlspecialchars((string)$m['subject']); ?>">
          <a href="<?php echo $detailUrl; ?>" style="color:#0f172a; text-decoration:none;"><?php echo htmlspecialchars((string)($m['subject'] !== '' ? $m['subject'] : '(no subject)')); ?></a>
        </td>
        <td style="text-align:center;"><span class="auth-pill auth-pill-<?php echo htmlspecialchars($m['spf_st']); ?>"><?php echo htmlspecialchars($m['spf_st']); ?></span></td>
        <td style="text-align:center;"><span class="auth-pill auth-pill-<?php echo htmlspecialchars($m['dkim_st']); ?>"><?php echo htmlspecialchars($m['dkim_st']); ?></span></td>
        <td style="text-align:center;"><span class="auth-pill auth-pill-<?php echo htmlspecialchars($m['dmarc_st']); ?>"><?php echo htmlspecialchars($m['dmarc_st']); ?></span></td>
        <td style="text-align:right; font-weight:700; color:<?php echo $isSpam ? '#dc2626' : '#059669'; ?>;"><?php echo number_format((float)$m['sascore'], 2); ?></td>
        <td style="text-align:center;"><span class="auth-pill <?php echo $isSpam ? 'auth-pill-fail' : 'auth-pill-pass'; ?>"><?php echo $isSpam ? 'SPAM' : 'HAM'; ?></span></td>
      </tr>
      <?php endforeach; ?>
    </tbody>
  </table>
  <?php endif; ?>
</div>

<script>
function filterAuthDomains(q) {
    var term = (q || '').trim().toLowerCase();
    var rows = document.querySelectorAll('#authDomainsTable tbody tr');
    var shown = 0;
    for (var i = 0; i < rows.length; i++) {
        var hay = rows[i].getAttribute('data-search') || '';
        var m = (term === '' || hay.indexOf(term) !== -1);
        rows[i].style.display = m ? '' : 'none';
        if (m) shown++;
    }
    var cnt = document.getElementById('authDomCount');
    if (cnt) cnt.textContent = '(' + shown + ' domains)';
}
</script>

<?php
html_end();
dbclose();
