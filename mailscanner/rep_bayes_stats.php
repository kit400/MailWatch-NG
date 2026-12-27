<?php

/*
 * MailWatch for MailScanner
 * Copyright (C) 2003-2026 MailWatch Team
 *
 * SpamAssassin Bayes & Learning Health Report
 */

require_once __DIR__ . '/filter.inc.php';
require_once __DIR__ . '/functions.php';

// Authentication checking
require __DIR__ . '/login.function.php';

$reportTitle = __('bayesstats14', false) ?: 'Bayes & Learning Health';
$filter = html_start($reportTitle, 0, false, true);

$t0 = microtime(true);
$filterSql = $filter->CreateSQL();
$spamCond = MailWatchMetrics::sqlSpam();
$isAdmin = ('A' === ($_SESSION['user_type'] ?? 'U'));

$bayesBuckets = [
    'BAYES_00' => ['range' => '0–1%', 'kind' => 'ham', 'desc' => 'Very high ham probability'],
    'BAYES_05' => ['range' => '1–5%', 'kind' => 'ham', 'desc' => 'High ham probability'],
    'BAYES_20' => ['range' => '5–20%', 'kind' => 'ham', 'desc' => 'Likely ham'],
    'BAYES_40' => ['range' => '20–40%', 'kind' => 'neutral', 'desc' => 'Slightly ham-leaning'],
    'BAYES_50' => ['range' => '40–60%', 'kind' => 'neutral', 'desc' => 'Uncertain / neutral'],
    'BAYES_60' => ['range' => '60–80%', 'kind' => 'spam', 'desc' => 'Slightly spam-leaning'],
    'BAYES_80' => ['range' => '80–95%', 'kind' => 'spam', 'desc' => 'Likely spam'],
    'BAYES_95' => ['range' => '95–99%', 'kind' => 'spam', 'desc' => 'High spam probability'],
    'BAYES_99' => ['range' => '99–99.9%', 'kind' => 'spam', 'desc' => 'Very high spam probability'],
    'BAYES_999' => ['range' => '99.9–100%', 'kind' => 'spam', 'desc' => 'Near-certain spam'],
];

// 1. Single-pass aggregate across all Bayes buckets + autolearn + manual salearn
$cols = [
    'COUNT(*) AS total_msgs',
    "SUM(CASE WHEN {$spamCond} THEN 1 ELSE 0 END) AS total_spam",
    "SUM(CASE WHEN spamreport LIKE '%BAYES_%' THEN 1 ELSE 0 END) AS any_bayes",
    "SUM(CASE WHEN spamreport LIKE '%autolearn=spam%' THEN 1 ELSE 0 END) AS al_spam",
    "SUM(CASE WHEN (spamreport LIKE '%autolearn=ham%' OR spamreport LIKE '%autolearn=not spam%') THEN 1 ELSE 0 END) AS al_ham",
    "SUM(CASE WHEN salearn = 1 THEN 1 ELSE 0 END) AS manual_ham",
    "SUM(CASE WHEN salearn = 2 THEN 1 ELSE 0 END) AS manual_spam",
];

foreach (array_keys($bayesBuckets) as $code) {
    $k = strtolower($code);
    // Avoid BAYES_99 matching BAYES_999 by requiring trailing space after rule token
    $match = "(spamreport LIKE '%{$code} %' OR spamreport LIKE '%{$code},%')";
    $cols[] = "SUM(CASE WHEN {$match} THEN 1 ELSE 0 END) AS {$k}_total";
    $cols[] = "SUM(CASE WHEN ({$spamCond}) AND {$match} THEN 1 ELSE 0 END) AS {$k}_spam";
    $cols[] = "SUM(CASE WHEN NOT ({$spamCond}) AND {$match} THEN 1 ELSE 0 END) AS {$k}_ham";
    $cols[] = "SUM(CASE WHEN released = 1 AND {$match} THEN 1 ELSE 0 END) AS {$k}_fp";
}

$aggSql = "SELECT\n  " . implode(",\n  ", $cols) . "\nFROM maillog\nWHERE 1=1\n{$filterSql}";
$aggRes = dbquery($aggSql);
$agg = $aggRes ? $aggRes->fetch_assoc() : [];

$totalMsgs = (int)($agg['total_msgs'] ?? 0);
$totalSpam = (int)($agg['total_spam'] ?? 0);
$anyBayes = (int)($agg['any_bayes'] ?? 0);
$alSpam = (int)($agg['al_spam'] ?? 0);
$alHam = (int)($agg['al_ham'] ?? 0);
$manualHam = (int)($agg['manual_ham'] ?? 0);
$manualSpam = (int)($agg['manual_spam'] ?? 0);

$bucketRows = [];
$highSpamTotal = 0;
$highSpamCorrect = 0;
$lowHamTotal = 0;
$lowHamCorrect = 0;

foreach ($bayesBuckets as $code => $meta) {
    $k = strtolower($code);
    $tot = (int)($agg[$k . '_total'] ?? 0);
    $spm = (int)($agg[$k . '_spam'] ?? 0);
    $ham = (int)($agg[$k . '_ham'] ?? 0);
    $fp = (int)($agg[$k . '_fp'] ?? 0);
    $bucketRows[$code] = [
        'code' => $code,
        'range' => $meta['range'],
        'kind' => $meta['kind'],
        'desc' => $meta['desc'],
        'total' => $tot,
        'spam' => $spm,
        'ham' => $ham,
        'fp' => $fp,
        'spam_pct' => $tot > 0 ? round(($spm / $tot) * 100, 1) : 0.0,
        'ham_pct' => $tot > 0 ? round(($ham / $tot) * 100, 1) : 0.0,
    ];
    if (in_array($code, ['BAYES_80', 'BAYES_95', 'BAYES_99', 'BAYES_999'], true)) {
        $highSpamTotal += $tot;
        $highSpamCorrect += $spm;
    }
    if (in_array($code, ['BAYES_00', 'BAYES_05', 'BAYES_20'], true)) {
        $lowHamTotal += $tot;
        $lowHamCorrect += $ham;
    }
}

// 2. Daily autolearn & Bayes spam trend
$trendSql = "
SELECT
  date,
  SUM(CASE WHEN spamreport LIKE '%autolearn=spam%' THEN 1 ELSE 0 END) AS al_spam,
  SUM(CASE WHEN (spamreport LIKE '%autolearn=ham%' OR spamreport LIKE '%autolearn=not spam%') THEN 1 ELSE 0 END) AS al_ham,
  SUM(CASE WHEN (spamreport LIKE '%BAYES_80 %' OR spamreport LIKE '%BAYES_95 %' OR spamreport LIKE '%BAYES_99 %' OR spamreport LIKE '%BAYES_999 %') THEN 1 ELSE 0 END) AS bayes_high
FROM maillog
WHERE 1=1
{$filterSql}
GROUP BY date
ORDER BY date DESC
LIMIT 30
";
$trendRes = dbquery($trendSql);
$trendRows = [];
if ($trendRes) {
    while ($r = $trendRes->fetch_assoc()) {
        $trendRows[] = $r;
    }
}
$trendRows = array_reverse($trendRows);

// 3. Optional Bayes DB magic stats (Admin only, fast sa-learn --dump magic)
$bayesMagic = null;
if ($isAdmin && defined('SA_DIR') && defined('SA_PREFS') && is_file(SA_DIR . 'sa-learn')) {
    $fh = @popen(SA_DIR . 'sa-learn -p ' . SA_PREFS . ' --dump magic 2>/dev/null', 'r');
    if ($fh) {
        $mData = ['nspam' => 0, 'nham' => 0, 'ntokens' => 0];
        while (!feof($fh)) {
            $line = trim((string)fgets($fh, 1024));
            if (preg_match('/^\S+\s+\S+\s+(\d+)\s+\S+\s+non-token data:\s+(.+)$/', $line, $mm)) {
                if (in_array($mm[2], ['nspam', 'nham', 'ntokens'], true)) {
                    $mData[$mm[2]] = (int)$mm[1];
                }
            }
        }
        pclose($fh);
        if ($mData['ntokens'] > 0 || $mData['nspam'] > 0 || $mData['nham'] > 0) {
            $bayesMagic = $mData;
        }
    }
}

$coveragePct = $totalMsgs > 0 ? round(($anyBayes / $totalMsgs) * 100, 1) : 0.0;
$highSpamPrec = $highSpamTotal > 0 ? round(($highSpamCorrect / $highSpamTotal) * 100, 1) : 0.0;
$lowHamAcc = $lowHamTotal > 0 ? round(($lowHamCorrect / $lowHamTotal) * 100, 1) : 0.0;
$elapsed = round(microtime(true) - $t0, 3);

// Health warnings
$healthNotes = [];
if ($bayesMagic !== null) {
    if ($bayesMagic['nspam'] < 200 || $bayesMagic['nham'] < 200) {
        $healthNotes[] = 'Bayes needs at least 200 learned spam AND 200 learned ham messages before scoring activates (currently ' . number_format($bayesMagic['nspam']) . ' spam / ' . number_format($bayesMagic['nham']) . ' ham).';
    } else {
        $ratio = $bayesMagic['nham'] > 0 ? round($bayesMagic['nspam'] / $bayesMagic['nham'], 2) : 0;
        if ($ratio > 5 || ($ratio > 0 && $ratio < 0.15)) {
            $healthNotes[] = 'Bayes training corpus is skewed (spam:ham ratio ' . $ratio . ':1). Consider balancing via manual ham/spam learning.';
        }
    }
}
if ($bucketRows['BAYES_99']['ham'] > 10 || $bucketRows['BAYES_999']['ham'] > 5) {
    $healthNotes[] = 'Elevated ham hits detected in BAYES_99/BAYES_999 — review false positives and re-learn legitimate newsletters as Ham.';
}

$exportFileName = 'bayes_learning_health_' . date('Ymd') . '.csv';
?>

<style>
.bayes-kpi-grid { display:grid; grid-template-columns:repeat(auto-fit, minmax(195px, 1fr)); gap:12px; margin:10px 0 18px 0; }
.bayes-kpi-card { background:var(--bg-card,#fff); border:1px solid var(--border-color,#e2e8f0); border-radius:10px; padding:14px 16px; box-shadow:0 1px 2px rgba(0,0,0,0.04); display:flex; flex-direction:column; gap:4px; }
.bayes-kpi-label { font-size:11px; text-transform:uppercase; letter-spacing:0.05em; color:var(--text-muted,#64748b); font-weight:600; }
.bayes-kpi-val { font-size:21px; font-weight:700; color:var(--text-primary,#0f172a); line-height:1.2; }
.bayes-kpi-sub { font-size:11.5px; color:var(--text-muted,#64748b); }
.bayes-charts-grid { display:grid; grid-template-columns:repeat(auto-fit, minmax(420px, 1fr)); gap:16px; margin-bottom:18px; }
.bayes-chart-card { background:var(--bg-card,#fff); border:1px solid var(--border-color,#e2e8f0); border-radius:10px; padding:14px 16px; box-shadow:0 1px 2px rgba(0,0,0,0.04); }
.bayes-chart-title { font-size:13.5px; font-weight:700; color:var(--text-primary,#0f172a); margin:0 0 10px 0; }
.bayes-rule-pill { display:inline-block; padding:2px 7px; border-radius:4px; font-family:monospace; font-size:11.5px; font-weight:700; text-decoration:none; border:1px solid #e2e8f0; background:#f1f5f9; color:#1e293b; }
.bayes-rule-spam { background:#fef2f2; color:#991b1b; border-color:#fecaca; }
.bayes-rule-ham { background:#ecfdf5; color:#065f46; border-color:#a7f3d0; }
</style>

<div class="report-controls-bar" style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:10px; margin:10px 0 14px 0; background:#fff; padding:12px 16px; border-radius:8px; border:1px solid #e2e8f0; box-shadow:0 1px 2px rgba(0,0,0,0.04);">
  <div style="font-weight:700; color:#1e293b; font-size:14px; display:flex; align-items:center; gap:8px;">
    <span>🧠 <?php echo htmlspecialchars($reportTitle); ?></span>
    <span style="font-size:11.5px; color:#64748b; font-weight:normal;">
      (<?php echo number_format($totalMsgs); ?> messages &bull; <?php echo $elapsed; ?>s)
    </span>
  </div>
  <?php if ($isAdmin): ?>
    <a href="bayes_info.php" style="text-decoration:none; background:#0f766e; color:#fff; padding:5px 11px; border-radius:6px; font-size:11.5px; font-weight:600;">🗄️ Bayes DB Info</a>
  <?php endif; ?>
</div>

<?php if (!empty($healthNotes)): ?>
  <div class="settings-alert" style="background:#fffbeb; border:1px solid #f59e0b; color:#92400e; padding:10px 14px; border-radius:8px; margin-bottom:14px; font-size:12.5px;">
    <?php foreach ($healthNotes as $hn): ?>
      <div>⚠️ <?php echo htmlspecialchars($hn); ?></div>
    <?php endforeach; ?>
  </div>
<?php endif; ?>

<!-- KPI Cards -->
<div class="bayes-kpi-grid">
  <div class="bayes-kpi-card">
    <span class="bayes-kpi-label">Bayes Coverage</span>
    <span class="bayes-kpi-val" style="color:#0284c7;"><?php echo $coveragePct; ?>%</span>
    <span class="bayes-kpi-sub"><?php echo number_format($anyBayes); ?> of <?php echo number_format($totalMsgs); ?> messages scored</span>
  </div>

  <div class="bayes-kpi-card">
    <span class="bayes-kpi-label">BAYES_80–999 Precision</span>
    <span class="bayes-kpi-val" style="color:#dc2626;"><?php echo $highSpamPrec; ?>%</span>
    <span class="bayes-kpi-sub"><?php echo number_format($highSpamCorrect); ?> spam / <?php echo number_format($highSpamTotal); ?> total</span>
  </div>

  <div class="bayes-kpi-card">
    <span class="bayes-kpi-label">BAYES_00–20 Accuracy</span>
    <span class="bayes-kpi-val" style="color:#059669;"><?php echo $lowHamAcc; ?>%</span>
    <span class="bayes-kpi-sub"><?php echo number_format($lowHamCorrect); ?> ham / <?php echo number_format($lowHamTotal); ?> total</span>
  </div>

  <div class="bayes-kpi-card">
    <span class="bayes-kpi-label">Autolearn Activity</span>
    <span class="bayes-kpi-val" style="color:#7c3aed;"><?php echo number_format($alSpam + $alHam); ?></span>
    <span class="bayes-kpi-sub"><?php echo number_format($alSpam); ?> spam &bull; <?php echo number_format($alHam); ?> ham</span>
  </div>

  <div class="bayes-kpi-card">
    <span class="bayes-kpi-label">Manual SA-Learn</span>
    <span class="bayes-kpi-val" style="color:#334155;"><?php echo number_format($manualSpam + $manualHam); ?></span>
    <span class="bayes-kpi-sub"><?php echo number_format($manualSpam); ?> spam &bull; <?php echo number_format($manualHam); ?> ham</span>
  </div>

  <?php if ($bayesMagic !== null): ?>
  <div class="bayes-kpi-card">
    <span class="bayes-kpi-label">Bayes DB Corpus</span>
    <span class="bayes-kpi-val" style="color:#0f766e;"><?php echo number_format($bayesMagic['ntokens']); ?></span>
    <span class="bayes-kpi-sub">Tokens &bull; <?php echo number_format($bayesMagic['nspam']); ?> spam / <?php echo number_format($bayesMagic['nham']); ?> ham</span>
  </div>
  <?php endif; ?>
</div>

<!-- Charts Row -->
<?php if ($totalMsgs > 0): ?>
<div class="bayes-charts-grid">
  <div class="bayes-chart-card">
    <h4 class="bayes-chart-title">📊 Bayes Probability Distribution (Spam vs Ham)</h4>
    <div id="bayesDistChart" style="width:100%; height:310px;"></div>
  </div>
  <div class="bayes-chart-card">
    <h4 class="bayes-chart-title">📈 Daily Autolearn &amp; High-Confidence Bayes Trend</h4>
    <div id="bayesTrendChart" style="width:100%; height:310px;"></div>
  </div>
</div>

<script src="js/echarts.min.js"></script>
<script>
(function() {
    if (typeof echarts === 'undefined') return;

    var el1 = document.getElementById('bayesDistChart');
    if (el1) {
        var c1 = echarts.init(el1);
        c1.setOption({
            tooltip: { trigger: 'axis', axisPointer: { type: 'shadow' } },
            legend: { bottom: 0, textStyle: { fontSize: 11 } },
            grid: { top: 14, left: 48, right: 16, bottom: 42 },
            xAxis: { type: 'category', data: <?php echo json_encode(array_keys($bucketRows)); ?>, axisLabel: { fontSize: 10, rotate: 25, fontFamily: 'monospace' } },
            yAxis: { type: 'value', axisLabel: { fontSize: 10 } },
            series: [
                { name: 'Ham', type: 'bar', stack: 'b', itemStyle: { color: '#10b981' }, data: <?php echo json_encode(array_values(array_map(static function ($r) { return $r['ham']; }, $bucketRows))); ?> },
                { name: 'Spam', type: 'bar', stack: 'b', itemStyle: { color: '#dc2626' }, data: <?php echo json_encode(array_values(array_map(static function ($r) { return $r['spam']; }, $bucketRows))); ?> }
            ]
        });
        window.addEventListener('resize', function() { c1.resize(); });
    }

    var el2 = document.getElementById('bayesTrendChart');
    if (el2) {
        var c2 = echarts.init(el2);
        c2.setOption({
            tooltip: { trigger: 'axis' },
            legend: { bottom: 0, textStyle: { fontSize: 11 } },
            grid: { top: 14, left: 48, right: 16, bottom: 42 },
            xAxis: { type: 'category', data: <?php echo json_encode(array_column($trendRows, 'date')); ?>, axisLabel: { fontSize: 10 } },
            yAxis: { type: 'value', axisLabel: { fontSize: 10 } },
            series: [
                { name: 'Autolearn Ham', type: 'bar', stack: 'al', itemStyle: { color: '#10b981' }, data: <?php echo json_encode(array_map('intval', array_column($trendRows, 'al_ham'))); ?> },
                { name: 'Autolearn Spam', type: 'bar', stack: 'al', itemStyle: { color: '#ef4444' }, data: <?php echo json_encode(array_map('intval', array_column($trendRows, 'al_spam'))); ?> },
                { name: 'BAYES_80–999 Hits', type: 'line', smooth: true, itemStyle: { color: '#7c3aed' }, data: <?php echo json_encode(array_map('intval', array_column($trendRows, 'bayes_high'))); ?> }
            ]
        });
        window.addEventListener('resize', function() { c2.resize(); });
    }
})();
</script>
<?php endif; ?>

<!-- Bucket Breakdown Table -->
<div class="report-table-wrapper">
  <div class="report-table-toolbar">
    <div class="report-table-toolbar-title">
      <span>📋</span> Bayes Probability Buckets (Click rule to inspect messages)
    </div>
    <div>
      <button type="button" class="btn-report-export" onclick="exportTableToCSV(this.closest('.report-table-wrapper').querySelector('table'), '<?php echo htmlspecialchars($exportFileName); ?>')">
        <span>⬇</span> <?php echo __('export_csv', false) ?: 'Export CSV'; ?>
      </button>
    </div>
  </div>
  <table class="reportTable">
    <thead>
      <tr>
        <th>Bayes Rule</th>
        <th>Spam Prob.</th>
        <th>Description</th>
        <th style="text-align:right;">Total Hits</th>
        <th style="text-align:right;">Spam</th>
        <th style="width:140px; text-align:center;">Spam Precision</th>
        <th style="text-align:right;">Ham</th>
        <th style="text-align:right;">Released (FP)</th>
      </tr>
    </thead>
    <tbody>
      <?php foreach ($bucketRows as $b):
          $cls = 'bayes-rule-pill' . ($b['kind'] === 'spam' ? ' bayes-rule-spam' : ($b['kind'] === 'ham' ? ' bayes-rule-ham' : ''));
          $barColor = ($b['kind'] === 'spam') ? '#dc2626' : (($b['kind'] === 'ham') ? '#10b981' : '#f59e0b');
          $drillUrl = mw_drilldown_url('spamreport', 'LIKE', $b['code'] . ' ');
      ?>
      <tr>
        <td><a href="<?php echo $drillUrl; ?>" class="<?php echo $cls; ?>" title="Inspect messages matching <?php echo htmlspecialchars($b['code']); ?>"><?php echo htmlspecialchars($b['code']); ?></a></td>
        <td style="font-family:monospace; font-size:12px; color:#475569;"><?php echo htmlspecialchars($b['range']); ?></td>
        <td style="font-size:12px; color:#334155;"><?php echo htmlspecialchars($b['desc']); ?></td>
        <td style="text-align:right; font-weight:700;"><?php echo number_format($b['total']); ?></td>
        <td style="text-align:right; color:#dc2626; font-weight:600;"><?php echo number_format($b['spam']); ?></td>
        <td style="text-align:center;">
          <div style="background:#f1f5f9; border-radius:4px; height:15px; width:100%; position:relative; overflow:hidden;">
            <div style="background:<?php echo $barColor; ?>; height:100%; width:<?php echo min(100, $b['spam_pct']); ?>%; border-radius:4px;"></div>
            <span style="position:absolute; top:0; left:0; right:0; font-size:10px; font-weight:700; color:#1e293b; line-height:15px;"><?php echo $b['spam_pct']; ?>%</span>
          </div>
        </td>
        <td style="text-align:right; color:#059669;"><?php echo number_format($b['ham']); ?> <span style="font-size:10px; color:#94a3b8;">(<?php echo $b['ham_pct']; ?>%)</span></td>
        <td style="text-align:right; color:<?php echo $b['fp'] > 0 ? '#dc2626' : '#64748b'; ?>; font-weight:<?php echo $b['fp'] > 0 ? '700' : '400'; ?>;"><?php echo number_format($b['fp']); ?></td>
      </tr>
      <?php endforeach; ?>
    </tbody>
  </table>
</div>

<?php
html_end();
dbclose();
