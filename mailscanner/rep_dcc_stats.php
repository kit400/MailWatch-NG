<?php

/*
 * MailWatch for MailScanner
 * Copyright (C) 2003-2026 MailWatch Team
 *
 * DCC & Digest Statistics Report (DCC_CHECK, DCC_REPUT_*, DIGEST_MULTIPLE, Pyzor, Razor2)
 */

require_once __DIR__ . '/filter.inc.php';
require_once __DIR__ . '/functions.php';

// Authentication checking
require __DIR__ . '/login.function.php';

$reportTitle = __('dccstats14', false) ?: 'DCC & Digest Statistics';
$filter = html_start($reportTitle, 0, false, true);

// View filter for recent messages table
$view = isset($_GET['view']) ? deepSanitizeInput($_GET['view'], 'url') : 'all';
$validViews = ['all', 'spam', 'borderline', 'digest', 'ham'];
if (!in_array($view, $validViews, true)) {
    $view = 'all';
}

$reqScoreRaw = get_conf_var('RequiredSpamAssassinScore');
$reqScore = is_numeric($reqScoreRaw) ? (float)$reqScoreRaw : 4.0;
$dccPushMax = round($reqScore + 1.1, 2);
$borderlineMax = round($reqScore + 1.5, 2);

$t0 = microtime(true);
$filterSql = $filter->CreateSQL();
$spamCond = MailWatchMetrics::sqlSpam();

// 1. Single-pass aggregate query across all DCC & Digest rules
$rulesMeta = [
    'DCC_CHECK' => [
        'label' => 'DCC_CHECK',
        'group' => 'DCC',
        'desc' => 'Detected as bulk mail by DCC checksum network',
    ],
    'DCC_REPUT_99_100' => [
        'label' => 'DCC_REPUT_99_100',
        'group' => 'DCC Reputation',
        'desc' => 'DCC sender reputation 99–100% (high-confidence spam)',
    ],
    'DCC_REPUT_95_98' => [
        'label' => 'DCC_REPUT_95_98',
        'group' => 'DCC Reputation',
        'desc' => 'DCC sender reputation 95–98% (mostly spam)',
    ],
    'DCC_REPUT_90_94' => [
        'label' => 'DCC_REPUT_90_94',
        'group' => 'DCC Reputation',
        'desc' => 'DCC sender reputation 90–94% (suspicious bulk)',
    ],
    'DCC_REPUT_70_89' => [
        'label' => 'DCC_REPUT_70_89',
        'group' => 'DCC Reputation',
        'desc' => 'DCC sender reputation 70–89% (mixed bulk)',
    ],
    'DCC_REPUT_13_19' => [
        'label' => 'DCC_REPUT_13_19',
        'group' => 'DCC Reputation',
        'desc' => 'DCC sender reputation 13–19% (mostly ham)',
    ],
    'DCC_REPUT_00_12' => [
        'label' => 'DCC_REPUT_00_12',
        'group' => 'DCC Reputation',
        'desc' => 'DCC sender reputation 0–12% (trusted ham shield)',
    ],
    'DIGEST_MULTIPLE' => [
        'label' => 'DIGEST_MULTIPLE',
        'group' => 'Multi-Digest',
        'desc' => 'Matched by 2+ digest networks (DCC / Pyzor / Razor2)',
    ],
    'FSL_BULK_SIG' => [
        'label' => 'FSL_BULK_SIG',
        'group' => 'Bulk Meta',
        'desc' => 'Bulk signature without list-unsubscribe / DNSWL',
    ],
    'PYZOR_CHECK' => [
        'label' => 'PYZOR_CHECK',
        'group' => 'Comparison',
        'desc' => 'Pyzor collaborative digest hit',
    ],
    'RAZOR2_CHECK' => [
        'label' => 'RAZOR2_CHECK',
        'group' => 'Comparison',
        'desc' => 'Vipul\'s Razor2 collaborative digest hit',
    ],
];

$selectCols = [
    'COUNT(*) AS total_msgs',
    "SUM(CASE WHEN {$spamCond} THEN 1 ELSE 0 END) AS total_spam",
    "SUM(CASE WHEN ({$spamCond}) AND spamreport LIKE '%DCC_CHECK%' AND sascore >= {$reqScore} AND sascore < {$dccPushMax} THEN 1 ELSE 0 END) AS dcc_exclusive_spam",
    "SUM(CASE WHEN ({$spamCond}) AND spamreport LIKE '%DCC_CHECK%' AND sascore >= {$reqScore} AND sascore < {$dccPushMax} AND released = 1 THEN 1 ELSE 0 END) AS dcc_exclusive_fp",
    "SUM(CASE WHEN released = 1 THEN 1 ELSE 0 END) AS total_released",
    "SUM(CASE WHEN released = 1 AND spamreport LIKE '%DCC_CHECK%' THEN 1 ELSE 0 END) AS dcc_released",
];

foreach (array_keys($rulesMeta) as $code) {
    $k = strtolower($code);
    $selectCols[] = "SUM(CASE WHEN spamreport LIKE '%{$code}%' THEN 1 ELSE 0 END) AS {$k}_total";
    $selectCols[] = "SUM(CASE WHEN ({$spamCond}) AND spamreport LIKE '%{$code}%' THEN 1 ELSE 0 END) AS {$k}_spam";
    $selectCols[] = "SUM(CASE WHEN NOT ({$spamCond}) AND spamreport LIKE '%{$code}%' THEN 1 ELSE 0 END) AS {$k}_ham";
    $selectCols[] = "SUM(CASE WHEN ({$spamCond}) AND spamreport LIKE '%{$code}%' AND sascore >= {$reqScore} AND sascore < {$borderlineMax} THEN 1 ELSE 0 END) AS {$k}_border";
    $selectCols[] = "SUM(CASE WHEN released = 1 AND spamreport LIKE '%{$code}%' THEN 1 ELSE 0 END) AS {$k}_fp";
}

$aggSql = "SELECT\n  " . implode(",\n  ", $selectCols) . "\nFROM maillog\nWHERE 1=1\n" . $filterSql;
$aggRes = dbquery($aggSql);
$agg = $aggRes ? $aggRes->fetch_assoc() : [];

$totalMsgs = (int)($agg['total_msgs'] ?? 0);
$totalSpam = (int)($agg['total_spam'] ?? 0);
$dccExclusiveSpam = (int)($agg['dcc_exclusive_spam'] ?? 0);
$dccExclusiveFp = (int)($agg['dcc_exclusive_fp'] ?? 0);
$totalReleased = (int)($agg['total_released'] ?? 0);
$dccReleased = (int)($agg['dcc_released'] ?? 0);

$ruleRows = [];
foreach ($rulesMeta as $code => $meta) {
    $k = strtolower($code);
    $tot = (int)($agg[$k . '_total'] ?? 0);
    $spm = (int)($agg[$k . '_spam'] ?? 0);
    $ham = (int)($agg[$k . '_ham'] ?? 0);
    $brd = (int)($agg[$k . '_border'] ?? 0);
    $fp = (int)($agg[$k . '_fp'] ?? 0);
    $ruleRows[$code] = [
        'code' => $code,
        'group' => $meta['group'],
        'desc' => $meta['desc'],
        'total' => $tot,
        'spam' => $spm,
        'ham' => $ham,
        'border' => $brd,
        'fp' => $fp,
        'spam_pct' => $tot > 0 ? round(($spm / $tot) * 100, 1) : 0.0,
        'ham_pct' => $tot > 0 ? round(($ham / $tot) * 100, 1) : 0.0,
    ];
}

// 2. Daily trend (latest 30 days matching current filter)
$trendSql = "
SELECT
  date,
  SUM(CASE WHEN ({$spamCond}) AND spamreport LIKE '%DCC_CHECK%' THEN 1 ELSE 0 END) AS dcc_spam,
  SUM(CASE WHEN NOT ({$spamCond}) AND spamreport LIKE '%DCC_CHECK%' THEN 1 ELSE 0 END) AS dcc_ham,
  SUM(CASE WHEN spamreport LIKE '%DCC_REPUT_99_100%' THEN 1 ELSE 0 END) AS reput99,
  SUM(CASE WHEN spamreport LIKE '%DIGEST_MULTIPLE%' THEN 1 ELSE 0 END) AS digest_multi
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

// 3. Recent messages matching DCC / Digest
$recentExtraCond = "AND (spamreport LIKE '%DCC_%' OR spamreport LIKE '%DIGEST_MULTIPLE%')";
if ($view === 'spam') {
    $recentExtraCond = "AND ({$spamCond}) AND (spamreport LIKE '%DCC_%' OR spamreport LIKE '%DIGEST_MULTIPLE%')";
} elseif ($view === 'borderline') {
    $recentExtraCond = "AND ({$spamCond}) AND spamreport LIKE '%DCC_CHECK%' AND sascore >= {$reqScore} AND sascore < {$dccPushMax}";
} elseif ($view === 'digest') {
    $recentExtraCond = "AND spamreport LIKE '%DIGEST_MULTIPLE%'";
} elseif ($view === 'ham') {
    $recentExtraCond = "AND NOT ({$spamCond}) AND (spamreport LIKE '%DCC_CHECK%' OR spamreport LIKE '%DCC_REPUT_99_100%' OR spamreport LIKE '%DIGEST_MULTIPLE%')";
}

$recentSql = "
SELECT
  id, date, time, from_address, to_address, subject, sascore,
  CASE WHEN {$spamCond} THEN 1 ELSE 0 END AS is_spam_flag,
  released, spamreport
FROM maillog
WHERE 1=1
{$filterSql}
{$recentExtraCond}
ORDER BY timestamp DESC
LIMIT 25
";
$recentRes = dbquery($recentSql);
$recentMessages = [];
if ($recentRes) {
    while ($r = $recentRes->fetch_assoc()) {
        $matchedRules = [];
        foreach (array_keys($rulesMeta) as $code) {
            if (strpos((string)$r['spamreport'], $code) !== false) {
                $matchedRules[] = $code;
            }
        }
        $r['matched_rules'] = $matchedRules;
        $recentMessages[] = $r;
    }
}

$elapsed = round(microtime(true) - $t0, 3);

$dccCheck = $ruleRows['DCC_CHECK'];
$dccRecall = $totalSpam > 0 ? round(($dccCheck['spam'] / $totalSpam) * 100, 1) : 0.0;
$reput99 = $ruleRows['DCC_REPUT_99_100'];
$digestMulti = $ruleRows['DIGEST_MULTIPLE'];
$reputHam = $ruleRows['DCC_REPUT_00_12'];

$trendDates = array_map(static function ($r) { return (string)$r['date']; }, $trendRows);
$trendDccSpam = array_map(static function ($r) { return (int)$r['dcc_spam']; }, $trendRows);
$trendDccHam = array_map(static function ($r) { return (int)$r['dcc_ham']; }, $trendRows);
$trendReput99 = array_map(static function ($r) { return (int)$r['reput99']; }, $trendRows);
$trendDigest = array_map(static function ($r) { return (int)$r['digest_multi']; }, $trendRows);

$compareKeys = ['DCC_CHECK', 'DCC_REPUT_99_100', 'DCC_REPUT_95_98', 'DIGEST_MULTIPLE', 'PYZOR_CHECK', 'RAZOR2_CHECK'];
$compareLabels = [];
$compareSpam = [];
$compareHam = [];
foreach ($compareKeys as $ck) {
    $compareLabels[] = $ck;
    $compareSpam[] = $ruleRows[$ck]['spam'];
    $compareHam[] = $ruleRows[$ck]['ham'];
}

$exportFileName = 'dcc_digest_stats_' . date('Ymd') . '.csv';
?>

<style>
.dcc-kpi-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
    gap: 12px;
    margin: 10px 0 18px 0;
}
.dcc-kpi-card {
    background: var(--bg-card, #ffffff);
    border: 1px solid var(--border-color, #e2e8f0);
    border-radius: 10px;
    padding: 14px 16px;
    box-shadow: 0 1px 2px rgba(0, 0, 0, 0.04);
    display: flex;
    flex-direction: column;
    gap: 4px;
}
.dcc-kpi-label {
    font-size: 11px;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    color: var(--text-muted, #64748b);
    font-weight: 600;
}
.dcc-kpi-val {
    font-size: 22px;
    font-weight: 700;
    color: var(--text-primary, #0f172a);
    line-height: 1.2;
}
.dcc-kpi-sub {
    font-size: 11.5px;
    color: var(--text-muted, #64748b);
}
.dcc-charts-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(420px, 1fr));
    gap: 16px;
    margin-bottom: 18px;
}
.dcc-chart-card {
    background: var(--bg-card, #ffffff);
    border: 1px solid var(--border-color, #e2e8f0);
    border-radius: 10px;
    padding: 14px 16px;
    box-shadow: 0 1px 2px rgba(0, 0, 0, 0.04);
}
.dcc-chart-title {
    font-size: 13.5px;
    font-weight: 700;
    color: var(--text-primary, #0f172a);
    margin: 0 0 10px 0;
}
.dcc-pill {
    display: inline-block;
    padding: 2px 7px;
    border-radius: 999px;
    font-size: 10.5px;
    font-weight: 700;
}
.dcc-pill-spam { background: #fee2e2; color: #991b1b; }
.dcc-pill-ham { background: #dcfce7; color: #166534; }
.dcc-pill-rule {
    display: inline-block;
    background: #f1f5f9;
    color: #1e293b;
    border: 1px solid #e2e8f0;
    padding: 1px 6px;
    border-radius: 4px;
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    font-size: 11px;
    font-weight: 600;
    margin: 1px 2px 1px 0;
}
.dcc-pill-rule-hot {
    background: #fef2f2;
    color: #991b1b;
    border-color: #fecaca;
}
.dcc-pill-rule-ham {
    background: #ecfdf5;
    color: #065f46;
    border-color: #a7f3d0;
}
</style>

<!-- Header Control Bar -->
<div class="report-controls-bar" style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:10px; margin:10px 0 14px 0; background:#fff; padding:12px 16px; border-radius:8px; border:1px solid #e2e8f0; box-shadow:0 1px 2px rgba(0,0,0,0.04);">
  <div style="font-weight:700; color:#1e293b; font-size:14px; display:flex; align-items:center; gap:8px;">
    <span>🧪 <?php echo htmlspecialchars($reportTitle); ?></span>
    <span style="font-size:11.5px; color:#64748b; font-weight:normal;">
      (<?php echo number_format($totalMsgs); ?> messages &bull; spam threshold <?php echo $reqScore; ?> &bull; <?php echo $elapsed; ?>s)
    </span>
  </div>
  <div style="display:flex; gap:10px; align-items:center; flex-wrap:wrap;">
    <span style="font-size:11.5px; color:#64748b;">Compares DCC, DCC Reputation, Digest Multiple, Pyzor &amp; Razor2</span>
    <?php if ('A' === ($_SESSION['user_type'] ?? 'U')): ?>
      <a href="dcc.php" style="text-decoration:none; background:#0f766e; color:#fff; padding:5px 11px; border-radius:6px; font-size:11.5px; font-weight:600; display:inline-flex; align-items:center; gap:5px;">⚙️ Configure DCC <?php echo mw_new_badge('6.0.12'); ?></a>
    <?php endif; ?>
  </div>
</div>

<!-- KPI Summary Cards -->
<div class="dcc-kpi-grid">
  <div class="dcc-kpi-card">
    <span class="dcc-kpi-label">DCC_CHECK Spam Recall</span>
    <span class="dcc-kpi-val" style="color:#0284c7;"><?php echo $dccRecall; ?>%</span>
    <span class="dcc-kpi-sub"><?php echo number_format($dccCheck['spam']); ?> of <?php echo number_format($totalSpam); ?> spam (<?php echo number_format($dccCheck['total']); ?> total hits)</span>
  </div>

  <div class="dcc-kpi-card">
    <span class="dcc-kpi-label">Caught Exclusively by DCC</span>
    <span class="dcc-kpi-val" style="color:#dc2626;"><?php echo number_format($dccExclusiveSpam); ?></span>
    <span class="dcc-kpi-sub">Score <?php echo $reqScore; ?>–<?php echo $dccPushMax; ?> &bull; Released FP: <strong><?php echo $dccExclusiveFp; ?></strong></span>
  </div>

  <div class="dcc-kpi-card">
    <span class="dcc-kpi-label">DIGEST_MULTIPLE (2+ Systems)</span>
    <span class="dcc-kpi-val" style="color:#7c3aed;"><?php echo $digestMulti['spam_pct']; ?>%</span>
    <span class="dcc-kpi-sub">Spam precision (<?php echo number_format($digestMulti['spam']); ?> spam / <?php echo number_format($digestMulti['ham']); ?> ham)</span>
  </div>

  <div class="dcc-kpi-card">
    <span class="dcc-kpi-label">DCC_REPUT_99_100 Precision</span>
    <span class="dcc-kpi-val" style="color:#ea580c;"><?php echo $reput99['spam_pct']; ?>%</span>
    <span class="dcc-kpi-sub"><?php echo number_format($reput99['spam']); ?> spam / <?php echo number_format($reput99['ham']); ?> ham</span>
  </div>

  <div class="dcc-kpi-card">
    <span class="dcc-kpi-label">DCC_REPUT_00_12 (Ham Shield)</span>
    <span class="dcc-kpi-val" style="color:#059669;"><?php echo number_format($reputHam['ham']); ?></span>
    <span class="dcc-kpi-sub"><?php echo $reputHam['ham_pct']; ?>% ham accuracy (reduces false positives)</span>
  </div>

  <div class="dcc-kpi-card">
    <span class="dcc-kpi-label">Quarantine Releases w/ DCC</span>
    <span class="dcc-kpi-val" style="color:#334155;"><?php echo number_format($dccReleased); ?> / <?php echo number_format($totalReleased); ?></span>
    <span class="dcc-kpi-sub">Released messages that had DCC_CHECK</span>
  </div>
</div>

<!-- Charts Row -->
<?php if ($totalMsgs > 0): ?>
<div class="dcc-charts-grid">
  <div class="dcc-chart-card">
    <h4 class="dcc-chart-title">📈 Daily DCC &amp; Digest Trend (Last <?php echo count($trendRows); ?> Days in Filter)</h4>
    <div id="dccTrendChart" style="width:100%; height:310px;"></div>
  </div>
  <div class="dcc-chart-card">
    <h4 class="dcc-chart-title">⚖️ Collaborative Digest Systems Comparison (Spam vs Ham)</h4>
    <div id="dccCompareChart" style="width:100%; height:310px;"></div>
  </div>
</div>

<script src="js/echarts.min.js"></script>
<script>
(function() {
    if (typeof echarts === 'undefined') return;

    var trendEl = document.getElementById('dccTrendChart');
    if (trendEl) {
        var trendChart = echarts.init(trendEl);
        trendChart.setOption({
            tooltip: { trigger: 'axis', axisPointer: { type: 'shadow' } },
            legend: { bottom: 0, textStyle: { fontSize: 11 } },
            grid: { top: 16, left: 46, right: 16, bottom: 42 },
            xAxis: {
                type: 'category',
                data: <?php echo json_encode($trendDates); ?>,
                axisLabel: { fontSize: 10 }
            },
            yAxis: { type: 'value', axisLabel: { fontSize: 10 } },
            series: [
                { name: 'DCC_CHECK (Spam)', type: 'bar', stack: 'dcc', itemStyle: { color: '#ef4444' }, data: <?php echo json_encode($trendDccSpam); ?> },
                { name: 'DCC_CHECK (Ham)', type: 'bar', stack: 'dcc', itemStyle: { color: '#94a3b8' }, data: <?php echo json_encode($trendDccHam); ?> },
                { name: 'DIGEST_MULTIPLE', type: 'line', smooth: true, itemStyle: { color: '#7c3aed' }, data: <?php echo json_encode($trendDigest); ?> },
                { name: 'DCC_REPUT_99_100', type: 'line', smooth: true, itemStyle: { color: '#f97316' }, data: <?php echo json_encode($trendReput99); ?> }
            ]
        });
        window.addEventListener('resize', function() { trendChart.resize(); });
    }

    var cmpEl = document.getElementById('dccCompareChart');
    if (cmpEl) {
        var cmpChart = echarts.init(cmpEl);
        cmpChart.setOption({
            tooltip: { trigger: 'axis', axisPointer: { type: 'shadow' } },
            legend: { bottom: 0, textStyle: { fontSize: 11 } },
            grid: { top: 12, left: 130, right: 20, bottom: 40 },
            xAxis: { type: 'value', axisLabel: { fontSize: 10 } },
            yAxis: {
                type: 'category',
                data: <?php echo json_encode(array_reverse($compareLabels)); ?>,
                axisLabel: { fontSize: 11, fontFamily: 'monospace' }
            },
            series: [
                { name: 'Spam', type: 'bar', stack: 'total', itemStyle: { color: '#dc2626' }, data: <?php echo json_encode(array_reverse($compareSpam)); ?> },
                { name: 'Ham', type: 'bar', stack: 'total', itemStyle: { color: '#10b981' }, data: <?php echo json_encode(array_reverse($compareHam)); ?> }
            ]
        });
        window.addEventListener('resize', function() { cmpChart.resize(); });
    }
})();
</script>
<?php endif; ?>

<!-- Rule Breakdown Table -->
<div class="report-table-wrapper" style="margin-bottom: 20px;">
  <div class="report-table-toolbar">
    <div class="report-table-toolbar-title">
      <span>📊</span> DCC &amp; Collaborative Digest Rules Breakdown
      <span class="report-table-toolbar-count">(<?php echo count($ruleRows); ?> rules)</span>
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
        <th>Rule</th>
        <th>Category</th>
        <th>Description</th>
        <th style="text-align:right;">Total Hits</th>
        <th style="text-align:right;">Spam</th>
        <th style="width:140px; text-align:center;">Spam Precision</th>
        <th style="text-align:right;">Ham</th>
        <th style="text-align:right;">Borderline (<?php echo $reqScore; ?>–<?php echo $borderlineMax; ?>)</th>
        <th style="text-align:right;">Released (FP)</th>
      </tr>
    </thead>
    <tbody>
      <?php foreach ($ruleRows as $row):
          $barColor = '#0284c7';
          if ($row['spam_pct'] >= 85) {
              $barColor = '#dc2626';
          } elseif ($row['spam_pct'] >= 50) {
              $barColor = '#f59e0b';
          } elseif ($row['code'] === 'DCC_REPUT_00_12' || $row['code'] === 'DCC_REPUT_13_19') {
              $barColor = '#10b981';
          }
      ?>
      <tr>
        <td><a href="<?php echo mw_drilldown_url('spamreport', 'LIKE', $row['code'] . ' '); ?>" class="dcc-pill-rule" style="text-decoration:none;" title="Inspect messages matching <?php echo htmlspecialchars($row['code']); ?>"><?php echo htmlspecialchars($row['code']); ?></a></td>
        <td style="font-size:11.5px; color:#64748b;"><?php echo htmlspecialchars($row['group']); ?></td>
        <td style="font-size:12px; color:#334155;"><?php echo htmlspecialchars($row['desc']); ?></td>
        <td style="text-align:right; font-weight:700; color:#0f172a;"><?php echo number_format($row['total']); ?></td>
        <td style="text-align:right; color:#dc2626; font-weight:600;"><?php echo number_format($row['spam']); ?></td>
        <td style="text-align:center;">
          <div style="background:#f1f5f9; border-radius:4px; height:15px; width:100%; position:relative; overflow:hidden;">
            <div style="background:<?php echo $barColor; ?>; height:100%; width:<?php echo min(100, $row['spam_pct']); ?>%; border-radius:4px;"></div>
            <span style="position:absolute; top:0; left:0; right:0; font-size:10px; font-weight:700; color:#1e293b; line-height:15px;"><?php echo $row['spam_pct']; ?>%</span>
          </div>
        </td>
        <td style="text-align:right; color:#059669;"><?php echo number_format($row['ham']); ?> <span style="font-size:10px; color:#94a3b8;">(<?php echo $row['ham_pct']; ?>%)</span></td>
        <td style="text-align:right; color:#b45309;"><?php echo number_format($row['border']); ?></td>
        <td style="text-align:right; color:<?php echo $row['fp'] > 0 ? '#dc2626' : '#64748b'; ?>; font-weight:<?php echo $row['fp'] > 0 ? '700' : '400'; ?>;"><?php echo number_format($row['fp']); ?></td>
      </tr>
      <?php endforeach; ?>
    </tbody>
  </table>
</div>

<!-- Recent Messages Table -->
<div class="report-table-wrapper">
  <div class="report-table-toolbar" style="flex-wrap:wrap; gap:8px;">
    <div class="report-table-toolbar-title">
      <span>✉️</span> Recent Messages with DCC / Digest Hits
      <span class="report-table-toolbar-count">(showing <?php echo count($recentMessages); ?>)</span>
    </div>
    <div style="display:flex; gap:5px; flex-wrap:wrap;">
      <?php
      $tabs = [
          'all' => 'All DCC/Digest',
          'spam' => 'Spam Only',
          'borderline' => 'Caught by DCC (' . $reqScore . '–' . $dccPushMax . ')',
          'digest' => 'DIGEST_MULTIPLE',
          'ham' => 'Ham w/ DCC',
      ];
      foreach ($tabs as $tKey => $tLabel) {
          $isAct = ($view === $tKey);
          $st = $isAct ? 'background:#2563eb; color:#fff;' : 'background:#f1f5f9; color:#475569;';
          echo '<a href="?view=' . htmlspecialchars($tKey) . '" style="text-decoration:none; padding:4px 10px; border-radius:6px; font-size:11px; font-weight:600; ' . $st . '">' . htmlspecialchars($tLabel) . '</a>';
      }
      ?>
    </div>
  </div>
  <?php if (empty($recentMessages)): ?>
    <p class="center" style="padding:18px; color:#64748b;">No messages matched this DCC filter view.</p>
  <?php else: ?>
  <table class="reportTable">
    <thead>
      <tr>
        <th style="width:130px;">Date / Time</th>
        <th>From</th>
        <th>To</th>
        <th>Subject</th>
        <th style="width:70px; text-align:right;">Score</th>
        <th style="width:85px; text-align:center;">Status</th>
        <th>Matched DCC / Digest Rules</th>
      </tr>
    </thead>
    <tbody>
      <?php foreach ($recentMessages as $m):
          $detailUrl = 'detail.php?token=' . urlencode((string)$_SESSION['token']) . '&amp;id=' . urlencode((string)$m['id']);
          $isSpam = !empty($m['is_spam_flag']);
      ?>
      <tr>
        <td style="font-size:11.5px; white-space:nowrap;">
          <a href="<?php echo $detailUrl; ?>" style="font-weight:600; text-decoration:none; color:#2563eb;">
            <?php echo htmlspecialchars($m['date'] . ' ' . $m['time']); ?>
          </a>
        </td>
        <td style="font-size:11.5px; max-width:200px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;" title="<?php echo htmlspecialchars((string)$m['from_address']); ?>">
          <?php echo htmlspecialchars((string)$m['from_address']); ?>
        </td>
        <td style="font-size:11.5px; max-width:180px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;" title="<?php echo htmlspecialchars((string)$m['to_address']); ?>">
          <?php echo htmlspecialchars((string)$m['to_address']); ?>
        </td>
        <td style="font-size:12px; max-width:260px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;" title="<?php echo htmlspecialchars((string)$m['subject']); ?>">
          <a href="<?php echo $detailUrl; ?>" style="color:#0f172a; text-decoration:none;">
            <?php echo htmlspecialchars((string)($m['subject'] !== '' ? $m['subject'] : '(no subject)')); ?>
          </a>
        </td>
        <td style="text-align:right; font-weight:700; color:<?php echo $isSpam ? '#dc2626' : '#059669'; ?>;">
          <?php echo number_format((float)$m['sascore'], 2); ?>
        </td>
        <td style="text-align:center;">
          <?php if ($isSpam): ?>
            <span class="dcc-pill dcc-pill-spam">SPAM</span>
          <?php else: ?>
            <span class="dcc-pill dcc-pill-ham">HAM</span>
          <?php endif; ?>
        </td>
        <td>
          <?php foreach ($m['matched_rules'] as $rc):
              $cls = 'dcc-pill-rule';
              if ($rc === 'DCC_REPUT_99_100' || $rc === 'DIGEST_MULTIPLE') {
                  $cls .= ' dcc-pill-rule-hot';
              } elseif ($rc === 'DCC_REPUT_00_12' || $rc === 'DCC_REPUT_13_19') {
                  $cls .= ' dcc-pill-rule-ham';
              }
              echo '<span class="' . $cls . '">' . htmlspecialchars($rc) . '</span>';
          endforeach; ?>
        </td>
      </tr>
      <?php endforeach; ?>
    </tbody>
  </table>
  <?php endif; ?>
</div>

<?php
html_end();
dbclose();
