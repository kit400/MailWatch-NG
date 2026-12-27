<?php

/*
 * MailWatch for MailScanner
 * Copyright (C) 2003-2026 MailWatch Team
 *
 * EFA-NG Community Threat Intelligence Effectiveness Report
 * Tracks EFA_COMM_MED, EFA_COMM_HIGH, EFA_COMM_CRIT hits, decisive catches,
 * top matched community IPs, and false-positive rate.
 */

require_once __DIR__ . '/filter.inc.php';
require_once __DIR__ . '/functions.php';

// Authentication checking
require __DIR__ . '/login.function.php';

$reportTitle = __('threatintelstats14', false) ?: 'Community Threat Intelligence Stats';
$filter = html_start($reportTitle, 0, false, true);

$view = isset($_GET['view']) ? deepSanitizeInput($_GET['view'], 'url') : 'all';
$validViews = ['all', 'spam', 'decisive', 'ham'];
if (!in_array($view, $validViews, true)) {
    $view = 'all';
}

// Read current status JSON from eFa-ThreatIntel (if available)
$tiStatus = [];
$statusFile = '/var/lib/httpd/efa-threatintel.status.json';
if (is_readable($statusFile)) {
    $decoded = json_decode((string)@file_get_contents($statusFile), true);
    if (is_array($decoded)) {
        $tiStatus = $decoded;
    }
}
$scoresCfg = is_array($tiStatus['scores'] ?? null) ? $tiStatus['scores'] : [];
$scoreMed = isset($scoresCfg['med']) ? (float)$scoresCfg['med'] : 1.0;
$scoreHigh = isset($scoresCfg['high']) ? (float)$scoresCfg['high'] : 2.2;
$scoreCrit = isset($scoresCfg['crit']) ? (float)$scoresCfg['crit'] : 3.5;

$reqScoreRaw = get_conf_var('RequiredSpamAssassinScore');
$reqScore = is_numeric($reqScoreRaw) ? (float)$reqScoreRaw : 5.0;

$medMax = round($reqScore + $scoreMed, 2);
$highMax = round($reqScore + $scoreHigh, 2);
$critMax = round($reqScore + $scoreCrit, 2);

$t0 = microtime(true);
$filterSql = $filter->CreateSQL();
$spamCond = MailWatchMetrics::sqlSpam();

$anyCommCond = "(spamreport LIKE '%EFA_COMM_MED%' OR spamreport LIKE '%EFA_COMM_HIGH%' OR spamreport LIKE '%EFA_COMM_CRIT%')";
$decisiveCond = "(({$spamCond}) AND sascore >= {$reqScore} AND ("
    . "(spamreport LIKE '%EFA_COMM_CRIT%' AND sascore < {$critMax}) OR "
    . "(spamreport LIKE '%EFA_COMM_HIGH%' AND sascore < {$highMax}) OR "
    . "(spamreport LIKE '%EFA_COMM_MED%' AND sascore < {$medMax})"
    . "))";

$tiersMeta = [
    'EFA_COMM_MED' => [
        'label' => 'EFA_COMM_MED',
        'tier' => 'Tier 1 (Medium)',
        'score' => $scoreMed,
        'desc' => 'Confirmed by community quorum or seed node repeat hits',
        'color' => '#f59e0b',
    ],
    'EFA_COMM_HIGH' => [
        'label' => 'EFA_COMM_HIGH',
        'tier' => 'Tier 2 (High)',
        'score' => $scoreHigh,
        'desc' => 'Multi-subnet high-confidence spam source',
        'color' => '#f97316',
    ],
    'EFA_COMM_CRIT' => [
        'label' => 'EFA_COMM_CRIT',
        'tier' => 'Tier 3 (Critical)',
        'score' => $scoreCrit,
        'desc' => 'Widespread active spam / malware wave across the network',
        'color' => '#dc2626',
    ],
];

// 1. Aggregate summary query
$selectCols = [
    'COUNT(*) AS total_msgs',
    "SUM(CASE WHEN {$spamCond} THEN 1 ELSE 0 END) AS total_spam",
    "SUM(CASE WHEN {$anyCommCond} THEN 1 ELSE 0 END) AS comm_total",
    "SUM(CASE WHEN ({$spamCond}) AND {$anyCommCond} THEN 1 ELSE 0 END) AS comm_spam",
    "SUM(CASE WHEN NOT ({$spamCond}) AND {$anyCommCond} THEN 1 ELSE 0 END) AS comm_ham",
    "SUM(CASE WHEN {$decisiveCond} THEN 1 ELSE 0 END) AS comm_decisive",
    "SUM(CASE WHEN (released = 1 OR isfp = 1) AND {$anyCommCond} THEN 1 ELSE 0 END) AS comm_fp",
];

foreach (array_keys($tiersMeta) as $code) {
    $k = strtolower($code);
    $pushMax = ($code === 'EFA_COMM_CRIT') ? $critMax : (($code === 'EFA_COMM_HIGH') ? $highMax : $medMax);
    $selectCols[] = "SUM(CASE WHEN spamreport LIKE '%{$code}%' THEN 1 ELSE 0 END) AS {$k}_total";
    $selectCols[] = "SUM(CASE WHEN ({$spamCond}) AND spamreport LIKE '%{$code}%' THEN 1 ELSE 0 END) AS {$k}_spam";
    $selectCols[] = "SUM(CASE WHEN NOT ({$spamCond}) AND spamreport LIKE '%{$code}%' THEN 1 ELSE 0 END) AS {$k}_ham";
    $selectCols[] = "SUM(CASE WHEN ({$spamCond}) AND spamreport LIKE '%{$code}%' AND sascore >= {$reqScore} AND sascore < {$pushMax} THEN 1 ELSE 0 END) AS {$k}_decisive";
    $selectCols[] = "SUM(CASE WHEN (released = 1 OR isfp = 1) AND spamreport LIKE '%{$code}%' THEN 1 ELSE 0 END) AS {$k}_fp";
}

$aggSql = "SELECT " . implode(",\n  ", $selectCols) . "\nFROM maillog\nWHERE 1=1 {$filterSql}";
$aggRes = dbquery($aggSql);
$agg = ($aggRes && $aggRes->num_rows > 0) ? $aggRes->fetch_assoc() : [];

$totalMsgs = (int)($agg['total_msgs'] ?? 0);
$totalSpam = (int)($agg['total_spam'] ?? 0);
$commTotal = (int)($agg['comm_total'] ?? 0);
$commSpam = (int)($agg['comm_spam'] ?? 0);
$commHam = (int)($agg['comm_ham'] ?? 0);
$commDecisive = (int)($agg['comm_decisive'] ?? 0);
$commFp = (int)($agg['comm_fp'] ?? 0);

$commRecall = $totalSpam > 0 ? round(($commSpam / $totalSpam) * 100, 1) : 0.0;
$commPrecision = $commTotal > 0 ? round(($commSpam / $commTotal) * 100, 1) : 0.0;
$commFpRate = $commTotal > 0 ? round(($commFp / $commTotal) * 100, 2) : 0.0;

$tierRows = [];
foreach ($tiersMeta as $code => $meta) {
    $k = strtolower($code);
    $tot = (int)($agg[$k . '_total'] ?? 0);
    $sp = (int)($agg[$k . '_spam'] ?? 0);
    $hm = (int)($agg[$k . '_ham'] ?? 0);
    $dec = (int)($agg[$k . '_decisive'] ?? 0);
    $fp = (int)($agg[$k . '_fp'] ?? 0);
    $tierRows[$code] = [
        'code' => $code,
        'tier' => $meta['tier'],
        'score' => $meta['score'],
        'desc' => $meta['desc'],
        'total' => $tot,
        'spam' => $sp,
        'ham' => $hm,
        'decisive' => $dec,
        'fp' => $fp,
        'precision' => $tot > 0 ? round(($sp / $tot) * 100, 1) : 0.0,
    ];
}

// 2. Daily trend
$trendSql = "
SELECT
  date,
  SUM(CASE WHEN spamreport LIKE '%EFA_COMM_MED%' THEN 1 ELSE 0 END) AS t_med,
  SUM(CASE WHEN spamreport LIKE '%EFA_COMM_HIGH%' THEN 1 ELSE 0 END) AS t_high,
  SUM(CASE WHEN spamreport LIKE '%EFA_COMM_CRIT%' THEN 1 ELSE 0 END) AS t_crit,
  SUM(CASE WHEN {$decisiveCond} THEN 1 ELSE 0 END) AS t_decisive
FROM maillog
WHERE 1=1 {$filterSql}
GROUP BY date
ORDER BY date ASC
LIMIT 90
";
$trendRes = dbquery($trendSql);
$trendDates = [];
$trendMed = [];
$trendHigh = [];
$trendCrit = [];
$trendDecisive = [];
if ($trendRes) {
    while ($row = $trendRes->fetch_assoc()) {
        $trendDates[] = (string)$row['date'];
        $trendMed[] = (int)$row['t_med'];
        $trendHigh[] = (int)$row['t_high'];
        $trendCrit[] = (int)$row['t_crit'];
        $trendDecisive[] = (int)$row['t_decisive'];
    }
}

// 3. Top matched community IPs
$topIpsSql = "
SELECT
  clientip,
  COUNT(*) AS total_hits,
  SUM(CASE WHEN {$spamCond} THEN 1 ELSE 0 END) AS spam_hits,
  SUM(CASE WHEN {$decisiveCond} THEN 1 ELSE 0 END) AS decisive_hits,
  SUM(CASE WHEN released = 1 OR isfp = 1 THEN 1 ELSE 0 END) AS fp_hits,
  ROUND(AVG(sascore), 2) AS avg_score,
  MAX(sascore) AS max_score,
  MAX(CASE
    WHEN spamreport LIKE '%EFA_COMM_CRIT%' THEN 3
    WHEN spamreport LIKE '%EFA_COMM_HIGH%' THEN 2
    ELSE 1
  END) AS max_tier
FROM maillog
WHERE 1=1 {$filterSql}
  AND {$anyCommCond}
  AND clientip IS NOT NULL AND clientip <> ''
GROUP BY clientip
ORDER BY total_hits DESC
LIMIT 20
";
$topIpsRes = dbquery($topIpsSql);
$topIps = [];
if ($topIpsRes) {
    while ($row = $topIpsRes->fetch_assoc()) {
        $topIps[] = $row;
    }
}

// 4. Recent messages matched by CTI
$viewWhere = $anyCommCond;
if ($view === 'spam') {
    $viewWhere = "({$spamCond}) AND {$anyCommCond}";
} elseif ($view === 'decisive') {
    $viewWhere = $decisiveCond;
} elseif ($view === 'ham') {
    $viewWhere = "(NOT ({$spamCond}) OR released = 1 OR isfp = 1) AND {$anyCommCond}";
}

$recentSql = "
SELECT
  id, date, time, clientip, from_address, to_address, subject, sascore,
  CASE WHEN {$spamCond} THEN 1 ELSE 0 END AS is_spam_flag,
  released, isfp, spamreport
FROM maillog
WHERE 1=1 {$filterSql}
  AND {$viewWhere}
ORDER BY timestamp DESC
LIMIT 50
";
$recentRes = dbquery($recentSql);
$recentMessages = [];
if ($recentRes) {
    while ($row = $recentRes->fetch_assoc()) {
        $matched = [];
        foreach (array_keys($tiersMeta) as $code) {
            if (strpos((string)$row['spamreport'], $code) !== false) {
                $matched[] = $code;
            }
        }
        $row['matched_rules'] = $matched;
        $recentMessages[] = $row;
    }
}

$elapsedMs = round((microtime(true) - $t0) * 1000, 1);
$localFeed = is_array($tiStatus['local_feed'] ?? null) ? $tiStatus['local_feed'] : ['total' => 0, 'tier1' => 0, 'tier2' => 0, 'tier3' => 0];
$tiMode = (string)($tiStatus['mode'] ?? 'unknown');
$feedSigOk = !empty($tiStatus['feed_signature_ok']);
$lastSync = (string)($tiStatus['last_sync_at'] ?? '');
$exportFileName = 'community_threat_intel_' . date('Ymd') . '.csv';
?>

<style>
.cti-kpi-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(195px, 1fr));
    gap: 12px;
    margin: 10px 0 18px 0;
}
.cti-kpi-card {
    background: var(--bg-card, #ffffff);
    border: 1px solid var(--border-color, #e2e8f0);
    border-radius: 10px;
    padding: 14px 16px;
    box-shadow: 0 1px 2px rgba(0, 0, 0, 0.04);
    display: flex;
    flex-direction: column;
    gap: 4px;
}
.cti-kpi-label {
    font-size: 11px;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    color: var(--text-muted, #64748b);
    font-weight: 600;
}
.cti-kpi-val {
    font-size: 22px;
    font-weight: 700;
    color: var(--text-primary, #0f172a);
    line-height: 1.2;
}
.cti-kpi-sub {
    font-size: 11.5px;
    color: var(--text-muted, #64748b);
}
.cti-charts-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(400px, 1fr));
    gap: 16px;
    margin-bottom: 18px;
}
.cti-chart-card {
    background: var(--bg-card, #ffffff);
    border: 1px solid var(--border-color, #e2e8f0);
    border-radius: 10px;
    padding: 14px 16px;
    box-shadow: 0 1px 2px rgba(0, 0, 0, 0.04);
}
.cti-chart-title {
    font-size: 13.5px;
    font-weight: 700;
    color: var(--text-primary, #0f172a);
    margin: 0 0 10px 0;
}
.cti-pill {
    display: inline-block;
    padding: 2px 7px;
    border-radius: 999px;
    font-size: 10.5px;
    font-weight: 700;
}
.cti-pill-t1 { background: #fef3c7; color: #92400e; }
.cti-pill-t2 { background: #ffedd5; color: #9a3412; }
.cti-pill-t3 { background: #fee2e2; color: #991b1b; }
.cti-pill-spam { background: #fee2e2; color: #991b1b; }
.cti-pill-ham { background: #dcfce7; color: #166534; }
.cti-pill-fp { background: #fef3c7; color: #92400e; }
.cti-row-click { cursor: pointer; }
.cti-row-click:hover td { background: rgba(37, 99, 235, 0.06) !important; }
</style>

<!-- Status Strip -->
<div style="display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between; gap:10px; background:var(--bg-card,#fff); border:1px solid var(--border-color,#e2e8f0); border-radius:10px; padding:10px 14px; margin-bottom:14px; font-size:12.5px;">
  <div style="display:flex; flex-wrap:wrap; align-items:center; gap:12px;">
    <strong>Community Threat Intelligence</strong>
    <span>Mode: <code style="font-weight:700;"><?php echo htmlspecialchars($tiMode); ?></code></span>
    <span>Feed:
      <?php if ($feedSigOk): ?>
        <span style="color:#059669; font-weight:700;">Ed25519 Verified</span>
      <?php else: ?>
        <span style="color:#d97706; font-weight:600;">Not synced yet</span>
      <?php endif; ?>
    </span>
    <span>Local IPs: <strong><?php echo number_format((int)$localFeed['total']); ?></strong>
      <span style="color:#64748b;">(T1=<?php echo (int)$localFeed['tier1']; ?>, T2=<?php echo (int)$localFeed['tier2']; ?>, T3=<?php echo (int)$localFeed['tier3']; ?>)</span>
    </span>
    <?php if ($lastSync !== ''): ?>
      <span style="color:#64748b;">Last Sync: <?php echo htmlspecialchars($lastSync); ?></span>
    <?php endif; ?>
  </div>
  <div style="display:flex; align-items:center; gap:8px;">
    <?php if ('A' === ($_SESSION['user_type'] ?? '')): ?>
      <a href="threat_intel.php" style="text-decoration:none; padding:4px 10px; border-radius:6px; background:#2563eb; color:#fff; font-size:11.5px; font-weight:600;">Manage Settings</a>
    <?php endif; ?>
    <span style="color:#94a3b8; font-size:11px;"><?php echo $elapsedMs; ?> ms</span>
  </div>
</div>

<!-- KPI Cards -->
<div class="cti-kpi-grid">
  <div class="cti-kpi-card">
    <div class="cti-kpi-label">Total CTI Hits</div>
    <div class="cti-kpi-val"><?php echo number_format($commTotal); ?></div>
    <div class="cti-kpi-sub"><?php echo number_format($commSpam); ?> spam (<?php echo $commRecall; ?>% of all spam) &bull; <?php echo number_format($commHam); ?> ham</div>
  </div>
  <div class="cti-kpi-card">
    <div class="cti-kpi-label">Decisive Detections</div>
    <div class="cti-kpi-val" style="color:#2563eb;"><?php echo number_format($commDecisive); ?></div>
    <div class="cti-kpi-sub">Pushed score past spam threshold (&ge;<?php echo number_format($reqScore, 1); ?>)</div>
  </div>
  <div class="cti-kpi-card">
    <div class="cti-kpi-label">Spam Precision</div>
    <div class="cti-kpi-val" style="color:<?php echo ($commTotal === 0 || $commPrecision >= 90) ? '#059669' : '#d97706'; ?>;">
      <?php echo $commTotal > 0 ? number_format($commPrecision, 1) . '%' : '—'; ?>
    </div>
    <div class="cti-kpi-sub">Out of <?php echo number_format($totalMsgs); ?> filtered messages</div>
  </div>
  <div class="cti-kpi-card">
    <div class="cti-kpi-label">False Positives (Released)</div>
    <div class="cti-kpi-val" style="color:<?php echo $commFp === 0 ? '#059669' : '#dc2626'; ?>;"><?php echo number_format($commFp); ?></div>
    <div class="cti-kpi-sub">FP Rate: <?php echo number_format($commFpRate, 2); ?>% (auto-reported as FP veto)</div>
  </div>
  <div class="cti-kpi-card">
    <div class="cti-kpi-label">Signed Feed IPs</div>
    <div class="cti-kpi-val"><?php echo number_format((int)$localFeed['total']); ?></div>
    <div class="cti-kpi-sub">T1: <?php echo (int)$localFeed['tier1']; ?> &bull; T2: <?php echo (int)$localFeed['tier2']; ?> &bull; T3: <?php echo (int)$localFeed['tier3']; ?></div>
  </div>
</div>

<!-- Charts -->
<?php if (!empty($trendDates)): ?>
<div class="cti-charts-grid">
  <div class="cti-chart-card">
    <h4 class="cti-chart-title">Daily Community Threat Intel Trend (<?php echo count($trendDates); ?> Days)</h4>
    <div id="ctiTrendChart" style="width:100%; height:290px;"></div>
  </div>
  <div class="cti-chart-card">
    <h4 class="cti-chart-title">Tier Breakdown (Spam vs Ham vs FP Released)</h4>
    <div id="ctiTierChart" style="width:100%; height:290px;"></div>
  </div>
</div>

<script src="js/echarts.min.js"></script>
<script>
(function() {
    if (typeof echarts === 'undefined') return;

    var trendEl = document.getElementById('ctiTrendChart');
    if (trendEl) {
        var c1 = echarts.init(trendEl);
        c1.setOption({
            tooltip: { trigger: 'axis', axisPointer: { type: 'shadow' } },
            legend: { bottom: 0, textStyle: { fontSize: 11 } },
            grid: { top: 16, left: 46, right: 16, bottom: 42 },
            xAxis: { type: 'category', data: <?php echo json_encode($trendDates); ?>, axisLabel: { fontSize: 10 } },
            yAxis: { type: 'value', axisLabel: { fontSize: 10 } },
            series: [
                { name: 'EFA_COMM_MED', type: 'bar', stack: 'tier', itemStyle: { color: '#f59e0b' }, data: <?php echo json_encode($trendMed); ?> },
                { name: 'EFA_COMM_HIGH', type: 'bar', stack: 'tier', itemStyle: { color: '#f97316' }, data: <?php echo json_encode($trendHigh); ?> },
                { name: 'EFA_COMM_CRIT', type: 'bar', stack: 'tier', itemStyle: { color: '#dc2626' }, data: <?php echo json_encode($trendCrit); ?> },
                { name: 'Decisive Spam', type: 'line', smooth: true, itemStyle: { color: '#2563eb' }, data: <?php echo json_encode($trendDecisive); ?> }
            ]
        });
        window.addEventListener('resize', function() { c1.resize(); });
    }

    var tierEl = document.getElementById('ctiTierChart');
    if (tierEl) {
        var c2 = echarts.init(tierEl);
        c2.setOption({
            tooltip: { trigger: 'axis', axisPointer: { type: 'shadow' } },
            legend: { bottom: 0, textStyle: { fontSize: 11 } },
            grid: { top: 16, left: 130, right: 20, bottom: 40 },
            xAxis: { type: 'value', axisLabel: { fontSize: 10 } },
            yAxis: {
                type: 'category',
                data: ['EFA_COMM_CRIT', 'EFA_COMM_HIGH', 'EFA_COMM_MED'],
                axisLabel: { fontSize: 11, fontFamily: 'monospace' }
            },
            series: [
                { name: 'Spam', type: 'bar', stack: 'res', itemStyle: { color: '#dc2626' }, data: [<?php echo (int)$tierRows['EFA_COMM_CRIT']['spam']; ?>, <?php echo (int)$tierRows['EFA_COMM_HIGH']['spam']; ?>, <?php echo (int)$tierRows['EFA_COMM_MED']['spam']; ?>] },
                { name: 'Ham', type: 'bar', stack: 'res', itemStyle: { color: '#10b981' }, data: [<?php echo (int)$tierRows['EFA_COMM_CRIT']['ham']; ?>, <?php echo (int)$tierRows['EFA_COMM_HIGH']['ham']; ?>, <?php echo (int)$tierRows['EFA_COMM_MED']['ham']; ?>] },
                { name: 'FP Released', type: 'bar', stack: 'res', itemStyle: { color: '#f59e0b' }, data: [<?php echo (int)$tierRows['EFA_COMM_CRIT']['fp']; ?>, <?php echo (int)$tierRows['EFA_COMM_HIGH']['fp']; ?>, <?php echo (int)$tierRows['EFA_COMM_MED']['fp']; ?>] }
            ]
        });
        window.addEventListener('resize', function() { c2.resize(); });
    }
})();
</script>
<?php endif; ?>

<!-- Tier Breakdown Table -->
<div class="report-table-wrapper" style="margin-bottom: 20px;">
  <div class="report-table-toolbar">
    <div class="report-table-toolbar-title">
      <span>Tier Effectiveness Breakdown</span>
      <span class="report-table-toolbar-count">(3 tiers)</span>
    </div>
    <div>
      <button type="button" class="btn-report-export" onclick="exportTableToCSV(this.closest('.report-table-wrapper').querySelector('table'), '<?php echo htmlspecialchars($exportFileName); ?>')">
        <span>&darr;</span> <?php echo __('export_csv', false) ?: 'Export CSV'; ?>
      </button>
    </div>
  </div>
  <table class="reportTable">
    <thead>
      <tr>
        <th>Rule</th>
        <th>Tier</th>
        <th style="text-align:right;">SA Score</th>
        <th>Description</th>
        <th style="text-align:right;">Total Hits</th>
        <th style="text-align:right;">Spam</th>
        <th style="text-align:right;">Decisive</th>
        <th style="text-align:right;">Ham</th>
        <th style="text-align:right;">FP Released</th>
        <th style="text-align:right;">Precision</th>
      </tr>
    </thead>
    <tbody>
      <?php foreach ($tierRows as $tr): ?>
      <tr>
        <td style="font-family:monospace; font-weight:700;"><?php echo htmlspecialchars($tr['code']); ?></td>
        <td><?php echo htmlspecialchars($tr['tier']); ?></td>
        <td style="text-align:right; font-family:monospace; font-weight:700;">+<?php echo number_format((float)$tr['score'], 2); ?></td>
        <td style="font-size:12px; color:#475569;"><?php echo htmlspecialchars($tr['desc']); ?></td>
        <td style="text-align:right; font-weight:700;"><?php echo number_format((int)$tr['total']); ?></td>
        <td style="text-align:right; color:#dc2626; font-weight:600;"><?php echo number_format((int)$tr['spam']); ?></td>
        <td style="text-align:right; color:#2563eb; font-weight:600;"><?php echo number_format((int)$tr['decisive']); ?></td>
        <td style="text-align:right; color:#059669;"><?php echo number_format((int)$tr['ham']); ?></td>
        <td style="text-align:right; color:<?php echo (int)$tr['fp'] > 0 ? '#d97706' : '#64748b'; ?>; font-weight:<?php echo (int)$tr['fp'] > 0 ? '700' : '400'; ?>;"><?php echo number_format((int)$tr['fp']); ?></td>
        <td style="text-align:right; font-weight:700;"><?php echo (int)$tr['total'] > 0 ? number_format((float)$tr['precision'], 1) . '%' : '—'; ?></td>
      </tr>
      <?php endforeach; ?>
    </tbody>
  </table>
</div>

<!-- Top Matched Community IPs (Clickable Drill-Down) -->
<div class="report-table-wrapper" style="margin-bottom: 20px;">
  <div class="report-table-toolbar">
    <div class="report-table-toolbar-title">
      <span>Top Matched Community Threat IPs</span>
      <span class="report-table-toolbar-count">(<?php echo count($topIps); ?> IPs &mdash; click any row to inspect messages)</span>
    </div>
  </div>
  <?php if (empty($topIps)): ?>
    <p class="center" style="padding:18px; color:#64748b;">No messages have matched <code>EFA_COMM_*</code> rules in the selected filter window yet.</p>
  <?php else: ?>
  <table class="reportTable">
    <thead>
      <tr>
        <th>Sender IP</th>
        <th>Highest Tier</th>
        <th style="text-align:right;">Total Hits</th>
        <th style="text-align:right;">Spam Hits</th>
        <th style="text-align:right;">Decisive</th>
        <th style="text-align:right;">Avg SA Score</th>
        <th style="text-align:right;">Max SA Score</th>
        <th style="text-align:right;">FP Released</th>
      </tr>
    </thead>
    <tbody>
      <?php foreach ($topIps as $ipr):
          $ipVal = (string)$ipr['clientip'];
          $drillUrl = mw_drilldown_url('clientip', '=', $ipVal);
          $drillJsUrl = str_replace('&amp;', '&', $drillUrl);
          $mt = (int)$ipr['max_tier'];
          $tCls = ($mt === 3) ? 'cti-pill-t3' : (($mt === 2) ? 'cti-pill-t2' : 'cti-pill-t1');
          $tLbl = ($mt === 3) ? 'Tier 3 (CRIT)' : (($mt === 2) ? 'Tier 2 (HIGH)' : 'Tier 1 (MED)');
      ?>
      <tr class="cti-row-click" onclick="window.location.href='<?php echo htmlspecialchars($drillJsUrl, ENT_QUOTES); ?>'">
        <td style="font-family:monospace; font-weight:700; color:#2563eb;">
          <a href="<?php echo $drillUrl; ?>" style="color:inherit; text-decoration:none;"><?php echo htmlspecialchars($ipVal); ?></a>
        </td>
        <td><span class="cti-pill <?php echo $tCls; ?>"><?php echo $tLbl; ?></span></td>
        <td style="text-align:right; font-weight:700;"><?php echo number_format((int)$ipr['total_hits']); ?></td>
        <td style="text-align:right; color:#dc2626; font-weight:600;"><?php echo number_format((int)$ipr['spam_hits']); ?></td>
        <td style="text-align:right; color:#2563eb; font-weight:600;"><?php echo number_format((int)$ipr['decisive_hits']); ?></td>
        <td style="text-align:right; font-family:monospace;"><?php echo number_format((float)$ipr['avg_score'], 2); ?></td>
        <td style="text-align:right; font-family:monospace; font-weight:700;"><?php echo number_format((float)$ipr['max_score'], 2); ?></td>
        <td style="text-align:right;"><?php echo number_format((int)$ipr['fp_hits']); ?></td>
      </tr>
      <?php endforeach; ?>
    </tbody>
  </table>
  <?php endif; ?>
</div>

<!-- Recent Messages Matched -->
<div class="report-table-wrapper">
  <div class="report-table-toolbar">
    <div class="report-table-toolbar-title">
      <span>Recent Messages Matched by Community Threat Intel</span>
      <span class="report-table-toolbar-count">(showing up to 50)</span>
    </div>
    <div style="display:flex; gap:6px; flex-wrap:wrap;">
      <?php
      $tabs = [
          'all' => 'All CTI Hits',
          'spam' => 'Spam Only',
          'decisive' => 'Decisive Catches',
          'ham' => 'Ham / FP',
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
    <p class="center" style="padding:18px; color:#64748b;">No messages matched this Community Threat Intelligence filter view.</p>
  <?php else: ?>
  <table class="reportTable">
    <thead>
      <tr>
        <th style="width:130px;">Date / Time</th>
        <th style="width:120px;">Sender IP</th>
        <th>From</th>
        <th>Subject</th>
        <th style="width:70px; text-align:right;">Score</th>
        <th style="width:90px; text-align:center;">Status</th>
        <th>Matched Tier</th>
      </tr>
    </thead>
    <tbody>
      <?php foreach ($recentMessages as $m):
          $detailUrl = 'detail.php?token=' . urlencode((string)$_SESSION['token']) . '&amp;id=' . urlencode((string)$m['id']);
          $isSpam = !empty($m['is_spam_flag']);
          $isFp = !empty($m['released']) || !empty($m['isfp']);
      ?>
      <tr>
        <td style="font-size:11.5px; white-space:nowrap;">
          <a href="<?php echo $detailUrl; ?>" style="font-weight:600; text-decoration:none; color:#2563eb;">
            <?php echo htmlspecialchars($m['date'] . ' ' . $m['time']); ?>
          </a>
        </td>
        <td style="font-family:monospace; font-size:11.5px;"><?php echo htmlspecialchars((string)$m['clientip']); ?></td>
        <td style="font-size:11.5px; max-width:200px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;" title="<?php echo htmlspecialchars((string)$m['from_address']); ?>">
          <?php echo htmlspecialchars((string)$m['from_address']); ?>
        </td>
        <td style="font-size:12px; max-width:260px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;" title="<?php echo htmlspecialchars((string)$m['subject']); ?>">
          <a href="<?php echo $detailUrl; ?>" style="color:inherit; text-decoration:none;">
            <?php echo htmlspecialchars((string)($m['subject'] !== '' ? $m['subject'] : '(no subject)')); ?>
          </a>
        </td>
        <td style="text-align:right; font-weight:700; color:<?php echo $isSpam ? '#dc2626' : '#059669'; ?>;">
          <?php echo number_format((float)$m['sascore'], 2); ?>
        </td>
        <td style="text-align:center;">
          <?php if ($isFp): ?>
            <span class="cti-pill cti-pill-fp">RELEASED</span>
          <?php elseif ($isSpam): ?>
            <span class="cti-pill cti-pill-spam">SPAM</span>
          <?php else: ?>
            <span class="cti-pill cti-pill-ham">HAM</span>
          <?php endif; ?>
        </td>
        <td>
          <?php foreach ($m['matched_rules'] as $rc):
              $pCls = ($rc === 'EFA_COMM_CRIT') ? 'cti-pill-t3' : (($rc === 'EFA_COMM_HIGH') ? 'cti-pill-t2' : 'cti-pill-t1');
              echo '<span class="cti-pill ' . $pCls . '" style="font-family:monospace; margin-right:3px;">' . htmlspecialchars($rc) . '</span>';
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
