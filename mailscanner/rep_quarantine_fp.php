<?php

/*
 * MailWatch for MailScanner
 * Copyright (C) 2003-2026 MailWatch Team
 *
 * Quarantine, Releases & False Positives Analytics Report
 */

require_once __DIR__ . '/filter.inc.php';
require_once __DIR__ . '/functions.php';

// Authentication checking
require __DIR__ . '/login.function.php';

$reportTitle = __('quarantinefp14', false) ?: 'Quarantine, Releases & False Positives';
$filter = html_start($reportTitle, 0, false, true);

$t0 = microtime(true);
$filterSql = $filter->CreateSQL();
$spamCond = MailWatchMetrics::sqlSpam();
$detailToken = urlencode($_SESSION['token'] ?? '');

// 1. Single-pass KPI summary
$aggSql = "
SELECT
  COUNT(*) AS total_msgs,
  SUM(CASE WHEN {$spamCond} THEN 1 ELSE 0 END) AS total_spam,
  SUM(CASE WHEN quarantined = 1 THEN 1 ELSE 0 END) AS total_quarantined,
  SUM(CASE WHEN released = 1 THEN 1 ELSE 0 END) AS total_released,
  SUM(CASE WHEN isfp = 1 THEN 1 ELSE 0 END) AS total_isfp,
  SUM(CASE WHEN isfn = 1 THEN 1 ELSE 0 END) AS total_isfn,
  SUM(CASE WHEN salearn = 1 THEN 1 ELSE 0 END) AS total_learn_ham,
  SUM(CASE WHEN salearn = 2 THEN 1 ELSE 0 END) AS total_learn_spam,
  SUM(CASE WHEN (released = 1 OR isfp = 1 OR salearn = 1) THEN 1 ELSE 0 END) AS total_fp_events,
  AVG(CASE WHEN (released = 1 OR isfp = 1 OR salearn = 1) THEN sascore ELSE NULL END) AS avg_fp_score
FROM maillog
WHERE 1=1
{$filterSql}
";
$aggRes = dbquery($aggSql);
$agg = $aggRes ? $aggRes->fetch_assoc() : [];

$totalMsgs = (int)($agg['total_msgs'] ?? 0);
$totalSpam = (int)($agg['total_spam'] ?? 0);
$totalQuarantined = (int)($agg['total_quarantined'] ?? 0);
$totalReleased = (int)($agg['total_released'] ?? 0);
$totalIsFp = (int)($agg['total_isfp'] ?? 0);
$totalIsFn = (int)($agg['total_isfn'] ?? 0);
$totalLearnHam = (int)($agg['total_learn_ham'] ?? 0);
$totalLearnSpam = (int)($agg['total_learn_spam'] ?? 0);
$totalFpEvents = (int)($agg['total_fp_events'] ?? 0);
$avgFpScore = isset($agg['avg_fp_score']) && $agg['avg_fp_score'] !== null ? round((float)$agg['avg_fp_score'], 2) : 0.0;

$fpRateQuarantine = $totalQuarantined > 0 ? round(($totalReleased / $totalQuarantined) * 100, 2) : 0.0;
$fpRateSpam = $totalSpam > 0 ? round(($totalFpEvents / $totalSpam) * 100, 2) : 0.0;

// 2. Daily Quarantine vs Released / FP Trend (last 30 active dates in filter)
$trendSql = "
SELECT
  date,
  SUM(CASE WHEN quarantined = 1 THEN 1 ELSE 0 END) AS quarantined,
  SUM(CASE WHEN released = 1 THEN 1 ELSE 0 END) AS released,
  SUM(CASE WHEN (isfp = 1 OR salearn = 1) THEN 1 ELSE 0 END) AS fp_ham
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
    $trendRows = array_reverse($trendRows);
}

// 3. Parse SA rules inside Released / FP / Ham-learned messages
$fpRulesSql = "
SELECT spamreport, sascore
FROM maillog
WHERE (released = 1 OR isfp = 1 OR salearn = 1)
  AND spamreport IS NOT NULL
  AND spamreport != ''
{$filterSql}
ORDER BY timestamp DESC
LIMIT 20000
";
$fpRulesRes = dbquery($fpRulesSql);
$fpRuleMap = [];
$fpScoredMsgs = 0;

if ($fpRulesRes) {
    while ($row = $fpRulesRes->fetch_assoc()) {
        $sr = (string)$row['spamreport'];
        if (!preg_match('/\((.+)\)/s', $sr, $m)) {
            continue;
        }
        $fpScoredMsgs++;
        $parts = explode(', ', str_replace(["\r", "\n", "\t"], ' ', $m[1]));
        $seenInMsg = [];
        foreach ($parts as $part) {
            $part = trim($part);
            if ($part === '') {
                continue;
            }
            if (preg_match('/^(score|required|autolearn|autolearn_force|shortcircuit)\b/i', $part)) {
                continue;
            }
            if (preg_match('/^([A-Za-z0-9_.-]+)\s+(-?[0-9]+(?:\.[0-9]+)?)$/', $part, $rm)) {
                $rName = $rm[1];
                $rScore = (float)$rm[2];
                // Focus on rules that actually pushed score upward (positive score)
                if ($rScore <= 0) {
                    continue;
                }
                if (isset($seenInMsg[$rName])) {
                    continue;
                }
                $seenInMsg[$rName] = true;
                if (!isset($fpRuleMap[$rName])) {
                    $fpRuleMap[$rName] = [
                        'rule' => $rName,
                        'fp_hits' => 0,
                        'score_sum' => 0.0,
                        'spam_hits' => 0,
                        'desc' => '',
                    ];
                }
                $fpRuleMap[$rName]['fp_hits']++;
                $fpRuleMap[$rName]['score_sum'] += $rScore;
            }
        }
    }
}

uasort($fpRuleMap, static function ($a, $b) {
    if ($a['fp_hits'] === $b['fp_hits']) {
        return $b['score_sum'] <=> $a['score_sum'];
    }
    return $b['fp_hits'] <=> $a['fp_hits'];
});

// Keep top 25 FP-contributing rules and compute their total spam hits + descriptions
$topFpRules = array_slice($fpRuleMap, 0, 25, true);
if (!empty($topFpRules)) {
    // Load SA rule descriptions in a single query
    $ruleNamesEsc = [];
    foreach (array_keys($topFpRules) as $rn) {
        $ruleNamesEsc[] = "'" . safe_value($rn) . "'";
    }
    $descRes = dbquery('SELECT rule, rule_desc FROM sa_rules WHERE rule IN (' . implode(',', $ruleNamesEsc) . ')');
    if ($descRes) {
        while ($dr = $descRes->fetch_assoc()) {
            if (isset($topFpRules[$dr['rule']])) {
                $topFpRules[$dr['rule']]['desc'] = (string)$dr['rule_desc'];
            }
        }
    }

    // Single-pass count of total spam hits for these top FP rules
    $sumCols = [];
    $idx = 0;
    $idxToRule = [];
    foreach (array_keys($topFpRules) as $rn) {
        $alias = 'r_' . $idx;
        $idxToRule[$alias] = $rn;
        $esc = safe_value($rn);
        $sumCols[] = "SUM(CASE WHEN spamreport LIKE '%{$esc} %' THEN 1 ELSE 0 END) AS {$alias}";
        $idx++;
    }
    $spamHitsSql = "SELECT " . implode(', ', $sumCols) . " FROM maillog WHERE ({$spamCond}) AND spamreport IS NOT NULL {$filterSql}";
    $shRes = dbquery($spamHitsSql);
    if ($shRes && ($shRow = $shRes->fetch_assoc())) {
        foreach ($idxToRule as $alias => $rn) {
            $topFpRules[$rn]['spam_hits'] = (int)($shRow[$alias] ?? 0);
        }
    }
}

$topFpRuleName = '—';
$topFpRuleHits = 0;
if (!empty($topFpRules)) {
    $first = reset($topFpRules);
    $topFpRuleName = $first['rule'];
    $topFpRuleHits = $first['fp_hits'];
}

// 4. Top Sender Domains Released / Marked FP (Allowlist Candidates)
$domSql = "
SELECT
  COALESCE(NULLIF(from_domain, ''), '(empty)') AS domain,
  COUNT(*) AS fp_cnt,
  SUM(CASE WHEN released = 1 THEN 1 ELSE 0 END) AS rel_cnt,
  SUM(CASE WHEN salearn = 1 THEN 1 ELSE 0 END) AS ham_cnt,
  AVG(sascore) AS avg_score,
  MAX(timestamp) AS last_seen
FROM maillog
WHERE (released = 1 OR isfp = 1 OR salearn = 1)
{$filterSql}
GROUP BY domain
ORDER BY fp_cnt DESC
LIMIT 15
";
$domRes = dbquery($domSql);
$fpDomains = [];
if ($domRes) {
    while ($r = $domRes->fetch_assoc()) {
        $fpDomains[] = $r;
    }
}

// 5. Recent 30 Released / FP / Re-learned messages
$recentSql = "
SELECT
  id,
  DATE_FORMAT(timestamp, '" . DATE_FORMAT . ' ' . TIME_FORMAT . "') AS ts,
  from_address,
  to_address,
  subject,
  sascore,
  released,
  isfp,
  isfn,
  salearn
FROM maillog
WHERE (released = 1 OR isfp = 1 OR isfn = 1 OR salearn IN (1, 2))
{$filterSql}
ORDER BY timestamp DESC
LIMIT 30
";
$recentRes = dbquery($recentSql);
$recentRows = [];
if ($recentRes) {
    while ($r = $recentRes->fetch_assoc()) {
        $recentRows[] = $r;
    }
}

$elapsed = round(microtime(true) - $t0, 2);
$top12Rules = array_slice(array_values($topFpRules), 0, 12);
$exportRulesFile = 'quarantine_fp_rules_' . date('Ymd') . '.csv';
$exportDomFile = 'quarantine_fp_domains_' . date('Ymd') . '.csv';
?>

<style>
.qfp-kpi-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(185px, 1fr));
    gap: 12px;
    margin-bottom: 18px;
}
.qfp-kpi-card {
    background: var(--bg-card, #ffffff);
    border: 1px solid var(--border-color, #e2e8f0);
    border-radius: 10px;
    padding: 14px 16px;
    box-shadow: 0 1px 2px rgba(0, 0, 0, 0.04);
    display: flex;
    flex-direction: column;
    gap: 4px;
}
.qfp-kpi-label {
    font-size: 11px;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    color: var(--text-muted, #64748b);
    font-weight: 600;
}
.qfp-kpi-val {
    font-size: 21px;
    font-weight: 700;
    color: var(--text-primary, #0f172a);
    line-height: 1.2;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
}
.qfp-kpi-sub {
    font-size: 11.5px;
    color: var(--text-muted, #64748b);
}
.qfp-charts-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(430px, 1fr));
    gap: 16px;
    margin-bottom: 18px;
}
.qfp-chart-card {
    background: var(--bg-card, #ffffff);
    border: 1px solid var(--border-color, #e2e8f0);
    border-radius: 10px;
    padding: 14px 16px;
    box-shadow: 0 1px 2px rgba(0, 0, 0, 0.04);
}
.qfp-chart-title {
    font-size: 13.5px;
    font-weight: 700;
    color: var(--text-primary, #0f172a);
    margin: 0 0 10px 0;
}
.qfp-rule-pill {
    display: inline-block;
    background: #fef2f2;
    color: #991b1b;
    border: 1px solid #fecaca;
    padding: 2px 7px;
    border-radius: 4px;
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    font-size: 11.5px;
    font-weight: 600;
    text-decoration: none;
}
.qfp-rule-pill:hover {
    background: #fee2e2;
    text-decoration: underline;
}
.qfp-badge {
    display: inline-block;
    padding: 2px 7px;
    border-radius: 999px;
    font-size: 10.5px;
    font-weight: 700;
    margin-right: 3px;
}
.qfp-badge-rel { background: #dbeafe; color: #1d4ed8; }
.qfp-badge-fp  { background: #fef3c7; color: #b45309; }
.qfp-badge-ham { background: #dcfce7; color: #15803d; }
.qfp-badge-fn  { background: #fee2e2; color: #b91c1c; }
.qfp-badge-spm { background: #f3e8ff; color: #7e22ce; }
</style>

<!-- Header Bar -->
<div class="report-controls-bar" style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:10px; margin:10px 0 14px 0; background:#fff; padding:12px 16px; border-radius:8px; border:1px solid #e2e8f0; box-shadow:0 1px 2px rgba(0,0,0,0.04);">
  <div style="font-weight:700; color:#1e293b; font-size:14px; display:flex; align-items:center; gap:8px;">
    <span>📦 <?php echo htmlspecialchars($reportTitle); ?></span>
    <span style="font-size:11.5px; color:#64748b; font-weight:normal;">
      (<?php echo number_format($totalMsgs); ?> messages &bull; <?php echo $elapsed; ?>s)
    </span>
  </div>
  <div style="display:flex; gap:8px; align-items:center; flex-wrap:wrap;">
    <span style="font-size:11.5px; color:#64748b;">Identify over-aggressive SA rules &amp; allowlist candidates from released messages</span>
    <a href="quarantine.php" style="text-decoration:none; background:#1e293b; color:#fff; padding:5px 11px; border-radius:6px; font-size:11.5px; font-weight:600;">📦 Open Quarantine</a>
  </div>
</div>

<!-- KPI Grid -->
<div class="qfp-kpi-grid">
  <div class="qfp-kpi-card">
    <span class="qfp-kpi-label">Quarantined Messages</span>
    <span class="qfp-kpi-val" style="color:#d97706;"><?php echo number_format($totalQuarantined); ?></span>
    <span class="qfp-kpi-sub"><?php echo $totalMsgs > 0 ? round(($totalQuarantined / $totalMsgs) * 100, 1) : 0; ?>% of filtered mail</span>
  </div>

  <div class="qfp-kpi-card">
    <span class="qfp-kpi-label">Released from Quarantine</span>
    <span class="qfp-kpi-val" style="color:#2563eb;"><?php echo number_format($totalReleased); ?></span>
    <span class="qfp-kpi-sub">Release rate: <strong><?php echo $fpRateQuarantine; ?>%</strong> of quarantined</span>
  </div>

  <div class="qfp-kpi-card">
    <span class="qfp-kpi-label">False Positive Events</span>
    <span class="qfp-kpi-val" style="color:<?php echo $fpRateSpam > 3.0 ? '#dc2626' : '#059669'; ?>;"><?php echo number_format($totalFpEvents); ?></span>
    <span class="qfp-kpi-sub"><?php echo $fpRateSpam; ?>% of spam &bull; Avg SA score: <?php echo number_format($avgFpScore, 2); ?></span>
  </div>

  <div class="qfp-kpi-card">
    <span class="qfp-kpi-label">Marked FP / FN</span>
    <span class="qfp-kpi-val" style="color:#475569;"><?php echo number_format($totalIsFp); ?> / <?php echo number_format($totalIsFn); ?></span>
    <span class="qfp-kpi-sub">False Positives / False Negatives</span>
  </div>

  <div class="qfp-kpi-card">
    <span class="qfp-kpi-label">Manual SA-Learn</span>
    <span class="qfp-kpi-val" style="color:#7c3aed;"><?php echo number_format($totalLearnHam + $totalLearnSpam); ?></span>
    <span class="qfp-kpi-sub"><?php echo number_format($totalLearnHam); ?> ham &bull; <?php echo number_format($totalLearnSpam); ?> spam</span>
  </div>

  <div class="qfp-kpi-card">
    <span class="qfp-kpi-label">Top FP-Triggering Rule</span>
    <span class="qfp-kpi-val" style="font-size:14px; font-family:monospace; color:#b91c1c;" title="<?php echo htmlspecialchars($topFpRuleName); ?>"><?php echo htmlspecialchars($topFpRuleName); ?></span>
    <span class="qfp-kpi-sub"><?php echo $topFpRuleHits > 0 ? number_format($topFpRuleHits) . ' FP hits' : 'No positive rules in FPs'; ?></span>
  </div>
</div>

<!-- Charts Row -->
<?php if ($totalMsgs > 0): ?>
<div class="qfp-charts-grid">
  <div class="qfp-chart-card">
    <h4 class="qfp-chart-title">📈 Daily Quarantined vs Released / FP Trend</h4>
    <div id="qfpTrendChart" style="width:100%; height:310px;"></div>
  </div>
  <div class="qfp-chart-card">
    <h4 class="qfp-chart-title">🎯 Top SA Rules Present in Released / FP Messages</h4>
    <?php if (empty($top12Rules)): ?>
      <div style="height:310px; display:flex; align-items:center; justify-content:center; color:#94a3b8; font-size:13px;">
        No positive-scoring SA rules found in released or FP messages for the active filter.
      </div>
    <?php else: ?>
      <div id="qfpRulesChart" style="width:100%; height:310px;"></div>
    <?php endif; ?>
  </div>
</div>

<script src="js/echarts.min.js"></script>
<script>
(function() {
    if (typeof echarts === 'undefined') return;

    var el1 = document.getElementById('qfpTrendChart');
    if (el1) {
        var c1 = echarts.init(el1);
        c1.setOption({
            tooltip: { trigger: 'axis' },
            legend: { bottom: 0, textStyle: { fontSize: 11 } },
            grid: { top: 18, left: 48, right: 48, bottom: 42 },
            xAxis: { type: 'category', data: <?php echo json_encode(array_column($trendRows, 'date')); ?>, axisLabel: { fontSize: 10 } },
            yAxis: [
                { type: 'value', name: 'Quarantined', nameTextStyle: { fontSize: 10 }, axisLabel: { fontSize: 10 } },
                { type: 'value', name: 'Released / FP', nameTextStyle: { fontSize: 10 }, axisLabel: { fontSize: 10 }, splitLine: { show: false } }
            ],
            series: [
                { name: 'Quarantined', type: 'bar', yAxisIndex: 0, itemStyle: { color: '#f59e0b', borderRadius: [3, 3, 0, 0] }, data: <?php echo json_encode(array_map('intval', array_column($trendRows, 'quarantined'))); ?> },
                { name: 'Released', type: 'line', yAxisIndex: 1, smooth: true, symbolSize: 6, itemStyle: { color: '#2563eb' }, lineStyle: { width: 2.5 }, data: <?php echo json_encode(array_map('intval', array_column($trendRows, 'released'))); ?> },
                { name: 'Marked FP / Ham Learned', type: 'line', yAxisIndex: 1, smooth: true, symbolSize: 5, itemStyle: { color: '#10b981' }, lineStyle: { width: 2, type: 'dashed' }, data: <?php echo json_encode(array_map('intval', array_column($trendRows, 'fp_ham'))); ?> }
            ]
        });
        window.addEventListener('resize', function() { c1.resize(); });
    }

    <?php if (!empty($top12Rules)): ?>
    var el2 = document.getElementById('qfpRulesChart');
    if (el2) {
        var c2 = echarts.init(el2);
        var rulesAsc = <?php echo json_encode(array_reverse($top12Rules)); ?>;
        c2.setOption({
            tooltip: { trigger: 'axis', axisPointer: { type: 'shadow' } },
            grid: { top: 10, left: 175, right: 24, bottom: 24 },
            xAxis: { type: 'value', axisLabel: { fontSize: 10 } },
            yAxis: {
                type: 'category',
                data: rulesAsc.map(function(r) { return r.rule; }),
                axisLabel: { fontSize: 10, fontFamily: 'monospace' }
            },
            series: [{
                name: 'FP Hits',
                type: 'bar',
                itemStyle: { color: '#ef4444', borderRadius: [0, 4, 4, 0] },
                data: rulesAsc.map(function(r) { return r.fp_hits; })
            }]
        });
        window.addEventListener('resize', function() { c2.resize(); });
    }
    <?php endif; ?>
})();
</script>
<?php endif; ?>

<!-- Table 1: Top Positive SA Rules in Released / FP Messages -->
<div class="report-table-wrapper" style="margin-bottom:18px;">
  <div class="report-table-toolbar">
    <div class="report-table-toolbar-title">
      <span>🎯</span> Positive SA Rules in Released / FP Messages
      <span class="report-table-toolbar-count">(<?php echo count($topFpRules); ?> rules from <?php echo number_format($fpScoredMsgs); ?> messages)</span>
    </div>
    <div>
      <button type="button" class="btn-report-export" onclick="exportTableToCSV(this.closest('.report-table-wrapper').querySelector('table'), '<?php echo htmlspecialchars($exportRulesFile); ?>')">
        <span>⬇</span> <?php echo __('export_csv', false) ?: 'Export CSV'; ?>
      </button>
    </div>
  </div>
  <?php if (empty($topFpRules)): ?>
    <div style="padding:24px; text-align:center; color:#64748b; font-size:13px;">
      No false positive / released messages with positive SA rules found in the current filter window.
    </div>
  <?php else: ?>
  <table class="reportTable">
    <thead>
      <tr>
        <th>SA Rule (click to inspect)</th>
        <th>Description</th>
        <th style="text-align:right;">Avg Score</th>
        <th style="text-align:right;">FP Hits</th>
        <th style="text-align:right;">Total Spam Hits</th>
        <th style="text-align:right;">FP Rate</th>
      </tr>
    </thead>
    <tbody>
      <?php foreach ($topFpRules as $r):
          $avgS = $r['fp_hits'] > 0 ? round($r['score_sum'] / $r['fp_hits'], 2) : 0.0;
          $fpPct = $r['spam_hits'] > 0 ? round(($r['fp_hits'] / $r['spam_hits']) * 100, 2) : 0.0;
          $drillUrl = mw_drilldown_url('spamreport', 'LIKE', $r['rule'] . ' ');
          $fpColor = $fpPct >= 5.0 ? '#dc2626' : ($fpPct >= 2.0 ? '#d97706' : '#059669');
      ?>
      <tr>
        <td><a href="<?php echo $drillUrl; ?>" class="qfp-rule-pill" title="Inspect messages matching <?php echo htmlspecialchars($r['rule']); ?>"><?php echo htmlspecialchars($r['rule']); ?></a></td>
        <td style="font-size:12px; color:#475569; max-width:340px;"><?php echo htmlspecialchars($r['desc'] !== '' ? $r['desc'] : '—'); ?></td>
        <td style="text-align:right; font-family:monospace; color:#b91c1c; font-weight:600;">+<?php echo number_format($avgS, 2); ?></td>
        <td style="text-align:right; font-weight:700; color:#dc2626;"><?php echo number_format($r['fp_hits']); ?></td>
        <td style="text-align:right; color:#334155;"><?php echo number_format($r['spam_hits']); ?></td>
        <td style="text-align:right; font-weight:700; color:<?php echo $fpColor; ?>;"><?php echo $r['spam_hits'] > 0 ? $fpPct . '%' : '—'; ?></td>
      </tr>
      <?php endforeach; ?>
    </tbody>
  </table>
  <?php endif; ?>
</div>

<!-- Table 2: Top Sender Domains Released from Quarantine (Allowlist Candidates) -->
<div class="report-table-wrapper" style="margin-bottom:18px;">
  <div class="report-table-toolbar">
    <div class="report-table-toolbar-title">
      <span>✅</span> Top Released / FP Sender Domains (Allowlist Candidates)
      <span class="report-table-toolbar-count">(<?php echo count($fpDomains); ?> domains)</span>
    </div>
    <div>
      <button type="button" class="btn-report-export" onclick="exportTableToCSV(this.closest('.report-table-wrapper').querySelector('table'), '<?php echo htmlspecialchars($exportDomFile); ?>')">
        <span>⬇</span> <?php echo __('export_csv', false) ?: 'Export CSV'; ?>
      </button>
    </div>
  </div>
  <?php if (empty($fpDomains)): ?>
    <div style="padding:22px; text-align:center; color:#64748b; font-size:13px;">
      No released or FP sender domains in the active filter.
    </div>
  <?php else: ?>
  <table class="reportTable">
    <thead>
      <tr>
        <th>Sender Domain (click to inspect)</th>
        <th style="text-align:right;">Total FP Events</th>
        <th style="text-align:right;">Released</th>
        <th style="text-align:right;">Ham Learned</th>
        <th style="text-align:right;">Avg SA Score</th>
        <th style="text-align:right;">Last Seen</th>
      </tr>
    </thead>
    <tbody>
      <?php foreach ($fpDomains as $d):
          $domName = (string)$d['domain'];
          $domUrl = ($domName !== '(empty)') ? mw_drilldown_url('from_domain', '=', $domName) : '';
      ?>
      <tr>
        <td style="font-weight:600;">
          <?php if ($domUrl !== ''): ?>
            <a href="<?php echo $domUrl; ?>" style="color:#0284c7; text-decoration:none;"><?php echo htmlspecialchars($domName); ?></a>
          <?php else: ?>
            <span style="color:#94a3b8;">(empty)</span>
          <?php endif; ?>
        </td>
        <td style="text-align:right; font-weight:700;"><?php echo number_format((int)$d['fp_cnt']); ?></td>
        <td style="text-align:right; color:#2563eb;"><?php echo number_format((int)$d['rel_cnt']); ?></td>
        <td style="text-align:right; color:#059669;"><?php echo number_format((int)$d['ham_cnt']); ?></td>
        <td style="text-align:right; font-family:monospace;"><?php echo number_format((float)$d['avg_score'], 2); ?></td>
        <td style="text-align:right; font-size:11.5px; color:#64748b; white-space:nowrap;"><?php echo htmlspecialchars((string)$d['last_seen']); ?></td>
      </tr>
      <?php endforeach; ?>
    </tbody>
  </table>
  <?php endif; ?>
</div>

<!-- Table 3: Recent Released / FP / Re-learned Messages -->
<div class="report-table-wrapper">
  <div class="report-table-toolbar">
    <div class="report-table-toolbar-title">
      <span>🧾</span> Recent Released, FP/FN &amp; Manual SA-Learn Actions
      <span class="report-table-toolbar-count">(latest <?php echo count($recentRows); ?>)</span>
    </div>
  </div>
  <?php if (empty($recentRows)): ?>
    <div style="padding:22px; text-align:center; color:#64748b; font-size:13px;">
      No quarantine releases or manual learning events recorded for the active filter.
    </div>
  <?php else: ?>
  <table class="reportTable">
    <thead>
      <tr>
        <th>Timestamp</th>
        <th>Actions</th>
        <th>From</th>
        <th>To</th>
        <th>Subject</th>
        <th style="text-align:right;">SA Score</th>
      </tr>
    </thead>
    <tbody>
      <?php foreach ($recentRows as $m):
          $idUrl = 'detail.php?token=' . $detailToken . '&amp;id=' . urlencode((string)$m['id']);
      ?>
      <tr>
        <td style="white-space:nowrap; font-size:11.5px;">
          <a href="<?php echo $idUrl; ?>" style="color:#0284c7; text-decoration:none; font-weight:600;"><?php echo htmlspecialchars((string)$m['ts']); ?></a>
        </td>
        <td style="white-space:nowrap;">
          <?php if ((int)$m['released'] === 1): ?><span class="qfp-badge qfp-badge-rel">Released</span><?php endif; ?>
          <?php if ((int)$m['isfp'] === 1): ?><span class="qfp-badge qfp-badge-fp">FP</span><?php endif; ?>
          <?php if ((int)$m['isfn'] === 1): ?><span class="qfp-badge qfp-badge-fn">FN</span><?php endif; ?>
          <?php if ((int)$m['salearn'] === 1): ?><span class="qfp-badge qfp-badge-ham">Learn Ham</span><?php endif; ?>
          <?php if ((int)$m['salearn'] === 2): ?><span class="qfp-badge qfp-badge-spm">Learn Spam</span><?php endif; ?>
        </td>
        <td style="font-size:12px; max-width:210px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;" title="<?php echo htmlspecialchars((string)$m['from_address']); ?>"><?php echo htmlspecialchars((string)$m['from_address']); ?></td>
        <td style="font-size:12px; max-width:210px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;" title="<?php echo htmlspecialchars((string)$m['to_address']); ?>"><?php echo htmlspecialchars((string)$m['to_address']); ?></td>
        <td style="font-size:12px; max-width:260px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;" title="<?php echo htmlspecialchars((string)$m['subject']); ?>">
          <a href="<?php echo $idUrl; ?>" style="color:#1e293b; text-decoration:none;"><?php echo htmlspecialchars((string)$m['subject'] !== '' ? (string)$m['subject'] : '(no subject)'); ?></a>
        </td>
        <td style="text-align:right; font-family:monospace; font-weight:600;"><?php echo number_format((float)$m['sascore'], 2); ?></td>
      </tr>
      <?php endforeach; ?>
    </tbody>
  </table>
  <?php endif; ?>
</div>

<?php
html_end();
dbclose();
