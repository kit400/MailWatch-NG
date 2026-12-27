<?php

/*
 * MailWatch for MailScanner
 * Copyright (C) 2003-2011  Steve Freegard (steve@freegard.name)
 * Copyright (C) 2011  Garrod Alwood (garrod.alwood@lorodoes.com)
 * Copyright (C) 2014-2026  MailWatch Team (https://github.com/mailwatch/1.2.0/graphs/contributors)
 *
 * SpamAssassin Score Distribution (Modernized ECharts Histogram + Grey Zone KPIs)
 */

require_once __DIR__ . '/filter.inc.php';
require_once __DIR__ . '/functions.php';

// Authentication checking
require __DIR__ . '/login.function.php';

$reportTitle = __('sascoredist38', false) ?: 'SpamAssassin Score Distribution';
$filter = html_start($reportTitle, 0, false, true);

$t0 = microtime(true);
$filterSql = $filter->CreateSQL();

$reqScore = (float)(get_conf_var('RequiredSpamAssassinScore') ?: 4.0);
$highScore = (float)(get_conf_var('HighSpamAssassinScore') ?: 7.0);
if ($reqScore <= 0) {
    $reqScore = 4.0;
}
if ($highScore <= $reqScore) {
    $highScore = max(7.0, $reqScore + 3.0);
}
$greyLow = $reqScore - 1.0;
$greyHigh = $reqScore + 1.0;

// 1. Summary KPIs
$kpiSql = sprintf(
    "SELECT
      COUNT(*) AS total_msgs,
      SUM(CASE WHEN sascore < %.2F THEN 1 ELSE 0 END) AS clean_cnt,
      SUM(CASE WHEN sascore >= %.2F AND sascore < %.2F THEN 1 ELSE 0 END) AS grey_cnt,
      SUM(CASE WHEN sascore >= %.2F AND sascore < %.2F THEN 1 ELSE 0 END) AS spam_cnt,
      SUM(CASE WHEN sascore >= %.2F THEN 1 ELSE 0 END) AS high_spam_cnt,
      AVG(sascore) AS avg_score,
      MIN(sascore) AS min_score,
      MAX(sascore) AS max_score
    FROM maillog
    WHERE spamwhitelisted = 0
      AND sascore IS NOT NULL
    %s",
    $reqScore,
    $greyLow,
    $greyHigh,
    $reqScore,
    $highScore,
    $highScore,
    $filterSql
);
$kpiRes = dbquery($kpiSql);
$kpi = $kpiRes ? $kpiRes->fetch_assoc() : [];

$totalMsgs = (int)($kpi['total_msgs'] ?? 0);
$cleanCnt = (int)($kpi['clean_cnt'] ?? 0);
$greyCnt = (int)($kpi['grey_cnt'] ?? 0);
$spamCnt = (int)($kpi['spam_cnt'] ?? 0);
$highSpamCnt = (int)($kpi['high_spam_cnt'] ?? 0);
$avgScore = isset($kpi['avg_score']) && $kpi['avg_score'] !== null ? round((float)$kpi['avg_score'], 2) : 0.0;
$minScore = isset($kpi['min_score']) && $kpi['min_score'] !== null ? round((float)$kpi['min_score'], 1) : 0.0;
$maxScore = isset($kpi['max_score']) && $kpi['max_score'] !== null ? round((float)$kpi['max_score'], 1) : 0.0;

// 2. Rounded score histogram
$distSql = "
SELECT
  ROUND(sascore) AS score,
  COUNT(*) AS cnt
FROM maillog
WHERE spamwhitelisted = 0
  AND sascore IS NOT NULL
{$filterSql}
GROUP BY score
ORDER BY score ASC
";
$distRes = dbquery($distSql);
$rawBuckets = [];
if ($distRes) {
    while ($r = $distRes->fetch_assoc()) {
        $rawBuckets[(int)$r['score']] = (int)$r['cnt'];
    }
}

// Build chart series clamped to [-10, 25] so extreme outliers do not squash the threshold region
$chartMin = -10;
$chartMax = 25;
$chartLabels = [];
$chartData = [];
$underflow = 0;
$overflow = 0;

foreach ($rawBuckets as $sc => $cnt) {
    if ($sc < $chartMin) {
        $underflow += $cnt;
    } elseif ($sc > $chartMax) {
        $overflow += $cnt;
    }
}

$barColorFor = static function (int $sc) use ($reqScore, $highScore, $greyLow): string {
    if ($sc >= $highScore) {
        return '#991b1b';
    }
    if ($sc >= $reqScore) {
        return '#ef4444';
    }
    if ($sc >= $greyLow) {
        return '#f59e0b';
    }
    return '#10b981';
};

if ($underflow > 0) {
    $chartLabels[] = '<' . $chartMin;
    $chartData[] = ['value' => $underflow, 'itemStyle' => ['color' => '#059669']];
}
for ($s = $chartMin; $s <= $chartMax; $s++) {
    $chartLabels[] = (string)$s;
    $chartData[] = [
        'value' => $rawBuckets[$s] ?? 0,
        'itemStyle' => ['color' => $barColorFor($s)],
    ];
}
if ($overflow > 0) {
    $chartLabels[] = '>' . $chartMax;
    $chartData[] = ['value' => $overflow, 'itemStyle' => ['color' => '#7f1d1d']];
}

$reqLabel = (string)(int)round($reqScore);
$highLabel = (string)(int)round($highScore);
$elapsed = round(microtime(true) - $t0, 2);
$exportFile = 'sa_score_distribution_' . date('Ymd') . '.csv';
?>

<style>
.sd-kpi-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(185px, 1fr));
    gap: 12px;
    margin-bottom: 18px;
}
.sd-kpi-card {
    background: var(--bg-card, #ffffff);
    border: 1px solid var(--border-color, #e2e8f0);
    border-radius: 10px;
    padding: 14px 16px;
    box-shadow: 0 1px 2px rgba(0, 0, 0, 0.04);
    display: flex;
    flex-direction: column;
    gap: 4px;
}
.sd-kpi-label {
    font-size: 11px;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    color: var(--text-muted, #64748b);
    font-weight: 600;
}
.sd-kpi-val {
    font-size: 21px;
    font-weight: 700;
    color: var(--text-primary, #0f172a);
    line-height: 1.2;
}
.sd-kpi-sub {
    font-size: 11.5px;
    color: var(--text-muted, #64748b);
}
.sd-chart-card {
    background: var(--bg-card, #ffffff);
    border: 1px solid var(--border-color, #e2e8f0);
    border-radius: 10px;
    padding: 16px 18px;
    box-shadow: 0 1px 2px rgba(0, 0, 0, 0.04);
    margin-bottom: 18px;
}
.sd-legend-row {
    display: flex;
    flex-wrap: wrap;
    gap: 14px;
    font-size: 11.5px;
    color: #475569;
    margin-top: 8px;
}
.sd-legend-dot {
    display: inline-block;
    width: 10px;
    height: 10px;
    border-radius: 2px;
    margin-right: 5px;
    vertical-align: middle;
}
.sd-zone-pill {
    display: inline-block;
    padding: 2px 8px;
    border-radius: 999px;
    font-size: 10.5px;
    font-weight: 700;
}
.sd-zone-clean { background: #dcfce7; color: #166534; }
.sd-zone-grey  { background: #fef3c7; color: #b45309; }
.sd-zone-spam  { background: #fee2e2; color: #b91c1c; }
.sd-zone-high  { background: #450a0a; color: #fecaca; }
</style>

<!-- Header Bar -->
<div class="report-controls-bar" style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:10px; margin:10px 0 14px 0; background:#fff; padding:12px 16px; border-radius:8px; border:1px solid #e2e8f0; box-shadow:0 1px 2px rgba(0,0,0,0.04);">
  <div style="font-weight:700; color:#1e293b; font-size:14px; display:flex; align-items:center; gap:8px;">
    <span>📊 <?php echo htmlspecialchars($reportTitle); ?></span>
    <span style="font-size:11.5px; color:#64748b; font-weight:normal;">
      (<?php echo number_format($totalMsgs); ?> scored messages &bull; <?php echo $elapsed; ?>s)
    </span>
  </div>
  <div style="font-size:11.5px; color:#64748b;">
    Required Spam Threshold: <strong style="color:#dc2626;"><?php echo number_format($reqScore, 1); ?></strong>
    &bull; High Spam Threshold: <strong style="color:#991b1b;"><?php echo number_format($highScore, 1); ?></strong>
    &bull; Range: <?php echo $minScore; ?> to <?php echo $maxScore; ?>
  </div>
</div>

<!-- KPI Cards -->
<div class="sd-kpi-grid">
  <div class="sd-kpi-card">
    <span class="sd-kpi-label">Total Scored (Non-Allowlisted)</span>
    <span class="sd-kpi-val"><?php echo number_format($totalMsgs); ?></span>
    <span class="sd-kpi-sub">Avg SA Score: <strong><?php echo number_format($avgScore, 2); ?></strong></span>
  </div>

  <div class="sd-kpi-card">
    <span class="sd-kpi-label">Clean (&lt; <?php echo number_format($reqScore, 1); ?>)</span>
    <span class="sd-kpi-val" style="color:#059669;"><?php echo number_format($cleanCnt); ?></span>
    <span class="sd-kpi-sub"><?php echo $totalMsgs > 0 ? round(($cleanCnt / $totalMsgs) * 100, 1) : 0; ?>% of scored mail</span>
  </div>

  <div class="sd-kpi-card">
    <span class="sd-kpi-label">Borderline Grey Zone</span>
    <span class="sd-kpi-val" style="color:#d97706;"><?php echo number_format($greyCnt); ?></span>
    <span class="sd-kpi-sub">Score <?php echo number_format($greyLow, 1); ?>–<?php echo number_format($greyHigh, 1); ?> (<?php echo $totalMsgs > 0 ? round(($greyCnt / $totalMsgs) * 100, 1) : 0; ?>%)</span>
  </div>

  <div class="sd-kpi-card">
    <span class="sd-kpi-label">Regular Spam (<?php echo number_format($reqScore, 1); ?>–<?php echo number_format($highScore, 1); ?>)</span>
    <span class="sd-kpi-val" style="color:#ef4444;"><?php echo number_format($spamCnt); ?></span>
    <span class="sd-kpi-sub"><?php echo $totalMsgs > 0 ? round(($spamCnt / $totalMsgs) * 100, 1) : 0; ?>% &bull; <a href="<?php echo mw_drilldown_url('sascore', '>=', (string)$reqScore); ?>" style="color:#0284c7; text-decoration:none;">Inspect &rarr;</a></span>
  </div>

  <div class="sd-kpi-card">
    <span class="sd-kpi-label">High Spam (&ge; <?php echo number_format($highScore, 1); ?>)</span>
    <span class="sd-kpi-val" style="color:#991b1b;"><?php echo number_format($highSpamCnt); ?></span>
    <span class="sd-kpi-sub"><?php echo $totalMsgs > 0 ? round(($highSpamCnt / $totalMsgs) * 100, 1) : 0; ?>% &bull; <a href="<?php echo mw_drilldown_url('sascore', '>=', (string)$highScore); ?>" style="color:#0284c7; text-decoration:none;">Inspect &rarr;</a></span>
  </div>
</div>

<!-- ECharts Histogram -->
<?php if ($totalMsgs > 0): ?>
<div class="sd-chart-card">
  <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:8px; margin-bottom:8px;">
    <h4 style="margin:0; font-size:13.5px; font-weight:700; color:#0f172a;">📈 Rounded SpamAssassin Score Histogram (<?php echo $chartMin; ?> to +<?php echo $chartMax; ?>)</h4>
    <div class="sd-legend-row" style="margin-top:0;">
      <span><span class="sd-legend-dot" style="background:#10b981;"></span>Clean</span>
      <span><span class="sd-legend-dot" style="background:#f59e0b;"></span>Borderline (&ge;<?php echo number_format($greyLow, 1); ?>)</span>
      <span><span class="sd-legend-dot" style="background:#ef4444;"></span>Spam (&ge;<?php echo number_format($reqScore, 1); ?>)</span>
      <span><span class="sd-legend-dot" style="background:#991b1b;"></span>High Spam (&ge;<?php echo number_format($highScore, 1); ?>)</span>
    </div>
  </div>
  <div id="saScoreHistChart" style="width:100%; height:340px;"></div>
</div>

<script src="js/echarts.min.js"></script>
<script>
(function() {
    if (typeof echarts === 'undefined') return;
    var el = document.getElementById('saScoreHistChart');
    if (!el) return;
    var chart = echarts.init(el);
    chart.setOption({
        tooltip: {
            trigger: 'axis',
            axisPointer: { type: 'shadow' },
            formatter: function(params) {
                var p = params[0];
                var total = <?php echo max(1, $totalMsgs); ?>;
                var pct = ((p.value / total) * 100).toFixed(2);
                return '<strong>Score ' + p.name + '</strong><br/>Messages: <strong>' + Number(p.value).toLocaleString() + '</strong> (' + pct + '%)';
            }
        },
        grid: { top: 32, left: 56, right: 20, bottom: 42 },
        xAxis: {
            type: 'category',
            name: 'Rounded SA Score',
            nameLocation: 'middle',
            nameGap: 26,
            data: <?php echo json_encode($chartLabels); ?>,
            axisLabel: { fontSize: 10.5 }
        },
        yAxis: {
            type: 'value',
            name: 'Messages',
            axisLabel: { fontSize: 10.5 }
        },
        series: [{
            name: 'Messages',
            type: 'bar',
            barMaxWidth: 28,
            data: <?php echo json_encode($chartData); ?>,
            markLine: {
                symbol: ['none', 'none'],
                silent: true,
                label: { fontSize: 10.5, fontWeight: 700, position: 'end' },
                data: [
                    {
                        xAxis: <?php echo json_encode($reqLabel); ?>,
                        lineStyle: { color: '#dc2626', width: 2, type: 'dashed' },
                        label: { formatter: 'Required (<?php echo number_format($reqScore, 1); ?>)', color: '#dc2626' }
                    },
                    {
                        xAxis: <?php echo json_encode($highLabel); ?>,
                        lineStyle: { color: '#7f1d1d', width: 2, type: 'dotted' },
                        label: { formatter: 'High Spam (<?php echo number_format($highScore, 1); ?>)', color: '#7f1d1d' }
                    }
                ]
            }
        }]
    });
    window.addEventListener('resize', function() { chart.resize(); });
})();
</script>
<?php endif; ?>

<!-- Breakdown Table -->
<div class="report-table-wrapper">
  <div class="report-table-toolbar">
    <div class="report-table-toolbar-title">
      <span>📋</span> <?php echo htmlspecialchars($reportTitle); ?> — Score Buckets
      <span class="report-table-toolbar-count">(<?php echo count($rawBuckets); ?> buckets)</span>
    </div>
    <div>
      <button type="button" class="btn-report-export" onclick="exportTableToCSV(this.closest('.report-table-wrapper').querySelector('table'), '<?php echo htmlspecialchars($exportFile); ?>')">
        <span>⬇</span> <?php echo __('export_csv', false) ?: 'Export CSV'; ?>
      </button>
    </div>
  </div>
  <?php if (empty($rawBuckets)): ?>
    <div style="padding:24px; text-align:center; color:#64748b; font-size:13px;">
      <?php echo __('diemysql99', false) ?: 'No scored messages found for the active filter.'; ?>
    </div>
  <?php else: ?>
  <table class="reportTable">
    <thead>
      <tr>
        <th style="text-align:right;"><?php echo __('score38', false) ?: 'Score'; ?></th>
        <th>Zone</th>
        <th style="text-align:right;"><?php echo __('count38', false) ?: 'Count'; ?></th>
        <th style="width:180px;">Share</th>
        <th style="text-align:right;">Cumulative %</th>
      </tr>
    </thead>
    <tbody>
      <?php
      $cum = 0;
      foreach ($rawBuckets as $sc => $cnt):
          $cum += $cnt;
          $share = $totalMsgs > 0 ? round(($cnt / $totalMsgs) * 100, 2) : 0.0;
          $cumPct = $totalMsgs > 0 ? round(($cum / $totalMsgs) * 100, 1) : 0.0;
          if ($sc >= $highScore) {
              $zClass = 'sd-zone-high';
              $zLabel = 'High Spam';
              $barCol = '#991b1b';
          } elseif ($sc >= $reqScore) {
              $zClass = 'sd-zone-spam';
              $zLabel = 'Spam';
              $barCol = '#ef4444';
          } elseif ($sc >= $greyLow) {
              $zClass = 'sd-zone-grey';
              $zLabel = 'Grey Zone';
              $barCol = '#f59e0b';
          } else {
              $zClass = 'sd-zone-clean';
              $zLabel = 'Clean';
              $barCol = '#10b981';
          }
      ?>
      <tr>
        <td style="text-align:right; font-family:monospace; font-weight:700;"><?php echo $sc; ?></td>
        <td><span class="sd-zone-pill <?php echo $zClass; ?>"><?php echo $zLabel; ?></span></td>
        <td style="text-align:right; font-weight:600;"><?php echo number_format($cnt); ?></td>
        <td>
          <div style="display:flex; align-items:center; gap:8px;">
            <div style="flex:1; background:#f1f5f9; border-radius:4px; height:12px; overflow:hidden;">
              <div style="background:<?php echo $barCol; ?>; height:100%; width:<?php echo min(100, max(1, $share * 2)); ?>%;"></div>
            </div>
            <span style="font-size:11px; color:#475569; min-width:44px; text-align:right;"><?php echo $share; ?>%</span>
          </div>
        </td>
        <td style="text-align:right; font-size:11.5px; color:#64748b;"><?php echo $cumPct; ?>%</td>
      </tr>
      <?php endforeach; ?>
    </tbody>
  </table>
  <?php endif; ?>
</div>

<?php
html_end();
dbclose();
