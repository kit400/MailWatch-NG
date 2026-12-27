<?php

/*
 * MailWatch for MailScanner
 * Copyright (C) 2003-2011  Steve Freegard (steve@freegard.name)
 * Copyright (C) 2011  Garrod Alwood (garrod.alwood@lorodoes.com)
 * Copyright (C) 2014-2026  MailWatch Team (https://github.com/mailwatch/1.2.0/graphs/contributors)
 *
 * Top Viruses Report (Modernized with KPIs, ECharts Horizontal Bar + Donut & Drill-down)
 */

require_once __DIR__ . '/filter.inc.php';
require_once __DIR__ . '/functions.php';

// Authentication checking
require __DIR__ . '/login.function.php';

$reportTitle = __('topvirus48', false) ?: 'Top Viruses';
$filter = html_start($reportTitle, 0, false, true);

$t0 = microtime(true);
$filterSql = $filter->CreateSQL();

$scannerPatterns = [
    ['name' => 'ClamD',          'regexp' => '/(?P<file>.+) was infected: (?P<virus>\S+)/'],
    ['name' => 'ClamAV',         'regexp' => '/(?P<file>.+) contains (?P<virus>\S+)/'],
    ['name' => 'Sophos',         'regexp' => '/>>> Virus \'(?P<virus>\S+)\' found in (?P<file>\S+)/'],
    ['name' => 'Sophos SAVI',    'regexp' => '/(?P<file>\S+) was infected by (?P<virus>\S+)/'],
    ['name' => 'ESET',           'regexp' => '/Esets: found (?P<virus>\S+) in (?P<file>\S+)/'],
    ['name' => 'Kaspersky',      'regexp' => '/(?P<file>.+) INFECTED (?P<virus>\S+)/'],
    ['name' => 'BitDefender',    'regexp' => '/(?P<file>.+) Found virus (?P<virus>\S+)/'],
    ['name' => 'F-Prot',         'regexp' => '/(?P<file>.+) Infection: (?P<virus>\S+)/'],
    ['name' => 'F-Secure',       'regexp' => '/(?P<file>.+) Infected: (?P<virus>\S+)/'],
    ['name' => 'Avast',          'regexp' => '/Avast: found (?P<virus>.*) in (?P<file>.*)/'],
    ['name' => 'AntiVir',        'regexp' => '/ALERT: \[(?P<virus>\S+) \S+\]/'],
    ['name' => 'McAfee',         'regexp' => '/(?P<file>.+) Found the (?P<virus>\S+) (trojan|virus) !!!/'],
    ['name' => 'AVG/Trend',      'regexp' => '/Found virus (?P<virus>\S+) in (?:file )?(?P<file>\S+)/'],
];

$sql = "
SELECT report
FROM maillog
WHERE virusinfected = 1
  AND report IS NOT NULL
{$filterSql}
";
$res = dbquery($sql);

$counts = [];
$totalInfected = 0;

if ($res) {
    while ($row = $res->fetch_assoc()) {
        $totalInfected++;
        $rep = (string)$row['report'];
        $virus = '';
        $scName = 'Scanner';
        foreach ($scannerPatterns as $pat) {
            if (preg_match($pat['regexp'], $rep, $m)) {
                $virus = trim($m['virus']);
                $scName = $pat['name'];
                break;
            }
        }
        if ($virus === '') {
            $virus = trim(mb_substr(preg_replace('/\s+/', ' ', $rep), 0, 80));
            if ($virus === '') {
                $virus = 'Unknown Signature';
            }
        }
        if (!isset($counts[$virus])) {
            $counts[$virus] = ['virus' => $virus, 'scanner' => $scName, 'count' => 0];
        }
        $counts[$virus]['count']++;
    }
}

uasort($counts, static function ($a, $b) {
    return $b['count'] <=> $a['count'];
});

$uniqueCount = count($counts);
$top15 = array_slice(array_values($counts), 0, 15);
$top10 = array_slice(array_values($counts), 0, 10);
$top1 = $top15[0] ?? null;

$top10Sum = 0;
foreach ($top10 as $item) {
    $top10Sum += $item['count'];
}
$top10Share = $totalInfected > 0 ? round(($top10Sum / $totalInfected) * 100, 1) : 0.0;
$top1Share = ($top1 && $totalInfected > 0) ? round(($top1['count'] / $totalInfected) * 100, 1) : 0.0;

$donutData = [];
foreach ($top10 as $item) {
    $donutData[] = ['name' => $item['virus'], 'value' => $item['count']];
}
if ($totalInfected > $top10Sum) {
    $donutData[] = ['name' => 'Other (' . ($uniqueCount - count($top10)) . ')', 'value' => $totalInfected - $top10Sum];
}

$elapsed = round(microtime(true) - $t0, 2);
$exportFile = 'top_viruses_' . date('Ymd') . '.csv';
?>

<style>
.tv-kpi-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(195px, 1fr));
    gap: 12px;
    margin-bottom: 18px;
}
.tv-kpi-card {
    background: var(--bg-card, #ffffff);
    border: 1px solid var(--border-color, #e2e8f0);
    border-radius: 10px;
    padding: 14px 16px;
    box-shadow: 0 1px 2px rgba(0, 0, 0, 0.04);
    display: flex;
    flex-direction: column;
    gap: 4px;
}
.tv-kpi-label {
    font-size: 11px;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    color: var(--text-muted, #64748b);
    font-weight: 600;
}
.tv-kpi-val {
    font-size: 20px;
    font-weight: 700;
    color: var(--text-primary, #0f172a);
    line-height: 1.2;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
}
.tv-kpi-sub {
    font-size: 11.5px;
    color: var(--text-muted, #64748b);
}
.tv-charts-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(420px, 1fr));
    gap: 16px;
    margin-bottom: 18px;
}
.tv-chart-card {
    background: var(--bg-card, #ffffff);
    border: 1px solid var(--border-color, #e2e8f0);
    border-radius: 10px;
    padding: 14px 16px;
    box-shadow: 0 1px 2px rgba(0, 0, 0, 0.04);
}
.tv-chart-title {
    font-size: 13.5px;
    font-weight: 700;
    color: var(--text-primary, #0f172a);
    margin: 0 0 10px 0;
}
.tv-sig-pill {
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
.tv-sig-pill:hover {
    background: #fee2e2;
    text-decoration: underline;
}
</style>

<!-- Header Bar -->
<div class="report-controls-bar" style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:10px; margin:10px 0 14px 0; background:#fff; padding:12px 16px; border-radius:8px; border:1px solid #e2e8f0; box-shadow:0 1px 2px rgba(0,0,0,0.04);">
  <div style="font-weight:700; color:#1e293b; font-size:14px; display:flex; align-items:center; gap:8px;">
    <span>🏆 <?php echo htmlspecialchars($reportTitle); ?></span>
    <span style="font-size:11.5px; color:#64748b; font-weight:normal;">
      (<?php echo number_format($totalInfected); ?> detections &bull; <?php echo $elapsed; ?>s)
    </span>
  </div>
  <div>
    <a href="rep_viruses.php" style="text-decoration:none; background:#f1f5f9; color:#334155; border:1px solid #cbd5e1; padding:5px 10px; border-radius:6px; font-size:11.5px; font-weight:600;">🦠 Full Virus Timeline &rarr;</a>
  </div>
</div>

<!-- KPI Cards -->
<div class="tv-kpi-grid">
  <div class="tv-kpi-card">
    <span class="tv-kpi-label">Total Infected Messages</span>
    <span class="tv-kpi-val" style="color:<?php echo $totalInfected > 0 ? '#dc2626' : '#059669'; ?>;"><?php echo number_format($totalInfected); ?></span>
    <span class="tv-kpi-sub"><?php echo $totalInfected > 0 ? 'Matched virusinfected = 1' : 'No infected mail in range'; ?></span>
  </div>

  <div class="tv-kpi-card">
    <span class="tv-kpi-label">Unique Signatures</span>
    <span class="tv-kpi-val" style="color:#7c3aed;"><?php echo number_format($uniqueCount); ?></span>
    <span class="tv-kpi-sub">Distinct virus signatures</span>
  </div>

  <div class="tv-kpi-card">
    <span class="tv-kpi-label">#1 Threat Signature</span>
    <span class="tv-kpi-val" style="font-size:13.5px; font-family:monospace; color:#b91c1c;" title="<?php echo htmlspecialchars($top1 ? $top1['virus'] : '—'); ?>">
      <?php echo htmlspecialchars($top1 ? $top1['virus'] : '—'); ?>
    </span>
    <span class="tv-kpi-sub"><?php echo $top1 ? number_format($top1['count']) . ' hits (' . $top1Share . '%)' : 'No detections'; ?></span>
  </div>

  <div class="tv-kpi-card">
    <span class="tv-kpi-label">Top 10 Concentration</span>
    <span class="tv-kpi-val" style="color:#ea580c;"><?php echo $top10Share; ?>%</span>
    <span class="tv-kpi-sub"><?php echo number_format($top10Sum); ?> of <?php echo number_format($totalInfected); ?> total hits</span>
  </div>
</div>

<?php if ($totalInfected === 0): ?>
<div style="background:#f0fdf4; border:1px solid #bbf7d0; color:#166534; border-radius:10px; padding:26px; text-align:center; font-size:13.5px; margin-bottom:18px;">
  <strong>✅ No viruses detected</strong> for the active filter period.
</div>
<?php else: ?>

<!-- Charts Row -->
<div class="tv-charts-grid">
  <div class="tv-chart-card">
    <h4 class="tv-chart-title">📊 Top <?php echo count($top15); ?> Virus Signatures</h4>
    <div id="topVirBarChart" style="width:100%; height:330px;"></div>
  </div>
  <div class="tv-chart-card">
    <h4 class="tv-chart-title">🍩 <?php echo __('top10virus48', false) ?: 'Top 10 Viruses Share'; ?></h4>
    <div id="topVirDonutChart" style="width:100%; height:330px;"></div>
  </div>
</div>

<script src="js/echarts.min.js"></script>
<script>
(function() {
    if (typeof echarts === 'undefined') return;

    var el1 = document.getElementById('topVirBarChart');
    if (el1) {
        var c1 = echarts.init(el1);
        var asc = <?php echo json_encode(array_reverse($top15)); ?>;
        c1.setOption({
            tooltip: { trigger: 'axis', axisPointer: { type: 'shadow' } },
            grid: { top: 10, left: 190, right: 24, bottom: 24 },
            xAxis: { type: 'value', minInterval: 1, axisLabel: { fontSize: 10 } },
            yAxis: {
                type: 'category',
                data: asc.map(function(v) { return v.virus; }),
                axisLabel: { fontSize: 10, fontFamily: 'monospace' }
            },
            series: [{
                name: 'Detections',
                type: 'bar',
                itemStyle: { color: '#dc2626', borderRadius: [0, 4, 4, 0] },
                data: asc.map(function(v) { return v.count; })
            }]
        });
        window.addEventListener('resize', function() { c1.resize(); });
    }

    var el2 = document.getElementById('topVirDonutChart');
    if (el2) {
        var c2 = echarts.init(el2);
        c2.setOption({
            tooltip: { trigger: 'item', formatter: '{b}<br/><strong>{c}</strong> ({d}%)' },
            legend: { bottom: 0, type: 'scroll', textStyle: { fontSize: 10.5 } },
            series: [{
                name: 'Virus Share',
                type: 'pie',
                radius: ['42%', '70%'],
                center: ['50%', '44%'],
                itemStyle: { borderRadius: 4, borderColor: '#fff', borderWidth: 2 },
                label: { show: false },
                data: <?php echo json_encode($donutData); ?>
            }]
        });
        window.addEventListener('resize', function() { c2.resize(); });
    }
})();
</script>

<!-- Ranked Table -->
<div class="report-table-wrapper">
  <div class="report-table-toolbar">
    <div class="report-table-toolbar-title">
      <span>📋</span> Top <?php echo count($top15); ?> Viruses (Click signature to inspect messages)
    </div>
    <div>
      <button type="button" class="btn-report-export" onclick="exportTableToCSV(this.closest('.report-table-wrapper').querySelector('table'), '<?php echo htmlspecialchars($exportFile); ?>')">
        <span>⬇</span> <?php echo __('export_csv', false) ?: 'Export CSV'; ?>
      </button>
    </div>
  </div>
  <table class="reportTable">
    <thead>
      <tr>
        <th style="width:52px; text-align:center;">#</th>
        <th><?php echo __('virus48', false) ?: 'Virus'; ?></th>
        <th>Scanner</th>
        <th style="text-align:right;"><?php echo __('count48', false) ?: 'Count'; ?></th>
        <th style="width:170px;">Share</th>
      </tr>
    </thead>
    <tbody>
      <?php foreach ($top15 as $idx => $v):
          $share = $totalInfected > 0 ? round(($v['count'] / $totalInfected) * 100, 1) : 0.0;
          $drillUrl = mw_drilldown_url('report', 'LIKE', $v['virus']);
      ?>
      <tr>
        <td style="text-align:center; font-weight:700; color:#64748b;"><?php echo $idx + 1; ?></td>
        <td><a href="<?php echo $drillUrl; ?>" class="tv-sig-pill" title="Inspect messages matching <?php echo htmlspecialchars($v['virus']); ?>"><?php echo htmlspecialchars($v['virus']); ?></a></td>
        <td style="font-size:12px; color:#475569;"><?php echo htmlspecialchars($v['scanner']); ?></td>
        <td style="text-align:right; font-weight:700; color:#dc2626;"><?php echo number_format($v['count']); ?></td>
        <td>
          <div style="display:flex; align-items:center; gap:8px;">
            <div style="flex:1; background:#f1f5f9; border-radius:4px; height:12px; overflow:hidden;">
              <div style="background:#dc2626; height:100%; width:<?php echo min(100, max(2, $share)); ?>%;"></div>
            </div>
            <span style="font-size:11px; color:#475569; min-width:40px; text-align:right;"><?php echo $share; ?>%</span>
          </div>
        </td>
      </tr>
      <?php endforeach; ?>
    </tbody>
  </table>
</div>
<?php endif; ?>

<?php
html_end();
dbclose();
