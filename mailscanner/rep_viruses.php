<?php

/*
 * MailWatch for MailScanner
 * Copyright (C) 2003-2011  Steve Freegard (steve@freegard.name)
 * Copyright (C) 2011  Garrod Alwood (garrod.alwood@lorodoes.com)
 * Copyright (C) 2014-2026  MailWatch Team (https://github.com/mailwatch/1.2.0/graphs/contributors)
 *
 * Virus Report (Modernized with KPIs, ECharts Daily Trend + Top 10, Live Search & Drill-down)
 */

require_once __DIR__ . '/filter.inc.php';
require_once __DIR__ . '/functions.php';

// Authentication checking
require __DIR__ . '/login.function.php';

$reportTitle = __('virusreport50', false) ?: 'Virus Report';
$filter = html_start($reportTitle, 0, false, true);

$t0 = microtime(true);
$filterSql = $filter->CreateSQL();

// Build scanner regex map from MailScanner.conf + universal fallbacks (e.g. when Virus Scanners = auto)
$allScanners = [
    'antivir'      => ['name' => 'AntiVir',        'regexp' => '/ALERT: \[(?P<virus>\S+) \S+\]/'],
    'avast'        => ['name' => 'Avast',          'regexp' => '/Avast: found (?P<virus>.*) in (?P<file>.*)/'],
    'avastd'       => ['name' => 'Avast',          'regexp' => '/Avast: found (?P<virus>.*) in (?P<file>.*)/'],
    'avg'          => ['name' => 'AVG',            'regexp' => '/Found virus (?P<virus>\S+) in file (?P<file>\S+)/'],
    'bitdefender'  => ['name' => 'BitDefender',    'regexp' => '/(?P<file>.+) Found virus (?P<virus>\S+)/'],
    'clamav'       => ['name' => 'ClamAV',         'regexp' => '/(?P<file>.+) contains (?P<virus>\S+)/'],
    'clamd'        => ['name' => 'ClamD',          'regexp' => '/(?P<file>.+) was infected: (?P<virus>\S+)/'],
    'clamavmodule' => ['name' => 'Clam AV Module', 'regexp' => '/(?P<file>.+) was infected: (?P<virus>\S+)/'],
    'esets'        => ['name' => 'ESET',           'regexp' => '/Esets: found (?P<virus>\S+) in (?P<file>\S+)/'],
    'esetsefs'     => ['name' => 'ESET',           'regexp' => '/Esets: found (?P<virus>\S+) in (?P<file>\S+)/'],
    'etrust'       => ['name' => 'E-Trust',        'regexp' => '/(?P<file>\S+) is infected by virus: (?P<virus>\S+)/'],
    'f-prot'       => ['name' => 'F-Prot',         'regexp' => '/(?P<file>.+) Infection: (?P<virus>\S+)/'],
    'f-prot-6'     => ['name' => 'F-Prot',         'regexp' => '/(?P<file>.+) Infection: (?P<virus>\S+)/'],
    'f-protd-6'    => ['name' => 'F-Prot',         'regexp' => '/(?P<file>.+) Infection: (?P<virus>\S+)/'],
    'f-secure'     => ['name' => 'F-Secure',       'regexp' => '/(?P<file>.+) Infected: (?P<virus>\S+)/'],
    'f-secure-12'  => ['name' => 'F-Secure',       'regexp' => '/(?P<file>.+) Infected: (?P<virus>\S+)/'],
    'kaspersky'    => ['name' => 'Kaspersky',      'regexp' => '/(?P<file>.+) INFECTED (?P<virus>\S+)/'],
    'kaspersky-4.5'=> ['name' => 'Kaspersky',      'regexp' => '/(?P<file>.+) INFECTED (?P<virus>\S+)/'],
    'kse'          => ['name' => 'Kaspersky',      'regexp' => '/(?P<file>.+) INFECTED (?P<virus>\S+)/'],
    'mcafee'       => ['name' => 'McAfee',         'regexp' => '/(?P<file>.+) Found the (?P<virus>\S+) (trojan|virus) !!!/'],
    'mcafee6'      => ['name' => 'McAfee',         'regexp' => '/(?P<file>.+) Found the (?P<virus>\S+) (trojan|virus) !!!/'],
    'norman'       => ['name' => 'Norman',         'regexp' => '/Found virus (?P<virus>\S+) in file (?P<file>\S+)/'],
    'nod32-1.99'   => ['name' => 'NOD32',          'regexp' => '/Found virus (?P<virus>\S+) in (?P<file>\S+)/'],
    'sophos'       => ['name' => 'Sophos',         'regexp' => '/>>> Virus \'(?P<virus>\S+)\' found in (?P<file>\S+)/'],
    'sophossavi'   => ['name' => 'Sophos SAVI',    'regexp' => '/(?P<file>\S+) was infected by (?P<virus>\S+)/'],
    'trend'        => ['name' => 'Trend',          'regexp' => '/Found virus (?P<virus>\S+) in file (?P<file>\S+)/'],
];

$configured = preg_split('/\s+/', trim((string)get_conf_var('virusscanners')));
$scanner = [];
foreach ($configured as $vscanner) {
    $vk = strtolower(trim($vscanner));
    if (isset($allScanners[$vk])) {
        $scanner[$vk] = $allScanners[$vk];
    }
}
if (empty($scanner)) {
    // Fallback (e.g. Virus Scanners = auto)
    $scanner = [
        'clamd'  => $allScanners['clamd'],
        'clamav' => $allScanners['clamav'],
        'sophos' => $allScanners['sophos'],
    ];
}

$sql = "
SELECT
  date,
  DATE_FORMAT(timestamp, '" . DATE_FORMAT . ' ' . TIME_FORMAT . "') AS ts_fmt,
  report
FROM maillog
WHERE virusinfected = 1
  AND report IS NOT NULL
{$filterSql}
ORDER BY date ASC, time ASC
";

$result = dbquery($sql);

$virusMap = [];
$dailyMap = [];
$scannerSet = [];
$totalInfected = 0;
$latestDetection = '—';

if ($result) {
    while ($row = $result->fetch_assoc()) {
        $totalInfected++;
        $d = (string)$row['date'];
        $tsFmt = (string)$row['ts_fmt'];
        $latestDetection = $tsFmt;
        if (!isset($dailyMap[$d])) {
            $dailyMap[$d] = 0;
        }
        $dailyMap[$d]++;

        $rep = (string)$row['report'];
        $matched = false;
        foreach ($scanner as $vals) {
            if (preg_match($vals['regexp'], $rep, $m)) {
                $virus = trim($m['virus']);
                $scName = $vals['name'];
                $matched = true;
                break;
            }
        }
        if (!$matched) {
            // Try remaining known regexes before falling back to raw snippet
            foreach ($allScanners as $vals) {
                if (preg_match($vals['regexp'], $rep, $m)) {
                    $virus = trim($m['virus']);
                    $scName = $vals['name'];
                    $matched = true;
                    break;
                }
            }
        }
        if (!$matched) {
            $virus = trim(mb_substr(preg_replace('/\s+/', ' ', $rep), 0, 80));
            if ($virus === '') {
                $virus = 'Unknown Signature';
            }
            $scName = 'Scanner';
        }

        $scannerSet[$scName] = true;
        if (!isset($virusMap[$virus])) {
            $virusMap[$virus] = [
                'virus'      => $virus,
                'scanner'    => $scName,
                'first_seen' => $tsFmt,
                'last_seen'  => $tsFmt,
                'count'      => 0,
            ];
        }
        $virusMap[$virus]['count']++;
        $virusMap[$virus]['last_seen'] = $tsFmt;
    }
}

uasort($virusMap, static function ($a, $b) {
    return $b['count'] <=> $a['count'];
});

// Keep last 30 active dates for daily chart
ksort($dailyMap);
if (count($dailyMap) > 30) {
    $dailyMap = array_slice($dailyMap, -30, 30, true);
}

$uniqueSignatures = count($virusMap);
$topVirus = !empty($virusMap) ? reset($virusMap) : null;
$top10Viruses = array_slice(array_values($virusMap), 0, 10);
$activeScannersStr = !empty($scannerSet) ? implode(', ', array_keys($scannerSet)) : (implode(', ', array_unique(array_column($scanner, 'name'))) ?: 'ClamD');
$elapsed = round(microtime(true) - $t0, 2);
$exportFile = 'virus_report_' . date('Ymd') . '.csv';
?>

<style>
.vir-kpi-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(185px, 1fr));
    gap: 12px;
    margin-bottom: 18px;
}
.vir-kpi-card {
    background: var(--bg-card, #ffffff);
    border: 1px solid var(--border-color, #e2e8f0);
    border-radius: 10px;
    padding: 14px 16px;
    box-shadow: 0 1px 2px rgba(0, 0, 0, 0.04);
    display: flex;
    flex-direction: column;
    gap: 4px;
}
.vir-kpi-label {
    font-size: 11px;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    color: var(--text-muted, #64748b);
    font-weight: 600;
}
.vir-kpi-val {
    font-size: 20px;
    font-weight: 700;
    color: var(--text-primary, #0f172a);
    line-height: 1.2;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
}
.vir-kpi-sub {
    font-size: 11.5px;
    color: var(--text-muted, #64748b);
}
.vir-charts-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(430px, 1fr));
    gap: 16px;
    margin-bottom: 18px;
}
.vir-chart-card {
    background: var(--bg-card, #ffffff);
    border: 1px solid var(--border-color, #e2e8f0);
    border-radius: 10px;
    padding: 14px 16px;
    box-shadow: 0 1px 2px rgba(0, 0, 0, 0.04);
}
.vir-chart-title {
    font-size: 13.5px;
    font-weight: 700;
    color: var(--text-primary, #0f172a);
    margin: 0 0 10px 0;
}
.vir-sig-pill {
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
.vir-sig-pill:hover {
    background: #fee2e2;
    text-decoration: underline;
}
.vir-scanner-badge {
    display: inline-block;
    background: #eff6ff;
    color: #1d4ed8;
    border: 1px solid #bfdbfe;
    padding: 2px 7px;
    border-radius: 999px;
    font-size: 10.5px;
    font-weight: 600;
}
.vir-search-input {
    padding: 5px 10px;
    border: 1px solid #cbd5e1;
    border-radius: 6px;
    font-size: 12px;
    min-width: 210px;
}
</style>

<!-- Header Bar -->
<div class="report-controls-bar" style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:10px; margin:10px 0 14px 0; background:#fff; padding:12px 16px; border-radius:8px; border:1px solid #e2e8f0; box-shadow:0 1px 2px rgba(0,0,0,0.04);">
  <div style="font-weight:700; color:#1e293b; font-size:14px; display:flex; align-items:center; gap:8px;">
    <span>🦠 <?php echo htmlspecialchars($reportTitle); ?></span>
    <span style="font-size:11.5px; color:#64748b; font-weight:normal;">
      (<?php echo number_format($totalInfected); ?> detections &bull; <?php echo $elapsed; ?>s)
    </span>
  </div>
  <div style="display:flex; gap:8px; align-items:center;">
    <a href="rep_top_viruses.php" style="text-decoration:none; background:#f1f5f9; color:#334155; border:1px solid #cbd5e1; padding:5px 10px; border-radius:6px; font-size:11.5px; font-weight:600;">🏆 Top Viruses</a>
  </div>
</div>

<!-- KPI Summary Cards -->
<div class="vir-kpi-grid">
  <div class="vir-kpi-card">
    <span class="vir-kpi-label">Infected Messages</span>
    <span class="vir-kpi-val" style="color:<?php echo $totalInfected > 0 ? '#dc2626' : '#059669'; ?>;"><?php echo number_format($totalInfected); ?></span>
    <span class="vir-kpi-sub"><?php echo $totalInfected > 0 ? 'Blocked by antivirus engine' : 'Clean period — no detections'; ?></span>
  </div>

  <div class="vir-kpi-card">
    <span class="vir-kpi-label">Unique Signatures</span>
    <span class="vir-kpi-val" style="color:#7c3aed;"><?php echo number_format($uniqueSignatures); ?></span>
    <span class="vir-kpi-sub">Distinct threat families</span>
  </div>

  <div class="vir-kpi-card">
    <span class="vir-kpi-label">Top Signature</span>
    <span class="vir-kpi-val" style="font-size:13.5px; font-family:monospace; color:#b91c1c;" title="<?php echo htmlspecialchars($topVirus ? $topVirus['virus'] : '—'); ?>">
      <?php echo htmlspecialchars($topVirus ? $topVirus['virus'] : '—'); ?>
    </span>
    <span class="vir-kpi-sub"><?php echo $topVirus ? number_format($topVirus['count']) . ' detections' : 'No detections'; ?></span>
  </div>

  <div class="vir-kpi-card">
    <span class="vir-kpi-label">Active Scanner(s)</span>
    <span class="vir-kpi-val" style="font-size:15px; color:#0284c7;"><?php echo htmlspecialchars($activeScannersStr); ?></span>
    <span class="vir-kpi-sub">Configured in MailScanner</span>
  </div>

  <div class="vir-kpi-card">
    <span class="vir-kpi-label">Latest Detection</span>
    <span class="vir-kpi-val" style="font-size:14px; color:#334155;"><?php echo htmlspecialchars($latestDetection); ?></span>
    <span class="vir-kpi-sub">Most recent infected mail</span>
  </div>
</div>

<?php if ($totalInfected === 0): ?>
<div style="background:#f0fdf4; border:1px solid #bbf7d0; color:#166534; border-radius:10px; padding:26px; text-align:center; font-size:13.5px; margin-bottom:18px;">
  <strong>✅ No viruses detected</strong> for the active filter period.
</div>
<?php else: ?>

<!-- Charts Row -->
<div class="vir-charts-grid">
  <div class="vir-chart-card">
    <h4 class="vir-chart-title">📈 Daily Virus Detections Trend</h4>
    <div id="virDailyChart" style="width:100%; height:300px;"></div>
  </div>
  <div class="vir-chart-card">
    <h4 class="vir-chart-title">🏆 Top 10 Virus Signatures</h4>
    <div id="virTopChart" style="width:100%; height:300px;"></div>
  </div>
</div>

<script src="js/echarts.min.js"></script>
<script>
(function() {
    if (typeof echarts === 'undefined') return;

    var el1 = document.getElementById('virDailyChart');
    if (el1) {
        var c1 = echarts.init(el1);
        c1.setOption({
            tooltip: { trigger: 'axis' },
            grid: { top: 18, left: 46, right: 16, bottom: 32 },
            xAxis: { type: 'category', data: <?php echo json_encode(array_keys($dailyMap)); ?>, axisLabel: { fontSize: 10 } },
            yAxis: { type: 'value', minInterval: 1, axisLabel: { fontSize: 10 } },
            series: [{
                name: 'Infected Messages',
                type: 'bar',
                barMaxWidth: 28,
                itemStyle: { color: '#dc2626', borderRadius: [3, 3, 0, 0] },
                data: <?php echo json_encode(array_values($dailyMap)); ?>
            }]
        });
        window.addEventListener('resize', function() { c1.resize(); });
    }

    var el2 = document.getElementById('virTopChart');
    if (el2) {
        var c2 = echarts.init(el2);
        var topAsc = <?php echo json_encode(array_reverse($top10Viruses)); ?>;
        c2.setOption({
            tooltip: { trigger: 'axis', axisPointer: { type: 'shadow' } },
            grid: { top: 10, left: 190, right: 24, bottom: 24 },
            xAxis: { type: 'value', minInterval: 1, axisLabel: { fontSize: 10 } },
            yAxis: {
                type: 'category',
                data: topAsc.map(function(v) { return v.virus; }),
                axisLabel: { fontSize: 10, fontFamily: 'monospace' }
            },
            series: [{
                name: 'Detections',
                type: 'bar',
                itemStyle: { color: '#ef4444', borderRadius: [0, 4, 4, 0] },
                data: topAsc.map(function(v) { return v.count; })
            }]
        });
        window.addEventListener('resize', function() { c2.resize(); });
    }
})();
</script>

<!-- Virus Signatures Table -->
<div class="report-table-wrapper">
  <div class="report-table-toolbar">
    <div class="report-table-toolbar-title">
      <span>📋</span> <?php echo htmlspecialchars($reportTitle); ?> (Click signature to inspect messages)
      <span class="report-table-toolbar-count">(<?php echo number_format($uniqueSignatures); ?> <?php echo __('records', false) ?: 'signatures'; ?>)</span>
    </div>
    <div style="display:flex; gap:8px; align-items:center; flex-wrap:wrap;">
      <input type="text" id="virSearchInput" class="vir-search-input" placeholder="Filter signatures or scanners..." oninput="filterVirusTable(this.value)">
      <button type="button" class="btn-report-export" onclick="exportTableToCSV(this.closest('.report-table-wrapper').querySelector('table'), '<?php echo htmlspecialchars($exportFile); ?>')">
        <span>⬇</span> <?php echo __('export_csv', false) ?: 'Export CSV'; ?>
      </button>
    </div>
  </div>
  <table class="reportTable" id="virusReportTable">
    <thead>
      <tr>
        <th><?php echo __('virus50', false) ?: 'Virus'; ?></th>
        <th><?php echo __('scanner50', false) ?: 'Scanner'; ?></th>
        <th style="text-align:right;"><?php echo __('firstseen50', false) ?: 'First Seen'; ?></th>
        <th style="text-align:right;">Last Seen</th>
        <th style="text-align:right;"><?php echo __('count50', false) ?: 'Count'; ?></th>
        <th style="width:140px;">Share</th>
      </tr>
    </thead>
    <tbody>
      <?php foreach ($virusMap as $v):
          $share = $totalInfected > 0 ? round(($v['count'] / $totalInfected) * 100, 1) : 0.0;
          $drillUrl = mw_drilldown_url('report', 'LIKE', $v['virus']);
      ?>
      <tr>
        <td><a href="<?php echo $drillUrl; ?>" class="vir-sig-pill" title="Inspect messages matching <?php echo htmlspecialchars($v['virus']); ?>"><?php echo htmlspecialchars($v['virus']); ?></a></td>
        <td><span class="vir-scanner-badge"><?php echo htmlspecialchars($v['scanner']); ?></span></td>
        <td style="text-align:right; font-size:11.5px; color:#64748b; white-space:nowrap;"><?php echo htmlspecialchars($v['first_seen']); ?></td>
        <td style="text-align:right; font-size:11.5px; color:#334155; white-space:nowrap;"><?php echo htmlspecialchars($v['last_seen']); ?></td>
        <td style="text-align:right; font-weight:700; color:#dc2626;"><?php echo number_format($v['count']); ?></td>
        <td>
          <div style="display:flex; align-items:center; gap:6px;">
            <div style="flex:1; background:#f1f5f9; border-radius:4px; height:12px; overflow:hidden;">
              <div style="background:#ef4444; height:100%; width:<?php echo min(100, max(2, $share)); ?>%;"></div>
            </div>
            <span style="font-size:11px; color:#475569; min-width:38px; text-align:right;"><?php echo $share; ?>%</span>
          </div>
        </td>
      </tr>
      <?php endforeach; ?>
    </tbody>
  </table>
</div>

<script>
function filterVirusTable(q) {
    var term = (q || '').toLowerCase().trim();
    var rows = document.querySelectorAll('#virusReportTable tbody tr');
    rows.forEach(function(tr) {
        tr.style.display = (!term || tr.textContent.toLowerCase().indexOf(term) !== -1) ? '' : 'none';
    });
}
</script>
<?php endif; ?>

<?php
html_end();
dbclose();
