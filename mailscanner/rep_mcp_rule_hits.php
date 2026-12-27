<?php

/*
 * MailWatch for MailScanner
 * Copyright (C) 2003-2011  Steve Freegard (steve@freegard.name)
 * Copyright (C) 2011  Garrod Alwood (garrod.alwood@lorodoes.com)
 * Copyright (C) 2014-2026  MailWatch Team (https://github.com/mailwatch/1.2.0/graphs/contributors)
 *
 * MCP Rule Hits Report (Modernized with KPIs, ECharts, Single-Query Preload, Search & Drill-down)
 */

require_once __DIR__ . '/filter.inc.php';
require_once __DIR__ . '/functions.php';

// Authentication checking
require __DIR__ . '/login.function.php';

$reportTitle = __('mcprulehits34', false) ?: 'MCP Rule Hits';
$filter = html_start($reportTitle, 0, false, true);

$t0 = microtime(true);
$filterSql = $filter->CreateSQL();

$sql = "
SELECT
  mcpreport,
  ismcp
FROM maillog
WHERE mcpreport IS NOT NULL
  AND mcpreport != ''
{$filterSql}
";

$result = dbquery($sql);

$ruleStats = [];
$totalMcpScanned = 0;
$totalMcpFlagged = 0;

if ($result) {
    while ($row = $result->fetch_assoc()) {
        $totalMcpScanned++;
        $isMcp = ((int)$row['ismcp'] !== 0);
        if ($isMcp) {
            $totalMcpFlagged++;
        }

        $report = preg_replace('/[\r\n\t]+/', ' ', (string)$row['mcpreport']);
        if (!preg_match('/\((.+?)\)/i', $report, $m)) {
            continue;
        }
        $parts = explode(', ', $m[1]);
        $seen = [];
        foreach ($parts as $part) {
            $part = trim($part);
            if ($part === '' || preg_match('/^(score|required|autolearn)\b/i', $part)) {
                continue;
            }
            $rName = $part;
            $rScore = null;
            if (preg_match('/^(\S+)\s+(-?[0-9]+(?:\.[0-9]+)?)$/', $part, $rm)) {
                $rName = $rm[1];
                $rScore = (float)$rm[2];
            }
            if ($rName === '' || isset($seen[$rName])) {
                continue;
            }
            $seen[$rName] = true;
            if (!isset($ruleStats[$rName])) {
                $ruleStats[$rName] = [
                    'rule'      => $rName,
                    'total'     => 0,
                    'mcp'       => 0,
                    'clean'     => 0,
                    'score_sum' => 0.0,
                    'score_cnt' => 0,
                    'desc'      => '',
                ];
            }
            $ruleStats[$rName]['total']++;
            if ($isMcp) {
                $ruleStats[$rName]['mcp']++;
            } else {
                $ruleStats[$rName]['clean']++;
            }
            if ($rScore !== null) {
                $ruleStats[$rName]['score_sum'] += $rScore;
                $ruleStats[$rName]['score_cnt']++;
            }
        }
    }
}

// Single-query preload of mcp_rules descriptions
if (!empty($ruleStats)) {
    $descRes = dbquery('SELECT rule, rule_desc FROM mcp_rules');
    $descMap = [];
    if ($descRes) {
        while ($dr = $descRes->fetch_assoc()) {
            $descMap[strtoupper((string)$dr['rule'])] = (string)$dr['rule_desc'];
        }
    }
    foreach ($ruleStats as $rn => &$st) {
        $u = strtoupper($rn);
        if (isset($descMap[$u])) {
            $st['desc'] = $descMap[$u];
        }
    }
    unset($st);
}

uasort($ruleStats, static function ($a, $b) {
    if ($a['total'] === $b['total']) {
        return $b['mcp'] <=> $a['mcp'];
    }
    return $b['total'] <=> $a['total'];
});

$uniqueRules = count($ruleStats);
$topRule = !empty($ruleStats) ? reset($ruleStats) : null;
$top15 = array_slice(array_values($ruleStats), 0, 15);
$elapsed = round(microtime(true) - $t0, 2);
$exportFile = 'mcp_rule_hits_' . date('Ymd') . '.csv';
?>

<style>
.mcp-kpi-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(195px, 1fr));
    gap: 12px;
    margin-bottom: 18px;
}
.mcp-kpi-card {
    background: var(--bg-card, #ffffff);
    border: 1px solid var(--border-color, #e2e8f0);
    border-radius: 10px;
    padding: 14px 16px;
    box-shadow: 0 1px 2px rgba(0, 0, 0, 0.04);
    display: flex;
    flex-direction: column;
    gap: 4px;
}
.mcp-kpi-label {
    font-size: 11px;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    color: var(--text-muted, #64748b);
    font-weight: 600;
}
.mcp-kpi-val {
    font-size: 20px;
    font-weight: 700;
    color: var(--text-primary, #0f172a);
    line-height: 1.2;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
}
.mcp-kpi-sub {
    font-size: 11.5px;
    color: var(--text-muted, #64748b);
}
.mcp-chart-card {
    background: var(--bg-card, #ffffff);
    border: 1px solid var(--border-color, #e2e8f0);
    border-radius: 10px;
    padding: 14px 16px;
    box-shadow: 0 1px 2px rgba(0, 0, 0, 0.04);
    margin-bottom: 18px;
}
.mcp-rule-pill {
    display: inline-block;
    background: #eff6ff;
    color: #1e40af;
    border: 1px solid #bfdbfe;
    padding: 2px 7px;
    border-radius: 4px;
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    font-size: 11.5px;
    font-weight: 600;
    text-decoration: none;
}
.mcp-rule-pill:hover {
    background: #dbeafe;
    text-decoration: underline;
}
.mcp-search-input {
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
    <span>🛡️ <?php echo htmlspecialchars($reportTitle); ?></span>
    <span style="font-size:11.5px; color:#64748b; font-weight:normal;">
      (<?php echo number_format($totalMcpScanned); ?> MCP-evaluated messages &bull; <?php echo $elapsed; ?>s)
    </span>
  </div>
  <div style="font-size:11.5px; color:#64748b;">
    Message Content Protection (DLP / Policy Rules)
  </div>
</div>

<!-- KPI Cards -->
<div class="mcp-kpi-grid">
  <div class="mcp-kpi-card">
    <span class="mcp-kpi-label">MCP-Evaluated Messages</span>
    <span class="mcp-kpi-val"><?php echo number_format($totalMcpScanned); ?></span>
    <span class="mcp-kpi-sub">Messages with non-empty mcpreport</span>
  </div>

  <div class="mcp-kpi-card">
    <span class="mcp-kpi-label">MCP Flagged</span>
    <span class="mcp-kpi-val" style="color:#dc2626;"><?php echo number_format($totalMcpFlagged); ?></span>
    <span class="mcp-kpi-sub"><?php echo $totalMcpScanned > 0 ? round(($totalMcpFlagged / $totalMcpScanned) * 100, 1) : 0; ?>% hit MCP threshold</span>
  </div>

  <div class="mcp-kpi-card">
    <span class="mcp-kpi-label">Unique MCP Rules Hit</span>
    <span class="mcp-kpi-val" style="color:#2563eb;"><?php echo number_format($uniqueRules); ?></span>
    <span class="mcp-kpi-sub">Distinct policy rules triggered</span>
  </div>

  <div class="mcp-kpi-card">
    <span class="mcp-kpi-label">Top MCP Rule</span>
    <span class="mcp-kpi-val" style="font-size:14px; font-family:monospace; color:#1e40af;" title="<?php echo htmlspecialchars($topRule ? $topRule['rule'] : '—'); ?>">
      <?php echo htmlspecialchars($topRule ? $topRule['rule'] : '—'); ?>
    </span>
    <span class="mcp-kpi-sub"><?php echo $topRule ? number_format($topRule['total']) . ' hits' : 'No rule hits'; ?></span>
  </div>
</div>

<?php if (empty($ruleStats)): ?>
<div style="background:#f8fafc; border:1px solid #e2e8f0; color:#475569; border-radius:10px; padding:26px; text-align:center; font-size:13.5px; margin-bottom:18px;">
  <strong>ℹ️ No MCP rule hits recorded</strong> for the active filter period. (MCP Checks may be disabled in MailScanner.conf or no messages matched MCP rules.)
</div>
<?php else: ?>

<!-- ECharts Top 15 MCP Rules -->
<div class="mcp-chart-card">
  <h4 style="margin:0 0 10px 0; font-size:13.5px; font-weight:700; color:#0f172a;">📊 Top <?php echo count($top15); ?> MCP Rules (Flagged vs Clean)</h4>
  <div id="mcpTopChart" style="width:100%; height:320px;"></div>
</div>

<script src="js/echarts.min.js"></script>
<script>
(function() {
    if (typeof echarts === 'undefined') return;
    var el = document.getElementById('mcpTopChart');
    if (!el) return;
    var chart = echarts.init(el);
    var asc = <?php echo json_encode(array_reverse($top15)); ?>;
    chart.setOption({
        tooltip: { trigger: 'axis', axisPointer: { type: 'shadow' } },
        legend: { bottom: 0, textStyle: { fontSize: 11 } },
        grid: { top: 10, left: 190, right: 24, bottom: 38 },
        xAxis: { type: 'value', minInterval: 1, axisLabel: { fontSize: 10 } },
        yAxis: {
            type: 'category',
            data: asc.map(function(r) { return r.rule; }),
            axisLabel: { fontSize: 10, fontFamily: 'monospace' }
        },
        series: [
            { name: 'MCP Flagged', type: 'bar', stack: 'm', itemStyle: { color: '#dc2626' }, data: asc.map(function(r) { return r.mcp; }) },
            { name: 'Clean (Below Threshold)', type: 'bar', stack: 'm', itemStyle: { color: '#10b981' }, data: asc.map(function(r) { return r.clean; }) }
        ]
    });
    window.addEventListener('resize', function() { chart.resize(); });
})();
</script>

<!-- MCP Rule Table -->
<div class="report-table-wrapper">
  <div class="report-table-toolbar">
    <div class="report-table-toolbar-title">
      <span>📋</span> <?php echo htmlspecialchars($reportTitle); ?> (Click rule to inspect messages)
      <span class="report-table-toolbar-count">(<?php echo number_format($uniqueRules); ?> rules)</span>
    </div>
    <div style="display:flex; gap:8px; align-items:center; flex-wrap:wrap;">
      <input type="text" id="mcpSearchInput" class="mcp-search-input" placeholder="Search MCP rule or description..." oninput="filterMcpTable(this.value)">
      <button type="button" class="btn-report-export" onclick="exportTableToCSV(this.closest('.report-table-wrapper').querySelector('table'), '<?php echo htmlspecialchars($exportFile); ?>')">
        <span>⬇</span> <?php echo __('export_csv', false) ?: 'Export CSV'; ?>
      </button>
    </div>
  </div>
  <table class="reportTable" id="mcpRuleTable">
    <thead>
      <tr>
        <th><?php echo __('rule34', false) ?: 'Rule'; ?></th>
        <th><?php echo __('des34', false) ?: 'Description'; ?></th>
        <th style="text-align:right;">Avg Score</th>
        <th style="text-align:right;"><?php echo __('total34', false) ?: 'Total'; ?></th>
        <th style="text-align:right;"><?php echo __('clean34', false) ?: 'Clean'; ?></th>
        <th style="text-align:right;"><?php echo __('mcp34', false) ?: 'MCP'; ?></th>
        <th style="width:140px; text-align:center;">MCP %</th>
      </tr>
    </thead>
    <tbody>
      <?php foreach ($ruleStats as $r):
          $mcpPct = $r['total'] > 0 ? round(($r['mcp'] / $r['total']) * 100, 1) : 0.0;
          $cleanPct = $r['total'] > 0 ? round(($r['clean'] / $r['total']) * 100, 1) : 0.0;
          $avgS = $r['score_cnt'] > 0 ? round($r['score_sum'] / $r['score_cnt'], 2) : null;
          $drillUrl = mw_drilldown_url('mcpreport', 'LIKE', $r['rule']);
      ?>
      <tr>
        <td><a href="<?php echo $drillUrl; ?>" class="mcp-rule-pill" title="Inspect messages matching <?php echo htmlspecialchars($r['rule']); ?>"><?php echo htmlspecialchars($r['rule']); ?></a></td>
        <td style="font-size:12px; color:#475569;"><?php echo htmlspecialchars($r['desc'] !== '' ? $r['desc'] : '—'); ?></td>
        <td style="text-align:right; font-family:monospace; color:#334155;"><?php echo $avgS !== null ? number_format($avgS, 2) : '—'; ?></td>
        <td style="text-align:right; font-weight:700;"><?php echo number_format($r['total']); ?></td>
        <td style="text-align:right; color:#059669;"><?php echo number_format($r['clean']); ?> <span style="font-size:10px; color:#94a3b8;">(<?php echo $cleanPct; ?>%)</span></td>
        <td style="text-align:right; color:#dc2626; font-weight:600;"><?php echo number_format($r['mcp']); ?></td>
        <td style="text-align:center;">
          <div style="background:#f1f5f9; border-radius:4px; height:15px; width:100%; position:relative; overflow:hidden;">
            <div style="background:#dc2626; height:100%; width:<?php echo min(100, $mcpPct); ?>%; border-radius:4px;"></div>
            <span style="position:absolute; top:0; left:0; right:0; font-size:10px; font-weight:700; color:#1e293b; line-height:15px;"><?php echo $mcpPct; ?>%</span>
          </div>
        </td>
      </tr>
      <?php endforeach; ?>
    </tbody>
  </table>
</div>

<script>
function filterMcpTable(q) {
    var term = (q || '').toLowerCase().trim();
    var rows = document.querySelectorAll('#mcpRuleTable tbody tr');
    rows.forEach(function(tr) {
        tr.style.display = (!term || tr.textContent.toLowerCase().indexOf(term) !== -1) ? '' : 'none';
    });
}
</script>
<?php endif; ?>

<?php
html_end();
dbclose();
