<?php

/*
 * MailWatch for MailScanner
 * Copyright (C) 2003-2011  Steve Freegard (steve@freegard.name)
 * Copyright (C) 2011  Garrod Alwood (garrod.alwood@lorodoes.com)
 * Copyright (C) 2014-2026  MailWatch Team (https://github.com/mailwatch/1.2.0/graphs/contributors)
 * Copyright (C) 2026       EFA-NG Project (https://efa-ng.space.ua)
 *
 * Modern MariaDB / MySQL Status, ECharts Analytics & MySQLTuner-style Recommendations
 */

require_once __DIR__ . '/functions.php';
require_once __DIR__ . '/mysql_tuner.inc.php';

require __DIR__ . '/login.function.php';

if ('A' !== $_SESSION['user_type']) {
    header('Location: login.php');
    exit;
}

$pageTitle = __('mysqlstatus31', false) ?: 'MySQL / MariaDB Status & Tuning';
html_start($pageTitle, 0, false, false);
audit_log(__('auditlog31', true));

$t0 = microtime(true);

// 1. Collect Global Status
$globalStatus = [];
$resStatus = dbquery('SHOW GLOBAL STATUS');
if ($resStatus) {
    while ($row = $resStatus->fetch_assoc()) {
        $globalStatus[(string)$row['Variable_name']] = (string)$row['Value'];
    }
}

// 2. Collect Global Variables
$globalVars = [];
$resVars = dbquery('SHOW GLOBAL VARIABLES');
if ($resVars) {
    while ($row = $resVars->fetch_assoc()) {
        $globalVars[(string)$row['Variable_name']] = (string)$row['Value'];
    }
}

// 3. Collect Table Status
$rawTables = [];
$resTables = dbquery('SHOW TABLE STATUS');
if ($resTables) {
    while ($row = $resTables->fetch_assoc()) {
        $rawTables[] = $row;
    }
}

// 4. Collect Processlist
$processes = [];
$resProc = dbquery('SHOW FULL PROCESSLIST');
if ($resProc) {
    while ($row = $resProc->fetch_assoc()) {
        $processes[] = $row;
    }
}

// 5. System Memory + Analysis
$sysMem = MysqlTunerAnalyzer::readSystemMemory();
$analysis = MysqlTunerAnalyzer::analyze($globalStatus, $globalVars, $rawTables, $sysMem);
$elapsed = round((microtime(true) - $t0) * 1000, 1);

$meta = $analysis['meta'];
$m = $analysis['metrics'];
$findings = $analysis['findings'];
$tables = $analysis['tables'];
$sev = $meta['sev_counts'];
$healthScore = (int)$meta['health_score'];
$healthColor = $healthScore >= 85 ? '#059669' : ($healthScore >= 65 ? '#d97706' : '#dc2626');
$healthBg = $healthScore >= 85 ? '#ecfdf5' : ($healthScore >= 65 ? '#fffbeb' : '#fef2f2');
$healthBorder = $healthScore >= 85 ? '#a7f3d0' : ($healthScore >= 65 ? '#fde68a' : '#fecaca');
$healthLabel = $healthScore >= 85 ? 'Healthy' : ($healthScore >= 65 ? 'Needs Tuning' : 'Attention Required');

// Prepare ECharts datasets
$top10Tables = array_slice($tables, 0, 10);
$top10Rev = array_reverse($top10Tables);
$chartTableNames = array_map(static function ($t) { return $t['name']; }, $top10Rev);
$chartTableDataMb = array_map(static function ($t) { return round($t['data_bytes'] / 1048576, 2); }, $top10Rev);
$chartTableIdxMb = array_map(static function ($t) { return round($t['index_bytes'] / 1048576, 2); }, $top10Rev);
$chartTableFreeMb = array_map(static function ($t) { return round($t['free_bytes'] / 1048576, 2); }, $top10Rev);

$workloadData = [
    ['name' => 'SELECT', 'value' => (int)$m['com_select']],
    ['name' => 'INSERT', 'value' => (int)$m['com_insert']],
    ['name' => 'UPDATE', 'value' => (int)$m['com_update']],
    ['name' => 'DELETE', 'value' => (int)$m['com_delete']],
    ['name' => 'Other / Admin', 'value' => (int)$m['com_other']],
];

$memBarsLabels = [
    'InnoDB Buffer Pool',
    'Other Global Buffers',
    'Current Peak RAM',
    'Max Possible RAM',
];
$otherGlobalMb = round(max(0, $m['global_buffers'] - $m['bp_size']) / 1048576, 1);
$memBarsValues = [
    ['value' => round($m['bp_size'] / 1048576, 1), 'itemStyle' => ['color' => '#2563eb']],
    ['value' => $otherGlobalMb, 'itemStyle' => ['color' => '#7c3aed']],
    ['value' => round($m['current_peak_mem'] / 1048576, 1), 'itemStyle' => ['color' => '#059669']],
    ['value' => round($m['max_possible_mem'] / 1048576, 1), 'itemStyle' => ['color' => $m['max_mem_pct'] > 85 ? '#dc2626' : ($m['max_mem_pct'] > 70 ? '#f59e0b' : '#0284c7')]],
];
if ($m['sys_mem_total'] > 0) {
    $memBarsLabels[] = 'Host System RAM';
    $memBarsValues[] = ['value' => round($m['sys_mem_total'] / 1048576, 1), 'itemStyle' => ['color' => '#94a3b8']];
}

$tmpInMemPct = round(max(0.0, 100.0 - $m['tmp_disk_pct']), 1);
$effLabels = ['InnoDB Read Hit', 'Thread Cache Hit', 'In-Memory Tmp', 'Table Cache Hit', 'Buffer Pool Used'];
$effValsRaw = [$m['bp_hit_pct'], $m['thread_cache_hit_pct'], $tmpInMemPct, $m['table_cache_hit_pct'], $m['bp_used_pct']];
$effSeries = [];
foreach ($effValsRaw as $idx => $val) {
    if ($idx === 4) {
        // Buffer pool used: informational blue/green
        $col = $val > 95 ? '#f59e0b' : '#0284c7';
    } else {
        $col = $val >= 90 ? '#10b981' : ($val >= 75 ? '#f59e0b' : '#dc2626');
    }
    $effSeries[] = ['value' => $val, 'itemStyle' => ['color' => $col]];
}
?>

<style>
.mydb-wrap {
    max-width: 1400px;
    margin: 10px auto 36px auto;
    padding: 0 12px;
    box-sizing: border-box;
}
.mydb-hero {
    display: flex;
    justify-content: space-between;
    align-items: center;
    flex-wrap: wrap;
    gap: 16px;
    background: #ffffff;
    border: 1px solid #e2e8f0;
    border-radius: 12px;
    padding: 16px 22px;
    margin-bottom: 18px;
    box-shadow: 0 1px 3px rgba(0,0,0,0.04);
}
.mydb-hero-left {
    display: flex;
    align-items: center;
    gap: 14px;
}
.mydb-hero-icon {
    width: 46px;
    height: 46px;
    border-radius: 11px;
    background: linear-gradient(135deg, #0f766e 0%, #1d4ed8 100%);
    color: #fff;
    display: flex;
    align-items: center;
    justify-content: center;
    font-size: 22px;
    box-shadow: 0 2px 6px rgba(15, 118, 110, 0.25);
}
.mydb-hero-title {
    margin: 0;
    font-size: 19px;
    font-weight: 800;
    color: #0f172a;
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
}
.mydb-hero-sub {
    margin: 3px 0 0 0;
    font-size: 12px;
    color: #64748b;
}
.mydb-health-pill {
    display: inline-flex;
    align-items: center;
    gap: 10px;
    padding: 8px 14px;
    border-radius: 10px;
    border: 1px solid <?php echo $healthBorder; ?>;
    background: <?php echo $healthBg; ?>;
}
.mydb-health-score {
    font-size: 22px;
    font-weight: 800;
    color: <?php echo $healthColor; ?>;
    line-height: 1;
}
.mydb-sev-summary {
    display: flex;
    gap: 6px;
    align-items: center;
    flex-wrap: wrap;
}
.mydb-sev-chip {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    padding: 3px 8px;
    border-radius: 999px;
    font-size: 11px;
    font-weight: 700;
}
.chip-crit { background: #fee2e2; color: #991b1b; }
.chip-warn { background: #fef3c7; color: #92400e; }
.chip-info { background: #e0f2fe; color: #0369a1; }
.chip-ok   { background: #dcfce7; color: #166534; }

.mydb-kpi-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(205px, 1fr));
    gap: 12px;
    margin-bottom: 18px;
}
.mydb-kpi-card {
    background: #ffffff;
    border: 1px solid #e2e8f0;
    border-radius: 10px;
    padding: 14px 16px;
    box-shadow: 0 1px 2px rgba(0,0,0,0.04);
    display: flex;
    flex-direction: column;
    gap: 4px;
}
.mydb-kpi-label {
    font-size: 11px;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    color: #64748b;
    font-weight: 700;
}
.mydb-kpi-val {
    font-size: 21px;
    font-weight: 800;
    color: #0f172a;
    line-height: 1.2;
}
.mydb-kpi-sub {
    font-size: 11.5px;
    color: #64748b;
}

.mydb-charts-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(460px, 1fr));
    gap: 16px;
    margin-bottom: 20px;
}
@media (max-width: 600px) {
    .mydb-charts-grid { grid-template-columns: 1fr; }
}
.mydb-chart-card {
    background: #ffffff;
    border: 1px solid #e2e8f0;
    border-radius: 10px;
    padding: 14px 16px;
    box-shadow: 0 1px 2px rgba(0,0,0,0.04);
}
.mydb-chart-title {
    margin: 0 0 8px 0;
    font-size: 13.5px;
    font-weight: 700;
    color: #0f172a;
}

/* Main Tabbed Panel */
.mydb-panel {
    background: #ffffff;
    border: 1px solid #e2e8f0;
    border-radius: 12px;
    box-shadow: 0 1px 3px rgba(0,0,0,0.04);
    overflow: hidden;
}
.mydb-tabs-nav {
    display: flex;
    flex-wrap: wrap;
    gap: 4px;
    padding: 10px 16px 0 16px;
    background: #f8fafc;
    border-bottom: 1px solid #e2e8f0;
}
.mydb-tab-btn {
    padding: 9px 15px;
    border: 1px solid transparent;
    border-bottom: none;
    border-radius: 8px 8px 0 0;
    background: transparent;
    color: #475569;
    font-size: 12.5px;
    font-weight: 700;
    cursor: pointer;
    display: inline-flex;
    align-items: center;
    gap: 6px;
    margin-bottom: -1px;
}
.mydb-tab-btn:hover {
    color: #0f172a;
    background: #f1f5f9;
}
.mydb-tab-btn.active {
    background: #ffffff;
    color: #1d4ed8;
    border-color: #e2e8f0;
    border-bottom-color: #ffffff;
}
.mydb-tab-count {
    font-size: 11px;
    padding: 1px 6px;
    border-radius: 999px;
    background: #e2e8f0;
    color: #334155;
    font-weight: 700;
}
.mydb-tab-btn.active .mydb-tab-count {
    background: #dbeafe;
    color: #1d4ed8;
}
.mydb-tab-pane {
    display: none;
    padding: 18px 20px;
}
.mydb-tab-pane.active {
    display: block;
}

/* Findings Cards */
.mydb-filter-bar {
    display: flex;
    justify-content: space-between;
    align-items: center;
    flex-wrap: wrap;
    gap: 10px;
    margin-bottom: 14px;
}
.mydb-sev-filter {
    padding: 5px 11px;
    border-radius: 6px;
    border: 1px solid #cbd5e1;
    background: #ffffff;
    font-size: 12px;
    font-weight: 600;
    color: #334155;
    cursor: pointer;
}
.mydb-sev-filter.active {
    background: #1e293b;
    color: #ffffff;
    border-color: #1e293b;
}
.mydb-finding {
    border: 1px solid #e2e8f0;
    border-left: 4px solid #94a3b8;
    border-radius: 8px;
    padding: 12px 15px;
    margin-bottom: 10px;
    background: #ffffff;
}
.mydb-finding.sev-crit { border-left-color: #dc2626; background: #fef2f2; border-color: #fecaca; }
.mydb-finding.sev-warn { border-left-color: #f59e0b; background: #fffbeb; border-color: #fde68a; }
.mydb-finding.sev-info { border-left-color: #0284c7; background: #f0f9ff; border-color: #bae6fd; }
.mydb-finding.sev-ok   { border-left-color: #10b981; background: #f0fdf4; border-color: #bbf7d0; }
.mydb-finding-head {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
    margin-bottom: 4px;
}
.mydb-finding-title {
    font-size: 13.5px;
    font-weight: 700;
    color: #0f172a;
}
.mydb-finding-cat {
    font-size: 10.5px;
    font-weight: 700;
    text-transform: uppercase;
    padding: 2px 7px;
    border-radius: 4px;
    background: rgba(15, 23, 42, 0.08);
    color: #334155;
}
.mydb-finding-detail {
    font-size: 12.5px;
    color: #334155;
    line-height: 1.45;
}
.mydb-finding-action {
    margin-top: 6px;
    font-size: 12px;
    font-weight: 600;
    color: #0f172a;
    background: rgba(255, 255, 255, 0.72);
    border: 1px dashed rgba(15, 23, 42, 0.2);
    border-radius: 6px;
    padding: 6px 10px;
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
}

/* Suggested Config Box */
.mydb-cnf-box {
    margin-top: 18px;
    border: 1px solid #cbd5e1;
    border-radius: 10px;
    overflow: hidden;
    background: #0f172a;
    color: #e2e8f0;
}
.mydb-cnf-head {
    display: flex;
    justify-content: space-between;
    align-items: center;
    padding: 10px 14px;
    background: #1e293b;
    border-bottom: 1px solid #334155;
    font-size: 12.5px;
    font-weight: 700;
}
.mydb-cnf-pre {
    margin: 0;
    padding: 14px 16px;
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    font-size: 12px;
    line-height: 1.55;
    overflow-x: auto;
    color: #86efac;
}
.mydb-copy-btn {
    background: #2563eb;
    color: #ffffff;
    border: none;
    border-radius: 6px;
    padding: 5px 11px;
    font-size: 11.5px;
    font-weight: 700;
    cursor: pointer;
}
.mydb-copy-btn:hover { background: #1d4ed8; }

/* Tables & Search */
.mydb-search-input {
    padding: 6px 11px;
    border: 1px solid #cbd5e1;
    border-radius: 6px;
    font-size: 12.5px;
    min-width: 240px;
}
.mydb-table-scroll {
    overflow-x: auto;
    max-height: 540px;
    overflow-y: auto;
    border: 1px solid #e2e8f0;
    border-radius: 8px;
}
.mydb-eng-badge {
    display: inline-block;
    padding: 2px 7px;
    border-radius: 999px;
    font-size: 10.5px;
    font-weight: 700;
}
.eng-innodb { background: #dbeafe; color: #1d4ed8; }
.eng-myisam { background: #fef3c7; color: #b45309; }
.eng-other  { background: #f1f5f9; color: #475569; }
</style>

<div class="mydb-wrap">

  <!-- Hero Header -->
  <div class="mydb-hero">
    <div class="mydb-hero-left">
      <div class="mydb-hero-icon">🗄️</div>
      <div>
        <h1 class="mydb-hero-title">
          <?php echo htmlspecialchars($pageTitle); ?>
          <?php echo mw_new_badge('6.0.13'); ?>
        </h1>
        <p class="mydb-hero-sub">
          <strong><?php echo htmlspecialchars($meta['version']); ?></strong>
          <?php if ($meta['version_comment'] !== ''): ?> (<?php echo htmlspecialchars($meta['version_comment']); ?>)<?php endif; ?>
          &bull; Uptime: <strong><?php echo htmlspecialchars($meta['uptime_str']); ?></strong>
          &bull; Analyzed in <?php echo $elapsed; ?> ms
        </p>
      </div>
    </div>

    <div style="display:flex; align-items:center; gap:12px; flex-wrap:wrap;">
      <div class="mydb-sev-summary">
        <?php if ($sev['crit'] > 0): ?><span class="mydb-sev-chip chip-crit">✖ <?php echo $sev['crit']; ?> Critical</span><?php endif; ?>
        <?php if ($sev['warn'] > 0): ?><span class="mydb-sev-chip chip-warn">⚠ <?php echo $sev['warn']; ?> Warnings</span><?php endif; ?>
        <?php if ($sev['info'] > 0): ?><span class="mydb-sev-chip chip-info">ℹ <?php echo $sev['info']; ?> Info</span><?php endif; ?>
        <span class="mydb-sev-chip chip-ok">✔ <?php echo $sev['ok']; ?> OK</span>
      </div>

      <div class="mydb-health-pill" title="Overall MariaDB Health & Tuning Score (0–100)">
        <div class="mydb-health-score"><?php echo $healthScore; ?></div>
        <div>
          <div style="font-size:10.5px; text-transform:uppercase; font-weight:700; color:#64748b;">Health Score</div>
          <div style="font-size:12px; font-weight:700; color:<?php echo $healthColor; ?>;"><?php echo $healthLabel; ?></div>
        </div>
      </div>

      <a href="mysql_status.php" style="text-decoration:none; background:#1e293b; color:#fff; padding:8px 13px; border-radius:8px; font-size:12px; font-weight:700;">↻ Refresh</a>
    </div>
  </div>

  <!-- KPI Cards -->
  <div class="mydb-kpi-grid">
    <div class="mydb-kpi-card">
      <span class="mydb-kpi-label">Database Footprint</span>
      <span class="mydb-kpi-val" style="color:#0284c7;"><?php echo MysqlTunerAnalyzer::formatBytes($m['total_db_bytes']); ?></span>
      <span class="mydb-kpi-sub">Data <?php echo MysqlTunerAnalyzer::formatBytes($m['total_data_bytes']); ?> &bull; Idx <?php echo MysqlTunerAnalyzer::formatBytes($m['total_index_bytes']); ?> &bull; Free <?php echo MysqlTunerAnalyzer::formatBytes($m['total_free_bytes']); ?></span>
    </div>

    <div class="mydb-kpi-card">
      <span class="mydb-kpi-label">InnoDB Buffer Pool</span>
      <span class="mydb-kpi-val" style="color:<?php echo $m['bp_hit_pct'] >= 99 ? '#059669' : '#d97706'; ?>;"><?php echo $m['bp_hit_pct']; ?>% Hit</span>
      <span class="mydb-kpi-sub">Pool <?php echo MysqlTunerAnalyzer::formatBytes($m['bp_size']); ?> (<?php echo $m['bp_used_pct']; ?>% used) vs <?php echo MysqlTunerAnalyzer::formatBytes($m['total_innodb_bytes']); ?> InnoDB</span>
    </div>

    <div class="mydb-kpi-card">
      <span class="mydb-kpi-label">Max / Peak RAM Usage</span>
      <span class="mydb-kpi-val" style="color:<?php echo $m['max_mem_pct'] > 85 ? '#dc2626' : ($m['max_mem_pct'] > 70 ? '#d97706' : '#0f766e'); ?>;">
        <?php echo MysqlTunerAnalyzer::formatBytes($m['max_possible_mem']); ?>
      </span>
      <span class="mydb-kpi-sub">
        <?php echo $m['sys_mem_total'] > 0 ? ($m['max_mem_pct'] . '% max / ' . $m['current_mem_pct'] . '% peak of ' . MysqlTunerAnalyzer::formatBytes($m['sys_mem_total'])) : ('Peak: ' . MysqlTunerAnalyzer::formatBytes($m['current_peak_mem'])); ?>
      </span>
    </div>

    <div class="mydb-kpi-card">
      <span class="mydb-kpi-label">Query Throughput</span>
      <span class="mydb-kpi-val" style="color:#7c3aed;"><?php echo number_format($m['qps'], 2); ?> QPS</span>
      <span class="mydb-kpi-sub">Read <?php echo $m['read_pct']; ?>% / Write <?php echo $m['write_pct']; ?>% &bull; Slow: <strong><?php echo number_format($m['slow_queries']); ?></strong></span>
    </div>

    <div class="mydb-kpi-card">
      <span class="mydb-kpi-label">Connections</span>
      <span class="mydb-kpi-val" style="color:<?php echo $m['conn_usage_pct'] > 85 ? '#dc2626' : '#334155'; ?>;">
        <?php echo $m['threads_connected']; ?> <span style="font-size:13px; color:#64748b;">/ <?php echo $m['max_connections']; ?></span>
      </span>
      <span class="mydb-kpi-sub">Peak used: <strong><?php echo $m['max_used_connections']; ?></strong> (<?php echo $m['conn_usage_pct']; ?>%) &bull; Running: <?php echo $m['threads_running']; ?></span>
    </div>

    <div class="mydb-kpi-card">
      <span class="mydb-kpi-label">Cache &amp; Temp Health</span>
      <span class="mydb-kpi-val" style="color:<?php echo $m['tmp_disk_pct'] > 25 ? '#d97706' : '#059669'; ?>;"><?php echo $m['tmp_disk_pct']; ?>% Disk Tmp</span>
      <span class="mydb-kpi-sub">Thread Cache: <strong><?php echo $m['thread_cache_hit_pct']; ?>%</strong> &bull; Table Cache: <strong><?php echo $m['table_cache_hit_pct']; ?>%</strong></span>
    </div>
  </div>

  <!-- 2x2 ECharts Grid -->
  <div class="mydb-charts-grid">
    <div class="mydb-chart-card">
      <h4 class="mydb-chart-title">🧠 Memory Footprint vs Host System RAM (MB)</h4>
      <div id="mydbMemChart" style="width:100%; height:260px;"></div>
    </div>

    <div class="mydb-chart-card">
      <h4 class="mydb-chart-title">⚡ Engine Cache &amp; Buffer Efficiency (%)</h4>
      <div id="mydbEffChart" style="width:100%; height:260px;"></div>
    </div>

    <div class="mydb-chart-card">
      <h4 class="mydb-chart-title">🔄 Query Workload Mix (<?php echo number_format($m['questions']); ?> total queries)</h4>
      <div id="mydbWorkloadChart" style="width:100%; height:270px;"></div>
    </div>

    <div class="mydb-chart-card">
      <h4 class="mydb-chart-title">💾 Top 10 Tables by Footprint (Data / Index / Fragmented Free, MB)</h4>
      <div id="mydbTablesChart" style="width:100%; height:270px;"></div>
    </div>
  </div>

  <!-- Tabbed Details Panel -->
  <div class="mydb-panel">
    <div class="mydb-tabs-nav">
      <button type="button" class="mydb-tab-btn active" id="tabBtnTuner" onclick="switchMyDbTab('tuner')">
        🩺 Tuning Recommendations <span class="mydb-tab-count"><?php echo count($findings); ?></span>
      </button>
      <button type="button" class="mydb-tab-btn" id="tabBtnTables" onclick="switchMyDbTab('tables')">
        🗃️ Tables &amp; Storage <span class="mydb-tab-count"><?php echo count($tables); ?></span>
      </button>
      <button type="button" class="mydb-tab-btn" id="tabBtnProc" onclick="switchMyDbTab('proc')">
        ⚡ Active Processes <span class="mydb-tab-count"><?php echo count($processes); ?></span>
      </button>
      <button type="button" class="mydb-tab-btn" id="tabBtnVars" onclick="switchMyDbTab('vars')">
        ⚙️ Server Variables <span class="mydb-tab-count"><?php echo count($globalVars); ?></span>
      </button>
      <button type="button" class="mydb-tab-btn" id="tabBtnStatus" onclick="switchMyDbTab('status')">
        📈 Status Counters <span class="mydb-tab-count"><?php echo count($globalStatus); ?></span>
      </button>
    </div>

    <!-- TAB 1: MySQLTuner Recommendations -->
    <div class="mydb-tab-pane active" id="tabPaneTuner">
      <div class="mydb-filter-bar">
        <div style="display:flex; gap:6px; flex-wrap:wrap;">
          <button type="button" class="mydb-sev-filter active" onclick="filterFindings('all', this)">All (<?php echo count($findings); ?>)</button>
          <button type="button" class="mydb-sev-filter" onclick="filterFindings('crit', this)">✖ Critical (<?php echo $sev['crit']; ?>)</button>
          <button type="button" class="mydb-sev-filter" onclick="filterFindings('warn', this)">⚠ Warnings (<?php echo $sev['warn']; ?>)</button>
          <button type="button" class="mydb-sev-filter" onclick="filterFindings('info', this)">ℹ Info (<?php echo $sev['info']; ?>)</button>
          <button type="button" class="mydb-sev-filter" onclick="filterFindings('ok', this)">✔ OK (<?php echo $sev['ok']; ?>)</button>
        </div>
        <span style="font-size:11.5px; color:#64748b;">MySQLTuner-style diagnostics tailored for EFA-NG / MailWatch-NG appliances</span>
      </div>

      <div id="mydbFindingsList">
        <?php foreach ($findings as $f):
            $s = $f['severity'];
            $badgeLabel = $s === 'crit' ? 'CRIT' : ($s === 'warn' ? 'WARN' : ($s === 'info' ? 'INFO' : 'OK'));
            $chipCls = 'chip-' . $s;
        ?>
        <div class="mydb-finding sev-<?php echo htmlspecialchars($s); ?>" data-sev="<?php echo htmlspecialchars($s); ?>">
          <div class="mydb-finding-head">
            <span class="mydb-sev-chip <?php echo $chipCls; ?>">[<?php echo $badgeLabel; ?>]</span>
            <span class="mydb-finding-cat"><?php echo htmlspecialchars($f['category']); ?></span>
            <span class="mydb-finding-title"><?php echo htmlspecialchars($f['title']); ?></span>
          </div>
          <div class="mydb-finding-detail"><?php echo htmlspecialchars($f['detail']); ?></div>
          <?php if ($f['action'] !== ''): ?>
            <div class="mydb-finding-action">→ <?php echo htmlspecialchars($f['action']); ?></div>
          <?php endif; ?>
        </div>
        <?php endforeach; ?>
      </div>

      <?php if ($analysis['cnf_snippet'] !== ''): ?>
      <div class="mydb-cnf-box">
        <div class="mydb-cnf-head">
          <span>📝 Suggested Configuration Snippet (<code>/etc/my.cnf.d/99-efa-tuning.cnf</code>)</span>
          <button type="button" class="mydb-copy-btn" onclick="copyCnfSnippet(this)">📋 Copy Config</button>
        </div>
        <pre class="mydb-cnf-pre" id="mydbCnfPre"><?php echo htmlspecialchars($analysis['cnf_snippet']); ?></pre>
      </div>
      <?php else: ?>
      <div style="margin-top:14px; padding:14px 16px; border-radius:8px; background:#f0fdf4; border:1px solid #bbf7d0; color:#166534; font-size:13px;">
        <strong>✅ No urgent `my.cnf` changes recommended right now.</strong> Current MariaDB parameters match your observed workload well.
      </div>
      <?php endif; ?>
    </div>

    <!-- TAB 2: Tables & Storage -->
    <div class="mydb-tab-pane" id="tabPaneTables">
      <div class="mydb-filter-bar">
        <input type="search" class="mydb-search-input" placeholder="Filter table name or engine..." oninput="filterSimpleTable('mydbTablesTbl', this.value)">
        <button type="button" class="btn-report-export" onclick="exportTableToCSV(document.getElementById('mydbTablesTbl'), 'mysql_tables_<?php echo date('Ymd'); ?>.csv')">
          <span>⬇</span> Export CSV
        </button>
      </div>
      <div class="mydb-table-scroll">
        <table class="reportTable" id="mydbTablesTbl" style="width:100%;">
          <thead>
            <tr>
              <th>Table</th>
              <th>Engine</th>
              <th style="text-align:right;">Rows (est.)</th>
              <th style="text-align:right;">Data</th>
              <th style="text-align:right;">Index</th>
              <th style="text-align:right;">Total</th>
              <th style="text-align:right;">Free (Frag)</th>
              <th style="width:110px; text-align:center;">Frag %</th>
              <th>Collation</th>
            </tr>
          </thead>
          <tbody>
            <?php foreach ($tables as $t):
                $engCls = (strcasecmp($t['engine'], 'InnoDB') === 0) ? 'eng-innodb' : ((strcasecmp($t['engine'], 'MyISAM') === 0) ? 'eng-myisam' : 'eng-other');
                $fragCol = $t['frag_pct'] >= 25 ? '#dc2626' : ($t['frag_pct'] >= 10 ? '#f59e0b' : '#10b981');
            ?>
            <tr>
              <td style="font-family:monospace; font-weight:700; color:#0f172a;"><?php echo htmlspecialchars($t['name']); ?></td>
              <td><span class="mydb-eng-badge <?php echo $engCls; ?>"><?php echo htmlspecialchars($t['engine']); ?></span></td>
              <td style="text-align:right;"><?php echo number_format($t['rows']); ?></td>
              <td style="text-align:right;"><?php echo MysqlTunerAnalyzer::formatBytes($t['data_bytes']); ?></td>
              <td style="text-align:right;"><?php echo MysqlTunerAnalyzer::formatBytes($t['index_bytes']); ?></td>
              <td style="text-align:right; font-weight:700;"><?php echo MysqlTunerAnalyzer::formatBytes($t['total_bytes']); ?></td>
              <td style="text-align:right; color:<?php echo $t['free_bytes'] >= 10485760 ? '#d97706' : '#64748b'; ?>;"><?php echo MysqlTunerAnalyzer::formatBytes($t['free_bytes']); ?></td>
              <td style="text-align:center;">
                <div style="background:#f1f5f9; border-radius:4px; height:14px; position:relative; overflow:hidden;">
                  <div style="background:<?php echo $fragCol; ?>; height:100%; width:<?php echo min(100, $t['frag_pct']); ?>%;"></div>
                  <span style="position:absolute; inset:0; font-size:10px; font-weight:700; color:#1e293b; line-height:14px;"><?php echo $t['frag_pct']; ?>%</span>
                </div>
              </td>
              <td style="font-size:11.5px; color:#64748b;"><?php echo htmlspecialchars($t['collation'] ?: '—'); ?></td>
            </tr>
            <?php endforeach; ?>
          </tbody>
        </table>
      </div>
    </div>

    <!-- TAB 3: Active Processes -->
    <div class="mydb-tab-pane" id="tabPaneProc">
      <div class="mydb-filter-bar">
        <label style="display:inline-flex; align-items:center; gap:6px; font-size:12.5px; font-weight:600; color:#334155; cursor:pointer;">
          <input type="checkbox" id="hideSleepChk" onchange="toggleSleepProcs(this.checked)">
          Hide idle <code>Sleep</code> connections
        </label>
        <span style="font-size:11.5px; color:#64748b;">Long-running queries (&ge;5s) are highlighted</span>
      </div>
      <div class="mydb-table-scroll">
        <table class="reportTable" id="mydbProcTbl" style="width:100%;">
          <thead>
            <tr>
              <th style="text-align:right;">ID</th>
              <th>User</th>
              <th>Host</th>
              <th>DB</th>
              <th>Command</th>
              <th style="text-align:right;">Time (s)</th>
              <th>State</th>
              <th>SQL Info</th>
            </tr>
          </thead>
          <tbody>
            <?php foreach ($processes as $p):
                $cmd = (string)($p['Command'] ?? '');
                $tm = (int)($p['Time'] ?? 0);
                $isLong = ($cmd !== 'Sleep' && $tm >= 5);
            ?>
            <tr data-cmd="<?php echo htmlspecialchars(strtolower($cmd)); ?>" style="<?php echo $isLong ? 'background:#fef2f2;' : ''; ?>">
              <td style="text-align:right; font-family:monospace;"><?php echo htmlspecialchars((string)($p['Id'] ?? '')); ?></td>
              <td style="font-weight:600;"><?php echo htmlspecialchars((string)($p['User'] ?? '')); ?></td>
              <td style="font-size:11.5px; color:#475569;"><?php echo htmlspecialchars((string)($p['Host'] ?? '')); ?></td>
              <td style="font-family:monospace; font-size:11.5px;"><?php echo htmlspecialchars((string)($p['db'] ?? '—')); ?></td>
              <td><span class="mydb-eng-badge <?php echo $cmd === 'Sleep' ? 'eng-other' : 'eng-innodb'; ?>"><?php echo htmlspecialchars($cmd); ?></span></td>
              <td style="text-align:right; font-weight:<?php echo $isLong ? '800' : '600'; ?>; color:<?php echo $isLong ? '#dc2626' : '#334155'; ?>;"><?php echo number_format($tm); ?></td>
              <td style="font-size:11.5px; color:#475569;"><?php echo htmlspecialchars((string)($p['State'] ?? '—')); ?></td>
              <td style="font-family:monospace; font-size:11.5px; max-width:440px; word-break:break-word;"><?php echo htmlspecialchars((string)($p['Info'] ?? '—')); ?></td>
            </tr>
            <?php endforeach; ?>
          </tbody>
        </table>
      </div>
    </div>

    <!-- TAB 4: Server Variables -->
    <div class="mydb-tab-pane" id="tabPaneVars">
      <div class="mydb-filter-bar">
        <input type="search" class="mydb-search-input" placeholder="Search variable name or value (e.g. innodb, buffer, max_)..." oninput="filterSimpleTable('mydbVarsTbl', this.value)">
        <button type="button" class="btn-report-export" onclick="exportTableToCSV(document.getElementById('mydbVarsTbl'), 'mysql_variables_<?php echo date('Ymd'); ?>.csv')">
          <span>⬇</span> Export CSV
        </button>
      </div>
      <div class="mydb-table-scroll">
        <table class="reportTable" id="mydbVarsTbl" style="width:100%;">
          <thead>
            <tr>
              <th style="width:36%;">Variable Name</th>
              <th>Value</th>
            </tr>
          </thead>
          <tbody>
            <?php foreach ($globalVars as $vk => $vv): ?>
            <tr>
              <td style="font-family:monospace; font-weight:600; color:#0f172a;"><?php echo htmlspecialchars($vk); ?></td>
              <td style="font-family:monospace; font-size:12px; color:#334155; word-break:break-all;"><?php echo htmlspecialchars($vv); ?></td>
            </tr>
            <?php endforeach; ?>
          </tbody>
        </table>
      </div>
    </div>

    <!-- TAB 5: Status Counters -->
    <div class="mydb-tab-pane" id="tabPaneStatus">
      <div class="mydb-filter-bar">
        <input type="search" class="mydb-search-input" placeholder="Search status counter (e.g. Innodb, Threads, Created_tmp)..." oninput="filterSimpleTable('mydbStatusTbl', this.value)">
        <button type="button" class="btn-report-export" onclick="exportTableToCSV(document.getElementById('mydbStatusTbl'), 'mysql_status_<?php echo date('Ymd'); ?>.csv')">
          <span>⬇</span> Export CSV
        </button>
      </div>
      <div class="mydb-table-scroll">
        <table class="reportTable" id="mydbStatusTbl" style="width:100%;">
          <thead>
            <tr>
              <th style="width:36%;">Status Metric</th>
              <th>Value</th>
            </tr>
          </thead>
          <tbody>
            <?php foreach ($globalStatus as $sk => $sv): ?>
            <tr>
              <td style="font-family:monospace; font-weight:600; color:#0f172a;"><?php echo htmlspecialchars($sk); ?></td>
              <td style="font-family:monospace; font-size:12px; color:#334155; word-break:break-all;"><?php echo htmlspecialchars($sv); ?></td>
            </tr>
            <?php endforeach; ?>
          </tbody>
        </table>
      </div>
    </div>
  </div>
</div>

<script src="js/echarts.min.js"></script>
<script>
(function() {
    if (typeof echarts !== 'undefined') {
        var elMem = document.getElementById('mydbMemChart');
        if (elMem) {
            var cMem = echarts.init(elMem);
            cMem.setOption({
                tooltip: { trigger: 'axis', axisPointer: { type: 'shadow' }, valueFormatter: function(v) { return v + ' MB'; } },
                grid: { top: 12, left: 150, right: 32, bottom: 26 },
                xAxis: { type: 'value', name: 'MB', axisLabel: { fontSize: 10.5 } },
                yAxis: { type: 'category', data: <?php echo json_encode($memBarsLabels); ?>, axisLabel: { fontSize: 11 } },
                series: [{
                    type: 'bar',
                    barMaxWidth: 24,
                    label: { show: true, position: 'right', formatter: '{c} MB', fontSize: 10.5, color: '#334155' },
                    data: <?php echo json_encode($memBarsValues); ?>
                }]
            });
            window.addEventListener('resize', function() { cMem.resize(); });
        }

        var elEff = document.getElementById('mydbEffChart');
        if (elEff) {
            var cEff = echarts.init(elEff);
            cEff.setOption({
                tooltip: { trigger: 'axis', axisPointer: { type: 'shadow' }, valueFormatter: function(v) { return v + '%'; } },
                grid: { top: 12, left: 135, right: 40, bottom: 26 },
                xAxis: { type: 'value', min: 0, max: 100, axisLabel: { formatter: '{value}%', fontSize: 10.5 } },
                yAxis: { type: 'category', data: <?php echo json_encode($effLabels); ?>, axisLabel: { fontSize: 11 } },
                series: [{
                    type: 'bar',
                    barMaxWidth: 24,
                    label: { show: true, position: 'right', formatter: '{c}%', fontSize: 10.5, fontWeight: 700, color: '#1e293b' },
                    data: <?php echo json_encode($effSeries); ?>
                }]
            });
            window.addEventListener('resize', function() { cEff.resize(); });
        }

        var elWork = document.getElementById('mydbWorkloadChart');
        if (elWork) {
            var cWork = echarts.init(elWork);
            cWork.setOption({
                tooltip: { trigger: 'item', formatter: '{b}<br/><strong>{c}</strong> ({d}%)' },
                legend: { bottom: 0, textStyle: { fontSize: 11 } },
                color: ['#2563eb', '#10b981', '#f59e0b', '#ef4444', '#94a3b8'],
                series: [{
                    name: 'Queries',
                    type: 'pie',
                    radius: ['44%', '72%'],
                    center: ['50%', '44%'],
                    itemStyle: { borderRadius: 4, borderColor: '#fff', borderWidth: 2 },
                    label: { show: false },
                    data: <?php echo json_encode($workloadData); ?>
                }]
            });
            window.addEventListener('resize', function() { cWork.resize(); });
        }

        var elTbl = document.getElementById('mydbTablesChart');
        if (elTbl) {
            var cTbl = echarts.init(elTbl);
            cTbl.setOption({
                tooltip: { trigger: 'axis', axisPointer: { type: 'shadow' } },
                legend: { bottom: 0, textStyle: { fontSize: 11 } },
                grid: { top: 10, left: 150, right: 20, bottom: 36 },
                xAxis: { type: 'value', name: 'MB', axisLabel: { fontSize: 10.5 } },
                yAxis: { type: 'category', data: <?php echo json_encode($chartTableNames); ?>, axisLabel: { fontSize: 10.5, fontFamily: 'monospace' } },
                series: [
                    { name: 'Data (MB)', type: 'bar', stack: 'sz', itemStyle: { color: '#2563eb' }, data: <?php echo json_encode($chartTableDataMb); ?> },
                    { name: 'Index (MB)', type: 'bar', stack: 'sz', itemStyle: { color: '#7c3aed' }, data: <?php echo json_encode($chartTableIdxMb); ?> },
                    { name: 'Free / Frag (MB)', type: 'bar', stack: 'sz', itemStyle: { color: '#f59e0b' }, data: <?php echo json_encode($chartTableFreeMb); ?> }
                ]
            });
            window.addEventListener('resize', function() { cTbl.resize(); });
        }
    }

    window.switchMyDbTab = function(tab) {
        var map = {
            tuner:  ['tabBtnTuner',  'tabPaneTuner'],
            tables: ['tabBtnTables', 'tabPaneTables'],
            proc:   ['tabBtnProc',   'tabPaneProc'],
            vars:   ['tabBtnVars',   'tabPaneVars'],
            status: ['tabBtnStatus', 'tabPaneStatus']
        };
        Object.keys(map).forEach(function(k) {
            var btn = document.getElementById(map[k][0]);
            var pane = document.getElementById(map[k][1]);
            if (btn) btn.classList.toggle('active', k === tab);
            if (pane) pane.classList.toggle('active', k === tab);
        });
    };

    window.filterFindings = function(sev, btn) {
        document.querySelectorAll('.mydb-sev-filter').forEach(function(b) { b.classList.remove('active'); });
        if (btn) btn.classList.add('active');
        document.querySelectorAll('#mydbFindingsList .mydb-finding').forEach(function(el) {
            el.style.display = (sev === 'all' || el.getAttribute('data-sev') === sev) ? '' : 'none';
        });
    };

    window.filterSimpleTable = function(tableId, q) {
        var term = (q || '').toLowerCase().trim();
        var rows = document.querySelectorAll('#' + tableId + ' tbody tr');
        rows.forEach(function(tr) {
            tr.style.display = (!term || tr.textContent.toLowerCase().indexOf(term) !== -1) ? '' : 'none';
        });
    };

    window.toggleSleepProcs = function(hideSleep) {
        document.querySelectorAll('#mydbProcTbl tbody tr').forEach(function(tr) {
            var isSleep = tr.getAttribute('data-cmd') === 'sleep';
            tr.style.display = (hideSleep && isSleep) ? 'none' : '';
        });
    };

    window.copyCnfSnippet = function(btn) {
        var pre = document.getElementById('mydbCnfPre');
        if (!pre) return;
        var txt = pre.textContent || '';
        var done = function() {
            var orig = btn.textContent;
            btn.textContent = '✅ Copied!';
            setTimeout(function() { btn.textContent = orig; }, 1800);
        };
        if (navigator.clipboard && window.isSecureContext) {
            navigator.clipboard.writeText(txt).then(done);
        } else {
            var ta = document.createElement('textarea');
            ta.value = txt;
            document.body.appendChild(ta);
            ta.select();
            document.execCommand('copy');
            document.body.removeChild(ta);
            done();
        }
    };
})();
</script>

<?php
html_end();
dbclose();
