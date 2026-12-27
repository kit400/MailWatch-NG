<?php

/*
 * MailWatch for MailScanner
 * Copyright (C) 2003-2026 MailWatch Team
 *
 * Modern SpamAssassin Rule Hits Report
 */

require_once __DIR__ . '/filter.inc.php';
require_once __DIR__ . '/functions.php';

// Authentication checking
require __DIR__ . '/login.function.php';

$reportTitle = __('sarulehits37', false) ?: 'SpamAssassin Rule Hits';
$filter = html_start($reportTitle, 0, false, true);

// Sorting & view filters
$sort = isset($_GET['sort']) ? deepSanitizeInput($_GET['sort'], 'url') : 'total';
$validSorts = ['total', 'spam', 'ham', 'precision', 'score'];
if (!in_array($sort, $validSorts, true)) {
    $sort = 'total';
}

$view = isset($_GET['view']) ? deepSanitizeInput($_GET['view'], 'url') : 'all';
$validViews = ['all', 'positive', 'negative', 'high_precision'];
if (!in_array($view, $validViews, true)) {
    $view = 'all';
}

$t0 = microtime(true);
$filterSql = $filter->CreateSQL();
$spamCond = MailWatchMetrics::sqlSpam();

// 1. Preload all SA rule descriptions in a single query (eliminates N+1 DB lookups)
$descMap = [];
$descRes = dbquery('SELECT rule, rule_desc FROM sa_rules');
if ($descRes) {
    while ($dr = $descRes->fetch_row()) {
        $descMap[strtoupper((string)$dr[0])] = (string)$dr[1];
    }
}

// 2. Fetch SpamAssassin reports matching active filter
$sql = "
SELECT
  spamreport,
  CASE WHEN {$spamCond} THEN 1 ELSE 0 END AS is_spam_flag
FROM maillog
WHERE spamreport IS NOT NULL
  AND spamreport != ''
  AND spamreport LIKE '%SpamAssassin (%'
{$filterSql}
";
$result = dbquery($sql);

$saRules = [];
$analyzedMsgs = 0;
$analyzedSpam = 0;
$analyzedHam = 0;
$totalRuleHits = 0;

if ($result) {
    while ($row = $result->fetch_assoc()) {
        $isSpam = !empty($row['is_spam_flag']);
        $analyzedMsgs++;
        if ($isSpam) {
            $analyzedSpam++;
        } else {
            $analyzedHam++;
        }

        if (!preg_match('/SpamAssassin \((.+?)\)/i', (string)$row['spamreport'], $m)) {
            continue;
        }
        $parts = explode(', ', $m[1]);
        foreach ($parts as $token) {
            $token = trim($token);
            if ($token === '' || $token === 'cached' || $token === 'not cached') {
                continue;
            }
            if (strpos($token, 'score=') === 0 || strpos($token, 'required ') === 0 || strpos($token, 'autolearn=') === 0) {
                continue;
            }
            if (preg_match('/^([A-Za-z0-9_.\-]+)\s+(-?\d+(?:\.\d+)?)$/', $token, $rm)) {
                $ruleName = $rm[1];
                $ruleScore = (float)$rm[2];
            } elseif (preg_match('/^([A-Za-z0-9_.\-]+)$/', $token, $rm)) {
                $ruleName = $rm[1];
                $ruleScore = 0.0;
            } else {
                continue;
            }

            if (!isset($saRules[$ruleName])) {
                $upper = strtoupper($ruleName);
                $saRules[$ruleName] = [
                    'rule' => $ruleName,
                    'desc' => $descMap[$upper] ?? '',
                    'score_sum' => 0.0,
                    'score_last' => $ruleScore,
                    'total' => 0,
                    'spam' => 0,
                    'ham' => 0,
                ];
            }
            $saRules[$ruleName]['total']++;
            $saRules[$ruleName]['score_sum'] += $ruleScore;
            $saRules[$ruleName]['score_last'] = $ruleScore;
            if ($isSpam) {
                $saRules[$ruleName]['spam']++;
            } else {
                $saRules[$ruleName]['ham']++;
            }
            $totalRuleHits++;
        }
    }
}

// Compute derived metrics
$positiveCount = 0;
$negativeCount = 0;
$topSpamRule = null;
$topHamRule = null;

foreach ($saRules as $name => &$item) {
    $tot = $item['total'];
    $item['score'] = $tot > 0 ? round($item['score_sum'] / $tot, 2) : 0.0;
    $item['spam_pct'] = $tot > 0 ? round(($item['spam'] / $tot) * 100, 1) : 0.0;
    $item['ham_pct'] = $tot > 0 ? round(($item['ham'] / $tot) * 100, 1) : 0.0;

    if ($item['score'] > 0) {
        $positiveCount++;
        if ($topSpamRule === null || $item['spam'] > $topSpamRule['spam']) {
            $topSpamRule = $item;
        }
    } elseif ($item['score'] < 0) {
        $negativeCount++;
        if ($topHamRule === null || $item['ham'] > $topHamRule['ham']) {
            $topHamRule = $item;
        }
    }
}
unset($item);

// Build chart datasets BEFORE view filtering
$allList = array_values($saRules);

// Chart 1: Top 15 by total hits
$byTotal = $allList;
usort($byTotal, static function ($a, $b) {
    return $b['total'] <=> $a['total'];
});
$top15 = array_slice($byTotal, 0, 15);
$c1Labels = [];
$c1Spam = [];
$c1Ham = [];
foreach (array_reverse($top15) as $r) {
    $c1Labels[] = $r['rule'];
    $c1Spam[] = $r['spam'];
    $c1Ham[] = $r['ham'];
}

// Chart 2: Top 12 high-precision spam rules (score > 0, spam_pct >= 85%, total >= 5)
$highPrec = array_values(array_filter($allList, static function ($r) {
    return $r['score'] > 0 && $r['spam_pct'] >= 85.0 && $r['total'] >= 5;
}));
usort($highPrec, static function ($a, $b) {
    return $b['spam'] <=> $a['spam'];
});
$top12Prec = array_slice($highPrec, 0, 12);
$c2Labels = [];
$c2Spam = [];
$c2Ham = [];
foreach (array_reverse($top12Prec) as $r) {
    $c2Labels[] = $r['rule'];
    $c2Spam[] = $r['spam'];
    $c2Ham[] = $r['ham'];
}

// Apply view filter for table
$filteredList = array_values(array_filter($allList, static function ($r) use ($view) {
    if ($view === 'positive') {
        return $r['score'] > 0;
    }
    if ($view === 'negative') {
        return $r['score'] < 0;
    }
    if ($view === 'high_precision') {
        return $r['score'] > 0 && $r['spam_pct'] >= 85.0 && $r['total'] >= 5;
    }
    return true;
}));

// Apply sorting
usort($filteredList, static function ($a, $b) use ($sort) {
    switch ($sort) {
        case 'spam':
            return ($b['spam'] <=> $a['spam']) ?: ($b['total'] <=> $a['total']);
        case 'ham':
            return ($b['ham'] <=> $a['ham']) ?: ($b['total'] <=> $a['total']);
        case 'precision':
            return ($b['spam_pct'] <=> $a['spam_pct']) ?: ($b['spam'] <=> $a['spam']);
        case 'score':
            return ($b['score'] <=> $a['score']) ?: ($b['total'] <=> $a['total']);
        case 'total':
        default:
            return ($b['total'] <=> $a['total']) ?: ($b['spam'] <=> $a['spam']);
    }
});

$elapsed = round(microtime(true) - $t0, 3);
$avgHitsPerMsg = $analyzedMsgs > 0 ? round($totalRuleHits / $analyzedMsgs, 1) : 0.0;
$spamShare = $analyzedMsgs > 0 ? round(($analyzedSpam / $analyzedMsgs) * 100, 1) : 0.0;
$exportFileName = 'sa_rule_hits_' . $view . '_' . date('Ymd') . '.csv';
?>

<style>
.sa-kpi-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
    gap: 12px;
    margin: 10px 0 18px 0;
}
.sa-kpi-card {
    background: var(--bg-card, #ffffff);
    border: 1px solid var(--border-color, #e2e8f0);
    border-radius: 10px;
    padding: 14px 16px;
    box-shadow: 0 1px 2px rgba(0, 0, 0, 0.04);
    display: flex;
    flex-direction: column;
    gap: 4px;
}
.sa-kpi-label {
    font-size: 11px;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    color: var(--text-muted, #64748b);
    font-weight: 600;
}
.sa-kpi-val {
    font-size: 20px;
    font-weight: 700;
    color: var(--text-primary, #0f172a);
    line-height: 1.25;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
}
.sa-kpi-sub {
    font-size: 11.5px;
    color: var(--text-muted, #64748b);
}
.sa-charts-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(430px, 1fr));
    gap: 16px;
    margin-bottom: 18px;
}
.sa-chart-card {
    background: var(--bg-card, #ffffff);
    border: 1px solid var(--border-color, #e2e8f0);
    border-radius: 10px;
    padding: 14px 16px;
    box-shadow: 0 1px 2px rgba(0, 0, 0, 0.04);
}
.sa-chart-title {
    font-size: 13.5px;
    font-weight: 700;
    color: var(--text-primary, #0f172a);
    margin: 0 0 10px 0;
}
.sa-rule-badge {
    display: inline-block;
    background: #f1f5f9;
    color: #1e293b;
    border: 1px solid #e2e8f0;
    padding: 2px 7px;
    border-radius: 4px;
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    font-size: 11.5px;
    font-weight: 600;
}
.sa-rule-badge-pos {
    background: #fef2f2;
    color: #991b1b;
    border-color: #fecaca;
}
.sa-rule-badge-neg {
    background: #ecfdf5;
    color: #065f46;
    border-color: #a7f3d0;
}
.sa-score-pill {
    display: inline-block;
    padding: 2px 7px;
    border-radius: 999px;
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    font-size: 11px;
    font-weight: 700;
}
.sa-score-pos { background: #fee2e2; color: #b91c1c; }
.sa-score-neg { background: #dcfce7; color: #15803d; }
.sa-score-zero { background: #f1f5f9; color: #64748b; }
.sa-search-input {
    padding: 5px 10px;
    border: 1px solid #cbd5e1;
    border-radius: 6px;
    font-size: 12px;
    width: 230px;
    background: var(--bg-input, #ffffff);
    color: var(--text-primary, #0f172a);
}
</style>

<!-- Header Control Bar -->
<div class="report-controls-bar" style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:10px; margin:10px 0 14px 0; background:#fff; padding:12px 16px; border-radius:8px; border:1px solid #e2e8f0; box-shadow:0 1px 2px rgba(0,0,0,0.04);">
  <div style="font-weight:700; color:#1e293b; font-size:14px; display:flex; align-items:center; gap:8px;">
    <span>⚡ <?php echo htmlspecialchars($reportTitle); ?></span>
    <span style="font-size:11.5px; color:#64748b; font-weight:normal;">
      (<?php echo number_format($analyzedMsgs); ?> messages &bull; <?php echo number_format(count($saRules)); ?> unique rules &bull; <?php echo $elapsed; ?>s)
    </span>
  </div>
  <div style="display:flex; gap:10px; align-items:center; flex-wrap:wrap;">
    <div style="display:flex; gap:4px; align-items:center; background:#f8fafc; padding:2px; border-radius:6px; border:1px solid #e2e8f0;">
      <?php
      $views = [
          'all' => 'All Rules',
          'positive' => 'Spam (+)',
          'negative' => 'Ham (-)',
          'high_precision' => 'High Precision (≥85%)',
      ];
      foreach ($views as $vKey => $vLabel) {
          $st = ($view === $vKey) ? 'background:#0f172a; color:#fff;' : 'color:#64748b;';
          echo '<a href="?view=' . htmlspecialchars($vKey) . '&amp;sort=' . htmlspecialchars($sort) . '" style="text-decoration:none; padding:3px 9px; border-radius:4px; font-size:11px; font-weight:600; ' . $st . '">' . htmlspecialchars($vLabel) . '</a>';
      }
      ?>
    </div>
    <div style="display:flex; gap:4px; align-items:center;">
      <span style="font-size:11px; color:#64748b;">Sort:</span>
      <?php
      $sorts = [
          'total' => 'Total',
          'spam' => 'Spam',
          'ham' => 'Ham',
          'precision' => 'Precision %',
          'score' => 'Score',
      ];
      foreach ($sorts as $sKey => $sLabel) {
          $st = ($sort === $sKey) ? 'background:#2563eb; color:#fff;' : 'background:#f1f5f9; color:#475569;';
          echo '<a href="?view=' . htmlspecialchars($view) . '&amp;sort=' . htmlspecialchars($sKey) . '" style="text-decoration:none; padding:4px 9px; border-radius:6px; font-size:11px; font-weight:600; ' . $st . '">' . htmlspecialchars($sLabel) . '</a>';
      }
      ?>
    </div>
  </div>
</div>

<!-- KPI Summary Cards -->
<div class="sa-kpi-grid">
  <div class="sa-kpi-card">
    <span class="sa-kpi-label">Analyzed Messages</span>
    <span class="sa-kpi-val" style="color:#0284c7;"><?php echo number_format($analyzedMsgs); ?></span>
    <span class="sa-kpi-sub"><?php echo number_format($analyzedSpam); ?> spam (<?php echo $spamShare; ?>%) / <?php echo number_format($analyzedHam); ?> ham</span>
  </div>

  <div class="sa-kpi-card">
    <span class="sa-kpi-label">Unique SA Rules Triggered</span>
    <span class="sa-kpi-val" style="color:#334155;"><?php echo number_format(count($saRules)); ?></span>
    <span class="sa-kpi-sub"><?php echo number_format($positiveCount); ?> positive (+) &bull; <?php echo number_format($negativeCount); ?> negative (-)</span>
  </div>

  <div class="sa-kpi-card">
    <span class="sa-kpi-label">Total Rule Hits</span>
    <span class="sa-kpi-val" style="color:#7c3aed;"><?php echo number_format($totalRuleHits); ?></span>
    <span class="sa-kpi-sub">Avg <?php echo $avgHitsPerMsg; ?> rules per message</span>
  </div>

  <div class="sa-kpi-card">
    <span class="sa-kpi-label">Top Spam Rule (+)</span>
    <span class="sa-kpi-val" style="color:#dc2626; font-size:15px; font-family:monospace;" title="<?php echo $topSpamRule ? htmlspecialchars($topSpamRule['rule']) : ''; ?>">
      <?php echo $topSpamRule ? htmlspecialchars($topSpamRule['rule']) : '—'; ?>
    </span>
    <span class="sa-kpi-sub">
      <?php echo $topSpamRule ? (number_format($topSpamRule['spam']) . ' spam hits (' . $topSpamRule['spam_pct'] . '% precision, +' . number_format($topSpamRule['score'], 2) . ')') : 'No data'; ?>
    </span>
  </div>

  <div class="sa-kpi-card">
    <span class="sa-kpi-label">Top Ham Shield Rule (-)</span>
    <span class="sa-kpi-val" style="color:#059669; font-size:15px; font-family:monospace;" title="<?php echo $topHamRule ? htmlspecialchars($topHamRule['rule']) : ''; ?>">
      <?php echo $topHamRule ? htmlspecialchars($topHamRule['rule']) : '—'; ?>
    </span>
    <span class="sa-kpi-sub">
      <?php echo $topHamRule ? (number_format($topHamRule['ham']) . ' ham hits (' . $topHamRule['ham_pct'] . '% ham, ' . number_format($topHamRule['score'], 2) . ')') : 'No data'; ?>
    </span>
  </div>
</div>

<!-- Charts Row -->
<?php if (!empty($allList)): ?>
<div class="sa-charts-grid">
  <div class="sa-chart-card">
    <h4 class="sa-chart-title">📊 Top 15 Most Triggered SpamAssassin Rules (Spam vs Ham)</h4>
    <div id="saTopRulesChart" style="width:100%; height:360px;"></div>
  </div>
  <div class="sa-chart-card">
    <h4 class="sa-chart-title">🎯 Top 12 High-Precision Spam Rules (≥85% Spam, Score &gt; 0)</h4>
    <div id="saHighPrecChart" style="width:100%; height:360px;"></div>
  </div>
</div>

<script src="js/echarts.min.js"></script>
<script>
(function() {
    if (typeof echarts === 'undefined') return;

    var el1 = document.getElementById('saTopRulesChart');
    if (el1) {
        var c1 = echarts.init(el1);
        c1.setOption({
            tooltip: { trigger: 'axis', axisPointer: { type: 'shadow' } },
            legend: { bottom: 0, textStyle: { fontSize: 11 } },
            grid: { top: 10, left: 175, right: 18, bottom: 38 },
            xAxis: { type: 'value', axisLabel: { fontSize: 10 } },
            yAxis: {
                type: 'category',
                data: <?php echo json_encode($c1Labels); ?>,
                axisLabel: { fontSize: 10.5, fontFamily: 'monospace' }
            },
            series: [
                { name: 'Spam', type: 'bar', stack: 'tot', itemStyle: { color: '#dc2626' }, data: <?php echo json_encode($c1Spam); ?> },
                { name: 'Ham', type: 'bar', stack: 'tot', itemStyle: { color: '#10b981' }, data: <?php echo json_encode($c1Ham); ?> }
            ]
        });
        window.addEventListener('resize', function() { c1.resize(); });
    }

    var el2 = document.getElementById('saHighPrecChart');
    if (el2) {
        var c2 = echarts.init(el2);
        c2.setOption({
            tooltip: { trigger: 'axis', axisPointer: { type: 'shadow' } },
            legend: { bottom: 0, textStyle: { fontSize: 11 } },
            grid: { top: 10, left: 175, right: 18, bottom: 38 },
            xAxis: { type: 'value', axisLabel: { fontSize: 10 } },
            yAxis: {
                type: 'category',
                data: <?php echo json_encode($c2Labels); ?>,
                axisLabel: { fontSize: 10.5, fontFamily: 'monospace' }
            },
            series: [
                { name: 'Spam', type: 'bar', stack: 'hp', itemStyle: { color: '#ea580c' }, data: <?php echo json_encode($c2Spam); ?> },
                { name: 'Ham', type: 'bar', stack: 'hp', itemStyle: { color: '#94a3b8' }, data: <?php echo json_encode($c2Ham); ?> }
            ]
        });
        window.addEventListener('resize', function() { c2.resize(); });
    }
})();
</script>
<?php endif; ?>

<!-- Rules Table -->
<?php if (empty($filteredList)): ?>
  <p class="center" style="padding:24px; color:#64748b;"><?php echo __('nodata64', false) ?: 'No SpamAssassin rule hits matched the current filter.'; ?></p>
<?php else: ?>
<div class="report-table-wrapper">
  <div class="report-table-toolbar" style="flex-wrap:wrap; gap:8px;">
    <div class="report-table-toolbar-title">
      <span>📋</span> <?php echo htmlspecialchars($reportTitle); ?>
      <span class="report-table-toolbar-count" id="saRuleVisibleCount">(<?php echo number_format(count($filteredList)); ?> rules)</span>
    </div>
    <div style="display:flex; gap:8px; align-items:center; flex-wrap:wrap;">
      <input type="search" id="saRuleSearch" class="sa-search-input" placeholder="🔍 Filter rule name or description..." oninput="filterSaRulesTable(this.value)">
      <button type="button" class="btn-report-export" onclick="exportTableToCSV(document.getElementById('saRulesTable'), '<?php echo htmlspecialchars($exportFileName); ?>')">
        <span>⬇</span> <?php echo __('export_csv', false) ?: 'Export CSV'; ?>
      </button>
    </div>
  </div>
  <table class="reportTable" id="saRulesTable">
    <thead>
      <tr>
        <th style="width:46px; text-align:center;">#</th>
        <th><?php echo __('rule37', false) ?: 'Rule'; ?></th>
        <th><?php echo __('desc37', false) ?: 'Description'; ?></th>
        <th style="width:82px; text-align:right;"><?php echo __('score37', false) ?: 'Score'; ?></th>
        <th style="width:92px; text-align:right;"><?php echo __('total37', false) ?: 'Total'; ?></th>
        <th style="width:92px; text-align:right;"><?php echo __('spam37', false) ?: 'Spam'; ?></th>
        <th style="width:135px; text-align:center;">Spam Precision</th>
        <th style="width:92px; text-align:right;"><?php echo __('ham37', false) ?: 'Ham'; ?></th>
        <th style="width:68px; text-align:right;">Ham %</th>
      </tr>
    </thead>
    <tbody>
      <?php
      $rank = 1;
      foreach ($filteredList as $r):
          $sc = $r['score'];
          $ruleCls = 'sa-rule-badge';
          $scoreCls = 'sa-score-pill sa-score-zero';
          if ($sc > 0) {
              $ruleCls .= ' sa-rule-badge-pos';
              $scoreCls = 'sa-score-pill sa-score-pos';
          } elseif ($sc < 0) {
              $ruleCls .= ' sa-rule-badge-neg';
              $scoreCls = 'sa-score-pill sa-score-neg';
          }

          $barColor = '#0284c7';
          if ($r['spam_pct'] >= 85) {
              $barColor = '#dc2626';
          } elseif ($r['spam_pct'] >= 50) {
              $barColor = '#f59e0b';
          } elseif ($sc < 0) {
              $barColor = '#10b981';
          }
          $descText = $r['desc'] !== '' ? $r['desc'] : '—';
      ?>
      <tr data-search="<?php echo htmlspecialchars(strtolower($r['rule'] . ' ' . $descText), ENT_QUOTES); ?>">
        <td style="text-align:center; font-weight:600; color:#64748b;"><?php echo $rank++; ?></td>
        <td><a href="<?php echo mw_drilldown_url('spamreport', 'LIKE', $r['rule'] . ' '); ?>" class="<?php echo $ruleCls; ?>" style="text-decoration:none;" title="Inspect messages matching <?php echo htmlspecialchars($r['rule']); ?>"><?php echo htmlspecialchars($r['rule']); ?></a></td>
        <td style="font-size:12px; color:#334155;"><?php echo htmlspecialchars($descText); ?></td>
        <td style="text-align:right;">
          <span class="<?php echo $scoreCls; ?>"><?php echo ($sc > 0 ? '+' : '') . sprintf('%.2f', $sc); ?></span>
        </td>
        <td style="text-align:right; font-weight:700; color:#0f172a;"><?php echo number_format($r['total']); ?></td>
        <td style="text-align:right; color:#dc2626; font-weight:600;"><?php echo number_format($r['spam']); ?></td>
        <td style="text-align:center;">
          <div style="background:#f1f5f9; border-radius:4px; height:15px; width:100%; position:relative; overflow:hidden;">
            <div style="background:<?php echo $barColor; ?>; height:100%; width:<?php echo min(100, $r['spam_pct']); ?>%; border-radius:4px;"></div>
            <span style="position:absolute; top:0; left:0; right:0; font-size:10px; font-weight:700; color:#1e293b; line-height:15px;"><?php echo $r['spam_pct']; ?>%</span>
          </div>
        </td>
        <td style="text-align:right; color:#059669;"><?php echo number_format($r['ham']); ?></td>
        <td style="text-align:right; color:#64748b; font-size:11.5px;"><?php echo $r['ham_pct']; ?>%</td>
      </tr>
      <?php endforeach; ?>
    </tbody>
  </table>
</div>

<script>
function filterSaRulesTable(q) {
    var term = (q || '').trim().toLowerCase();
    var rows = document.querySelectorAll('#saRulesTable tbody tr');
    var shown = 0;
    for (var i = 0; i < rows.length; i++) {
        var hay = rows[i].getAttribute('data-search') || '';
        var match = (term === '' || hay.indexOf(term) !== -1);
        rows[i].style.display = match ? '' : 'none';
        if (match) shown++;
    }
    var cnt = document.getElementById('saRuleVisibleCount');
    if (cnt) cnt.textContent = '(' + shown.toLocaleString() + ' rules)';
}
</script>
<?php endif; ?>

<?php
html_end();
dbclose();
