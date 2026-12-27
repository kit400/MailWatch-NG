<?php

/*
 * MailWatch for MailScanner
 * Copyright (C) 2003-2026 MailWatch Team
 *
 * DNSBL / RBL / URIBL / DNSWL Effectiveness Report
 */

require_once __DIR__ . '/filter.inc.php';
require_once __DIR__ . '/functions.php';

// Authentication checking
require __DIR__ . '/login.function.php';

$reportTitle = __('dnsblstats14', false) ?: 'DNSBL / RBL Effectiveness';
$filter = html_start($reportTitle, 0, false, true);

// Category & sort filters
$catFilter = isset($_GET['cat']) ? deepSanitizeInput($_GET['cat'], 'url') : 'all';
$validCats = ['all', 'ip_rbl', 'uribl', 'custom', 'dnswl'];
if (!in_array($catFilter, $validCats, true)) {
    $catFilter = 'all';
}

$sort = isset($_GET['sort']) ? deepSanitizeInput($_GET['sort'], 'url') : 'spam';
$validSorts = ['spam', 'total', 'decisive', 'solo', 'precision', 'score'];
if (!in_array($sort, $validSorts, true)) {
    $sort = 'spam';
}

$msgView = isset($_GET['view']) ? deepSanitizeInput($_GET['view'], 'url') : 'all';
$validMsgViews = ['all', 'decisive', 'custom', 'uribl', 'ham'];
if (!in_array($msgView, $validMsgViews, true)) {
    $msgView = 'all';
}

$reqScoreRaw = get_conf_var('RequiredSpamAssassinScore');
$reqScore = is_numeric($reqScoreRaw) ? (float)$reqScoreRaw : 4.0;
$isAdmin = ('A' === ($_SESSION['user_type'] ?? 'U'));

$t0 = microtime(true);
$filterSql = $filter->CreateSQL();
$spamCond = MailWatchMetrics::sqlSpam();

// 1. Load configured DNSBL/RBL metadata from DB (or /etc/eFa/dnsbl.conf) for zone & enabled status
$configuredMeta = [];
$cfgJson = null;
if (function_exists('get_system_setting')) {
    $cfgJson = get_system_setting('DNSBL_CONFIG');
}
if (!$cfgJson && is_readable('/etc/eFa/dnsbl.conf')) {
    $cfgJson = @file_get_contents('/etc/eFa/dnsbl.conf');
}
if (is_string($cfgJson) && $cfgJson !== '') {
    $decoded = json_decode($cfgJson, true);
    if (is_array($decoded)) {
        foreach (($decoded['spamassassin']['builtin_rules'] ?? []) as $br) {
            $rn = strtoupper(trim((string)($br['rule'] ?? '')));
            if ($rn === '') {
                continue;
            }
            $catRaw = (string)($br['category'] ?? 'IP RBL');
            $catKey = 'ip_rbl';
            if ($catRaw === 'URI/Domain') {
                $catKey = 'uribl';
            } elseif ($catRaw === 'DNSWL') {
                $catKey = 'dnswl';
            }
            $configuredMeta[$rn] = [
                'zone' => (string)($br['zone'] ?? ''),
                'cat_key' => $catKey,
                'cat_label' => $catRaw,
                'desc' => (string)($br['description'] ?? ''),
                'enabled' => !empty($br['enabled']),
                'configured_score' => isset($br['score']) ? (float)$br['score'] : null,
            ];
        }
        foreach (($decoded['spamassassin']['custom_rbls'] ?? []) as $cr) {
            $rn = strtoupper(trim((string)($cr['rule'] ?? '')));
            if ($rn === '') {
                continue;
            }
            $isUri = (($cr['type'] ?? '') === 'uribl');
            $configuredMeta[$rn] = [
                'zone' => (string)($cr['zone'] ?? ''),
                'cat_key' => 'custom',
                'cat_label' => $isUri ? 'Custom URIBL' : 'Custom IP RBL',
                'desc' => (string)($cr['description'] ?? ''),
                'enabled' => !empty($cr['enabled']),
                'configured_score' => isset($cr['score']) ? (float)$cr['score'] : null,
            ];
        }
    }
}

// Well-known fallback zone/category hints for standard SpamAssassin RBL/URIBL/DNSWL rules
$fallbackZones = [
    'RCVD_IN_SBL' => ['zen.spamhaus.org', 'ip_rbl', 'IP RBL'],
    'RCVD_IN_SBL_CSS' => ['zen.spamhaus.org', 'ip_rbl', 'IP RBL'],
    'RCVD_IN_XBL' => ['zen.spamhaus.org', 'ip_rbl', 'IP RBL'],
    'RCVD_IN_PBL' => ['zen.spamhaus.org', 'ip_rbl', 'IP RBL'],
    'RCVD_IN_ZEN_BLOCKED' => ['zen.spamhaus.org', 'ip_rbl', 'IP RBL'],
    'RCVD_IN_ZEN_BLOCKED_OPENDNS' => ['zen.spamhaus.org', 'ip_rbl', 'IP RBL'],
    'RCVD_IN_BL_SPAMCOP_NET' => ['bl.spamcop.net', 'ip_rbl', 'IP RBL'],
    'RCVD_IN_PSBL' => ['psbl.surriel.com', 'ip_rbl', 'IP RBL'],
    'RCVD_IN_MSPIKE_BL' => ['bl.mailspike.net', 'ip_rbl', 'IP RBL'],
    'RCVD_IN_MSPIKE_L5' => ['rep.mailspike.net', 'ip_rbl', 'IP RBL'],
    'RCVD_IN_MSPIKE_L4' => ['rep.mailspike.net', 'ip_rbl', 'IP RBL'],
    'RCVD_IN_MSPIKE_L3' => ['rep.mailspike.net', 'ip_rbl', 'IP RBL'],
    'RCVD_IN_MSPIKE_WL' => ['wl.mailspike.net', 'dnswl', 'DNSWL'],
    'RCVD_IN_MSPIKE_H2' => ['rep.mailspike.net', 'dnswl', 'DNSWL'],
    'RCVD_IN_MSPIKE_H3' => ['rep.mailspike.net', 'dnswl', 'DNSWL'],
    'RCVD_IN_MSPIKE_H4' => ['rep.mailspike.net', 'dnswl', 'DNSWL'],
    'RCVD_IN_MSPIKE_H5' => ['rep.mailspike.net', 'dnswl', 'DNSWL'],
    'RCVD_IN_DNSWL_NONE' => ['list.dnswl.org', 'dnswl', 'DNSWL'],
    'RCVD_IN_DNSWL_LOW' => ['list.dnswl.org', 'dnswl', 'DNSWL'],
    'RCVD_IN_DNSWL_MED' => ['list.dnswl.org', 'dnswl', 'DNSWL'],
    'RCVD_IN_DNSWL_HI' => ['list.dnswl.org', 'dnswl', 'DNSWL'],
    'URIBL_DBL_SPAM' => ['dbl.spamhaus.org', 'uribl', 'URI/Domain'],
    'URIBL_DBL_PHISH' => ['dbl.spamhaus.org', 'uribl', 'URI/Domain'],
    'URIBL_DBL_MALWARE' => ['dbl.spamhaus.org', 'uribl', 'URI/Domain'],
    'URIBL_DBL_ABUSE_SPAM' => ['dbl.spamhaus.org', 'uribl', 'URI/Domain'],
    'URIBL_DBL_ABUSE_REDIR' => ['dbl.spamhaus.org', 'uribl', 'URI/Domain'],
    'URIBL_BLACK' => ['multi.uribl.com', 'uribl', 'URI/Domain'],
    'URIBL_GREY' => ['multi.uribl.com', 'uribl', 'URI/Domain'],
    'URIBL_RED' => ['multi.uribl.com', 'uribl', 'URI/Domain'],
    'URIBL_ABUSE_SURBL' => ['multi.surbl.org', 'uribl', 'URI/Domain'],
    'URIBL_MULTI_SURBL_HEADERS' => ['multi.surbl.org', 'uribl', 'URI/Domain'],
    'URIBL_CSS_A' => ['zen.spamhaus.org', 'uribl', 'URI/Domain'],
    'URIBL_SBL' => ['sbl.spamhaus.org', 'uribl', 'URI/Domain'],
    'URIBL_SBL_A' => ['sbl.spamhaus.org', 'uribl', 'URI/Domain'],
    'EFA_RBL_BARRACUDA' => ['b.barracudacentral.org', 'custom', 'Custom IP RBL'],
    'EFA_RBL_GBUDB_TRUNCATE' => ['truncate.gbudb.net', 'custom', 'Custom IP RBL'],
    'EFA_RBL_UCEPROTECT_L1' => ['dnsbl-1.uceprotect.net', 'custom', 'Custom IP RBL'],
    'EFA_RBL_POLSPAM_H1' => ['bl-h1.rbl.polspam.pl', 'custom', 'Custom IP RBL'],
    'EFA_RBL_JUNKEMAILFILTER' => ['black.junkemailfilter.com', 'custom', 'Custom IP RBL'],
    'EFA_RBL_SPAMRATS_DYNA' => ['dyna.spamrats.com', 'custom', 'Custom IP RBL'],
    'EFA_RBL_SEM_BLACK' => ['bl.spameatingmonkey.net', 'custom', 'Custom IP RBL'],
];

// 2. Preload SA descriptions in one query
$descMap = [];
$descRes = dbquery('SELECT rule, rule_desc FROM sa_rules');
if ($descRes) {
    while ($dr = $descRes->fetch_row()) {
        $descMap[strtoupper((string)$dr[0])] = (string)$dr[1];
    }
}

// Helper to classify any RBL/URIBL/DNSWL rule
$classifyRule = static function (string $ruleName, float $score) use ($configuredMeta, $fallbackZones, $descMap): array {
    $u = strtoupper($ruleName);
    if (isset($configuredMeta[$u])) {
        $m = $configuredMeta[$u];
        return [
            'zone' => $m['zone'],
            'cat_key' => $m['cat_key'],
            'cat_label' => $m['cat_label'],
            'desc' => $m['desc'] !== '' ? $m['desc'] : ($descMap[$u] ?? ''),
            'enabled' => $m['enabled'],
        ];
    }
    if (isset($fallbackZones[$u])) {
        $fz = $fallbackZones[$u];
        return [
            'zone' => $fz[0],
            'cat_key' => $fz[1],
            'cat_label' => $fz[2],
            'desc' => $descMap[$u] ?? '',
            'enabled' => null,
        ];
    }
    if (strpos($u, 'EFA_RBL_') === 0) {
        return ['zone' => '', 'cat_key' => 'custom', 'cat_label' => 'Custom RBL', 'desc' => $descMap[$u] ?? '', 'enabled' => null];
    }
    if (strpos($u, 'URIBL_') === 0) {
        return ['zone' => '', 'cat_key' => 'uribl', 'cat_label' => 'URI/Domain', 'desc' => $descMap[$u] ?? '', 'enabled' => null];
    }
    if (strpos($u, 'DNSWL') !== false || strpos($u, '_WL') !== false || strpos($u, 'SAFE') !== false || $score < 0) {
        return ['zone' => '', 'cat_key' => 'dnswl', 'cat_label' => 'DNSWL', 'desc' => $descMap[$u] ?? '', 'enabled' => null];
    }
    return ['zone' => '', 'cat_key' => 'ip_rbl', 'cat_label' => 'IP RBL', 'desc' => $descMap[$u] ?? '', 'enabled' => null];
};

// 3. Base totals in current filter
$baseSql = "
SELECT
  COUNT(*) AS total_msgs,
  SUM(CASE WHEN {$spamCond} THEN 1 ELSE 0 END) AS total_spam,
  SUM(CASE WHEN released = 1 THEN 1 ELSE 0 END) AS total_released
FROM maillog
WHERE 1=1
{$filterSql}
";
$baseRes = dbquery($baseSql);
$base = $baseRes ? $baseRes->fetch_assoc() : [];
$totalMsgs = (int)($base['total_msgs'] ?? 0);
$totalSpam = (int)($base['total_spam'] ?? 0);
$totalReleased = (int)($base['total_released'] ?? 0);

// 4. Scan all messages with any RBL/URIBL/DNSWL rule hit in a single query
$rblSql = "
SELECT
  id, date, time, from_address, to_address, subject, sascore, released, spamreport,
  CASE WHEN {$spamCond} THEN 1 ELSE 0 END AS is_spam_flag
FROM maillog
WHERE spamreport IS NOT NULL
  AND spamreport != ''
  AND spamreport LIKE '%SpamAssassin (%'
  AND (
    spamreport LIKE '%RCVD_IN_%'
    OR spamreport LIKE '%URIBL_%'
    OR spamreport LIKE '%EFA_RBL_%'
  )
{$filterSql}
ORDER BY timestamp DESC
";
$rblRes = dbquery($rblSql);

$ruleStats = [];
$dailyTrend = [];
$recentMessages = [];

$msgsWithPosRbl = 0;
$spamWithPosRbl = 0;
$hamWithPosRbl = 0;
$spamDecisiveByRbl = 0;
$fpDecisiveByRbl = 0;
$releasedWithPosRbl = 0;
$hamShieldedByDnswl = 0;

if ($rblRes) {
    while ($row = $rblRes->fetch_assoc()) {
        $isSpam = !empty($row['is_spam_flag']);
        $isReleased = !empty($row['released']);
        $saScore = (float)$row['sascore'];
        $msgDate = (string)$row['date'];

        if (!preg_match('/SpamAssassin \((.+?)\)/i', (string)$row['spamreport'], $m)) {
            continue;
        }

        $matchedRbls = [];
        $posRbls = [];
        $posScoreSum = 0.0;
        $hasIpRbl = false;
        $hasUriRbl = false;
        $hasCustomRbl = false;
        $hasDnswlNeg = false;

        foreach (explode(', ', $m[1]) as $tok) {
            $tok = trim($tok);
            if (!preg_match('/^((?:RCVD_IN|URIBL|EFA_RBL)_[A-Za-z0-9_]+)\s+(-?\d+(?:\.\d+)?)$/', $tok, $rm)) {
                continue;
            }
            $rName = strtoupper($rm[1]);
            $rScore = (float)$rm[2];
            $matchedRbls[$rName] = $rScore;
            if ($rScore > 0) {
                $posRbls[$rName] = $rScore;
                $posScoreSum += $rScore;
                if (strpos($rName, 'EFA_RBL_') === 0) {
                    $hasCustomRbl = true;
                    $hasIpRbl = true;
                } elseif (strpos($rName, 'URIBL_') === 0) {
                    $hasUriRbl = true;
                } else {
                    $hasIpRbl = true;
                }
            } elseif ($rScore < 0) {
                $hasDnswlNeg = true;
            }
        }

        if (empty($matchedRbls)) {
            continue;
        }

        $posCount = count($posRbls);
        $msgDecisive = ($isSpam && $posCount > 0 && $saScore >= $reqScore && ($saScore - $posScoreSum) < $reqScore);

        if ($posCount > 0) {
            $msgsWithPosRbl++;
            if ($isSpam) {
                $spamWithPosRbl++;
            } else {
                $hamWithPosRbl++;
            }
            if ($isReleased) {
                $releasedWithPosRbl++;
            }
            if ($msgDecisive) {
                $spamDecisiveByRbl++;
                if ($isReleased) {
                    $fpDecisiveByRbl++;
                }
            }
        }
        if (!$isSpam && $hasDnswlNeg) {
            $hamShieldedByDnswl++;
        }

        // Daily trend counters
        if (!isset($dailyTrend[$msgDate])) {
            $dailyTrend[$msgDate] = ['ip_spam' => 0, 'uri_spam' => 0, 'custom_spam' => 0, 'dnswl_ham' => 0];
        }
        if ($isSpam && $hasIpRbl) {
            $dailyTrend[$msgDate]['ip_spam']++;
        }
        if ($isSpam && $hasUriRbl) {
            $dailyTrend[$msgDate]['uri_spam']++;
        }
        if ($isSpam && $hasCustomRbl) {
            $dailyTrend[$msgDate]['custom_spam']++;
        }
        if (!$isSpam && $hasDnswlNeg) {
            $dailyTrend[$msgDate]['dnswl_ham']++;
        }

        // Per-rule stats
        foreach ($matchedRbls as $rName => $rScore) {
            if (!isset($ruleStats[$rName])) {
                $meta = $classifyRule($rName, $rScore);
                $ruleStats[$rName] = [
                    'rule' => $rName,
                    'zone' => $meta['zone'],
                    'cat_key' => $meta['cat_key'],
                    'cat_label' => $meta['cat_label'],
                    'desc' => $meta['desc'],
                    'enabled' => $meta['enabled'],
                    'score_sum' => 0.0,
                    'total' => 0,
                    'spam' => 0,
                    'ham' => 0,
                    'decisive' => 0,
                    'solo' => 0,
                    'fp' => 0,
                ];
            }
            $rs = &$ruleStats[$rName];
            $rs['total']++;
            $rs['score_sum'] += $rScore;
            if ($isSpam) {
                $rs['spam']++;
                if ($rScore > 0) {
                    if ($saScore >= $reqScore && ($saScore - $rScore) < $reqScore) {
                        $rs['decisive']++;
                    }
                    if ($posCount === 1) {
                        $rs['solo']++;
                    }
                }
            } else {
                $rs['ham']++;
            }
            if ($isReleased) {
                $rs['fp']++;
            }
            unset($rs);
        }

        // Collect up to 25 recent messages matching selected view
        if (count($recentMessages) < 25) {
            $take = false;
            if ($msgView === 'all' && $posCount > 0) {
                $take = true;
            } elseif ($msgView === 'decisive' && $msgDecisive) {
                $take = true;
            } elseif ($msgView === 'custom' && $hasCustomRbl) {
                $take = true;
            } elseif ($msgView === 'uribl' && $hasUriRbl) {
                $take = true;
            } elseif ($msgView === 'ham' && !$isSpam && $posCount > 0) {
                $take = true;
            }
            if ($take) {
                $recentMessages[] = [
                    'id' => $row['id'],
                    'date' => $msgDate,
                    'time' => (string)$row['time'],
                    'from_address' => (string)$row['from_address'],
                    'to_address' => (string)$row['to_address'],
                    'subject' => (string)$row['subject'],
                    'sascore' => $saScore,
                    'is_spam' => $isSpam,
                    'decisive' => $msgDecisive,
                    'matched_rbls' => $matchedRbls,
                ];
            }
        }
    }
}

// Compute derived metrics and pick top leaders
$topIpRbl = null;
$topUriRbl = null;
foreach ($ruleStats as &$rs) {
    $tot = $rs['total'];
    $rs['score'] = $tot > 0 ? round($rs['score_sum'] / $tot, 2) : 0.0;
    $rs['spam_pct'] = $tot > 0 ? round(($rs['spam'] / $tot) * 100, 1) : 0.0;
    $rs['ham_pct'] = $tot > 0 ? round(($rs['ham'] / $tot) * 100, 1) : 0.0;

    if ($rs['score'] > 0 && ($rs['cat_key'] === 'ip_rbl' || $rs['cat_key'] === 'custom')) {
        if ($topIpRbl === null || $rs['spam'] > $topIpRbl['spam']) {
            $topIpRbl = $rs;
        }
    } elseif ($rs['score'] > 0 && $rs['cat_key'] === 'uribl') {
        if ($topUriRbl === null || $rs['spam'] > $topUriRbl['spam']) {
            $topUriRbl = $rs;
        }
    }
}
unset($rs);

$allList = array_values($ruleStats);

// Chart 1: Daily trend (latest 30 dates ascending)
ksort($dailyTrend);
if (count($dailyTrend) > 30) {
    $dailyTrend = array_slice($dailyTrend, -30, 30, true);
}
$trendDates = array_keys($dailyTrend);
$trendIpSpam = array_values(array_map(static function ($d) { return $d['ip_spam']; }, $dailyTrend));
$trendUriSpam = array_values(array_map(static function ($d) { return $d['uri_spam']; }, $dailyTrend));
$trendCustomSpam = array_values(array_map(static function ($d) { return $d['custom_spam']; }, $dailyTrend));
$trendDnswlHam = array_values(array_map(static function ($d) { return $d['dnswl_ham']; }, $dailyTrend));

// Chart 2: Top 15 positive blocklists by spam hits
$posLists = array_values(array_filter($allList, static function ($r) {
    return $r['score'] > 0 && $r['spam'] > 0;
}));
usort($posLists, static function ($a, $b) {
    return ($b['spam'] <=> $a['spam']) ?: ($b['total'] <=> $a['total']);
});
$top15Pos = array_slice($posLists, 0, 15);
$c2Labels = [];
$c2Spam = [];
$c2Ham = [];
foreach (array_reverse($top15Pos) as $r) {
    $c2Labels[] = $r['rule'];
    $c2Spam[] = $r['spam'];
    $c2Ham[] = $r['ham'];
}

// Filter & sort table rows
$filteredList = array_values(array_filter($allList, static function ($r) use ($catFilter) {
    if ($catFilter === 'all') {
        return true;
    }
    return $r['cat_key'] === $catFilter;
}));

usort($filteredList, static function ($a, $b) use ($sort) {
    switch ($sort) {
        case 'total':
            return ($b['total'] <=> $a['total']) ?: ($b['spam'] <=> $a['spam']);
        case 'decisive':
            return ($b['decisive'] <=> $a['decisive']) ?: ($b['spam'] <=> $a['spam']);
        case 'solo':
            return ($b['solo'] <=> $a['solo']) ?: ($b['spam'] <=> $a['spam']);
        case 'precision':
            return ($b['spam_pct'] <=> $a['spam_pct']) ?: ($b['spam'] <=> $a['spam']);
        case 'score':
            return ($b['score'] <=> $a['score']) ?: ($b['spam'] <=> $a['spam']);
        case 'spam':
        default:
            return ($b['spam'] <=> $a['spam']) ?: ($b['total'] <=> $a['total']);
    }
});

$rblSpamRecall = $totalSpam > 0 ? round(($spamWithPosRbl / $totalSpam) * 100, 1) : 0.0;
$rblOverallPrec = $msgsWithPosRbl > 0 ? round(($spamWithPosRbl / $msgsWithPosRbl) * 100, 1) : 0.0;
$elapsed = round(microtime(true) - $t0, 3);
$exportFileName = 'dnsbl_rbl_effectiveness_' . $catFilter . '_' . date('Ymd') . '.csv';
?>

<style>
.rbl-kpi-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
    gap: 12px;
    margin: 10px 0 18px 0;
}
.rbl-kpi-card {
    background: var(--bg-card, #ffffff);
    border: 1px solid var(--border-color, #e2e8f0);
    border-radius: 10px;
    padding: 14px 16px;
    box-shadow: 0 1px 2px rgba(0, 0, 0, 0.04);
    display: flex;
    flex-direction: column;
    gap: 4px;
}
.rbl-kpi-label {
    font-size: 11px;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    color: var(--text-muted, #64748b);
    font-weight: 600;
}
.rbl-kpi-val {
    font-size: 20px;
    font-weight: 700;
    color: var(--text-primary, #0f172a);
    line-height: 1.25;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
}
.rbl-kpi-sub {
    font-size: 11.5px;
    color: var(--text-muted, #64748b);
}
.rbl-charts-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(430px, 1fr));
    gap: 16px;
    margin-bottom: 18px;
}
.rbl-chart-card {
    background: var(--bg-card, #ffffff);
    border: 1px solid var(--border-color, #e2e8f0);
    border-radius: 10px;
    padding: 14px 16px;
    box-shadow: 0 1px 2px rgba(0, 0, 0, 0.04);
}
.rbl-chart-title {
    font-size: 13.5px;
    font-weight: 700;
    color: var(--text-primary, #0f172a);
    margin: 0 0 10px 0;
}
.rbl-rule-badge {
    display: inline-block;
    background: #f1f5f9;
    color: #1e293b;
    border: 1px solid #e2e8f0;
    padding: 2px 6px;
    border-radius: 4px;
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    font-size: 11px;
    font-weight: 600;
    margin: 1px 2px 1px 0;
}
.rbl-rule-custom { background: #eff6ff; color: #1d4ed8; border-color: #bfdbfe; }
.rbl-rule-uri { background: #fef3c7; color: #92400e; border-color: #fde68a; }
.rbl-rule-wl { background: #ecfdf5; color: #065f46; border-color: #a7f3d0; }
.rbl-rule-hot { background: #fef2f2; color: #991b1b; border-color: #fecaca; }
.rbl-pill {
    display: inline-block;
    padding: 2px 7px;
    border-radius: 999px;
    font-size: 10.5px;
    font-weight: 700;
}
.rbl-pill-spam { background: #fee2e2; color: #991b1b; }
.rbl-pill-ham { background: #dcfce7; color: #166534; }
.rbl-pill-decisive { background: #ede9fe; color: #5b21b6; }
.rbl-search-input {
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
    <span>🌐 <?php echo htmlspecialchars($reportTitle); ?></span>
    <span style="font-size:11.5px; color:#64748b; font-weight:normal;">
      (<?php echo number_format($totalMsgs); ?> messages &bull; <?php echo count($ruleStats); ?> active RBL/URIBL/DNSWL rules &bull; <?php echo $elapsed; ?>s)
    </span>
  </div>
  <div style="display:flex; gap:10px; align-items:center; flex-wrap:wrap;">
    <?php if ($isAdmin): ?>
      <a href="dnsbl.php" style="text-decoration:none; background:#0f766e; color:#fff; padding:5px 11px; border-radius:6px; font-size:11.5px; font-weight:600;">⚙️ Configure DNSBL / RBL</a>
    <?php endif; ?>
  </div>
</div>

<!-- KPI Summary Cards -->
<div class="rbl-kpi-grid">
  <div class="rbl-kpi-card">
    <span class="rbl-kpi-label">RBL / URIBL Spam Recall</span>
    <span class="rbl-kpi-val" style="color:#0284c7;"><?php echo $rblSpamRecall; ?>%</span>
    <span class="rbl-kpi-sub"><?php echo number_format($spamWithPosRbl); ?> of <?php echo number_format($totalSpam); ?> spam &bull; Precision: <strong><?php echo $rblOverallPrec; ?>%</strong></span>
  </div>

  <div class="rbl-kpi-card">
    <span class="rbl-kpi-label">Decisive RBL Catches</span>
    <span class="rbl-kpi-val" style="color:#dc2626;"><?php echo number_format($spamDecisiveByRbl); ?></span>
    <span class="rbl-kpi-sub">Pushed over <?php echo $reqScore; ?> by RBLs &bull; Released FP: <strong><?php echo $fpDecisiveByRbl; ?></strong></span>
  </div>

  <div class="rbl-kpi-card">
    <span class="rbl-kpi-label">Top Effective IP RBL</span>
    <span class="rbl-kpi-val" style="color:#b91c1c; font-size:14.5px; font-family:monospace;" title="<?php echo $topIpRbl ? htmlspecialchars($topIpRbl['rule']) : ''; ?>">
      <?php echo $topIpRbl ? htmlspecialchars($topIpRbl['rule']) : '—'; ?>
    </span>
    <span class="rbl-kpi-sub">
      <?php echo $topIpRbl ? (number_format($topIpRbl['spam']) . ' spam (' . $topIpRbl['spam_pct'] . '% prec, ' . number_format($topIpRbl['solo']) . ' solo)') : 'No hits yet'; ?>
    </span>
  </div>

  <div class="rbl-kpi-card">
    <span class="rbl-kpi-label">Top URI / Domain RBL</span>
    <span class="rbl-kpi-val" style="color:#d97706; font-size:14.5px; font-family:monospace;" title="<?php echo $topUriRbl ? htmlspecialchars($topUriRbl['rule']) : ''; ?>">
      <?php echo $topUriRbl ? htmlspecialchars($topUriRbl['rule']) : '—'; ?>
    </span>
    <span class="rbl-kpi-sub">
      <?php echo $topUriRbl ? (number_format($topUriRbl['spam']) . ' spam (' . $topUriRbl['spam_pct'] . '% prec, ' . number_format($topUriRbl['solo']) . ' solo)') : 'No hits yet'; ?>
    </span>
  </div>

  <div class="rbl-kpi-card">
    <span class="rbl-kpi-label">DNSWL Ham Shield</span>
    <span class="rbl-kpi-val" style="color:#059669;"><?php echo number_format($hamShieldedByDnswl); ?></span>
    <span class="rbl-kpi-sub">Legitimate messages protected by negative WL scores</span>
  </div>

  <div class="rbl-kpi-card">
    <span class="rbl-kpi-label">Quarantine Releases w/ RBL</span>
    <span class="rbl-kpi-val" style="color:#334155;"><?php echo number_format($releasedWithPosRbl); ?> / <?php echo number_format($totalReleased); ?></span>
    <span class="rbl-kpi-sub">Ham hits with positive RBL: <?php echo number_format($hamWithPosRbl); ?></span>
  </div>
</div>

<!-- Charts Row -->
<?php if (!empty($allList)): ?>
<div class="rbl-charts-grid">
  <div class="rbl-chart-card">
    <h4 class="rbl-chart-title">📈 Daily DNSBL / URIBL / DNSWL Activity (Last <?php echo count($trendDates); ?> Days)</h4>
    <div id="rblTrendChart" style="width:100%; height:340px;"></div>
  </div>
  <div class="rbl-chart-card">
    <h4 class="rbl-chart-title">🏆 Top 15 Most Effective Blocklists (Spam vs Ham)</h4>
    <div id="rblTopChart" style="width:100%; height:340px;"></div>
  </div>
</div>

<script src="js/echarts.min.js"></script>
<script>
(function() {
    if (typeof echarts === 'undefined') return;

    var el1 = document.getElementById('rblTrendChart');
    if (el1) {
        var c1 = echarts.init(el1);
        c1.setOption({
            tooltip: { trigger: 'axis', axisPointer: { type: 'shadow' } },
            legend: { bottom: 0, textStyle: { fontSize: 11 } },
            grid: { top: 14, left: 46, right: 16, bottom: 42 },
            xAxis: { type: 'category', data: <?php echo json_encode($trendDates); ?>, axisLabel: { fontSize: 10 } },
            yAxis: { type: 'value', axisLabel: { fontSize: 10 } },
            series: [
                { name: 'IP RBL (Spam)', type: 'bar', stack: 'sp', itemStyle: { color: '#ef4444' }, data: <?php echo json_encode($trendIpSpam); ?> },
                { name: 'URI/Domain RBL (Spam)', type: 'bar', stack: 'sp', itemStyle: { color: '#f59e0b' }, data: <?php echo json_encode($trendUriSpam); ?> },
                { name: 'Custom EFA_RBL (Spam)', type: 'line', smooth: true, itemStyle: { color: '#2563eb' }, data: <?php echo json_encode($trendCustomSpam); ?> },
                { name: 'DNSWL (Ham)', type: 'line', smooth: true, itemStyle: { color: '#10b981' }, data: <?php echo json_encode($trendDnswlHam); ?> }
            ]
        });
        window.addEventListener('resize', function() { c1.resize(); });
    }

    var el2 = document.getElementById('rblTopChart');
    if (el2) {
        var c2 = echarts.init(el2);
        c2.setOption({
            tooltip: { trigger: 'axis', axisPointer: { type: 'shadow' } },
            legend: { bottom: 0, textStyle: { fontSize: 11 } },
            grid: { top: 10, left: 178, right: 18, bottom: 38 },
            xAxis: { type: 'value', axisLabel: { fontSize: 10 } },
            yAxis: {
                type: 'category',
                data: <?php echo json_encode($c2Labels); ?>,
                axisLabel: { fontSize: 10.5, fontFamily: 'monospace' }
            },
            series: [
                { name: 'Spam', type: 'bar', stack: 'rbl', itemStyle: { color: '#dc2626' }, data: <?php echo json_encode($c2Spam); ?> },
                { name: 'Ham', type: 'bar', stack: 'rbl', itemStyle: { color: '#10b981' }, data: <?php echo json_encode($c2Ham); ?> }
            ]
        });
        window.addEventListener('resize', function() { c2.resize(); });
    }
})();
</script>
<?php endif; ?>

<!-- DNSBL / RBL Effectiveness Table -->
<div class="report-table-wrapper" style="margin-bottom: 20px;">
  <div class="report-table-toolbar" style="flex-wrap:wrap; gap:8px;">
    <div class="report-table-toolbar-title">
      <span>📋</span> DNSBL / RBL / URIBL / DNSWL Breakdown
      <span class="report-table-toolbar-count" id="rblVisibleCount">(<?php echo count($filteredList); ?> lists)</span>
    </div>
    <div style="display:flex; gap:8px; align-items:center; flex-wrap:wrap;">
      <div style="display:flex; gap:3px; background:#f8fafc; padding:2px; border-radius:6px; border:1px solid #e2e8f0;">
        <?php
        $catTabs = [
            'all' => 'All',
            'ip_rbl' => 'IP RBL',
            'uribl' => 'URI/Domain',
            'custom' => 'Custom EFA_RBL',
            'dnswl' => 'DNSWL',
        ];
        foreach ($catTabs as $ck => $cl) {
            $st = ($catFilter === $ck) ? 'background:#0f172a; color:#fff;' : 'color:#64748b;';
            echo '<a href="?cat=' . htmlspecialchars($ck) . '&amp;sort=' . htmlspecialchars($sort) . '&amp;view=' . htmlspecialchars($msgView) . '" style="text-decoration:none; padding:3px 8px; border-radius:4px; font-size:11px; font-weight:600; ' . $st . '">' . htmlspecialchars($cl) . '</a>';
        }
        ?>
      </div>
      <div style="display:flex; gap:3px; align-items:center;">
        <span style="font-size:11px; color:#64748b;">Sort:</span>
        <?php
        $sortTabs = [
            'spam' => 'Spam',
            'decisive' => 'Decisive',
            'solo' => 'Solo RBL',
            'precision' => 'Precision %',
            'total' => 'Total',
            'score' => 'Score',
        ];
        foreach ($sortTabs as $sk => $sl) {
            $st = ($sort === $sk) ? 'background:#2563eb; color:#fff;' : 'background:#f1f5f9; color:#475569;';
            echo '<a href="?cat=' . htmlspecialchars($catFilter) . '&amp;sort=' . htmlspecialchars($sk) . '&amp;view=' . htmlspecialchars($msgView) . '" style="text-decoration:none; padding:3px 8px; border-radius:5px; font-size:11px; font-weight:600; ' . $st . '">' . htmlspecialchars($sl) . '</a>';
        }
        ?>
      </div>
      <input type="search" id="rblTableSearch" class="rbl-search-input" placeholder="🔍 Filter rule, zone, description..." oninput="filterRblTable(this.value)">
      <button type="button" class="btn-report-export" onclick="exportTableToCSV(document.getElementById('rblStatsTable'), '<?php echo htmlspecialchars($exportFileName); ?>')">
        <span>⬇</span> <?php echo __('export_csv', false) ?: 'Export CSV'; ?>
      </button>
    </div>
  </div>
  <?php if (empty($filteredList)): ?>
    <p class="center" style="padding:20px; color:#64748b;">No DNSBL / RBL hits matched the current filter.</p>
  <?php else: ?>
  <table class="reportTable" id="rblStatsTable">
    <thead>
      <tr>
        <th style="width:40px; text-align:center;">#</th>
        <th>Rule</th>
        <th>Zone / Category</th>
        <th style="width:72px; text-align:right;">Score</th>
        <th style="width:82px; text-align:right;">Total</th>
        <th style="width:82px; text-align:right;">Spam</th>
        <th style="width:130px; text-align:center;">Spam Precision</th>
        <th style="width:82px; text-align:right;">Ham</th>
        <th style="width:92px; text-align:right;" title="Spam messages pushed over threshold by this rule">Decisive</th>
        <th style="width:84px; text-align:right;" title="Spam messages where ONLY this RBL triggered (unique catch)">Solo RBL</th>
        <th style="width:78px; text-align:right;">Released</th>
      </tr>
    </thead>
    <tbody>
      <?php
      $rank = 1;
      foreach ($filteredList as $r):
          $sc = $r['score'];
          $ruleCls = 'rbl-rule-badge';
          if ($r['cat_key'] === 'custom') {
              $ruleCls .= ' rbl-rule-custom';
          } elseif ($r['cat_key'] === 'uribl') {
              $ruleCls .= ' rbl-rule-uri';
          } elseif ($r['cat_key'] === 'dnswl' || $sc < 0) {
              $ruleCls .= ' rbl-rule-wl';
          } elseif ($sc > 0) {
              $ruleCls .= ' rbl-rule-hot';
          }

          $barColor = '#0284c7';
          if ($r['spam_pct'] >= 90) {
              $barColor = '#dc2626';
          } elseif ($r['spam_pct'] >= 60) {
              $barColor = '#f59e0b';
          } elseif ($r['cat_key'] === 'dnswl' || $sc < 0) {
              $barColor = '#10b981';
          }

          $searchHay = strtolower($r['rule'] . ' ' . $r['zone'] . ' ' . $r['cat_label'] . ' ' . $r['desc']);
      ?>
      <tr data-search="<?php echo htmlspecialchars($searchHay, ENT_QUOTES); ?>">
        <td style="text-align:center; font-weight:600; color:#64748b;"><?php echo $rank++; ?></td>
        <td>
          <a href="<?php echo mw_drilldown_url('spamreport', 'LIKE', $r['rule'] . ' '); ?>" class="<?php echo $ruleCls; ?>" style="text-decoration:none;" title="Inspect messages matching <?php echo htmlspecialchars($r['rule']); ?> — <?php echo htmlspecialchars($r['desc']); ?>"><?php echo htmlspecialchars($r['rule']); ?></a>
          <?php if ($r['desc'] !== ''): ?>
            <div style="font-size:10.5px; color:#64748b; margin-top:2px; max-width:280px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;" title="<?php echo htmlspecialchars($r['desc']); ?>">
              <?php echo htmlspecialchars($r['desc']); ?>
            </div>
          <?php endif; ?>
        </td>
        <td>
          <?php if ($r['zone'] !== ''): ?>
            <div style="font-family:monospace; font-size:11.5px; color:#0f172a; font-weight:600;"><?php echo htmlspecialchars($r['zone']); ?></div>
          <?php endif; ?>
          <div style="font-size:10.5px; color:#64748b;"><?php echo htmlspecialchars($r['cat_label']); ?></div>
        </td>
        <td style="text-align:right; font-family:monospace; font-weight:700; color:<?php echo $sc > 0 ? '#dc2626' : ($sc < 0 ? '#059669' : '#64748b'); ?>;">
          <?php echo ($sc > 0 ? '+' : '') . sprintf('%.2f', $sc); ?>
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
        <td style="text-align:right; font-weight:600; color:#7c3aed;"><?php echo number_format($r['decisive']); ?></td>
        <td style="text-align:right; font-weight:600; color:#0284c7;"><?php echo number_format($r['solo']); ?></td>
        <td style="text-align:right; color:<?php echo $r['fp'] > 0 ? '#dc2626' : '#64748b'; ?>; font-weight:<?php echo $r['fp'] > 0 ? '700' : '400'; ?>;"><?php echo number_format($r['fp']); ?></td>
      </tr>
      <?php endforeach; ?>
    </tbody>
  </table>
  <?php endif; ?>
</div>

<!-- Recent Messages Table -->
<div class="report-table-wrapper">
  <div class="report-table-toolbar" style="flex-wrap:wrap; gap:8px;">
    <div class="report-table-toolbar-title">
      <span>✉️</span> Recent Messages with DNSBL / RBL Hits
      <span class="report-table-toolbar-count">(showing <?php echo count($recentMessages); ?>)</span>
    </div>
    <div style="display:flex; gap:5px; flex-wrap:wrap;">
      <?php
      $viewTabs = [
          'all' => 'All RBL/URIBL',
          'decisive' => 'Decisive RBL Catch',
          'custom' => 'Custom EFA_RBL',
          'uribl' => 'URI / Domain RBL',
          'ham' => 'Ham w/ RBL (FP Check)',
      ];
      foreach ($viewTabs as $vk => $vl) {
          $st = ($msgView === $vk) ? 'background:#2563eb; color:#fff;' : 'background:#f1f5f9; color:#475569;';
          echo '<a href="?cat=' . htmlspecialchars($catFilter) . '&amp;sort=' . htmlspecialchars($sort) . '&amp;view=' . htmlspecialchars($vk) . '" style="text-decoration:none; padding:4px 10px; border-radius:6px; font-size:11px; font-weight:600; ' . $st . '">' . htmlspecialchars($vl) . '</a>';
      }
      ?>
    </div>
  </div>
  <?php if (empty($recentMessages)): ?>
    <p class="center" style="padding:18px; color:#64748b;">No messages matched this DNSBL/RBL filter view.</p>
  <?php else: ?>
  <table class="reportTable">
    <thead>
      <tr>
        <th style="width:130px;">Date / Time</th>
        <th>From</th>
        <th>To</th>
        <th>Subject</th>
        <th style="width:68px; text-align:right;">Score</th>
        <th style="width:92px; text-align:center;">Status</th>
        <th>Matched RBL / URIBL / DNSWL Rules</th>
      </tr>
    </thead>
    <tbody>
      <?php foreach ($recentMessages as $m):
          $detailUrl = 'detail.php?token=' . urlencode((string)$_SESSION['token']) . '&amp;id=' . urlencode((string)$m['id']);
      ?>
      <tr>
        <td style="font-size:11.5px; white-space:nowrap;">
          <a href="<?php echo $detailUrl; ?>" style="font-weight:600; text-decoration:none; color:#2563eb;">
            <?php echo htmlspecialchars($m['date'] . ' ' . $m['time']); ?>
          </a>
        </td>
        <td style="font-size:11.5px; max-width:190px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;" title="<?php echo htmlspecialchars($m['from_address']); ?>">
          <?php echo htmlspecialchars($m['from_address']); ?>
        </td>
        <td style="font-size:11.5px; max-width:170px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;" title="<?php echo htmlspecialchars($m['to_address']); ?>">
          <?php echo htmlspecialchars($m['to_address']); ?>
        </td>
        <td style="font-size:12px; max-width:240px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;" title="<?php echo htmlspecialchars($m['subject']); ?>">
          <a href="<?php echo $detailUrl; ?>" style="color:#0f172a; text-decoration:none;">
            <?php echo htmlspecialchars($m['subject'] !== '' ? $m['subject'] : '(no subject)'); ?>
          </a>
        </td>
        <td style="text-align:right; font-weight:700; color:<?php echo $m['is_spam'] ? '#dc2626' : '#059669'; ?>;">
          <?php echo number_format($m['sascore'], 2); ?>
        </td>
        <td style="text-align:center;">
          <?php if ($m['is_spam']): ?>
            <span class="rbl-pill rbl-pill-spam">SPAM</span>
            <?php if ($m['decisive']): ?>
              <span class="rbl-pill rbl-pill-decisive" title="Pushed over spam threshold by RBLs">RBL</span>
            <?php endif; ?>
          <?php else: ?>
            <span class="rbl-pill rbl-pill-ham">HAM</span>
          <?php endif; ?>
        </td>
        <td>
          <?php foreach ($m['matched_rbls'] as $rc => $rsVal):
              $cls = 'rbl-rule-badge';
              if (strpos($rc, 'EFA_RBL_') === 0) {
                  $cls .= ' rbl-rule-custom';
              } elseif (strpos($rc, 'URIBL_') === 0) {
                  $cls .= ' rbl-rule-uri';
              } elseif ($rsVal < 0) {
                  $cls .= ' rbl-rule-wl';
              } elseif ($rsVal > 0) {
                  $cls .= ' rbl-rule-hot';
              }
              echo '<span class="' . $cls . '">' . htmlspecialchars($rc) . ' ' . ($rsVal > 0 ? '+' : '') . sprintf('%.1f', $rsVal) . '</span>';
          endforeach; ?>
        </td>
      </tr>
      <?php endforeach; ?>
    </tbody>
  </table>
  <?php endif; ?>
</div>

<script>
function filterRblTable(q) {
    var term = (q || '').trim().toLowerCase();
    var rows = document.querySelectorAll('#rblStatsTable tbody tr');
    var shown = 0;
    for (var i = 0; i < rows.length; i++) {
        var hay = rows[i].getAttribute('data-search') || '';
        var match = (term === '' || hay.indexOf(term) !== -1);
        rows[i].style.display = match ? '' : 'none';
        if (match) shown++;
    }
    var cnt = document.getElementById('rblVisibleCount');
    if (cnt) cnt.textContent = '(' + shown.toLocaleString() + ' lists)';
}
</script>

<?php
html_end();
dbclose();
