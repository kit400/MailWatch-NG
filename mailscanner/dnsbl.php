<?php

/*
 * MailWatch for MailScanner
 * Copyright (C) 2003-2026 MailWatch Team
 *
 * DNSBL / RBL (SpamAssassin Scoring, Postfix, MailScanner) & Unbound DNS Manager
 */

require_once __DIR__ . '/functions.php';
require __DIR__ . '/login.function.php';

// Only Administrators can manage DNSBL/RBL settings
if ('A' !== ($_SESSION['user_type'] ?? 'U')) {
    header('Location: index.php');
    exit;
}

ensure_system_settings_table();

define('EFA_DNSBL_CONFIG_PATH', '/etc/eFa/dnsbl.conf');
define('EFA_DNSBL_PENDING_PATH', '/var/lib/httpd/efa-dnsbl.pending.json');
define('EFA_DNSBL_STATUS_PATH', '/var/lib/httpd/efa-dnsbl.status.json');

function efa_dnsbl_builtin_sa_rules()
{
    return [
        [
            'rule' => 'RCVD_IN_SBL',
            'zone' => 'zen.spamhaus.org',
            'category' => 'IP RBL',
            'enabled' => true,
            'score' => 2.5,
            'default_score' => 0.141,
            'description' => 'Spamhaus SBL (verified spam sources)',
        ],
        [
            'rule' => 'RCVD_IN_SBL_CSS',
            'zone' => 'zen.spamhaus.org',
            'category' => 'IP RBL',
            'enabled' => true,
            'score' => 3.3,
            'default_score' => 3.335,
            'description' => 'Spamhaus CSS (snowshoe spam sources)',
        ],
        [
            'rule' => 'RCVD_IN_XBL',
            'zone' => 'zen.spamhaus.org',
            'category' => 'IP RBL',
            'enabled' => true,
            'score' => 2.5,
            'default_score' => 0.375,
            'description' => 'Spamhaus XBL (exploited / botnet IPs)',
        ],
        [
            'rule' => 'RCVD_IN_PBL',
            'zone' => 'zen.spamhaus.org',
            'category' => 'IP RBL',
            'enabled' => true,
            'score' => 2.0,
            'default_score' => 3.335,
            'description' => 'Spamhaus PBL (end-user / dynamic IP ranges)',
        ],
        [
            'rule' => 'RCVD_IN_BL_SPAMCOP_NET',
            'zone' => 'bl.spamcop.net',
            'category' => 'IP RBL',
            'enabled' => true,
            'score' => 1.5,
            'default_score' => 1.347,
            'description' => 'SpamCop Blocking List',
        ],
        [
            'rule' => 'RCVD_IN_PSBL',
            'zone' => 'psbl.surriel.com',
            'category' => 'IP RBL',
            'enabled' => true,
            'score' => 2.0,
            'default_score' => 2.7,
            'description' => 'Passive Spam Block List (PSBL)',
        ],
        [
            'rule' => 'RCVD_IN_MSPIKE_BL',
            'zone' => 'bl.mailspike.net',
            'category' => 'IP RBL',
            'enabled' => true,
            'score' => 1.5,
            'default_score' => 0.001,
            'description' => 'Mailspike Blacklist (poor IP reputation)',
        ],
        [
            'rule' => 'URIBL_DBL_SPAM',
            'zone' => 'dbl.spamhaus.org',
            'category' => 'URI/Domain',
            'enabled' => true,
            'score' => 2.5,
            'default_score' => 2.5,
            'description' => 'Spamhaus DBL — spam domain in message URL',
        ],
        [
            'rule' => 'URIBL_DBL_PHISH',
            'zone' => 'dbl.spamhaus.org',
            'category' => 'URI/Domain',
            'enabled' => true,
            'score' => 3.5,
            'default_score' => 2.5,
            'description' => 'Spamhaus DBL — phishing domain in message URL',
        ],
        [
            'rule' => 'URIBL_DBL_MALWARE',
            'zone' => 'dbl.spamhaus.org',
            'category' => 'URI/Domain',
            'enabled' => true,
            'score' => 3.5,
            'default_score' => 2.5,
            'description' => 'Spamhaus DBL — malware domain in message URL',
        ],
        [
            'rule' => 'URIBL_BLACK',
            'zone' => 'multi.uribl.com',
            'category' => 'URI/Domain',
            'enabled' => true,
            'score' => 1.7,
            'default_score' => 1.7,
            'description' => 'URIBL Black — spam URI domain in body',
        ],
        [
            'rule' => 'RCVD_IN_DNSWL_LOW',
            'zone' => 'list.dnswl.org',
            'category' => 'DNSWL',
            'enabled' => true,
            'score' => -0.7,
            'default_score' => -0.7,
            'description' => 'DNSWL Low trust whitelist (reduces spam score)',
        ],
        [
            'rule' => 'RCVD_IN_DNSWL_MED',
            'zone' => 'list.dnswl.org',
            'category' => 'DNSWL',
            'enabled' => true,
            'score' => -2.3,
            'default_score' => -2.3,
            'description' => 'DNSWL Medium trust whitelist (reduces spam score)',
        ],
        [
            'rule' => 'RCVD_IN_DNSWL_HI',
            'zone' => 'list.dnswl.org',
            'category' => 'DNSWL',
            'enabled' => true,
            'score' => -5.0,
            'default_score' => -5.0,
            'description' => 'DNSWL High trust whitelist (reduces spam score)',
        ],
    ];
}

function efa_dnsbl_default_custom_sa_rbls()
{
    return [
        [
            'rule' => 'EFA_RBL_BARRACUDA',
            'zone' => 'b.barracudacentral.org',
            'type' => 'ip_lastexternal',
            'reply' => '127.0.0.2',
            'enabled' => true,
            'score' => 2.5,
            'description' => 'Barracuda Reputation Block List (0% FP on benchmark)',
        ],
        [
            'rule' => 'EFA_RBL_GBUDB_TRUNCATE',
            'zone' => 'truncate.gbudb.net',
            'type' => 'ip_lastexternal',
            'reply' => '127.0.0.2',
            'enabled' => true,
            'score' => 2.0,
            'description' => 'GBUdb Truncate — high-confidence spam sources (0% FP)',
        ],
        [
            'rule' => 'EFA_RBL_UCEPROTECT_L1',
            'zone' => 'dnsbl-1.uceprotect.net',
            'type' => 'ip_lastexternal',
            'reply' => '127.0.0.2',
            'enabled' => true,
            'score' => 2.0,
            'description' => 'UCEPROTECT Level 1 — individual spamming IPs only (0% FP)',
        ],
        [
            'rule' => 'EFA_RBL_POLSPAM_H1',
            'zone' => 'bl-h1.rbl.polspam.pl',
            'type' => 'ip_lastexternal',
            'reply' => '127.0.2.1',
            'enabled' => true,
            'score' => 1.5,
            'description' => 'PolSpam RBL H1 — fast EU high-precision list (0% FP)',
        ],
        [
            'rule' => 'EFA_RBL_JUNKEMAILFILTER',
            'zone' => 'black.junkemailfilter.com',
            'type' => 'ip_lastexternal',
            'reply' => '127.0.0.2',
            'enabled' => true,
            'score' => 2.0,
            'description' => 'JunkEmailFilter / Hostkarma Black (high incremental catch)',
        ],
        [
            'rule' => 'EFA_RBL_SPAMRATS_DYNA',
            'zone' => 'dyna.spamrats.com',
            'type' => 'ip_lastexternal',
            'reply' => '127.0.0.36',
            'enabled' => false,
            'score' => 2.0,
            'description' => 'SpamRATS Dyna (dynamic/residential IP)',
        ],
        [
            'rule' => 'EFA_RBL_SEM_BLACK',
            'zone' => 'bl.spameatingmonkey.net',
            'type' => 'ip_lastexternal',
            'reply' => '127.0.0.2',
            'enabled' => false,
            'score' => 2.0,
            'description' => 'SpamEatingMonkey Blacklist',
        ],
    ];
}

function efa_dnsbl_default_config()
{
    return [
        'version' => '1.1',
        'postfix' => [
            'enabled' => false,
            'rbls' => [
                [
                    'zone' => 'zen.spamhaus.org',
                    'reply' => '127.0.0.[2..11]',
                    'enabled' => true,
                    'comment' => 'Spamhaus ZEN (SBL+XBL+PBL)',
                ],
                [
                    'zone' => 'bl.spamcop.net',
                    'reply' => '127.0.0.2',
                    'enabled' => false,
                    'comment' => 'SpamCop Blocking List',
                ],
                [
                    'zone' => 'b.barracudacentral.org',
                    'reply' => '127.0.0.2',
                    'enabled' => false,
                    'comment' => 'Barracuda Reputation Block List (registration required)',
                ],
                [
                    'zone' => 'psbl.surriel.com',
                    'reply' => '127.0.0.2',
                    'enabled' => false,
                    'comment' => 'Passive Spam Block List',
                ],
            ],
            'rhsbls' => [
                [
                    'zone' => 'dbl.spamhaus.org',
                    'reply' => '127.0.1.[2..99]',
                    'enabled' => false,
                    'comment' => 'Spamhaus Domain Block List (sender domain)',
                ],
            ],
        ],
        'mailscanner' => [
            'enabled' => false,
            'rbls' => [
                ['name' => 'SPAMHAUS', 'zone' => 'zen.spamhaus.org', 'enabled' => false, 'comment' => 'Spamhaus ZEN'],
                ['name' => 'SPAMCOP', 'zone' => 'bl.spamcop.net', 'enabled' => false, 'comment' => 'SpamCop'],
                ['name' => 'BARRACUDA', 'zone' => 'b.barracudacentral.org', 'enabled' => false, 'comment' => 'Barracuda RBL'],
            ],
            'spam_lists_to_be_spam' => 1,
            'spam_lists_to_reach_high_score' => 3,
            'timeout' => 10,
        ],
        'spamassassin' => [
            'rbl_checks_enabled' => true,
            'rbl_timeout' => 15,
            'spamhaus_dqs_key' => '',
            'builtin_rules' => efa_dnsbl_builtin_sa_rules(),
            'custom_rbls' => efa_dnsbl_default_custom_sa_rbls(),
        ],
        'unbound' => [
            'mode' => 'full_recursion',
            'forwarders' => [],
            'private_zones' => [],
        ],
    ];
}

function efa_dnsbl_valid_zone($zone)
{
    $z = strtolower(rtrim(trim((string)$zone), '.'));
    if ($z === '' || strlen($z) > 253) {
        return null;
    }
    if (!preg_match('/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/', $z)) {
        return null;
    }
    return $z;
}

function efa_dnsbl_valid_reply($reply)
{
    $r = trim((string)$reply);
    if ($r === '') {
        return '';
    }
    if (!preg_match('/^127\.[0-9.\[\],]{1,30}$/', $r)) {
        return null;
    }
    return $r;
}

function efa_dnsbl_valid_sa_reply($reply)
{
    $r = trim((string)$reply);
    if ($r === '') {
        return '';
    }
    if (!preg_match('/^127\.[0-9.]{1,20}$/', $r)) {
        return null;
    }
    return $r;
}

function efa_dnsbl_effective_zone($zone, $dqsKey)
{
    if ($dqsKey === '') {
        return $zone;
    }
    $map = [
        'zen.spamhaus.org' => $dqsKey . '.zen.dq.spamhaus.net',
        'dbl.spamhaus.org' => $dqsKey . '.dbl.dq.spamhaus.net',
        'sbl.spamhaus.org' => $dqsKey . '.sbl.dq.spamhaus.net',
        'xbl.spamhaus.org' => $dqsKey . '.xbl.dq.spamhaus.net',
        'pbl.spamhaus.org' => $dqsKey . '.pbl.dq.spamhaus.net',
    ];
    return $map[$zone] ?? $zone;
}

function efa_dnsbl_merge_loaded($parsed)
{
    $defaults = efa_dnsbl_default_config();
    $cfg = $defaults;

    if (isset($parsed['postfix']) && is_array($parsed['postfix'])) {
        $cfg['postfix']['enabled'] = isset($parsed['postfix']['enabled']) ? (bool)$parsed['postfix']['enabled'] : $defaults['postfix']['enabled'];
        if (isset($parsed['postfix']['rbls']) && is_array($parsed['postfix']['rbls'])) {
            $cfg['postfix']['rbls'] = $parsed['postfix']['rbls'];
        }
        if (isset($parsed['postfix']['rhsbls']) && is_array($parsed['postfix']['rhsbls'])) {
            $cfg['postfix']['rhsbls'] = $parsed['postfix']['rhsbls'];
        }
    }

    if (isset($parsed['mailscanner']) && is_array($parsed['mailscanner'])) {
        $cfg['mailscanner'] = array_merge($defaults['mailscanner'], $parsed['mailscanner']);
    }

    if (isset($parsed['spamassassin']) && is_array($parsed['spamassassin'])) {
        $sa = $parsed['spamassassin'];
        $cfg['spamassassin']['rbl_checks_enabled'] = isset($sa['rbl_checks_enabled']) ? (bool)$sa['rbl_checks_enabled'] : true;
        $cfg['spamassassin']['rbl_timeout'] = isset($sa['rbl_timeout']) ? (int)$sa['rbl_timeout'] : 15;
        $cfg['spamassassin']['spamhaus_dqs_key'] = (string)($sa['spamhaus_dqs_key'] ?? '');

        $ovMap = [];
        if (isset($sa['builtin_rules']) && is_array($sa['builtin_rules'])) {
            foreach ($sa['builtin_rules'] as $r) {
                if (is_array($r) && !empty($r['rule'])) {
                    $ovMap[strtoupper($r['rule'])] = $r;
                }
            }
        }
        $mergedBuiltin = [];
        foreach (efa_dnsbl_builtin_sa_rules() as $base) {
            $ov = $ovMap[$base['rule']] ?? [];
            $mergedBuiltin[] = [
                'rule' => $base['rule'],
                'zone' => $base['zone'],
                'category' => $base['category'],
                'enabled' => isset($ov['enabled']) ? (bool)$ov['enabled'] : $base['enabled'],
                'score' => isset($ov['score']) ? (float)$ov['score'] : $base['score'],
                'default_score' => $base['default_score'],
                'description' => $base['description'],
            ];
        }
        $cfg['spamassassin']['builtin_rules'] = $mergedBuiltin;

        if (isset($sa['custom_rbls']) && is_array($sa['custom_rbls'])) {
            $cfg['spamassassin']['custom_rbls'] = $sa['custom_rbls'];
        }
    }

    if (isset($parsed['unbound']) && is_array($parsed['unbound'])) {
        $ub = $parsed['unbound'];
        $mode = (string)($ub['mode'] ?? 'full_recursion');
        if ($mode === 'dnsbl_direct') {
            $mode = 'full_recursion';
        }
        $cfg['unbound']['mode'] = in_array($mode, ['full_recursion', 'forwarders'], true) ? $mode : 'full_recursion';
        $cfg['unbound']['forwarders'] = is_array($ub['forwarders'] ?? null) ? array_values($ub['forwarders']) : [];
        $cfg['unbound']['private_zones'] = is_array($ub['private_zones'] ?? null) ? array_values($ub['private_zones']) : [];
    }

    return $cfg;
}

function efa_dnsbl_load_config()
{
    if (is_readable(EFA_DNSBL_CONFIG_PATH)) {
        $raw = @file_get_contents(EFA_DNSBL_CONFIG_PATH);
        $parsed = $raw ? json_decode($raw, true) : null;
        if (is_array($parsed)) {
            return efa_dnsbl_merge_loaded($parsed);
        }
    }

    $dbJson = get_system_setting('DNSBL_CONFIG', '');
    if (is_string($dbJson) && $dbJson !== '') {
        $parsed = json_decode($dbJson, true);
        if (is_array($parsed)) {
            return efa_dnsbl_merge_loaded($parsed);
        }
    }

    return efa_dnsbl_default_config();
}

function efa_dnsbl_test_zone($zone, $isRhsbl = false, $dqsKey = '')
{
    $effZone = efa_dnsbl_effective_zone($zone, $dqsKey);
    $posQuery = $isRhsbl ? ('dbltest.com.' . $effZone) : ('2.0.0.127.' . $effZone);
    $negQuery = $isRhsbl ? ('example.com.' . $effZone) : ('1.1.1.1.' . $effZone);

    $resolveA = function ($q) {
        $recs = @dns_get_record($q, DNS_A);
        $ips = [];
        if (is_array($recs)) {
            foreach ($recs as $r) {
                if (!empty($r['ip'])) {
                    $ips[] = $r['ip'];
                }
            }
        }
        return array_values(array_unique($ips));
    };

    $resolveTxt = function ($q) {
        $recs = @dns_get_record($q, DNS_TXT);
        if (is_array($recs) && !empty($recs[0]['txt'])) {
            return (string)$recs[0]['txt'];
        }
        return '';
    };

    $pos = $resolveA($posQuery);
    if (empty($pos)) {
        usleep(300000);
        $pos = $resolveA($posQuery);
    }
    $neg = $resolveA($negQuery);
    $all = array_merge($pos, $neg);

    foreach ($all as $ip) {
        if ($ip === '127.255.255.254') {
            $txt = $resolveTxt($posQuery) ?: $resolveTxt($negQuery);
            return [
                'status' => 'open_resolver',
                'badge' => 'BLOCKED (Open Resolver)',
                'detail' => 'Returned 127.255.255.254' . ($txt ? ' — ' . $txt : '') . '. Switch Unbound to Direct Root Recursion or add a Spamhaus DQS key.',
            ];
        }
        if ($ip === '127.255.255.255') {
            $txt = $resolveTxt($posQuery) ?: $resolveTxt($negQuery);
            return [
                'status' => 'rate_limited',
                'badge' => 'RATE LIMITED',
                'detail' => 'Returned 127.255.255.255' . ($txt ? ' — ' . $txt : '') . '. Query volume limit exceeded.',
            ];
        }
        if (strpos($ip, '127.255.255.') === 0) {
            return [
                'status' => 'error',
                'badge' => 'ERROR (' . $ip . ')',
                'detail' => 'DNSBL returned error code ' . $ip . ' for ' . $effZone,
            ];
        }
    }

    if (!empty($neg)) {
        return [
            'status' => 'warning',
            'badge' => 'WARNING',
            'detail' => 'Clean test (' . $negQuery . ') returned: ' . implode(', ', $neg),
        ];
    }

    if (!empty($pos)) {
        return [
            'status' => 'ok',
            'badge' => 'OK',
            'detail' => 'Test query (' . $posQuery . ') returned: ' . implode(', ', $pos),
        ];
    }

    return [
        'status' => 'no_response',
        'badge' => 'NO TEST RECORD',
        'detail' => 'No A record for ' . $posQuery . ' (list may require registration or does not serve a test record).',
    ];
}

// AJAX live DNSBL diagnostics endpoint (checks all unique zones from SA + Postfix)
if (isset($_GET['ajax']) && $_GET['ajax'] === 'test') {
    header('Content-Type: application/json; charset=utf-8');
    $cfg = efa_dnsbl_load_config();
    $dqs = (string)($cfg['spamassassin']['spamhaus_dqs_key'] ?? '');
    $zones = [];

    foreach ($cfg['spamassassin']['builtin_rules'] as $item) {
        $z = $item['zone'];
        $isRhs = ($item['category'] === 'URI/Domain');
        $isOn = !empty($cfg['spamassassin']['rbl_checks_enabled']) && !empty($item['enabled']);
        if (!isset($zones[$z])) {
            $zones[$z] = ['is_rhs' => $isRhs, 'sa' => $isOn, 'pf' => false, 'type' => $item['category']];
        } elseif ($isOn) {
            $zones[$z]['sa'] = true;
        }
    }
    foreach ($cfg['spamassassin']['custom_rbls'] as $item) {
        $z = $item['zone'];
        $isRhs = ($item['type'] === 'uribl');
        $isOn = !empty($cfg['spamassassin']['rbl_checks_enabled']) && !empty($item['enabled']);
        if (!isset($zones[$z])) {
            $zones[$z] = ['is_rhs' => $isRhs, 'sa' => $isOn, 'pf' => false, 'type' => $isRhs ? 'URI/Domain' : 'IP RBL'];
        } elseif ($isOn) {
            $zones[$z]['sa'] = true;
        }
    }
    foreach ($cfg['postfix']['rbls'] as $item) {
        $z = $item['zone'];
        $isOn = !empty($cfg['postfix']['enabled']) && !empty($item['enabled']);
        if (!isset($zones[$z])) {
            $zones[$z] = ['is_rhs' => false, 'sa' => false, 'pf' => $isOn, 'type' => 'IP RBL'];
        } elseif ($isOn) {
            $zones[$z]['pf'] = true;
        }
    }
    foreach ($cfg['postfix']['rhsbls'] as $item) {
        $z = $item['zone'];
        $isOn = !empty($cfg['postfix']['enabled']) && !empty($item['enabled']);
        if (!isset($zones[$z])) {
            $zones[$z] = ['is_rhs' => true, 'sa' => false, 'pf' => $isOn, 'type' => 'URI/Domain'];
        } elseif ($isOn) {
            $zones[$z]['pf'] = true;
        }
    }

    $results = [];
    foreach ($zones as $z => $meta) {
        $res = efa_dnsbl_test_zone($z, $meta['is_rhs'], $dqs);
        $res['zone'] = $z;
        $res['type'] = $meta['type'];
        $usedBy = [];
        if ($meta['sa']) {
            $usedBy[] = 'SA Score';
        }
        if ($meta['pf']) {
            $usedBy[] = 'Postfix Reject';
        }
        $res['used_by'] = !empty($usedBy) ? implode(' + ', $usedBy) : 'Disabled';
        $res['enabled'] = !empty($usedBy);
        $results[] = $res;
    }

    echo json_encode(['ok' => true, 'results' => $results]);
    dbclose();
    exit;
}

$cfg = efa_dnsbl_load_config();
$message = '';
$messageType = 'success';
$applyLogs = [];
$activeTab = $_POST['active_tab'] ?? 'tab-sa';

if ($_SERVER['REQUEST_METHOD'] === 'POST' && ($_POST['action'] ?? '') === 'save_dnsbl') {
    if (false === checkFormToken('/dnsbl.php save token', $_POST['formtoken'] ?? '')) {
        $message = 'Security token invalid or expired. Please try again.';
        $messageType = 'error';
    } else {
        $errors = [];

        // 1. SpamAssassin Built-in Rules & Custom RBLs
        $saEnabled = isset($_POST['sa_rbl_enabled']);
        $saTimeout = max(3, min(60, (int)($_POST['sa_rbl_timeout'] ?? 15)));
        $dqsKey = trim((string)($_POST['sa_dqs_key'] ?? ''));
        if ($dqsKey !== '' && !preg_match('/^[a-zA-Z0-9]{16,64}$/', $dqsKey)) {
            $errors[] = 'Invalid Spamhaus DQS key (expected 16-64 alphanumeric characters).';
        }

        $saBuiltinEnabled = $_POST['sa_builtin_enabled'] ?? [];
        $saBuiltinScore = $_POST['sa_builtin_score'] ?? [];
        $builtinRules = [];
        foreach (efa_dnsbl_builtin_sa_rules() as $base) {
            $rname = $base['rule'];
            $rawSc = $saBuiltinScore[$rname] ?? $base['score'];
            $sc = is_numeric($rawSc) ? round(max(-10.0, min(20.0, (float)$rawSc)), 3) : $base['score'];
            $builtinRules[] = [
                'rule' => $rname,
                'zone' => $base['zone'],
                'category' => $base['category'],
                'enabled' => isset($saBuiltinEnabled[$rname]),
                'score' => $sc,
                'default_score' => $base['default_score'],
                'description' => $base['description'],
            ];
        }

        $customRbls = [];
        $seenCustom = array_flip(array_column($builtinRules, 'rule'));
        $cRules = $_POST['sa_custom_rule'] ?? [];
        $cZones = $_POST['sa_custom_zone'] ?? [];
        $cTypes = $_POST['sa_custom_type'] ?? [];
        $cReplies = $_POST['sa_custom_reply'] ?? [];
        $cScores = $_POST['sa_custom_score'] ?? [];
        $cDescs = $_POST['sa_custom_desc'] ?? [];
        $cEnabledMap = $_POST['sa_custom_enabled'] ?? [];
        $cDeleteMap = $_POST['sa_custom_delete'] ?? [];

        if (is_array($cRules)) {
            foreach ($cRules as $idx => $rawRule) {
                if (isset($cDeleteMap[$idx])) {
                    continue;
                }
                $rname = strtoupper(trim((string)$rawRule));
                $z = efa_dnsbl_valid_zone($cZones[$idx] ?? '');
                $rtype = (string)($cTypes[$idx] ?? 'ip_lastexternal');
                $rep = efa_dnsbl_valid_sa_reply($cReplies[$idx] ?? '');
                if (!preg_match('/^[A-Z][A-Z0-9_]{2,47}$/', $rname)) {
                    $errors[] = 'Invalid custom SA rule name: ' . htmlspecialchars($rname) . ' (use A-Z, 0-9, _).';
                    continue;
                }
                if ($z === null) {
                    $errors[] = 'Invalid custom SA RBL zone for ' . htmlspecialchars($rname) . '.';
                    continue;
                }
                if (!in_array($rtype, ['ip_lastexternal', 'ip_all', 'uribl'], true)) {
                    $rtype = 'ip_lastexternal';
                }
                if ($rep === null) {
                    $errors[] = 'Invalid return code for ' . htmlspecialchars($rname) . ' (expected e.g. 127.0.0.2 or empty).';
                    continue;
                }
                if (isset($seenCustom[$rname])) {
                    continue;
                }
                $seenCustom[$rname] = true;
                $rawSc = $cScores[$idx] ?? 2.0;
                $sc = is_numeric($rawSc) ? round(max(-10.0, min(20.0, (float)$rawSc)), 3) : 2.0;
                $customRbls[] = [
                    'rule' => $rname,
                    'zone' => $z,
                    'type' => $rtype,
                    'reply' => $rep,
                    'enabled' => isset($cEnabledMap[$idx]),
                    'score' => $sc,
                    'description' => trim(preg_replace('/[\r\n\t]+/', ' ', (string)($cDescs[$idx] ?? ''))) ?: ('Listed in ' . $z),
                ];
            }
        }

        // Optional newly added custom SA RBL
        $newSaRule = strtoupper(trim((string)($_POST['new_sa_rule'] ?? '')));
        $newSaZone = trim((string)($_POST['new_sa_zone'] ?? ''));
        if ($newSaRule !== '' || $newSaZone !== '') {
            $z = efa_dnsbl_valid_zone($newSaZone);
            $rtype = (string)($_POST['new_sa_type'] ?? 'ip_lastexternal');
            if (!in_array($rtype, ['ip_lastexternal', 'ip_all', 'uribl'], true)) {
                $rtype = 'ip_lastexternal';
            }
            $rep = efa_dnsbl_valid_sa_reply($_POST['new_sa_reply'] ?? '');
            if ($newSaRule === '' && $z !== null) {
                $slug = strtoupper(preg_replace('/[^a-zA-Z0-9]+/', '_', explode('.', $z)[0] . '_' . (explode('.', $z)[1] ?? 'RBL')));
                $newSaRule = substr('EFA_RBL_' . trim($slug, '_'), 0, 47);
            }
            if (!preg_match('/^[A-Z][A-Z0-9_]{2,47}$/', $newSaRule)) {
                $errors[] = 'Invalid new SA rule name: ' . htmlspecialchars($newSaRule) . ' (use uppercase letters, digits, underscore).';
            } elseif ($z === null) {
                $errors[] = 'Invalid new SA RBL zone: ' . htmlspecialchars($newSaZone);
            } elseif ($rep === null) {
                $errors[] = 'Invalid new SA return code (expected e.g. 127.0.0.2 or empty).';
            } elseif (!isset($seenCustom[$newSaRule])) {
                $rawSc = $_POST['new_sa_score'] ?? 2.0;
                $sc = is_numeric($rawSc) ? round(max(-10.0, min(20.0, (float)$rawSc)), 3) : 2.0;
                $customRbls[] = [
                    'rule' => $newSaRule,
                    'zone' => $z,
                    'type' => $rtype,
                    'reply' => $rep,
                    'enabled' => true,
                    'score' => $sc,
                    'description' => trim(preg_replace('/[\r\n\t]+/', ' ', (string)($_POST['new_sa_desc'] ?? ''))) ?: ('Listed in ' . $z),
                ];
            }
        }

        // 2. Postfix IP RBLs
        $pfEnabled = isset($_POST['postfix_enabled']);
        $pfRbls = [];
        $pfZones = $_POST['pf_rbl_zone'] ?? [];
        $pfReplies = $_POST['pf_rbl_reply'] ?? [];
        $pfComments = $_POST['pf_rbl_comment'] ?? [];
        $pfEnabledMap = $_POST['pf_rbl_enabled'] ?? [];
        $pfDeleteMap = $_POST['pf_rbl_delete'] ?? [];
        $seenPf = [];
        if (is_array($pfZones)) {
            foreach ($pfZones as $idx => $rawZone) {
                if (isset($pfDeleteMap[$idx])) {
                    continue;
                }
                $z = efa_dnsbl_valid_zone($rawZone);
                if ($z === null) {
                    if (trim((string)$rawZone) !== '') {
                        $errors[] = 'Invalid Postfix RBL domain: ' . htmlspecialchars((string)$rawZone);
                    }
                    continue;
                }
                if (isset($seenPf[$z])) {
                    continue;
                }
                $seenPf[$z] = true;
                $rep = efa_dnsbl_valid_reply($pfReplies[$idx] ?? '');
                if ($rep === null) {
                    $errors[] = 'Invalid Postfix reply filter for ' . htmlspecialchars($z);
                    continue;
                }
                if ($z === 'zen.spamhaus.org' && $rep === '') {
                    $rep = '127.0.0.[2..11]';
                }
                $pfRbls[] = [
                    'zone' => $z,
                    'reply' => $rep,
                    'enabled' => isset($pfEnabledMap[$idx]),
                    'comment' => trim(preg_replace('/[\r\n\t]+/', ' ', (string)($pfComments[$idx] ?? ''))),
                ];
            }
        }
        $newPfZone = trim((string)($_POST['new_pf_rbl_zone'] ?? ''));
        if ($newPfZone !== '') {
            $z = efa_dnsbl_valid_zone($newPfZone);
            $rep = efa_dnsbl_valid_reply($_POST['new_pf_rbl_reply'] ?? '');
            if ($z === null) {
                $errors[] = 'Invalid new Postfix RBL zone: ' . htmlspecialchars($newPfZone);
            } elseif ($rep === null) {
                $errors[] = 'Invalid reply filter for new Postfix RBL.';
            } elseif (!isset($seenPf[$z])) {
                if ($z === 'zen.spamhaus.org' && $rep === '') {
                    $rep = '127.0.0.[2..11]';
                }
                $pfRbls[] = [
                    'zone' => $z,
                    'reply' => $rep,
                    'enabled' => true,
                    'comment' => trim(preg_replace('/[\r\n\t]+/', ' ', (string)($_POST['new_pf_rbl_comment'] ?? ''))),
                ];
            }
        }

        // 3. Postfix RHSBLs
        $pfRhsbls = [];
        $rhsZones = $_POST['pf_rhsbl_zone'] ?? [];
        $rhsReplies = $_POST['pf_rhsbl_reply'] ?? [];
        $rhsComments = $_POST['pf_rhsbl_comment'] ?? [];
        $rhsEnabledMap = $_POST['pf_rhsbl_enabled'] ?? [];
        $rhsDeleteMap = $_POST['pf_rhsbl_delete'] ?? [];
        $seenRhs = [];
        if (is_array($rhsZones)) {
            foreach ($rhsZones as $idx => $rawZone) {
                if (isset($rhsDeleteMap[$idx])) {
                    continue;
                }
                $z = efa_dnsbl_valid_zone($rawZone);
                if ($z === null) {
                    continue;
                }
                if (isset($seenRhs[$z])) {
                    continue;
                }
                $seenRhs[$z] = true;
                $rep = efa_dnsbl_valid_reply($rhsReplies[$idx] ?? '');
                if ($rep === null) {
                    $errors[] = 'Invalid RHSBL reply filter for ' . htmlspecialchars($z);
                    continue;
                }
                if ($z === 'dbl.spamhaus.org' && $rep === '') {
                    $rep = '127.0.1.[2..99]';
                }
                $pfRhsbls[] = [
                    'zone' => $z,
                    'reply' => $rep,
                    'enabled' => isset($rhsEnabledMap[$idx]),
                    'comment' => trim(preg_replace('/[\r\n\t]+/', ' ', (string)($rhsComments[$idx] ?? ''))),
                ];
            }
        }
        $newRhsZone = trim((string)($_POST['new_pf_rhsbl_zone'] ?? ''));
        if ($newRhsZone !== '') {
            $z = efa_dnsbl_valid_zone($newRhsZone);
            $rep = efa_dnsbl_valid_reply($_POST['new_pf_rhsbl_reply'] ?? '');
            if ($z === null) {
                $errors[] = 'Invalid new Postfix RHSBL zone: ' . htmlspecialchars($newRhsZone);
            } elseif ($rep === null) {
                $errors[] = 'Invalid reply filter for new RHSBL.';
            } elseif (!isset($seenRhs[$z])) {
                if ($z === 'dbl.spamhaus.org' && $rep === '') {
                    $rep = '127.0.1.[2..99]';
                }
                $pfRhsbls[] = [
                    'zone' => $z,
                    'reply' => $rep,
                    'enabled' => true,
                    'comment' => trim(preg_replace('/[\r\n\t]+/', ' ', (string)($_POST['new_pf_rhsbl_comment'] ?? ''))),
                ];
            }
        }

        // 4. MailScanner RBLs
        $msEnabled = isset($_POST['ms_enabled']);
        $msRbls = [];
        $msNames = $_POST['ms_rbl_name'] ?? [];
        $msZones = $_POST['ms_rbl_zone'] ?? [];
        $msComments = $_POST['ms_rbl_comment'] ?? [];
        $msEnabledMap = $_POST['ms_rbl_enabled'] ?? [];
        $msDeleteMap = $_POST['ms_rbl_delete'] ?? [];
        $seenMs = [];
        if (is_array($msNames)) {
            foreach ($msNames as $idx => $rawName) {
                if (isset($msDeleteMap[$idx])) {
                    continue;
                }
                $name = strtoupper(trim((string)$rawName));
                $z = efa_dnsbl_valid_zone($msZones[$idx] ?? '');
                if (!preg_match('/^[A-Z0-9_-]{2,32}$/', $name) || $z === null) {
                    $errors[] = 'Invalid MailScanner RBL entry: ' . htmlspecialchars($name);
                    continue;
                }
                if (isset($seenMs[$name])) {
                    continue;
                }
                $seenMs[$name] = true;
                $msRbls[] = [
                    'name' => $name,
                    'zone' => $z,
                    'enabled' => isset($msEnabledMap[$idx]),
                    'comment' => trim(preg_replace('/[\r\n\t]+/', ' ', (string)($msComments[$idx] ?? ''))),
                ];
            }
        }
        $msToBeSpam = max(1, min(10, (int)($_POST['ms_to_be_spam'] ?? 1)));
        $msHighScore = max(1, min(10, (int)($_POST['ms_high_score'] ?? 3)));
        $msTimeout = max(2, min(60, (int)($_POST['ms_timeout'] ?? 10)));

        // 5. Unbound
        $ubMode = (string)($_POST['unbound_mode'] ?? 'full_recursion');
        if ($ubMode === 'dnsbl_direct') {
            $ubMode = 'full_recursion';
        }
        if (!in_array($ubMode, ['full_recursion', 'forwarders'], true)) {
            $ubMode = 'full_recursion';
        }
        $ubForwarders = [];
        foreach (preg_split('/[\r\n,\s]+/', (string)($_POST['unbound_forwarders'] ?? '')) as $ipStr) {
            $ipStr = trim($ipStr);
            if ($ipStr === '') {
                continue;
            }
            if (filter_var($ipStr, FILTER_VALIDATE_IP) === false) {
                $errors[] = 'Invalid Unbound forwarder IP address: ' . htmlspecialchars($ipStr);
            } else {
                $ubForwarders[] = $ipStr;
            }
        }
        $ubForwarders = array_values(array_unique($ubForwarders));

        $privateZones = [];
        foreach (preg_split('/[\r\n,]+/', (string)($_POST['unbound_private_zones'] ?? '')) as $line) {
            $line = trim($line);
            if ($line === '') {
                continue;
            }
            $z = efa_dnsbl_valid_zone($line);
            if ($z === null) {
                $errors[] = 'Invalid Unbound private split-DNS zone: ' . htmlspecialchars($line);
            } else {
                $privateZones[] = $z;
            }
        }
        $privateZones = array_values(array_unique($privateZones));
        if ($ubMode === 'forwarders' && empty($ubForwarders)) {
            $errors[] = 'Upstream Forwarders mode requires at least one valid DNS forwarder IP address.';
        }

        if (!empty($errors)) {
            $message = implode('<br>', $errors);
            $messageType = 'error';
        } else {
            $newCfg = [
                'version' => '1.1',
                'postfix' => [
                    'enabled' => $pfEnabled,
                    'rbls' => $pfRbls,
                    'rhsbls' => $pfRhsbls,
                ],
                'mailscanner' => [
                    'enabled' => $msEnabled,
                    'rbls' => $msRbls,
                    'spam_lists_to_be_spam' => $msToBeSpam,
                    'spam_lists_to_reach_high_score' => $msHighScore,
                    'timeout' => $msTimeout,
                ],
                'spamassassin' => [
                    'rbl_checks_enabled' => $saEnabled,
                    'rbl_timeout' => $saTimeout,
                    'spamhaus_dqs_key' => $dqsKey,
                    'builtin_rules' => $builtinRules,
                    'custom_rbls' => $customRbls,
                ],
                'unbound' => [
                    'mode' => $ubMode,
                    'forwarders' => $ubForwarders,
                    'private_zones' => $privateZones,
                ],
            ];

            $cfg = $newCfg;
            $jsonPayload = json_encode($newCfg, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n";
            set_system_setting('DNSBL_CONFIG', $jsonPayload);

            $tmpPending = EFA_DNSBL_PENDING_PATH . '.tmp.' . getmypid();
            $written = @file_put_contents($tmpPending, $jsonPayload);
            if ($written !== false && @rename($tmpPending, EFA_DNSBL_PENDING_PATH)) {
                $applied = false;
                for ($i = 0; $i < 35; $i++) {
                    usleep(200000);
                    clearstatcache(true, EFA_DNSBL_PENDING_PATH);
                    if (!file_exists(EFA_DNSBL_PENDING_PATH)) {
                        $applied = true;
                        break;
                    }
                }

                $statusData = is_readable(EFA_DNSBL_STATUS_PATH)
                    ? json_decode((string)@file_get_contents(EFA_DNSBL_STATUS_PATH), true)
                    : null;

                if ($applied && is_array($statusData)) {
                    $applyLogs = $statusData['logs'] ?? [];
                    if (!empty($statusData['ok'])) {
                        $message = 'DNSBL/RBL scoring and Unbound settings saved and applied successfully.';
                        $messageType = 'success';
                        audit_log('Updated DNSBL/RBL & Unbound configuration (applied)', $_SESSION['myusername']);
                    } else {
                        $message = 'Saved to database, but system apply reported an error: ' . htmlspecialchars((string)($statusData['message'] ?? 'Unknown error'));
                        $messageType = 'error';
                    }
                } else {
                    $message = 'Configuration saved and queued for apply. If <code>efa-dnsbl-apply.path</code> is not running yet, run <code>sudo /usr/sbin/eFa-DNSBL --apply-pending</code>.';
                    $messageType = 'warning';
                    audit_log('Updated DNSBL/RBL & Unbound configuration (pending apply)', $_SESSION['myusername']);
                }
            } else {
                @unlink($tmpPending);
                $message = 'Saved to database, but could not write apply trigger to <code>' . EFA_DNSBL_PENDING_PATH . '</code>.';
                $messageType = 'warning';
            }
        }
    }
}

$lastStatus = is_readable(EFA_DNSBL_STATUS_PATH)
    ? json_decode((string)@file_get_contents(EFA_DNSBL_STATUS_PATH), true)
    : null;

$msReqScore = get_conf_var('RequiredSpamAssassinScore') ?: '4';
$msHighScoreConf = get_conf_var('HighSpamAssassinScore') ?: '7';

$activeSaCount = 0;
if (!empty($cfg['spamassassin']['rbl_checks_enabled'])) {
    foreach ($cfg['spamassassin']['builtin_rules'] as $r) {
        if (!empty($r['enabled'])) {
            $activeSaCount++;
        }
    }
    foreach ($cfg['spamassassin']['custom_rbls'] as $r) {
        if (!empty($r['enabled'])) {
            $activeSaCount++;
        }
    }
}

$activePfCount = 0;
if (!empty($cfg['postfix']['enabled'])) {
    foreach ($cfg['postfix']['rbls'] as $r) {
        if (!empty($r['enabled'])) {
            $activePfCount++;
        }
    }
    foreach ($cfg['postfix']['rhsbls'] as $r) {
        if (!empty($r['enabled'])) {
            $activePfCount++;
        }
    }
}

html_start('DNSBL / RBL & Unbound DNS Management', 0, false, false);
?>

<style>
.dnsbl-summary-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
    gap: 12px;
    margin-bottom: 18px;
}
.dnsbl-stat-box {
    background: var(--bg-card, #ffffff);
    border: 1px solid var(--border-color, #e2e8f0);
    border-radius: 10px;
    padding: 14px 16px;
    display: flex;
    flex-direction: column;
    gap: 4px;
}
.dnsbl-stat-label {
    font-size: 11px;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    color: var(--text-muted, #64748b);
    font-weight: 600;
}
.dnsbl-stat-val {
    font-size: 15px;
    font-weight: 700;
    color: var(--text-primary, #0f172a);
}
.dnsbl-table {
    width: 100%;
    border-collapse: collapse;
    font-size: 13px;
}
.dnsbl-table th, .dnsbl-table td {
    padding: 9px 8px;
    border-bottom: 1px solid var(--border-color, #e2e8f0);
    text-align: left;
    vertical-align: middle;
}
.dnsbl-table th {
    font-size: 11px;
    text-transform: uppercase;
    letter-spacing: 0.04em;
    color: var(--text-muted, #64748b);
}
.dnsbl-input {
    width: 100%;
    box-sizing: border-box;
    padding: 6px 9px;
    border: 1px solid var(--border-color, #cbd5e1);
    border-radius: 6px;
    background: var(--bg-input, #ffffff);
    color: var(--text-primary, #0f172a);
    font-size: 13px;
}
.dnsbl-input-mono {
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
}
.dnsbl-score-input {
    width: 82px;
    padding: 5px 7px;
    border: 1px solid var(--border-color, #cbd5e1);
    border-radius: 6px;
    background: var(--bg-input, #ffffff);
    color: var(--text-primary, #0f172a);
    font-weight: 700;
    font-size: 13px;
    text-align: right;
}
.dnsbl-add-grid-sa {
    display: grid;
    grid-template-columns: 1.4fr 1.8fr 1.2fr 1fr 0.8fr 1.8fr;
    gap: 8px;
    margin-top: 12px;
    padding: 12px;
    background: var(--bg-subtle, #f8fafc);
    border: 1px dashed var(--border-color, #cbd5e1);
    border-radius: 8px;
}
.dnsbl-add-row {
    display: grid;
    grid-template-columns: 2fr 1.3fr 2fr;
    gap: 10px;
    margin-top: 12px;
    padding: 12px;
    background: var(--bg-subtle, #f8fafc);
    border: 1px dashed var(--border-color, #cbd5e1);
    border-radius: 8px;
}
.dnsbl-mode-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
    gap: 12px;
    margin-bottom: 16px;
}
.dnsbl-mode-card {
    border: 2px solid var(--border-color, #e2e8f0);
    border-radius: 10px;
    padding: 14px;
    cursor: pointer;
    display: block;
    transition: border-color 0.15s ease, background 0.15s ease;
}
.dnsbl-mode-card.is-selected {
    border-color: #2563eb;
    background: rgba(37, 99, 235, 0.05);
}
.dnsbl-mode-card input[type="radio"] { margin-right: 6px; }
.dnsbl-mode-title { font-weight: 700; font-size: 14px; margin-bottom: 6px; }
.dnsbl-mode-desc { font-size: 12px; color: var(--text-muted, #64748b); line-height: 1.45; }
.dnsbl-pill {
    display: inline-block;
    padding: 2px 8px;
    border-radius: 999px;
    font-size: 11px;
    font-weight: 700;
}
.dnsbl-pill-ok { background: #dcfce7; color: #166534; }
.dnsbl-pill-err { background: #fee2e2; color: #991b1b; }
.dnsbl-pill-warn { background: #fef3c7; color: #92400e; }
.dnsbl-pill-info { background: #dbeafe; color: #1e40af; }
.dnsbl-pill-muted { background: #e2e8f0; color: #475569; }
.dnsbl-test-btn {
    background: #0f766e;
    color: #fff;
    border: none;
    padding: 9px 16px;
    border-radius: 8px;
    font-weight: 600;
    font-size: 13px;
    cursor: pointer;
}
.dnsbl-test-btn:hover { background: #115e59; }
.dnsbl-test-btn:disabled { opacity: 0.6; cursor: wait; }
.dnsbl-apply-log {
    margin: 8px 0 0 18px;
    font-size: 12px;
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
}
.settings-alert-warning {
    background: #fffbeb;
    border: 1px solid #f59e0b;
    color: #92400e;
}
.dnsbl-default-hint {
    font-size: 11px;
    color: var(--text-muted, #64748b);
    display: block;
    margin-top: 2px;
}
</style>

<div class="settings-container">
    <div class="settings-header" style="justify-content: space-between; flex-wrap: wrap; gap: 12px;">
        <div style="display: flex; align-items: center; gap: 14px;">
            <div class="settings-header-icon">🎯</div>
            <div>
                <h2>DNSBL / RBL Scoring &amp; Unbound DNS</h2>
                <p class="settings-subtitle">Manage SpamAssassin DNSBL/URIBL/DNSWL scoring rules (quarantine with full visibility in MailWatch), Unbound recursion, and optional Postfix hard reject.</p>
            </div>
        </div>
        <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap;">
            <a href="rep_dnsbl_stats.php" class="dnsbl-test-btn" style="background: #2563eb; text-decoration: none; display: inline-flex; align-items: center; gap: 6px;">📊 Effectiveness Stats <?php echo mw_new_badge('6.0.11'); ?></a>
            <button type="button" id="btnRunDnsblTest" class="dnsbl-test-btn" onclick="runDnsblDiagnostics()">🔍 Test DNSBL / Resolver</button>
        </div>
    </div>

    <?php if (!empty($message)): ?>
        <div class="settings-alert settings-alert-<?php echo htmlspecialchars($messageType); ?>">
            <div>
                <?php echo ($messageType === 'success' ? '✅ ' : ($messageType === 'warning' ? '⚠️ ' : '❌ ')) . $message; ?>
                <?php if (!empty($applyLogs)): ?>
                    <ul class="dnsbl-apply-log">
                        <?php foreach ($applyLogs as $l): ?>
                            <li><?php echo htmlspecialchars((string)$l); ?></li>
                        <?php endforeach; ?>
                    </ul>
                <?php endif; ?>
            </div>
        </div>
    <?php endif; ?>

    <!-- Summary Cards -->
    <div class="dnsbl-summary-grid">
        <div class="dnsbl-stat-box">
            <span class="dnsbl-stat-label">SpamAssassin RBL Scoring</span>
            <span class="dnsbl-stat-val">
                <?php if (!empty($cfg['spamassassin']['rbl_checks_enabled'])): ?>
                    <span class="dnsbl-pill dnsbl-pill-ok">ACTIVE (<?php echo $activeSaCount; ?> rules<?php echo !empty($cfg['spamassassin']['spamhaus_dqs_key']) ? ' + DQS' : ''; ?>)</span>
                <?php else: ?>
                    <span class="dnsbl-pill dnsbl-pill-warn">SKIPPED</span>
                <?php endif; ?>
            </span>
        </div>
        <div class="dnsbl-stat-box">
            <span class="dnsbl-stat-label">MailScanner Spam Thresholds</span>
            <span class="dnsbl-stat-val">
                Spam &ge; <?php echo htmlspecialchars((string)$msReqScore); ?> &nbsp;/&nbsp; High &ge; <?php echo htmlspecialchars((string)$msHighScoreConf); ?>
            </span>
        </div>
        <div class="dnsbl-stat-box">
            <span class="dnsbl-stat-label">Unbound Resolver Mode</span>
            <span class="dnsbl-stat-val">
                <?php $curUbModeSummary = (($cfg['unbound']['mode'] ?? 'full_recursion') === 'forwarders') ? 'forwarders' : 'full_recursion'; ?>
                <span class="dnsbl-pill <?php echo ($curUbModeSummary === 'forwarders' ? 'dnsbl-pill-warn' : 'dnsbl-pill-ok'); ?>">
                    <?php echo ($curUbModeSummary === 'forwarders' ? 'Upstream Forwarders' : 'Direct Root Recursion'); ?>
                </span>
            </span>
        </div>
        <div class="dnsbl-stat-box">
            <span class="dnsbl-stat-label">Postfix SMTP Hard Reject</span>
            <span class="dnsbl-stat-val">
                <?php if (!empty($cfg['postfix']['enabled']) && $activePfCount > 0): ?>
                    <span class="dnsbl-pill dnsbl-pill-info">ACTIVE (<?php echo $activePfCount; ?>)</span>
                <?php else: ?>
                    <span class="dnsbl-pill dnsbl-pill-muted">OFF (SA Scoring Only)</span>
                <?php endif; ?>
            </span>
        </div>
    </div>

    <!-- Live Diagnostics Panel -->
    <div id="dnsblTestPanel" class="settings-card" style="display: none; margin-bottom: 18px;">
        <div class="settings-card-header">
            <h3>🧪 Live DNSBL &amp; Resolver Diagnostics</h3>
            <span id="dnsblTestMeta" class="settings-badge-info">Running...</span>
        </div>
        <div class="settings-card-body" id="dnsblTestBody"></div>
    </div>

    <form method="POST" action="dnsbl.php" class="settings-form" id="dnsblMainForm">
        <input type="hidden" name="action" value="save_dnsbl">
        <input type="hidden" name="active_tab" id="activeTabInput" value="<?php echo htmlspecialchars($activeTab); ?>">
        <input type="hidden" name="formtoken" value="<?php echo generateFormToken('/dnsbl.php save token'); ?>">

        <div class="settings-nav-tabs">
            <button type="button" class="tab-btn <?php echo ($activeTab === 'tab-sa' ? 'active' : ''); ?>" onclick="switchDnsblTab('tab-sa', this)">🎯 SpamAssassin RBL Scoring</button>
            <button type="button" class="tab-btn <?php echo ($activeTab === 'tab-unbound' ? 'active' : ''); ?>" onclick="switchDnsblTab('tab-unbound', this)">🌐 Unbound DNS Resolver</button>
            <button type="button" class="tab-btn <?php echo ($activeTab === 'tab-postfix' ? 'active' : ''); ?>" onclick="switchDnsblTab('tab-postfix', this)">🛡️ Postfix &amp; MailScanner (Optional Reject)</button>
        </div>

        <!-- TAB 1: SPAMASSASSIN SCORING -->
        <div id="tab-sa" class="settings-tab-content <?php echo ($activeTab === 'tab-sa' ? 'active' : ''); ?>">
            <div class="settings-card">
                <div class="settings-card-header">
                    <h3>🎯 SpamAssassin Network DNSBL / RBL Scoring Engine</h3>
                    <span class="settings-badge-status <?php echo (!empty($cfg['spamassassin']['rbl_checks_enabled']) ? 'badge-active' : 'badge-disabled'); ?>">
                        <?php echo (!empty($cfg['spamassassin']['rbl_checks_enabled']) ? '● ENABLED' : '○ DISABLED'); ?>
                    </span>
                </div>
                <div class="settings-card-body">
                    <div class="setting-row">
                        <div class="setting-info">
                            <label class="setting-label" for="sa_rbl_enabled">Enable SpamAssassin DNSBL / URIBL / DNSWL Scoring</label>
                            <p class="setting-desc">Evaluates DNS blocklists inside SpamAssassin (<code>/etc/mail/spamassassin/99_efa_dnsbl.cf</code>) and adds/subtracts points instead of hard-rejecting at SMTP. Messages remain visible in MailWatch and can be released from quarantine.</p>
                        </div>
                        <div class="setting-control">
                            <label class="switch">
                                <input type="checkbox" id="sa_rbl_enabled" name="sa_rbl_enabled" value="1" <?php echo (!empty($cfg['spamassassin']['rbl_checks_enabled']) ? 'checked' : ''); ?>>
                                <span class="slider round"></span>
                            </label>
                        </div>
                    </div>

                    <div class="setting-row">
                        <div class="setting-info">
                            <label class="setting-label" for="sa_rbl_timeout">DNSBL Query Timeout (<code>rbl_timeout</code>)</label>
                            <p class="setting-desc">Maximum time in seconds SpamAssassin waits for DNSBL responses per message (default: 15s).</p>
                        </div>
                        <div class="setting-control">
                            <div class="input-with-unit">
                                <input type="number" id="sa_rbl_timeout" name="sa_rbl_timeout" min="3" max="60" class="form-input-number" value="<?php echo (int)($cfg['spamassassin']['rbl_timeout'] ?? 15); ?>">
                                <span class="unit-label">sec</span>
                            </div>
                        </div>
                    </div>

                    <div class="setting-row">
                        <div class="setting-info">
                            <label class="setting-label" for="sa_dqs_key">Spamhaus DQS Key (Optional)</label>
                            <p class="setting-desc">Optional free/commercial <a href="https://portal.spamhaus.com/" target="_blank" rel="noopener noreferrer">Spamhaus DQS</a> key. Automatically switches Spamhaus ZEN &amp; DBL scoring rules to <code>&lt;key&gt;.*.dq.spamhaus.net</code>.</p>
                        </div>
                        <div class="setting-control" style="min-width: 260px;">
                            <input type="password" id="sa_dqs_key" name="sa_dqs_key" class="dnsbl-input dnsbl-input-mono" autocomplete="off" placeholder="Optional DQS key" value="<?php echo htmlspecialchars((string)($cfg['spamassassin']['spamhaus_dqs_key'] ?? '')); ?>">
                        </div>
                    </div>
                </div>
            </div>

            <!-- Built-in SpamAssassin RBL/URIBL/DNSWL Scores -->
            <div class="settings-card">
                <div class="settings-card-header">
                    <h3>⚖️ Built-in SpamAssassin DNSBL / URIBL / DNSWL Rule Scores</h3>
                    <span class="settings-badge-info">Spam &ge; <?php echo htmlspecialchars((string)$msReqScore); ?> | High &ge; <?php echo htmlspecialchars((string)$msHighScoreConf); ?></span>
                </div>
                <div class="settings-card-body">
                    <p class="setting-desc" style="margin-bottom: 10px;">
                        Toggle individual rules on/off (disabled rules are set to <code>score 0</code>) and tune their point weight. Positive scores increase spam score; negative scores (DNSWL) reduce it.
                    </p>
                    <table class="dnsbl-table">
                        <thead>
                            <tr>
                                <th style="width: 55px;">Active</th>
                                <th style="width: 22%;">SA Rule</th>
                                <th style="width: 20%;">DNSBL Zone</th>
                                <th style="width: 11%;">Category</th>
                                <th style="width: 115px;">Score</th>
                                <th>Description</th>
                            </tr>
                        </thead>
                        <tbody>
                            <?php foreach ($cfg['spamassassin']['builtin_rules'] as $item):
                                $rname = $item['rule'];
                                $catClass = ($item['category'] === 'DNSWL') ? 'dnsbl-pill-ok' : (($item['category'] === 'URI/Domain') ? 'dnsbl-pill-info' : 'dnsbl-pill-warn');
                            ?>
                            <tr>
                                <td>
                                    <input type="checkbox" name="sa_builtin_enabled[<?php echo htmlspecialchars($rname); ?>]" value="1" <?php echo (!empty($item['enabled']) ? 'checked' : ''); ?>>
                                </td>
                                <td class="dnsbl-input-mono"><strong><?php echo htmlspecialchars($rname); ?></strong></td>
                                <td class="dnsbl-input-mono" style="font-size: 12px;"><?php echo htmlspecialchars($item['zone']); ?></td>
                                <td><span class="dnsbl-pill <?php echo $catClass; ?>"><?php echo htmlspecialchars($item['category']); ?></span></td>
                                <td>
                                    <input type="number" step="0.1" min="-10" max="20" class="dnsbl-score-input" name="sa_builtin_score[<?php echo htmlspecialchars($rname); ?>]" value="<?php echo htmlspecialchars((string)$item['score']); ?>">
                                    <span class="dnsbl-default-hint">SA default: <?php echo htmlspecialchars((string)$item['default_score']); ?></span>
                                </td>
                                <td style="font-size: 12px;"><?php echo htmlspecialchars($item['description']); ?></td>
                            </tr>
                            <?php endforeach; ?>
                        </tbody>
                    </table>
                </div>
            </div>

            <!-- Custom SpamAssassin RBL Rules -->
            <div class="settings-card">
                <div class="settings-card-header">
                    <h3>➕ Custom SpamAssassin DNSBL / RBL Rules</h3>
                    <span class="settings-badge-info">Validated via <code>spamassassin --lint</code></span>
                </div>
                <div class="settings-card-body">
                    <p class="setting-desc" style="margin-bottom: 10px;">
                        Define custom IP RBLs (e.g. Barracuda, SpamRATS, SpamEatingMonkey, UCEPROTECT) or URI/Domain blocklists directly in SpamAssassin with your own point weights. Leave <em>Return Code</em> empty on IP RBLs to safely match <code>127.0.0.*</code> while ignoring <code>127.255.255.*</code> error codes.
                    </p>
                    <table class="dnsbl-table">
                        <thead>
                            <tr>
                                <th style="width: 50px;">Active</th>
                                <th style="width: 17%;">Rule Name</th>
                                <th style="width: 21%;">DNSBL Zone</th>
                                <th style="width: 15%;">Lookup Type</th>
                                <th style="width: 11%;">Return Code</th>
                                <th style="width: 90px;">Score</th>
                                <th>Description</th>
                                <th style="width: 55px;">Del</th>
                            </tr>
                        </thead>
                        <tbody>
                            <?php foreach ($cfg['spamassassin']['custom_rbls'] as $idx => $item): ?>
                            <tr>
                                <td>
                                    <input type="checkbox" name="sa_custom_enabled[<?php echo $idx; ?>]" value="1" <?php echo (!empty($item['enabled']) ? 'checked' : ''); ?>>
                                </td>
                                <td>
                                    <input type="text" class="dnsbl-input dnsbl-input-mono" name="sa_custom_rule[<?php echo $idx; ?>]" value="<?php echo htmlspecialchars($item['rule']); ?>">
                                </td>
                                <td>
                                    <input type="text" class="dnsbl-input dnsbl-input-mono" name="sa_custom_zone[<?php echo $idx; ?>]" value="<?php echo htmlspecialchars($item['zone']); ?>">
                                </td>
                                <td>
                                    <select class="dnsbl-input" name="sa_custom_type[<?php echo $idx; ?>]">
                                        <option value="ip_lastexternal" <?php echo (($item['type'] ?? '') === 'ip_lastexternal' ? 'selected' : ''); ?>>IP (last external)</option>
                                        <option value="ip_all" <?php echo (($item['type'] ?? '') === 'ip_all' ? 'selected' : ''); ?>>IP (all hops)</option>
                                        <option value="uribl" <?php echo (($item['type'] ?? '') === 'uribl' ? 'selected' : ''); ?>>URI / Domain</option>
                                    </select>
                                </td>
                                <td>
                                    <input type="text" class="dnsbl-input dnsbl-input-mono" name="sa_custom_reply[<?php echo $idx; ?>]" value="<?php echo htmlspecialchars($item['reply'] ?? ''); ?>" placeholder="127.0.0.2">
                                </td>
                                <td>
                                    <input type="number" step="0.1" min="-10" max="20" class="dnsbl-score-input" name="sa_custom_score[<?php echo $idx; ?>]" value="<?php echo htmlspecialchars((string)$item['score']); ?>">
                                </td>
                                <td>
                                    <input type="text" class="dnsbl-input" name="sa_custom_desc[<?php echo $idx; ?>]" value="<?php echo htmlspecialchars($item['description'] ?? ''); ?>">
                                </td>
                                <td>
                                    <label style="font-size: 12px; color: #b91c1c; cursor: pointer;">
                                        <input type="checkbox" name="sa_custom_delete[<?php echo $idx; ?>]" value="1"> Del
                                    </label>
                                </td>
                            </tr>
                            <?php endforeach; ?>
                        </tbody>
                    </table>

                    <div class="dnsbl-add-grid-sa">
                        <div>
                            <label class="dnsbl-stat-label">Rule Name (optional)</label>
                            <input type="text" class="dnsbl-input dnsbl-input-mono" name="new_sa_rule" placeholder="EFA_RBL_CUSTOM">
                        </div>
                        <div>
                            <label class="dnsbl-stat-label">Add DNSBL Zone</label>
                            <input type="text" class="dnsbl-input dnsbl-input-mono" name="new_sa_zone" placeholder="e.g. dnsbl-1.uceprotect.net">
                        </div>
                        <div>
                            <label class="dnsbl-stat-label">Lookup Type</label>
                            <select class="dnsbl-input" name="new_sa_type">
                                <option value="ip_lastexternal">IP (last external)</option>
                                <option value="ip_all">IP (all hops)</option>
                                <option value="uribl">URI / Domain</option>
                            </select>
                        </div>
                        <div>
                            <label class="dnsbl-stat-label">Return Code</label>
                            <input type="text" class="dnsbl-input dnsbl-input-mono" name="new_sa_reply" placeholder="127.0.0.2">
                        </div>
                        <div>
                            <label class="dnsbl-stat-label">Score</label>
                            <input type="number" step="0.1" min="-10" max="20" class="dnsbl-input" name="new_sa_score" value="2.0">
                        </div>
                        <div>
                            <label class="dnsbl-stat-label">Description</label>
                            <input type="text" class="dnsbl-input" name="new_sa_desc" placeholder="Shown in SpamAssassin report">
                        </div>
                    </div>
                </div>
            </div>
        </div>

        <!-- TAB 2: UNBOUND -->
        <div id="tab-unbound" class="settings-tab-content <?php echo ($activeTab === 'tab-unbound' ? 'active' : ''); ?>">
            <div class="settings-card">
                <div class="settings-card-header">
                    <h3>🌐 Unbound DNS Resolution Mode for DNSBL/RBL</h3>
                    <span class="settings-badge-info"><?php echo (($cfg['unbound']['mode'] ?? 'full_recursion') === 'forwarders' ? 'Forwarders mode' : 'Direct recursion active'); ?></span>
                </div>
                <div class="settings-card-body">
                    <p class="setting-desc" style="margin-bottom: 14px;">
                        Public and ISP DNS forwarders (Google 8.8.8.8, Cloudflare 1.1.1.1, shared ISP caches) are blocked by Spamhaus (<code>127.255.255.254</code>) and URIBL/SURBL. Running Unbound in <strong>Direct Root Recursion</strong> mode resolves all public DNS and DNSBL queries directly from this gateway's IP. If you have internal corporate domains (e.g. <code>corp.local</code>), list them under Split-DNS below to forward only those zones to your internal DNS servers.
                    </p>

                    <?php
                    $curUbMode = $cfg['unbound']['mode'] ?? 'full_recursion';
                    if ($curUbMode === 'dnsbl_direct') {
                        $curUbMode = 'full_recursion';
                    }
                    ?>
                    <div class="dnsbl-mode-grid">
                        <label class="dnsbl-mode-card <?php echo ($curUbMode === 'full_recursion' ? 'is-selected' : ''); ?>">
                            <div class="dnsbl-mode-title">
                                <input type="radio" name="unbound_mode" value="full_recursion" <?php echo ($curUbMode === 'full_recursion' ? 'checked' : ''); ?> onchange="highlightUnboundMode()">
                                Direct Root Recursion (Recommended)
                            </div>
                            <div class="dnsbl-mode-desc">
                                Unbound resolves all Internet &amp; DNSBL/RBL queries directly from root servers using this server's IP (requires outbound UDP/TCP port 53). Optionally forward specific internal domains via Split-DNS below.
                            </div>
                        </label>

                        <label class="dnsbl-mode-card <?php echo ($curUbMode === 'forwarders' ? 'is-selected' : ''); ?>">
                            <div class="dnsbl-mode-title">
                                <input type="radio" name="unbound_mode" value="forwarders" <?php echo ($curUbMode === 'forwarders' ? 'checked' : ''); ?> onchange="highlightUnboundMode()">
                                Upstream Forwarders Only
                            </div>
                            <div class="dnsbl-mode-desc">
                                Sends all DNS queries (including DNSBL) through the upstream DNS forwarders below. Use only if outbound port 53 is blocked and you use a dedicated private recursive DNS or Spamhaus DQS.
                            </div>
                        </label>
                    </div>

                    <div class="whitelist-input-box" style="margin-bottom: 14px;">
                        <label for="unbound_forwarders" class="setting-label">Upstream / Internal DNS Server IPs (one per line or comma-separated):</label>
                        <p class="setting-desc" style="margin-bottom: 6px;">Used for <em>Split-DNS private zones</em> in Direct Root Recursion mode, or for <em>all queries</em> in Upstream Forwarders mode.</p>
                        <textarea id="unbound_forwarders" name="unbound_forwarders" rows="2" class="form-textarea-code" placeholder="192.168.1.10, 192.168.1.11"><?php echo htmlspecialchars(implode("\n", $cfg['unbound']['forwarders'] ?? [])); ?></textarea>
                    </div>

                    <div class="whitelist-input-box">
                        <label for="unbound_private_zones" class="setting-label">Split-DNS Internal / Private Zones (Direct Root Recursion mode only, optional):</label>
                        <p class="setting-desc" style="margin-bottom: 6px;">Internal domains (one per line) forwarded exclusively to the internal DNS servers above while all Internet &amp; DNSBL queries resolve directly from root servers.</p>
                        <textarea id="unbound_private_zones" name="unbound_private_zones" rows="3" class="form-textarea-code" placeholder="corp.local&#10;ad.example.internal"><?php echo htmlspecialchars(implode("\n", $cfg['unbound']['private_zones'] ?? [])); ?></textarea>
                    </div>

                    <?php if (is_array($lastStatus)): ?>
                        <div style="margin-top: 14px; font-size: 12px; color: var(--text-muted, #64748b);">
                            <strong>Last system apply:</strong> <?php echo htmlspecialchars((string)($lastStatus['timestamp'] ?? 'n/a')); ?>
                            — <?php echo !empty($lastStatus['ok']) ? '✅ OK' : '❌ Error'; ?>
                            (<?php echo htmlspecialchars((string)($lastStatus['message'] ?? '')); ?>)
                        </div>
                    <?php endif; ?>
                </div>
            </div>
        </div>

        <!-- TAB 3: POSTFIX & MAILSCANNER (OPTIONAL HARD REJECT) -->
        <div id="tab-postfix" class="settings-tab-content <?php echo ($activeTab === 'tab-postfix' ? 'active' : ''); ?>">
            <div class="settings-card">
                <div class="settings-card-header">
                    <h3>🛡️ Postfix SMTP Hard Rejection (<code>reject_rbl_client</code> / <code>reject_rhsbl_sender</code>)</h3>
                    <span class="settings-badge-status <?php echo (!empty($cfg['postfix']['enabled']) ? 'badge-active' : 'badge-disabled'); ?>">
                        <?php echo (!empty($cfg['postfix']['enabled']) ? '● ENABLED' : '○ DISABLED'); ?>
                    </span>
                </div>
                <div class="settings-card-body">
                    <div class="setting-row">
                        <div class="setting-info">
                            <label class="setting-label" for="postfix_enabled">Enable Postfix SMTP-Stage Hard Rejection</label>
                            <p class="setting-desc"><strong>Turn OFF</strong> if you want all DNSBL checks handled strictly via <strong>SpamAssassin Scoring</strong> (Tab 1) so every message is logged in MailWatch and releasable from quarantine. Turn ON only if you want immediate SMTP 554 rejection before MailScanner.</p>
                        </div>
                        <div class="setting-control">
                            <label class="switch">
                                <input type="checkbox" id="postfix_enabled" name="postfix_enabled" value="1" <?php echo (!empty($cfg['postfix']['enabled']) ? 'checked' : ''); ?>>
                                <span class="slider round"></span>
                            </label>
                        </div>
                    </div>

                    <table class="dnsbl-table">
                        <thead>
                            <tr>
                                <th style="width: 60px;">Active</th>
                                <th style="width: 30%;">IP RBL Zone</th>
                                <th style="width: 22%;">Reply Filter</th>
                                <th>Description</th>
                                <th style="width: 65px;">Remove</th>
                            </tr>
                        </thead>
                        <tbody>
                            <?php foreach ($cfg['postfix']['rbls'] as $idx => $item): ?>
                            <tr>
                                <td><input type="checkbox" name="pf_rbl_enabled[<?php echo $idx; ?>]" value="1" <?php echo (!empty($item['enabled']) ? 'checked' : ''); ?>></td>
                                <td><input type="text" class="dnsbl-input dnsbl-input-mono" name="pf_rbl_zone[<?php echo $idx; ?>]" value="<?php echo htmlspecialchars($item['zone']); ?>"></td>
                                <td><input type="text" class="dnsbl-input dnsbl-input-mono" name="pf_rbl_reply[<?php echo $idx; ?>]" value="<?php echo htmlspecialchars($item['reply'] ?? ''); ?>" placeholder="127.0.0.[2..11]"></td>
                                <td><input type="text" class="dnsbl-input" name="pf_rbl_comment[<?php echo $idx; ?>]" value="<?php echo htmlspecialchars($item['comment'] ?? ''); ?>"></td>
                                <td><label style="font-size: 12px; color: #b91c1c; cursor: pointer;"><input type="checkbox" name="pf_rbl_delete[<?php echo $idx; ?>]" value="1"> Del</label></td>
                            </tr>
                            <?php endforeach; ?>
                        </tbody>
                    </table>

                    <div class="dnsbl-add-row">
                        <div>
                            <label class="dnsbl-stat-label">Add Postfix IP RBL</label>
                            <input type="text" class="dnsbl-input dnsbl-input-mono" name="new_pf_rbl_zone" placeholder="e.g. bl.mailspike.net">
                        </div>
                        <div>
                            <label class="dnsbl-stat-label">Reply Filter</label>
                            <input type="text" class="dnsbl-input dnsbl-input-mono" name="new_pf_rbl_reply" placeholder="127.0.0.[2..11]">
                        </div>
                        <div>
                            <label class="dnsbl-stat-label">Description</label>
                            <input type="text" class="dnsbl-input" name="new_pf_rbl_comment" placeholder="Optional note">
                        </div>
                    </div>

                    <h4 style="margin: 18px 0 8px; font-size: 13px;">Sender Domain RHSBLs (<code>reject_rhsbl_sender</code>)</h4>
                    <table class="dnsbl-table">
                        <thead>
                            <tr>
                                <th style="width: 60px;">Active</th>
                                <th style="width: 30%;">RHSBL Zone</th>
                                <th style="width: 22%;">Reply Filter</th>
                                <th>Description</th>
                                <th style="width: 65px;">Remove</th>
                            </tr>
                        </thead>
                        <tbody>
                            <?php foreach ($cfg['postfix']['rhsbls'] as $idx => $item): ?>
                            <tr>
                                <td><input type="checkbox" name="pf_rhsbl_enabled[<?php echo $idx; ?>]" value="1" <?php echo (!empty($item['enabled']) ? 'checked' : ''); ?>></td>
                                <td><input type="text" class="dnsbl-input dnsbl-input-mono" name="pf_rhsbl_zone[<?php echo $idx; ?>]" value="<?php echo htmlspecialchars($item['zone']); ?>"></td>
                                <td><input type="text" class="dnsbl-input dnsbl-input-mono" name="pf_rhsbl_reply[<?php echo $idx; ?>]" value="<?php echo htmlspecialchars($item['reply'] ?? ''); ?>" placeholder="127.0.1.[2..99]"></td>
                                <td><input type="text" class="dnsbl-input" name="pf_rhsbl_comment[<?php echo $idx; ?>]" value="<?php echo htmlspecialchars($item['comment'] ?? ''); ?>"></td>
                                <td><label style="font-size: 12px; color: #b91c1c; cursor: pointer;"><input type="checkbox" name="pf_rhsbl_delete[<?php echo $idx; ?>]" value="1"> Del</label></td>
                            </tr>
                            <?php endforeach; ?>
                        </tbody>
                    </table>

                    <div class="dnsbl-add-row">
                        <div>
                            <label class="dnsbl-stat-label">Add Postfix RHSBL</label>
                            <input type="text" class="dnsbl-input dnsbl-input-mono" name="new_pf_rhsbl_zone" placeholder="e.g. dbl.spamhaus.org">
                        </div>
                        <div>
                            <label class="dnsbl-stat-label">Reply Filter</label>
                            <input type="text" class="dnsbl-input dnsbl-input-mono" name="new_pf_rhsbl_reply" placeholder="127.0.1.[2..99]">
                        </div>
                        <div>
                            <label class="dnsbl-stat-label">Description</label>
                            <input type="text" class="dnsbl-input" name="new_pf_rhsbl_comment" placeholder="Optional note">
                        </div>
                    </div>
                </div>
            </div>

            <div class="settings-card">
                <div class="settings-card-header">
                    <h3>📨 MailScanner Built-in RBL Checks (<code>Spam List</code>)</h3>
                    <span class="settings-badge-status <?php echo (!empty($cfg['mailscanner']['enabled']) ? 'badge-active' : 'badge-disabled'); ?>">
                        <?php echo (!empty($cfg['mailscanner']['enabled']) ? '● ENABLED' : '○ DISABLED'); ?>
                    </span>
                </div>
                <div class="settings-card-body">
                    <div class="setting-row">
                        <div class="setting-info">
                            <label class="setting-label" for="ms_enabled">Enable MailScanner <code>Spam List</code> RBL Quarantine</label>
                            <p class="setting-desc">Optional legacy MailScanner RBL check (binary hit/miss rather than granular SpamAssassin points). Usually kept disabled when using SpamAssassin RBL scoring.</p>
                        </div>
                        <div class="setting-control">
                            <label class="switch">
                                <input type="checkbox" id="ms_enabled" name="ms_enabled" value="1" <?php echo (!empty($cfg['mailscanner']['enabled']) ? 'checked' : ''); ?>>
                                <span class="slider round"></span>
                            </label>
                        </div>
                    </div>

                    <table class="dnsbl-table">
                        <thead>
                            <tr>
                                <th style="width: 60px;">Active</th>
                                <th style="width: 18%;">List ID</th>
                                <th style="width: 32%;">DNSBL Zone</th>
                                <th>Description</th>
                                <th style="width: 65px;">Remove</th>
                            </tr>
                        </thead>
                        <tbody>
                            <?php foreach ($cfg['mailscanner']['rbls'] as $idx => $item): ?>
                            <tr>
                                <td><input type="checkbox" name="ms_rbl_enabled[<?php echo $idx; ?>]" value="1" <?php echo (!empty($item['enabled']) ? 'checked' : ''); ?>></td>
                                <td><input type="text" class="dnsbl-input dnsbl-input-mono" name="ms_rbl_name[<?php echo $idx; ?>]" value="<?php echo htmlspecialchars($item['name']); ?>"></td>
                                <td><input type="text" class="dnsbl-input dnsbl-input-mono" name="ms_rbl_zone[<?php echo $idx; ?>]" value="<?php echo htmlspecialchars($item['zone']); ?>"></td>
                                <td><input type="text" class="dnsbl-input" name="ms_rbl_comment[<?php echo $idx; ?>]" value="<?php echo htmlspecialchars($item['comment'] ?? ''); ?>"></td>
                                <td><label style="font-size: 12px; color: #b91c1c; cursor: pointer;"><input type="checkbox" name="ms_rbl_delete[<?php echo $idx; ?>]" value="1"> Del</label></td>
                            </tr>
                            <?php endforeach; ?>
                        </tbody>
                    </table>

                    <div class="setting-row" style="margin-top: 12px;">
                        <div class="setting-info"><label class="setting-label" for="ms_to_be_spam">Spam Lists To Be Spam / High Score / Timeout</label></div>
                        <div class="setting-control" style="display: flex; gap: 10px; align-items: center;">
                            <input type="number" id="ms_to_be_spam" name="ms_to_be_spam" min="1" max="10" class="form-input-number" style="width: 70px;" value="<?php echo (int)($cfg['mailscanner']['spam_lists_to_be_spam'] ?? 1); ?>" title="Spam Lists To Be Spam">
                            <input type="number" id="ms_high_score" name="ms_high_score" min="1" max="10" class="form-input-number" style="width: 70px;" value="<?php echo (int)($cfg['mailscanner']['spam_lists_to_reach_high_score'] ?? 3); ?>" title="Spam Lists To Reach High Score">
                            <input type="number" id="ms_timeout" name="ms_timeout" min="2" max="60" class="form-input-number" style="width: 70px;" value="<?php echo (int)($cfg['mailscanner']['timeout'] ?? 10); ?>" title="Timeout (sec)">
                        </div>
                    </div>
                </div>
            </div>
        </div>

        <div class="settings-submit-bar">
            <button type="submit" class="btn-save-settings">💾 Save &amp; Apply DNSBL Configuration</button>
        </div>
    </form>
</div>

<script>
function switchDnsblTab(tabId, btnEl) {
    document.querySelectorAll('.settings-tab-content').forEach(function(el) {
        el.classList.remove('active');
    });
    document.querySelectorAll('.settings-nav-tabs .tab-btn').forEach(function(el) {
        el.classList.remove('active');
    });
    var tab = document.getElementById(tabId);
    if (tab) tab.classList.add('active');
    if (btnEl) btnEl.classList.add('active');
    var hidden = document.getElementById('activeTabInput');
    if (hidden) hidden.value = tabId;
}

function highlightUnboundMode() {
    document.querySelectorAll('.dnsbl-mode-card').forEach(function(card) {
        var radio = card.querySelector('input[type="radio"]');
        if (radio && radio.checked) {
            card.classList.add('is-selected');
        } else {
            card.classList.remove('is-selected');
        }
    });
}

function runDnsblDiagnostics() {
    var btn = document.getElementById('btnRunDnsblTest');
    var panel = document.getElementById('dnsblTestPanel');
    var meta = document.getElementById('dnsblTestMeta');
    var body = document.getElementById('dnsblTestBody');

    panel.style.display = 'block';
    meta.textContent = 'Querying via local Unbound...';
    body.innerHTML = '<p style="margin:0; font-size:13px;">Running live DNSBL checks (test record + clean IP check)...</p>';
    btn.disabled = true;

    fetch('dnsbl.php?ajax=test', { credentials: 'same-origin' })
        .then(function(r) { return r.json(); })
        .then(function(data) {
            btn.disabled = false;
            if (!data || !data.ok) {
                meta.textContent = 'Error';
                body.innerHTML = '<p style="color:#b91c1c;">Diagnostics failed.</p>';
                return;
            }
            meta.textContent = data.results.length + ' zones checked';
            var html = '<table class="dnsbl-table"><thead><tr><th>Zone</th><th>Category</th><th>Used By</th><th>Result</th><th>Details</th></tr></thead><tbody>';
            data.results.forEach(function(row) {
                var pillClass = 'dnsbl-pill-muted';
                if (row.status === 'ok') pillClass = 'dnsbl-pill-ok';
                else if (row.status === 'open_resolver' || row.status === 'error') pillClass = 'dnsbl-pill-err';
                else if (row.status === 'rate_limited' || row.status === 'warning') pillClass = 'dnsbl-pill-warn';

                html += '<tr>'
                    + '<td class="dnsbl-input-mono"><strong>' + escapeHtml(row.zone) + '</strong></td>'
                    + '<td>' + escapeHtml(row.type) + '</td>'
                    + '<td>' + (row.enabled ? '<span class="dnsbl-pill dnsbl-pill-info">' + escapeHtml(row.used_by) + '</span>' : '<span class="dnsbl-pill dnsbl-pill-muted">Disabled</span>') + '</td>'
                    + '<td><span class="dnsbl-pill ' + pillClass + '">' + escapeHtml(row.badge) + '</span></td>'
                    + '<td style="font-size:12px;">' + escapeHtml(row.detail) + '</td>'
                    + '</tr>';
            });
            html += '</tbody></table>';
            body.innerHTML = html;
        })
        .catch(function(err) {
            btn.disabled = false;
            meta.textContent = 'Error';
            body.innerHTML = '<p style="color:#b91c1c;">Request failed: ' + escapeHtml(String(err)) + '</p>';
        });
}

function escapeHtml(str) {
    return String(str)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;');
}
</script>

<?php
html_end();
dbclose();
