<?php

/*
 * MailWatch for MailScanner / EFA-NG
 * Copyright (C) 2026 EFA-NG Project (https://efa-ng.space.ua)
 *
 * Allowlist / Blocklist Duplicate, Overlap & Conflict Analyzer
 * Mirrors exact matching semantics of MailScanner SQLBlackWhiteList.pm:
 *  - Recipient scopes: 'default' (global) > domain > user@domain (case-insensitive)
 *  - Sender patterns:
 *      default, *.tld / *.domain.tld (strict subdomain match),
 *      domain.tld / @domain.tld (exact domain match, equivalent),
 *      local@*.domain.tld (strict subdomain match for localpart),
 *      user@domain.tld,
 *      IPv4 exact & 1/2/3-octet prefixes (with or without trailing dot).
 */

class ListOptimizer
{
    /**
     * Parse and normalize a single whitelist/blacklist DB row.
     *
     * @param array<string, mixed> $row
     * @return array<string, mixed>
     */
    public static function parseRule(array $row): array
    {
        $id = (int)($row['id'] ?? 0);
        $type = (($row['list_type'] ?? 'w') === 'b') ? 'b' : 'w';
        $fromRaw = (string)($row['from_address'] ?? '');
        $toRaw = (string)($row['to_address'] ?? '');
        $toDomainRaw = (string)($row['to_domain'] ?? '');

        $fromTrim = trim($fromRaw);
        $toTrim = trim($toRaw);
        $fromLc = strtolower($fromTrim);
        $toLc = strtolower($toTrim);

        // Recipient scope normalization
        $scopeKind = 'user';
        $scopeNorm = $toLc;
        $scopeDomain = '';
        if ($toLc === '' || $toLc === 'default') {
            $scopeKind = 'global';
            $scopeNorm = 'default';
            $scopeDomain = '';
        } elseif (strpos($toLc, '@') === 0) {
            $scopeKind = 'domain';
            $scopeDomain = ltrim($toLc, '@');
            $scopeNorm = $scopeDomain;
        } elseif (strpos($toLc, '@') !== false) {
            $scopeKind = 'user';
            $parts = explode('@', $toLc, 2);
            $scopeDomain = $parts[1];
            $scopeNorm = $toLc;
        } else {
            $scopeKind = 'domain';
            $scopeDomain = $toLc;
            $scopeNorm = $toLc;
        }

        // Sender pattern classification matching SQLBlackWhiteList.pm
        $patKind = 'other';
        $canonical = $fromLc;
        $domain = '';
        $suffix = '';
        $local = '';
        $ipNorm = '';
        $octetsCount = 0;
        $hadLeadingAt = false;
        $hadTrailingDot = false;
        $warning = null;

        if ($fromLc === 'default') {
            $patKind = 'default';
            $canonical = 'default';
        } elseif (preg_match('/^@\*\.([a-z0-9.-]+)$/', $fromLc, $m)) {
            $patKind = 'at_wildcard';
            $suffix = $m[1];
            $canonical = '@*.' . $suffix;
            $warning = [
                'code' => 'at_wildcard',
                'message' => 'Leading "@" before wildcard does not match normal senders in MailScanner. Use "*.' . $suffix . '" instead.',
                'suggested_from' => '*.' . $suffix,
                'suggested_to' => $toTrim,
                'can_autofix' => true,
            ];
        } elseif (preg_match('/^\*\.([a-z0-9.-]+)$/', $fromLc, $m)) {
            $patKind = 'wildcard';
            $suffix = $m[1];
            $canonical = '*.' . $suffix;
        } elseif (preg_match('/^([^@\s]+)@\*\.([a-z0-9.-]+)$/', $fromLc, $m)) {
            $patKind = 'user_wildcard';
            $local = $m[1];
            $suffix = $m[2];
            $canonical = $local . '@*.' . $suffix;
        } elseif (preg_match('/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\/(\d{1,2})$/', $fromLc, $m)) {
            $patKind = 'ip_cidr';
            $cidr = (int)$m[5];
            $fix = null;
            if ($cidr === 24) {
                $fix = $m[1] . '.' . $m[2] . '.' . $m[3];
            } elseif ($cidr === 16) {
                $fix = $m[1] . '.' . $m[2];
            } elseif ($cidr === 8) {
                $fix = $m[1];
            }
            $warning = [
                'code' => 'ip_cidr',
                'message' => $fix !== null
                    ? 'CIDR /' . $cidr . ' notation is not matched by MailScanner SQLBlackWhiteList. Use octet prefix "' . $fix . '" instead.'
                    : 'CIDR /' . $cidr . ' notation is not matched by MailScanner SQLBlackWhiteList (only exact IPv4 or 1/2/3-octet prefixes are supported).',
                'suggested_from' => $fix,
                'suggested_to' => $toTrim,
                'can_autofix' => ($fix !== null),
            ];
        } elseif (preg_match('/^(\d{1,3}(?:\.\d{1,3}){0,3})(\.?)$/', $fromLc, $m)) {
            $octs = explode('.', $m[1]);
            $validIp = true;
            foreach ($octs as $o) {
                if ((int)$o > 255) {
                    $validIp = false;
                    break;
                }
            }
            if ($validIp) {
                $octetsCount = count($octs);
                $ipNorm = implode('.', array_map(static function ($o) {
                    return (string)(int)$o;
                }, $octs));
                $hadTrailingDot = ($m[2] === '.');
                if ($octetsCount === 4 && !$hadTrailingDot) {
                    $patKind = 'ip';
                    $canonical = $ipNorm;
                } elseif ($octetsCount < 4) {
                    $patKind = 'ip_prefix';
                    $canonical = $ipNorm;
                } else {
                    // 4 octets with stray trailing dot (e.g. "1.2.3.4.")
                    $patKind = 'ip';
                    $canonical = $ipNorm;
                    $warning = [
                        'code' => 'trailing_dot_ip',
                        'message' => 'Full IPv4 address has a trailing dot and will not match in MailScanner. Use "' . $ipNorm . '" instead.',
                        'suggested_from' => $ipNorm,
                        'suggested_to' => $toTrim,
                        'can_autofix' => true,
                    ];
                }
            }
        } elseif (preg_match('/^@([a-z0-9.-]+)$/', $fromLc, $m)) {
            $patKind = 'domain';
            $domain = $m[1];
            $canonical = $domain;
            $hadLeadingAt = true;
        } elseif (preg_match('/^([^@\s]+)@([a-z0-9.-]+)$/', $fromLc, $m)) {
            $patKind = 'email';
            $local = $m[1];
            $domain = $m[2];
            $canonical = $local . '@' . $domain;
        } elseif (strpos($fromLc, '@') === false && strpos($fromLc, '.') !== false && strpos($fromLc, '*') === false) {
            $patKind = 'domain';
            $domain = $fromLc;
            $canonical = $domain;
        }

        // Whitespace warning if no higher-priority syntax warning
        if ($warning === null && ($fromRaw !== $fromTrim || $toRaw !== $toTrim)) {
            $warning = [
                'code' => 'whitespace',
                'message' => 'Rule contains leading or trailing whitespace and may fail to match.',
                'suggested_from' => $fromTrim,
                'suggested_to' => $toTrim,
                'can_autofix' => true,
            ];
        }

        return [
            'id' => $id,
            'type' => $type,
            'key' => $type . ':' . $id,
            'from_raw' => $fromRaw,
            'from_lc' => $fromLc,
            'to_raw' => $toRaw,
            'to_domain_raw' => $toDomainRaw,
            'scope_kind' => $scopeKind,
            'scope_norm' => $scopeNorm,
            'scope_domain' => $scopeDomain,
            'pat_kind' => $patKind,
            'canonical' => $canonical,
            'domain' => $domain,
            'suffix' => $suffix,
            'local' => $local,
            'ip_norm' => $ipNorm,
            'octets_count' => $octetsCount,
            'had_leading_at' => $hadLeadingAt,
            'had_trailing_dot' => $hadTrailingDot,
            'warning' => $warning,
        ];
    }

    /**
     * Does recipient scope A cover recipient scope B?
     */
    public static function scopeCovers(array $a, array $b): bool
    {
        if ($a['scope_kind'] === 'global') {
            return true;
        }
        if ($a['scope_kind'] === 'domain') {
            if ($b['scope_kind'] === 'domain' && $b['scope_domain'] === $a['scope_domain']) {
                return true;
            }
            if ($b['scope_kind'] === 'user' && $b['scope_domain'] === $a['scope_domain']) {
                return true;
            }
            return false;
        }
        return $b['scope_kind'] === 'user' && $b['scope_norm'] === $a['scope_norm'];
    }

    /**
     * Strict subdomain/suffix match mirroring SQLBlackWhiteList.pm:
     *   while ($subdom =~ /.*?\.(.*)/) { push @subdomains, "*.$1"; }
     * So "*.ru" matches "cinema-5.ru" & "a.b.ru", while "*.example.com" matches
     * "sub.example.com" but NOT "example.com" itself.
     */
    public static function isStrictSubdomainOf(string $host, string $suffix): bool
    {
        $sLen = strlen($suffix);
        if ($sLen === 0 || strlen($host) <= $sLen + 1) {
            return false;
        }
        return substr($host, -($sLen + 1)) === '.' . $suffix;
    }

    /**
     * Generate all strict parent suffixes for a domain/suffix (e.g. a.b.ru -> ['b.ru', 'ru']).
     *
     * @return array<int, string>
     */
    private static function parentSuffixes(string $host): array
    {
        $res = [];
        $cur = $host;
        while (($pos = strpos($cur, '.')) !== false) {
            $cur = substr($cur, $pos + 1);
            if ($cur !== '') {
                $res[] = $cur;
            }
        }
        return $res;
    }

    /**
     * Check whether sender pattern A covers sender pattern B.
     * Returns reason string or null if A does not cover B.
     */
    public static function patternCovers(array $a, array $b): ?string
    {
        // Broken patterns do not cover anything
        if ($a['pat_kind'] === 'at_wildcard' || $a['pat_kind'] === 'ip_cidr') {
            return null;
        }
        if ($a['pat_kind'] === 'ip' && $a['had_trailing_dot']) {
            return null;
        }

        if ($a['pat_kind'] === 'default') {
            return ($b['pat_kind'] === 'default') ? 'exact' : 'default';
        }

        if ($a['pat_kind'] === $b['pat_kind'] && $a['canonical'] === $b['canonical']) {
            return ($a['from_raw'] === $b['from_raw']) ? 'exact' : 'equivalent';
        }

        if ($a['pat_kind'] === 'wildcard') {
            $suf = $a['suffix'];
            if ($b['pat_kind'] === 'email' && self::isStrictSubdomainOf($b['domain'], $suf)) {
                return 'wildcard';
            }
            if ($b['pat_kind'] === 'domain' && self::isStrictSubdomainOf($b['domain'], $suf)) {
                return 'wildcard';
            }
            if ($b['pat_kind'] === 'wildcard' && self::isStrictSubdomainOf($b['suffix'], $suf)) {
                return 'wildcard';
            }
            if ($b['pat_kind'] === 'user_wildcard' && ($b['suffix'] === $suf || self::isStrictSubdomainOf($b['suffix'], $suf))) {
                return 'wildcard';
            }
            return null;
        }

        if ($a['pat_kind'] === 'domain') {
            if ($b['pat_kind'] === 'email' && $b['domain'] === $a['domain']) {
                return 'domain';
            }
            return null;
        }

        if ($a['pat_kind'] === 'user_wildcard') {
            if ($b['pat_kind'] === 'email' && $b['local'] === $a['local'] && self::isStrictSubdomainOf($b['domain'], $a['suffix'])) {
                return 'user_wildcard';
            }
            if ($b['pat_kind'] === 'user_wildcard' && $b['local'] === $a['local'] && self::isStrictSubdomainOf($b['suffix'], $a['suffix'])) {
                return 'user_wildcard';
            }
            return null;
        }

        if ($a['pat_kind'] === 'ip_prefix') {
            if (($b['pat_kind'] === 'ip' || $b['pat_kind'] === 'ip_prefix')
                && $b['octets_count'] > $a['octets_count']
                && strpos($b['ip_norm'], $a['ip_norm'] . '.') === 0) {
                return 'ip_prefix';
            }
            return null;
        }

        return null;
    }

    /**
     * Build hash index over a set of parsed rules for O(1) parent lookup.
     *
     * @param array<int, array<string, mixed>> $rules
     * @return array<string, mixed>
     */
    private static function buildIndex(array $rules): array
    {
        $idx = [
            'defaults' => [],
            'wildcards' => [],
            'domains' => [],
            'user_wildcards' => [],
            'ip_prefixes' => [],
            'canonical' => [],
        ];

        foreach ($rules as $r) {
            if ($r['pat_kind'] === 'at_wildcard' || $r['pat_kind'] === 'ip_cidr') {
                continue;
            }
            if ($r['pat_kind'] === 'ip' && $r['had_trailing_dot']) {
                continue;
            }

            $cKey = $r['pat_kind'] . '|' . $r['canonical'];
            $idx['canonical'][$cKey][] = $r;

            switch ($r['pat_kind']) {
                case 'default':
                    $idx['defaults'][] = $r;
                    break;
                case 'wildcard':
                    $idx['wildcards'][$r['suffix']][] = $r;
                    break;
                case 'domain':
                    $idx['domains'][$r['domain']][] = $r;
                    break;
                case 'user_wildcard':
                    $idx['user_wildcards'][$r['local'] . '@' . $r['suffix']][] = $r;
                    break;
                case 'ip_prefix':
                    $idx['ip_prefixes'][$r['ip_norm']][] = $r;
                    break;
            }
        }

        return $idx;
    }

    /**
     * Find candidate covering rules from $idx for rule $b.
     *
     * @param array<string, mixed> $idx
     * @param array<string, mixed> $b
     * @return array<int, array<string, mixed>>
     */
    private static function getCandidates(array $idx, array $b): array
    {
        $cands = [];

        foreach ($idx['defaults'] as $r) {
            $cands[$r['key']] = $r;
        }

        $cKey = $b['pat_kind'] . '|' . $b['canonical'];
        if (!empty($idx['canonical'][$cKey])) {
            foreach ($idx['canonical'][$cKey] as $r) {
                $cands[$r['key']] = $r;
            }
        }

        if ($b['pat_kind'] === 'email') {
            if (!empty($idx['domains'][$b['domain']])) {
                foreach ($idx['domains'][$b['domain']] as $r) {
                    $cands[$r['key']] = $r;
                }
            }
            foreach (self::parentSuffixes($b['domain']) as $suf) {
                if (!empty($idx['wildcards'][$suf])) {
                    foreach ($idx['wildcards'][$suf] as $r) {
                        $cands[$r['key']] = $r;
                    }
                }
                $uwKey = $b['local'] . '@' . $suf;
                if (!empty($idx['user_wildcards'][$uwKey])) {
                    foreach ($idx['user_wildcards'][$uwKey] as $r) {
                        $cands[$r['key']] = $r;
                    }
                }
            }
        } elseif ($b['pat_kind'] === 'domain') {
            foreach (self::parentSuffixes($b['domain']) as $suf) {
                if (!empty($idx['wildcards'][$suf])) {
                    foreach ($idx['wildcards'][$suf] as $r) {
                        $cands[$r['key']] = $r;
                    }
                }
            }
        } elseif ($b['pat_kind'] === 'wildcard') {
            foreach (self::parentSuffixes($b['suffix']) as $suf) {
                if (!empty($idx['wildcards'][$suf])) {
                    foreach ($idx['wildcards'][$suf] as $r) {
                        $cands[$r['key']] = $r;
                    }
                }
            }
        } elseif ($b['pat_kind'] === 'user_wildcard') {
            if (!empty($idx['wildcards'][$b['suffix']])) {
                foreach ($idx['wildcards'][$b['suffix']] as $r) {
                    $cands[$r['key']] = $r;
                }
            }
            foreach (self::parentSuffixes($b['suffix']) as $suf) {
                if (!empty($idx['wildcards'][$suf])) {
                    foreach ($idx['wildcards'][$suf] as $r) {
                        $cands[$r['key']] = $r;
                    }
                }
                $uwKey = $b['local'] . '@' . $suf;
                if (!empty($idx['user_wildcards'][$uwKey])) {
                    foreach ($idx['user_wildcards'][$uwKey] as $r) {
                        $cands[$r['key']] = $r;
                    }
                }
            }
        } elseif ($b['pat_kind'] === 'ip' || $b['pat_kind'] === 'ip_prefix') {
            $octs = explode('.', $b['ip_norm']);
            for ($len = count($octs) - 1; $len >= 1; $len--) {
                $pref = implode('.', array_slice($octs, 0, $len));
                if (!empty($idx['ip_prefixes'][$pref])) {
                    foreach ($idx['ip_prefixes'][$pref] as $r) {
                        $cands[$r['key']] = $r;
                    }
                }
            }
        }

        return array_values($cands);
    }

    /**
     * Generality rank for picking the broadest root covering rule.
     */
    private static function generalityScore(array $r): int
    {
        $scopeScore = ($r['scope_kind'] === 'global') ? 300 : (($r['scope_kind'] === 'domain') ? 200 : 100);
        switch ($r['pat_kind']) {
            case 'default':
                $patScore = 90;
                break;
            case 'wildcard':
                // Shorter suffix (e.g. *.ru) is broader than *.sub.ru
                $patScore = 80 - min(40, substr_count($r['suffix'], '.') * 10);
                break;
            case 'ip_prefix':
                $patScore = 70 - ($r['octets_count'] * 10);
                break;
            case 'domain':
                $patScore = 40;
                break;
            case 'user_wildcard':
                $patScore = 35 - min(20, substr_count($r['suffix'], '.') * 5);
                break;
            default:
                $patScore = 10;
                break;
        }
        return $scopeScore + $patScore;
    }

    /**
     * Human-readable explanation of why parent A covers child B.
     */
    private static function explainOverlap(array $a, array $b, string $patReason): string
    {
        $scopeDiff = ($a['scope_kind'] !== $b['scope_kind'])
            ? ' (' . self::scopeLabel($a) . ' scope covers ' . self::scopeLabel($b) . ')'
            : '';

        switch ($patReason) {
            case 'default':
                return 'Covered by catch-all "default" sender' . $scopeDiff;
            case 'wildcard':
                return 'Covered by wildcard ' . $a['from_raw'] . $scopeDiff;
            case 'domain':
                return 'Covered by domain rule ' . $a['from_raw'] . $scopeDiff;
            case 'user_wildcard':
                return 'Covered by sender wildcard ' . $a['from_raw'] . $scopeDiff;
            case 'ip_prefix':
                return 'Covered by broader IP prefix ' . $a['from_raw'] . $scopeDiff;
            case 'exact':
            case 'equivalent':
                return 'Same sender already covered by broader scope (' . self::scopeLabel($a) . ')';
            default:
                return 'Covered by ' . $a['from_raw'] . $scopeDiff;
        }
    }

    private static function scopeLabel(array $r): string
    {
        if ($r['scope_kind'] === 'global') {
            return 'Global';
        }
        if ($r['scope_kind'] === 'domain') {
            return '@' . $r['scope_domain'];
        }
        return $r['scope_norm'];
    }

    /**
     * Compact rule payload for UI / JSON serialization.
     *
     * @return array<string, mixed>
     */
    private static function compactRule(array $r): array
    {
        return [
            'id' => $r['id'],
            'type' => $r['type'],
            'key' => $r['key'],
            'from' => $r['from_raw'],
            'to' => $r['to_raw'],
            'scope_kind' => $r['scope_kind'],
            'scope_label' => self::scopeLabel($r),
            'pat_kind' => $r['pat_kind'],
        ];
    }

    /**
     * Analyze a single list (whitelist OR blacklist) for duplicates and shadowed rules.
     *
     * @param array<int, array<string, mixed>> $parsedRules
     * @return array<string, mixed>
     */
    private static function analyzeSingleList(array $parsedRules): array
    {
        $duplicates = [];
        $uniqueRules = [];
        $byDupKey = [];

        foreach ($parsedRules as $r) {
            $dKey = $r['scope_norm'] . '|' . $r['pat_kind'] . '|' . $r['canonical'];
            $byDupKey[$dKey][] = $r;
        }

        foreach ($byDupKey as $group) {
            if (count($group) === 1) {
                $uniqueRules[] = $group[0];
                continue;
            }
            // Pick canonical survivor: prefer no leading @, no trailing dot, no whitespace, lowercase, lowest id
            usort($group, static function ($a, $b) {
                $scoreA = ($a['had_leading_at'] ? 4 : 0)
                    + ($a['had_trailing_dot'] ? 4 : 0)
                    + (($a['from_raw'] !== trim($a['from_raw'])) ? 8 : 0)
                    + (($a['from_raw'] !== strtolower($a['from_raw'])) ? 2 : 0);
                $scoreB = ($b['had_leading_at'] ? 4 : 0)
                    + ($b['had_trailing_dot'] ? 4 : 0)
                    + (($b['from_raw'] !== trim($b['from_raw'])) ? 8 : 0)
                    + (($b['from_raw'] !== strtolower($b['from_raw'])) ? 2 : 0);
                if ($scoreA !== $scoreB) {
                    return $scoreA <=> $scoreB;
                }
                return $a['id'] <=> $b['id'];
            });

            $keeper = array_shift($group);
            $uniqueRules[] = $keeper;

            foreach ($group as $dup) {
                $reason = ($dup['from_raw'] === $keeper['from_raw'] && $dup['to_raw'] === $keeper['to_raw'])
                    ? 'Exact duplicate of rule #' . $keeper['id']
                    : 'Equivalent to "' . $keeper['from_raw'] . '" (same MailScanner match)';
                $duplicates[] = [
                    'rule' => self::compactRule($dup),
                    'kept' => self::compactRule($keeper),
                    'reason' => $reason,
                ];
            }
        }

        // Now find shadowed (overlapped) rules among unique rules
        $idx = self::buildIndex($uniqueRules);
        $parentOf = [];
        $reasonOf = [];

        foreach ($uniqueRules as $b) {
            $cands = self::getCandidates($idx, $b);
            $bestParent = null;
            $bestScore = -1;
            $bestReason = '';

            foreach ($cands as $a) {
                if ($a['key'] === $b['key']) {
                    continue;
                }
                if (!self::scopeCovers($a, $b)) {
                    continue;
                }
                $patReason = self::patternCovers($a, $b);
                if ($patReason === null) {
                    continue;
                }
                // Ensure strict dominance (cannot be mutual exact/equiv since duplicates were deduped)
                if (($patReason === 'exact' || $patReason === 'equivalent') && self::scopeCovers($b, $a)) {
                    continue;
                }
                $sc = self::generalityScore($a);
                if ($sc > $bestScore || ($sc === $bestScore && $bestParent !== null && $a['id'] < $bestParent['id'])) {
                    $bestScore = $sc;
                    $bestParent = $a;
                    $bestReason = $patReason;
                }
            }

            if ($bestParent !== null) {
                $parentOf[$b['key']] = $bestParent;
                $reasonOf[$b['key']] = $bestReason;
            }
        }

        // Flatten chains so every shadowed rule points to its broadest surviving root rule
        $ruleByKey = [];
        foreach ($uniqueRules as $r) {
            $ruleByKey[$r['key']] = $r;
        }

        $shadowedGroups = [];
        $shadowedFlat = [];
        foreach ($parentOf as $childKey => $parentRule) {
            $root = $parentRule;
            $visited = [$childKey => true];
            while (isset($parentOf[$root['key']]) && !isset($visited[$root['key']])) {
                $visited[$root['key']] = true;
                $root = $parentOf[$root['key']];
            }
            $child = $ruleByKey[$childKey];
            $patReason = self::patternCovers($root, $child) ?? $reasonOf[$childKey];
            $explanation = self::explainOverlap($root, $child, $patReason);

            $rKey = $root['key'];
            if (!isset($shadowedGroups[$rKey])) {
                $shadowedGroups[$rKey] = [
                    'parent' => self::compactRule($root),
                    'items' => [],
                ];
            }
            $item = [
                'rule' => self::compactRule($child),
                'parent' => self::compactRule($root),
                'reason' => $explanation,
                'reason_code' => $patReason,
            ];
            $shadowedGroups[$rKey]['items'][] = $item;
            $shadowedFlat[] = $item;
        }

        return [
            'unique' => $uniqueRules,
            'duplicates' => $duplicates,
            'shadowed_groups' => $shadowedGroups,
            'shadowed' => $shadowedFlat,
        ];
    }

    /**
     * Full analysis across Allowlist and Blocklist.
     *
     * @param array<int, array<string, mixed>> $whitelists
     * @param array<int, array<string, mixed>> $blacklists
     * @return array<string, mixed>
     */
    public static function analyze(array $whitelists, array $blacklists): array
    {
        $parsedW = [];
        $parsedB = [];
        $warnings = [];

        foreach ($whitelists as $row) {
            $row['list_type'] = 'w';
            $p = self::parseRule($row);
            $parsedW[] = $p;
            if ($p['warning'] !== null) {
                $warnings[] = [
                    'rule' => self::compactRule($p),
                    'code' => $p['warning']['code'],
                    'message' => $p['warning']['message'],
                    'suggested_from' => $p['warning']['suggested_from'],
                    'suggested_to' => $p['warning']['suggested_to'],
                    'can_autofix' => $p['warning']['can_autofix'],
                ];
            }
        }
        foreach ($blacklists as $row) {
            $row['list_type'] = 'b';
            $p = self::parseRule($row);
            $parsedB[] = $p;
            if ($p['warning'] !== null) {
                $warnings[] = [
                    'rule' => self::compactRule($p),
                    'code' => $p['warning']['code'],
                    'message' => $p['warning']['message'],
                    'suggested_from' => $p['warning']['suggested_from'],
                    'suggested_to' => $p['warning']['suggested_to'],
                    'can_autofix' => $p['warning']['can_autofix'],
                ];
            }
        }

        $resW = self::analyzeSingleList($parsedW);
        $resB = self::analyzeSingleList($parsedB);

        $duplicates = array_merge($resW['duplicates'], $resB['duplicates']);
        $shadowedGroups = array_merge(array_values($resW['shadowed_groups']), array_values($resB['shadowed_groups']));
        usort($shadowedGroups, static function ($a, $b) {
            $diff = count($b['items']) <=> count($a['items']);
            if ($diff !== 0) {
                return $diff;
            }
            return strcasecmp($a['parent']['from'], $b['parent']['from']);
        });
        $shadowed = array_merge($resW['shadowed'], $resB['shadowed']);

        // Cross-list conflicts (Allowlist vs Blocklist)
        $idxW = self::buildIndex($resW['unique']);
        $idxB = self::buildIndex($resB['unique']);
        $conflicts = [];
        $seenConflictPairs = [];

        // 1. Allowlist overrides Blocklist (dead blocklist entry)
        foreach ($resB['unique'] as $b) {
            $cands = self::getCandidates($idxW, $b);
            foreach ($cands as $w) {
                if (self::scopeCovers($w, $b) && self::patternCovers($w, $b) !== null) {
                    $pKey = $w['key'] . '>' . $b['key'];
                    if (!isset($seenConflictPairs[$pKey])) {
                        $seenConflictPairs[$pKey] = true;
                        $conflicts[] = [
                            'kind' => 'dead_block',
                            'allow_rule' => self::compactRule($w),
                            'block_rule' => self::compactRule($b),
                            'message' => 'Allowlist "' . $w['from_raw'] . '" completely overrides Blocklist "' . $b['from_raw'] . '" (Allowlist takes precedence in MailScanner).',
                        ];
                    }
                    break;
                }
            }
        }

        // 2. Allowlist exception inside broader Blocklist rule (informational)
        foreach ($resW['unique'] as $w) {
            $cands = self::getCandidates($idxB, $w);
            foreach ($cands as $b) {
                if (self::scopeCovers($b, $w) && self::patternCovers($b, $w) !== null) {
                    $reverseKey = $w['key'] . '>' . $b['key'];
                    $pKey = $b['key'] . '>' . $w['key'];
                    if (!isset($seenConflictPairs[$reverseKey]) && !isset($seenConflictPairs[$pKey])) {
                        $seenConflictPairs[$pKey] = true;
                        $conflicts[] = [
                            'kind' => 'allow_exception',
                            'allow_rule' => self::compactRule($w),
                            'block_rule' => self::compactRule($b),
                            'message' => 'Allowlist "' . $w['from_raw'] . '" acts as an exception to broader Blocklist "' . $b['from_raw'] . '" (keep if intentional).',
                        ];
                    }
                    break;
                }
            }
        }

        // Build per-rule status map for main table inline badges
        $ruleIssues = [];
        $safeRemoveKeys = [];

        foreach ($duplicates as $d) {
            $k = $d['rule']['key'];
            $safeRemoveKeys[$k] = true;
            $ruleIssues[$k] = [
                'kind' => 'duplicate',
                'label' => 'Duplicate of ' . $d['kept']['from'],
                'detail' => $d['reason'],
            ];
        }
        foreach ($shadowed as $s) {
            $k = $s['rule']['key'];
            $safeRemoveKeys[$k] = true;
            $ruleIssues[$k] = [
                'kind' => 'shadowed',
                'label' => 'Covered by ' . $s['parent']['from'],
                'detail' => $s['reason'],
            ];
        }
        foreach ($warnings as $w) {
            $k = $w['rule']['key'];
            if (!isset($ruleIssues[$k])) {
                $ruleIssues[$k] = [
                    'kind' => 'warning',
                    'label' => 'Pattern Warning',
                    'detail' => $w['message'],
                ];
            }
        }
        foreach ($conflicts as $c) {
            if ($c['kind'] === 'dead_block') {
                $k = $c['block_rule']['key'];
                if (!isset($ruleIssues[$k])) {
                    $ruleIssues[$k] = [
                        'kind' => 'conflict',
                        'label' => 'Overridden by Allowlist',
                        'detail' => $c['message'],
                    ];
                }
            }
        }

        return [
            'counts' => [
                'duplicates' => count($duplicates),
                'shadowed' => count($shadowed),
                'safe_removable' => count($safeRemoveKeys),
                'conflicts' => count($conflicts),
                'dead_blocks' => count(array_filter($conflicts, static function ($c) {
                    return $c['kind'] === 'dead_block';
                })),
                'warnings' => count($warnings),
                'autofixable_warnings' => count(array_filter($warnings, static function ($w) {
                    return !empty($w['can_autofix']);
                })),
                'total_actionable' => count($safeRemoveKeys) + count($warnings) + count(array_filter($conflicts, static function ($c) {
                    return $c['kind'] === 'dead_block';
                })),
            ],
            'safe_remove_keys' => array_keys($safeRemoveKeys),
            'duplicates' => $duplicates,
            'shadowed_groups' => $shadowedGroups,
            'conflicts' => $conflicts,
            'warnings' => $warnings,
            'rule_issues' => $ruleIssues,
        ];
    }
}
