<?php

/*
 * MailWatch-NG / EFA-NG Personal Favorite Tools ("My Tools" Menu)
 *
 * - Single source of truth for all tools in other.php -> Tools.
 * - Strict role & feature-flag enforcement (A / D / U, VirusScanners, MSRE, SA, MCP).
 * - Per-user isolated DB persistence in user_preferences.favorite_tools (JSON array of tool IDs).
 */

if (!defined('MW_MAX_FAVORITE_TOOLS')) {
    define('MW_MAX_FAVORITE_TOOLS', 20);
}

/**
 * Ensure user_preferences.favorite_tools column exists (auto-migration).
 */
function mw_ensure_favorite_tools_column()
{
    static $ensured = false;
    if ($ensured) {
        return;
    }
    if (function_exists('ensure_user_preferences_table')) {
        ensure_user_preferences_table();
    }
    dbconn();
    $colRes = @dbquery("SHOW COLUMNS FROM `user_preferences` LIKE 'favorite_tools'");
    if ($colRes && $colRes->num_rows === 0) {
        @dbquery("ALTER TABLE `user_preferences` ADD COLUMN `favorite_tools` TEXT NULL AFTER `theme`");
    }
    $ensured = true;
}

/**
 * Return the canonical list of Tools available to the given user role & appliance configuration.
 *
 * @param string $userType 'A', 'D', or 'U'
 * @return array<string, array{id: string, url: string, title: string, icon: string, new_in: string}>
 */
function mw_get_available_tools($userType = null)
{
    if ($userType === null) {
        $userType = (string)($_SESSION['user_type'] ?? 'U');
    }
    $isAdmin = ('A' === $userType);
    $isDomainAdmin = ('D' === $userType);
    $virusScanner = function_exists('get_conf_var') ? (string)get_conf_var('VirusScanners') : '';

    $tools = [];
    $add = function ($id, $url, $title, $icon, $newIn = '') use (&$tools) {
        $tools[$id] = [
            'id' => $id,
            'url' => $url,
            'title' => $title,
            'icon' => $icon,
            'new_in' => $newIn,
        ];
    };

    $add('user_manager', 'user_manager.php', __('usermgnt10'), 'users');
    $add('mobile', 'mobile.php', (__('mobileview10', false) ?: 'Mobile Frontend (PWA)'), 'globe', '6.3.0');
    $add('themes', 'themes.php', 'Themes &amp; Community Gallery', 'palette', '6.5.0');

    if ($isAdmin || $isDomainAdmin) {
        $add('dmarc_analyzer', 'dmarc_analyzer.php', 'DMARC Report Analyzer', 'shield', '6.0.10');
    }

    if ($isAdmin) {
        $add('settings', 'settings.php', (__('systemsettings10', false) ?: 'System Settings &amp; Security'), 'shield');
        $add('dnsbl', 'dnsbl.php', (__('dnsblmanagement10', false) ?: 'DNSBL / RBL &amp; Unbound DNS'), 'globe', '6.0.9');
        $add('dcc', 'dcc.php', (__('dccmanagement10', false) ?: 'DCC Management'), 'shield', '6.0.12');
        $add('threat_intel', 'threat_intel.php', (__('threatintel10', false) ?: 'Community Threat Intelligence'), 'globe', '6.1.0');
        $add('sasl', 'sasl.php', (__('saslmanagement10', false) ?: 'SASL Authentication &amp; Users'), 'lock', '6.0.11');
        $add('system_notifications', 'system_notifications.php', (__('notifications10', false) ?: 'System Notifications &amp; Broadcast'), 'broadcast');
        $add('alerts', 'alerts.php', (__('adminalerts10', false) ?: 'Admin Alerts &amp; Health Monitor'), 'broadcast', '6.2.0');

        if (preg_match('/sophos/i', $virusScanner)) {
            $add('sophos_status', 'sophos_status.php', __('avsophosstatus10'), 'shield');
        }
        if (preg_match('/f-secure-12/i', $virusScanner)) {
            $add('f_secure12_status', 'f-secure12_status.php', __('avfsecure12status10'), 'shield');
        }
        if (preg_match('/f-secured?(?!-12)/i', $virusScanner)) {
            $add('f_secure_status', 'f-secure_status.php', __('avfsecurestatus10'), 'shield');
        }
        if (preg_match('/clam/i', $virusScanner)) {
            $add('clamav_status', 'clamav_status.php', __('avclamavstatus10'), 'shield');
        }
        if (preg_match('/mcafee/i', $virusScanner)) {
            $add('mcafee_status', 'mcafee_status.php', __('avmcafeestatus10'), 'shield');
        }
        if (preg_match('/f-prot/i', $virusScanner)) {
            $add('f_prot_status', 'f-prot_status.php', __('avfprotstatus10'), 'shield');
        }

        $add('mysql_status', 'mysql_status.php', __('mysqldatabasestatus10'), 'database', '6.0.13');
        $add('msconfig', 'msconfig.php', __('viewconfms10'), 'search');

        if (defined('MSRE') && MSRE === true) {
            $add('msre_index', 'msre_index.php', __('editmsrules10'), 'edit');
        }

        if (!DISTRIBUTED_SETUP && true === get_conf_truefalse('UseSpamAssassin')) {
            $add('bayes_info', 'bayes_info.php', __('spamassassinbayesdatabaseinfo10'), 'brain');
            $add('sa_lint', 'sa_lint.php', 'SpamAssassin Lint (Test)', 'info');
            $add('ms_lint', 'ms_lint.php', 'MailScanner Lint (Test)', 'info');
            $add('sa_rules_update', 'sa_rules_update.php', __('updatesadesc10'), 'clock');
        }

        if (!DISTRIBUTED_SETUP && true === get_conf_truefalse('MCPChecks')) {
            $add('mcp_rules_update', 'mcp_rules_update.php', __('updatemcpdesc10'), 'clock');
        }

        $add('geoip_update', 'geoip_update.php', __('updategeoip10'), 'dashboard');
    }

    return $tools;
}

/**
 * Get the ordered list of favorite tool IDs for a user (filtered strictly by role & availability).
 *
 * @param string      $username
 * @param string|null $userType
 * @return string[]
 */
function mw_get_user_favorite_tool_ids($username, $userType = null)
{
    static $cache = [];
    $username = (string)$username;
    if ($username === '') {
        return [];
    }
    $roleKey = $username . '|' . (string)($userType ?? ($_SESSION['user_type'] ?? 'U'));
    if (isset($cache[$roleKey])) {
        return $cache[$roleKey];
    }

    mw_ensure_favorite_tools_column();
    dbconn();
    $safeUser = safe_value($username);
    $res = @dbquery("SELECT `favorite_tools` FROM `user_preferences` WHERE `username` = '{$safeUser}' LIMIT 1");
    $rawIds = [];
    if ($res && $res->num_rows > 0) {
        $row = $res->fetch_assoc();
        $decoded = json_decode((string)($row['favorite_tools'] ?? ''), true);
        if (is_array($decoded)) {
            $rawIds = $decoded;
        }
    }

    $available = mw_get_available_tools($userType);
    $valid = [];
    foreach ($rawIds as $id) {
        $id = strtolower(trim((string)$id));
        if (isset($available[$id]) && !in_array($id, $valid, true)) {
            $valid[] = $id;
            if (count($valid) >= MW_MAX_FAVORITE_TOOLS) {
                break;
            }
        }
    }
    $cache[$roleKey] = $valid;
    return $valid;
}

/**
 * Get full tool definitions for the user's favorited tools.
 *
 * @param string      $username
 * @param string|null $userType
 * @return array<int, array{id: string, url: string, title: string, icon: string, new_in: string}>
 */
function mw_get_user_favorite_tools($username, $userType = null)
{
    $available = mw_get_available_tools($userType);
    $ids = mw_get_user_favorite_tool_ids($username, $userType);
    $out = [];
    foreach ($ids as $id) {
        if (isset($available[$id])) {
            $out[] = $available[$id];
        }
    }
    return $out;
}

/**
 * Persist favorite tool IDs for a user (creating user_preferences row if absent).
 *
 * @param string   $username
 * @param string[] $ids
 * @return bool
 */
function mw_save_user_favorite_tool_ids($username, array $ids)
{
    $username = (string)$username;
    if ($username === '') {
        return false;
    }
    mw_ensure_favorite_tools_column();
    dbconn();
    $safeUser = safe_value($username);
    $json = safe_value((string)json_encode(array_values($ids), JSON_UNESCAPED_SLASHES));

    // Ensure row exists first
    $chk = @dbquery("SELECT `username` FROM `user_preferences` WHERE `username` = '{$safeUser}' LIMIT 1");
    if ($chk && $chk->num_rows > 0) {
        @dbquery("UPDATE `user_preferences` SET `favorite_tools` = '{$json}' WHERE `username` = '{$safeUser}'");
    } else {
        $lang = safe_value(defined('LANG') ? LANG : 'en');
        @dbquery("INSERT INTO `user_preferences` (`username`, `language`, `theme`, `favorite_tools`) VALUES ('{$safeUser}', '{$lang}', 'auto', '{$json}')");
    }
    return true;
}

/**
 * Toggle a single tool ID in/out of a user's favorites.
 *
 * @param string      $username
 * @param string      $toolId
 * @param string|null $userType
 * @return array{ok: bool, error?: string, is_favorite?: bool, ids?: string[], items?: array}
 */
function mw_toggle_user_favorite_tool($username, $toolId, $userType = null)
{
    $toolId = strtolower(trim((string)$toolId));
    $available = mw_get_available_tools($userType);
    if (!isset($available[$toolId])) {
        return ['ok' => false, 'error' => 'Tool not found or access denied.'];
    }

    // Read fresh from DB (bypass static cache)
    mw_ensure_favorite_tools_column();
    dbconn();
    $safeUser = safe_value($username);
    $res = @dbquery("SELECT `favorite_tools` FROM `user_preferences` WHERE `username` = '{$safeUser}' LIMIT 1");
    $current = [];
    if ($res && $res->num_rows > 0) {
        $row = $res->fetch_assoc();
        $dec = json_decode((string)($row['favorite_tools'] ?? ''), true);
        if (is_array($dec)) {
            foreach ($dec as $cid) {
                $cid = strtolower(trim((string)$cid));
                if (isset($available[$cid]) && !in_array($cid, $current, true)) {
                    $current[] = $cid;
                }
            }
        }
    }

    $pos = array_search($toolId, $current, true);
    if ($pos !== false) {
        array_splice($current, $pos, 1);
        $isFav = false;
    } else {
        if (count($current) >= MW_MAX_FAVORITE_TOOLS) {
            return ['ok' => false, 'error' => 'Maximum ' . MW_MAX_FAVORITE_TOOLS . ' favorite tools reached.'];
        }
        $current[] = $toolId;
        $isFav = true;
    }

    mw_save_user_favorite_tool_ids($username, $current);

    $items = [];
    foreach ($current as $id) {
        if (isset($available[$id])) {
            $t = $available[$id];
            $t['icon_html'] = mw_icon($t['icon'], '', 15);
            $items[] = $t;
        }
    }

    return [
        'ok' => true,
        'is_favorite' => $isFav,
        'ids' => $current,
        'items' => $items,
        'count' => count($items),
    ];
}
