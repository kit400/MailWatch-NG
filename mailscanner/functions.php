<?php

/*
 * MailWatch for MailScanner
 * Copyright (C) 2003-2011  Steve Freegard (steve@freegard.name)
 * Copyright (C) 2011  Garrod Alwood (garrod.alwood@lorodoes.com)
 * Copyright (C) 2014-2021  MailWatch Team (https://github.com/mailwatch/1.2.0/graphs/contributors)
 *
 * This program is free software; you can redistribute it and/or modify it under the terms of the GNU General Public
 * License as published by the Free Software Foundation; either version 2 of the License, or (at your option) any later
 * version.
 *
 * This program is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without even the implied
 * warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU General Public License for more details.
 *
 * In addition, as a special exception, the copyright holder gives permission to link the code of this program with
 * those files in the PEAR library that are licensed under the PHP License (or with modified versions of those files
 * that use the same license as those files), and distribute linked combinations including the two.
 * You must obey the GNU General Public License in all respects for all of the code used other than those files in the
 * PEAR library that are licensed under the PHP License. If you modify this program, you may extend this exception to
 * your version of the program, but you are not obligated to do so.
 * If you do not wish to do so, delete this exception statement from your version.
 *
 * You should have received a copy of the GNU General Public License along with this program; if not, write to the Free
 * Software Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA  02111-1307  USA
 */

// Set error level (some distro's have php.ini set to E_ALL)
if (PHP_VERSION_ID >= 80400) {
    error_reporting(E_ALL ^ E_DEPRECATED);
} elseif (PHP_VERSION_ID >= 50300) {
    // E_DEPRECATED added in PHP 5.3
    error_reporting(E_ALL ^ E_DEPRECATED ^ E_STRICT);
} else {
    error_reporting(E_ALL);
}

if (extension_loaded('uopz') && !(ini_get('uopz.disable') || ini_get('uopz.exit'))) {
    // uopz works at opcode level and disables exit calls
    if (function_exists('uopz_allow_exit')) {
        @uopz_allow_exit(true);
    } else {
        throw new \RuntimeException('The uopz extension ignores exit calls and breaks this application. Disable the extension or set "uopz.exit" to TRUE');
    }
}

// Read in MailWatch configuration file
if (!file_exists(__DIR__ . '/conf.php') || !is_readable(__DIR__ . '/conf.php')) {
    exit(__('cannot_read_conf'));
}
require_once __DIR__ . '/conf.php';
require_once __DIR__ . '/database.php';
require_once __DIR__ . '/filter.inc.php';
require_once __DIR__ . '/notifications.inc.php';
require_once __DIR__ . '/MessagePolicy.php';
require_once __DIR__ . '/SessionGuard.php';
require_once __DIR__ . '/QueueParser.php';

// more secure session cookies
if (!headers_sent()) {
    @ini_set('session.use_cookies', '1');
    @ini_set('session.cookie_httponly', '1');
    @ini_set('session.use_only_cookies', '1');
    @ini_set('session.use_trans_sid', '0');

    $session_cookie_secure = false;
    if (SSL_ONLY === true) {
        @ini_set('session.cookie_secure', '1');
        $session_cookie_secure = true;
    }

    // enforce session cookie security
    $params = session_get_cookie_params();
    if (defined('SESSION_NAME')) {
        session_name(SESSION_NAME);
    }
    @session_set_cookie_params(0, $params['path'], $params['domain'], $session_cookie_secure, true);
}

// Load Language File
// If the translation file indicated at conf.php doesn´t exists, the system will load the English version.
if (!defined('LANG')) {
    define('LANG', 'en');
}
$langCode = LANG;
// If the user is allowed to select the language for the gui check which language he has choosen or create the cookie with the default lang
if (defined('USER_SELECTABLE_LANG')) {
    if (isset($_COOKIE['MW_LANG']) && checkLangCode($_COOKIE['MW_LANG'])) {
        $langCode = $_COOKIE['MW_LANG'];
    } elseif (!headers_sent()) {
        $params = session_get_cookie_params();
        setcookie('MW_LANG', LANG, 0, $params['path'], $params['domain'], $session_cookie_secure ?? false, false);
    }
}

// Load the lang file or en if the spicified language is not available
if (!is_file(__DIR__ . '/languages/' . $langCode . '.php')) {
    $lang = require __DIR__ . '/languages/en.php';
} else {
    $lang = require __DIR__ . '/languages/' . $langCode . '.php';
}

// Load the lang file or en if the spicified language is not available
if (!is_file(__DIR__ . '/languages/' . LANG . '.php')) {
    $systemLang = require __DIR__ . '/languages/en.php';
} else {
    $systemLang = require __DIR__ . '/languages/' . LANG . '.php';
}

$missingConfigEntries = checkConfVariables();
if (0 !== $missingConfigEntries['needed']['count']) {
    $br = '';
    if (PHP_SAPI !== 'cli') {
        $br = '<br>';
    }
    echo __('missing_conf_entries') . $br . PHP_EOL;
    foreach ($missingConfigEntries['needed']['list'] as $missingConfigEntry) {
        echo '- ' . $missingConfigEntry . $br . PHP_EOL;
    }
    exit;
}

// Set PHP path to use local PEAR modules only
set_include_path(
    '.' . PATH_SEPARATOR .
    MAILWATCH_HOME . '/lib/pear' . PATH_SEPARATOR .
    MAILWATCH_HOME . '/lib/xmlrpc'
);

// ForceUTF8
require_once __DIR__ . '/lib/ForceUTF8/Encoding.php';

// HTMLPurifier
require_once __DIR__ . '/lib/htmlpurifier/HTMLPurifier.standalone.php';

// Enforce SSL if SSL_ONLY=true
if (PHP_SAPI !== 'cli' && SSL_ONLY && !empty($_SERVER['PHP_SELF'])) {
    // Is the connection secure?
    $is_ssl = !empty($_SERVER['HTTPS']) && ($_SERVER['HTTPS'] === 'on' || $_SERVER['HTTPS'] === '1');
    // Force SSL with a redirect to https:// if not already using SSL
    if (!$is_ssl) {
        header('Location: https://' . sanitizeInput($_SERVER['HTTP_HOST'] . $_SERVER['REQUEST_URI']));
        exit;
    }
}

// security headers
if (PHP_SAPI !== 'cli') {
    header('X-XSS-Protection: 1; mode=block');
    header('X-Frame-Options: SAMEORIGIN');
    header('X-Content-Type-Options: nosniff');
    unset($session_cookie_secure);
    if (defined('SESSION_TIMEOUT') && SESSION_TIMEOUT > 0) {
        ini_set('session.gc_maxlifetime', (string)SESSION_TIMEOUT);
        session_set_cookie_params([
            'lifetime' => SESSION_TIMEOUT,
            'path' => '/',
            'secure' => (isset($_SERVER['HTTPS']) && ('on' === $_SERVER['HTTPS'] || '1' === $_SERVER['HTTPS'])),
            'httponly' => true,
            'samesite' => 'Lax'
        ]);
    }
    session_start();
}

// set default timezone
date_default_timezone_set(TIME_ZONE);

// XML-RPC
if (!function_exists('xml_parser_create') && (!ini_get('enable_dl') || true !== @dl('xml.so'))) {
    exit(__('phpxmlnotloaded03'));
}
require_once __DIR__ . '/lib/xmlrpc/xmlrpc.inc';
require_once __DIR__ . '/lib/xmlrpc/xmlrpcs.inc';
require_once __DIR__ . '/lib/xmlrpc/xmlrpc_wrappers.inc';

include __DIR__ . '/postfix.inc.php';
include __DIR__ . '/msmail.inc.php';

function getVirusRegex($scanner = null)
{
    /*
     For reporting of Virus names and statistics a regular expression matching
     the output of your virus scanner is required.  As Virus names vary across
     the vendors and are therefore impossible to match - you can only define one
     scanner as your primary scanner - this should be the scanner you wish to
     report against.  It defaults to the first scanner found in MailScanner.conf.

     Please submit any new regular expressions by opening an issue on GitHub.

     If you are running MailWatch in DISTRIBUTED_MODE or you wish to override the
     selection of the regular expression - you will need to add one of the following
     statements to conf.php and set the regular expression manually.
    */
    // define('VIRUS_REGEX', '<<your regexp here>>');
    // define('VIRUS_REGEX', '/(\S+) was infected by (\S+)/');
    if (null === $scanner) {
        $scanner = get_primary_scanner();
    }
    if (!defined('VIRUS_REGEX') && DISTRIBUTED_SETUP === true) {
        // Have to set manually as running in DISTRIBUTED_MODE
        exit('<B>' . __('dieerror03') . "</B><BR>\n&nbsp;" . __('dievirus03') . "\n");
    }

    if (defined('VIRUS_REGEX')) {
        return VIRUS_REGEX;
    }

    $regex = null;
    switch ($scanner) {
        case 'antivir':
            $regex = '/ALERT: \[(?P<virus>\S+) \S+\]/';
            break;
        case 'avast':
        case 'avastd':
            $regex = '/Avast: found (?P<virus>.+) in (?P<file>.*)/';
            break;
        case 'avg':
            $regex = '/Found virus (?P<virus>\S+) in file (?P<file>\S+)/';
            break;
        case 'bitdefender':
            $regex = '/(?P<file>\S+) Found virus (?P<virus>\S+)/';
            break;
        case 'clamav':
            $regex = '/(?P<file>.+) contains (?P<virus>\S+)/';
            break;
        case 'clamd':
        case 'clamavmodule':
            $regex = '/(?P<file>.+) was infected: (?P<virus>\S+)/';
            break;
        case 'esets':
        case 'esetsefs':
            $regex = '/Esets: found (?P<virus>\S+) in (?P<file>\S+)/';
            break;
        case 'etrust':
            $regex = '/(?P<file>\S+) is infected by virus: (?P<virus>\S+)/';
            break;
        case 'f-prot':
        case 'f-prot-6':
        case 'f-protd-6':
            $regex = '/(?P<file>.+) Infection: (?P<virus>\S+)/';
            break;
        case 'f-secure':
        case 'f-secure-12':
            $regex = '/(?P<file>.+) Infected: (?P<virus>\S+)/';
            break;
        case 'kaspersky-4.5':
        case 'kaspersky':
        case 'kse':
            $regex = '/(?P<file>.+) INFECTED (?P<virus>\S+)/';
            break;
        case 'mcafee':
        case 'mcafee6':
            $regex = '/(?P<file>.+) Found the (?P<virus>\S+) virus !!!/';
            break;
        case 'none':
            $regex = '/^Dummy$/';
            break;
        case 'norman':
            $regex = '/Found virus (?P<virus>\S+) in file (?P<file>\S+)/';
            break;
        case 'nod32-1.99':
            $regex = '/Found virus (?P<virus>\S+) in (?P<file>\S+)/';
            break;
        case 'sophos':
            $regex = '/>>> Virus \'(?P<virus>\S+)\' found in (?P<file>.*)/';
            break;
        case 'sophossavi':
            $regex = '/(?P<file>\S+) was infected by (?P<virus>\S+)/';
            break;
        case 'trend':
            $regex = '/Found virus (?P<virus>\S+) in file (?P<file>\S+)/';
            break;
        // default:
        // die("<B>" . __('dieerror03') . "</B><BR>\n&nbsp;" . __('diescanner03' . "\n");
        // break;
    }

    return $regex;
}

// /////////////////////////////////////////////////////////////////////////////
// Functions
// /////////////////////////////////////////////////////////////////////////////
/**
 * @return string
 */
function mailwatch_version()
{
    return '6.6.0';
}

/**
 * Render a "NEW" menu badge when the current MailWatch/EFA-NG version
 * matches the release in which the feature was introduced.
 */
/**
 * Return the previous installed version recorded prior to the last version upgrade
 * (e.g. '6.0.10' after upgrading 6.0.10 -> 6.0.12). Returns '' on fresh installs.
 *
 * @return string
 */
function mw_previous_version()
{
    static $cached = null;
    if ($cached !== null) {
        return $cached;
    }

    $candidates = [
        '/var/cache/mailwatch/previous_version',
        '/etc/eFa-Previous-Version',
    ];
    foreach ($candidates as $path) {
        if (is_readable($path)) {
            $raw = trim((string)@file_get_contents($path));
            $raw = preg_replace('/^eFa-/i', '', $raw);
            $ver = preg_replace('/[^0-9.].*$/', '', $raw);
            if ($ver !== '' && preg_match('/^[0-9]+(\.[0-9]+)*$/', $ver)) {
                $cached = $ver;
                return $cached;
            }
        }
    }

    $cached = '';
    return $cached;
}

/**
 * Render a colored "NEW" badge if the feature was introduced in the current
 * release, OR in any intermediate release skipped during a multi-version upgrade
 * (prev < intro <= cur, e.g. upgrading 6.0.10 -> 6.0.12 keeps 6.0.11 & 6.0.12
 * badges visible until the next version upgrade).
 */
function mw_new_badge($introducedVersion, $extraClass = '')
{
    $cur = preg_replace('/[^0-9.].*$/', '', (string)mailwatch_version());
    $intro = preg_replace('/[^0-9.].*$/', '', (string)$introducedVersion);
    if ($cur === '' || $intro === '') {
        return '';
    }

    $prev = mw_previous_version();
    if ($prev !== '' && version_compare($prev, $cur, '<')) {
        $isNew = version_compare($intro, $prev, '>') && version_compare($intro, $cur, '<=');
    } else {
        $isNew = version_compare($intro, $cur, '==');
    }

    if (!$isNew) {
        return '';
    }

    $cls = 'mw-menu-badge-new' . ($extraClass !== '' ? ' ' . htmlspecialchars($extraClass, ENT_QUOTES, 'UTF-8') : '');
    return '<span class="' . $cls . '" title="New in EFA-NG ' . htmlspecialchars($intro, ENT_QUOTES, 'UTF-8') . '">NEW</span>';
}

/**
 * Render a "NEW" badge on a top-level navigation section when any child feature
 * in that section is new for the current installation/upgrade range.
 */
function mw_section_new_badge(array $childVersions, $extraClass = 'mw-nav-badge-new')
{
    $matched = [];
    foreach ($childVersions as $ver) {
        if (mw_new_badge($ver, $extraClass) !== '') {
            $matched[] = preg_replace('/[^0-9.].*$/', '', (string)$ver);
        }
    }
    if (empty($matched)) {
        return '';
    }
    $matched = array_values(array_unique($matched));
    usort($matched, 'version_compare');
    $cls = 'mw-menu-badge-new' . ($extraClass !== '' ? ' ' . htmlspecialchars($extraClass, ENT_QUOTES, 'UTF-8') : '');
    return '<span class="' . $cls . '" title="New in EFA-NG ' . htmlspecialchars(implode(', ', $matched), ENT_QUOTES, 'UTF-8') . '">NEW</span>';
}

/**
 * Build a CSRF-protected drill-down URL that adds a report filter and opens
 * the target report (default: rep_message_listing.php).
 */
function mw_drilldown_url($column, $operator, $value, $returnTo = 'rep_message_listing.php')
{
    $tok = (string)($_SESSION['token'] ?? '');
    return 'reports.php?token=' . urlencode($tok)
        . '&amp;action=drilldown'
        . '&amp;col=' . urlencode((string)$column)
        . '&amp;op=' . urlencode((string)$operator)
        . '&amp;val=' . urlencode((string)$value)
        . '&amp;return_to=' . urlencode((string)$returnTo);
}

/**
 * Read-only lookup of a sender IP in the local Ed25519-verified EFA-NG
 * Community Threat Intelligence SQLite database. Fail-silent if absent.
 */
function mw_threat_intel_lookup_ip($ip)
{
    $ip = trim((string)$ip);
    if ($ip === '' || filter_var($ip, FILTER_VALIDATE_IP) === false) {
        return null;
    }
    $dbPath = '/var/lib/efa-threatintel/intel.sqlite';
    if (!class_exists('SQLite3') || !is_readable($dbPath)) {
        return null;
    }
    static $db = null;
    static $failed = false;
    if ($failed) {
        return null;
    }
    try {
        if ($db === null) {
            $db = new SQLite3($dbPath, SQLITE3_OPEN_READONLY);
            $db->busyTimeout(200);
        }
        $stmt = $db->prepare('SELECT tier, confidence, nodes, expires_at FROM reputation WHERE ip = :ip AND expires_at > :now LIMIT 1');
        if (!$stmt) {
            return null;
        }
        $stmt->bindValue(':ip', $ip, SQLITE3_TEXT);
        $stmt->bindValue(':now', time(), SQLITE3_INTEGER);
        $res = $stmt->execute();
        if (!$res) {
            return null;
        }
        $row = $res->fetchArray(SQLITE3_ASSOC);
        $res->finalize();
        $stmt->close();
        if (!is_array($row)) {
            return null;
        }
        return [
            'tier' => (int)$row['tier'],
            'confidence' => (float)$row['confidence'],
            'nodes' => (int)$row['nodes'],
            'expires_at' => (int)$row['expires_at'],
        ];
    } catch (\Throwable $e) {
        $failed = true;
        return null;
    }
}

function mailwatch_full_version()
{
    return 'MailWatch-NG-' . mailwatch_version();
}

function mailwatch_project_url()
{
    return 'https://github.com/kit400/MailWatch-NG';
}

function efa_project_url()
{
    return 'https://github.com/kit400/EFA-NG';
}

function efa_support_url()
{
    return 'https://t.me/EFA_NG';
}

function efa_portal_url()
{
    return 'https://efa-ng.space.ua';
}

/**
 * eFa Version
 *
 * @return string
 */
function efa_version()
{
    if (file_exists('/etc/eFa-Version')) {
        $ver = trim(file_get_contents('/etc/eFa-Version', false, null, 0, 32));
        if (!empty($ver)) {
            return $ver;
        }
    }
    return '6.0.10';
}

/**
 * eFa Full Version with prefix (e.g. EFA-6.0.4)
 *
 * @return string
 */
function efa_full_version()
{
    $ver = efa_version();
    if (empty($ver)) {
        return '';
    }
    if (stripos($ver, 'efa') === false) {
        return 'EFA-' . $ver;
    }
    return $ver;
}

/**
 * @return string
 */
function suppress_zeros($number)
{
    if (abs($number - 0.0) < 0.1) {
        return '.';
    }

    return $number;
}

function disableBrowserCache()
{
    header('Expires: Sat, 10 May 2003 00:00:00 GMT');
    header('Last-Modified: ' . gmdate('D, M d Y H:i:s') . ' GMT');
    header('Cache-Control: no-store, no-cache, must-revalidate');
    header('Cache-Control: post-check=0, pre-check=0', false);
}

require_once __DIR__ . '/lib/custom_themes.inc.php';
require_once __DIR__ . '/lib/favorite_tools.inc.php';

/**
 * Normalize theme mode value to 'auto', 'light', 'dark', or 'custom:<slug>'.
 * Legacy 'default' maps to 'auto' (automatic OS/system theme detection).
 *
 * @param string|null $raw
 * @return string
 */
function mw_normalize_theme_mode($raw)
{
    $v = strtolower(trim((string)$raw));
    if ('light' === $v || 'dark' === $v) {
        return $v;
    }
    if (strpos($v, 'custom:') === 0) {
        $slug = substr($v, 7);
        if (preg_match('/^[a-z0-9\-]{2,64}$/', $slug)) {
            return 'custom:' . $slug;
        }
    }
    return 'auto';
}

/**
 * Resolve current user's active custom theme record (if mode is custom:<slug>).
 *
 * @param string|null $mode
 * @return array<string, mixed>|null
 */
function mw_get_active_custom_theme($mode = null)
{
    $m = $mode !== null ? mw_normalize_theme_mode($mode) : mw_get_user_theme_mode();
    if (strpos($m, 'custom:') !== 0 || empty($_SESSION['myusername'])) {
        return null;
    }
    $slug = substr($m, 7);
    return mw_get_user_custom_theme($_SESSION['myusername'], $slug);
}

/**
 * Resolve current user's preferred theme mode ('auto', 'light', 'dark', or 'custom:<slug>').
 * Supports instant recovery via ?theme=reset.
 *
 * @return string
 */
function mw_get_user_theme_mode()
{
    // Safety recovery escape hatch: ?theme=reset immediately resets user theme to 'auto'
    static $resetHandled = false;
    if (!$resetHandled && isset($_GET['theme']) && strtolower(trim((string)$_GET['theme'])) === 'reset') {
        $resetHandled = true;
        if (!empty($_SESSION['myusername']) && function_exists('get_user_preferences') && function_exists('save_user_preferences')) {
            $prefs = get_user_preferences($_SESSION['myusername']);
            $prefs['theme'] = 'auto';
            save_user_preferences($_SESSION['myusername'], $prefs);
        }
        $_COOKIE['MW_THEME'] = 'auto';
        if (!headers_sent()) {
            $cookieParams = session_get_cookie_params();
            $isHttps = (isset($_SERVER['HTTPS']) && 'on' === $_SERVER['HTTPS'])
                || (isset($_SERVER['HTTP_X_FORWARDED_PROTO']) && 'https' === $_SERVER['HTTP_X_FORWARDED_PROTO']);
            setcookie('MW_THEME', 'auto', [
                'expires' => time() + 31536000,
                'path' => $cookieParams['path'] ?: '/',
                'domain' => $cookieParams['domain'] ?: '',
                'secure' => $isHttps,
                'httponly' => false,
                'samesite' => 'Lax',
            ]);
        }
        return 'auto';
    }

    if (!empty($_SESSION['myusername']) && function_exists('get_user_preference')) {
        $dbTheme = get_user_preference($_SESSION['myusername'], 'theme', '');
        if ($dbTheme !== '' && $dbTheme !== null) {
            $norm = mw_normalize_theme_mode($dbTheme);
            if (strpos($norm, 'custom:') === 0) {
                $slug = substr($norm, 7);
                if (mw_get_user_custom_theme($_SESSION['myusername'], $slug) !== null) {
                    return $norm;
                }
                return 'auto';
            }
            return $norm;
        }
    }
    if (!empty($_COOKIE['MW_THEME'])) {
        $norm = mw_normalize_theme_mode($_COOKIE['MW_THEME']);
        if (strpos($norm, 'custom:') === 0) {
            if (!empty($_SESSION['myusername']) && mw_get_user_custom_theme($_SESSION['myusername'], substr($norm, 7)) !== null) {
                return $norm;
            }
            return 'auto';
        }
        return $norm;
    }
    return 'auto';
}

/**
 * Synchronous zero-FOUC theme bootstrap script for <head> (runs before CSS paint).
 *
 * @param string|null $mode
 * @return string
 */
function mw_theme_bootstrap_script($mode = null)
{
    $serverMode = mw_normalize_theme_mode($mode !== null ? $mode : mw_get_user_theme_mode());
    $customTheme = mw_get_active_custom_theme($serverMode);
    if (strpos($serverMode, 'custom:') === 0 && $customTheme === null) {
        $serverMode = 'auto';
    }
    $customBase = $customTheme !== null ? $customTheme['base'] : '';
    $hasSessionUser = !empty($_SESSION['myusername']) ? 'true' : 'false';
    $tokenJson = json_encode((string)($_SESSION['token'] ?? ''));

    return '<script>(function(){'
        . 'var sm=' . json_encode($serverMode) . ',cb=' . json_encode($customBase) . ',hasUser=' . $hasSessionUser . ';'
        . 'var mode=sm;'
        . 'if(!hasUser){try{var ls=localStorage.getItem("mw_theme_mode");if(ls==="auto"||ls==="light"||ls==="dark")mode=ls;}catch(e){}}'
        . 'var sys=(window.matchMedia&&window.matchMedia("(prefers-color-scheme: dark)").matches)?"dark":"light";'
        . 'var isCustom=(mode.indexOf("custom:")===0&&cb!=="");'
        . 'var res=isCustom?cb:((mode==="auto")?sys:mode);'
        . 'var de=document.documentElement;'
        . 'de.setAttribute("data-theme",res);'
        . 'de.setAttribute("data-theme-mode",mode);'
        . 'if(isCustom){de.setAttribute("data-custom-theme","1");window.MW_CUSTOM_THEME_BASE=cb;}else{de.removeAttribute("data-custom-theme");}'
        . 'de.style.colorScheme=res;'
        . 'if(hasUser){window.MW_THEME_TOKEN=' . $tokenJson . ';try{localStorage.setItem("mw_theme_mode",mode);}catch(e){}}'
        . '})();</script>' . "\n";
}

/**
 * Output cache-busted Dark Theme stylesheet, compiled custom theme CSS (if active), and theme controller script.
 *
 * @return string
 */
function mw_theme_head_assets()
{
    $darkVer = rawurlencode((string)mailwatch_version()) . '-' . (file_exists(__DIR__ . '/theme-dark.css') ? (filesize(__DIR__ . '/theme-dark.css') . '-' . filemtime(__DIR__ . '/theme-dark.css')) : '1');
    $jsVer = rawurlencode((string)mailwatch_version()) . '-' . (file_exists(__DIR__ . '/js/theme.js') ? (filesize(__DIR__ . '/js/theme.js') . '-' . filemtime(__DIR__ . '/js/theme.js')) : '1');
    $out = '<link rel="stylesheet" type="text/css" href="./theme-dark.css?v=' . $darkVer . '">' . "\n";
    $customTheme = mw_get_active_custom_theme();
    if ($customTheme !== null) {
        $out .= mw_compile_custom_theme_css($customTheme);
    }
    $out .= '<script defer src="./js/theme.js?v=' . $jsVer . '"></script>' . "\n";
    return $out;
}

/**
 * Render theme-aware logo markup (uses native transparent -dark variant in Dark Mode if available).
 *
 * @param string $alt
 * @param string $class
 * @return string
 */
function mw_logo_img_html($alt, $class = '')
{
    $logo = defined('MW_LOGO') ? MW_LOGO : 'mailwatch-logo.png';
    $imgDir = defined('IMAGES_DIR') ? IMAGES_DIR : '/images/';
    $darkLogo = preg_replace('/(\.[^.]+)$/', '-dark$1', $logo);
    $hasDark = ($darkLogo !== $logo) && is_file(__DIR__ . $imgDir . $darkLogo);
    $altEsc = htmlspecialchars((string)$alt, ENT_QUOTES, 'UTF-8');
    $clsBase = trim((string)$class);

    if ($hasDark) {
        $lightCls = trim($clsBase . ' mw-logo-light');
        $darkCls = trim($clsBase . ' mw-logo-dark');
        return '<img src=".' . $imgDir . $logo . '" alt="' . $altEsc . '" class="' . htmlspecialchars($lightCls, ENT_QUOTES, 'UTF-8') . '">'
            . '<img src=".' . $imgDir . $darkLogo . '" alt="' . $altEsc . '" class="' . htmlspecialchars($darkCls, ENT_QUOTES, 'UTF-8') . '">';
    }

    $clsAttr = $clsBase !== '' ? ' class="' . htmlspecialchars($clsBase, ENT_QUOTES, 'UTF-8') . '"' : '';
    return '<img src=".' . $imgDir . $logo . '" alt="' . $altEsc . '"' . $clsAttr . '>';
}

/**
 * @param string $title
 * @param int    $refresh
 * @param bool   $cacheable
 * @param bool   $report
 *
 * @return Filter|int
 */
function html_start($title, $refresh = 0, $cacheable = true, $report = false)
{
    if (PHP_SAPI !== 'cli') {
        if (!$cacheable) {
            // Cache control (as per PHP website)
            disableBrowserCache();
        } else {
            // calc an offset of 24 hours
            $offset = 3600 * 48;
            // calc the string in GMT not localtime and add the offset
            $expire = 'Expires: ' . gmdate('D, d M Y H:i:s', time() + $offset) . ' GMT';
            // output the HTTP header
            header($expire);
            header('Cache-Control: store, cache, must-revalidate, post-check=0, pre-check=1');
            header('Pragma: cache');
        }
    }

    // Enforce session expiration, revocation, and role consistency (keep alive on non-refreshing pages)
    if (PHP_SAPI !== 'cli' || isset($_SESSION['myusername'])) {
        SessionGuard::enforce(0 === $refresh);
    }

    $mwThemeMode = mw_get_user_theme_mode();
    $htmlThemeAttr = ('dark' === $mwThemeMode || 'light' === $mwThemeMode)
        ? ' data-theme="' . $mwThemeMode . '" data-theme-mode="' . $mwThemeMode . '"'
        : ' data-theme-mode="auto"';

    if (DEBUG) {
        echo page_creation_timer();
    }
    echo '<!DOCTYPE HTML>' . "\n";
    echo '<html' . $htmlThemeAttr . '>' . "\n";
    echo '<head>' . "\n";
    echo '<meta http-equiv="Content-Type" content="text/html; charset=UTF-8">' . "\n";
    echo mw_theme_bootstrap_script($mwThemeMode);
    echo '<link rel="shortcut icon" href="images/favicon.png" >' . "\n";
    echo '<script type="text/javascript">';
    echo '' . java_time() . '';
    echo 'function changeLang() { var el = document.getElementById("langSelect"); if(el) { document.cookie = "MW_LANG=" + el.value + ";path=/;max-age=31536000"; location.reload(); } }' . "\n";
    echo '</script>';
    if ($report) {
        echo '<title>' . __('mwfilterreport03') . ' ' . $title . ' </title>' . "\n";
        if (!isset($_SESSION['filter'])) {
            require_once __DIR__ . '/filter.inc.php';
            $filter = new Filter();
            $_SESSION['filter'] = $filter;
        } else {
            // Use existing filters
            $filter = $_SESSION['filter'];
        }
        audit_log(__('auditlogreport03', true) . ' ' . $title);
    } else {
        echo '<title>' . __('mwforms03') . $title . '</title>' . "\n";
    }
    $styleVer = rawurlencode((string)mailwatch_version()) . '-' . (file_exists(__DIR__ . '/style.css') ? (filesize(__DIR__ . '/style.css') . '-' . filemtime(__DIR__ . '/style.css')) : '1');
    echo '<link rel="stylesheet" type="text/css" href="./style.css?v=' . $styleVer . '">' . "\n";
    if (is_file(__DIR__ . '/skin.css')) {
        echo '<link rel="stylesheet" href="./skin.css" type="text/css">';
    }
    echo mw_theme_head_assets();
    echo '<script src="js/tableExport.js"></script>' . "\n";


    if ($refresh > 0) {
        echo '<meta http-equiv="refresh" content="' . $refresh . '">' . "\n";
    }

    if (isset($_GET['id'])) {
        $message_id = trim(htmlentities(safe_value(sanitizeInput($_GET['id']))), ' ');
        if (!validateInput($message_id, 'msgid')) {
            $message_id = '';
        }
    } else {
        $message_id = '';
    }
    echo '</head>' . "\n";
    echo '<body onload="updateClock(); setInterval(\'updateClock()\', 1000 )">' . "\n";
    echo '<table border="0" cellpadding="0" cellspacing="0" width="100%">' . "\n";
    echo '<tr class="noprint">' . "\n";
    echo '<td colspan="' . ('A' === $_SESSION['user_type'] ? '5' : '4') . '" style="padding: 0;">' . "\n";

    $services = getServicesQuickStatus();
    $username = htmlspecialchars($_SESSION['fullname'] ?? $_SESSION['myusername'] ?? 'User');

    echo '<div id="mwHeaderContainer" class="mw-header-container">' . "\n";

    // 1. COMPACT COLLAPSED 1-LINE HEADER
    echo '  <div class="header-compact-bar">' . "\n";
    echo '    <div class="compact-left-group">' . "\n";
    echo '      <button type="button" class="header-toggle-btn header-toggle-expand" onclick="toggleHeaderWidgets()" title="Expand full widgets">▼</button>' . "\n";
    echo '      <a href="index.php" class="compact-brand" title="EFA-NG MailWatch">' . "\n";
    echo '        <img src=".' . IMAGES_DIR . 'favicon.png" alt="EFA-NG" class="compact-brand-icon">' . "\n";
    echo '        <span class="compact-brand-name">EFA<span class="compact-brand-ng">-NG</span></span>' . "\n";
    echo '      </a>' . "\n";
    echo '      <span class="compact-vdiv">|</span>' . "\n";
    echo '      <div class="compact-jump-box">' . "\n";
    echo '        <form action="./detail.php" method="get" class="compact-jump-form">' . "\n";
    echo '          <span class="compact-jump-label">' . mw_icon('search', '', 11) . ' ' . __('jumpmessage03') . '</span>' . "\n";
    echo '          <input type="text" name="id" value="' . $message_id . '" placeholder="ID" class="compact-jump-input">' . "\n";
    echo '          <input type="hidden" name="token" value="' . htmlspecialchars($_SESSION['token'] ?? '') . '">' . "\n";
    echo '        </form>' . "\n";
    echo '      </div>' . "\n";
    echo '    </div>' . "\n";

    if ('A' === $_SESSION['user_type'] || 'D' === $_SESSION['user_type']) {
        echo '    <div class="compact-services-status">' . "\n";
        echo '      <span class="compact-svc-title">⚡ Services:</span>' . "\n";
        echo '      <span class="compact-svc-item">MailScanner: ' . ($services['mailscanner'] ? '<span class="svc-dot dot-up" title="MailScanner: Running">● Running</span>' : '<span class="svc-dot dot-down" title="MailScanner: Stopped">● Stopped</span>') . '</span>' . "\n";
        echo '      <span class="compact-svc-sep">|</span>' . "\n";
        echo '      <span class="compact-svc-item">Postfix: ' . ($services['postfix'] ? '<span class="svc-dot dot-up" title="Postfix: Running">● Running</span>' : '<span class="svc-dot dot-down" title="Postfix: Stopped">● Stopped</span>') . '</span>' . "\n";
        echo '      <span class="compact-svc-sep">|</span>' . "\n";
        echo '      <span class="compact-svc-item">MSMilter: ' . ($services['msmilter'] ? '<span class="svc-dot dot-up" title="MSMilter: Running">● Running</span>' : '<span class="svc-dot dot-down" title="MSMilter: Stopped">● Stopped</span>') . '</span>' . "\n";
        echo '    </div>' . "\n";
    }

    echo '  </div>' . "\n";

    // 2. FULL EXPANDED VIEW
    echo '  <div class="header-full-view">' . "\n";
    echo '    <div class="header-widgets-row">' . "\n";

    // 1. Column 1: Logo, Jump box, User Cabinet
    echo '      <div class="header-col header-col-user">' . "\n";
    echo '        <div class="header-brand-box">' . "\n";
    echo '          <div class="header-brand-top">' . "\n";
    echo '            <a href="index.php" class="logo">' . mw_logo_img_html(__('mailwatchtitle03'), 'header-logo-img') . '</a>' . "\n";
    echo '          </div>' . "\n";
    echo '          <div class="jump-box">' . "\n";
    echo '            <form action="./detail.php">' . "\n";
    echo '              <div class="jump-field-group">' . "\n";
    echo '                <span class="jump-label">' . mw_icon('search', '', 11) . ' ' . __('jumpmessage03') . '</span>' . "\n";
    echo '                <input type="text" name="id" value="' . $message_id . '" placeholder="ID">' . "\n";
    echo '              </div>' . "\n";
    echo '              <input type="hidden" name="token" value="' . htmlspecialchars($_SESSION['token'] ?? '') . '">' . "\n";
    echo '            </form>' . "\n";
    echo '          </div>' . "\n";
    echo '          <div class="header-brand-bottom">' . "\n";
    echo '            <button type="button" class="header-toggle-btn header-toggle-collapse" onclick="toggleHeaderWidgets()" title="Compact header view">▲</button>' . "\n";
    echo '          </div>' . "\n";
    echo '        </div>' . "\n";
    echo '      </div>' . "\n";

    if ('A' === $_SESSION['user_type'] || 'D' === $_SESSION['user_type']) {
        // 2. Widget 1 of Status: Services & Load
        echo '      <div class="header-col header-col-services">' . "\n";
        echo '        <div class="header-card">' . "\n";
        echo '          <div class="widget-header"><span class="widget-icon">⚡</span> ' . __('status03') . '</div>' . "\n";
        echo '          <div class="card-content">' . "\n";
        echo '            <table class="card-table">' . "\n";
        printServiceStatus();
        printAverageLoad();
        printRamStatus();
        echo '            </table>' . "\n";
        echo '          </div>' . "\n";
        echo '        </div>' . "\n";
        echo '      </div>' . "\n";

        // 3. Widget 2 of Status: Queues & Storage
        if ('A' === $_SESSION['user_type']) {
            echo '      <div class="header-col header-col-storage">' . "\n";
            echo '        <div class="header-card">' . "\n";
            echo '          <div class="widget-header"><span class="widget-icon">💾</span> ' . __('diskspace_and_queues03') . '</div>' . "\n";
            echo '          <div class="card-content">' . "\n";
            echo '            <table class="card-table">' . "\n";
            printMTAQueue();
            printFreeDiskSpace();
            echo '            </table>' . "\n";
            echo '          </div>' . "\n";
            echo '        </div>' . "\n";
            echo '      </div>' . "\n";
        }

        // 4. Traffic Graph Widget
        echo '      <div class="header-col header-col-traffic">' . "\n";
        printTrafficGraph();
        echo '      </div>' . "\n";
    }

    // 5. Today's Totals Widget
    echo '      <div class="header-col header-col-totals">' . "\n";
    printTodayStatistics();
    echo '      </div>' . "\n";

    echo '    </div>' . "\n";
    echo '  </div>' . "\n";

    echo '</div>' . "\n";
    echo '<script type="text/javascript">
function toggleHeaderWidgets() {
    var c = document.getElementById("mwHeaderContainer");
    if (!c) return;
    if (c.classList.contains("is-collapsed")) {
        c.classList.remove("is-collapsed");
        try { localStorage.setItem("mw_header_collapsed", "0"); } catch(e) {}
        setTimeout(function() {
            var tg = document.getElementById("trafficgraph");
            if (tg && window.echarts) {
                var inst = echarts.getInstanceByDom(tg);
                if (inst) inst.resize();
            }
        }, 150);
        setTimeout(function() {
            var tg = document.getElementById("trafficgraph");
            if (tg && window.echarts) {
                var inst = echarts.getInstanceByDom(tg);
                if (inst) inst.resize();
            }
        }, 400);
    } else {
        c.classList.add("is-collapsed");
        try { localStorage.setItem("mw_header_collapsed", "1"); } catch(e) {}
    }
}
(function() {
    try {
        if (localStorage.getItem("mw_header_collapsed") === "1") {
            var c = document.getElementById("mwHeaderContainer");
            if (c) c.classList.add("is-collapsed");
        }
    } catch(e) {}
})();
</script>' . "\n";
    echo '</td>' . "\n";
    echo '</tr>' . "\n";

    printNavBar();
    echo '
 <tr>
  <td colspan="' . ('A' === $_SESSION['user_type'] ? '5' : '4') . '" style="padding: 0;">';

    $currentPage = basename($_SERVER['PHP_SELF']);
    $isReportsPage = ($report || 'reports.php' === $currentPage || 0 === strpos($currentPage, 'rep_'));
    $hasActiveFilters = (
        isset($_SESSION['filter']) &&
        ($_SESSION['filter'] instanceof Filter) &&
        is_array($_SESSION['filter']->item) &&
        count($_SESSION['filter']->item) > 0
    );

    if ($isReportsPage || $hasActiveFilters) {
        if (!isset($_SESSION['filter']) || !($_SESSION['filter'] instanceof Filter)) {
            $_SESSION['filter'] = new Filter();
        }
        echo $_SESSION['filter']->GetCompactBarHtml();
    }

    if (class_exists('SystemNotifications')) {
        echo SystemNotifications::renderTopAnnouncementBanner($_SESSION['myusername'] ?? '', $_SESSION['user_type'] ?? 'U');
        echo SystemNotifications::renderNotificationModalHtml($_SESSION['myusername'] ?? '', $_SESSION['user_type'] ?? 'U', $_SESSION['token'] ?? '');
    }

    if ($isReportsPage) {
        if (!isset($_SESSION['filter']) || !($_SESSION['filter'] instanceof Filter)) {
            $_SESSION['filter'] = new Filter();
        }
        $_SESSION['filter']->ensureReportsPopulated($_SESSION['token'] ?? '');
        echo '<div class="reports-layout" id="reportsLayout">' . "\n";
        echo $_SESSION['filter']->DisplaySidebarHtml($_SESSION['token'] ?? '');
        echo '  <main class="reports-main-content" id="reportsMainContent">' . "\n";
    }

    if ($report) {
        $return_items = $filter;
    } else {
        $return_items = $refresh;
    }

    return $return_items;
}

function getColorCodesHtml()
{
    $html = '<div class="legend-inline-list">';
    $html .= '<span class="legend-item"><span class="legend-pill virus"></span> ' . __('virus03') . '</span>';
    $html .= '<span class="legend-item"><span class="legend-pill badcontent"></span> ' . __('badcontent03') . '</span>';
    $html .= '<span class="legend-item"><span class="legend-pill highspam"></span> ' . __('highspam03') . '</span>';
    $html .= '<span class="legend-item"><span class="legend-pill spam"></span> ' . __('spam103') . '</span>';
    if (get_conf_truefalse('mcpchecks')) {
        $html .= '<span class="legend-item"><span class="legend-pill mcp"></span> ' . __('mcp03') . '</span>';
        $html .= '<span class="legend-item"><span class="legend-pill highmcp"></span> ' . __('highmcp03') . '</span>';
    }
    $html .= '<span class="legend-item"><span class="legend-pill whitelisted"></span> ' . __('whitelisted03') . '</span>';
    $html .= '<span class="legend-item"><span class="legend-pill blacklisted"></span> ' . __('blacklisted03') . '</span>';
    $html .= '<span class="legend-item"><span class="legend-pill notscanned"></span> ' . __('notverified03') . '</span>';
    $html .= '<span class="legend-item"><span class="legend-pill clean"></span> ' . __('clean03') . '</span>';
    $html .= '</div>';

    return $html;
}

function printColorCodes()
{
    echo getColorCodesHtml();
}

function getServicesQuickStatus()
{
    $res = [
        'mailscanner' => false,
        'postfix' => false,
        'msmilter' => false,
    ];
    if (!DISTRIBUTED_SETUP) {
        $msOut = [];
        exec('ps ax | grep MailScanner | grep -v grep', $msOut);
        $res['mailscanner'] = count($msOut) > 0;

        $mta = get_conf_var('mta');
        if (('msmail' === $mta) || ('postfix' === $mta) || empty($mta)) {
            $pfOut = [];
            exec('ps ax | grep postfix.*master | grep -v grep', $pfOut);
            $res['postfix'] = count($pfOut) > 0;
        } else {
            $mtaOut = [];
            exec(sprintf('ps ax | grep %s | grep -v grep | grep -v php', $mta), $mtaOut);
            $res['postfix'] = count($mtaOut) > 0;
        }

        $milterOut = [];
        exec('ps ax | grep MSMilter | grep -v grep', $milterOut);
        $res['msmilter'] = count($milterOut) > 0;
    }
    return $res;
}

function printServiceStatus()
{
    // MailScanner running?
    if (!DISTRIBUTED_SETUP) {
        $no = '<span class="status-stopped">' . __('no03') . '</span>';
        $yes = '<span class="status-running">' . __('yes03') . '</span>';
        exec('ps ax | grep MailScanner | grep -v grep', $output);
        if (count($output) > 0) {
            $running = $yes;
            $procs = '<span class="badge-count">' . (count($output) - 1) . ' ' . __('children03') . '</span>';
        } else {
            $running = $no;
            $procs = '<span class="badge-count">' . count($output) . ' ' . __('procs03') . '</span>';
        }
        echo '     <tr><td>' . __('mailscanner03') . '</td><td align="center">' . $running . '</td><td align="right">' . $procs . '</td></tr>' . "\n";

        // is MTA running
        $mta = get_conf_var('mta');
        if (('msmail' === $mta) || ('postfix' === $mta)) {
            $masterproc = [];
            exec('ps ax | grep postfix.*master | grep -v grep', $masterproc);
            if (count($masterproc) > 0) {
                $running = $yes;
                $masterpid = explode(' ', trim($masterproc[0]));
                $childproc = [];
                exec(sprintf('ps ax -j | grep %s | grep -v grep', $masterpid[0]), $childproc);
                $procs = '<span class="badge-count">' . count($childproc) . ' ' . __('procs03') . '</span>';
            } else {
                $running = $no;
                $procs = '<span class="badge-count">0 ' . __('procs03') . '</span>';
            }
            echo '    <tr><td>' . ucwords('postfix') . __('colon99') . '</td>'
                . '<td align="center">' . $running . '</td><td align="right">' . $procs . '</td></tr>' . "\n";
        }
        if ('msmail' === $mta) {
            $output = [];
            exec('ps ax | grep MSMilter | grep -v grep', $output);
            if (count($output) > 0) {
                $running = $yes;
            } else {
                $running = $no;
            }
            $procs = '<span class="badge-count">' . count($output) . ' ' . __('procs03') . '</span>';
            echo '    <tr><td>MSMilter' . __('colon99') . '</td>'
                . '<td align="center">' . $running . '</td><td align="right">' . $procs . '</td></tr>' . "\n";
        }
        if (('msmail' !== $mta) && ('postfix' !== $mta)) {
            $output = [];
            exec(sprintf('ps ax | grep %s | grep -v grep | grep -v php', $mta), $output);
            if (count($output) > 0) {
                $running = $yes;
            } else {
                $running = $no;
            }
            $procs = '<span class="badge-count">' . count($output) . ' ' . __('procs03') . '</span>';
            echo '    <tr><td>' . ucwords($mta) . __('colon99') . '</td>'
                . '<td align="center">' . $running . '</td><td align="right">' . $procs . '</td></tr>' . "\n";
        }
    }
}

function printAverageLoad()
{
    // Load average
    if (!DISTRIBUTED_SETUP && file_exists('/proc/loadavg')) {
        $loadavg = file('/proc/loadavg');
        $loadavg = explode(' ', $loadavg[0]);
        $la_1m = $loadavg[0];
        $la_5m = $loadavg[1];
        $la_15m = $loadavg[2];
        echo '
        <tr>
            <td align="left" rowspan="3" style="color: #64748b; font-weight: 500;">' . __('loadaverage03') . '&nbsp;</td>
            <td align="right" style="color: #64748b;">' . __('1minute03') . '&nbsp;</td>
            <td align="right"><span class="badge-count">' . $la_1m . '</span></td>
        </tr>
        <tr>
            <td align="right" style="color: #64748b;">' . __('5minutes03') . '&nbsp;</td>
            <td align="right"><span class="badge-count">' . $la_5m . '</span></td>
        </tr>
        <tr>
            <td align="right" style="color: #64748b;">' . __('15minutes03') . '&nbsp;</td>
            <td align="right"><span class="badge-count">' . $la_15m . '</span></td>
        </tr>
        ' . "\n";
    } elseif (!DISTRIBUTED_SETUP && file_exists('/usr/bin/uptime')) {
        $loadavg = shell_exec('/usr/bin/uptime');
        $loadavg = explode(' ', $loadavg);
        $la_1m = rtrim($loadavg[count($loadavg) - 3], ',');
        $la_5m = rtrim($loadavg[count($loadavg) - 2], ',');
        $la_15m = rtrim($loadavg[count($loadavg) - 1]);
        echo '
        <tr>
            <td align="left" rowspan="3" style="color: #64748b; font-weight: 500;">' . __('loadaverage03') . '&nbsp;</td>
            <td align="right" style="color: #64748b;">' . __('1minute03') . '&nbsp;</td>
            <td align="right"><span class="badge-count">' . $la_1m . '</span></td>
        </tr>
        <tr>
            <td align="right" style="color: #64748b;">' . __('5minutes03') . '&nbsp;</td>
            <td align="right"><span class="badge-count">' . $la_5m . '</span></td>
        </tr>
        <tr>
            <td align="right" style="color: #64748b;">' . __('15minutes03') . '&nbsp;</td>
            <td align="right"><span class="badge-count">' . $la_15m . '</span></td>
        </tr>
        ' . "\n";
    }
}

/**
 * Parse /proc/meminfo to retrieve RAM and Swap statistics
 *
 * @return array
 */
function get_system_memory_info()
{
    static $mem = null;
    if (null !== $mem) {
        return $mem;
    }
    $mem = [
        'ram_total' => 0,
        'ram_available' => 0,
        'ram_free' => 0,
        'ram_used' => 0,
        'ram_pct_free' => 0,
        'ram_pct_used' => 0,
        'swap_total' => 0,
        'swap_free' => 0,
        'swap_used' => 0,
        'swap_pct_free' => 0,
        'swap_pct_used' => 0,
    ];

    if (!DISTRIBUTED_SETUP && is_readable('/proc/meminfo')) {
        $lines = file('/proc/meminfo');
        $raw = [];
        foreach ($lines as $line) {
            if (preg_match('/^([A-Za-z0-9_()]+):\s+(\d+)/', $line, $m)) {
                $raw[$m[1]] = (int)$m[2]; // in kB
            }
        }

        if (isset($raw['MemTotal']) && $raw['MemTotal'] > 0) {
            $mem['ram_total'] = $raw['MemTotal'] * 1024;
            $avail = isset($raw['MemAvailable'])
                ? $raw['MemAvailable']
                : ((isset($raw['MemFree']) ? $raw['MemFree'] : 0) + (isset($raw['Buffers']) ? $raw['Buffers'] : 0) + (isset($raw['Cached']) ? $raw['Cached'] : 0));
            $mem['ram_available'] = $avail * 1024;
            $mem['ram_free'] = (isset($raw['MemFree']) ? $raw['MemFree'] : 0) * 1024;
            $mem['ram_used'] = max(0, $mem['ram_total'] - $mem['ram_available']);
            $mem['ram_pct_free'] = round(($mem['ram_available'] / $mem['ram_total']) * 100, 1);
            $mem['ram_pct_used'] = round(100 - $mem['ram_pct_free'], 1);
        }

        if (isset($raw['SwapTotal']) && $raw['SwapTotal'] > 0) {
            $mem['swap_total'] = $raw['SwapTotal'] * 1024;
            $mem['swap_free'] = (isset($raw['SwapFree']) ? $raw['SwapFree'] : 0) * 1024;
            $mem['swap_used'] = max(0, $mem['swap_total'] - $mem['swap_free']);
            $mem['swap_pct_free'] = round(($mem['swap_free'] / $mem['swap_total']) * 100, 1);
            $mem['swap_pct_used'] = round(100 - $mem['swap_pct_free'], 1);
        }
    }

    return $mem;
}

function printRamStatus()
{
    if (!DISTRIBUTED_SETUP) {
        $mem = get_system_memory_info();
        if ($mem['ram_total'] > 0) {
            $percent = '<span class="badge-count">' . round($mem['ram_pct_free']) . '% free</span>';
            echo '    <tr title="Total: ' . formatSize($mem['ram_total']) . ', Used: ' . formatSize($mem['ram_used']) . ', Available: ' . formatSize($mem['ram_available']) . '"><td>RAM' . __('colon99') . '</td><td align="right" style="color: #64748b;">' . formatSize($mem['ram_available']) . '</td><td align="right">' . $percent . '</td></tr>' . "\n";
        }
    }
}

function printMTAQueue()
{
    // Display the MTA queue
    // Postfix if mta = postfix
    if ('postfix' === get_conf_var('MTA', true)) {
        // Mail Queues display
        $incomingdir = get_conf_var('incomingqueuedir', true);
        $outgoingdir = get_conf_var('outgoingqueuedir', true);
        $inq = null;
        $outq = null;
        if (is_readable($incomingdir) || is_readable($outgoingdir)) {
            $inq = postfixinq();
            $outq = postfixallq() - $inq;
        } elseif (!defined('RPC_REMOTE_SERVER')) {
            echo '    <tr><td colspan="3">' . __('verifyperm03') . ' ' . $incomingdir . ' ' . __('and03') . ' ' . $outgoingdir . '</td></tr>' . "\n";
        }

        if (defined('RPC_REMOTE_SERVER')) {
            $pqerror = '';
            $servers = explode(' ', RPC_REMOTE_SERVER);

            for ($i = 0, $count_servers = count($servers); $i < $count_servers; ++$i) {
                if ($servers[$i] !== gethostbyname(gethostname())) {
                    $msg = new xmlrpcmsg('postfix_queues', []);
                    $rsp = xmlrpc_wrapper($servers[$i], $msg);
                    if (0 === $rsp->faultCode()) {
                        $response = php_xmlrpc_decode($rsp->value());
                        $inq += $response['inq'];
                        $outq += $response['outq'];
                    } else {
                        $pqerror .= 'XML-RPC Error: ' . $rsp->faultString();
                    }
                }
                if ('' !== $pqerror) {
                    echo '    <tr><td colspan="3">' . __('errorWarning03') . ' ' . $pqerror . '</td></tr>' . "\n";
                }
            }
        }
        if (null !== $inq && null !== $outq) {
            echo '    <tr><td colspan="3" class="widget-subheader" align="center">📬 ' . __('mailqueue03') . '</td></tr>' . "\n";
            echo '    <tr><td colspan="2"><a href="postfixmailq.php">' . __('inbound03') . '</a></td><td align="right"><span class="badge-count">' . $inq . '</span></td></tr>' . "\n";
            echo '    <tr><td colspan="2"><a href="postfixmailq.php">' . __('outbound03') . '</a></td><td align="right"><span class="badge-count">' . $outq . '</span></td></tr>' . "\n";
        }
    } elseif ('msmail' === get_conf_var('MTA', true)) {
        $incomingdir = get_conf_var('incomingqueuedir', true);
        $outgoingdir = get_conf_var('outgoingqueuedir', true);
        $incomingdir2 = '/var/spool/postfix/incoming';
        $inq = null;
        $outq = null;
        $inq2 = null;
        $outq2 = null;
        if (is_readable($incomingdir) || is_readable($incomingdir2) || is_readable($outgoingdir)) {
            $inq = genericqueue($incomingdir);
            $outq = genericqueue($outgoingdir);
            $inq2 = genericqueue($incomingdir2);
            $outq2 = postfixallq() - $inq2;
        } elseif (!defined('RPC_REMOTE_SERVER')) {
            echo '    <tr><td colspan="3">' . __('verifyperm03') . ' ' . $incomingdir . ', ' . $incomingdir2 . ' ' . __('and03') . ' ' . $outgoingdir . '</td></tr>' . "\n";
        }

        if (defined('RPC_REMOTE_SERVER')) {
            $pqerror = '';
            $servers = explode(' ', RPC_REMOTE_SERVER);

            for ($i = 0, $count_servers = count($servers); $i < $count_servers; ++$i) {
                if ($servers[$i] !== gethostbyname(gethostname())) {
                    $msg = new xmlrpcmsg('postfix_queues', []);
                    $rsp = xmlrpc_wrapper($servers[$i], $msg);
                    if (0 === $rsp->faultCode()) {
                        $response = php_xmlrpc_decode($rsp->value());
                        $inq2 += $response['inq'];
                        $outq2 += $response['outq'];
                    } else {
                        $pqerror .= 'XML-RPC Error: ' . $rsp->faultString();
                    }
                }
                if ('' !== $pqerror) {
                    echo '    <tr><td colspan="3">' . __('errorWarning03') . ' ' . $pqerror . '</td></tr>' . "\n";
                }
            }
        }
        if (null !== $inq && null !== $outq && null !== $inq2 && null !== $outq2) {
            echo '    <tr><td colspan="3" class="widget-subheader" align="center">📬 ' . __('mailqueue03') . '</td></tr>' . "\n";
            echo '    <tr><td colspan="2"><a href="msmailq.php">Milter ' . __('inbound03') . '</a></td><td align="right"><span class="badge-count">' . $inq . '</span></td></tr>' . "\n";
            echo '    <tr><td colspan="2"><a href="msmailq.php">Milter ' . __('outbound03') . '</a></td><td align="right"><span class="badge-count">' . $outq . '</span></td></tr>' . "\n";
            echo '    <tr><td colspan="2"><a href="postfixmailq.php">Postfix ' . __('inbound03') . '</a></td><td align="right"><span class="badge-count">' . $inq2 . '</span></td></tr>' . "\n";
            echo '    <tr><td colspan="2"><a href="postfixmailq.php">Postfix ' . __('outbound03') . '</a></td><td align="right"><span class="badge-count">' . $outq2 . '</span></td></tr>' . "\n";
        }
        // Else use MAILQ from conf.php which is for Sendmail or Exim
    } elseif (defined('MAILQ') && MAILQ === true && !DISTRIBUTED_SETUP) {
        if ('exim' === get_conf_var('MTA')) {
            $inq = exec('sudo ' . EXIM_QUEUE_IN . ' 2>&1');
            $outq = exec('sudo ' . EXIM_QUEUE_OUT . ' 2>&1');
        } else {
            $cmd = exec('sudo ' . SENDMAIL_QUEUE_IN . ' 2>&1');
            preg_match('/(Total requests: )(.*)/', $cmd, $output_array);
            $inq = $output_array[2];
            $cmd = exec('sudo ' . SENDMAIL_QUEUE_OUT . ' 2>&1');
            preg_match('/(Total requests: )(.*)/', $cmd, $output_array);
            $outq = $output_array[2];
        }
        echo '    <tr><td colspan="3" class="widget-subheader" align="center">📬 ' . __('mailqueue03') . '</td></tr>' . "\n";
        echo '    <tr><td colspan="2"><a href="mailq.php?token=' . $_SESSION['token'] . '&amp;queue=inq">' . __('inbound03') . '</a></td><td align="right"><span class="badge-count">' . $inq . '</span></td></tr>' . "\n";
        echo '    <tr><td colspan="2"><a href="mailq.php?token=' . $_SESSION['token'] . '&amp;queue=outq">' . __('outbound03') . '</a></td><td align="right"><span class="badge-count">' . $outq . '</span></td></tr>' . "\n";
    }
}

function printFreeDiskSpace()
{
    if (!DISTRIBUTED_SETUP) {
        // Drive display
        echo '    <tr><td colspan="3" class="widget-subheader" align="center">💾 ' . __('freedspace03') . '</td></tr>' . "\n";
        foreach (get_disks() as $disk) {
            $free_space = disk_free_space($disk['mountpoint']);
            $total_space = disk_total_space($disk['mountpoint']);
            $pct = round($free_space / $total_space, 2) * 100;
            $percent = ' <span class="badge-count">' . $pct . '% free</span>';
            echo '    <tr><td>' . $disk['mountpoint'] . '</td><td colspan="2" align="right">' . formatSize($free_space) . $percent . '</td></tr>' . "\n";
        }

        // Swap display
        $mem = get_system_memory_info();
        if ($mem['swap_total'] > 0) {
            $swapPercent = ' <span class="badge-count">' . round($mem['swap_pct_free']) . '% free</span>';
            echo '    <tr title="Total: ' . formatSize($mem['swap_total']) . ', Used: ' . formatSize($mem['swap_used']) . ', Free: ' . formatSize($mem['swap_free']) . '"><td>Swap</td><td colspan="2" align="right">' . formatSize($mem['swap_free']) . $swapPercent . '</td></tr>' . "\n";
        }
    }
}

/**
 * Centralized MailWatch metrics and classification rules (MW-11)
 *
 * Provides canonical SQL definitions and pure PHP logic for:
 * 1. Boolean message counts (number of unique messages matching a condition, without double-counting)
 * 2. Mutually exclusive message classification for distributions (Donut, Pie, Today stats)
 *    Priority: Virus > Bad Content > High Spam > Normal Spam > Policy / MCP > Clean
 */
class MailWatchMetrics
{
    public static function sqlSpam(): string
    {
        return '(isspam > 0 OR ishighspam > 0)';
    }

    public static function sqlHighSpam(): string
    {
        return '(ishighspam > 0)';
    }

    public static function sqlLowSpam(): string
    {
        return '(isspam > 0 AND (ishighspam = 0 OR ishighspam IS NULL))';
    }

    public static function sqlVirus(): string
    {
        return '(virusinfected > 0)';
    }

    public static function sqlBadContent(bool $excludeVirus = false): string
    {
        if ($excludeVirus) {
            return '((nameinfected > 0 OR otherinfected > 0) AND (virusinfected = 0 OR virusinfected IS NULL))';
        }
        return '(nameinfected > 0 OR otherinfected > 0)';
    }

    public static function sqlMcp(): string
    {
        return '(ismcp > 0 OR ishighmcp > 0)';
    }

    public static function sqlSecurityThreats(): string
    {
        return '(virusinfected > 0 OR nameinfected > 0 OR otherinfected > 0 OR ismcp > 0 OR ishighmcp > 0)';
    }

    public static function sqlAnyThreat(): string
    {
        return '(isspam > 0 OR ishighspam > 0 OR virusinfected > 0 OR nameinfected > 0 OR otherinfected > 0 OR ismcp > 0 OR ishighmcp > 0)';
    }

    public static function sqlClean(): string
    {
        return '((virusinfected = 0 OR virusinfected IS NULL) AND '
             . '(nameinfected = 0 OR nameinfected IS NULL) AND '
             . '(otherinfected = 0 OR otherinfected IS NULL) AND '
             . '(isspam = 0 OR isspam IS NULL) AND '
             . '(ishighspam = 0 OR ishighspam IS NULL) AND '
             . '(ismcp = 0 OR ismcp IS NULL) AND '
             . '(ishighmcp = 0 OR ishighmcp IS NULL))';
    }

    public static function sqlClassificationCase(bool $detailed = false): string
    {
        if ($detailed) {
            return "CASE "
                . "WHEN virusinfected > 0 THEN 'virus' "
                . "WHEN nameinfected > 0 THEN 'blockedfiles' "
                . "WHEN otherinfected > 0 THEN 'otherinfected' "
                . "WHEN ishighspam > 0 THEN 'highspam' "
                . "WHEN isspam > 0 THEN 'spam' "
                . "WHEN ishighmcp > 0 THEN 'highmcp' "
                . "WHEN ismcp > 0 THEN 'mcp' "
                . "ELSE 'clean' END";
        }

        return "CASE "
            . "WHEN virusinfected > 0 THEN 'virus' "
            . "WHEN nameinfected > 0 OR otherinfected > 0 THEN 'badcontent' "
            . "WHEN ishighspam > 0 THEN 'highspam' "
            . "WHEN isspam > 0 THEN 'spam' "
            . "WHEN ismcp > 0 OR ishighmcp > 0 THEN 'mcp' "
            . "ELSE 'clean' END";
    }

    public static function sqlCountIf(string $condition): string
    {
        return "SUM(CASE WHEN $condition THEN 1 ELSE 0 END)";
    }

    public static function sqlCountClassification(string $category, bool $detailed = false): string
    {
        return "SUM(CASE WHEN " . self::sqlClassificationCase($detailed) . " = '$category' THEN 1 ELSE 0 END)";
    }

    public static function classifyMessage($row, bool $detailed = false): string
    {
        $r = (array)$row;
        $virus = (int)($r['virusinfected'] ?? 0);
        $name = (int)($r['nameinfected'] ?? 0);
        $other = (int)($r['otherinfected'] ?? 0);
        $highspam = (int)($r['ishighspam'] ?? 0);
        $spam = (int)($r['isspam'] ?? 0);
        $highmcp = (int)($r['ishighmcp'] ?? 0);
        $mcp = (int)($r['ismcp'] ?? 0);

        if ($virus > 0) {
            return 'virus';
        }
        if ($detailed) {
            if ($name > 0) {
                return 'blockedfiles';
            }
            if ($other > 0) {
                return 'otherinfected';
            }
        } else {
            if ($name > 0 || $other > 0) {
                return 'badcontent';
            }
        }
        if ($highspam > 0) {
            return 'highspam';
        }
        if ($spam > 0) {
            return 'spam';
        }
        if ($detailed) {
            if ($highmcp > 0) {
                return 'highmcp';
            }
            if ($mcp > 0) {
                return 'mcp';
            }
        } else {
            if ($mcp > 0 || $highmcp > 0) {
                return 'mcp';
            }
        }
        return 'clean';
    }
}

function printTodayStatistics()
{
    $globalFilter = !empty($_SESSION['global_filter']) ? $_SESSION['global_filter'] : '(1=1)';

    $virusesExpr = MailWatchMetrics::sqlCountClassification('virus', true);
    $blockedfilesExpr = MailWatchMetrics::sqlCountClassification('blockedfiles', true);
    $otherinfectedExpr = MailWatchMetrics::sqlCountClassification('otherinfected', true);
    $highspamExpr = MailWatchMetrics::sqlCountClassification('highspam', true);
    $spamExpr = MailWatchMetrics::sqlCountClassification('spam', true);
    $highmcpExpr = MailWatchMetrics::sqlCountClassification('highmcp', true);
    $mcpExpr = MailWatchMetrics::sqlCountClassification('mcp', true);
    $cleanExpr = MailWatchMetrics::sqlCountClassification('clean', true);

    $sql = "
 SELECT
  COUNT(*) AS processed,
  $cleanExpr AS clean,
  $virusesExpr AS viruses,
  $blockedfilesExpr AS blockedfiles,
  $otherinfectedExpr AS otherinfected,
  $highspamExpr AS highspam,
  $spamExpr AS spam,
  $highmcpExpr AS highmcp,
  $mcpExpr AS mcp,
  SUM(size) AS size
 FROM
  maillog
 WHERE
  date = CURRENT_DATE()
 AND
  $globalFilter
";

    $sth = dbquery($sql);
    while ($row = $sth->fetch_object()) {
        $processed = (int)$row->processed;
        $row->cleanpercent = $processed > 0 ? round(((int)$row->clean / $processed) * 100, 1) : 100.0;
        $row->viruspercent = $processed > 0 ? round(((int)$row->viruses / $processed) * 100, 1) : 0.0;
        $row->blockedfilespercent = $processed > 0 ? round(((int)$row->blockedfiles / $processed) * 100, 1) : 0.0;
        $row->otherinfectedpercent = $processed > 0 ? round(((int)$row->otherinfected / $processed) * 100, 1) : 0.0;
        $row->highspampercent = $processed > 0 ? round(((int)$row->highspam / $processed) * 100, 1) : 0.0;
        $row->spampercent = $processed > 0 ? round(((int)$row->spam / $processed) * 100, 1) : 0.0;
        $row->highmcppercent = $processed > 0 ? round(((int)$row->highmcp / $processed) * 100, 1) : 0.0;
        $row->mcppercent = $processed > 0 ? round(((int)$row->mcp / $processed) * 100, 1) : 0.0;
        echo '<div class="header-card">' . "\n";
        echo '  <div class="widget-header"><span class="widget-icon">📈</span> ' . __('todaystotals03') . '</div>' . "\n";
        echo '  <div class="card-content">' . "\n";
        echo '    <table class="card-table">' . "\n";
        echo '      <tr><td>' . __('processed03') . '</td><td align="right"><span class="badge-count">' . number_format(
            $row->processed
        ) . '</span></td><td align="right">' . formatSize(
            $row->size
        ) . '</td></tr>' . "\n";
        echo '      <tr><td>' . __('cleans03') . '</td><td align="right"><span class="badge-count">' . number_format(
            $row->clean
        ) . '</span></td><td align="right">' . $row->cleanpercent . '%</td></tr>' . "\n";
        echo '      <tr><td>' . __('viruses03') . '</td><td align="right"><span class="badge-count">' . number_format(
            $row->viruses
        ) . '</span></td><td align="right">' . $row->viruspercent . '%</td></tr>' . "\n";
        echo '      <tr><td>' . __('topvirus03') . '</td><td colspan="2" align="right">' . return_todays_top_virus() . '</td></tr>' . "\n";
        echo '      <tr><td>' . __('blockedfiles03') . '</td><td align="right"><span class="badge-count">' . number_format(
            $row->blockedfiles
        ) . '</span></td><td align="right">' . $row->blockedfilespercent . '%</td></tr>' . "\n";
        echo '      <tr><td>' . __('others03') . '</td><td align="right"><span class="badge-count">' . number_format(
            $row->otherinfected
        ) . '</span></td><td align="right">' . $row->otherinfectedpercent . '%</td></tr>' . "\n";
        echo '      <tr><td>' . __('spam03') . '</td><td align="right"><span class="badge-count">' . number_format(
            $row->spam
        ) . '</span></td><td align="right">' . $row->spampercent . '%</td></tr>' . "\n";
        echo '      <tr><td>' . __('hscospam03') . '</td><td align="right"><span class="badge-count">' . number_format(
            $row->highspam
        ) . '</span></td><td align="right">' . $row->highspampercent . '%</td></tr>' . "\n";
        if (get_conf_truefalse('mcpchecks')) {
            echo '      <tr><td>MCP:</td><td align="right"><span class="badge-count">' . number_format(
                $row->mcp
            ) . '</span></td><td align="right">' . $row->mcppercent . '%</td></tr>' . "\n";
            echo '      <tr><td>' . __('hscomcp03') . '</td><td align="right"><span class="badge-count">' . number_format(
                $row->highmcp
            ) . '</span></td><td align="right">' . $row->highmcppercent . '%</td></tr>' . "\n";
        }
        echo '    </table>' . "\n";
        echo '  </div>' . "\n";
        echo '</div>' . "\n";
    }
}

/**
 * Render a crisp, monochrome SVG icon with uniform dimensions (LibreNMS style)
 *
 * @param string $name Name of the icon
 * @param string $extraClass Additional CSS class names
 * @param int $size Width/height in pixels (default: 16)
 * @return string HTML SVG element
 */
function mw_icon($name, $extraClass = '', $size = 16)
{
    $size = (int)$size;
    $class = 'mw-svg-icon mw-svg-' . htmlspecialchars($name);
    if ($extraClass) {
        $class .= ' ' . htmlspecialchars($extraClass);
    }

    $svgOpen = '<svg class="' . $class . '" width="' . $size . '" height="' . $size . '" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">';
    $svgClose = '</svg>';

    switch ($name) {
        case 'dashboard':
            $body = '<path d="M3 13a9 9 0 1 0 18 0M12 17l4-5"/>';
            break;
        case 'messages':
        case 'mail':
            $body = '<rect x="2" y="4" width="20" height="16" rx="2"/><path d="m22 7-8.97 5.7a1.94 1.94 0 0 1-2.06 0L2 7"/>';
            break;
        case 'lists':
            $body = '<line x1="8" y1="6" x2="21" y2="6"/><line x1="8" y1="12" x2="21" y2="12"/><line x1="8" y1="18" x2="21" y2="18"/><line x1="3" y1="6" x2="3.01" y2="6"/><line x1="3" y1="12" x2="3.01" y2="12"/><line x1="3" y1="18" x2="3.01" y2="18"/>';
            break;
        case 'quarantine':
            $body = '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/>';
            break;
        case 'reports':
            $body = '<line x1="18" y1="20" x2="18" y2="10"/><line x1="12" y1="20" x2="12" y2="4"/><line x1="6" y1="20" x2="6" y2="14"/><line x1="2" y1="20" x2="22" y2="20"/>';
            break;
        case 'bell':
            return '<svg class="' . $class . ' mw-svg-solid" width="' . $size . '" height="' . $size . '" viewBox="0 0 448 512" style="fill: currentColor !important; stroke: none !important;"><path fill="currentColor" d="M224 512c35.32 0 63.97-28.65 63.97-64H160.03c0 35.35 28.65 64 63.97 64zm215.39-149.71c-19.32-20.76-55.47-51.99-55.47-154.29 0-77.7-54.48-139.9-127.94-155.16V32c0-17.67-14.32-32-31.98-32s-31.98 14.33-31.98 32v20.84C118.56 68.1 64.08 130.3 64.08 208c0 102.3-36.15 133.53-55.47 154.29-6 6.45-8.66 14.16-8.61 21.71.11 16.4 12.98 32 32.1 32h383.8c19.12 0 32-15.6 32.1-32 .05-7.55-2.61-15.27-8.61-21.71z"/></svg>';
        case 'user':
            $body = '<path d="M19 21v-2a4 4 0 0 0-4-4H9a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/>';
            break;
        case 'gear':
        case 'cog':
            return '<svg class="' . $class . ' mw-svg-solid" width="' . $size . '" height="' . $size . '" viewBox="0 0 512 512" style="fill: currentColor !important; stroke: none !important;"><path fill="currentColor" d="M487.4 315.7l-42.6-24.6c4.3-23.2 4.3-47 0-70.2l42.6-24.6c4.9-2.8 7.1-8.6 5.5-14-11.1-35.6-30-67.8-54.7-94.6-3.8-4.1-10-5.1-14.8-2.3L380.8 110c-17.9-15.4-38.5-27.3-60.8-35.1V25.8c0-5.6-3.9-10.5-9.4-11.7-36.7-8.2-74.9-8.2-111.6 0-5.5 1.2-9.4 6.1-9.4 11.7V75c-22.2 7.9-42.8 19.8-60.8 35.1L86.2 85.5c-4.9-2.8-11-1.9-14.8 2.3-24.7 26.7-43.6 58.9-54.7 94.6-1.7 5.4.6 11.2 5.5 14L64.7 221c-4.3 23.2-4.3 47 0 70.2l-42.6 24.6c-4.9 2.8-7.1 8.6-5.5 14 11.1 35.6 30 67.8 54.7 94.6 3.8 4.1 10 5.1 14.8 2.3l42.6-24.6c17.9 15.4 38.5 27.3 60.8 35.1v49.2c0 5.6 3.9 10.5 9.4 11.7 36.7 8.2 74.9 8.2 111.6 0 5.5-1.2 9.4-6.1 9.4-11.7v-49.2c22.2-7.9 42.8-19.8 60.8-35.1l42.6 24.6c4.9 2.8 11 1.9 14.8-2.3 24.7-26.7 43.6-58.9 54.7-94.6 1.5-5.5-.7-11.3-5.6-14.1zM256 336c-44.1 0-80-35.9-80-80s35.9-80 80-80 80 35.9 80 80-35.9 80-80 80z"/></svg>';
        case 'caret':
            return '<svg class="' . $class . '" width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><path d="m6 9 6 6 6-6"/></svg>';
        case 'sliders':
        case 'settings':
            $body = '<line x1="4" y1="21" x2="4" y2="14"/><line x1="4" y1="10" x2="4" y2="3"/><line x1="12" y1="21" x2="12" y2="12"/><line x1="12" y1="8" x2="12" y2="3"/><line x1="20" y1="21" x2="20" y2="16"/><line x1="20" y1="12" x2="20" y2="3"/><line x1="1" y1="14" x2="7" y2="14"/><line x1="9" y1="8" x2="15" y2="8"/><line x1="17" y1="16" x2="23" y2="16"/>';
            break;
        case 'logout':
            $body = '<path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><polyline points="16 17 21 12 16 7"/><line x1="21" y1="12" x2="9" y2="12"/>';
            break;
        case 'shield':
            $body = '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>';
            break;
        case 'lock':
            $body = '<rect x="3" y="11" width="18" height="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/>';
            break;
        case 'globe':
            $body = '<circle cx="12" cy="12" r="10"/><line x1="2" y1="12" x2="22" y2="12"/><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/>';
            break;
        case 'telegram':
        case 'paper-plane':
            $body = '<line x1="22" y1="2" x2="11" y2="13"/><polygon points="22 2 15 22 11 13 2 9 22 2"/>';
            break;
        case 'users':
            $body = '<path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M22 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/>';
            break;
        case 'broadcast':
        case 'bullhorn':
            $body = '<path d="m3 11 18-5v12L3 13v-2z"/><path d="M11.6 16.8a3 3 0 1 1-5.8-1.6"/>';
            break;
        case 'info':
            $body = '<circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/>';
            break;
        case 'database':
            $body = '<ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M21 12c0 1.66-4 3-9 3s-9-1.34-9-3"/><path d="M3 5v14c0 1.66 4 3 9 3s9-1.34 9-3V5"/>';
            break;
        case 'search':
            $body = '<circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/>';
            break;
        case 'edit':
            $body = '<path d="M11 4H4a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7"/><path d="M18.5 2.5a2.121 2.121 0 0 1 3 3L12 15l-4 1 1-4 9.5-9.5z"/>';
            break;
        case 'brain':
        case 'chip':
            $body = '<rect x="4" y="4" width="16" height="16" rx="2"/><rect x="9" y="9" width="6" height="6"/><line x1="9" y1="1" x2="9" y2="4"/><line x1="15" y1="1" x2="15" y2="4"/><line x1="9" y1="20" x2="9" y2="23"/><line x1="15" y1="20" x2="15" y2="23"/><line x1="20" y1="9" x2="23" y2="9"/><line x1="20" y1="14" x2="23" y2="14"/><line x1="1" y1="9" x2="4" y2="9"/><line x1="1" y1="14" x2="4" y2="14"/>';
            break;
        case 'clock':
            $body = '<circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/>';
            break;
        case 'book':
            $body = '<path d="M4 19.5A2.5 2.5 0 0 1 6.5 17H20"/><path d="M6.5 2H20v20H6.5A2.5 2.5 0 0 1 4 19.5v-15A2.5 2.5 0 0 1 6.5 2z"/>';
            break;
        case 'star':
            $body = '<polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2"/>';
            break;
        case 'palette':
            $body = '<circle cx="13.5" cy="6.5" r=".5" fill="currentColor"/><circle cx="17.5" cy="10.5" r=".5" fill="currentColor"/><circle cx="8.5" cy="7.5" r=".5" fill="currentColor"/><circle cx="6.5" cy="12.5" r=".5" fill="currentColor"/><path d="M12 2C6.5 2 2 6.5 2 12s4.5 10 10 10c.926 0 1.648-.746 1.648-1.688 0-.437-.18-.835-.437-1.125-.29-.289-.438-.652-.438-1.125a1.64 1.64 0 0 1 1.668-1.668h1.996c3.051 0 5.555-2.503 5.555-5.554C21.965 6.012 17.461 2 12 2z"/>';
            break;
        case 'tools':
        case 'wrench':
        default:
            $body = '<path d="M14.7 6.3a1 1 0 0 0 0 1.4l1.6 1.6a1 1 0 0 0 1.4 0l3.77-3.77a6 6 0 0 1-7.94 7.94l-6.91 6.91a2.12 2.12 0 0 1-3-3l6.91-6.91a6 6 0 0 1 7.94-7.94l-3.76 3.76z"/>';
            break;
    }

    return $svgOpen . $body . $svgClose;
}

function printUserCabinet()
{
    // Integrated into the main navigation bar (LibreNMS style).
    return;
}

function printNavBar()
{
    // Navigation links - primary application navigation
    $nav = [];
    $nav['dashboard.php'] = ['title' => 'Dashboard', 'icon' => mw_icon('dashboard', 'nav-icon', 15)];
    $nav['status.php'] = ['title' => __('recentmessages03'), 'icon' => mw_icon('messages', 'nav-icon', 15)];
    if (LISTS) {
        $nav['lists.php'] = [
            'title' => __('lists03'),
            'icon' => mw_icon('lists', 'nav-icon', 15),
            'badge' => mw_section_new_badge(['6.0.13']),
        ];
    }
    if (!DISTRIBUTED_SETUP) {
        $nav['quarantine.php'] = ['title' => __('quarantine03'), 'icon' => mw_icon('quarantine', 'nav-icon', 15)];
    }
    $reportsNewVersions = (true === get_conf_truefalse('UseSpamAssassin')) ? ['6.0.11', '6.0.12', '6.1.0'] : ['6.0.12'];
    $nav['reports.php'] = [
        'title' => __('reports03'),
        'icon' => mw_icon('reports', 'nav-icon', 15),
        'badge' => mw_section_new_badge($reportsNewVersions),
    ];

    // If non-admin user, provide docs and tools links in main row
    if ('A' !== ($_SESSION['user_type'] ?? '')) {
        if (SHOW_DOC === true) {
            $nav['docs.php'] = ['title' => __('documentation03'), 'icon' => mw_icon('book', 'nav-icon', 15)];
        }
        $nonAdminToolsNew = ('D' === ($_SESSION['user_type'] ?? '')) ? ['6.0.10', '6.3.0', '6.5.0', '6.6.0'] : ['6.3.0', '6.5.0', '6.6.0'];
        $nav['other.php'] = [
            'title' => __('toolslinks03'),
            'icon' => mw_icon('tools', 'nav-icon', 15),
            'badge' => mw_section_new_badge($nonAdminToolsNew),
        ];
    }

    $rawUsername = $_SESSION['myusername'] ?? 'User';
    $displayName = htmlspecialchars($_SESSION['fullname'] ?? $rawUsername);
    if ('A' === ($_SESSION['user_type'] ?? '')) {
        $userRole = __('admin12');
    } elseif ('D' === ($_SESSION['user_type'] ?? '')) {
        $userRole = __('domainadmin12');
    } else {
        $userRole = __('user12');
    }

    $avatarBadge = get_user_avatar_badge_html($rawUsername, 20);
    $avatarHeader = get_user_avatar_badge_html($rawUsername, 34);

    // Navigation table
    echo '<tr class="noprint">' . "\n";
    echo '<td colspan="' . ('A' === $_SESSION['user_type'] ? '5' : '4') . '">' . "\n";

    echo '<ul id="menu" class="modern-light-menu">' . "\n";

    // Display primary navigation items (Left side)
    foreach ($nav as $url => $item) {
        $desc = is_array($item) ? $item['title'] : $item;
        $icon = is_array($item) && isset($item['icon']) ? $item['icon'] . ' ' : '';
        $extraClass = is_array($item) && isset($item['class']) ? ' ' . $item['class'] : '';
        $navBadge = is_array($item) && !empty($item['badge']) ? $item['badge'] : '';

        $active_url = MAILWATCH_HOME . '/' . $url;
        $isActive = ($_SERVER['SCRIPT_FILENAME'] === $active_url);
        $liClass = ($isActive ? 'active' : '') . $extraClass;
        $liClassAttr = !empty(trim($liClass)) ? ' class="' . trim($liClass) . '"' : '';

        echo "<li{$liClassAttr}><a href=\"$url\">{$icon}<span class=\"nav-text\">$desc</span>{$navBadge}</a></li>\n";
    }

    // 0b. Personal "My Tools" Dropdown (Favorite Tools pinned from other.php -> Tools)
    $currScriptNav = basename($_SERVER['SCRIPT_FILENAME']);
    $myFavTools = !empty($rawUsername) ? mw_get_user_favorite_tools($rawUsername, $_SESSION['user_type'] ?? 'U') : [];
    $isMyToolsActive = false;
    foreach ($myFavTools as $ft) {
        if ($ft['url'] === $currScriptNav) {
            $isMyToolsActive = true;
            break;
        }
    }
    $myToolsNewBadge = mw_section_new_badge(['6.6.0'], 'mw-nav-badge-new');
    $favCount = count($myFavTools);
    echo '<li class="nav-item nav-mytools-dropdown' . ($isMyToolsActive ? ' active' : '') . '" id="navMyToolsDropdown">' . "\n";
    echo '  <button type="button" class="nav-mytools-toggle" onclick="toggleNavDropdown(\'navMyToolsMenu\')" title="My Favorite Tools">' . "\n";
    echo '    <span class="nav-mytools-star">' . mw_icon('star', 'nav-icon', 15) . '</span>' . "\n";
    echo '    <span class="nav-text">My Tools</span>' . "\n";
    echo '    <span class="nav-mytools-count" id="mwMyToolsCount"' . ($favCount > 0 ? '' : ' style="display:none;"') . '>' . $favCount . '</span>' . "\n";
    if ($myToolsNewBadge !== '') {
        echo '    ' . $myToolsNewBadge . "\n";
    }
    echo '    <span class="nav-caret">' . mw_icon('caret', '', 10) . '</span>' . "\n";
    echo '  </button>' . "\n";
    echo '  <div class="nav-dropdown-menu nav-dropdown-mytools" id="navMyToolsMenu">' . "\n";
    echo '    <div class="dropdown-category-title">★ My Favorite Tools' . mw_new_badge('6.6.0') . '</div>' . "\n";
    echo '    <div id="mwMyToolsList">' . "\n";
    if (empty($myFavTools)) {
        echo '      <div class="mytools-empty">No favorite tools pinned yet.<br>Click <strong>☆</strong> next to any tool in <em>Tools &amp; Links</em> to add it here.</div>' . "\n";
    } else {
        foreach ($myFavTools as $ft) {
            $ftAct = ($ft['url'] === $currScriptNav) ? ' active' : '';
            $ftIdEsc = htmlspecialchars($ft['id'], ENT_QUOTES, 'UTF-8');
            $ftUrlEsc = htmlspecialchars($ft['url'], ENT_QUOTES, 'UTF-8');
            echo '      <div class="mytools-item-row' . $ftAct . '" data-fav-tool="' . $ftIdEsc . '">' . "\n";
            echo '        <a href="' . $ftUrlEsc . '" class="mytools-item-link">' . "\n";
            echo '          <span class="dropdown-icon">' . mw_icon($ft['icon'], '', 15) . '</span>' . "\n";
            echo '          <span class="mytools-item-title">' . $ft['title'] . '</span>' . "\n";
            echo '        </a>' . "\n";
            echo '        <button type="button" class="mytools-unpin-btn" onclick="if(window.mwFavTools)window.mwFavTools.toggle(\'' . $ftIdEsc . '\', event)" title="Remove from My Tools">✕</button>' . "\n";
            echo '      </div>' . "\n";
        }
    }
    echo '    </div>' . "\n";
    echo '    <div class="dropdown-divider"></div>' . "\n";
    echo '    <a href="other.php" class="dropdown-item mytools-manage-link">' . "\n";
    echo '      <span class="dropdown-icon">' . mw_icon('tools', '', 15) . '</span>' . "\n";
    echo '      <div class="dropdown-item-text">' . "\n";
    echo '        <div class="dropdown-item-title">Manage in Tools &amp; Links</div>' . "\n";
    echo '        <div class="dropdown-item-sub">Pin or unpin your favorite tools</div>' . "\n";
    echo '      </div>' . "\n";
    echo '    </a>' . "\n";
    echo '  </div>' . "\n";
    echo '</li>' . "\n";

    // Flexible spacer to push User and Settings controls to the right (LibreNMS style)
    echo '<li class="nav-spacer" style="margin-left: auto;"></li>' . "\n";

    // 1. Notification Bell Icon
    if (class_exists('SystemNotifications')) {
        echo '<li class="nav-item nav-bell-item">' . "\n";
        echo SystemNotifications::renderBellButtonHtml($rawUsername, $_SESSION['user_type'] ?? 'U');
        echo '</li>' . "\n";
    }

    // 1b. Quick Theme Switcher (Auto / Light / Dark + Personal Custom Themes)
    $themeNavBadge = mw_section_new_badge(['6.4.0', '6.5.0'], 'mw-nav-badge-new');
    $userCustomThemes = !empty($rawUsername) ? mw_get_user_custom_themes($rawUsername) : [];
    echo '<li class="nav-item nav-theme-dropdown" id="navThemeDropdown">' . "\n";
    echo '  <button type="button" id="mwThemeToggleBtn" class="nav-theme-toggle" onclick="toggleNavDropdown(\'navThemeMenu\')" title="Theme: Auto (System)">' . "\n";
    echo '    <span class="mw-theme-btn-icon"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="3" width="20" height="14" rx="2" ry="2"/><line x1="8" y1="21" x2="16" y2="21"/><line x1="12" y1="17" x2="12" y2="21"/></svg></span>' . "\n";
    if ($themeNavBadge !== '') {
        echo '    ' . $themeNavBadge . "\n";
    }
    echo '    <span class="nav-caret">' . mw_icon('caret', '', 10) . '</span>' . "\n";
    echo '  </button>' . "\n";
    echo '  <div class="nav-dropdown-menu nav-dropdown-theme" id="navThemeMenu">' . "\n";
    echo '    <div class="dropdown-category-title">Appearance' . mw_new_badge('6.4.0') . '</div>' . "\n";
    echo '    <button type="button" class="mw-theme-opt-btn" data-mw-theme-opt="auto" onclick="if(window.mwTheme)window.mwTheme.set(\'auto\')">' . "\n";
    echo '      <span>🖥️</span><div><div>Auto (System)</div><div class="mw-theme-opt-sub" id="mwThemeSysState">Follows OS theme</div></div><span class="mw-theme-opt-check">✓</span>' . "\n";
    echo '    </button>' . "\n";
    echo '    <button type="button" class="mw-theme-opt-btn" data-mw-theme-opt="light" onclick="if(window.mwTheme)window.mwTheme.set(\'light\')">' . "\n";
    echo '      <span>☀️</span><div><div>Light</div><div class="mw-theme-opt-sub">Classic light UI</div></div><span class="mw-theme-opt-check">✓</span>' . "\n";
    echo '    </button>' . "\n";
    echo '    <button type="button" class="mw-theme-opt-btn" data-mw-theme-opt="dark" onclick="if(window.mwTheme)window.mwTheme.set(\'dark\')">' . "\n";
    echo '      <span>🌙</span><div><div>Dark</div><div class="mw-theme-opt-sub">High-contrast dark UI</div></div><span class="mw-theme-opt-check">✓</span>' . "\n";
    echo '    </button>' . "\n";
    if (!empty($userCustomThemes)) {
        echo '    <div class="dropdown-divider"></div>' . "\n";
        echo '    <div class="dropdown-category-title">My Custom Themes</div>' . "\n";
        foreach ($userCustomThemes as $ct) {
            $ctMode = 'custom:' . $ct['slug'];
            $ctAccent = htmlspecialchars($ct['colors']['accent'] ?? '#3b82f6', ENT_QUOTES, 'UTF-8');
            $ctBg = htmlspecialchars($ct['colors']['surface'] ?? '#111827', ENT_QUOTES, 'UTF-8');
            $ctName = htmlspecialchars($ct['name'], ENT_QUOTES, 'UTF-8');
            $ctBaseLbl = $ct['base'] === 'light' ? 'Light base' : 'Dark base';
            echo '    <button type="button" class="mw-theme-opt-btn" data-mw-theme-opt="' . htmlspecialchars($ctMode, ENT_QUOTES, 'UTF-8') . '" onclick="if(window.mwTheme)window.mwTheme.set(\'' . htmlspecialchars($ctMode, ENT_QUOTES, 'UTF-8') . '\')">' . "\n";
            echo '      <span style="display:inline-flex;width:16px;height:16px;border-radius:50%;background:linear-gradient(135deg,' . $ctBg . ' 50%,' . $ctAccent . ' 50%);border:1px solid rgba(148,163,184,0.6);flex-shrink:0;"></span>';
            echo '<div><div>' . $ctName . '</div><div class="mw-theme-opt-sub">' . $ctBaseLbl . '</div></div><span class="mw-theme-opt-check">✓</span>' . "\n";
            echo '    </button>' . "\n";
        }
    }
    echo '    <div class="dropdown-divider"></div>' . "\n";
    echo '    <a href="themes.php" class="mw-theme-opt-btn" style="text-decoration:none;display:flex;align-items:center;gap:10px;">' . "\n";
    echo '      <span>🎨</span><div><div>Themes &amp; Gallery' . mw_new_badge('6.5.0') . '</div><div class="mw-theme-opt-sub">Install or import custom themes</div></div>' . "\n";
    echo '    </a>' . "\n";
    echo '  </div>' . "\n";
    echo '</li>' . "\n";

    // 2. User Menu Dropdown (LibreNMS style)
    $isUserActive = ('user_settings.php' === basename($_SERVER['SCRIPT_FILENAME']) || 'themes.php' === basename($_SERVER['SCRIPT_FILENAME']));
    $userMenuNewBadge = mw_section_new_badge(['6.3.0', '6.4.0', '6.5.0'], 'mw-nav-badge-new');
    echo '<li class="nav-item nav-user-dropdown' . ($isUserActive ? ' active' : '') . '" id="navUserDropdown">' . "\n";
    echo '  <button type="button" class="nav-user-toggle" onclick="toggleNavDropdown(\'navUserMenu\')" title="' . $displayName . '">' . "\n";
    echo '    <span class="user-avatar-slot">' . $avatarBadge . '</span>' . "\n";
    echo '    <span class="nav-user-name">' . $displayName . '</span>' . "\n";
    if ($userMenuNewBadge !== '') {
        echo '    ' . $userMenuNewBadge . "\n";
    }
    echo '    <span class="nav-caret">' . mw_icon('caret', '', 10) . '</span>' . "\n";
    echo '  </button>' . "\n";
    echo '  <div class="nav-dropdown-menu nav-dropdown-user" id="navUserMenu">' . "\n";
    echo '    <div class="dropdown-user-header">' . "\n";
    echo '      <div class="dropdown-avatar">' . $avatarHeader . '</div>' . "\n";
    echo '      <div class="dropdown-user-details">' . "\n";
    echo '        <div class="dropdown-fullname">' . $displayName . '</div>' . "\n";
    echo '        <div class="dropdown-username">@' . htmlspecialchars($rawUsername) . '</div>' . "\n";
    echo '        <span class="dropdown-role-badge role-' . strtolower($_SESSION['user_type'] ?? 'u') . '">' . $userRole . '</span>' . "\n";
    echo '      </div>' . "\n";
    echo '    </div>' . "\n";
    echo '    <div class="dropdown-divider"></div>' . "\n";
    echo '    <a href="mobile.php" class="dropdown-item">' . "\n";
    echo '      <span class="dropdown-icon">' . mw_icon('globe', '', 16) . '</span>' . "\n";
    echo '      <div class="dropdown-item-text">' . "\n";
    echo '        <div class="dropdown-item-title">Mobile View (PWA)' . mw_new_badge('6.3.0') . '</div>' . "\n";
    echo '        <div class="dropdown-item-sub">Fast phone UI &amp; 1-tap release</div>' . "\n";
    echo '      </div>' . "\n";
    echo '    </a>' . "\n";
    echo '    <a href="themes.php" class="dropdown-item' . ('themes.php' === basename($_SERVER['SCRIPT_FILENAME']) ? ' active' : '') . '">' . "\n";
    echo '      <span class="dropdown-icon">🎨</span>' . "\n";
    echo '      <div class="dropdown-item-text">' . "\n";
    echo '        <div class="dropdown-item-title">Themes &amp; Gallery' . mw_new_badge('6.5.0') . '</div>' . "\n";
    echo '        <div class="dropdown-item-sub">Install or import personal themes</div>' . "\n";
    echo '      </div>' . "\n";
    echo '    </a>' . "\n";
    echo '    <a href="user_settings.php" class="dropdown-item' . ($isUserActive ? ' active' : '') . '">' . "\n";
    echo '      <span class="dropdown-icon">' . mw_icon('sliders', '', 16) . '</span>' . "\n";
    echo '      <div class="dropdown-item-text">' . "\n";
    echo '        <div class="dropdown-item-title">My Settings' . mw_new_badge('6.4.0') . '</div>' . "\n";
    echo '        <div class="dropdown-item-sub">Language, avatar, password, dark/auto theme</div>' . "\n";
    echo '      </div>' . "\n";
    echo '    </a>' . "\n";
    echo '    <div class="dropdown-divider"></div>' . "\n";
    echo '    <a href="logout.php" class="dropdown-item dropdown-item-danger">' . "\n";
    echo '      <span class="dropdown-icon">' . mw_icon('logout', '', 16) . '</span>' . "\n";
    echo '      <div class="dropdown-item-text">' . "\n";
    echo '        <div class="dropdown-item-title">' . __('logout03') . '</div>' . "\n";
    echo '      </div>' . "\n";
    echo '    </a>' . "\n";
    echo '  </div>' . "\n";
    echo '</li>' . "\n";

    // 3. Global Settings Gear Dropdown (LibreNMS style for Admins)
    if ('A' === ($_SESSION['user_type'] ?? '')) {
        $adminPages = ['settings.php', 'user_manager.php', 'system_notifications.php', 'alerts.php', 'sf_version.php', 'mysql_status.php', 'msconfig.php', 'msre_index.php', 'msre_edit.php', 'bayes_info.php', 'grey.php', 'other.php', 'dnsbl.php', 'dcc.php', 'dmarc_analyzer.php', 'sasl.php', 'threat_intel.php'];
        $currScript = basename($_SERVER['SCRIPT_FILENAME']);
        $isGearActive = in_array($currScript, $adminPages, true);
        $adminToolsNewVersions = ['6.0.9', '6.0.10', '6.0.11', '6.0.12', '6.0.13', '6.1.0', '6.2.0', '6.3.0', '6.5.0', '6.6.0'];
        $gearNewBadge = mw_section_new_badge($adminToolsNewVersions, 'mw-nav-badge-new');
        $toolsDropdownNewBadge = mw_section_new_badge($adminToolsNewVersions, '');

        echo '<li class="nav-item nav-gear-dropdown' . ($isGearActive ? ' active' : '') . '" id="navGearDropdown">' . "\n";
        echo '  <button type="button" class="nav-gear-toggle" onclick="toggleNavDropdown(\'navGearMenu\')" title="Global Administration">' . "\n";
        echo '    <span class="nav-gear-icon">' . mw_icon('gear', '', 17) . '</span>' . "\n";
        if ($gearNewBadge !== '') {
            echo '    ' . $gearNewBadge . "\n";
        }
        echo '    <span class="nav-caret">' . mw_icon('caret', '', 10) . '</span>' . "\n";
        echo '  </button>' . "\n";
        echo '  <div class="nav-dropdown-menu dropdown-menu-wide" id="navGearMenu">' . "\n";
        echo '    <div class="dropdown-category-title">Global Configuration</div>' . "\n";
        echo '    <a href="settings.php" class="dropdown-item' . ('settings.php' === $currScript ? ' active' : '') . '">' . "\n";
        echo '      <span class="dropdown-icon">' . mw_icon('shield', '', 16) . '</span>' . "\n";
        echo '      <div class="dropdown-item-text">' . "\n";
        echo '        <div class="dropdown-item-title">' . __('systemsettings10') . '</div>' . "\n";
        echo '        <div class="dropdown-item-sub">Brute force, IP whitelist, ban limits</div>' . "\n";
        echo '      </div>' . "\n";
        echo '    </a>' . "\n";
        echo '    <a href="user_manager.php" class="dropdown-item' . ('user_manager.php' === $currScript ? ' active' : '') . '">' . "\n";
        echo '      <span class="dropdown-icon">' . mw_icon('users', '', 16) . '</span>' . "\n";
        echo '      <div class="dropdown-item-text">' . "\n";
        echo '        <div class="dropdown-item-title">' . __('usermgnt10') . '</div>' . "\n";
        echo '        <div class="dropdown-item-sub">Manage accounts, roles, spam limits</div>' . "\n";
        echo '      </div>' . "\n";
        echo '    </a>' . "\n";
        echo '    <a href="system_notifications.php" class="dropdown-item' . ('system_notifications.php' === $currScript ? ' active' : '') . '">' . "\n";
        echo '      <span class="dropdown-icon">' . mw_icon('broadcast', '', 16) . '</span>' . "\n";
        echo '      <div class="dropdown-item-text">' . "\n";
        echo '        <div class="dropdown-item-title">' . __('notifications10') . '</div>' . "\n";
        echo '        <div class="dropdown-item-sub">Broadcast announcements &amp; alerts</div>' . "\n";
        echo '      </div>' . "\n";
        echo '    </a>' . "\n";
        echo '    <a href="alerts.php" class="dropdown-item' . ('alerts.php' === $currScript ? ' active' : '') . '">' . "\n";
        echo '      <span class="dropdown-icon">' . mw_icon('shield', '', 16) . '</span>' . "\n";
        echo '      <div class="dropdown-item-text">' . "\n";
        echo '        <div class="dropdown-item-title">' . (__('adminalerts10', false) ?: 'Admin Alerts &amp; Monitor') . mw_new_badge('6.2.0') . '</div>' . "\n";
        echo '        <div class="dropdown-item-sub">Telegram, Webhook &amp; Email health alerts</div>' . "\n";
        echo '      </div>' . "\n";
        echo '    </a>' . "\n";
        echo '    <div class="dropdown-divider"></div>' . "\n";
        echo '    <div class="dropdown-category-title">System &amp; Diagnostics</div>' . "\n";
        echo '    <a href="sf_version.php" class="dropdown-item' . ('sf_version.php' === $currScript ? ' active' : '') . '">' . "\n";
        echo '      <span class="dropdown-icon">' . mw_icon('info', '', 16) . '</span>' . "\n";
        echo '      <div class="dropdown-item-text">' . "\n";
        echo '        <div class="dropdown-item-title">' . __('softver11') . '</div>' . "\n";
        echo '        <div class="dropdown-item-sub">MailWatch, MailScanner, OS info</div>' . "\n";
        echo '      </div>' . "\n";
        echo '    </a>' . "\n";
        echo '    <a href="mysql_status.php" class="dropdown-item' . ('mysql_status.php' === $currScript ? ' active' : '') . '">' . "\n";
        echo '      <span class="dropdown-icon">' . mw_icon('database', '', 16) . '</span>' . "\n";
        echo '      <div class="dropdown-item-text">' . "\n";
        echo '        <div class="dropdown-item-title">' . __('mysqldatabasestatus10') . mw_new_badge('6.0.13') . '</div>' . "\n";
        echo '        <div class="dropdown-item-sub">Database health, tuning advisor &amp; statistics</div>' . "\n";
        echo '      </div>' . "\n";
        echo '    </a>' . "\n";
        echo '    <a href="msconfig.php" class="dropdown-item' . ('msconfig.php' === $currScript ? ' active' : '') . '">' . "\n";
        echo '      <span class="dropdown-icon">' . mw_icon('search', '', 16) . '</span>' . "\n";
        echo '      <div class="dropdown-item-text">' . "\n";
        echo '        <div class="dropdown-item-title">' . __('viewconfms10') . '</div>' . "\n";
        echo '        <div class="dropdown-item-sub">Active MailScanner configuration</div>' . "\n";
        echo '      </div>' . "\n";
        echo '    </a>' . "\n";
        if (defined('MSRE') && MSRE === true) {
            echo '    <a href="msre_index.php" class="dropdown-item' . ('msre_index.php' === $currScript || 'msre_edit.php' === $currScript ? ' active' : '') . '">' . "\n";
            echo '      <span class="dropdown-icon">' . mw_icon('edit', '', 16) . '</span>' . "\n";
            echo '      <div class="dropdown-item-text">' . "\n";
            echo '        <div class="dropdown-item-title">' . __('editmsrules10') . '</div>' . "\n";
            echo '        <div class="dropdown-item-sub">MailScanner ruleset editor</div>' . "\n";
            echo '      </div>' . "\n";
            echo '    </a>' . "\n";
        }
        echo '    <a href="bayes_info.php" class="dropdown-item' . ('bayes_info.php' === $currScript ? ' active' : '') . '">' . "\n";
        echo '      <span class="dropdown-icon">' . mw_icon('brain', '', 16) . '</span>' . "\n";
        echo '      <div class="dropdown-item-text">' . "\n";
        echo '        <div class="dropdown-item-title">' . __('spamassassinbayesdatabaseinfo10') . '</div>' . "\n";
        echo '      </div>' . "\n";
        echo '    </a>' . "\n";
        if (defined('SHOW_GREYLIST') && true === SHOW_GREYLIST) {
            echo '    <a href="grey.php" class="dropdown-item' . ('grey.php' === $currScript ? ' active' : '') . '">' . "\n";
            echo '      <span class="dropdown-icon">' . mw_icon('clock', '', 16) . '</span>' . "\n";
            echo '      <div class="dropdown-item-text">' . "\n";
            echo '        <div class="dropdown-item-title">Greylist</div>' . "\n";
            echo '      </div>' . "\n";
            echo '    </a>' . "\n";
        }
        if (SHOW_DOC === true) {
            echo '    <a href="docs.php" class="dropdown-item' . ('docs.php' === $currScript ? ' active' : '') . '">' . "\n";
            echo '      <span class="dropdown-icon">' . mw_icon('book', '', 16) . '</span>' . "\n";
            echo '      <div class="dropdown-item-text">' . "\n";
            echo '        <div class="dropdown-item-title">' . __('documentation03') . '</div>' . "\n";
            echo '      </div>' . "\n";
            echo '    </a>' . "\n";
        }
        echo '    <div class="dropdown-divider"></div>' . "\n";
        echo '    <a href="other.php" class="dropdown-item dropdown-item-link' . ('other.php' === $currScript ? ' active' : '') . '">' . "\n";
        echo '      <span class="dropdown-icon">' . mw_icon('tools', '', 16) . '</span>' . "\n";
        echo '      <div class="dropdown-item-text">' . "\n";
        echo '        <div class="dropdown-item-title" style="display:flex; align-items:center; gap:6px;"><span>' . __('toolslinks10') . '</span>' . $toolsDropdownNewBadge . '</div>' . "\n";
        echo '        <div class="dropdown-item-sub">All administrative tools and links</div>' . "\n";
        echo '      </div>' . "\n";
        echo '    </a>' . "\n";
        echo '  </div>' . "\n";
        echo '</li>' . "\n";
    }

    echo '
 </ul>
 <style>
 .mw-mob-prompt-backdrop {
   display:none; position:fixed; inset:0; z-index:99999;
   background:rgba(15,23,42,0.58); backdrop-filter:blur(2px);
   align-items:center; justify-content:center; padding:16px;
 }
 .mw-mob-prompt-backdrop.mw-mp-show { display:flex; }
 .mw-mob-prompt-card {
   background:#ffffff; color:#0f172a; border-radius:16px; width:100%; max-width:420px;
   padding:22px 20px 18px; box-shadow:0 20px 50px rgba(15,23,42,0.35);
   font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;
   text-align:center; border:1px solid #e2e8f0;
 }
 .mw-mob-prompt-icon { font-size:36px; line-height:1; margin-bottom:10px; }
 .mw-mob-prompt-title { font-size:18px; font-weight:800; margin:0 0 8px 0; color:#0f172a; }
 .mw-mob-prompt-desc { font-size:13.5px; line-height:1.45; color:#475569; margin:0 0 16px 0; }
 .mw-mob-prompt-actions { display:flex; gap:10px; flex-wrap:wrap; }
 .mw-mob-prompt-btn {
   flex:1 1 140px; padding:12px 14px; border-radius:10px; font-size:14px; font-weight:700;
   cursor:pointer; border:none; text-decoration:none; display:inline-flex;
   align-items:center; justify-content:center; gap:6px;
 }
 .mw-mob-prompt-btn-primary { background:#2563eb; color:#ffffff; }
 .mw-mob-prompt-btn-primary:hover { background:#1d4ed8; }
 .mw-mob-prompt-btn-secondary { background:#f1f5f9; color:#334155; border:1px solid #cbd5e1; }
 .mw-mob-prompt-btn-secondary:hover { background:#e2e8f0; }
 .mw-mob-prompt-remember {
   display:inline-flex; align-items:center; gap:7px; margin-top:14px;
   font-size:12.5px; color:#64748b; cursor:pointer; user-select:none;
 }
 .mw-mob-prompt-remember input { width:16px; height:16px; accent-color:#2563eb; cursor:pointer; }
 </style>
 <div id="mwMobilePrompt" class="mw-mob-prompt-backdrop" role="dialog" aria-modal="true" aria-labelledby="mwMobPromptTitle">
   <div class="mw-mob-prompt-card">
     <div class="mw-mob-prompt-icon">📱</div>
     <h3 id="mwMobPromptTitle" class="mw-mob-prompt-title">Mobile Version Available</h3>
     <p class="mw-mob-prompt-desc">Mobile device detected. Switch to the simplified <strong>Mobile View</strong> for blocked messages &amp; 1-tap release, or stay on the full Desktop interface?</p>
     <div class="mw-mob-prompt-actions">
       <button type="button" class="mw-mob-prompt-btn mw-mob-prompt-btn-primary" onclick="mwMobileChoice(\'mobile\')">📱 Switch to Mobile</button>
       <button type="button" class="mw-mob-prompt-btn mw-mob-prompt-btn-secondary" onclick="mwMobileChoice(\'desktop\')">🖥 Stay on Desktop</button>
     </div>
     <label class="mw-mob-prompt-remember">
       <input type="checkbox" id="mwMobPromptRemember" checked>
       <span>Remember my choice on this device</span>
     </label>
   </div>
 </div>
 <script>
 function mwGetCookie(name) {
   var m = document.cookie.match(new RegExp("(?:^|; )" + name.replace(/([.$?*|{}()\\[\\]\\\\\\/+^])/g, "\\\\$1") + "=([^;]*)"));
   return m ? decodeURIComponent(m[1]) : "";
 }
 function mwMobileChoice(choice) {
   var rem = document.getElementById("mwMobPromptRemember");
   var persist = !rem || rem.checked;
   try {
     if (persist) {
       document.cookie = "mw_view_pref=" + choice + "; path=/; max-age=" + (86400 * 30) + "; SameSite=Lax";
       document.cookie = "mw_prefer_mobile=" + (choice === "mobile" ? "1" : "0") + "; path=/; max-age=" + (86400 * 365) + "; SameSite=Lax";
     } else {
       sessionStorage.setItem("mw_view_pref_session", choice);
     }
   } catch(e) {}
   var el = document.getElementById("mwMobilePrompt");
   if (el) el.classList.remove("mw-mp-show");
   if (choice === "mobile") {
     window.location.href = "mobile.php";
   }
 }
 (function(){
   try {
     var saved = mwGetCookie("mw_view_pref") || sessionStorage.getItem("mw_view_pref_session") || "";
     if (saved === "desktop" || saved === "mobile") return;
     var ua = navigator.userAgent || "";
     var isMobileUA = /Android|webOS|iPhone|iPad|iPod|BlackBerry|IEMobile|Opera Mini|Mobile/i.test(ua);
     var isSmallViewport = !!(window.matchMedia && window.matchMedia("(max-width: 768px)").matches);
     var isCoarseSmall = !!(window.matchMedia && window.matchMedia("(pointer: coarse)").matches && window.screen && Math.min(window.screen.width, window.screen.height) <= 900);
     if (isMobileUA || isSmallViewport || isCoarseSmall) {
       var el = document.getElementById("mwMobilePrompt");
       if (el) el.classList.add("mw-mp-show");
     }
   } catch(e) {}
 })();
 function toggleNavDropdown(id) {
     var target = document.getElementById(id);
     if (!target) return;
     var wasOpen = target.classList.contains("is-open");
     document.querySelectorAll(".nav-dropdown-menu").forEach(function(m) {
         m.classList.remove("is-open");
     });
     if (!wasOpen) {
         target.classList.add("is-open");
     }
 }
 document.addEventListener("click", function(e) {
     if (!e.target.closest(".nav-user-dropdown, .nav-gear-dropdown, .nav-theme-dropdown, .nav-mytools-dropdown")) {
         document.querySelectorAll(".nav-dropdown-menu").forEach(function(m) {
             m.classList.remove("is-open");
         });
     }
 });
 window.mwFavTools = (function() {
     var currPage = ' . json_encode(basename($_SERVER['SCRIPT_FILENAME'])) . ';
     function renderMenu(items) {
         var listEl = document.getElementById("mwMyToolsList");
         var cntEl = document.getElementById("mwMyToolsCount");
         if (cntEl) {
             cntEl.textContent = String(items.length);
             cntEl.style.display = items.length > 0 ? "" : "none";
         }
         if (!listEl) return;
         if (!items.length) {
             listEl.innerHTML = "<div class=\"mytools-empty\">No favorite tools pinned yet.<br>Click <strong>☆</strong> next to any tool in <em>Tools &amp; Links</em> to add it here.</div>";
             return;
         }
         var html = "";
         for (var i = 0; i < items.length; i++) {
             var it = items[i];
             var act = (it.url === currPage) ? " active" : "";
             var idEsc = String(it.id || "").replace(/["\'<>]/g, "");
             var urlEsc = String(it.url || "").replace(/["\'<>]/g, "");
             html += "<div class=\"mytools-item-row" + act + "\" data-fav-tool=\"" + idEsc + "\">"
                  + "<a href=\"" + urlEsc + "\" class=\"mytools-item-link\">"
                  + "<span class=\"dropdown-icon\">" + (it.icon_html || "") + "</span>"
                  + "<span class=\"mytools-item-title\">" + (it.title || "") + "</span>"
                  + "</a>"
                  + "<button type=\"button\" class=\"mytools-unpin-btn\" onclick=\"if(window.mwFavTools)window.mwFavTools.toggle(\x27" + idEsc + "\x27, event)\" title=\"Remove from My Tools\">✕</button>"
                  + "</div>";
         }
         listEl.innerHTML = html;
     }
     function syncOtherPage(ids) {
         var set = {};
         for (var i = 0; i < ids.length; i++) set[ids[i]] = true;
         var btns = document.querySelectorAll(".tool-fav-btn[data-tool-id]");
         for (var j = 0; j < btns.length; j++) {
             var tid = btns[j].getAttribute("data-tool-id");
             var on = !!set[tid];
             btns[j].classList.toggle("is-fav", on);
             btns[j].setAttribute("aria-pressed", on ? "true" : "false");
             btns[j].setAttribute("title", on ? "Remove from My Tools" : "Add to My Tools (Favorites)");
             btns[j].textContent = on ? "★" : "☆";
         }
         var pill = document.getElementById("otherFavCountPill");
         if (pill) {
             pill.textContent = ids.length > 0 ? ("★ " + ids.length + " in My Tools") : "☆ Click star to pin to My Tools";
         }
     }
     return {
         toggle: function(toolId, ev) {
             if (ev) { ev.preventDefault(); ev.stopPropagation(); }
             var token = window.MW_THEME_TOKEN || "";
             fetch("favorite_tools.php", {
                 method: "POST",
                 credentials: "same-origin",
                 headers: { "Content-Type": "application/json" },
                 body: JSON.stringify({ action: "toggle", tool_id: toolId, token: token })
             }).then(function(r) { return r.json(); }).then(function(res) {
                 if (res && res.ok) {
                     renderMenu(res.items || []);
                     syncOtherPage(res.ids || []);
                 }
             }).catch(function() {});
         }
     };
 })();
 </script>
 </td>
 </tr>';
}

function java_time()
{
    echo '
function updateClock() {
  var currentTime = new Date();

  var currentHours = currentTime.getHours();
  var currentMinutes = currentTime.getMinutes();
  var currentSeconds = currentTime.getSeconds();
  var timeOfDay = "";

  // Pad the minutes and seconds with leading zeros, if required
  currentMinutes = ( currentMinutes < 10 ? "0" : "" ) + currentMinutes;
  currentSeconds = ( currentSeconds < 10 ? "0" : "" ) + currentSeconds;
';
    if (TIME_FORMAT === '%h:%i:%s') {
        echo '
  // Choose either "AM" or "PM" as appropriate
  timeOfDay = ( currentHours < 12 ) ? "AM" : "PM";

  // Convert the hours component to 12-hour format if needed
  currentHours = ( currentHours > 12 ) ? currentHours - 12 : currentHours;

  // Convert an hours component of "0" to "12"
  currentHours = ( currentHours === 0 ) ? 12 : currentHours;
';
    }
    else {
        echo '
  // also pad the hours with leading zeros, if required (24h time format)
  currentHours = ( currentHours < 10 ? "0" : "" ) + currentHours;
';
    }
    echo '
  // Compose the string for display
  var currentTimeString = currentHours + ":" + currentMinutes + ":" + currentSeconds + " " + timeOfDay;

  // Update the time display
  document.getElementById("clock").firstChild.nodeValue = currentTimeString;
}

// -->
';
}

/**
 * @param string $footer
 */
function html_end($footer = '')
{
    $currentPage = basename($_SERVER['PHP_SELF']);
    $isReportsPage = ('reports.php' === $currentPage || 0 === strpos($currentPage, 'rep_'));
    if ($isReportsPage) {
        echo '  </main>' . "\n";
        echo '</div>' . "\n";
        echo '<script type="text/javascript">
function toggleReportsSidebar() {
    var l = document.getElementById("reportsLayout");
    if (!l) return;
    l.classList.toggle("sidebar-minimized");
    var isMin = l.classList.contains("sidebar-minimized");
    try {
        localStorage.setItem("mw_reports_sidebar_minimized", isMin ? "1" : "0");
    } catch(e) {}
    setTimeout(function() {
        if (window.echarts) {
            document.querySelectorAll(".chart-echarts, #trafficgraph, .reportGraph, .lineGraph").forEach(function(el) {
                var inst = echarts.getInstanceByDom(el);
                if (inst) inst.resize();
            });
        }
        window.dispatchEvent(new Event("resize"));
    }, 150);
    setTimeout(function() {
        window.dispatchEvent(new Event("resize"));
    }, 350);
}
function promptSaveHistory(idx, defaultName) {
    var cleanName = defaultName.replace(/[\"\\\']/g, "").substring(0, 25);
    var name = prompt("Enter a preset name to save this filter:", cleanName);
    if (name && name.trim() !== "") {
        var form = document.createElement("form");
        form.method = "POST";
        form.action = "reports.php";

        var fToken = document.createElement("input");
        fToken.type = "hidden";
        fToken.name = "formtoken";
        fToken.value = "' . generateFormToken('/filter.inc.php form token') . '";
        form.appendChild(fToken);

        var token = document.createElement("input");
        token.type = "hidden";
        token.name = "token";
        token.value = "' . ($_SESSION['token'] ?? '') . '";
        form.appendChild(token);

        var act = document.createElement("input");
        act.type = "hidden";
        act.name = "action";
        act.value = "save_history";
        form.appendChild(act);

        var hIdx = document.createElement("input");
        hIdx.type = "hidden";
        hIdx.name = "history_index";
        hIdx.value = idx;
        form.appendChild(hIdx);

        var sName = document.createElement("input");
        sName.type = "hidden";
        sName.name = "save_as";
        sName.value = name.trim();
        form.appendChild(sName);

        document.body.appendChild(form);
        form.submit();
    }
}
(function() {
    try {
        if (localStorage.getItem("mw_reports_sidebar_minimized") === "1") {
            var l = document.getElementById("reportsLayout");
            if (l) l.classList.add("sidebar-minimized");
        }
    } catch(e) {}
})();

// Modern Accordion & Dropdown Controller matching kit4mail
document.addEventListener("DOMContentLoaded", function() {
    var dropdownToggles = document.querySelectorAll(".sidebar-dropdown-toggle");
    dropdownToggles.forEach(function(btn) {
        btn.addEventListener("click", function(e) {
            e.preventDefault();
            e.stopPropagation();
            var parent = this.closest(".sidebar-dropdown");
            if (!parent) return;
            var submenu = parent.querySelector(".sidebar-submenu");
            var isActive = parent.classList.contains("active");

            if (isActive) {
                parent.classList.remove("active");
                if (submenu) submenu.style.display = "none";
            } else {
                // Accordion behavior: close other open dropdowns
                document.querySelectorAll(".sidebar-dropdown.active").forEach(function(item) {
                    if (item !== parent) {
                        item.classList.remove("active");
                        var sub = item.querySelector(".sidebar-submenu");
                        if (sub) sub.style.display = "none";
                    }
                });
                parent.classList.add("active");
                if (submenu) submenu.style.display = "block";
            }
        });
    });
});
</script>' . "\n";
    }

    echo '</td>' . "\n";
    echo '</tr>' . "\n";
    echo '</table>' . "\n";
    echo $footer;
    if (DEBUG) {
        echo '<p class="center footer"><i>' . "\n";
        echo page_creation_timer();
        echo '</i></p>' . "\n";
    }
    echo '<p class="center footer noprint">' . "\n";
    echo '<a href="' . mailwatch_project_url() . '" target="_blank" rel="noopener noreferrer">' . htmlspecialchars(mailwatch_full_version()) . '</a>';
    $efa_ver = efa_full_version();
    if (!empty($efa_ver)) {
        echo ' running on <a href="' . efa_project_url() . '" target="_blank" rel="noopener noreferrer">' . htmlspecialchars($efa_ver) . '</a>';
    }
    echo ' | <a href="' . efa_support_url() . '" target="_blank" rel="noopener noreferrer" style="color: #24A1DE; text-decoration: none;"><i class="fa fa-paper-plane" aria-hidden="true"></i> Telegram Support</a>';
    echo ' - &copy; 2006-' . date('Y');
    echo '</p>' . "\n";
    echo '</body>' . "\n";
    echo '</html>' . "\n";
}

/**
 * @return mysqli
 */
function dbconn()
{
    // $link = mysql_connect(DB_HOST, DB_USER, DB_PASS, DB_NAME, false, 128);
    if (!defined('DB_PORT')) {
        define('DB_PORT', 3306);
    }

    return database::connect(DB_HOST, DB_USER, DB_PASS, DB_NAME, DB_PORT);
}

/**
 * @return bool
 */
function dbclose()
{
    return database::close();
}

/**
 * Execute a query for reading data (SELECT, SHOW, DESCRIBE, EXPLAIN)
 * and return the result set.
 *
 * @param string $sql
 * @param bool   $printError
 *
 * @return mysqli_result|bool
 */
function dbquery($sql, $printError = true)
{
    $link = dbconn();
    if (DEBUG && headers_sent() && preg_match('/\bselect\b/i', $sql)) {
        dbquerydebug($link, $sql);
    }
    if ($link instanceof mysqli && function_exists('mysqli_report')) {
        mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);
    }
    try {
        $result = $link->query($sql);
    } catch (\Throwable $e) {
        if (true === $printError) {
            if (PHP_SAPI !== 'cli') {
                $message = '<strong>Invalid query</strong>: ' . $e->getCode() . ': ' . $e->getMessage() . "<br>\n";
                $message .= '<strong>Whole query</strong>: <pre>' . htmlspecialchars($sql) . '</pre>';
                exit($message);
            } else {
                error_log('Database query error [' . $e->getCode() . ']: ' . $e->getMessage() . ' in query: ' . $sql);
                throw $e;
            }
        }
        return false;
    }

    if (true === $printError && false === $result) {
        $errno = isset($link->errno) ? $link->errno : (isset(database::$link->errno) ? database::$link->errno : 0);
        $error = isset($link->error) ? $link->error : (isset(database::$link->error) ? database::$link->error : 'Unknown error');
        if (PHP_SAPI !== 'cli') {
            $message = '<strong>Invalid query</strong>: ' . $errno . ': ' . $error . "<br>\n";
            $message .= '<strong>Whole query</strong>: <pre>' . htmlspecialchars($sql) . '</pre>';
            exit($message);
        } else {
            error_log('Database query error [' . $errno . ']: ' . $error . ' in query: ' . $sql);
            exit(1);
        }
    }

    return $result;
}

/**
 * Execute a modifying SQL statement (INSERT, UPDATE, DELETE, etc.)
 * and return the number of affected rows.
 *
 * @param string $sql
 * @param bool   $printError
 *
 * @return int Number of affected rows, or -1 on error
 */
function dbexecute($sql, $printError = true)
{
    $link = dbconn();
    if (DEBUG && headers_sent() && preg_match('/\bselect\b/i', $sql)) {
        dbquerydebug($link, $sql);
    }
    if ($link instanceof mysqli) {
        mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT);
    }

    try {
        $result = $link->query($sql);
    } catch (\Throwable $e) {
        if (true === $printError) {
            if (PHP_SAPI !== 'cli') {
                $message = '<strong>Invalid execute statement</strong>: ' . $e->getCode() . ': ' . $e->getMessage() . "<br>\n";
                $message .= '<strong>Whole query</strong>: <pre>' . htmlspecialchars($sql) . '</pre>';
                exit($message);
            } else {
                error_log('Database execute error [' . $e->getCode() . ']: ' . $e->getMessage() . ' in query: ' . $sql);
                throw $e;
            }
        }
        return -1;
    }

    if (false === $result) {
        if (true === $printError) {
            $errno = isset($link->errno) ? $link->errno : (isset(database::$link->errno) ? database::$link->errno : 0);
            $error = isset($link->error) ? $link->error : (isset(database::$link->error) ? database::$link->error : 'Unknown error');
            if (PHP_SAPI !== 'cli') {
                $message = '<strong>Invalid execute statement</strong>: ' . $errno . ': ' . $error . "<br>\n";
                $message .= '<strong>Whole query</strong>: <pre>' . htmlspecialchars($sql) . '</pre>';
                exit($message);
            } else {
                error_log('Database execute error [' . $errno . ']: ' . $error . ' in query: ' . $sql);
                exit(1);
            }
        }
        return -1;
    }

    return isset($link->affected_rows) ? (int) $link->affected_rows : 0;
}

/**
 * @param mysqli $link
 * @param string $sql
 */
function dbquerydebug($link, $sql)
{
    echo "<!--\n\n";
    $dbg_sql = 'EXPLAIN ' . $sql;
    echo "SQL:\n\n$sql\n\n";
    /** @var mysqli_result $result */
    $result = $link->query($dbg_sql);
    if ($result) {
        while ($row = $result->fetch_row()) {
            for ($f = 0; $f < $link->field_count; ++$f) {
                echo $result->fetch_field_direct($f)->name . ': ' . $row[$f] . "\n";
            }
        }

        echo "\n-->\n\n";
        $result->free_result();
    } else {
        exit(__('diedbquery03') . '(' . $link->connect_errno . ' ' . $link->connect_error . ')');
    }
}

/**
 * @return string
 */
function sanitizeInput($string)
{
    if ($string === '' || $string === null) {
        return '';
    }

    $config = HTMLPurifier_Config::createDefault();
    $cachePath = rtrim(sys_get_temp_dir(), '/') . '/MailWatch_HTMLPurifier';
    if (is_dir($cachePath) || @mkdir($cachePath, 0770, true)) {
        $config->set('Cache.SerializerPath', $cachePath);
    } else {
        $config->set('Cache.DefinitionImpl', null);
    }
    $purifier = new HTMLPurifier($config);

    return $purifier->purify($string);
}

if (!class_exists('HTMLPurifier_URIScheme_cid', false)) {
    class HTMLPurifier_URIScheme_cid extends HTMLPurifier_URIScheme
    {
        public $browsable = true;
        public $may_omit_host = true;

        public function doValidate(&$uri, $config, $context)
        {
            $uri->userinfo = null;
            $uri->host = null;
            $uri->port = null;
            return true;
        }
    }
}

/**
 * Sanitize email HTML content using HTMLPurifier allowlist.
 * Removes all scripts, event handlers, javascript: URIs, active SVG, and other XSS vectors
 * while preserving safe formatting and layout.
 *
 * @param string $html Raw HTML content from email body
 * @param bool $stripHtml When true, restricts elements to $allowedTags allowlist; when false, permits standard safe HTML
 * @param string|null $allowedTags Tag string (e.g. <a><b><div>...) or null to use ALLOWED_TAGS constant
 * @return string Sanitized HTML
 */
function sanitizeEmailHtml($html, $stripHtml = true, $allowedTags = null)
{
    if ($html === '' || $html === null) {
        return '';
    }

    if ($allowedTags === null) {
        $allowedTags = defined('ALLOWED_TAGS') ? ALLOWED_TAGS : '';
    }

    // If STRIP_HTML is enabled and ALLOWED_TAGS is completely empty, strip all HTML tags to plain text
    if ($stripHtml && trim($allowedTags) === '') {
        return nl2br(htmlspecialchars(strip_tags($html), ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8'));
    }

    $config = HTMLPurifier_Config::createDefault();
    $cachePath = rtrim(sys_get_temp_dir(), '/') . '/MailWatch_HTMLPurifier';
    if (is_dir($cachePath) || @mkdir($cachePath, 0770, true)) {
        $config->set('Cache.SerializerPath', $cachePath);
    } else {
        $config->set('Cache.DefinitionImpl', null);
    }

    $config->set('Core.Encoding', 'UTF-8');
    $config->set('HTML.Doctype', 'XHTML 1.0 Transitional');
    $config->set('HTML.TargetBlank', true);
    $config->set('HTML.Nofollow', true);
    $config->set('Attr.AllowedFrameTargets', ['_blank']);
    $config->set('HTML.Trusted', false);

    // Block external resources if configured
    if (defined('BLOCK_EXTERNAL_RESOURCES') && BLOCK_EXTERNAL_RESOURCES === true) {
        $config->set('URI.DisableExternalResources', true);
    }

    $allowedSchemes = ['http' => true, 'https' => true, 'mailto' => true, 'ftp' => true, 'data' => true];
    if (class_exists('HTMLPurifier_URISchemeRegistry')) {
        HTMLPurifier_URISchemeRegistry::instance()->register('cid', new HTMLPurifier_URIScheme_cid());
        $allowedSchemes['cid'] = true;
    }
    $config->set('URI.AllowedSchemes', $allowedSchemes);

    // Dangerous tags that must never be permitted regardless of custom allowlist
    $dangerousTags = [
        'script', 'iframe', 'frame', 'frameset', 'object', 'embed', 'applet',
        'form', 'input', 'button', 'select', 'textarea', 'svg', 'meta', 'link',
        'base', 'canvas', 'math', 'style'
    ];

    if ($stripHtml) {
        preg_match_all('/<([a-z0-9]+)[\s>]/i', $allowedTags, $matches);
        $userTags = array_unique(array_map('strtolower', $matches[1] ?? []));
        $safeTags = array_values(array_diff($userTags, array_merge(['html', 'head', 'body', 'title'], $dangerousTags)));

        if (empty($safeTags)) {
            return nl2br(htmlspecialchars(strip_tags($html), ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8'));
        }

        $config->set('HTML.AllowedElements', $safeTags);
    }

    $purifier = new HTMLPurifier($config);
    return $purifier->purify($html);
}

/**
 * Sanitize attachment filename for Content-Disposition header.
 * Strips path traversal, CRLF, control characters, quotes, and dangerous characters.
 *
 * @param string $filename
 * @return string Safe filename
 */
function sanitizeAttachmentFilename($filename)
{
    // Remove CRLF and null bytes to prevent HTTP response splitting
    $filename = str_replace(["\0", "\r", "\n"], '', (string) $filename);
    // Normalize slashes and get basename to prevent path traversal
    $filename = basename(str_replace('\\', '/', $filename));
    // Replace characters that could break HTTP header parsing (control chars, quotes, semicolons, backslashes)
    $filename = preg_replace('/[\x00-\x1F\x7F";\\\\]/', '_', $filename);
    $filename = trim($filename, " .");
    if ($filename === '') {
        $filename = 'attachment.bin';
    }
    return $filename;
}

/**
 * @return string
 */
function quote_smart($value)
{
    return "'" . safe_value($value) . "'";
}

/**
 * @param mixed $value
 * @return string
 */
function safe_value($value)
{
    if (!is_string($value)) {
        $value = (string)$value;
    }
    if (PHP_VERSION_ID < 70400 && function_exists('get_magic_quotes_gpc') && get_magic_quotes_gpc()) {
        $value = stripslashes($value);
    }

    if (class_exists('database', false) && database::$link instanceof mysqli) {
        return database::$link->real_escape_string($value);
    }

    if (PHP_SAPI !== 'cli') {
        try {
            $link = dbconn();
            if ($link instanceof mysqli) {
                return $link->real_escape_string($value);
            }
        } catch (\Throwable $e) {
            // Fallback
        }
    }

    return addslashes($value);
}

/**
 * Escapes characters with special meaning in a SQL LIKE pattern (% and _)
 * using a designated escape character (default '=').
 * The escape character itself is doubled so it is treated literally.
 *
 * @param string $value The string to escape
 * @param string $escapeChar The escape character (default '=')
 * @return string The LIKE-escaped string
 */
function escape_like_pattern($value, $escapeChar = '=')
{
    if (!is_string($value) || $value === '') {
        return (string)$value;
    }

    return str_replace(
        [$escapeChar, '%', '_'],
        [$escapeChar . $escapeChar, $escapeChar . '%', $escapeChar . '_'],
        $value
    );
}

/**
 * Escapes a value for use in a SQL LIKE pattern string literal with an ESCAPE clause.
 * Applies LIKE pattern escaping first, then database string literal escaping (safe_value).
 *
 * @param string $value
 * @param string $escapeChar
 * @return string
 */
function safe_like_value($value, $escapeChar = '=')
{
    return safe_value(escape_like_pattern($value, $escapeChar));
}

/**
 * @param string $string
 * @param bool   $useSystemLang
 *
 * @return string
 */
function __($string, $useSystemLang = false)
{
    if ($useSystemLang) {
        global $systemLang;
        $language = $systemLang;
    } else {
        global $lang;
        $language = $lang;
    }

    $debug_message = '';
    $pre_string = '';
    $post_string = '';
    if (defined('DEBUG') && DEBUG === true) {
        $debug_message = ' (' . $string . ')';
        $pre_string = '<span class="error">';
        $post_string = '</span>';
    }

    if (isset($language[$string])) {
        return $language[$string] . $debug_message;
    }

    $en_lang = require __DIR__ . DIRECTORY_SEPARATOR . 'languages' . DIRECTORY_SEPARATOR . 'en.php';
    if (isset($en_lang[$string])) {
        return $pre_string . $en_lang[$string] . $debug_message . $post_string;
    }

    if (defined('DEBUG') && DEBUG === true) {
        return $pre_string . ($language['i18_missing'] ?? 'No translation in English') . $debug_message . $post_string;
    }

    return '';
}

/**
 * Returns true if $string is valid UTF-8 and false otherwise.
 *
 * @param string $string
 *
 * @return int
 */
function is_utf8($string)
{
    // From https://www.w3.org/International/questions/qa-forms-utf-8.en.html
    return preg_match('%^(?:
          [\x09\x0A\x0D\x20-\x7E]            # ASCII
        | [\xC2-\xDF][\x80-\xBF]             # non-overlong 2-byte
        |  \xE0[\xA0-\xBF][\x80-\xBF]        # excluding overlongs
        | [\xE1-\xEC\xEE\xEF][\x80-\xBF]{2}  # straight 3-byte
        |  \xED[\x80-\x9F][\x80-\xBF]        # excluding surrogates
        |  \xF0[\x90-\xBF][\x80-\xBF]{2}     # planes 1-3
        | [\xF1-\xF3][\x80-\xBF]{3}          # planes 4-15
        |  \xF4[\x80-\x8F][\x80-\xBF]{2}     # plane 16
    )*$%xs', $string);
}

/**
 * @param string $string
 *
 * @return string
 */
function getUTF8String($string)
{
    if (function_exists('mb_check_encoding')) {
        if (!mb_check_encoding($string, 'UTF-8')) {
            $string = mb_convert_encoding($string, 'UTF-8');
        }
    } else {
        if (!is_utf8($string)) {
            $string = utf8_encode($string);
        }
    }

    return $string;
}

/**
 * @param string $header
 *
 * @return string
 */
function getFROMheader($header)
{
    $sender = '';
    if (1 === preg_match('/From:([ ]|\n)(.*(?=((\d{3}[A-Z]?[ ]+(\w|[-])+:.*)|(\s*\z))))/sUi', $header, $match)) {
        if (isset($match[2])) {
            $sender = $match[2];
        }
        if (1 === preg_match('/\S+@\S+/', $sender, $match_email) && isset($match_email[0])) {
            $sender = str_replace(['<', '>', '"'], '', $match_email[0]);
        }
    }

    return $sender;
}

/**
 * @param string $header
 *
 * @return string
 */
function getSUBJECTheader($header)
{
    $subject = '';
    if (1 === preg_match('/^\d{3}  Subject:([ ]|\n)(.*(?=((\d{3}[A-Z]?[ ]+(\w|[-])+:.*)|(\s*\z))))/iUsm', $header, $match)) {
        $subLines = preg_split('/[\r\n]+/', $match[2]);
        for ($i = 0, $countSubLines = count($subLines); $i < $countSubLines; ++$i) {
            $convLine = '';
            if (function_exists('imap_mime_header_decode')) {
                $linePartArr = imap_mime_header_decode($subLines[$i]);
                for ($j = 0, $countLinePartArr = count($linePartArr); $j < $countLinePartArr; ++$j) {
                    if ('default' === strtolower($linePartArr[$j]->charset)) {
                        if (' ' !== $linePartArr[$j]->text) {
                            $convLine .= $linePartArr[$j]->text;
                        }
                    } else {
                        $textdecoded = @iconv(
                            strtoupper($linePartArr[$j]->charset),
                            'UTF-8//TRANSLIT//IGNORE',
                            $linePartArr[$j]->text
                        );
                        if (!$textdecoded) {
                            $convLine .= $linePartArr[$j]->text;
                        } else {
                            $convLine .= $textdecoded;
                        }
                    }
                }
            } else {
                $convLine .= str_replace('_', ' ', mb_decode_mimeheader($subLines[$i]));
            }
            $subject .= $convLine;
        }
    }

    return $subject;
}

/**
 * @param string $spamreport
 *
 * @return string|false
 */
function sa_autolearn($spamreport)
{
    if (1 === preg_match('/autolearn=spam/', $spamreport)) {
        return __('saspam03');
    }

    if (1 === preg_match('/autolearn=not spam/', $spamreport)) {
        return __('sanotspam03');
    }

    return false;
}

/**
 * @return string
 */
function format_spam_report($spamreport)
{
    // Run regex against the MailScanner spamreport picking out the (score=xx, required x, RULES...)
    if (preg_match('/\s\((.+?)\)/i', $spamreport, $sa_rules)) {
        // Get rid of the first match from the array
        array_shift($sa_rules);
        // Split the array
        $sa_rules = explode(', ', $sa_rules[0]);
        // Check to make sure a check was actually run
        if ('Message larger than max testing size' === $sa_rules[0] || 'timed out' === $sa_rules[0]) {
            return $sa_rules[0];
        }

        // Get rid of the 'score=', 'required' and 'autolearn=' lines
        $notRulesLines = [
            // english
            'cached',
            'score=',
            'required',
            'autolearn=',
            // italian
            'punteggio=',
            'necessario',
            // german
            'benoetigt',
            'Wertung=',
            'gecached',
            // french
            'requis',
        ];
        array_walk($notRulesLines, function ($value) {
            return preg_quote($value, '/');
        });
        $notRulesLinesRegex = '(' . implode('|', $notRulesLines) . ')';

        $sa_rules = array_filter($sa_rules, function ($val) use ($notRulesLinesRegex) {
            return 0 === preg_match("/$notRulesLinesRegex/i", $val);
        });

        $output_array = [];
        foreach ($sa_rules as $sa_rule) {
            $output_array[] = get_sa_rule_desc($sa_rule);
        }

        // Return the result as an html formatted string
        if (count($output_array) > 0) {
            return '<table class="sa_rules_report" cellspacing="2" width="100%"><tr><th>' . __('score03') . '</th><th>' . __('matrule03') . '</th><th>' . __('description03') . '</th></tr>' . implode(
                "\n",
                $output_array
            ) . '</table>' . "\n";
        }

        return $spamreport;
    }

    // Regular expression did not match, return unmodified report instead
    return $spamreport;
}

/**
 * @param string $rule
 *
 * @return string
 */
function get_sa_rule_desc($rule)
{
    // Check if SA scoring is enabled
    $rule_score = '';
    if (preg_match('/^(.+) (.+)$/', $rule, $regs)) {
        $rule = $regs[1];
        $rule_score = $regs[2];
    }
    $result = dbquery("SELECT rule, rule_desc FROM sa_rules WHERE rule='$rule'");
    $row = $result->fetch_object();
    if ($row && $row->rule && $row->rule_desc) {
        return '<tr><td>' . $rule_score . '</td><td>' . $row->rule . '</td><td>' . $row->rule_desc . '</td></tr>' . "\n";
    }

    return "<tr><td>$rule_score</td><td>$rule</td><td>&nbsp;</td></tr>";
}

/**
 * @param string $rule
 *
 * @return string|false
 */
function return_sa_rule_desc($rule)
{
    $result = dbquery("SELECT rule, rule_desc FROM sa_rules WHERE rule='$rule'");
    $row = $result->fetch_object();
    if ($row) {
        return htmlentities($row->rule_desc);
    }

    return false;
}

/**
 * @param string $mcpreport
 *
 * @return mixed|string
 */
function format_mcp_report($mcpreport)
{
    // Clean-up input
    $mcpreport = preg_replace('/\n/', '', $mcpreport);
    $mcpreport = preg_replace('/\t/', ' ', $mcpreport);
    // Run regex against the MailScanner mcpreport picking out the (score=xx, required x, RULES...)
    if (preg_match('/ \((.+?)\)/i', $mcpreport, $sa_rules)) {
        // Get rid of the first match from the array
        array_shift($sa_rules);
        // Split the array
        $sa_rules = explode(', ', $sa_rules[0]);
        // Check to make sure a check was actually run
        if ('Message larger than max testing size' === $sa_rules[0] || 'timed out' === $sa_rules[0]) {
            return $sa_rules[0];
        }
        // Get rid of the 'score=', 'required' and 'autolearn=' lines
        foreach (['score=', 'required', 'autolearn='] as $val) {
            if (preg_match("/$val/", $sa_rules[0])) {
                array_shift($sa_rules);
            }
        }
        $output_array = [];
        foreach ($sa_rules as $val) {
            $output_array[] = get_mcp_rule_desc($val);
        }
        // Return the result as an html formatted string
        if (count($output_array) > 0) {
            return '<table class="sa_rules_report" cellspacing="2" width="100%">"."<tr><th>' . __('score03') . '</th><th>' . __('matrule03') . '</th><th>' . __('description03') . '</th></tr>' . implode(
                "\n",
                $output_array
            ) . '</table>' . "\n";
        }

        return $mcpreport;
    }

    // Regular expression did not match, return unmodified report instead
    return $mcpreport;
}

/**
 * @return string
 */
function get_mcp_rule_desc($rule)
{
    // Check if SA scoring is enabled
    $rule_score = '';
    if (preg_match('/^(.+) (.+)$/', $rule, $regs)) {
        list($rule, $rule_score) = $regs;
    }
    $result = dbquery("SELECT rule, rule_desc FROM mcp_rules WHERE rule='$rule'");
    $row = $result->fetch_object();
    if ($row && $row->rule && $row->rule_desc) {
        return '<tr><td>' . $rule_score . '</td><td>' . $row->rule . '</td><td>' . $row->rule_desc . '</td></tr>' . "\n";
    }

    return '<tr><td>' . $rule_score . '<td>' . $rule . '</td><td>&nbsp;</td></tr>' . "\n";
}

/**
 * @return bool
 */
function return_mcp_rule_desc($rule)
{
    $result = dbquery("SELECT rule, rule_desc FROM mcp_rules WHERE rule='$rule'");
    $row = $result->fetch_object();
    if ($row) {
        return $row->rule_desc;
    }

    return false;
}

/**
 * @return string
 */
function return_todays_top_virus()
{
    if (null === getVirusRegex()) {
        return __('unknownvirusscanner03');
    }
    $sql = '
SELECT
 report
FROM
 maillog
WHERE
 virusinfected>0
AND
 date = CURRENT_DATE()
';
    $result = dbquery($sql);
    $virus_array = [];
    while ($row = $result->fetch_object()) {
        $virus = getVirus($row->report);
        if (null !== $virus) {
            $virus = return_virus_link($virus, true);
            if (!isset($virus_array[$virus])) {
                $virus_array[$virus] = 1;
            } else {
                ++$virus_array[$virus];
            }
        }
    }
    if (0 === count($virus_array)) {
        return __('none03');
    }
    arsort($virus_array);
    reset($virus_array);

    // Get the topmost entry from the array
    $top = null;
    $count = 0;
    foreach ($virus_array as $key => $val) {
        if (null === $top) {
            $top = $val;
        } elseif ($val !== $top) {
            break;
        }
        ++$count;
    }
    $topvirus_arraykeys = array_keys($virus_array);
    $topvirus = $topvirus_arraykeys[0];
    if ($count > 1) {
        // and ... others
        $topvirus .= sprintf(' ' . __('moretopviruses03'), $count - 1);
    }

    return $topvirus;
}

/**
 * Parse lines from /proc/mounts to extract disk devices and mountpoints.
 *
 * @param array<int, string> $lines
 * @param array<int, string>|null $disksToShow
 * @return array<int, array{device: string, mountpoint: string}>
 */
function parse_proc_mounts(array $lines, ?array $disksToShow = null)
{
    $disks = [];
    $filterDisks = (is_array($disksToShow) && !empty($disksToShow) && !in_array('*', $disksToShow, true));
    foreach ($lines as $fs_row) {
        $drive = preg_split("/[\s]+/", (string)$fs_row);
        if (
            isset($drive[0], $drive[1])
            && (0 === strpos($drive[0], '/dev/'))
            && (
                false === stripos($drive[1], '/chroot/')
                && false === stripos($drive[1], '/snap/')
            )
        ) {
            $mp = $drive[1];
            if (!$filterDisks || in_array($mp, $disksToShow, true)) {
                $disks[] = [
                    'device' => $drive[0],
                    'mountpoint' => $mp,
                ];
            }
        }
    }
    return $disks;
}

/**
 * Parse output from `mount` command to extract disk devices and mountpoints.
 *
 * @param array<int, string>|string $data
 * @param array<int, string>|null $disksToShow
 * @return array<int, array{device: string, mountpoint: string}>
 */
function parse_mount_output($data, ?array $disksToShow = null)
{
    $disks = [];
    $filterDisks = (is_array($disksToShow) && !empty($disksToShow) && !in_array('*', $disksToShow, true));
    if (is_array($data)) {
        $lines = $data;
    } else {
        $lines = explode("\n", (string)$data);
    }
    foreach ($lines as $disk) {
        $drive = preg_split("/[\s]+/", (string)$disk);
        if (
            isset($drive[0], $drive[2])
            && (0 === strpos($drive[0], '/dev/'))
            && (
                false === stripos($drive[2], '/chroot/')
                && false === stripos($drive[2], '/snapd/')
            )
        ) {
            $mp = $drive[2];
            if (!$filterDisks || in_array($mp, $disksToShow, true)) {
                $disks[] = [
                    'device' => $drive[0],
                    'mountpoint' => $mp,
                ];
            }
        }
    }
    return $disks;
}

/**
 * @return array
 */
function get_disks()
{
    $disks = [];
    $disksToShow = defined('DISKS_TO_SHOW') ? DISKS_TO_SHOW : ['/'];
    if (is_string($disksToShow) && trim($disksToShow) !== '') {
        $disksToShow = array_map('trim', explode(',', $disksToShow));
    }
    $filterDisks = (is_array($disksToShow) && !empty($disksToShow) && !in_array('*', $disksToShow, true));

    if (PHP_OS === 'Windows NT') {
        // windows
        $drives = shell_exec('fsutil fsinfo drives');
        $drives = str_word_count((string)$drives, 1);
        if ('Drives' !== ($drives[0] ?? '')) {
            return [];
        }
        unset($drives[0]);
        foreach ($drives as $drive) {
            $mp = $drive . ':\\';
            if (!$filterDisks || in_array($mp, $disksToShow, true) || in_array($drive, $disksToShow, true)) {
                $disks[] = ['mountpoint' => $mp];
            }
        }
    } else {
        // unix
        if (is_file('/proc/mounts')) {
            $mounted_fs = (array)@file('/proc/mounts');
            $disks = parse_proc_mounts($mounted_fs, $filterDisks ? $disksToShow : null);
        } else {
            // fallback to mount command
            $data = (string)@shell_exec('mount');
            $disks = parse_mount_output($data, $filterDisks ? $disksToShow : null);
        }

        // If filtering is enabled and specific mount points were not matched via /dev/ (e.g. rootfs on virtio, zfs, etc)
        if ($filterDisks && empty($disks)) {
            foreach ($disksToShow as $mp) {
                if (@disk_total_space($mp) !== false) {
                    $disks[] = [
                        'device' => 'root',
                        'mountpoint' => $mp,
                    ];
                }
            }
        }
    }

    // Deduplicate by mountpoint
    $seen = [];
    $uniqueDisks = [];
    foreach ($disks as $disk) {
        if (!isset($seen[$disk['mountpoint']])) {
            $seen[$disk['mountpoint']] = true;
            $uniqueDisks[] = $disk;
        }
    }

    return $uniqueDisks;
}

/**
 * @param float $size
 * @param int   $precision
 *
 * @return string
 */
function formatSize($size, $precision = 2)
{
    if (null === $size) {
        return 'n/a';
    }
    if (0 === $size || '0' === $size) {
        return '0';
    }
    $base = log($size) / log(1024);
    $suffixes = ['B', 'kB', 'MB', 'GB', 'TB', 'PB'];

    return round(pow(1024, $base - floor($base)), $precision) . $suffixes[(int)floor($base)];
}

/**
 * @param array $data_in
 * @param array $info_out
 */
function format_report_volume(&$data_in, &$info_out)
{
    // Measures
    $kb = 1024;
    $mb = 1024 * $kb;
    $gb = 1024 * $mb;
    $tb = 1024 * $gb;

    // Copy the data to a temporary variable
    $temp = $data_in;

    // Work out the average size of values in the array
    $count = count($temp);
    $sum = array_sum($temp);
    $average = $sum / $count;

    // Work out the largest value in the array
    arsort($temp);
    array_pop($temp);

    // Calculate the correct display size for the average value
    if ($average < $kb) {
        $info_out['formula'] = 1;
        $info_out['shortdesc'] = 'b';
        $info_out['longdesc'] = 'Bytes';
    } elseif ($average < $mb) {
        $info_out['formula'] = $kb;
        $info_out['shortdesc'] = 'Kb';
        $info_out['longdesc'] = 'Kilobytes';
    } elseif ($average < $gb) {
        $info_out['formula'] = $mb;
        $info_out['shortdesc'] = 'Mb';
        $info_out['longdesc'] = 'Megabytes';
    } elseif ($average < $tb) {
        $info_out['formula'] = $gb;
        $info_out['shortdesc'] = 'Gb';
        $info_out['longdesc'] = 'Gigabytes';
    } else {
        $info_out['formula'] = $tb;
        $info_out['shortdesc'] = 'Tb';
        $info_out['longdesc'] = 'Terabytes';
    }

    // Modify the original data accordingly
    $num_data_in = count($data_in);
    for ($i = 0; $i < $num_data_in; ++$i) {
        $data_in[$i] /= $info_out['formula'];
    }
}

/**
 * @param string $input
 * @param int    $maxlen
 *
 * @return string
 */
function trim_output($input, $maxlen)
{
    if ($maxlen > 0 && strlen($input) >= $maxlen) {
        return substr($input, 0, $maxlen) . '...';
    }

    return $input;
}

/**
 * @param string $file
 *
 * @return bool
 */
function get_default_ruleset_value($file)
{
    $fh = fopen($file, 'rb') or exit(__('dieruleset03') . " $file");
    while (!feof($fh)) {
        $line = rtrim(fgets($fh, filesize($file)));
        if (preg_match('/^([^#]\S+:)\s+(\S+)\s+([^#]\S+)/', $line, $regs)) {
            if ('default' === $regs[2]) {
                return $regs[3];
            }
        }
    }
    fclose($fh);

    return false;
}

/**
 * @param string $name
 * @param bool   $force
 *
 * @return mixed
 */
function get_conf_var($name, $force = false)
{
    if (DISTRIBUTED_SETUP && !$force) {
        return false;
    }
    $conf_dir = get_conf_include_folder($force);
    $MailScanner_conf_file = MS_CONFIG_DIR . 'MailScanner.conf';

    $array_output1 = parse_conf_file($MailScanner_conf_file);
    $array_output2 = parse_conf_dir($conf_dir);

    $array_output = $array_output1;
    if (is_array($array_output2)) {
        $array_output = array_merge($array_output1, $array_output2);
    }

    foreach ($array_output as $parameter_name => $parameter_value) {
        $parameter_name = preg_replace('/ */', '', $parameter_name);

        if (strtolower($parameter_name) === strtolower($name)) {
            if (is_file($parameter_value)) {
                return read_ruleset_default($parameter_value);
            }

            return $parameter_value;
        }
    }

    exit(__('dienoconfigval103') . " $name " . __('dienoconfigval203') . " $MailScanner_conf_file\n");
}

/**
 * @param string $conf_dir
 *
 * @return array
 */
function parse_conf_dir($conf_dir)
{
    if (!realpath($conf_dir)) {
        $conf_dir = rtrim(MS_CONFIG_DIR, '/') . '/' . ltrim($conf_dir, '/');
    }

    $array_output1 = [];
    if ($dh = opendir($conf_dir)) {
        while (($file = readdir($dh)) !== false) {
            // ignore subfolders and hidden files so that it doesn't throw an error when parsing files
            if (strlen($file) > 0 && '.' !== substr($file, 0, 1) && is_file($conf_dir . $file)) {
                $file_name = $conf_dir . $file;
                if (!is_array($array_output1)) {
                    $array_output1 = parse_conf_file($file_name);
                } else {
                    $array_output2 = parse_conf_file($file_name);
                    $array_output1 = array_merge($array_output1, $array_output2);
                }
            }
        }
        closedir($dh);
    }

    return $array_output1;
}

/**
 * @param string $name
 * @param bool   $force
 *
 * @return bool
 */
function get_conf_truefalse($name, $force = false)
{
    if (DISTRIBUTED_SETUP && !$force) {
        return true;
    }

    $conf_dir = get_conf_include_folder($force);
    $MailScanner_conf_file = MS_CONFIG_DIR . 'MailScanner.conf';

    $array_output1 = parse_conf_file($MailScanner_conf_file);
    $array_output2 = parse_conf_dir($conf_dir);

    $array_output = $array_output1;
    if (is_array($array_output2)) {
        $array_output = array_merge($array_output1, $array_output2);
    }

    foreach ($array_output as $parameter_name => $parameter_value) {
        $parameter_name = preg_replace('/ */', '', $parameter_name);

        if (strtolower($parameter_name) === strtolower($name)) {
            // Is it a ruleset?
            if (is_readable($parameter_value)) {
                $parameter_value = get_default_ruleset_value($parameter_value);
            }
            $parameter_value = strtolower($parameter_value);
            switch ($parameter_value) {
                case 'yes':
                case '1':
                    return true;
                case 'no':
                case '0':
                    return false;
                default:
                    // if $parameter_value is a ruleset or a function call return true
                    $parameter_value = trim($parameter_value);

                    return strlen($parameter_value) > 0;
            }
        }
    }

    return false;
}

/**
 * @param bool $force
 *
 * @return bool|mixed
 */
function get_conf_include_folder($force = false)
{
    if (DISTRIBUTED_SETUP && !$force) {
        return false;
    }

    static $conf_include_folder;
    if (null !== $conf_include_folder) {
        return $conf_include_folder;
    }

    $msconfig = MS_CONFIG_DIR . 'MailScanner.conf';
    if (!is_file($msconfig) || !is_readable($msconfig)) {
        return false;
    }

    if (1 === preg_match('/^include\s+([^=]*)\*\S*$/im', file_get_contents($msconfig), $match)) {
        $conf_include_folder = $match[1];

        return $conf_include_folder;
    }

    exit(__('dienoconfigval103') . ' include ' . __('dienoconfigval203') . ' ' . $msconfig . "\n");
}

/**
 * Parse conf files.
 *
 * @param string $name
 *
 * @return array
 */
function parse_conf_file($name)
{
    static $conf_file_cache;
    if (null !== $conf_file_cache && isset($conf_file_cache[$name])) {
        return $conf_file_cache[$name];
    }

    // check if file can be read
    if (!is_file($name) || !is_readable($name)) {
        $exitString = __('dienomsconf03');
        if (defined('DEBUG') && DEBUG === true) {
            $exitString .= ' (' . $name . ')';
        }
        exit($exitString);
    }

    $array_output = [];
    $var = [];
    // open each file and read it
    $fileContent = array_filter(
        file($name, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES),
        function ($value) {
            return !('#' === $value[0]);
        }
    );

    foreach ($fileContent as $line) {
        // echo "line: ".$line."\n"; // only use for troubleshooting lines

        // find all lines that match
        if (preg_match("/^(?P<name>[^#].+[^\s*$])\s*=\s*(?P<value>[^#]*)/", $line, $regs)) {
            // Strip trailing comments
            $regs['value'] = preg_replace('/#.*$/', '', $regs['value']);

            // store %var% variables
            if (preg_match('/%.+%/', $regs['name'])) {
                $var[$regs['name']] = $regs['value'];
            }

            // expand %var% variables
            if (preg_match('/(%[^%]+%)/', $regs['value'], $matches)) {
                array_shift($matches);
                foreach ($matches as $varname) {
                    $regs['value'] = str_replace($varname, $var[$varname], $regs['value']);
                }
            }

            // Remove any html entities from the code
            $key = htmlentities($regs['name']);
            // $string = htmlentities($regs['value']);
            $string = $regs['value'];

            // Stuff all of the data to an array
            $array_output[$key] = $string;
        }
    }
    unset($fileContent);

    $conf_file_cache[$name] = $array_output;

    return $conf_file_cache[$name];
}

function get_primary_scanner()
{
    // Might be more than one scanner defined - pick the first as the primary
    $scanners = explode(' ', get_conf_var('VirusScanners'));

    return $scanners[0];
}

/**
 * @param string $format
 *
 * @return mixed|string
 */
function translateQuarantineDate($date, $format = 'dmy')
{
    $y = substr($date, 0, 4);
    $m = substr($date, 4, 2);
    $d = substr($date, 6, 2);

    $format = strtolower($format);

    switch ($format) {
        case 'dmy':
            return "$d/$m/$y";
        case 'sql':
            return "$y-$m-$d";
        default:
            $format = preg_replace('/%y/', $y, $format);
            $format = preg_replace('/%m/', $m, $format);
            $format = preg_replace('/%d/', $d, $format);

            return $format;
    }
}

/**
 * @return string|false
 */
function subtract_get_vars($preserve)
{
    if (is_array($_GET)) {
        $output = [];
        foreach ($_GET as $k => $v) {
            if (strtolower($k) !== strtolower($preserve)) {
                $output[] = "$k=$v";
            }
        }
        if (count($output) > 0) {
            $output = implode('&amp;', $output);

            return '&amp;' . $output;
        }

        return false;
    }

    return false;
}

/**
 * @param string[] $preserve
 *
 * @return string|false
 */
function subtract_multi_get_vars($preserve)
{
    if (is_array($_GET)) {
        $output = [];
        foreach ($_GET as $k => $v) {
            if (!in_array($k, $preserve, true)) {
                $output[] = "$k=$v";
            }
        }
        if (count($output) > 0) {
            $output = implode('&amp;', $output);

            return '&amp;' . $output;
        }
    }

    return false;
}

/**
 * @param string $sql the sql query for which the page will be created
 *
 * @return int
 */
function generatePager($sql)
{
    require_once __DIR__ . '/lib/pear/Pager.php';
    if (isset($_GET['offset'])) {
        $from = (int)$_GET['offset'];
    } else {
        $from = 0;
    }

    // Remove any ORDER BY clauses as this will slow the count considerably
    if ($pos = strpos($sql, 'ORDER BY')) {
        $sqlcount = substr($sql, 0, $pos);
    } else {
        $sqlcount = $sql;
    }

    // Count the number of rows that would be returned by the query
    $sqlcount = 'SELECT COUNT(*) ' . strstr($sqlcount, 'FROM');
    $results = dbquery($sqlcount);
    $rows = database::mysqli_result($results, 0);

    // Build the pager data
    $pager_options = [
        'mode' => 'Sliding',
        'perPage' => MAX_RESULTS,
        'delta' => 2,
        'totalItems' => $rows,
    ];
    $pager = Pager::factory($pager_options);

    // then we fetch the relevant records for the current page
    list($from, $to) = $pager->getOffsetByPageId();

    echo '<table cellspacing="1" class="mail pager-table">' . "\n";
    echo '<tr>' . "\n";
    echo '<th colspan="5">' . __('disppage03') . ' ' . $pager->getCurrentPageID() . ' ' . __('of03') . ' ' . $pager->numPages() . ' - ' . __('records03') . ' ' . $from . ' ' . __('to0203') . ' ' . $to . ' ' . __('of03') . ' ' . $pager->numItems() . '</th>' . "\n";
    echo '</tr>' . "\n";
    echo '<tr>' . "\n";
    echo '<td align="center">' . "\n";
    // show the links
    echo $pager->links;
    echo '</td>' . "\n";
    echo '</tr>' . "\n";
    echo '</table>' . "\n";

    return $from;
}

/**
 * @param bool|string $table_heading
 * @param bool        $pager
 * @param bool        $order
 * @param bool        $operations
 */
function db_colorised_table($sql, $table_heading = false, $pager = false, $order = false, $operations = false)
{
    require_once __DIR__ . '/lib/pear/Mail/mimeDecode.php';

    // Ordering
    $orderby = null;
    $orderdir = '';
    if (isset($_GET['orderby'])) {
        $orderby = sanitizeInput($_GET['orderby']);
        switch (strtoupper($_GET['orderdir'])) {
            case 'A':
                $orderdir = 'ASC';
                break;
            case 'D':
                $orderdir = 'DESC';
                break;
        }
    }
    if (!empty($orderby)) {
        if (($p = stristr($sql, 'ORDER BY')) !== false) {
            // We already have an existing ORDER BY clause
            $p = "ORDER BY\n  " . $orderby . ' ' . $orderdir . ',' . substr($p, strlen('ORDER BY') + 2);
            $sql = substr($sql, 0, strpos($sql, 'ORDER BY')) . $p;
        } else {
            // No existing ORDER BY - disable feature
            $order = false;
        }
    }

    if ($pager) {
        $from = generatePager($sql);

        // Re-run the original query and limit the rows
        $limit = $from - 1;
        $sql .= " LIMIT $limit," . MAX_RESULTS;
        $sth = dbquery($sql);
        $rows = $sth->num_rows;
        $fields = $sth->field_count;
        // Account for extra operations column
        if (false !== $operations) {
            ++$fields;
        }
    } else {
        $sth = dbquery($sql);
        $rows = $sth->num_rows;
        $fields = $sth->field_count;
        // Account for extra operations column
        if (false !== $operations) {
            ++$fields;
        }
    }

    if ($rows > 0) {
        if (false !== $operations) {
            echo '<form name="operations" action="./do_message_ops.php" method="POST">' . "\n";
            echo '<input type="hidden" name="token" value="' . $_SESSION['token'] . '">' . "\n";
            echo '<INPUT TYPE="HIDDEN" NAME="formtoken" VALUE="' . generateFormToken('/do_message_ops.php form token') . '">' . "\n";
        }
        echo '<table cellspacing="1" width="100%" class="mail rowhover">' . "\n";
        // Work out which columns to display
        $display = [];
        $orderable = [];
        $fieldname = [];
        $align = [];
        for ($f = 0; $f < $fields; ++$f) {
            if (0 === $f && false !== $operations) {
                // Set up display for operations form elements
                $display[$f] = true;
                $orderable[$f] = false;
                $align[$f] = 'center" class="col-ops';
                $fieldname[$f] = '<div class="ops-header-container"><div class="ops-header-title">' . __('ops03') . '</div><div class="ops-header-cols"><a href="javascript:SetRadios(\'S\')" class="ops-badge ops-badge-s" title="' . __('spam203') . '">S</a><a href="javascript:SetRadios(\'H\')" class="ops-badge ops-badge-h" title="' . __('ham03') . '">H</a><a href="javascript:SetRadios(\'F\')" class="ops-badge ops-badge-f" title="' . __('forget03') . '">F</a><a href="javascript:SetRadios(\'R\')" class="ops-badge ops-badge-r" title="' . __('release03') . '">R</a></div></div>';
                continue;
            }
            $display[$f] = true;
            $orderable[$f] = true;
            $align[$f] = false;
            // Set up the mysql column to account for operations
            $colnum = $f;
            if (false !== $operations) {
                $colnum = $f - 1;
            }

            $fieldInfo = $sth->fetch_field_direct($colnum);
            switch ($fieldname[$f] = $fieldInfo->name) {
                case 'host':
                    $fieldname[$f] = 'Host';
                    if (DISTRIBUTED_SETUP) {
                        $display[$f] = true;
                    } else {
                        $display[$f] = false;
                    }
                    break;
                case 'datetime':
                case 'timestamp':
                    $fieldname[$f] = __('datetime03');
                    $align[$f] = 'center';
                    break;
                case 'id':
                    $fieldname[$f] = 'ID';
                    $orderable[$f] = false;
                    $align[$f] = 'center';
                    break;
                case 'id2':
                    $fieldname[$f] = '#';
                    $orderable[$f] = false;
                    $align[$f] = 'center" class="col-index';
                    break;
                case 'size':
                    $fieldname[$f] = __('size03');
                    $align[$f] = 'right';
                    break;
                case 'from_address':
                    $fieldname[$f] = __('from03');
                    break;
                case 'to_address':
                    $fieldname[$f] = __('to03');
                    break;
                case 'subject':
                    $fieldname[$f] = __('subject03');
                    break;
                case 'clientip':
                    if (defined('DISPLAY_IP') && DISPLAY_IP) {
                        $fieldname[$f] = __('clientip03');
                    }
                    $display[$f] = true;
                    break;
                case 'isspam':
                case 'ishighspam':
                case 'issaspam':
                case 'isrblspam':
                case 'spamwhitelisted':
                case 'spamblacklisted':
                case 'spamreport':
                case 'virusinfected':
                case 'nameinfected':
                case 'otherinfected':
                case 'report':
                case 'ismcp':
                case 'ishighmcp':
                case 'issamcp':
                case 'mcpwhitelisted':
                case 'mcpblacklisted':
                case 'mcpreport':
                case 'headers':
                case 'released':
                case 'salearn':
                case 'archive':
                    $display[$f] = false;
                    break;
                case 'hostname':
                    $fieldname[$f] = __('host03');
                    $display[$f] = true;
                    break;
                case 'date':
                    $fieldname[$f] = __('date03');
                    break;
                case 'time':
                    $fieldname[$f] = __('time03');
                    break;
                case 'sascore':
                    if (true === get_conf_truefalse('UseSpamAssassin')) {
                        $fieldname[$f] = __('sascore03');
                        $align[$f] = 'right';
                    } else {
                        $display[$f] = false;
                    }
                    break;
                case 'mcpsascore':
                    if (get_conf_truefalse('MCPChecks')) {
                        $fieldname[$f] = __('mcpscore03');
                        $align[$f] = 'right';
                    } else {
                        $display[$f] = false;
                    }
                    break;
                case 'status':
                    $fieldname[$f] = __('status03');
                    $orderable[$f] = false;
                    break;
                case 'message':
                    $fieldname[$f] = __('message03');
                    break;
                case 'attempts':
                    $fieldname[$f] = __('tries03');
                    $align[$f] = 'right';
                    break;
                case 'lastattempt':
                    $fieldname[$f] = __('last03');
                    $align[$f] = 'right';
                    break;
            }
        }
        // Table heading with embedded legend on the right
        if (isset($table_heading) && '' !== $table_heading) {
            // Work out how many columns are going to be displayed
            $column_headings = 0;
            for ($f = 0; $f < $fields; ++$f) {
                if ($display[$f]) {
                    ++$column_headings;
                }
            }
            echo ' <tr class="nohover table-heading-row">' . "\n";
            echo '  <th colspan="' . $column_headings . '" class="table-heading-th">' . "\n";
            echo '    <div class="table-heading-wrap">' . "\n";
            echo '      <span class="table-heading-title">' . $table_heading . '</span>' . "\n";
            echo '      ' . getColorCodesHtml() . "\n";
            echo '    </div>' . "\n";
            echo '  </th>' . "\n";
            echo ' </tr>' . "\n";
        }
        // Column headings
        echo '<tr class="nohover">' . "\n";
        for ($f = 0; $f < $fields; ++$f) {
            if ($display[$f]) {
                if ($order && $orderable[$f]) {
                    // Set up the mysql column to account for operations
                    if (false !== $operations) {
                        $colnum = $f - 1;
                    } else {
                        $colnum = $f;
                    }
                    $fieldInfo = $sth->fetch_field_direct($colnum);

                    $isCurrentSort = (isset($_GET['orderby']) && $_GET['orderby'] === $fieldInfo->name);
                    $currentDir = isset($_GET['orderdir']) ? strtolower($_GET['orderdir']) : '';
                    $nextDir = ($isCurrentSort && $currentDir === 'a') ? 'd' : 'a';
                    $sortUrl = '?orderby=' . urlencode($fieldInfo->name)
                        . '&amp;orderdir=' . $nextDir
                        . subtract_multi_get_vars(['orderby', 'orderdir']);

                    $arrowHtml = '';
                    if ($isCurrentSort) {
                        if ($currentDir === 'a') {
                            $arrowHtml = '<span class="sort-arrow sort-asc" title="Sorted Ascending">▲</span>';
                        } elseif ($currentDir === 'd') {
                            $arrowHtml = '<span class="sort-arrow sort-desc" title="Sorted Descending">▼</span>';
                        }
                    } else {
                        $arrowHtml = '<span class="sort-arrow sort-neutral">↕</span>';
                    }

                    $thClass = ' class="col-sortable' . ($isCurrentSort ? ' is-sorted' : '') . '"';
                    echo "  <th{$thClass}>\n";
                    echo "    <a href=\"{$sortUrl}\" class=\"sort-header-link\" title=\"Sort by {$fieldname[$f]}\">\n";
                    echo "      <span class=\"sort-title\">{$fieldname[$f]}</span>\n";
                    echo "      {$arrowHtml}\n";
                    echo "    </a>\n";
                    echo "  </th>\n";
                } else {
                    $thClass = ('#' === $fieldname[$f]) ? ' class="col-index"' : '';
                    echo "  <th{$thClass}>" . $fieldname[$f] . "</th>\n";
                }
            }
        }
        echo ' </tr>' . "\n";
        // Rows
        $id = '';
        $jsRadioCheck = '';
        $jsReleaseCheck = '';
        for ($r = 0; $r < $rows; ++$r) {
            $row = $sth->fetch_row();
            $tooltips = [];
            if (false !== $operations) {
                // Prepend operations elements - later on, replace REPLACEME w/ message id
                array_unshift(
                    $row,
                    '<div class="ops-row-cols">' .
                    '<label class="ops-cell ops-cell-s"><input name="OPT-REPLACEME" type="RADIO" value="S" class="ops-input ops-radio-s" title="' . __('spam203') . '"></label>' .
                    '<label class="ops-cell ops-cell-h"><input name="OPT-REPLACEME" type="RADIO" value="H" class="ops-input ops-radio-h" title="' . __('ham03') . '"></label>' .
                    '<label class="ops-cell ops-cell-f"><input name="OPT-REPLACEME" type="RADIO" value="F" class="ops-input ops-radio-f" title="' . __('forget03') . '"></label>' .
                    '<label class="ops-cell ops-cell-r"><input name="OPTRELEASE-REPLACEME" type="checkbox" value="R" class="ops-input ops-check-r" title="' . __('release03') . '"></label>' .
                    '</div>'
                );
            }
            // Work out field colourings and modify the incoming data as necessary
            // and populate the generate an overall 'status' for the mail.
            $status_array = [];
            $virusinfected = false;
            $nameinfected = false;
            $otherinfected = false;
            $highspam = false;
            $spam = false;
            $whitelisted = false;
            $blacklisted = false;
            $mcp = false;
            $highmcp = false;
            $released = false;
            $salearnham = false;
            $salearnspam = false;
            for ($f = 0; $f < $fields; ++$f) {
                if (false !== $operations) {
                    if (0 === $f) {
                        // Skip the first field if it is operations
                        continue;
                    }
                    $fieldNumber = $f - 1;
                } else {
                    $fieldNumber = $f;
                }
                $field = $sth->fetch_field_direct($fieldNumber);
                switch ($field->name) {
                    case 'id':
                        // Store the id for later use
                        $id = $row[$f];
                        // Create a link to detail.php
                        $row[$f] = '<a href="detail.php?token=' . $_SESSION['token'] . '&amp;id=' . $row[$f] . '">' . $row[$f] . '</a>' . "\n";
                        break;
                    case 'id2':
                        // Store the id for later use
                        $id = $row[$f];
                        // Create a link to detail.php as [<link>]
                        $row[$f] = '<a href="detail.php?token=' . $_SESSION['token'] . "&amp;id=$row[$f]\" ><i class=\"mw-icon mw-info-circle\" aria-hidden=\"true\"></i></a>";
                        break;
                    case 'from_address':
                        $row[$f] = htmlentities($row[$f]);
                        if (FROMTO_MAXLEN > 0) {
                            $tooltips[$f] = $row[$f];
                            $row[$f] = trim_output($row[$f], FROMTO_MAXLEN);
                        }
                        break;
                    case 'clientip':
                        $clientip = $row[$f];
                        if (defined('RESOLVE_IP_ON_DISPLAY') && RESOLVE_IP_ON_DISPLAY === true) {
                            if (ip_in_range($clientip)) {
                                $host = 'Internal Network';
                            } elseif (($host = gethostbyaddr($clientip)) === $clientip) {
                                $host = 'Unknown';
                            }
                            $row[$f] .= " ($host)";
                        }
                        break;
                    case 'to_address':
                        $row[$f] = htmlentities($row[$f]);
                        if (FROMTO_MAXLEN > 0) {
                            $tooltips[$f] = $row[$f];
                            // Trim each address to specified size
                            $to_temp = explode(',', $row[$f]);
                            $num_to_temp = count($to_temp);
                            for ($t = 0; $t < $num_to_temp; ++$t) {
                                $to_temp[$t] = trim_output($to_temp[$t], FROMTO_MAXLEN);
                            }
                            // Return the data
                            $row[$f] = implode(',', $to_temp);
                        }
                        // Put each address on a new line
                        $row[$f] = str_replace(',', '<br>', $row[$f]);
                        break;
                    case 'subject':
                        $row[$f] = htmlspecialchars(getUTF8String(decode_header($row[$f])));
                        if (SUBJECT_MAXLEN > 0) {
                            $tooltips[$f] = $row[$f];
                            $row[$f] = trim_output($row[$f], SUBJECT_MAXLEN);
                        }
                        break;
                    case 'isspam':
                        if ('Y' === $row[$f] || $row[$f] > 0) {
                            $spam = true;
                            $status_array[] = __('spam103');
                        }
                        break;
                    case 'ishighspam':
                        if ('Y' === $row[$f] || $row[$f] > 0) {
                            $highspam = true;
                        }
                        break;
                    case 'ismcp':
                        if ('Y' === $row[$f] || $row[$f] > 0) {
                            $mcp = true;
                            $status_array[] = __('mcp03');
                        }
                        break;
                    case 'ishighmcp':
                        if ('Y' === $row[$f] || $row[$f] > 0) {
                            $highmcp = true;
                        }
                        break;
                    case 'virusinfected':
                        if ('Y' === $row[$f] || $row[$f] > 0) {
                            $virusinfected = true;
                            $status_array[] = __('virus03');
                        }
                        break;
                    case 'report':
                        // IMPORTANT NOTE: for this to work correctly the 'report' field MUST
                        // appear after the 'virusinfected' field within the SQL statement.
                        $virus = getVirus($row[$f]);
                        if (defined('DISPLAY_VIRUS_REPORT') && DISPLAY_VIRUS_REPORT === true && null !== $virus && '' !== trim((string)$virus) && '0' !== trim((string)$virus)) {
                            $virusLink = return_virus_link($virus, true);
                            foreach ($status_array as $k => $v) {
                                if (strpos($v, 'Virus') !== false) {
                                    $status_array[$k] = 'Virus (' . $virusLink . ')';
                                }
                            }
                        }
                        break;
                    case 'nameinfected':
                        if ('Y' === $row[$f] || $row[$f] > 0) {
                            $nameinfected = true;
                            $status_array[] = __('badcontent03');
                        }
                        break;
                    case 'otherinfected':
                        if ('Y' === $row[$f] || $row[$f] > 0) {
                            $otherinfected = true;
                            $status_array[] = __('otherinfected03');
                        }
                        break;
                    case 'size':
                        $row[$f] = formatSize($row[$f]);
                        break;
                    case 'spamwhitelisted':
                        if ('Y' === $row[$f] || $row[$f] > 0) {
                            $whitelisted = true;
                            $status_array[] = __('whitelisted03');
                        }
                        break;
                    case 'spamblacklisted':
                        if ('Y' === $row[$f] || $row[$f] > 0) {
                            $blacklisted = true;
                            $status_array[] = __('blacklisted03');
                        }
                        break;
                    case 'clienthost':
                        $hostname = gethostbyaddr($row[$f]);
                        if ($hostname === $row[$f]) {
                            $row[$f] = __('hostfailed03');
                        } else {
                            $row[$f] = $hostname;
                        }
                        break;
                    case 'released':
                        if ($row[$f] > 0) {
                            $released = true;
                            $status_array[] = __('released03');
                        }
                        break;
                    case 'salearn':
                        switch ($row[$f]) {
                            case 1:
                                $salearnham = true;
                                $status_array[] = __('learnham03');
                                break;
                            case 2:
                                $salearnspam = true;
                                $status_array[] = __('learnspam03');
                                break;
                        }
                        break;
                    case 'status':
                        // NOTE: this should always be the last row for it to be displayed correctly
                        // Work out status
                        if (0 === count($status_array)) {
                            $status = '<span class="status-main-tag">' . __('clean03') . '</span>';
                        } else {
                            $status = '';
                            foreach ($status_array as $item) {
                                if ($item === __('released03')) {
                                    $class = 'badge-status-sub released';
                                } elseif ($item === __('learnham03')) {
                                    $class = 'badge-status-sub salearn-1';
                                } elseif ($item === __('learnspam03')) {
                                    $class = 'badge-status-sub salearn-2';
                                } elseif ($item === __('blacklisted03')) {
                                    $class = 'badge-status-sub blacklisted-tag';
                                } elseif ($item === __('whitelisted03')) {
                                    $class = 'badge-status-sub whitelisted-tag';
                                } else {
                                    $class = 'status-main-tag';
                                }
                                $status .= '<span class="' . $class . '">' . $item . '</span>';
                            }
                            $status = '<span class="status-tags-wrap">' . $status . '</span>';
                        }
                        $row[$f] = $status;
                        break;
                }
            }
            // Now add the id to the operations form elements
            if (false !== $operations) {
                $row[0] = str_replace('REPLACEME', $id, $row[0]);
                $jsRadioCheck .= "  document.operations.elements[\"OPT-$id\"][val].checked = true;\n";
                if (($virusinfected || $nameinfected || $otherinfected) && !MessagePolicy::canReleaseDangerousContents()) {
                    $row[0] = preg_replace('/<label class="ops-cell ops-cell-r">.*?<\/label>/', '<span class="ops-cell ops-cell-r">&nbsp;</span>', $row[0]);
                } else {
                    $jsReleaseCheck .= "  document.operations.elements[\"OPTRELEASE-$id\"].checked = true;\n";
                }
            }
            // Colorise the row
            switch (true) {
                case $virusinfected:
                    echo '<tr class="virus infected">' . "\n";
                    break;
                case ($nameinfected || $otherinfected):
                    echo '<tr class="badcontent infected">' . "\n";
                    break;
                case $whitelisted:
                    echo '<tr class="whitelisted">' . "\n";
                    break;
                case $blacklisted:
                    echo '<tr class="blacklisted">' . "\n";
                    break;
                case $highspam:
                    echo '<tr class="highspam">' . "\n";
                    break;
                case $spam:
                    echo '<tr class="spam">' . "\n";
                    break;
                case $highmcp:
                    echo '<tr class="highmcp">' . "\n";
                    break;
                case $mcp:
                    echo '<tr class="mcp">' . "\n";
                    break;
                default:
                    if (isset($fieldname['mcpsascore']) && '' !== $fieldname['mcpsascore']) {
                        echo '<tr class="mcp">' . "\n";
                    } else {
                        echo '<tr class="clean">' . "\n";
                    }
                    break;
            }
            // Display the rows
            for ($f = 0; $f < $fields; ++$f) {
                if ($display[$f]) {
                    $alignClassAddon = '';

                    if (isset($align[$f]) && false !== $align[$f]) {
                        $alignClassAddon = ' align="' . $align[$f] . '"';
                        if (0 === $f) {
                            $alignClassAddon .= ' class="link-transparent"';
                        }
                    }
                    $tooltipAddon = '';
                    if (isset($tooltips[$f]) && false !== $tooltips[$f]) {
                        $tooltipAddon = ' title="' . $tooltips[$f] . '"';
                    }

                    echo ' <td' . $tooltipAddon . $alignClassAddon . '>' . $row[$f] . '</td>' . "\n";
                }
            }
            echo ' </tr>' . "\n";
        }
        echo '</table>' . "\n";
        // Javascript function to clear radio buttons
        if (false !== $operations) {
            echo '
<script type="text/javascript">
    function ClearRadios() {
        var e = document.operations.elements;
        for (var i = 0; i < e.length; i++) {
            if (e[i].type == "radio" || e[i].type == "checkbox") {
                e[i].checked = false;
            }
        }
    }

    function SetRadios(p) {
        var val;
        var values = {
            "S": 0,
            "H": 1,
            "F": 2,
            "R": 3
        };
        switch (p) {
            case "S":
            case "H":
            case "F":
                val = values[p];
                ' . $jsRadioCheck . '
                break;
            case "R":
                ' . $jsReleaseCheck . '
                break;
            case "C":
                ClearRadios();
                break;
            default:
                return;
        }
    }
</script>
<div class="ops-footer-container">
  <div class="ops-footer-actions">
    <span class="ops-footer-label">Quick Select:</span>
    <a href="javascript:SetRadios(\'S\')" class="ops-footer-btn ops-badge-s">🔴 ' . __('radiospam203') . ' (' . __('spam203') . ')</a>
    <a href="javascript:SetRadios(\'H\')" class="ops-footer-btn ops-badge-h">🟢 ' . __('radioham03') . ' (' . __('ham03') . ')</a>
    <a href="javascript:SetRadios(\'F\')" class="ops-footer-btn ops-badge-f">🟡 ' . __('radioforget03') . ' (' . __('forget03') . ')</a>
    <a href="javascript:SetRadios(\'R\')" class="ops-footer-btn ops-badge-r">🔵 ' . __('radiorelease03') . ' (' . __('release03') . ')</a>
    <a href="javascript:SetRadios(\'C\')" class="ops-footer-btn ops-badge-clear">✕ ' . __('clear03') . '</a>
  </div>
  <div class="ops-footer-submit">
    <button type="submit" name="SUBMIT" value="' . __('learn03') . '" class="ops-submit-btn">⚡ ' . __('learn03') . '</button>
  </div>
</div>
</form>' . "\n";
        }
        echo '<br>' . "\n";
        if ($pager) {
            generatePager($sql);
        }
    }
}

/**
 * Function to display data as a table.
 *
 * @param string|null $title
 * @param bool|false  $pager
 * @param bool|false  $operations
 */
function dbtable($sql, $title = null, $pager = false, $operations = false)
{
    /*
    // Query the data
    $sth = dbquery($sql);

    // Count the number of rows in a table
    $rows = $sth->num_rows;

    // Count the nubmer of fields
    $fields = $sth->field_count;
    */

    // Turn on paging of for the database
    if ($pager) {
        require_once __DIR__ . '/lib/pear/Pager.php';
        $from = 0;
        if (isset($_GET['offset'])) {
            $from = (int)$_GET['offset'];
        }

        // Remove any ORDER BY clauses as this will slow the count considerably
        if ($pos = strpos($sql, 'ORDER BY')) {
            $sqlcount = substr($sql, 0, $pos);
        } else {
            $sqlcount = $sql;
        }

        // Count the number of rows that would be returned by the query
        $sqlcount = 'SELECT COUNT(*) AS numrows ' . strstr($sqlcount, 'FROM');

        $results = dbquery($sqlcount);
        $resultsFirstRow = $results->fetch_array();
        $rows = (int)$resultsFirstRow['numrows'];

        // Build the pager data
        $pager_options = [
            'mode' => 'Sliding',
            'perPage' => MAX_RESULTS,
            'delta' => 2,
            'totalItems' => $rows,
        ];
        $pager = Pager::factory($pager_options);

        // then we fetch the relevant records for the current page
        list($from, $to) = $pager->getOffsetByPageId();

        echo '<table cellspacing="1" class="mail pager-table">' . "\n";
        echo '  <tr>' . "\n";
        echo '    <th colspan="5">' . __('disppage03') . ' ' . $pager->getCurrentPageID() . ' ' . __('of03') . ' ' . $pager->numPages() . ' - ' . __('records03') . ' ' . $from . ' ' . __('to0203') . ' ' . $to . ' ' . __('of03') . ' ' . $pager->numItems() . '</th>' . "\n";
        echo '  </tr>' . "\n";
        echo '  <tr>' . "\n";
        echo '    <td align="center">' . "\n";
        // show the links
        echo $pager->links;
        echo '    </td>' . "\n";
        echo '  </tr>' . "\n";
        echo '</table>' . "\n";

        // Re-run the original query and limit the rows
        $sql .= ' LIMIT ' . ($from - 1) . ',' . MAX_RESULTS;
        $sth = dbquery($sql);
        $rows = $sth->num_rows;
        $fields = $sth->field_count;
        // Account for extra operations column
        if (false !== $operations) {
            ++$fields;
        }
    } else {
        $sth = dbquery($sql);
        $rows = $sth->num_rows;
        $fields = $sth->field_count;
        // Account for extra operations column
        if (false !== $operations) {
            ++$fields;
        }
    }

    if ($rows > 0) {
        echo '<table cellspacing="1" width="100%" class="mail">' . "\n";
        if (null !== $title) {
            echo '<tr><th colspan=' . $fields . '>' . $title . '</TH></tr>' . "\n";
        }
        // Column headings
        echo ' <tr>' . "\n";
        if (false !== $operations) {
            echo '<td></td>';
        }

        foreach ($sth->fetch_fields() as $field) {
            echo '  <th>' . $field->name . '</th>' . "\n";
        }
        echo ' </tr>' . "\n";
        // Rows
        while ($row = $sth->fetch_row()) {
            echo ' <tr class="table-background">' . "\n";
            for ($f = 0; $f < $fields; ++$f) {
                echo '  <td>' . preg_replace(
                    "/,([^\s])/",
                    ', $1',
                    $row[$f]
                ) . '</td>' . "\n";
            }
            echo ' </tr>' . "\n";
        }
        echo '</table>' . "\n";
    } else {
        echo __('norowfound03') . "\n";
    }
    echo '<br>' . "\n";
    if ($pager) {
        require_once __DIR__ . '/lib/pear/Pager.php';
        $from = 0;
        if (isset($_GET['offset'])) {
            $from = (int)$_GET['offset'];
        }

        // Remove any ORDER BY clauses as this will slow the count considerably
        $sqlcount = '';
        if ($pos = strpos($sql, 'ORDER BY')) {
            $sqlcount = substr($sql, 0, $pos);
        }

        // Count the number of rows that would be returned by the query
        $sqlcount = 'SELECT COUNT(*) ' . strstr($sqlcount, 'FROM');
        $rows = database::mysqli_result(dbquery($sqlcount), 0);

        // Build the pager data
        $pager_options = [
            'mode' => 'Sliding',
            'perPage' => MAX_RESULTS,
            'delta' => 2,
            'totalItems' => $rows,
        ];
        $pager = Pager::factory($pager_options);

        // then we fetch the relevant records for the current page
        list($from, $to) = $pager->getOffsetByPageId();

        echo '<table cellspacing="1" class="mail pager-table">' . "\n";
        echo '  <tr>' . "\n";
        echo '    <th colspan="5">' . __('disppage03') . ' ' . $pager->getCurrentPageID() . ' ' . __('of03') . ' ' . $pager->numPages() . ' - ' . __('records03') . ' ' . $from . ' ' . __('to0203') . ' ' . $to . ' ' . __('of03') . ' ' . $pager->numItems() . '</th>' . "\n";
        echo '  </tr>' . "\n";
        echo '  <tr>' . "\n";
        echo '    <td align="center">' . "\n";
        // show the links
        echo $pager->links;
        echo '    </td>' . "\n";
        echo '  </tr>' . "\n";
        echo '</table>' . "\n";
    }
}

/**
 * @return float
 */
function get_microtime()
{
    return microtime(true);
}

/**
 * @return string
 */
function page_creation_timer()
{
    if (!isset($GLOBALS['pc_start_time'])) {
        $GLOBALS['pc_start_time'] = get_microtime();

        return '';
    }

    $pc_end_time = get_microtime();
    $pc_total_time = $pc_end_time - $GLOBALS['pc_start_time'];

    return sprintf(__('pggen03') . ' %f ' . __('seconds03') . "\n", $pc_total_time);
}

function debug($text)
{
    if (true === DEBUG && headers_sent()) {
        echo "<!-- DEBUG: $text -->\n";
    }
}

/**
 * @return string|null
 */
function php_errormsg()
{
    $e = error_get_last();
    if (null === $e) {
        return null;
    }

    return $e['message'];
}

/**
 * @return bool|int
 *
 * @todo rewrite using SPL
 */
function count_files_in_dir($dir)
{
    $file_list_array = @scandir($dir);
    if (false === $file_list_array) {
        return false;
    }

    // there is always . and .. so reduce the count
    return count($file_list_array) - 2;
}

/**
 * @param string $message_headers
 *
 * @return array|bool
 */
function get_mail_relays($message_headers)
{
    $headers = explode('\\n', $message_headers);
    $relays = null;
    foreach ($headers as $header) {
        $header = preg_replace('/IPv6\:/', '', $header);
        if (preg_match_all('/Received.+\[(?P<ip>[\dabcdef.:]+)\]/', $header, $regs)) {
            foreach ($regs['ip'] as $relay) {
                if (false !== filter_var($relay, FILTER_VALIDATE_IP)) {
                    $relays[] = $relay;
                }
            }
        }
    }
    if (is_array($relays)) {
        return array_unique($relays);
    }

    return false;
}

/**
 * Constructs SQL WHERE filter fragment for email access based on user role and address list.
 *
 * Properly escapes SQL special characters and LIKE wildcards (_ and %) using ESCAPE '='
 * to prevent unauthorized wildcard expansion into other users' emails (MW-03 fix).
 *
 * @param array|string $addresses
 * @param string       $type
 *
 * @return string
 */
function address_filter_sql($addresses, $type)
{
    $sqladdr = '';
    $sqladdr_arr = [];

    if (!is_array($addresses)) {
        $addresses = [$addresses];
    }

    switch ($type) {
        case 'A': // Administrator - show everything
            $sqladdr = '1=1';
            break;

        case 'U': // User - show only specific addresses
            foreach ($addresses as $address) {
                $address = trim((string)$address);
                if ($address === '') {
                    continue;
                }
                $safe_addr = safe_value($address);
                $like_addr = safe_like_value($address, '=');
                $conds = [
                    "to_address = '$safe_addr'",
                    "to_address LIKE '$like_addr,%' ESCAPE '='",
                    "to_address LIKE '%,$like_addr' ESCAPE '='",
                    "to_address LIKE '%,$like_addr,%' ESCAPE '='",
                    "to_address LIKE '%, $like_addr' ESCAPE '='",
                    "to_address LIKE '%, $like_addr,%' ESCAPE '='"
                ];
                if (!defined('FILTER_TO_ONLY') || !FILTER_TO_ONLY) {
                    $conds[] = "from_address = '$safe_addr'";
                }
                $sqladdr_arr[] = '(' . implode(' OR ', $conds) . ')';
            }
            $sqladdr = !empty($sqladdr_arr) ? implode(' OR ', $sqladdr_arr) : '1=0';
            break;

        case 'D': // Domain administrator
            foreach ($addresses as $address) {
                $address = trim((string)$address);
                if ($address === '') {
                    continue;
                }
                if (strpos($address, '@') !== false) {
                    $safe_addr = safe_value($address);
                    $like_addr = safe_like_value($address, '=');
                    $conds = [
                        "to_address = '$safe_addr'",
                        "to_address LIKE '$like_addr,%' ESCAPE '='",
                        "to_address LIKE '%,$like_addr' ESCAPE '='",
                        "to_address LIKE '%,$like_addr,%' ESCAPE '='",
                        "to_address LIKE '%, $like_addr' ESCAPE '='",
                        "to_address LIKE '%, $like_addr,%' ESCAPE '='"
                    ];
                    if (!defined('FILTER_TO_ONLY') || !FILTER_TO_ONLY) {
                        $conds[] = "from_address = '$safe_addr'";
                    }
                    $sqladdr_arr[] = '(' . implode(' OR ', $conds) . ')';
                } else {
                    $safe_domain = safe_value($address);
                    if (defined('FILTER_TO_ONLY') && FILTER_TO_ONLY) {
                        $sqladdr_arr[] = "(to_domain='$safe_domain')";
                    } else {
                        $sqladdr_arr[] = "(to_domain='$safe_domain' OR from_domain='$safe_domain')";
                    }
                }
            }
            // Join together to form a suitable SQL WHERE clause
            $sqladdr = !empty($sqladdr_arr) ? implode(' OR ', $sqladdr_arr) : '1=0';
            break;

        case 'H': // Host
            foreach ($addresses as $hostname) {
                $hostname = trim((string)$hostname);
                if ($hostname === '') {
                    continue;
                }
                $safe_host = safe_value($hostname);
                $sqladdr_arr[] = "(hostname='$safe_host')";
            }
            $sqladdr = !empty($sqladdr_arr) ? implode(' OR ', $sqladdr_arr) : '1=0';
            break;

        default:
            $sqladdr = '1=0';
            break;
    }

    return $sqladdr;
}

/**
 * Constructs an LDAP URI using the given host and port.
 *
 * If the host doesn't already include a protocol, it will be prefixed with "ldaps://" when the port is "636",
 * otherwise with "ldap://". If the URI doesn't already contain a port, the port is appended.
 *
 * @param string     $host The LDAP host.
 * @param int|string $port The LDAP port.
 * @return string The constructed LDAP URI.
 */
function ldap_build_uri($host, $port) {
    // Convert the port to a string immediately
    $portStr = (string)$port;

    // If the host doesn't already start with "ldap://" or "ldaps://", prepend the appropriate protocol
    if (stripos($host, 'ldap://') !== 0 && stripos($host, 'ldaps://') !== 0) {
        $protocol = ($portStr === '636') ? 'ldaps://' : 'ldap://';
        $host = $protocol . $host;
    }

    // Use parse_url to check if the URI already includes a port
    $parsedUrl = parse_url($host);
    if ($portStr && !isset($parsedUrl['port'])) {
        $host .= ':' . $portStr;
    }

    return $host;
}

if (!defined('LDAP_ESCAPE_FILTER')) {
    define('LDAP_ESCAPE_FILTER', 0x01);
}
if (!defined('LDAP_ESCAPE_DN')) {
    define('LDAP_ESCAPE_DN', 0x02);
}

if (!function_exists('ldap_escape')) {
    /**
     * function ldap_escape.
     *
     * @source https://stackoverflow.com/questions/8560874/php-ldap-add-function-to-escape-ldap-special-characters-in-dn-syntax#answer-8561604
     *
     * @author Chris Wright
     *
     * @param string $subject The subject string
     * @param string $ignore  Set of characters to leave untouched
     * @param int    $flags   any combination of LDAP_ESCAPE_* flags to indicate the
     *                        set(s) of characters to escape
     *
     * @return string The escaped string
     */
    function ldap_escape($subject, $ignore = '', $flags = 0)
    {
        $charMaps = [
            LDAP_ESCAPE_FILTER => ['\\', '*', '(', ')', "\x00"],
            LDAP_ESCAPE_DN => ['\\', ',', '=', '+', '<', '>', ';', '"', '#'],
        ];

        // Pre-process the char maps on first call
        if (!isset($charMaps[0])) {
            $charMaps[0] = [];
            for ($i = 0; $i < 256; ++$i) {
                $charMaps[0][chr($i)] = sprintf('\\%02x', $i);
            }

            for ($i = 0, $l = count($charMaps[LDAP_ESCAPE_FILTER]); $i < $l; ++$i) {
                $chr = $charMaps[LDAP_ESCAPE_FILTER][$i];
                unset($charMaps[LDAP_ESCAPE_FILTER][$i]);
                $charMaps[LDAP_ESCAPE_FILTER][$chr] = $charMaps[0][$chr];
            }

            for ($i = 0, $l = count($charMaps[LDAP_ESCAPE_DN]); $i < $l; ++$i) {
                $chr = $charMaps[LDAP_ESCAPE_DN][$i];
                unset($charMaps[LDAP_ESCAPE_DN][$i]);
                $charMaps[LDAP_ESCAPE_DN][$chr] = $charMaps[0][$chr];
            }
        }

        // Create the base char map to escape
        $flags = (int)$flags;
        $charMap = [];
        if ($flags & LDAP_ESCAPE_FILTER) {
            $charMap += $charMaps[LDAP_ESCAPE_FILTER];
        }
        if ($flags & LDAP_ESCAPE_DN) {
            $charMap += $charMaps[LDAP_ESCAPE_DN];
        }
        if (!$charMap) {
            $charMap = $charMaps[0];
        }

        // Remove any chars to ignore from the list
        $ignore = (string)$ignore;
        for ($i = 0, $l = strlen($ignore); $i < $l; ++$i) {
            unset($charMap[$ignore[$i]]);
        }

        // Do the main replacement
        $result = strtr((string)$subject, $charMap);

        // Encode leading/trailing spaces if LDAP_ESCAPE_DN is passed
        if ('' !== $result && ($flags & LDAP_ESCAPE_DN)) {
            if (' ' === $result[0]) {
                $result = '\\20' . substr($result, 1);
            }
            if (' ' === $result[strlen($result) - 1]) {
                $result = substr($result, 0, -1) . '\\20';
            }
        }

        return $result;
    }
}

/**
 * Escape a string for use in an LDAP search filter (RFC 4515).
 *
 * @param string $value
 * @param string $ignore Characters to leave untouched
 *
 * @return string
 */
function ldap_escape_filter($value, $ignore = '')
{
    return ldap_escape((string)$value, (string)$ignore, LDAP_ESCAPE_FILTER);
}

/**
 * Escape a string for use in an LDAP Distinguished Name (RFC 4514).
 *
 * @param string $value
 * @param string $ignore Characters to leave untouched
 *
 * @return string
 */
function ldap_escape_dn($value, $ignore = '')
{
    return ldap_escape((string)$value, (string)$ignore, LDAP_ESCAPE_DN);
}

/**
 * Build a safe LDAP search filter string by escaping input value(s) with LDAP_ESCAPE_FILTER.
 *
 * @param string $template Filter template (e.g. 'mail=%s' or '(&(mail=%s)(sAMAccountName=%s))')
 * @param string $value Value to escape and substitute
 *
 * @return string
 */
function ldap_build_filter($template, $value)
{
    $escaped = ldap_escape_filter($value);
    $num_specs = substr_count($template, '%s');
    if ($num_specs > 1) {
        return sprintf($template, ...array_fill(0, $num_specs, $escaped));
    }

    return sprintf($template, $escaped);
}

/**
 * Authenticate a user against an LDAP server.
 *
 * @param string $username
 * @param string $password
 * @param array|null $ldap_driver Optional driver hooks for testing/mocking LDAP operations
 *
 * @return string|null User's email on success, or null on failure
 */
function ldap_authenticate($username, $password, $ldap_driver = null)
{
    $raw_username = strtolower((string)$username);
    $password = (string)$password;

    if ('' !== $raw_username && '' !== $password) {
        if (!function_exists('ldap_connect') && null === $ldap_driver) {
            @trigger_error('LDAP extension is not installed or enabled in PHP');

            return null;
        }

        $do_connect = ($ldap_driver && isset($ldap_driver['connect'])) ? $ldap_driver['connect'] : 'ldap_connect';
        $do_set_option = ($ldap_driver && isset($ldap_driver['set_option'])) ? $ldap_driver['set_option'] : 'ldap_set_option';
        $do_bind = ($ldap_driver && isset($ldap_driver['bind'])) ? $ldap_driver['bind'] : 'ldap_bind';
        $do_search = ($ldap_driver && isset($ldap_driver['search'])) ? $ldap_driver['search'] : 'ldap_search';
        $do_count = ($ldap_driver && isset($ldap_driver['count_entries'])) ? $ldap_driver['count_entries'] : 'ldap_count_entries';
        $do_get_entries = ($ldap_driver && isset($ldap_driver['get_entries'])) ? $ldap_driver['get_entries'] : 'ldap_get_entries';
        $do_free = ($ldap_driver && isset($ldap_driver['free_result'])) ? $ldap_driver['free_result'] : 'ldap_free_result';
        $do_errno = ($ldap_driver && isset($ldap_driver['errno'])) ? $ldap_driver['errno'] : 'ldap_errno';

        $ldap_uri = ldap_build_uri(LDAP_HOST, LDAP_PORT);
        $ds = @$do_connect($ldap_uri);
        if (!$ds) {
            exit(__('ldpaauth103') . ' ' . $ldap_uri);
        }

        $ldap_protocol_version = 3;
        if (defined('LDAP_PROTOCOL_VERSION')) {
            $ldap_protocol_version = LDAP_PROTOCOL_VERSION;
        }
        // Check if Microsoft Active Directory compatibility is enabled
        if (defined('LDAP_MS_AD_COMPATIBILITY') && LDAP_MS_AD_COMPATIBILITY === true) {
            if (defined('LDAP_OPT_REFERRALS')) {
                @$do_set_option($ds, LDAP_OPT_REFERRALS, 0);
            }
            $ldap_protocol_version = 3;
        }
        if (defined('LDAP_OPT_PROTOCOL_VERSION')) {
            @$do_set_option($ds, LDAP_OPT_PROTOCOL_VERSION, $ldap_protocol_version);
        }

        $bindResult = @$do_bind($ds, LDAP_USER, LDAP_PASS);
        if (false === $bindResult) {
            exit(ldap_print_error($ds));
        }

        // Build LDAP search filter using RFC 4515 filter escaping (LDAP_ESCAPE_FILTER)
        $filter = ldap_build_filter(LDAP_FILTER, $raw_username);

        // Search for user in LDAP directory
        $ldap_search_results = @$do_search($ds, LDAP_DN, $filter);

        if (false === $ldap_search_results) {
            @trigger_error(__('ldapnoresult03') . ' "' . $raw_username . '"');

            return null;
        }
        $num_entries = @$do_count($ds, $ldap_search_results);
        if (1 > $num_entries) {
            @trigger_error(__('ldapresultnodata03') . ' "' . $raw_username . '"');

            return null;
        }
        if ($num_entries > 1) {
            @trigger_error(__('ldapresultset03') . ' "' . $raw_username . '" ' . __('ldapisunique03'));

            return null;
        }

        if ($ldap_search_results) {
            $result = @$do_get_entries($ds, $ldap_search_results);
            if (false === $result) {
                exit(__('ldpaauth303'));
            }
            @$do_free($ldap_search_results);
            if (isset($result[0])) {
                if (isset($result[0]['objectclass']) && in_array('group', array_values($result[0]['objectclass']), true)) {
                    // do not login as group
                    return null;
                }

                if (!isset($result[0][LDAP_USERNAME_FIELD])) {
                    @trigger_error(__('ldapno03') . ' "' . LDAP_USERNAME_FIELD . '" ' . __('ldapresults03'));

                    return null;
                }
                if (!is_array($result[0][LDAP_USERNAME_FIELD])) {
                    $user = $result[0][LDAP_USERNAME_FIELD];
                } elseif (isset($result[0][LDAP_USERNAME_FIELD][0])) {
                    $user = $result[0][LDAP_USERNAME_FIELD][0];
                } else {
                    @trigger_error(__('ldapno03') . ' "' . LDAP_USERNAME_FIELD . '" ' . __('ldapresults03'));

                    return null;
                }

                // Determine bind DN / identity (distinguished from search filter and raw username)
                if (defined('LDAP_BIND_PREFIX') || defined('LDAP_BIND_SUFFIX')) {
                    $bind_user = (defined('LDAP_BIND_PREFIX') ? LDAP_BIND_PREFIX : '') .
                                 $user .
                                 (defined('LDAP_BIND_SUFFIX') ? LDAP_BIND_SUFFIX : '');
                } else {
                    // Bind using the distinguished name (DN) directly from directory entry
                    $bind_user = $result[0]['dn'];
                }

                if (!isset($result[0][LDAP_EMAIL_FIELD])) {
                    @trigger_error(__('ldapno03') . ' "' . LDAP_EMAIL_FIELD . '" ' . __('ldapresults03'));

                    return null;
                }

                $bindResult = @$do_bind($ds, $bind_user, $password);
                if (false !== $bindResult) {
                    $email = null;
                    if (is_array($result[0][LDAP_EMAIL_FIELD])) {
                        foreach ($result[0][LDAP_EMAIL_FIELD] as $k => $val) {
                            if ('count' === (string)$k) {
                                continue;
                            }
                            if (is_string($val) && 0 === strpos($val, 'SMTP:')) {
                                $email = strtolower(substr($val, 5));
                                break;
                            }
                        }
                        if (null === $email) {
                            if (isset($result[0][LDAP_EMAIL_FIELD][0]) && is_string($result[0][LDAP_EMAIL_FIELD][0])) {
                                $email = strtolower($result[0][LDAP_EMAIL_FIELD][0]);
                            } else {
                                foreach ($result[0][LDAP_EMAIL_FIELD] as $k => $val) {
                                    if ('count' === (string)$k) {
                                        continue;
                                    }
                                    if (is_string($val) && filter_var($val, FILTER_VALIDATE_EMAIL)) {
                                        $email = strtolower($val);
                                        break;
                                    }
                                }
                            }
                        }
                    } elseif (is_string($result[0][LDAP_EMAIL_FIELD])) {
                        $email = strtolower($result[0][LDAP_EMAIL_FIELD]);
                    }

                    if (!isset($email)) {
                        // user has no mail but it is required for mailwatch
                        return null;
                    }

                    $sql = sprintf('SELECT username FROM users WHERE username = %s', quote_smart($email));
                    $sth = dbquery($sql);
                    if (0 === $sth->num_rows) {
                        $cn = isset($result[0]['cn'][0]) ? $result[0]['cn'][0] : (isset($result[0]['cn']) ? $result[0]['cn'] : $email);
                        $sql = sprintf(
                            "REPLACE INTO users (username, fullname, type, password) VALUES (%s, %s,'U',NULL)",
                            quote_smart($email),
                            quote_smart($cn)
                        );
                        dbquery($sql);
                    }

                    return $email;
                }

                $err = @$do_errno($ds);
                if (49 === $err) {
                    // LDAP_INVALID_CREDENTIALS
                    return null;
                }
                exit(ldap_print_error($ds));
            }
        }
    }

    return null;
}

/**
 * @param \LDAP\Connection|resource|null $ds
 *
 * @return string
 */
function ldap_print_error($ds = null)
{
    $errno = ($ds && function_exists('ldap_errno')) ? @ldap_errno($ds) : 0;
    $error = ($ds && function_exists('ldap_error')) ? @ldap_error($ds) : '';

    return sprintf(
        __('ldapnobind03'),
        defined('LDAP_HOST') ? LDAP_HOST : '',
        $errno,
        $error
    );
}

/**
 * @return string
 */
function ldap_get_conf_var($entry)
{
    // Translate MailScanner.conf vars to internal
    $entry = translate_etoi($entry);

    $ldap_uri = ldap_build_uri(LDAP_HOST, LDAP_PORT);
    $lh = ldap_connect($ldap_uri)
    or exit(__('ldapgetconfvar103') . ' ' . $ldap_uri . "\n");

    @ldap_bind($lh)
    or exit(__('ldapgetconfvar203') . "\n");

    // As per MailScanner Config.pm
    $filter = '(objectClass=mailscannerconfmain)';
    $filter = "(&$filter(mailScannerConfBranch=main))";

    $sh = ldap_search($lh, LDAP_DN, $filter, [$entry]);

    $info = ldap_get_entries($lh, $sh);
    if ($info['count'] > 0 && 0 !== $info[0]['count']) {
        if (0 === $info[0]['count']) {
            // Return single value
            return $info[0][$info[0][0]][0];
        }

        // Multi-value option, build array and return as space delimited
        $return = [];
        for ($n = 0; $n < $info[0][$info[0][0]]['count']; ++$n) {
            $return[] = $info[0][$info[0][0]][$n];
        }

        return implode(' ', $return);
    }

    // No results
    exit(__('ldapgetconfvar303') . " '$entry' " . __('ldapgetconfvar403') . "\n");
}

/**
 * @return bool
 */
function ldap_get_conf_truefalse($entry)
{
    // Translate MailScanner.conf vars to internal
    $entry = translate_etoi($entry);

    $ldap_uri = ldap_build_uri(LDAP_HOST, LDAP_PORT);
    $lh = ldap_connect($ldap_uri)
    or exit(__('ldapgetconfvar103') . ' ' . $ldap_uri . "\n");

    @ldap_bind($lh)
    or exit(__('ldapgetconfvar203') . "\n");

    // As per MailScanner Config.pm
    $filter = '(objectClass=mailscannerconfmain)';
    $filter = "(&$filter(mailScannerConfBranch=main))";

    $sh = ldap_search($lh, LDAP_DN, $filter, [$entry]);

    $info = ldap_get_entries($lh, $sh);
    debug(debug_print_r($info));
    if ($info['count'] > 0) {
        debug('Entry: ' . debug_print_r($info[0][$info[0][0]][0]));
        switch ($info[0][$info[0][0]][0]) {
            case 'yes':
            case '1':
                return true;
            case 'no':
            case '0':
            default:
                return false;
        }
    } else {
        // No results
        // die(__('ldapgetconfvar303') . " '$entry' " . __('ldapgetconfvar403') . "\n");
        return false;
    }
}

/**
 * @param string $username
 * @param string $password
 *
 * @return string|null
 */
function imap_authenticate($username, $password)
{
    $username = strtolower($username);

    if (
        (
            !defined('IMAP_USERNAME_FULL_EMAIL')
            && !filter_var($username, FILTER_VALIDATE_EMAIL)
        )
        || (
            defined('IMAP_USERNAME_FULL_EMAIL')
            && IMAP_USERNAME_FULL_EMAIL === true
            && !filter_var($username, FILTER_VALIDATE_EMAIL)
        )
    ) {
        // user has no mail but it is required for mailwatch
        return null;
    }

    if ('' !== $username && '' !== $password) {
        $imapUsername = $username;
        if (
            defined('IMAP_USERNAME_FULL_EMAIL')
            && IMAP_USERNAME_FULL_EMAIL === false
        ) {
            $imapUsername = substr($username, 0, strrpos($username, '@'));
        }
        $mbox = imap_open(IMAP_HOST, $imapUsername, $password, \OP_READONLY, 0);

        if (false === $mbox) {
            // auth faild
            return null;
        }

        if (defined('IMAP_AUTOCREATE_VALID_USER') && IMAP_AUTOCREATE_VALID_USER === true) {
            $sql = sprintf('SELECT username FROM users WHERE username = %s', quote_smart($username));
            $sth = dbquery($sql);
            if (0 === $sth->num_rows) {
                $sql = sprintf(
                    "REPLACE INTO users (username, fullname, type, password) VALUES (%s, %s,'U',NULL)",
                    quote_smart($username),
                    quote_smart($username)
                );
                dbquery($sql);
            }
        }

        return $username;
    }

    return null;
}

/**
 * @return string
 */
function translate_etoi($name)
{
    $name = strtolower($name);
    $file = MS_SHARE_DIR . 'perl/MailScanner/ConfigDefs.pl';
    $fh = fopen($file, 'rb')
    or exit(__('dietranslateetoi03') . " $file\n");
    $etoi = [];
    while (!feof($fh)) {
        $line = rtrim(fgets($fh, filesize($file)));
        if (preg_match('/^([^#].+)\s=\s([^#].+)/i', $line, $regs)) {
            // Lowercase all values
            $regs[1] = strtolower($regs[1]);
            $regs[2] = strtolower($regs[2]);
            $etoi[rtrim($regs[2])] = rtrim($regs[1]);
        }
    }
    fclose($fh) or exit(php_errormsg());
    if (isset($etoi[(string)$name])) {
        return $etoi[(string)$name];
    }

    return $name;
}

/**
 * @return string
 */
function decode_header($input)
{
    // Remove white space between encoded-words
    $input = preg_replace('/(=\?[^?]+\?(q|b)\?[^?]*\?=)(\s)+=\?/i', '\1=?', $input);
    // For each encoded-word...
    while (preg_match('/(=\?([^?]+)\?(q|b)\?([^?]*)\?=)/i', $input, $matches)) {
        $encoded = $matches[1];
        // $charset = $matches[2];
        $encoding = $matches[3];
        $text = $matches[4];
        switch (strtolower($encoding)) {
            case 'b':
                $text = base64_decode($text);
                break;
            case 'q':
                $text = str_replace('_', ' ', $text);
                preg_match_all('/=([a-f0-9]{2})/i', $text, $matches);
                foreach ($matches[1] as $value) {
                    $text = str_replace('=' . $value, chr(hexdec($value)), $text);
                }
                break;
        }
        $input = str_replace($encoded, $text, $input);
    }

    return $input;
}

/**
 * @return string
 */
function debug_print_r($input)
{
    ob_start();
    print_r($input);
    $return = ob_get_contents();
    ob_end_clean();

    return $return;
}

/**
 * @param string $ip
 *
/**
 * Get active GeoIP database file path
 *
 * @return string|false
 */
function get_geoip_database_file()
{
    $candidates = [
        '/usr/share/GeoIP/ip-geo.mmdb',
        mailwatch_cache_dir() . '/ip-geo.mmdb',
        __DIR__ . '/temp/ip-geo.mmdb',
        '/usr/share/GeoIP/GeoLite2-Country.mmdb',
        __DIR__ . '/temp/GeoLite2-Country.mmdb',
    ];
    foreach ($candidates as $file) {
        if (file_exists($file) && filesize($file) > 1000) {
            return $file;
        }
    }
    return false;
}

/**
 * Return comprehensive GeoIP + ASN data array for a given IP
 *
 * @param string $ip
 * @return array|false
 */
function return_geoip_data($ip)
{
    static $geoipCache = [];
    $ip = stripPortFromIp(trim($ip));
    if (empty($ip) || ip_in_range($ip, false, 'private') || ip_in_range($ip, false, 'local')) {
        return false;
    }
    if (isset($geoipCache[$ip])) {
        return $geoipCache[$ip];
    }

    $dbFile = get_geoip_database_file();
    if (!$dbFile) {
        return false;
    }

    static $reader = null;

    try {
        if ($reader === null) {
            if (!class_exists('\MaxMind\Db\Reader', false)) {
                $autoload = __DIR__ . '/lib/maxmind-db/reader/autoload.php';
                if (is_readable($autoload)) {
                    require_once $autoload;
                }
            }
            if (!class_exists('\MaxMind\Db\Reader')) {
                return false;
            }
            $reader = new \MaxMind\Db\Reader($dbFile);
        }
        $record = $reader->get($ip);

        if (empty($record) || !is_array($record)) {
            $geoipCache[$ip] = false;
            return false;
        }

        // 1. Country
        $countryCode = $record['country_code'] ?? ($record['country']['iso_code'] ?? ($record['registered_country_code'] ?? ''));
        $countryName = $record['country_name'] ?? ($record['country']['names']['en'] ?? ($record['registered_country_name'] ?? ''));

        // Check locale translations if available
        if (isset($record['country']['names'][LANG])) {
            $countryName = $record['country']['names'][LANG];
        }

        // 2. City & Region
        $city = $record['city'] ?? ($record['city']['names']['en'] ?? '');
        $region = $record['region'] ?? ($record['subdivisions'][0]['names']['en'] ?? '');

        // 3. Autonomous System (AS / ASN)
        $asnNumber = 0;
        $asnName = '';
        $asnDomain = '';
        if (isset($record['asn']) && is_array($record['asn'])) {
            $asnNumber = (int)($record['asn']['number'] ?? 0);
            $asnName = trim($record['asn']['name'] ?? '');
            $asnDomain = trim($record['asn']['domain'] ?? '');
        } elseif (isset($record['autonomous_system_number'])) {
            $asnNumber = (int)$record['autonomous_system_number'];
            $asnName = trim($record['autonomous_system_organization'] ?? '');
        }

        $asnFull = '';
        if ($asnNumber > 0) {
            $asnFull = 'AS' . $asnNumber . (!empty($asnName) ? ' ' . $asnName : '');
        }

        $data = [
            'ip' => $ip,
            'country_code' => $countryCode,
            'country_name' => $countryName,
            'city' => $city,
            'region' => $region,
            'asn_number' => $asnNumber,
            'asn_name' => $asnName,
            'asn_domain' => $asnDomain,
            'asn_full' => $asnFull,
        ];

        $geoipCache[$ip] = $data;
        return $data;
    } catch (\Throwable $e) {
        $geoipCache[$ip] = false;
        return false;
    }
}

/**
 * Format Country with Flag Icon HTML
 *
 * @param string $countryCode (e.g. "UA", "US", "DE")
 * @param string $countryName (e.g. "Ukraine", "United States")
 * @return string HTML
 */
function format_country_flag($countryCode, $countryName = '')
{
    $countryCode = strtolower(trim((string)$countryCode));
    $countryName = trim((string)$countryName);

    if (empty($countryCode) && empty($countryName)) {
        return '<span class="text-muted">' . __('unknown13') . '</span>';
    }

    if (empty($countryName)) {
        $countryName = strtoupper($countryCode);
    }

    $imagesDir = defined('IMAGES_DIR') ? IMAGES_DIR : '/images/';
    $flagRel = ltrim($imagesDir, './') . 'flags/' . $countryCode . '.svg';
    $flagAbs = MAILWATCH_HOME . '/' . $flagRel;

    if (!empty($countryCode) && file_exists($flagAbs)) {
        $flagUrl = '.' . $imagesDir . 'flags/' . htmlspecialchars($countryCode) . '.svg';
        return '<span class="country-flag-wrap" title="' . htmlspecialchars($countryName) . ' (' . strtoupper($countryCode) . ')">' .
               '<img src="' . $flagUrl . '" alt="' . strtoupper($countryCode) . '" class="country-flag-img">' .
               '<span class="country-name-txt">' . htmlspecialchars($countryName) . '</span>' .
               '</span>';
    }

    return '<span class="country-name-txt">' . htmlspecialchars($countryName) . '</span>';
}

/**
 * Return country name
 *
 * @param string $ip
 * @return string|false
 */
function return_geoip_country($ip)
{
    $data = return_geoip_data($ip);
    if ($data && !empty($data['country_name'])) {
        return $data['country_name'];
    }
    return false;
}

/**
 * Return Autonomous System (AS/ASN) formatted string
 *
 * @param string $ip
 * @return string|false
 */
function return_geoip_asn($ip)
{
    $data = return_geoip_data($ip);
    if ($data && !empty($data['asn_full'])) {
        return $data['asn_full'];
    }
    return false;
}

/**
 * Return combined GeoIP + AS formatted string (e.g. "Ukraine, Kyiv · AS6846 INFOCOM LLC")
 *
 * @param string $ip
 * @return string|false
 */
function return_geoip_full($ip)
{
    $data = return_geoip_data($ip);
    if (!$data) {
        return false;
    }
    $parts = [];
    if (!empty($data['country_name'])) {
        $loc = $data['country_name'];
        if (!empty($data['city'])) {
            $loc .= ', ' . $data['city'];
        }
        $parts[] = $loc;
    }
    if (!empty($data['asn_full'])) {
        $parts[] = $data['asn_full'];
    }
    return !empty($parts) ? implode(' · ', $parts) : false;
}

/**
 * @param string $ip
 *
 * @return string
 */
function stripPortFromIp($ip)
{
    if (preg_match('/\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\:\d{1,5}/', $ip)) {
        $ip = current(array_slice(explode(':', $ip), 0, 1));
    }

    return $ip;
}

/**
 * @param string $input
 *
 * @return array
 */
function quarantine_list($input = '/')
{
    $quarantinedir = get_conf_var('QuarantineDir') . '/';
    $item = [];
    if ('/' === $input) {
        // Return top-level directory
        $d = @opendir($quarantinedir);

        while (false !== ($f = @readdir($d))) {
            if ('.' !== $f && '..' !== $f) {
                $item[] = $f;
            }
        }
        @closedir($d);
    } else {
        $current_dir = $quarantinedir . $input;
        $dirs = [$current_dir, $current_dir . '/spam', $current_dir . '/nonspam', $current_dir . '/mcp'];
        foreach ($dirs as $dir) {
            if (is_dir($dir) && is_readable($dir)) {
                $d = @opendir($dir);
                while (false !== ($f = readdir($d))) {
                    if ('.' !== $f && '..' !== $f) {
                        $item[] = "'$f'";
                    }
                }
                closedir($d);
            }
        }
    }

    if (count($item) > 0) {
        // Sort in reverse chronological order
        arsort($item);
    }

    return $item;
}

/**
 * @param string $host
 *
 * @return bool
 */
function is_local($host)
{
    // If not running in distributed mode, all messages are processed and stored locally
    if (defined('DISTRIBUTED_SETUP') && false === DISTRIBUTED_SETUP) {
        return true;
    }

    $host = strtolower(trim((string)$host));
    if ($host === '' || $host === 'localhost' || $host === '127.0.0.1' || $host === '::1') {
        return true;
    }

    $sys_hostname = strtolower(rtrim(gethostname()));
    if ($host === $sys_hostname) {
        return true;
    }

    // Match short hostnames (e.g. efa-test vs efa-test.ukrpack.net or EFA-NG-Test)
    $shortHost = explode('.', $host)[0];
    $shortSys = explode('.', $sys_hostname)[0];
    if ($shortHost === $shortSys) {
        return true;
    }

    if ($host === strtolower(gethostbyaddr('127.0.0.1'))) {
        return true;
    }

    // Compare resolved IP addresses
    $hostIp = @gethostbyname($host);
    $sysIp = @gethostbyname($sys_hostname);
    if (!empty($hostIp) && $hostIp !== $host && $hostIp === $sysIp) {
        return true;
    }

    // Default to true on standalone appliances
    if (!defined('DISTRIBUTED_SETUP')) {
        return true;
    }

    return false;
}

/**
 * @param string      $msgid
 * @param bool|false  $rpc_only
 * @param string|null $global_filter
 *
 * @return array|mixed|string
 */
function quarantine_list_items($msgid, $rpc_only = false, $global_filter = null)
{
    $sql = "
SELECT
  hostname,
  DATE_FORMAT(date,'%Y%m%d') AS date,
  id,
  to_address,
  CASE WHEN isspam>0 THEN 'Y' ELSE 'N' END AS isspam,
  CASE WHEN nameinfected>0 THEN 'Y' ELSE 'N' END AS nameinfected,
  CASE WHEN virusinfected>0 THEN 'Y' ELSE 'N' END AS virusinfected,
  CASE WHEN otherinfected>0 THEN 'Y' ELSE 'N' END AS otherinfected
 FROM
  maillog
 WHERE
  id = '$msgid'";
    if (null !== $global_filter) {
        $sql .= "
 AND
 ($global_filter)";
    }
    $sth = dbquery($sql);
    $rows = $sth->num_rows;
    if ($rows <= 0) {
        exit(__('diequarantine103') . " $msgid " . __('diequarantine103') . "\n");
    }
    $row = $sth->fetch_object();
    if (!$rpc_only && is_local($row->hostname)) {
        $quarantinedir = get_conf_var('QuarantineDir');
        $quarantine = $quarantinedir . '/' . $row->date . '/' . $row->id;
        $spam = $quarantinedir . '/' . $row->date . '/spam/' . $row->id;
        $nonspam = $quarantinedir . '/' . $row->date . '/nonspam/' . $row->id;
        $mcp = $quarantinedir . '/' . $row->date . '/mcp/' . $row->id;
        $infected = 'N';
        if ('Y' === $row->virusinfected || 'Y' === $row->nameinfected || 'Y' === $row->otherinfected) {
            $infected = 'Y';
        }
        $quarantined = [];
        $count = 0;
        foreach ([$nonspam, $spam, $mcp] as $category) {
            if (file_exists($category) && is_readable($category)) {
                $quarantined[$count]['id'] = $count;
                $quarantined[$count]['host'] = $row->hostname;
                $quarantined[$count]['msgid'] = $row->id;
                $quarantined[$count]['to'] = $row->to_address;
                $quarantined[$count]['file'] = 'message';
                $quarantined[$count]['type'] = 'message/rfc822';
                $quarantined[$count]['path'] = $category;
                $quarantined[$count]['md5'] = md5($category);
                $quarantined[$count]['dangerous'] = $infected;
                $quarantined[$count]['isspam'] = $row->isspam;
                ++$count;
            }
        }
        // Check the main quarantine
        if (is_dir($quarantine) && is_readable($quarantine)) {
            $d = opendir($quarantine) or exit(__('diequarantine303') . " $quarantine\n");
            while (false !== ($f = readdir($d))) {
                if ('..' !== $f && '.' !== $f) {
                    $quarantined[$count]['id'] = $count;
                    $quarantined[$count]['host'] = $row->hostname;
                    $quarantined[$count]['msgid'] = $row->id;
                    $quarantined[$count]['to'] = $row->to_address;
                    $quarantined[$count]['file'] = $f;
                    $file = escapeshellarg($quarantine . '/' . $f);
                    $type = ltrim(rtrim(shell_exec('/usr/bin/file -bi ' . $file)));
                    // In some cases file returns text/x-mail instead of message/rfc822
                    if (preg_match('!^text/x-mail!', $type)) {
                        $type = 'message/rfc822';
                    }
                    $quarantined[$count]['type'] = $type;
                    $quarantined[$count]['path'] = $quarantine . '/' . $f;
                    $quarantined[$count]['md5'] = md5($quarantine . '/' . $f);
                    $quarantined[$count]['dangerous'] = $infected;
                    $quarantined[$count]['isspam'] = $row->isspam;
                    ++$count;
                }
            }
            closedir($d);
        }

        return $quarantined;
    }

    // Host is remote call quarantine_list_items by RPC
    debug("Calling quarantine_list_items on $row->hostname by XML-RPC");
    // $client = new xmlrpc_client(constant('RPC_RELATIVE_PATH').'/rpcserver.php',$row->hostname,80);
    // if(DEBUG) { $client->setDebug(1); }
    // $parameters = array($input);
    // $msg = new xmlrpcmsg('quarantine_list_items',$parameters);
    $msg = new xmlrpcmsg('quarantine_list_items', [new xmlrpcval($msgid)]);
    $rsp = xmlrpc_wrapper($row->hostname, $msg); // $client->send($msg);
    if (0 === $rsp->faultCode()) {
        $response = php_xmlrpc_decode($rsp->value());
    } else {
        $response = 'XML-RPC Error: ' . $rsp->faultString();
    }

    return $response;
}

/**
 * @param array       $list
 * @param array       $num
 * @param string      $to
 * @param bool|false  $rpc_only
 * @param string|null $global_filter
 *
 * @return string
 */
function quarantine_release($list, $num, $to, $rpc_only = false, $global_filter = null)
{
    if (!is_array($list) || !isset($list[0]['msgid'])) {
        return 'Invalid argument';
    }

    $new = quarantine_list_items($list[0]['msgid'], false, $global_filter);
    $list = &$new;

    // Check for [-1], indicating just to release message itself, regardless of its item position
    if ($num[0] === -1) {
        $num = [0];
        // Locate message in items
        for ($index=0;$index<count($list);$index++) {
            if (preg_match('/message\/rfc822/', $list[$index]['type'])) {
                $num = [$index];
                break;
            }
        }
    }

    // Enforce server-side security policy if running in an authenticated user session
    if (isset($_SESSION['user_type'])) {
        $userType = $_SESSION['user_type'];

        // 1. Verify permission to release dangerous content if any selected item is dangerous
        if (!MessagePolicy::canRelease($list, $userType, $num)) {
            audit_log(sprintf('Security violation: User %s denied release of dangerous quarantine message %s', $userType, $list[0]['msgid']));
            global $error;
            $error = true;
            return __('releaseerror03') . ' - Unauthorized: Cannot release dangerous contents';
        }

        // 2. Verify permission to change recipient if $to differs from original recipient
        $originalTo = isset($list[0]['to']) ? $list[0]['to'] : '';
        if (trim((string) $to) !== '' && trim((string) $originalTo) !== '' && strtolower(trim((string) $to)) !== strtolower(trim((string) $originalTo))) {
            if (!MessagePolicy::canChangeRecipient($list, $userType)) {
                audit_log(sprintf('Security violation: User %s denied alternate recipient %s for message %s', $userType, $to, $list[0]['msgid']));
                global $error;
                $error = true;
                return __('releaseerror03') . ' - Unauthorized: Cannot specify alternate recipient';
            }
        }
    }

    if (!$rpc_only && is_local($list[0]['host'])) {
        if (!QUARANTINE_USE_SENDMAIL) {
            // Load in the required PEAR modules
            require_once __DIR__ . '/lib/pear/PEAR.php';
            require_once __DIR__ . '/lib/pear/Mail.php';
            require_once __DIR__ . '/lib/pear/Mail/mime.php';
            require_once __DIR__ . '/lib/pear/Mail/smtp.php';

            $hdrs = ['From' => MAILWATCH_FROM_ADDR, 'Subject' => \ForceUTF8\Encoding::toUTF8(QUARANTINE_SUBJECT), 'Date' => date('r')];
            $mailMimeParams = [
                'eol' => "\r\n",
                'html_charset' => 'UTF-8',
                'text_charset' => 'UTF-8',
                'head_charset' => 'UTF-8',
            ];
            $mime = new Mail_mime($mailMimeParams);
            $mime->setTXTBody(\ForceUTF8\Encoding::toUTF8(QUARANTINE_MSG_BODY));
            // Loop through each selected file and attach them to the mail
            foreach ($num as $key => $val) {
                // If the message is of rfc822 type then set it as Quoted printable
                if (preg_match('/message\/rfc822/', $list[$val]['type'])) {
                    $mime->addAttachment($list[$val]['path'], 'message/rfc822', 'Original Message', true, '');
                } else {
                    // Default is base64 encoded
                    $mime->addAttachment($list[$val]['path'], $list[$val]['type'], $list[$val]['file'], true);
                }
            }
            $mail_param = ['host' => MAILWATCH_MAIL_HOST, 'port' => MAILWATCH_MAIL_PORT];
            if (defined('MAILWATCH_SMTP_HOSTNAME')) {
                $mail_param['localhost'] = MAILWATCH_SMTP_HOSTNAME;
            }
            $body = $mime->get();
            $hdrs = $mime->headers($hdrs);
            $mail = new Mail_smtp($mail_param);

            $m_result = $mail->send(stripslashes($to), $hdrs, $body);
            if (is_a($m_result, 'PEAR_Error')) {
                // Error
                $status = __('releaseerror03') . ' (' . $m_result->getMessage() . ')';
                global $error;
                $error = true;
            } else {
                $sql = "UPDATE maillog SET released = '1' WHERE id = '" . safe_value($list[0]['msgid']) . "'";
                dbquery($sql);
                $status = __('releasemessage03') . ' ' . str_replace(',', ', ', stripslashes($to));
                audit_log(sprintf(__('auditlogquareleased03', true), $list[0]['msgid']) . ' ' . $to);
            }

            return $status;
        }

        // Use sendmail to release message
        // We can only release message/rfc822 files in this way.
        $cmd = QUARANTINE_SENDMAIL_PATH . ' -i -f ' . MAILWATCH_FROM_ADDR . ' ' . escapeshellarg(stripslashes($to)) . ' < ';
        foreach ($num as $key => $val) {
            if (preg_match('/message\/rfc822/', $list[$val]['type'])) {
                debug($cmd . $list[$val]['path']);
                exec($cmd . $list[$val]['path'] . ' 2>&1', $output_array, $retval);
                if (0 === $retval) {
                    $sql = "UPDATE maillog SET released = '1' WHERE id = '" . safe_value($list[0]['msgid']) . "'";
                    dbquery($sql);
                    $status = __('releasemessage03') . ' ' . str_replace(',', ', ', stripslashes($to));
                    audit_log(sprintf(__('auditlogquareleased03', true), $list[$val]['msgid']) . ' ' . $to);
                } else {
                    $status = __('releaseerrorcode03') . ' ' . $retval . ' ' . __('returnedfrom03') . "\n" . implode(
                        "\n",
                        $output_array
                    );
                    global $error;
                    $error = true;
                }

                return $status;
            }
        }
    } else {
        // Host is remote - handle by RPC
        debug('Calling quarantine_release on ' . $list[0]['host'] . ' by XML-RPC');
        // $client = new xmlrpc_client(constant('RPC_RELATIVE_PATH').'/rpcserver.php',$list[0]['host'],80);
        // Convert input parameters
        $list_output = [];
        foreach ($list as $list_array) {
            $list_struct = [];
            foreach ($list_array as $key => $val) {
                $list_struct[$key] = new xmlrpcval($val);
            }
            $list_output[] = new xmlrpcval($list_struct, 'struct');
        }
        $num_output = [];
        foreach ($num as $key => $val) {
            $num_output[$key] = new xmlrpcval($val);
        }
        // Build input parameters
        $param1 = new xmlrpcval($list_output, 'array');
        $param2 = new xmlrpcval($num_output, 'array');
        $param3 = new xmlrpcval($to, 'string');
        $parameters = [$param1, $param2, $param3];
        $msg = new xmlrpcmsg('quarantine_release', $parameters);
        $rsp = xmlrpc_wrapper($list[0]['host'], $msg); // $client->send($msg);
        if (0 === $rsp->faultCode()) {
            $response = php_xmlrpc_decode($rsp->value());
        } else {
            $response = 'XML-RPC Error: ' . $rsp->faultString();
        }

        return $response . ' (RPC)';
    }
}

/**
 * @param bool|false  $rpc_only
 * @param string|null $global_filter
 *
 * @return string
 */
function quarantine_learn($list, $num, $type, $rpc_only = false, $global_filter = null)
{
    dbconn();
    if (!is_array($list) || !isset($list[0]['msgid'])) {
        return 'Invalid argument';
    }
    $new = quarantine_list_items($list[0]['msgid'], false, $global_filter);
    $list = &$new;

    // Check for [-1], indicating just to release message itself, regardless of its item position
    if ($num[0] === -1) {
        $num = [0];
        // Locate message in items
        for ($index=0;$index<count($list);$index++) {
            if (preg_match('/message\/rfc822/', $list[$index]['type'])) {
                $num = [$index];
                break;
            }
        }
    }

    // Enforce server-side security policy if running in an authenticated user session
    if (isset($_SESSION['user_type']) && !MessagePolicy::canLearn($list, $_SESSION['user_type'])) {
        audit_log(sprintf('Security violation: User %s denied sa-learn for message %s', $_SESSION['user_type'], $list[0]['msgid']));
        global $error;
        $error = true;
        return __('salearnerror03') . ' - Unauthorized';
    }

    $status = [];
    if (!$rpc_only && is_local($list[0]['host'])) {
        // prevent sa-learn process blocking complete apache server
        session_write_close();
        foreach ($num as $key => $val) {
            $use_spamassassin = false;
            $isfn = '0';
            $isfp = '0';
            switch ($type) {
                case 'ham':
                    $learn_type = 'ham';
                    // Learning SPAM as HAM - this is a false-positive
                    $isfp = ('Y' === $list[$val]['isspam'] ? '1' : '0');
                    break;
                case 'spam':
                    $learn_type = 'spam';
                    // Learning HAM as SPAM - this is a false-negative
                    $isfn = ('N' === $list[$val]['isspam'] ? '1' : '0');
                    break;
                case 'forget':
                    $learn_type = 'forget';
                    break;
                case 'report':
                    $use_spamassassin = true;
                    $learn_type = '-r';
                    $isfn = '1';
                    break;
                case 'revoke':
                    $use_spamassassin = true;
                    $learn_type = '-k';
                    $isfp = '1';
                    break;
                default:
                    // TODO handle this case
                    $isfp = null;
            }
            if (null !== $isfp) {
                $sql = 'UPDATE maillog SET isfp=' . $isfp . ', isfn=' . $isfn . " WHERE id='"
                    . safe_value($list[$val]['msgid']) . "'";
            }

            if (true === $use_spamassassin) {
                // Run SpamAssassin to report or revoke spam/ham
                exec(
                    SA_DIR . 'spamassassin -p ' . SA_PREFS . ' ' . $learn_type . ' < ' . $list[$val]['path'] . ' 2>&1',
                    $output_array,
                    $retval
                );
                if (0 === $retval) {
                    // Command succeeded - update the database accordingly
                    if (isset($sql)) {
                        debug("Learner - running SQL: $sql");
                        dbquery($sql);
                    }
                    $status[] = __('spamassassin03') . ' ' . implode(', ', $output_array);
                    switch ($learn_type) {
                        case '-r':
                            $learn_type = 'spam';
                            break;
                        case '-k':
                            $learn_type = 'ham';
                            break;
                    }
                    audit_log(
                        sprintf(__('auditlogquareleased03', true) . ' ', $list[$val]['msgid']) . ' ' . $learn_type
                    );
                } else {
                    $status[] = __('spamerrorcode0103') . ' ' . $retval . __('spamerrorcode0203') . "\n" . implode(
                        "\n",
                        $output_array
                    );
                    global $error;
                    $error = true;
                }
            } else {
                // Only sa-learn required
                $max_size_option = '';
                if (defined('SA_MAXSIZE') && is_int(SA_MAXSIZE) && SA_MAXSIZE >= 0) {
                    $max_size_option = ' --max-size ' . SA_MAXSIZE;
                }

                exec(
                    SA_DIR . 'sa-learn -p ' . SA_PREFS . ' --' . $learn_type . ' --file ' . $list[$val]['path'] . $max_size_option . ' 2>&1',
                    $output_array,
                    $retval
                );

                if (0 === $retval) {
                    // Command succeeded - update the database accordingly
                    if (isset($sql)) {
                        debug("Learner - running SQL: $sql");
                        dbquery($sql);
                    }
                    $status[] = __('salearn03') . ' ' . implode(', ', $output_array);
                    audit_log(sprintf(__('auditlogspamtrained03', true), $list[$val]['msgid']) . ' ' . $learn_type);
                } else {
                    $status[] = __('salearnerror03') . ' ' . $retval . ' ' . __('salearnreturn03') . "\n" . implode(
                        "\n",
                        $output_array
                    );
                    global $error;
                    $error = true;
                }
            }
            if (!isset($error)) {
                if ('spam' === $learn_type) {
                    $numeric_type = 2;
                }
                if ('ham' === $learn_type) {
                    $numeric_type = 1;
                }
                if (isset($numeric_type)) {
                    $sql = "UPDATE `maillog` SET salearn = '$numeric_type' WHERE id = '" . safe_value($list[$val]['msgid']) . "'";
                    dbquery($sql);
                }
            }
        }

        return implode("\n", $status);
    }

    // Call by RPC
    debug('Calling quarantine_learn on ' . $list[0]['host'] . ' by XML-RPC');
    // $client = new xmlrpc_client(constant('RPC_RELATIVE_PATH').'/rpcserver.php',$list[0]['host'],80);
    // Convert input parameters
    $list_output = [];
    foreach ($list as $list_array) {
        $list_struct = [];
        foreach ($list_array as $key => $val) {
            $list_struct[$key] = new xmlrpcval($val);
        }
        $list_output[] = new xmlrpcval($list_struct, 'struct');
    }
    $num_output = [];
    foreach ($num as $key => $val) {
        $num_output[$key] = new xmlrpcval($val);
    }
    // Build input parameters
    $param1 = new xmlrpcval($list_output, 'array');
    $param2 = new xmlrpcval($num_output, 'array');
    $param3 = new xmlrpcval($type, 'string');
    $parameters = [$param1, $param2, $param3];
    $msg = new xmlrpcmsg('quarantine_learn', $parameters);
    $rsp = xmlrpc_wrapper($list[0]['host'], $msg); // $client->send($msg);
    if (0 === $rsp->faultCode()) {
        $response = php_xmlrpc_decode($rsp->value());
    } else {
        $response = 'XML-RPC Error: ' . $rsp->faultString();
    }

    return $response . ' (RPC)';
}

/**
 * @param bool|false  $rpc_only
 * @param string|null $global_filter
 *
 * @return string
 */
function quarantine_delete($list, $num, $rpc_only = false, $global_filter = null)
{
    if (!is_array($list) || !isset($list[0]['msgid'])) {
        return 'Invalid argument';
    }

    $new = quarantine_list_items($list[0]['msgid'], false, $global_filter);
    $list = &$new;

    // Enforce server-side security policy if running in an authenticated user session
    if (isset($_SESSION['user_type']) && !MessagePolicy::canDelete($list, $_SESSION['user_type'])) {
        audit_log(sprintf('Security violation: User %s denied delete for message %s', $_SESSION['user_type'], $list[0]['msgid']));
        global $error;
        $error = true;
        return 'Unauthorized';
    }

    if (!$rpc_only && is_local($list[0]['host'])) {
        $status = [];
        foreach ($num as $key => $val) {
            if (@unlink($list[$val]['path'])) {
                $status[] = 'Delete: deleted file ' . $list[$val]['path'];
                dbquery("UPDATE maillog SET quarantined=NULL WHERE id='" . $list[$val]['msgid'] . "'");
                audit_log(__('auditlogdelqua03', true) . ' ' . $list[$val]['path']);
            } else {
                $status[] = __('auditlogdelerror03') . ' ' . $list[$val]['path'];
                global $error;
                $error = true;
            }
        }

        return implode("\n", $status);
    }

    // Call by RPC
    debug('Calling quarantine_delete on ' . $list[0]['host'] . ' by XML-RPC');
    // $client = new xmlrpc_client(constant('RPC_RELATIVE_PATH').'/rpcserver.php',$list[0]['host'],80);
    // Convert input parameters
    $list_output = [];
    foreach ($list as $list_array) {
        $list_struct = [];
        foreach ($list_array as $key => $val) {
            $list_struct[$key] = new xmlrpcval($val);
        }
        $list_output[] = new xmlrpcval($list_struct, 'struct');
    }
    $num_output = [];
    foreach ($num as $key => $val) {
        $num_output[$key] = new xmlrpcval($val);
    }
    // Build input parameters
    $param1 = new xmlrpcval($list_output, 'array');
    $param2 = new xmlrpcval($num_output, 'array');
    $parameters = [$param1, $param2];
    $msg = new xmlrpcmsg('quarantine_delete', $parameters);
    $rsp = xmlrpc_wrapper($list[0]['host'], $msg); // $client->send($msg);
    if (0 === $rsp->faultCode()) {
        $response = php_xmlrpc_decode($rsp->value());
    } else {
        $response = 'XML-RPC Error: ' . $rsp->faultString();
    }

    return $response . ' (RPC)';
}

function fixMessageId($id)
{
    $mta = get_conf_var('mta');
    if (('postfix' === $mta) || ('msmail' === $mta)) {
        $id = str_replace('_', '.', $id);
    }

    return $id;
}

/**
 * @param string $action
 * @param string $user
 *
 * @return bool
 */
function audit_log($action, $user = 'unknown')
{
    $link = dbconn();
    if (AUDIT) {
        if (isset($_SESSION['myusername'])) {
            $user = $link->real_escape_string(stripslashes($_SESSION['myusername']));
        }

        $action = safe_value(stripslashes($action));

        $ip = null;
        if (isset($_SERVER['REMOTE_ADDR'])) {
            $ip = safe_value($_SERVER['REMOTE_ADDR']);
        }

        $ret = dbquery("INSERT INTO audit_log (user, ip_address, action) VALUES ('$user', '$ip', '$action')");
        if ($ret) {
            return true;
        }
    }

    return false;
}

/**
 * @return array|number
 */
function mailwatch_array_sum($array)
{
    if (!is_array($array)) {
        // Not an array
        return [];
    }

    return array_sum($array);
}

function read_ruleset_default($file)
{
    $fh = fopen($file, 'rb') or exit(__('diereadruleset03') . " ($file)");
    while (!feof($fh)) {
        $line = rtrim(fgets($fh, filesize($file)));
        if (preg_match('/(\S+)\s+(\S+)\s+(\S+)/', $line, $regs)) {
            if ('default' === strtolower($regs[2])) {
                // Check that it isn't another ruleset
                if (is_file($regs[3])) {
                    return read_ruleset_default($regs[3]);
                }

                return $regs[3];
            }
        }
    }

    return '';
}

/**
 * @return string|false
 */
function get_virus_conf($scanner)
{
    $fh = fopen(MS_CONFIG_DIR . 'virus.scanners.conf', 'rb');
    while (!feof($fh)) {
        $line = rtrim(fgets($fh, 1048576));
        if (preg_match("/(^[^#]\S+)\s+(\S+)\s+(\S+)/", $line, $regs)) {
            if ($regs[1] === $scanner) {
                fclose($fh);

                return $regs[2] . ' ' . $regs[3];
            }
        }
    }
    // Not found
    fclose($fh);

    return false;
}

/**
 * @return array
 */
function return_quarantine_dates()
{
    // If QUARANTINE_DAYS_TO_KEEP_NONSPAM is defined, use the larger of the two constants.
    // Otherwise, just use QUARANTINE_DAYS_TO_KEEP.
    $days = defined('QUARANTINE_DAYS_TO_KEEP_NONSPAM') && QUARANTINE_DAYS_TO_KEEP_NONSPAM > QUARANTINE_DAYS_TO_KEEP
        ? QUARANTINE_DAYS_TO_KEEP_NONSPAM
        : QUARANTINE_DAYS_TO_KEEP;

    $dates = [];
    $now = new DateTime();
    for ($d = 0; $d < $days; ++$d) {
        $date = clone $now;  // Clone is used to prevent modifying original DateTime
        $date->sub(new DateInterval("P{$d}D"));
        $dates[] = $date->format('Ymd');
    }

    return $dates;
}

/**
 * Shorten long virus report string while preserving the core signature name
 *
 * @param string $virus
 * @param int $maxLen
 * @return string
 */
function format_short_virus_name($virus, $maxLen = 22)
{
    $clean = trim((string)$virus);
    if ($clean === '' || $clean === '0') {
        return 'Infection';
    }

    // Extract inner signature if wrapped in Scanner (e.g. ClamAV (Eicar-Test-Signature / Win32.Trojan...))
    if (preg_match('/^[A-Za-z0-9_.-]+\s*\((.+)\)$/', $clean, $m)) {
        $clean = trim($m[1]);
    }

    // If MailScanner prefix e.g. MailScanner: Blocked dangerous executable (setup.exe)
    if (preg_match('/(?:blocked|dangerous|disallowed|found)\s+.*?\(([^)]+)\)/i', $clean, $m)) {
        $clean = trim($m[1]);
    } elseif (preg_match('/^MailScanner:\s*(.+)$/i', $clean, $m)) {
        $clean = trim($m[1]);
    }

    // If multiple signatures separated by slash, take primary signature
    if (strpos($clean, ' / ') !== false) {
        $parts = explode(' / ', $clean);
        $clean = trim($parts[0]);
    }

    if (mb_strlen($clean) > $maxLen) {
        $clean = mb_substr($clean, 0, $maxLen - 3) . '...';
    }

    return $clean;
}

/**
 * @param string $virus
 * @param bool $truncateOutput
 *
 * @return string
 */
function return_virus_link($virus, $truncateOutput = true)
{
    $rawVirus = trim((string)$virus);
    $fullVirus = htmlspecialchars($rawVirus, ENT_QUOTES, 'UTF-8');
    $shortVirus = htmlspecialchars(format_short_virus_name($rawVirus, 22), ENT_QUOTES, 'UTF-8');

    if (defined('VIRUS_INFO') && VIRUS_INFO !== false) {
        $link = sprintf(VIRUS_INFO, urlencode($rawVirus));

        return sprintf('<a href="%s" class="mw-threat-tooltip" title="%s" data-tooltip="%s">%s</a>', $link, $fullVirus, $fullVirus, $shortVirus);
    }

    return sprintf('<span class="mw-threat-tooltip" title="%s" data-tooltip="%s">%s</span>', $fullVirus, $fullVirus, $shortVirus);
}

/**
 * @return bool
 */
function is_rpc_client_allowed()
{
    // If no client address supplied
    if (!isset($_SERVER['REMOTE_ADDR']) || empty($_SERVER['REMOTE_ADDR'])) {
        return false;
    }
    // Get list of allowed clients
    if (defined('RPC_ALLOWED_CLIENTS') && (false === !RPC_ALLOWED_CLIENTS)) {
        // Read in space separated list
        $clients = explode(' ', constant('RPC_ALLOWED_CLIENTS'));
        // Validate each client type
        foreach ($clients as $client) {
            if ('allprivate' === $client && ip_in_range($_SERVER['REMOTE_ADDR'], false, 'private')) {
                return true;
            }
            if ('local24' === $client) {
                // Get machine IP address from the hostname
                $ip = gethostbyname(rtrim(gethostname()));
                // Change IP address to a /24 network
                $ipsplit = explode('.', $ip);
                $ipsplit[3] = '0';
                $ip = implode('.', $ipsplit);
                if (ip_in_range($_SERVER['REMOTE_ADDR'], "{$ip}/24")) {
                    return true;
                }
            }
            // All any others
            if (ip_in_range($_SERVER['REMOTE_ADDR'], $client)) {
                return true;
            }
            // Try hostname
            $iplookup = gethostbyname($client);
            if ($client !== $iplookup && ip_in_range($_SERVER['REMOTE_ADDR'], $iplookup)) {
                return true;
            }
        }

        // If all else fails
        return false;
    }

    return false;
}

/**
 * @return xmlrpcresp
 */
function xmlrpc_wrapper($host, $msg)
{
    $method = 'http';

    if ((isset($_SERVER['HTTPS']) && $_SERVER['HTTPS'] === 'on') || (defined('SSL_ONLY') && SSL_ONLY) || (defined('RPC_SSL') && RPC_SSL)) {
        $method = 'https';
        $port = defined('RPC_PORT') ? RPC_PORT : 443;
    } elseif (defined('RPC_PORT')) {
        $port = RPC_PORT;
    } else {
        $port = 80;
    }

    $client = new xmlrpc_client(constant('RPC_RELATIVE_PATH') . '/rpcserver.php', $host, $port);
    if (DEBUG) {
        $client->setDebug(1);
    }
    $client->setSSLVerifyPeer(0);
    $client->setSSLVerifyHost(0);

    return $client->send($msg, 0, $method);
}

function updateUserPasswordHash($user, $hash)
{
    $sqlCheckLenght = "SELECT CHARACTER_MAXIMUM_LENGTH AS passwordfieldlength FROM information_schema.columns WHERE column_name = 'password' AND table_name = 'users'";
    $passwordFiledLengthResult = dbquery($sqlCheckLenght);
    $passwordFiledLength = (int)database::mysqli_result($passwordFiledLengthResult, 0, 'passwordfieldlength');

    if ($passwordFiledLength < 255) {
        $sqlUpdateFieldLength = 'ALTER TABLE `users` CHANGE `password` `password` VARCHAR( 255 ) CHARACTER SET utf8 COLLATE utf8_unicode_ci NULL DEFAULT NULL';
        dbquery($sqlUpdateFieldLength);
        audit_log(sprintf(__('auditlogquareleased03', true) . ' ', $passwordFiledLength));
    }

    $sqlUpdateHash = "UPDATE `users` SET `password` = '$hash' WHERE `users`.`username` = '$user'";
    dbquery($sqlUpdateHash);
    audit_log(__('auditlogupdateuser03', true) . ' ' . $user);
}

/**
 * @param string $username username that should be checked if it exists
 *
 * @return bool true if user exists, else false
 */
function checkForExistingUser($username)
{
    $sqlQuery = "SELECT COUNT(username) AS counter FROM users WHERE username = '" . safe_value(stripslashes($username)) . "'";
    $row = dbquery($sqlQuery)->fetch_object();

    return $row->counter > 0;
}

/**
 * @return array
 */
function checkConfVariables()
{
    $needed = [
        'ALLOWED_TAGS',
        'AUDIT',
        'AUDIT_DAYS_TO_KEEP',
        'AUTO_RELEASE',
        'DATE_FORMAT',
        'DB_DSN',
        'DB_HOST',
        'DB_NAME',
        'DB_PASS',
        'DB_TYPE',
        'DB_USER',
        'DB_PORT',
        'DEBUG',
        'DISPLAY_IP',
        'DISTRIBUTED_SETUP',
        'DOMAINADMIN_CAN_RELEASE_DANGEROUS_CONTENTS',
        'DOMAINADMIN_CAN_SEE_DANGEROUS_CONTENTS',
        'FILTER_TO_ONLY',
        'FROMTO_MAXLEN',
        'HIDE_HIGH_SPAM',
        'HIDE_NON_SPAM',
        'HIDE_UNKNOWN',
        'IMAGES_DIR',
        'LANG',
        'LDAP_DN',
        'LDAP_EMAIL_FIELD',
        'LDAP_FILTER',
        'LDAP_HOST',
        'LDAP_MS_AD_COMPATIBILITY',
        'LDAP_PASS',
        'LDAP_PORT',
        'LDAP_PROTOCOL_VERSION',
        'LDAP_USER',
        'LDAP_USERNAME_FIELD',
        'LISTS',
        'MAIL_LOG',
        'MAILWATCH_HOME',
        'MAILWATCH_MAIL_HOST',
        'MAILWATCH_MAIL_PORT',
        'MAILWATCH_FROM_ADDR',
        'MAILWATCH_HOSTURL',
        'MAX_RESULTS',
        'MEMORY_LIMIT',
        'MS_CONFIG_DIR',
        'MS_EXECUTABLE_PATH',
        'MS_LIB_DIR',
        'MS_LOG',
        'MS_SHARE_DIR',
        'MSRE',
        'MSRE_RELOAD_INTERVAL',
        'MSRE_RULESET_DIR',
        'MW_LOGO',
        'PROXY_PASS',
        'PROXY_PORT',
        'PROXY_SERVER',
        'PROXY_TYPE',
        'PROXY_USER',
        'QUARANTINE_DAYS_TO_KEEP',
        'QUARANTINE_FILTERS_COMBINED',
        'QUARANTINE_MSG_BODY',
        'QUARANTINE_REPORT_DAYS',
        'QUARANTINE_REPORT_FROM_NAME',
        'QUARANTINE_REPORT_SUBJECT',
        'QUARANTINE_SENDMAIL_PATH',
        'QUARANTINE_SUBJECT',
        'QUARANTINE_USE_FLAG',
        'QUARANTINE_USE_SENDMAIL',
        'RECORD_DAYS_TO_KEEP',
        'RESOLVE_IP_ON_DISPLAY',
        'RPC_ALLOWED_CLIENTS',
        'RPC_ONLY',
        'RPC_RELATIVE_PATH',
        'SA_DIR',
        'SA_MAXSIZE',
        'SA_PREFS',
        'SA_RULES_DIR',
        'SHOW_DOC',
        'SHOW_MORE_INFO_ON_REPORT_GRAPH',
        'SHOW_SFVERSION',
        'SSL_ONLY',
        'STATUS_REFRESH',
        'STRIP_HTML',
        'SUBJECT_MAXLEN',
        'TEMP_DIR',
        'TIME_FORMAT',
        'TIME_ZONE',
        'USE_LDAP',
        'USE_PROXY',
        'VIRUS_INFO',
        'DISPLAY_VIRUS_REPORT',
    ];

    $obsolete = [
        'MS_LOGO',
        'QUARANTINE_MAIL_HOST',
        'QUARANTINE_MAIL_PORT',
        'QUARANTINE_FROM_ADDR',
        'QUARANTINE_REPORT_HOSTURL',
        'CACHE_DIR',
        'LDAP_SSL',
        'TTF_DIR',
    ];

    $optional = [
        'RPC_PORT' => ['description' => 'needed if RPC_ONLY mode is enabled'],
        'RPC_SSL' => ['description' => 'needed if RPC_ONLY mode is enabled'],
        'RPC_REMOTE_SERVER' => ['description' => 'needed to show number of mails in postfix queues on remote server (RPC)'],
        'VIRUS_REGEX' => ['description' => 'needed in distributed setup'],
        'LDAP_BIND_PREFIX' => ['description' => 'needed when using LDAP authentication'],
        'LDAP_BIND_SUFFIX' => ['description' => 'needed when using LDAP authentication'],
        'EXIM_QUEUE_IN' => ['description' => 'needed only if using Exim as MTA'],
        'EXIM_QUEUE_OUT' => ['description' => 'needed only if using Exim as MTA'],
        'PWD_RESET_FROM_NAME' => ['description' => 'needed if Password Reset feature is enabled'],
        'PWD_RESET_FROM_ADDRESS' => ['description' => 'needed if Password Reset feature is enabled'],
        'MAILQ' => ['description' => 'needed when using Exim or Sendmail to display the inbound/outbound mail queue lengths'],
        'MAIL_SENDER' => ['description' => 'needed if you use Exim or Sendmail Queue'],
        'SESSION_NAME' => ['description' => 'needed if experiencing session conflicts'],
        'SENDMAIL_QUEUE_IN' => ['description' => 'needed only if using Sendmail as MTA'],
        'SENDMAIL_QUEUE_OUT' => ['description' => 'needed only if using Sendmail as MTA'],
        'USER_SELECTABLE_LANG' => ['description' => 'comma separated list of codes for languages the users can use eg. "de,en,fr,it,ja,nl,pt_br"'],
        'MAILWATCH_SMTP_HOSTNAME' => ['description' => 'needed only if you use a remote SMTP server to send MailWatch emails'],
        'SESSION_TIMEOUT' => ['description' => 'needed if you want to override the default session timeout'],
        'STATUSGRAPH_INTERVAL' => ['description' => 'to change the interval of the status chart (default 60 minutes)'],
        'ALLOW_NO_USER_DOMAIN' => ['description' => 'allow usernames not in mail format for domain admins and regular users'],
        'ENABLE_SUPER_DOMAIN_ADMINS' => ['description' => 'allows domain admins to change domain admins from the same domain'],
        'USE_IMAP' => ['description' => 'use IMAP for user authentication'],
        'IMAP_HOST' => ['description' => 'IMAP host to be used for user authentication'],
        'IMAP_AUTOCREATE_VALID_USER' => ['description' => 'enable to autorcreate user from valid imap login'],
        'MAXMIND_LICENSE_KEY' => ['description' => 'needed to download MaxMind GeoLite2 data'],
        'MAXMIND_ACCOUNT_ID' => ['description' => 'needed to download MaxMind GeoLite2 data'],
        'QUARANTINE_DAYS_TO_KEEP_NONSPAM' => ['description' => 'to have quarantine keeping days independently configured for nonspam mails'],
    ];

    $results = [];
    $neededMissing = [];
    foreach ($needed as $item) {
        if (!defined($item)) {
            $neededMissing[] = $item;
        }
    }
    $results['needed']['count'] = count($neededMissing);
    $results['needed']['list'] = $neededMissing;

    $obsoleteStillPresent = [];
    foreach ($obsolete as $item) {
        if (defined($item)) {
            $obsoleteStillPresent[] = $item;
        }
    }
    $results['obsolete']['count'] = count($obsoleteStillPresent);
    $results['obsolete']['list'] = $obsoleteStillPresent;

    $optionalMissing = [];
    foreach ($optional as $key => $item) {
        if (!defined($key)) {
            $optionalMissing[$key] = $item;
        }
    }
    $results['optional']['count'] = count($optionalMissing);
    $results['optional']['list'] = $optionalMissing;

    return $results;
}

/**
 * @param int $lenght
 *
 * @return string
 *
 * @throws Exception
 */
function get_random_string($lenght)
{
    if (function_exists('random_bytes')) {
        return bin2hex(random_bytes($lenght));
    }

    if (function_exists('mcrypt_create_iv')) {
        $random = mcrypt_create_iv($lenght, MCRYPT_DEV_URANDOM);
        if (false !== $random) {
            return bin2hex($random);
        }
    }

    if (DIRECTORY_SEPARATOR === '/' && @is_readable('/dev/urandom')) {
        // On unix system and if /dev/urandom is readable
        $handle = fopen('/dev/urandom', 'rb');
        $random = fread($handle, $lenght);
        fclose($handle);

        return bin2hex($random);
    }

    if (function_exists('openssl_random_pseudo_bytes')) {
        $random = openssl_random_pseudo_bytes($lenght);
        if (false !== $random) {
            return bin2hex($random);
        }
    }

    // if none of the above three secure functions are enabled use a pseudorandom string generator
    // note to sysadmin: check your php installation if the following code is executed and make your system secure!
    $random = '';
    $keyspace = '0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ';
    $max = mb_strlen($keyspace, '8bit') - 1;
    for ($i = 0; $i < $lenght; ++$i) {
        $random .= $keyspace[mt_rand(0, $max)];
    }

    return $random;
}

/**
 * @param string $email
 * @param string $html
 * @param string $text
 * @param string $subject
 * @param bool   $pwdreset
 */
function send_email($email, $html, $text, $subject, $pwdreset = false)
{
    $mime = new Mail_mime("\n");
    if (true === $pwdreset && (defined('PWD_RESET_FROM_NAME') && defined('PWD_RESET_FROM_ADDRESS') && PWD_RESET_FROM_NAME !== '' && PWD_RESET_FROM_ADDRESS !== '')) {
        $sender = PWD_RESET_FROM_NAME . '<' . PWD_RESET_FROM_ADDRESS . '>';
    } else {
        $sender = QUARANTINE_REPORT_FROM_NAME . ' <' . MAILWATCH_FROM_ADDR . '>';
    }
    $hdrs = [
        'From' => $sender,
        'To' => $email,
        'Subject' => $subject,
        'Date' => date('r'),
    ];
    $mime_params = [
        'text_encoding' => '7bit',
        'text_charset' => 'UTF-8',
        'html_charset' => 'UTF-8',
        'head_charset' => 'UTF-8',
    ];
    $mime->addHTMLImage(MAILWATCH_HOME . '/' . IMAGES_DIR . MW_LOGO, 'image/png', MW_LOGO, true);
    $mime->setTXTBody($text);
    $mime->setHTMLBody($html);
    $body = $mime->get($mime_params);
    $hdrs = $mime->headers($hdrs);
    $mail_param = ['host' => MAILWATCH_MAIL_HOST, 'port' => MAILWATCH_MAIL_PORT];
    if (defined('MAILWATCH_SMTP_HOSTNAME')) {
        $mail_param['localhost'] = MAILWATCH_SMTP_HOSTNAME;
    }
    $mail = new Mail_smtp($mail_param);

    return $mail->send($email, $hdrs, $body);
}

/**
 * @param bool|string $net
 * @param bool|string $privateLocal
 *
 * @return bool
 */
function ip_in_range($ip, $net = false, $privateLocal = false)
{
    require_once __DIR__ . '/lib/IPSet.php';
    if ('private' === $privateLocal) {
        $privateIPSet = new \IPSet\IPSet([
            '10.0.0.0/8',
            '172.16.0.0/12',
            '192.168.0.0/16',
            'fc00::/7',
            'fe80::/10',
        ]);

        return $privateIPSet->match($ip);
    }

    if ('local' === $privateLocal) {
        $localIPSet = new \IPSet\IPSet([
            '127.0.0.0/8',
            '::1',
        ]);

        return $localIPSet->match($ip);
    }

    if (false === $privateLocal && false !== $net) {
        $network = new \IPSet\IPSet([
            $net,
        ]);

        return $network->match($ip);
    }

    // return false to fail gracefully
    return false;
}

/**
 * @param string|int|float $input
 * @param string $type
 *
 * @return string|false
 */
function deepSanitizeInput($input, $type)
{
    switch ($type) {
        case 'email':
            $string = filter_var($input, FILTER_SANITIZE_EMAIL);
            $string = sanitizeInput($string);
            $string = safe_value($string);

            return $string;
        case 'url':
            $string = filter_var($input, FILTER_SANITIZE_URL);
            $string = sanitizeInput($string);
            $string = htmlentities($string);
            $string = safe_value($string);

            return $string;
        case 'num':
            $string = filter_var($input, FILTER_SANITIZE_NUMBER_INT);
            $string = sanitizeInput($string);
            $string = safe_value($string);

            return $string;
        case 'float':
            $string = filter_var($input, FILTER_SANITIZE_NUMBER_FLOAT, FILTER_FLAG_ALLOW_FRACTION);
            $string = sanitizeInput($string);
            $string = safe_value($string);

            return $string;
        case 'string':
            $string = filter_var($input, FILTER_SANITIZE_STRING, FILTER_FLAG_STRIP_LOW | FILTER_FLAG_STRIP_BACKTICK);
            $string = sanitizeInput($string);
            $string = safe_value($string);

            return $string;
        default:
            return false;
    }
}

/**
 * @param string|int|float|bool $input
 * @param string $type
 *
 * @return bool
 */
function validateInput($input, $type)
{
    switch ($type) {
        case 'email':
            if (filter_var(stripslashes($input), FILTER_VALIDATE_EMAIL)) {
                return true;
            }
            break;
        case 'user':
            if (filter_var(stripslashes($input), FILTER_VALIDATE_EMAIL)) {
                return true;
            } elseif (preg_match('/^[\p{L}\p{M}\p{N}\&~!@$%^*=_:.\/+-\\\\\']{1,256}$/u', stripslashes($input))) {
                return true;
            }
            break;
        case 'general':
            if (preg_match('/^[\p{L}\p{M}\p{N}\p{Z}\p{P}\p{S}]{1,256}$/u', $input)) {
                return true;
            }
            break;
        case 'yn':
            if (preg_match('/^[YNyn]$/', $input)) {
                return true;
            }
            break;
        case 'quardir':
            if (preg_match('/^[0-9]{8}$/', $input)) {
                return true;
            }
            break;
        case 'num':
            if (preg_match('/^[0-9]{1,256}$/', $input)) {
                return true;
            }
            break;
        case 'float':
            if (is_float(filter_var($input, FILTER_VALIDATE_FLOAT))) {
                return true;
            }
            break;
        case 'orderby':
            if (preg_match('/^(datetime|from_address|to_address|subject|size|sascore|clientip)$/', $input)) {
                return true;
            }
            break;
        case 'orderdir':
            if (preg_match('/^[ad]$/', $input)) {
                return true;
            }
            break;
        case 'msgid':
            if (preg_match('/^[0-9a-zA-Z._-]{4,64}$/', $input)) {
                return true;
            }
            break;
        case 'urltype':
            if (preg_match('/^[hf]$/', $input)) {
                return true;
            }
            break;
        case 'host':
            if (preg_match('/^[\p{N}\p{L}\p{M}.:-]{2,256}$/u', $input)) {
                return true;
            }
            break;
        case 'list':
            if (preg_match('/^[wb]$/', $input)) {
                return true;
            }
            break;
        case 'listsubmit':
            if (preg_match('/^(add|delete|bulk_delete|fix_patterns)$/', $input)) {
                return true;
            }
            break;
        case 'releasetoken':
            if (preg_match('/^[0-9A-Fa-f]{20}$/', $input)) {
                return true;
            }
            break;
        case 'resetid':
            if (preg_match('/^[0-9A-Za-z]{32}$/', $input)) {
                return true;
            }
            break;
        case 'mailq':
            if (preg_match('/^(inq|outq)$/', $input)) {
                return true;
            }
            break;
        case 'salearnops':
            if (preg_match('/^(spam|ham|forget|report|revoke)$/', $input)) {
                return true;
            }
            break;
        case 'file':
            if (preg_match('/^[A-Za-z0-9._-]{2,256}$/', $input)) {
                return true;
            }
            break;
        case 'date':
            if (preg_match('/^[0-9]{4}-[0-9]{2}-[0-9]{2}$/', $input)) {
                return true;
            }
            break;
        case 'alnum':
            if (preg_match('/^[0-9A-Za-z]{1,256}$/', $input)) {
                return true;
            }
            break;
        case 'ip':
            if (filter_var($input, FILTER_VALIDATE_IP)) {
                return true;
            }
            break;
        case 'action':
            if (preg_match('/^(new|edit|delete|filters|logout)$/', $input)) {
                return true;
            }
            break;
        case 'type':
            if (preg_match('/^[UDA]$/', $input)) {
                return true;
            }
            break;
        case 'mimepart':
            if (preg_match('/^[0-9.]{1,10}$/', $input)) {
                return true;
            }
            break;
        case 'loginerror':
            if (preg_match('/^(baduser|emptypassword|timeout|pagetimeout|banned|badcaptcha|privilege_changed)$/', $input)) {
                return true;
            }
            break;
        case 'timeout':
            if (preg_match('/^[0-9]{1,5}$/', $input)) {
                return true;
            }
            break;
        case 'maxmind':
            if (preg_match('/^([0-9A-Za-z]{12}|[0-9A-Za-z]{16}|[0-9A-Za-z_]{40})$/', $input)) {
                return true;
            }
            break;
        default:
            return false;
    }

    return false;
}

/**
 * @return string
 *
 * @throws Exception
 */
function generateToken()
{
    $tokenLenght = 32;

    return get_random_string($tokenLenght);
}

/**
 * @param string $token
 *
 * @return bool
 */
function checkToken($token)
{
    if (!isset($_SESSION['token'])) {
        return false;
    }

    return $_SESSION['token'] === deepSanitizeInput($token, 'url');
}

/**
 * @param string $formstring
 *
 * @return string
 */
function generateFormToken($formstring)
{
    if (!isset($_SESSION['token'])) {
        header('Location: login.php?error=pagetimeout');
        exit;
    }
    if (!isset($_SESSION['formtoken'])) {
        $_SESSION['formtoken'] = generateToken();
    }

    return hash_hmac('sha256', $formstring . $_SESSION['token'], $_SESSION['formtoken']);
}

/**
 * @param string $formstring
 * @param string $formtoken
 *
 * @return bool
 */
function checkFormToken($formstring, $formtoken)
{
    if (!isset($_SESSION['token'], $_SESSION['formtoken'])) {
        return false;
    }
    $calc = hash_hmac('sha256', $formstring . $_SESSION['token'], $_SESSION['formtoken']);

    return $calc === deepSanitizeInput($formtoken, 'url');
}

/**
 * Checks if the passed language code is allowed to be used for the users.
 *
 * @param string $langCode
 *
 * @return bool
 */
function checkLangCode($langCode)
{
    $validLang = explode(',', USER_SELECTABLE_LANG);
    $found = array_search($langCode, $validLang);
    if (false === $found || null === $found) {
        audit_log(sprintf(__('auditundefinedlang12', true), $langCode));

        return false;
    }

    return true;
}

/**
 * Updates the user login expiry.
 *
 * @param string $myusername
 *
 * @return bool|mysqli_result
 */
function updateLoginExpiry($myusername)
{
    SessionGuard::resetCache();
    $user = SessionGuard::getUserRecord($myusername);
    if (!$user) {
        return false;
    }
    SessionGuard::updateExpiry($myusername, $user);
    return true;
}

/**
 * Checks the user login expiry against the current time, if enabled
 * Returns true if expired.
 *
 * @param string $myusername
 *
 * @return bool
 */
function checkLoginExpiry($myusername)
{
    $user = SessionGuard::getUserRecord($myusername);
    if (!$user) {
        // User no longer exists
        return true;
    }

    $login_expiry = $user['login_expiry'] ?? null;

    if ('-1' === (string)$login_expiry) {
        // User administratively logged out
        return true;
    }

    if ('0' === (string)$login_expiry) {
        // Login never expires, so just return false
        return false;
    }

    if ((int)$login_expiry > time()) {
        // User is active
        return false;
    }

    // User has timed out
    return true;
}

/**
 * Checks for a privilege change, returns true if changed.
 *
 * @param string $myusername
 *
 * @return bool
 */
function checkPrivilegeChange($myusername)
{
    $user = SessionGuard::getUserRecord($myusername);
    if (!$user) {
        // Something went wrong, or user does not exist
        return true;
    }

    $user_type = $user['type'] ?? '';

    if (isset($_SESSION['user_type']) && $_SESSION['user_type'] !== $user_type) {
        // Privilege change detected
        return true;
    }

    return false;
}

function printTrafficGraph()
{
    require_once __DIR__ . '/graphgenerator.inc.php';

    $graphInterval = (defined('STATUSGRAPH_INTERVAL') ? STATUSGRAPH_INTERVAL : 60);

    echo '<div class="header-card">' . "\n";
    if ($graphInterval <= 60) {
        echo '  <div class="widget-header"><span class="widget-icon">📊</span> ' . __('trafficgraph03') . '</div>' . "\n";
    } else {
        echo '  <div class="widget-header"><span class="widget-icon">📊</span> ' . sprintf(__('trafficgraphmore03'), $graphInterval / 60) . '</div>' . "\n";
    }
    echo '  <div class="card-content card-chart-content">' . "\n";

    $graphgenerator = new GraphGenerator();
    $graphgenerator->sqlQuery = '
      SELECT
       timestamp AS xaxis,
       1 as total_mail,
       CASE WHEN ' . MailWatchMetrics::sqlBadContent() . ' OR ' . MailWatchMetrics::sqlVirus() . ' THEN 1 ELSE 0 END AS total_virus,
       CASE WHEN ' . MailWatchMetrics::sqlSpam() . ' THEN 1 ELSE 0 END AS total_spam
      FROM
       maillog
     WHERE
      1=1
     AND
      timestamp BETWEEN (NOW() - INTERVAL ' . $graphInterval . ' MINUTE) AND NOW()
     ORDER BY
      timestamp DESC
    ';

    $graphgenerator->sqlColumns = [
        'xaxis',
        'total_mail',
        'total_virus',
        'total_spam',
    ];
    $graphgenerator->valueConversion = [
        'xaxis' => 'generatetimescale',
        'total_mail' => 'timescale',
        'total_virus' => 'timescale',
        'total_spam' => 'timescale',
    ];
    $graphgenerator->graphColumns = [
        'labelColumn' => 'time',
        'dataLabels' => [
            [__('barvirus03'), __('barspam03'), __('barmail03')],
        ],
        'dataNumericColumns' => [
            ['total_virusconv', 'total_spamconv', 'total_mailconv'],
        ],
        'dataFormattedColumns' => [
            ['total_virusconv', 'total_spamconv', 'total_mailconv'],
        ],
        'options' => [
            'responsive' => 'true',
            'maintainAspectRatio' => 'false',
        ],
        'tooltips' => [
            'mode' => 'index',
            'intersect' => 'false',
        ],
        'xAxeDescription' => '',
        'yAxeDescriptions' => [
            '',
        ],
        'fillBelowLine' => ['true'],
    ];
    $graphgenerator->types = [
        ['line', 'line', 'line'],
    ];
    $graphgenerator->graphTitle = '';
    $graphgenerator->settings['timeInterval'] = 'PT' . $graphInterval . 'M';
    $graphgenerator->settings['timeScale'] = 'PT1M';
    $graphgenerator->settings['timeGroupFormat'] = 'Y-m-dTH:i:00';
    $graphgenerator->settings['timeFormat'] = 'H:i';

    $graphgenerator->settings['maxTicks'] = 6;
    $graphgenerator->settings['plainGraph'] = true;
    $graphgenerator->settings['drawLines'] = true;
    $graphgenerator->settings['chartId'] = 'trafficgraph';
    $graphgenerator->settings['ignoreEmptyResult'] = true;
    $graphgenerator->settings['colors'] = [['virusColor', 'spamColor', 'mailColor']];
    $graphgenerator->printTable = false;
    $graphgenerator->printLineGraph();

    echo '  </div>' . "\n";
    echo '</div>' . "\n";
}

/**
 * @param string $report virus report message
 *
 * @return string|null
 */
function getVirus($report)
{
    $match = null;
    if (defined('VIRUS_REGEX')) {
        preg_match(VIRUS_REGEX, $report, $match);
    } else {
        $scanners = explode(' ', get_conf_var('VirusScanners'));
        foreach ($scanners as $scanner) {
            $scannerRegex = getVirusRegex($scanner);
            if (null === $scannerRegex || '' === $scannerRegex) {
                error_log('Could not find regex for virus scanner ' . $scanner);
                continue;
            }
            if (1 === preg_match($scannerRegex, $report, $match)) {
                break;
            }
        }
    }
    if (isset($match['virus'])) {
        return $match['virus'];
    }

    return $report;
}

/**
 * @param string $myusername contains username (or empty) used for login attempt
 */
function logFailedLogin($myusername = '')
{
    $ip = getHTTPClientIP();
    if (is_client_ip_whitelisted($ip)) {
        return;
    }
    error_log('MailWatch failed login attempt from: [' . $ip . '] for User: ' . $myusername);
}

/**
 * @return string HTTP client IP Address
 */
function getHTTPClientIP()
{
    $remote_addr = isset($_SERVER['REMOTE_ADDR']) ? $_SERVER['REMOTE_ADDR'] : '127.0.0.1';

    if (defined('TRUSTED_PROXIES') && !empty(TRUSTED_PROXIES)) {
        if (defined('PROXY_HEADER') && (!isset($_SERVER[PROXY_HEADER]) || empty($_SERVER[PROXY_HEADER]))) {
            return $remote_addr;
        }

        // check if remote_addr is a trusted proxy:
        if (!in_array($remote_addr, TRUSTED_PROXIES)) {
            return $remote_addr;
        }

        // remove all trusted proxies from header
        $ips = explode(',', $_SERVER[PROXY_HEADER]);
        $ips = array_map('trim', $ips);
        $ips = array_diff($ips, TRUSTED_PROXIES);

        if (empty($ips)) {
            return $remote_addr;
        }

        // the last entry should be the real client ip
        return array_pop($ips);
    } else {
        return $remote_addr;
    }
}

/**
 * Parse SPF, DKIM, and DMARC authentication results from email headers and spam report
 *
 * @param string $headers
 * @param string $spamreport
 * @param string $clientip
 * @param string $fromAddress
 * @param string $fromDomain
 *
 * @return array
 */
function parse_email_auth_results($headers = '', $spamreport = '', $clientip = '', $fromAddress = '', $fromDomain = '')
{
    $spfStatus = null;
    $spfIp = !empty($clientip) ? $clientip : '';
    $dkimStatus = null;
    $dkimDomain = !empty($fromDomain) ? $fromDomain : '';
    $dmarcStatus = null;

    if (empty($dkimDomain) && !empty($fromAddress) && false !== strpos($fromAddress, '@')) {
        $dkimDomain = substr(strrchr($fromAddress, '@'), 1);
    }

    // Extract DKIM signing domain metadata from DKIM-Signature header if present (never implies PASS)
    if (!empty($headers) && preg_match('/(?:^|\r?\n)DKIM-Signature:.*?\bd=([a-zA-Z0-9.-]+)/is', $headers, $mDkimSig)) {
        $dkimDomain = $mDkimSig[1];
    }

    // 1. Primary trusted source: local SpamAssassin spamreport rules evaluated by MailScanner
    if (!empty($spamreport)) {
        if (preg_match('/\b(T_)?SPF_PASS\b/i', $spamreport)) {
            $spfStatus = 'PASS';
        } elseif (preg_match('/\bSPF_FAIL\b/i', $spamreport) || preg_match('/\bSPF_HELO_FAIL\b/i', $spamreport)) {
            $spfStatus = 'FAIL';
        } elseif (preg_match('/\bSPF_SOFTFAIL\b/i', $spamreport) || preg_match('/\bSPF_HELO_SOFTFAIL\b/i', $spamreport)) {
            $spfStatus = 'SOFTFAIL';
        } elseif (preg_match('/\bSPF_NEUTRAL\b/i', $spamreport) || preg_match('/\bSPF_HELO_NEUTRAL\b/i', $spamreport)) {
            $spfStatus = 'NEUTRAL';
        } elseif (preg_match('/\b(T_)?SPF_PERMERROR\b/i', $spamreport)) {
            $spfStatus = 'PERMERROR';
        } elseif (preg_match('/\b(T_)?SPF_TEMPERROR\b/i', $spamreport)) {
            $spfStatus = 'TEMPERROR';
        } elseif (preg_match('/\bSPF_NONE\b/i', $spamreport)) {
            $spfStatus = 'NONE';
        }

        if (preg_match('/\bDKIM_VALID(_AU|_EF)?\b/i', $spamreport)) {
            $dkimStatus = 'PASS';
        } elseif (preg_match('/\bDKIM_INVALID\b/i', $spamreport)) {
            $dkimStatus = 'FAIL';
        } elseif (preg_match('/\bDKIM_SIGNED\b/i', $spamreport)) {
            $dkimStatus = 'NEUTRAL';
        }

        if (preg_match('/\bDMARC_PASS\b/i', $spamreport)) {
            $dmarcStatus = 'PASS';
        } elseif (preg_match('/\b(DMARC_FAIL|DMARC_REJECT|DMARC_QUAR)\b/i', $spamreport)) {
            $dmarcStatus = 'FAIL';
        } elseif (preg_match('/\b(DMARC_NONE|DMARC_MISSING)\b/i', $spamreport)) {
            $dmarcStatus = 'NONE';
        }
    }

    // Determine trusted local authserv-id candidates to avoid trusting spoofed external Authentication-Results
    $trustedHosts = [];
    if (defined('AUTHSERV_ID') && trim((string)AUTHSERV_ID) !== '') {
        foreach (explode(',', (string)AUTHSERV_ID) as $cfgHost) {
            $cfgHost = strtolower(trim($cfgHost));
            if ($cfgHost !== '') {
                $trustedHosts[] = $cfgHost;
            }
        }
    }
    $sysHost = gethostname();
    if (!empty($sysHost)) {
        $trustedHosts[] = strtolower($sysHost);
    }
    if (!empty($_SERVER['SERVER_NAME'])) {
        $trustedHosts[] = strtolower($_SERVER['SERVER_NAME']);
    }
    if (!empty($headers) && preg_match('/(?:^|\r?\n)Received:\s+from\s+[^\r\n]+?\s+by\s+([a-zA-Z0-9.-]+)/is', $headers, $mRecBy)) {
        $trustedHosts[] = strtolower($mRecBy[1]);
    }
    $trustedHosts = array_values(array_unique(array_filter($trustedHosts)));

    // 2. Check Authentication-Results header (RFC 8601) only from trusted local authserv-id
    if (!empty($headers) && preg_match_all('/(?:^|\r?\n)Authentication-Results:\s*([^;\r\n]+);(.*?)(?=\r?\n[^\s]|$)/is', $headers, $mAuthAll, PREG_SET_ORDER)) {
        foreach ($mAuthAll as $mAuth) {
            $authServField = trim($mAuth[1]);
            $authServId = strtolower(preg_replace('/\s*\(.*?\)\s*/', '', $authServField));
            $authServId = trim(explode(' ', $authServId)[0]);

            $isTrusted = empty($trustedHosts) || in_array($authServId, $trustedHosts, true);
            if (!$isTrusted) {
                foreach ($trustedHosts as $th) {
                    if ($authServId !== '' && (strpos($th, $authServId . '.') === 0 || strpos($authServId, $th . '.') === 0)) {
                        $isTrusted = true;
                        break;
                    }
                }
            }
            if (!$isTrusted) {
                continue;
            }

            $authBody = $mAuth[2];

            if (!$spfStatus && preg_match('/\bspf=([a-z]+)(?:\s*\(([^)]*)\))?/i', $authBody, $mSpf)) {
                $spfStatus = strtoupper($mSpf[1]);
                if (!empty($mSpf[2]) && preg_match('/(?:designates|IP is|ip=)\s*([0-9a-fA-F:.]+)/i', $mSpf[2], $mIp)) {
                    $spfIp = $mIp[1];
                }
            }

            if (!$dkimStatus && preg_match('/\bdkim=([a-z]+)/i', $authBody, $mDkim)) {
                $dkimStatus = strtoupper($mDkim[1]);
            }
            if (preg_match('/\bheader\.(?:d|i)=@?([a-zA-Z0-9.-]+)/i', $authBody, $mDomain)) {
                $dkimDomain = $mDomain[1];
            }

            if (!$dmarcStatus && preg_match('/\bdmarc=([a-z]+)/i', $authBody, $mDmarc)) {
                $dmarcStatus = strtoupper($mDmarc[1]);
            }
            if ($spfStatus && $dkimStatus && $dmarcStatus) {
                break;
            }
        }
    }

    // 3. Extract SPF IP metadata from topmost Received-SPF if present
    if (!empty($headers) && preg_match('/(?:^|\r?\n)Received-SPF:\s*([a-z]+)(?:\s*\(([^)]*)\))?(?:.*?client-ip=([0-9a-fA-F:.]+))?/is', $headers, $mRecSpf)) {
        if (!empty($mRecSpf[3])) {
            $spfIp = $mRecSpf[3];
        } elseif (!empty($mRecSpf[2]) && preg_match('/(?:designates|IP is|ip=)\s*([0-9a-fA-F:.]+)/i', $mRecSpf[2], $mIp)) {
            $spfIp = $mIp[1];
        }
    }

    // Safe defaults when no verification result is present (never assume PASS)
    if (!$spfStatus) {
        $spfStatus = 'NONE';
    }
    if (!$dkimStatus) {
        $dkimStatus = 'NONE';
    }
    if (!$dmarcStatus) {
        $dmarcStatus = 'NONE';
    }

    return [
        'spf' => [
            'status' => $spfStatus,
            'ip' => ($spfStatus !== 'NONE' && !empty($spfIp)) ? $spfIp : (!empty($clientip) ? $clientip : ''),
        ],
        'dkim' => [
            'status' => $dkimStatus,
            'domain' => ($dkimStatus !== 'NONE') ? $dkimDomain : '',
        ],
        'dmarc' => [
            'status' => $dmarcStatus,
        ],
    ];
}

/**
 * Format Gmail-style Authentication Status HTML
 *
 * @param string $type ('spf', 'dkim', 'dmarc')
 * @param array  $data
 *
 * @return string
 */
function format_email_auth_badge($type, $data)
{
    $learnMoreBase = 'https://support.google.com/mail/answer/180707?hl=en';
    $learnMoreLink = '<a href="' . $learnMoreBase . '#' . $type . '" target="_blank" rel="noopener noreferrer" class="auth-learn-link">Learn more</a>';

    $status = strtoupper($data['status'] ?? 'NONE');
    $pillClass = 'auth-pill-neutral';
    if ($status === 'PASS') {
        $pillClass = 'auth-pill-pass';
    } elseif (in_array($status, ['FAIL', 'PERMERROR', 'REJECT', 'QUARANTINE'], true)) {
        $pillClass = 'auth-pill-fail';
    } elseif (in_array($status, ['SOFTFAIL', 'TEMPERROR'], true)) {
        $pillClass = 'auth-pill-warn';
    }

    if ($type === 'spf') {
        $displayStatus = htmlspecialchars($status);
        $ipText = !empty($data['ip']) ? ' with IP <span class="auth-mono-val">' . htmlspecialchars($data['ip']) . '</span>' : '';

        return '<span class="gmail-auth-entry"><span class="auth-pill ' . $pillClass . '">' . $displayStatus . '</span>' . $ipText . ' ' . $learnMoreLink . '</span>';
    } elseif ($type === 'dkim') {
        $displayStatus = htmlspecialchars($status);
        $domainText = !empty($data['domain']) ? ' with domain <span class="auth-mono-val">' . htmlspecialchars($data['domain']) . '</span>' : '';

        return '<span class="gmail-auth-entry"><span class="auth-pill ' . $pillClass . '">' . $displayStatus . '</span>' . $domainText . ' ' . $learnMoreLink . '</span>';
    } elseif ($type === 'dmarc') {
        $displayStatus = htmlspecialchars($status);

        return '<span class="gmail-auth-entry"><span class="auth-pill ' . $pillClass . '">' . $displayStatus . '</span> ' . $learnMoreLink . '</span>';
    }

    return '';
}

/**
 * Check if an IP is within an IPv4 CIDR range (e.g. 192.168.0.0/16, 10.0.0.0/8)
 *
 * @param string $ip
 * @param string $range
 * @return bool
 */
function ip_in_cidr_ipv4($ip, $range)
{
    if (false === strpos($range, '/')) {
        return $ip === $range;
    }
    list($subnet, $bits) = explode('/', $range, 2);
    $ipLong = ip2long($ip);
    $subnetLong = ip2long($subnet);
    if (false === $ipLong || false === $subnetLong) {
        return false;
    }
    $mask = -1 << (32 - (int)$bits);
    $subnetLong &= $mask;
    return ($ipLong & $mask) === $subnetLong;
}

/**
 * Unfolds and parses raw RFC 5322 email headers into structured format.
 *
 * @param string $rawHeaders
 * @return array{headers: array<int, array{name: string, value: string}>, map: array<string, array<int, string>>}
 */
function parse_rfc_headers($rawHeaders)
{
    $headers = [];
    $map = [];
    if (empty($rawHeaders)) {
        return ['headers' => $headers, 'map' => $map];
    }

    $lines = preg_split("/\r?\n/", trim($rawHeaders));
    $unfolded = [];
    foreach ($lines as $line) {
        if (preg_match('/^\s+/', $line) && count($unfolded) > 0) {
            $unfolded[count($unfolded) - 1] .= ' ' . trim($line);
        } else {
            $unfolded[] = trim($line);
        }
    }

    foreach ($unfolded as $h) {
        if (preg_match('/^([A-Za-z0-9_-]+):\s*(.*)$/', $h, $m)) {
            $name = $m[1];
            $value = $m[2];
            if (function_exists('decode_header')) {
                $decodedVal = decode_header($value);
            } elseif (function_exists('mb_decode_mimeheader')) {
                $decodedVal = mb_decode_mimeheader($value);
            } else {
                $decodedVal = $value;
            }
            $headers[] = ['name' => $name, 'value' => $decodedVal];
            $map[strtolower($name)][] = $decodedVal;
        }
    }

    return ['headers' => $headers, 'map' => $map];
}

/**
 * Parse Received: headers into chronological hops (from sender/client to destination gateway).
 *
 * @param array<int, string> $receivedList Received headers as they appeared in raw email (reverse chronological)
 * @return array<int, array>
 */
function parse_received_hops(array $receivedList)
{
    $chrono = array_reverse($receivedList);
    $hops = [];
    $prevTs = null;

    foreach ($chrono as $idx => $rawHop) {
        $hop = trim(preg_replace('/\s+/', ' ', $rawHop));

        // 1. Date-Time after last ';'
        $dateStr = '';
        $pos = strrpos($hop, ';');
        if ($pos !== false) {
            $datePart = trim(substr($hop, $pos + 1));
            $dateClean = trim(preg_replace('/\s*\([^)]*\)\s*/', ' ', $datePart));
            $ts = strtotime($dateClean);
            if ($ts !== false && $ts > 0) {
                $dateStr = date('Y-m-d H:i:s', $ts) . ' UTC';
            } else {
                $dateStr = $datePart;
                $ts = null;
            }
        } else {
            $ts = null;
        }

        // 2. Transit Delay
        $delaySec = null;
        $delayFormatted = '';
        if ($ts !== null && $prevTs !== null) {
            $delaySec = $ts - $prevTs;
            if ($delaySec >= 0) {
                if ($delaySec < 1) {
                    $delayFormatted = '< 1s';
                } elseif ($delaySec < 60) {
                    $delayFormatted = "+{$delaySec}s";
                } elseif ($delaySec < 3600) {
                    $m = floor($delaySec / 60);
                    $s = $delaySec % 60;
                    $delayFormatted = "+{$m}m {$s}s";
                } else {
                    $h = floor($delaySec / 3600);
                    $m = floor(($delaySec % 3600) / 60);
                    $delayFormatted = "+{$h}h {$m}m";
                }
            } else {
                $delayFormatted = '±0s (skew)';
            }
        }
        if ($ts !== null) {
            $prevTs = $ts;
        }

        // 3. From Host & IP
        $fromHost = '';
        $fromIp = '';
        if (preg_match('/\bfrom\s+([^\s;()]+)(?:\s+\(([^)]*)\))?/i', $hop, $mFrom)) {
            $fromHost = trim($mFrom[1], '[]');
            $extra = $mFrom[2] ?? '';
            if (preg_match('/\[([0-9a-fA-F:.]+)\]/', $extra . ' ' . $mFrom[1], $mIp)) {
                $fromIp = $mIp[1];
            } elseif (filter_var($fromHost, FILTER_VALIDATE_IP)) {
                $fromIp = $fromHost;
            }
        }

        // 4. By Host & MTA
        $byHost = '';
        $byMta = '';
        if (preg_match('/\bby\s+([^\s;()]+)(?:\s+\(([^)]*)\))?/i', $hop, $mBy)) {
            $byHost = trim($mBy[1], '[]');
            $byMta = trim($mBy[2] ?? '');
        }

        // 5. With Protocol
        $protocol = '';
        if (preg_match('/\bwith\s+([A-Za-z0-9_-]+)/i', $hop, $mWith)) {
            $protocol = strtoupper($mWith[1]);
        }

        // 6. TLS & Cipher
        $tls = '';
        $cipher = '';
        if (preg_match('/(?:using|version=)\s*(TLSv?[0-9._]+|SSLv?[0-9._]+)/i', $hop, $mTLS)) {
            $rawTls = $mTLS[1];
            if (preg_match('/TLS(?:v|_)?([0-9]+)[._]([0-9]+)/i', $rawTls, $mT)) {
                $tls = 'TLS ' . $mT[1] . '.' . $mT[2];
            } elseif (preg_match('/SSL(?:v|_)?([0-9]+)[._]([0-9]+)/i', $rawTls, $mS)) {
                $tls = 'SSL ' . $mS[1] . '.' . $mS[2];
            } else {
                $tls = strtoupper(str_replace('_', '.', $rawTls));
            }
        }
        if (preg_match('/(?:cipher[= ]\s*|with cipher\s+)([A-Za-z0-9_-]+)/i', $hop, $mCiph)) {
            $cipher = $mCiph[1];
        }

        // 7. GeoIP
        $geo = null;
        if (!empty($fromIp)) {
            $geo = return_geoip_data($fromIp);
        }

        $hops[] = [
            'hop_number' => $idx + 1,
            'from_host' => $fromHost,
            'from_ip' => $fromIp,
            'by_host' => $byHost,
            'by_mta' => $byMta,
            'protocol' => $protocol,
            'tls' => $tls,
            'cipher' => $cipher,
            'timestamp' => $ts,
            'date_str' => $dateStr,
            'delay_sec' => $delaySec,
            'delay_formatted' => $delayFormatted,
            'geo' => $geo,
            'raw' => $hop,
        ];
    }

    return $hops;
}

/**
 * Detect client MUA name, icon, and origin IP from headers and hops.
 *
 * @param array $map Lowercase header map
 * @param array $hops Chronological hops
 * @param string $fallbackIp Optional fallback client IP
 * @return array
 */
function detect_originating_client(array $map, array $hops = [], $fallbackIp = '')
{
    $userAgent = $map['user-agent'][0] ?? '';
    $xMailer = $map['x-mailer'][0] ?? '';
    $originIp = $map['x-originating-ip'][0] ?? ($map['x-sender-ip'][0] ?? ($map['x-client-ip'][0] ?? ''));
    if (!empty($originIp)) {
        $originIp = trim($originIp, "[] \t\r\n");
    }

    if (empty($originIp) && !empty($hops[0]['from_ip'])) {
        $originIp = $hops[0]['from_ip'];
    }
    if (empty($originIp) && !empty($fallbackIp)) {
        $originIp = $fallbackIp;
    }

    $clientRaw = !empty($userAgent) ? $userAgent : (!empty($xMailer) ? $xMailer : '');
    $clientName = '';
    $clientIcon = '✉️';
    $clientType = 'Standard MUA';

    if (!empty($clientRaw)) {
        if (stripos($clientRaw, 'Thunderbird') !== false) {
            $clientName = 'Mozilla Thunderbird';
            $clientIcon = '🦊';
            $clientType = 'Desktop Client';
        } elseif (stripos($clientRaw, 'Outlook') !== false || stripos($clientRaw, 'Microsoft') !== false) {
            $clientName = 'Microsoft Outlook';
            $clientIcon = '📧';
            $clientType = 'Desktop / Office 365';
        } elseif (stripos($clientRaw, 'Apple') !== false || stripos($clientRaw, 'iPhone') !== false || stripos($clientRaw, 'iPad') !== false || stripos($clientRaw, 'Mac OS') !== false) {
            $clientName = 'Apple Mail';
            $clientIcon = '🍎';
            $clientType = 'macOS / iOS Client';
        } elseif (stripos($clientRaw, 'Roundcube') !== false) {
            $clientName = 'Roundcube Webmail';
            $clientIcon = '🌐';
            $clientType = 'Webmail';
        } elseif (stripos($clientRaw, 'K-9') !== false || stripos($clientRaw, 'Android') !== false) {
            $clientName = 'Android / Mobile Mail';
            $clientIcon = '📱';
            $clientType = 'Mobile Client';
        } elseif (stripos($clientRaw, 'PHPMailer') !== false || stripos($clientRaw, 'SwiftMailer') !== false || stripos($clientRaw, 'Symfony') !== false || stripos($clientRaw, 'Python') !== false) {
            $clientName = 'Automated Application / Script';
            $clientIcon = '🤖';
            $clientType = 'Bot / API';
        } else {
            $clientName = htmlspecialchars(mb_strimwidth($clientRaw, 0, 40, '...'));
            $clientIcon = '💻';
            $clientType = 'MUA';
        }
    } else {
        $firstProtocol = $hops[0]['protocol'] ?? '';
        if (stripos($firstProtocol, 'ESMTPSA') !== false || stripos($firstProtocol, 'SMTPSA') !== false) {
            $clientName = 'Authenticated SMTP Client';
            $clientIcon = '👤';
            $clientType = 'Authenticated MUA';
        } elseif ($firstProtocol === 'HTTP') {
            $clientName = 'Webmail Client';
            $clientIcon = '🌐';
            $clientType = 'Web Interface';
        } else {
            $clientName = 'Direct SMTP MTA';
            $clientIcon = '🏢';
            $clientType = 'Mail Server';
        }
    }

    $geo = null;
    if (!empty($originIp)) {
        $geo = return_geoip_data($originIp);
    }

    return [
        'name' => $clientName,
        'raw' => $clientRaw,
        'icon' => $clientIcon,
        'type' => $clientType,
        'ip' => $originIp,
        'geo' => $geo,
    ];
}

/**
 * Render Interactive Message Headers with Delivery Flow Diagram and RAW tab.
 *
 * @param string $rawHeaders Full RFC 5322 raw headers
 * @param array $meta Message metadata (clientip, receivedby, from, to, subject, date, id)
 * @return string HTML
 */
function render_message_headers_view($rawHeaders, array $meta = [])
{
    $rawHeaders = trim((string)$rawHeaders);
    if (empty($rawHeaders)) {
        $synth = "Received: from " . strip_tags($meta['clientip'] ?? 'unknown') . " by " . strip_tags($meta['receivedby'] ?? 'unknown');
        if (!empty($meta['date'])) {
            $synth .= "; " . $meta['date'];
        }
        $synth .= "\n";
        $synth .= "From: " . strip_tags($meta['from'] ?? '') . "\n";
        $synth .= "To: " . strip_tags($meta['to'] ?? '') . "\n";
        $synth .= "Subject: " . strip_tags($meta['subject'] ?? '') . "\n";
        if (!empty($meta['date'])) {
            $synth .= "Date: " . strip_tags($meta['date']) . "\n";
        }
        if (!empty($meta['id'])) {
            $synth .= "Message-ID: <" . strip_tags($meta['id']) . ">\n";
        }
        $rawHeaders = $synth;
    }

    // MIME header decoding for raw view display
    $lines = explode("\n", $rawHeaders);
    $decodedLines = [];
    foreach ($lines as $line) {
        if (function_exists('decode_header')) {
            $decodedLines[] = decode_header($line);
        } elseif (function_exists('mb_decode_mimeheader')) {
            $decodedLines[] = mb_decode_mimeheader($line);
        } else {
            $decodedLines[] = $line;
        }
    }
    $fullDecoded = implode("\n", $decodedLines);

    $parsed = parse_rfc_headers($rawHeaders);
    $map = $parsed['map'];
    $hops = parse_received_hops($map['received'] ?? []);
    $client = detect_originating_client($map, $hops, $meta['clientip'] ?? '');

    // Overall transit time
    $totalTransitFormatted = '< 1s';
    if (count($hops) >= 2) {
        $firstTs = null;
        $lastTs = null;
        foreach ($hops as $h) {
            if ($h['timestamp'] !== null) {
                if ($firstTs === null) {
                    $firstTs = $h['timestamp'];
                }
                $lastTs = $h['timestamp'];
            }
        }
        if ($firstTs !== null && $lastTs !== null && $lastTs >= $firstTs) {
            $diff = $lastTs - $firstTs;
            if ($diff < 1) {
                $totalTransitFormatted = '< 1s';
            } elseif ($diff < 60) {
                $totalTransitFormatted = "{$diff}s";
            } elseif ($diff < 3600) {
                $m = floor($diff / 60);
                $s = $diff % 60;
                $totalTransitFormatted = "{$m}m {$s}s";
            } else {
                $h = floor($diff / 3600);
                $m = floor(($diff % 3600) / 60);
                $totalTransitFormatted = "{$h}h {$m}m";
            }
        }
    }

    // Determine security summary
    $hasTls = false;
    $primaryTls = 'Plain (No TLS)';
    foreach ($hops as $h) {
        if (!empty($h['tls'])) {
            $hasTls = true;
            $primaryTls = $h['tls'];
            break;
        }
    }

    ob_start();
    ?>
    <div class="msg-header-container">
        <!-- Header Toolbar & Tabs -->
        <div class="msg-header-toolbar">
            <div class="msg-header-tabs">
                <button type="button" class="msg-header-tab active" onclick="mwSwitchHeaderTab('diagram', this)">
                    <span class="icon">📊</span> <span>Delivery Flow &amp; Analysis</span>
                </button>
                <button type="button" class="msg-header-tab" onclick="mwSwitchHeaderTab('raw', this)">
                    <span class="icon">📄</span> <span>Raw Headers</span>
                </button>
            </div>
            <div class="msg-header-actions">
                <button type="button" class="btn-copy-headers" onclick="mwCopyRawHeaders(this)" title="Copy raw headers to clipboard">
                    <span>📋</span> <span>Copy Headers</span>
                </button>
            </div>
        </div>

        <!-- 1. DIAGRAM / FLOW VIEW (ACTIVE BY DEFAULT) -->
        <div id="msg-header-view-diagram" class="msg-header-view" style="display: block;">
            <!-- Summary Overview Cards -->
            <div class="msg-flow-summary-grid">
                <!-- Client Card -->
                <div class="msg-summary-card">
                    <div class="msg-summary-icon"><?php echo $client['icon']; ?></div>
                    <div class="msg-summary-info">
                        <div class="msg-summary-label">Sender Client / MUA</div>
                        <div class="msg-summary-value" title="<?php echo htmlspecialchars($client['name']); ?>">
                            <?php echo htmlspecialchars($client['name']); ?>
                        </div>
                        <div class="msg-summary-sub">
                            <?php echo htmlspecialchars($client['type']); ?>
                        </div>
                    </div>
                </div>

                <!-- Origin IP Card -->
                <div class="msg-summary-card">
                    <div class="msg-summary-icon">🌐</div>
                    <div class="msg-summary-info">
                        <div class="msg-summary-label">Originating IP</div>
                        <div class="msg-summary-value" title="<?php echo htmlspecialchars($client['ip'] ?: 'Unknown'); ?>">
                            <?php echo htmlspecialchars($client['ip'] ?: 'Unknown'); ?>
                        </div>
                        <div class="msg-summary-sub">
                            <?php
                            if (!empty($client['geo'])) {
                                echo format_country_flag($client['geo']['country_code'] ?? '', $client['geo']['country_name'] ?? '');
                                if (!empty($client['geo']['city'])) {
                                    echo ' (' . htmlspecialchars($client['geo']['city']) . ')';
                                }
                            } elseif (!empty($client['ip']) && (ip_in_range($client['ip'], false, 'private') || ip_in_range($client['ip'], false, 'local'))) {
                                echo '<span class="text-muted">LAN / Private Network</span>';
                            } else {
                                echo '<span class="text-muted">-</span>';
                            }
                            ?>
                        </div>
                    </div>
                </div>

                <!-- Delivery Hops & Transit Time -->
                <div class="msg-summary-card">
                    <div class="msg-summary-icon">⏱️</div>
                    <div class="msg-summary-info">
                        <div class="msg-summary-label">Transit Time</div>
                        <div class="msg-summary-value">
                            <?php echo htmlspecialchars($totalTransitFormatted); ?>
                        </div>
                        <div class="msg-summary-sub">
                            <?php echo count($hops); ?> relay hop<?php echo count($hops) === 1 ? '' : 's'; ?> detected
                        </div>
                    </div>
                </div>

                <!-- Security & Encryption -->
                <div class="msg-summary-card">
                    <div class="msg-summary-icon"><?php echo $hasTls ? '🔒' : '🔓'; ?></div>
                    <div class="msg-summary-info">
                        <div class="msg-summary-label">Security &amp; TLS</div>
                        <div class="msg-summary-value" style="color: <?php echo $hasTls ? '#15803d' : '#b45309'; ?>;">
                            <?php echo htmlspecialchars($primaryTls); ?>
                        </div>
                        <div class="msg-summary-sub">
                            <?php echo $hasTls ? 'Encrypted transmission' : 'Unencrypted hop(s)'; ?>
                        </div>
                    </div>
                </div>
            </div>

            <!-- Visual Flow Chain -->
            <div class="msg-flow-chain-wrap">
                <div class="msg-flow-chain-title">
                    <span>⚡ Delivery Path (Chronological Flow)</span>
                </div>

                <div class="msg-flow-chain">
                    <!-- Initial Step: Originating Sender -->
                    <div class="msg-flow-step">
                        <div class="msg-flow-bullet bullet-origin">1</div>
                        <div class="msg-flow-card">
                            <div class="msg-flow-card-header">
                                <span class="msg-flow-card-title">
                                    <span style="font-size: 15px;"><?php echo $client['icon']; ?></span>
                                    <span>Origin: <?php echo htmlspecialchars($client['name']); ?></span>
                                </span>
                                <span class="msg-flow-card-meta">
                                    <span class="msg-proto-badge">Submission</span>
                                </span>
                            </div>
                            <div class="msg-flow-details-grid">
                                <div class="msg-flow-row">
                                    <span class="msg-flow-label">Client IP:</span>
                                    <span class="msg-flow-val">
                                        <strong><?php echo htmlspecialchars($client['ip'] ?: 'Not recorded'); ?></strong>
                                        <?php if (!empty($client['geo'])): ?>
                                            &nbsp;<?php echo format_country_flag($client['geo']['country_code'] ?? '', $client['geo']['country_name'] ?? ''); ?>
                                            <?php if (!empty($client['geo']['asn_number'])): ?>
                                                &nbsp;<a href="https://ipinfo.io/AS<?php echo $client['geo']['asn_number']; ?>" target="_blank" rel="noopener noreferrer" class="badge-asn">AS<?php echo $client['geo']['asn_number']; ?></a>
                                            <?php endif; ?>
                                        <?php endif; ?>
                                    </span>
                                </div>
                                <?php if (!empty($client['raw']) && $client['raw'] !== $client['name']): ?>
                                <div class="msg-flow-row">
                                    <span class="msg-flow-label">User-Agent:</span>
                                    <span class="msg-flow-val text-muted" style="font-size: 11px;">
                                        <?php echo htmlspecialchars($client['raw']); ?>
                                    </span>
                                </div>
                                <?php endif; ?>
                            </div>
                        </div>
                    </div>

                    <!-- Hop by Hop Cards -->
                    <?php foreach ($hops as $idx => $h): ?>
                        <?php
                        $isLast = ($idx === count($hops) - 1);
                        $hopNum = $idx + 2;
                        $stepTitle = $isLast ? 'Local Delivery Gateway (eFa / MailScanner)' : ('Relay Hop #' . ($idx + 1));
                        if (!$isLast && !empty($h['by_host'])) {
                            $stepTitle .= ' &rarr; ' . htmlspecialchars($h['by_host']);
                        }
                        ?>
                        <div class="msg-flow-step">
                            <div class="msg-flow-bullet <?php echo $isLast ? 'bullet-gateway' : ''; ?>">
                                <?php echo $hopNum; ?>
                            </div>
                            <div class="msg-flow-card">
                                <div class="msg-flow-card-header">
                                    <span class="msg-flow-card-title">
                                        <span><?php echo $isLast ? '🛡️' : '🏢'; ?></span>
                                        <span><?php echo $stepTitle; ?></span>
                                    </span>
                                    <span class="msg-flow-card-meta">
                                        <?php if (!empty($h['delay_formatted'])): ?>
                                            <span class="msg-flow-transit-badge <?php echo (isset($h['delay_sec']) && $h['delay_sec'] > 60) ? 'delay-warn' : 'delay-fast'; ?>">
                                                ⏱ <?php echo htmlspecialchars($h['delay_formatted']); ?>
                                            </span>
                                        <?php endif; ?>
                                        <?php if (!empty($h['date_str'])): ?>
                                            <span class="msg-flow-time"><?php echo htmlspecialchars($h['date_str']); ?></span>
                                        <?php endif; ?>
                                    </span>
                                </div>

                                <div class="msg-flow-details-grid">
                                    <?php if (!empty($h['from_host']) || !empty($h['from_ip'])): ?>
                                    <div class="msg-flow-row">
                                        <span class="msg-flow-label">From:</span>
                                        <span class="msg-flow-val">
                                            <?php echo htmlspecialchars($h['from_host'] ?: '-'); ?>
                                            <?php if (!empty($h['from_ip'])): ?>
                                                <code style="background: #f1f5f9; padding: 1px 4px; border-radius: 3px; font-size: 11px;">[<?php echo htmlspecialchars($h['from_ip']); ?>]</code>
                                                <?php if (!empty($h['geo'])): ?>
                                                    &nbsp;<?php echo format_country_flag($h['geo']['country_code'] ?? '', $h['geo']['country_name'] ?? ''); ?>
                                                    <?php if (!empty($h['geo']['city'])): ?>
                                                        <span style="font-size: 10.5px; color: #64748b;">(<?php echo htmlspecialchars($h['geo']['city']); ?>)</span>
                                                    <?php endif; ?>
                                                    <?php if (!empty($h['geo']['asn_number'])): ?>
                                                        &nbsp;<a href="https://ipinfo.io/AS<?php echo $h['geo']['asn_number']; ?>" target="_blank" rel="noopener noreferrer" class="badge-asn">AS<?php echo $h['geo']['asn_number']; ?></a>
                                                    <?php endif; ?>
                                                <?php endif; ?>
                                            <?php endif; ?>
                                        </span>
                                    </div>
                                    <?php endif; ?>

                                    <?php if (!empty($h['by_host'])): ?>
                                    <div class="msg-flow-row">
                                        <span class="msg-flow-label">By:</span>
                                        <span class="msg-flow-val">
                                            <strong><?php echo htmlspecialchars($h['by_host']); ?></strong>
                                            <?php if (!empty($h['by_mta'])): ?>
                                                <span class="text-muted" style="font-size: 11px;">(<?php echo htmlspecialchars($h['by_mta']); ?>)</span>
                                            <?php endif; ?>
                                        </span>
                                    </div>
                                    <?php endif; ?>

                                    <div class="msg-flow-row">
                                        <span class="msg-flow-label">Protocol:</span>
                                        <span class="msg-flow-val">
                                            <?php if (!empty($h['protocol'])): ?>
                                                <span class="msg-proto-badge"><?php echo htmlspecialchars($h['protocol']); ?></span>
                                            <?php else: ?>
                                                <span class="msg-proto-badge">SMTP</span>
                                            <?php endif; ?>
                                            <?php if (!empty($h['tls'])): ?>
                                                &nbsp;<span class="msg-tls-badge">🔒 <?php echo htmlspecialchars($h['tls']); ?><?php echo !empty($h['cipher']) ? ' (' . htmlspecialchars($h['cipher']) . ')' : ''; ?></span>
                                            <?php else: ?>
                                                &nbsp;<span class="msg-proto-badge" style="color: #64748b;">🔓 Unencrypted</span>
                                            <?php endif; ?>
                                        </span>
                                    </div>
                                </div>
                            </div>
                        </div>
                    <?php endforeach; ?>
                </div>
            </div>
        </div>

        <!-- 2. RAW HEADERS VIEW (ACCESSIBLE VIA TAB) -->
        <div id="msg-header-view-raw" class="msg-header-view" style="display: none;">
            <div class="msg-flow-raw-wrap" data-raw="<?php echo htmlspecialchars($fullDecoded, ENT_QUOTES, 'UTF-8'); ?>"><?php echo htmlspecialchars($fullDecoded, ENT_QUOTES, 'UTF-8'); ?></div>
        </div>
    </div>

    <script type="text/javascript">
    if (typeof mwSwitchHeaderTab === 'undefined') {
        function mwSwitchHeaderTab(tabName, btn) {
            var container = btn.closest('.msg-header-container');
            if (!container) return;
            var tabs = container.querySelectorAll('.msg-header-tab');
            tabs.forEach(function(t) { t.classList.remove('active'); });
            btn.classList.add('active');
            var views = container.querySelectorAll('.msg-header-view');
            views.forEach(function(v) { v.style.display = 'none'; });
            var targetView = container.querySelector('#msg-header-view-' + tabName);
            if (targetView) {
                targetView.style.display = 'block';
            }
        }
    }
    if (typeof mwCopyRawHeaders === 'undefined') {
        function mwCopyRawHeaders(btn) {
            var container = btn.closest('.msg-header-container');
            if (!container) return;
            var rawBlock = container.querySelector('.msg-flow-raw-wrap');
            if (!rawBlock) return;
            var text = rawBlock.getAttribute('data-raw') || rawBlock.innerText || rawBlock.textContent;
            var oldHtml = btn.innerHTML;
            var onSuccess = function() {
                btn.innerHTML = '<span>✔</span> <span>Copied!</span>';
                btn.style.borderColor = '#16a34a';
                btn.style.color = '#16a34a';
                setTimeout(function() {
                    btn.innerHTML = oldHtml;
                    btn.style.borderColor = '';
                    btn.style.color = '';
                }, 2000);
            };
            if (navigator.clipboard && window.isSecureContext) {
                navigator.clipboard.writeText(text).then(onSuccess).catch(function() {
                    fallbackCopy(text, onSuccess);
                });
            } else {
                fallbackCopy(text, onSuccess);
            }
            function fallbackCopy(val, cb) {
                var ta = document.createElement('textarea');
                ta.value = val;
                ta.style.position = 'fixed';
                ta.style.opacity = '0';
                document.body.appendChild(ta);
                ta.focus();
                ta.select();
                try {
                    document.execCommand('copy');
                    cb();
                } catch (e) {}
                document.body.removeChild(ta);
            }
        }
    }
    </script>
    <?php
    return ob_get_clean();
}

/**
 * Ensure system_settings table exists and default values are seeded.
 *
 * @return void
 */
function ensure_system_settings_table()
{
    static $ensured = false;
    if ($ensured) {
        return;
    }

    $sql = "CREATE TABLE IF NOT EXISTS `system_settings` (
        `setting_key` VARCHAR(64) NOT NULL PRIMARY KEY,
        `setting_value` TEXT NULL,
        `setting_type` VARCHAR(20) NOT NULL DEFAULT 'string',
        `category` VARCHAR(32) NOT NULL DEFAULT 'general',
        `label` VARCHAR(128) NOT NULL,
        `description` TEXT NULL,
        `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
        INDEX `idx_category` (`category`)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4";

    @dbquery($sql);

    // Default configuration entries
    $defaultSettings = [
        'LOGIN_PROTECTION_ENABLED' => [
            'value' => defined('LOGIN_PROTECTION_ENABLED') ? (LOGIN_PROTECTION_ENABLED ? '1' : '0') : '1',
            'type' => 'bool',
            'category' => 'security',
            'label' => 'Brute-Force Protection',
            'description' => 'Enable or disable brute-force password login protection.',
        ],
        'LOGIN_MAX_FAILURES_BEFORE_CAPTCHA' => [
            'value' => defined('LOGIN_MAX_FAILURES_BEFORE_CAPTCHA') ? (string)LOGIN_MAX_FAILURES_BEFORE_CAPTCHA : '2',
            'type' => 'int',
            'category' => 'security',
            'label' => 'Attempts Before CAPTCHA',
            'description' => 'Number of consecutive failed login attempts before prompting for CAPTCHA security verification (default: 2).',
        ],
        'LOGIN_MAX_FAILURES_BEFORE_BAN' => [
            'value' => defined('LOGIN_MAX_FAILURES_BEFORE_BAN') ? (string)LOGIN_MAX_FAILURES_BEFORE_BAN : '3',
            'type' => 'int',
            'category' => 'security',
            'label' => 'Attempts Before IP Ban',
            'description' => 'Number of consecutive failed login attempts before temporarily banning the client IP address (default: 3).',
        ],
        'LOGIN_BAN_DURATION_MINUTES' => [
            'value' => defined('LOGIN_BAN_DURATION_MINUTES') ? (string)LOGIN_BAN_DURATION_MINUTES : '30',
            'type' => 'int',
            'category' => 'security',
            'label' => 'IP Ban Duration (Minutes)',
            'description' => 'Duration in minutes to block access from a banned client IP (default: 30 minutes).',
        ],
        'LOGIN_FAILURES_WINDOW_MINUTES' => [
            'value' => defined('LOGIN_FAILURES_WINDOW_MINUTES') ? (string)LOGIN_FAILURES_WINDOW_MINUTES : '15',
            'type' => 'int',
            'category' => 'security',
            'label' => 'Failure Tracking Window (Minutes)',
            'description' => 'Time window in minutes to track consecutive failed attempts for an IP (default: 15 minutes).',
        ],
        'LOGIN_WHITELIST_IPS' => [
            'value' => defined('LOGIN_WHITELIST_IPS') ? (is_array(LOGIN_WHITELIST_IPS) ? implode(', ', LOGIN_WHITELIST_IPS) : LOGIN_WHITELIST_IPS) : '127.0.0.1, ::1',
            'type' => 'text',
            'category' => 'security',
            'label' => 'IP & CIDR Subnet Whitelist',
            'description' => 'Trusted IP addresses and subnets (comma-separated or one per line) that are never prompted for CAPTCHA and never banned. Supports IPv4 & IPv6 exact and CIDR notation.',
        ],
        'SESSION_TIMEOUT' => [
            'value' => defined('SESSION_TIMEOUT') ? (string)SESSION_TIMEOUT : '259200',
            'type' => 'int',
            'category' => 'general',
            'label' => 'Session Inactivity Timeout (Seconds)',
            'description' => 'Time in seconds of inactivity before a logged-in user is automatically logged out.',
        ],
        'MAX_RESULTS' => [
            'value' => defined('MAX_RESULTS') ? (string)MAX_RESULTS : '50',
            'type' => 'int',
            'category' => 'general',
            'label' => 'Default Results Per Page',
            'description' => 'Default number of messages displayed per page on Recent Messages and listing reports.',
        ],
        'STATUS_REFRESH' => [
            'value' => defined('STATUS_REFRESH') ? (string)STATUS_REFRESH : '30',
            'type' => 'int',
            'category' => 'general',
            'label' => 'Recent Messages Auto-Refresh (Seconds)',
            'description' => 'Auto-refresh interval in seconds for the Recent Messages screen.',
        ],
    ];

    foreach ($defaultSettings as $key => $meta) {
        $safeKey = safe_value($key);
        $safeVal = safe_value($meta['value']);
        $safeType = safe_value($meta['type']);
        $safeCat = safe_value($meta['category']);
        $safeLabel = safe_value($meta['label']);
        $safeDesc = safe_value($meta['description']);

        $check = @dbquery("SELECT `setting_key` FROM `system_settings` WHERE `setting_key` = '$safeKey'");
        if ($check && $check->num_rows === 0) {
            @dbquery("INSERT INTO `system_settings` (`setting_key`, `setting_value`, `setting_type`, `category`, `label`, `description`) VALUES ('$safeKey', '$safeVal', '$safeType', '$safeCat', '$safeLabel', '$safeDesc')");
        }
    }

    $ensured = true;
}

/**
 * Get system setting value with precedence:
 * 1. Database (`system_settings`)
 * 2. Constant in `conf.php`
 * 3. Default fallback
 *
 * @param string $key
 * @param mixed $default
 * @return mixed
 */
function get_system_setting($key, $default = null)
{
    static $cache = null;

    if ($cache === null) {
        $cache = [];
        ensure_system_settings_table();
        $res = @dbquery("SELECT `setting_key`, `setting_value`, `setting_type` FROM `system_settings`");
        if ($res && $res->num_rows > 0) {
            while ($row = $res->fetch_assoc()) {
                $raw = $row['setting_value'];
                $val = $raw;
                switch ($row['setting_type']) {
                    case 'bool':
                        $val = in_array(strtolower((string)$raw), ['1', 'true', 'yes', 'on'], true);
                        break;
                    case 'int':
                        $val = (int)$raw;
                        break;
                    case 'float':
                        $val = (float)$raw;
                        break;
                    default:
                        $val = (string)$raw;
                        break;
                }
                $cache[$row['setting_key']] = $val;
            }
        }
    }

    if (array_key_exists($key, $cache)) {
        return $cache[$key];
    }

    if (defined($key)) {
        return constant($key);
    }

    return $default;
}

/**
 * Update or set a system setting in database.
 *
 * @param string $key
 * @param mixed $value
 * @return bool
 */
function set_system_setting($key, $value)
{
    ensure_system_settings_table();
    $safeKey = safe_value($key);

    if (is_bool($value)) {
        $strVal = $value ? '1' : '0';
    } else {
        $strVal = (string)$value;
    }
    $safeVal = safe_value($strVal);

    $sql = "UPDATE `system_settings` SET `setting_value` = '$safeVal' WHERE `setting_key` = '$safeKey'";
    $res = @dbquery($sql);
    return ($res !== false);
}

/**
 * Get all system settings with metadata, grouped or optionally filtered by category.
 *
 * @param string|null $category
 * @return array
 */
function get_all_system_settings($category = null)
{
    ensure_system_settings_table();
    $sql = "SELECT * FROM `system_settings`";
    if (!empty($category)) {
        $safeCat = safe_value($category);
        $sql .= " WHERE `category` = '$safeCat'";
    }
    $sql .= " ORDER BY `category` ASC, `setting_key` ASC";

    $results = [];
    $res = @dbquery($sql);
    if ($res && $res->num_rows > 0) {
        while ($row = $res->fetch_assoc()) {
            $results[$row['setting_key']] = $row;
        }
    }
    return $results;
}

/**
 * Unban a currently blocked IP address.
 *
 * @param string $ip
 * @return bool
 */
function unban_login_ip($ip)
{
    ensure_login_failures_table();
    $safeIp = safe_value($ip);
    $res = @dbquery("DELETE FROM `login_failures` WHERE `ip_address` = '$safeIp'");
    return ($res !== false);
}

/**
 * Get list of currently active IP bans.
 *
 * @return array
 */
function get_active_ip_bans()
{
    ensure_login_failures_table();
    $sql = "SELECT `ip_address`, `username`, `attempt_time`, `ban_until`,
            TIMESTAMPDIFF(MINUTE, NOW(), `ban_until`) AS `remaining_minutes`
            FROM `login_failures`
            WHERE `is_banned` = 1 AND `ban_until` > NOW()
            ORDER BY `ban_until` DESC";
    $bans = [];
    $res = @dbquery($sql);
    if ($res && $res->num_rows > 0) {
        while ($row = $res->fetch_assoc()) {
            $bans[] = $row;
        }
    }
    return $bans;
}

/**
 * Get recent failed login attempts for audit and management.
 *
 * @param int $limit
 * @return array
 */
function get_recent_failed_logins($limit = 30)
{
    ensure_login_failures_table();
    $limit = (int)$limit;
    $sql = "SELECT `id`, `ip_address`, `username`, `attempt_time`, `is_banned`, `ban_until`
            FROM `login_failures`
            ORDER BY `attempt_time` DESC
            LIMIT $limit";
    $list = [];
    $res = @dbquery($sql);
    if ($res && $res->num_rows > 0) {
        while ($row = $res->fetch_assoc()) {
            $list[] = $row;
        }
    }
    return $list;
}

/**
 * Check if an IP address or subnet is in the login security whitelist.
 * Whitelisted IPs are never banned and never required to solve CAPTCHA.
 *
 * @param string|null $clientIp
 * @return bool
 */
function is_client_ip_whitelisted($clientIp = null)
{
    if (empty($clientIp)) {
        $clientIp = getHTTPClientIP();
    }

    // Always whitelist local loopback
    if (in_array($clientIp, ['127.0.0.1', '::1', 'localhost'], true)) {
        return true;
    }

    $rawWhitelist = get_system_setting('LOGIN_WHITELIST_IPS', '127.0.0.1, ::1');

    $whitelist = [];
    if (is_array($rawWhitelist)) {
        $whitelist = $rawWhitelist;
    } elseif (is_string($rawWhitelist)) {
        // Split by commas and/or newlines
        $parts = preg_split('/[\r\n,]+/', $rawWhitelist);
        if ($parts) {
            $whitelist = array_map('trim', $parts);
        }
    }

    foreach ($whitelist as $entry) {
        $entry = trim($entry);
        if (empty($entry)) {
            continue;
        }

        // Exact match
        if ($clientIp === $entry) {
            return true;
        }

        // IPv4 CIDR match
        if (false !== strpos($entry, '/') && filter_var($clientIp, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            if (ip_in_cidr_ipv4($clientIp, $entry)) {
                return true;
            }
        }
    }

    return false;
}

/**
 * Ensure login_failures table exists in database.
 *
 * @return void
 */
function ensure_login_failures_table()
{
    static $ensured = false;
    if ($ensured) {
        return;
    }

    $sql = "CREATE TABLE IF NOT EXISTS `login_failures` (
        `id` BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
        `ip_address` VARCHAR(45) NOT NULL,
        `username` VARCHAR(255) NULL,
        `attempt_time` DATETIME NOT NULL,
        `is_banned` TINYINT(1) NOT NULL DEFAULT 0,
        `ban_until` DATETIME NULL,
        INDEX `idx_ip_attempt` (`ip_address`, `attempt_time`),
        INDEX `idx_ip_ban` (`ip_address`, `is_banned`, `ban_until`)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4";

    @dbquery($sql);

    // Auto-clean records older than 7 days
    @dbquery("DELETE FROM `login_failures` WHERE `attempt_time` < DATE_SUB(NOW(), INTERVAL 7 DAY)");

    $ensured = true;
}

/**
 * Get current brute-force protection status for a client IP.
 *
 * @param string|null $clientIp
 * @return array
 */
function get_login_security_status($clientIp = null)
{
    if (empty($clientIp)) {
        $clientIp = getHTTPClientIP();
    }

    $enabled = (bool)get_system_setting('LOGIN_PROTECTION_ENABLED', true);
    $maxBeforeCaptcha = (int)get_system_setting('LOGIN_MAX_FAILURES_BEFORE_CAPTCHA', 2);
    $maxBeforeBan = (int)get_system_setting('LOGIN_MAX_FAILURES_BEFORE_BAN', 3);
    $banDurationMinutes = (int)get_system_setting('LOGIN_BAN_DURATION_MINUTES', 30);
    $windowMinutes = (int)get_system_setting('LOGIN_FAILURES_WINDOW_MINUTES', 15);

    $isWhitelisted = is_client_ip_whitelisted($clientIp);

    if (!$enabled || $isWhitelisted) {
        return [
            'enabled' => $enabled,
            'is_whitelisted' => $isWhitelisted,
            'is_banned' => false,
            'ban_until' => null,
            'ban_remaining_minutes' => 0,
            'failed_count' => 0,
            'require_captcha' => false,
            'attempts_left_before_ban' => $maxBeforeBan,
            'max_before_captcha' => $maxBeforeCaptcha,
            'max_before_ban' => $maxBeforeBan,
        ];
    }

    ensure_login_failures_table();
    $safeIp = safe_value($clientIp);

    // 1. Check for active ban
    $banRes = @dbquery("SELECT `ban_until`, TIMESTAMPDIFF(MINUTE, NOW(), `ban_until`) AS `remaining_minutes` FROM `login_failures` WHERE `ip_address` = '$safeIp' AND `is_banned` = 1 AND `ban_until` > NOW() ORDER BY `ban_until` DESC LIMIT 1");
    if ($banRes && $banRes->num_rows > 0) {
        $banRow = $banRes->fetch_assoc();
        $remaining = max(1, (int)$banRow['remaining_minutes']);
        return [
            'enabled' => true,
            'is_whitelisted' => false,
            'is_banned' => true,
            'ban_until' => $banRow['ban_until'],
            'ban_remaining_minutes' => $remaining,
            'failed_count' => $maxBeforeBan,
            'require_captcha' => true,
            'attempts_left_before_ban' => 0,
            'max_before_captcha' => $maxBeforeCaptcha,
            'max_before_ban' => $maxBeforeBan,
        ];
    }

    // 2. Count failed attempts in the window period (only unbanned failure events)
    $countRes = @dbquery("SELECT COUNT(*) AS `cnt` FROM `login_failures` WHERE `ip_address` = '$safeIp' AND `is_banned` = 0 AND `attempt_time` >= DATE_SUB(NOW(), INTERVAL $windowMinutes MINUTE)");
    $failedCount = 0;
    if ($countRes && $countRes->num_rows > 0) {
        $cntRow = $countRes->fetch_assoc();
        $failedCount = (int)$cntRow['cnt'];
    }

    $requireCaptcha = ($failedCount >= $maxBeforeCaptcha);
    $isBanned = ($failedCount >= $maxBeforeBan);
    $attemptsLeft = max(0, $maxBeforeBan - $failedCount);

    return [
        'enabled' => true,
        'is_whitelisted' => false,
        'is_banned' => $isBanned,
        'ban_until' => null,
        'ban_remaining_minutes' => $isBanned ? $banDurationMinutes : 0,
        'failed_count' => $failedCount,
        'require_captcha' => $requireCaptcha,
        'attempts_left_before_ban' => $attemptsLeft,
        'max_before_captcha' => $maxBeforeCaptcha,
        'max_before_ban' => $maxBeforeBan,
    ];
}

/**
 * Record a failed login attempt and apply temporary ban if threshold reached.
 *
 * @param string $username
 * @param string|null $clientIp
 * @return array Updated security status
 */
function record_failed_login($username = '', $clientIp = null)
{
    if (empty($clientIp)) {
        $clientIp = getHTTPClientIP();
    }

    logFailedLogin($username);

    $isWhitelisted = is_client_ip_whitelisted($clientIp);
    if ($isWhitelisted) {
        return get_login_security_status($clientIp);
    }

    ensure_login_failures_table();

    $safeIp = safe_value($clientIp);
    $safeUser = safe_value(substr((string)$username, 0, 255));
    $banDurationMinutes = (int)get_system_setting('LOGIN_BAN_DURATION_MINUTES', 30);
    $maxBeforeBan = (int)get_system_setting('LOGIN_MAX_FAILURES_BEFORE_BAN', 3);
    $windowMinutes = (int)get_system_setting('LOGIN_FAILURES_WINDOW_MINUTES', 15);

    // Record the failure
    @dbquery("INSERT INTO `login_failures` (`ip_address`, `username`, `attempt_time`, `is_banned`, `ban_until`) VALUES ('$safeIp', '$safeUser', NOW(), 0, NULL)");

    // Count attempts in window for this IP (and also check if this target username is under attack)
    $countRes = @dbquery("SELECT COUNT(*) AS `cnt` FROM `login_failures` WHERE `ip_address` = '$safeIp' AND `is_banned` = 0 AND `attempt_time` >= DATE_SUB(NOW(), INTERVAL $windowMinutes MINUTE)");
    $failedCount = 1;
    if ($countRes && $countRes->num_rows > 0) {
        $cntRow = $countRes->fetch_assoc();
        $failedCount = (int)$cntRow['cnt'];
    }

    // Ban if threshold reached: mark the latest failure record as banned atomically
    if ($failedCount >= $maxBeforeBan) {
        @dbquery("UPDATE `login_failures` SET `is_banned` = 1, `ban_until` = DATE_ADD(NOW(), INTERVAL $banDurationMinutes MINUTE) WHERE `ip_address` = '$safeIp' ORDER BY `id` DESC LIMIT 1");
        error_log("MailWatch Security Alert: IP [{$clientIp}] has been temporarily banned for {$banDurationMinutes} minutes after {$failedCount} failed login attempts.");
        if (function_exists('audit_log')) {
            audit_log("IP [{$clientIp}] temporarily banned for {$banDurationMinutes}m after {$failedCount} failed logins", 'SYSTEM');
        }
    }

    return get_login_security_status($clientIp);
}

/**
 * Clear failed login attempts for a client IP (and specific username(s) if provided) on successful login.
 * Does not clear failures for other usernames targeted from the same IP, preventing counter-reset bypass.
 *
 * @param string|array|null $clientIp
 * @param string|array $username
 * @return void
 */
function clear_login_failures($clientIp = null, $username = '')
{
    if (is_array($clientIp)) {
        // Support legacy signature clear_login_failures($usernamesArray, $clientIp)
        $tmpUsers = $clientIp;
        $clientIp = is_string($username) && $username !== '' ? $username : null;
        $username = $tmpUsers;
    }
    if (empty($clientIp)) {
        $clientIp = getHTTPClientIP();
    }
    ensure_login_failures_table();
    $safeIp = safe_value($clientIp);
    $usernames = is_array($username) ? $username : ($username !== '' ? [$username] : []);
    $safeUsers = [];
    foreach ($usernames as $u) {
        $u = trim((string)$u);
        if ($u !== '') {
            $safeUsers[] = "'" . safe_value(substr($u, 0, 255)) . "'";
        }
    }
    $safeUsers = array_values(array_unique($safeUsers));
    if (!empty($safeUsers)) {
        $inList = implode(', ', $safeUsers);
        @dbquery("DELETE FROM `login_failures` WHERE `ip_address` = '$safeIp' AND `username` IN ($inList) AND `is_banned` = 0");
    } else {
        @dbquery("DELETE FROM `login_failures` WHERE `ip_address` = '$safeIp' AND `is_banned` = 0");
    }
    unset($_SESSION['login_captcha_code']);
}

/**
 * Verify submitted CAPTCHA code.
 *
 * @param string $userInput
 * @return bool
 */
function verify_login_captcha($userInput)
{
    if (!isset($_SESSION['login_captcha_code'])) {
        return false;
    }
    $expected = trim(strtolower((string)$_SESSION['login_captcha_code']));
    $actual = trim(strtolower((string)$userInput));
    unset($_SESSION['login_captcha_code']);

    return (!empty($expected) && !empty($actual) && hash_equals($expected, $actual));
}

/**
 * Ensure user_preferences table exists in database.
 */
function ensure_user_preferences_table()
{
    static $ensured = false;
    if ($ensured) {
        return;
    }
    dbconn();
    $sql = "CREATE TABLE IF NOT EXISTS `user_preferences` (
        `username` VARCHAR(191) NOT NULL PRIMARY KEY,
        `email` VARCHAR(255) DEFAULT '',
        `language` VARCHAR(20) DEFAULT 'en',
        `avatar` VARCHAR(255) DEFAULT 'default',
        `default_dashboard` VARCHAR(100) DEFAULT 'dashboard.php',
        `theme` VARCHAR(50) DEFAULT 'auto',
        `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
        `updated_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4";
    @dbquery($sql);
    $ensured = true;
}

/**
 * Get all preferences for a given user.
 *
 * @param string $username
 * @return array
 */
function get_user_preferences($username)
{
    static $cache = [];
    if (isset($cache[$username])) {
        return $cache[$username];
    }

    ensure_user_preferences_table();
    dbconn();
    $safeUser = safe_value($username);
    $sql = "SELECT * FROM `user_preferences` WHERE `username` = '$safeUser' LIMIT 1";
    $res = @dbquery($sql);

    $defaults = [
        'username' => $username,
        'email' => '',
        'language' => defined('LANG') ? LANG : 'en',
        'avatar' => 'default',
        'default_dashboard' => 'dashboard.php',
        'theme' => 'auto',
    ];

    if ($res && $res->num_rows > 0) {
        $row = $res->fetch_assoc();
        $merged = array_merge($defaults, $row);
        $merged['theme'] = mw_normalize_theme_mode($merged['theme'] ?? 'auto');
        $cache[$username] = $merged;
    } else {
        // Fallback: check users table for quarantine_rcpt if email is empty
        $uRes = @dbquery("SELECT `quarantine_rcpt` FROM `users` WHERE `username` = '$safeUser' LIMIT 1");
        if ($uRes && $uRes->num_rows > 0) {
            $uRow = $uRes->fetch_assoc();
            if (!empty($uRow['quarantine_rcpt'])) {
                $defaults['email'] = $uRow['quarantine_rcpt'];
            }
        }
        $cache[$username] = $defaults;
    }

    return $cache[$username];
}

/**
 * Get a single preference for a user.
 *
 * @param string $username
 * @param string $key
 * @param mixed $default
 * @return mixed
 */
function get_user_preference($username, $key, $default = null)
{
    $prefs = get_user_preferences($username);
    return $prefs[$key] ?? $default;
}

/**
 * Save user preferences.
 *
 * @param string $username
 * @param array $prefs
 * @return bool
 */
function save_user_preferences($username, array $prefs)
{
    ensure_user_preferences_table();
    dbconn();
    $safeUser = safe_value($username);
    $safeEmail = safe_value($prefs['email'] ?? '');
    $safeLang = safe_value($prefs['language'] ?? 'en');
    $safeAvatar = safe_value($prefs['avatar'] ?? 'default');
    $safeDash = safe_value($prefs['default_dashboard'] ?? 'dashboard.php');
    $safeTheme = safe_value(mw_normalize_theme_mode($prefs['theme'] ?? 'auto'));

    $sql = "INSERT INTO `user_preferences` (`username`, `email`, `language`, `avatar`, `default_dashboard`, `theme`)
            VALUES ('$safeUser', '$safeEmail', '$safeLang', '$safeAvatar', '$safeDash', '$safeTheme')
            ON DUPLICATE KEY UPDATE
            `email` = VALUES(`email`),
            `language` = VALUES(`language`),
            `avatar` = VALUES(`avatar`),
            `default_dashboard` = VALUES(`default_dashboard`),
            `theme` = VALUES(`theme`)";
    $res = @dbquery($sql);

    // Also update users.quarantine_rcpt if email provided
    if (!empty($safeEmail)) {
        @dbquery("UPDATE `users` SET `quarantine_rcpt` = '$safeEmail' WHERE `username` = '$safeUser'");
    }

    return ($res !== false);
}

/**
 * Get user avatar display HTML or emoji badge.
 *
 * @param string $username
 * @param int $size
 * @return string HTML
 */
function get_user_avatar_badge_html($username, $size = 24)
{
    $avatar = get_user_preference($username, 'avatar', 'default');
    
    $presetEmojis = [
        'default' => '👤',
        'admin'   => '👨‍💼',
        'tech'    => '👩‍💻',
        'shield'  => '🛡️',
        'pilot'   => '🚀',
        'owl'     => '🦉',
        'fox'     => '🦊',
        'tux'     => '🐧',
        'cyber'   => '🧑‍💻',
        'star'    => '⭐',
    ];

    if (isset($presetEmojis[$avatar])) {
        $fontSize = max(10, round($size * 0.65));
        return '<span class="user-avatar-badge" style="display:inline-flex;align-items:center;justify-content:center;width:' . $size . 'px;height:' . $size . 'px;line-height:1;font-size:' . $fontSize . 'px;border-radius:50%;background:#e2e8f0;flex-shrink:0;">' . $presetEmojis[$avatar] . '</span>';
    }

    // If it's a URL or gravatar
    if (0 === strpos($avatar, 'http://') || 0 === strpos($avatar, 'https://')) {
        return '<img src="' . htmlspecialchars($avatar) . '" class="user-avatar-img" style="width:' . $size . 'px;height:' . $size . 'px;border-radius:50%;object-fit:cover;flex-shrink:0;vertical-align:middle;" alt="Avatar" onerror="this.onerror=null;this.src=\'images/favicon.png\';">';
    }

    $fontSize = max(10, round($size * 0.65));
    return '<span class="user-avatar-badge" style="display:inline-flex;align-items:center;justify-content:center;width:' . $size . 'px;height:' . $size . 'px;line-height:1;font-size:' . $fontSize . 'px;border-radius:50%;background:#e2e8f0;flex-shrink:0;">👤</span>';
}

/**
 * Get or initialize secure runtime cache directory outside document root (MW-05 fix).
 *
 * @param string $sub Subdirectory name (e.g. 'dash_cache')
 * @return string Full directory path
 */
function mailwatch_cache_dir($sub = '')
{
    static $baseDir = null;
    if ($baseDir === null) {
        $candidates = [];

        // 1. Explicit configuration setting
        if (defined('MAILWATCH_CACHE_DIR') && !empty(MAILWATCH_CACHE_DIR)) {
            $candidates[] = rtrim(MAILWATCH_CACHE_DIR, '/');
        } elseif (defined('CACHE_DIR') && !empty(CACHE_DIR)) {
            $candidates[] = rtrim(CACHE_DIR, '/');
        }

        // 2. Standard Enterprise Linux / FHS service cache directory
        $candidates[] = '/var/cache/mailwatch';

        // 3. Fallback to system temp directory (outside document root)
        $candidates[] = rtrim(sys_get_temp_dir(), '/') . '/mailwatch_cache';

        foreach ($candidates as $candidate) {
            if (!is_dir($candidate)) {
                @mkdir($candidate, 0770, true);
            }
            if (is_dir($candidate) && is_writable($candidate)) {
                $baseDir = $candidate;
                break;
            }
        }

        // Failsafe fallback if none were writable
        if ($baseDir === null) {
            $baseDir = rtrim(sys_get_temp_dir(), '/') . '/mailwatch_cache';
            if (!is_dir($baseDir)) {
                @mkdir($baseDir, 0770, true);
            }
        }
    }

    if ($sub !== '') {
        $subDir = $baseDir . '/' . trim($sub, '/');
        if (!is_dir($subDir)) {
            @mkdir($subDir, 0770, true);
        }
        return $subDir;
    }

    return $baseDir;
}

if (!defined('CSV_UTF8_BOM')) {
    define('CSV_UTF8_BOM', "\xEF\xBB\xBF");
}

/**
 * Sanitize a cell value for safe CSV export to prevent CSV formula injection.
 * Prepends a single quote if the string begins with =, +, -, @, \t, or \r.
 *
 * @param mixed $val
 * @return string
 */
function sanitize_csv_cell($val)
{
    $str = (string)$val;
    if ($str !== '' && preg_match('/^[=+\-@\t\r]/', $str)) {
        return "'" . $str;
    }
    return $str;
}

/**
 * Format an array of cell values as a safe CSV line with RFC 4180 quoting and formula escaping.
 *
 * @param array<int, mixed> $row
 * @param string $delimiter
 * @param string $enclosure
 * @return string
 */
function format_safe_csv_row(array $row, $delimiter = ',', $enclosure = '"')
{
    $escaped = [];
    foreach ($row as $cell) {
        $clean = sanitize_csv_cell($cell);
        $escaped[] = $enclosure . str_replace($enclosure, $enclosure . $enclosure, $clean) . $enclosure;
    }
    return implode($delimiter, $escaped);
}
