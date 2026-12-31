<?php

/*
 * MailWatch-NG / EFA-NG Security-First Custom Theme Engine
 *
 * Security Guarantees:
 * - Zero raw CSS, zero @import, zero url(), zero external fonts, zero JS.
 * - Strict schema v1 token validator (14 #RRGGBB hex colors + allowlisted OS font + allowlisted radius).
 * - Per-user isolated database storage (user_custom_themes) — regular users never write to disk.
 * - Hardened HTTPS-only Gallery client strictly pinned to https://efa-ng.space.ua/api/v1/themes
 *   (no redirects, TLS peer/host verification, strict payload size & timeout limits, SHA-256 check).
 * - Local deterministic CSS custom-property compiler (untrusted strings never enter <style>).
 */

if (!defined('MW_THEME_GALLERY_API')) {
    define('MW_THEME_GALLERY_API', 'https://efa-ng.space.ua/api/v1/themes');
}
if (!defined('MW_CUSTOM_THEME_MAX_PER_USER')) {
    define('MW_CUSTOM_THEME_MAX_PER_USER', 12);
}
if (!defined('MW_CUSTOM_THEME_MAX_BYTES')) {
    define('MW_CUSTOM_THEME_MAX_BYTES', 16384);
}

/**
 * Curated local/system font stacks (mirrors Portal ThemeSchemaValidator::ALLOWED_FONTS).
 *
 * @return array<string, array{label: string, stack: string}>
 */
function mw_custom_theme_allowed_fonts()
{
    return [
        'system' => [
            'label' => 'System UI (Default)',
            'stack' => '-apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif',
        ],
        'humanist' => [
            'label' => 'Humanist Sans',
            'stack' => '"Ubuntu", "Noto Sans", "DejaVu Sans", "Liberation Sans", sans-serif',
        ],
        'geometric' => [
            'label' => 'Geometric Sans',
            'stack' => '"Avenir Next", "Century Gothic", "Trebuchet MS", "Segoe UI", sans-serif',
        ],
        'compact' => [
            'label' => 'Compact Operations',
            'stack' => '"Tahoma", "Verdana", "Geneva", "DejaVu Sans", sans-serif',
        ],
        'mono' => [
            'label' => 'Terminal Monospace',
            'stack' => '"JetBrains Mono", "Cascadia Code", "Fira Code", "Consolas", "Liberation Mono", monospace',
        ],
        'serif' => [
            'label' => 'Editorial Serif',
            'stack' => 'Georgia, "Cambria", "Liberation Serif", "Times New Roman", serif',
        ],
        'rounded' => [
            'label' => 'Soft Rounded',
            'stack' => 'ui-rounded, "SF Pro Rounded", "Trebuchet MS", "Segoe UI", sans-serif',
        ],
    ];
}

/**
 * Curated border-radius presets.
 *
 * @return array<string, array{label: string, card: string, control: string}>
 */
function mw_custom_theme_allowed_radii()
{
    return [
        'sharp' => ['label' => 'Sharp (3px)', 'card' => '4px', 'control' => '3px'],
        'default' => ['label' => 'Default (8px)', 'card' => '8px', 'control' => '6px'],
        'rounded' => ['label' => 'Rounded (12px)', 'card' => '12px', 'control' => '9px'],
        'soft' => ['label' => 'Soft Pill (16px)', 'card' => '16px', 'control' => '12px'],
    ];
}

/**
 * Base token presets for light and dark foundations.
 *
 * @return array<string, array<string, string>>
 */
function mw_custom_theme_base_presets()
{
    return [
        'light' => [
            'bg' => '#f1f5f9',
            'surface' => '#ffffff',
            'surface_alt' => '#f8fafc',
            'border' => '#cbd5e1',
            'text' => '#0f172a',
            'text_muted' => '#475569',
            'accent' => '#2563eb',
            'accent_hover' => '#1d4ed8',
            'nav_bg' => '#ffffff',
            'nav_text' => '#1e293b',
            'clean' => '#10b981',
            'spam' => '#d97706',
            'highspam' => '#9333ea',
            'virus' => '#dc2626',
        ],
        'dark' => [
            'bg' => '#0b1120',
            'surface' => '#111827',
            'surface_alt' => '#1e293b',
            'border' => '#2d3b52',
            'text' => '#f1f5f9',
            'text_muted' => '#94a3b8',
            'accent' => '#3b82f6',
            'accent_hover' => '#60a5fa',
            'nav_bg' => '#111827',
            'nav_text' => '#e2e8f0',
            'clean' => '#10b981',
            'spam' => '#f59e0b',
            'highspam' => '#c084fc',
            'virus' => '#ef4444',
        ],
    ];
}

/**
 * Relative luminance & WCAG contrast helper.
 */
function mw_custom_theme_contrast($hex1, $hex2)
{
    $lum = function ($hex) {
        $hex = ltrim((string)$hex, '#');
        $r = hexdec(substr($hex, 0, 2)) / 255.0;
        $g = hexdec(substr($hex, 2, 2)) / 255.0;
        $b = hexdec(substr($hex, 4, 2)) / 255.0;
        $lin = function ($c) {
            return $c <= 0.03928 ? ($c / 12.92) : pow(($c + 0.055) / 1.055, 2.4);
        };
        return 0.2126 * $lin($r) + 0.7152 * $lin($g) + 0.0722 * $lin($b);
    };
    $l1 = $lum($hex1);
    $l2 = $lum($hex2);
    return (max($l1, $l2) + 0.05) / (min($l1, $l2) + 0.05);
}

/**
 * Sanitize plain metadata text (zero HTML, zero control chars).
 */
function mw_custom_theme_clean_text($str, $maxLen)
{
    $str = strip_tags((string)$str);
    $str = (string)preg_replace('/[\x00-\x1F\x7F\x{200B}-\x{200F}\x{202A}-\x{202E}]/u', '', $str);
    $str = (string)preg_replace('/\s+/u', ' ', trim($str));
    if (function_exists('mb_strlen') && mb_strlen($str, 'UTF-8') > $maxLen) {
        $str = mb_substr($str, 0, $maxLen, 'UTF-8');
    } elseif (strlen($str) > $maxLen) {
        $str = substr($str, 0, $maxLen);
    }
    return trim($str);
}

/**
 * Strictly validate an imported or fetched .efatheme.json payload.
 *
 * @param array $raw
 * @return array{ok: bool, error?: string, theme?: array}
 */
function mw_custom_theme_validate(array $raw)
{
    if (isset($raw['schema_version']) && (int)$raw['schema_version'] !== 1) {
        return ['ok' => false, 'error' => 'Unsupported theme schema version (expected v1).'];
    }

    $base = strtolower(trim((string)($raw['base'] ?? $raw['base_mode'] ?? 'dark')));
    if ($base !== 'light' && $base !== 'dark') {
        return ['ok' => false, 'error' => 'Invalid base mode (must be "light" or "dark").'];
    }

    $fonts = mw_custom_theme_allowed_fonts();
    $font = strtolower(trim((string)($raw['font'] ?? $raw['font_id'] ?? 'system')));
    if (!isset($fonts[$font])) {
        $font = 'system';
    }

    $radii = mw_custom_theme_allowed_radii();
    $radius = strtolower(trim((string)($raw['radius'] ?? $raw['radius_id'] ?? 'default')));
    if (!isset($radii[$radius])) {
        $radius = 'default';
    }

    $name = mw_custom_theme_clean_text($raw['name'] ?? 'Custom Theme', 48);
    if ($name === '' || strlen($name) < 2) {
        $name = 'Custom Theme';
    }
    $description = mw_custom_theme_clean_text($raw['description'] ?? '', 160);
    $author = mw_custom_theme_clean_text($raw['author'] ?? 'Anonymous', 40);
    if ($author === '') {
        $author = 'Anonymous';
    }

    $presets = mw_custom_theme_base_presets();
    $defaults = $presets[$base];
    $rawColors = isset($raw['colors']) && is_array($raw['colors']) ? $raw['colors'] : [];
    $colors = [];

    foreach ($defaults as $k => $defaultHex) {
        $val = isset($rawColors[$k]) ? trim((string)$rawColors[$k]) : $defaultHex;
        if (!preg_match('/^#[0-9a-fA-F]{6}$/', $val)) {
            return ['ok' => false, 'error' => "Invalid hex color for token '{$k}' (expected #RRGGBB)."];
        }
        $colors[$k] = strtolower($val);
    }

    // Verify optional integrity hash if present
    if (!empty($raw['integrity_sha256'])) {
        $provided = strtolower(trim((string)$raw['integrity_sha256']));
        $expected = hash('sha256', (string)json_encode([
            'schema_version' => 1,
            'base' => $base,
            'font' => $font,
            'radius' => $radius,
            'colors' => $colors,
        ], JSON_UNESCAPED_SLASHES));
        if (!preg_match('/^[a-f0-9]{64}$/', $provided) || !hash_equals($expected, $provided)) {
            return ['ok' => false, 'error' => 'Theme integrity SHA-256 verification failed. File may be corrupted or tampered with.'];
        }
    }

    // Contrast safety check (blocks invisible/unreadable sabotage themes)
    if (mw_custom_theme_contrast($colors['text'], $colors['surface']) < 2.5) {
        return ['ok' => false, 'error' => 'Theme rejected: primary text vs surface contrast is too low to be readable.'];
    }
    if (mw_custom_theme_contrast($colors['nav_text'], $colors['nav_bg']) < 2.5) {
        return ['ok' => false, 'error' => 'Theme rejected: navigation text vs navigation bar contrast is too low.'];
    }

    $slugRaw = strtolower(trim((string)($raw['slug'] ?? $name)));
    $slug = (string)preg_replace('/[^a-z0-9]+/', '-', $slugRaw);
    $slug = trim($slug, '-');
    if (strlen($slug) < 2) {
        $slug = 'custom-' . substr(hash('sha256', $name . microtime(true)), 0, 8);
    }
    $slug = substr($slug, 0, 60);

    return [
        'ok' => true,
        'theme' => [
            'slug' => $slug,
            'name' => $name,
            'description' => $description,
            'author' => $author,
            'base' => $base,
            'font' => $font,
            'radius' => $radius,
            'colors' => $colors,
        ],
    ];
}

/**
 * Ensure per-user custom themes table exists and user_preferences.theme can store custom:<slug>.
 */
function mw_ensure_user_custom_themes_table()
{
    static $ensured = false;
    if ($ensured) {
        return;
    }
    if (function_exists('ensure_user_preferences_table')) {
        ensure_user_preferences_table();
    }
    dbconn();
    $sql = "CREATE TABLE IF NOT EXISTS `user_custom_themes` (
        `id` INT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
        `username` VARCHAR(191) NOT NULL,
        `slug` VARCHAR(64) NOT NULL,
        `name` VARCHAR(64) NOT NULL,
        `author` VARCHAR(48) NOT NULL DEFAULT '',
        `description` VARCHAR(200) NOT NULL DEFAULT '',
        `base_mode` ENUM('light','dark') NOT NULL DEFAULT 'dark',
        `font_id` VARCHAR(32) NOT NULL DEFAULT 'system',
        `radius_id` VARCHAR(16) NOT NULL DEFAULT 'default',
        `tokens_json` TEXT NOT NULL,
        `source_slug` VARCHAR(80) NOT NULL DEFAULT '',
        `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
        `updated_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
        UNIQUE KEY `uq_uct_user_slug` (`username`, `slug`),
        KEY `idx_uct_user` (`username`)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci";
    @dbquery($sql);

    // Ensure user_preferences.theme is wide enough for 'custom:<64-char-slug>'
    $colRes = @dbquery("SHOW COLUMNS FROM `user_preferences` LIKE 'theme'");
    if ($colRes && $colRes->num_rows > 0) {
        $col = $colRes->fetch_assoc();
        if (isset($col['Type']) && preg_match('/varchar\((\d+)\)/i', (string)$col['Type'], $m) && (int)$m[1] < 90) {
            @dbquery("ALTER TABLE `user_preferences` MODIFY `theme` VARCHAR(100) DEFAULT 'auto'");
        }
    }

    $ensured = true;
}

/**
 * List all custom themes installed by a specific user.
 *
 * @param string $username
 * @return array<int, array<string, mixed>>
 */
function mw_get_user_custom_themes($username)
{
    static $cache = [];
    $username = (string)$username;
    if ($username === '') {
        return [];
    }
    if (isset($cache[$username])) {
        return $cache[$username];
    }
    mw_ensure_user_custom_themes_table();
    $safeUser = safe_value($username);
    $res = @dbquery("SELECT * FROM `user_custom_themes` WHERE `username` = '{$safeUser}' ORDER BY `updated_at` DESC, `id` DESC");
    $list = [];
    if ($res && $res->num_rows > 0) {
        while ($row = $res->fetch_assoc()) {
            $colors = json_decode((string)($row['tokens_json'] ?? '{}'), true);
            $val = mw_custom_theme_validate([
                'slug' => $row['slug'],
                'name' => $row['name'],
                'author' => $row['author'],
                'description' => $row['description'],
                'base' => $row['base_mode'],
                'font' => $row['font_id'],
                'radius' => $row['radius_id'],
                'colors' => is_array($colors) ? $colors : [],
            ]);
            if ($val['ok']) {
                $t = $val['theme'];
                $t['source_slug'] = (string)($row['source_slug'] ?? '');
                $t['updated_at'] = (string)($row['updated_at'] ?? '');
                $list[] = $t;
            }
        }
    }
    $cache[$username] = $list;
    return $list;
}

/**
 * Get a single custom theme belonging to a specific user.
 *
 * @param string $username
 * @param string $slug
 * @return array<string, mixed>|null
 */
function mw_get_user_custom_theme($username, $slug)
{
    $slug = strtolower(trim((string)$slug));
    if ($username === '' || !preg_match('/^[a-z0-9\-]{2,64}$/', $slug)) {
        return null;
    }
    foreach (mw_get_user_custom_themes($username) as $t) {
        if ($t['slug'] === $slug) {
            return $t;
        }
    }
    return null;
}

/**
 * Validate and save a custom theme privately for a single user.
 *
 * @param string $username
 * @param array  $rawPackage
 * @param string $sourceSlug
 * @return array{ok: bool, error?: string, theme?: array}
 */
function mw_save_user_custom_theme($username, array $rawPackage, $sourceSlug = '')
{
    if ($username === '') {
        return ['ok' => false, 'error' => 'Authentication required.'];
    }
    $val = mw_custom_theme_validate($rawPackage);
    if (!$val['ok']) {
        return $val;
    }
    $t = $val['theme'];
    mw_ensure_user_custom_themes_table();

    $safeUser = safe_value($username);
    $safeSlug = safe_value($t['slug']);

    // Check per-user theme limit if inserting new slug
    $existsRes = @dbquery("SELECT id FROM `user_custom_themes` WHERE `username` = '{$safeUser}' AND `slug` = '{$safeSlug}' LIMIT 1");
    $exists = ($existsRes && $existsRes->num_rows > 0);
    if (!$exists) {
        $cntRes = @dbquery("SELECT COUNT(*) AS c FROM `user_custom_themes` WHERE `username` = '{$safeUser}'");
        $cnt = ($cntRes && ($r = $cntRes->fetch_assoc())) ? (int)$r['c'] : 0;
        if ($cnt >= MW_CUSTOM_THEME_MAX_PER_USER) {
            return ['ok' => false, 'error' => 'Personal theme limit reached (max ' . MW_CUSTOM_THEME_MAX_PER_USER . ' themes). Delete an unused theme first.'];
        }
    }

    $safeName = safe_value($t['name']);
    $safeAuthor = safe_value($t['author']);
    $safeDesc = safe_value($t['description']);
    $safeBase = safe_value($t['base']);
    $safeFont = safe_value($t['font']);
    $safeRadius = safe_value($t['radius']);
    $safeTokens = safe_value((string)json_encode($t['colors'], JSON_UNESCAPED_SLASHES));
    $safeSource = safe_value(preg_replace('/[^a-z0-9\-]/', '', strtolower((string)$sourceSlug)));

    $sql = "INSERT INTO `user_custom_themes`
            (`username`, `slug`, `name`, `author`, `description`, `base_mode`, `font_id`, `radius_id`, `tokens_json`, `source_slug`)
            VALUES ('{$safeUser}', '{$safeSlug}', '{$safeName}', '{$safeAuthor}', '{$safeDesc}', '{$safeBase}', '{$safeFont}', '{$safeRadius}', '{$safeTokens}', '{$safeSource}')
            ON DUPLICATE KEY UPDATE
            `name` = VALUES(`name`),
            `author` = VALUES(`author`),
            `description` = VALUES(`description`),
            `base_mode` = VALUES(`base_mode`),
            `font_id` = VALUES(`font_id`),
            `radius_id` = VALUES(`radius_id`),
            `tokens_json` = VALUES(`tokens_json`),
            `source_slug` = VALUES(`source_slug`),
            `updated_at` = CURRENT_TIMESTAMP";
    @dbquery($sql);

    return ['ok' => true, 'theme' => $t];
}

/**
 * Delete a user's custom theme (resets active preference to 'auto' if it was active).
 */
function mw_delete_user_custom_theme($username, $slug)
{
    $slug = strtolower(trim((string)$slug));
    if ($username === '' || !preg_match('/^[a-z0-9\-]{2,64}$/', $slug)) {
        return false;
    }
    mw_ensure_user_custom_themes_table();
    $safeUser = safe_value($username);
    $safeSlug = safe_value($slug);
    @dbquery("DELETE FROM `user_custom_themes` WHERE `username` = '{$safeUser}' AND `slug` = '{$safeSlug}'");

    // If this theme was active, fall back safely to 'auto'
    if (function_exists('get_user_preferences') && function_exists('save_user_preferences')) {
        $prefs = get_user_preferences($username);
        if (($prefs['theme'] ?? '') === 'custom:' . $slug) {
            $prefs['theme'] = 'auto';
            save_user_preferences($username, $prefs);
        }
    }
    return true;
}

/**
 * Hardened HTTPS-only cURL fetcher strictly pinned to the official EFA-NG Theme Gallery API.
 * Prevents SSRF (hardcoded host, no redirects, HTTPS-only, size cap, strict TLS).
 *
 * @param string $pathSuffix Relative path/query appended to MW_THEME_GALLERY_API
 * @param int    $maxBytes
 * @return array{ok: bool, data?: array, error?: string}
 */
function mw_gallery_http_get($pathSuffix, $maxBytes = 262144)
{
    if (!function_exists('curl_init')) {
        return ['ok' => false, 'error' => 'PHP cURL extension is not available. Use local .efatheme.json import instead.'];
    }
    $url = MW_THEME_GALLERY_API . $pathSuffix;
    // Double-check host pinning
    $parsed = parse_url($url);
    if (($parsed['scheme'] ?? '') !== 'https' || strtolower((string)($parsed['host'] ?? '')) !== 'efa-ng.space.ua') {
        return ['ok' => false, 'error' => 'Blocked non-official theme gallery URL.'];
    }

    $body = '';
    $overflow = false;
    $ch = curl_init($url);
    curl_setopt_array($ch, [
        CURLOPT_RETURNTRANSFER => false,
        CURLOPT_SSL_VERIFYPEER => true,
        CURLOPT_SSL_VERIFYHOST => 2,
        CURLOPT_FOLLOWLOCATION => false,
        CURLOPT_CONNECTTIMEOUT => 5,
        CURLOPT_TIMEOUT => 8,
        CURLOPT_USERAGENT => 'EFA-NG-MailWatch/' . (function_exists('mailwatch_version') ? mailwatch_version() : '6.5'),
        CURLOPT_HTTPHEADER => ['Accept: application/json'],
        CURLOPT_WRITEFUNCTION => function ($ch, $chunk) use (&$body, &$overflow, $maxBytes) {
            $len = strlen($chunk);
            if (strlen($body) + $len > $maxBytes) {
                $overflow = true;
                return 0;
            }
            $body .= $chunk;
            return $len;
        },
    ]);
    if (defined('CURLPROTO_HTTPS')) {
        curl_setopt($ch, CURLOPT_PROTOCOLS, CURLPROTO_HTTPS);
    }

    $ok = curl_exec($ch);
    $code = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
    $err = curl_error($ch);
    curl_close($ch);

    if ($overflow) {
        return ['ok' => false, 'error' => 'Gallery response exceeded safe size limit.'];
    }
    if ($ok === false || $code < 200 || $code >= 300) {
        return ['ok' => false, 'error' => 'Unable to reach EFA-NG Theme Gallery (' . ($code > 0 ? "HTTP {$code}" : $err) . '). You can still upload a .efatheme.json file offline.'];
    }
    $decoded = json_decode($body, true, 8);
    if (!is_array($decoded)) {
        return ['ok' => false, 'error' => 'Invalid JSON returned by Theme Gallery.'];
    }
    return ['ok' => true, 'data' => $decoded];
}

/**
 * Fetch paginated themes from official EFA-NG Gallery.
 */
function mw_fetch_gallery_themes($base = 'all', $q = '', $sort = 'top')
{
    $base = in_array($base, ['all', 'light', 'dark'], true) ? $base : 'all';
    $sort = in_array($sort, ['top', 'downloads', 'newest'], true) ? $sort : 'top';
    $qs = http_build_query([
        'base' => $base,
        'q' => substr(trim((string)$q), 0, 60),
        'sort' => $sort,
        'limit' => 24,
    ]);
    $res = mw_gallery_http_get('?' . $qs, 262144);
    if (!$res['ok']) {
        return $res;
    }
    if (empty($res['data']['ok']) || !isset($res['data']['items']) || !is_array($res['data']['items'])) {
        return ['ok' => false, 'error' => 'Unexpected gallery payload.'];
    }
    return ['ok' => true, 'items' => $res['data']['items'], 'total' => (int)($res['data']['total'] ?? 0)];
}

/**
 * Fetch a single .efatheme.json package by slug from official EFA-NG Gallery.
 */
function mw_fetch_gallery_theme_package($slug)
{
    $slug = strtolower(trim((string)$slug));
    if (!preg_match('/^[a-z0-9\-]{2,80}$/', $slug)) {
        return ['ok' => false, 'error' => 'Invalid theme slug.'];
    }
    return mw_gallery_http_get('/' . rawurlencode($slug) . '/download', MW_CUSTOM_THEME_MAX_BYTES);
}

/**
 * Convert #rrggbb to "r, g, b" for safe rgba() tint generation.
 */
function mw_hex_to_rgb_str($hex)
{
    $hex = ltrim((string)$hex, '#');
    return hexdec(substr($hex, 0, 2)) . ', ' . hexdec(substr($hex, 2, 2)) . ', ' . hexdec(substr($hex, 4, 2));
}

/**
 * Blend two #rrggbb colors (ratio 0..1 of $hex2 into $hex1) for subtle zebra striping.
 */
function mw_hex_mix($hex1, $hex2, $ratio)
{
    $h1 = ltrim((string)$hex1, '#');
    $h2 = ltrim((string)$hex2, '#');
    $r = (int)round(hexdec(substr($h1, 0, 2)) * (1 - $ratio) + hexdec(substr($h2, 0, 2)) * $ratio);
    $g = (int)round(hexdec(substr($h1, 2, 2)) * (1 - $ratio) + hexdec(substr($h2, 2, 2)) * $ratio);
    $b = (int)round(hexdec(substr($h1, 4, 2)) * (1 - $ratio) + hexdec(substr($h2, 4, 2)) * $ratio);
    return sprintf('#%02x%02x%02x', max(0, min(255, $r)), max(0, min(255, $g)), max(0, min(255, $b)));
}

/**
 * Deterministically compile a validated custom theme into a safe <style> block.
 * Every emitted value is strictly verified against #RRGGBB or hardcoded allowlists;
 * ZERO raw user text ever enters the stylesheet.
 *
 * @param array<string, mixed> $theme
 * @return string
 */
function mw_compile_custom_theme_css(array $theme)
{
    $val = mw_custom_theme_validate($theme);
    if (!$val['ok']) {
        return '';
    }
    $t = $val['theme'];
    $c = $t['colors'];
    $fonts = mw_custom_theme_allowed_fonts();
    $radii = mw_custom_theme_allowed_radii();
    $fontStack = $fonts[$t['font']]['stack'] ?? $fonts['system']['stack'];
    $rCard = $radii[$t['radius']]['card'] ?? '8px';
    $rCtrl = $radii[$t['radius']]['control'] ?? '6px';

    $cleanRgb = mw_hex_to_rgb_str($c['clean']);
    $spamRgb = mw_hex_to_rgb_str($c['spam']);
    $hspamRgb = mw_hex_to_rgb_str($c['highspam']);
    $virusRgb = mw_hex_to_rgb_str($c['virus']);
    $accentRgb = mw_hex_to_rgb_str($c['accent']);
    $zebraHex = mw_hex_mix($c['surface'], $c['surface_alt'], 0.35);

    $isDark = ($t['base'] === 'dark');
    $rowAlpha = $isDark ? '0.18' : '0.14';
    $rowHoverAlpha = $isDark ? '0.26' : '0.22';
    $badgeAlpha = $isDark ? '0.20' : '0.15';

    $css = "html[data-custom-theme=\"1\"] {\n"
        . "  --dm-bg: {$c['bg']};\n"
        . "  --dm-surface: {$c['surface']};\n"
        . "  --dm-surface-2: {$c['surface_alt']};\n"
        . "  --dm-surface-3: {$c['border']};\n"
        . "  --dm-surface-zebra: {$zebraHex};\n"
        . "  --dm-input-bg: {$c['bg']};\n"
        . "  --dm-border: {$c['border']};\n"
        . "  --dm-border-subtle: {$c['border']};\n"
        . "  --dm-text: {$c['text']};\n"
        . "  --dm-text-2: {$c['text']};\n"
        . "  --dm-muted: {$c['text_muted']};\n"
        . "  --dm-accent: {$c['accent']};\n"
        . "  --dm-accent-hover: {$c['accent_hover']};\n"
        . "  --dm-primary: {$c['accent']};\n"
        . "  --dm-primary-hover: {$c['accent_hover']};\n"
        . "  --bg-card: {$c['surface']};\n"
        . "  --bg-surface: {$c['surface_alt']};\n"
        . "  --bg-subtle: {$c['surface_alt']};\n"
        . "  --border-color: {$c['border']};\n"
        . "  --text-primary: {$c['text']};\n"
        . "  --text-secondary: {$c['text']};\n"
        . "  --text-muted: {$c['text_muted']};\n"
        . "  --mw-ct-card-radius: {$rCard};\n"
        . "  --mw-ct-ctrl-radius: {$rCtrl};\n"
        . "}\n"
        . "html[data-custom-theme=\"1\"], html[data-custom-theme=\"1\"] body {\n"
        . "  background-color: {$c['bg']} !important;\n"
        . "  color: {$c['text']} !important;\n"
        . "  font-family: {$fontStack} !important;\n"
        . "}\n"
        . "html[data-custom-theme=\"1\"] a { color: {$c['accent']}; }\n"
        . "html[data-custom-theme=\"1\"] a:hover { color: {$c['accent_hover']}; }\n"
        . "html[data-custom-theme=\"1\"] #menu, html[data-custom-theme=\"1\"] #menu.modern-light-menu {\n"
        . "  background: {$c['nav_bg']} !important;\n"
        . "  border-color: {$c['border']} !important;\n"
        . "  border-radius: {$rCard} !important;\n"
        . "}\n"
        . "html[data-custom-theme=\"1\"] #menu > li > a, html[data-custom-theme=\"1\"] #menu.modern-light-menu > li > a {\n"
        . "  color: {$c['nav_text']} !important;\n"
        . "  border-radius: {$rCtrl} !important;\n"
        . "}\n"
        . "html[data-custom-theme=\"1\"] #menu li.active > a, html[data-custom-theme=\"1\"] #menu.modern-light-menu > li.active > a {\n"
        . "  background: rgba({$accentRgb}, 0.22) !important;\n"
        . "  color: {$c['accent']} !important;\n"
        . "  border-color: rgba({$accentRgb}, 0.48) !important;\n"
        . "}\n"
        . "html[data-custom-theme=\"1\"] .header-card, html[data-custom-theme=\"1\"] .header-compact-bar,\n"
        . "html[data-custom-theme=\"1\"] .header-full-view, html[data-custom-theme=\"1\"] .mw-header-container,\n"
        . "html[data-custom-theme=\"1\"] .header-brand-box, html[data-custom-theme=\"1\"] .dash-widget-card,\n"
        . "html[data-custom-theme=\"1\"] .stat-card, html[data-custom-theme=\"1\"] .filter-card,\n"
        . "html[data-custom-theme=\"1\"] .inner-container, html[data-custom-theme=\"1\"] .rules-card,\n"
        . "html[data-custom-theme=\"1\"] .tools-card, html[data-custom-theme=\"1\"] .mw-theme-card {\n"
        . "  background-color: {$c['surface']} !important;\n"
        . "  border-color: {$c['border']} !important;\n"
        . "  color: {$c['text']} !important;\n"
        . "  border-radius: {$rCard} !important;\n"
        . "}\n"
        . "html[data-custom-theme=\"1\"] .widget-header, html[data-custom-theme=\"1\"] .widget-subheader,\n"
        . "html[data-custom-theme=\"1\"] .dash-widget-header, html[data-custom-theme=\"1\"] .report-table-toolbar,\n"
        . "html[data-custom-theme=\"1\"] table.mail th, html[data-custom-theme=\"1\"] table.boxtable th,\n"
        . "html[data-custom-theme=\"1\"] table.reportTable th {\n"
        . "  background: {$c['surface_alt']} !important;\n"
        . "  border-color: {$c['border']} !important;\n"
        . "  color: {$c['text']} !important;\n"
        . "}\n"
        . "html[data-custom-theme=\"1\"] .card-table, html[data-custom-theme=\"1\"] .card-table td {\n"
        . "  color: {$c['text']} !important;\n"
        . "  border-bottom-color: {$c['border']} !important;\n"
        . "}\n"
        . "html[data-custom-theme=\"1\"] .card-table td:first-child { color: {$c['text_muted']} !important; }\n"
        . "html[data-custom-theme=\"1\"] button, html[data-custom-theme=\"1\"] input, html[data-custom-theme=\"1\"] select {\n"
        . "  border-radius: {$rCtrl};\n"
        . "}\n"
        . "html[data-custom-theme=\"1\"] table.mail tr.clean td { background-color: {$c['surface']} !important; color: {$c['text']} !important; }\n"
        . "html[data-custom-theme=\"1\"] table.mail tr.spam td { background-color: rgba({$spamRgb}, {$rowAlpha}) !important; }\n"
        . "html[data-custom-theme=\"1\"] table.mail tr.spam:hover td { background-color: rgba({$spamRgb}, {$rowHoverAlpha}) !important; }\n"
        . "html[data-custom-theme=\"1\"] table.mail tr.highspam td { background-color: rgba({$hspamRgb}, {$rowAlpha}) !important; }\n"
        . "html[data-custom-theme=\"1\"] table.mail tr.highspam:hover td { background-color: rgba({$hspamRgb}, {$rowHoverAlpha}) !important; }\n"
        . "html[data-custom-theme=\"1\"] table.mail tr.virus td, html[data-custom-theme=\"1\"] table.mail tr.infected td { background-color: rgba({$virusRgb}, {$rowAlpha}) !important; }\n"
        . "html[data-custom-theme=\"1\"] table.mail tr.virus:hover td { background-color: rgba({$virusRgb}, {$rowHoverAlpha}) !important; }\n"
        . "html[data-custom-theme=\"1\"] span.status-running, html[data-custom-theme=\"1\"] .svc-dot.dot-up {\n"
        . "  background-color: rgba({$cleanRgb}, {$badgeAlpha}) !important;\n"
        . "  color: {$c['clean']} !important;\n"
        . "  border-color: rgba({$cleanRgb}, 0.45) !important;\n"
        . "}\n"
        . "html[data-custom-theme=\"1\"] span.status-stopped, html[data-custom-theme=\"1\"] .svc-dot.dot-down {\n"
        . "  background-color: rgba({$virusRgb}, {$badgeAlpha}) !important;\n"
        . "  color: {$c['virus']} !important;\n"
        . "  border-color: rgba({$virusRgb}, 0.45) !important;\n"
        . "}\n";

    return "<style id=\"mw-custom-theme-style\">\n" . $css . "</style>\n";
}
