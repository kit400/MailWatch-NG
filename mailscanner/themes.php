<?php

/*
 * MailWatch for MailScanner / EFA-NG
 * Personal Themes & Official Community Gallery Installer (All Authenticated Users)
 *
 * Security-First Architecture:
 * - Strictly isolated per-user DB storage (user_custom_themes) — zero disk writes.
 * - Zero arbitrary CSS / JS / external fonts — strict 14-token #RRGGBB JSON schema v1.
 * - Hardened HTTPS-only Gallery client strictly pinned to https://efa-ng.space.ua/api/v1/themes.
 * - Supports 100% offline .efatheme.json import and ?theme=reset recovery.
 */

require_once __DIR__ . '/functions.php';
require __DIR__ . '/login.function.php';

$username = (string)($_SESSION['myusername'] ?? '');
$csrfToken = (string)($_SESSION['token'] ?? '');
$flashOk = '';
$flashErr = '';

// Handle export download BEFORE HTML output
if (isset($_GET['export']) && is_string($_GET['export'])) {
    $expSlug = strtolower(trim($_GET['export']));
    $ct = mw_get_user_custom_theme($username, $expSlug);
    if ($ct !== null) {
        $pkg = [
            'format' => 'efa-ng-theme',
            'schema_version' => 1,
            'slug' => $ct['slug'],
            'name' => $ct['name'],
            'description' => $ct['description'],
            'author' => $ct['author'],
            'base' => $ct['base'],
            'font' => $ct['font'],
            'radius' => $ct['radius'],
            'colors' => $ct['colors'],
            'source' => 'https://efa-ng.space.ua/themes',
        ];
        $pkg['integrity_sha256'] = hash('sha256', (string)json_encode([
            'schema_version' => 1,
            'base' => $pkg['base'],
            'font' => $pkg['font'],
            'radius' => $pkg['radius'],
            'colors' => $pkg['colors'],
        ], JSON_UNESCAPED_SLASHES));
        header('Content-Type: application/json; charset=UTF-8');
        header('X-Content-Type-Options: nosniff');
        header('Content-Disposition: attachment; filename="' . preg_replace('/[^a-z0-9\-]/', '', $ct['slug']) . '.efatheme.json"');
        echo json_encode($pkg, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) . "\n";
        dbclose();
        exit;
    }
}

// Helper to persist user's active theme + cookie cleanly
$activateTheme = function ($mode) use ($username) {
    mw_ensure_user_custom_themes_table();
    $prefs = get_user_preferences($username);
    $prefs['theme'] = $mode;
    save_user_preferences($username, $prefs);
    $cookieParams = session_get_cookie_params();
    $isHttps = (isset($_SERVER['HTTPS']) && 'on' === $_SERVER['HTTPS'])
        || (isset($_SERVER['HTTP_X_FORWARDED_PROTO']) && 'https' === $_SERVER['HTTP_X_FORWARDED_PROTO']);
    setcookie('MW_THEME', $mode, [
        'expires' => time() + 31536000,
        'path' => $cookieParams['path'] ?: '/',
        'domain' => $cookieParams['domain'] ?: '',
        'secure' => $isHttps,
        'httponly' => false,
        'samesite' => 'Lax',
    ]);
    $_COOKIE['MW_THEME'] = $mode;
};

// Handle POST actions (CSRF protected)
if ('POST' === strtoupper($_SERVER['REQUEST_METHOD'] ?? 'GET')) {
    $postedToken = (string)($_POST['token'] ?? '');
    if ($postedToken === '' || $csrfToken === '' || !hash_equals($csrfToken, $postedToken)) {
        $flashErr = 'Invalid security token. Please reload the page and try again.';
    } else {
        $action = trim((string)($_POST['action'] ?? ''));

        if ($action === 'apply_theme') {
            $mode = mw_normalize_theme_mode($_POST['mode'] ?? 'auto');
            if (strpos($mode, 'custom:') === 0) {
                $slug = substr($mode, 7);
                if (mw_get_user_custom_theme($username, $slug) === null) {
                    $flashErr = 'Selected custom theme was not found in your library.';
                } else {
                    $activateTheme($mode);
                    header('Location: themes.php?msg=applied');
                    dbclose();
                    exit;
                }
            } else {
                $activateTheme($mode);
                header('Location: themes.php?msg=applied');
                dbclose();
                exit;
            }
        } elseif ($action === 'install_gallery') {
            $slug = strtolower(trim((string)($_POST['slug'] ?? '')));
            $fetched = mw_fetch_gallery_theme_package($slug);
            if (!$fetched['ok']) {
                $flashErr = (string)($fetched['error'] ?? 'Failed to fetch theme from gallery.');
            } else {
                $saved = mw_save_user_custom_theme($username, $fetched['data'], $slug);
                if (!$saved['ok']) {
                    $flashErr = (string)($saved['error'] ?? 'Theme failed security validation.');
                } else {
                    $activateTheme('custom:' . $saved['theme']['slug']);
                    header('Location: themes.php?msg=installed&t=' . urlencode($saved['theme']['name']));
                    dbclose();
                    exit;
                }
            }
        } elseif ($action === 'import_json') {
            $rawJson = '';
            if (isset($_FILES['theme_file']) && (int)($_FILES['theme_file']['error'] ?? UPLOAD_ERR_NO_FILE) === UPLOAD_ERR_OK) {
                if ((int)$_FILES['theme_file']['size'] > MW_CUSTOM_THEME_MAX_BYTES) {
                    $flashErr = 'Uploaded theme file exceeds the 16 KB safety limit.';
                } else {
                    $rawJson = (string)file_get_contents($_FILES['theme_file']['tmp_name']);
                }
            } elseif (!empty($_POST['theme_json'])) {
                $rawJson = (string)$_POST['theme_json'];
                if (strlen($rawJson) > MW_CUSTOM_THEME_MAX_BYTES) {
                    $flashErr = 'Pasted theme JSON exceeds the 16 KB safety limit.';
                    $rawJson = '';
                }
            } else {
                $flashErr = 'Please select a .efatheme.json file or paste theme JSON.';
            }

            if ($flashErr === '' && $rawJson !== '') {
                $decoded = json_decode($rawJson, true, 6);
                if (!is_array($decoded)) {
                    $flashErr = 'Invalid JSON format. Please upload a valid .efatheme.json theme file.';
                } else {
                    $saved = mw_save_user_custom_theme($username, $decoded, (string)($decoded['slug'] ?? ''));
                    if (!$saved['ok']) {
                        $flashErr = (string)($saved['error'] ?? 'Theme rejected by security validator.');
                    } else {
                        if (!empty($_POST['apply_now'])) {
                            $activateTheme('custom:' . $saved['theme']['slug']);
                        }
                        header('Location: themes.php?msg=imported&t=' . urlencode($saved['theme']['name']));
                        dbclose();
                        exit;
                    }
                }
            }
        } elseif ($action === 'delete_theme') {
            $slug = strtolower(trim((string)($_POST['slug'] ?? '')));
            if (mw_delete_user_custom_theme($username, $slug)) {
                header('Location: themes.php?msg=deleted');
                dbclose();
                exit;
            }
            $flashErr = 'Could not delete theme.';
        }
    }
}

if (isset($_GET['msg'])) {
    $tName = htmlspecialchars((string)($_GET['t'] ?? ''), ENT_QUOTES, 'UTF-8');
    switch ($_GET['msg']) {
        case 'applied':
            $flashOk = 'Theme applied to your account.';
            break;
        case 'installed':
            $flashOk = 'Installed & activated "' . $tName . '" from EFA-NG Official Gallery.';
            break;
        case 'imported':
            $flashOk = 'Safely validated & imported "' . $tName . '" into your personal theme library.';
            break;
        case 'deleted':
            $flashOk = 'Custom theme removed from your library.';
            break;
    }
}

$activeMode = mw_get_user_theme_mode();
$myThemes = mw_get_user_custom_themes($username);
$installedSlugs = [];
foreach ($myThemes as $mt) {
    $installedSlugs[$mt['slug']] = true;
    if (!empty($mt['source_slug'])) {
        $installedSlugs[$mt['source_slug']] = true;
    }
}

$galBase = in_array($_GET['base'] ?? 'all', ['all', 'dark', 'light'], true) ? (string)($_GET['base'] ?? 'all') : 'all';
$galSort = in_array($_GET['sort'] ?? 'top', ['top', 'downloads', 'newest'], true) ? (string)($_GET['sort'] ?? 'top') : 'top';
$galQuery = trim((string)($_GET['q'] ?? ''));
$galleryRes = mw_fetch_gallery_themes($galBase, $galQuery, $galSort);
$fontsMap = mw_custom_theme_allowed_fonts();

html_start('Themes &amp; Community Gallery', 0, false, false);
?>
<style>
.mwt-wrap { max-width: 1320px; margin: 14px auto 30px; padding: 0 14px; }
.mwt-hero {
  background: var(--bg-card, #ffffff);
  border: 1px solid var(--border-color, #e2e8f0);
  border-radius: 12px;
  padding: 20px 24px;
  margin-bottom: 18px;
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 16px;
}
.mwt-hero h1 { margin: 0 0 6px; font-size: 21px; font-weight: 800; color: var(--text-primary, #0f172a); }
.mwt-hero p { margin: 0; font-size: 13px; color: var(--text-muted, #64748b); max-width: 720px; line-height: 1.5; }
.mwt-actions { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; }
.mwt-btn {
  display: inline-flex; align-items: center; gap: 6px;
  padding: 8px 14px; border-radius: 8px; font-size: 12.5px; font-weight: 600;
  border: 1px solid var(--border-color, #cbd5e1);
  background: var(--bg-subtle, #f8fafc); color: var(--text-primary, #0f172a);
  text-decoration: none; cursor: pointer; transition: all 0.15s ease;
}
.mwt-btn:hover { opacity: 0.92; transform: translateY(-1px); }
.mwt-btn-primary { background: #2563eb; border-color: #2563eb; color: #ffffff !important; }
.mwt-btn-violet { background: #7c3aed; border-color: #7c3aed; color: #ffffff !important; }
.mwt-btn-danger { background: rgba(220, 38, 38, 0.12); border-color: rgba(220, 38, 38, 0.35); color: #ef4444 !important; }
.mwt-sec-badge {
  display: inline-flex; align-items: center; gap: 6px; margin-top: 8px;
  padding: 4px 10px; border-radius: 999px; font-size: 11px; font-weight: 600;
  background: rgba(16, 185, 129, 0.12); border: 1px solid rgba(16, 185, 129, 0.32); color: #10b981;
}
.mwt-flash { padding: 11px 15px; border-radius: 9px; margin-bottom: 16px; font-size: 13px; font-weight: 600; }
.mwt-flash-ok { background: rgba(16, 185, 129, 0.14); border: 1px solid rgba(16, 185, 129, 0.4); color: #10b981; }
.mwt-flash-err { background: rgba(239, 68, 68, 0.14); border: 1px solid rgba(239, 68, 68, 0.4); color: #ef4444; }
.mwt-section {
  background: var(--bg-card, #ffffff);
  border: 1px solid var(--border-color, #e2e8f0);
  border-radius: 12px;
  padding: 18px 20px;
  margin-bottom: 18px;
}
.mwt-section-hdr { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 10px; margin-bottom: 14px; }
.mwt-section-title { margin: 0; font-size: 15.5px; font-weight: 700; color: var(--text-primary, #0f172a); }
.mwt-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(290px, 1fr)); gap: 14px; }
.mw-theme-card {
  border: 1px solid var(--border-color, #e2e8f0);
  border-radius: 10px;
  overflow: hidden;
  background: var(--bg-card, #ffffff);
  display: flex;
  flex-direction: column;
  transition: border-color 0.15s ease, box-shadow 0.15s ease;
}
.mw-theme-card.is-active {
  border-color: #3b82f6 !important;
  box-shadow: 0 0 0 2px rgba(59, 130, 246, 0.25);
}
.mwt-card-body { padding: 12px 14px; flex: 1; display: flex; flex-direction: column; gap: 8px; }
.mwt-card-top { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.mwt-card-name { font-weight: 700; font-size: 13.5px; color: var(--text-primary, #0f172a); }
.mwt-card-desc { font-size: 12px; color: var(--text-muted, #64748b); line-height: 1.4; min-height: 32px; }
.mwt-card-meta { display: flex; align-items: center; justify-content: space-between; font-size: 11px; color: var(--text-muted, #64748b); }
.mwt-card-btns { display: flex; gap: 6px; margin-top: auto; padding-top: 6px; }
.mwt-pill { padding: 2px 7px; border-radius: 999px; font-size: 10px; font-weight: 700; border: 1px solid var(--border-color, #cbd5e1); }
.mwt-pill-active { background: rgba(37, 99, 235, 0.16); color: #3b82f6; border-color: rgba(59, 130, 246, 0.45); }
.mwt-import-box {
  display: grid; grid-template-columns: 1fr 1fr; gap: 16px;
}
@media (max-width: 820px) { .mwt-import-box { grid-template-columns: 1fr; } }
.mwt-filter-form { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
.mwt-filter-form input[type="text"], .mwt-filter-form select {
  padding: 6px 10px; border-radius: 7px; font-size: 12.5px;
  border: 1px solid var(--border-color, #cbd5e1);
  background: var(--bg-subtle, #f8fafc); color: var(--text-primary, #0f172a);
}
</style>

<div class="mwt-wrap">
  <div class="mwt-hero">
    <div>
      <h1>🎨 Themes &amp; Official Community Gallery <?php echo mw_new_badge('6.5.0'); ?></h1>
      <p>Personalize your MailWatch-NG interface privately for <strong><?php echo htmlspecialchars($username, ENT_QUOTES, 'UTF-8'); ?></strong>. Install verified themes directly from <code>efa-ng.space.ua</code>, design your own in the Online Theme Studio, or import a <code>.efatheme.json</code> file offline.</p>
      <div class="mwt-sec-badge">🛡️ Security Verified: Strict 14-token hex JSON • Zero arbitrary CSS/JS • Per-user isolated • Recovery: ?theme=reset</div>
    </div>
    <div class="mwt-actions">
      <a href="https://efa-ng.space.ua/themes/studio" target="_blank" rel="noopener noreferrer" class="mwt-btn mwt-btn-violet">✨ Open Online Theme Studio ↗</a>
      <a href="https://efa-ng.space.ua/themes" target="_blank" rel="noopener noreferrer" class="mwt-btn">🌐 Portal Gallery &amp; Ratings ↗</a>
      <a href="themes.php?theme=reset" class="mwt-btn" title="Instant recovery to default Auto (System) theme">🔄 Reset to Auto</a>
    </div>
  </div>

  <?php if ($flashOk !== ''): ?>
    <div class="mwt-flash mwt-flash-ok">✅ <?php echo $flashOk; ?></div>
  <?php endif; ?>
  <?php if ($flashErr !== ''): ?>
    <div class="mwt-flash mwt-flash-err">⚠️ <?php echo htmlspecialchars($flashErr, ENT_QUOTES, 'UTF-8'); ?></div>
  <?php endif; ?>

  <!-- Section 1: Built-in & Personal Installed Themes -->
  <div class="mwt-section">
    <div class="mwt-section-hdr">
      <h2 class="mwt-section-title">💼 My Themes (<?php echo count($myThemes); ?> / <?php echo MW_CUSTOM_THEME_MAX_PER_USER; ?> custom installed)</h2>
      <span style="font-size:12px;color:var(--text-muted,#64748b);">Active: <strong><?php echo htmlspecialchars($activeMode, ENT_QUOTES, 'UTF-8'); ?></strong></span>
    </div>

    <div class="mwt-grid">
      <?php
      $builtIns = [
          ['mode' => 'auto', 'name' => '🖥️ Auto (System)', 'desc' => 'Automatically matches your OS Light or Dark preference in real time.', 'bg' => '#1e293b', 'surface' => '#ffffff', 'accent' => '#3b82f6'],
          ['mode' => 'light', 'name' => '☀️ Classic Light', 'desc' => 'Crisp standard EFA-NG high-contrast light interface.', 'bg' => '#f1f5f9', 'surface' => '#ffffff', 'accent' => '#2563eb'],
          ['mode' => 'dark', 'name' => '🌙 Midnight Dark', 'desc' => 'Official EFA-NG Slate dark palette for desktop, charts & mobile.', 'bg' => '#0b1120', 'surface' => '#111827', 'accent' => '#60a5fa'],
      ];
      foreach ($builtIns as $bi):
          $isAct = ($activeMode === $bi['mode']);
      ?>
        <div class="mw-theme-card <?php echo $isAct ? 'is-active' : ''; ?>">
          <div style="height:26px;background:linear-gradient(90deg,<?php echo $bi['bg']; ?> 0%,<?php echo $bi['surface']; ?> 65%,<?php echo $bi['accent']; ?> 100%);border-bottom:1px solid var(--border-color,#e2e8f0);"></div>
          <div class="mwt-card-body">
            <div class="mwt-card-top">
              <span class="mwt-card-name"><?php echo $bi['name']; ?></span>
              <?php if ($isAct): ?><span class="mwt-pill mwt-pill-active">Active</span><?php endif; ?>
            </div>
            <div class="mwt-card-desc"><?php echo $bi['desc']; ?></div>
            <div class="mwt-card-btns">
              <form method="post" style="flex:1;margin:0;">
                <input type="hidden" name="token" value="<?php echo htmlspecialchars($csrfToken, ENT_QUOTES, 'UTF-8'); ?>">
                <input type="hidden" name="action" value="apply_theme">
                <input type="hidden" name="mode" value="<?php echo $bi['mode']; ?>">
                <button type="submit" class="mwt-btn <?php echo $isAct ? '' : 'mwt-btn-primary'; ?>" style="width:100%;justify-content:center;" <?php echo $isAct ? 'disabled' : ''; ?>>
                  <?php echo $isAct ? '✓ Active' : 'Apply'; ?>
                </button>
              </form>
            </div>
          </div>
        </div>
      <?php endforeach; ?>

      <?php foreach ($myThemes as $mt):
          $modeVal = 'custom:' . $mt['slug'];
          $isAct = ($activeMode === $modeVal);
          $c = $mt['colors'];
      ?>
        <div class="mw-theme-card <?php echo $isAct ? 'is-active' : ''; ?>">
          <div style="padding:8px 10px;background:<?php echo $c['bg']; ?>;border-bottom:1px solid <?php echo $c['border']; ?>;">
            <div style="background:<?php echo $c['nav_bg']; ?>;color:<?php echo $c['nav_text']; ?>;border:1px solid <?php echo $c['border']; ?>;border-radius:5px;padding:4px 7px;font-size:10px;font-weight:700;display:flex;justify-content:space-between;align-items:center;">
              <span>EFA-NG</span>
              <span style="display:inline-flex;gap:4px;">
                <span style="width:8px;height:8px;border-radius:50%;background:<?php echo $c['accent']; ?>;display:inline-block;"></span>
                <span style="width:8px;height:8px;border-radius:50%;background:<?php echo $c['clean']; ?>;display:inline-block;"></span>
                <span style="width:8px;height:8px;border-radius:50%;background:<?php echo $c['spam']; ?>;display:inline-block;"></span>
                <span style="width:8px;height:8px;border-radius:50%;background:<?php echo $c['virus']; ?>;display:inline-block;"></span>
              </span>
            </div>
          </div>
          <div class="mwt-card-body">
            <div class="mwt-card-top">
              <span class="mwt-card-name"><?php echo htmlspecialchars($mt['name'], ENT_QUOTES, 'UTF-8'); ?></span>
              <div style="display:flex;gap:4px;">
                <span class="mwt-pill"><?php echo $mt['base'] === 'light' ? '☀️ Light' : '🌙 Dark'; ?></span>
                <?php if ($isAct): ?><span class="mwt-pill mwt-pill-active">Active</span><?php endif; ?>
              </div>
            </div>
            <div class="mwt-card-desc"><?php echo htmlspecialchars($mt['description'] ?: 'Personal custom theme.', ENT_QUOTES, 'UTF-8'); ?></div>
            <div class="mwt-card-meta">
              <span>by <?php echo htmlspecialchars($mt['author'], ENT_QUOTES, 'UTF-8'); ?></span>
              <span><?php echo htmlspecialchars($fontsMap[$mt['font']]['label'] ?? $mt['font'], ENT_QUOTES, 'UTF-8'); ?></span>
            </div>
            <div class="mwt-card-btns">
              <form method="post" style="flex:1;margin:0;">
                <input type="hidden" name="token" value="<?php echo htmlspecialchars($csrfToken, ENT_QUOTES, 'UTF-8'); ?>">
                <input type="hidden" name="action" value="apply_theme">
                <input type="hidden" name="mode" value="<?php echo htmlspecialchars($modeVal, ENT_QUOTES, 'UTF-8'); ?>">
                <button type="submit" class="mwt-btn <?php echo $isAct ? '' : 'mwt-btn-primary'; ?>" style="width:100%;justify-content:center;" <?php echo $isAct ? 'disabled' : ''; ?>>
                  <?php echo $isAct ? '✓ Active' : 'Apply'; ?>
                </button>
              </form>
              <a href="themes.php?export=<?php echo urlencode($mt['slug']); ?>" class="mwt-btn" title="Export .efatheme.json">⬇️</a>
              <form method="post" style="margin:0;" onsubmit="return confirm('Delete this custom theme from your library?');">
                <input type="hidden" name="token" value="<?php echo htmlspecialchars($csrfToken, ENT_QUOTES, 'UTF-8'); ?>">
                <input type="hidden" name="action" value="delete_theme">
                <input type="hidden" name="slug" value="<?php echo htmlspecialchars($mt['slug'], ENT_QUOTES, 'UTF-8'); ?>">
                <button type="submit" class="mwt-btn mwt-btn-danger" title="Delete theme">🗑️</button>
              </form>
            </div>
          </div>
        </div>
      <?php endforeach; ?>
    </div>
  </div>

  <!-- Section 2: Offline .efatheme.json Import -->
  <div class="mwt-section">
    <div class="mwt-section-hdr">
      <h2 class="mwt-section-title">📂 Import Local Theme File (<code>.efatheme.json</code>)</h2>
      <span style="font-size:12px;color:var(--text-muted,#64748b);">Works 100% offline • Max 16 KB • Schema v1 validated</span>
    </div>
    <form method="post" enctype="multipart/form-data">
      <input type="hidden" name="token" value="<?php echo htmlspecialchars($csrfToken, ENT_QUOTES, 'UTF-8'); ?>">
      <input type="hidden" name="action" value="import_json">
      <div class="mwt-import-box">
        <div>
          <label style="display:block;font-size:12px;font-weight:600;margin-bottom:6px;">Upload <code>.efatheme.json</code> file:</label>
          <input type="file" name="theme_file" accept=".json,.efatheme.json,application/json" style="width:100%;padding:8px;border:1px dashed var(--border-color,#94a3b8);border-radius:8px;">
        </div>
        <div>
          <label style="display:block;font-size:12px;font-weight:600;margin-bottom:6px;">Or paste JSON copied from Theme Studio:</label>
          <textarea name="theme_json" rows="2" placeholder='{"format":"efa-ng-theme","schema_version":1,...}' style="width:100%;padding:7px 9px;font-family:monospace;font-size:11.5px;border-radius:8px;"></textarea>
        </div>
      </div>
      <div style="margin-top:12px;display:flex;align-items:center;gap:14px;flex-wrap:wrap;">
        <label style="font-size:12.5px;display:inline-flex;align-items:center;gap:6px;cursor:pointer;">
          <input type="checkbox" name="apply_now" value="1" checked>
          <span>Apply immediately after safe validation</span>
        </label>
        <button type="submit" class="mwt-btn mwt-btn-primary">🛡️ Validate &amp; Import Theme</button>
      </div>
    </form>
  </div>

  <!-- Section 3: Official EFA-NG Community Gallery -->
  <div class="mwt-section">
    <div class="mwt-section-hdr">
      <h2 class="mwt-section-title">🌍 Official EFA-NG Community Theme Gallery</h2>
      <form method="get" class="mwt-filter-form">
        <input type="text" name="q" value="<?php echo htmlspecialchars($galQuery, ENT_QUOTES, 'UTF-8'); ?>" placeholder="Search themes...">
        <select name="base">
          <option value="all" <?php echo $galBase === 'all' ? 'selected' : ''; ?>>All Bases</option>
          <option value="dark" <?php echo $galBase === 'dark' ? 'selected' : ''; ?>>🌙 Dark</option>
          <option value="light" <?php echo $galBase === 'light' ? 'selected' : ''; ?>>☀️ Light</option>
        </select>
        <select name="sort">
          <option value="top" <?php echo $galSort === 'top' ? 'selected' : ''; ?>>Top Rated</option>
          <option value="downloads" <?php echo $galSort === 'downloads' ? 'selected' : ''; ?>>Most Installed</option>
          <option value="newest" <?php echo $galSort === 'newest' ? 'selected' : ''; ?>>Newest</option>
        </select>
        <button type="submit" class="mwt-btn">Filter</button>
      </form>
    </div>

    <?php if (!$galleryRes['ok']): ?>
      <div class="mwt-flash mwt-flash-err">
        <?php echo htmlspecialchars((string)$galleryRes['error'], ENT_QUOTES, 'UTF-8'); ?>
      </div>
    <?php elseif (empty($galleryRes['items'])): ?>
      <p style="font-size:13px;color:var(--text-muted,#64748b);text-align:center;padding:24px 0;">No themes matched your filter.</p>
    <?php else: ?>
      <div class="mwt-grid">
        <?php foreach ($galleryRes['items'] as $gt):
            $gc = is_array($gt['colors'] ?? null) ? $gt['colors'] : [];
            $safeHex = function ($k, $fb) use ($gc) {
                $v = (string)($gc[$k] ?? '');
                return preg_match('/^#[0-9a-fA-F]{6}$/', $v) ? $v : $fb;
            };
            $gBg = $safeHex('bg', '#0b1120');
            $gSurf = $safeHex('surface', '#111827');
            $gNav = $safeHex('nav_bg', '#111827');
            $gNavTxt = $safeHex('nav_text', '#e2e8f0');
            $gBorder = $safeHex('border', '#2d3b52');
            $gTxt = $safeHex('text', '#f1f5f9');
            $gAcc = $safeHex('accent', '#3b82f6');
            $gClean = $safeHex('clean', '#10b981');
            $gSpam = $safeHex('spam', '#f59e0b');
            $gVirus = $safeHex('virus', '#ef4444');
            $gSlug = (string)($gt['slug'] ?? '');
            $already = isset($installedSlugs[$gSlug]);
            $rAvg = (float)($gt['rating_avg'] ?? 0);
            $rCnt = (int)($gt['rating_count'] ?? 0);
        ?>
          <div class="mw-theme-card">
            <div style="background:<?php echo $gBg; ?>;padding:10px;border-bottom:1px solid <?php echo $gBorder; ?>;">
              <div style="background:<?php echo $gNav; ?>;color:<?php echo $gNavTxt; ?>;border:1px solid <?php echo $gBorder; ?>;border-radius:6px;padding:4px 8px;display:flex;justify-content:space-between;align-items:center;font-size:10px;font-weight:700;margin-bottom:6px;">
                <span>EFA-NG</span>
                <span style="background:<?php echo $gAcc; ?>;color:#fff;padding:1px 6px;border-radius:4px;font-size:9px;">Dashboard</span>
              </div>
              <div style="background:<?php echo $gSurf; ?>;color:<?php echo $gTxt; ?>;border:1px solid <?php echo $gBorder; ?>;border-radius:6px;padding:6px 8px;font-size:10px;display:flex;justify-content:space-between;align-items:center;">
                <span>mail@example.com</span>
                <span style="display:inline-flex;gap:4px;">
                  <span style="color:<?php echo $gClean; ?>;font-weight:700;">●</span>
                  <span style="color:<?php echo $gSpam; ?>;font-weight:700;">●</span>
                  <span style="color:<?php echo $gVirus; ?>;font-weight:700;">●</span>
                </span>
              </div>
            </div>
            <div class="mwt-card-body">
              <div class="mwt-card-top">
                <span class="mwt-card-name"><?php echo htmlspecialchars((string)($gt['name'] ?? ''), ENT_QUOTES, 'UTF-8'); ?></span>
                <div style="display:flex;gap:4px;">
                  <?php if (!empty($gt['is_official'])): ?><span class="mwt-pill" style="color:#38bdf8;border-color:rgba(56,189,248,0.4);">Official</span><?php endif; ?>
                  <span class="mwt-pill"><?php echo (($gt['base'] ?? 'dark') === 'light') ? '☀️ Light' : '🌙 Dark'; ?></span>
                </div>
              </div>
              <div class="mwt-card-desc"><?php echo htmlspecialchars((string)($gt['description'] ?? ''), ENT_QUOTES, 'UTF-8'); ?></div>
              <div class="mwt-card-meta">
                <span>by <?php echo htmlspecialchars((string)($gt['author'] ?? 'Anonymous'), ENT_QUOTES, 'UTF-8'); ?></span>
                <span>★ <?php echo $rCnt > 0 ? number_format($rAvg, 1) . " ({$rCnt})" : 'New'; ?> • ⬇️ <?php echo (int)($gt['downloads'] ?? 0); ?></span>
              </div>
              <div class="mwt-card-btns">
                <form method="post" style="flex:1;margin:0;">
                  <input type="hidden" name="token" value="<?php echo htmlspecialchars($csrfToken, ENT_QUOTES, 'UTF-8'); ?>">
                  <input type="hidden" name="action" value="install_gallery">
                  <input type="hidden" name="slug" value="<?php echo htmlspecialchars($gSlug, ENT_QUOTES, 'UTF-8'); ?>">
                  <button type="submit" class="mwt-btn mwt-btn-primary" style="width:100%;justify-content:center;">
                    <?php echo $already ? '🔄 Re-install &amp; Apply' : '⬇️ Install &amp; Apply'; ?>
                  </button>
                </form>
                <a href="https://efa-ng.space.ua/themes/studio?fork=<?php echo urlencode($gSlug); ?>" target="_blank" rel="noopener noreferrer" class="mwt-btn" title="Remix in Online Theme Studio">🎨</a>
              </div>
            </div>
          </div>
        <?php endforeach; ?>
      </div>
    <?php endif; ?>
  </div>
</div>
<?php
html_end();
dbclose();
