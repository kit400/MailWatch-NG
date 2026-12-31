<?php

/*
 * MailWatch for MailScanner
 * Copyright (C) 2003-2026 MailWatch Team
 */

// Include of necessary functions
require_once __DIR__ . '/functions.php';

// Authentication checking
require __DIR__ . '/login.function.php';

html_start(__('toolslinks10'), 0, false, false);

$virusScanner = get_conf_var('VirusScanners');
$userType = $_SESSION['user_type'] ?? 'U';
$isAdmin = ('A' === $userType);
$username = (string)($_SESSION['myusername'] ?? '');
$availableTools = mw_get_available_tools($userType);
$favToolIds = mw_get_user_favorite_tool_ids($username, $userType);
$favSet = array_flip($favToolIds);
$favCount = count($favToolIds);
?>

<div class="tools-links-container">

  <!-- Left Column: Tools -->
  <div class="tools-card">
    <div class="tools-card-header" style="justify-content: space-between; flex-wrap: wrap; gap: 8px;">
      <div style="display:flex; align-items:center; gap:10px;">
        <span class="tools-card-icon"><?php echo mw_icon('tools', '', 18); ?></span>
        <h3 class="tools-card-title"><?php echo __('tools10'); ?></h3>
        <?php echo mw_new_badge('6.6.0'); ?>
      </div>
      <span class="tools-fav-pill" id="otherFavCountPill" title="Pinned tools appear in the My Tools menu in the top navigation bar">
        <?php echo $favCount > 0 ? ('★ ' . $favCount . ' in My Tools') : '☆ Click star to pin to My Tools'; ?>
      </span>
    </div>
    <ul class="tools-list">
      <?php foreach ($availableTools as $tool):
          $isFav = isset($favSet[$tool['id']]);
          $tidEsc = htmlspecialchars($tool['id'], ENT_QUOTES, 'UTF-8');
          $urlEsc = htmlspecialchars($tool['url'], ENT_QUOTES, 'UTF-8');
      ?>
      <li class="tool-fav-row">
        <a href="<?php echo $urlEsc; ?>" class="tool-fav-link">
          <span class="tool-item-icon"><?php echo mw_icon($tool['icon'], '', 16); ?></span>
          <span><?php echo $tool['title']; ?></span>
          <?php if ($tool['new_in'] !== '') { echo mw_new_badge($tool['new_in']); } ?>
        </a>
        <button type="button"
                class="tool-fav-btn<?php echo $isFav ? ' is-fav' : ''; ?>"
                data-tool-id="<?php echo $tidEsc; ?>"
                aria-pressed="<?php echo $isFav ? 'true' : 'false'; ?>"
                title="<?php echo $isFav ? 'Remove from My Tools' : 'Add to My Tools (Favorites)'; ?>"
                onclick="if(window.mwFavTools)window.mwFavTools.toggle('<?php echo $tidEsc; ?>', event)"><?php echo $isFav ? '★' : '☆'; ?></button>
      </li>
      <?php endforeach; ?>
    </ul>
  </div>

  <!-- Right Column: Links -->
  <?php if ($isAdmin): ?>
  <div class="tools-card">
    <div class="tools-card-header">
      <span class="tools-card-icon"><?php echo mw_icon('book', '', 18); ?></span>
      <h3 class="tools-card-title"><?php echo __('links10'); ?></h3>
    </div>
    <ul class="tools-list">
      <li>
        <a href="https://t.me/EFA_NG" target="_blank" rel="noopener noreferrer" style="font-weight: 600;">
          <span class="tool-item-icon" style="color: #24A1DE;"><?php echo mw_icon('telegram', '', 16); ?></span>
          <span>EFA-NG Official Telegram Channel</span>
          <span class="external-arrow" style="color: #24A1DE;">↗</span>
        </a>
      </li>
      <li>
        <a href="https://efa-ng.space.ua" target="_blank" rel="noopener noreferrer">
          <span class="tool-item-icon"><?php echo mw_icon('globe', '', 16); ?></span>
          <span>EFA-NG Project Portal</span>
          <span class="external-arrow">↗</span>
        </a>
      </li>
      <li>
        <a href="https://mailwatch.org" target="_blank" rel="noopener noreferrer">
          <span class="tool-item-icon"><?php echo mw_icon('shield', '', 16); ?></span>
          <span>MailWatch for MailScanner</span>
          <span class="external-arrow">↗</span>
        </a>
      </li>
      <li>
        <a href="https://www.mailscanner.info" target="_blank" rel="noopener noreferrer">
          <span class="tool-item-icon"><?php echo mw_icon('book', '', 16); ?></span>
          <span>MailScanner Official Site</span>
          <span class="external-arrow">↗</span>
        </a>
      </li>

      <?php if (true === get_conf_truefalse('UseSpamAssassin')): ?>
      <li>
        <a href="https://spamassassin.apache.org/" target="_blank" rel="noopener noreferrer">
          <span class="tool-item-icon"><?php echo mw_icon('search', '', 16); ?></span>
          <span>Apache SpamAssassin</span>
          <span class="external-arrow">↗</span>
        </a>
      </li>
      <?php endif; ?>

      <?php if (preg_match('/sophos/i', $virusScanner)): ?>
      <li>
        <a href="https://www.sophos.com" target="_blank" rel="noopener noreferrer">
          <span class="tool-item-icon"><?php echo mw_icon('shield', '', 16); ?></span>
          <span>Sophos Antivirus</span>
          <span class="external-arrow">↗</span>
        </a>
      </li>
      <?php endif; ?>

      <?php if (preg_match('/clam/i', $virusScanner)): ?>
      <li>
        <a href="https://clamav.net" target="_blank" rel="noopener noreferrer">
          <span class="tool-item-icon"><?php echo mw_icon('shield', '', 16); ?></span>
          <span>ClamAV Antivirus</span>
          <span class="external-arrow">↗</span>
        </a>
      </li>
      <?php endif; ?>

      <li>
        <a href="https://mxtoolbox.com/NetworkTools.aspx" target="_blank" rel="noopener noreferrer">
          <span class="tool-item-icon"><?php echo mw_icon('tools', '', 16); ?></span>
          <span>MXToolbox Network Tools</span>
          <span class="external-arrow">↗</span>
        </a>
      </li>
      <li>
        <a href="https://multirbl.valli.org/" target="_blank" rel="noopener noreferrer">
          <span class="tool-item-icon"><?php echo mw_icon('shield', '', 16); ?></span>
          <span>Multi-RBL Blacklist Check</span>
          <span class="external-arrow">↗</span>
        </a>
      </li>
    </ul>
  </div>
  <?php endif; ?>

</div>

<?php
// Add footer
html_end();
// Close any open db connections
dbclose();
