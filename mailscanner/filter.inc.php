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

/**
 * Class Filter.
 */
class Filter
{
    public $item = [];
    public $operators = [];
    public $columns = [];
    public $reports = [];
    public $last_operator;
    public $last_column;
    public $last_value;
    public $last_logic = 'AND';
    public $display_last = 0;

    /**
     * Filter constructor.
     */
    public function __construct()
    {
        $this->operators = [
            '=' => __('equal09'),
            '<>' => __('notequal09'),
            '>' => __('greater09'),
            '>=' => __('greaterequal09'),
            '<' => __('less09'),
            '<=' => __('lessequal09'),
            'LIKE' => __('like09'),
            'NOT LIKE' => __('notlike09'),
            'REGEXP' => __('regexp09'),
            'NOT REGEXP' => __('notregexp09'),
            'IS NULL' => __('isnull09'),
            'IS NOT NULL' => __('isnotnull09'),
        ];
        $this->columns = [
            'date' => __('date09'),
            'headers' => __('headers09'),
            'id' => __('id09'),
            'size' => __('size09'),
            'from_address' => __('fromaddress09'),
            'from_domain' => __('fromdomain09'),
            'to_address' => __('toaddress09'),
            'to_domain' => __('todomain09'),
            'subject' => __('subject09'),
            'clientip' => __('clientip09'),
            'isspam' => __('isspam09'),
            'ishighspam' => __('ishighspam09'),
            'issaspam' => __('issaspam09'),
            'isrblspam' => __('isrblspam09'),
            'spamwhitelisted' => __('spamwhitelisted09'),
            'spamblacklisted' => __('spamblacklisted09'),
            'sascore' => __('sascore09'),
            'spamreport' => __('spamreport09'),
            'ismcp' => __('ismcp09'),
            'ishighmcp' => __('ishighmcp09'),
            'issamcp' => __('issamcp09'),
            'mcpwhitelisted' => __('mcpwhitelisted09'),
            'mcpblacklisted' => __('mcpblacklisted09'),
            'mcpscore' => __('mcpscore09'),
            'mcpreport' => __('mcpreport09'),
            'virusinfected' => __('virusinfected09'),
            'nameinfected' => __('nameinfected09'),
            'otherinfected' => __('otherinfected09'),
            'report' => __('report09'),
            'hostname' => __('hostname09'),
            'released' => __('released09'),
            'salearn' => __('learned09'),
        ];
    }

    /**
     * @param string $column
     * @param string $operator
     * @param string $value
     * @param string $logic
     * @return void
     */
    public function Add($column, $operator, $value, $logic = 'AND')
    {
        // Trim leading/trailing whitespace (including NBSP from copy-paste)
        $value = preg_replace('/^[\s\x{00A0}]+|[\s\x{00A0}]+$/u', '', (string)$value);
        // Don't show the last column, operator, and value now
        $value = deepSanitizeInput($value, 'string');
        $value = trim((string)$value);
        if (!$this->ValidateOperator($operator) || !$this->ValidateColumn($column)
            || !validateInput($value, 'general')) {
            return;
        }
        $this->display_last = 0;

        $logic = (strtoupper((string)$logic) === 'OR') ? 'OR' : 'AND';
        $this->last_logic = $logic;

        // Make sure this is not a duplicate; if exists, update logic connective
        foreach ($this->item as $k => &$val) {
            if (($val[0] === $column) && ($val[1] === $operator) && ($val[2] === $value)) {
                $val[3] = (0 === $k) ? 'AND' : $logic;
                $this->RecordHistory();
                return;
            }
        }
        unset($val);

        $newItem = [$column, $operator, $value, (0 === count($this->item)) ? 'AND' : $logic];
        $this->item[] = $newItem;
        $this->RecordHistory();
    }

    /**
     * @param int|string $item
     * @return void
     */
    public function Remove($item)
    {
        $item = (int)$item;
        if (!isset($this->item[$item])) {
            return;
        }

        // Store the last column, operator, and value, and force the form to default to them
        $this->last_column = $this->item[$item][0];
        $this->last_operator = $this->item[$item][1];
        $this->last_value = $this->item[$item][2];
        $this->last_logic = isset($this->item[$item][3]) ? $this->item[$item][3] : 'AND';
        $this->display_last = 1;
        unset($this->item[$item]);
        $this->item = array_values($this->item);
        if (count($this->item) > 0) {
            $this->item[0][3] = 'AND';
            $this->RecordHistory();
        }
    }

    /**
     * Toggle connective logic between AND and OR for a specific filter item
     *
     * @param int|string $item
     * @return void
     */
    public function ToggleLogic($item)
    {
        $item = (int)$item;
        if (isset($this->item[$item]) && $item > 0) {
            $current = isset($this->item[$item][3]) ? strtoupper($this->item[$item][3]) : 'AND';
            $this->item[$item][3] = ('OR' === $current) ? 'AND' : 'OR';
            $this->RecordHistory();
        }
    }

    /**
     * Set connective logic for all non-first filter items (Match ALL vs Match ANY)
     *
     * @param string $logic
     * @return void
     */
    public function SetAllLogic($logic)
    {
        $logic = (strtoupper((string)$logic) === 'OR') ? 'OR' : 'AND';
        $this->last_logic = $logic;
        foreach ($this->item as $k => &$val) {
            if ($k > 0) {
                $val[3] = $logic;
            }
        }
        unset($val);
        if (count($this->item) > 0) {
            $this->item[0][3] = 'AND';
            $this->RecordHistory();
        }
    }

    /**
     * Records current filter set in session filter history
     */
    public function RecordHistory()
    {
        if (!is_array($this->item) || 0 === count($this->item)) {
            return;
        }
        if (!isset($_SESSION['filter_history']) || !is_array($_SESSION['filter_history'])) {
            $_SESSION['filter_history'] = [];
        }

        $hash = md5(json_encode($this->item));

        // Build human readable summary
        $summaryParts = [];
        foreach ($this->item as $k => $val) {
            $col = $this->TranslateColumn($val[0]);
            $op = $this->TranslateOperator($val[1]);
            $clause = $col . ' ' . $op . ' "' . stripslashes($val[2]) . '"';
            if (0 === $k) {
                $summaryParts[] = $clause;
            } else {
                $logic = (isset($val[3]) && strtoupper($val[3]) === 'OR') ? 'OR' : 'AND';
                $summaryParts[] = $logic . ' ' . $clause;
            }
        }
        $summary = implode(' ', $summaryParts);

        // Remove if already in history so we move it to top
        foreach ($_SESSION['filter_history'] as $k => $h) {
            if (isset($h['hash']) && $h['hash'] === $hash) {
                unset($_SESSION['filter_history'][$k]);
            }
        }

        array_unshift($_SESSION['filter_history'], [
            'hash' => $hash,
            'items' => $this->item,
            'summary' => $summary,
            'time' => time(),
        ]);

        // Keep last 10
        $_SESSION['filter_history'] = array_values(array_slice($_SESSION['filter_history'], 0, 10));
    }

    /**
     * @return string
     */
    public function GetCompactBarHtml()
    {
        $hasFilters = (is_array($this->item) && count($this->item) > 0);
        $currentPage = basename($_SERVER['PHP_SELF']);
        $queryString = isset($_SERVER['QUERY_STRING']) ? $_SERVER['QUERY_STRING'] : '';
        $returnToUrl = '';
        if (0 === strpos($currentPage, 'rep_') || 'reports.php' === $currentPage) {
            $returnToUrl = $currentPage . (!empty($queryString) ? '?' . $queryString : '');
        }
        $returnToParam = !empty($returnToUrl) ? '&amp;return_to=' . urlencode($returnToUrl) : '';
        $tokenStr = isset($_SESSION['token']) ? $_SESSION['token'] : '';

        $html = '<div class="filter-bar-wrapper" id="filterBarWrapper">' . "\n";
        $html .= '  <div class="active-filter-bar' . ($hasFilters ? ' has-active-filters' : '') . '">' . "\n";
        $html .= '    <div class="filter-bar-left">' . "\n";
        $html .= '      <span class="filter-bar-icon">🔍</span>' . "\n";
        $html .= '      <span class="filter-bar-label">' . __('activefilters09') . ':</span>' . "\n";

        if ($hasFilters) {
            $html .= '      <div class="filter-chips-list">' . "\n";
            foreach ($this->item as $key => $val) {
                if ($key > 0) {
                    $logic = (isset($val[3]) && strtoupper($val[3]) === 'OR') ? 'OR' : 'AND';
                    $logicClass = ('OR' === $logic) ? 'filter-logic-badge filter-logic-or' : 'filter-logic-badge filter-logic-and';
                    $toggleUrl = 'reports.php?token=' . $tokenStr . '&amp;action=toggle_logic&amp;column=' . $key . $returnToParam;
                    $toggleTitle = (__('togglelogic09', false) ?: 'Click to toggle AND / OR logic') . ' (' . $logic . ')';
                    $html .= '        <a href="' . $toggleUrl . '" class="' . $logicClass . '" title="' . htmlspecialchars($toggleTitle) . '">' . $logic . '</a>' . "\n";
                }

                $colName = $this->TranslateColumn($val[0]);
                $opName = $this->TranslateOperator($val[1]);
                $valStr = htmlspecialchars(stripslashes($val[2]));
                $removeUrl = 'reports.php?token=' . $tokenStr . '&amp;action=remove&amp;column=' . $key . $returnToParam;

                $html .= '        <span class="filter-chip">';
                $html .= '<span class="chip-col">' . $colName . '</span> ';
                $html .= '<span class="chip-op">' . $opName . '</span> ';
                $html .= '<span class="chip-val">"' . $valStr . '"</span>';
                $html .= '<a href="' . $removeUrl . '" class="chip-remove" title="' . __('remove09') . '">✕</a>';
                $html .= '</span>' . "\n";
            }
            $html .= '      </div>' . "\n";

            if (count($this->item) > 1) {
                $allAnd = true;
                $allOr = true;
                for ($i = 1; $i < count($this->item); $i++) {
                    $l = (isset($this->item[$i][3]) && strtoupper($this->item[$i][3]) === 'OR') ? 'OR' : 'AND';
                    if ('OR' === $l) {
                        $allAnd = false;
                    } else {
                        $allOr = false;
                    }
                }
                $allAndUrl = 'reports.php?token=' . $tokenStr . '&amp;action=set_all_logic&amp;logic=AND' . $returnToParam;
                $allOrUrl  = 'reports.php?token=' . $tokenStr . '&amp;action=set_all_logic&amp;logic=OR' . $returnToParam;
                $html .= '      <div class="filter-logic-switcher">' . "\n";
                $html .= '        <span class="switcher-label">' . (__('match09', false) ?: 'Match') . ':</span>' . "\n";
                $html .= '        <a href="' . $allAndUrl . '" class="switcher-btn' . ($allAnd ? ' is-active' : '') . '" title="' . (__('matchall09', false) ?: 'Match ALL conditions (AND)') . '">' . (__('and09', false) ?: 'ALL (AND)') . '</a>' . "\n";
                $html .= '        <a href="' . $allOrUrl . '" class="switcher-btn' . ($allOr ? ' is-active' : '') . '" title="' . (__('matchany09', false) ?: 'Match ANY condition (OR)') . '">' . (__('or09', false) ?: 'ANY (OR)') . '</a>' . "\n";
                $html .= '      </div>' . "\n";
            }

            $clearUrl = 'reports.php?token=' . $tokenStr . '&amp;action=clear' . $returnToParam;
            $html .= '      <a href="' . $clearUrl . '" class="filter-bar-clear-btn" title="Reset all filters">🗑️ ' . __('reset07') . '</a>' . "\n";
        } else {
            $html .= '      <span class="filter-bar-empty">' . __('none09') . ' (' . __('allmessages03', false) . ')</span>' . "\n";
        }
        $html .= '    </div>' . "\n";

        $html .= '    <div class="filter-bar-right">' . "\n";
        // Quick Date Range Presets (Today, 7d, 30d, 90d, All)
        $activeQuickDate = 'all';
        $todayStr = date('Y-m-d');
        $d7Str = date('Y-m-d', strtotime('-6 days'));
        $d30Str = date('Y-m-d', strtotime('-29 days'));
        $d90Str = date('Y-m-d', strtotime('-89 days'));
        foreach ($this->item as $it) {
            if (isset($it[0], $it[1], $it[2]) && $it[0] === 'date' && in_array($it[1], ['>=', '='], true)) {
                $dv = trim(stripslashes((string)$it[2]));
                if ($dv === $todayStr) {
                    $activeQuickDate = '1';
                } elseif ($dv === $d7Str) {
                    $activeQuickDate = '7';
                } elseif ($dv === $d30Str) {
                    $activeQuickDate = '30';
                } elseif ($dv === $d90Str) {
                    $activeQuickDate = '90';
                } else {
                    $activeQuickDate = 'custom';
                }
            }
        }
        $html .= '      <div class="filter-quick-dates" style="display:inline-flex; align-items:center; gap:2px; background:var(--bg-subtle,#f1f5f9); padding:2px; border-radius:6px; border:1px solid var(--border-color,#e2e8f0);" title="Quick Date Range">' . "\n";
        $qdPresets = ['1' => 'Today', '7' => '7d', '30' => '30d', '90' => '90d', 'all' => 'All'];
        foreach ($qdPresets as $qdKey => $qdLabel) {
            $isAct = ($activeQuickDate === $qdKey);
            $qdUrl = 'reports.php?token=' . $tokenStr . '&amp;action=quick_date&amp;days=' . $qdKey . $returnToParam;
            $qdStyle = $isAct
                ? 'background:#2563eb; color:#ffffff; font-weight:700;'
                : 'color:var(--text-muted,#475569); font-weight:600;';
            $html .= '        <a href="' . $qdUrl . '" style="text-decoration:none; padding:3px 7px; border-radius:4px; font-size:11px; line-height:1.2; ' . $qdStyle . '">' . $qdLabel . '</a>' . "\n";
        }
        $html .= '      </div>' . "\n";
        $html .= '      <button type="button" class="filter-bar-toggle-btn" id="filterCollapseToggleBtn" onclick="toggleFilterBuilderForm()" title="' . __('addfilter09') . '">' . "\n";
        $html .= '        <span class="btn-icon">➕</span> <span class="btn-text">' . __('addfilter09') . '</span> <span class="toggle-arrow" id="filterCollapseArrow">▾</span>' . "\n";
        $html .= '      </button>' . "\n";
        if ('reports.php' !== $currentPage) {
            $html .= '      <a href="reports.php" class="filter-bar-action-btn" title="' . (__('reports14', false) ?: 'Reports Overview') . '">📋 ' . __('reports09') . '</a>' . "\n";
        }
        $html .= '    </div>' . "\n";
        $html .= '  </div>' . "\n";

        // Collapsible Add Filter container directly under Active Filters bar
        $html .= '  <div id="filterBuilderCollapse" class="filter-builder-collapse" style="display: none;">' . "\n";
        $html .= '    <div class="filter-builder-card">' . "\n";
        $html .= '      <div class="filter-card-header">' . "\n";
        $html .= '        <div class="filter-card-title">' . "\n";
        $html .= '          <span class="filter-card-icon">➕</span>' . "\n";
        $html .= '          <span class="filter-card-heading">' . __('addfilter09') . '</span>' . "\n";
        $html .= '        </div>' . "\n";
        $html .= '        <button type="button" class="filter-card-collapse-btn" onclick="toggleFilterBuilderForm(false)" title="' . (__('collapse09', false) ?: 'Collapse') . '">' . "\n";
        $html .= '          <span>▲</span> <span>' . (__('collapse09', false) ?: 'Collapse') . '</span>' . "\n";
        $html .= '        </button>' . "\n";
        $html .= '      </div>' . "\n";
        $html .= '      <div class="filter-card-body">' . "\n";
        $html .= $this->DisplayForm($returnToUrl);
        $html .= '      </div>' . "\n";
        $html .= '    </div>' . "\n";
        $html .= '  </div>' . "\n";

        // Inline toggle script with localStorage persistence
        $html .= '  <script>' . "\n";
        $html .= '  function toggleFilterBuilderForm(forceState) {' . "\n";
        $html .= '    var col = document.getElementById("filterBuilderCollapse");' . "\n";
        $html .= '    var btn = document.getElementById("filterCollapseToggleBtn");' . "\n";
        $html .= '    var arr = document.getElementById("filterCollapseArrow");' . "\n";
        $html .= '    if (!col) return;' . "\n";
        $html .= '    var isOpen = (col.style.display !== "none");' . "\n";
        $html .= '    var next = (forceState !== undefined) ? forceState : !isOpen;' . "\n";
        $html .= '    if (next) {' . "\n";
        $html .= '      col.style.display = "block";' . "\n";
        $html .= '      if (btn) btn.classList.add("is-active");' . "\n";
        $html .= '      if (arr) arr.textContent = "▲";' . "\n";
        $html .= '      try { localStorage.setItem("mw_filter_open", "1"); } catch(e) {}' . "\n";
        $html .= '    } else {' . "\n";
        $html .= '      col.style.display = "none";' . "\n";
        $html .= '      if (btn) btn.classList.remove("is-active");' . "\n";
        $html .= '      if (arr) arr.textContent = "▼";' . "\n";
        $html .= '      try { localStorage.setItem("mw_filter_open", "0"); } catch(e) {}' . "\n";
        $html .= '    }' . "\n";
        $html .= '  }' . "\n";
        $html .= '  try {' . "\n";
        $html .= '    if (localStorage.getItem("mw_filter_open") === "1") {' . "\n";
        $html .= '      var col = document.getElementById("filterBuilderCollapse");' . "\n";
        $html .= '      var btn = document.getElementById("filterCollapseToggleBtn");' . "\n";
        $html .= '      var arr = document.getElementById("filterCollapseArrow");' . "\n";
        $html .= '      if (col) col.style.display = "block";' . "\n";
        $html .= '      if (btn) btn.classList.add("is-active");' . "\n";
        $html .= '      if (arr) arr.textContent = "▲";' . "\n";
        $html .= '    }' . "\n";
        $html .= '  } catch(e) {}' . "\n";
        $html .= '  </script>' . "\n";
        $html .= '</div>' . "\n";

        return $html;
    }

    /**
     * Ensure default standard reports list is populated
     *
     * @param string $token
     * @return void
     */
    public function ensureReportsPopulated($token = '')
    {
        if (!empty($this->reports)) {
            return;
        }
        $this->AddReport('rep_message_listing.php', __('messlisting14', false) ?: 'Message Listing', true);
        $this->AddReport('rep_message_ops.php', __('messop14', false) ?: 'Message Operations', true);
        $this->AddReport('rep_total_mail_by_date.php', __('messdate14', false) ?: 'Total Mail by Date');
        $this->AddReport('rep_previous_day.php', __('messhours14', false) ?: 'Total Mail by Hour');
        $this->AddReport('rep_top_mail_relays.php', __('topmailrelay14', false) ?: 'Top Mail Relays');
        $this->AddReport('rep_top_countries.php', __('topcountries14', false) ?: 'Top Countries');
        $this->AddReport('rep_top_viruses.php', __('topvirus14', false) ?: 'Top Viruses', false, '6.0.12');
        $this->AddReport('rep_viruses.php', __('virusrepor14', false) ?: 'Virus Report', false, '6.0.12');
        $this->AddReport('rep_auth_stats.php', __('authstats14', false) ?: 'SPF / DKIM / DMARC Authentication', false, '6.0.12');
        $this->AddReport('rep_quarantine_fp.php', __('quarantinefp14', false) ?: 'Quarantine & False Positives', false, '6.0.12');
        $this->AddReport('rep_top_senders_by_quantity.php', __('topsendersqt14', false) ?: 'Top Senders by Quantity');
        $this->AddReport('rep_top_senders_by_volume.php', __('topsendersvol14', false) ?: 'Top Senders by Volume');
        $this->AddReport('rep_top_recipients_by_quantity.php', __('toprecipqt14', false) ?: 'Top Recipients by Quantity');
        $this->AddReport('rep_top_recipients_by_volume.php', __('toprecipvol14', false) ?: 'Top Recipients by Volume');
        $this->AddReport('rep_top_sender_domains_by_quantity.php', __('topsendersdomqt14', false) ?: 'Top Sender Domains by Quantity');
        $this->AddReport('rep_top_sender_domains_by_volume.php', __('topsendersdomvol14', false) ?: 'Top Sender Domains by Volume');
        $this->AddReport('rep_top_recipient_domains_by_quantity.php', __('toprecipdomqt14', false) ?: 'Top Recipient Domains by Quantity');
        $this->AddReport('rep_top_recipient_domains_by_volume.php', __('toprecipdomvol14', false) ?: 'Top Recipient Domains by Volume');
        $this->AddReport('rep_top_tlds.php', __('toptlds14', false) ?: 'Top TLDs (1st Level Domains)');

        if (true === get_conf_truefalse('UseSpamAssassin')) {
            $this->AddReport('rep_sa_score_dist.php', __('assassinscoredist14', false) ?: 'SpamAssassin Score Distribution', false, '6.0.12');
            $this->AddReport('rep_sa_rule_hits.php', __('assassinrulhit14', false) ?: 'SpamAssassin Rule Hits', false, '6.0.11');
            $this->AddReport('rep_bayes_stats.php', __('bayesstats14', false) ?: 'Bayes & Learning Health', false, '6.0.12');
            $this->AddReport('rep_dcc_stats.php', __('dccstats14', false) ?: 'DCC & Digest Statistics', false, '6.0.11');
            $this->AddReport('rep_dnsbl_stats.php', __('dnsblstats14', false) ?: 'DNSBL / RBL Effectiveness', false, '6.0.11');
        }
        if (true === get_conf_truefalse('MCPChecks')) {
            $this->AddReport('rep_mcp_score_dist.php', __('mcpscoredist14', false) ?: 'MCP Score Distribution');
            $this->AddReport('rep_mcp_rule_hits.php', __('mcprulehit14', false) ?: 'MCP Rule Hits', false, '6.0.12');
        }
        if (isset($_SESSION['user_type']) && 'A' === $_SESSION['user_type']) {
            $this->AddReport('rep_audit_log.php', __('auditlog14', false) ?: 'Audit Log', true);
        }
    }

    /**
     * Get categorized reports mapping for modern accordion sidebar
     *
     * @param string $token
     * @return array
     */
    public function getCategorizedReports($token = '')
    {
        $this->ensureReportsPopulated($token);

        $categories = [
            'traffic' => [
                'title' => __('traffic14', false) ?: 'Traffic & Volumes',
                'icon' => '📈',
                'items' => [
                    ['url' => 'rep_total_mail_by_date.php', 'title' => __('messdate14', false) ?: 'Total Mail by Date', 'icon' => '📅'],
                    ['url' => 'rep_previous_day.php', 'title' => __('messhours14', false) ?: 'Total Mail by Hour', 'icon' => '🕒'],
                    ['url' => 'rep_message_ops.php' . ($token ? '?token=' . $token : ''), 'title' => __('messop14', false) ?: 'Message Operations', 'icon' => '⚙️'],
                ],
            ],
            'senders' => [
                'title' => __('senders14', false) ?: 'Senders & Relays',
                'icon' => '🌐',
                'items' => [
                    ['url' => 'rep_top_mail_relays.php', 'title' => __('topmailrelay14', false) ?: 'Top Mail Relays', 'icon' => '📡'],
                    ['url' => 'rep_top_countries.php', 'title' => __('topcountries14', false) ?: 'Top Countries', 'icon' => '🌍'],
                    ['url' => 'rep_top_senders_by_quantity.php', 'title' => __('topsendersqt14', false) ?: 'Top Senders by Quantity', 'icon' => '👤'],
                    ['url' => 'rep_top_senders_by_volume.php', 'title' => __('topsendersvol14', false) ?: 'Top Senders by Volume', 'icon' => '📦'],
                    ['url' => 'rep_top_sender_domains_by_quantity.php', 'title' => __('topsendersdomqt14', false) ?: 'Top Sender Domains by Qty', 'icon' => '🏢'],
                    ['url' => 'rep_top_sender_domains_by_volume.php', 'title' => __('topsendersdomvol14', false) ?: 'Top Sender Domains by Vol', 'icon' => '📊'],
                    ['url' => 'rep_top_tlds.php', 'title' => __('toptlds14', false) ?: 'Top TLDs (1st Level Domains)', 'icon' => '🏷️'],
                ],
            ],
            'recipients' => [
                'title' => __('recipients14', false) ?: 'Recipients & Domains',
                'icon' => '👥',
                'items' => [
                    ['url' => 'rep_top_recipients_by_quantity.php', 'title' => __('toprecipqt14', false) ?: 'Top Recipients by Quantity', 'icon' => '🎯'],
                    ['url' => 'rep_top_recipients_by_volume.php', 'title' => __('toprecipvol14', false) ?: 'Top Recipients by Volume', 'icon' => '🚚'],
                    ['url' => 'rep_top_recipient_domains_by_quantity.php', 'title' => __('toprecipdomqt14', false) ?: 'Top Recipient Domains by Qty', 'icon' => '🏛️'],
                    ['url' => 'rep_top_recipient_domains_by_volume.php', 'title' => __('toprecipdomvol14', false) ?: 'Top Recipient Domains by Vol', 'icon' => '📑'],
                ],
            ],
            'security' => [
                'title' => __('security14', false) ?: 'Security & Threat Rules',
                'icon' => '🛡️',
                'items' => [
                    ['url' => 'rep_auth_stats.php', 'title' => __('authstats14', false) ?: 'SPF / DKIM / DMARC Auth', 'icon' => '🔐', 'new_in' => '6.0.12'],
                    ['url' => 'rep_quarantine_fp.php', 'title' => __('quarantinefp14', false) ?: 'Quarantine & False Positives', 'icon' => '⚖️', 'new_in' => '6.0.12'],
                    ['url' => 'rep_viruses.php', 'title' => __('virusrepor14', false) ?: 'Virus Report', 'icon' => '🦠', 'new_in' => '6.0.12'],
                    ['url' => 'rep_top_viruses.php', 'title' => __('topvirus14', false) ?: 'Top Viruses', 'icon' => '☣️', 'new_in' => '6.0.12'],
                ],
            ],
            'logs' => [
                'title' => __('messagelisting14', false) ?: 'Message Log & Audit',
                'icon' => '📜',
                'items' => [
                    ['url' => 'rep_message_listing.php' . ($token ? '?token=' . $token : ''), 'title' => __('messlisting14', false) ?: 'Message Listing', 'icon' => '✉️'],
                ],
            ],
        ];

        if (true === get_conf_truefalse('UseSpamAssassin')) {
            $categories['security']['items'][] = ['url' => 'rep_sa_score_dist.php', 'title' => __('assassinscoredist14', false) ?: 'SpamAssassin Scores', 'icon' => '🎯', 'new_in' => '6.0.12'];
            $categories['security']['items'][] = ['url' => 'rep_sa_rule_hits.php', 'title' => __('assassinrulhit14', false) ?: 'SpamAssassin Rule Hits', 'icon' => '⚡', 'new_in' => '6.0.11'];
            $categories['security']['items'][] = ['url' => 'rep_bayes_stats.php', 'title' => __('bayesstats14', false) ?: 'Bayes & Learning Health', 'icon' => '🧠', 'new_in' => '6.0.12'];
            $categories['security']['items'][] = ['url' => 'rep_dcc_stats.php', 'title' => __('dccstats14', false) ?: 'DCC & Digest Statistics', 'icon' => '🧪', 'new_in' => '6.0.11'];
            $categories['security']['items'][] = ['url' => 'rep_dnsbl_stats.php', 'title' => __('dnsblstats14', false) ?: 'DNSBL / RBL Effectiveness', 'icon' => '🌐', 'new_in' => '6.0.11'];
        }
        if (true === get_conf_truefalse('MCPChecks')) {
            $categories['security']['items'][] = ['url' => 'rep_mcp_score_dist.php', 'title' => __('mcpscoredist14', false) ?: 'MCP Scores', 'icon' => '🔒'];
            $categories['security']['items'][] = ['url' => 'rep_mcp_rule_hits.php', 'title' => __('mcprulehit14', false) ?: 'MCP Rule Hits', 'icon' => '🚨', 'new_in' => '6.0.12'];
        }
        if (isset($_SESSION['user_type']) && 'A' === $_SESSION['user_type']) {
            $categories['logs']['items'][] = ['url' => 'rep_audit_log.php' . ($token ? '?token=' . $token : ''), 'title' => __('auditlog14', false) ?: 'Audit Log', 'icon' => '📋'];
        }

        return $categories;
    }

    /**
     * Render the reports sidebar HTML (Mini rail + Full panel with dropdown accordion matching kit4mail)
     *
     * @param string $token
     * @return string
     */
    public function DisplaySidebarHtml($token = '')
    {
        $categories = $this->getCategorizedReports($token);
        $currentPage = basename($_SERVER['PHP_SELF']);

        $isHubActive = ('reports.php' === $currentPage);
        $activeCatKey = '';
        foreach ($categories as $catKey => $cat) {
            foreach ($cat['items'] as $item) {
                if ($currentPage === explode('?', $item['url'])[0]) {
                    $activeCatKey = $catKey;
                    break 2;
                }
            }
        }

        $html = '  <aside class="reports-sidebar sidebar" id="reportsSidebar">' . "\n";

        // 1. Narrow icon rail (visible when collapsed/minimized)
        $html .= '    <div class="sidebar-mini-rail" onclick="toggleReportsSidebar()" title="Expand Sidebar">' . "\n";
        $html .= '      <button type="button" class="mini-rail-btn btn-sidebar-show" title="Expand Sidebar">▶</button>' . "\n";
        $html .= '      <div class="mini-rail-icons">' . "\n";
        $html .= '        <a href="reports.php" class="mini-icon' . ($isHubActive ? ' is-active' : '') . '" title="' . (__('reports14', false) ?: 'Reports Overview') . '">🗂️</a>' . "\n";
        $html .= '        <span class="mini-icon' . ('traffic' === $activeCatKey ? ' is-active' : '') . '" title="' . $categories['traffic']['title'] . '">' . $categories['traffic']['icon'] . '</span>' . "\n";
        $html .= '        <span class="mini-icon' . ('senders' === $activeCatKey ? ' is-active' : '') . '" title="' . $categories['senders']['title'] . '">' . $categories['senders']['icon'] . '</span>' . "\n";
        $html .= '        <span class="mini-icon' . ('recipients' === $activeCatKey ? ' is-active' : '') . '" title="' . $categories['recipients']['title'] . '">' . $categories['recipients']['icon'] . '</span>' . "\n";
        $html .= '        <span class="mini-icon' . ('security' === $activeCatKey ? ' is-active' : '') . '" title="' . $categories['security']['title'] . '">' . $categories['security']['icon'] . '</span>' . "\n";
        $html .= '        <span class="mini-icon' . ('logs' === $activeCatKey ? ' is-active' : '') . '" title="' . $categories['logs']['title'] . '">' . $categories['logs']['icon'] . '</span>' . "\n";
        if (isset($_SESSION['filter_history']) && count($_SESSION['filter_history']) > 0) {
            $html .= '        <span class="mini-icon" title="' . (__('filterhistory09', false) ?: 'Filter History') . '">🕒</span>' . "\n";
        }
        $html .= '      </div>' . "\n";
        $html .= '    </div>' . "\n";

        // 2. Full Sidebar Panel (rendered normally or as overlay on hover in minimized mode)
        $html .= '    <div class="sidebar-full-panel">' . "\n";
        $html .= '      <div class="sidebar-header">' . "\n";
        $html .= '        <div class="sidebar-title">' . "\n";
        $html .= '          <span class="sidebar-icon">🗂️</span>' . "\n";
        $html .= '          <span class="sidebar-brand-text">' . __('reports03') . '</span>' . "\n";
        $html .= '        </div>' . "\n";
        $html .= '        <button type="button" class="btn-sidebar-close sidebar-toggle-btn" onclick="toggleReportsSidebar()" title="Collapse sidebar">◀</button>' . "\n";
        $html .= '      </div>' . "\n";

        $html .= '      <div class="sidebar-content">' . "\n";
        $html .= '        <ul class="sidebar-nav-list">' . "\n";

        // Hub / Dashboard Link
        $html .= '          <li class="sidebar-nav-item' . ($isHubActive ? ' is-active' : '') . '">' . "\n";
        $html .= '            <a href="reports.php" class="sidebar-nav-link">' . "\n";
        $html .= '              <i class="nav-icon">🗂️</i>' . "\n";
        $html .= '              <span class="menu-text">' . (__('reports14', false) ?: 'Reports Overview') . '</span>' . "\n";
        $html .= '              <span class="badge badge-pill badge-primary">Hub</span>' . "\n";
        $html .= '            </a>' . "\n";
        $html .= '          </li>' . "\n";

        // Render each category dropdown accordion
        foreach ($categories as $catKey => $cat) {
            $hasActiveChild = false;
            $catNewBadge = '';
            foreach ($cat['items'] as $item) {
                if ($currentPage === explode('?', $item['url'])[0]) {
                    $hasActiveChild = true;
                }
                if ($catNewBadge === '' && !empty($item['new_in']) && function_exists('mw_new_badge')) {
                    $catNewBadge = mw_new_badge($item['new_in']);
                }
            }
            $activeClass = $hasActiveChild ? ' active' : '';

            $html .= '          <li class="sidebar-dropdown' . $activeClass . '">' . "\n";
            $html .= '            <a href="javascript:void(0);" class="sidebar-dropdown-toggle">' . "\n";
            $html .= '              <i class="nav-icon">' . $cat['icon'] . '</i>' . "\n";
            $html .= '              <span class="menu-text">' . $cat['title'] . '</span>' . "\n";
            if ($catNewBadge !== '') {
                $html .= '              ' . $catNewBadge . "\n";
            }
            $html .= '              <span class="badge badge-pill badge-info">' . count($cat['items']) . '</span>' . "\n";
            $html .= '            </a>' . "\n";
            $html .= '            <div class="sidebar-submenu"' . ($hasActiveChild ? ' style="display:block;"' : '') . '>' . "\n";
            $html .= '              <ul>' . "\n";
            foreach ($cat['items'] as $item) {
                $isItemActive = ($currentPage === explode('?', $item['url'])[0]);
                $itemClass = $isItemActive ? ' class="is-active"' : '';
                $itemNewBadge = (!empty($item['new_in']) && function_exists('mw_new_badge')) ? mw_new_badge($item['new_in']) : '';
                $html .= '                <li' . $itemClass . '><a href="' . $item['url'] . '" style="display:flex; align-items:center; gap:6px;"><span class="sub-icon">' . $item['icon'] . '</span> <span class="sub-text">' . $item['title'] . '</span>' . $itemNewBadge . '</a></li>' . "\n";
            }
            $html .= '              </ul>' . "\n";
            $html .= '            </div>' . "\n";
            $html .= '          </li>' . "\n";
        }

        // Section C: Filter History dropdown (if present)
        if (isset($_SESSION['filter_history']) && count($_SESSION['filter_history']) > 0) {
            $html .= '          <li class="sidebar-dropdown sidebar-filter-history">' . "\n";
            $html .= '            <a href="javascript:void(0);" class="sidebar-dropdown-toggle">' . "\n";
            $html .= '              <i class="nav-icon">🕒</i>' . "\n";
            $html .= '              <span class="menu-text">' . (__('filterhistory09', false) ?: 'Filter History') . '</span>' . "\n";
            $html .= '              <span class="badge badge-pill badge-secondary">' . count($_SESSION['filter_history']) . '</span>' . "\n";
            $html .= '            </a>' . "\n";
            $html .= '            <div class="sidebar-submenu">' . "\n";
            $html .= '              ' . $this->DisplayHistoryHtml($token) . "\n";
            $html .= '            </div>' . "\n";
            $html .= '          </li>' . "\n";
        }

        $html .= '        </ul>' . "\n";
        $html .= '      </div>' . "\n"; // End sidebar-content
        $html .= '    </div>' . "\n"; // End sidebar-full-panel
        $html .= '  </aside>' . "\n";

        return $html;
    }

    /**
     * Render the reports dashboard main content (Stats + Portal Grid)
     *
     * @param string $token
     * @return void
     */
    public function DisplayDashboardHtml($token = '')
    {
        $this->ensureReportsPopulated($token);

        // Fetch quick summary numbers
        $query = "
 SELECT
  DATE_FORMAT(MIN(date),'" . DATE_FORMAT . "') AS oldest,
  DATE_FORMAT(MAX(date),'" . DATE_FORMAT . "') AS newest,
  COUNT(date) AS messages,
  " . MailWatchMetrics::sqlCountIf(MailWatchMetrics::sqlVirus()) . " AS infected,
  " . MailWatchMetrics::sqlCountIf(MailWatchMetrics::sqlSpam()) . " AS spam
 FROM
 maillog
WHERE
 1=1
" . $this->CreateSQL();
        $sth = dbquery($query);
        $stats = $sth ? $sth->fetch_object() : null;
        $totalMsgs = $stats ? number_format($stats->messages) : '0';
        $oldestDate = ($stats && $stats->oldest) ? $stats->oldest : 'N/A';
        $newestDate = ($stats && $stats->newest) ? $stats->newest : 'N/A';
        $infectedCount = ($stats && $stats->infected) ? number_format($stats->infected) : '0';
        $spamCount = ($stats && $stats->spam) ? number_format($stats->spam) : '0';

        // Dashboard Stats Bar
        echo '    <div class="reports-stats-grid">' . "\n";
        echo '      <div class="report-stat-card stat-total">' . "\n";
        echo '        <div class="stat-card-icon">📬</div>' . "\n";
        echo '        <div class="stat-card-data">' . "\n";
        echo '          <span class="stat-card-num">' . $totalMsgs . '</span>' . "\n";
        echo '          <span class="stat-card-label">' . __('messagecount09') . '</span>' . "\n";
        echo '        </div>' . "\n";
        echo '      </div>' . "\n";

        echo '      <div class="report-stat-card stat-dates">' . "\n";
        echo '        <div class="stat-card-icon">📅</div>' . "\n";
        echo '        <div class="stat-card-data">' . "\n";
        echo '          <span class="stat-card-range">' . $oldestDate . ' &rarr; ' . $newestDate . '</span>' . "\n";
        echo '          <span class="stat-card-label">' . __('date09') . '</span>' . "\n";
        echo '        </div>' . "\n";
        echo '      </div>' . "\n";

        echo '      <div class="report-stat-card stat-threats">' . "\n";
        echo '        <div class="stat-card-icon">🛡️</div>' . "\n";
        echo '        <div class="stat-card-data">' . "\n";
        echo '          <span class="stat-card-num">' . $spamCount . ' <span class="sub-stat">/ ' . $infectedCount . ' 🦠</span></span>' . "\n";
        echo '          <span class="stat-card-label">' . __('spam103') . ' / ' . __('virusinfected09') . '</span>' . "\n";
        echo '        </div>' . "\n";
        echo '      </div>' . "\n";
        echo '    </div>' . "\n";

        // Quick Launch Report Cards Grid
        echo '    <div class="reports-portal-grid">' . "\n";
        foreach ($this->reports as $report) {
            $url = $report['url'];
            if ($report['useToken']) {
                $url .= '?token=' . $token;
            }
            $icon = '📄';
            $badge = 'Report';
            if (strpos($url, 'message_listing') !== false) {
                $icon = '📨';
                $badge = 'Messages';
            } elseif (strpos($url, 'message_ops') !== false) {
                $icon = '⚙️';
                $badge = 'Operations';
            } elseif (strpos($url, 'total_mail') !== false || strpos($url, 'previous_day') !== false) {
                $icon = '📈';
                $badge = 'Traffic';
            } elseif (strpos($url, 'country') !== false) {
                $icon = '🌍';
                $badge = 'GeoIP';
            } elseif (strpos($url, 'tld') !== false) {
                $icon = '🏷️';
                $badge = 'Domains';
            } elseif (strpos($url, 'virus') !== false) {
                $icon = '🦠';
                $badge = 'Threats';
            } elseif (strpos($url, 'sender') !== false || strpos($url, 'recipient') !== false || strpos($url, 'relay') !== false) {
                $icon = '👥';
                $badge = 'Statistics';
            } elseif (strpos($url, 'auth_stats') !== false) {
                $icon = '🔐';
                $badge = 'Auth';
            } elseif (strpos($url, 'quarantine_fp') !== false) {
                $icon = '⚖️';
                $badge = 'Quality / FP';
            } elseif (strpos($url, 'bayes_stats') !== false) {
                $icon = '🧠';
                $badge = 'Bayes';
            } elseif (strpos($url, 'dnsbl_') !== false) {
                $icon = '🌐';
                $badge = 'DNSBL / RBL';
            } elseif (strpos($url, 'dcc_') !== false) {
                $icon = '🧪';
                $badge = 'DCC / Digest';
            } elseif (strpos($url, 'sa_') !== false || strpos($url, 'mcp_') !== false) {
                $icon = '🎯';
                $badge = 'Rules';
            } elseif (strpos($url, 'audit') !== false) {
                $icon = '📜';
                $badge = 'Security';
            }

            $newBadgeHtml = (!empty($report['newInVersion']) && function_exists('mw_new_badge'))
                ? mw_new_badge($report['newInVersion'])
                : '';

            echo '      <a href="' . $url . '" class="portal-card">' . "\n";
            echo '        <div class="portal-card-top">' . "\n";
            echo '          <span class="portal-card-icon">' . $icon . '</span>' . "\n";
            echo '          <span style="display:inline-flex; align-items:center; gap:6px;">' . $newBadgeHtml . '<span class="portal-card-badge">' . $badge . '</span></span>' . "\n";
            echo '        </div>' . "\n";
            echo '        <div class="portal-card-title">' . $report['description'] . '</div>' . "\n";
            echo '        <div class="portal-card-arrow">View &rarr;</div>' . "\n";
            echo '      </a>' . "\n";
        }
        echo '    </div>' . "\n";
    }

    /**
     * @param string $token
     */
    public function Display($token = '')
    {
        $this->DisplayDashboardHtml($token);
    }

    /**
     * @param string $token
     * @return string
     */
    public function DisplayHistoryHtml($token)
    {
        if (!isset($_SESSION['filter_history']) || !is_array($_SESSION['filter_history']) || 0 === count($_SESSION['filter_history'])) {
            return '';
        }

        $currentPage = basename($_SERVER['PHP_SELF']);
        $queryString = isset($_SERVER['QUERY_STRING']) ? $_SERVER['QUERY_STRING'] : '';
        $returnToParam = '';
        if (0 === strpos($currentPage, 'rep_')) {
            $returnToUrl = $currentPage . (!empty($queryString) ? '?' . $queryString : '');
            $returnToParam = '&amp;return_to=' . urlencode($returnToUrl);
        }

        $html = '      <div class="sidebar-section filter-history-section">' . "\n";
        $html .= '        <div class="sidebar-section-title history-title-row">' . "\n";
        $html .= '          <span>🕒 ' . (__('filterhistory09', false) ?: 'Filter History') . '</span>' . "\n";
        $clearHistoryUrl = 'reports.php?token=' . $token . '&amp;action=clear_history' . $returnToParam;
        $html .= '          <a href="' . $clearHistoryUrl . '" class="history-clear-btn" title="' . __('reset07') . '">🗑️ ' . __('reset07') . '</a>' . "\n";
        $html .= '        </div>' . "\n";
        $html .= '        <div class="filter-history-list">' . "\n";

        foreach ($_SESSION['filter_history'] as $idx => $hist) {
            $summary = htmlspecialchars($hist['summary']);
            $applyUrl = 'reports.php?token=' . $token . '&amp;action=apply_history&amp;history_index=' . $idx . $returnToParam;

            $html .= '          <div class="history-item-card">' . "\n";
            $html .= '            <div class="history-item-summary" title="' . $summary . '">' . $summary . '</div>' . "\n";
            $html .= '            <div class="history-item-actions">' . "\n";
            $html .= '              <a href="' . $applyUrl . '" class="history-action-btn history-btn-apply" title="' . (__('apply09', false) ?: 'Apply') . '">⚡ ' . (__('apply09', false) ?: 'Apply') . '</a>' . "\n";
            $html .= '              <button type="button" class="history-action-btn history-btn-save" onclick="promptSaveHistory(' . $idx . ', \'' . addslashes($hist['summary']) . '\')" title="' . __('save09') . '">💾 ' . __('save09') . '</button>' . "\n";
            $html .= '            </div>' . "\n";
            $html .= '          </div>' . "\n";
        }

        $html .= '        </div>' . "\n";
        $html .= '      </div>' . "\n";

        return $html;
    }

    /**
     * @return string
     */
    public function CreateMtalogSQL()
    {
        $conditions = [];
        foreach ($this->item as $key => $val) {
            if ('date' === $val[0]) {
                // Change field from timestamp to date format
                $itemCopy = $val;
                $itemCopy[0] = "DATE_FORMAT(timestamp,'%Y-%m-%d')";
                $conditions[] = [
                    'clause' => self::getConditionClause($itemCopy),
                    'logic' => (isset($val[3]) && strtoupper($val[3]) === 'OR') ? 'OR' : 'AND',
                ];
            }
        }

        if (0 === count($conditions)) {
            return '';
        }

        $sql = "AND (\n";
        foreach ($conditions as $i => $cond) {
            if (0 === $i) {
                $sql .= ' ' . $cond['clause'] . "\n";
            } else {
                $sql .= ' ' . $cond['logic'] . "\n " . $cond['clause'] . "\n";
            }
        }
        $sql .= ")\n";

        return $sql;
    }

    /**
     * @return string
     */
    public function CreateSQL()
    {
        $sql = '';
        if (isset($_SESSION['global_filter']) && '' !== $_SESSION['global_filter']) {
            $sql = 'AND ' . $_SESSION['global_filter'] . "\n";
        }

        if (!is_array($this->item) || 0 === count($this->item)) {
            return $sql;
        }

        $sql .= "AND (\n";
        foreach ($this->item as $key => $val) {
            $logic = (isset($val[3]) && strtoupper($val[3]) === 'OR') ? 'OR' : 'AND';
            $cond = self::getConditionClause($val);
            if (0 === $key) {
                $sql .= " $cond\n";
            } else {
                $sql .= " $logic\n $cond\n";
            }
        }
        $sql .= ")\n";

        return $sql;
    }

    /**
     * @param array<int, mixed> $val
     * @return string
     */
    private static function getConditionClause($val)
    {
        $valCopy = $val;
        $rawVal = stripslashes((string)($valCopy[2] ?? ''));
        // If LIKE selected - place wildcards either side of the query string
        if ('LIKE' === $valCopy[1] || 'NOT LIKE' === $valCopy[1]) {
            $safeVal = safe_value('%' . $rawVal . '%');
            return "$valCopy[0] $valCopy[1] '$safeVal'";
        }
        if (is_numeric($rawVal)) {
            return "$valCopy[0] $valCopy[1] $rawVal";
        } elseif ('IS NULL' === $valCopy[1] || 'IS NOT NULL' === $valCopy[1]) {
            // Handle NULL and NOT NULL's
            return "$valCopy[0] $valCopy[1]";
        } elseif ('' !== $rawVal && '!' === $rawVal[0]) {
            // Only allow safe whitelisted SQL date functions or column references after '!'
            $expr = trim(substr($rawVal, 1));
            $allowedCols = [
                'date', 'headers', 'id', 'size', 'from_address', 'from_domain',
                'to_address', 'to_domain', 'subject', 'clientip', 'hostname'
            ];
            if (preg_match('/^(?:CURRENT_DATE(?:\(\))?|CURDATE\(\)|NOW\(\))$/i', $expr)
                || preg_match('/^DATE_(?:SUB|ADD)\(\s*(?:CURRENT_DATE(?:\(\))?|CURDATE\(\)|NOW\(\))\s*,\s*INTERVAL\s+\d+\s+(?:DAY|HOUR|MINUTE|MONTH|YEAR)\s*\)$/i', $expr)
                || in_array(strtolower($expr), $allowedCols, true)) {
                return "$valCopy[0] $valCopy[1] " . $expr;
            }
            $safeVal = safe_value($rawVal);
            return "$valCopy[0] $valCopy[1] '$safeVal'";
        } else {
            // Regular string
            $safeVal = safe_value($rawVal);
            return "$valCopy[0] $valCopy[1] '$safeVal'";
        }
    }

    /**
     * @param array<int, mixed> $val
     * @param string $logic
     * @return string
     */
    private static function getSqlCondition($val, $logic = 'AND')
    {
        return "$logic\n " . self::getConditionClause($val) . "\n";
    }

    /**
     * @param string $column
     */
    public function TranslateColumn($column)
    {
        return isset($this->columns[$column]) ? $this->columns[$column] : $column;
    }

    /**
     * @param string $operator
     */
    public function TranslateOperator($operator)
    {
        return isset($this->operators[$operator]) ? $this->operators[$operator] : $operator;
    }

    public function DisplayForm($returnTo = '')
    {
        $currentPage = basename($_SERVER['PHP_SELF']);
        $queryString = isset($_SERVER['QUERY_STRING']) ? $_SERVER['QUERY_STRING'] : '';
        if (empty($returnTo)) {
            if (0 === strpos($currentPage, 'rep_') || 'reports.php' === $currentPage) {
                $returnTo = $currentPage . (!empty($queryString) ? '?' . $queryString : '');
            }
        }

        $return = '<form method="post" action="reports.php" class="filter-builder-form">' . "\n";

        // Main Criteria Row
        $return .= '<div class="filter-form-main-row">' . "\n";

        // Logic dropdown (AND / OR)
        $selectedLogic = ('OR' === $this->last_logic) ? 'OR' : 'AND';
        $return .= '  <div class="filter-field-col filter-col-logic">' . "\n";
        $return .= '    <label class="filter-label">' . (__('logic09', false) ?: 'Logic') . ':</label>' . "\n";
        $return .= '    <select name="logic" class="filter-select filter-select-logic">' . "\n";
        $return .= '      <option value="AND"' . ('AND' === $selectedLogic ? ' SELECTED' : '') . '>' . (__('and09', false) ?: 'AND') . '</option>' . "\n";
        $return .= '      <option value="OR"' . ('OR' === $selectedLogic ? ' SELECTED' : '') . '>' . (__('or09', false) ?: 'OR') . '</option>' . "\n";
        $return .= '    </select>' . "\n";
        $return .= '  </div>' . "\n";

        // Field / Column
        $selectedColumn = ($this->display_last && !empty($this->last_column)) ? $this->last_column : 'from_address';
        $return .= '  <div class="filter-field-col filter-col-field">' . "\n";
        $return .= '    <label class="filter-label">' . __('column09', false) . ':</label>' . "\n";
        $return .= '    <select name="column" class="filter-select">' . "\n";
        foreach ($this->columns as $key => $val) {
            $return .= '      <option value="' . $key . '"';
            if ($key === $selectedColumn) {
                $return .= ' SELECTED';
            }
            $return .= '>' . $val . '</option>' . "\n";
        }
        $return .= '    </select>' . "\n";
        $return .= '  </div>' . "\n";

        // Condition / Operator
        $selectedOperator = ($this->display_last && !empty($this->last_operator)) ? $this->last_operator : 'LIKE';
        $return .= '  <div class="filter-field-col filter-col-op">' . "\n";
        $return .= '    <label class="filter-label">' . __('operator09', false) . ':</label>' . "\n";
        $return .= '    <select name="operator" class="filter-select">' . "\n";
        foreach ($this->operators as $key => $val) {
            $return .= '      <option value="' . $key . '"';
            if ($key === $selectedOperator) {
                $return .= ' SELECTED';
            }
            $return .= '>' . $val . '</option>' . "\n";
        }
        $return .= '    </select>' . "\n";
        $return .= '  </div>' . "\n";

        // Value
        $return .= '  <div class="filter-field-col filter-col-val">' . "\n";
        $return .= '    <label class="filter-label">' . __('value09', false) . ':</label>' . "\n";
        $return .= '    <input type="text" name="value" class="filter-input" placeholder="' . __('value09', false) . '..."';
        if ($this->display_last) {
            $return .= ' value="' . htmlentities(stripslashes($this->last_value)) . '"';
        }
        $return .= '>' . "\n";
        $return .= '  </div>' . "\n";

        // Add button
        $return .= '  <div class="filter-field-col filter-col-btn">' . "\n";
        $return .= '    <button type="submit" name="action" value="add" class="filter-btn filter-btn-add">➕ ' . __('add09') . '</button>' . "\n";
        $return .= '  </div>' . "\n";

        $return .= '</div>' . "\n";

        $return .= '<div class="filter-help-text">💡 ' . __('tosetdate09') . '</div>' . "\n";

        // Saved filters row
        $return .= '<div class="filter-saved-bar">' . "\n";
        $return .= '  <span class="filter-saved-section-title">💾 ' . __('loadsavef09') . ':</span>' . "\n";
        $return .= '  <div class="filter-saved-save-box">' . "\n";
        $return .= '    <input type="text" name="save_as" placeholder="Save filter name..." class="filter-input filter-input-sm">' . "\n";
        $return .= '    <button type="submit" name="action" value="save" class="filter-btn filter-btn-sm">💾 ' . __('save09') . '</button>' . "\n";
        $return .= '  </div>' . "\n";
        $return .= '  <span class="filter-saved-divider">|</span>' . "\n";
        $return .= '  <div class="filter-saved-load-box">' . "\n";
        $return .= '    ' . $this->ListSaved() . "\n";
        $return .= '    <button type="submit" name="action" value="load" class="filter-btn filter-btn-load filter-btn-sm">📂 ' . __('load09') . '</button>' . "\n";
        $return .= '    <button type="submit" name="action" value="delete" class="filter-btn filter-btn-del filter-btn-sm" onclick="return confirm(\'Delete saved filter?\');" title="Delete">🗑️</button>' . "\n";
        $return .= '  </div>' . "\n";
        $return .= '</div>' . "\n";

        // Quick history chips if history exists
        if (isset($_SESSION['filter_history']) && is_array($_SESSION['filter_history']) && count($_SESSION['filter_history']) > 0) {
            $tokenStr = isset($_SESSION['token']) ? $_SESSION['token'] : '';
            $clearHistoryUrl = 'reports.php?token=' . $tokenStr . '&amp;action=clear_history' . (!empty($returnTo) ? '&amp;return_to=' . urlencode($returnTo) : '');
            $return .= '<div class="filter-history-bar">' . "\n";
            $return .= '  <div class="filter-history-header">' . "\n";
            $return .= '    <span class="filter-history-title">🕒 ' . (__('filterhistory09', false) ?: 'Recent Filters') . ':</span>' . "\n";
            $return .= '    <a href="' . $clearHistoryUrl . '" class="filter-history-clear-btn" title="' . __('reset07') . '">🗑️ ' . __('reset07') . '</a>' . "\n";
            $return .= '  </div>' . "\n";
            $return .= '  <div class="filter-history-chips">' . "\n";
            foreach (array_slice($_SESSION['filter_history'], 0, 5) as $idx => $hist) {
                $summary = htmlspecialchars($hist['summary']);
                $applyUrl = 'reports.php?token=' . $tokenStr . '&amp;action=apply_history&amp;history_index=' . $idx . (!empty($returnTo) ? '&amp;return_to=' . urlencode($returnTo) : '');
                $return .= '    <span class="filter-history-chip">' . "\n";
                $return .= '      <span class="history-chip-text" title="' . $summary . '">' . $summary . '</span>' . "\n";
                $return .= '      <a href="' . $applyUrl . '" class="history-chip-apply" title="' . (__('apply09', false) ?: 'Apply') . '">⚡ ' . (__('apply09', false) ?: 'Apply') . '</a>' . "\n";
                $return .= '    </span>' . "\n";
            }
            $return .= '  </div>' . "\n";
            $return .= '</div>' . "\n";
        }

        if (!empty($returnTo)) {
            $return .= '<input type="hidden" name="return_to" value="' . htmlspecialchars($returnTo) . '">' . "\n";
        }
        $return .= '<input type="hidden" name="token" value="' . $_SESSION['token'] . '">' . "\n";
        $return .= '<input type="hidden" name="formtoken" value="' . generateFormToken('/filter.inc.php form token') . '">' . "\n";
        $return .= '</form>' . "\n";

        return $return;
    }

    /**
     * @param string $url
     * @param string $description
     * @param bool   $useToken
     * @param string $newInVersion
     */
    public function AddReport($url, $description, $useToken = false, $newInVersion = '')
    {
        // test if url exists if it is remove the old one. This fixes double shown urls for the reports
        foreach ($this->reports as $key => $report) {
            if ($report['url'] === $url) {
                unset($this->reports[$key]);
            }
        }
        $this->reports[] = ['url' => $url, 'description' => $description, 'useToken' => $useToken, 'newInVersion' => $newInVersion];
    }

    /**
     * @param string $name
     * @return void
     */
    public function Save($name)
    {
        $name = deepSanitizeInput($name, 'string');
        if (!validateInput($name, 'general')) {
            return;
        }

        dbconn();
        if (count($this->item) > 0) {
            $user = isset($_SESSION['myusername']) ? safe_value(stripslashes($_SESSION['myusername'])) : '';
            // Delete the existing first
            $dsql = "DELETE FROM `saved_filters` WHERE `username`='$user' AND `name`='$name'";
            dbquery($dsql);

            $hasLogicCol = false;
            $colRes = dbquery("SHOW COLUMNS FROM `saved_filters` LIKE 'logic'");
            if ($colRes && $colRes->num_rows > 0) {
                $hasLogicCol = true;
            }

            foreach ($this->item as $key => $val) {
                $col = safe_value($val[0]);
                $op = safe_value($val[1]);
                $valStr = safe_value($val[2]);
                $logic = (isset($val[3]) && strtoupper($val[3]) === 'OR') ? 'OR' : 'AND';

                if ($hasLogicCol) {
                    $sql = "REPLACE INTO `saved_filters` (`name`, `col`, `operator`, `value`, `logic`, `username`) VALUES ('$name', '$col', '$op', '$valStr', '$logic', '$user')";
                } else {
                    $sql = "REPLACE INTO `saved_filters` (`name`, `col`, `operator`, `value`, `username`) VALUES ('$name', '$col', '$op', '$valStr', '$user')";
                }
                dbquery($sql);
            }
        }
    }

    /**
     * @param string $name
     * @return void
     */
    public function Load($name)
    {
        $name = deepSanitizeInput($name, 'string');
        if (!validateInput($name, 'general')) {
            return;
        }

        dbconn();
        $user = isset($_SESSION['myusername']) ? safe_value(stripslashes($_SESSION['myusername'])) : '';
        $hasLogicCol = false;
        $colRes = dbquery("SHOW COLUMNS FROM `saved_filters` LIKE 'logic'");
        if ($colRes && $colRes->num_rows > 0) {
            $hasLogicCol = true;
        }

        if ($hasLogicCol) {
            $sql = "SELECT `col`, `operator`, `value`, `logic` FROM `saved_filters` WHERE `name`='$name' AND `username`='$user'";
        } else {
            $sql = "SELECT `col`, `operator`, `value` FROM `saved_filters` WHERE `name`='$name' AND `username`='$user'";
        }
        $sth = dbquery($sql);
        if ($sth) {
            while ($row = $sth->fetch_row()) {
                if (!$this->ValidateColumn($row[0]) || !$this->ValidateOperator($row[1])) {
                    continue;
                }
                if (count($row) >= 4) {
                    $this->item[] = [$row[0], $row[1], $row[2], (strtoupper($row[3]) === 'OR') ? 'OR' : 'AND'];
                } else {
                    $this->item[] = [$row[0], $row[1], $row[2], 'AND'];
                }
            }
        }
        if (count($this->item) > 0) {
            $this->item[0][3] = 'AND';
            $this->RecordHistory();
        }
    }

    /**
     * @param string $name
     */
    public function Delete($name)
    {
        $name = deepSanitizeInput($name, 'string');
        if (!validateInput($name, 'general')) {
            return;
        }

        dbconn();
        $user = isset($_SESSION['myusername']) ? safe_value(stripslashes($_SESSION['myusername'])) : '';
        $sql = "DELETE FROM `saved_filters` WHERE `username`='$user' AND `name`='$name'";
        dbquery($sql);
    }

    public function ListSaved()
    {
        $user = isset($_SESSION['myusername']) ? safe_value(stripslashes($_SESSION['myusername'])) : '';
        $sql = "SELECT DISTINCT `name` FROM `saved_filters` WHERE `username`='$user'";
        $sth = dbquery($sql);
        $return = '<select name="filter" class="filter-select filter-select-sm">' . "\n";
        $return .= ' <option value="_none_">' . __('none09') . '</option>' . "\n";
        if ($sth) {
            while ($row = $sth->fetch_array()) {
                $return .= ' <option value="' . $row[0] . '">' . $row[0] . '</option>' . "\n";
            }
        }
        $return .= '</select>' . "\n";

        return $return;
    }

    /**
     * @param string $operator
     *
     * @return bool
     */
    private function ValidateOperator($operator)
    {
        $validKeys = array_keys($this->operators);

        return in_array($operator, $validKeys, true);
    }

    /**
     * @param string $column
     *
     * @return bool
     */
    private function ValidateColumn($column)
    {
        $validKeys = array_keys($this->columns);

        return in_array($column, $validKeys, true);
    }
}
