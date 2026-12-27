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

// Require files
require_once __DIR__ . '/filter.inc.php';
require_once __DIR__ . '/functions.php';

// verify login
require __DIR__ . '/login.function.php';

// Checking to see if there are any filters
if (!isset($_SESSION['filter']) || !($_SESSION['filter'] instanceof Filter)) {
    $filter = new Filter();
    $_SESSION['filter'] = $filter;
} else {
    $filter = $_SESSION['filter'];
}

// Add filters, remove filters, clear filters, and save/load them BEFORE html_start()
if (isset($_POST['action']) || isset($_GET['action'])) {
    if (isset($_POST['token'])) {
        if (false === checkToken($_POST['token'])) {
            header('Location: login.php?error=pagetimeout');
            exit;
        }
    } else {
        if (false === checkToken($_GET['token'])) {
            header('Location: login.php?error=pagetimeout');
            exit;
        }
    }

    if (isset($_POST['action'])) {
        $action = deepSanitizeInput($_POST['action'], 'url');
    } else {
        $action = deepSanitizeInput($_GET['action'], 'url');
    }

    switch (strtolower($action)) {
        case 'add':
            if (false === checkFormToken('/filter.inc.php form token', $_POST['formtoken'])) {
                header('Location: login.php?error=pagetimeout');
                exit;
            }
            $logic = isset($_POST['logic']) ? sanitizeInput($_POST['logic']) : 'AND';
            $filter->Add(sanitizeInput($_POST['column']), $_POST['operator'], sanitizeInput($_POST['value']), $logic);
            break;
        case 'remove':
            $filter->Remove(sanitizeInput($_GET['column']));
            break;
        case 'toggle_logic':
            if (isset($_GET['column'])) {
                $filter->ToggleLogic((int)$_GET['column']);
            }
            break;
        case 'set_all_logic':
            if (isset($_GET['logic'])) {
                $filter->SetAllLogic(sanitizeInput($_GET['logic']));
            }
            break;
        case 'clear':
            $filter->item = [];
            $filter->display_last = 0;
            break;
        case 'quick_date':
            $daysRaw = isset($_GET['days']) ? strtolower(trim((string)$_GET['days'])) : 'all';
            // Remove existing date >= / date = filters while keeping other active filters
            $kept = [];
            foreach ($filter->item as $it) {
                if (isset($it[0], $it[1]) && $it[0] === 'date' && in_array($it[1], ['>=', '='], true)) {
                    continue;
                }
                $kept[] = $it;
            }
            $filter->item = $kept;
            if (in_array($daysRaw, ['1', '7', '30', '90'], true)) {
                $daysInt = (int)$daysRaw;
                $targetDate = ($daysInt === 1) ? date('Y-m-d') : date('Y-m-d', strtotime('-' . ($daysInt - 1) . ' days'));
                $filter->Add('date', '>=', $targetDate, 'AND');
            } elseif (!empty($filter->item)) {
                $filter->item[0][3] = 'AND';
            }
            break;
        case 'drilldown':
            $ddCol = isset($_GET['col']) ? sanitizeInput($_GET['col']) : '';
            $ddOp = isset($_GET['op']) ? (string)$_GET['op'] : 'LIKE';
            $ddVal = isset($_GET['val']) ? sanitizeInput($_GET['val']) : '';
            if ($ddCol !== '' && $ddVal !== '') {
                // Replace any prior conflicting filter on the same column/operator so
                // clicking another row in a Top report never produces contradictory AND clauses
                $kept = [];
                foreach ($filter->item as $it) {
                    if (isset($it[0], $it[1])) {
                        if ($it[0] === $ddCol && $it[1] === $ddOp) {
                            continue;
                        }
                        if ($ddCol === 'date' && $ddOp === '=' && $it[0] === 'date' && in_array($it[1], ['>=', '='], true)) {
                            continue;
                        }
                    }
                    $kept[] = $it;
                }
                $filter->item = $kept;
                if (!empty($filter->item)) {
                    $filter->item[0][3] = 'AND';
                }
                $filter->Add($ddCol, $ddOp, $ddVal, 'AND');
            }
            break;
        case 'destroy':
            session_destroy();
            echo "Session destroyed\n";
            exit;
        case 'save':
            if (false === checkFormToken('/filter.inc.php form token', $_POST['formtoken'])) {
                header('Location: login.php?error=pagetimeout');
                exit;
            }
            if (isset($_POST['save_as'])) {
                $name = sanitizeInput($_POST['save_as']);
            }
            if (isset($_POST['filter']) && '_none_' !== $_POST['filter']) {
                $name = sanitizeInput($_POST['filter']);
            }
            if (!empty($name)) {
                $filter->Save($name);
            }
            break;
        case 'load':
            if (false === checkFormToken('/filter.inc.php form token', $_POST['formtoken'])) {
                header('Location: login.php?error=pagetimeout');
                exit;
            }
            $filter->Load(sanitizeInput($_POST['filter']));
            break;
        case 'delete':
            if (false === checkFormToken('/filter.inc.php form token', $_POST['formtoken'])) {
                header('Location: login.php?error=pagetimeout');
                exit;
            }
            $filter->Delete(sanitizeInput($_POST['filter']));
            break;
        case 'apply_history':
            if (isset($_GET['history_index']) && isset($_SESSION['filter_history'][$_GET['history_index']])) {
                $idx = (int)$_GET['history_index'];
                $filter->item = $_SESSION['filter_history'][$idx]['items'];
                $filter->display_last = 0;
                $filter->RecordHistory();
            }
            break;
        case 'clear_history':
            $_SESSION['filter_history'] = [];
            break;
        case 'save_history':
            if (false === checkFormToken('/filter.inc.php form token', $_POST['formtoken'])) {
                header('Location: login.php?error=pagetimeout');
                exit;
            }
            if (isset($_POST['history_index']) && isset($_SESSION['filter_history'][$_POST['history_index']]) && isset($_POST['save_as'])) {
                $idx = (int)$_POST['history_index'];
                $name = sanitizeInput($_POST['save_as']);
                if (!empty($name)) {
                    $tempFilter = new Filter();
                    $tempFilter->item = $_SESSION['filter_history'][$idx]['items'];
                    $tempFilter->Save($name);
                }
            }
            break;
    }

    // add the session filters to the variables
    $_SESSION['filter'] = $filter;

    // If return_to parameter is set and safe, redirect back immediately
    $returnTo = '';
    if (!empty($_POST['return_to'])) {
        $returnTo = deepSanitizeInput($_POST['return_to'], 'url');
    } elseif (!empty($_GET['return_to'])) {
        $returnTo = deepSanitizeInput($_GET['return_to'], 'url');
    }
    if (!empty($returnTo) && preg_match('/^(rep_[a-z0-9_]+|reports|status|messages)\.php(\?[^#]*)?$/i', $returnTo)) {
        if ((strpos($returnTo, 'rep_message_listing.php') === 0 || strpos($returnTo, 'rep_message_ops.php') === 0 || strpos($returnTo, 'rep_audit_log.php') === 0)
            && strpos($returnTo, 'token=') === false && !empty($_SESSION['token'])) {
            $returnTo .= (strpos($returnTo, '?') === false ? '?' : '&') . 'token=' . urlencode((string)$_SESSION['token']);
        }
        header('Location: ' . $returnTo);
        exit;
    }
}

// add the session filters to the variables
$_SESSION['filter'] = $filter;

// add the header information such as the logo, search, menu, ....
html_start(__('reports14'), 0, false, false);

$filter->AddReport('rep_message_listing.php', __('messlisting14'), true);
$filter->AddReport('rep_message_ops.php', __('messop14'), true);

$filter->AddReport('rep_total_mail_by_date.php', __('messdate14'));
$filter->AddReport('rep_previous_day.php', __('messhours14'));
$filter->AddReport('rep_top_mail_relays.php', __('topmailrelay14'));
$filter->AddReport('rep_top_countries.php', __('topcountries14'));

$filter->AddReport('rep_top_viruses.php', __('topvirus14'), false, '6.0.12');
$filter->AddReport('rep_viruses.php', __('virusrepor14'), false, '6.0.12');
$filter->AddReport('rep_auth_stats.php', __('authstats14', false) ?: 'SPF / DKIM / DMARC Authentication', false, '6.0.12');
$filter->AddReport('rep_quarantine_fp.php', __('quarantinefp14', false) ?: 'Quarantine & False Positives', false, '6.0.12');

$filter->AddReport('rep_top_senders_by_quantity.php', __('topsendersqt14'));
$filter->AddReport('rep_top_senders_by_volume.php', __('topsendersvol14'));
$filter->AddReport('rep_top_recipients_by_quantity.php', __('toprecipqt14'));
$filter->AddReport('rep_top_recipients_by_volume.php', __('toprecipvol14'));

$filter->AddReport('rep_top_sender_domains_by_quantity.php', __('topsendersdomqt14'));
$filter->AddReport('rep_top_sender_domains_by_volume.php', __('topsendersdomvol14'));
$filter->AddReport('rep_top_recipient_domains_by_quantity.php', __('toprecipdomqt14'));
$filter->AddReport('rep_top_recipient_domains_by_volume.php', __('toprecipdomvol14'));
$filter->AddReport('rep_top_tlds.php', __('toptlds14'));

if (true === get_conf_truefalse('UseSpamAssassin')) {
    $filter->AddReport('rep_sa_score_dist.php', __('assassinscoredist14'), false, '6.0.12');
    $filter->AddReport('rep_sa_rule_hits.php', __('assassinrulhit14'), false, '6.0.11');
    $filter->AddReport('rep_bayes_stats.php', __('bayesstats14', false) ?: 'Bayes & Learning Health', false, '6.0.12');
    $filter->AddReport('rep_dcc_stats.php', __('dccstats14', false) ?: 'DCC & Digest Statistics', false, '6.0.11');
    $filter->AddReport('rep_dnsbl_stats.php', __('dnsblstats14', false) ?: 'DNSBL / RBL Effectiveness', false, '6.0.11');
    $filter->AddReport('rep_threat_intel.php', __('threatintelstats14', false) ?: 'Community Threat Intelligence Stats', false, '6.1.0');
}
if (true === get_conf_truefalse('MCPChecks')) {
    $filter->AddReport('rep_mcp_score_dist.php', __('mcpscoredist14'));
    $filter->AddReport('rep_mcp_rule_hits.php', __('mcprulehit14'), false, '6.0.12');
}
if ('A' === $_SESSION['user_type']) {
    $filter->AddReport('rep_audit_log.php', __('auditlog14'), true);
}
$filter->DisplayDashboardHtml($_SESSION['token']);

// Add footer
html_end();
// Close any open db connections
dbclose();
