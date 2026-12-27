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

// Require the functions page
require_once __DIR__ . '/functions.php';
require_once __DIR__ . '/dmarc_parser.inc.php';

// Require the login function code
require __DIR__ . '/login.function.php';

// Set the Memory usage
ini_set('memory_limit', (string) MEMORY_LIMIT);

if (isset($_POST['token'])) {
    if (false === checkToken($_POST['token'])) {
        header('Location: login.php?error=pagetimeout');
        exit;
    }
} elseif (isset($_GET['token'])) {
    if (false === checkToken($_GET['token'])) {
        header('Location: login.php?error=pagetimeout');
        exit;
    }
}

if (isset($_POST['id'])) {
    $url_id = trim(deepSanitizeInput($_POST['id'], 'url'), ' ');
} else {
    $url_id = trim(deepSanitizeInput($_GET['id'], 'url'), ' ');
}

if (!validateInput($url_id, 'msgid')) {
    exit(__('dieid04') . " '" . $url_id . "' " . __('dienotfound04') . "\n");
}

// Start the header code and Title
html_start(__('messdetail04') . ' ' . $url_id, 0, false, false);

// Setting the yes and no variable
$yes = '<span class="yes">&nbsp;' . __('yes04') . '&nbsp;</span>';
$no = '<span class="no">&nbsp;' . __('no04') . '&nbsp;</span>';

// Setting what Mail Transfer Agent is being used
$mta = get_conf_var('mta');

// The sql command to pull the data
$globalFilter = !empty($_SESSION['global_filter']) ? $_SESSION['global_filter'] : '(1=0)';
$sql = "
 SELECT
  DATE_FORMAT(timestamp, '" . DATE_FORMAT . ' ' . TIME_FORMAT . "') AS '" . __('receivedon04') . "',
  hostname AS '" . __('receivedby04') . "',
  clientip AS '" . __('receivedfrom04') . "',
  headers '" . __('receivedvia04') . "',
  id AS '" . __('id04') . "',
  from_address AS '" . __('from04') . "',
  to_address AS '" . __('to04') . "',
  subject AS '" . __('subject04') . "',
  size AS '" . __('size04') . "',
  headers AS 'raw_headers_field',
  clientip AS 'raw_clientip_field',
  from_address AS 'raw_from_field',
  from_domain AS 'raw_domain_field',
  spamreport AS 'raw_spamrep_field',
  '' AS 'SPF:',
  '' AS 'DKIM:',
  '' AS 'DMARC:',
  headers AS '" . __('msgheaders04') . "',
  archive AS 'Archive',
  '" . __('hdrantivirus04') . "' AS 'HEADER',
  CASE WHEN virusinfected>0 THEN '$yes' ELSE '$no' END AS '" . __('virus04') . "',
  CASE WHEN nameinfected>0 THEN '$yes' ELSE '$no' END AS '" . __('blkfile04') . "',
  CASE WHEN otherinfected>0 THEN '$yes' ELSE '$no' END AS '" . __('otherinfec04') . "',
  report AS '" . __('report04') . "',
  '" . __('spamassassin04') . "' AS 'HEADER',
  CASE WHEN isspam>0 THEN '$yes' ELSE '$no' END AS '" . __('spam04') . "',
  CASE WHEN ishighspam>0 THEN '$yes' ELSE '$no' END AS '" . __('hscospam04') . "',
  CASE WHEN issaspam>0 THEN '$yes' ELSE '$no' END AS '" . __('spamassassinspam04') . "',
  CASE WHEN isrblspam>0 THEN '$yes' ELSE '$no' END AS '" . __('listedrbl04') . "',
  CASE WHEN spamwhitelisted>0 THEN '$yes' ELSE '$no' END AS '" . __('spamwl04') . "',
  CASE WHEN spamblacklisted>0 THEN '$yes' ELSE '$no' END AS '" . __('spambl04') . "',
  spamreport AS '" . __('saautolearn04') . "',
  sascore AS '" . __('sascore04') . "',
  spamreport AS '" . __('spamrep04') . "',
  '" . __('hdrmcp04') . "' AS 'HEADER',
  CASE WHEN ismcp>0 THEN '$yes' ELSE '$no' END AS 'MCP:',
  CASE WHEN ishighmcp>0 THEN '$yes' ELSE '$no' END AS '" . __('highscomcp04') . "',
  CASE WHEN issamcp>0 THEN '$yes' ELSE '$no' END AS '" . __('spamassassinmcp04') . "',
  CASE WHEN mcpwhitelisted>0 THEN '$yes' ELSE '$no' END AS '" . __('mcpwl04') . "',
  CASE WHEN mcpblacklisted>0 THEN '$yes' ELSE '$no' END AS '" . __('mcpbl04') . "',
  mcpsascore AS '" . __('mcpscore04') . "',
  mcpreport AS '" . __('mcprep04') . "',
  rblspamreport AS rblspamreport
 FROM
  maillog
 WHERE
  " . $globalFilter . "
 AND
  id = '" . $url_id . "'
";

// Pull the data back and put it in the the $result variable
$result = dbquery($sql);

// Check to make sure something was returned
if (0 === $result->num_rows) {
    exit(__('dieid04') . " '" . $url_id . "' " . __('dienotfound04') . "\n </TABLE>");
}

audit_log(__('auditlog04', true) . ' (id=' . $url_id . ')');

// Check if MCP is enabled
$is_MCP_enabled = get_conf_truefalse('mcpchecks');

echo '<table class="maildetail" border="0" cellspacing="1" cellpadding="1" width="100%">' . "\n";

$row = $result->fetch_array();
if ($result->num_rows > 1) {
    error_log('WARNING: multiple mails existed for id ' . $url_id . ' only first result displayed to user');
}
$listurl = 'lists.php?token=' . urlencode($_SESSION['token'] ?? '') . '&amp;host=' . $row[__('receivedfrom04')] . '&amp;from=' . $row[__('from04')] . '&amp;to=' . $row[__('to04')];
$isDmarcReport = dmarc_is_report_subject($row[__('subject04')] ?? '');
$dmarcAnalyzerUrl = 'dmarc_analyzer.php?token=' . urlencode($_SESSION['token'] ?? '') . '&amp;id=' . urlencode($url_id);

$rawAuth = parse_email_auth_results(
    $row['raw_headers_field'] ?? '',
    $row['raw_spamrep_field'] ?? '',
    $row['raw_clientip_field'] ?? '',
    $row['raw_from_field'] ?? '',
    $row['raw_domain_field'] ?? ''
);

for ($f = 0; $f < $result->field_count; ++$f) {
    $fieldInfo = $result->fetch_field_direct($f);
    $fieldn = $fieldInfo->name;
    if (in_array($fieldn, ['raw_headers_field', 'raw_clientip_field', 'raw_from_field', 'raw_domain_field', 'raw_spamrep_field'], true)) {
        continue;
    }
    if ('SPF:' === $fieldn) {
        $row[$f] = format_email_auth_badge('spf', $rawAuth['spf']);
    }
    if ('DKIM:' === $fieldn) {
        $row[$f] = format_email_auth_badge('dkim', $rawAuth['dkim']);
    }
    if ('DMARC:' === $fieldn) {
        $row[$f] = format_email_auth_badge('dmarc', $rawAuth['dmarc']);
    }
    if ($isDmarcReport && $fieldn === __('subject04')) {
        $row[$f] = '<div style="display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap;">'
            . '<span>' . $row[$f] . '</span>'
            . '<a class="btn-action-badge noprint" style="background:#1f6cb0;color:#fff;border-color:#1f6cb0;text-decoration:none;white-space:nowrap;" href="' . $dmarcAnalyzerUrl . '" title="Parse &amp; analyze DMARC aggregate report attachment">📊 Analyze DMARC Report</a>'
            . '</div>';
    }
    if ($fieldn === __('receivedfrom04')) {
        $ctiBadgeHtml = '';
        $ctiIp = trim((string)($row['raw_clientip_field'] ?? ''));
        $ctiHit = mw_threat_intel_lookup_ip($ctiIp);
        $ctiLink = ('A' === ($_SESSION['user_type'] ?? '')) ? 'threat_intel.php' : 'rep_threat_intel.php';
        if (is_array($ctiHit)) {
            $tNum = (int)$ctiHit['tier'];
            $tStyle = ($tNum >= 3)
                ? 'background:#fee2e2;color:#991b1b;border:1px solid #fca5a5;'
                : (($tNum === 2)
                    ? 'background:#ffedd5;color:#9a3412;border:1px solid #fdba74;'
                    : 'background:#fef3c7;color:#92400e;border:1px solid #fcd34d;');
            $tName = ($tNum >= 3) ? 'Tier 3 (CRIT)' : (($tNum === 2) ? 'Tier 2 (HIGH)' : 'Tier 1 (MED)');
            $expStr = gmdate('Y-m-d H:i', (int)$ctiHit['expires_at']) . ' UTC';
            $tip = sprintf('Listed in EFA-NG Community Threat Intel • Confidence: %.2f • Nodes: %d • Expires: %s', $ctiHit['confidence'], $ctiHit['nodes'], $expStr);
            $ctiBadgeHtml = ' <a href="' . $ctiLink . '" class="noprint" title="' . htmlspecialchars($tip, ENT_QUOTES) . '" style="display:inline-block;margin-left:8px;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:700;text-decoration:none;' . $tStyle . '">🛡️ Community Threat Intel: ' . $tName . '</a>';
        } elseif (preg_match('/\b(EFA_COMM_(?:MED|HIGH|CRIT))\b/', (string)($row['raw_spamrep_field'] ?? ''), $cm)) {
            $ctiBadgeHtml = ' <a href="' . $ctiLink . '" class="noprint" title="Matched EFA-NG Community Threat Intel at delivery time (now decayed/expired)" style="display:inline-block;margin-left:8px;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:600;text-decoration:none;background:#f1f5f9;color:#475569;border:1px solid #cbd5e1;">🛡️ Matched ' . htmlspecialchars($cm[1]) . '</a>';
        }
        $output = '<table class="sa_rules_report" width="100%" cellspacing=0 cellpadding=0><tr><td style="vertical-align:middle;">' . $row[$f] . $ctiBadgeHtml . '</td>';
        if (LISTS) {
            $output .= '<td class="noprint" align="right" style="vertical-align:middle;">' .
                '<div class="detail-list-actions">' .
                '<a class="btn-action-badge badge-btn-allowlist" href="' . $listurl . '&amp;type=h&amp;list=w" title="' . __('addwl04') . '">✓ ' . __('addwl04') . '</a>' .
                '<a class="btn-action-badge badge-btn-blocklist" href="' . $listurl . '&amp;type=h&amp;list=b" title="' . __('addbl04') . '">✕ ' . __('addbl04') . '</a>' .
                '</div></td>';
        }
        $output .= "</tr></table>\n";
        $row[$f] = $output;
    }
    if ($fieldn === __('receivedvia04')) {
        // Start Table
        $output = '<table width="100%" class="sa_rules_report">' . "\n";
        $output .= ' <tr>' . "\n";
        $output .= ' <th>' . __('ipaddress04') . '</th>' . "\n";
        $output .= ' <th>' . __('hostname04') . '</th>' . "\n";
        $output .= ' <th>' . __('country04') . '</th>' . "\n";
        $output .= ' <th>Autonomous System (AS)</th>' . "\n";
        $output .= ' <th class="noprint">RBL</th>' . "\n";
        $output .= ' <th class="noprint">Spam</th>' . "\n";
        $output .= ' <th class="noprint" >Virus</th>' . "\n";
        $output .= ' <th class="noprint">' . __('all04') . '</th>' . "\n";
        $output .= ' </tr>' . "\n";
        if (is_array($relays = get_mail_relays($row[$f]))) {
            foreach ($relays as $relay) {
                $output .= ' <tr>' . "\n";
                $output .= ' <td>' . $relay . '</td>' . "\n";
                // check if ipv4 has a port specified (e.g. 10.0.0.10:1025), strip it if found
                $relay = stripPortFromIp($relay);
                // check if address is in private IP space
                $isPrivateNetwork = ip_in_range($relay, false, 'private');
                $isLocalNetwork = ip_in_range($relay, false, 'local');
                if (true === $isPrivateNetwork) {
                    $output .= ' <td>' . __('privatenetwork04') . "</td>\n";
                } elseif (true === $isLocalNetwork) {
                    $output .= ' <td>' . __('localhost04') . "</td>\n";
                }
                // Reverse lookup on address. Possibly need to remove it.
                elseif (($host = gethostbyaddr($relay)) !== $relay) {
                    $output .= " <td>$host</td>\n";
                } else {
                    $output .= ' <td>' . __('reversefailed04') . "</td>\n";
                }
                // Do GeoIP & AS lookup on address
                if (true === $isPrivateNetwork) {
                    $output .= ' <td>' . __('privatenetwork04') . "</td>\n";
                    $output .= ' <td>-</td>' . "\n";
                } elseif (true === $isLocalNetwork) {
                    $output .= ' <td>' . __('localhost04') . "</td>\n";
                    $output .= ' <td>-</td>' . "\n";
                } elseif ($geoData = return_geoip_data($relay)) {
                    $locStr = format_country_flag($geoData['country_code'] ?? '', $geoData['country_name'] ?? '');
                    if (!empty($geoData['city'])) {
                        $locStr .= ' <span style="font-size:10.5px;color:#64748b;">(' . htmlspecialchars($geoData['city']) . ')</span>';
                    }
                    $output .= ' <td>' . $locStr . '</td>' . "\n";

                    $asnStr = '-';
                    if (!empty($geoData['asn_number'])) {
                        $asnBadge = '<a href="https://ipinfo.io/AS' . $geoData['asn_number'] . '" target="_blank" rel="noopener noreferrer" class="badge-asn" title="ipinfo.io AS' . $geoData['asn_number'] . '">AS' . $geoData['asn_number'] . '</a>';
                        $asnStr = $asnBadge . (!empty($geoData['asn_name']) ? ' ' . htmlspecialchars($geoData['asn_name']) : '');
                    }
                    $output .= ' <td>' . $asnStr . '</td>' . "\n";
                } else {
                    $output .= ' <td>' . __('geoipfailed04') . '</td>' . "\n";
                    $output .= ' <td>-</td>' . "\n";
                }
                // Link to RBL Lookup
                $output .= ' <td class="noprint" align="center">[<a href="https://multirbl.valli.org/lookup/' . $relay . '.html">&nbsp;&nbsp;</a>]</td>' . "\n";
                // Link to Spam Report for this relay
                $output .= ' <td class="noprint" align="center">[<a href="rep_message_listing.php?token=' . $_SESSION['token'] . '&amp;relay=' . $relay . '&amp;isspam=1">&nbsp;&nbsp;</a>]</td>' . "\n";
                // Link to Virus Report for this relay
                $output .= ' <td class="noprint" align="center">[<a href="rep_message_listing.php?token=' . $_SESSION['token'] . '&amp;relay=' . $relay . '&amp;isvirus=1">&nbsp;&nbsp;</a>]</td>' . "\n";
                // Link to All Messages Report for this relay
                $output .= ' <td class="noprint" align="center">[<a href="rep_message_listing.php?token=' . $_SESSION['token'] . '&amp;relay=' . $relay . '">&nbsp;&nbsp;</a>]</td>' . "\n";
                // Close table
                $output .= ' </tr>' . "\n";
            }
            $output .= '</table>' . "\n";
            $row[$f] = $output;
        } else {
            $row[$f] = '127.0.0.1'; // Must be local mailer (Exim)
        }
    }
    if ($fieldn === __('report04')) {
        $row[$f] = nl2br(str_replace(',', '<br>', htmlentities($row[$f])));
        $row[$f] = preg_replace("/<br \/>/", '<br>', $row[$f]);
        $row[$f] = preg_replace('/ <br>/', '<br>', $row[$f]);
    }
    if ($fieldn === __('from04')) {
        $row[$f] = htmlentities($row[$f]);
        $output = '<table class="sa_rules_report" width="100%" cellspacing=0 cellpadding=0><tr><td style="vertical-align:middle;">' . $row[$f] . '</td>' . "\n";
        if (LISTS) {
            $output .= '<td class="noprint" align="right" style="vertical-align:middle;">' .
                '<div class="detail-list-actions">' .
                '<a class="btn-action-badge badge-btn-allowlist" href="' . $listurl . '&amp;type=f&amp;list=w" title="' . __('addwl04') . '">✓ ' . __('addwl04') . '</a>' .
                '<a class="btn-action-badge badge-btn-blocklist" href="' . $listurl . '&amp;type=f&amp;list=b" title="' . __('addbl04') . '">✕ ' . __('addbl04') . '</a>' .
                '</div></td>' . "\n";
        }
        $output .= '</tr></table>' . "\n";
        $row[$f] = $output;
    }
    if ($fieldn === __('to04')) {
        $row[$f] = htmlspecialchars($row[$f]);
        $row[$f] = str_replace(',', '<br>', $row[$f]);
    }
    if ($fieldn === __('subject04')) {
        $row[$f] = htmlspecialchars(getUTF8String(decode_header($row[$f])));
    }
    if ($fieldn === __('spamrep04')) {
        $row[$f] = format_spam_report($row[$f]);
    }
    if ($fieldn === __('size04')) {
        $row[$f] = formatSize($row[$f]);
    }
    if ($fieldn === __('msgheaders04')) {
        $rawHeaders = trim((string)$row[$f]);
        $row[$f] = render_message_headers_view($rawHeaders, [
            'clientip' => $row['raw_clientip_field'] ?? ($row[__('receivedfrom04')] ?? ''),
            'from' => $row['raw_from_field'] ?? ($row[__('from04')] ?? ''),
            'to' => $row[__('to04')] ?? '',
            'subject' => $row[__('subject04')] ?? '',
            'date' => $row[__('receivedon04')] ?? '',
            'receivedby' => $row[__('receivedby04')] ?? '',
            'id' => $url_id,
        ]);
    }
    if ($fieldn === __('saautolearn04')) {
        if (($autolearn = sa_autolearn($row[$f])) !== false) {
            $row[$f] = $yes . " ($autolearn)";
        } else {
            $row[$f] = $no;
        }
    }
    if ($fieldn === __('spam04') && !DISTRIBUTED_SETUP) {
        // Display actions if spam/not-spam
        if ($row[$f] === $yes) {
            $row[$f] = $row[$f] . '&nbsp;&nbsp;' . __('actions04') . ' ' . str_replace(' ', ', ', get_conf_var('SpamActions'));
        } else {
            $row[$f] = $row[$f] . '&nbsp;&nbsp;' . __('actions04') . ' ' . str_replace(
                ' ',
                ', ',
                get_conf_var('NonSpamActions')
            );
        }
    }
    if ($row[$f] === $yes && $fieldn === __('hscospam04')) {
        // Display actions if high-scoring
        $row[$f] = $row[$f] . '&nbsp;&nbsp;' . __('actions04') . ' ' . str_replace(
            ' ',
            ', ',
            get_conf_var('HighScoringSpamActions')
        );
    }

    if (true === $is_MCP_enabled) {
        if ($fieldn === __('mcprep04')) {
            $row[$f] = format_mcp_report($row[$f]);
        }
    } else {
        if ('HEADER' === $fieldn && false !== strpos($row[$f], 'MCP')) {
            continue;
        }
        if (false !== strpos($fieldn, 'MCP')) {
            continue;
        }
    }

    if ($row[$f] === $yes && $fieldn === __('listedrbl04')) {
        $row[$f] = $row[$f] . ' (' . $row['rblspamreport'] . ')';
    }

    if ('rblspamreport' === $fieldn) {
        continue;
    }

    // Handle dummy header fields
    if ('HEADER' === $fieldn) {
        // Display header
        echo '<tr><td class="heading" align="center" valign="top" colspan="2">' . $row[$f] . '</td></tr>' . "\n";
    } else {
        // Actual data
        if (!empty($row[$f]) || in_array($fieldn, [__('msgheaders04'), 'SPF:', 'DKIM:', 'DMARC:'], true)) {
            // Skip empty rows (notably Spam Report when SpamAssassin didn't run)
            echo '<tr><td class="heading-w175">' . $fieldn . '</td><td class="detail">' . $row[$f] . '</td></tr>' . "\n";
        }
    }
}

// Display the relay information only if there are matching
// rows in the relay table (maillog.id = relay.msg_id)...
$sqlcheck = "SHOW TABLES LIKE 'mtalog_ids'";
$tablecheck = dbquery($sqlcheck);
if (('postfix' === $mta || 'msmail' === $mta) && $tablecheck->num_rows > 0) { // version for postfix
    $sql1 = "
 SELECT
  DATE_FORMAT(m.timestamp,'" . DATE_FORMAT . ' ' . TIME_FORMAT . "') AS 'Date/Time',
  m.host AS 'Relayed by',
  m.relay AS 'Relayed to',
  m.delay AS 'Delay',
  m.status AS 'Status'
 FROM
  mtalog AS m
       	LEFT JOIN mtalog_ids AS i ON (i.smtp_id = m.msg_id)
 WHERE
  i.smtpd_id='" . $url_id . "'
 AND
  m.type='relay'
 ORDER BY
  m.timestamp DESC";
} else { // version for sendmail
    $sql1 = "
 SELECT
  DATE_FORMAT(timestamp,'" . DATE_FORMAT . ' ' . TIME_FORMAT . "') AS 'Date/Time',
  host AS 'Relayed by',
  relay AS 'Relayed to',
  delay AS 'Delay',
  status AS 'Status'
 FROM
  mtalog
 WHERE
  msg_id='" . $url_id . "'
 AND
  type='relay'
 ORDER BY
  timestamp DESC";
}

$sth1 = dbquery($sql1);
if (false !== $sth1 && $sth1->num_rows > 0) {
    // Display the relay table entries
    echo ' <tr><td class="heading-w175">' . __('relayinfo04') . '</td><td class="detail">' . "\n";
    echo '  <table class="sa_rules_report" width="100%">' . "\n";
    echo '   <tr>' . "\n";
    for ($f = 0; $f < $sth1->field_count; ++$f) {
        $fieldInfo1 = $sth1->fetch_field_direct($f);
        echo '   <th>' . $fieldInfo1->name . '</th>' . "\n";
    }
    echo "   </tr>\n";
    while ($row = $sth1->fetch_row()) {
        echo '    <tr>' . "\n";
        echo '     <td class="detail" align="left">' . $row[0] . '</td>' . "\n"; // Date/Time
        echo '     <td class="detail" align="left">' . $row[1] . '</td>' . "\n"; // Relayed by
        if (($lhost = @gethostbyaddr($row[2])) !== $row[2]) {
            echo '     <td class="detail" align="left">' . $lhost . '</td>' . "\n"; // Relayed to
        } else {
            echo '     <td class="detail" align="left">' . $row[2], '</td>' . "\n";
        }
        echo '     <td class="detail">' . $row[3] . '</td>' . "\n"; // Delay
        echo '     <td class="detail">' . $row[4] . '</td>' . "\n"; // Status
        echo '    </tr>' . "\n";
    }
    echo "  </table>\n";
    echo " </td></tr>\n";
}
echo "</table>\n";

flush();

$quarantinedir = get_conf_var('QuarantineDir');
$quarantined = quarantine_list_items($url_id, RPC_ONLY, $_SESSION['global_filter']);
if (is_array($quarantined) && (count($quarantined) > 0)) {
    echo "<br>\n";

    if (isset($_POST['submit']) && 'submit' === deepSanitizeInput($_POST['submit'], 'url')) {
        if (false === checkFormToken('/detail.php ops token', $_POST['formtoken'])) {
            exit(__('error04'));
        }
        debug('submit branch taken');
        // Reset error status
        $error = 0;
        $status = [];
        // Release
        if (isset($_POST['release'])) {
            $arrid = $_POST['release'];
            if (!is_array($arrid)) {
                exit;
            }
            $arrid2 = [];
            foreach ($arrid as $id) {
                $id2 = deepSanitizeInput($id, 'num');
                if (!validateInput($id2, 'num')) {
                    exit;
                }
                $arrid2[] = $id2;
            }

            if (!MessagePolicy::canRelease($quarantined, null, $arrid2)) {
                audit_log(sprintf('Security violation: User %s attempted unauthorized release of dangerous quarantine items for %s', $_SESSION['user_type'], $url_id));
                $status[] = __('releaseerror03') . ' - Unauthorized: Cannot release dangerous contents';
                $error = true;
            } else {
                // Send to the original recipient(s) or to an alternate address
                if (isset($_POST['alt_recpt_yn']) && 'y' === deepSanitizeInput($_POST['alt_recpt_yn'], 'url')) {
                    if (!MessagePolicy::canChangeRecipient($quarantined)) {
                        audit_log(sprintf('Security violation: User %s attempted unauthorized alternate recipient for %s', $_SESSION['user_type'], $url_id));
                        $status[] = __('releaseerror03') . ' - Unauthorized: Cannot specify alternate recipient';
                        $error = true;
                    } else {
                        $to = deepSanitizeInput($_POST['alt_recpt'], 'string');
                        if (!validateInput($to, 'user')) {
                            exit(__('error04') . ' ' . $to);
                        }
                    }
                } else {
                    $to = $quarantined[0]['to'];
                }

                if (!isset($error) || !$error) {
                    $status[] = quarantine_release($quarantined, $arrid2, $to, RPC_ONLY, $_SESSION['global_filter']);
                }
            }
        }
        // sa-learn
        if (isset($_POST['learn'])) {
            if (!MessagePolicy::canLearn($quarantined)) {
                audit_log(sprintf('Security violation: User %s attempted unauthorized sa-learn for %s', $_SESSION['user_type'], $url_id));
                $status[] = __('salearnerror03') . ' - Unauthorized';
                $error = true;
            } else {
                $arrid = $_POST['learn'];
                if (!is_array($arrid)) {
                    exit;
                }
                $arrid2 = [];
                foreach ($arrid as $id) {
                    $id2 = deepSanitizeInput($id, 'num');
                    if (!validateInput($id2, 'num')) {
                        exit(__('dievalidate99'));
                    }
                    $arrid2[] = $id2;
                }
                $type = deepSanitizeInput($_POST['learn_type'], 'url');
                if (!validateInput($type, 'salearnops')) {
                    exit(__('dievalidate99'));
                }
                $status[] = quarantine_learn($quarantined, $arrid2, $type, RPC_ONLY, $_SESSION['global_filter']);
            }
        }
        // Delete
        if (isset($_POST['delete'])) {
            if (!MessagePolicy::canDelete($quarantined)) {
                audit_log(sprintf('Security violation: User %s attempted unauthorized delete for %s', $_SESSION['user_type'], $url_id));
                $status[] = 'Unauthorized';
                $error = true;
            } else {
                $arrid = $_POST['delete'];
                if (!is_array($arrid)) {
                    exit;
                }
                $arrid2 = [];
                foreach ($arrid as $id) {
                    $id2 = deepSanitizeInput($id, 'num');
                    if (!validateInput($id2, 'num')) {
                        exit(__('dievalidate99'));
                    }
                    $arrid2[] = $id2;
                }
                $status[] = quarantine_delete($quarantined, $arrid2, RPC_ONLY, $_SESSION['global_filter']);
            }
        }
        echo '<table border="0" cellpadding="1" cellspacing="1" width="100%" class="maildetail">' . "\n";
        echo ' <tr>' . "\n";
        echo '  <th colspan="2">' . __('quarcmdres04') . '</th>' . "\n";
        echo ' </tr>' . "\n";
        if (!empty($status)) {
            echo '  <tr>' . "\n";
            echo '  <td class="heading" width="150" align="right" valign="top">' . __('resultmsg04') . ':</td>' . "\n";
            echo '  <td class="detail">' . "\n";
            foreach ($status as $key => $val) {
                echo "  $val<br>\n";
            }
            echo "  </td>\n";
            echo " </tr>\n";
        }
        if (isset($errors)) {
            echo " <tr>\n";
            echo '  <td class="heading" width="150" align="right" valign="top">' . __('errormess04') . '</td>' . "\n";
            echo '  <td class="detail">' . "\n";
            foreach ($errors as $key => $val) {
                echo "  $val<br>\n";
            }
            echo "  </td>\n";
            echo " <tr>\n";
        }
        echo " <tr>\n";
        echo '  <td class="heading" width="150" align="right" valign="top">' . __('errormess04') . '</td>' . "\n";
        echo '  <td class="detail">' . ($error ? $yes : $no) . '</td>' . "\n";
        echo ' </tr>' . "\n";
        echo '</table>' . "\n";
    } else {
        // get perfromed actions
        $sql = "SELECT released,salearn FROM `maillog` WHERE `id` = '$url_id'";
        $result = dbquery($sql);
        $row = $result->fetch_array();
        echo '<form action="detail.php" method="post" name="quarantine">' . "\n";
        echo '<table cellspacing="1" width="100%" class="mail">' . "\n";
        echo ' <tr>' . "\n";
        echo '  <th colspan="7">' . __('quarantine04') . '</th>' . "\n";
        echo ' </tr>' . "\n";
        echo ' <tr>' . "\n";
        echo '  <th>' . __('release04') . '</th>' . "\n";
        echo '  <th class="noprint">' . __('delete04') . '</th>' . "\n";
        echo '  <th>' . __('salearn04') . '</th>' . "\n";
        echo '  <th>' . __('file04') . '</th>' . "\n";
        echo '  <th>' . __('type04') . '</th>' . "\n";
        echo '  <th>' . __('path04') . '</th>' . "\n";
        echo '  <th>' . __('dang04') . '</th>' . "\n";
        echo ' </tr>' . "\n";
        $is_dangerous = 0;
        foreach ($quarantined as $item) {
            $tdclass = '';
            if ($row['released'] > 0 && 'message' === $item['file']) {
                $tdclass = 'released';
            }
            echo " <tr>\n";
            // Don't allow message to be released if it is marked as 'dangerous'
            // unless MessagePolicy allows releasing this item
            if (MessagePolicy::canReleaseItem($item)) {
                echo '  <td align="center" class="' . $tdclass . '"><input class="noprint" type="checkbox" name="release[]" value="' . $item['id'] . '"></td>' . "\n";
            } else {
                echo '<td class="' . $tdclass . '">&nbsp;&nbsp;</td>' . "\n";
            }
            if (MessagePolicy::canDelete($item)) {
                echo '  <td class="noprint" align="center"><input type="checkbox" name="delete[]" value="' . $item['id'] . '"></td>' . "\n";
            } else {
                echo '  <td class="noprint" align="center">&nbsp;&nbsp;</td>' . "\n";
            }
            // If the file is an rfc822 message then allow the file to be learnt
            // by SpamAssassin Bayesian learner as either spam or ham (sa-learn).
            if (
                MessagePolicy::canLearn($item)
                && (preg_match('/message\/rfc822/', $item['type']) || 'message' === $item['file'])
            ) {
                echo '   <td align="center" class="salearn-' . $row['salearn'] . '"><input class="noprint" type="checkbox" name="learn[]" value="' . $item['id'] . '"><select class="noprint" name="learn_type"><option value="ham">' . __('asham04') . '</option><option value="spam">' . __('aspam04') . '</option><option value="forget">' . __('forget04') . '</option><option value="report">' . __('spamreport04') . '</option><option value="revoke">' . __('spamrevoke04') . '</option></select></td>' . "\n";
            } else {
                echo '   <td>&nbsp;&nbsp;</td>' . "\n";
            }
            echo '  <td>' . $item['file'] . '</td>' . "\n";
            echo '  <td>' . $item['type'] . '</td>' . "\n";
            // If the file is in message/rfc822 format and user has permission to view - create a link to allow it to be viewed
            if (MessagePolicy::canView($item) && preg_match('!message/rfc822!', $item['type'])) {
                echo '  <td><a href="viewmail.php?token=' . $_SESSION['token'] . '&amp;id=' . $item['msgid'] . '">' .
                    substr($item['path'], strlen($quarantinedir) + 1) .
                    '</a>';
                if ($isDmarcReport) {
                    echo ' &nbsp;<a class="btn-action-badge noprint" style="background:#1f6cb0;color:#fff;border-color:#1f6cb0;text-decoration:none;font-size:11px;padding:2px 8px;" href="dmarc_analyzer.php?token=' . urlencode($_SESSION['token'] ?? '') . '&amp;id=' . urlencode($item['msgid']) . '">📊 Analyze DMARC</a>';
                }
                echo "</td>\n";
            } else {
                echo '  <td>' . substr($item['path'], strlen($quarantinedir) + 1) . "</td>\n";
            }
            if ('Y' === $item['dangerous']) {
                $dangerous = $yes;
                ++$is_dangerous;
            } else {
                $dangerous = $no;
            }
            echo '  <td align="center">' . $dangerous . '</td>' . "\n";
            echo ' </tr>' . "\n";
        }
        echo ' <tr class="noprint">' . "\n";
        if (MessagePolicy::canChangeRecipient($quarantined)) {
            echo '  <td colspan="6"><input type="checkbox" name="alt_recpt_yn" value="y">&nbsp;' . __('altrecip04') . '&nbsp;<input type="TEXT" name="alt_recpt" size="100"></td>' . "\n";
        } else {
            echo '  <td colspan="6">&nbsp;</td>' . "\n";
        }
        echo '  <td align="right">' . "\n";
        echo '<input type="HIDDEN" name="id" value="' . $quarantined[0]['msgid'] . '">' . "\n";
        echo '<INPUT TYPE="HIDDEN" NAME="token" VALUE="' . $_SESSION['token'] . '">' . "\n";
        echo '<INPUT TYPE="HIDDEN" NAME="formtoken" VALUE="' . generateFormToken('/detail.php ops token') . '">' . "\n";
        echo '<button type="SUBMIT" name="submit" value="submit">' . __('submit04') . '</button>' . "\n";
        echo '  </td></tr>' . "\n";
        echo '</table>' . "\n";
        echo '</form>' . "\n";
    }
} else {
    // Error??
    if (!is_array($quarantined)) {
        echo '<br>' . $quarantined . '';
    }
}

// Add footer
html_end();
// Close any open db connections
dbclose();
