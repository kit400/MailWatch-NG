<?php

/*
 * MailWatch for MailScanner - DMARC Aggregate Report Parser & Extractor
 * Copyright (C) 2026 EFA-NG Project (https://efa-ng.space.ua)
 *
 * This program is free software; you can redistribute it and/or modify it under the terms of the GNU General Public
 * License as published by the Free Software Foundation; either version 2 of the License, or (at your option) any later
 * version.
 */

define('DMARC_MAX_UPLOAD_BYTES', 5 * 1024 * 1024);       // 5 MB per uploaded file
define('DMARC_MAX_UNCOMPRESSED_BYTES', 15 * 1024 * 1024); // 15 MB max decompressed XML

/**
 * Detect whether an email subject looks like a DMARC aggregate report.
 *
 * @param string $subject
 * @return bool
 */
function dmarc_is_report_subject($subject)
{
    $subject = trim((string)$subject);
    if ($subject === '') {
        return false;
    }

    if (preg_match('/\bReport\s+Domain\s*:/i', $subject)) {
        return true;
    }
    if (preg_match('/\bReport-ID\s*:/i', $subject) && preg_match('/\bSubmitter\s*:/i', $subject)) {
        return true;
    }
    if (preg_match('/\bDMARC\b.*\b(Aggregate|Report)\b/i', $subject)) {
        return true;
    }

    return false;
}

/**
 * Check if an attachment filename or MIME type could be a DMARC report archive/XML.
 *
 * @param string $filename
 * @param string $mimeType
 * @return bool
 */
function dmarc_is_candidate_attachment($filename, $mimeType = '')
{
    $fn = strtolower(trim((string)$filename));
    $mt = strtolower(trim((string)$mimeType));

    if ($fn !== '' && preg_match('/\.(xml|gz|gzip|zip)$/i', $fn)) {
        return true;
    }
    if (in_array($mt, [
        'application/gzip',
        'application/x-gzip',
        'application/zip',
        'application/x-zip-compressed',
        'application/xml',
        'text/xml',
    ], true)) {
        return true;
    }

    return false;
}

/**
 * Pure-PHP ZIP extractor supporting Stored (0) and Deflate (8) entries using zlib.
 * Used as fallback when ext-zip (ZipArchive) is not installed (e.g. default EL10 PHP).
 *
 * @param string $bytes
 * @param int    $maxUncompressed
 * @return array<int, array{name:string, data:string}>
 */
function dmarc_extract_zip_pure($bytes, $maxUncompressed = DMARC_MAX_UNCOMPRESSED_BYTES)
{
    $entries = [];
    $len = strlen($bytes);
    if ($len < 22) {
        return $entries;
    }

    // Locate End of Central Directory (EOCD) signature PK\x05\x06
    $searchStart = max(0, $len - 65557);
    $eocdPos = strrpos(substr($bytes, $searchStart), "\x50\x4b\x05\x06");
    if ($eocdPos === false) {
        return $entries;
    }
    $eocdPos += $searchStart;

    $eocd = unpack('Vsig/vdisk/vcdDisk/vcdEntriesDisk/vcdEntriesTotal/VcdSize/VcdOffset/vcommentLen', substr($bytes, $eocdPos, 22));
    if (!$eocd || $eocd['cdOffset'] >= $len) {
        return $entries;
    }

    $pos = $eocd['cdOffset'];
    $totalExtracted = 0;

    for ($i = 0; $i < $eocd['cdEntriesTotal']; $i++) {
        if ($pos + 46 > $len) {
            break;
        }
        $cd = unpack(
            'Vsig/vverMade/vverNeed/vflags/vmethod/vmtime/vmdate/Vcrc/VcompSize/VuncompSize/vnameLen/vextraLen/vcommentLen/vdiskStart/vinternAttr/VextAttr/VlocalOffset',
            substr($bytes, $pos, 46)
        );
        if (!$cd || $cd['sig'] !== 0x02014b50) {
            break;
        }

        $name = substr($bytes, $pos + 46, $cd['nameLen']);
        $pos += 46 + $cd['nameLen'] + $cd['extraLen'] + $cd['commentLen'];

        // Skip directories
        if (substr($name, -1) === '/') {
            continue;
        }

        // Guard against zip-bomb declared size
        if ($cd['uncompSize'] > $maxUncompressed || ($totalExtracted + $cd['uncompSize']) > $maxUncompressed) {
            continue;
        }

        $lhPos = $cd['localOffset'];
        if ($lhPos + 30 > $len) {
            continue;
        }
        $lh = unpack('Vsig/vver/vflags/vmethod/vmtime/vmdate/Vcrc/VcompSize/VuncompSize/vnameLen/vextraLen', substr($bytes, $lhPos, 30));
        if (!$lh || $lh['sig'] !== 0x04034b50) {
            continue;
        }

        $dataOffset = $lhPos + 30 + $lh['nameLen'] + $lh['extraLen'];
        $compSize = $cd['compSize'];
        if ($dataOffset + $compSize > $len) {
            continue;
        }

        $rawData = substr($bytes, $dataOffset, $compSize);
        $data = false;

        if ($cd['method'] === 0) {
            $data = $rawData;
        } elseif ($cd['method'] === 8 && function_exists('gzinflate')) {
            $data = @gzinflate($rawData, $maxUncompressed);
        }

        if ($data !== false && strlen($data) <= $maxUncompressed) {
            $totalExtracted += strlen($data);
            if ($totalExtracted > $maxUncompressed) {
                break;
            }
            $entries[] = [
                'name' => basename($name),
                'data' => $data,
            ];
        }
    }

    return $entries;
}

/**
 * Extract one or more DMARC XML strings from raw bytes (XML, GZIP, or ZIP).
 *
 * @param string $bytes
 * @param string $filename
 * @param int    $depth
 * @return array<int, array{filename:string, xml:string}>
 */
function dmarc_extract_xml_from_bytes($bytes, $filename = 'upload', $depth = 0)
{
    if ($depth > 2 || !is_string($bytes) || $bytes === '') {
        return [];
    }

    $results = [];
    $prefix2 = substr($bytes, 0, 2);
    $prefix4 = substr($bytes, 0, 4);

    // 1. GZIP (magic \x1f\x8b)
    if ($prefix2 === "\x1f\x8b") {
        if (!function_exists('gzdecode')) {
            return [];
        }
        $decoded = @gzdecode($bytes, DMARC_MAX_UNCOMPRESSED_BYTES);
        if ($decoded !== false && $decoded !== '') {
            $innerName = preg_replace('/\.gz$/i', '', $filename);
            return dmarc_extract_xml_from_bytes($decoded, $innerName ?: 'report.xml', $depth + 1);
        }
        return [];
    }

    // 2. ZIP (magic PK\x03\x04)
    if ($prefix4 === "\x50\x4b\x03\x04") {
        $zipEntries = [];

        if (class_exists('ZipArchive')) {
            $tmp = tempnam(sys_get_temp_dir(), 'mw_dmarc_');
            if ($tmp !== false) {
                file_put_contents($tmp, $bytes);
                $zip = new ZipArchive();
                if ($zip->open($tmp) === true) {
                    $total = 0;
                    for ($i = 0; $i < $zip->numFiles; $i++) {
                        $stat = $zip->statIndex($i);
                        if (!$stat || substr($stat['name'], -1) === '/') {
                            continue;
                        }
                        if ($stat['size'] > DMARC_MAX_UNCOMPRESSED_BYTES || ($total + $stat['size']) > DMARC_MAX_UNCOMPRESSED_BYTES) {
                            continue;
                        }
                        $content = $zip->getFromIndex($i);
                        if ($content !== false) {
                            $total += strlen($content);
                            $zipEntries[] = [
                                'name' => basename($stat['name']),
                                'data' => $content,
                            ];
                        }
                    }
                    $zip->close();
                }
                @unlink($tmp);
            }
        } else {
            $zipEntries = dmarc_extract_zip_pure($bytes, DMARC_MAX_UNCOMPRESSED_BYTES);
        }

        foreach ($zipEntries as $entry) {
            $sub = dmarc_extract_xml_from_bytes($entry['data'], $entry['name'], $depth + 1);
            foreach ($sub as $item) {
                $results[] = $item;
            }
        }

        return $results;
    }

    // 3. Raw XML (strip UTF-8 BOM if present)
    $clean = preg_replace('/^\xEF\xBB\xBF/', '', $bytes);
    $trimmed = ltrim($clean);
    if (stripos($trimmed, '<?xml') === 0 || stripos($trimmed, '<feedback') === 0 || stripos($trimmed, '<feedback') !== false) {
        $results[] = [
            'filename' => $filename ?: 'report.xml',
            'xml' => $clean,
        ];
    }

    return $results;
}

/**
 * Safely parse an RFC 7489 DMARC Aggregate XML report into a structured array.
 *
 * @param string $xmlString
 * @param string $sourceName
 * @return array|null Returns structured report array or null on invalid/unsafe XML
 */
function dmarc_parse_xml($xmlString, $sourceName = 'report.xml')
{
    if (!is_string($xmlString) || trim($xmlString) === '') {
        return null;
    }

    if (strlen($xmlString) > DMARC_MAX_UNCOMPRESSED_BYTES) {
        return null;
    }

    // Hard XXE protection: reject DOCTYPE / ENTITY declarations
    if (preg_match('/<!\s*(DOCTYPE|ENTITY)\b/i', $xmlString)) {
        return null;
    }

    $prevErrors = libxml_use_internal_errors(true);
    libxml_clear_errors();
    $xml = simplexml_load_string($xmlString, 'SimpleXMLElement', LIBXML_NONET | LIBXML_NOCDATA | LIBXML_COMPACT);
    libxml_use_internal_errors($prevErrors);

    if ($xml === false || strtolower($xml->getName()) !== 'feedback') {
        return null;
    }

    $meta = $xml->report_metadata;
    $policy = $xml->policy_published;

    $dateBegin = isset($meta->date_range->begin) ? (int)$meta->date_range->begin : 0;
    $dateEnd = isset($meta->date_range->end) ? (int)$meta->date_range->end : 0;

    $report = [
        'source_name' => $sourceName,
        'raw_xml' => $xmlString,
        'metadata' => [
            'org_name' => trim((string)($meta->org_name ?? 'Unknown')),
            'email' => trim((string)($meta->email ?? '')),
            'extra_contact_info' => trim((string)($meta->extra_contact_info ?? '')),
            'report_id' => trim((string)($meta->report_id ?? '')),
            'date_begin' => $dateBegin,
            'date_end' => $dateEnd,
            'date_begin_str' => $dateBegin > 0 ? gmdate('Y-m-d H:i:s \U\T\C', $dateBegin) : '-',
            'date_end_str' => $dateEnd > 0 ? gmdate('Y-m-d H:i:s \U\T\C', $dateEnd) : '-',
        ],
        'policy' => [
            'domain' => trim((string)($policy->domain ?? '')),
            'adkim' => strtolower(trim((string)($policy->adkim ?? 'r'))) ?: 'r',
            'aspf' => strtolower(trim((string)($policy->aspf ?? 'r'))) ?: 'r',
            'p' => strtolower(trim((string)($policy->p ?? 'none'))) ?: 'none',
            'sp' => strtolower(trim((string)($policy->sp ?? ''))),
            'pct' => isset($policy->pct) && trim((string)$policy->pct) !== '' ? (int)$policy->pct : 100,
            'fo' => trim((string)($policy->fo ?? '0')),
        ],
        'records' => [],
        'summary' => [
            'total_messages' => 0,
            'pass_count' => 0,
            'fail_count' => 0,
            'pass_rate' => 0.0,
            'dkim_pass_count' => 0,
            'spf_pass_count' => 0,
            'disp_none' => 0,
            'disp_quarantine' => 0,
            'disp_reject' => 0,
            'unique_ips' => 0,
        ],
    ];

    $uniqueIps = [];

    foreach ($xml->record as $rec) {
        $row = $rec->row;
        $pe = $row->policy_evaluated;
        $id = $rec->identifiers;
        $auth = $rec->auth_results;

        $sourceIp = trim((string)($row->source_ip ?? ''));
        $count = max(0, (int)($row->count ?? 0));
        $disposition = strtolower(trim((string)($pe->disposition ?? 'none'))) ?: 'none';
        $dkimAligned = strtolower(trim((string)($pe->dkim ?? 'fail'))) ?: 'fail';
        $spfAligned = strtolower(trim((string)($pe->spf ?? 'fail'))) ?: 'fail';
        $dmarcPass = ($dkimAligned === 'pass' || $spfAligned === 'pass');

        $reasons = [];
        if (isset($pe->reason)) {
            foreach ($pe->reason as $reason) {
                $rType = trim((string)($reason->type ?? ''));
                $rComment = trim((string)($reason->comment ?? ''));
                if ($rType !== '' || $rComment !== '') {
                    $reasons[] = [
                        'type' => $rType,
                        'comment' => $rComment,
                    ];
                }
            }
        }

        $authDkim = [];
        if (isset($auth->dkim)) {
            foreach ($auth->dkim as $d) {
                $authDkim[] = [
                    'domain' => trim((string)($d->domain ?? '')),
                    'selector' => trim((string)($d->selector ?? '')),
                    'result' => strtolower(trim((string)($d->result ?? 'none'))) ?: 'none',
                    'human_result' => trim((string)($d->human_result ?? '')),
                ];
            }
        }

        $authSpf = [];
        if (isset($auth->spf)) {
            foreach ($auth->spf as $s) {
                $authSpf[] = [
                    'domain' => trim((string)($s->domain ?? '')),
                    'scope' => strtolower(trim((string)($s->scope ?? 'mfrom'))) ?: 'mfrom',
                    'result' => strtolower(trim((string)($s->result ?? 'none'))) ?: 'none',
                ];
            }
        }

        $report['records'][] = [
            'org_name' => $report['metadata']['org_name'],
            'report_domain' => $report['policy']['domain'],
            'source_ip' => $sourceIp,
            'ptr' => '',
            'country' => '',
            'asn' => '',
            'count' => $count,
            'disposition' => $disposition,
            'dkim_aligned' => $dkimAligned,
            'spf_aligned' => $spfAligned,
            'dmarc_pass' => $dmarcPass,
            'reasons' => $reasons,
            'header_from' => trim((string)($id->header_from ?? '')),
            'envelope_from' => trim((string)($id->envelope_from ?? '')),
            'envelope_to' => trim((string)($id->envelope_to ?? '')),
            'auth_dkim' => $authDkim,
            'auth_spf' => $authSpf,
        ];

        $report['summary']['total_messages'] += $count;
        if ($dmarcPass) {
            $report['summary']['pass_count'] += $count;
        } else {
            $report['summary']['fail_count'] += $count;
        }
        if ($dkimAligned === 'pass') {
            $report['summary']['dkim_pass_count'] += $count;
        }
        if ($spfAligned === 'pass') {
            $report['summary']['spf_pass_count'] += $count;
        }
        if ($disposition === 'quarantine') {
            $report['summary']['disp_quarantine'] += $count;
        } elseif ($disposition === 'reject') {
            $report['summary']['disp_reject'] += $count;
        } else {
            $report['summary']['disp_none'] += $count;
        }
        if ($sourceIp !== '') {
            $uniqueIps[$sourceIp] = true;
        }
    }

    $report['summary']['unique_ips'] = count($uniqueIps);
    if ($report['summary']['total_messages'] > 0) {
        $report['summary']['pass_rate'] = round(($report['summary']['pass_count'] / $report['summary']['total_messages']) * 100, 1);
    }

    // Sort records: failures first, then descending by count
    usort($report['records'], static function ($a, $b) {
        if ($a['dmarc_pass'] !== $b['dmarc_pass']) {
            return $a['dmarc_pass'] ? 1 : -1;
        }
        return $b['count'] <=> $a['count'];
    });

    return $report;
}

/**
 * Aggregate summary statistics and flattened records across one or more parsed reports.
 *
 * @param array<int, array> $reports
 * @return array
 */
function dmarc_aggregate_reports(array $reports)
{
    $agg = [
        'report_count' => count($reports),
        'domains' => [],
        'orgs' => [],
        'date_begin' => 0,
        'date_end' => 0,
        'total_messages' => 0,
        'pass_count' => 0,
        'fail_count' => 0,
        'pass_rate' => 0.0,
        'dkim_pass_count' => 0,
        'spf_pass_count' => 0,
        'disp_none' => 0,
        'disp_quarantine' => 0,
        'disp_reject' => 0,
        'unique_ips' => 0,
        'records' => [],
    ];

    $ipSet = [];
    $domainSet = [];
    $orgSet = [];

    foreach ($reports as $rep) {
        if (!empty($rep['policy']['domain'])) {
            $domainSet[$rep['policy']['domain']] = true;
        }
        if (!empty($rep['metadata']['org_name'])) {
            $orgSet[$rep['metadata']['org_name']] = true;
        }
        if ($rep['metadata']['date_begin'] > 0) {
            $agg['date_begin'] = ($agg['date_begin'] === 0)
                ? $rep['metadata']['date_begin']
                : min($agg['date_begin'], $rep['metadata']['date_begin']);
        }
        if ($rep['metadata']['date_end'] > 0) {
            $agg['date_end'] = max($agg['date_end'], $rep['metadata']['date_end']);
        }

        $s = $rep['summary'];
        $agg['total_messages'] += $s['total_messages'];
        $agg['pass_count'] += $s['pass_count'];
        $agg['fail_count'] += $s['fail_count'];
        $agg['dkim_pass_count'] += $s['dkim_pass_count'];
        $agg['spf_pass_count'] += $s['spf_pass_count'];
        $agg['disp_none'] += $s['disp_none'];
        $agg['disp_quarantine'] += $s['disp_quarantine'];
        $agg['disp_reject'] += $s['disp_reject'];

        foreach ($rep['records'] as $rec) {
            if ($rec['source_ip'] !== '') {
                $ipSet[$rec['source_ip']] = true;
            }
            $agg['records'][] = $rec;
        }
    }

    $agg['domains'] = array_keys($domainSet);
    $agg['orgs'] = array_keys($orgSet);
    $agg['unique_ips'] = count($ipSet);
    if ($agg['total_messages'] > 0) {
        $agg['pass_rate'] = round(($agg['pass_count'] / $agg['total_messages']) * 100, 1);
    }

    usort($agg['records'], static function ($a, $b) {
        if ($a['dmarc_pass'] !== $b['dmarc_pass']) {
            return $a['dmarc_pass'] ? 1 : -1;
        }
        return $b['count'] <=> $a['count'];
    });

    return $agg;
}

/**
 * Enrich source IPs in parsed reports with GeoIP country, ASN, and reverse DNS (PTR).
 *
 * @param array<int, array> $reports
 * @param bool              $resolvePtr
 * @param int               $ptrLimit
 * @return void
 */
function dmarc_enrich_ips(array &$reports, $resolvePtr = true, $ptrLimit = 40)
{
    $cache = [];
    $ptrLookups = 0;

    foreach ($reports as &$rep) {
        foreach ($rep['records'] as &$rec) {
            $ip = $rec['source_ip'];
            if ($ip === '' || !filter_var($ip, FILTER_VALIDATE_IP)) {
                continue;
            }

            if (!isset($cache[$ip])) {
                $info = ['ptr' => '', 'country' => '', 'asn' => ''];

                $isPrivate = function_exists('ip_in_range') && (ip_in_range($ip, false, 'private') || ip_in_range($ip, false, 'local'));
                if (!$isPrivate) {
                    if (function_exists('return_geoip_data')) {
                        $geo = @return_geoip_data($ip);
                        if (is_array($geo)) {
                            $country = $geo['country'] ?? ($geo['country_name'] ?? '');
                            $iso = $geo['iso_code'] ?? ($geo['country_code'] ?? '');
                            if ($country !== '' && $iso !== '') {
                                $info['country'] = $country . ' (' . $iso . ')';
                            } elseif ($country !== '') {
                                $info['country'] = $country;
                            }
                            if (!empty($geo['asn'])) {
                                $info['asn'] = 'AS' . ltrim((string)$geo['asn'], 'ASas')
                                    . (!empty($geo['asn_org']) ? ' ' . $geo['asn_org'] : '');
                            }
                        }
                    }

                    if ($resolvePtr && $ptrLookups < $ptrLimit) {
                        $ptrLookups++;
                        $host = @gethostbyaddr($ip);
                        if ($host && $host !== $ip) {
                            $info['ptr'] = $host;
                        }
                    }
                } else {
                    $info['country'] = 'Private Network';
                }

                $cache[$ip] = $info;
            }

            $rec['ptr'] = $cache[$ip]['ptr'];
            $rec['country'] = $cache[$ip]['country'];
            $rec['asn'] = $cache[$ip]['asn'];
        }
        unset($rec);
    }
    unset($rep);
}

/**
 * Extract DMARC XML reports from a MailWatch quarantined message by message ID.
 * Enforces $_SESSION['global_filter'] and MessagePolicy::canView().
 *
 * @param string      $messageId
 * @param string      $globalFilter
 * @param string|null $partId Optional specific MIME part ID
 * @return array{error:string|null, message:object|null, reports:array<int, array>}
 */
function dmarc_extract_from_message($messageId, $globalFilter, $partId = null)
{
    $res = ['error' => null, 'message' => null, 'reports' => []];

    if (!validateInput($messageId, 'msgid')) {
        $res['error'] = 'Invalid message ID.';
        return $res;
    }

    $filter = !empty($globalFilter) ? $globalFilter : '(1=0)';
    $safeId = safe_value($messageId);
    $sql = "SELECT * FROM maillog WHERE id='" . $safeId . "' AND " . $filter;
    $q = dbquery($sql);
    $message = $q ? $q->fetch_object() : null;

    if (empty($message)) {
        $res['error'] = 'Message not found or access denied.';
        return $res;
    }
    $res['message'] = $message;

    if (class_exists('MessagePolicy') && !MessagePolicy::canView($message)) {
        $res['error'] = 'Access denied by MessagePolicy.';
        return $res;
    }

    $rawEmail = false;
    if ((defined('RPC_ONLY') && RPC_ONLY) || (function_exists('is_local') && !is_local($message->hostname))) {
        $input = new xmlrpcval($messageId);
        $msg = new xmlrpcmsg('return_quarantined_file', [$input]);
        $rsp = xmlrpc_wrapper($message->hostname, $msg);
        if (0 === $rsp->faultCode()) {
            $rawEmail = base64_decode(php_xmlrpc_decode($rsp->value()));
        } else {
            $res['error'] = 'RPC error retrieving message: ' . $rsp->faultString();
            return $res;
        }
    } else {
        $dt = DateTime::createFromFormat('Y-m-d', $message->date);
        if (!$dt) {
            $res['error'] = 'Invalid message date in database.';
            return $res;
        }
        $dateDir = $dt->format('Ymd');
        $quarantineDir = get_conf_var('QuarantineDir');
        $candidates = [
            $quarantineDir . '/' . $dateDir . '/nonspam/' . $messageId,
            $quarantineDir . '/' . $dateDir . '/spam/' . $messageId,
            $quarantineDir . '/' . $dateDir . '/mcp/' . $messageId,
            $quarantineDir . '/' . $dateDir . '/' . $messageId . '/message',
        ];
        foreach ($candidates as $path) {
            if (@file_exists($path) && @is_readable($path)) {
                $rawEmail = @file_get_contents($path);
                break;
            }
        }
    }

    if ($rawEmail === false || $rawEmail === '') {
        $res['error'] = 'Quarantined message file was not found on disk (it may have been purged or quarantine is disabled for non-spam).';
        return $res;
    }

    require_once __DIR__ . '/lib/pear/Mail/mimeDecode.php';

    $decoder = new Mail_mimeDecode($rawEmail);
    $structure = $decoder->decode([
        'include_bodies' => true,
        'decode_bodies' => true,
        'decode_headers' => true,
    ]);
    $mimeStruct = $decoder->getMimeNumbers($structure);

    foreach ($mimeStruct as $part) {
        if ($partId !== null && $partId !== '' && (string)$part->mime_id !== (string)$partId) {
            continue;
        }

        $body = $part->body ?? '';
        if ($body === '') {
            continue;
        }

        $ctype = strtolower(($part->ctype_primary ?? '') . '/' . ($part->ctype_secondary ?? ''));
        $filename = '';
        if (isset($part->d_parameters['filename'])) {
            $filename = (string)$part->d_parameters['filename'];
        } elseif (isset($part->ctype_parameters['name'])) {
            $filename = (string)$part->ctype_parameters['name'];
        }

        // Skip plain/html text bodies unless specifically requested or containing <feedback
        if (($ctype === 'text/plain' || $ctype === 'text/html') && $partId === null && stripos($body, '<feedback') === false) {
            continue;
        }

        if ($partId === null && !dmarc_is_candidate_attachment($filename, $ctype) && stripos($body, '<feedback') === false) {
            continue;
        }

        $xmlItems = dmarc_extract_xml_from_bytes($body, $filename ?: ('part-' . $part->mime_id . '.xml'));
        foreach ($xmlItems as $item) {
            $parsed = dmarc_parse_xml($item['xml'], $item['filename']);
            if ($parsed !== null) {
                $parsed['message_id'] = $messageId;
                $res['reports'][] = $parsed;
            }
        }
    }

    if (empty($res['reports'])) {
        $res['error'] = 'No valid RFC 7489 DMARC aggregate XML report was found in the attachments of this message.';
    }

    return $res;
}

/**
 * Render a standalone, self-contained HTML5 DMARC analysis report for download/sharing.
 *
 * @param array<int, array> $reports
 * @param array             $agg
 * @return string
 */
function dmarc_render_standalone_html(array $reports, array $agg)
{
    $esc = static function ($s) {
        return htmlspecialchars((string)$s, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    };

    $domainsStr = !empty($agg['domains']) ? implode(', ', $agg['domains']) : 'Unknown Domain';
    $orgsStr = !empty($agg['orgs']) ? implode(', ', $agg['orgs']) : 'Unknown Reporter';
    $dateRange = ($agg['date_begin'] > 0 && $agg['date_end'] > 0)
        ? gmdate('Y-m-d H:i', $agg['date_begin']) . ' UTC — ' . gmdate('Y-m-d H:i', $agg['date_end']) . ' UTC'
        : '-';
    $generated = gmdate('Y-m-d H:i:s \U\T\C');

    $policyHtml = '';
    foreach ($reports as $rep) {
        $p = $rep['policy'];
        $m = $rep['metadata'];
        $policyHtml .= '<tr>'
            . '<td>' . $esc($m['org_name']) . ($m['email'] !== '' ? '<br><small style="color:#64748b">' . $esc($m['email']) . '</small>' : '') . '</td>'
            . '<td><strong>' . $esc($p['domain']) . '</strong></td>'
            . '<td><code>' . $esc($m['report_id']) . '</code></td>'
            . '<td>' . $esc($m['date_begin_str']) . '<br>' . $esc($m['date_end_str']) . '</td>'
            . '<td><code>p=' . $esc($p['p'])
            . ($p['sp'] !== '' ? '; sp=' . $esc($p['sp']) : '')
            . '; adkim=' . $esc($p['adkim'])
            . '; aspf=' . $esc($p['aspf'])
            . '; pct=' . (int)$p['pct'] . '%</code></td>'
            . '</tr>';
    }

    $rowsHtml = '';
    foreach ($agg['records'] as $r) {
        $dmarcBadge = $r['dmarc_pass']
            ? '<span class="pill pass">PASS</span>'
            : '<span class="pill fail">FAIL</span>';

        $dispClass = ($r['disposition'] === 'reject') ? 'fail' : (($r['disposition'] === 'quarantine') ? 'warn' : 'neutral');
        $dispBadge = '<span class="pill ' . $dispClass . '">' . strtoupper($esc($r['disposition'])) . '</span>';

        $dkimAlignedBadge = '<span class="pill ' . ($r['dkim_aligned'] === 'pass' ? 'pass' : 'fail') . '">Aligned: ' . strtoupper($esc($r['dkim_aligned'])) . '</span>';
        $dkimDetails = [];
        foreach ($r['auth_dkim'] as $d) {
            $dkimDetails[] = $esc($d['domain']) . ($d['selector'] !== '' ? ' (s=' . $esc($d['selector']) . ')' : '') . ': <strong>' . $esc($d['result']) . '</strong>';
        }
        $dkimCell = $dkimAlignedBadge . (!empty($dkimDetails) ? '<div class="sub">' . implode('<br>', $dkimDetails) . '</div>' : '');

        $spfAlignedBadge = '<span class="pill ' . ($r['spf_aligned'] === 'pass' ? 'pass' : 'fail') . '">Aligned: ' . strtoupper($esc($r['spf_aligned'])) . '</span>';
        $spfDetails = [];
        foreach ($r['auth_spf'] as $s) {
            $spfDetails[] = $esc($s['domain']) . ' (' . $esc($s['scope']) . '): <strong>' . $esc($s['result']) . '</strong>';
        }
        $spfCell = $spfAlignedBadge . (!empty($spfDetails) ? '<div class="sub">' . implode('<br>', $spfDetails) . '</div>' : '');

        $ipSub = [];
        if ($r['ptr'] !== '') {
            $ipSub[] = $esc($r['ptr']);
        }
        if ($r['country'] !== '') {
            $ipSub[] = $esc($r['country']);
        }
        if ($r['asn'] !== '') {
            $ipSub[] = $esc($r['asn']);
        }

        $reasonParts = [];
        foreach ($r['reasons'] as $reason) {
            $reasonParts[] = $esc($reason['type']) . ($reason['comment'] !== '' ? ': ' . $esc($reason['comment']) : '');
        }

        $rowsHtml .= '<tr class="' . ($r['dmarc_pass'] ? '' : 'row-fail') . '">'
            . '<td><strong><code>' . $esc($r['source_ip']) . '</code></strong>' . (!empty($ipSub) ? '<div class="sub">' . implode('<br>', $ipSub) . '</div>' : '') . '</td>'
            . '<td style="text-align:right;font-weight:700;">' . number_format($r['count']) . '</td>'
            . '<td>' . $dmarcBadge . '</td>'
            . '<td>' . $dispBadge . '</td>'
            . '<td>' . $dkimCell . '</td>'
            . '<td>' . $spfCell . '</td>'
            . '<td><code>' . $esc($r['header_from']) . '</code>' . ($r['envelope_from'] !== '' ? '<div class="sub">mfrom: ' . $esc($r['envelope_from']) . '</div>' : '') . '</td>'
            . '<td>' . (!empty($reasonParts) ? implode('<br>', $reasonParts) : '<span style="color:#94a3b8">—</span>') . '</td>'
            . '</tr>';
    }

    $passPct = $agg['pass_rate'];
    $failPct = $agg['total_messages'] > 0 ? round(100 - $passPct, 1) : 0;

    return <<<HTML
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>DMARC Aggregate Report — {$esc($domainsStr)}</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #f8fafc; color: #0f172a; margin: 0; padding: 24px; line-height: 1.5; }
  .wrap { max-width: 1280px; margin: 0 auto; }
  .header { background: linear-gradient(135deg, #1e3a8a, #1f6cb0); color: #fff; padding: 22px 26px; border-radius: 12px; margin-bottom: 20px; }
  .header h1 { margin: 0 0 6px; font-size: 22px; }
  .header .meta { font-size: 13px; opacity: 0.92; }
  .kpis { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 12px; margin-bottom: 20px; }
  .kpi { background: #fff; border: 1px solid #e2e8f0; border-radius: 10px; padding: 14px 16px; }
  .kpi .lbl { font-size: 11px; text-transform: uppercase; letter-spacing: .04em; color: #64748b; font-weight: 600; }
  .kpi .val { font-size: 24px; font-weight: 700; margin-top: 4px; }
  .kpi .val.ok { color: #15803d; }
  .kpi .val.bad { color: #b91c1c; }
  .bar { height: 10px; background: #fee2e2; border-radius: 999px; overflow: hidden; margin: 0 0 20px; }
  .bar > div { height: 100%; background: #16a34a; }
  .card { background: #fff; border: 1px solid #e2e8f0; border-radius: 10px; margin-bottom: 20px; overflow: hidden; }
  .card h2 { margin: 0; padding: 14px 18px; font-size: 15px; background: #f1f5f9; border-bottom: 1px solid #e2e8f0; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th, td { padding: 10px 12px; border-bottom: 1px solid #e2e8f0; text-align: left; vertical-align: top; }
  th { background: #f8fafc; font-weight: 600; color: #334155; font-size: 12px; text-transform: uppercase; letter-spacing: .03em; }
  tr.row-fail { background: #fef2f2; }
  .pill { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; }
  .pill.pass { background: #dcfce7; color: #15803d; }
  .pill.fail { background: #fee2e2; color: #b91c1c; }
  .pill.warn { background: #fef3c7; color: #b45309; }
  .pill.neutral { background: #e2e8f0; color: #334155; }
  .sub { font-size: 11px; color: #64748b; margin-top: 4px; }
  code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; }
  .footer { text-align: center; font-size: 12px; color: #64748b; margin-top: 16px; }
  @media print { body { background: #fff; padding: 0; } .card { break-inside: avoid; } }
</style>
</head>
<body>
<div class="wrap">
  <div class="header">
    <h1>DMARC Aggregate Report: {$esc($domainsStr)}</h1>
    <div class="meta">Reporting Organization(s): {$esc($orgsStr)} &nbsp;|&nbsp; Period: {$esc($dateRange)} &nbsp;|&nbsp; Reports: {$agg['report_count']}</div>
  </div>

  <div class="kpis">
    <div class="kpi"><div class="lbl">Total Messages</div><div class="val">{$agg['total_messages']}</div></div>
    <div class="kpi"><div class="lbl">DMARC Pass</div><div class="val ok">{$agg['pass_count']} ({$passPct}%)</div></div>
    <div class="kpi"><div class="lbl">DMARC Fail</div><div class="val bad">{$agg['fail_count']} ({$failPct}%)</div></div>
    <div class="kpi"><div class="lbl">DKIM Aligned</div><div class="val">{$agg['dkim_pass_count']}</div></div>
    <div class="kpi"><div class="lbl">SPF Aligned</div><div class="val">{$agg['spf_pass_count']}</div></div>
    <div class="kpi"><div class="lbl">Disposition (N/Q/R)</div><div class="val" style="font-size:17px;">{$agg['disp_none']} / {$agg['disp_quarantine']} / {$agg['disp_reject']}</div></div>
    <div class="kpi"><div class="lbl">Unique Source IPs</div><div class="val">{$agg['unique_ips']}</div></div>
  </div>

  <div class="bar"><div style="width: {$passPct}%"></div></div>

  <div class="card">
    <h2>Report Metadata &amp; Published Policy</h2>
    <table>
      <thead><tr><th>Reporting Org</th><th>Domain</th><th>Report ID</th><th>Date Range</th><th>Published Policy</th></tr></thead>
      <tbody>{$policyHtml}</tbody>
    </table>
  </div>

  <div class="card">
    <h2>Authentication Records ({$agg['unique_ips']} unique IPs)</h2>
    <table>
      <thead><tr><th>Source IP / PTR / GeoIP</th><th style="text-align:right">Count</th><th>DMARC</th><th>Disposition</th><th>DKIM</th><th>SPF</th><th>Identifiers</th><th>Override Reason</th></tr></thead>
      <tbody>{$rowsHtml}</tbody>
    </table>
  </div>

  <div class="footer">Generated by EFA-NG / MailWatch-NG DMARC Report Analyzer on {$generated}</div>
</div>
</body>
</html>
HTML;
}
