<?php

/*
 * MailWatch for MailScanner / EFA-NG
 * Copyright (C) 2026 EFA-NG Project (https://efa-ng.space.ua)
 *
 * MariaDB / MySQL Performance Analyzer & MySQLTuner-style Recommendation Engine
 */

class MysqlTunerAnalyzer
{
    /**
     * Format bytes into human-readable string (e.g. 512.0 MB, 1.45 GB).
     */
    public static function formatBytes(float $bytes, int $decimals = 1): string
    {
        if ($bytes < 0) {
            $bytes = 0;
        }
        $units = ['B', 'KB', 'MB', 'GB', 'TB'];
        $idx = 0;
        while ($bytes >= 1024 && $idx < count($units) - 1) {
            $bytes /= 1024;
            $idx++;
        }
        return number_format($bytes, $idx === 0 ? 0 : $decimals) . ' ' . $units[$idx];
    }

    /**
     * Format bytes into a clean my.cnf size string (e.g. 512M, 2G).
     */
    public static function formatCnfSize(float $bytes): string
    {
        $mb = (int)max(1, floor($bytes / (1024 * 1024)));
        if ($mb >= 4096) {
            $gb = (int)max(1, floor($mb / 1024));
            return $gb . 'G';
        }
        if ($mb >= 512) {
            $mb = (int)(floor($mb / 128) * 128);
        } elseif ($mb >= 128) {
            $mb = (int)(floor($mb / 64) * 64);
        } elseif ($mb >= 32) {
            $mb = (int)(floor($mb / 16) * 16);
        }
        if ($mb >= 1024 && $mb % 1024 === 0) {
            return (int)($mb / 1024) . 'G';
        }
        return max(16, $mb) . 'M';
    }

    /**
     * Format uptime seconds into human-readable string (e.g. 14d 6h 22m).
     */
    public static function formatUptime(int $seconds): string
    {
        $days = intdiv($seconds, 86400);
        $hours = intdiv($seconds % 86400, 3600);
        $mins = intdiv($seconds % 3600, 60);
        $secs = $seconds % 60;
        $parts = [];
        if ($days > 0) {
            $parts[] = $days . 'd';
        }
        if ($hours > 0 || $days > 0) {
            $parts[] = $hours . 'h';
        }
        $parts[] = $mins . 'm';
        if ($days === 0 && $hours === 0) {
            $parts[] = $secs . 's';
        }
        return implode(' ', $parts);
    }

    /**
     * Read host system RAM / Swap from /proc/meminfo (in bytes).
     *
     * @return array{mem_total: float, mem_available: float, swap_total: float, swap_free: float}
     */
    public static function readSystemMemory(): array
    {
        $res = [
            'mem_total' => 0.0,
            'mem_available' => 0.0,
            'swap_total' => 0.0,
            'swap_free' => 0.0,
        ];
        if (!is_readable('/proc/meminfo')) {
            return $res;
        }
        $lines = @file('/proc/meminfo', FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
        if (!is_array($lines)) {
            return $res;
        }
        $map = [];
        foreach ($lines as $line) {
            if (preg_match('/^([A-Za-z0-9_()]+):\s+(\d+)\s*kB/i', $line, $m)) {
                $map[$m[1]] = (float)$m[2] * 1024.0;
            }
        }
        $res['mem_total'] = $map['MemTotal'] ?? 0.0;
        $res['mem_available'] = $map['MemAvailable'] ?? ($map['MemFree'] ?? 0.0);
        $res['swap_total'] = $map['SwapTotal'] ?? 0.0;
        $res['swap_free'] = $map['SwapFree'] ?? 0.0;
        return $res;
    }

    /**
     * Run full MySQLTuner-style analysis from SHOW GLOBAL STATUS, SHOW GLOBAL VARIABLES,
     * SHOW TABLE STATUS, and system memory.
     *
     * @param array<string, string> $status
     * @param array<string, string> $vars
     * @param array<int, array<string, mixed>> $tables
     * @param array<string, float> $sysMem
     * @return array<string, mixed>
     */
    public static function analyze(array $status, array $vars, array $tables, array $sysMem): array
    {
        $st = static function (string $k, float $default = 0.0) use ($status): float {
            return isset($status[$k]) ? (float)$status[$k] : $default;
        };
        $vr = static function (string $k, string $default = '') use ($vars): string {
            return isset($vars[$k]) ? (string)$vars[$k] : $default;
        };
        $vrNum = static function (string $k, float $default = 0.0) use ($vars): float {
            return isset($vars[$k]) ? (float)$vars[$k] : $default;
        };

        $uptime = (int)$st('Uptime', 1);
        $uptimeSafe = max(1, $uptime);
        $version = $vr('version', 'Unknown');
        $versionComment = $vr('version_comment', '');
        $isMariaDb = (stripos($version, 'mariadb') !== false || stripos($versionComment, 'mariadb') !== false);

        // 1. Storage & Table Aggregation
        $totalDataBytes = 0.0;
        $totalIndexBytes = 0.0;
        $totalFreeBytes = 0.0;
        $totalRows = 0;
        $innodbData = 0.0;
        $innodbIndex = 0.0;
        $myisamData = 0.0;
        $myisamIndex = 0.0;
        $myisamTables = [];
        $fragmentedTables = [];
        $tableBreakdown = [];

        foreach ($tables as $t) {
            $name = (string)($t['Name'] ?? '');
            $engine = (string)($t['Engine'] ?? '');
            $rows = (int)($t['Rows'] ?? 0);
            $dLen = (float)($t['Data_length'] ?? 0);
            $iLen = (float)($t['Index_length'] ?? 0);
            $fLen = (float)($t['Data_free'] ?? 0);
            $tSize = $dLen + $iLen;

            $totalDataBytes += $dLen;
            $totalIndexBytes += $iLen;
            $totalFreeBytes += $fLen;
            $totalRows += $rows;

            if (strcasecmp($engine, 'InnoDB') === 0) {
                $innodbData += $dLen;
                $innodbIndex += $iLen;
            } elseif (strcasecmp($engine, 'MyISAM') === 0) {
                $myisamData += $dLen;
                $myisamIndex += $iLen;
                $myisamTables[] = $name;
            }

            $fragPct = ($tSize + $fLen) > 0 ? round(($fLen / ($tSize + $fLen)) * 100, 1) : 0.0;
            if ($fLen >= 10 * 1024 * 1024 && $fragPct >= 10.0 && $engine !== '') {
                $fragmentedTables[] = [
                    'name' => $name,
                    'engine' => $engine,
                    'size_bytes' => $tSize,
                    'free_bytes' => $fLen,
                    'frag_pct' => $fragPct,
                ];
            }

            $tableBreakdown[] = [
                'name' => $name,
                'engine' => $engine ?: 'View/Other',
                'rows' => $rows,
                'data_bytes' => $dLen,
                'index_bytes' => $iLen,
                'free_bytes' => $fLen,
                'total_bytes' => $tSize,
                'frag_pct' => $fragPct,
                'collation' => (string)($t['Collation'] ?? ''),
                'row_format' => (string)($t['Row_format'] ?? ''),
            ];
        }

        usort($tableBreakdown, static function ($a, $b) {
            return $b['total_bytes'] <=> $a['total_bytes'];
        });
        usort($fragmentedTables, static function ($a, $b) {
            return $b['free_bytes'] <=> $a['free_bytes'];
        });

        $totalDbBytes = $totalDataBytes + $totalIndexBytes;
        $totalInnodbBytes = $innodbData + $innodbIndex;

        // 2. Core MySQLTuner Metrics
        $questions = $st('Questions');
        $qps = round($questions / $uptimeSafe, 2);
        $slowQueries = (int)$st('Slow_queries');
        $slowPct = $questions > 0 ? round(($slowQueries / $questions) * 100, 3) : 0.0;

        $comSelect = $st('Com_select');
        $comInsert = $st('Com_insert') + $st('Com_insert_select') + $st('Com_replace');
        $comUpdate = $st('Com_update') + $st('Com_update_multi');
        $comDelete = $st('Com_delete') + $st('Com_delete_multi');
        $comOther = max(0.0, $questions - ($comSelect + $comInsert + $comUpdate + $comDelete));

        $totalReads = $comSelect + $st('Qcache_hits');
        $totalWrites = $comInsert + $comUpdate + $comDelete;
        $rwTotal = $totalReads + $totalWrites;
        $readPct = $rwTotal > 0 ? round(($totalReads / $rwTotal) * 100, 1) : 0.0;
        $writePct = $rwTotal > 0 ? round(($totalWrites / $rwTotal) * 100, 1) : 0.0;

        // Connections & Threads
        $maxConns = max(1, (int)$vrNum('max_connections', 151));
        $maxUsedConns = (int)$st('Max_used_connections');
        $threadsConnected = (int)$st('Threads_connected');
        $threadsRunning = (int)$st('Threads_running');
        $connUsagePct = round(($maxUsedConns / $maxConns) * 100, 1);

        $totalConns = max(1.0, $st('Connections', 1));
        $threadsCreated = $st('Threads_created');
        $threadCacheSize = (int)$vrNum('thread_cache_size', 0);
        $threadCacheHitPct = round(max(0.0, 100.0 - (($threadsCreated / $totalConns) * 100.0)), 1);

        $abortedConnects = (int)$st('Aborted_connects');
        $abortedPct = round(($abortedConnects / $totalConns) * 100, 2);

        // InnoDB Buffer Pool
        $bpSize = $vrNum('innodb_buffer_pool_size', 134217728);
        $bpReadReq = $st('Innodb_buffer_pool_read_requests');
        $bpReads = $st('Innodb_buffer_pool_reads');
        $bpHitPct = $bpReadReq > 0 ? round(max(0.0, 100.0 - (($bpReads / $bpReadReq) * 100.0)), 2) : 100.0;

        $bpPagesTotal = max(1.0, $st('Innodb_buffer_pool_pages_total', 1));
        $bpPagesFree = $st('Innodb_buffer_pool_pages_free');
        $bpPagesData = $st('Innodb_buffer_pool_pages_data');
        $bpPagesDirty = $st('Innodb_buffer_pool_pages_dirty');
        $bpUsedPct = round((($bpPagesTotal - $bpPagesFree) / $bpPagesTotal) * 100, 1);

        $logFileSize = $vrNum('innodb_log_file_size', 0);
        $logFilesInGroup = max(1, (int)$vrNum('innodb_log_files_in_group', 1));
        $logBufferSize = $vrNum('innodb_log_buffer_size', 16777216);
        $logWaits = (int)$st('Innodb_log_waits');
        $flushAtTrx = (int)$vrNum('innodb_flush_log_at_trx_commit', 1);
        $filePerTable = strtoupper($vr('innodb_file_per_table', 'ON'));

        // Temp Tables
        $tmpMemTables = $st('Created_tmp_tables');
        $tmpDiskTables = $st('Created_tmp_disk_tables');
        $tmpTotal = $tmpMemTables + $tmpDiskTables;
        $tmpDiskPct = $tmpTotal > 0 ? round(($tmpDiskTables / $tmpTotal) * 100, 1) : 0.0;
        $tmpTableSize = $vrNum('tmp_table_size', 16777216);
        $maxHeapSize = $vrNum('max_heap_table_size', 16777216);
        $effectiveTmpSize = min($tmpTableSize, $maxHeapSize);

        // Table Open Cache
        $tableOpenCache = max(1, (int)$vrNum('table_open_cache', 400));
        $openTables = (int)$st('Open_tables');
        $openedTables = max(1, (int)$st('Opened_tables', 1));
        $tableCacheHitPct = round(min(100.0, ($openTables / $openedTables) * 100), 1);
        $tableDefCache = max(1, (int)$vrNum('table_definition_cache', 400));
        $openTableDefs = (int)$st('Open_table_definitions');

        // Sorts & Joins
        $sortMergePasses = (int)$st('Sort_merge_passes');
        $sortTotal = $st('Sort_scan') + $st('Sort_range');
        $sortBufferSize = $vrNum('sort_buffer_size', 2097152);
        $fullJoins = (int)$st('Select_full_join');
        $joinBufferSize = $vrNum('join_buffer_size', 262144);

        // Query Cache
        $qcType = strtoupper($vr('query_cache_type', 'OFF'));
        $qcSize = $vrNum('query_cache_size', 0);
        $qcHits = $st('Qcache_hits');
        $qcLowmemPrunes = (int)$st('Qcache_lowmem_prunes');
        $qcEfficiencyPct = ($qcHits + $comSelect) > 0 ? round(($qcHits / ($qcHits + $comSelect)) * 100, 1) : 0.0;

        // Key Buffer (MyISAM)
        $keyBufSize = $vrNum('key_buffer_size', 0);
        $keyReadReq = $st('Key_read_requests');
        $keyReads = $st('Key_reads');
        $keyHitPct = $keyReadReq > 0 ? round(max(0.0, 100.0 - (($keyReads / $keyReadReq) * 100.0)), 1) : 100.0;

        // 3. Memory Calculation (MySQLTuner Formula)
        $globalBuffers = $keyBufSize
            + (($qcType !== 'OFF' && $qcType !== '0') ? $qcSize : 0.0)
            + $bpSize
            + $logBufferSize
            + $effectiveTmpSize;

        $perThreadBuffers = $vrNum('read_buffer_size', 131072)
            + $vrNum('read_rnd_buffer_size', 262144)
            + $sortBufferSize
            + $vrNum('thread_stack', 299008)
            + $joinBufferSize
            + $vrNum('binlog_cache_size', 32768);

        $currentPeakMem = $globalBuffers + ($perThreadBuffers * max(1, $maxUsedConns));
        $maxPossibleMem = $globalBuffers + ($perThreadBuffers * $maxConns);
        $sysMemTotal = (float)($sysMem['mem_total'] ?? 0.0);
        $currentMemPct = $sysMemTotal > 0 ? round(($currentPeakMem / $sysMemTotal) * 100, 1) : 0.0;
        $maxMemPct = $sysMemTotal > 0 ? round(($maxPossibleMem / $sysMemTotal) * 100, 1) : 0.0;

        // 4. Build Recommendations & Config Snippet (mysqltuner.pl logic)
        $findings = [];
        $cnfSuggestions = [];

        $addFinding = static function (string $severity, string $category, string $title, string $detail, string $action = '') use (&$findings): void {
            $findings[] = [
                'severity' => $severity, // crit, warn, info, ok
                'category' => $category,
                'title' => $title,
                'detail' => $detail,
                'action' => $action,
            ];
        };

        // 4a. Uptime check
        if ($uptime < 86400) {
            $addFinding(
                'info',
                'General',
                'Database uptime is less than 24 hours (' . self::formatUptime($uptime) . ')',
                'Counters and cache hit ratios reflect only a short window since the last MariaDB restart. Re-check after 24–48h of normal mail flow for final tuning.',
                ''
            );
        } else {
            $addFinding(
                'ok',
                'General',
                'Healthy steady-state uptime (' . self::formatUptime($uptime) . ')',
                'Collected metrics cover over 24 hours of mail traffic (' . number_format($questions) . ' total queries, ' . $qps . ' QPS).',
                ''
            );
        }

        // 4b. Memory safety check
        if ($sysMemTotal > 0) {
            if ($maxMemPct > 85.0) {
                $addFinding(
                    'crit',
                    'Memory',
                    'Maximum possible MariaDB memory (' . self::formatBytes($maxPossibleMem) . ', ' . $maxMemPct . '% of RAM) risks OOM',
                    'On an EFA-NG appliance, ClamAV, MailScanner, SpamAssassin and PHP-FPM share RAM with MariaDB. Current peak is ' . self::formatBytes($currentPeakMem) . ' (' . $currentMemPct . '%).',
                    'Lower max_connections or per-thread buffers (sort_buffer_size, join_buffer_size) so worst-case RAM stays below 75%.'
                );
            } elseif ($maxMemPct > 70.0) {
                $addFinding(
                    'warn',
                    'Memory',
                    'Maximum possible memory usage is elevated (' . self::formatBytes($maxPossibleMem) . ', ' . $maxMemPct . '% of RAM)',
                    'Current peak memory is ' . self::formatBytes($currentPeakMem) . ' (' . $currentMemPct . '% of ' . self::formatBytes($sysMemTotal) . '). Leave headroom for ClamAV and SpamAssassin spikes.',
                    'Consider tightening max_connections (currently ' . $maxConns . ', peak used ' . $maxUsedConns . ').'
                );
            } else {
                $addFinding(
                    'ok',
                    'Memory',
                    'Memory footprint is well within safe limits (' . $maxMemPct . '% max / ' . $currentMemPct . '% peak)',
                    'Global buffers: ' . self::formatBytes($globalBuffers) . ', per-connection: ' . self::formatBytes($perThreadBuffers) . ' × ' . $maxConns . ' max connections = ' . self::formatBytes($maxPossibleMem) . ' of ' . self::formatBytes($sysMemTotal) . ' RAM.',
                    ''
                );
            }
        }

        // 4c. InnoDB Buffer Pool sizing & hit ratio
        $idealBp = $totalInnodbBytes * 1.25;
        $maxSafeBp = $sysMemTotal > 0 ? ($sysMemTotal * 0.45) : (2.0 * 1024 * 1024 * 1024);
        $recommendedBp = min($idealBp, $maxSafeBp);
        $recommendedBp = max($recommendedBp, 256 * 1024 * 1024);

        if ($totalInnodbBytes > $bpSize) {
            $recStr = self::formatCnfSize($recommendedBp);
            $sev = ($bpHitPct < 98.0 || $totalInnodbBytes > $bpSize * 2.0) ? 'crit' : 'warn';
            $addFinding(
                $sev,
                'InnoDB',
                'InnoDB Buffer Pool (' . self::formatBytes($bpSize) . ') is smaller than InnoDB dataset (' . self::formatBytes($totalInnodbBytes) . ')',
                'Working set exceeds buffer pool capacity (read hit ratio: ' . $bpHitPct . '%, utilization: ' . $bpUsedPct . '%). Disk reads slow down MailWatch reports and quarantine queries.',
                'Set innodb_buffer_pool_size = ' . $recStr . ' (capped safely at ≤45% of appliance RAM).'
            );
            $cnfSuggestions['innodb_buffer_pool_size'] = $recStr;
        } elseif ($bpHitPct < 99.0 && $bpReadReq > 10000) {
            $recStr = self::formatCnfSize(min($bpSize * 1.5, $maxSafeBp));
            $addFinding(
                'warn',
                'InnoDB',
                'InnoDB Buffer Pool read hit ratio is below 99% (' . $bpHitPct . '%)',
                number_format($bpReads) . ' physical disk reads out of ' . number_format($bpReadReq) . ' read requests.',
                'Increase innodb_buffer_pool_size to ' . $recStr . '.'
            );
            $cnfSuggestions['innodb_buffer_pool_size'] = $recStr;
        } else {
            $addFinding(
                'ok',
                'InnoDB',
                'InnoDB Buffer Pool comfortably fits active dataset (' . self::formatBytes($bpSize) . ' vs ' . self::formatBytes($totalInnodbBytes) . ' data)',
                'Buffer pool read hit ratio: ' . $bpHitPct . '% (' . $bpUsedPct . '% pages used).',
                ''
            );
        }

        // InnoDB Log Buffer & Log File Size
        if ($logWaits > 0) {
            $newLogBuf = self::formatCnfSize(max($logBufferSize * 2, 32 * 1024 * 1024));
            $addFinding(
                'warn',
                'InnoDB',
                'InnoDB log buffer waits detected (' . number_format($logWaits) . ')',
                'Transactions had to wait for InnoDB log buffer flushes.',
                'Increase innodb_log_buffer_size = ' . $newLogBuf . '.'
            );
            $cnfSuggestions['innodb_log_buffer_size'] = $newLogBuf;
        }

        $targetBpForLog = isset($cnfSuggestions['innodb_buffer_pool_size']) ? $recommendedBp : $bpSize;
        $totalLogCapacity = $logFileSize * $logFilesInGroup;
        if ($logFileSize > 0 && $totalLogCapacity < ($targetBpForLog * 0.20) && $logFileSize < 256 * 1024 * 1024) {
            $recLog = self::formatCnfSize(max(64 * 1024 * 1024, min(256 * 1024 * 1024, $targetBpForLog * 0.25)));
            $addFinding(
                'info',
                'InnoDB',
                'InnoDB redo log file size (' . self::formatBytes($logFileSize) . ') is small relative to buffer pool',
                'Small redo logs increase checkpoint I/O churn during high mail volume bursts.',
                'Consider innodb_log_file_size = ' . $recLog . ' (~25% of buffer pool).'
            );
            $cnfSuggestions['innodb_log_file_size'] = $recLog;
        }

        if ($filePerTable !== 'ON' && $filePerTable !== '1') {
            $addFinding(
                'warn',
                'InnoDB',
                'innodb_file_per_table is OFF',
                'Shared ibdata1 tablespace never shrinks after mailwatch_db_clean.php deletes old maillog rows.',
                'Enable innodb_file_per_table = ON.'
            );
            $cnfSuggestions['innodb_file_per_table'] = 'ON';
        }

        if ($flushAtTrx === 1 && $writePct > 25.0) {
            $addFinding(
                'info',
                'InnoDB',
                'innodb_flush_log_at_trx_commit = 1 (strict fsync per transaction)',
                'Write workload is ' . $writePct . '% of all queries. Value 1 guarantees strict ACID durability; setting 2 reduces disk fsync overhead dramatically (at most ~1s log loss on sudden power failure).',
                'Optional I/O boost on high-volume gateways: innodb_flush_log_at_trx_commit = 2.'
            );
        }

        // 4d. Temporary tables on disk
        if ($tmpTableSize !== $maxHeapSize) {
            $unified = self::formatCnfSize(max($tmpTableSize, $maxHeapSize, 64 * 1024 * 1024));
            $addFinding(
                'warn',
                'Temp Tables',
                'tmp_table_size (' . self::formatBytes($tmpTableSize) . ') ≠ max_heap_table_size (' . self::formatBytes($maxHeapSize) . ')',
                'MariaDB limits in-memory temporary tables to the LOWER of the two (' . self::formatBytes($effectiveTmpSize) . ').',
                'Set both tmp_table_size = ' . $unified . ' and max_heap_table_size = ' . $unified . '.'
            );
            $cnfSuggestions['tmp_table_size'] = $unified;
            $cnfSuggestions['max_heap_table_size'] = $unified;
        }
        if ($tmpTotal >= 50 && $tmpDiskPct > 25.0) {
            $newTmp = self::formatCnfSize(min(256 * 1024 * 1024, max($effectiveTmpSize * 2, 64 * 1024 * 1024)));
            $addFinding(
                'warn',
                'Temp Tables',
                'High ratio of temporary tables created on disk (' . $tmpDiskPct . '%)',
                number_format($tmpDiskTables) . ' of ' . number_format($tmpTotal) . ' temp tables spilled to disk (TEXT/BLOB columns in maillog reports also force disk temp tables).',
                'Increase tmp_table_size = ' . $newTmp . ' and max_heap_table_size = ' . $newTmp . '.'
            );
            $cnfSuggestions['tmp_table_size'] = $newTmp;
            $cnfSuggestions['max_heap_table_size'] = $newTmp;
        } else {
            $addFinding(
                'ok',
                'Temp Tables',
                'Temporary disk table ratio is healthy (' . $tmpDiskPct . '%)',
                number_format($tmpDiskTables) . ' on disk out of ' . number_format($tmpTotal) . ' total temp tables (limit: ' . self::formatBytes($effectiveTmpSize) . ').',
                ''
            );
        }

        // 4e. Connections & Thread Cache
        if ($connUsagePct > 85.0) {
            $newMaxConn = (int)(ceil($maxConns * 1.5 / 25) * 25);
            $addFinding(
                'crit',
                'Connections',
                'Peak connections reached ' . $connUsagePct . '% of max_connections (' . $maxUsedConns . ' / ' . $maxConns . ')',
                'Risk of "Too many connections" errors blocking MailScanner SQL logger or MailWatch UI.',
                'Increase max_connections = ' . $newMaxConn . '.'
            );
            $cnfSuggestions['max_connections'] = (string)$newMaxConn;
        } else {
            $addFinding(
                'ok',
                'Connections',
                'Connection capacity is healthy (' . $maxUsedConns . ' peak / ' . $maxConns . ' max, ' . $connUsagePct . '%)',
                'Currently ' . $threadsConnected . ' connected (' . $threadsRunning . ' running).',
                ''
            );
        }

        if ($threadCacheHitPct < 90.0 && $totalConns > 50) {
            $recTc = max(16, min(128, (int)ceil($maxUsedConns * 1.25)));
            $addFinding(
                'warn',
                'Connections',
                'Thread cache hit rate is low (' . $threadCacheHitPct . '%)',
                number_format($threadsCreated) . ' threads created for ' . number_format($totalConns) . ' connections (current thread_cache_size = ' . $threadCacheSize . ').',
                'Set thread_cache_size = ' . $recTc . '.'
            );
            $cnfSuggestions['thread_cache_size'] = (string)$recTc;
        } else {
            $addFinding(
                'ok',
                'Connections',
                'Thread cache efficiency is strong (' . $threadCacheHitPct . '%)',
                'thread_cache_size = ' . $threadCacheSize . ' (' . number_format($threadsCreated) . ' threads created across ' . number_format($totalConns) . ' connections).',
                ''
            );
        }

        if ($abortedPct > 3.0 && $abortedConnects > 20) {
            $addFinding(
                'warn',
                'Connections',
                'Aborted connections rate is ' . $abortedPct . '% (' . number_format($abortedConnects) . ')',
                'Clients disconnected before completing auth or timed out connecting.',
                'Check application credentials, wait_timeout, and firewall/local socket latency.'
            );
        }

        // 4f. Table Open Cache
        if ($openTables >= ($tableOpenCache * 0.90) && $openedTables > ($tableOpenCache * 2)) {
            $recToc = min(4096, max($tableOpenCache * 2, 1024));
            $addFinding(
                'warn',
                'Caches',
                'Table open cache is saturated (' . $openTables . ' / ' . $tableOpenCache . ', hit rate ' . $tableCacheHitPct . '%)',
                number_format($openedTables) . ' total table opens since startup.',
                'Increase table_open_cache = ' . $recToc . '.'
            );
            $cnfSuggestions['table_open_cache'] = (string)$recToc;
        } else {
            $addFinding(
                'ok',
                'Caches',
                'Table open cache is well-sized (' . $openTables . ' / ' . $tableOpenCache . ')',
                'Open table definitions: ' . $openTableDefs . ' / ' . $tableDefCache . '.',
                ''
            );
        }

        // 4g. Sorts & Unindexed Joins
        if ($sortMergePasses > 0 && $sortTotal > 0 && ($sortMergePasses / $sortTotal) > 0.10) {
            $recSort = self::formatCnfSize(min(16 * 1024 * 1024, max($sortBufferSize * 2, 4 * 1024 * 1024)));
            $addFinding(
                'warn',
                'Queries',
                'Disk sort merge passes detected (' . number_format($sortMergePasses) . ')',
                'Sorting operations exceeded sort_buffer_size (' . self::formatBytes($sortBufferSize) . ').',
                'Increase sort_buffer_size = ' . $recSort . ' (avoid overly large values as it is allocated per connection).'
            );
            $cnfSuggestions['sort_buffer_size'] = $recSort;
        }
        if ($fullJoins > 25) {
            $recJoin = self::formatCnfSize(min(8 * 1024 * 1024, max($joinBufferSize * 2, 1 * 1024 * 1024)));
            $addFinding(
                'warn',
                'Queries',
                'Joins performed without indexes: ' . number_format($fullJoins),
                'Select_full_join indicates table scans during JOIN queries (current join_buffer_size = ' . self::formatBytes($joinBufferSize) . ').',
                'Inspect slow queries for missing indexes or bump join_buffer_size = ' . $recJoin . '.'
            );
            $cnfSuggestions['join_buffer_size'] = $recJoin;
        }

        // 4h. Query Cache
        if ($qcType !== 'OFF' && $qcType !== '0' && $qcSize > 0) {
            if ($qcSize > 128 * 1024 * 1024) {
                $addFinding(
                    'warn',
                    'Caches',
                    'Query Cache size (' . self::formatBytes($qcSize) . ') is larger than 128 MB',
                    'Large MariaDB query caches suffer from mutex contention during frequent maillog INSERTs (lowmem prunes: ' . number_format($qcLowmemPrunes) . ', efficiency: ' . $qcEfficiencyPct . '%).',
                    'Cap query_cache_size = 64M or disable query_cache_type = OFF for write-heavy mail gateways.'
                );
                $cnfSuggestions['query_cache_size'] = '64M';
            } elseif ($qcLowmemPrunes > 500 && $qcEfficiencyPct < 20.0) {
                $addFinding(
                    'info',
                    'Caches',
                    'Query Cache efficiency is low (' . $qcEfficiencyPct . '%, ' . number_format($qcLowmemPrunes) . ' lowmem prunes)',
                    'Frequent maillog writes invalidate cached queries rapidly.',
                    'Consider disabling query_cache_type = OFF and query_cache_size = 0 to eliminate cache mutex overhead.'
                );
            }
        }

        // 4i. Slow Queries
        $slowLogEnabled = strtoupper($vr('slow_query_log', 'OFF'));
        if ($slowPct > 1.0 && $slowQueries > 10) {
            $addFinding(
                'warn',
                'Queries',
                'Slow query ratio is ' . $slowPct . '% (' . number_format($slowQueries) . ' slow queries)',
                'Queries exceeding long_query_time (' . $vr('long_query_time', '10') . 's) degrade UI responsiveness.',
                $slowLogEnabled !== 'ON' ? 'Enable slow_query_log = ON with long_query_time = 2 to capture slow SQL.' : 'Inspect ' . $vr('slow_query_log_file', 'slow query log') . ' for unindexed report filters.'
            );
        } elseif ($slowLogEnabled !== 'ON' && $slowLogEnabled !== '1') {
            $addFinding(
                'info',
                'Queries',
                'Slow query log is disabled',
                'Enabling slow_query_log with long_query_time = 2 helps diagnose slow MailWatch report queries.',
                'Optional: slow_query_log = ON, long_query_time = 2.'
            );
        }

        // 4j. Table Fragmentation & Legacy MyISAM
        if (!empty($fragmentedTables)) {
            $topFragNames = array_slice(array_column($fragmentedTables, 'name'), 0, 5);
            $fragSum = array_sum(array_column($fragmentedTables, 'free_bytes'));
            $addFinding(
                'warn',
                'Storage',
                count($fragmentedTables) . ' fragmented table(s) wasting ' . self::formatBytes($fragSum),
                'Reclaimable free space (≥10 MB & ≥10%) in: ' . implode(', ', $topFragNames) . '.',
                'Run during low traffic: OPTIMIZE TABLE ' . implode(', ', $topFragNames) . ';'
            );
        } else {
            $addFinding(
                'ok',
                'Storage',
                'Table fragmentation is minimal',
                'Total database footprint: ' . self::formatBytes($totalDbBytes) . ' across ' . count($tables) . ' tables (' . number_format($totalRows) . ' estimated rows).',
                ''
            );
        }

        if (!empty($myisamTables)) {
            $addFinding(
                'warn',
                'Storage',
                count($myisamTables) . ' legacy MyISAM table(s) detected',
                'MyISAM uses table-level locking and lacks crash recovery: ' . implode(', ', array_slice($myisamTables, 0, 6)) . '.',
                'Convert to InnoDB: ALTER TABLE ' . $myisamTables[0] . ' ENGINE=InnoDB;'
            );
        }

        // Sort findings: crit -> warn -> info -> ok
        $sevRank = ['crit' => 0, 'warn' => 1, 'info' => 2, 'ok' => 3];
        usort($findings, static function ($a, $b) use ($sevRank) {
            return ($sevRank[$a['severity']] ?? 9) <=> ($sevRank[$b['severity']] ?? 9);
        });

        // Compute Health Score (0 - 100)
        $score = 100;
        $sevCounts = ['crit' => 0, 'warn' => 0, 'info' => 0, 'ok' => 0];
        foreach ($findings as $f) {
            $sevCounts[$f['severity']]++;
            if ($f['severity'] === 'crit') {
                $score -= 20;
            } elseif ($f['severity'] === 'warn') {
                $score -= 8;
            } elseif ($f['severity'] === 'info') {
                $score -= 2;
            }
        }
        $score = max(10, min(100, $score));

        // Build copyable /etc/my.cnf.d/zz-efa-tuning.cnf snippet (zz- prefix ensures loading AFTER mariadb-server.cnf in ASCII order)
        $cnfSnippet = '';
        if (!empty($cnfSuggestions)) {
            $lines = [
                '# Suggested MariaDB tuning generated by EFA-NG MailWatch MySQL Analyzer',
                '# Save as /etc/my.cnf.d/zz-efa-tuning.cnf (zz- prefix required to override mariadb-server.cnf) and run: systemctl restart mariadb',
                '[mysqld]',
            ];
            foreach ($cnfSuggestions as $k => $v) {
                $lines[] = $k . ' = ' . $v;
            }
            $cnfSnippet = implode("\n", $lines);
        }

        return [
            'meta' => [
                'version' => $version,
                'version_comment' => $versionComment,
                'is_mariadb' => $isMariaDb,
                'uptime' => $uptime,
                'uptime_str' => self::formatUptime($uptime),
                'health_score' => $score,
                'sev_counts' => $sevCounts,
            ],
            'metrics' => [
                'qps' => $qps,
                'questions' => $questions,
                'slow_queries' => $slowQueries,
                'slow_pct' => $slowPct,
                'read_pct' => $readPct,
                'write_pct' => $writePct,
                'com_select' => $comSelect,
                'com_insert' => $comInsert,
                'com_update' => $comUpdate,
                'com_delete' => $comDelete,
                'com_other' => $comOther,
                'max_connections' => $maxConns,
                'max_used_connections' => $maxUsedConns,
                'threads_connected' => $threadsConnected,
                'threads_running' => $threadsRunning,
                'conn_usage_pct' => $connUsagePct,
                'thread_cache_hit_pct' => $threadCacheHitPct,
                'bp_size' => $bpSize,
                'bp_hit_pct' => $bpHitPct,
                'bp_used_pct' => $bpUsedPct,
                'bp_pages_dirty' => $bpPagesDirty,
                'tmp_disk_pct' => $tmpDiskPct,
                'table_cache_hit_pct' => $tableCacheHitPct,
                'key_hit_pct' => $keyHitPct,
                'total_db_bytes' => $totalDbBytes,
                'total_innodb_bytes' => $totalInnodbBytes,
                'total_data_bytes' => $totalDataBytes,
                'total_index_bytes' => $totalIndexBytes,
                'total_free_bytes' => $totalFreeBytes,
                'total_rows' => $totalRows,
                'global_buffers' => $globalBuffers,
                'per_thread_buffers' => $perThreadBuffers,
                'current_peak_mem' => $currentPeakMem,
                'max_possible_mem' => $maxPossibleMem,
                'sys_mem_total' => $sysMemTotal,
                'current_mem_pct' => $currentMemPct,
                'max_mem_pct' => $maxMemPct,
                'key_buffer_size' => $keyBufSize,
                'query_cache_size' => ($qcType !== 'OFF' && $qcType !== '0') ? $qcSize : 0.0,
                'effective_tmp_size' => $effectiveTmpSize,
            ],
            'findings' => $findings,
            'cnf_suggestions' => $cnfSuggestions,
            'cnf_snippet' => $cnfSnippet,
            'tables' => $tableBreakdown,
            'fragmented_tables' => $fragmentedTables,
        ];
    }
}
