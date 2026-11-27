#requires -Version 5.1
<#
.SYNOPSIS
  windows-dump-analysis 的有界 CDB 链式执行器（纯 cdb.exe，零 MCP）。

.DESCRIPTION
  每次调用只启动一次 cdb：调试器全量输出写入当前目录的临时日志，
  脚本剔除登录噪声、按链过滤，回显至多 -MaxLines 行，随后删除临时日志。
  目的是把「超过 100 行必须先落盘再过滤」这条铁律变成机械保证。

  已按 cdb 10.0.28000 的真实输出校准：帧号只有 kn 才有、!heap -flt 已移除、
  !heap -l 的措辞是 "unreachable blocks"、当前线程头带 # 前缀。

.PARAMETER Dump
  待分析的 .dmp 路径（必需，-List 除外）。

.PARAMETER Sym
  符号路径：本地 PDB 目录在前，SRV*缓存*服务器 在后。

.PARAMETER Src
  源码根目录，供 -lines 显示源码行。

.PARAMETER Heap
  -Chain heapstat 需要的堆句柄，例如 00000228cfc70000（取自 !heap -s 第一列）。

.PARAMETER Chain
  info / crash / frames / threads / cluster / heap / heapstat / leak / handles / sources / instances / custom。

.PARAMETER Commands
  -Chain custom 时使用的一条命令链（分号分隔，无需 q）。

.PARAMETER Symbol
  -Chain instances 需要的类型，例如 dumptest!Node2（自动找它的 vftable）。

.PARAMETER Range
  -Chain instances 的搜索范围，例如 "00000228cfc70000 L?0x02100000"。

.PARAMETER Cdb
  显式指定 cdb.exe；默认在 Windows Kits 两个标准路径与 PATH 里找。

.PARAMETER MaxLines
  回显上限，默认 90（配合防爆铁律）。

.PARAMETER Raw
  关闭噪声剔除，原样返回过滤结果。

.EXAMPLE
  .\cdb-chain.ps1 -List

.EXAMPLE
  .\cdb-chain.ps1 -Dump C:\dumps\app.dmp -Sym "C:\pdb;SRV*C:\Symbols*https://msdl.microsoft.com/download/symbols" -Chain crash

.EXAMPLE
  .\cdb-chain.ps1 -Dump C:\dumps\app.dmp -Sym $sym -Chain instances -Symbol MyApp!Session -Range "00000228cfc70000 L?0x02100000"
#>
[CmdletBinding()]
param(
    [string]$Dump,
    [string]$Sym,
    [string]$Src,
    [string]$Heap,
    [ValidateSet('info', 'crash', 'frames', 'threads', 'cluster', 'heap', 'heapstat', 'leak', 'handles', 'sources', 'instances', 'custom')]
    [string]$Chain = 'info',
    [string]$Commands,
    [string]$Symbol,
    [string]$Range,
    [string]$Cdb,
    [int]$MaxLines = 90,
    [switch]$KeepLog,
    [switch]$Raw,
    [switch]$List
)

$ErrorActionPreference = 'Stop'

# 统一出口：只打一行错误信息，不把 PowerShell 堆栈喷进分析上下文
trap {
    [Console]::Error.WriteLine('ERROR: ' + $_.Exception.Message)
    exit 1
}

# 系统与 Qt 核心框架模块：定位业务帧、线程聚类时统一剔除
$sysOrQt = '(nt|ntdll|KERNELBASE|KERNEL32|USER32|GDI32|win32u|ucrtbase|msvcrt|vcruntime140|msvcp140|vcruntime|combase|ole32|RPCRT4|Qt6Core|Qt6Gui|Qt6Widgets|Qt6Network|Qt6Qml|Qt6Sql|Qt6Concurrent)!'

# 等待类帧（挂起分析）
$waitPattern = 'NtWaitForSingleObject|NtWaitForMultipleObjects|NtWaitForAlertByThreadId|NtUserMessageCall|NtUserGetMessage|NtUserWaitMessage|NtAlpcSendWaitReceivePort|NtRemoveIoCompletion|NtWaitForWorkViaWorkerFactory|RtlEnterCriticalSection|RtlpWaitOnCriticalSection|RtlAcquireSRWLock|WaitForSingleObject|QEventLoop!QEventLoop::exec|QThread::wait|QSemaphore'

# cdb 登录噪声：扩展库、NatVis、符号路径回显等，一行都不该进分析上下文
$noisePattern = '^\*{3,}|NatVis script|Repository|Configuring|>>>>>>>|^Opened log file|^quit:$|^Symbol search path is:|^Executable search path is:|Path validation|^Response\s+Time|^Loading Dump File|WARNING: Unable to verify checksum|^HEAPEXT: Unable to get address'

$presets = @(
    [pscustomobject]@{ Name = 'info'; Cmd = '.dumpdebug;!address -summary;!heap -s'; Kind = 'lines'; NeedHeap = $false
        Filter = 'Mini ?Dump|MINIDUMP_HEADER|NumberOfStreams|Streams:|Stream \d+: type|^\s*(Free|Stack|Heap|Image|TEB|Other|PEB|<unknown>|MEM_PRIVATE|MEM_IMAGE|MEM_MAPPED)\s' }
    [pscustomobject]@{ Name = 'crash'; Cmd = '.lastevent;.exr -1;.ecxr;kn 20'; Kind = 'head'; NeedHeap = $false; Filter = '' }
    [pscustomobject]@{ Name = 'frames'; Cmd = '.exr -1;.ecxr;kP 30'; Kind = 'business'; NeedHeap = $false; Filter = '' }
    [pscustomobject]@{ Name = 'threads'; Cmd = '~*k 20'; Kind = 'waits'; NeedHeap = $false; Filter = '' }
    [pscustomobject]@{ Name = 'cluster'; Cmd = '~*k 40'; Kind = 'cluster'; NeedHeap = $false; Filter = '' }
    [pscustomobject]@{ Name = 'heap'; Cmd = '!address -summary;!heap -s'; Kind = 'lines'; NeedHeap = $false
        Filter = '^\s*(Free|Stack|Heap|Image|TEB|Other|PEB|<unknown>|MEM_PRIVATE|MEM_IMAGE|MEM_MAPPED)\s|^Heap\s+Flags|LFH Key|^\s*[0-9a-f]{8,}\s+[0-9a-f]{8}\s+\d' }
    [pscustomobject]@{ Name = 'heapstat'; Cmd = '!heap -stat -h {heap} -grp S 15'; Kind = 'head'; NeedHeap = $true; Filter = '' }
    [pscustomobject]@{ Name = 'leak'; Cmd = '!heap -l'; Kind = 'count'; NeedHeap = $false; Filter = '' }
    [pscustomobject]@{ Name = 'handles'; Cmd = '!handle 0 f'; Kind = 'types'; NeedHeap = $false; Filter = '' }
    [pscustomobject]@{ Name = 'sources'; Cmd = '.exr -1;.ecxr;kP 40'; Kind = 'sources'; NeedHeap = $false; Filter = '' }
    [pscustomobject]@{ Name = 'instances'; Cmd = ''; Kind = 'instances'; NeedHeap = $false; Filter = '' }
    [pscustomobject]@{ Name = 'custom'; Cmd = ''; Kind = 'head'; NeedHeap = $false; Filter = '' }
)

function Resolve-CdbPath {
    param([string]$Explicit)
    if ($Explicit) {
        if (Test-Path -LiteralPath $Explicit) { return (Resolve-Path -LiteralPath $Explicit).Path }
        throw "-Cdb 指向的文件不存在：$Explicit"
    }
    foreach ($candidate in @(
            'C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\cdb.exe',
            'C:\Program Files\Windows Kits\10\Debuggers\x64\cdb.exe')) {
        if (Test-Path -LiteralPath $candidate) { return $candidate }
    }
    $found = Get-Command cdb.exe -ErrorAction SilentlyContinue
    if ($found) { return $found.Source }
    throw '找不到 cdb.exe：请安装 Windows SDK 的 Debugging Tools for Windows，或用 -Cdb 指定路径。'
}

function Invoke-CdbOnce {
    param([string]$CdbPath, [string]$DumpPath, [string]$Symbols, [string]$SrcPath, [string]$CommandText, [string]$LogPath)
    if ($CommandText -notmatch ';\s*q\s*$') { $CommandText = $CommandText.TrimEnd(';') + ';q' }
    $argv = @('-z', $DumpPath)
    if ($Symbols) { $argv += @('-y', $Symbols) }
    $argv += @('-lines')
    if ($SrcPath) { $argv += @('-srcpath', $SrcPath) }
    $argv += @('-logo', $LogPath, '-c', $CommandText)

    $previousEap = $ErrorActionPreference
    try {
        # 原生程序往 stderr 写东西会被 PS 包成 NativeCommandError，这里降级处理
        $ErrorActionPreference = 'Continue'
        & $CdbPath @argv 2>$null | Out-Null
    }
    finally { $ErrorActionPreference = $previousEap }

    if (-not (Test-Path -LiteralPath $LogPath)) {
        throw "cdb 未产生日志：$LogPath（检查 dump 与 cdb 架构是否匹配）"
    }
    return @(Get-Content -LiteralPath $LogPath)
}

function Get-CleanLines {
    param([string[]]$Lines)
    if ($Raw) { return $Lines }
    # 第一个提示符之前是 cdb 登录噪声；只保留少数有诊断价值的行
    $preKeep = '^(Loading Dump File|User Mini Dump File|This dump file has|The stored exception|\([0-9a-f]+\.|Could not|Unable to|not a valid)'
    $hasPrompt = @($Lines | Where-Object { $_ -match '^\d+:\d+> ' }).Count -gt 0
    if (-not $hasPrompt) { return @($Lines | Where-Object { $_ -notmatch $noisePattern }) }

    $kept = New-Object System.Collections.ArrayList
    $seenPrompt = $false
    foreach ($line in $Lines) {
        if (-not $seenPrompt) {
            if ($line -match '^\d+:\d+> ') { $seenPrompt = $true }
            elseif ($line -match $preKeep) { [void]$kept.Add($line) }
            continue
        }
        if ($line -notmatch $noisePattern) { [void]$kept.Add($line) }
    }
    return $kept.ToArray()
}

function Split-ThreadBlocks {
    param([string[]]$Lines)
    $blocks = @()
    $cur = $null
    foreach ($line in $Lines) {
        # 当前线程的头部是 "#  3  Id: ..."，其余是 "   0  Id: ..."
        if ($line -match '^\s*#?\s*\d+\s+Id:\s+[0-9a-f]+\.([0-9a-f]+)') {
            $cur = [pscustomobject]@{
                Tid = $matches[1]
                Biz = New-Object System.Collections.ArrayList
                All = New-Object System.Collections.ArrayList
            }
            $blocks += $cur
        }
        elseif ($cur -and $line -match '^\s*(?:[0-9a-f]{2}\s+)?[0-9a-f]{8,}[`][0-9a-f]{8,}\s+(?:[0-9a-f]{8,}[`][0-9a-f]{8,}|-+[`]-+)\s+(.+)$') {
            $site = $matches[1].Trim()
            # 栈帧必然含 module!symbol；这条同时排掉反汇编行与 s -q 结果行
            if ($site -match '!') {
                [void]$cur.All.Add($site)
                if ($site -notmatch $sysOrQt) { [void]$cur.Biz.Add($site) }
            }
        }
    }
    return $blocks
}

function Get-ThreadCluster {
    param([string[]]$Lines, [int]$MaxGroups = 12)
    $topN = 3
    $blocks = Split-ThreadBlocks -Lines $Lines
    if ($blocks.Count -eq 0) {
        return @('未解析到线程块：确认命令为 ~*k 且日志未被截断')
    }
    $rows = $blocks | Where-Object { $_.All.Count -gt 0 } | ForEach-Object {
        # 纯等待线程没有业务帧，退回原始帧，避免整类被丢掉
        # 注意：必须用 @() 包住 if，否则单帧线程会被拆成标量，$src[0] 取到字符串首字符
        $src = @(if ($_.Biz.Count -gt 0) { $_.Biz } else { $_.All })
        $last = [Math]::Min($topN - 1, $src.Count - 1)
        [pscustomobject]@{ Tid = $_.Tid; Key = ($src[0..$last] -join ' <- ') }
    } | Group-Object Key | Sort-Object Count -Descending | Select-Object -First $MaxGroups
    return @($rows | ForEach-Object { '{0,6}  {1}' -f $_.Count, $_.Name })
}

function Get-WaitSummary {
    param([string[]]$Lines, [int]$MaxThreads = 40)
    $blocks = Split-ThreadBlocks -Lines $Lines
    if ($blocks.Count -eq 0) { return @('未解析到线程块：确认命令为 ~*k') }
    $rows = @()
    foreach ($block in $blocks) {
        $hit = $block.All | Where-Object { $_ -match $waitPattern } | Select-Object -First 1
        if ($hit) { $rows += ('{0}  {1}' -f $block.Tid, $hit) }
    }
    if ($rows.Count -eq 0) {
        return @('未发现等待类帧：可能是高 CPU 空转，先用 !runaway 对齐再看栈')
    }
    return @($rows | Select-Object -First $MaxThreads)
}

if ($List) {
    $presets | Select-Object Name, Kind, Cmd | Format-Table -AutoSize
    return
}

if (-not $Dump) { throw '必须提供 -Dump（用 -List 查看可用链）' }
if (-not (Test-Path -LiteralPath $Dump)) { throw "dump 不存在：$Dump" }

$preset = $presets | Where-Object { $_.Name -eq $Chain } | Select-Object -First 1
if (-not $preset) { throw "未知链：$Chain" }

$commandText = $preset.Cmd
if ($Chain -eq 'custom') {
    if (-not $Commands) { throw '-Chain custom 需要 -Commands' }
    $commandText = $Commands
}
if ($commandText -match '\{heap\}') {
    if (-not $Heap) { throw "-Chain $Chain 需要 -Heap <堆句柄>，例如 -Heap 00000228cfc70000" }
    $commandText = $commandText.Replace('{heap}', $Heap)
}

$cdbPath = Resolve-CdbPath -Explicit $Cdb
$stamp = Get-Date -Format 'HHmmss'
$logPath = Join-Path (Get-Location) ('cdb-' + $Chain + '-' + $stamp + '.txt')
$extraLog = Join-Path (Get-Location) ('cdb-' + $Chain + '-' + $stamp + '-2.txt')

try {
    $out = @()
    $truncated = $false

    if ($Chain -eq 'instances') {
        # 两轮：先按符号找 vftable，再在整个范围里按值搜实例
        if (-not $Symbol) { throw '-Chain instances 需要 -Symbol <模块!类型>，例如 -Symbol MyApp!Session' }
        if (-not $Range) { throw '-Chain instances 需要 -Range "<起始地址> L?<长度>"，范围取 !heap -s 的堆基址与 Reserv' }

        $roundOne = Get-CleanLines -Lines (Invoke-CdbOnce -CdbPath $cdbPath -DumpPath $Dump -Symbols $Sym -SrcPath $Src -CommandText ('x ' + $Symbol + '*') -LogPath $logPath)
        $tableLine = $roundOne | Where-Object { $_ -match 'vftable' } | Select-Object -First 1
        $vtable = $null
        if ($tableLine -and $tableLine -match '([0-9a-f]{8,}[`][0-9a-f]{8,})') { $vtable = $matches[1] }
        if (-not $vtable) {
            $out = @(('未找到 {0} 的 vftable：确认符号已加载（x {0}* 有输出）' -f $Symbol))
        }
        else {
            $roundTwo = Get-CleanLines -Lines (Invoke-CdbOnce -CdbPath $cdbPath -DumpPath $Dump -Symbols $Sym -SrcPath $Src -CommandText ('s -q ' + $Range + ' ' + $vtable) -LogPath $extraLog)
            $hits = @($roundTwo | Where-Object { $_ -match '^[0-9a-f]{8,}[`][0-9a-f]{8,}\s' })
            $sample = @($hits | Select-Object -First 3 | ForEach-Object { ($_ -split '\s{2,}')[0] })
            $out = @(('vftable = ' + $vtable))
            $out += @(('实例数 ≈ {0}（搜索范围 {1}）' -f $hits.Count, $Range))
            if ($sample.Count -gt 0) { $out += @('前几个对象地址：'); $out += $sample }
        }
    }
    else {
        $all = Get-CleanLines -Lines (Invoke-CdbOnce -CdbPath $cdbPath -DumpPath $Dump -Symbols $Sym -SrcPath $Src -CommandText $commandText -LogPath $logPath)

        switch ($preset.Kind) {
            'head' {
                $truncated = ($all.Count -gt $MaxLines)
                $out = @($all | Select-Object -First $MaxLines)
            }
            'lines' {
                $hit = @($all | Where-Object { $_ -match $preset.Filter })
                $truncated = ($hit.Count -gt $MaxLines)
                $out = @($hit | Select-Object -First $MaxLines)
            }
            'business' {
                $out = @($all | Where-Object {
                        $_ -match '^\s*(?:[0-9a-f]{2}\s+)?[0-9a-f]{8,}[`][0-9a-f]{8,}\s+' -and
                        $_ -match '!' -and
                        $_ -notmatch $sysOrQt -and
                        $_ -notmatch '!(__scrt_|invoke_main|mainCRTStartup|WinMainCRTStartup|_start)'
                    } | Select-Object -First 12)
                if ($out.Count -eq 0) { $out = @('未发现业务帧：崩溃可能发生在库内部，改用 -Chain crash 看完整栈') }
            }
            'waits' { $out = @(Get-WaitSummary -Lines $all) }
            'cluster' { $out = @(Get-ThreadCluster -Lines $all) }
            'count' {
                # !heap -l 的数据行是三列无 backtick 地址；摘要措辞是 "potential unreachable blocks"
                $dataRows = @($all | Where-Object { $_ -match '^\s*[0-9a-f]{8,}\s+[0-9a-f]{8,}\s+[0-9a-f]{8,}' }).Count
                $summary = @($all | Where-Object { $_ -match 'potential unreachable|unreachable blocks|leaks detected' })
                $out = @($summary)
                $out += @(('列出的可疑块 {0} 行（完整清单需 -KeepLog，扫描本身可能数分钟）' -f $dataRows))
            }
            'types' {
                $types = @($all | ForEach-Object { if ($_ -match '^\s+Type\s+(\w+)\s*$') { $matches[1] } })
                if ($types.Count -eq 0) {
                    $out = @('未读到句柄表：该 dump 未包含句柄数据（需 .dump /ma 抓取；WER/procdump 的不含）')
                }
                else {
                    $out = @($types | Group-Object | Sort-Object Count -Descending | Select-Object -First 15 |
                            ForEach-Object { '{0,6}  {1}' -f $_.Count, $_.Name })
                }
            }
            'sources' {
                $joined = ($all -join "`n")
                $matchesList = [regex]::Matches($joined, '([A-Za-z]:\\[^:\r\n@]+\.(cpp|cxx|cc|h|hpp|hxx))(?: @ |:)(\d+)')
                $out = @($matchesList | ForEach-Object { $_.Groups[1].Value + ':' + $_.Groups[3].Value } |
                        Select-Object -Unique -First 8)
                if ($out.Count -eq 0) {
                    $out = @('未发现源码行号：确认 PDB 含行信息、命令带 -lines、必要时用 -Src 映射源码根')
                }
            }
            default { $out = @($all | Select-Object -First $MaxLines) }
        }
    }

    if ($out.Count -gt $MaxLines) {
        $out = @($out[0..($MaxLines - 1)])
        $truncated = $true
    }

    Write-Output ('### chain={0}  dump={1}' -f $Chain, (Split-Path -Leaf $Dump))
    $out | ForEach-Object { Write-Output $_ }
    if ($truncated) { Write-Output ('... 已截断为 {0} 行（完整内容用 -KeepLog 保留日志）' -f $MaxLines) }
    if ($KeepLog) { Write-Output ('日志保留：' + $logPath) }
}
finally {
    if (-not $KeepLog) {
        foreach ($path in @($logPath, $extraLog)) {
            if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue }
        }
    }
}
