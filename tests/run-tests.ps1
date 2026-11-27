#Requires -Version 5.1
<#
.SYNOPSIS
    Regression harness for windows-dump-analysis: builds the fixture, captures real
    dumps with cdb.exe and runs every chain of scripts/cdb-chain.ps1 against them.

.DESCRIPTION
    Requires the Windows SDK Debugging Tools (cdb.exe) and an MSVC x64 toolchain
    (vcvars64.bat). Artifacts go to tests/_run and are deleted unless -KeepArtifacts.
    Exit code is 0 when every assertion passes, 1 otherwise.

.PARAMETER IncludeSlow
    Also run the "-Chain leak" assertion. The heap leak scan takes 4-6 minutes on the
    fixture's 37 MB dump, so it is skipped by default.

.PARAMETER KeepArtifacts
    Keep the generated dumps, logs and binaries in tests/_run for manual inspection.

.PARAMETER SymbolPath
    Override the symbol path. The default is: the fixture directory, then a persistent
    symbol cache under %LOCALAPPDATA%\windows-dump-analysis\symbols, then the public
    Microsoft symbol server. The server entry is required: !address/!heap need ntdll
    type symbols, and a local-only path makes !address -summary bail out.

.EXAMPLE
    powershell -NoProfile -File tests\run-tests.ps1

.EXAMPLE
    powershell -NoProfile -File tests\run-tests.ps1 -IncludeSlow -KeepArtifacts
#>
[CmdletBinding()]
param(
    [switch]$IncludeSlow,
    [switch]$KeepArtifacts,
    [string]$SymbolPath
)

$ErrorActionPreference = 'Stop'

$testsDir = $PSScriptRoot
$root = Split-Path -Parent $testsDir
$skillScript = Join-Path $root 'scripts\cdb-chain.ps1'
$runDir = Join-Path $testsDir '_run'
$fixture = Join-Path $runDir 'dumptest.exe'
$crashDump = Join-Path $runDir 'crash.dmp'
$hangDump = Join-Path $runDir 'hang.dmp'
$leakDump = Join-Path $runDir 'leak.dmp'
$failures = 0

function Find-Cdb {
    foreach ($candidate in @(
            'C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\cdb.exe',
            'C:\Program Files\Windows Kits\10\Debuggers\x64\cdb.exe')) {
        if (Test-Path -LiteralPath $candidate) { return $candidate }
    }
    $found = Get-Command cdb.exe -ErrorAction SilentlyContinue
    if ($found) { return $found.Source }
    throw 'cdb.exe not found. Install the Debugging Tools for Windows feature of the Windows SDK.'
}

function Find-VcVars {
    $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
    if (Test-Path -LiteralPath $vswhere) {
        $installPath = & $vswhere -latest -products * -property installationPath
        if ($installPath) {
            $candidate = Join-Path $installPath 'VC\Auxiliary\Build\vcvars64.bat'
            if (Test-Path -LiteralPath $candidate) { return $candidate }
        }
    }
    foreach ($base in @('C:\Program Files\Microsoft Visual Studio', 'C:\Program Files (x86)\Microsoft Visual Studio')) {
        if (-not (Test-Path -LiteralPath $base)) { continue }
        $hit = Get-ChildItem -LiteralPath $base -Recurse -Filter 'vcvars64.bat' -ErrorAction SilentlyContinue |
            Select-Object -First 1
        if ($hit) { return $hit.FullName }
    }
    throw 'vcvars64.bat not found. Install the MSVC x64 toolchain.'
}

function Build-Fixture {
    param([string]$VcVars)
    $bat = Join-Path $runDir 'build.bat'
    $source = Join-Path $testsDir 'dumptest.cpp'
    @(
        '@echo off'
        ('call "{0}" >nul 2>&1' -f $VcVars)
        ('cd /d "{0}"' -f $runDir)
        ('cl /nologo /Zi /EHsc /O2 /MD "{0}" /link /DEBUG /PDB:dumptest.pdb /OUT:dumptest.exe' -f $source)
        'exit /b %ERRORLEVEL%'
    ) | Set-Content -LiteralPath $bat -Encoding ASCII
    & cmd /c $bat | Out-Null
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $fixture)) {
        throw 'fixture build failed (dumptest.exe missing)'
    }
}

function New-AttachedDump {
    param([string]$Mode, [string]$OutFile, [string]$Cdb, [int]$WaitSeconds = 4)
    $proc = Start-Process -FilePath $fixture -ArgumentList $Mode -WorkingDirectory $runDir -PassThru -WindowStyle Hidden
    Start-Sleep -Seconds $WaitSeconds
    & $Cdb -p $proc.Id -c ('.dump /ma "' + $OutFile + '";q') | Out-Null
    if (-not $proc.HasExited) {
        Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
    }
    $proc.WaitForExit(5000) | Out-Null
    if (-not (Test-Path -LiteralPath $OutFile)) { throw "dump not created: $OutFile" }
}

function Invoke-Chain {
    param([string[]]$Arguments)
    return (@(& powershell -NoProfile -ExecutionPolicy Bypass -File $skillScript @Arguments 2>&1) -join "`n")
}

function Assert-Contains {
    param([string]$Name, [string]$Text, [string]$Needle)
    if ($Text -like ('*' + $Needle + '*')) {
        Write-Output ('PASS  {0}' -f $Name)
    }
    else {
        $script:failures++
        Write-Output ('FAIL  {0}  (missing "{1}")' -f $Name, $Needle)
        Write-Output ('      output: {0}' -f (($Text -split "`n" | Select-Object -First 3) -join ' | '))
    }
}

# --- prerequisites -----------------------------------------------------------
$cdb = Find-Cdb
$vcvars = Find-VcVars
Write-Output ('cdb     : {0}' -f $cdb)
Write-Output ('vcvars  : {0}' -f $vcvars)

if (-not (Test-Path -LiteralPath $skillScript)) { throw "missing $skillScript" }
New-Item -ItemType Directory -Force -Path $runDir | Out-Null
Build-Fixture -VcVars $vcvars
Write-Output ('fixture : {0}' -f $fixture)

# --- capture dumps -----------------------------------------------------------
Start-Process -FilePath $fixture -ArgumentList 'crash' -WorkingDirectory $runDir -Wait -WindowStyle Hidden
if (-not (Test-Path -LiteralPath $crashDump)) { throw 'crash dump was not written by the fixture' }
Write-Output ('crash   : {0:N0} MB' -f ((Get-Item $crashDump).Length / 1MB))

New-AttachedDump -Mode 'hang' -OutFile $hangDump -Cdb $cdb
Write-Output ('hang    : {0:N0} MB' -f ((Get-Item $hangDump).Length / 1MB))

New-AttachedDump -Mode 'leak' -OutFile $leakDump -Cdb $cdb -WaitSeconds 5
Write-Output ('leak    : {0:N0} MB' -f ((Get-Item $leakDump).Length / 1MB))
Write-Output ''

# --- run the chains ----------------------------------------------------------
# !address/!heap need ntdll type symbols, so the symbol server entry is mandatory.
if (-not $SymbolPath) {
    $cache = Join-Path $env:LOCALAPPDATA 'windows-dump-analysis\symbols'
    New-Item -ItemType Directory -Force -Path $cache | Out-Null
    $SymbolPath = $runDir + ';SRV*' + $cache + '*https://msdl.microsoft.com/download/symbols'
}
$sym = $SymbolPath
$info = Invoke-Chain @('-Dump', $leakDump, '-Sym', $sym, '-Chain', 'info')
Assert-Contains 'info    / MINIDUMP_HEADER' $info 'MINIDUMP_HEADER'
Assert-Contains 'info    / region summary' $info 'MEM_PRIVATE'

$crash = Invoke-Chain @('-Dump', $crashDump, '-Sym', $sym, '-Chain', 'crash')
Assert-Contains 'crash   / exception code' $crash 'c0000005'
Assert-Contains 'crash   / faulting frame' $crash 'dumptest!wmain'

$frames = Invoke-Chain @('-Dump', $crashDump, '-Chain', 'frames')
Assert-Contains 'frames  / business frame' $frames 'dumptest!wmain'

$threads = Invoke-Chain @('-Dump', $hangDump, '-Chain', 'threads')
Assert-Contains 'threads / wait frame' $threads 'NtWait'

$cluster = Invoke-Chain @('-Dump', $hangDump, '-Chain', 'cluster')
Assert-Contains 'cluster / deadlock thread' $cluster 'DeadlockThread'

$sources = Invoke-Chain @('-Dump', $crashDump, '-Chain', 'sources')
Assert-Contains 'sources / file:line' $sources 'dumptest.cpp:'

$heap = Invoke-Chain @('-Dump', $leakDump, '-Chain', 'heap')
Assert-Contains 'heap    / heap table' $heap 'Commit'

$heapHandle = $null
$handleMatch = [regex]::Match($heap, '(?m)^([0-9a-f]{16})\s+[0-9a-f]{8}\s+\d+')
if ($handleMatch.Success) { $heapHandle = $handleMatch.Groups[1].Value }

if ($heapHandle) {
    $heapstat = Invoke-Chain @('-Dump', $leakDump, '-Chain', 'heapstat', '-Heap', $heapHandle)
    Assert-Contains 'heapstat/ bucket table' $heapstat 'Buckets info'

    $instances = Invoke-Chain @('-Dump', $leakDump, '-Chain', 'instances', '-Symbol', 'dumptest!Node2',
        '-Range', ($heapHandle + ' L?0x04000000'))
    Assert-Contains 'instances / vftable' $instances 'vftable ='
    Assert-Contains 'instances / object count' $instances '2000'
}
else {
    $script:failures++
    Write-Output 'FAIL  heap    / heap handle not parsed from !heap -s output'
}

$handles = Invoke-Chain @('-Dump', $leakDump, '-Chain', 'handles')
Assert-Contains 'handles / File type' $handles 'File'
Assert-Contains 'handles / Thread type' $handles 'Thread'

if ($IncludeSlow) {
    Write-Output 'running the leak scan (4-6 minutes) ...'
    $leak = Invoke-Chain @('-Dump', $leakDump, '-Chain', 'leak')
    Assert-Contains 'leak    / summary' $leak 'potential unreachable blocks'
}

# --- cleanup -----------------------------------------------------------------
if ($KeepArtifacts) {
    Write-Output ('artifacts kept in {0}' -f $runDir)
}
else {
    Remove-Item -LiteralPath $runDir -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Output ''
if ($failures -gt 0) {
    Write-Output ('{0} assertion(s) failed' -f $failures)
    exit 1
}
Write-Output 'all assertions passed'
exit 0
