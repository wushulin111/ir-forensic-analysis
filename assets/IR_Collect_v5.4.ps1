# ============================================================
# Windows IR Forensic Collection Script v5.4.0 (ASCII/UTF-8 BOM)
# Collection order: volatility (most volatile -> persistent)
# Compatible: PowerShell 4.0+
# ============================================================

 param(
     [string]$Target = "",
     [switch]$DeepForensic,
     [switch]$IncludeSensitive,
     [switch]$SkipFileScan,
     [switch]$IncludeSystemDirs,
     [switch]$CaptureDeletedProcessMemory,
     [switch]$RecoverClearedLogs,
     [int]$ScanDepth = 5
 )

if ($ScanDepth -lt 1) { $ScanDepth = 1 }
if ($ScanDepth -gt 8) { $ScanDepth = 8 }

# Detect GUI session (disable progress bar if no UI)
$hasUI = [Environment]::GetEnvironmentVariable("SESSIONNAME") -ne $null -or [Environment]::OSVersion.Platform -eq 'Win32NT' -and (Get-Process -Name explorer -ErrorAction SilentlyContinue)

$ErrorActionPreference = "Continue"
Set-StrictMode -Off

# Global fallback: capture fatal errors before the main try block and show line number
trap {
    $errLine = $_.InvocationInfo.ScriptLineNumber
    try { New-Item -ItemType Directory -Force -Path 'C:\IR' -ErrorAction SilentlyContinue | Out-Null } catch {}
    try { Add-Content 'C:\IR\fatal.log' "ERROR line $errLine : $($_.Exception.Message)" -Encoding UTF8 } catch {}
    try { [System.Windows.Forms.MessageBox]::Show("错误: $($_.Exception.Message)`n行: $errLine", "IR取证 - 错误", "OK", "Error") | Out-Null } catch {}
    exit 1
}

$systemDrive = $env:SystemDrive
$HOSTNAME = $env:COMPUTERNAME
$TIMESTAMP = Get-Date -Format "yyyyMMdd_HHmmss"
$BASE = Join-Path $systemDrive "IR"
$DIR = Join-Path $BASE "IR_${HOSTNAME}_${TIMESTAMP}"
$ZIP = Join-Path $BASE "IR_${HOSTNAME}_${TIMESTAMP}.zip"
$LOG = Join-Path $DIR "collection.log"

# ---------- Log buffer ----------
$logBuf = New-Object System.Text.StringBuilder
$logFlushThreshold = 20
$logCounter = 0
function Write-Log {
    param([string]$M)
    [void]$logBuf.AppendLine("$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') $M")
    $global:logCounter++
    if ($global:logCounter -ge $global:logFlushThreshold) { Flush-Log }
}
function Flush-Log {
    if ($logBuf.Length -gt 0) {
        Add-Content $LOG $logBuf.ToString() -Encoding UTF8 -ErrorAction SilentlyContinue
        $logBuf.Clear() | Out-Null
        $global:logCounter = 0
    }
}

# ---------- Elevation ----------
function Request-Elevation {
    $p = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        try {
            $argParts = New-Object System.Collections.ArrayList
            foreach ($k in @($PSBoundParameters.Keys)) {
                $v = $PSBoundParameters[$k]
                if ($v -is [System.Management.Automation.SwitchParameter]) {
                    if ($v.IsPresent) { [void]$argParts.Add("-$k") }
                } else {
                    $sv = [string]$v
                    if ($sv -match '\s') { [void]$argParts.Add("-$k `"$sv`"") }
                    else { [void]$argParts.Add("-$k $sv") }
                }
            }
            $argTail = ($argParts -join ' ')
            $exe = [System.Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
            $exeLeaf = [System.IO.Path]::GetFileName($exe)
            if ($exeLeaf -match '^(?i)(powershell|pwsh)(\.exe)?$') {
                $psExe = Join-Path $env:SystemRoot "System32\WindowsPowerShell\v1.0\powershell.exe"
                $argLine = "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`""
                if ($argTail) { $argLine = "$argLine $argTail" }
                $proc = Start-Process $psExe -ArgumentList $argLine -Verb RunAs -PassThru -ErrorAction Stop
            } else {
                if ($argTail) {
                    $proc = Start-Process $exe -ArgumentList $argTail -Verb RunAs -PassThru -ErrorAction Stop
                } else {
                    $proc = Start-Process $exe -Verb RunAs -PassThru -ErrorAction Stop
                }
            }
            if ($proc) { exit }
        } catch {
            Write-Log "[WARN] Elevation failed: $($_.Exception.Message), continuing with limited privileges"
            Start-Sleep -Seconds 2
        }
    }
}
Request-Elevation
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { Write-Log "[WARN] Not running as admin, some data will be incomplete" }

# ---------- Progress bar ----------
Add-Type -AssemblyName System.Windows.Forms, System.Drawing -ErrorAction SilentlyContinue
$global:pf = $null; $global:pb = $null; $global:pl = $null
function Show-Progress {
    param([string]$T, [int]$P, [string]$S)
    if ($null -eq $global:pf) {
        $global:pf = New-Object System.Windows.Forms.Form
        $global:pf.Text = "应急取证采集 v5.4.0"
        $global:pf.Size = New-Object System.Drawing.Size(520, 150)
        $global:pf.StartPosition = "CenterScreen"
        $global:pf.FormBorderStyle = "FixedDialog"
        $global:pf.MaximizeBox = $false; $global:pf.TopMost = $true
        $global:pf.BackColor = [System.Drawing.Color]::FromArgb(30,30,30)
        $global:pl = New-Object System.Windows.Forms.Label
        $global:pl.Location = New-Object System.Drawing.Point(20,18)
        $global:pl.Size = New-Object System.Drawing.Size(470,35)
        $global:pl.ForeColor = [System.Drawing.Color]::White
        $global:pl.Font = New-Object System.Drawing.Font("Microsoft YaHei UI",10)
        $global:pf.Controls.Add($global:pl)
        $global:pb = New-Object System.Windows.Forms.ProgressBar
        $global:pb.Location = New-Object System.Drawing.Point(20,65)
        $global:pb.Size = New-Object System.Drawing.Size(470,30)
        $global:pb.Style = "Continuous"
        $global:pf.Controls.Add($global:pb)
        $global:pf.Show(); $global:pf.Refresh()
    }
    if ($T) { $global:pf.Text = $T }
    if ($S) { $global:pl.Text = $S }
    if ($P -ge 0) { $global:pb.Value = [Math]::Min($P,100) }
    [System.Windows.Forms.Application]::DoEvents()
}
function Close-Progress {
    if ($global:pf) { $global:pf.Close(); $global:pf = $null }
}

# ---------- Helper functions ----------
function IR-Run {
    param([string]$D, [string]$C, [string]$O)
    try {
        $r = & cmd /c $C 2>&1
        if ($r) { $r | Out-File $O -Encoding UTF8 } else { '(empty)' | Out-File $O -Encoding UTF8 }
        Write-Log "[OK] $D"
    } catch {
        "(Error: $($_.Exception.Message))" | Out-File $O -Encoding UTF8
        Write-Log "[FAIL] $D - $($_.Exception.Message)"
    }
}
function IR-Run-Timed {
    param([string]$D, [string]$C, [string]$O, [int]$TimeoutSec = 20)
    try {
        $job = Start-Job -ScriptBlock { param($cmd) & cmd /c $cmd 2>&1 } -ArgumentList $C -ErrorAction Stop
        if (Wait-Job $job -Timeout $TimeoutSec) {
            $r = Receive-Job $job
            Remove-Job $job
            if ($r) { $r | Out-File $O -Encoding UTF8 } else { '(empty)' | Out-File $O -Encoding UTF8 }
            Write-Log "[OK] $D"
        } else {
            Stop-Job $job -ErrorAction SilentlyContinue
            Remove-Job $job -Force -ErrorAction SilentlyContinue
            "(Timeout after ${TimeoutSec}s)" | Out-File $O -Encoding UTF8
            Write-Log "[TIMEOUT] $D - killed after ${TimeoutSec}s"
        }
    } catch {
        try { "(Error: $($_.Exception.Message))" | Out-File $O -Encoding UTF8 } catch {}
        Write-Log "[FAIL] $D - $($_.Exception.Message)"
    }
}
function IR-RegExport {
    param([string]$K, [string]$O)
    try {
        $r = reg.exe query "$K" /s 2>&1
        if ($LASTEXITCODE -ne 0 -or -not $r) { "(Access denied or missing)" | Out-File $O -Encoding UTF8; Write-Log "[REG DENY] $K" }
        else { $r | Out-File $O -Encoding UTF8; Write-Log "[REG] $K" }
    } catch {
        "(Access denied or missing)" | Out-File $O -Encoding UTF8
        Write-Log "[REG DENY] $K"
    }
}
function Export-IREventLog {
    param([string]$LogName, [string]$DestDir)
    $sn = $LogName -replace '[/\\]', '_'
    $dest = Join-Path $DestDir "$sn.evtx"
    $failFile = Join-Path $DestDir "$sn.FAILED.txt"
    try {
        $size = 0L
        $li = Get-WinEvent -ListLog $LogName -ErrorAction Stop
        if ($li) { $size = [long]$li.FileSize }
        $q = ""
        $truncated = $false
        if ($size -gt 1GB) {
            $q = " /q:*[System[TimeCreated[timediff(@SystemTime) <= 604800000]]]"
            $dest = Join-Path $DestDir "${sn}_last7d.evtx"
            $truncated = $true
        }
        $out = & cmd /c "wevtutil.exe epl `"$LogName`" `"$dest`"$q" 2>&1
        if (Test-Path $dest -PathType Leaf) {
            if ($truncated) { Write-Log "[TRUNC] $LogName last 7 days" }
            Write-Log "[OK] Event log: $LogName"
        } else {
            ($out | Out-String).Trim() | Out-File $failFile -Encoding UTF8
            Write-Log "[FAIL] Event log: $LogName - export produced no file"
        }
    } catch {
        "Export failed: $($_.Exception.Message)" | Out-File $failFile -Encoding UTF8
        Write-Log "[FAIL] Event log: $LogName - $($_.Exception.Message)"
    }
}

function Copy-BrowserArtifact {
    param([string]$Source, [string]$Dest, [string]$Label)
    try {
        Copy-Item $Source $Dest -Force -ErrorAction Stop
        Write-Log "[OK] Browser(deep): $Label"
        return "[OK] $Label"
    } catch {
        Write-Log "[SKIP] Browser(deep): $Label - locked"
        return "[SKIP] $Label - locked"
    }
}
function Copy-BrowserDb {
    param([string]$Source, [string]$Dest, [string]$Label)
    # 浏览器开着时被独占锁定：普通复制失败后用 esentutl 卷影/底层读取兜底。
    if (Test-Path -LiteralPath $Dest) { Remove-Item -LiteralPath $Dest -Force -ErrorAction SilentlyContinue }
    $null = Copy-LockedEseFile -Source $Source -Dest $Dest -Label $Label
    if (Test-Path -LiteralPath $Dest) {
        Write-Log "[OK] Browser(db): $Label"
        return "[OK] $Label"
    }
    Write-Log "[SKIP] Browser(db): $Label - locked"
    return "[SKIP] $Label - locked"
}
function Copy-BrowserDbSet {
    param([string]$DbPath, [string]$DestBase, [string]$Label)
    # 主库 + WAL + SHM 一起采：WAL 里是最新的访问记录。
    $results = @()
    foreach ($suffix in @("", "-wal", "-shm")) {
        $src = "$DbPath$suffix"
        if (-not (Test-Path -LiteralPath $src)) { continue }
        $dest = "$DestBase$suffix"
        $results += (Copy-BrowserDb -Source $src -Dest $dest -Label "$Label$suffix")
    }
    return $results
}

function Copy-LockedEseFile {
    param([string]$Source, [string]$Dest, [string]$Label)
    try {
        Copy-Item $Source $Dest -Force -ErrorAction Stop
        Write-Log "[OK] $Label copied"
        return
    } catch {
        Write-Log "[WARN] $Label Copy-Item failed: $($_.Exception.Message)"
    }
    $r1 = & esentutl.exe /y $Source /vss $Dest 2>&1
    if (Test-Path -LiteralPath $Dest) { Write-Log "[OK] $Label copied via esentutl /vss"; return }
    Write-Log "[WARN] $Label esentutl /vss failed: $($r1 | Out-String)"
    $r2 = & cmd.exe /c "esentutl /y `"$Source`" /d `"$Dest`"" 2>&1
    if (Test-Path -LiteralPath $Dest) { Write-Log "[OK] $Label copied via esentutl /y /d"; return }
    "locked copy failed: $($r2 | Out-String)" | Out-File "$Dest.LOCKED.txt" -Encoding UTF8
    Write-Log "[SKIP] $Label locked"
}

# ---------- Process name library ----------
$knownNames = @('DingTalk','WeChat','Weixin','WXWork','Chrome','msedge','firefox','svchost','explorer','lsass','winlogon','csrss','smss','taskmgr','spoolsv','services','rundll32','RuntimeBroker','SearchIndexer','sihost','taskhostw','ctfmon','notepad','winword','excel','powerpnt','outlook','OneDrive','Teams','Code','wps','wpscloudsvr','wpspdf','vmware-tray','vmtoolsd','VGAuthService','vm3dservice','YunMai','WeMeet','Zoom','conhost','dllhost','dwm','WmiPrvSE','MsMpEng','NisSrv','SecurityHealthService','QQ','QQMusic','QQPinyin','TIM','AliWork','opera','foxmail','XMind','PotPlayer','Bandizip','7zFM','WinRAR','Everything','Typora','Obsidian','Docker','python','java','node','git','FileZilla','Xshell','Xftp','Putty','Navicat','nginx','httpd','vpnui')
$knownNamesLower = @{}
$knownNames | ForEach-Object { $knownNamesLower[$_.ToLowerInvariant()] = $true }

# Anomaly patterns (single-quoted to avoid escaping)
$sq = @(
    @{regex='(?i)^(svch0st|scvhost|expl0rer|winlog0n|csrss0|taskmrg|lsasss|svchosts|sp00lsv|lsass0|smss0|win1ogon|winl0g0n|conh0st|dllh0st|dw0m)$';desc='System process name spoofing'},
    @{regex='(?i)^(svchost|lsass|winlogon|csrss|services|explorer).*(tmp|temp|old|bak|\d{2,})$';desc='System process name with suffix variant'},
    @{regex='SETUO|Setuo|setuo';desc='SETUP spelling variant'},
    @{regex='(?i)(DingTalk|WeChat|QQMusic|WXWork|Chrome|Firefox|Edge).*(64|86|32|Setup|Install|Update)$';desc='Known software name with suffix'}
)

function Compare-ProcessName {
    param([string]$BN, [int]$MD=3)
    $BN = [System.IO.Path]::GetFileNameWithoutExtension($BN)
    if ([string]::IsNullOrEmpty($BN)) { return $null }
    $bl = $BN.ToLowerInvariant()
    if ($knownNamesLower.Contains($bl)) { return $null }
    $r = @()
    foreach ($x in $sq) { if ($BN -match $x.regex) { $r += $x.desc + " ('$BN')" } }
    foreach ($o in $knownNames) {
        $ol = $o.ToLowerInvariant()
        $len1 = $bl.Length; $len2 = $ol.Length
        if ([Math]::Abs($len1 - $len2) -gt $MD+2) { continue }
        $maxLen = [Math]::Max($len1, $len2)
        $minLen = [Math]::Min($len1, $len2)
        $diff = 0
        for ($i=0; $i -lt $minLen; $i++) { if ($bl[$i] -ne $ol[$i]) { $diff++ } }
        $diff += ($maxLen - $minLen)
        if ($diff -le $MD -and $bl -ne $ol) {
            $r += "Suspected spoofing of '$o' (diff $diff chars)"
            break
        }
    }
    if ($r.Count -eq 0) { return $null } else { return ($r -join '; ') }
}

function Test-MicrosoftSigned {
    param([string]$FP)
    if ($FP -notlike "$env:WINDIR\*") { return $false }
    try { $s = Get-AuthenticodeSignature $FP -ErrorAction SilentlyContinue; return ($s -and $s.Status -eq 'Valid' -and $s.SignerCertificate.Subject -match 'Microsoft') } catch { return $false }
}

# ---------- Signature cache ----------
$sigCache = @{}
function Get-CachedSignature {
    param([string]$FilePath)
    if (-not $FilePath -or -not (Test-Path $FilePath)) { return $null }
    $fileInfo = Get-Item $FilePath -ErrorAction SilentlyContinue
    if (-not $fileInfo) { return $null }
    $cacheKey = "$FilePath|$($fileInfo.LastWriteTime.Ticks)"
    if ($sigCache.ContainsKey($cacheKey)) { return $sigCache[$cacheKey] }
    try {
        $sig = Get-AuthenticodeSignature -FilePath $FilePath -ErrorAction Stop
        $sigCache[$cacheKey] = $sig
        return $sig
    } catch {
        $sigCache[$cacheKey] = $null
        return $null
    }
}

# ---------- User directory cache ----------
$global:UserDirCache = $null
function Get-UserDirs {
    if ($global:UserDirCache) { return $global:UserDirCache }
    $userDirs = @()
    $drives = Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" -ErrorAction SilentlyContinue | ForEach-Object { $_.DeviceID }
    if (-not $drives) { $drives = @($env:SystemDrive) }
    foreach ($drive in $drives) {
        $usersPath = Join-Path $drive "Users"
        if (Test-Path $usersPath) {
            $allItems = Get-ChildItem -Path $usersPath -Directory -ErrorAction SilentlyContinue
            foreach ($user in $allItems) {
                if ($user.Name -match '^(Public|Default|All Users|.*\$$)' -or $user.Name -like '.*') { continue }
                $userDirs += @{
                    Path      = $user.FullName
                    Name      = $user.Name
                    Desktop   = Join-Path $user.FullName "Desktop"
                    Downloads = Join-Path $user.FullName "Downloads"
                    Temp      = Join-Path $user.FullName "AppData\Local\Temp"
                    AppDataLocal = Join-Path $user.FullName "AppData\Local"
                    AppDataRoaming = Join-Path $user.FullName "AppData\Roaming"
                }
            }
        } else {
            $userDirs += @{
                Path      = $drive
                Name      = ("DRV_" + $drive.Replace(":", ""))
                Desktop   = $drive
                Downloads = $drive
                Temp      = $drive
                AppDataLocal = $drive
                AppDataRoaming = $drive
            }
        }
    }
    $global:UserDirCache = $userDirs
    return $userDirs
}

# ---------- Depth-limited Get-ChildItem (PS 4.0 compat) ----------
function Get-ChildItemDepth {
    param(
        [string]$Path,
        [int]$Depth = 5,
        [string]$Filter,
        [switch]$File,
        [switch]$Recurse
    )
    # 始终对目录递归下钻，避免带 -Filter 时过滤器把子目录一并过滤掉导致无法深入子文件夹；
    # 过滤器只作用于最终输出的条目，不作用于遍历过程。
    $stack = New-Object System.Collections.Stack
    $stack.Push(@{Path=$Path; CurrentDepth=0})
    while ($stack.Count -gt 0) {
        $item = $stack.Pop()
        $currentPath = $item.Path
        $currentDepth = $item.CurrentDepth
        $children = @(Get-ChildItem -Path $currentPath -ErrorAction SilentlyContinue)
        foreach ($child in $children) {
            if ($child.PSIsContainer) {
                if (-not $File -and $currentDepth -lt $Depth) {
                    if (-not $Filter -or $child.Name -like $Filter) { $child }
                }
                if ($currentDepth -lt $Depth) {
                    $stack.Push(@{Path=$child.FullName; CurrentDepth=($currentDepth+1)})
                }
            } else {
                if (-not $Filter -or $child.Name -like $Filter) { $child }
            }
        }
    }
}

# ---------- RWX Memory Scanner ----------
function Scan-RWX {
    Write-Log "[MEM] Scanning RWX memory regions..."
    $V = "$DIR\1_volatile"
    $memType = @'
using System;
using System.Runtime.InteropServices;
using System.Text;
public class MemoryScanner {
    [DllImport("kernel32.dll")]
    public static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, int dwProcessId);
    [DllImport("kernel32.dll")]
    public static extern int VirtualQueryEx(IntPtr hProcess, IntPtr lpAddress, out MEMORY_BASIC_INFORMATION lpBuffer, int dwLength);
    [DllImport("kernel32.dll")]
    public static extern bool CloseHandle(IntPtr hObject);
    [DllImport("psapi.dll")]
    public static extern uint GetModuleFileNameEx(IntPtr hProcess, IntPtr hModule, StringBuilder lpFilename, int nSize);
    [StructLayout(LayoutKind.Sequential)]
    public struct MEMORY_BASIC_INFORMATION {
        public IntPtr BaseAddress; public IntPtr AllocationBase; public uint AllocationProtect;
        public IntPtr RegionSize; public uint State; public uint Protect; public uint Type;
    }
    public static string ScanProcessMemory(int pid, string processName) {
        IntPtr hProcess = OpenProcess(0x0400 | 0x0010, false, pid);
        if (hProcess == IntPtr.Zero) return null;
        StringBuilder sb = new StringBuilder();
        IntPtr addr = IntPtr.Zero;
        while (true) {
            MEMORY_BASIC_INFORMATION mbi;
            int ret = VirtualQueryEx(hProcess, addr, out mbi, Marshal.SizeOf(typeof(MEMORY_BASIC_INFORMATION)));
            if (ret == 0) break;
            long regionSize = mbi.RegionSize.ToInt64();
            if (regionSize <= 0) break;
            if (pid == 4 || pid == 0) { addr = new IntPtr(addr.ToInt64() + regionSize); continue; }
            if (mbi.State == 0x1000 && mbi.Protect == 0x40) {
                string moduleName = "";
                StringBuilder modSb = new StringBuilder(260);
                if (GetModuleFileNameEx(hProcess, mbi.AllocationBase, modSb, 260) > 0) { moduleName = modSb.ToString(); }
                string protFlags = "";
                if ((mbi.Protect & 0x10) != 0) protFlags += "PAGE_EXECUTE|";
                if ((mbi.Protect & 0x20) != 0) protFlags += "PAGE_EXECUTE_READ|";
                if ((mbi.Protect & 0x40) != 0) protFlags += "PAGE_EXECUTE_READWRITE|";
                if ((mbi.Protect & 0x80) != 0) protFlags += "PAGE_EXECUTE_WRITECOPY|";
                if ((mbi.Protect & 0x100) != 0) protFlags += "PAGE_GUARD|";
                if ((mbi.Protect & 0x200) != 0) protFlags += "PAGE_NOCACHE|";
                if ((mbi.Protect & 0x400) != 0) protFlags += "PAGE_WRITECOMBINE|";
                if (protFlags.Length > 0) protFlags = protFlags.TrimEnd('|');
                string typeStr = mbi.Type == 0x1000000 ? "MEM_IMAGE" : (mbi.Type == 0x20000 ? "MEM_PRIVATE" : (mbi.Type == 0x40000 ? "MEM_MAPPED" : "0x" + mbi.Type.ToString("X")));
                sb.AppendLine(pid + "," + processName + ",0x" + addr.ToInt64().ToString("X") + "," + (regionSize / 1024) + "," + protFlags + ",0x" + mbi.State.ToString("X") + "," + typeStr + "," + moduleName);
            }
            addr = new IntPtr(addr.ToInt64() + regionSize);
            if (addr.ToInt64() <= 0) break;
        }
        CloseHandle(hProcess);
        if (sb.Length > 0) return sb.ToString();
        return null;
    }
}
'@
    $results = @()
    $rwxFailed = $false
    $rwxReason = ""
    $skipProcesses = @("System", "System Idle Process", "Registry", "Memory Compression")
    $job = $null
    try {
        $job = Start-Job -ScriptBlock {
            param($skip, $typeDef)
            try { Add-Type -TypeDefinition $typeDef -ErrorAction Stop } catch { throw }
            $out = @()
            Get-Process | Where-Object { $_.Id -gt 4 -and $skip -notcontains $_.ProcessName } | ForEach-Object {
                try {
                    $result = [MemoryScanner]::ScanProcessMemory($_.Id, $_.ProcessName)
                    if ($result) {
                        $out += $result -split "`r?`n" | Where-Object { $_ -ne "" }
                    }
                } catch { }
            }
            return $out
        } -ArgumentList $skipProcesses, $memType -ErrorAction Stop
    } catch {
        $rwxFailed = $true
        $rwxReason = "job start failed: $($_.Exception.Message)"
    }
    if (-not $rwxFailed) {
        if ($job -and (Wait-Job $job -Timeout 60)) {
            if ($job.State -eq 'Failed') {
                $rwxFailed = $true
                $jobErr = ""
                try { $jobErr = ($job.ChildJobs | ForEach-Object { $_.JobStateInfo.Reason }) -join '; ' } catch { $jobErr = "" }
                if (-not $jobErr) { $jobErr = "job failed" }
                $rwxReason = $jobErr
                $results = $null
            } else {
                $results = Receive-Job $job
            }
            Remove-Job $job -Force -ErrorAction SilentlyContinue
        } else {
            $rwxFailed = $true
            $rwxReason = "timeout after 60s"
            if ($job) {
                Stop-Job $job -ErrorAction SilentlyContinue
                Remove-Job $job -Force -ErrorAction SilentlyContinue
            }
        }
    }
    "PID,ProcessName,BaseAddress,SizeKB,Protect,State,Type,ModuleName" | Out-File "$V\process_modules.csv" -Encoding UTF8
    if ($rwxFailed -or ($null -eq $results -and $rwxFailed)) {
        "ERROR,$rwxReason,,,,,,," | Out-File "$V\process_modules.csv" -Encoding UTF8 -Append
        Write-Log "[FAIL] RWX scan failed/timeout: $rwxReason"
    } elseif ($results -and @($results).Count -gt 0) {
        $results | ForEach-Object { $_ | Out-File "$V\process_modules.csv" -Encoding UTF8 -Append }
        $totalRwx = @($results).Count
        Write-Log "[MEM] RWX alerts: $totalRwx suspicious regions"
        $results | Select-Object -First 20 | ForEach-Object {
            $parts = $_.Split(",")
            if ($parts.Count -ge 4) {
                Write-Log "[!] RWX: $($parts[1]) PID=$($parts[0]) Base=$($parts[2]) Size=$($parts[3])KB"
            }
        }
        if (@($results).Count -gt 20) { Write-Log "[!] ... total $(@($results).Count) entries, truncated" }
    } else {
        Write-Log "[MEM] No RWX memory regions found"
    }
    Flush-Log
}

# ---------- Targeted collection (v5.3) ----------
function Invoke-TargetedCollection {
    param(
        [string]$TargetName,
        [string]$OutRoot,
        [string]$TargetsDir
    )
    $name = ([string]$TargetName).Trim()
    if (-not $name) { return }
    $safeName = $name -replace '[^\w\-.]', '_'
    $extraDir = Join-Path (Join-Path $OutRoot "9_extra") $safeName
    New-Item -ItemType Directory -Force -Path $extraDir | Out-Null
    New-Item -ItemType Directory -Force -Path (Join-Path $extraDir "files") | Out-Null

    $rule = $null
    $ruleFile = ""
    $candidate = Join-Path $TargetsDir "$name.json"
    if (-not (Test-Path $candidate) -and $env:TEMP) {
        $candidate = Join-Path $env:TEMP "$name.json"
    }
    if (Test-Path $candidate) {
        $ruleFile = $candidate
        try { $rule = Get-Content $ruleFile -Raw -Encoding UTF8 | ConvertFrom-Json }
        catch { Write-Log "[WARN] 定向规则解析失败: $ruleFile - $($_.Exception.Message)" }
    } else {
        Write-Log "[INFO] 未找到规则文件 $name.json，使用通用兜底采集"
    }

    $keyword = if ($rule -and $rule.keyword) { [string]$rule.keyword } else { $name }
    $procNames = @(); if ($rule -and $rule.process_names) { $procNames = @($rule.process_names) }
    $svcNames = @(); if ($rule -and $rule.service_names) { $svcNames = @($rule.service_names) }
    $regKeys = @(); if ($rule -and $rule.registry_keys) { $regKeys = @($rule.registry_keys) }
    $searchRoots = @(); if ($rule -and $rule.search_roots) { $searchRoots = @($rule.search_roots) }
    $depth = 4; if ($rule -and $rule.search_depth) { $depth = [int]$rule.search_depth }
    $maxFiles = 200; if ($rule -and $rule.max_files) { $maxFiles = [int]$rule.max_files }
    $hashOnly = @('*.state','*.key','*.pem','*.pfx','*.conf','*.config','*.json','*.db','*.sqlite','*.sqlite3','*.log','*.bak')
    if ($rule -and $rule.hash_only_paths) { $hashOnly = @($rule.hash_only_paths) }
    $copyExts = @('.exe','.dll','.sys','.msi','.bat','.cmd','.ps1','.vbs','.js','.jar','.py')
    if ($rule -and $rule.copy_extensions) { $copyExts = @($rule.copy_extensions) }

    # --- Processes ---
    $procs = New-Object System.Collections.ArrayList
    $seenPids = @{}
    $procTreeAll = Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Select-Object ProcessId, Name, CommandLine, ExecutablePath
    if (-not $procTreeAll) {
        $procTreeAll = Get-WmiObject Win32_Process -ErrorAction SilentlyContinue | Select-Object ProcessId, Name, CommandLine, ExecutablePath
    }
    foreach ($p in @($procTreeAll)) {
        $hit = $false
        if ($p.Name -like "*$keyword*" -or $p.ExecutablePath -like "*$keyword*" -or $p.CommandLine -like "*$keyword*") { $hit = $true }
        if (-not $hit) {
            foreach ($pn in $procNames) {
                $base = ([string]$pn).Trim('*')
                if ($p.Name -eq $pn -or $p.Name -like $pn -or ($base -and $p.Name -like "$base*")) { $hit = $true; break }
            }
        }
        if ($hit) {
            [void]$procs.Add($p)
            $seenPids[[int]$p.ProcessId] = $true
        }
    }
    foreach ($pn in $procNames) {
        $gpName = ([string]$pn).Trim('*')
        if (-not $gpName) { continue }
        foreach ($p in @(Get-Process -Name $gpName -ErrorAction SilentlyContinue)) {
            if ($seenPids.ContainsKey([int]$p.Id)) { continue }
            $cmd = ""
            try { $cmd = (Get-CimInstance Win32_Process -Filter "ProcessId=$($p.Id)" -ErrorAction Stop).CommandLine } catch {
                try { $cmd = (Get-WmiObject Win32_Process -Filter "ProcessId=$($p.Id)" -ErrorAction Stop).CommandLine } catch { $cmd = "" }
            }
            [void]$procs.Add([PSCustomObject]@{ProcessId=$p.Id; Name=$p.ProcessName; CommandLine=$cmd; ExecutablePath=$p.Path})
        }
    }
    $procRows = @($procs | ForEach-Object {
        $hash = try { (Get-FileHash $_.ExecutablePath -Algorithm SHA256 -ErrorAction Stop).Hash } catch { "" }
        [PSCustomObject]@{PID=$_.ProcessId; Name=$_.Name; Path=$_.ExecutablePath; CommandLine=$_.CommandLine; SHA256=$hash}
    } | Sort-Object PID -Unique)
    if ($procRows.Count -gt 0) { $procRows | Export-Csv "$extraDir\processes.csv" -NoTypeInformation -Encoding UTF8 }
    else { "[NONE] 未发现匹配进程" | Out-File "$extraDir\processes.csv" -Encoding UTF8 }

    # --- Services ---
    $svcPathMap = @{}
    $w32svc = Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | Select-Object Name, PathName
    if (-not $w32svc) { $w32svc = Get-WmiObject Win32_Service -ErrorAction SilentlyContinue | Select-Object Name, PathName }
    foreach ($ws in @($w32svc)) { if ($ws.Name) { $svcPathMap[[string]$ws.Name] = [string]$ws.PathName } }
    $svcRows = New-Object System.Collections.ArrayList
    foreach ($sn in $svcNames) {
        foreach ($s in @(Get-Service -Name $sn -ErrorAction SilentlyContinue)) {
            $pnv = ""
            if ($svcPathMap.ContainsKey([string]$s.Name)) { $pnv = $svcPathMap[[string]$s.Name] }
            [void]$svcRows.Add([PSCustomObject]@{Name=$s.Name; DisplayName=$s.DisplayName; Status=$s.Status; StartType=$s.StartType; PathName=$pnv})
        }
    }
    foreach ($s in @(Get-Service -ErrorAction SilentlyContinue | Where-Object { $_.Name -like "*$keyword*" -or $_.DisplayName -like "*$keyword*" })) {
        $dup = @($svcRows | Where-Object { $_.Name -eq $s.Name }).Count -gt 0
        if (-not $dup) {
            $pnv = ""
            if ($svcPathMap.ContainsKey([string]$s.Name)) { $pnv = $svcPathMap[[string]$s.Name] }
            [void]$svcRows.Add([PSCustomObject]@{Name=$s.Name; DisplayName=$s.DisplayName; Status=$s.Status; StartType=$s.StartType; PathName=$pnv})
        }
    }
    if ($svcRows.Count -gt 0) { $svcRows | Export-Csv "$extraDir\services.csv" -NoTypeInformation -Encoding UTF8 }
    else { "[NONE] 未发现匹配服务" | Out-File "$extraDir\services.csv" -Encoding UTF8 }

    # --- Installed software ---
    $installed = @()
    foreach ($regBase in @("HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*","HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*","HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*")) {
        $installed += @(Get-ItemProperty $regBase -ErrorAction SilentlyContinue | Where-Object {
            $_.DisplayName -and ($_.DisplayName -like "*$keyword*" -or $_.Publisher -like "*$keyword*")
        } | Select-Object DisplayName, DisplayVersion, Publisher, InstallDate, InstallLocation)
    }
    $installed = @($installed | Sort-Object DisplayName -Unique)
    if ($installed.Count -gt 0) { $installed | Export-Csv "$extraDir\installed.csv" -NoTypeInformation -Encoding UTF8 }
    else { "[NONE] 未发现匹配安装软件" | Out-File "$extraDir\installed.csv" -Encoding UTF8 }

    # --- Registry ---
    $regCount = 0
    $ri = 0
    foreach ($k in $regKeys) {
        $ri++
        $safeKey = $k -replace '[^\w]', '_'
        $r = reg.exe query $k /s 2>&1
        if ($LASTEXITCODE -eq 0 -and $r) {
            $r | Out-File "$extraDir\registry_${ri}_${safeKey}.txt" -Encoding UTF8
            $regCount++
        } else {
            "(Access denied or missing): $k" | Out-File "$extraDir\registry_${ri}_${safeKey}.txt" -Encoding UTF8
        }
    }

    # --- File search ---
    $roots = @()
    foreach ($r0 in $searchRoots) {
        if (-not $r0) { continue }
        $rp = [Environment]::ExpandEnvironmentVariables($r0)
        if ($rp -and (Test-Path $rp)) { $roots += $rp }
    }
    if ($roots.Count -eq 0) {
        foreach ($r0 in @($env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramData, $env:LOCALAPPDATA, $env:APPDATA)) {
            if ($r0 -and (Test-Path $r0)) { $roots += $r0 }
        }
        foreach ($ud in @(Get-UserDirs)) {
            foreach ($r0 in @($ud.AppDataLocal, $ud.AppDataRoaming)) { if ($r0 -and (Test-Path $r0)) { $roots += $r0 } }
        }
    }
    $roots = @($roots | Select-Object -Unique)

    $fileRows = New-Object System.Collections.ArrayList
    $copiedCount = 0
    foreach ($root in $roots) {
        if ($fileRows.Count -ge $maxFiles) { break }
        $remaining = $maxFiles - $fileRows.Count
        $candidates = Get-ChildItemDepth -Path $root -Depth $depth -File |
            Where-Object { $_.FullName -match [regex]::Escape($keyword) } |
            Select-Object -First $remaining
        foreach ($f in $candidates) {
            if ($fileRows.Count -ge $maxFiles) { break }
            $isHashOnly = $false
            foreach ($pat in $hashOnly) { if ($f.Name -like $pat -or $f.FullName -like $pat) { $isHashOnly = $true; break } }
            $hash = try { (Get-FileHash $f.FullName -Algorithm SHA256 -ErrorAction Stop).Hash } catch { "" }
            [void]$fileRows.Add([PSCustomObject]@{
                FullName=$f.FullName; Name=$f.Name; Length=$f.Length
                LastWriteTime=$f.LastWriteTime; CreationTime=$f.CreationTime
                SHA256=$hash; HashOnly=if($isHashOnly){'Yes'}else{'No'}
            })
            if (-not $isHashOnly -and $copyExts -contains $f.Extension.ToLower()) {
                $destName = ("{0:D4}_{1}" -f ($fileRows.Count - 1), ($f.Name -replace '[^\w.\-]', '_'))
                $dest = Join-Path (Join-Path $extraDir "files") $destName
                try { Copy-Item $f.FullName $dest -Force -ErrorAction Stop; $copiedCount++ } catch {}
            }
        }
    }
    if ($fileRows.Count -gt 0) { $fileRows | Export-Csv "$extraDir\files.csv" -NoTypeInformation -Encoding UTF8 }
    else { "[NONE] 未发现匹配文件" | Out-File "$extraDir\files.csv" -Encoding UTF8 }

    # --- Summary ---
    $notCopied = $fileRows.Count - $copiedCount
    @(
        "定向采集目标: $name"
        "规则文件: $(if($ruleFile){$ruleFile}else{'无（通用兜底）'})"
        "生成时间: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"
        "进程: $($procRows.Count) | 服务: $($svcRows.Count) | 安装软件: $($installed.Count)"
        "文件: $($fileRows.Count) 个（复制 $copiedCount，仅哈希/元数据 $notCopied）| 注册表键: $($regKeys.Count)（成功 $regCount）"
        ""
        "敏感文件默认仅记录 SHA256/元数据，不复制原始内容。"
    ) | Out-File "$extraDir\summary.txt" -Encoding UTF8

    $m9files = Get-ChildItem $extraDir -Recurse -File -ErrorAction SilentlyContinue
    $m9notes = @()
    if (-not $ruleFile) { $m9notes += "未找到规则，已使用关键词兜底" }
    Add-StageResult -ModuleId "9" -Name "Targeted: $name" -Dir $extraDir -Notes $m9notes -ExpectOutput
    Write-Log "[OK] 定向采集 '$name': 进程 $($procRows.Count), 服务 $($svcRows.Count), 文件 $($fileRows.Count), 复制 $copiedCount"
}

# ===== Main =====
try {
    $fmt = "yyyy-MM-dd HH:mm:ss"
    Show-Progress -T "应急取证采集 v5.4.0" -P 0 -S "正在初始化..."
    Write-Log "[=== Collection started $(Get-Date -Format $fmt) ===]"
    Write-Log "Host: $HOSTNAME | PS: $($PSVersionTable.PSVersion)"
     $DeepForensic = $true
     Write-Log "Mode: full-depth=always IncludeSensitive=$IncludeSensitive SkipFileScan=$SkipFileScan IncludeSystemDirs=$IncludeSystemDirs ScanDepth=$ScanDepth CaptureDeletedProcessMemory=$CaptureDeletedProcessMemory RecoverClearedLogs=$RecoverClearedLogs"

    New-Item -ItemType Directory -Force -Path $BASE | Out-Null
    @("$DIR\1_volatile","$DIR\2_accounts","$DIR\3_persistence",
      "$DIR\3_persistence\com_hijack","$DIR\3_persistence\dll_hijack",
      "$DIR\5_filesystem","$DIR\5_filesystem\ransomware_vss",
      "$DIR\6_logs","$DIR\6_logs\extended","$DIR\7_web","$DIR\browser_artifacts","$DIR\0_offline") | ForEach-Object { New-Item -ItemType Directory -Force -Path $_ | Out-Null }

    $moduleStatus = New-Object System.Collections.ArrayList
    function Add-ModuleStatus {
        param([string]$ModuleId, [string]$Name, [string]$Status, [string]$Error, [int]$FileCount, [long]$TotalBytes)
        [void]$moduleStatus.Add(@{ module_id=$ModuleId; name=$Name; status=$Status; error=if($Error){$Error}else{""}; file_count=$FileCount; total_bytes=$TotalBytes })
    }
    function Add-StageResult {
        param(
            [string]$ModuleId,
            [string]$Name,
            [string]$Dir,
            [string[]]$Notes,
            [switch]$ExpectOutput
        )
        $files = @(Get-ChildItem $Dir -Recurse -File -ErrorAction SilentlyContinue)
        $reasons = New-Object System.Collections.ArrayList
        foreach ($n in @($Notes)) { if ($n) { [void]$reasons.Add([string]$n) } }
        $failedNames = @($files | Where-Object { $_.Name -like "*.FAILED.txt" } | Select-Object -ExpandProperty Name)
        foreach ($fn in $failedNames) { [void]$reasons.Add($fn) }
        foreach ($f in $files) {
            if ($f.Name -like "*.FAILED.txt") { continue }
            if ($f.Length -gt 2MB) { continue }
             try {
                 $head = Get-Content -LiteralPath $f.FullName -TotalCount 8 -ErrorAction Stop
                 $blob = (($head | Select-Object -First 8) -join " ")
                 if ($blob.Length -gt 200) { $blob = $blob.Substring(0, 200) }
                 if ($blob -match '^\[(ERROR|FAIL)\]|^\(Error:|^\(Timeout') {
                     $one = ($blob -replace '\s+', ' ').Trim()
                     if ($one.Length -gt 160) { $one = $one.Substring(0, 160) }
                     [void]$reasons.Add("$($f.Name): $one")
                 }
             } catch {}
        }
        $status = "ok"
        $err = ""
        if ($ExpectOutput -and $files.Count -eq 0) {
            $status = "failed"
            $err = "no output files"
        } elseif ($reasons.Count -gt 0) {
            $status = "partial"
            $top = @($reasons | Select-Object -First 3)
            $err = ($top -join "; ")
        }
        $sumBytes = 0L
        if ($files.Count -gt 0) {
            $measured = ($files | Measure-Object -Property Length -Sum).Sum
            if ($measured) { $sumBytes = [long]$measured }
        }
        Add-ModuleStatus -ModuleId $ModuleId -Name $Name -Status $status -Error $err -FileCount $files.Count -TotalBytes $sumBytes
    }
    $TEMP_SNAP = Join-Path $DIR "temp_mei_before.csv"
    Get-ChildItem "$env:TEMP\_MEI*" -Directory -ErrorAction SilentlyContinue | ForEach-Object {
        [PSCustomObject]@{ FullName = $_.FullName; LastWrite = $_.LastWriteTime; Created = $_.CreationTime }
    } | Export-Csv $TEMP_SNAP -NoTypeInformation -Encoding UTF8
    Write-Log "[OK] TEMP_MEI packer snapshot"

    # ===== 1. Volatile data =====
    Show-Progress -P 2 -S "[1/9] 网络连接..."
    $V = "$DIR\1_volatile"
    IR-Run "netstat-ano" "netstat.exe -ano" "$V\netstat_ano.txt"
    IR-Run "netstat-anob" "netstat.exe -ano -b" "$V\netstat_anob.txt"
    IR-Run "route" "route.exe print" "$V\route.txt"
    IR-Run "arp" "arp.exe -a" "$V\arp.txt"
    IR-Run "ipconfig" "ipconfig.exe /all" "$V\ipconfig.txt"
    IR-Run "dns" "ipconfig.exe /displaydns" "$V\dns_cache.txt"
    IR-Run "firewall" "netsh.exe advfirewall show allprofiles" "$V\firewall.txt"
    IR-Run "hosts" "cmd.exe /c type $env:SystemRoot\System32\drivers\etc\hosts" "$V\hosts.txt"
    IR-Run "net-use" "net.exe use" "$V\net_use.txt"
    IR-Run "net-session" "net.exe session" "$V\net_sessions.txt"
    IR-Run-Timed "net-view" "net.exe view /all" "$V\net_view.txt" -TimeoutSec 20
    IR-Run "net-share" "net.exe share" "$V\net_share.txt"
    IR-Run "sessions" "qwinsta.exe" "$V\sessions.txt"

    Show-Progress -P 6 -S "[1/9] 进程列表..."
    IR-Run "tasklist" "tasklist.exe /v /fo csv" "$V\tasklist.csv"
    IR-Run "tasklist-svc" "tasklist.exe /svc" "$V\tasklist_svc.txt"
    $procTree = Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Select-Object ProcessId, ParentProcessId, Name, CommandLine, ExecutablePath
     if ($procTree) { $procTree | Export-Csv "$V\process_tree.csv" -NoTypeInformation -Encoding UTF8 }
 
     if ($CaptureDeletedProcessMemory) {
         Show-Progress -P 8 -S "[1/9] 提取进程内存..."
         $memDir = Join-Path $DIR "8_memory\process_dumps"
         New-Item -ItemType Directory -Force -Path $memDir | Out-Null
         $memRows = New-Object System.Collections.ArrayList
         $excluded = @('System','Registry','Secure System','Memory Compression','Idle','System Idle Process')  # 仅排除空闲/内核进程；svchost/lsass 等注入高发进程保留
         $candidates = @($procTree | Where-Object { $_.ProcessId -gt 4 -and $_.Name -and ($excluded -notcontains $_.Name) })
         foreach ($proc in $candidates) {
             $image = [string]$proc.ExecutablePath
             $deleted = [string]((-not $image) -or (-not (Test-Path -LiteralPath $image)))
             $safe = ($proc.Name -replace '[^\w.-]', '_')
             $dest = Join-Path $memDir ("{0}_{1}.dmp" -f $proc.ProcessId, $safe)
             $state = "captured"
             $detail = ""
             try {
                 if (-not ("IRDumpNative" -as [type])) {
                     Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class IRDumpNative {
  [DllImport("dbghelp.dll", SetLastError=true)]
  public static extern bool MiniDumpWriteDump(IntPtr process, uint processId, IntPtr file, uint dumpType, IntPtr exceptionParam, IntPtr userStreamParam, IntPtr callbackParam);
  [DllImport("kernel32.dll", SetLastError=true)]
  public static extern IntPtr OpenProcess(uint access, bool inheritHandle, uint processId);
  [DllImport("kernel32.dll", SetLastError=true)]
  public static extern bool CloseHandle(IntPtr handle);
}
"@
                 }
                  # 直接申请 VM_READ 权限，比 Get-Process.Handle 更可靠
                  $hProc = [IRDumpNative]::OpenProcess(0x0410, $false, [uint32]$live.Id)
                  if ($hProc -eq [IntPtr]::Zero) { throw ("OpenProcess failed: " + [Runtime.InteropServices.Marshal]::GetLastWin32Error()) }
                 $fs = [IO.File]::Create($dest)
                 try {
                     $ok = [IRDumpNative]::MiniDumpWriteDump($hProc, [uint32]$live.Id, $fs.SafeFileHandle.DangerousGetHandle(), 2, [IntPtr]::Zero, [IntPtr]::Zero, [IntPtr]::Zero)
                     if (-not $ok) { throw ("MiniDumpWriteDump failed: " + [Runtime.InteropServices.Marshal]::GetLastWin32Error()) }
                 } finally { $fs.Close(); [void][IRDumpNative]::CloseHandle($hProc) }
             } catch {
                 $state = "failed"
                 $detail = $_.Exception.Message
                 Set-Content "$dest.FAILED.txt" $detail -Encoding UTF8
             }
             [void]$memRows.Add([PSCustomObject]@{PID=$proc.ProcessId; Name=$proc.Name; Image=$image; ImageDeleted=$deleted; CommandLine=$proc.CommandLine; State=$state; Detail=$detail})
         }
         if ($memRows.Count -eq 0) { [void]$memRows.Add([PSCustomObject]@{PID=''; Name=''; Image=''; ImageDeleted=''; CommandLine=''; State='none'; Detail='No eligible user process'}) }
         $memRows | Export-Csv (Join-Path $memDir "process_dumps.csv") -NoTypeInformation -Encoding UTF8
         $memOk = @($memRows | Where-Object { $_.State -eq "captured" }).Count
         $memFail = @($memRows | Where-Object { $_.State -eq "failed" }).Count
         Add-StageResult -ModuleId "8_memory" -Name "Process Memory Dumps" -Dir $memDir -Notes @("captured=$memOk failed=$memFail total=$($memRows.Count)") -ExpectOutput
         if ($memFail -gt 0) {
             $idx = $moduleStatus.Count - 1
             if ($idx -ge 0 -and $moduleStatus[$idx].module_id -eq "8_memory") {
                 $moduleStatus[$idx].status = "partial"
                 $moduleStatus[$idx].error = "failed dumps: $memFail"
             }
         }
         Write-Log "[OK] Process memory dumps: captured=$memOk failed=$memFail"

     }

    # --- netstat delayed comparison ---
    Start-Sleep -Seconds 30
    $NET2 = Join-Path $DIR "netstat_ano_delayed.txt"
    $NET2b = Join-Path $DIR "netstat_anob_delayed.txt"
    try { netstat -ano 2>&1 | Out-File $NET2 -Encoding UTF8; Write-Log "[OK] delayed netstat (ano)" } catch { Write-Log "[FAIL] delayed netstat (ano)" }
    try { netstat -anob 2>&1 | Out-File $NET2b -Encoding UTF8; Write-Log "[OK] delayed netstat (anob)" } catch { Write-Log "[FAIL] delayed netstat (anob)" }
    try {
        $beforeLines = Get-Content (Join-Path $DIR "1_volatile\netstat_ano.txt") -Encoding UTF8 -ErrorAction SilentlyContinue
        $afterLines = Get-Content $NET2 -Encoding UTF8 -ErrorAction SilentlyContinue
        if ($beforeLines -and $afterLines) {
            $newConn = $afterLines | Where-Object { $_ -and $_ -notin $beforeLines }
            if ($newConn) { $newConn | Out-File (Join-Path $DIR "netstat_new_connections.txt") -Encoding UTF8; Write-Log "[ALERT] Found $($newConn.Count) new connections" }
            else { Write-Log "[OK] No connection changes" }
        }
    } catch { Write-Log "[INFO] Connection comparison failed" }
    Write-Log "[OK] Network delayed comparison done"

    # --- Digital signature ---
    Show-Progress -P 10 -S "[1/9] 数字签名验证..."
    $sr = @(); $stTotal = 0; $stValid = 0; $stUnsigned = 0
    Get-Process | Where-Object { $_.Path } | ForEach-Object {
        try {
            $sig = Get-CachedSignature $_.Path
            $stTotal++
            $c = if ($sig) { $sig.SignerCertificate } else { $null }
            $tc = if ($sig) { $sig.TimeStamperCertificate } else { $null }
            $fv = ''
            try {
                $fi = Get-Item -LiteralPath $_.Path -ErrorAction Stop
                if ($fi -and $fi.VersionInfo) { $fv = [string]$fi.VersionInfo.FileVersion }
            } catch { $fv = '' }
            $sr += [PSCustomObject]@{
                PID=$_.Id; ProcessName=$_.ProcessName; FilePath=$_.Path
                FileVersion=if($fv){$fv}else{''}
                SignerSubject=if($c){($c.Subject -replace "`r?`n",' ').Trim()}else{''}
                SignerCN=if($c){$c.GetNameInfo('SimpleName',$false)}else{''}
                SignatureStatus=if($sig){$sig.Status}else{'NoSignature'}
                TimeStamper=if($tc){($tc.Subject -replace "`r?`n",' ').Trim()}else{''}
                IsOSBinary=($_.Path -like "$env:WINDIR\*")
            }
            if ($sig -and $sig.Status -eq 'Valid') { $stValid++ } else { $stUnsigned++ }
        } catch { Write-Log "[WARN] Signature failed: $($_.Path)" }
    }
    $sr | Export-Csv "$V\process_authenticode.csv" -NoTypeInformation -Encoding UTF8
    Write-Log "[OK] Signature: total $stTotal, valid $stValid, unsigned $stUnsigned"

    # --- Process name anomalies ---
    Show-Progress -P 13 -S "[1/9] 进程名异常检测..."
    $ar = @()
    Get-Process | Where-Object { $_.Path } | ForEach-Object {
        $b = [System.IO.Path]::GetFileNameWithoutExtension($_.Path)
        $is = @()
        foreach ($x in $sq) { if ($b -match $x.regex) { $is += $x.desc + " ('$b')" } }
        if (-not (Test-MicrosoftSigned $_.Path)) {
            $matched = Compare-ProcessName -BN $b
            if ($matched) { $is += $matched }
        }
        if ($_.Path -match '\\Temp\\|\\AppData\\Local\\Temp\\|\\Downloads\\' -and $_.Path -notmatch '\\Microsoft\\') {
            $is += "Executed from temp directory"
        }
        if ($is.Count -gt 0) { $ar += [PSCustomObject]@{PID=$_.Id; ProcessName=$_.ProcessName; FilePath=$_.Path; Anomalies=$is -join '; '} }
    }
    $ar | Export-Csv "$V\process_name_anomalies.csv" -NoTypeInformation -Encoding UTF8
    Write-Log "[OK] Process name anomalies: $($ar.Count) entries"

    # --- Packer detection ---
    $PACK = Join-Path $DIR "process_packer_detect.csv"
    $packerEntries = @()
    $meiDirs = Get-ChildItem "$env:TEMP\_MEI*" -Directory -ErrorAction SilentlyContinue
    foreach ($md in $meiDirs) {
        $meiFiles = Get-ChildItem $md.FullName -File -ErrorAction SilentlyContinue
        $hasPyArmor = ($meiFiles | Where-Object { $_.Name -match "pyarmor|pytransform" }) -ne $null
        $hasPython = ($meiFiles | Where-Object { $_.Name -match "python3" }) -ne $null
        $packerEntries += [PSCustomObject]@{
            PID = "N/A"
            ProcessName = ("<TEMP_MEI> " + $md.Name)
            Path = $md.FullName
            PackerType = "PyInstaller"
            HasPyArmor = if($hasPyArmor){"Yes"}else{"No"}
            HasPython = if($hasPython){"Yes"}else{"No"}
        }
    }
    Get-Process | Where-Object { $_.Path } | ForEach-Object {
        try {
            $procBytes = [System.IO.File]::ReadAllBytes($_.Path)
            $textStart = [System.Text.Encoding]::UTF8.GetString($procBytes, 0, [Math]::Min(4096, $procBytes.Length))
            $isPyInstaller = $textStart -match "PYINSTALLER|pyiboot|MEI"
            $hasPyArmor2 = $textStart -match "pyarmor|pytransform"
            if ($isPyInstaller) {
                $packerEntries += [PSCustomObject]@{
                    PID = $_.Id
                    ProcessName = $_.ProcessName
                    Path = $_.Path
                    PackerType = "PyInstaller"
                    HasPyArmor = if($hasPyArmor2){"Yes"}else{"No"}
                    HasPython = "N/A"
                }
            }
        } catch {}
    }
    if ($packerEntries.Count -gt 0) {
        $packerEntries | Export-Csv $PACK -NoTypeInformation -Encoding UTF8
        Write-Log "[PACK] Found $($packerEntries.Count) packer signatures"
    }

    # --- Process tree anomalies ---
    $ta = @(); $authPIDs = @($sr | ForEach-Object { $_.PID })
    if ($procTree) {
        $procTree | Where-Object { $_.ProcessId -and $_.ExecutablePath -and $_.ProcessId -notin $authPIDs -and $_.ProcessId -gt 4 } | ForEach-Object {
            $ta += [PSCustomObject]@{PID=$_.ProcessId; Name=$_.Name; Path=$_.ExecutablePath; CmdLine=$_.CommandLine; Note="Process not in signature list"}
        }
    }
    $ta | Export-Csv "$V\process_tree_anomalies.csv" -NoTypeInformation -Encoding UTF8
    if ($ta.Count -gt 0) { Write-Log "[ALERT] Process tree anomalies: $($ta.Count) entries" }

    # --- RAT detection ---
    Show-Progress -P 15 -S "[1/9] 远控检测..."
    $ratProcesses = @('GrayPigeon','HuoZi','Gpigeon','Quasar','beacon','cobaltstrike','PoisonIvy','DarkComet','njrat','njw0rm','XtremeRAT','Remcos','AsyncRAT','NanoCore','NetWire','gh0st','PCShare','Adwind','jRAT','Behinder','Godzilla','AntSword','meterpreter','svch0st','csrss0','winlog0n','expl0rer','taskmrg','scvhost')
    $suspectRatProcs = Get-Process | Where-Object { $pn=$_.ProcessName; foreach($rat in $ratProcesses){if($pn -match [regex]::Escape($rat)){return $true}}; $false }
    $suspectRatProcs | Select-Object Id, ProcessName, @{N='Path';E={$_.Path}}, StartTime | Export-Csv "$V\rat_suspect_processes.csv" -NoTypeInformation -Encoding UTF8
    $ratPorts = @(4444,5555,6666,7777,8888,9999,12345,31337,4443,8443,1337,1234,4789,5800,5900)
    try { $ns = netstat.exe -ano 2>$null; $ns | Where-Object { foreach($rp in $ratPorts){if($_ -match ":$rp\s"){return $true}}; $false } | Out-File "$V\rat_port_connections.txt" -Encoding UTF8 } catch {}

    # --- RWX scan ---
    Scan-RWX
    Show-Progress -P 17 -S "[1/9] 进程完成"
    Flush-Log

    Add-StageResult -ModuleId "1" -Name "Volatile Data" -Dir $V -ExpectOutput

    # ===== 2. Accounts =====
    Show-Progress -P 18 -S "[2/9] 账号信息..."
    $A = "$DIR\2_accounts"
    IR-Run "users" "net.exe user" "$A\users.txt"
    IR-Run "admins" "net.exe localgroup administrators" "$A\admin_group.txt"
    if (Get-Command Get-LocalUser -ErrorAction SilentlyContinue) {
        Get-LocalUser | Select-Object Name, Enabled, PasswordLastSet, LastLogon | Export-Csv "$A\local_users.csv" -NoTypeInformation -Encoding UTF8
    } else {
        net user | Out-File "$A\local_users_fallback.txt" -Encoding UTF8
    }
    try { net.exe user 2>$null | Select-String -Pattern '\$$' | Out-File "$A\hidden_accounts.txt" -Encoding UTF8 } catch {}

    # WMI账号枚举 — 走WMI路径，可绕过NetUserEnum API hook
    try {
        if (Get-Command Get-CimInstance -ErrorAction SilentlyContinue) {
            $wmiUsers = Get-CimInstance Win32_UserAccount | Select-Object Name, FullName, SID, Disabled, PasswordRequired, LocalAccount, Domain
            $wmiUsers | Export-Csv "$A\wmi_users.csv" -NoTypeInformation -Encoding UTF8
            Write-Log "[OK] WMI账号枚举: $($wmiUsers.Count)个"
        } else {
            $wmiUsers = Get-WmiObject Win32_UserAccount | Select-Object Name, FullName, SID, Disabled, PasswordRequired, LocalAccount, Domain
            $wmiUsers | Export-Csv "$A\wmi_users.csv" -NoTypeInformation -Encoding UTF8
            Write-Log "[OK] WMI账号枚举: $($wmiUsers.Count)个"
        }
    } catch {
        "[ERROR] WMI账号枚举失败: $($_.Exception.Message)" | Out-File "$A\wmi_users.csv" -Encoding UTF8
        Write-Log "[FAIL] WMI账号枚举"
    }

    # ProfileList注册表用户枚举 — 所有登录过的用户都有配置记录
    try {
        $profileList = "Registry::HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList"
        $profiles = Get-ChildItem $profileList -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^S-1-5-21-' } | ForEach-Object {
            $prop = Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue
            $userName = ""
            if ($prop.ProfileImagePath) { $userName = $prop.ProfileImagePath -replace '.*\\([^\\]+)$', '$1' }
            [PSCustomObject]@{SID=$_.PSChildName; ProfileImagePath=$prop.ProfileImagePath; UserName=$userName; Flags="0x{0:X}" -f [int]$prop.Flags; State=$prop.State}
        }
        $profiles | Export-Csv "$A\profilelist_users.csv" -NoTypeInformation -Encoding UTF8
        Write-Log "[OK] ProfileList枚举: $($profiles.Count)个用户目录"
    } catch {
        "[ERROR] ProfileList读取失败: $($_.Exception.Message)" | Out-File "$A\profilelist_users.csv" -Encoding UTF8
        Write-Log "[FAIL] ProfileList读取"
    }

    # 克隆账号检测（SAM注册表F键值 vs SID对比）
    # 原理: 普通用户的SID对应普通权限，但攻击者可复制管理员F值覆盖普通用户F值
    #       导致系统检查SID时认为普通用户，但登录时拥有管理员权限
    try {
        $samPath = "HKLM\SAM\SAM\Domains\Account\Users"
        $samUsers = reg.exe query $samPath /s 2>&1 | Select-String "^HKLM" | ForEach-Object { $_.Line.Trim() }
        if ($samUsers) {
            $cloneAlerts = @()
            foreach ($su in $samUsers) {
                $rid = $su -replace ".*\\([^\\]+)$", "`$1"
                if ($rid -match "^(00000|01F4)$") { continue }
                $fData = reg.exe query "$su" /v F 2>&1 | Select-String "F\s+REG_BINARY"
                if (-not $fData) { continue }
                $fHex = ($fData.Line -replace ".*REG_BINARY\s+","").Trim()
                if ($fHex.Length -gt 40) {
                    $aceFlags = $fHex.Substring(24, 2)
                    if ($aceFlags -eq "1F") {
                        try {
                            $userName = reg.exe query "$su" /v ProfilePath 2>&1 | Select-String "ProfilePath" | ForEach-Object { ($_ -split "\s+")[-1] }
                            if (-not $userName) { $userName = reg.exe query "$su" /v "SAM\Account\Name" 2>&1 | Select-String "Account" | ForEach-Object { ($_ -split "\s+")[-1] } }
                            $userName = $userName -replace ".*\\([^\\]+)$", "`$1"
                        } catch { $userName = "RID_$rid" }
                        $cloneAlerts += "[CLONE] 可疑账号: $userName (RID=$rid) 管理员权限F键值"
                    }
                }
            }
            if ($cloneAlerts.Count -gt 0) {
                $cloneAlerts | Out-File "$A\sam_clone_accounts.txt" -Encoding UTF8
                $cloneAlerts | ForEach-Object { Write-Log "[ALERT] $_" }
            } else {
                "[OK] SAM注册表F键值校验: 未发现克隆账号" | Out-File "$A\sam_clone_accounts.txt" -Encoding UTF8
                Write-Log "[OK] SAM注册表F键值校验: 未发现克隆账号"
            }
        } else {
            "[SKIP] SAM注册表无法读取（需要SYSTEM权限，当前仅为管理员）" | Out-File "$A\sam_clone_accounts.txt" -Encoding UTF8
            Write-Log "[INFO] SAM注册表无法读取，跳过克隆账号检测"
        }
    } catch {
        "[ERROR] SAM注册表读取失败: $($_.Exception.Message)" | Out-File "$A\sam_clone_accounts.txt" -Encoding UTF8
        Write-Log "[FAIL] SAM注册表检测出错: $($_.Exception.Message)"
    }

    # 多源交叉比对: net user vs WMI vs ProfileList
    try {
        $netNames = @(); net.exe user 2>$null | ForEach-Object { if ($_ -match '^\s*\w+') { $netNames += $_.Trim() } }
        $wmiNames = @(); if (Test-Path "$A\wmi_users.csv") { try { Import-Csv "$A\wmi_users.csv" -Encoding UTF8 -ErrorAction Stop | ForEach-Object { $wmiNames += $_.Name } } catch {} }
        $profNames = @(); if (Test-Path "$A\profilelist_users.csv") { try { Import-Csv "$A\profilelist_users.csv" -Encoding UTF8 -ErrorAction Stop | ForEach-Object { if ($_.UserName) { $profNames += $_.UserName } } } catch {} }
        $alerts = @()
        # net user有但WMI没有 → WMI可能被hook
        $onlyNet = $netNames | Where-Object { $_ -notin $wmiNames -and $_ -notmatch '命令|成功|账户|账号|user|account|for|command|completed|\\|\$' }
        if ($onlyNet) { $onlyNet | ForEach-Object { $alerts += "[net独有] $_ — net可见WMI不可见, WMI可能异常" } }
        # WMI有但net user没有 → NetUserEnum API可能被hook
        $onlyWMI = $wmiNames | Where-Object { $_ -notin $netNames -and $_ -notmatch '^(SYSTEM|LOCAL|NETWORK|SERVICE)' }
        if ($onlyWMI) { $onlyWMI | ForEach-Object { $alerts += "[WMI独有高危] $_ — 仅WMI可见, 可能NetUserEnum被Hook隐藏" } }
        # ProfileList有但net和WMI都没有 → 登录过的隐藏账户
        $onlyProf = $profNames | Where-Object { $_ -notin $netNames -and $_ -notin $wmiNames -and $_ -notmatch '^(Public|Default|All Users|TEMP|\.NET|systemprofile|LocalService|NetworkService)' }
        if ($onlyProf) { $onlyProf | ForEach-Object { $alerts += "[Profile独有高危] $_ — 有用户目录且登录过但API不可见, 疑似rootkit隐藏" } }
        if ($alerts.Count -gt 0) {
            $alerts | Out-File "$A\hidden_account_crosscheck.txt" -Encoding UTF8
            $alerts | ForEach-Object { Write-Log "[ALERT] $_" }
        } else {
            "[OK] 多源交叉比对: net user/WMI/ProfileList 三方数据一致" | Out-File "$A\hidden_account_crosscheck.txt" -Encoding UTF8
            Write-Log "[OK] 多源交叉比对: 三方一致"
        }
    } catch {
        "[ERROR] 多源交叉比对异常: $($_.Exception.Message)" | Out-File "$A\hidden_account_crosscheck.txt" -Encoding UTF8
    }
    Show-Progress -P 22 -S "[2/9] 账号完成"
    Flush-Log

    Add-StageResult -ModuleId "2" -Name "Accounts" -Dir $A -ExpectOutput

    # ===== 3. Persistence =====
    Show-Progress -P 23 -S "[3/9] 注册表自启动..."
    $P = "$DIR\3_persistence"
    @("HKLM\Software\Microsoft\Windows\CurrentVersion\Run","HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
      "HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce","HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce",
      "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
      "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
      "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager",
      "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\ShellServiceObjects",
      "HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot",
      "HKCU\Environment") | ForEach-Object { $sn=$_ -replace '.*\\','' -replace '[\\/]','_'; IR-RegExport $_ "$P\$sn.txt" }

    Show-Progress -P 28 -S "[3/9] 服务/计划任务/WMI..."
    IR-Run "services" "sc.exe query type= service state= all" "$P\services.txt"
    IR-Run "schtasks" "schtasks.exe /query /fo CSV /v" "$P\schtasks.csv"
    try { Get-WmiObject -Class __EventFilter -Namespace root\subscription -ErrorAction Stop | Select-Object Name, Query, QueryLanguage | Out-File "$P\wmi_filters.txt" -Encoding UTF8 } catch {}
    try { Get-WmiObject -Class CommandLineEventConsumer -Namespace root\subscription -ErrorAction SilentlyContinue | Select-Object Name, CommandLineTemplate, ExecutablePath | Out-File "$P\wmi_consumers.txt" -Encoding UTF8 } catch {}
    try { Get-WmiObject -Class __FilterToConsumerBinding -Namespace root\subscription -ErrorAction SilentlyContinue | Select-Object Filter, Consumer | Out-File "$P\wmi_bindings.txt" -Encoding UTF8 } catch {}
    Show-Progress -P 32 -S "[3/9] 计划任务XML..."
    IR-RegExport "HKLM\System\CurrentControlSet\Control\Session Manager\AppCertDlls" "$P\appcert_dlls.txt"
    IR-RegExport "HKLM\Software\Microsoft\Windows NT\CurrentVersion\Windows" "$P\appinit_dlls.txt"
    IR-RegExport "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" "$P\password_filter.txt"
    IR-RegExport "HKLM\SYSTEM\CurrentControlSet\Control\NetworkProvider\Order" "$P\network_provider.txt"
    IR-RegExport "HKLM\SYSTEM\CurrentControlSet\Control\NetworkProvider\HwOrder" "$P\network_provider_hw.txt"
    IR-RegExport "HKLM\SYSTEM\CurrentControlSet\Services\WinSock2\Parameters\NameSpace_Catalog5\Catalog_Entries" "$P\winsock_nsp.txt"
    Get-ChildItem "$env:SystemRoot\System32\Tasks" -Recurse -ErrorAction SilentlyContinue | Select-Object FullName, Length, LastWriteTime | Export-Csv "$P\task_files.csv" -NoTypeInformation -Encoding UTF8

    Show-Progress -P 36 -S "[3/9] COM/DLL劫持..."
    reg.exe query "HKCU\Software\Classes\CLSID" /s 2>$null | Out-File "$P\com_hijack\hkcu_clsid.txt" -Encoding UTF8
    reg.exe query "HKEY_CLASSES_ROOT\CLSID\{b5f8350b-0548-48b1-a6ee-88bd00b4a5e7}" /s 2>$null | Out-File "$P\com_hijack\CAccPropServicesClass.txt" -Encoding UTF8
    IR-RegExport "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs" "$P\dll_hijack\known_dlls.txt"
    Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\*\Parameters" -ErrorAction SilentlyContinue | Where-Object { $_.ServiceDll } | Select-Object @{N='Service';E={$_.PSChildName}}, ServiceDll | Export-Csv "$P\dll_hijack\suspicious_service_dlls.csv" -NoTypeInformation -Encoding UTF8
    reg.exe export "HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist" "$P\userassist.reg" 2>$null
    reg.exe export "HKCU\SOFTWARE\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache" "$P\muicache.reg" 2>$null
    reg.exe export "HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU" "$P\runmru.reg" 2>$null
    IR-Run "bits-list" "bitsadmin.exe /list /allusers" "$P\bits_jobs.txt"
    IR-Run "accessibility" "cmd.exe /c dir /s /b $env:SystemRoot\System32\sethc.exe $env:SystemRoot\System32\utilman.exe $env:SystemRoot\System32\osk.exe $env:SystemRoot\System32\DisplaySwitch.exe $env:SystemRoot\System32\AtBroker.exe" "$P\accessibility_check.txt"

    # --- services detail ---
    try {
        $svcDetail = $null
        if (Get-Command Get-CimInstance -ErrorAction SilentlyContinue) {
            $svcDetail = Get-CimInstance Win32_Service -ErrorAction Stop | Select-Object Name, DisplayName, State, StartMode, PathName, StartName
        }
        if (-not $svcDetail) {
            $svcDetail = Get-WmiObject Win32_Service -ErrorAction Stop | Select-Object Name, DisplayName, State, StartMode, PathName, StartName
        }
        $svcDetail | Export-Csv "$P\services_detail.csv" -NoTypeInformation -Encoding UTF8
        Write-Log "[OK] services_detail: $(@($svcDetail).Count)"
    } catch {
        "[ERROR] services_detail: $($_.Exception.Message)" | Out-File "$P\services_detail.FAILED.txt" -Encoding UTF8
        Write-Log "[FAIL] services_detail - $($_.Exception.Message)"
    }

    # --- startup folders ---
    $startupRows = New-Object System.Collections.ArrayList
    $wsh = $null
    try { $wsh = New-Object -ComObject WScript.Shell } catch { $wsh = $null }
    $startupDirs = @()
    foreach ($ud in @(Get-UserDirs)) {
        $startupDirs += (Join-Path $ud.Path "AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup")
    }
    $startupDirs += (Join-Path $env:ProgramData "Microsoft\Windows\Start Menu\Programs\StartUp")
    foreach ($sd in @($startupDirs | Select-Object -Unique)) {
        if (-not (Test-Path $sd)) { continue }
        foreach ($sf in @(Get-ChildItem -LiteralPath $sd -Force -ErrorAction SilentlyContinue)) {
            if ($sf.PSIsContainer) { continue }
            $lt = ""
            if ($wsh -and $sf.Extension -eq ".lnk") {
                try { $lt = $wsh.CreateShortcut($sf.FullName).TargetPath } catch { $lt = "" }
            }
            [void]$startupRows.Add([PSCustomObject]@{
                FullName=$sf.FullName; Length=$sf.Length; LastWriteTime=$sf.LastWriteTime; CreationTime=$sf.CreationTime; LinkTarget=$lt
            })
        }
    }
    $startupRows | Export-Csv "$P\startup_folder.csv" -NoTypeInformation -Encoding UTF8
    Write-Log "[OK] startup_folder: $(@($startupRows).Count)"

    # --- scheduled task XML (skip Microsoft subtree) ---
    $taskXmlDir = Join-Path $P "tasks_xml"
    New-Item -ItemType Directory -Force -Path $taskXmlDir | Out-Null
    $taskIndex = New-Object System.Collections.ArrayList
    $taskCopied = 0
    $taskRoot = "C:\Windows\System32\Tasks"
    if (Test-Path $taskRoot) {
        $taskFiles = @(Get-ChildItem -LiteralPath $taskRoot -Recurse -File -Force -ErrorAction SilentlyContinue | Where-Object {
            $_.FullName -notmatch '\\Tasks\\Microsoft\\'
        })
        foreach ($tf in $taskFiles) {
            if ($taskCopied -ge 400) { Write-Log "[TRUNC] tasks_xml capped at 400"; break }
            $rel = $tf.FullName.Substring($taskRoot.Length).TrimStart('\')
            $safeRel = ($rel -replace '[\\/:*?"<>|]', '_')
            if (-not $safeRel) { $safeRel = "task_$taskCopied" }
            $destTf = Join-Path $taskXmlDir $safeRel
            try {
                Copy-Item -LiteralPath $tf.FullName -Destination $destTf -Force -ErrorAction Stop
                $taskCopied++
                [void]$taskIndex.Add([PSCustomObject]@{RelativePath=$rel; Length=$tf.Length; LastWriteTime=$tf.LastWriteTime})
            } catch {
                Write-Log "[WARN] task xml copy failed: $rel - $($_.Exception.Message)"
            }
        }
    } else {
        Write-Log "[WARN] Tasks directory missing: $taskRoot"
    }
    $taskIndex | Export-Csv "$P\tasks_xml_index.csv" -NoTypeInformation -Encoding UTF8
    Write-Log "[OK] tasks_xml copied: $taskCopied"

    # --- Run / RunOnce for all loaded user hives ---
    $runOut = New-Object System.Collections.ArrayList
    try {
        $runSids = @(Get-ChildItem "Registry::HKEY_USERS" -ErrorAction Stop | Where-Object {
            $_.PSChildName -match '^S-1-5-21-' -and $_.PSChildName -notlike '*_Classes'
        } | ForEach-Object { $_.PSChildName })
        if ($runSids.Count -eq 0) { [void]$runOut.Add("[NONE] no S-1-5-21 hives loaded") }
        foreach ($sid in $runSids) {
            foreach ($rk in @("Run", "RunOnce")) {
                [void]$runOut.Add("===== $sid \$rk =====")
                $rkPath = "HKU\$sid\Software\Microsoft\Windows\CurrentVersion\$rk"
                $rq = reg.exe query $rkPath 2>&1
                if ($LASTEXITCODE -ne 0 -or -not $rq) { [void]$runOut.Add("(missing)") }
                else { foreach ($line in @($rq)) { [void]$runOut.Add([string]$line) } }
                [void]$runOut.Add("")
            }
        }
        Write-Log "[OK] run_all_users: $($runSids.Count) SIDs"
    } catch {
        [void]$runOut.Add("[ERROR] run_all_users: $($_.Exception.Message)")
        Write-Log "[FAIL] run_all_users - $($_.Exception.Message)"
    }
    $runOut | Out-File "$P\run_all_users.txt" -Encoding UTF8

    Show-Progress -P 40 -S "[3/9] 持久化完成"
    Flush-Log


    # ===== 3b. 银狐 2026Q4 新增：合法签名远控的包装结构/配置排查 (只增不改) =====
    Write-Log "[INFO] 银狐新战术排查：LSA认证包 / 凭据提供程序 / 伪装服务 / 成对载荷 / 静默安装"

    # 3b-1 LSA Authentication Packages（认证包注入）
    try {
        $lsa = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -ErrorAction SilentlyContinue).'Authentication Packages'
        if ($lsa) { $lsa | Out-File "$P\lsa_authentication_packages.txt" -Encoding UTF8 } else { '(none)' | Out-File "$P\lsa_authentication_packages.txt" -Encoding UTF8 }
        Write-Log "[OK] LSA Authentication Packages"
    } catch { '(error) ' + $_.Exception.Message | Out-File "$P\lsa_authentication_packages.txt" -Encoding UTF8 }

    # 3b-2 Credential Providers（锁屏凭据劫持）
    try {
        Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers' -ErrorAction SilentlyContinue |
            ForEach-Object { $v = Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue; [PSCustomObject]@{ GUID = $_.PSChildName; Name = $v.'(default)' } } |
            Format-Table -AutoSize | Out-File "$P\credential_providers.txt" -Encoding UTF8
        Write-Log "[OK] Credential Providers"
    } catch { '(error) ' + $_.Exception.Message | Out-File "$P\credential_providers.txt" -Encoding UTF8 }

    # 3b-3 伪装服务：Rd_Service / 版本号服务名 / 指向 ProgramData\host 或 Visual C++
    try {
        Get-CimInstance Win32_Service -ErrorAction SilentlyContinue |
            Where-Object { $_.PathName -match 'ProgramData\\host' -or $_.PathName -match 'Microsoft Visual C\+\+' -or $_.Name -eq 'Rd_Service' -or $_.Name -match '^\d+\.\d+\.\d+\.\d+$' } |
            Select-Object Name, DisplayName, PathName, StartMode | Format-List | Out-File "$P\suspicious_rmm_services.txt" -Encoding UTF8
        Write-Log "[OK] 伪装服务排查"
    } catch { '(error) ' + $_.Exception.Message | Out-File "$P\suspicious_rmm_services.txt" -Encoding UTF8 }

    # 3b-4 成对同尺寸不透明文件（patch.dat / patch.resources，ScreenConnect 侧加载特征）
    try {
        Get-ChildItem -Path 'C:\Program Files*', 'C:\ProgramData*', $env:TEMP -Recurse -Filter 'patch.*' -ErrorAction SilentlyContinue |
            Group-Object Length | Where-Object { $_.Count -gt 1 -and ([int64]$_.Name % 16 -eq 0) } |
            ForEach-Object { $_.Group | Select-Object FullName, Length } | Format-Table -AutoSize | Out-File "$P\opaque_paired_files.txt" -Encoding UTF8
        Write-Log "[OK] 成对不透明文件排查"
    } catch { '(error) ' + $_.Exception.Message | Out-File "$P\opaque_paired_files.txt" -Encoding UTF8 }

    # 3b-5 静默安装命令行（msiexec /qn /norestart，指向临时目录）
    try {
        Get-CimInstance Win32_Process -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -eq 'msiexec.exe' -and $_.CommandLine -match '/qn|/quiet' -and $_.CommandLine -match '\\Temp\\|\\AppData\\Local\\Temp' } |
            Select-Object ProcessId, ParentProcessId, Name, CommandLine | Format-List | Out-File "$P\silent_msiexec.txt" -Encoding UTF8
        Write-Log "[OK] 静默 MSI 安装排查"
    } catch { '(error) ' + $_.Exception.Message | Out-File "$P\silent_msiexec.txt" -Encoding UTF8 }

    Write-Log "[OK] 银狐新战术排查项已收集"


    Add-StageResult -ModuleId "3" -Name "Persistence" -Dir $P -ExpectOutput

    # ===== 4. Ransomware check =====
    Show-Progress -P 42 -S "[4/9] VSS/勒索排查..."
    $RV = "$DIR\5_filesystem\ransomware_vss"
    IR-Run "vss-shadows" "vssadmin.exe list shadows" "$RV\vss_shadows.txt"
    IR-Run "vss-writers" "vssadmin.exe list writers" "$RV\vss_writers.txt"
    try { $so = Get-Content "$RV\vss_shadows.txt" -ErrorAction SilentlyContinue; if ($so -match "No items") { "[!] No shadow copies" | Out-File "$RV\vss_alert.txt" -Encoding UTF8 } else { $vssCount=([regex]::Matches($so,"shadow copy ID").Count); "Shadow copies: $vssCount" | Out-File "$RV\vss_alert.txt" -Encoding UTF8 } } catch {}

    $ransomExts = @('.phobos','.mallox','.hunters','.beast','.medusalocker','.babyk','.sorry','.lockbit','.lockbit3','.lockbit2','.lbl','.blackcat','.alphv','.abk','.basta','.bstar','.bianlian','.akira','.akr','.clop','.cI0p','.play','.royal','.blacksuit','.exx','.rxx','.8base','.qilin','.medusa','.rhysida','.cuba','.hive','.conti','.revil','.sodin','.sodinokibi','.darkside','.babuk','.maze','.egregor','.nefilim','.avos','.panda','.360','.sky','.sun','.blue','.fox','.locked','.encrypted','.crypted','.cry','.enc','.onion','.LOL!','.devil','.quantum','.black','.zeon','.ako','.makop','.keybtc')
    $userDirs = Get-UserDirs
    if ($SkipFileScan) {
        Write-Log "[SKIP] 勒索扩展名/勒索信文件扫描已跳过 (-SkipFileScan)"
    } else {
        $foundExts = @()
        $scanRoots = @($userDirs | ForEach-Object { $_.Path })
        if ($IncludeSystemDirs) {
            foreach ($sr0 in @("$env:SystemRoot\Temp", $env:ProgramData, $env:ProgramFiles, ${env:ProgramFiles(x86)})) {
                if ($sr0 -and (Test-Path $sr0)) { $scanRoots += $sr0 }
            }
        }
        $scanRoots = @($scanRoots | Select-Object -Unique)
        foreach ($root in $scanRoots) {
            foreach ($ext in $ransomExts) {
                $matches = Get-ChildItemDepth -Path $root -Depth $ScanDepth -Filter "*$ext" -File | Select-Object -First 20
                if ($matches) { $foundExts += [PSCustomObject]@{Root=$root; Ext=$ext; Count=($matches|Measure-Object).Count} }
            }
        }
        if ($foundExts.Count -gt 0) { $foundExts | Export-Csv "$RV\encrypted_extensions.csv" -NoTypeInformation -Encoding UTF8; Write-Log "[ALERT] Ransomware extensions: $($foundExts.Count) types" }

        $notePatterns = @('*README*.txt','*DECRYPT*.txt','*RECOVER*.txt','*HOW_TO*.txt','*RANSOM*.txt','*ransom*','*decrypt*','*recover*','*勒索*','*解密*','*赎金*')
        $allNotes = @()
        foreach ($pat in $notePatterns) {
            foreach ($root in $scanRoots) {
                $n = Get-ChildItemDepth -Path $root -Depth $ScanDepth -Filter $pat -File | Where-Object { $_.Length -le 100000 } | Select-Object -First 20
                if ($n) { $allNotes += $n }
            }
        }
        if ($allNotes.Count -gt 0) { $allNotes | Sort-Object LastWriteTime -Descending | Export-Csv "$RV\ransom_notes.csv" -NoTypeInformation -Encoding UTF8; Write-Log "[ALERT] Ransom notes: $($allNotes.Count) files" }

        try {
            $rbLines = New-Object System.Collections.ArrayList
            Get-WmiObject Win32_LogicalDisk -Filter "DriveType=3" -ErrorAction SilentlyContinue | ForEach-Object {
                $rb = "$($_.DeviceID)\`$Recycle.Bin"
                $driveCount = 0
                if (Test-Path $rb) {
                    foreach ($d1 in @(Get-ChildItem -LiteralPath $rb -Force -ErrorAction SilentlyContinue)) {
                        if ($driveCount -ge 200) { break }
                        [void]$rbLines.Add($d1.FullName)
                        $driveCount++
                        if ($d1.PSIsContainer) {
                            foreach ($d2 in @(Get-ChildItem -LiteralPath $d1.FullName -Force -ErrorAction SilentlyContinue)) {
                                if ($driveCount -ge 200) { break }
                                [void]$rbLines.Add("$($d2.FullName)`t$($d2.Length)`t$($d2.LastWriteTime)")
                                $driveCount++
                            }
                        }
                    }
                }
            }
            if ($rbLines.Count -gt 0) { $rbLines | Out-File "$RV\recycle_bin.txt" -Encoding UTF8 }
            else { "[NONE] recycle bin empty or inaccessible" | Out-File "$RV\recycle_bin.txt" -Encoding UTF8 }
        } catch {
            "[ERROR] recycle bin: $($_.Exception.Message)" | Out-File "$RV\recycle_bin.txt" -Encoding UTF8
        }
    }
    Show-Progress -P 48 -S "[4/9] 勒索排查完成"
    Flush-Log

    Add-StageResult -ModuleId "4" -Name "Ransomware" -Dir $RV -ExpectOutput

    # ===== 5. System info =====
    Show-Progress -P 50 -S "[5/9] 系统信息..."
    $S = "$DIR\6_logs"
    IR-Run "systeminfo" "systeminfo.exe" "$S\systeminfo.txt"
    IR-Run "whoami" "whoami.exe /all" "$S\whoami.txt"
    IR-Run "hotfix" "wmic.exe qfe get HotFixID,Description,InstalledOn /format:list" "$S\hotfix.txt"
    Get-ItemProperty "HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*" -ErrorAction SilentlyContinue | Select-Object DisplayName, DisplayVersion, Publisher, InstallDate | Export-Csv "$S\software.csv" -NoTypeInformation -Encoding UTF8

    if (Test-Path "$env:SystemRoot\Prefetch") { Get-ChildItem "$env:SystemRoot\Prefetch" -Filter "*.pf" | Select-Object Name, Length, LastWriteTime | Export-Csv "$S\prefetch.csv" -NoTypeInformation -Encoding UTF8; Write-Log "[OK] Prefetch: $((Get-ChildItem "$env:SystemRoot\Prefetch" -Filter '*.pf').Count) files" }

    Get-ChildItem Env: | Sort-Object Name | Export-Csv "$S\environment.csv" -NoTypeInformation -Encoding UTF8
    Write-Log "[OK] Environment variables collected"
    Show-Progress -P 55 -S "[5/9] 系统信息完成"
    Flush-Log

    # ===== 7. Logs (before filesystem scan) =====
    Show-Progress -P 58 -S "[7/9] 事件日志..."
    $L = "$DIR\6_logs"
    @("Security","System","Application","Microsoft-Windows-PowerShell/Operational","Microsoft-Windows-TerminalServices-LocalSessionManager/Operational") | ForEach-Object { Export-IREventLog -LogName $_ -DestDir $L }
    try { $rdp=@(); Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-TerminalServices-LocalSessionManager/Operational';ID=21,22,23,24} -MaxEvents 200 -ErrorAction SilentlyContinue | ForEach-Object { $rdp+=[PSCustomObject]@{TimeCreated=$_.TimeCreated; Id=$_.Id; Message=$_.Message-replace"`r?`n",' '} }; $rdp|Sort-Object TimeCreated -Descending|Export-Csv "$L\rdp_sessions.txt" -NoTypeInformation -Encoding UTF8 } catch {}
    try { $psb=@(); Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-PowerShell/Operational';ID=4104} -MaxEvents 200 -ErrorAction SilentlyContinue | ForEach-Object { $psb+=[PSCustomObject]@{TimeCreated=$_.TimeCreated; Message=$_.Message-replace"`r?`n",''} }; $psb|Sort-Object TimeCreated -Descending|Export-Csv "$L\powershell_scriptblock.txt" -NoTypeInformation -Encoding UTF8 } catch {}
    if (-not $DeepForensic) {
        try { wevtutil.exe epl "Microsoft-Windows-Sysmon/Operational" "$L\Sysmon_Operational.evtx" 2>$null; if(Test-Path "$L\Sysmon_Operational.evtx"){Write-Log "[OK] Sysmon log collected"}else{Write-Log "[INFO] Sysmon not installed"} } catch { Write-Log "[INFO] Sysmon collection skipped" }
    }
    if ($DeepForensic) {
        $extLogs = @("Microsoft-Windows-TaskScheduler/Operational","Microsoft-Windows-WMI-Activity/Operational","Microsoft-Windows-AppLocker/EXE and DLL","Microsoft-Windows-AppLocker/MSI and Script","Microsoft-Windows-AppLocker/Packaged app-Deployment","Microsoft-Windows-AppLocker/Packaged app-Execution","Microsoft-Windows-Defender/Operational","Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational","OpenSSH/Operational","Microsoft-Windows-CodeIntegrity/Operational","Microsoft-Windows-Sysmon/Operational")
        foreach ($el in $extLogs) { Export-IREventLog -LogName $el -DestDir "$L\extended" }
        Write-Log "[OK] Extended event logs exported ($($extLogs.Count) channels)"
    }
     $pflog = "$env:SystemRoot\System32\LogFiles\Firewall\pfirewall.log"; if (Test-Path $pflog) { Copy-Item $pflog "$L\pfirewall.log" -Force; Write-Log "[OK] Firewall log collected" } else { Write-Log "[INFO] Firewall log not enabled" }
 
     if ($RecoverClearedLogs) {
         Show-Progress -P 68 -S "[7/9] 尝试恢复已清空日志..."
         $recoverDir = Join-Path $L "recovered"
         New-Item -ItemType Directory -Force -Path $recoverDir | Out-Null
         $notes = New-Object System.Collections.ArrayList
         try {
             $shadows = @(Get-WmiObject Win32_ShadowCopy -ErrorAction Stop)
             $n = 0
             foreach ($shadow in $shadows) {
                 $n++
                 $root = "\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy$n\Windows\System32\winevt\Logs"
                 if (Test-Path -LiteralPath $root) {
                     $dest = Join-Path $recoverDir ("VSS{0:D2}" -f $n)
                     New-Item -ItemType Directory -Force -Path $dest | Out-Null
                     Copy-Item (Join-Path $root "*.evtx") $dest -Force -ErrorAction SilentlyContinue
                     [void]$notes.Add("VSS $n copied")
                 }
             }
             if ($shadows.Count -eq 0) { [void]$notes.Add("No volume shadow copies") }
         } catch { [void]$notes.Add("VSS query failed: $($_.Exception.Message)") }
         try {
             $signature = [Text.Encoding]::ASCII.GetBytes("ElfFile")
             $stream = [IO.File]::Open("\\.\$env:SystemDrive", [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
             try {
                 $buffer = New-Object byte[] 1048576
                 $found = 0
                 while (($read = $stream.Read($buffer, 0, $buffer.Length)) -gt 0 -and $found -lt 20) {
                     for ($i = 0; $i -le $read - 7; $i++) {
                         $match = $true
                         for ($j = 0; $j -lt 7; $j++) { if ($buffer[$i + $j] -ne $signature[$j]) { $match = $false; break } }
                         if ($match) {
                             $found++
                             $length = [Math]::Min(1048576, $read - $i)
                             $chunk = New-Object byte[] $length
                             [Array]::Copy($buffer, $i, $chunk, 0, $length)
                             [IO.File]::WriteAllBytes((Join-Path $recoverDir ("carved_{0:D3}.evtx" -f $found)), $chunk)
                             if ($found -ge 20) { break }
                         }
                     }
                 }
                 [void]$notes.Add("Raw scan signatures found: $found")
             } finally { $stream.Close() }
         } catch { [void]$notes.Add("Raw scan failed: $($_.Exception.Message)") }
         $notes | Out-File (Join-Path $recoverDir "recovery_notes.txt") -Encoding UTF8
         Write-Log "[OK] Cleared-log recovery attempted"
     }

    # --- security key events ---
    try {
        if (-not (Get-Command Get-WinEvent -ErrorAction SilentlyContinue)) {
            throw "Get-WinEvent not available"
        }
         $secIds = @(4624,4625,4672,4688,4698,4720,4726,1102)
         $secRows = New-Object System.Collections.ArrayList
         foreach ($secId in $secIds) {
             $secEvents = @(Get-WinEvent -FilterHashtable @{LogName='Security'; Id=$secId} -MaxEvents 300 -ErrorAction SilentlyContinue)
             foreach ($ev in $secEvents) {
                 $msg = ""
                 try { $msg = [string]$ev.Message } catch { $msg = "" }
                 $msg = ($msg -replace "`r|`n", " ")
                 if ($msg.Length -gt 500) { $msg = $msg.Substring(0, 500) }
                 [void]$secRows.Add([PSCustomObject]@{TimeCreated=$ev.TimeCreated; Id=[int]$ev.Id; RecordId=$ev.RecordId; Message=$msg})
             }
         }
        $secRows | Export-Csv "$L\security_key_events.csv" -NoTypeInformation -Encoding UTF8
        Write-Log "[OK] security_key_events: $(@($secRows).Count)"
    } catch {
        "[ERROR] security_key_events: $($_.Exception.Message)" | Out-File "$L\security_key_events.FAILED.txt" -Encoding UTF8
        Write-Log "[FAIL] security_key_events - $($_.Exception.Message)"
    }

    # --- defender exclusions ---
    $defLines = New-Object System.Collections.ArrayList
    $defOk = $false
    try {
        if (-not (Get-Command Get-MpPreference -ErrorAction SilentlyContinue)) { throw "Get-MpPreference not available" }
        $mp = Get-MpPreference -ErrorAction Stop
        [void]$defLines.Add("Source: Get-MpPreference")
        [void]$defLines.Add("DisableRealtimeMonitoring: $($mp.DisableRealtimeMonitoring)")
        [void]$defLines.Add("--- ExclusionPath ---")
        if ($mp.ExclusionPath) { foreach ($x in @($mp.ExclusionPath)) { [void]$defLines.Add([string]$x) } } else { [void]$defLines.Add("(none)") }
        [void]$defLines.Add("--- ExclusionProcess ---")
        if ($mp.ExclusionProcess) { foreach ($x in @($mp.ExclusionProcess)) { [void]$defLines.Add([string]$x) } } else { [void]$defLines.Add("(none)") }
        [void]$defLines.Add("--- ExclusionExtension ---")
        if ($mp.ExclusionExtension) { foreach ($x in @($mp.ExclusionExtension)) { [void]$defLines.Add([string]$x) } } else { [void]$defLines.Add("(none)") }
        $defOk = $true
        Write-Log "[OK] defender exclusions via Get-MpPreference"
    } catch {
        [void]$defLines.Add("[WARN] Get-MpPreference failed: $($_.Exception.Message)")
        Write-Log "[WARN] Get-MpPreference failed, falling back to registry"
        foreach ($sub in @("Paths","Processes","Extensions")) {
            [void]$defLines.Add("--- $sub ---")
            $rq = reg.exe query "HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\$sub" 2>&1
            if ($LASTEXITCODE -ne 0 -or -not $rq) { [void]$defLines.Add("(missing) $($rq | Out-String)") }
            else { foreach ($line in @($rq)) { [void]$defLines.Add([string]$line) } }
        }
        $rt = reg.exe query "HKLM\SOFTWARE\Microsoft\Windows Defender\Real-Time Protection" /v DisableRealtimeMonitoring 2>&1
        [void]$defLines.Add("--- Real-Time Protection ---")
        if ($LASTEXITCODE -ne 0 -or -not $rt) { [void]$defLines.Add("(missing or access denied)") }
        else { foreach ($line in @($rt)) { [void]$defLines.Add([string]$line) } }
    }
    $defLines | Out-File "$L\defender_exclusions.txt" -Encoding UTF8

    # --- powershell history tails ---
    $histLines = New-Object System.Collections.ArrayList
    $histFound = $false
    foreach ($ud in @(Get-UserDirs)) {
        $histPaths = @(
            (Join-Path $ud.Path "Documents\WindowsPowerShell\PSReadLine\ConsoleHost_history.txt"),
            (Join-Path $ud.Path "AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt")
        )
        foreach ($hp in $histPaths) {
            [void]$histLines.Add("===== $($ud.Name) $hp =====")
            if (Test-Path -LiteralPath $hp) {
                $histFound = $true
                try {
                    $tail = @(Get-Content -LiteralPath $hp -Tail 200 -ErrorAction Stop)
                    foreach ($ln in $tail) { [void]$histLines.Add([string]$ln) }
                } catch {
                    [void]$histLines.Add("[ERROR] $($_.Exception.Message)")
                }
            } else {
                [void]$histLines.Add("[NONE]")
            }
            [void]$histLines.Add("")
        }
    }
    if (-not $histFound -and $histLines.Count -eq 0) { [void]$histLines.Add("[NONE]") }
    $histLines | Out-File "$L\powershell_history.txt" -Encoding UTF8
    Write-Log "[OK] powershell_history collected"

    # --- USBSTOR + setupapi ---
    try {
        $usb = reg.exe query "HKLM\SYSTEM\CurrentControlSet\Enum\USBSTOR" /s 2>&1
        if ($LASTEXITCODE -ne 0 -or -not $usb) {
            "[ERROR] USBSTOR query failed: $($usb | Out-String)" | Out-File "$L\usb_devices.txt" -Encoding UTF8
            Write-Log "[FAIL] USBSTOR query"
        } else {
            $usb | Out-File "$L\usb_devices.txt" -Encoding UTF8
            Write-Log "[OK] USBSTOR"
        }
    } catch {
        "[ERROR] USBSTOR: $($_.Exception.Message)" | Out-File "$L\usb_devices.txt" -Encoding UTF8
        Write-Log "[FAIL] USBSTOR - $($_.Exception.Message)"
    }
    $setupapi = Join-Path $env:SystemRoot "inf\setupapi.dev.log"
    if (Test-Path -LiteralPath $setupapi) {
        $sapLen = (Get-Item -LiteralPath $setupapi).Length
        if ($sapLen -gt 20MB) {
            try {
                Get-Content -LiteralPath $setupapi -Tail 5000 -ErrorAction Stop | Out-File "$L\setupapi.dev.tail.txt" -Encoding UTF8
                Write-Log "[TRUNC] setupapi.dev.log >20MB, wrote tail 5000"
            } catch {
                "[ERROR] setupapi tail: $($_.Exception.Message)" | Out-File "$L\setupapi.dev.tail.txt" -Encoding UTF8
                Write-Log "[FAIL] setupapi tail"
            }
        } else {
            try { Copy-Item -LiteralPath $setupapi -Destination "$L\setupapi.dev.log" -Force -ErrorAction Stop; Write-Log "[OK] setupapi.dev.log" }
            catch { "[ERROR] setupapi copy: $($_.Exception.Message)" | Out-File "$L\setupapi.dev.FAILED.txt" -Encoding UTF8; Write-Log "[FAIL] setupapi copy" }
        }
    } else {
        Write-Log "[INFO] setupapi.dev.log not found"
    }

    Show-Progress -P 64 -S "[7/9] 日志完成"
    Flush-Log

    Add-StageResult -ModuleId "5" -Name "System Info" -Dir $S -ExpectOutput
    Add-StageResult -ModuleId "7" -Name "Event Logs" -Dir $L -ExpectOutput

    # ===== 6. Filesystem =====
    Show-Progress -P 66 -S "[6/9] 文件系统..."
    $F = "$DIR\5_filesystem"
    if ($SkipFileScan) {
        Write-Log "[SKIP] 文件系统深度扫描已跳过 (-SkipFileScan)"
    } else {
        $scanRoots = @($userDirs | ForEach-Object { $_.Path })
        if ($IncludeSystemDirs) {
            foreach ($sr0 in @("$env:SystemRoot\Temp", $env:ProgramData, $env:ProgramFiles, ${env:ProgramFiles(x86)})) {
                if ($sr0 -and (Test-Path $sr0)) { $scanRoots += $sr0 }
            }
        }
        $scanRoots = @($scanRoots | Select-Object -Unique)

        $interestingExts = @('.exe','.dll','.sys','.ps1','.psm1','.vbs','.vbe','.js','.jse','.hta','.bat','.cmd','.scr','.msi')
        $interesting = New-Object System.Collections.ArrayList
        foreach ($root in $scanRoots) {
            $rootCount = 0
            $rootItems = @(Get-ChildItemDepth -Path $root -Depth $ScanDepth -File | Where-Object {
                $interestingExts -contains $_.Extension.ToLower()
            })
            foreach ($it in $rootItems) {
                if ($rootCount -ge 2000) { Write-Log "[TRUNC] interesting files capped at 2000 under $root"; break }
                [void]$interesting.Add($it)
                $rootCount++
            }
        }
        $interestingRows = @($interesting | Select-Object FullName, Length, LastWriteTime, CreationTime, Extension)
        $interestingRows | Export-Csv "$F\interesting_files.csv" -NoTypeInformation -Encoding UTF8
        $interestingRows | Export-Csv "$F\temp_executables.csv" -NoTypeInformation -Encoding UTF8
        "# renamed in 5.4.0, see interesting_files.csv" | Out-File "$F\temp_executables.note.txt" -Encoding UTF8
        Write-Log "[OK] interesting_files: $(@($interestingRows).Count)"

        $threatCats = @{
            'Ransomware' = @('.lockbit','.lockbit3','.lockbit2','.lbl','.blackcat','.alphv','.abk','.basta','.bstar','.bianlian','.akira','.akr','.clop','.cI0p','.play','.royal','.blacksuit','.exx','.rxx','.8base','.qilin','.medusa','.rhysida','.cuba','.hive','.conti','.revil','.sodin','.sodinokibi','.darkside','.babuk','.maze','.egregor','.nefilim','.avos','.panda','.360','.phobos','.mallox','.hunters','.beast','.medusalocker','.babyk','.sorry','.sky','.sun','.blue','.fox','.locked','.encrypted','.crypted','.cry','.enc','.onion','.LOL!','.devil','.quantum','.black','.zeon','.ako','.makop','.keybtc')
            'Scripts'    = @('.ps1','.psm1','.vbs','.vbe','.js','.jse','.hta','.bat','.cmd')
            'RAT'        = @('.scr','.msi')
            'Macro'      = @()
            'MemoryLoad' = @()
        }
        $threatResults = @()
        foreach ($root in $scanRoots) {
            $rootFiles = @($interesting | Where-Object { $_.FullName -like "$root*" })
            foreach ($cat in @($threatCats.Keys)) {
                $exts = @($threatCats[$cat])
                if ($exts.Count -eq 0) { continue }
                $files = @($rootFiles | Where-Object { $exts -contains $_.Extension.ToLower() })
                if ($files.Count -gt 0) {
                    $sumLen = ($files | Measure-Object Length -Sum).Sum
                    if (-not $sumLen) { $sumLen = 0 }
                    $threatResults += [PSCustomObject]@{Root=$root; Category=$cat; Count=$files.Count; TotalSizeKB=[math]::Round($sumLen/1KB,2)}
                }
            }
        }
        if ($threatResults.Count -gt 0) {
            $threatResults | Sort-Object Count -Descending | Export-Csv "$F\threat_file_categories.csv" -NoTypeInformation -Encoding UTF8
            Write-Log "[THREAT] Threat file categories: $($threatResults.Count) types, $(($threatResults|Measure-Object Count -Sum).Sum) files"
        }

        if (Test-Path "$env:USERPROFILE\Downloads") {
            Get-ChildItemDepth -Path "$env:USERPROFILE\Downloads" -Depth $ScanDepth | Where-Object { -not $_.PSIsContainer } | Sort-Object LastWriteTime -Descending | Select-Object FullName, Length, LastWriteTime | Export-Csv "$F\downloads.csv" -NoTypeInformation -Encoding UTF8
        }
        if (Test-Path "$env:USERPROFILE\Recent") {
            Get-ChildItem "$env:USERPROFILE\Recent" -ErrorAction SilentlyContinue | Select-Object Name, Length, LastWriteTime | Export-Csv "$F\recent_files.csv" -NoTypeInformation -Encoding UTF8
        }
    }
    Show-Progress -P 72 -S "[6/9] 文件系统完成"
    Flush-Log

    Add-StageResult -ModuleId "6" -Name "Filesystem" -Dir $F -ExpectOutput

    # ===== 8. Web =====
    Show-Progress -P 73 -S "[8/9] Web信息..."
    $W = "$DIR\7_web"
    if (Test-Path "$env:SystemRoot\System32\inetsrv\config\applicationHost.config") { Copy-Item "$env:SystemRoot\System32\inetsrv\config\applicationHost.config" "$W\" -Force -ErrorAction SilentlyContinue }
    IR-Run "iis-sites" "%windir%\system32\inetsrv\appcmd.exe list site" "$W\iis_sites.txt"
    $w3svc = "$env:SystemRoot\System32\LogFiles\W3SVC"; if (Test-Path $w3svc) { Get-ChildItem "$w3svc\*" -Directory -ErrorAction SilentlyContinue | ForEach-Object { Copy-Item "$($_.FullName)\*.log" "$W" -Force -ErrorAction SilentlyContinue; if(Test-Path "$W\*.log"){Write-Log "[OK] IIS logs: $($_.FullName).log"}} } else { Write-Log "[INFO] IIS W3SVC logs not found" }
    Show-Progress -P 76 -S "[8/9] Web完成"
    Flush-Log

    # --- Service versions summary ---
    Show-Progress -P 78 -S "[8/9] 服务版本摘要..."
    $SV = "$DIR\5_filesystem\service_versions.txt"
    $iisVer = try { $reg = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\InetStp" -ErrorAction Stop; "IIS $($reg.MajorVersion).$($reg.MinorVersion)" } catch { "IIS: not installed" }
    $rdpStatus = try { $rdp = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server" -ErrorAction Stop; if($rdp.fDenyTSConnections -eq 0){"RDP: enabled"}else{"RDP: disabled"} } catch { "RDP: unable to read" }
    $sshInfo = if (Get-Service sshd -ErrorAction SilentlyContinue) { "OpenSSH: installed, status=$((Get-Service sshd).Status)" } else { "OpenSSH: not installed" }
    $javaInfo = if (Get-Command java -ErrorAction SilentlyContinue) { try { & java -version 2>&1 | Select-Object -First 1 } catch { "Java: installed" } } else { "Java: not detected" }
    $sysmonInfo = if (Get-Service Sysmon -ErrorAction SilentlyContinue) { "Sysmon: installed, service status=$((Get-Service Sysmon).Status)" } else { "Sysmon: not installed" }
    $webSvrs = @(); if (Test-Path "$env:SystemRoot\System32\inetsrv\w3wp.exe"){$webSvrs+="IIS"}; if (Get-Command nginx -ErrorAction SilentlyContinue){$webSvrs+="Nginx(PATH)"}; if (Test-Path (Join-Path $env:ProgramFiles "nginx\nginx.exe")){$webSvrs+="Nginx(ProgFiles)"}; if (Get-Command httpd -ErrorAction SilentlyContinue){$webSvrs+="Apache"}
    $lp = netstat.exe -ano | Select-String "LISTENING" | ForEach-Object { if($_ -match "TCP\s+(\S+:\d+)\s+.*LISTENING\s+(\d+)") { $iport=$matches[1]; $p=$matches[2]; try{$pn=(Get-Process -Id $p -ErrorAction SilentlyContinue).ProcessName}catch{$pn="?"}; "$iport ($pn)" } }
    @("Service version info (IR_Collect 5.4.0)";"Generated: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')";"============================";$iisVer;$rdpStatus;$sshInfo;$javaInfo;"Web servers: $(if($webSvrs.Count -gt 0){$webSvrs -join ', '}else{'none'})";"============================";"Listening ports:";$lp;"";"Sysmon status:";$sysmonInfo) | Out-File $SV -Encoding UTF8
    Write-Log "[OK] Service version summary"
    Show-Progress -P 79 -S "[8/9] Web完成"
    Add-StageResult -ModuleId "8" -Name "Web info" -Dir $W -ExpectOutput

    # --- Browser artifacts ---
    Show-Progress -P 81 -S "[8/9] 游览器记录..."
    $BA = Join-Path $DIR "browser_artifacts"
    $browserSummary = @()

    $browserPaths = @(
        @{Name="Chrome";     Path="Google\Chrome\User Data";          DB="History";       SubDir="Local"},
        @{Name="Edge";       Path="Microsoft\Edge\User Data";         DB="History";       SubDir="Local"},
        @{Name="Firefox";    Path="Mozilla\Firefox\Profiles";         DB="places.sqlite"; SubDir="Roaming"},
        @{Name="Opera";      Path="Opera Software\Opera Stable";       DB="History";       SubDir="Roaming"},
        @{Name="Brave";      Path="BraveSoftware\Brave-Browser\User Data"; DB="History"; SubDir="Local"},
        @{Name="360SE";      Path="360se6\User Data";                  DB="History";       SubDir="Roaming"},
        @{Name="QQBrowser";  Path="Tencent\QQBrowser\User Data";      DB="History";       SubDir="Roaming"},
        @{Name="Chromium";   Path="Chromium\User Data";               DB="History";       SubDir="Local"},
        @{Name="Vivaldi";    Path="Vivaldi\User Data";                DB="History";       SubDir="Local"}
    )

    $usersPath = Join-Path $systemDrive "Users"
    $userDirs = Get-ChildItem $usersPath -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -notmatch "^(Public|Default|All Users)" -and $_.Name -notlike ".*" }

    foreach ($userDir in $userDirs) {
        $userName = $userDir.Name
        foreach ($bp in $browserPaths) {
            $appData = if ($bp.SubDir -eq "Local") { Join-Path $userDir.FullName "AppData\Local" } else { Join-Path $userDir.FullName "AppData\Roaming" }
            $basePath = Join-Path $appData $bp.Path
            if (-not (Test-Path $basePath)) { continue }

            if ($bp.Name -eq "Firefox") {
                $profiles = Get-ChildItem $basePath -Directory -ErrorAction SilentlyContinue
                foreach ($prof in $profiles) {
                    $dbPath = Join-Path $prof.FullName $bp.DB
                    if (Test-Path $dbPath) {
                        $dest = "$BA\${userName}_Firefox_$($prof.Name)_places.sqlite"
                        $browserSummary += (Copy-BrowserDbSet -DbPath $dbPath -DestBase $dest -Label "$userName Firefox($($prof.Name)) places.sqlite")
                    }
                }
            } else {
                $profiles = Get-ChildItem $basePath -Directory -ErrorAction SilentlyContinue | Where-Object { Test-Path (Join-Path $_.FullName $bp.DB) }
                foreach ($prof in $profiles) {
                    $dbPath = Join-Path $prof.FullName $bp.DB
                    $dest = "$BA\${userName}_$($bp.Name)_$($prof.Name)_history.db"
                    $browserSummary += (Copy-BrowserDbSet -DbPath $dbPath -DestBase $dest -Label "$userName $($bp.Name)($($prof.Name)) History")
                }
            }
        }
    }

    if ($DeepForensic) {
        $deepBA = Join-Path $BA "deep"
        New-Item -ItemType Directory -Force -Path $deepBA | Out-Null
        foreach ($userDir in $userDirs) {
            $userName = $userDir.Name
            foreach ($bp in $browserPaths) {
                $appData = if ($bp.SubDir -eq "Local") { Join-Path $userDir.FullName "AppData\Local" } else { Join-Path $userDir.FullName "AppData\Roaming" }
                $basePath = Join-Path $appData $bp.Path
                if (-not (Test-Path $basePath)) { continue }
                if ($bp.Name -eq "Firefox") {
                    $profiles = Get-ChildItem $basePath -Directory -ErrorAction SilentlyContinue
                    foreach ($prof in $profiles) {
                        $deepDest = Join-Path $deepBA "${userName}_Firefox_$($prof.Name)"
                        New-Item -ItemType Directory -Force -Path $deepDest | Out-Null
                        $ffFiles = @("cookies.sqlite","permissions.sqlite","formhistory.sqlite","logins.json","key4.db")
                        foreach ($ff in $ffFiles) {
                            if (-not $IncludeSensitive -and $ff -in @("logins.json","key4.db")) { continue }
                            $src = Join-Path $prof.FullName $ff
                            if (Test-Path $src) {
                                $ffDest = Join-Path $deepDest $ff
                                if ($ff -like "*.sqlite") {
                                    $browserSummary += (Copy-BrowserDbSet -DbPath $src -DestBase $ffDest -Label "$userName Firefox($($prof.Name)) $ff")
                                } else {
                                    $browserSummary += (Copy-BrowserArtifact -Source $src -Dest $ffDest -Label "$userName Firefox($($prof.Name)) $ff")
                                }
                            }
                        }
                    }
                 } else {
                     $profiles = @(Get-ChildItem $basePath -Directory -ErrorAction SilentlyContinue | Where-Object { Test-Path (Join-Path $_.FullName $bp.DB) })
                     foreach ($prof in $profiles) {
                         $deepDest = Join-Path $deepBA "${userName}_$($bp.Name)_$($prof.Name)"
                         $chromiumFiles = @("Downloads","Bookmarks","Top Sites","Favicons","Login Data","Cookies","Web Data")
                         $copied = $false
                         foreach ($cf in $chromiumFiles) {
                             if (-not $IncludeSensitive -and $cf -in @("Login Data","Cookies","Web Data")) { continue }
                             $src = Join-Path $prof.FullName $cf
                             if (Test-Path -LiteralPath $src -PathType Leaf) {
                                 if (-not $copied) { New-Item -ItemType Directory -Force -Path $deepDest | Out-Null; $copied = $true }
                                 $cfDest = Join-Path $deepDest $cf
                                 if ($cf -in @("Login Data","Cookies","Web Data","Downloads")) {
                                     $browserSummary += (Copy-BrowserDbSet -DbPath $src -DestBase $cfDest -Label "$userName $($bp.Name)($($prof.Name)) $cf")
                                 } else {
                                     $browserSummary += (Copy-BrowserArtifact -Source $src -Dest $cfDest -Label "$userName $($bp.Name)($($prof.Name)) $cf")
                                 }
                             }
                         }
                     }
                 }
            }
        }
        Write-Log "[OK] Browser deep artifacts collected"
    }

    if ($browserSummary.Count -eq 0) { $browserSummary += "[NONE] No browser data found" }
    $browserSummary | Out-File "$BA\browser_summary.txt" -Encoding UTF8

    $m85files = Get-ChildItem "$BA" -File -ErrorAction SilentlyContinue
    Add-StageResult -ModuleId "8.5" -Name "Browser Artifacts" -Dir $BA -ExpectOutput
    Write-Log "[OK] Browser artifacts: found $($browserSummary.Count) records"

    # ===== 8.55. Deep forensic artifacts (v5.3, optional) =====
    if ($DeepForensic) {
        Show-Progress -P 82 -S "[8.5/9] 深度取证: 离线痕迹..."
        $O = Join-Path $DIR "0_offline"
        $hiveDir = Join-Path $O "hives"
        New-Item -ItemType Directory -Force -Path $hiveDir | Out-Null

        if ($IncludeSensitive) {
            @(@{Name="SAM";Src="HKLM\SAM";File="SAM"},@{Name="SYSTEM";Src="HKLM\SYSTEM";File="SYSTEM"},@{Name="SECURITY";Src="HKLM\SECURITY";File="SECURITY"},@{Name="SOFTWARE";Src="HKLM\SOFTWARE";File="SOFTWARE"}) | ForEach-Object {
                $dh = Join-Path $hiveDir "$($_.File).hive"
                reg.exe save $_.Src $dh /y 2>$null | Out-Null
                if (Test-Path $dh) { Write-Log "[OK] Hive saved: $($_.File)" }
                else { "reg save failed (permission or hive in use)" | Out-File "$dh.FAILED.txt" -Encoding UTF8; Write-Log "[FAIL] Hive save: $($_.File)" }
            }
        } else {
            "[SKIP] SAM/SYSTEM/SECURITY/SOFTWARE hive 未采集，需加 -IncludeSensitive" | Out-File (Join-Path $hiveDir "hives_skipped.txt") -Encoding UTF8
            Write-Log "[INFO] Sensitive hives skipped (add -IncludeSensitive to collect)"
        }

        $amcache = "$env:SystemRoot\AppCompat\Programs\Amcache.hve"
        if (Test-Path $amcache) {
            Copy-LockedEseFile -Source $amcache -Dest (Join-Path $O "Amcache.hve") -Label "Amcache.hve"
        }

        @(
            @{Name="shimcache"; Key="HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache"},
            @{Name="bam"; Key="HKLM\SYSTEM\CurrentControlSet\Services\bam\State\UserSettings"},
            @{Name="dam"; Key="HKLM\SYSTEM\CurrentControlSet\Services\dam\State\UserSettings"},
            @{Name="srum_extensions"; Key="HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SRUM\Extensions"},
            @{Name="mounted_devices"; Key="HKLM\SYSTEM\MountedDevices"}
        ) | ForEach-Object { IR-RegExport $_.Key (Join-Path $O "$($_.Name).txt") }

        $hkuKeys = @(
            "Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\Bags",
            "Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\BagMRU",
            "Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist",
            "Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs"
        )
        $hkuSids = Get-ChildItem "Registry::HKEY_USERS" -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^S-1-5-21-' } | ForEach-Object { $_.PSChildName }
        foreach ($sid in $hkuSids) {
            $safeSid = $sid -replace '[^\w\-]', '_'
            foreach ($kb in $hkuKeys) {
                $rkPath = "HKEY_USERS\$sid\$kb"
                if (Test-Path "Registry::$rkPath") {
                    IR-RegExport $rkPath (Join-Path $O ("shell_" + (Split-Path $kb -Leaf) + "_" + $safeSid + ".txt"))
                }
            }
        }

        foreach ($user in (Get-UserDirs)) {
            $jd = Join-Path $user.AppDataRoaming "Microsoft\Windows\Recent\AutomaticDestinations"
            if (Test-Path $jd) {
                Get-ChildItem $jd -File -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 200 | ForEach-Object {
                    Copy-Item $_.FullName (Join-Path $O ("jumplist_{0}_{1}" -f $user.Name, $_.Name)) -Force -ErrorAction SilentlyContinue
                }
                Write-Log "[OK] Jump lists: $($user.Name)"
            }
        }

        if (Test-Path "$env:SystemRoot\Prefetch") {
            $pfDest = Join-Path $O "prefetch"
            New-Item -ItemType Directory -Force -Path $pfDest | Out-Null
            Get-ChildItem "$env:SystemRoot\Prefetch" -Filter "*.pf" -ErrorAction SilentlyContinue | Copy-Item -Destination $pfDest -Force -ErrorAction SilentlyContinue
            Write-Log "[OK] Prefetch raw files copied"
        }

        $sru = "$env:SystemRoot\System32\sru\SRUDB.dat"
        if (Test-Path $sru) {
            Copy-LockedEseFile -Source $sru -Dest (Join-Path $O "SRUDB.dat") -Label "SRUDB.dat"
        }

        @(
            "LSASS 内存转储说明"
            "本脚本默认不执行 LSASS 转储，避免触发 Defender/EDR 告警并规避凭据泄露风险。"
            "如需转储，请在现场手动执行以下任一方式（管理员权限）："
            "  1. procdump64.exe -ma lsass.exe lsass.dmp"
            "  2. 任务管理器 -> lsass.exe -> 创建转储文件"
            "转储后请立即设置访问控制并仅在隔离环境分析。"
        ) | Out-File (Join-Path $O "lsass_dump_instructions.txt") -Encoding UTF8

        Add-StageResult -ModuleId "8.55" -Name "Deep Forensic" -Dir $O -ExpectOutput
         $deepCount = @(Get-ChildItem $O -Recurse -File -ErrorAction SilentlyContinue).Count
         Write-Log "[OK] Deep forensic artifacts: $deepCount files"
        Flush-Log
    }

    # ===== 8.6. Targeted collection (v5.3, optional) =====
    if ($Target) {
        Show-Progress -P 82 -S "[8.5/9] 定向采集: $Target..."
        $targetsDir = Join-Path $PSScriptRoot "targets"
        if (-not (Test-Path $targetsDir)) {
            $altTargets = Join-Path (Split-Path $PSScriptRoot -Parent) "config\targets"
            if (Test-Path $altTargets) { $targetsDir = $altTargets }
        }
        Invoke-TargetedCollection -TargetName $Target -OutRoot $DIR -TargetsDir $targetsDir
        Flush-Log
    }

    # ===== 9. Finalize =====
    # TEMP_MEI after comparison
    Show-Progress -P 84 -S "[9/9] TEMP_MEI 对比..."
    $TEMP_AFTER = Join-Path $DIR "temp_mei_after.csv"
    $afterMei = Get-ChildItem "$env:TEMP\_MEI*" -Directory -ErrorAction SilentlyContinue | ForEach-Object {
        [PSCustomObject]@{ FullName = $_.FullName; LastWrite = $_.LastWriteTime; Created = $_.CreationTime }
    }
    $afterMei | Export-Csv $TEMP_AFTER -NoTypeInformation -Encoding UTF8
    try {
        $beforeMei = Import-Csv (Join-Path $DIR "temp_mei_before.csv") -ErrorAction Stop
        $bPaths = @($beforeMei | ForEach-Object { $_.FullName })
        $aPaths = @($afterMei | ForEach-Object { $_.FullName })
        $newDirs = $aPaths | Where-Object { $_ -notin $bPaths }
        if ($newDirs) { $newDirs | ForEach-Object { Write-Log "[ALERT] New TEMP_MEI directory: $_" } }
        else { Write-Log "[OK] No new TEMP_MEI directories" }
    } catch {
        Write-Log "[WARN] TEMP_MEI comparison failed: $($_.Exception.Message)"
    }
    Write-Log "[OK] TEMP_MEI comparison done"

    Show-Progress -P 86 -S "[9/9] 计算元数据..."
    $ips = try { (Get-NetIPAddress -AddressFamily IPv4 -ErrorAction Stop | Where-Object { $_.InterfaceAlias -notmatch 'Loopback' }).IPAddress -join ', ' } catch {
        try { (Get-WmiObject Win32_NetworkAdapterConfiguration -Filter "IPEnabled=True" -ErrorAction Stop | Where-Object { $_.IPAddress -and $_.IPAddress -notmatch '^127\.' }).IPAddress -join ', ' } catch { "" }
    }
    $os = try { (Get-CimInstance Win32_OperatingSystem -ErrorAction Stop).Caption } catch { "Unknown" }
    $allFiles = Get-ChildItem $DIR -Recurse -File -ErrorAction SilentlyContinue
    $fileCount = @($allFiles).Count
    $totalBytes = ($allFiles | Measure-Object -Property Length -Sum).Sum
    $rawSize = if ($totalBytes) { "{0:N1} MB" -f ($totalBytes / 1MB) } else { "0 B" }

    @"
IR Collection Metadata
=======================
Host: $HOSTNAME
IP(s): $ips
OS: $os
Time: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')
Script version: IR_Collect 5.4.0
Mode: $(if($DeepForensic){'deep'}else{'quick'})
ScanDepth: $ScanDepth
SkipFileScan: $SkipFileScan
IncludeSensitive: $IncludeSensitive
File count: $fileCount
Total size: $rawSize
Signatures: total $stTotal, valid $stValid, unsigned $stUnsigned
Process anomalies: $($ar.Count)
"@ | Out-File "$DIR\IR_metadata.txt" -Encoding UTF8

    Show-Progress -P 88 -S "[9/9] 文件清单..."
    Get-ChildItem $DIR -Recurse -File -ErrorAction SilentlyContinue | Select-Object FullName, Length, LastWriteTime | Export-Csv "$DIR\file_manifest.csv" -NoTypeInformation -Encoding UTF8

    Show-Progress -P 90 -S "[9/9] 采集清单..."
    $mfest = @{
        schema="ir-collection-manifest-v1"
        hostname=$HOSTNAME
        collection_time=(Get-Date -Format "yyyy-MM-ddTHH:mm:ssZ")
        script_version="5.4.0"
        mode=$(if($DeepForensic){"deep"}else{"quick"})
        deep_forensic=$([bool]$DeepForensic)
        include_sensitive=$([bool]$IncludeSensitive)
        skip_file_scan=$([bool]$SkipFileScan)
        include_system_dirs=$([bool]$IncludeSystemDirs)
        scan_depth=$ScanDepth
        total_modules=$moduleStatus.Count
        modules_ok=($moduleStatus | Where-Object {$_.status -eq "ok"}).Count
        modules_partial=($moduleStatus | Where-Object {$_.status -eq "partial"}).Count
        modules_failed=($moduleStatus | Where-Object {$_.status -eq "failed"}).Count
        errors=@($moduleStatus | Where-Object {$_.error -ne ""} | ForEach-Object {"$($_.module_id) $($_.name): $($_.error)"})
        modules=@($moduleStatus)
        zip_sha256_expected=""
    } | ConvertTo-Json -Depth 3
    $mfest | Out-File "$DIR\collection_manifest.json" -Encoding UTF8
    Write-Log "[OK] Collection manifest"

    # --- Compression ---
    Show-Progress -P 94 -S "[9/9] 压缩中..."
    Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction SilentlyContinue
    try {
        if (Test-Path $ZIP) { Remove-Item $ZIP -Force -ErrorAction Stop }
        [System.IO.Compression.ZipFile]::CreateFromDirectory($DIR, $ZIP, [System.IO.Compression.CompressionLevel]::Optimal, $false)
        Write-Log "[OK] Compression done: $ZIP"
        $zipHash = (Get-FileHash $ZIP -Algorithm SHA256 -ErrorAction Stop).Hash
        $zipLeaf = [System.IO.Path]::GetFileName($ZIP)
        $shaSidecar = "$ZIP.sha256"
        try {
            "$zipHash  $zipLeaf" | Out-File $shaSidecar -Encoding ASCII
            Write-Log "[OK] ZIP SHA256 sidecar: $shaSidecar"
        } catch {
            Write-Log "[WARN] ZIP SHA256 sidecar write failed: $($_.Exception.Message)"
        }
        $zipSize = if (Test-Path $ZIP) { "{0:N1} MB" -f ((Get-Item $ZIP).Length / 1MB) } else { "Compression failed" }
        $zipFileCount = 0
        $zipReader = $null
        try {
            $zipReader = [System.IO.Compression.ZipFile]::OpenRead($ZIP)
            $zipFileCount = $zipReader.Entries.Count
        } catch { $zipFileCount = -1 }
        finally {
            if ($zipReader) { $zipReader.Dispose(); $zipReader = $null }
        }
        if ($zipFileCount -gt 0) { Write-Log "[OK] ZIP contains $zipFileCount files" }
        else { Write-Log "[WARN] ZIP may be corrupted or empty" }
    } catch {
        Write-Log "[ERROR] Compression failed: $($_.Exception.Message)"
        $zipHash = "Failed"
        $zipSize = "Failed"
    }

    Write-Log "[=== Collection finished $(Get-Date -Format $fmt) ===]"
    Write-Log "ZIP: $ZIP | SHA256: $zipHash"
    Flush-Log

    Show-Progress -P 100 -S "收集完成！"
    Start-Sleep -Milliseconds 200
    Close-Progress

    # ---------- Completion popup ----------
    if ($hasUI) {
        $rf = New-Object System.Windows.Forms.Form
        $rf.Text = "IR取证收集完成"
        $rf.Size = New-Object System.Drawing.Size(500, 290)
        $rf.StartPosition = "CenterScreen"
        $rf.FormBorderStyle = "FixedDialog"
        $rf.MaximizeBox = $false
        $rf.BackColor = [System.Drawing.Color]::FromArgb(30,30,30)

        $tl = New-Object System.Windows.Forms.Label
        $tl.Location = New-Object System.Drawing.Point(20, 15)
        $tl.Size = New-Object System.Drawing.Size(450, 30)
        $tl.Text = "IR取证收集完成！"
        $tl.ForeColor = [System.Drawing.Color]::FromArgb(100,255,100)
        $tl.Font = New-Object System.Drawing.Font("Microsoft YaHei UI", 14, [System.Drawing.FontStyle]::Bold)
        $rf.Controls.Add($tl)

        $il = New-Object System.Windows.Forms.Label
        $il.Location = New-Object System.Drawing.Point(20, 55)
        $il.Size = New-Object System.Drawing.Size(450, 140)
        $il.ForeColor = [System.Drawing.Color]::White
        $il.Font = New-Object System.Drawing.Font("Microsoft YaHei UI", 9)
        $hashDisplay = if ($zipHash -and $zipHash.Length -ge 32) { $zipHash.Substring(0,32) + "..." } else { $zipHash }
        $sizeDisplay = if ($zipSize) { $zipSize } else { "未知" }
        $il.Text = "压缩包: $ZIP`n大小:   $sizeDisplay`nSHA256: $hashDisplay`n`n文件数: $(if($zipFileCount -gt 0){$zipFileCount}else{'未知'}) (ZIP内) | 主机: $HOSTNAME`n签名: 有效$stValid / 无签名$stUnsigned`n异常进程: $($ar.Count) 条`n`n请将此 ZIP 文件拖入 Codex 对话窗口即可自动分析。"
        $rf.Controls.Add($il)

        $ob = New-Object System.Windows.Forms.Button
        $ob.Location = New-Object System.Drawing.Point(20, 205)
        $ob.Size = New-Object System.Drawing.Size(140, 30)
        $ob.Text = "打开目录"
        $ob.BackColor = [System.Drawing.Color]::FromArgb(60,60,60)
        $ob.ForeColor = [System.Drawing.Color]::White
        $ob.FlatStyle = "Flat"
        $ob.Add_Click({ try { Start-Process "explorer.exe" "/select,`"$ZIP`"" } catch {} })
        $rf.Controls.Add($ob)

        $eb = New-Object System.Windows.Forms.Button
        $eb.Location = New-Object System.Drawing.Point(180, 205)
        $eb.Size = New-Object System.Drawing.Size(140, 30)
        $eb.Text = "退出"
        $eb.BackColor = [System.Drawing.Color]::FromArgb(60,60,60)
        $eb.ForeColor = [System.Drawing.Color]::White
        $eb.FlatStyle = "Flat"
        $eb.Add_Click({ $rf.Close() })
        $rf.Controls.Add($eb)

        [void]$rf.ShowDialog()
    }

    # Cleanup temp directory only if ZIP is valid
    $zipItem = Get-Item $ZIP -ErrorAction SilentlyContinue
    if ($zipItem -and $zipItem.Length -gt 0) {
        Remove-Item $DIR -Recurse -Force -ErrorAction SilentlyContinue
        if (Test-Path $DIR) {
            try {
                $warnDir = Join-Path $BASE "cleanup_warn.log"
                Add-Content $warnDir "$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') collection dir still present after delete: $DIR" -Encoding UTF8
            } catch {}
            Write-Log "[WARN] Collection directory still present after delete: $DIR"
            Flush-Log
        }
    } else {
        Write-Log "[WARN] ZIP not generated or empty, keeping temp directory: $DIR"
        Flush-Log
    }
} catch {
    Close-Progress
    $em = "错误: $($_.Exception.Message)`n行: $($_.InvocationInfo.ScriptLineNumber)"
    Write-Log $em
    Flush-Log
    try { [System.Windows.Forms.MessageBox]::Show($em, "IR取证 - 错误", "OK", "Error") } catch {}
}
