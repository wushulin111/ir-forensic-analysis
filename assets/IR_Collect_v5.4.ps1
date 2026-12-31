# ============================================================
# Windows IR Forensic Collection Script v5.4.0 (ASCII/UTF-8 BOM)
# Collection order: volatility (most volatile -> persistent)
# Compatible: PowerShell 4.0+
# ============================================================

 param(
     [string]$Target = "",
     [switch]$DeepForensic,
     [switch]$SkipFileScan,
     [switch]$IncludeSystemDirs,
     [switch]$RecoverClearedLogs,
     [switch]$CheckFileMetadata,
     [switch]$CheckMemoryRegions,
     [string]$TargetRules,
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
    $global:IRCode = 1; return
}

$systemDrive = $env:SystemDrive
$HOSTNAME = $env:COMPUTERNAME
$TIMESTAMP = (Get-Date -Format "yyyyMMdd_HHmmss") + "_" + [Guid]::NewGuid().ToString("N").Substring(0,8)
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
    if ($LOG -and $logBuf.Length -gt 0) {
        Add-Content $LOG $logBuf.ToString() -Encoding UTF8 -ErrorAction SilentlyContinue
        $logBuf.Clear() | Out-Null
        $global:logCounter = 0
    }
}

# ---------- Elevation ----------
# The EXE requests elevation once, after the operator clicks Start.
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { throw "请通过原版界面确认管理员权限。" }

# ---------- Progress bar ----------
Add-Type -AssemblyName System.Windows.Forms, System.Drawing -ErrorAction SilentlyContinue
$global:pf = $null; $global:pb = $null; $global:pl = $null
function Show-Progress {
    param([string]$T, [int]$P, [string]$S)
    if ($null -eq $global:pf) {
        $global:pf = New-Object System.Windows.Forms.Form
        $global:pf.Text = "应急取证采集 v5.4.0.5"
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
if (!('IRLocalRunner' -as [type])) { Add-Type -ErrorAction Stop -TypeDefinition @'
using System;
using System.IO;
using System.Text;
using System.Diagnostics;
using System.Threading;
using System.Globalization;

public static class IRLocalRunner {
    public static int Run(string file,string args,string outFile,string errFile,int milliseconds) {
        using(Process job=new Process()) {
            ProcessStartInfo info=new ProcessStartInfo(file,args);
            info.UseShellExecute=false;
            info.CreateNoWindow=true;
            info.WorkingDirectory=Environment.SystemDirectory;
            info.RedirectStandardOutput=true;
            info.RedirectStandardError=true;
            job.StartInfo=info;
            if(!job.Start()) throw new IOException("Cannot start utility");
            Exception streamError=null;
            Thread stdout=new Thread(delegate(){
                try{ Pump(job.StandardOutput.BaseStream,outFile); }catch(Exception ex){streamError=ex;}
            });
            Thread stderr=new Thread(delegate(){
                try{ Pump(job.StandardError.BaseStream,errFile); }catch(Exception ex){streamError=ex;}
            });
            stdout.IsBackground=true; stderr.IsBackground=true;
            stdout.Start(); stderr.Start();
            bool ended=job.WaitForExit(milliseconds);
            if(!ended) {try{job.Kill();job.WaitForExit(1200);}catch(InvalidOperationException){} }
            if(!stdout.Join(2000)||!stderr.Join(2000)) throw new IOException("Output still open");
            if(streamError!=null) throw streamError;
            return ended? job.ExitCode : -1000124;
        }
    }
    static void Pump(Stream source,string file) {
        using(FileStream target=new FileStream(file,FileMode.CreateNew,FileAccess.Write,FileShare.None)){
            byte[] bytes=new byte[16384];
            int n;
            while((n=source.Read(bytes,0,bytes.Length))>0) {
                if(target.Length+n>64*1024*1024) throw new IOException("output exceeds 64 MiB");
                target.Write(bytes,0,n);
            }
        }
    }
}

// Existing NTFS journal only. Never create or change a journal. Do not resolve file IDs to paths.
public static class IRTraceJournal {
    [System.Runtime.InteropServices.DllImport("kernel32.dll",CharSet=System.Runtime.InteropServices.CharSet.Unicode,SetLastError=true)]
    static extern Microsoft.Win32.SafeHandles.SafeFileHandle CreateFile(string name,uint access,uint share,IntPtr sec,uint mode,uint flags,IntPtr template);
    [System.Runtime.InteropServices.DllImport("kernel32.dll",SetLastError=true)]
    static extern bool GetFileInformationByHandle(Microsoft.Win32.SafeHandles.SafeFileHandle h,[System.Runtime.InteropServices.Out] byte[] data);
    [System.Runtime.InteropServices.DllImport("kernel32.dll",SetLastError=true)]
    static extern bool DeviceIoControl(Microsoft.Win32.SafeHandles.SafeFileHandle h,uint op,byte[] input,int size,[System.Runtime.InteropServices.Out]byte[] output,int max,out int actual,IntPtr overlap);
    static string Quote(string value){
        if(value.Length>0 && "=+@-".IndexOf(value[0])>=0)value="'"+value;
        return "\""+value.Replace("\"","\"").Replace("\n"," ").Replace("\r"," ")+"\"";
    }
    public static int Filter(byte[] buf,int count,System.Collections.Generic.Dictionary<ulong,string> allowed,TextWriter sink,ref int skipped){
        if(count<8||count>buf.Length)throw new InvalidDataException("USN header");
        int rows=0;
        for(int i=8;i<count;){
            if(count-i<8) throw new InvalidDataException("short record");
            int length=BitConverter.ToInt32(buf,i);
            if(length<8 || length>count-i) throw new InvalidDataException("invalid USN size");
            if(BitConverter.ToUInt16(buf,i+4)!=2 || length<60){skipped++;i+=length;continue;}
            string scope;
            if(allowed.TryGetValue(BitConverter.ToUInt64(buf,i+16),out scope)){
                int size=BitConverter.ToUInt16(buf,i+56),offset=BitConverter.ToUInt16(buf,i+58);
                if(offset<60||offset+size>length||size%2!=0)throw new InvalidDataException("USN name");
                uint reason=BitConverter.ToUInt32(buf,i+40);
                string name=Encoding.Unicode.GetString(buf,i+offset,size);
                if((reason & 0x3300)!=0 && System.Text.RegularExpressions.Regex.IsMatch(name,@"(?i)\.(exe|dll|sys|ps1|cmd|bat|vbs|js|msi|scr|hta|lnk)$")){
                    string action="";
                    if((reason&0x100)!=0)action+="create ";
                    if((reason&0x200)!=0)action+="delete ";
                    if((reason&0x1000)!=0)action+="rename_old ";
                    if((reason&0x2000)!=0)action+="rename_new ";
                    sink.WriteLine(DateTime.FromFileTimeUtc(BitConverter.ToInt64(buf,i+32)).ToString("o")+","+Quote(scope)+","+Quote(name)+",FRN-"+BitConverter.ToUInt64(buf,i+8).ToString("X16")+","+BitConverter.ToInt64(buf,i+24)+","+action.Trim());
                    rows++;
                }
            }
            i+=length;
        }
        return rows;
    }
    public static string Read(string drive,string[] paths,string dest){
        if(!System.Text.RegularExpressions.Regex.IsMatch(drive,@"^[A-Za-z]:$"))return "unsupported|0|drive";
        System.Collections.Generic.Dictionary<ulong,string> map=new System.Collections.Generic.Dictionary<ulong,string>();
        foreach(string path in paths){
            if(!path.StartsWith(drive+"\\",StringComparison.OrdinalIgnoreCase))continue;
            using(Microsoft.Win32.SafeHandles.SafeFileHandle dir=CreateFile(path,0,7,IntPtr.Zero,3,0x02000000,IntPtr.Zero)){
                byte[] info=new byte[52];
                if(!dir.IsInvalid&&GetFileInformationByHandle(dir,info)&&(BitConverter.ToUInt32(info,0)&0x400)==0){
                    ulong id=((ulong)BitConverter.ToUInt32(info,44)<<32)|BitConverter.ToUInt32(info,48);
                    map[id]=path;
                }
            }
        }
        if(map.Count==0)return "skipped|0|no eligible directories on system volume";
        using(Microsoft.Win32.SafeHandles.SafeFileHandle vol=CreateFile(@"\\.\"+drive,0x80000000,7,IntPtr.Zero,3,0,IntPtr.Zero)){
            if(vol.IsInvalid)return "denied|0|system volume read not permitted";
            byte[] data=new byte[128];
            int n;
            if(!DeviceIoControl(vol,0x900f4,null,0,data,data.Length,out n,IntPtr.Zero)||n<56)
                return "unavailable|0|query code "+System.Runtime.InteropServices.Marshal.GetLastWin32Error();
            long first=BitConverter.ToInt64(data,8),end=BitConverter.ToInt64(data,16);
            long start=Math.Max(first,(end-8*1024*1024)&~4095L),cursor=start;
            byte[] opt=new byte[40],buf=new byte[65536];
            Buffer.BlockCopy(data,0,opt,32,8);
            Buffer.BlockCopy(BitConverter.GetBytes((uint)0x3300),0,opt,8,4);
            int rows=0,skipped=0;
            string state="ok";
            Stopwatch timer=Stopwatch.StartNew();
            using(StreamWriter output=new StreamWriter(dest,false,Encoding.UTF8)){
                output.WriteLine("TimeUtc,TraceRoot,FileName,FileReference,USN,Reason");
                while(cursor<end){
                    if(timer.ElapsedMilliseconds>6000||rows>=4000){state="truncated";break;}
                    Buffer.BlockCopy(BitConverter.GetBytes(cursor),0,opt,0,8);
                    if(!DeviceIoControl(vol,0x900bb,opt,opt.Length,buf,buf.Length,out n,IntPtr.Zero)||n<8){
                        state="partial";skipped++;break;
                    }
                    long next=BitConverter.ToInt64(buf,0);
                    rows+=Filter(buf,n,map,output,ref skipped);
                    if(next<=cursor){state="partial";break;}
                    cursor=next;
                }
            }
            if(skipped!=0)state="partial";
            if(state=="ok" && rows==0)state="empty";
            return state+"|"+rows+"|direct trace parents="+map.Count+" USN="+start+".."+cursor+" journal="+first+".."+end+" skipped="+skipped;
        }
    }
}

'@
}
# Local Windows incident-response helpers. Compatible with Windows PowerShell 2.
$script:irStatus = New-Object Collections.ArrayList
function IR-Note($item,$state,$count,$detail,$elapsed=0) {
    $row=New-Object PSObject -Property @{Source=$item;Status=$state;Records=$count;Detail=$detail;ElapsedMs=$elapsed;ObservedUtc=[DateTime]::UtcNow.ToString("o")}
    [void]$script:irStatus.Add($row)
    Write-Log "[$state] $item $count $detail"
}
function IR-WriteStatus($root) {
    $script:irStatus | Select-Object Source,Status,Records,Detail,ElapsedMs,ObservedUtc | Export-Csv -Path (Join-Path $root 'source_status.csv') -NoTypeInformation -Encoding UTF8 -ErrorAction Stop
}
function IR-HasGaps {
    return (@($script:irStatus | Where-Object { $_.Status -match '^(partial|failed|timeout|denied|truncated|locked|unavailable)$' }).Count -gt 0)
}
function Get-IRWmi {
    [CmdletBinding()]
    param([Parameter(Position=0)][string]$Class,[string]$Filter,[string]$Namespace='root\cimv2')
    if ($Class -notmatch '^[A-Za-z_][A-Za-z_0-9]*$' -or $Namespace -notmatch '^root\\(cimv2|subscription)$') {throw 'invalid local class'}
    $query="SELECT * FROM $Class"
    if ($Filter) { $query+=" WHERE $Filter" }
    $search=New-Object System.Management.ManagementObjectSearcher
    try {
        $search.Scope.Path.Path="\\.\$Namespace"
        $search.Scope.Options.Timeout=[TimeSpan]::FromSeconds(12)
        $search.Options.Timeout=[TimeSpan]::FromSeconds(12)
        $search.Options.ReturnImmediately=$true
        $search.Query.QueryString=$query
        $wait=[Diagnostics.Stopwatch]::StartNew()
        foreach ($entry in $search.Get()) {
            if ($wait.Elapsed.TotalSeconds -gt 25) {IR-Note "WMI/$Class" 'truncated' 0 'enumeration time budget'; break}
            $entry
        }
    } catch {IR-Note "WMI/$Class" 'unavailable' 0 $_.Exception.Message;throw}
    finally {$search.Dispose()}
}

function IR-Exec($label,$command,$path,[int]$limit=25,[switch]$Silent) {
    $watch=[Diagnostics.Stopwatch]::StartNew()
    $status='failed'; $rc=''; $proc=$null; $n=0
    $tmp=$path+'.stdout.tmp'; $errFile=$path+'.stderr.tmp'
    try {
        $tokens=$command.Trim() -split '\s+',2
        $bin=[Environment]::ExpandEnvironmentVariables($tokens[0])
        if (![IO.Path]::IsPathRooted($bin)) { $bin=Join-Path ([Environment]::SystemDirectory) $bin }
        if (![IO.File]::Exists($bin)) { $status='unsupported';$rc='tool not found';return }
        $arguments=''
        if ($tokens.Count -gt 1) {$arguments=$tokens[1]}
        $rc=[IRLocalRunner]::Run($bin,$arguments,$tmp,$errFile,($limit*1000))
        if ($rc -eq 0) {$status='ok'}
        elseif ($rc -eq -1000124) {$status='timeout'}
        elseif ($rc -eq 5) {$status='denied'}
        if ([IO.File]::Exists($tmp)) {
            $enc=[Text.Encoding]::GetEncoding([Globalization.CultureInfo]::CurrentCulture.TextInfo.OEMCodePage)
            $lines=[IO.File]::ReadAllLines($tmp,$enc)
            $n=$lines.Length
            if (!$Silent) { [IO.File]::WriteAllLines($path,$lines,[Text.Encoding]::UTF8) }
            if (!$Silent -and !$n -and $status -eq 'ok') { $status='empty' }
        }
    } catch { $rc=$_.Exception.Message }
    finally {
        if ($proc) {$proc.Dispose()}
        foreach ($temp in @($tmp,$errFile)) {try {[IO.File]::Delete($temp)}catch{}}
        if (!$Silent -and $status -notmatch '^(ok|empty)$') {
            $message="(Error: $label $status $rc)"
            if ($status -eq 'unsupported') {$message="[SKIP] $label unavailable"}
            if ($n -gt 0) { $message | Out-File ($path+'.FAILED.txt') -Encoding UTF8 }
            else {$message | Out-File $path -Encoding UTF8}
        }
        IR-Note $label $status $n ("exit/detail "+$rc) $watch.ElapsedMilliseconds
    }
}
function IR-RunKeys($folder) {
    foreach($leaf in @('Run','RunOnce')) {
        $merged=@()
        foreach ($hive in @('HKLM','HKCU')) {
            $key="$hive\Software\Microsoft\Windows\CurrentVersion\$leaf"
            $file=Join-Path $folder ($leaf+'_'+$hive+'.txt')
            IR-Exec ($leaf+'_'+$hive) ('reg.exe query "'+$key+'" /s') $file
            $merged += "===== $key ====="
            if ([IO.File]::Exists($file)) { $merged += Get-Content -LiteralPath $file -Encoding UTF8 }
        }
        $merged | Out-File (Join-Path $folder ($leaf+'.txt')) -Encoding UTF8
    }
}
function IR-CheckAccounts($folder) {
    $messages=New-Object Collections.ArrayList
    $state='ok'
    try {
        $accounts=@(Import-Csv (Join-Path $folder 'wmi_users.csv') -ErrorAction Stop | Where-Object {$_.SID})
        $localFile=Join-Path $folder 'local_users.csv'
        $local=@()
        if ([IO.File]::Exists($localFile)) {$local=@(Import-Csv $localFile | Where-Object {$_.SID})}
        $userText=[IO.File]::ReadAllLines((Join-Path $folder 'users.txt'),[Text.Encoding]::UTF8)
        $started=$false; $seen=@{}
        foreach ($ln in $userText) {
            if ($ln -match '^\s*-{4,}\s*$') { $started=$true; continue }
            if (!$started -or $ln -match '^\s*$|命令成功完成|command completed|completed successfully') {continue}
            foreach ($u in ($ln.Trim() -split '\s{2,}')) { if ($u) {$seen[$u]=$true} }
        }
        if ($accounts.Count -eq 0 -or !$started -or $seen.Count -eq 0) {throw 'Insufficient local account sources'}
        $bySid=@{}; $byName=@{}
        foreach ($u in $accounts) { $bySid[$u.SID]=$u.Name; $byName[$u.Name]=$true
            if (!$seen.ContainsKey($u.Name)) {[void]$messages.Add("[REVIEW] WMI only / net formatting: $($u.Name)")}
        }
        foreach ($name in $seen.Keys) { if (!$byName.ContainsKey($name)) {[void]$messages.Add("[REVIEW] net only / formatting: $name")} }
        if ($local.Count) {
            $localIds=@{}
            foreach ($u in $local) { $localIds[$u.SID]=$u.Name; if ($bySid[$u.SID] -ne $u.Name) {[void]$messages.Add("[REVIEW] SID mismatch: $($u.SID)")} }
            foreach ($sid in $bySid.Keys) {if (!$localIds.ContainsKey($sid)){[void]$messages.Add("[REVIEW] WMI SID only: $sid")}}
        }
        $profiles=Join-Path $folder 'profilelist_users.csv'
        if ([IO.File]::Exists($profiles)) { foreach($u in (Import-Csv $profiles)) {
            if ($u.SID -and !$bySid.ContainsKey($u.SID)) {[void]$messages.Add("[INFO] Unmapped profile SID, possibly domain or removed: $($u.SID)")}
        }}
        if (!$messages.Count) {[void]$messages.Add("[OK] Local names agree. WMI $($accounts.Count), independent local SIDs $($local.Count)")}
    } catch {$state='partial';[void]$messages.Add('[UNKNOWN] insufficient sources, see source_status.csv')}
    $messages | Out-File (Join-Path $folder 'hidden_account_crosscheck.txt') -Encoding UTF8
    IR-Note 'account_crosscheck' $state $messages.Count 'differences require review'
}
function IR-VssLogs($dest) {
    [void][IO.Directory]::CreateDirectory($dest)
    $notes=New-Object Collections.ArrayList
    $num=0; $state='empty'; $watch=[Diagnostics.Stopwatch]::StartNew()
    try {
        $copies=@(Get-IRWmi Win32_ShadowCopy -ErrorAction Stop)
        $vol=Get-IRWmi Win32_Volume -Filter ("DriveLetter='"+$env:SystemDrive+"'") -ErrorAction Stop
        if (!$vol.DeviceID) {throw 'system volume not resolved'}
        foreach ($copy in $copies) {
            if ($copy.VolumeName -ne $vol.DeviceID) {continue}
            $dev=[string]$copy.DeviceObject
            if ($dev -notmatch '^\\\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy([0-9]+)$') { $state='partial';continue }
            $sub=[IO.Path]::Combine($dest,('VSS'+$Matches[1]))
            $src=$dev+$env:SystemRoot.Substring(2)+'\System32\winevt\Logs'
            try {
                foreach ($file in [IO.Directory]::GetFiles($src,'*.evtx')) {
                    if ($watch.Elapsed.TotalSeconds -gt 60 -or $num -ge 100) {$state='truncated';break}
                    $fi=New-Object IO.FileInfo($file)
                    if ($fi.Length -le 0 -or $fi.Length -gt 128MB -or ($fi.Attributes -band [IO.FileAttributes]::ReparsePoint)) {$state='partial';continue}
                    [void][IO.Directory]::CreateDirectory($sub)
                    $to=[IO.Path]::Combine($sub,$fi.Name)
                    [IO.File]::Copy($file,$to,$false)
                    $test=New-Object IO.FileInfo($to)
                    if ($test.Length -ne $fi.Length) {throw 'length mismatch'}
                    $num++
                    [void]$notes.Add("copied $($copy.ID) $($fi.Name) $($fi.Length)")
                }
            } catch {$state='partial';[void]$notes.Add("unreadable $($copy.ID): $($_.Exception.Message)")}
        }
        if ($num -and $state -eq 'empty') {$state='ok'}
    } catch {$state='unavailable';[void]$notes.Add($_.Exception.Message)}
    [void]$notes.Add("state=$state copied=$num (existing snapshots only, content not yet validated)")
    $notes | Out-File (Join-Path $dest 'recovery_notes.txt') -Encoding UTF8
    IR-Note 'existing_snapshot_logs' $state $num 'see recovery_notes.txt' $watch.ElapsedMilliseconds
}
function IR-LoadXml($file) {
    $doc=New-Object Xml.XmlDocument
    $doc.XmlResolver=$null
    $settings=New-Object Xml.XmlReaderSettings
    $settings.ProhibitDtd=$true
    $settings.XmlResolver=$null
    $reader=[Xml.XmlReader]::Create($file,$settings)
    try {$doc.Load($reader)} finally {$reader.Close()}
    return $doc
}
function IR-Sites($config,$folder) {
    $num=0; $state='empty';$watch=[Diagnostics.Stopwatch]::StartNew()
    if (![IO.File]::Exists($config)) {IR-Note 'IIS' 'unsupported' 0 'no applicationHost.config';return}
    try {
        $doc=IR-LoadXml $config
        $sites=$doc.SelectSingleNode('/configuration/system.applicationHost/sites')
        foreach ($site in $sites.SelectNodes('site')) {
            $id=$site.GetAttribute('id')
            if ($id -notmatch '^\d+$') {continue}
            $logDir='%SystemDrive%\inetpub\logs\LogFiles'
            foreach ($node in @($sites.SelectSingleNode('siteDefaults/logFile'),$site.SelectSingleNode('logFile'))) {
                if ($node -and $node.GetAttribute('directory')) {$logDir=$node.GetAttribute('directory')}
            }
            $src=[Environment]::ExpandEnvironmentVariables($logDir)+'\W3SVC'+$id
            if (!(Test-IRLocalDirectory $src) -or $src -match '\\(Users|Documents and Settings|Desktop|Downloads|Documents|桌面|文档|下载)\\') {IR-Note "IIS-$id" 'unavailable' 0 'missing or excluded local log path';$state='partial';continue}
            $sub=[IO.Path]::Combine($folder,"W3SVC$id")
            [void][IO.Directory]::CreateDirectory($sub)
            $n=0
            $list=@(Get-ChildItem -LiteralPath $src -Filter '*.log' -ErrorAction Stop | Where-Object {!$_.PSIsContainer -and !($_.Attributes -band [IO.FileAttributes]::ReparsePoint)} | Sort-Object LastWriteTimeUtc -Descending)
            foreach ($file in $list) {
                if ($n -ge 30 -or $watch.Elapsed.TotalSeconds -gt 60) {$state='truncated';break}
                if ($file.Length -gt 128MB) {$state='truncated';continue}
                [IO.File]::Copy($file.FullName,[IO.Path]::Combine($sub,$file.Name),$false)
                $num++; $n++
            }
            IR-Note "IIS-$id" $(if($n -lt $list.Count){'truncated'}elseif($n){'ok'}else{'empty'}) $n ("available "+$list.Count)
        }
        if ($state -eq 'empty' -and $num) {$state='ok'}
    } catch {$state='partial';Write-Log ("[WARN] IIS "+$_.Exception.Message)}
    IR-Note 'IIS' $state $num 'site-separated local logs' $watch.ElapsedMilliseconds
}

function IR-SafeField($value) {
    $s=([string]$value -replace '[\r\n\t]',' ')
    if ($s.Length -gt 512) {$s=$s.Substring(0,512)}
    if ($s -match '^\s*[=+@-]') {return ("'"+$s)}
    return $s
}
function IR-Number($value) {
    if ($value -match '^0x[0-9a-f]+$') {try {return [Convert]::ToUInt64($value.Substring(2),16)}catch{}}
    return $value
}
function IR-History($root) {
    $sub=Join-Path $root 'history'
    [void][IO.Directory]::CreateDirectory($sub)
    $rows=New-Object Collections.ArrayList
    $channels=@(
        'Security|4688,4689,4697,4698,4699,4700,4701,4702,4660,4657,1102,5156,5157,4625,4648,4720,4732',
        'System|104,7036,7040,7045',
        'Microsoft-Windows-PowerShell_Operational|4103,4104',
        'Microsoft-Windows-Sysmon_Operational|1,3,5,11,12,13,14,19,20,21,22,23,26',
        'Microsoft-Windows-TaskScheduler_Operational|100,102,106,140,141,200,201',
        'Microsoft-Windows-WMI-Activity_Operational|5857,5858,5859,5860,5861',
        'Microsoft-Windows-TerminalServices-LocalSessionManager_Operational|21,22,23,24,25',
        'Microsoft-Windows-TerminalServices-RemoteConnectionManager_Operational|1149')
    if (!(Get-Command Get-WinEvent -ErrorAction SilentlyContinue)) { IR-Note 'history' 'unsupported' 0 'no EVTX reader, see classic EVT exports';return }
    foreach ($spec in $channels) {
        $timer=[Diagnostics.Stopwatch]::StartNew()
        $key,$ids=$spec.Split('|')
        $candidates=@($key)
        if ($key -like '*Sysmon*') {$candidates+='Sysmon_Operational'}
        $src=$null
        foreach ($folder in @($root,(Join-Path $root 'extended'))) {
            foreach ($prefix in $candidates) {
                foreach ($suffix in @('.evtx','_last7d.evtx')) {
                    $f=Join-Path $folder ($prefix+$suffix)
                    if (!$src -and [IO.File]::Exists($f)) {$src=$f}
                }
            }
        }
        if (!$src) {IR-Note "history/$key" 'skipped' 0 'source not exported';continue}
        $state='ok';$n=0;$info='';$first='';$last=''
        try {
            $expr=(($ids.Split(',') | ForEach-Object {"EventID=$_"}) -join ' or ')
            $query=New-Object System.Diagnostics.Eventing.Reader.EventLogQuery($src,([System.Diagnostics.Eventing.Reader.PathType]::FilePath),("*[System["+$expr+"]]"))
            $query.ReverseDirection=$true
            $reader=New-Object System.Diagnostics.Eventing.Reader.EventLogReader($query)
            try {
                while ($true) {
                    $ev=$reader.ReadEvent()
                    if (!$ev) {break}
                    try {
                        if ($n -ge 1500 -or $timer.Elapsed.TotalSeconds -gt 12) {$state='truncated';break}
                        $m=@{}
                        $doc=[xml]$ev.ToXml()
                        foreach ($node in $doc.SelectNodes("//*[local-name()='EventData']/*[local-name()='Data']")) {
                            $field=$node.GetAttribute('Name')
                            if ($field -and $field -notmatch 'CommandLine|ScriptBlockText|Payload|Password') {$m[$field]=$node.InnerText}
                        }
                        foreach ($node in $doc.SelectNodes("//*[local-name()='UserData']/*/*")) {
                            if ($node.LocalName -match '^(Address|User|ClientProcessId|OperationId|SessionID)$') {$m[$node.LocalName]=$node.InnerText}
                        }
                        $at=$ev.TimeCreated.ToUniversalTime().ToString('o')
                        if (!$last) {$last=$at}; $first=$at
                        $image=$m.Image; $id=$m.ProcessId;$pp=$m.ParentProcessId
                        if ($ev.Id -eq 4688) {$image=$m.NewProcessName;$id=$m.NewProcessId;$pp=$m.ProcessId}
                        if (!$image) {$image=$m.ProcessName};if (!$image) {$image=$m.Application}
                        if (!$id) {$id=$m.ClientProcessId}
                        if (!$id -and $key -like '*PowerShell*') {$id=$ev.ProcessId}
                        $obj=''
                        foreach ($k in 'TaskName','ServiceName','ScriptBlockId','QueryName','OperationId','param1','TargetObject','DestinationHostname') {
                            if ($m[$k]) {$obj=$m[$k];break}
                        }
                        if ($m.TargetFilename -and $m.TargetFilename -match '\.(exe|dll|sys|ps1|js|vbs|bat|cmd|msi|scr|hta)$') {$obj=$m.TargetFilename}
                        $ip=$m.DestinationIp; if (!$ip) {$ip=$m.DestAddress}; if (!$ip) {$ip=$m.IpAddress}; if (!$ip) {$ip=$m.Address}
                        $port=$m.DestinationPort;if (!$port) {$port=$m.DestPort}
                        $actor=$m.SubjectLogonId; if (!$actor) {$actor=$m.TargetLogonId}
                        $kind='other'
                        if ($key -eq 'Security' -and $ev.Id -eq 4688 -or $key -like '*Sysmon*' -and $ev.Id -eq 1) {$kind='start'}
                        if ($key -eq 'Security' -and $ev.Id -eq 4689 -or $key -like '*Sysmon*' -and $ev.Id -eq 5) {$kind='exit'}
                        $r=New-Object PSObject -Property @{
                            TimeUtc=$at;Channel=$ev.LogName;Provider=$ev.ProviderName;Computer=$ev.MachineName;EventId=$ev.Id;RecordId=$ev.RecordId;SourceFile=[IO.Path]::GetFileName($src)
                            ProcessId=(IR-Number $id);ParentProcessId=(IR-Number $pp);Image=(IR-SafeField $image);ProcessGuid=$m.ProcessGuid;ParentProcessGuid=$m.ParentProcessGuid;LogonId=$actor
                            Artifact=(IR-SafeField $obj);RemoteIP=(IR-SafeField $ip);RemotePort=(IR-SafeField $port);Kind=$kind;Link='';StartRecord='';ActivityId=$ev.ActivityId
                        }
                        [void]$rows.Add($r);$n++
                    } catch {$state='partial';$info=$_.Exception.Message} finally {$ev.Dispose()}
                }
            } finally {$reader.Dispose()}
            if ($n -eq 0 -and $state -eq 'ok') {$state='empty'}
            if ($src -like '*_last7d.evtx' -and $state -eq 'ok') {$state='truncated'}
        } catch {$state='failed';$info=$_.Exception.Message}
        IR-Note "history/$key" $state $n "$first .. $last | selected IDs $ids | $info" $timer.ElapsedMilliseconds
    }
    if ($rows.Count) {
        $sorted=@($rows | Sort-Object TimeUtc,RecordId)
        $open=@{}; $guids=@{}
        foreach ($row in $sorted) {
            $k=[string]$row.Computer+'|'+$row.ProcessId
            $token=$row.Channel+'#'+$row.RecordId
            if ($row.Kind -eq 'start') {
                if ($row.ProcessGuid) {$guids[$row.ProcessGuid]=$token}
                if ($row.ProcessId) {$open[$k]=$row}
            } elseif ($row.ProcessGuid -and $guids.ContainsKey($row.ProcessGuid)) {
                $row.Link='ProcessGuid'; $row.StartRecord=$guids[$row.ProcessGuid]
            } elseif ($row.ProcessId -and $open.ContainsKey($k)) {
                $prev=$open[$k]
                if ($row.Image -and $row.Image -eq $prev.Image) {
                    $row.Link='candidate:PID+image';$row.StartRecord=$prev.Channel+'#'+$prev.RecordId
                }
            }
            if ($row.Kind -eq 'exit') {[void]$open.Remove($k)}
        }
        $sorted | Select-Object TimeUtc,Computer,Channel,Provider,EventId,RecordId,SourceFile,Kind,ProcessId,ParentProcessId,Image,ProcessGuid,ParentProcessGuid,LogonId,ActivityId,Artifact,RemoteIP,RemotePort,StartRecord,Link | Export-Csv (Join-Path $sub 'timeline.csv') -Encoding UTF8 -NoTypeInformation -ErrorAction Stop
        $sorted | Group-Object Channel,EventId | Select-Object Name,Count | Export-Csv (Join-Path $sub 'event_counts.csv') -Encoding UTF8 -NoTypeInformation
        $anchors=@($sorted | Where-Object {$_.Kind -eq 'start'})
        $buckets=@{}
        foreach($record in $sorted) {
            if (!$record.ProcessId) {continue}
            $bucket=$record.TimeUtc.Substring(0,19)+'|'+$record.ProcessId+'|'+$record.Channel
            if (!$buckets.ContainsKey($bucket)) {
                $buckets[$bucket]=New-Object PSObject -Property @{SecondUtc=$record.TimeUtc.Substring(0,19)+'Z';ProcessId=$record.ProcessId;Channel=$record.Channel;FirstRecord=$record.RecordId;LastRecord=$record.RecordId;Events=0}
            }
            $buckets[$bucket].Events++
            $buckets[$bucket].LastRecord=$record.RecordId
        }
        $bursts=@($buckets.Values | Where-Object {$_.Events -ge 10} | Sort-Object SecondUtc)
        if ($bursts.Count) {$bursts | Select-Object SecondUtc,ProcessId,Channel,Events,FirstRecord,LastRecord | Export-Csv (Join-Path $sub 'event_bursts.csv') -NoTypeInformation -Encoding UTF8}
        IR-Note 'history/event_bursts' 'ok' $bursts.Count '10+ event records per PID/channel/second, not an AI attribution'
        IR-Note 'history/process_creation'  $(if($anchors.Count){'ok'}else{'empty'}) $anchors.Count 'no history can be inferred for unlogged events'
    }
}
function IR-Changes($paths,$folder) {
    try {
        $allowed=@($paths | Where-Object { $_ -and (Test-IRLocalDirectory $_) -and $_ -notmatch '\\(Documents|Desktop|Downloads|文档|下载|桌面)(\\|$)' })
        if (!$allowed.Count) {IR-Note 'USN' 'skipped' 0 'no trace roots';return}
        $dest=Join-Path $folder 'ntfs_trace_changes.csv'
        $result=[IRTraceJournal]::Read($env:SystemDrive,[string[]]$allowed,$dest)
        $values=$result.Split('|')
        IR-Note 'USN' $values[0] $values[1] $values[2]
    }catch {IR-Note 'USN' 'partial' 0 $_.Exception.Message}
}
function IR-NetDelta($before,$after,$dest) {
    $seen=@{}
    $parsed=New-Object Collections.ArrayList
    foreach ($phase in 0,1) {
        $file=$before;if ($phase) {$file=$after}
        $read=0
        foreach ($line in (Get-Content -LiteralPath $file -Encoding UTF8 -ErrorAction Stop)) {
            if ($line -notmatch '^\s*TCP\s+(\S+)\s+(\S+)\s+(\S+)\s+(\d+)') {continue}
            $a=$Matches[1];$b=$Matches[2];$st=$Matches[3];$owner=$Matches[4];$read++
            $key=$a+'|'+$b+'|'+$owner
            if (!$phase) {$seen[$key]=$st;continue}
            if ($seen[$key] -eq $st) {continue}
            $kind='new endpoint'; if ($seen.ContainsKey($key)) {$kind='state change'}
            $scope='other'; if ($b -match '^(127\.|\[::1\])') {$scope='loopback'}
            elseif ($b -match '^(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.|169\.254\.|\[[fF][cCdD]|\[fe80:)') {$scope='local network'}
            [void]$parsed.Add((New-Object PSObject -Property @{Local=$a;Remote=$b;ProcessId=$owner;Before=$seen[$key];After=$st;Kind=$kind;Scope=$scope}))
        }
        if (!$read) {IR-Note 'net_delta' 'partial' 0 'missing TCP snapshot';return}
    }
    $parsed | Select-Object Local,Remote,ProcessId,Before,After,Kind,Scope | Export-Csv (Join-Path $dest 'netstat_delta.csv') -Encoding UTF8 -NoTypeInformation
    $count=@($parsed|Where-Object {$_.Scope -ne 'loopback' -and $_.After -eq 'ESTABLISHED' -and $_.Kind -eq 'new endpoint'}).Count
    IR-Note 'net_delta' 'ok' $parsed.Count "new non-loopback TCP established rows $count (not an attack verdict)"
}


function IR-CopyArtifact($source,$dest,$label) {
    $state='unavailable'; $why='';$amount=0
    $temp=$dest+'.copying'
    try {
        $item=Get-Item -LiteralPath $source -Force -ErrorAction Stop
        if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $item.Length -le 0) {throw 'invalid source'}
        try {[IO.File]::Copy($source,$temp,$false)}
        catch {
            if ([IO.File]::Exists($temp)) {[IO.File]::Delete($temp)}
            $cmd='esentutl.exe /y "'+$source+'" /d "'+$temp+'" /o'
            IR-Exec ($label+'/copy') $cmd ($dest+'.attempt') 45 -Silent
            if ($script:irStatus[$script:irStatus.Count-1].Status -ne 'ok') { $state='locked';throw 'copy unavailable' }
        }
        $saved=Get-Item -LiteralPath $temp -ErrorAction Stop
        if ($saved.Length -ne $item.Length) {throw 'incomplete file'}
        [IO.File]::Move($temp,$dest)
        $state='ok';$amount=1
    } catch {
        $why=$_.Exception.Message
        if ($_.CategoryInfo.Category -eq 'ObjectNotFound') {$state='unsupported'}
        if ($_.CategoryInfo.Category -eq 'PermissionDenied') {$state='denied'}
        if ($state -ne 'unsupported') {$why | Out-File ($dest+'.'+$state+'.txt') -Encoding UTF8}
    } finally { if ([IO.File]::Exists($temp)) {try {[IO.File]::Delete($temp)}catch{}} }
    IR-Note $label $state $amount $why
}
function IR-WmiExtras($folder) {
    foreach ($klass in @('ActiveScriptEventConsumer','LogFileEventConsumer','NTEventLogEventConsumer','SMTPEventConsumer')) {
        try {
            $items=@(Get-IRWmi -Namespace 'root\subscription' -Class $klass -ErrorAction Stop | Select-Object Name,__CLASS,__RELPATH)
            if ($items.Count) {$items | Export-Csv (Join-Path $folder ("wmi_"+$klass+".csv")) -Encoding UTF8 -NoTypeInformation}
            IR-Note $klass $(if ($items.Count){'ok'}else{'empty'}) $items.Count 'registration metadata only'
        }catch {IR-Note $klass 'unavailable' 0 $_.Exception.Message}
    }
}

function IR-Run {param($D,$C,$O) IR-Exec $D $C $O}
function IR-Run-Timed {param($D,$C,$O,[int]$TimeoutSec=20) IR-Exec $D $C $O $TimeoutSec}































function IR-RegExport {
    param([string]$K, [string]$O)
    try {
        if ($K -eq "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon") {
            Get-ItemProperty -LiteralPath "Registry::$K" | Select-Object Shell,Userinit,Taskman,AutoAdminLogon |
                Format-List | Out-File $O -Encoding UTF8
            return
        }
        if ($K -eq "HKCU\Environment") {
            (Get-Item -LiteralPath "Registry::$K").Property | Out-File $O -Encoding UTF8
            return
        }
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
        try { $li = Get-WinEvent -ListLog $LogName -ErrorAction Stop }
        catch {
            if (($DestDir -like "*\extended") -and
                ($_.FullyQualifiedErrorId -like "NoMatchingLogsFound*" -or $_.Exception -is [System.Diagnostics.Eventing.Reader.EventLogNotFoundException])) {
                "[SKIP] $LogName (not installed)" | Out-File "$DestDir\$sn.SKIPPED.txt" -Encoding UTF8
                Write-Log "[SKIP] $LogName (not installed)"
                return

            }
            throw
        }
        if ($li -and $li.IsEnabled -eq $false -and $li.RecordCount -eq 0 -and $DestDir -like "*\extended") {
            "[SKIP] $LogName (disabled and empty)" | Out-File "$DestDir\$sn.SKIPPED.txt" -Encoding UTF8
            Write-Log "[SKIP] $LogName (disabled and empty)"
            return
        }
        if ($li) { $size = [long]$li.FileSize }
        $q = ""
        $truncated = $false
        if ($size -gt 1GB) {
            $q = " /q:*[System[TimeCreated[timediff(@SystemTime) <= 604800000]]]"
            $dest = Join-Path $DestDir "${sn}_last7d.evtx"
            $truncated = $true
        }
        $cmd='wevtutil.exe epl "'+$LogName+'" "'+$dest+'"'
        if ($truncated) {$cmd+=' /q:"*[System[TimeCreated[timediff(@SystemTime) <= 604800000]]]"'}
        IR-Exec ("evtx/"+$LogName) $cmd ($dest+'.attempt') 45 -Silent
        $entry=$script:irStatus[$script:irStatus.Count-1]
        $out=$entry.Detail
        if ($entry.Status -eq 'ok' -and [IO.File]::Exists($dest) -and (Get-Item -LiteralPath $dest).Length -gt 0) {
            if ($truncated) {$entry.Status='truncated';$entry.Detail='last 7 days'}
            elseif (!$li.RecordCount) {$entry.Status='empty'}
            $entry.Records=$li.RecordCount
            $entry.Detail='channel count at export, not necessarily exported records'

            if ($truncated) { Write-Log "[TRUNC] $LogName last 7 days" }
            Write-Log "[OK] Event log: $LogName"
        } else {
            if ($entry.Status -eq "ok") {$entry.Status="failed"}; ($out | Out-String).Trim() | Out-File $failFile -Encoding UTF8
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
        $item=Get-Item -LiteralPath $Source -Force -ErrorAction SilentlyContinue
        if (!$item -or $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { return }
        Copy-Item -LiteralPath $Source -Destination $Dest -Force -ErrorAction Stop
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

function Copy-LockedEseFile {param($Source,$Dest,$Label) IR-CopyArtifact $Source $Dest $Label}



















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
    try { $s = Get-AuthenticodeSignature -LiteralPath $FP -ErrorAction SilentlyContinue; return ($s -and $s.Status -eq 'Valid' -and $s.SignerCertificate.Subject -match 'Microsoft') } catch { return $false }
}

# ---------- Signature cache ----------
$sigCache = @{}
function Get-CachedSignature {
    param([string]$FilePath)
    if (-not $FilePath -or -not (Test-Path -LiteralPath $FilePath)) { return $null }
    $fileInfo = Get-Item -LiteralPath $FilePath -ErrorAction SilentlyContinue
    if (-not $fileInfo) { return $null }
    $cacheKey = "$FilePath|$($fileInfo.LastWriteTimeUtc.Ticks)|$($fileInfo.Length)"
    if ($sigCache.ContainsKey($cacheKey)) { return $sigCache[$cacheKey] }
    try {
        $sig = Get-AuthenticodeSignature -LiteralPath $FilePath -ErrorAction Stop
        $sigCache[$cacheKey] = $sig
        return $sig
    } catch {
        $sigCache[$cacheKey] = $null
        return $null
    }
}

# Literal, local, non-linked trace directories only. Never use a drive root as a profile.
function Test-IRLocalDirectory {
    param([string]$Path)
    if (!$Path -or $Path -notmatch '^[A-Za-z]:[\\/]') { return $false }
    try {
        $full = [IO.Path]::GetFullPath($Path)
        $root = [IO.Path]::GetPathRoot($full)
        if ($full.TrimEnd('\') -eq $root.TrimEnd('\')) { return $false }
        if (([IO.DriveInfo]::new($root)).DriveType -ne [IO.DriveType]::Fixed) {return $false}
        $current = $root
        foreach ($part in $full.Substring($root.Length).Split('\')) {
            if (!$part) {continue}
            $current = [IO.Path]::Combine($current,$part)
            $attr = [IO.File]::GetAttributes($current)
            if (($attr -band [IO.FileAttributes]::ReparsePoint) -or !($attr -band [IO.FileAttributes]::Directory)) {return $false}
        }
        return $true
    } catch {return $false}
}
function Get-IRTraceRoots {
    param($Profiles,[switch]$SystemDirs)
    $roots = @()
    foreach ($account in $Profiles) {
        if (!$account.Path -or $account.Path -notmatch '^[A-Za-z]:\\Users\\[^\\]+$') {continue}
        foreach ($suffix in @('AppData\Local\Temp','AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup')) {
            $candidate = [IO.Path]::Combine($account.Path,$suffix)
            if (Test-IRLocalDirectory $candidate) { $roots += $candidate }
        }
    }
    if ($SystemDirs) {
        foreach ($candidate in @("$env:SystemRoot\Temp", $env:ProgramData, $env:ProgramFiles, ${env:ProgramFiles(x86)})) {
            if (Test-IRLocalDirectory $candidate) { $roots += $candidate }
        }
    }
    $roots | Select-Object -Unique
}
# ---------- User directory cache ----------
$global:UserDirCache = $null
function Get-UserDirs {
    if ($global:UserDirCache) { return $global:UserDirCache }
    $userDirs = @()
    $drives = Get-CimInstance Win32_LogicalDisk -OperationTimeoutSec 15 -Filter "DriveType=3" -ErrorAction SilentlyContinue | ForEach-Object { $_.DeviceID }
    if (-not $drives) { $drives = @($env:SystemDrive) }
    foreach ($drive in $drives) {
        $usersPath = $drive.TrimEnd('\') + '\Users' 
        if (Test-IRLocalDirectory $usersPath) {
            $allItems = Get-ChildItem -LiteralPath $usersPath -Directory -ErrorAction SilentlyContinue
            foreach ($user in $allItems) {
                if ($user.Attributes -band [IO.FileAttributes]::ReparsePoint) { continue }
                if ($user.Name -match '^(Public|Default|All Users|.*\$$)' -or $user.Name -like '.*') { continue }
                $userDirs += @{
                    Path      = $user.FullName
                    Name      = $user.Name
                    Temp      = Join-Path $user.FullName "AppData\Local\Temp"
                    AppDataLocal = Join-Path $user.FullName "AppData\Local"
                    AppDataRoaming = Join-Path $user.FullName "AppData\Roaming"
                }
            }
        }
    }
    $global:UserDirCache = $userDirs
    return $userDirs
}

# ---------- Depth-limited Get-ChildItem (PS 4.0 compat) ----------
$script:scanCache=@{}
function Get-IRTraceFiles($rootPath,$level) {
    $index="$rootPath|$level"
    if (!$script:scanCache.ContainsKey($index)) {
        $limited=@(Get-ChildItemDepth -Path $rootPath -Depth $level -File | Select-Object -First 30001)
        if ($limited.Count -gt 30000) {
            IR-Note 'trace_search' 'truncated' 30000 'per-root file limit'
            $limited=$limited[0..29999]
        }
        $script:scanCache[$index]=$limited
    }
    $script:scanCache[$index]
}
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
    if (!(Test-IRLocalDirectory $Path)) { return }
    $stack = New-Object System.Collections.Stack
    $stack.Push(@{Path=$Path; CurrentDepth=0})
    $scanWatch=[Diagnostics.Stopwatch]::StartNew(); $folderBudget=20000
    while ($stack.Count -gt 0) {
        if ($scanWatch.Elapsed.TotalSeconds -gt 12 -or --$folderBudget -lt 0) { IR-Note 'trace_search' 'truncated' 0 'per-root limit'; break }
        $item = $stack.Pop()
        $currentPath = $item.Path
        $currentDepth = $item.CurrentDepth
        try {
            $children = @(Get-ChildItem -LiteralPath $currentPath -ErrorAction Stop)
        } catch {
            $script:skippedTraceFolders++
            continue
        }
        foreach ($child in $children) {
            if ($child.Attributes -band [IO.FileAttributes]::ReparsePoint) { continue }
            if ($child.PSIsContainer) {
                if ($child.Name -in @('Documents','My Documents','Desktop','Downloads','文档','桌面','下载') -or
                    $child.Name -match '^OneDrive($| - )') {continue}
                if (-not $File -and $currentDepth -lt $Depth) {
                    if (-not $Filter -or $child.Name -like $Filter) { $child }
                }
                if ($currentDepth -lt $Depth) {
                    $stack.Push(@{Path=$child.FullName; CurrentDepth=($currentDepth+1)})
                }
            } else {
                if ($child.Extension -match '^\.(doc[xm]?|dot[xm]?|xls[xmb]?|xlt[xm]?|ppt[xm]?|pps[xm]?|od[tsp]|pdf|rtf|wps|et|dps|csv|md|pages|numbers|key|zip|7z|rar)$') {continue}
                if (-not $Filter -or $child.Name -like $Filter) { $child }
            }
        }
    }
}

# Fixed paths only. This check never opens file contents or follows reparse points.
function Get-ConfigMetadata {
    param([string]$Root)
    foreach ($relative in @(
        'drivers\etc\hosts','drivers\etc\services','drivers\etc\protocol','drivers\etc\networks',
        'GroupPolicy\gpt.ini','GroupPolicy\Machine\Registry.pol','GroupPolicy\User\Registry.pol',
        'inetsrv\config\applicationHost.config','WindowsPowerShell\v1.0\profile.ps1'
    )) {
        $row=[ordered]@{Path=$relative;ObservedUtc=[DateTime]::UtcNow.ToString('o');State='present'
                       Bytes=$null;CreatedUtc='';ModifiedUtc='';Attributes=''}
        try {
            $candidate=$Root
            foreach ($part in $relative.Split('\')) {
                $candidate=[IO.Path]::Combine($candidate,$part)
                $attributes=[IO.File]::GetAttributes($candidate)
                if ($attributes -band [IO.FileAttributes]::ReparsePoint) {
                    $row.State='reparse_skipped'
                    break
                }
            }
            if ($row.State -eq 'present') {
                if ($attributes -band [IO.FileAttributes]::Directory) { $row.State='unexpected_directory' }
                else {
                    $fi=[IO.FileInfo]::new($candidate)
                    $fi.Refresh()
                    $row.Bytes=$fi.Length
                    $row.CreatedUtc=$fi.CreationTimeUtc.ToString('o')
                    $row.ModifiedUtc=$fi.LastWriteTimeUtc.ToString('o')
                    $row.Attributes=$fi.Attributes.ToString()
                }
            }
        } catch [IO.FileNotFoundException] { $row.State='missing' }
          catch [IO.DirectoryNotFoundException] { $row.State='missing' }
          catch [UnauthorizedAccessException] { $row.State='denied' }
          catch { $row.State='error' }
        [pscustomobject]$row
    }
}
function Save-ConfigComparison {
    param($Before,$After,[string]$Output)
    $lookup=@{}
    foreach ($item in $Before) { $lookup[$item.Path]=$item }
    $rows=@(foreach ($b in $After) {
        $a=$lookup[$b.Path]
        $diff=@(foreach($key in 'Bytes','CreatedUtc','ModifiedUtc','Attributes') {
            if ($a.$key -ne $b.$key) { $key }
        })
        $state=if (!$a -or $a.State -notin 'present','missing' -or $b.State -notin 'present','missing') {'unverified'}
               elseif ($a.State -eq 'missing' -and $b.State -eq 'missing') {'absent'}
               elseif ($a.State -eq 'missing') {'appeared'}
               elseif ($b.State -eq 'missing') {'disappeared'}
               elseif ($diff.Count) {'changed'} else {'unchanged'}
        [pscustomobject][ordered]@{
            RelativePath=$b.Path;Result=$state;ChangedFields=($diff -join '|')
            FirstState=$a.State;LastState=$b.State;FirstObservedUtc=$a.ObservedUtc;LastObservedUtc=$b.ObservedUtc
            FirstBytes=$a.Bytes;LastBytes=$b.Bytes;FirstCreatedUtc=$a.CreatedUtc;LastCreatedUtc=$b.CreatedUtc
            FirstModifiedUtc=$a.ModifiedUtc;LastModifiedUtc=$b.ModifiedUtc
            FirstAttributes=$a.Attributes;LastAttributes=$b.Attributes
        }
    })
    $rows | Export-Csv -LiteralPath $Output -NoTypeInformation -Encoding UTF8 -ErrorAction Stop
    $notChecked=@($rows | Where-Object Result -eq 'unverified').Count
    $hits=@($rows | Where-Object { $_.Result -in 'changed','appeared','disappeared' }).Count
    $absent=@($rows | Where-Object Result -eq 'absent').Count
    $state=if ($notChecked -gt 0) {'partial'} elseif ($rows.Count -eq $absent) {'empty'} else {'ok'}
    return [ordered]@{status=$state;examined=$rows.Count;changes=$hits;unverified=$notChecked;absent=$absent}
}
function Start-OptionalChecks {
    param([string]$Root)
    $checks=@{metadata=@{status='off'};regions=@{status='off'};initial=@()}
    if ($CheckFileMetadata) {
        try { $checks.initial=@(Get-ConfigMetadata -Root $Root); $checks.metadata=@{status='pending'} }
        catch { $checks.metadata=@{status='failed'}; Write-Log "[FAIL] Config metadata start: $($_.Exception.Message)" }
    }
    return $checks
}
function Invoke-RegionCheck {
    param($Checks,[string]$Dest)
    if (!$CheckMemoryRegions) {return}
    try {
        $Checks.regions=Scan-RWX -V $Dest
        if (!$Checks.regions.status) { throw "No scan status" }
    } catch {
        $Checks.regions=@{status='failed';reason=$_.Exception.Message}
    }
    try {
        $Checks.regions | ConvertTo-Json -Depth 3 | Out-File -LiteralPath "$Dest\memory_region_status.json" -Encoding UTF8 -ErrorAction Stop
        if ($Checks.regions.status -in 'failed','partial') {
            "[WARN] Some process regions could not be checked. See memory_region_status.json." |
                Out-File -LiteralPath "$Dest\memory_regions.FAILED.txt" -Encoding UTF8
        }
    } catch { $Checks.regions.status='failed'; Write-Log "[FAIL] Memory status: $($_.Exception.Message)" }
    Write-Log "[MEM] status=$($Checks.regions.status) checked=$($Checks.regions.checked) skipped=$($Checks.regions.skipped) regions=$($Checks.regions.regions)"
}
function Complete-OptionalChecks {
    param($Checks,[string]$Root,[string]$Dest)
    if (!$CheckFileMetadata -or $Checks.metadata.status -ne 'pending') {return}
    try {
        $end=@(Get-ConfigMetadata -Root $Root)
        $Checks.metadata=Save-ConfigComparison -Before $Checks.initial -After $end -Output "$Dest\sensitive_file_metadata.csv"
        Write-Log "[META] status=$($Checks.metadata.status) changes=$($Checks.metadata.changes) unverified=$($Checks.metadata.unverified)"
    } catch {
        $Checks.metadata=@{status='failed';reason=$_.Exception.Message}
        Write-Log "[FAIL] Config metadata: $($_.Exception.Message)"
    }
}

# ---------- RWX Memory Scanner ----------
function Scan-RWX {
    param([Parameter(Mandatory=$true)][string]$V)
    Write-Log "[MEM] Scanning RWX memory regions..."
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
    [StructLayout(LayoutKind.Sequential)]
    public struct MEMORY_BASIC_INFORMATION {
        public IntPtr BaseAddress; public IntPtr AllocationBase; public uint AllocationProtect;
        public IntPtr RegionSize; public uint State; public uint Protect; public uint Type;
    }
    public static string ScanProcessMemory(int pid, string processName) {
        IntPtr hProcess = OpenProcess(0x0400, false, pid);
        if (hProcess == IntPtr.Zero) return null;
        try {
        StringBuilder sb = new StringBuilder();
        processName = (char)34 + processName.Replace(((char)34).ToString(),new string((char)34,2)) + (char)34;
        IntPtr addr = IntPtr.Zero;
        while (true) {
            MEMORY_BASIC_INFORMATION mbi;
            int ret = VirtualQueryEx(hProcess, addr, out mbi, Marshal.SizeOf(typeof(MEMORY_BASIC_INFORMATION)));
            if (ret == 0) { if(addr == IntPtr.Zero) return null; break; }
            long regionSize = mbi.RegionSize.ToInt64();
            if (regionSize <= 0) break;
            if (pid == 4 || pid == 0) { addr = new IntPtr(addr.ToInt64() + regionSize); continue; }
            if (mbi.State == 0x1000 && mbi.Protect == 0x40) {
                string moduleName = "";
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
        return sb.ToString();
        } finally { CloseHandle(hProcess); }
    }
}
'@
    $started=[DateTime]::UtcNow.ToString("o")
    $report=$null
    $results = @()
    $rwxFailed = $false
    $rwxReason = ""
    $skipProcesses = @("System", "System Idle Process", "Registry", "Memory Compression")
    $job = $null
    try {
        $job = Start-Job -ScriptBlock {
            param($skip, $typeDef)
            try { Add-Type -TypeDefinition $typeDef -ErrorAction Stop } catch { throw }
            $out = New-Object System.Collections.ArrayList
            $checked=0
            $skipped=0
            Get-Process -ErrorAction Stop | Where-Object { $_.Id -gt 4 -and $skip -notcontains $_.ProcessName } | ForEach-Object {
                try {
                    $result = [MemoryScanner]::ScanProcessMemory($_.Id, $_.ProcessName)
                    if ($null -eq $result) { $skipped++ }
                    else {
                        $checked++
                        if ($result) {
                            foreach ($line in $result.Split([char]10)) { if ($line.Trim()) { [void]$out.Add($line.TrimEnd()) } }
                        }
                    }
                } catch { $skipped++ }
            }
            [pscustomobject]@{checked=$checked;skipped=$skipped;rows=$out.ToArray()}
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
                $report = Receive-Job $job -ErrorAction SilentlyContinue
                if (!$report -or $report.checked -lt 1) {
                    $rwxFailed=$true
                    $rwxReason="No process could be checked"
                } else {
                    $results=@($report.rows | Where-Object { $_ })
                }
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
    $state=if ($rwxFailed) {'failed'} elseif ($report.skipped -gt 0) {'partial'} else {'ok'}
    $csv=Join-Path $V "process_modules.csv"
    "PID,ProcessName,BaseAddress,SizeKB,Protect,State,Type,ModuleName" | Out-File -LiteralPath $csv -Encoding UTF8 -ErrorAction Stop
    if ($results) { $results | Out-File -LiteralPath $csv -Encoding UTF8 -Append -ErrorAction Stop }
    $count=if ($rwxFailed) {$null} else {@($results).Count}
    return [ordered]@{status=$state;started_utc=$started;finished_utc=[DateTime]::UtcNow.ToString("o")
        checked=[int]$report.checked;skipped=[int]$report.skipped;regions=$count;reason=$rwxReason}

}

# ---------- Targeted collection (v5.3) ----------
function Invoke-TargetedCollection {
    param(
        [string]$TargetName,
        [string]$OutRoot
    )
    $name = ([string]$TargetName).Trim()
    if (-not $name) { return }
    if ($name -notmatch '^[\p{L}\p{N}_][\p{L}\p{N}_ .-]{0,63}$') { throw '请检查定向目标名称。' }
    $safeName = $name -replace '[^\w\-.]', '_'
    $extraDir = Join-Path (Join-Path $OutRoot "9_extra") $safeName
    New-Item -ItemType Directory -Force -Path $extraDir | Out-Null
    New-Item -ItemType Directory -Force -Path (Join-Path $extraDir "files") | Out-Null

    $rule = $null
    $ruleFile = ""
    if ($name -eq "tailscale" -and $TargetRules) {
        $rule = ConvertFrom-Json -InputObject $TargetRules -ErrorAction Stop
        $ruleFile = "embedded:tailscale.json"
    }

    $keyword = if ($rule -and $rule.keyword) { [string]$rule.keyword } else { $name }
    $procNames = @(); if ($rule -and $rule.process_names) { $procNames = @($rule.process_names) }
    $svcNames = @(); if ($rule -and $rule.service_names) { $svcNames = @($rule.service_names) }
    $regKeys = @(); if ($rule -and $rule.registry_keys) { $regKeys = @($rule.registry_keys) }
    $searchRoots = @(); if ($rule -and $rule.search_roots) { $searchRoots = @($rule.search_roots) }
    $depth = 4; if ($rule -and $rule.search_depth) { $depth = [int]$rule.search_depth }
    $maxFiles = 200; if ($rule -and $rule.max_files) { $maxFiles = [int]$rule.max_files }
    # Only inventory known program/script types. No arbitrary matched file hashes or copies.
    $programTypes = @('.exe','.dll','.sys','.msi','.bat','.cmd','.ps1','.vbs','.js','.jar','.py')

    # --- Processes ---
    $procs = New-Object System.Collections.ArrayList
    $seenPids = @{}
    $procTreeAll = Get-CimInstance Win32_Process -OperationTimeoutSec 15 -ErrorAction SilentlyContinue | Select-Object ProcessId, Name, CommandLine, ExecutablePath
    if (-not $procTreeAll) {
        $procTreeAll = Get-IRWmi Win32_Process -ErrorAction SilentlyContinue | Select-Object ProcessId, Name, CommandLine, ExecutablePath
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
            try { $cmd = (Get-CimInstance Win32_Process -OperationTimeoutSec 15 -Filter "ProcessId=$($p.Id)" -ErrorAction Stop).CommandLine } catch {
                try { $cmd = (Get-IRWmi Win32_Process -Filter "ProcessId=$($p.Id)" -ErrorAction Stop).CommandLine } catch { $cmd = "" }
            }
            [void]$procs.Add([PSCustomObject]@{ProcessId=$p.Id; Name=$p.ProcessName; CommandLine=$cmd; ExecutablePath=$p.Path})
        }
    }
    $procRows = @($procs | ForEach-Object {
        $hash = try { if ([IO.Path]::GetExtension($_.ExecutablePath) -eq '.exe') { (Get-FileHash -LiteralPath $_.ExecutablePath -Algorithm SHA256 -ErrorAction Stop).Hash } else { "" } } catch { "" }
        [PSCustomObject]@{PID=$_.ProcessId; Name=$_.Name; Path=$_.ExecutablePath; CommandLine=$_.CommandLine; SHA256=$hash}
    } | Sort-Object PID -Unique)
    if ($procRows.Count -gt 0) { $procRows | Export-Csv "$extraDir\processes.csv" -NoTypeInformation -Encoding UTF8 }
    else { "[NONE] 未发现匹配进程" | Out-File "$extraDir\processes.csv" -Encoding UTF8 }

    # --- Services ---
    $svcPathMap = @{}
    $w32svc = Get-CimInstance Win32_Service -OperationTimeoutSec 15 -ErrorAction SilentlyContinue | Select-Object Name, PathName
    if (-not $w32svc) { $w32svc = Get-IRWmi Win32_Service -ErrorAction SilentlyContinue | Select-Object Name, PathName }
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
        if (Test-IRLocalDirectory $rp) { $roots += $rp }
    }
    if ($roots.Count -eq 0) {
        foreach ($r0 in @($env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramData, $env:LOCALAPPDATA, $env:APPDATA)) {
            if (Test-IRLocalDirectory $r0) { $roots += $r0 }
        }
        foreach ($ud in @(Get-UserDirs)) {
            foreach ($r0 in @($ud.AppDataLocal, $ud.AppDataRoaming)) { if (Test-IRLocalDirectory $r0) { $roots += $r0 } }
        }
    }
    $roots = @($roots | Select-Object -Unique)

    $fileRows = New-Object System.Collections.ArrayList
    $copiedCount = 0
    foreach ($root in $roots) {
        if ($SkipFileScan) { break }
        if ($fileRows.Count -ge $maxFiles) { break }
        $remaining = $maxFiles - $fileRows.Count
        $candidates = Get-ChildItemDepth -Path $root -Depth $depth -File |
            Where-Object { $_.Extension -in $programTypes -and $_.FullName -match [regex]::Escape($keyword) } |
            Select-Object -First $remaining
        foreach ($f in $candidates) {
            if ($fileRows.Count -ge $maxFiles) { break }
            [void]$fileRows.Add([PSCustomObject]@{
                FullName=$f.FullName; Name=$f.Name; Length=$f.Length
                LastWriteTime=$f.LastWriteTime; CreationTime=$f.CreationTime
                SHA256=""; HashOnly="MetadataOnly"
            })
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
        "定向文件搜索只记录匹配程序和脚本的元数据，不打开正文或复制原文件。"
    ) | Out-File "$extraDir\summary.txt" -Encoding UTF8

    $m9files = Get-ChildItem $extraDir -Recurse -File -ErrorAction SilentlyContinue
    $m9notes = @()
    if (-not $ruleFile) { $m9notes += "未找到规则，已使用关键词兜底" }
    Add-StageResult -ModuleId "9" -Name "Targeted: $name" -Dir $extraDir -Notes $m9notes -ExpectOutput
    Write-Log "[OK] 定向采集 '$name': 进程 $($procRows.Count), 服务 $($svcRows.Count), 文件 $($fileRows.Count), 复制 $copiedCount"
}

# ===== Main =====
try {
    $captureStartedUtc = [DateTime]::UtcNow.ToString("o")
    $fmt = "yyyy-MM-dd HH:mm:ss"
    Show-Progress -T "应急取证采集 v5.4.0.5" -P 0 -S "正在初始化..."
    Write-Log "[=== Collection started $(Get-Date -Format $fmt) ===]"
    Write-Log "Host: $HOSTNAME | PS: $($PSVersionTable.PSVersion)"
     $DeepForensic = $true
     Write-Log "Mode: full-depth=always SkipFileScan=$SkipFileScan IncludeSystemDirs=$IncludeSystemDirs ScanDepth=$ScanDepth RecoverClearedLogs=$RecoverClearedLogs"

    if ((Test-Path -LiteralPath $BASE) -and ((Get-Item -LiteralPath $BASE -Force -ErrorAction Stop).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        $LOG=$null
        throw "输出目录不能是重解析点。"
    }
    New-Item -ItemType Directory -Force -Path $BASE -ErrorAction Stop | Out-Null
    foreach ($existing in @($DIR,$ZIP,"$ZIP.partial","$ZIP.sha256","$ZIP.status.log")) {
        if (Test-Path -LiteralPath $existing) {
            $LOG = $null
            throw "已有同名输出，未覆盖。请稍后重试。"
        }
    }
    New-Item -ItemType Directory -Path $DIR -ErrorAction Stop | Out-Null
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
        # 同一目录沿用旧版名称。两个阶段分别计数，不将系统信息重复计入事件日志。
        if ($ModuleId -eq "7") {
            $files = @($files | Where-Object { -not $systemInventory.ContainsKey($_.FullName) })
        }
        $reasons = New-Object System.Collections.ArrayList
        foreach ($n in @($Notes)) { if ($n) { [void]$reasons.Add([string]$n) } }
        $failedNames = @($files | Where-Object { $_.Name -match '\.(FAILED|LOCKED|DENIED|UNAVAILABLE)\.txt$'  } | Select-Object -ExpandProperty Name)
        foreach ($fn in $failedNames) { [void]$reasons.Add($fn) }
        foreach ($f in $files) {
            if ($f.Name -like "*.FAILED.txt") { continue }
            if ($f.Length -gt 2MB -or $f.Extension -ne '.txt') { continue }
             try {
                 $head = Get-Content -LiteralPath $f.FullName -TotalCount 8 -ErrorAction Stop
                 $blob = (($head | Select-Object -First 8) -join " ")
                 if ($blob.Length -gt 200) { $blob = $blob.Substring(0, 200) }
                 if ($blob -match '^\[(ERROR|FAIL|PARTIAL|TIMEOUT)\]|^\(Error:|^\(Timeout') {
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
    $checks=Start-OptionalChecks -Root ([Environment]::SystemDirectory)
    $TEMP_SNAP = Join-Path $DIR "temp_mei_before.csv"
    Get-ChildItem -LiteralPath $env:TEMP -Filter "_MEI*" -Directory -ErrorAction SilentlyContinue | Where-Object { !($_.Attributes -band [IO.FileAttributes]::ReparsePoint) } | ForEach-Object {
        [PSCustomObject]@{ FullName = $_.FullName; LastWrite = $_.LastWriteTime; Created = $_.CreationTime }
    } | Export-Csv $TEMP_SNAP -NoTypeInformation -Encoding UTF8
    Write-Log "[OK] TEMP_MEI packer snapshot"

    # ===== 1. Volatile data =====
    Show-Progress -P 2 -S "[1/9] 网络连接..."
    $V = "$DIR\1_volatile"
    $netObservedUtc = [DateTime]::UtcNow.ToString("o")
    IR-Run "netstat-ano" "netstat.exe -ano" "$V\netstat_ano.txt"
    $procObservedUtc = [DateTime]::UtcNow.ToString("o")
    try {
        $procTree = Get-CimInstance Win32_Process -OperationTimeoutSec 15 -ErrorAction Stop |
            Select-Object ProcessId, ParentProcessId, Name, CommandLine, ExecutablePath,
                @{Name='CreationTimeUtc';Expression={if ($_.CreationDate) {$_.CreationDate.ToUniversalTime().ToString('o')}}},
                @{Name='ObservedUtc';Expression={$procObservedUtc}}
        if (-not $procTree) { throw "Process list empty" }
        $procTree | Export-Csv "$V\process_tree.csv" -NoTypeInformation -Encoding UTF8 -ErrorAction Stop
    } catch {
        "[ERROR] $($_.Exception.Message)" | Out-File "$V\process_tree.FAILED.txt" -Encoding UTF8
    }
    IR-Run "netstat-anob" "netstat.exe -ano -b" "$V\netstat_anob.txt"
    IR-Run "route" "route.exe print" "$V\route.txt"
    IR-Run "arp" "arp.exe -a" "$V\arp.txt"
    IR-Run "ipconfig" "ipconfig.exe /all" "$V\ipconfig.txt"
    IR-Run "dns" "ipconfig.exe /displaydns" "$V\dns_cache.txt"
    IR-Run "firewall" "netsh.exe advfirewall show allprofiles" "$V\firewall.txt"
    try {Copy-Item -LiteralPath "$env:SystemRoot\System32\drivers\etc\hosts" -Destination "$V\hosts.txt" -ErrorAction Stop} catch {IR-Note hosts denied 0 $_.Exception.Message}
    IR-Run "net-use" "net.exe use" "$V\net_use.txt"
    IR-Run "net-session" "net.exe session" "$V\net_sessions.txt"
    "[SKIP] 本地测试不主动枚举网络邻居。" | Out-File "$V\net_view.txt" -Encoding UTF8
    IR-Run "net-share" "net.exe share" "$V\net_share.txt"
    IR-Run "sessions" "qwinsta.exe" "$V\sessions.txt"

    Show-Progress -P 6 -S "[1/9] 进程列表..."
    IR-Run "tasklist" "tasklist.exe /v /fo csv" "$V\tasklist.csv"
    IR-Run "tasklist-svc" "tasklist.exe /svc" "$V\tasklist_svc.txt"

    # --- netstat delayed comparison ---
    $delay=[Math]::Max(0.0,30.0-([DateTime]::UtcNow-[DateTime]::Parse($netObservedUtc).ToUniversalTime()).TotalSeconds)
    if ($delay -gt 0) { Start-Sleep -Milliseconds ([int]($delay*1000)) }
    $NET2 = Join-Path $DIR "netstat_ano_delayed.txt"
    $NET2b = Join-Path $DIR "netstat_anob_delayed.txt"
    IR-Exec 'delayed_netstat_ano' 'netstat.exe -ano' $NET2
    IR-Exec 'delayed_netstat_anob' 'netstat.exe -anob' $NET2b
    try {IR-NetDelta "$V\netstat_ano.txt" $NET2 $DIR} catch { IR-Note 'net_delta' 'partial' 0 $_.Exception.Message }

    try {
        $beforeLines = Get-Content (Join-Path $DIR "1_volatile\netstat_ano.txt") -Encoding UTF8 -ErrorAction SilentlyContinue
        $afterLines = Get-Content $NET2 -Encoding UTF8 -ErrorAction SilentlyContinue
        if ($beforeLines -and $afterLines) {
            $newConn = $afterLines | Where-Object { $_ -and $_ -notin $beforeLines }
            if ($newConn) { $newConn | Out-File (Join-Path $DIR "netstat_new_connections.txt") -Encoding UTF8; Write-Log "[INFO] $($newConn.Count) network snapshot differences including state changes" }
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
        $verified=Get-CachedSignature $_.Path
        $issuer=if ($verified -and $verified.SignerCertificate) { $verified.SignerCertificate.GetNameInfo('SimpleName',$false) }else{''}
        $expectedName=($verified.Status -eq 'Valid') -and (
            ($b -eq 'codex' -and $issuer -match '^OpenAI\b' -and $_.Path -like "$env:ProgramFiles\WindowsApps\OpenAI.Codex_*\*") -or
            ($b -eq 'vmnat' -and $issuer -match '^VMware\b' -and $_.Path -in @("$env:SystemRoot\SysWOW64\vmnat.exe","$env:SystemRoot\System32\vmnat.exe")))
        if (!$expectedName -and !(Test-MicrosoftSigned $_.Path)) {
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
    $meiDirs = Get-ChildItem -LiteralPath $env:TEMP -Filter "_MEI*" -Directory -ErrorAction SilentlyContinue | Where-Object { !($_.Attributes -band [IO.FileAttributes]::ReparsePoint) }
    foreach ($md in $meiDirs) {
        $meiFiles = Get-ChildItem -LiteralPath $md.FullName -File -ErrorAction SilentlyContinue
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
    Get-Process | Where-Object { $_.Path -and [IO.Path]::GetExtension($_.Path) -eq ".exe" } | ForEach-Object {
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
    Invoke-RegionCheck -Checks $checks -Dest $V
    Show-Progress -P 17 -S "[1/9] 进程完成"
    Flush-Log

    Add-StageResult -ModuleId "1" -Name "Volatile Data" -Dir $V -ExpectOutput

    # ===== 2. Accounts =====
    Show-Progress -P 18 -S "[2/9] 账号信息..."
    $A = "$DIR\2_accounts"
    IR-Run "users" "net.exe user" "$A\users.txt"
    IR-Run "admins" "net.exe localgroup administrators" "$A\admin_group.txt"
    if (Get-Command Get-LocalUser -ErrorAction SilentlyContinue) {
        Get-LocalUser | Select-Object Name, SID, Enabled, PasswordLastSet, LastLogon | Export-Csv "$A\local_users.csv" -NoTypeInformation -Encoding UTF8
    } else {
        net user | Out-File "$A\local_users_fallback.txt" -Encoding UTF8
    }
    try { net.exe user 2>$null | Select-String -Pattern '\$$' | Out-File "$A\hidden_accounts.txt" -Encoding UTF8 } catch {}

    # WMI账号枚举 — 走WMI路径，可绕过NetUserEnum API hook
    try {
        if (Get-Command Get-CimInstance -ErrorAction SilentlyContinue) {
            $wmiUsers = Get-CimInstance Win32_UserAccount -Filter 'LocalAccount=True' -OperationTimeoutSec 12 -ErrorAction Stop | Select-Object Name, FullName, SID, Disabled, PasswordRequired, LocalAccount, Domain
            $wmiUsers | Export-Csv "$A\wmi_users.csv" -NoTypeInformation -Encoding UTF8
            Write-Log "[OK] WMI账号枚举: $($wmiUsers.Count)个"
        } else {
            $wmiUsers = Get-IRWmi Win32_UserAccount -Filter 'LocalAccount=True' -ErrorAction Stop | Select-Object Name, FullName, SID, Disabled, PasswordRequired, LocalAccount, Domain
            $wmiUsers | Export-Csv "$A\wmi_users.csv" -NoTypeInformation -Encoding UTF8
            Write-Log "[OK] WMI账号枚举: $($wmiUsers.Count)个"
        }
    } catch {
        "[ERROR] WMI账号枚举失败: $($_.Exception.Message)" | Out-File "$A\wmi_users.csv" -Encoding UTF8
        Write-Log "[FAIL] WMI账号枚举"
    }

    # ProfileList注册表用户枚举 — 所有登录过的用户都有配置记录
    try {
        $profileList = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList"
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

    "[SKIP] 本地测试版仅使用多源账号交叉比对。" | Out-File "$A\sam_clone_accounts.txt" -Encoding UTF8

    IR-CheckAccounts $A
























    Show-Progress -P 22 -S "[2/9] 账号完成"
    Flush-Log

    Add-StageResult -ModuleId "2" -Name "Accounts" -Dir $A -ExpectOutput

    # ===== 3. Persistence =====
    Show-Progress -P 23 -S "[3/9] 注册表自启动..."
    $P = "$DIR\3_persistence"
    IR-RunKeys $P
    @(

      "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
      "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
      "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager",
      "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\ShellServiceObjects",
      "HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot",
      "HKCU\Environment") | ForEach-Object { $sn=$_ -replace '.*\\','' -replace '[\\/]','_'; IR-RegExport $_ "$P\$sn.txt" }

    Show-Progress -P 28 -S "[3/9] 服务/计划任务/WMI..."
    IR-Run "services" "sc.exe query type= service state= all" "$P\services.txt"
    IR-Run "schtasks" "schtasks.exe /query /fo CSV /v" "$P\schtasks.csv"
    try { Get-IRWmi -Class __EventFilter -Namespace root\subscription -ErrorAction Stop | Select-Object Name, Query, QueryLanguage | Out-File "$P\wmi_filters.txt" -Encoding UTF8 } catch {}
    try { Get-IRWmi -Class CommandLineEventConsumer -Namespace root\subscription -ErrorAction SilentlyContinue | Select-Object Name, CommandLineTemplate, ExecutablePath | Out-File "$P\wmi_consumers.txt" -Encoding UTF8 } catch {}
    try { Get-IRWmi -Class __FilterToConsumerBinding -Namespace root\subscription -ErrorAction SilentlyContinue | Select-Object Filter, Consumer | Out-File "$P\wmi_bindings.txt" -Encoding UTF8 } catch {}
    IR-WmiExtras $P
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
    @('sethc.exe','utilman.exe','osk.exe','magnify.exe','narrator.exe') | ForEach-Object { $bin=Join-Path ([Environment]::SystemDirectory) $_; if ([IO.File]::Exists($bin)) {$bin} } | Out-File "$P\accessibility_check.txt" -Encoding UTF8

    # --- services detail ---
    try {
        $svcDetail = $null
        if (Get-Command Get-CimInstance -ErrorAction SilentlyContinue) {
            $svcDetail = Get-CimInstance Win32_Service -OperationTimeoutSec 15 -ErrorAction Stop | Select-Object Name, DisplayName, State, StartMode, PathName, StartName
        }
        if (-not $svcDetail) {
            $svcDetail = Get-IRWmi Win32_Service -ErrorAction Stop | Select-Object Name, DisplayName, State, StartMode, PathName, StartName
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
        if (!(Test-IRLocalDirectory $sd)) { continue }
        foreach ($sf in @(Get-ChildItem -LiteralPath $sd -Force -ErrorAction SilentlyContinue)) {
            if ($sf.PSIsContainer -or ($sf.Attributes -band [IO.FileAttributes]::ReparsePoint)) { continue }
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
        Get-CimInstance Win32_Service -OperationTimeoutSec 15 -ErrorAction SilentlyContinue |
            Where-Object { $_.PathName -match 'ProgramData\\host' -or $_.PathName -match 'Microsoft Visual C\+\+' -or $_.Name -eq 'Rd_Service' -or $_.Name -match '^\d+\.\d+\.\d+\.\d+$' } |
            Select-Object Name, DisplayName, PathName, StartMode | Format-List | Out-File "$P\suspicious_rmm_services.txt" -Encoding UTF8
        Write-Log "[OK] 伪装服务排查"
    } catch { '(error) ' + $_.Exception.Message | Out-File "$P\suspicious_rmm_services.txt" -Encoding UTF8 }

    $script:skippedTraceFolders=0
    # 3b-4 成对同尺寸不透明文件（patch.dat / patch.resources，ScreenConnect 侧加载特征）
    if ($SkipFileScan) {IR-Note 'paired_files' 'skipped' 0 'SkipFileScan'}
    else {
        try {
            $pairRoots=Get-IRTraceRoots -Profiles (Get-UserDirs) -SystemDirs:$IncludeSystemDirs
            $pairs=@(foreach($rootPath in $pairRoots){ Get-IRTraceFiles $rootPath $ScanDepth | Where-Object {$_.Name -like 'patch.*' -and $_.Length -gt 0 -and $_.Length % 16 -eq 0} })
            $pairs | Group-Object DirectoryName,Length | Where-Object {$_.Count -gt 1} | ForEach-Object { $_.Group | Select-Object FullName,Length } | Out-File "$P\opaque_paired_files.txt" -Encoding UTF8
        } catch { IR-Note 'paired_files' 'partial' 0 $_.Exception.Message }
    }






    # 3b-5 静默安装命令行（msiexec /qn /norestart，指向临时目录）
    try {
        Get-CimInstance Win32_Process -OperationTimeoutSec 15 -ErrorAction SilentlyContinue |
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
    try { $vssCount=@(Get-CimInstance Win32_ShadowCopy -OperationTimeoutSec 10 -ErrorAction Stop).Count; "Shadow copies: $vssCount" | Out-File "$RV\vss_alert.txt" -Encoding UTF8 } catch {'[UNKNOWN] VSS count' | Out-File "$RV\vss_alert.txt" -Encoding UTF8}

    $ransomExts = @('.phobos','.mallox','.hunters','.beast','.medusalocker','.babyk','.sorry','.lockbit','.lockbit3','.lockbit2','.lbl','.blackcat','.alphv','.abk','.basta','.bstar','.bianlian','.akira','.akr','.clop','.cI0p','.play','.royal','.blacksuit','.exx','.rxx','.8base','.qilin','.medusa','.rhysida','.cuba','.hive','.conti','.revil','.sodin','.sodinokibi','.darkside','.babuk','.maze','.egregor','.nefilim','.avos','.panda','.360','.sky','.sun','.blue','.fox','.locked','.encrypted','.crypted','.cry','.enc','.onion','.LOL!','.devil','.quantum','.black','.zeon','.ako','.makop','.keybtc')
    
    $userDirs = Get-UserDirs
    if ($SkipFileScan) {
        Write-Log "[SKIP] 勒索扩展名/勒索信文件扫描已跳过 (-SkipFileScan)"
    } else {
        $foundExts = @()
        $scanRoots = @(Get-IRTraceRoots -Profiles $userDirs -SystemDirs:$IncludeSystemDirs)
        IR-Changes $scanRoots "$DIR\5_filesystem"
        $allNotes = @()
        foreach ($root in $scanRoots) {
            $bins=@{}
            $notes=0
            foreach($it in (Get-IRTraceFiles $root $ScanDepth)) {
                $ext=$it.Extension
                if ($ext -and $ransomExts -contains $ext) {$bins[$ext]++}
                if ($notes -lt 200 -and $it.Length -le 100000 -and $it.Name -match '(?i)README.*\.txt$|HOW_TO.*\.txt$|ransom|decrypt|recover|勒索|解密|赎金') {$allNotes+=$it;$notes++}
            }
            foreach ($ext in $bins.Keys) { $foundExts+=[PSCustomObject]@{Root=$root;Ext=$ext;Count=$bins[$ext]} }
            if ($notes -eq 200) { IR-Note 'note_candidates' 'truncated' 200 'potentially capped' }
        }
        if ($foundExts.Count -gt 0) { $foundExts | Export-Csv "$RV\encrypted_extensions.csv" -NoTypeInformation -Encoding UTF8; Write-Log "[ALERT] Ransomware extensions: $($foundExts.Count) types" }

        if ($allNotes.Count -gt 0) { $allNotes | Sort-Object LastWriteTime -Descending | Select-Object FullName,Length,CreationTime,LastWriteTime | Export-Csv "$RV\ransom_notes.csv" -NoTypeInformation -Encoding UTF8; Write-Log "[ALERT] Ransom notes: $($allNotes.Count) files" }

        try {
            $rbLines = New-Object System.Collections.ArrayList
            Get-IRWmi Win32_LogicalDisk -Filter "DriveType=3" -ErrorAction SilentlyContinue | ForEach-Object {
                $rb = "$($_.DeviceID)\`$Recycle.Bin"
                $driveCount = 0
                if (Test-IRLocalDirectory $rb) {
                    foreach ($d1 in @(Get-ChildItem -LiteralPath $rb -Force -ErrorAction SilentlyContinue)) {
                        if ($driveCount -ge 200) { break }
                        [void]$rbLines.Add($d1.FullName)
                        $driveCount++
                        if ($d1.PSIsContainer -and !($d1.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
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
    if (Get-Command wmic.exe -CommandType Application -ErrorAction SilentlyContinue) {
    try {Get-CimInstance Win32_QuickFixEngineering -OperationTimeoutSec 15 -ErrorAction Stop | Select-Object HotFixID,Description,InstalledOn | Out-File "$S\hotfix.txt" -Encoding UTF8} catch {IR-Note hotfix partial 0 $_.Exception.Message}
    } else {
        try {
            Get-CimInstance Win32_QuickFixEngineering -OperationTimeoutSec 15 -ErrorAction Stop |
                Format-List HotFixID,Description,InstalledOn | Out-File "$S\hotfix.txt" -Encoding UTF8 -ErrorAction Stop
        } catch { "[ERROR] $($_.Exception.Message)" | Out-File "$S\hotfix.FAILED.txt" -Encoding UTF8 }
    }
    Get-ItemProperty "HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*" -ErrorAction SilentlyContinue | Select-Object DisplayName, DisplayVersion, Publisher, InstallDate | Export-Csv "$S\software.csv" -NoTypeInformation -Encoding UTF8

    if (Test-Path "$env:SystemRoot\Prefetch") { Get-ChildItem "$env:SystemRoot\Prefetch" -Filter "*.pf" | Select-Object Name, Length, LastWriteTime | Export-Csv "$S\prefetch.csv" -NoTypeInformation -Encoding UTF8; Write-Log "[OK] Prefetch: $((Get-ChildItem "$env:SystemRoot\Prefetch" -Filter '*.pf').Count) files" }

    Get-ChildItem Env: | Sort-Object Name | Select-Object Name | Export-Csv "$S\environment.csv" -NoTypeInformation -Encoding UTF8
    Write-Log "[OK] Environment variable names only"
    Show-Progress -P 55 -S "[5/9] 系统信息完成"
    Flush-Log

    $systemInventory = @{}
    Get-ChildItem -LiteralPath $S -Recurse -File -ErrorAction Stop | ForEach-Object { $systemInventory[$_.FullName]=$true }
    Add-StageResult -ModuleId "5" -Name "System Info" -Dir $S -ExpectOutput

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
        $extLogs = @("Microsoft-Windows-TaskScheduler/Operational","Microsoft-Windows-WMI-Activity/Operational","Microsoft-Windows-AppLocker/EXE and DLL","Microsoft-Windows-AppLocker/MSI and Script","Microsoft-Windows-AppLocker/Packaged app-Deployment","Microsoft-Windows-AppLocker/Packaged app-Execution","Microsoft-Windows-Windows Defender/Operational","Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational","OpenSSH/Operational","Microsoft-Windows-CodeIntegrity/Operational","Microsoft-Windows-Sysmon/Operational")
        foreach ($el in $extLogs) { Export-IREventLog -LogName $el -DestDir "$L\extended" }
        Write-Log "[INFO] Extended event logs attempted: $($extLogs.Count), see *.FAILED.txt"
    }
     $pflog = "$env:SystemRoot\System32\LogFiles\Firewall\pfirewall.log"; if (Test-Path $pflog) { Copy-Item $pflog "$L\pfirewall.log" -Force; Write-Log "[OK] Firewall log collected" } else { Write-Log "[INFO] Firewall log not enabled" }
 
     if ($RecoverClearedLogs) {
         Show-Progress -P 68 -S "[7/9] 尝试恢复已清空日志..."
         IR-VssLogs "$L\recovered"



















     }
    Show-Progress -P 69 -S "[7/9] 关联已导出的历史事件..."
    try { IR-History $L } catch { IR-Note 'history' 'partial' 0 $_.Exception.Message }

    # --- security key events ---
    try {
        if (-not (Get-Command Get-WinEvent -ErrorAction SilentlyContinue)) {
            throw "Get-WinEvent not available"
        }
         $secIds = @(4624,4625,4672,4688,4689,4698,4720,4726,1102)
         $secRows = New-Object System.Collections.ArrayList
         $secFailures = @()
         foreach ($secId in $secIds) {
             $secEvents = @(Get-WinEvent -FilterHashtable @{LogName='Security'; Id=$secId} -MaxEvents 300 -ErrorAction SilentlyContinue -ErrorVariable secReadErrors)
             foreach ($issue in $secReadErrors) {
                 if ($issue.FullyQualifiedErrorId -notlike "NoMatchingEventsFound*") {
                     $secFailures += "Event $secId - $($issue.FullyQualifiedErrorId)"
                 }
             }
             foreach ($ev in $secEvents) {
                 $msg = ""
                 try { $msg = [string]$ev.Message } catch { $msg = "" }
                 $msg = ($msg -replace "`r|`n", " ")
                 if ($msg.Length -gt 500) { $msg = $msg.Substring(0, 500) }
                 $fields = @{}
                 try {
                     $doc = [xml]$ev.ToXml()
                     foreach ($node in $doc.Event.EventData.Data) {
                         if ($node.Name -in @("NewProcessId","ProcessId","NewProcessName","ProcessName","TargetLogonId","SubjectLogonId")) {
                             $fields[[string]$node.Name] = [string]$node.InnerText
                         }
                     }
                 } catch { Write-Log "[WARN] No structured fields for record $($ev.RecordId)" }
                 [void]$secRows.Add([PSCustomObject]@{
                     TimeCreated=$ev.TimeCreated; Id=[int]$ev.Id; RecordId=$ev.RecordId; Message=$msg
                     TimeCreatedUtc=if($ev.TimeCreated){$ev.TimeCreated.ToUniversalTime().ToString("o")}else{""}
                     Channel=$ev.LogName; Computer=$ev.MachineName
                     ProcessId=if($ev.Id -eq 4688){$fields.NewProcessId}else{$fields.ProcessId}
                     ParentProcessId=if($ev.Id -eq 4688){$fields.ProcessId}else{""}
                     Image=if($ev.Id -eq 4688){$fields.NewProcessName}else{$fields.ProcessName}
                     LogonId=if($ev.Id -in @(4624,4625)){$fields.TargetLogonId}else{$fields.SubjectLogonId}
                 })
             }
         }
        $secRows | Export-Csv "$L\security_key_events.csv" -NoTypeInformation -Encoding UTF8 -ErrorAction Stop
        if ($secFailures.Count -gt 0) {
            $secFailures | Out-File "$L\security_key_events.FAILED.txt" -Encoding UTF8
            Write-Log "[WARN] security_key_events: $($secRows.Count) rows, $($secFailures.Count) read errors"
        } else {
            Write-Log "[OK] security_key_events: $($secRows.Count)"
        }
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
            (Join-Path $ud.Path "AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt")
        )
        foreach ($hp in $histPaths) {
            [void]$histLines.Add("===== $($ud.Name) $hp =====")
            if ((Test-IRLocalDirectory ([IO.Path]::GetDirectoryName($hp))) -and [IO.File]::Exists($hp) -and !([IO.File]::GetAttributes($hp) -band [IO.FileAttributes]::ReparsePoint)) {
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

    Add-StageResult -ModuleId "7" -Name "Event Logs" -Dir $L -ExpectOutput

    # ===== 6. Filesystem =====
    Show-Progress -P 66 -S "[6/9] 文件系统..."
    $F = "$DIR\5_filesystem"
    if ($SkipFileScan) {
        Write-Log "[SKIP] 文件系统深度扫描已跳过 (-SkipFileScan)"
    } else {
        $scanRoots = @(Get-IRTraceRoots -Profiles $userDirs -SystemDirs:$IncludeSystemDirs)

        $interestingExts = @('.exe','.dll','.sys','.ps1','.psm1','.vbs','.vbe','.js','.jse','.hta','.bat','.cmd','.scr','.msi')
        $interesting = New-Object System.Collections.ArrayList
        foreach ($root in $scanRoots) {
            $rootCount = 0
            $rootItems = @(Get-IRTraceFiles $root $ScanDepth | Where-Object {
                $interestingExts -contains $_.Extension.ToLower()
            })
            foreach ($it in $rootItems) {
                if ($rootCount -ge 2000) { IR-Note "interesting_files" "truncated" 2000 "root limit"; Write-Log "[TRUNC] interesting files capped at 2000 under $root"; break }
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
            $prefix = $root.TrimEnd('\') + '\'
            $rootFiles = @(Get-IRTraceFiles $root $ScanDepth)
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

        # Only enumerate Recent shortcuts here. Never dereference their targets.
        $recent = [Environment]::GetFolderPath([Environment+SpecialFolder]::Recent)
        if (Test-IRLocalDirectory $recent) {
            Get-ChildItem -LiteralPath $recent -File -Filter '*.lnk' -ErrorAction SilentlyContinue |
                Select-Object Name,Length,LastWriteTime | Export-Csv "$F\recent_files.csv" -NoTypeInformation -Encoding UTF8
        }
        Write-Log "[SCOPE] Temp and startup traces; optional system directories=$IncludeSystemDirs. No drive/profile/download inventory."
    }
    Show-Progress -P 72 -S "[6/9] 文件系统完成"
    Flush-Log

    if (!$SkipFileScan) {
        if ($script:skippedTraceFolders) {
            "[WARN] Unreadable trace directories (attempts): $script:skippedTraceFolders" | Out-File "$F\trace_scan.FAILED.txt" -Encoding UTF8
        }
        Add-StageResult -ModuleId "6" -Name "Filesystem" -Dir $F -ExpectOutput
    }

    # ===== 8. Web =====
    Show-Progress -P 73 -S "[8/9] Web信息..."
    $W = "$DIR\7_web"
    if (Test-Path "$env:SystemRoot\System32\inetsrv\config\applicationHost.config") { Copy-Item "$env:SystemRoot\System32\inetsrv\config\applicationHost.config" "$W\" -Force -ErrorAction SilentlyContinue }
    $iisConfig=Join-Path ([Environment]::SystemDirectory) 'inetsrv\config\applicationHost.config'
    if (Test-Path -LiteralPath $iisConfig) {IR-Run 'iis-sites' '%windir%\system32\inetsrv\appcmd.exe list site' "$W\iis_sites.txt"}
    else {'[SKIP] IIS configuration unavailable' | Out-File "$W\iis_sites.txt" -Encoding UTF8}
    IR-Sites $iisConfig $W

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
    $userDirs = @()
    if (Test-IRLocalDirectory $usersPath) {
        $userDirs = Get-ChildItem -LiteralPath $usersPath -Directory -ErrorAction SilentlyContinue | Where-Object { !($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -and $_.Name -notmatch "^(Public|Default|All Users)" -and $_.Name -notlike ".*" }
    }

    foreach ($userDir in $userDirs) {
        $userName = $userDir.Name
        foreach ($bp in $browserPaths) {
            $appData = if ($bp.SubDir -eq "Local") { Join-Path $userDir.FullName "AppData\Local" } else { Join-Path $userDir.FullName "AppData\Roaming" }
            $basePath = Join-Path $appData $bp.Path
            if (-not (Test-IRLocalDirectory $basePath)) { continue }

            if ($bp.Name -eq "Firefox") {
                $profiles = Get-ChildItem -LiteralPath $basePath -Directory -ErrorAction SilentlyContinue | Where-Object { !($_.Attributes -band [IO.FileAttributes]::ReparsePoint) }
                foreach ($prof in $profiles) {
                    $dbPath = Join-Path $prof.FullName $bp.DB
                    if (Test-Path -LiteralPath $dbPath) {
                        $dest = "$BA\${userName}_Firefox_$($prof.Name)_places.sqlite"
                        $browserSummary += (Copy-BrowserDbSet -DbPath $dbPath -DestBase $dest -Label "$userName Firefox($($prof.Name)) places.sqlite")
                    }
                }
            } else {
                $profiles = Get-ChildItem -LiteralPath $basePath -Directory -ErrorAction SilentlyContinue | Where-Object { !($_.Attributes -band [IO.FileAttributes]::ReparsePoint) } | Where-Object { Test-Path -LiteralPath (Join-Path $_.FullName $bp.DB) }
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
                if (-not (Test-IRLocalDirectory $basePath)) { continue }
                if ($bp.Name -eq "Firefox") {
                    $profiles = Get-ChildItem -LiteralPath $basePath -Directory -ErrorAction SilentlyContinue | Where-Object { !($_.Attributes -band [IO.FileAttributes]::ReparsePoint) }
                    foreach ($prof in $profiles) {
                        $deepDest = Join-Path $deepBA "${userName}_Firefox_$($prof.Name)"
                        New-Item -ItemType Directory -Force -Path $deepDest | Out-Null
                        $ffFiles = @("permissions.sqlite")
                        foreach ($ff in $ffFiles) {
                            $src = Join-Path $prof.FullName $ff
                            if (Test-Path -LiteralPath $src) {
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
                     $profiles = @(Get-ChildItem -LiteralPath $basePath -Directory -ErrorAction SilentlyContinue | Where-Object { !($_.Attributes -band [IO.FileAttributes]::ReparsePoint) } | Where-Object { Test-Path -LiteralPath (Join-Path $_.FullName $bp.DB) })
                     foreach ($prof in $profiles) {
                         $deepDest = Join-Path $deepBA "${userName}_$($bp.Name)_$($prof.Name)"
                         $chromiumFiles = @("Downloads","Bookmarks","Top Sites","Favicons")
                         $copied = $false
                         foreach ($cf in $chromiumFiles) {
                             $src = Join-Path $prof.FullName $cf
                             if (Test-Path -LiteralPath $src -PathType Leaf) {
                                 if (-not $copied) { New-Item -ItemType Directory -Force -Path $deepDest | Out-Null; $copied = $true }
                                 $cfDest = Join-Path $deepDest $cf
                                 if ($cf -eq "Downloads") {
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

        "[SKIP] 本地测试版未包含敏感配置单元导出。" | Out-File (Join-Path $hiveDir "hives_skipped.txt") -Encoding UTF8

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
            if (Test-IRLocalDirectory $jd) {
                Get-ChildItem -LiteralPath $jd -File -Filter "*.automaticDestinations-ms" -ErrorAction SilentlyContinue | Where-Object { !($_.Attributes -band [IO.FileAttributes]::ReparsePoint) } | Sort-Object LastWriteTime -Descending | Select-Object -First 200 | ForEach-Object {
                    Copy-Item -LiteralPath $_.FullName -Destination (Join-Path $O ("jumplist_{0}_{1}" -f $user.Name, $_.Name)) -Force -ErrorAction SilentlyContinue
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

        Add-StageResult -ModuleId "8.55" -Name "Deep Forensic" -Dir $O -ExpectOutput
         $deepCount = @(Get-ChildItem $O -Recurse -File -ErrorAction SilentlyContinue).Count
         Write-Log "[OK] Deep forensic artifacts: $deepCount files"
        Flush-Log
    }

    # ===== 8.6. Targeted collection (v5.3, optional) =====
    if ($Target) {
        Show-Progress -P 82 -S "[8.5/9] 定向采集: $Target..."
        Invoke-TargetedCollection -TargetName $Target -OutRoot $DIR
        Flush-Log
    }

    # ===== 9. Finalize =====
    Complete-OptionalChecks -Checks $checks -Root ([Environment]::SystemDirectory) -Dest $DIR
    if ($CheckFileMetadata) {
        $metaFile=Get-Item -LiteralPath "$DIR\sensitive_file_metadata.csv" -ErrorAction SilentlyContinue
        $state=if ($checks.metadata.status -in "empty","partial") {"partial"} else {$checks.metadata.status}
        $reason=if ($state -eq "ok") {""} else {"File metadata: $($checks.metadata.status)"}
        Add-ModuleStatus -ModuleId "metadata" -Name "Config metadata" -Status $state -Error $reason -FileCount ([int][bool]$metaFile) -TotalBytes ([long]$metaFile.Length)
    }
    # TEMP_MEI after comparison
    Show-Progress -P 84 -S "[9/9] TEMP_MEI 对比..."
    $TEMP_AFTER = Join-Path $DIR "temp_mei_after.csv"
    $afterMei = Get-ChildItem -LiteralPath $env:TEMP -Filter "_MEI*" -Directory -ErrorAction SilentlyContinue | Where-Object { !($_.Attributes -band [IO.FileAttributes]::ReparsePoint) } | ForEach-Object {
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
        try { (Get-IRWmi Win32_NetworkAdapterConfiguration -Filter "IPEnabled=True" -ErrorAction Stop | Where-Object { $_.IPAddress -and $_.IPAddress -notmatch '^127\.' }).IPAddress -join ', ' } catch { "" }
    }
    $os = try { (Get-CimInstance Win32_OperatingSystem -OperationTimeoutSec 15 -ErrorAction Stop).Caption } catch { "Unknown" }
    foreach ($marker in Get-ChildItem -LiteralPath $DIR -Recurse -File -Filter '*.SKIPPED.txt') {IR-Note $marker.Name 'skipped' 0 'see source marker'}
    IR-WriteStatus $DIR
    $allFiles = @(Get-ChildItem -LiteralPath $DIR -Recurse -Force -File -ErrorAction Stop)
    $fileCount = $allFiles.Count+3

    $totalBytes = ($allFiles | Measure-Object -Property Length -Sum).Sum
    $rawSize = if ($totalBytes) { "{0:N1} MB" -f ($totalBytes / 1MB) } else { "0 B" }

    @"
IR Collection Metadata
=======================
Host: $HOSTNAME
IP(s): $ips
OS: $os
Time: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')
Script version: IR_Collect 5.4.0.5
Mode: $(if($DeepForensic){'deep'}else{'quick'})
ScanDepth: $ScanDepth
SkipFileScan: $SkipFileScan
IncludeSensitive: False
CheckFileMetadata: $CheckFileMetadata
CheckMemoryRegions: $CheckMemoryRegions
File count: $fileCount
Evidence size before final manifests: $rawSize
Signatures: total $stTotal, valid $stValid, unsigned $stUnsigned
Process anomalies: $($ar.Count)
"@ | Out-File "$DIR\IR_metadata.txt" -Encoding UTF8

    Show-Progress -P 88 -S "[9/9] 文件清单..."


    Show-Progress -P 90 -S "[9/9] 采集清单..."
    $mfest = @{
        schema="ir-collection-manifest-v1"
        hostname=$HOSTNAME
        collection_start=$captureStartedUtc
        netstat_observed_utc=$netObservedUtc
        process_observed_utc=$procObservedUtc
        collection_time=[DateTime]::UtcNow.ToString("o")
        time_basis="utc"
        script_version="5.4.0-local.5"
        mode=$(if($DeepForensic){"deep"}else{"quick"})
        deep_forensic=$([bool]$DeepForensic)
        include_sensitive=$false
        check_file_metadata=$([bool]$CheckFileMetadata)
        check_memory_regions=$([bool]$CheckMemoryRegions)
        file_metadata_result=$checks.metadata
        memory_regions_result=$checks.regions
        skip_file_scan=$([bool]$SkipFileScan)
        trace_scope="temp_startup_and_selected_system_dirs"
        skipped_directory_attempts=$script:skippedTraceFolders
        include_system_dirs=$([bool]$IncludeSystemDirs)
        scan_depth=$ScanDepth
        file_count=$fileCount; file_manifest_excludes="file_manifest.csv"; source_status="source_status.csv"; coverage_partial=(IR-HasGaps)
        total_modules=$moduleStatus.Count
        modules_ok=@($moduleStatus | Where-Object {$_.status -eq "ok"}).Count
        modules_partial=@($moduleStatus | Where-Object {$_.status -eq "partial"}).Count
        modules_failed=@($moduleStatus | Where-Object {$_.status -eq "failed"}).Count
        errors=@($moduleStatus | Where-Object {$_.error -ne ""} | ForEach-Object {"$($_.module_id) $($_.name): $($_.error)"})
        modules=@($moduleStatus)
        zip_sha256_expected=""
    } | ConvertTo-Json -Depth 3
    $mfest | Out-File "$DIR\collection_manifest.json" -Encoding UTF8 -ErrorAction Stop
    Write-Log "[OK] Collection manifest"

    # 归档前冻结包内日志。验证失败不会清理现场目录。
    Flush-Log
    $LOG = "$ZIP.status.log"
    $list=@(Get-ChildItem -LiteralPath $DIR -File -Recurse -Force -ErrorAction Stop)
    if (($list.Count+1) -ne $fileCount) {throw 'Evidence count changed before packaging'}
    $list | Select-Object FullName,Length,LastWriteTime,@{N='RelativePath';E={$_.FullName.Substring($DIR.Length+1)}},@{N='SHA256';E={(Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256 -ErrorAction Stop).Hash}} | Export-Csv "$DIR\file_manifest.csv" -NoTypeInformation -Encoding UTF8 -ErrorAction Stop
    Show-Progress -P 94 -S "[9/9] 回读校验..."
    Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction Stop
    if ((Test-Path -LiteralPath $ZIP) -or (Test-Path -LiteralPath "$ZIP.sha256") -or (Test-Path -LiteralPath "$ZIP.partial")) { throw "Output already exists" }
    $expected = @{}
    $files = @(Get-ChildItem -LiteralPath $DIR -File -Recurse -Force -ErrorAction Stop)
    foreach ($f in $files) {
        $key = $f.FullName.Substring($DIR.Length+1).Replace('\','/')
        if ($expected.ContainsKey($key)) {throw "Duplicate output path: $key"}
        $expected[$key] = @{size=$f.Length; digest=(Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256 -ErrorAction Stop).Hash}
    }
    if ($expected.Count -eq 0) {throw "Empty collection"}
    $tempZip = "$ZIP.partial"
    [System.IO.Compression.ZipFile]::CreateFromDirectory($DIR, $tempZip, [System.IO.Compression.CompressionLevel]::Optimal, $false)
    $reader = [System.IO.Compression.ZipFile]::OpenRead($tempZip)
    $zipFileCount = 0
    try {
        foreach ($entry in $reader.Entries) {
            if (-not $entry.Name) {continue}
            $key = $entry.FullName.Replace('\','/')
            if (-not $expected.ContainsKey($key) -or $expected[$key].size -ne $entry.Length) {throw "ZIP inventory mismatch: $key"}
            $stream = $entry.Open()
            $hasher = [System.Security.Cryptography.SHA256]::Create()
            try { $actual = [BitConverter]::ToString($hasher.ComputeHash($stream)).Replace('-','') }
            finally { $hasher.Dispose(); $stream.Dispose() }
            if ($expected[$key].digest -ne $actual) {throw "ZIP digest mismatch: $key"}
            $expected.Remove($key)
            $zipFileCount++
        }
        if ($expected.Count -ne 0) {throw "Missing archive entries"}
    } finally { $reader.Dispose() }
    $zipHash = (Get-FileHash -LiteralPath $tempZip -Algorithm SHA256 -ErrorAction Stop).Hash
    "$zipHash  $([IO.Path]::GetFileName($ZIP))" | Out-File "$ZIP.sha256" -Encoding ASCII -NoClobber -ErrorAction Stop
    Move-Item -LiteralPath $tempZip -Destination $ZIP -ErrorAction Stop
    $zipSize = "{0:N1} MB" -f ((Get-Item -LiteralPath $ZIP).Length / 1MB)
    Write-Log "[OK] archive verified: $ZIP | SHA256 $zipHash"
    Flush-Log
    $incomplete = (IR-HasGaps) -or ($checks.regions.status -in "failed","partial") -or (@($moduleStatus | Where-Object { $_.status -ne "ok" }).Count -gt 0) -or
                  (@($files | Where-Object { $_.Name -like "*.FAILED.txt" }).Count -gt 0)
    $completion = if ($incomplete) { "归档已校验，部分模块需复核" } else { "IR取证收集完成！" }
    Show-Progress -P 100 -S $completion
    Start-Sleep -Milliseconds 200
    Close-Progress

    # ---------- Completion popup ----------
    if ($hasUI) {
        $rf = New-Object System.Windows.Forms.Form
        $rf.Text = $completion
        $rf.Size = New-Object System.Drawing.Size(500, 290)
        $rf.StartPosition = "CenterScreen"
        $rf.FormBorderStyle = "FixedDialog"
        $rf.MaximizeBox = $false
        $rf.BackColor = [System.Drawing.Color]::FromArgb(30,30,30)

        $tl = New-Object System.Windows.Forms.Label
        $tl.Location = New-Object System.Drawing.Point(20, 15)
        $tl.Size = New-Object System.Drawing.Size(450, 30)
        $tl.Text = $completion
        $tl.ForeColor = if ($incomplete) { [System.Drawing.Color]::Gold } else { [System.Drawing.Color]::FromArgb(100,255,100) }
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

    if ($incomplete) { $global:IRCode = 3; return }


















} catch {
    Close-Progress
    $em = "错误: $($_.Exception.Message)`n行: $($_.InvocationInfo.ScriptLineNumber)"
    Write-Log $em
    Flush-Log
    try { [System.Windows.Forms.MessageBox]::Show($em, "IR取证 - 错误", "OK", "Error") } catch {}
    $global:IRCode = 2; return
}

$global:IRCode = 0