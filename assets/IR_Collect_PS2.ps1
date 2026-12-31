# Windows PowerShell 2.0+ compatible directory collector
param([string]$Target='', [switch]$CheckFileMetadata,[switch]$SkipFileScan,
      [switch]$IncludeSystemDirs,[switch]$CheckProcessStats,[switch]$RecoverClearedLogs,[int]$ScanDepth=5)
$ErrorActionPreference='Continue'
$global:IRCode=2
$global:IRResult=''
$global:IRDetail=''
$startTime=[DateTime]::UtcNow.ToString('o')
$ScanDepth=[Math]::Max(1,[Math]::Min(8,$ScanDepth))
$major=$PSVersionTable.PSVersion.Major
$base=Join-Path $env:SystemDrive 'IR'
$name='IR_'+$env:COMPUTERNAME+'_'+(Get-Date -Format 'yyyyMMdd_HHmmss')+'_PS2'
$dir=Join-Path $base $name
function Ensure($path) { [void][IO.Directory]::CreateDirectory($path) }
function Write-Log($m) {
    $line=[datetime]::Now.ToString('yyyy-MM-dd HH:mm:ss')+' '+$m
    [IO.File]::AppendAllText($log,$line+[Environment]::NewLine,[Text.Encoding]::UTF8)
}
function Run-Cmd($cmd,$out) {IR-Exec ([IO.Path]::GetFileName($out)) $cmd $out}
function Export-Reg($key,$out) {IR-Exec ([IO.Path]::GetFileName($out)) ('reg.exe query "'+$key+'" /s') $out}
function IR-Stage($label,[scriptblock]$body) {
    $timer=[Diagnostics.Stopwatch]::StartNew()
    $ErrorActionPreference='Stop'
    try {
        Write-Log ("begin "+$label)
        & $body
        IR-Note $label 'completed' '' 'see individual source results' $timer.ElapsedMilliseconds
    } catch {IR-Note $label 'partial' 0 $_.Exception.Message $timer.ElapsedMilliseconds}
}
function IR-Event($channel,$folder) {
    $safe=$channel -replace '[\\/]','_'
    $f=Join-Path $folder ($safe+'.evtx')
    $classic=(@('Security','System','Application') -contains $channel)
    $tool=Join-Path ([Environment]::SystemDirectory) 'wevtutil.exe'
    if ([IO.File]::Exists($tool)) {
        if (Get-Command Get-WinEvent -ErrorAction SilentlyContinue) {
            try {
                $logInfo=Get-WinEvent -ListLog $channel -ErrorAction Stop
                if (!$logInfo.IsEnabled -and !$logInfo.RecordCount) {IR-Note $safe 'disabled' 0 'channel disabled and empty';return}
            } catch {
                if ($_.FullyQualifiedErrorId -like 'NoMatchingLogsFound*' -and !$classic) {IR-Note $safe 'unsupported' 0 'channel unavailable';return}
            }
        }
        IR-Exec ('evtx/'+$safe) ('wevtutil.exe epl "'+$channel+'" "'+$f+'"') ($f+'.attempt') 50 -Silent
        $entry=$script:irStatus[$script:irStatus.Count-1]
        if ($entry.Status -eq 'ok' -and [IO.File]::Exists($f) -and (Get-Item -LiteralPath $f).Length -gt 0) {
            if ($logInfo) {$entry.Records=$logInfo.RecordCount;if ($logInfo.RecordCount -eq 0){$entry.Status='empty'}}
            return
        }
        if ($entry.Status -eq 'ok') {$entry.Status='failed'}
        if (!$classic) {return}
    } elseif (!$classic) {
        IR-Note $safe 'unsupported' 0 'classic event log platform';return
    }
    # Read-only backup of existing classic logs. The source is never cleared.
    $ext='.evt'
    if ([Environment]::OSVersion.Version.Major -ge 6) {$ext='.evtx'}
    $to=Join-Path $folder ($safe+$ext)
    if ([IO.File]::Exists($to)) {$to=Join-Path $folder ($safe+'_backup'+$ext)}
    try {
        $src=Get-WmiObject -Class Win32_NTEventLogFile -Filter ("LogFileName='"+$channel+"'") -EnableAllPrivileges -ErrorAction Stop
        if (!$src) {throw 'log not available'}
        $result=$src.BackupEventLog($to)
        if ($null -eq $result.ReturnValue -or $result.ReturnValue -ne 0 -or ![IO.File]::Exists($to) -or !(Get-Item -LiteralPath $to).Length) {throw ('backup failed '+$result.ReturnValue)}
        IR-Note $safe 'ok' $src.NumberOfRecords 'WMI event log backup'
    } catch {
        IR-Note $safe 'partial' 0 'native export unavailable, trying summary'
        $records=@(Get-EventLog -LogName $channel -Newest 2000 -ErrorAction Stop)
        $records | Select-Object Index,InstanceId,EventID,Source,EntryType,TimeGenerated,MachineName | Export-Csv (Join-Path $folder ($safe+'_classic_summary.csv')) -NoTypeInformation -Encoding UTF8
        IR-Note ($safe+'/summary') 'partial' $records.Count 'summary only, newest 2000'
    }
}
function IR-ScanRoots {
    $list=New-Object Collections.ArrayList
    foreach($k in (Get-ChildItem 'HKLM:\Software\Microsoft\Windows NT\CurrentVersion\ProfileList' -ErrorAction SilentlyContinue)) {
        $profile=(Get-ItemProperty $k.PSPath -ErrorAction SilentlyContinue).ProfileImagePath
        if (!$profile) {continue}
        $profile=[Environment]::ExpandEnvironmentVariables($profile)
        if ($profile -notmatch '^[A-Z]:\\(Users|Documents and Settings)\\[^\\]+$') {continue}
        foreach ($rel in @('AppData\Local\Temp','Local Settings\Temp','Start Menu\Programs\Startup','AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup')) {
            $candidate=Join-Path $profile $rel
            if (Test-IRLocalDirectory $candidate) {[void]$list.Add($candidate)}
        }
    }
    foreach ($c in @([Environment]::GetFolderPath('Startup'),"$env:ALLUSERSPROFILE\Start Menu\Programs\Startup","$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup")) {
        if (Test-IRLocalDirectory $c) {[void]$list.Add($c)}
    }
    if ($IncludeSystemDirs) {
        foreach ($c in @("$env:SystemRoot\Temp",$env:ProgramData,$env:ProgramFiles)) {if(Test-IRLocalDirectory $c){[void]$list.Add($c)}}
    }
    $list | Sort-Object -Unique
}
function IR-Config {
    foreach($file in @('drivers\etc\hosts','drivers\etc\services','drivers\etc\protocol','drivers\etc\networks','GroupPolicy\gpt.ini','GroupPolicy\Machine\Registry.pol','GroupPolicy\User\Registry.pol','inetsrv\config\applicationHost.config','WindowsPowerShell\v1.0\profile.ps1')) {
        $details=New-Object PSObject -Property @{RelativePath=$file;State='absent';Bytes=0;ModifiedUtc='';ObservedUtc=[DateTime]::UtcNow.ToString('o')}
        try {
            $obj=Get-Item -LiteralPath (Join-Path ([Environment]::SystemDirectory) $file) -Force -ErrorAction Stop
            $details.State='present';$details.Bytes=$obj.Length;$details.ModifiedUtc=$obj.LastWriteTimeUtc.ToString('o')
        }catch {if ($_.CategoryInfo.Category -ne 'ObjectNotFound') {$details.State='unverified'}}
        $details
    }
}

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

function Test-IRLocalDirectory {
    param([string]$Path)
    if (!$Path -or $Path -notmatch '^[A-Za-z]:[\\/]') { return $false }
    try {
        $full = [IO.Path]::GetFullPath($Path)
        $root = [IO.Path]::GetPathRoot($full)
        if ($full.TrimEnd('\') -eq $root.TrimEnd('\')) { return $false }
        if ((New-Object IO.DriveInfo($root)).DriveType -ne [IO.DriveType]::Fixed) {return $false}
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
function Get-Sha256([string]$path) {
    try {
         $sha = New-Object System.Security.Cryptography.SHA256Managed
        $fs = [IO.File]::Open($path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
        try { $h = $sha.ComputeHash($fs) } finally { $fs.Close() }
        return ([BitConverter]::ToString($h)).Replace("-", "")
    } catch { return "" }
}
function Walk-Files([string]$root, [int]$depth, [string[]]$exts, [int]$limit) {
    $result = @();$timer=[Diagnostics.Stopwatch]::StartNew();$gaps=0
    if (-not (Test-Path $root)) { return $result }
    $stack = New-Object System.Collections.Stack
    $stack.Push(@{ Path = $root; Depth = 0 })
    while ($stack.Count -gt 0 -and $result.Count -lt $limit) {
        if ($timer.Elapsed.TotalSeconds -gt 12) {break}
        $item = $stack.Pop()
        $children=@();try {$children = @(Get-ChildItem -LiteralPath $item.Path -Force -ErrorAction Stop)}catch{$gaps++;continue}
        foreach ($child in $children) {
            if ($result.Count -ge $limit) { break }
            if ($child.Attributes -band [IO.FileAttributes]::ReparsePoint) {continue}
            if ($child.PSIsContainer) {
                if ($child.Name -match '^(Documents|My Documents|Desktop|Downloads|文档|桌面|下载|OneDrive.*)$') {continue}
                if ($item.Depth -lt $depth) { $stack.Push(@{ Path = $child.FullName; Depth = ($item.Depth + 1) }) }
            } else {
                $ok = $true
                if ($exts -and $exts.Count -gt 0) { $ok = $exts -contains $child.Extension.ToLower() }
                if ($ok) { $result += $child }
            }
        }
    }
    $st='ok'
    if ($gaps) {$st='partial'}
    if ($stack.Count -gt 0 -or $result.Count -ge $limit) {$st='truncated'}
    IR-Note 'trace_root' $st $result.Count ("denied directories "+$gaps) $timer.ElapsedMilliseconds
    return $result
}

try {
    if ($major -lt 2) {throw 'Requires existing Windows PowerShell 2 or later'}
    if (Test-Path -LiteralPath $base) {
        if (!(Test-IRLocalDirectory $base)) {throw 'Unsafe output directory'}
    } else {Ensure $base}
    if (Test-Path -LiteralPath $dir) { $dir+='_'+[Guid]::NewGuid().ToString('N').Substring(0,8) }
    New-Item -Path $dir -ItemType Directory -ErrorAction Stop | Out-Null
    $global:IRResult=$dir
    $log=Join-Path $dir 'collection.log'
    Write-Log "PS $major local test 1.1"
    $disk=New-Object IO.DriveInfo($env:SystemDrive)
    if ($disk.AvailableFreeSpace -lt 150MB) {throw 'Less than 150 MiB available'}
$v = Join-Path $dir "1_volatile"; $a = Join-Path $dir "2_accounts"; $p = Join-Path $dir "3_persistence"
$f = Join-Path $dir "5_filesystem"; $l = Join-Path $dir "6_logs"; $w = Join-Path $dir "7_web"
$b = Join-Path $dir "browser_artifacts"; $o = Join-Path $dir "0_offline"
foreach ($x in @($v,$a,$p,$f,(Join-Path $f "ransomware_vss"),$l,(Join-Path $l "extended"),$w,$b,$o)) { Ensure $x }
Write-Log "PS2 collection started; PowerShell $major"
    if ($CheckFileMetadata) {IR-Stage 'config_begin' { IR-Config | Export-Csv (Join-Path $dir 'config_begin.csv') -NoTypeInformation -Encoding UTF8 }}
    $observed=[DateTime]::UtcNow.ToString("o")

    IR-Stage 'volatile.97' {
        Run-Cmd "netstat.exe -ano" (Join-Path $v "netstat_ano.txt")
    }

    IR-Stage 'volatile.98' {
        Run-Cmd "netstat.exe -ano -b" (Join-Path $v "netstat_anob.txt")
    }

    IR-Stage 'volatile.99' {
        Run-Cmd "route.exe print" (Join-Path $v "route.txt")
    }

    IR-Stage 'volatile.100' {
        Run-Cmd "arp.exe -a" (Join-Path $v "arp.txt")
    }

    IR-Stage 'volatile.101' {
        Run-Cmd "ipconfig.exe /all" (Join-Path $v "ipconfig.txt")
    }

    IR-Stage 'volatile.102' {
        Run-Cmd "ipconfig.exe /displaydns" (Join-Path $v "dns_cache.txt")
    }

    IR-Stage 'volatile.103' {
        Run-Cmd $(if ([Environment]::OSVersion.Version.Major -lt 6) {'netsh.exe firewall show state'}else{'netsh.exe advfirewall show allprofiles'}) (Join-Path $v "firewall.txt")
    }

    IR-Stage 'volatile.104' {
        Run-Cmd "net.exe use" (Join-Path $v "net_use.txt")
    }

    IR-Stage 'volatile.105' {
        Run-Cmd "net.exe session" (Join-Path $v "net_sessions.txt")
    }

    IR-Stage 'volatile.106' {
        Run-Cmd "net.exe share" (Join-Path $v "net_share.txt")
    }

    IR-Stage 'volatile.107' {
        Run-Cmd "qwinsta.exe" (Join-Path $v "sessions.txt")
    }

    IR-Stage 'volatile.108' {
        Copy-Item "$env:SystemRoot\System32\drivers\etc\hosts" (Join-Path $v "hosts.txt") -Force -ErrorAction Stop
    }

    IR-Stage 'volatile.109' {
        Run-Cmd "tasklist.exe /v /fo csv" (Join-Path $v "tasklist.csv")
    }

    IR-Stage 'volatile.110' {
        Run-Cmd "tasklist.exe /svc" (Join-Path $v "tasklist_svc.txt")
    }

    IR-Stage 'process_tree' {
        $observed=[DateTime]::UtcNow.ToString('o')
        Get-IRWmi Win32_Process | Select-Object ProcessId,ParentProcessId,Name,CommandLine,ExecutablePath,@{Name='ObservedUtc';Expression={$observed}},@{Name='CreationTimeUtc';Expression={try {[Management.ManagementDateTimeConverter]::ToDateTime($_.CreationDate).ToUniversalTime().ToString('o')}catch{''}}} | Export-Csv (Join-Path $v "process_tree.csv") -NoTypeInformation -Encoding UTF8
    }

    IR-Stage 'signatures' {
        $cache=@{};$timer=[Diagnostics.Stopwatch]::StartNew();$signs=New-Object Collections.ArrayList
        foreach ($proc in (Get-Process)) {
            if ($timer.Elapsed.TotalSeconds -gt 45) { IR-Note 'signatures' 'truncated' $signs.Count '45s budget';break }
            try {
                $file=$proc.MainModule.FileName
                if (!$file -or $file -notmatch '^[A-Z]:\\' -or $file -match '[\[\]]') {continue}
                if (!$cache.ContainsKey($file)) {
                    $auth=Get-AuthenticodeSignature -FilePath $file -ErrorAction Stop
                    $cache[$file]=@([string]$auth.Status,[string]$auth.SignerCertificate.Subject,(Get-Sha256 $file))
                }
                $memo=$cache[$file]
                [void]$signs.Add((New-Object PSObject -Property @{PID=$proc.Id;ProcessName=$proc.ProcessName;Path=$file;SignatureStatus=$memo[0];Signer=$memo[1];SHA256=$memo[2]}))
            } catch {continue}
        }
        $signs | Export-Csv (Join-Path $v 'process_authenticode.csv') -NoTypeInformation -Encoding UTF8
        IR-Note 'signature_rows' $(if ($signs.Count){'ok'}else{'empty'}) $signs.Count 'readable images only' 
    }

    IR-Stage 'process_stats' {
        if ($CheckProcessStats) {Get-Process | Select-Object Id,ProcessName,WorkingSet64,PrivateMemorySize64,VirtualMemorySize64,HandleCount | Export-Csv (Join-Path $v 'process_memory_stats.csv') -NoTypeInformation -Encoding UTF8}
    }

    IR-Stage 'account_names' {
        Run-Cmd "net.exe user" (Join-Path $a "users.txt")
Run-Cmd "net.exe localgroup administrators" (Join-Path $a "admin_group.txt")
}
    IR-Stage 'account_details' {
        Get-IRWmi Win32_UserAccount -Filter 'LocalAccount=True' | Select-Object Name,FullName,SID,Disabled,LocalAccount,Domain | Export-Csv (Join-Path $a "wmi_users.csv") -NoTypeInformation -Encoding UTF8
Export-Reg 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList' (Join-Path $a 'profilelist.txt')
    }
    IR-Stage 'profile_sids' {
        Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList' |
            Where-Object {$_.PSChildName -match '^S-1-5-21-'} |
            Select-Object @{Name='SID';Expression={$_.PSChildName}} |
            Export-Csv (Join-Path $a 'profilelist_users.csv') -NoTypeInformation -Encoding UTF8
    }
    IR-Stage 'comparison' {
        IR-CheckAccounts $a
    }

    IR-Stage 'startup_keys' {
        IR-RunKeys $p
foreach ($key in @(
    "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
    "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
    "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager"
)) { $leaf = ($key -split '\\')[-1]; Export-Reg $key (Join-Path $p "$leaf.txt") }
    }

    IR-Stage 'persistence.138' {
        Run-Cmd "sc.exe query type= service state= all" (Join-Path $p "services.txt")
    }

    IR-Stage 'persistence.139' {
        Get-IRWmi Win32_Service | Select-Object Name,DisplayName,State,StartMode,PathName,StartName | Export-Csv (Join-Path $p "services_detail.csv") -NoTypeInformation -Encoding UTF8
    }

    IR-Stage 'persistence.140' {
        Run-Cmd "schtasks.exe /query /fo CSV /v" (Join-Path $p "schtasks.csv")
    }

    IR-Stage 'persistence.141' {
        Get-IRWmi -Namespace root\subscription -Class __EventFilter | Select-Object Name,Query | Format-List | Out-File (Join-Path $p "wmi_filters.txt") -Encoding UTF8
    }

    IR-Stage 'persistence.142' {
        Get-IRWmi -Namespace root\subscription -Class CommandLineEventConsumer | Select-Object Name,CommandLineTemplate | Format-List | Out-File (Join-Path $p "wmi_consumers.txt") -Encoding UTF8
    }

    IR-Stage 'persistence.143' {
        Get-IRWmi -Namespace root\subscription -Class __FilterToConsumerBinding | Select-Object Filter,Consumer | Format-List | Out-File (Join-Path $p "wmi_bindings.txt") -Encoding UTF8
    }

    IR-Stage 'wmi_consumers' {
        IR-WmiExtras $p
    }

    IR-Stage 'startup' {
        $items=@(IR-ScanRoots | Where-Object {$_ -match '\\Startup$'} | ForEach-Object {Get-ChildItem -LiteralPath $_ -Force -ErrorAction SilentlyContinue})
        $items | Select-Object FullName,Length,LastWriteTime | Export-Csv (Join-Path $p 'startup_folder.csv') -NoTypeInformation -Encoding UTF8
    }

    IR-Stage 'delayed_tcp' {
        $second=Join-Path $dir 'netstat_ano_delayed.txt'
        IR-Exec 'delayed_netstat' 'netstat.exe -ano' $second
        IR-NetDelta (Join-Path $v 'netstat_ano.txt') $second $dir
    }

    IR-Stage 'system.154' {
        Run-Cmd "systeminfo.exe" (Join-Path $l "systeminfo.txt")
    }

    IR-Stage 'system.155' {
        Run-Cmd "whoami.exe /all" (Join-Path $l "whoami.txt")
    }

    IR-Stage 'system.156' {
        Get-IRWmi Win32_QuickFixEngineering | Select-Object HotFixID,Description,InstalledOn | Export-Csv (Join-Path $l "hotfix.csv") -NoTypeInformation -Encoding UTF8
    }

    IR-Stage 'system.157' {
        Get-ItemProperty "HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*" -ErrorAction SilentlyContinue | Select-Object DisplayName,DisplayVersion,Publisher,InstallDate | Export-Csv (Join-Path $l "software.csv") -NoTypeInformation -Encoding UTF8
    }

    IR-Stage 'system.158' {
        if (Test-Path "$env:SystemRoot\Prefetch") { Get-ChildItem "$env:SystemRoot\Prefetch\*.pf" | Select-Object Name,Length,LastWriteTime | Export-Csv (Join-Path $l "prefetch.csv") -NoTypeInformation -Encoding UTF8 }
    }

    foreach ($channel in @("Security","System","Application","Microsoft-Windows-PowerShell/Operational","Microsoft-Windows-TaskScheduler/Operational","Microsoft-Windows-WMI-Activity/Operational","Microsoft-Windows-Windows Defender/Operational","Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational","Microsoft-Windows-TerminalServices-LocalSessionManager/Operational","Microsoft-Windows-Sysmon/Operational")) {
        $folder=$l
        if ($channel -match 'TaskScheduler|WMI-Activity|Defender|Sysmon') {$folder=Join-Path $l 'extended'}
        IR-Stage $channel { IR-Event $channel $folder }
    }

    IR-Stage 'history' {
        IR-History $l
    }

    IR-Stage 'usb' {
        Export-Reg 'HKLM\SYSTEM\CurrentControlSet\Enum\USBSTOR' (Join-Path $l 'usb_devices.txt')
    }

    IR-Stage 'defender' {
        Export-Reg 'HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions' (Join-Path $l 'defender_exclusions.txt')
    }

    IR-Stage 'vss' {
            Run-Cmd "vssadmin.exe list shadows" (Join-Path $f "ransomware_vss\vss_shadows.txt")
    }

    IR-Stage 'recovery' {
        if ($RecoverClearedLogs) {IR-VssLogs (Join-Path $l 'recovered')}
    }

    IR-Stage 'files' {
        if (-not $SkipFileScan) {
    $exts = @(".exe",".dll",".sys",".ps1",".bat",".cmd",".vbs",".js",".hta",".msi",".scr")
        $roots=@(IR-ScanRoots)
        IR-Changes $roots $f
        $rows=@()
        foreach ($root in $roots) { $rows+=@(Walk-Files $root $ScanDepth $exts 2000) }
            $rows | Select-Object FullName,Length,LastWriteTime,Extension | Export-Csv (Join-Path $f "interesting_files.csv") -NoTypeInformation -Encoding UTF8
        } else {IR-Note 'files' 'skipped' 0 'SkipFileScan'}
    }

    IR-Stage 'IIS' {
        IR-Sites (Join-Path ([Environment]::SystemDirectory) 'inetsrv\config\applicationHost.config') $w
    }

    IR-Stage 'Amcache' {
        IR-CopyArtifact "$env:SystemRoot\AppCompat\Programs\Amcache.hve" (Join-Path $o 'Amcache.hve') 'Amcache' 
    }

    IR-Stage 'shimcache' {
        Export-Reg "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache" (Join-Path $o "shimcache.txt")
    }

    IR-Stage 'bam' {
        Export-Reg "HKLM\SYSTEM\CurrentControlSet\Services\bam\State\UserSettings" (Join-Path $o "bam.txt")
    }

    IR-Stage 'prefetch' {
        if (Test-Path "$env:SystemRoot\Prefetch") {
    Ensure (Join-Path $o "prefetch")
    Copy-Item "$env:SystemRoot\Prefetch\*.pf" (Join-Path $o "prefetch") -Force -ErrorAction Stop
}
    }

    IR-Stage 'srum' {
        IR-CopyArtifact "$env:SystemRoot\System32\sru\SRUDB.dat" (Join-Path $o 'SRUDB.dat') 'SRUM' 
    }

    IR-Stage 'target' {
        if ($Target) {
            if ($Target -notmatch '^[\p{L}\p{N}_][\p{L}\p{N}_ .-]{0,63}$' -or $Target -match '[. ]$') {throw 'unsupported target name'}
            $extra=Join-Path $dir ('9_extra\'+$Target)
            Ensure $extra
            $keyword=$Target
            Import-Csv (Join-Path $v 'process_tree.csv') | Where-Object { $_.Name -like "*$keyword*" -or $_.ExecutablePath -like "*$keyword*" -or $_.CommandLine -like "*$keyword*" } | Export-Csv (Join-Path $extra 'processes.csv') -NoTypeInformation -Encoding UTF8
            "Target keyword: $keyword" | Out-File (Join-Path $extra 'summary.txt') -Encoding UTF8
        }
    }

    IR-Stage 'config_end' {
        if ($CheckFileMetadata) {IR-Config | Export-Csv (Join-Path $dir 'config_end.csv') -NoTypeInformation -Encoding UTF8}
    }

    IR-WriteStatus $dir
    $finished=[DateTime]::UtcNow.ToString('o')
    $incomplete=IR-HasGaps
    Write-Log "Finished $finished; partial=$incomplete; see source_status.csv"
    $manifestPath=Join-Path $dir 'file_manifest.csv'
    $metaPath=Join-Path $dir 'IR_metadata.txt'
    $names=@(Get-ChildItem -LiteralPath $dir -Recurse -Force -ErrorAction Stop | Where-Object {!$_.PSIsContainer})
    $count=$names.Count+3
    $brief=@("Script: IR_Collect_PS2 1.1","PowerShell: $major","Host: $env:COMPUTERNAME","StartUTC: $startTime","EndUTC: $finished","Files: $count","Partial: $incomplete","Hash exclusions: file_manifest.csv and file_manifest.csv.sha256")
    $brief | Out-File $metaPath -Encoding UTF8 -ErrorAction Stop
    $objects=@(Get-ChildItem -LiteralPath $dir -Recurse -Force -ErrorAction Stop | Where-Object {!$_.PSIsContainer})
    $manifest=foreach ($file in $objects) {
        $hash=Get-Sha256 $file.FullName
        if (!$hash) {throw 'Failed to hash a collected file; keep original directory'}
        New-Object PSObject -Property @{FullName=$file.FullName;RelativePath=$file.FullName.Substring($dir.Length+1);Length=$file.Length;LastWriteTime=$file.LastWriteTime;SHA256=$hash}
    }
    $manifest | Select-Object FullName,Length,LastWriteTime,RelativePath,SHA256 | Export-Csv $manifestPath -NoTypeInformation -Encoding UTF8 -ErrorAction Stop
    $digest=Get-Sha256 $manifestPath
    if (!$digest) {throw 'Manifest SHA-256 unavailable'}
    ($digest+'  file_manifest.csv') | Out-File ($manifestPath+'.sha256') -Encoding ASCII -ErrorAction Stop
    $global:IRCode=0
    if ($incomplete) {$global:IRCode=3}
    Write-Output $dir
} catch {
    $global:IRCode=2
    $global:IRDetail=$_.Exception.Message
    if ($log) {try { Write-Log ('[FAILED] '+$global:IRDetail) } catch {}}
    Write-Warning $global:IRDetail
}
