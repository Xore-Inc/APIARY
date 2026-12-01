#Requires -RunAsAdministrator
# 11-detonation-orchestrator.ps1 - Packer provisioner, installs the in-guest
# detonation orchestrator (#490, job format v2 for the run options of #4227).
#
# There is no live host-to-guest channel while a sample runs (#94/#490). The
# host (sandbox/windows/orchestrate/run_sample.py, detonate_inguest()):
#   1. makes a fresh CoW overlay of the golden image (domain not started);
#   2. virt-copy-in's the sample into C:\Analysis\Inbox and a job.json into
#      C:\Analysis, offline;
#   3. starts the domain. The at-logon task below runs C:\Analysis\
#      orchestrator.ps1, which runs the whole sequence locally and then
#      Stop-Computer's itself;
#   4. polls `virsh domstate` (libvirt, not the guest), force-kills past the
#      deadline (watchdog);
#   5. virt-copy-out's C:\Analysis\Logs, offline, and throws the overlay away.
# Network evidence is captured on the host (the bridge and the netgw gateway);
# screenshots are taken by the host with `virsh screenshot`. Nothing in here
# talks to the host.
#
# job.json v2 (written by run_sample.py stage_job_offline):
#   version            2
#   kind               "sample" | "probe"
#   sha256             sample hash
#   sample_filename    file name in C:\Analysis\Inbox
#   run_name           name the sample runs under (change_extension/hide_source applied on the host)
#   start_location     downloads|desktop|user_home|appdata|temp|windows|root
#   observation_secs   seconds between launch and collection
#   command_line_args  argv list (PE only; validated by the backend and the host)
#   elevate            true: start from this elevated task (High IL); false: Medium IL as the user
#   auto_confirm_uac   true: ConsentPromptBehaviorAdmin=0 for this run (prompts approved without a click)
#   interactivity      "automated" | "off"
#   network_mode       informational (the gateway on the bridge implements it)
# v1 jobs (sha256, sample_filename, observation_secs) still run: defaults apply.
#
# Parameters: the user the at-logon task runs for comes from $env:APIARY_GUEST_USER,
# else from C:\Windows\Temp\persona\persona.json (user.username, #4182), else the
# account that is configured for autologon.

$ErrorActionPreference = 'Continue'
Write-Host '================================================================'
Write-Host ' Windows sandbox: in-guest detonation orchestrator (job v2)'
Write-Host '================================================================'

$analysisDir = 'C:\Analysis'
New-Item -ItemType Directory -Force -Path $analysisDir | Out-Null
New-Item -ItemType Directory -Force -Path "$analysisDir\Logs" | Out-Null
New-Item -ItemType Directory -Force -Path "$analysisDir\Inbox" | Out-Null

$guestUser = $env:APIARY_GUEST_USER
if (-not $guestUser -and (Test-Path 'C:\Windows\Temp\persona\persona.json')) {
    try { $guestUser = (Get-Content 'C:\Windows\Temp\persona\persona.json' -Raw | ConvertFrom-Json).user.username } catch { }
}
if (-not $guestUser) {
    $guestUser = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -ErrorAction SilentlyContinue).DefaultUserName
}
if (-not $guestUser) { throw 'no guest user: set APIARY_GUEST_USER or provide persona.json' }
Write-Host "[+] at-logon task for user $guestUser"

$orchestrator = @'
$ErrorActionPreference = "Continue"
$analysisDir = "C:\Analysis"
$logs = "$analysisDir\Logs"
$jobPath = "$analysisDir\job.json"
$logPath = "$logs\orchestrator.log"
if (-not (Test-Path $jobPath)) { exit 0 }
# One run per boot: a second logon in the same boot must not start it again.
if (Test-Path "$logs\orchestrator.log") { exit 0 }

function Step($msg) {
    $line = "$(Get-Date -Format o) $msg"
    Add-Content -Path $logPath -Value $line -Encoding UTF8
}
function TryStep($name, [scriptblock]$body) {
    try { & $body; Step "$name : OK" } catch { Step "$name : FAILED -- $($_.Exception.Message)" }
}
function Snapshot($tag) {
    TryStep "processes_$tag" {
        Get-CimInstance Win32_Process | Select-Object ProcessId, ParentProcessId, Name, ExecutablePath, CommandLine,
            @{n = "CreationDate"; e = { if ($_.CreationDate) { $_.CreationDate.ToUniversalTime().ToString("o") } }} |
            ConvertTo-Csv -NoTypeInformation | Out-File "$logs\processes_$tag.csv" -Encoding UTF8
    }
    TryStep "sockets_$tag" { netstat -ano | Out-File "$logs\sockets_$tag.txt" -Encoding UTF8 }
    TryStep "services_$tag" { Get-Service | Select-Object Name, Status, StartType | ConvertTo-Csv -NoTypeInformation | Out-File "$logs\services_$tag.csv" -Encoding UTF8 }
}

Step "START"
$job = Get-Content $jobPath -Raw | ConvertFrom-Json
$version = if ($job.version) { [int]$job.version } else { 1 }
$kind = if ($job.kind) { [string]$job.kind } else { "sample" }
$obsSecs = [int]$job.observation_secs
if ($obsSecs -lt 10) { $obsSecs = 10 }
Step "job version=$version kind=$kind obs=$obsSecs network=$($job.network_mode)"
$inbox = Join-Path "$analysisDir\Inbox" $job.sample_filename
$started = Get-Date

TryStep "sysmon_clear" { wevtutil cl Microsoft-Windows-Sysmon/Operational }
TryStep "powershell_log_clear" { wevtutil cl Microsoft-Windows-PowerShell/Operational }

if ($kind -eq "probe") {
    # A benign network probe (verify-netgw.py Part B): a PowerShell script, run
    # to its end or to the observation deadline, stdout kept.
    TryStep "probe_run" {
        $p = Start-Process powershell.exe -ArgumentList "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$inbox`"" `
            -RedirectStandardOutput "$logs\probe-stdout.txt" -RedirectStandardError "$logs\probe-stderr.txt" -PassThru -WindowStyle Hidden
        if (-not $p.WaitForExit($obsSecs * 1000)) { Stop-Process -Id $p.Id -Force; Step "probe_run : deadline reached" }
    }
    Step "DONE"
    Stop-Computer -Force
    exit 0
}

# ---- where the sample runs from --------------------------------------------------
$user = $env:USERNAME
$profileDir = $env:USERPROFILE
$location = if ($job.start_location) { [string]$job.start_location } else { "downloads" }
switch ($location) {
    "desktop"   { $dir = [Environment]::GetFolderPath("Desktop") }
    "user_home" { $dir = $profileDir }
    "appdata"   { $dir = $env:APPDATA }
    "temp"      { $dir = $env:TEMP }
    "windows"   { $dir = $env:WINDIR }
    "root"      { $dir = "$env:SystemDrive\" }
    default     { $dir = Join-Path $profileDir "Downloads" }
}
New-Item -ItemType Directory -Force -Path $dir | Out-Null
$runName = if ($job.run_name) { [string]$job.run_name } else { [string]$job.sample_filename }
$target = Join-Path $dir $runName
Copy-Item -LiteralPath $inbox -Destination $target -Force
# Downloaded files carry the Mark of the Web; a sample in Downloads without it looks staged.
if ($location -eq "downloads") {
    TryStep "mark_of_the_web" { Set-Content -LiteralPath $target -Stream Zone.Identifier -Value "[ZoneTransfer]`r`nZoneId=3" }
}
Remove-Item -LiteralPath $inbox -Force -ErrorAction SilentlyContinue
Step "sample_placed $target"
# What existed in the start directory before the run (files the sample drops
# there, such as an anti-VM tool's log, are collected afterwards).
$before = @{}
Get-ChildItem -LiteralPath $dir -File -Force -ErrorAction SilentlyContinue | ForEach-Object { $before[$_.Name] = $true }

# A downloaded file keeps its Mark of the Web (samples read it), but the
# attachment manager does not stop the run with its "publisher could not be
# verified" prompt for these types (a user would click Run).
TryStep "attachment_policy" {
    $k = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\Associations"
    New-Item -Path $k -Force | Out-Null
    Set-ItemProperty $k LowRiskFileTypes ".exe;.dll;.msi;.bat;.cmd;.ps1;.js;.jse;.vbs;.vbe;.wsf;.hta;.scr;.com;.lnk"
}

if ($job.auto_confirm_uac) {
    TryStep "uac_auto_confirm" {
        $k = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
        Set-ItemProperty $k -Name ConsentPromptBehaviorAdmin -Value 0 -Type DWord
        Set-ItemProperty $k -Name PromptOnSecureDesktop -Value 0 -Type DWord
    }
}

Snapshot "before"
TryStep "autoruns_before" {
    $a = "C:\Tools\SysinternalsSuite\autorunsc64.exe"
    if (Test-Path $a) { $p = Start-Process $a -ArgumentList "-a * -c -accepteula -nobanner" -RedirectStandardOutput "$logs\autoruns_before.csv" -PassThru -WindowStyle Hidden; if (-not $p.WaitForExit(120000)) { Stop-Process -Id $p.Id -Force } }
}

# ---- interaction ------------------------------------------------------------------------
$human = $null
if ($job.interactivity -ne "off") {
    $humanScript = {
        param($deadline, $logFile)
        trap { Add-Content $logFile "$(Get-Date -Format o) interaction error: $($_.Exception.Message)"; continue }
        Add-Content $logFile "$(Get-Date -Format o) interaction running"
        Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes, System.Windows.Forms
        Add-Type -Namespace Apiary -Name Mouse -MemberDefinition @"
[DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y);
[DllImport("user32.dll")] public static extern void mouse_event(int f, int dx, int dy, int d, int e);
"@
        $rand = New-Object System.Random
        $labels = @("OK", "Yes", "Run", "Allow", "Open", "Next", "Next >", "Install", "I Agree", "I accept", "Accept", "Continue", "Enable Content", "Enable Editing", "Finish", "Close")
        $screen = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds
        $x = [int]($screen.Width / 2); $y = [int]($screen.Height / 2)
        while ((Get-Date) -lt $deadline) {
            # Mouse: a few small steps toward a random point, like a hand on a mouse.
            $tx = $rand.Next(50, $screen.Width - 50); $ty = $rand.Next(50, $screen.Height - 50)
            for ($i = 0; $i -lt 12; $i++) {
                $x += [int](($tx - $x) / (12 - $i)) + $rand.Next(-3, 4); $y += [int](($ty - $y) / (12 - $i)) + $rand.Next(-3, 4)
                [Apiary.Mouse]::SetCursorPos($x, $y) | Out-Null; Start-Sleep -Milliseconds $rand.Next(15, 60)
            }
            # Now and then a click or a double click where nothing is (the
            # desktop's empty middle band), like a person refocusing a window.
            $n = $rand.Next(0, 10)
            if ($n -lt 3) {
                [Apiary.Mouse]::SetCursorPos([int]($screen.Width * 0.55), [int]($screen.Height * 0.45)) | Out-Null
                $clicks = if ($n -eq 0) { 2 } else { 1 }
                for ($c = 0; $c -lt $clicks; $c++) { [Apiary.Mouse]::mouse_event(0x0002, 0, 0, 0, 0); Start-Sleep -Milliseconds $rand.Next(40, 90); [Apiary.Mouse]::mouse_event(0x0004, 0, 0, 0, 0); Start-Sleep -Milliseconds $rand.Next(60, 140) }
            }
            # Buttons in dialogs the sample opened: click the affirmative one.
            try {
                $root = [System.Windows.Automation.AutomationElement]::RootElement
                $cond = New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::ControlTypeProperty, [System.Windows.Automation.ControlType]::Button)
                foreach ($w in $root.FindAll([System.Windows.Automation.TreeScope]::Children, [System.Windows.Automation.Condition]::TrueCondition)) {
                    foreach ($b in $w.FindAll([System.Windows.Automation.TreeScope]::Descendants, $cond)) {
                        $name = $b.Current.Name -replace "&", ""
                        if ($labels -contains $name -and $b.Current.IsEnabled) {
                            $pat = $null
                            if ($b.TryGetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern, [ref]$pat)) {
                                $pat.Invoke(); Add-Content $logFile "$(Get-Date -Format o) clicked '$name' in '$($w.Current.Name)'"
                            }
                        }
                    }
                }
            } catch { }
            Start-Sleep -Milliseconds $rand.Next(800, 2500)
        }
    }
    $deadline = (Get-Date).AddSeconds($obsSecs)
    $human = Start-Job -ScriptBlock $humanScript -ArgumentList $deadline, "$logs\interaction.log"
    Step "interaction started"
}

# ---- launch -----------------------------------------------------------------------------
$ext = [IO.Path]::GetExtension($target).ToLowerInvariant()
$userArgs = @()
if ($job.command_line_args) { $userArgs = @($job.command_line_args | ForEach-Object { [string]$_ }) }
function Quote($s) { if ($s -match '[\s"]') { '"' + ($s -replace '"', '\"') + '"' } else { $s } }
switch ($ext) {
    ".dll" { $file = "$env:WINDIR\System32\rundll32.exe"; $argv = @("$target,#1") }
    ".ps1" { $file = "powershell.exe"; $argv = @("-ExecutionPolicy", "Bypass", "-File", $target) + $userArgs }
    { $_ -in ".js", ".jse", ".vbs", ".vbe", ".wsf" } { $file = "$env:WINDIR\System32\wscript.exe"; $argv = @($target) + $userArgs }
    { $_ -in ".bat", ".cmd" } { $file = "$env:WINDIR\System32\cmd.exe"; $argv = @("/c", $target) + $userArgs }
    ".msi" { $file = "$env:WINDIR\System32\msiexec.exe"; $argv = @("/i", $target, "/qb") }
    ".hta" { $file = "$env:WINDIR\System32\mshta.exe"; $argv = @($target) }
    ".exe" { $file = $target; $argv = $userArgs }
    default { $file = $null; $argv = @() }   # documents etc.: the shell association (Office, Reader, ...)
}
$argLine = ($argv | ForEach-Object { Quote $_ }) -join " "
$elevated = [bool]$job.elevate
Step "sample_launch file=$file args=$argLine elevated=$elevated"
$launchedPid = 0
try {
    if ($elevated) {
        if ($file) { $p = Start-Process -FilePath $file -ArgumentList $argLine -WorkingDirectory $dir -PassThru }
        else { $p = Start-Process -FilePath $target -WorkingDirectory $dir -PassThru }
        if ($p) { $launchedPid = $p.Id }
    } else {
        # Medium IL: a one-shot task for the logged-on user with a limited token
        # (an Explorer started from this elevated task would run it elevated).
        # Documents and other non-executables open through their association.
        if (-not $file) { $file = "$env:WINDIR\System32\cmd.exe"; $argLine = "/c start `"`" " + (Quote $target) }
        $action = if ($argLine) { New-ScheduledTaskAction -Execute $file -Argument $argLine -WorkingDirectory $dir } else { New-ScheduledTaskAction -Execute $file -WorkingDirectory $dir }
        $principal = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Limited
        Register-ScheduledTask -TaskName "OneDrive Standalone Update Task-S-1-5-21" -Action $action -Principal $principal -Force | Out-Null
        Start-ScheduledTask -TaskName "OneDrive Standalone Update Task-S-1-5-21"
        Start-Sleep -Seconds 2
        Unregister-ScheduledTask -TaskName "OneDrive Standalone Update Task-S-1-5-21" -Confirm:$false
    }
    Step "sample_launched pid=$launchedPid"
} catch {
    Step "sample_launch : FAILED -- $($_.Exception.Message)"
}

$remaining = $obsSecs - [int]((Get-Date) - $started).TotalSeconds
Step "observing for ${obsSecs}s"
if ($remaining -gt 0) { Start-Sleep -Seconds $remaining }
Step "observation_done"
if ($human) { Stop-Job $human -ErrorAction SilentlyContinue; Remove-Job $human -Force -ErrorAction SilentlyContinue }

Snapshot "after"
TryStep "autoruns_after" {
    $a = "C:\Tools\SysinternalsSuite\autorunsc64.exe"
    if (Test-Path $a) {
        $p = Start-Process $a -ArgumentList "-a * -c -accepteula -nobanner" -RedirectStandardOutput "$logs\autoruns_after.csv" -PassThru -WindowStyle Hidden
        if (-not $p.WaitForExit(120000)) { Stop-Process -Id $p.Id -Force }
        if ((Test-Path "$logs\autoruns_before.csv") -and (Test-Path "$logs\autoruns_after.csv")) {
            Compare-Object (Get-Content "$logs\autoruns_before.csv") (Get-Content "$logs\autoruns_after.csv") | Out-File "$logs\autoruns_diff.txt" -Encoding UTF8
        }
    }
}
TryStep "services_diff" { Compare-Object (Get-Content "$logs\services_before.csv") (Get-Content "$logs\services_after.csv") | Out-File "$logs\services_diff.txt" -Encoding UTF8 }
TryStep "startdir_files" {
    New-Item -ItemType Directory -Force -Path "$logs\startdir" | Out-Null
    Get-ChildItem -LiteralPath $dir -File -Force -ErrorAction SilentlyContinue |
        Where-Object { -not $before.ContainsKey($_.Name) -and $_.Extension -in ".log", ".txt", ".csv", ".json" -and $_.Length -le 1MB } |
        Select-Object -First 20 | ForEach-Object { Copy-Item -LiteralPath $_.FullName -Destination "$logs\startdir\" -Force }
}
TryStep "sysmon_evtx_export" { wevtutil epl Microsoft-Windows-Sysmon/Operational "$logs\sysmon.evtx" }
# The same events as JSON lines (event id, UTC time, EventData), so the host
# needs no EVTX parser; capped at 20000 events.
TryStep "sysmon_jsonl_export" {
    $out = New-Object System.Collections.Generic.List[string]
    Get-WinEvent -LogName Microsoft-Windows-Sysmon/Operational -MaxEvents 20000 -Oldest -ErrorAction Stop | ForEach-Object {
        $x = [xml]$_.ToXml()
        $data = @{}
        foreach ($d in $x.Event.EventData.Data) { $data[$d.Name] = [string]$d.'#text' }
        $out.Add((@{ id = $_.Id; time = $_.TimeCreated.ToUniversalTime().ToString("o"); data = $data } | ConvertTo-Json -Compress -Depth 3))
    }
    [IO.File]::WriteAllLines("$logs\sysmon-events.jsonl", $out)
}
TryStep "powershell_evtx_export" { wevtutil epl Microsoft-Windows-PowerShell/Operational "$logs\powershell_scriptblock.evtx" }
TryStep "security_evtx_export" { wevtutil epl Security "$logs\security.evtx" "/q:*[System[TimeCreated[timediff(@SystemTime) <= $([int](((Get-Date) - $started).TotalMilliseconds) + 60000)]]]" }
Step "DONE"
Stop-Computer -Force
'@

$orchestrator | Set-Content "$analysisDir\orchestrator.ps1" -Encoding UTF8
Write-Host '[+] In-guest orchestrator installed'

# The task name is ordinary for a workstation; a "Detonation Orchestrator" task
# is a sandbox tell any sample can list.
$taskName = 'MicrosoftEdgeUpdateTaskMachineUA-Logon'
Unregister-ScheduledTask -TaskName 'Detonation Orchestrator' -Confirm:$false -ErrorAction SilentlyContinue
$action = New-ScheduledTaskAction -Execute 'powershell.exe' `
    -Argument "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$analysisDir\orchestrator.ps1`""
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $guestUser
$trigger.Delay = 'PT15S'
$principal = New-ScheduledTaskPrincipal -UserId $guestUser -LogonType Interactive -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -Hidden -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero)
Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
'detonation_orchestrator=installed(job v2)' | Add-Content 'C:\golden_image_provenance.txt'
Write-Host "[+] at-logon task '$taskName' registered for $guestUser"
exit 0
