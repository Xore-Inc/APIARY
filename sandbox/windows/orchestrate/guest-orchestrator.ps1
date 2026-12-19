# guest-orchestrator.ps1 - the in-guest orchestrator, version 3 (#4338).
#
# run_sample.py stages this file over C:\Analysis\orchestrator.ps1 (offline,
# before boot, like job.json) for runs with live video or an automation
# profile; every other run keeps the golden image's version 2. It is version 2
# (packer/scripts/11-detonation-orchestrator.ps1) plus:
#
#   * job.automation: the automation profile (what the automated user does and
#     its timing) instead of the fixed interaction loop;
#   * job.live.control: manual and hybrid runs. The observation runs up to its
#     cap (observation_secs) and ends early on the host's stop key; the
#     automation pauses while the analyst drives. The host's keys are counted
#     by a low-level keyboard hook that ignores injected input, so neither a
#     sample's SendInput nor this script's own automation can fake them:
#       F13  the analyst drives: the automation pauses (C:\Analysis\automation.paused)
#       F14  the automation drives again
#       F15  stop: C:\Analysis\stop.flag (the URL launcher closes the browser),
#            the observation ends, collection runs as usual
#   * every automation step is written to Logs\interaction.log (the host reads
#     it into the report's Actions), every control change to orchestrator.log.
#   * #4370: job.telemetry starts the live telemetry collector (telemetry.cs,
#     staged beside this file, compiled once per run with the in-box .NET
#     Framework compiler) at every logon. It writes the Sysmon log to COM1, a
#     one-way serial line the host reads; it never reads from it.
#   * #4370 (full capture, 2026-12-05): job.sysmon applies the run's Sysmon
#     configuration (sysmon-full.xml, staged beside this file) with the image's
#     own Sysmon64.exe -c before the log is cleared, and sizes the log so a run
#     cannot wrap it. The golden image keeps its configuration on disk; only this
#     boot's running configuration changes. The end-of-run export is written by
#     the compiled collector (--export) when it exists, else by Get-WinEvent.
#   * #4370: job.automation.reboot restarts the guest once, reboot_after_seconds
#     after the sample started (while the automation drives). This script then
#     runs again at the next logon, finds resume.json and resumes: the collector
#     again, a snapshot of the new boot, the automation and the observation to
#     the same deadline, then the collection as usual. The sample is not
#     started again (what it set up to survive a reboot is what runs).
#
# Nothing in here reads anything from the host.
$ErrorActionPreference = "Continue"
$analysisDir = "C:\Analysis"
$logs = "$analysisDir\Logs"
$jobPath = "$analysisDir\job.json"
$logPath = "$logs\orchestrator.log"
if (-not (Test-Path $jobPath)) { exit 0 }
$resumePath = "$analysisDir\resume.json"
$resume = $null
# One run per boot: a second logon in the same boot must not start it again.
# The one exception is the boot after the automation's own reboot (#4370),
# taken once: the file is moved aside before anything else happens.
if (Test-Path "$logs\orchestrator.log") {
    if (-not (Test-Path $resumePath)) { exit 0 }
    try { $resume = Get-Content $resumePath -Raw | ConvertFrom-Json } catch { $resume = $null }
    Move-Item -LiteralPath $resumePath -Destination "$analysisDir\resume.done.json" -Force -ErrorAction SilentlyContinue
    if (-not $resume) { exit 0 }
}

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

$boot = if ($resume) { [int]$resume.boot } else { 1 }
if ($resume) { Step "RESUME boot=$boot (after the automation's reboot)" } else { Step "START" }
$job = Get-Content $jobPath -Raw | ConvertFrom-Json
$version = if ($job.version) { [int]$job.version } else { 1 }
$kind = if ($job.kind) { [string]$job.kind } else { "sample" }
$obsSecs = [int]$job.observation_secs
if ($obsSecs -lt 10) { $obsSecs = 10 }
Step "job version=$version kind=$kind obs=$obsSecs network=$($job.network_mode) boot=$boot"
$inbox = Join-Path "$analysisDir\Inbox" $job.sample_filename
$started = if ($resume) { [datetime]::Parse([string]$resume.started, $null, [System.Globalization.DateTimeStyles]::RoundtripKind) } else { Get-Date }

# ---- live telemetry (#4370) --------------------------------------------------------------
$tlm = $job.telemetry
$telemetryPid = 0
function Build-Telemetry {
    if (-not ($tlm -and $tlm.enabled)) { return }
    $exe = [string]$tlm.exe
    if (Test-Path -LiteralPath $exe) { return }
    TryStep "telemetry_build" {
        New-Item -ItemType Directory -Force -Path (Split-Path -Parent $exe) | Out-Null
        $csc = "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
        $msg = & $csc /nologo /target:winexe /optimize+ "/out:$exe" /r:System.dll /r:System.Core.dll /r:System.Xml.dll "$analysisDir\telemetry.cs" 2>&1
        if (-not (Test-Path -LiteralPath $exe)) { throw "the collector did not compile: $(($msg | Out-String).Trim())" }
    }
}
function Start-Telemetry {
    if (-not ($tlm -and $tlm.enabled)) { return }
    Build-Telemetry
    TryStep "telemetry_start" {
        $exe = [string]$tlm.exe
        $port = if ($tlm.port) { [string]$tlm.port } else { "COM1" }
        $p = Start-Process -FilePath $exe -ArgumentList "--port $port --boot $boot --tooling-pid $PID" -PassThru -WindowStyle Hidden
        $script:telemetryPid = $p.Id
        Step "telemetry collector pid=$($p.Id) boot=$boot port=$port"
    }
}

# ---- the run's Sysmon configuration (#4370 full capture) -------------------------------
$sysmonJob = $job.sysmon
function Set-SysmonConfig {
    if (-not ($sysmonJob -and $sysmonJob.config)) { Step "sysmon_config : the image's own configuration"; return }
    TryStep "sysmon_config" {
        $cfgPath = [string]$sysmonJob.config
        if (-not (Test-Path -LiteralPath $cfgPath)) { throw "the staged configuration $cfgPath is missing" }
        $sha = (Get-FileHash -LiteralPath $cfgPath -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($sysmonJob.sha256 -and $sha -ne [string]$sysmonJob.sha256) { throw "the staged configuration's hash $sha is not the host's" }
        $exe = "$env:WINDIR\Sysmon64.exe"
        if (-not (Test-Path -LiteralPath $exe)) { $exe = "C:\Tools\SysinternalsSuite\Sysmon64.exe" }
        $msg = & $exe -accepteula -c $cfgPath 2>&1
        $rc = $LASTEXITCODE
        ($msg | Out-String) | Out-File "$logs\sysmon-config-apply.txt" -Encoding UTF8
        if ($rc -ne 0) { throw "Sysmon64.exe -c exited $rc" }
        # What the driver runs now, for the record (the rules as Sysmon reads them back).
        & $exe -c 2>&1 | Out-File "$logs\sysmon-config-active.txt" -Encoding UTF8
        Step "sysmon config applied: $cfgPath sha256=$sha"
    }
    $max = [long]$sysmonJob.log_max_bytes
    if ($max -gt 0) {
        # Large enough that a run never wraps it (the export is the authoritative record).
        TryStep "sysmon_log_size" { wevtutil sl Microsoft-Windows-Sysmon/Operational /ms:$max; Step "sysmon log max $max bytes" }
    }
}

if (-not $resume) {
    # Compiled before the log is cleared, so the compiler's own events are gone with it.
    Build-Telemetry
    Set-SysmonConfig
    TryStep "sysmon_clear" { wevtutil cl Microsoft-Windows-Sysmon/Operational }
    TryStep "powershell_log_clear" { wevtutil cl Microsoft-Windows-PowerShell/Operational }
}
Start-Telemetry

if ($kind -eq "probe" -and -not $resume) {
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
# dash#612 item 19: the sample's TLS libraries write their session keys here
# (SSLKEYLOGFILE, set for the sample's process tree only, never machine-wide).
# A random name in the user's temp folder, which the medium-IL sample can write.
$keylog = if ($resume -and $resume.keylog) { [string]$resume.keylog } else { Join-Path $env:TEMP ("~DF" + [guid]::NewGuid().ToString("N").Substring(0, 12).ToUpper() + ".tmp") }
if ($resume) {
    $dir = [string]$resume.dir
    $target = [string]$resume.target
    $runName = Split-Path -Leaf $target
    $before = @{}
    foreach ($n in @($resume.before)) { if ($n) { $before[[string]$n] = $true } }
    Step "resumed: sample $target, started $($started.ToString('o')), observing to $($started.AddSeconds($obsSecs).ToString('o'))"
    Snapshot "boot$boot"
} else {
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

# #4862: a URL run starts Edge with --log-net-log (its network capture), and
# Edge then shows "You're using an unsupported command-line flag", a tell on
# the page and in every screenshot. The images are already policy-managed
# (edge-policies.reg); this policy turns that warning off. Images built from
# now on carry it too; this covers the ones that predate it.
TryStep "edge_flag_warning_policy" {
    $k = "HKLM:\SOFTWARE\Policies\Microsoft\Edge"
    New-Item -Path $k -Force | Out-Null
    Set-ItemProperty $k -Name CommandLineFlagSecurityWarningsEnabled -Value 0 -Type DWord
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
}

# ---- automation (#4338: profile, pause and stop) ----------------------------------------
$auto = $job.automation
$live = $job.live
$control = [bool]($live -and $live.control)
$pauseFlag = "$analysisDir\automation.paused"
$stopFlag = "$analysisDir\stop.flag"
Remove-Item -LiteralPath $pauseFlag, $stopFlag -Force -ErrorAction SilentlyContinue
if ($control) {
    TryStep "control_keys_hook" {
        Add-Type -ReferencedAssemblies System.Windows.Forms -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
using System.Threading;
using System.Windows.Forms;
public static class ApiaryKeys {
    public static int Pause, Resume, Stop;
    public static bool Installed;
    delegate IntPtr Proc(int n, IntPtr w, IntPtr l);
    static Proc keep;
    static IntPtr hook;
    [DllImport("user32.dll", SetLastError = true)] static extern IntPtr SetWindowsHookEx(int id, Proc p, IntPtr mod, uint tid);
    [DllImport("user32.dll")] static extern IntPtr CallNextHookEx(IntPtr h, int n, IntPtr w, IntPtr l);
    [DllImport("kernel32.dll")] static extern IntPtr GetModuleHandle(string n);
    [StructLayout(LayoutKind.Sequential)] struct KB { public uint vk; public uint scan; public uint flags; public uint time; public IntPtr extra; }
    static IntPtr Cb(int n, IntPtr w, IntPtr l) {
        int msg = (int)w;
        if (n >= 0 && (msg == 0x100 || msg == 0x104)) {
            KB k = (KB)Marshal.PtrToStructure(l, typeof(KB));
            // LLKHF_INJECTED (0x10): SendInput from any process, never the host.
            if ((k.flags & 0x10) == 0) {
                if (k.vk == 0x7C || k.scan == 0x64 || k.scan == 0x5D) Interlocked.Increment(ref Pause);
                else if (k.vk == 0x7D || k.scan == 0x65 || k.scan == 0x5E) Interlocked.Increment(ref Resume);
                else if (k.vk == 0x7E || k.scan == 0x66 || k.scan == 0x5F) Interlocked.Increment(ref Stop);
            }
        }
        return CallNextHookEx(hook, n, w, l);
    }
    public static void Start() {
        Thread t = new Thread(() => {
            keep = Cb;
            hook = SetWindowsHookEx(13, keep, GetModuleHandle("user32"), 0);
            Installed = hook != IntPtr.Zero;
            Application.Run();
        });
        t.IsBackground = true;
        t.SetApartmentState(ApartmentState.STA);
        t.Start();
    }
}
"@
        [ApiaryKeys]::Start()
        Start-Sleep -Milliseconds 500
        if (-not [ApiaryKeys]::Installed) { throw "the keyboard hook did not install" }
    }
    if ($resume) {
        Step "control automation: the automation drives (after its reboot)"
    } elseif ($live.start_paused) {
        New-Item -ItemType File -Force -Path $pauseFlag | Out-Null
        Step "control analyst: the analyst drives from the start (manual); automation paused"
    } else {
        Step "control automation: the automation drives (hybrid)"
    }
}
function Get-Cfg($name, $default) { if ($auto -and $null -ne $auto.$name) { $auto.$name } else { $default } }
$cfg = @{
    click_dialogs  = [bool](Get-Cfg "click_dialogs" $true)
    extra_labels   = @(Get-Cfg "extra_labels" @())
    move_mouse     = [bool](Get-Cfg "move_mouse" $true)
    scroll         = [bool](Get-Cfg "scroll" $false)
    type_text      = [bool](Get-Cfg "type_text" $false)
    open_documents = [bool](Get-Cfg "open_documents" $false)
    enable_macros  = [bool](Get-Cfg "enable_macros" $false)
    browse_urls    = @(Get-Cfg "browse_urls" @())
    interval_min   = [int](Get-Cfg "interval_min_ms" 800)
    interval_max   = [int](Get-Cfg "interval_max_ms" 2500)
    start_delay    = [int](Get-Cfg "start_delay_seconds" 0)
    reboot         = [bool](Get-Cfg "reboot" $false)
    reboot_after   = [int](Get-Cfg "reboot_after_seconds" 60)
}
if ($cfg.reboot_after -lt 10) { $cfg.reboot_after = 10 }
if ($cfg.interval_min -lt 100) { $cfg.interval_min = 100 }
if ($cfg.interval_max -le $cfg.interval_min) { $cfg.interval_max = $cfg.interval_min + 100 }
$human = $null
if ($job.interactivity -ne "off" -or $control) {
    $humanScript = {
        param([string]$deadlineText, [string]$logFile, [string]$cfgFile, [string]$pauseFlag, [string]$stopFlag)
        trap { Add-Content $logFile "$(Get-Date -Format o) interaction error: $($_.Exception.Message)"; continue }
        $deadline = [datetime]::Parse($deadlineText, $null, [System.Globalization.DateTimeStyles]::RoundtripKind)
        $cfg = Get-Content -LiteralPath $cfgFile -Raw | ConvertFrom-Json
        function Act($what) { Add-Content $logFile "$(Get-Date -Format o) $what" }
        Act "interaction running profile=$($cfg.profile)"
        Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes, System.Windows.Forms
        Add-Type -Namespace Apiary -Name Mouse -MemberDefinition @"
[DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y);
[DllImport("user32.dll")] public static extern void mouse_event(int f, int dx, int dy, int d, int e);
"@
        # Win32 dialogs the way a hand finds them: every visible top-level
        # window, its enabled child buttons by text, pressed with BM_CLICK
        # (classic, NSIS/Inno and WinForms buttons alike). UI Automation's
        # desktop root showed this job three nameless windows (#4338).
        Add-Type -TypeDefinition @"
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
public static class ApiaryWin {
    delegate bool EnumProc(IntPtr h, IntPtr l);
    [DllImport("user32.dll")] static extern bool EnumWindows(EnumProc f, IntPtr l);
    [DllImport("user32.dll")] static extern bool EnumChildWindows(IntPtr p, EnumProc f, IntPtr l);
    [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr h);
    [DllImport("user32.dll")] static extern bool IsWindowEnabled(IntPtr h);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetWindowText(IntPtr h, StringBuilder s, int n);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetClassName(IntPtr h, StringBuilder s, int n);
    [DllImport("user32.dll")] static extern IntPtr SendMessage(IntPtr h, uint m, IntPtr w, IntPtr l);
    [DllImport("user32.dll")] static extern bool SetForegroundWindow(IntPtr h);
    static string Text(IntPtr h) { var s = new StringBuilder(256); GetWindowText(h, s, 256); return s.ToString(); }
    static string Cls(IntPtr h) { var s = new StringBuilder(256); GetClassName(h, s, 256); return s.ToString(); }
    public static List<string> Seen = new List<string>();
    public static int Windows;
    // Clicks the first enabled button whose text is one of labels; returns "button|window" or null.
    public static string ClickFirst(string[] labels) {
        Seen.Clear(); Windows = 0; string done = null;
        EnumWindows((h, l) => {
            if (done != null || !IsWindowVisible(h)) return true;
            string title = Text(h);
            if (title.Length == 0) return true;
            Windows++;
            EnumChildWindows(h, (c, l2) => {
                if (done != null) return false;
                if (Cls(c).IndexOf("BUTTON", StringComparison.OrdinalIgnoreCase) < 0 || !IsWindowVisible(c)) return true;
                string t = Text(c).Replace("&", "").Trim();
                if (Seen.Count < 16) Seen.Add(title + ": " + t);
                if (!IsWindowEnabled(c)) return true;
                foreach (string want in labels) {
                    if (string.Equals(t, want, StringComparison.OrdinalIgnoreCase)) {
                        SetForegroundWindow(h);
                        SendMessage(c, 0x00F5, IntPtr.Zero, IntPtr.Zero);  // BM_CLICK
                        done = t + "|" + title;
                        return false;
                    }
                }
                return true;
            }, IntPtr.Zero);
            return true;
        }, IntPtr.Zero);
        return done;
    }
    // #4182: a fast watcher for dialogs that wait only a few seconds (pafish's
    // reverse Turing tests give 3 s and check that the cursor is inside the
    // window when the button fires). Every 200 ms it looks for a new visible
    // top-level window with an affirmative button, moves the cursor there in
    // small steps and presses the left button with real input, like a hand.
    // The main loop's BM_CLICK stays the fallback for buttons this misses.
    [StructLayout(LayoutKind.Sequential)] struct RECT { public int L, T, R, B; }
    [StructLayout(LayoutKind.Sequential)] struct POINT { public int X, Y; }
    [DllImport("user32.dll")] static extern bool GetWindowRect(IntPtr h, out RECT r);
    [DllImport("user32.dll")] static extern bool GetCursorPos(out POINT p);
    [DllImport("user32.dll")] static extern bool SetCursorPos(int x, int y);
    [DllImport("user32.dll")] static extern void mouse_event(int f, int dx, int dy, int d, int e);
    [DllImport("user32.dll")] static extern IntPtr WindowFromPoint(POINT p);
    [DllImport("user32.dll")] static extern IntPtr GetAncestor(IntPtr h, uint flags);
    public static volatile bool Paused;
    public static volatile bool Busy;
    public static volatile bool Running = true;
    public static ConcurrentQueue<string> Clicked = new ConcurrentQueue<string>();
    [DllImport("user32.dll")] static extern IntPtr GetForegroundWindow();
    // Idle clicks: a person clicks every second or two (focus, selection); a
    // sandbox that never clicks fails the "mouse click"/"double click" checks.
    // Only where a click does nothing harmful: the desktop, or an empty part of
    // the foreground window's title bar. The window itself says which part is
    // empty (WM_NCHITTEST answers HTCAPTION). A fixed spot is not safe: in a
    // browser the title bar holds the tabs, and a click a quarter of the way in
    // closed Edge's only tab, and with it the URL run's browser (#4793).
    [DllImport("user32.dll")] static extern IntPtr SendMessageTimeout(IntPtr h, uint m, IntPtr w, IntPtr l, uint flags, uint ms, out IntPtr result);
    static bool IsCaption(IntPtr h, int x, int y) {
        IntPtr hit;
        IntPtr at = (IntPtr)(((y & 0xFFFF) << 16) | (x & 0xFFFF));
        // WM_NCHITTEST, SMTO_ABORTIFHUNG: a hung window gets no click
        if (SendMessageTimeout(h, 0x0084, IntPtr.Zero, at, 0x0002, 200, out hit) == IntPtr.Zero) return false;
        return hit.ToInt64() == 2;  // HTCAPTION: no tab, button, menu or text box
    }
    static void IdleClick(Random rnd, bool dbl) {
        POINT p; GetCursorPos(out p);
        IntPtr root = GetAncestor(WindowFromPoint(p), 2);
        string cls = root == IntPtr.Zero ? "" : Cls(root);
        int x = p.X, y = p.Y;
        if (cls != "Progman" && cls != "WorkerW") {
            IntPtr fg = GetForegroundWindow(); RECT r;
            if (fg == IntPtr.Zero || !GetWindowRect(fg, out r) || r.R - r.L < 200) return;
            bool found = false;
            for (int k = 0; k < 6 && !found; k++) {
                x = r.L + (r.R - r.L) / 4 + rnd.Next(0, (r.R - r.L) / 2); y = Math.Max(r.T, 0) + 10 + rnd.Next(0, 4);
                found = IsCaption(fg, x, y);
            }
            if (!found) return;
            POINT at; at.X = x; at.Y = y;
            if (GetAncestor(WindowFromPoint(at), 2) != fg) return;
            // in small steps, never a jump (pafish's "mouse speed" check)
            int steps = Math.Max(6, (Math.Abs(x - p.X) + Math.Abs(y - p.Y)) / 120);
            for (int i = 1; i <= steps; i++) {
                SetCursorPos(p.X + (x - p.X) * i / steps + rnd.Next(-2, 3), p.Y + (y - p.Y) * i / steps + rnd.Next(-2, 3));
                Thread.Sleep(rnd.Next(12, 30));
            }
            SetCursorPos(x, y); Thread.Sleep(rnd.Next(40, 90));
        }
        mouse_event(0x0002, 0, 0, 0, 0); Thread.Sleep(rnd.Next(45, 95)); mouse_event(0x0004, 0, 0, 0, 0);
        if (dbl) { Thread.Sleep(rnd.Next(70, 150)); mouse_event(0x0002, 0, 0, 0, 0); Thread.Sleep(rnd.Next(45, 95)); mouse_event(0x0004, 0, 0, 0, 0); }
        Interlocked.Increment(ref IdleClicks);
    }
    public static int IdleClicks;
    public static void StartWatcher(string[] labels, int intervalMs, bool idleClicks) {
        Thread t = new Thread(() => {
            var rnd = new Random();
            var done = new HashSet<IntPtr>();
            DateTime nextIdle = DateTime.UtcNow.AddMilliseconds(rnd.Next(600, 1800));
            int idleCount = 0;
            while (Running) {
                Thread.Sleep(intervalMs);
                if (Paused) continue;
                if (idleClicks && DateTime.UtcNow >= nextIdle) {
                    nextIdle = DateTime.UtcNow.AddMilliseconds(rnd.Next(700, 2200));
                    Busy = true;
                    try { IdleClick(rnd, ++idleCount % 3 == 0); } catch { } finally { Busy = false; }
                }
                try {
                    IntPtr btn = IntPtr.Zero, top = IntPtr.Zero; string what = null;
                    EnumWindows((h, l) => {
                        if (!IsWindowVisible(h)) return true;
                        string title = Text(h);
                        if (title.Length == 0) return true;
                        EnumChildWindows(h, (c, l2) => {
                            if (done.Contains(c) || !IsWindowVisible(c) || !IsWindowEnabled(c)) return true;
                            if (Cls(c).IndexOf("BUTTON", StringComparison.OrdinalIgnoreCase) < 0) return true;
                            string bt = Text(c).Replace("&", "").Trim();
                            foreach (string want in labels) {
                                if (string.Equals(bt, want, StringComparison.OrdinalIgnoreCase)) { btn = c; top = h; what = bt + "|" + title; return false; }
                            }
                            return true;
                        }, IntPtr.Zero);
                        return btn == IntPtr.Zero;
                    }, IntPtr.Zero);
                    if (btn == IntPtr.Zero) continue;
                    done.Add(btn);
                    SetForegroundWindow(top);
                    RECT r; if (!GetWindowRect(btn, out r)) continue;
                    int tx = (r.L + r.R) / 2 + rnd.Next(-3, 4), ty = (r.T + r.B) / 2 + rnd.Next(-2, 3);
                    Busy = true;
                    try {
                        POINT p; GetCursorPos(out p);
                        int steps = Math.Max(6 + rnd.Next(0, 5), (Math.Abs(tx - p.X) + Math.Abs(ty - p.Y)) / 120);
                        for (int i = 1; i <= steps; i++) {
                            SetCursorPos(p.X + (tx - p.X) * i / steps + rnd.Next(-2, 3), p.Y + (ty - p.Y) * i / steps + rnd.Next(-2, 3));
                            Thread.Sleep(rnd.Next(12, 35));
                        }
                        SetCursorPos(tx, ty);
                        Thread.Sleep(rnd.Next(60, 140));
                        POINT at; at.X = tx; at.Y = ty;
                        IntPtr hit = WindowFromPoint(at);
                        if (hit == btn || GetAncestor(hit, 2) == top) {
                            mouse_event(0x0002, 0, 0, 0, 0); Thread.Sleep(rnd.Next(50, 110)); mouse_event(0x0004, 0, 0, 0, 0);
                            Clicked.Enqueue(what + "|mouse");
                        } else {
                            SendMessage(btn, 0x00F5, IntPtr.Zero, IntPtr.Zero);  // covered: BM_CLICK
                            Clicked.Enqueue(what + "|covered, BM_CLICK");
                        }
                    } finally { Busy = false; }
                } catch { }
            }
        });
        t.IsBackground = true;
        t.Start();
    }
}
"@
        $rand = New-Object System.Random
        $labels = @("OK", "Yes", "Run", "Allow", "Open", "Next", "Next >", "Install", "I Agree", "I accept", "Accept", "Continue", "Finish")
        if ($cfg.enable_macros) { $labels += @("Enable Content", "Enable Editing", "Enable Macros", "Enable") } else { $labels += @("Enable Content", "Enable Editing") }
        $labels += @($cfg.extra_labels | ForEach-Object { [string]$_ })
        if ($cfg.click_dialogs -or $cfg.move_mouse) {
            [ApiaryWin]::StartWatcher([string[]]$(if ($cfg.click_dialogs) { $labels } else { @() }), 200, [bool]$cfg.move_mouse)
            Act "dialog watcher running (200 ms, dialogs $($cfg.click_dialogs), idle clicks $($cfg.move_mouse))"
        }
        $screen = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds
        $x = [int]($screen.Width / 2); $y = [int]($screen.Height / 2)
        if ($cfg.start_delay -gt 0) { Start-Sleep -Seconds $cfg.start_delay }
        $wasPaused = $false
        $docsDone = $false; $browsed = 0; $typed = $false; $moves = 0; $scan = 0; $scanErrors = 0
        while ((Get-Date) -lt $deadline -and -not (Test-Path $stopFlag)) {
            $hitW = $null
            while ([ApiaryWin]::Clicked.TryDequeue([ref]$hitW)) { $parts = $hitW -split "\|", 3; Act "clicked '$($parts[0])' in '$($parts[1])' ($($parts[2]))" }
            if (Test-Path $pauseFlag) {
                [ApiaryWin]::Paused = $true
                if (-not $wasPaused) { Act "paused (the analyst drives)"; $wasPaused = $true }
                Start-Sleep -Milliseconds 500; continue
            }
            [ApiaryWin]::Paused = $false
            if ($wasPaused) { Act "resumed (the automation drives)"; $wasPaused = $false }
            if ($cfg.move_mouse) {
                # A few small steps toward a random point, like a hand on a mouse.
                $tx = $rand.Next(50, $screen.Width - 50); $ty = $rand.Next(50, $screen.Height - 50)
                for ($i = 0; $i -lt 12; $i++) {
                    $x += [int](($tx - $x) / (12 - $i)) + $rand.Next(-3, 4); $y += [int](($ty - $y) / (12 - $i)) + $rand.Next(-3, 4)
                    while ([ApiaryWin]::Busy) { Start-Sleep -Milliseconds 50 }
                    [Apiary.Mouse]::SetCursorPos($x, $y) | Out-Null; Start-Sleep -Milliseconds $rand.Next(15, 60)
                }
                $moves++
                if ($moves % 20 -eq 1) { Act "mouse moved (x$moves so far)" }
                if ($rand.Next(0, 10) -lt 2) {
                    [Apiary.Mouse]::SetCursorPos([int]($screen.Width * 0.55), [int]($screen.Height * 0.45)) | Out-Null
                    [Apiary.Mouse]::mouse_event(0x0002, 0, 0, 0, 0); Start-Sleep -Milliseconds $rand.Next(40, 90); [Apiary.Mouse]::mouse_event(0x0004, 0, 0, 0, 0)
                }
            }
            if ($cfg.scroll -and $rand.Next(0, 10) -lt 4) {
                $delta = 120 * $rand.Next(1, 4) * $(if ($rand.Next(0, 2) -eq 0) { -1 } else { 1 })
                [Apiary.Mouse]::mouse_event(0x0800, 0, 0, $delta, 0); Act "scrolled $delta"
            }
            if ($cfg.open_documents -and -not $docsDone) {
                $docsDone = $true
                $docs = Get-ChildItem -LiteralPath ([Environment]::GetFolderPath("MyDocuments")) -File -ErrorAction SilentlyContinue |
                    Where-Object { $_.Extension -in ".docx", ".doc", ".xlsx", ".xls", ".pdf", ".txt", ".rtf" } | Select-Object -First 2
                foreach ($d in $docs) { try { Start-Process -FilePath $d.FullName; Act "opened document $($d.Name)" } catch { Act "open document failed: $($d.Name)" } }
            }
            if ($browsed -lt @($cfg.browse_urls).Count -and $rand.Next(0, 10) -lt 3) {
                $u = [string]@($cfg.browse_urls)[$browsed]; $browsed++
                try { Start-Process -FilePath $u; Act "browsed $u" } catch { Act "browse failed: $u" }
            }
            if ($cfg.type_text -and -not $typed -and $rand.Next(0, 10) -lt 2) {
                $typed = $true
                try {
                    $n = Start-Process notepad.exe -PassThru; Start-Sleep -Seconds 2
                    $shell = New-Object -ComObject WScript.Shell
                    if ($shell.AppActivate($n.Id)) {
                        foreach ($ch in "meeting notes - call back re invoice, check the shared folder".ToCharArray()) { $shell.SendKeys([string]$ch); Start-Sleep -Milliseconds $rand.Next(60, 220) }
                        Act "typed a note in Notepad"
                    }
                } catch { Act "typing failed: $($_.Exception.Message)" }
            }
            if ($cfg.click_dialogs) {
                try {
                    $hit = [ApiaryWin]::ClickFirst([string[]]$labels)
                    if ($hit) { $parts = $hit -split "\|", 2; Act "clicked '$($parts[0])' in '$($parts[1])'" }
                    if ($scan -le 3 -or $scan % 15 -eq 0) { Act ("win32 scan: $([ApiaryWin]::Windows) windows; " + (([ApiaryWin]::Seen | Select-Object -Unique) -join " | ")) }
                } catch {
                    if ($scanErrors -lt 5) { $scanErrors++; Act "win32 scan error: $($_.Exception.Message)" }
                }
                $scan++
                $seen = New-Object System.Collections.Generic.List[string]
                $windows = 0; $buttons = 0
                try {
                    $root = [System.Windows.Automation.AutomationElement]::RootElement
                    $cond = New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::ControlTypeProperty, [System.Windows.Automation.ControlType]::Button)
                    $tops = $root.FindAll([System.Windows.Automation.TreeScope]::Children, [System.Windows.Automation.Condition]::TrueCondition)
                } catch {
                    $tops = @()
                    if ($scanErrors -lt 5) { $scanErrors++; Act "dialog scan error (desktop): $($_.Exception.Message)" }
                }
                foreach ($w in $tops) {
                    # One window's failure (a provider that hangs or a window that
                    # just closed) must not end the scan of the others.
                    try {
                        $windows++
                        $wname = $w.Current.Name
                        foreach ($b in $w.FindAll([System.Windows.Automation.TreeScope]::Descendants, $cond)) {
                            try {
                                $buttons++
                                $name = ($b.Current.Name -replace "&", "").Trim()
                                if ($wname -and $seen.Count -lt 16) { $seen.Add("${wname}: $name") }
                                if ($labels -contains $name -and $b.Current.IsEnabled) {
                                    $pat = $null
                                    if ($b.TryGetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern, [ref]$pat)) {
                                        $pat.Invoke(); Act "clicked '$name' in '$wname'"
                                    } elseif ($b.TryGetCurrentPattern([System.Windows.Automation.LegacyIAccessiblePattern]::Pattern, [ref]$pat)) {
                                        $pat.DoDefaultAction(); Act "clicked '$name' in '$wname' (default action)"
                                    }
                                }
                            } catch {
                                if ($scanErrors -lt 5) { $scanErrors++; Act "dialog scan error (button): $($_.Exception.Message)" }
                            }
                        }
                    } catch {
                        if ($scanErrors -lt 5) { $scanErrors++; Act "dialog scan error (window): $($_.Exception.Message)" }
                    }
                }
                # What the clicker sees, at the start and now and then, so a dialog it does not answer can be explained.
                if ($scan -le 3 -or $scan % 15 -eq 0) { Act ("dialog scan $scan`: $windows windows, $buttons buttons; " + (($seen | Select-Object -Unique) -join " | ")) }
            }
            Start-Sleep -Milliseconds $rand.Next($cfg.interval_min, $cfg.interval_max)
        }
        [ApiaryWin]::Running = $false
        Act "idle clicks: $([ApiaryWin]::IdleClicks)"
        $hitW = $null
        while ([ApiaryWin]::Clicked.TryDequeue([ref]$hitW)) { $parts = $hitW -split "\|", 3; Act "clicked '$($parts[0])' in '$($parts[1])' ($($parts[2]))" }
        Act "interaction ended"
    }
    $cfg.profile = if ($auto -and $auto.name) { [string]$auto.name } else { "default" }
    $deadline = $started.AddSeconds($obsSecs)
    # A process of its own on this (interactive) desktop. A PowerShell job's
    # host process does not get the user's desktop: in it UI Automation saw
    # three nameless windows and the mouse moved nowhere (#4338, measured).
    $humanFile = "$analysisDir\human.ps1"
    $cfgFile = "$analysisDir\human.json"
    Set-Content -LiteralPath $humanFile -Value $humanScript.ToString() -Encoding UTF8
    Set-Content -LiteralPath $cfgFile -Value ($cfg | ConvertTo-Json -Compress -Depth 4) -Encoding UTF8
    $humanArgs = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$humanFile`" -deadlineText `"$($deadline.ToString('o'))`" -logFile `"$logs\interaction.log`" -cfgFile `"$cfgFile`" -pauseFlag `"$pauseFlag`" -stopFlag `"$stopFlag`""
    $human = Start-Process -FilePath powershell.exe -ArgumentList $humanArgs -WindowStyle Hidden -PassThru
    Step "interaction started profile=$($cfg.profile)"
}

# ---- launch -----------------------------------------------------------------------------
$launchedAt = if ($resume) { $started } else { Get-Date }
if (-not $resume) {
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
        # Inherited by the sample from this process only, and cleared right after.
        $env:SSLKEYLOGFILE = $keylog
        try {
            if ($file) { $p = Start-Process -FilePath $file -ArgumentList $argLine -WorkingDirectory $dir -PassThru }
            else { $p = Start-Process -FilePath $target -WorkingDirectory $dir -PassThru }
        } finally { Remove-Item Env:SSLKEYLOGFILE -ErrorAction SilentlyContinue }
        if ($p) { $launchedPid = $p.Id }
    } else {
        # Medium IL: a one-shot task for the logged-on user with a limited token
        # (an Explorer started from this elevated task would run it elevated).
        # Documents and other non-executables open through their association.
        if (-not $file) { $file = "$env:WINDIR\System32\cmd.exe"; $argLine = "/c start `"`" " + (Quote $target) }
        $action = if ($argLine) { New-ScheduledTaskAction -Execute $file -Argument $argLine -WorkingDirectory $dir } else { New-ScheduledTaskAction -Execute $file -WorkingDirectory $dir }
        $principal = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Limited
        Register-ScheduledTask -TaskName "OneDrive Standalone Update Task-S-1-5-21" -Action $action -Principal $principal -Force | Out-Null
        # The task's environment is built from the user's registry when it
        # starts: the variable is there for that start only (no settings
        # broadcast, so running programs never see it) and removed after.
        $envKey = "HKCU:\Environment"
        Set-ItemProperty -LiteralPath $envKey -Name SSLKEYLOGFILE -Value $keylog
        try {
            Start-ScheduledTask -TaskName "OneDrive Standalone Update Task-S-1-5-21"
            Start-Sleep -Seconds 2
        } finally { Remove-ItemProperty -LiteralPath $envKey -Name SSLKEYLOGFILE -ErrorAction SilentlyContinue }
        Unregister-ScheduledTask -TaskName "OneDrive Standalone Update Task-S-1-5-21" -Confirm:$false
    }
    Step "sample_launched pid=$launchedPid"
} catch {
    Step "sample_launch : FAILED -- $($_.Exception.Message)"
}
$launchedAt = Get-Date
}

# #4370: the automation's reboot, once per run, while the automation drives.
$rebootAt = $null
if ($cfg.reboot -and $boot -eq 1 -and $kind -eq "sample") {
    $rebootAt = $launchedAt.AddSeconds($cfg.reboot_after)
    Step "reboot planned at $($rebootAt.ToString('o')) (profile $($cfg.profile))"
}
function Invoke-Reboot {
    Step "reboot: the automation restarts the guest $([int]((Get-Date) - $started).TotalSeconds)s into the run (boot $boot -> $($boot + 1))"
    Add-Content "$logs\interaction.log" "$(Get-Date -Format o) rebooted the guest (automation profile; boot $boot -> $($boot + 1))"
    if ($human) { Stop-Process -Id $human.Id -Force -ErrorAction SilentlyContinue }
    Snapshot "boot$boot"
    @{ boot = $boot + 1; started = $started.ToString("o"); dir = $dir; target = $target; before = @($before.Keys); keylog = $keylog; rebooted_at = (Get-Date).ToString("o") } |
        ConvertTo-Json -Depth 3 | Set-Content -LiteralPath $resumePath -Encoding UTF8
    Restart-Computer -Force
    exit 0
}

$remaining = $obsSecs - [int]((Get-Date) - $started).TotalSeconds
Step "observing for up to ${obsSecs}s"
$hooked = $control -and ('ApiaryKeys' -as [type]) -and [ApiaryKeys]::Installed
if ($control -and -not $hooked) { Step "control keys unavailable: observing to the cap" }
if ($hooked) {
    # #4338: until the cap, or the host's stop key; F13/F14 move the automation.
    $seen = @{ p = 0; r = 0; s = 0 }
    $deadlineObs = $started.AddSeconds($obsSecs)
    while ((Get-Date) -lt $deadlineObs) {
        if ($rebootAt -and (Get-Date) -ge $rebootAt -and -not (Test-Path $pauseFlag)) { Invoke-Reboot }
        $p = [ApiaryKeys]::Pause; $r = [ApiaryKeys]::Resume; $s = [ApiaryKeys]::Stop
        if ($p -ne $seen.p) { $seen.p = $p; New-Item -ItemType File -Force -Path $pauseFlag | Out-Null; Step "control analyst: the analyst drives; automation paused" }
        if ($r -ne $seen.r) { $seen.r = $r; Remove-Item -LiteralPath $pauseFlag -Force -ErrorAction SilentlyContinue; Step "control automation: the automation drives" }
        if ($s -ne $seen.s) {
            New-Item -ItemType File -Force -Path $stopFlag | Out-Null
            Step "control stop: stop signal from the host after $([int]((Get-Date) - $started).TotalSeconds)s"
            # A URL run's launcher closes the browser and writes its lists first.
            $settle = if ($live.settle_seconds) { [int]$live.settle_seconds } else { 0 }
            if ($settle -gt 0) { Start-Sleep -Seconds ([Math]::Min($settle, 60)) }
            break
        }
        Start-Sleep -Milliseconds 500
    }
} else {
    while ((Get-Date) -lt $started.AddSeconds($obsSecs)) {
        if ($rebootAt -and (Get-Date) -ge $rebootAt) { Invoke-Reboot }
        Start-Sleep -Milliseconds 500
    }
}
Step "observation_done"
if ($human) { Stop-Process -Id $human.Id -Force -ErrorAction SilentlyContinue }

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
TryStep "tls_key_log" {
    if (Test-Path -LiteralPath $keylog) {
        $item = Get-Item -LiteralPath $keylog -Force
        if ($item.Length -gt 16MB) { Step "tls key log: $($item.Length) bytes, over 16 MB: not kept" }
        else { Copy-Item -LiteralPath $keylog -Destination "$logs\sslkeys-guest.log" -Force; Step "tls key log: $($item.Length) bytes" }
    } else { Step "tls key log: none written (no TLS library of the sample honours SSLKEYLOGFILE, or no TLS)" }
}
TryStep "sysmon_evtx_export" { wevtutil epl Microsoft-Windows-Sysmon/Operational "$logs\sysmon.evtx" }
# The same events as JSON lines (event id, record id, UTC time, EventData), so
# the host needs no EVTX parser. #4370: written by the compiled collector (the
# whole log, fast); without it, by Get-WinEvent, capped at 20000 events.
$exportMax = if ($sysmonJob -and $sysmonJob.export_max) { [long]$sysmonJob.export_max } else { 20000 }
$exportExe = if ($tlm -and $tlm.exe) { [string]$tlm.exe } else { "" }
$exported = $false
if ($exportExe -and (Test-Path -LiteralPath $exportExe)) {
    TryStep "sysmon_jsonl_export" {
        $t0 = Get-Date
        $p = Start-Process -FilePath $exportExe -ArgumentList "--export `"$logs\sysmon-events.jsonl`" --max $exportMax" -PassThru -WindowStyle Hidden
        if (-not $p.WaitForExit(600000)) { Stop-Process -Id $p.Id -Force; throw "the export did not finish in 600 s" }
        if ($p.ExitCode -ne 0) { throw "the collector's export exited $($p.ExitCode)" }
        Step "sysmon export by the collector in $([int]((Get-Date) - $t0).TotalSeconds)s (max $exportMax)"
    }
    $exported = Test-Path -LiteralPath "$logs\sysmon-events.jsonl"
}
if (-not $exported) {
    TryStep "sysmon_jsonl_export" {
        $out = New-Object System.Collections.Generic.List[string]
        Get-WinEvent -LogName Microsoft-Windows-Sysmon/Operational -MaxEvents ([Math]::Min($exportMax, 20000)) -Oldest -ErrorAction Stop | ForEach-Object {
            $x = [xml]$_.ToXml()
            $data = @{}
            foreach ($d in $x.Event.EventData.Data) { $data[$d.Name] = [string]$d.'#text' }
            $out.Add((@{ id = $_.Id; rid = $_.RecordId; time = $_.TimeCreated.ToUniversalTime().ToString("o"); data = $data } | ConvertTo-Json -Compress -Depth 3))
        }
        [IO.File]::WriteAllLines("$logs\sysmon-events.jsonl", $out)
    }
}
TryStep "powershell_evtx_export" { wevtutil epl Microsoft-Windows-PowerShell/Operational "$logs\powershell_scriptblock.evtx" }
TryStep "security_evtx_export" { wevtutil epl Security "$logs\security.evtx" "/q:*[System[TimeCreated[timediff(@SystemTime) <= $([int](((Get-Date) - $started).TotalMilliseconds) + 60000)]]]" }
Step "DONE"
Stop-Computer -Force
