# Document priming (#4622), run once as the persona in an overlay of the golden.
# Opens each document type the way a run does (a downloaded file, started by its
# association), answers "Select an app" with the intended app and "Always", and
# takes that app through its first start (privacy notices, start screen, Acrobat
# welcome) the way a person would, with real pointer input. Then it opens every
# type again and reports whether a chooser or a dialog came back.
$ErrorActionPreference = "Continue"
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
using System.Threading;
public static class PrimeInput {
    [DllImport("user32.dll")] static extern bool SetCursorPos(int x, int y);
    [DllImport("user32.dll")] static extern void mouse_event(int f, int dx, int dy, int d, int e);
    [DllImport("user32.dll")] static extern void keybd_event(byte vk, byte scan, int f, int e);
    [DllImport("user32.dll")] static extern bool SetForegroundWindow(IntPtr h);
    [DllImport("user32.dll")] static extern bool ShowWindow(IntPtr h, int cmd);
    [DllImport("user32.dll")] static extern bool IsIconic(IntPtr h);
    [DllImport("user32.dll")] static extern bool AllowSetForegroundWindow(int pid);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern IntPtr FindWindowEx(IntPtr parent, IntPtr after, string cls, string title);
    // EnumWindows leaves out immersive windows (Windows 8 and later), and the
    // Windows 11 "Select an app" chooser is one; FindWindowEx walks them all.
    static System.Collections.Generic.List<IntPtr> Every() {
        var all = new System.Collections.Generic.List<IntPtr>();
        var h = IntPtr.Zero;
        while ((h = FindWindowEx(IntPtr.Zero, h, null, null)) != IntPtr.Zero) all.Add(h);
        return all;
    }
    [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
    [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr h);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetWindowText(IntPtr h, System.Text.StringBuilder s, int n);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetClassName(IntPtr h, System.Text.StringBuilder s, int n);
    public static IntPtr[] Of(int[] pids) {
        var found = new System.Collections.Generic.List<IntPtr>();
        foreach (var h in Every()) {
            uint pid; GetWindowThreadProcessId(h, out pid);
            if (Array.IndexOf(pids, (int)pid) >= 0 && IsWindowVisible(h)) found.Add(h);
        }
        return found.ToArray();
    }
    // The child windows of a window, depth first. The Windows 11 chooser is
    // WinUI content behind a DesktopChildSiteBridge child; UIA sees its
    // controls only from that child's handle, not from the top-level window.
    public static IntPtr[] Inner(IntPtr h) {
        var all = new System.Collections.Generic.List<IntPtr>();
        var c = IntPtr.Zero;
        while ((c = FindWindowEx(h, c, null, null)) != IntPtr.Zero) { all.Add(c); all.AddRange(Inner(c)); }
        return all.ToArray();
    }
    [DllImport("user32.dll")] static extern IntPtr SendMessage(IntPtr h, int msg, IntPtr w, IntPtr l);
    public static string ClassOf(IntPtr h) { var c = new System.Text.StringBuilder(256); GetClassName(h, c, 256); return c.ToString(); }
    // A classic dialog's push buttons by caption (& removed). Office's message
    // boxes are #32770 dialogs whose buttons UIA does not always report.
    public static IntPtr Button(IntPtr dialog, string caption) {
        foreach (var c in Inner(dialog)) {
            if (ClassOf(c) != "Button" || !IsWindowVisible(c)) continue;
            var s = new System.Text.StringBuilder(256); GetWindowText(c, s, 256);
            if (s.ToString().Replace("&", "").Trim() == caption) return c;
        }
        return IntPtr.Zero;
    }
    public static string Captions(IntPtr dialog) {
        var rows = new System.Collections.Generic.List<string>();
        foreach (var c in Inner(dialog)) {
            var s = new System.Text.StringBuilder(256); GetWindowText(c, s, 256);
            if (s.Length > 0) rows.Add(ClassOf(c) + ":" + s);
        }
        return string.Join("; ", rows);
    }
    public static void Push(IntPtr button) { SendMessage(button, 0x00F5, IntPtr.Zero, IntPtr.Zero); }
    [StructLayout(LayoutKind.Sequential)] public struct Rect { public int L, T, R, B; }
    [DllImport("user32.dll")] static extern bool GetWindowRect(IntPtr h, out Rect r);
    public static string Box(IntPtr h) { Rect r; GetWindowRect(h, out r); return r.L + "," + r.T + " " + (r.R - r.L) + "x" + (r.B - r.T); }
    // Every visible top-level window: pid, class, title (diagnostics).
    public static string[] All() {
        var rows = new System.Collections.Generic.List<string>();
        foreach (var h in Every()) {
            if (!IsWindowVisible(h)) continue;
            uint pid; GetWindowThreadProcessId(h, out pid);
            var c = new System.Text.StringBuilder(256); GetClassName(h, c, 256);
            var s = new System.Text.StringBuilder(256); GetWindowText(h, s, 256);
            rows.Add(pid + " " + c + " '" + s + "'");
        }
        return rows.ToArray();
    }
    // The last input event belongs to this process; pass the right to raise a
    // window on to whatever the shell starts next (the chooser, the app).
    public static void Grant() { keybd_event(0x12, 0, 0, 0); keybd_event(0x12, 0, 2, 0); AllowSetForegroundWindow(-1); }
    public static void Front(IntPtr h) {
        if (h == IntPtr.Zero) return;
        if (IsIconic(h)) ShowWindow(h, 9);
        keybd_event(0x12, 0, 0, 0); keybd_event(0x12, 0, 2, 0);  // Alt: lets this process set the foreground
        SetForegroundWindow(h);
        Thread.Sleep(400);
    }
    public static void Click(int x, int y) {
        SetCursorPos(x, y); Thread.Sleep(250);
        mouse_event(0x0002, 0, 0, 0, 0); Thread.Sleep(90); mouse_event(0x0004, 0, 0, 0, 0);
        Thread.Sleep(500);
    }
}
"@
$UIA = [System.Windows.Automation.AutomationElement]
$com = $null
try { $com = New-Object System.IO.Ports.SerialPort "COM1", 115200; $com.Open() } catch { $com = $null }
# Progress goes to stdout and, live, to COM1 (the host reads the domain's UART socket).
function Log($s) { [Console]::Out.WriteLine($s); if ($com) { try { $com.WriteLine("prime: " + $s) } catch {} } }
$Tree = [System.Windows.Automation.TreeScope]
$CT = [System.Windows.Automation.ControlType]
$dl = Join-Path $env:USERPROFILE "Downloads"
$appProcs = "WINWORD", "EXCEL", "Acrobat", "AcroRd32", "soffice.bin", "soffice"
# An Office that is installed but not activated (the win10 image: the retail key
# belongs to the win11 one) shows its Activation Wizard on every start, offline
# for good. A person without a working Office uses LibreOffice, so it goes first.
$officeLicensed = $false
foreach ($ospp in @("$env:ProgramFiles\Microsoft Office\Office16\OSPP.VBS", "${env:ProgramFiles(x86)}\Microsoft Office\Office16\OSPP.VBS")) {
  if (Test-Path $ospp) {
    $status = & cscript.exe //nologo $ospp /dstatus 2>&1 | Out-String
    if ($status -match "LICENSE STATUS:\s+---LICENSED---") { $officeLicensed = $true }
  }
}
Log "OFFICE licensed=$officeLicensed"
$writer = if ($officeLicensed) { @("Word", "LibreOffice Writer") } else { @("LibreOffice Writer", "Word") }
$calc = if ($officeLicensed) { @("Excel", "LibreOffice Calc") } else { @("LibreOffice Calc", "Excel") }
$prefer = @{
  ".docx" = $writer; ".doc" = $writer; ".rtf" = $writer
  ".xlsx" = $calc; ".xls" = $calc; ".pdf" = @("Adobe Acrobat", "Adobe Acrobat Reader")
}
# Labels pressed on a first-start dialog, in this order of preference. Never
# "Sign in", "Enable Editing" or anything that changes what a document may do.
$answer = @("No, don't send optional data", "Don't send optional data", "Accept", "Next", "Done", "Close", "Yes", "OK",
  "Continue", "Not now", "No thanks", "Maybe later", "Skip", "Got it", "Start")

function Tops { $UIA::RootElement.FindAll($Tree::Children, [System.Windows.Automation.Condition]::TrueCondition) }
function PidsOf($names) { @(Get-Process $names -ErrorAction SilentlyContinue | ForEach-Object { $_.Id }) }
function WindowsOf($pids) {
  if (-not $pids -or $pids.Count -eq 0) { return @() }
  @([PrimeInput]::Of([int[]]$pids) | ForEach-Object { try { $UIA::FromHandle($_) } catch {} } | Where-Object { $_ })
}
function Press($el, $win) {
  try {
    [PrimeInput]::Front([IntPtr]$win.Current.NativeWindowHandle)
    $r = $el.Current.BoundingRectangle
    if ($r.Width -gt 0 -and -not [double]::IsInfinity($r.X)) { [PrimeInput]::Click([int]($r.X + $r.Width / 2), [int]($r.Y + $r.Height / 2)); return "mouse" }
    $p = $null
    if ($el.TryGetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern, [ref]$p)) { $p.Invoke(); return "invoke" }
    if ($el.TryGetCurrentPattern([System.Windows.Automation.SelectionItemPattern]::Pattern, [ref]$p)) { $p.Select(); return "select" }
  } catch { return "error $($_.Exception.Message)" }
  return "none"
}
function Controls($win) {
  @($win.FindAll($Tree::Descendants, [System.Windows.Automation.Condition]::TrueCondition) | Where-Object {
      $t = $_.Current.ControlType
      ($t -eq $CT::Button -or $t -eq $CT::RadioButton -or $t -eq $CT::ListItem -or $t -eq $CT::CheckBox -or $t -eq $CT::Hyperlink) -and $_.Current.IsEnabled -and -not $_.Current.IsOffscreen })
}
function AllControls($win) {
  $found = @(Controls $win)
  foreach ($c in [PrimeInput]::Inner([IntPtr]$win.Current.NativeWindowHandle)) {
    $u = $null; try { $u = $UIA::FromHandle($c) } catch {}
    if ($u) { $found += @(Controls $u) }
  }
  $found
}
function Describe($win) { "'" + $win.Current.Name + "' [" + ((AllControls $win | ForEach-Object { ($_.Current.ControlType.ProgrammaticName -replace "ControlType\.", "") + ":" + $_.Current.Name } | Select-Object -First 24) -join "; ") + "]" }

# "Select an app": the intended app, then "Always" (Windows 11) or the
# "Always use this app" box and OK (Windows 10 / Server).
function AnswerChooser($ext) {
  foreach ($w in WindowsOf (PidsOf "OpenWith")) {
    Log ("  chooser {0} (class {1})" -f (Describe $w), $w.Current.ClassName)
    $items = @(AllControls $w | Where-Object { $_.Current.ControlType -eq $CT::ListItem })
    $pick = $null
    foreach ($want in $prefer[$ext]) {
      $pick = $items | Where-Object { $_.Current.Name -match ("^" + [regex]::Escape($want) + "(\s|,|$)") } | Select-Object -First 1
      if ($pick) { break }
    }
    if (-not $pick) {
      $more = AllControls $w | Where-Object { $_.Current.Name -match "^(More apps|More options|Choose an app on your PC)$" -and $_.Current.ControlType -ne $CT::ListItem } | Select-Object -First 1
      if ($more -and $more.Current.Name -match "^More") { Log ("  pressed '{0}' ({1})" -f $more.Current.Name, (Press $more $w)); Start-Sleep -Seconds 2; return "more" }
      Log "  no intended app in the chooser"; return "none"
    }
    Log ("  picked '{0}' ({1})" -f $pick.Current.Name, (Press $pick $w)); Start-Sleep -Seconds 1
    $box = AllControls $w | Where-Object { $_.Current.ControlType -eq $CT::CheckBox -and $_.Current.Name -match "^Always" } | Select-Object -First 1
    if ($box) {
      $tp = $null
      if ($box.TryGetCurrentPattern([System.Windows.Automation.TogglePattern]::Pattern, [ref]$tp) -and $tp.Current.ToggleState -ne "On") { Log ("  ticked '{0}' ({1})" -f $box.Current.Name, (Press $box $w)) }
      $ok = AllControls $w | Where-Object { $_.Current.ControlType -eq $CT::Button -and $_.Current.Name -eq "OK" } | Select-Object -First 1
      if ($ok) { Log ("  pressed OK ({0})" -f (Press $ok $w)); return "answered" }
    }
    $always = AllControls $w | Where-Object { $_.Current.ControlType -eq $CT::Button -and $_.Current.Name -eq "Always" } | Select-Object -First 1
    if ($always) { Log ("  pressed Always ({0})" -f (Press $always $w)); return "answered" }
    Log "  no Always control"; return "none"
  }
  return "absent"
}

# A first-start dialog of the app: a window of its process whose title is not
# the document, or a pane inside the document window with one of the labels.
function Chosen($el) {
  $p = $null
  if ($el.TryGetCurrentPattern([System.Windows.Automation.SelectionItemPattern]::Pattern, [ref]$p)) { return $p.Current.IsSelected }
  return $false
}
function AnswerDialogs($docName) {
  $n = 0
  foreach ($w in WindowsOf (PidsOf $appProcs)) {
    $h = [IntPtr]$w.Current.NativeWindowHandle
    if ([PrimeInput]::ClassOf($h) -eq "#32770") {
      foreach ($label in $answer) {
        $b = [PrimeInput]::Button($h, $label)
        if ($b -ne [IntPtr]::Zero) {
          Log ("  dialog '{0}' [{1}]" -f $w.Current.Name, [PrimeInput]::Captions($h))
          [PrimeInput]::Push($b); Log ("  pressed '{0}' (button)" -f $label); $n++; Start-Sleep -Seconds 2
          break
        }
      }
      continue
    }
    $ctl = AllControls $w
    # In the document's own window "Close" is the window's close button, not a notice's.
    $labels = if ($w.Current.Name -like "*$docName*") { $answer | Where-Object { $_ -ne "Close" } } else { $answer }
    foreach ($label in $labels) {
      # A radio button already chosen is done; the next label (Accept) is the step.
      $hit = $ctl | Where-Object { ($_.Current.ControlType -eq $CT::Button -or ($_.Current.ControlType -eq $CT::RadioButton -and -not (Chosen $_))) -and ($_.Current.Name -replace "&", "").Trim() -eq $label } | Select-Object -First 1
      if ($hit) {
        Log ("  dialog {0}" -f (Describe $w))
        Log ("  pressed '{0}' ({1})" -f $label, (Press $hit $w)); $n++; Start-Sleep -Seconds 2
        break
      }
    }
  }
  return $n
}

function DocWindow($docName) {
  WindowsOf (PidsOf $appProcs) | Where-Object { $_.Current.Name -like "*$docName*" } | Select-Object -First 1
}
function CloseApps {
  foreach ($p in Get-Process $appProcs -ErrorAction SilentlyContinue) { try { $p.CloseMainWindow() | Out-Null } catch {} }
  $until = (Get-Date).AddSeconds(25)
  while ((Get-Date) -lt $until -and (PidsOf $appProcs).Count -gt 0) {
    foreach ($w in WindowsOf (PidsOf $appProcs)) {
      $ds = Controls $w | Where-Object { $_.Current.ControlType -eq $CT::Button -and ($_.Current.Name -replace "&", "") -match "^(Don't Save|Don.t Save|No)$" } | Select-Object -First 1
      if ($ds) { Log ("  close: pressed '{0}' in '{1}' ({2})" -f $ds.Current.Name, $w.Current.Name, (Press $ds $w)) }
    }
    Start-Sleep -Seconds 2
  }
  $left = Get-Process $appProcs -ErrorAction SilentlyContinue
  if ($left) { Log ("  close: still running after 25 s, stopped: {0}" -f (($left | ForEach-Object { $_.Name }) -join " ")); $left | Stop-Process -Force -ErrorAction SilentlyContinue }
  Get-Process OpenWith -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
  Start-Sleep -Seconds 3
}
# #4645: on Server 2025 the shell starts the "Select an app" chooser (OpenWith)
# only once per Explorer instance. After one has been answered, opening the
# next type that needs it starts no OpenWith at all, and nothing asks (seen
# with .pdf then .rtf, and with .rtf then .pdf). A fresh Explorer starts it
# again, so the shell is restarted after every answered chooser.
function RestartShell {
  Get-Process explorer -ErrorAction SilentlyContinue | Stop-Process -Force
  $until = (Get-Date).AddSeconds(30)
  while ((Get-Date) -lt $until -and -not (Get-Process explorer -ErrorAction SilentlyContinue)) { Start-Sleep -Seconds 1 }
  if (-not (Get-Process explorer -ErrorAction SilentlyContinue)) { Start-Process explorer.exe }
  Start-Sleep -Seconds 8
  Log ("  shell restarted (explorer {0})" -f ((Get-Process explorer -ErrorAction SilentlyContinue | ForEach-Object { $_.Id }) -join ","))
}
function Open($f) {
  $path = Join-Path $dl $f
  Copy-Item "C:\Analysis\Inbox\$f" $path -Force
  Set-Content -LiteralPath $path -Stream Zone.Identifier -Value "[ZoneTransfer]`r`nZoneId=3"
  [PrimeInput]::Grant()
  cmd /c start `"`" "$path"
}

$types = @(".docx", ".xlsx", ".pdf", ".rtf", ".doc", ".xls")
Start-Sleep -Seconds 30
# #4644: Windows 10 has no WebView2 Runtime (Windows 11 and Server 2025 ship it), and
# Acrobat Reader puts "needs WebView2 to run" in front of every PDF without it. The
# host stages Microsoft's Evergreen Standalone installer (sha256-pinned there); it is
# installed per machine, offline, only when its Authenticode signature is valid and
# Microsoft's, before Acrobat's first start below.
$wv2 = "C:\Analysis\Inbox\webview2-setup.exe"
if (Test-Path $wv2) {
  $sig = Get-AuthenticodeSignature -LiteralPath $wv2
  $signer = if ($sig.SignerCertificate) { $sig.SignerCertificate.Subject } else { "" }
  $microsoft = $signer -match '(^|, )O=Microsoft Corporation(,|$)'
  $wv2Version = "none"
  if ($sig.Status -eq "Valid" -and $microsoft) {
    $p = Start-Process -FilePath $wv2 -ArgumentList "/silent /install" -PassThru
    if (-not $p.WaitForExit(900000)) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue }
    foreach ($k in "HKLM:\SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}",
      "HKLM:\SOFTWARE\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}") {
      $pv = (Get-ItemProperty -LiteralPath $k -Name pv -ErrorAction SilentlyContinue).pv
      if ($pv -and $pv -ne "0.0.0.0") { $wv2Version = $pv; break }
    }
  }
  Log ("WEBVIEW2 signature={0} microsoft={1} version={2}" -f $sig.Status, $microsoft, $wv2Version)
  Remove-Item -LiteralPath $wv2 -Force -ErrorAction SilentlyContinue
}
# Real .doc and .xls files: the installed LibreOffice converts the staged .docx
# and .xlsx (a renamed file would make Office ask about the format).
$so = Join-Path $env:ProgramFiles "LibreOffice\program\soffice.com"
if (Test-Path $so) {
  $conv = Join-Path $env:TEMP "prime-conv"; New-Item -ItemType Directory $conv -Force | Out-Null
  & $so --headless --norestore --convert-to doc --outdir $conv "C:\Analysis\Inbox\probe.docx" | Out-Null
  & $so --headless --norestore --convert-to xls --outdir $conv "C:\Analysis\Inbox\probe.xlsx" | Out-Null
  Get-Process soffice, soffice.bin -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
  foreach ($c in "probe.doc", "probe.xls") { if (Test-Path "$conv\$c") { Copy-Item "$conv\$c" "C:\Analysis\Inbox\$c" -Force } }
  Remove-Item $conv -Recurse -Force -ErrorAction SilentlyContinue
}
# LibreOffice asks on every start to become the default for Microsoft formats
# ("Default file formats not registered"), and after any unclean exit it opens
# Document Recovery first. Neither is a question a sample's victim gets, so
# the profile (made by the conversion above) turns both off.
$lo = Join-Path $env:APPDATA "LibreOffice\4\user\registrymodifications.xcu"
if (Test-Path $lo) {
  $xcu = [IO.File]::ReadAllText($lo)
  $loQuiet = '<item oor:path="/org.openoffice.Office.Common/Misc"><prop oor:name="PerformFileExtCheck" oor:op="fuse"><value>false</value></prop></item>' +
    '<item oor:path="/org.openoffice.Office.Recovery/RecoveryInfo"><prop oor:name="Enabled" oor:op="fuse"><value>false</value></prop></item>'
  if ($xcu -notmatch 'PerformFileExtCheck" oor:op="fuse"><value>false') { [IO.File]::WriteAllText($lo, $xcu.Replace("</oor:items>", "$loQuiet`n</oor:items>")) }
  Log ("LIBREOFFICE quiet={0}" -f ([IO.File]::ReadAllText($lo) -match "PerformFileExtCheck"))
}
$types = @($types | Where-Object { Test-Path "C:\Analysis\Inbox\probe$_" })
Log ("TYPES {0}" -f ($types -join " "))
foreach ($ext in $types) {
  $f = "probe$ext"; $doc = "probe"
  Log ("PRIME {0} {1}" -f $ext, (Get-Date -Format o))
  Open $f
  $until = (Get-Date).AddSeconds(240); $answered = $false; $quiet = 0
  while ((Get-Date) -lt $until) {
    Start-Sleep -Seconds 3
    # OpenWith can outlive its answered window, so only a shown chooser counts.
    if ((PidsOf "OpenWith").Count -gt 0) {
      $r = AnswerChooser $ext
      if ($r -eq "answered") { $answered = $true }
      if ($r -ne "absent") { Start-Sleep -Seconds 3; continue }
    }
    $n = AnswerDialogs $doc
    if ($n -gt 0) { $quiet = 0; continue }
    if (DocWindow $doc) { $quiet++ } else { $quiet = 0 }
    if ($quiet -ge 4) { break }
  }
  $dw = DocWindow $doc
  Log ("  result chooser_answered={0} doc_window={1} apps={2}" -f $answered, $(if ($dw) { "'" + $dw.Current.Name + "'" } else { "none" }), ((Get-Process $appProcs -ErrorAction SilentlyContinue | ForEach-Object { $_.Name }) -join ","))
  foreach ($w in WindowsOf (PidsOf $appProcs)) { $h = [IntPtr]$w.Current.NativeWindowHandle; Log ("  window {0} class {1} at {2} inner [{3}]" -f (Describe $w), [PrimeInput]::ClassOf($h), [PrimeInput]::Box($h), [PrimeInput]::Captions($h)) }
  CloseApps
  if ($answered) { RestartShell }
}
# Again, as a run would: nothing may ask anything now.
foreach ($ext in $types) {
  $f = "probe$ext"
  Open $f
  $chooser = 0; $until = (Get-Date).AddSeconds(90)
  while ((Get-Date) -lt $until) {
    Start-Sleep -Seconds 3
    if (@(WindowsOf (PidsOf "OpenWith")).Count -gt 0) { $chooser = 1 }
    if (DocWindow "probe") { Start-Sleep -Seconds 8; break }
  }
  $dw = DocWindow "probe"
  # Untitled windows are the app's own tool popups (Acrobat's tool rail is an
  # AVL_AVPopup); a notice or a prompt has a title.
  $others = @(WindowsOf (PidsOf $appProcs) | Where-Object { $_.Current.Name -and -not ($_.Current.Name -like "*probe*") } | ForEach-Object { "'" + $_.Current.Name + "'" })
  $apps = (Get-Process $appProcs -ErrorAction SilentlyContinue | ForEach-Object { $_.Name } | Select-Object -Unique) -join ","
  Log ("VERIFY {0} chooser={1} app={2} doc_window={3} other_windows={4}" -f $ext, $chooser, $(if ($apps) { $apps } else { "none" }), $(if ($dw) { "yes" } else { "no" }), $others.Count)
  if ($dw) { Log ("  window {0}" -f (Describe $dw)) }
  foreach ($o in WindowsOf (PidsOf $appProcs) | Where-Object { -not ($_.Current.Name -like "*probe*") }) { $h = [IntPtr]$o.Current.NativeWindowHandle; Log ("  other {0} class {1} at {2} inner [{3}]" -f (Describe $o), [PrimeInput]::ClassOf($h), [PrimeInput]::Box($h), [PrimeInput]::Captions($h)) }
  CloseApps
}
foreach ($ext in $types) {
  $k = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\FileExts\$ext\UserChoice"
  Log ("CHOICE {0}={1}" -f $ext, $(if (Test-Path $k) { (Get-ItemProperty $k).ProgId } else { "none" }))
}
# Nothing of the priming stays behind: the probe files and their recent-file
# entries (Explorer, Office, Acrobat) go; the answers and first-run state stay.
Remove-Item (Join-Path $dl "probe.*") -Force -ErrorAction SilentlyContinue
Remove-Item "$env:APPDATA\Microsoft\Windows\Recent\probe*", "$env:APPDATA\Microsoft\Office\Recent\probe*" -Force -ErrorAction SilentlyContinue
function DropValues($key) {
  if (-not (Test-Path $key)) { return }
  $p = Get-ItemProperty $key
  foreach ($n in $p.PSObject.Properties.Name | Where-Object { $_ -notlike "PS*" }) {
    $v = $p.$n
    $text = if ($v -is [byte[]]) { [Text.Encoding]::Unicode.GetString($v) } else { "$v" }
    if ($text -match "probe\.") { Remove-ItemProperty $key -Name $n -ErrorAction SilentlyContinue }
  }
}
$recent = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs"
DropValues $recent
foreach ($ext in $types) { DropValues "$recent\$ext" }
foreach ($app in "Word", "Excel") {
  foreach ($k in Get-ChildItem "HKCU:\Software\Microsoft\Office\16.0\$app\User MRU" -ErrorAction SilentlyContinue) {
    DropValues (Join-Path $k.PSPath "File MRU"); DropValues (Join-Path $k.PSPath "Place MRU")
  }
  DropValues "HKCU:\Software\Microsoft\Office\16.0\$app\File MRU"
}
foreach ($k in Get-ChildItem "HKCU:\Software\Adobe\Adobe Acrobat\DC\AVGeneral\cRecentFiles" -ErrorAction SilentlyContinue) {
  $v = (Get-ItemProperty $k.PSPath -ErrorAction SilentlyContinue).tDIText
  if ("$v" -match "probe\.") { Remove-Item $k.PSPath -Recurse -Force -ErrorAction SilentlyContinue }
}
# LibreOffice keeps its recent files and the recovery copies of the probes in
# the profile.
Remove-Item (Join-Path $env:APPDATA "LibreOffice\4\user\backup\*") -Recurse -Force -ErrorAction SilentlyContinue
if (Test-Path $lo) {
  $xcu = [IO.File]::ReadAllText($lo)
  $kept = ($xcu -split "`n") | Where-Object { -not ($_ -match "probe\." -and $_ -match "<item ") }
  [IO.File]::WriteAllText($lo, ($kept -join "`n"))
}
$left = @(Get-ChildItem "$env:APPDATA\Microsoft\Windows\Recent", $dl -Filter "probe*" -ErrorAction SilentlyContinue).Count
Log ("CLEAN recent_left={0}" -f $left)
Log "DONE"
