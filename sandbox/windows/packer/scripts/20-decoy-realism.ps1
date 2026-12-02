#Requires -RunAsAdministrator
# 20-decoy-realism.ps1 - Packer provisioner (#4182): make the golden image look
# like a machine a person has used for weeks.
#
# Input (uploaded by the build): C:\Windows\Temp\persona\ = the output of
# sandbox/realism/generate_persona.py (persona.json, payload\, payload-manifest.json,
# browser\{chrome,edge,firefox}\). Runs elevated as the persona user (the build's
# WinRM user IS the persona account, created by autounattend), so HKCU is the
# persona's own hive. Idempotent; logs to C:\Windows\Temp\realism.log.
#
# Every timestamp in the persona is relative to its reference time; this script
# shifts them so the newest lands just before the build. Nothing here is real
# data: see generate_persona.py.
$ErrorActionPreference = 'Continue'
$src = 'C:\Windows\Temp\persona'
$log = 'C:\Windows\Temp\realism.log'
function L($m) { Add-Content -Path $log -Value "$(Get-Date -Format o) $m" }
function Try-Step($name, [scriptblock]$b) { try { & $b; L "$name : OK" } catch { L "$name : FAILED -- $($_.Exception.Message)"; $script:failures++ } }
$failures = 0
if (-not (Test-Path "$src\persona.json")) { throw "no persona at $src" }
$p = Get-Content "$src\persona.json" -Raw | ConvertFrom-Json
$userName = $p.user.username
if ($env:USERNAME -ne $userName) { L "warning: running as $env:USERNAME, persona user is $userName" }
$profile = "C:\Users\$userName"
$ref = [datetime]::Parse($p.reference_time).ToUniversalTime()
$shift = (Get-Date).ToUniversalTime().AddHours(-2) - $ref
function Shifted($isoText) { ([datetime]::Parse($isoText).ToUniversalTime() + $shift) }
L "persona $userName host $($p.hostname) shift $shift"

Try-Step 'owner' {
    $k = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    Set-ItemProperty $k RegisteredOwner $p.user.display_name
    Set-ItemProperty $k RegisteredOrganization $p.organisation.name
    Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' srvcomment "$($p.user.display_name) - $($p.user.title)"
    Set-TimeZone -Id $p.timezone
    $u = Get-LocalUser -Name $userName -ErrorAction SilentlyContinue
    if ($u) { Set-LocalUser -Name $userName -FullName $p.user.display_name -Description $p.user.title }
}

Try-Step 'files' {
    $manifest = Get-Content "$src\payload-manifest.json" -Raw | ConvertFrom-Json
    foreach ($m in $manifest) {
        $rel = $m.path -replace '/', '\'
        $dst = Join-Path $profile $rel
        New-Item -ItemType Directory -Force -Path (Split-Path $dst) | Out-Null
        Copy-Item -LiteralPath (Join-Path "$src\payload" $rel) -Destination $dst -Force
        $f = Get-Item -LiteralPath $dst
        $f.CreationTimeUtc = Shifted $m.created
        $f.LastWriteTimeUtc = Shifted $m.modified
        $f.LastAccessTimeUtc = Shifted $m.accessed
    }
    L "placed $($manifest.Count) files"
}

# Weeks of ordinary activity: step the clock back over the install age and use
# the machine a little on each simulated workday, so event logs, prefetch and
# "last used" timestamps carry history. The real time is restored afterwards.
Try-Step 'history' {
    $apps = @('notepad.exe', 'mspaint.exe', 'calc.exe', 'write.exe') + @(
        'C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE',
        'C:\Program Files\Microsoft Office\root\Office16\EXCEL.EXE',
        'C:\Program Files\Google\Chrome\Application\chrome.exe',
        'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe',
        'C:\Program Files\Mozilla Firefox\firefox.exe',
        'C:\Program Files\7-Zip\7zFM.exe') | Where-Object { $_ -notlike '*\*' -or (Test-Path $_) }
    $now = Get-Date
    Set-Service W32Time -StartupType Disabled -ErrorAction SilentlyContinue; Stop-Service W32Time -ErrorAction SilentlyContinue
    $days = [int]$p.install_age_days
    $rand = New-Object System.Random ([int]$p.seed)
    for ($d = $days; $d -ge 1; $d -= $rand.Next(1, 4)) {
        $day = $now.Date.AddDays(-$d).AddHours(8 + $rand.Next(0, 3)).AddMinutes($rand.Next(0, 59))
        if ($day.DayOfWeek -in 'Saturday', 'Sunday') { continue }
        Set-Date -Date $day | Out-Null
        Write-EventLog -LogName Application -Source 'Application' -EventId 1000 -EntryType Information -Message "User logon processing completed." -ErrorAction SilentlyContinue
        Write-EventLog -LogName System -Source 'EventLog' -EventId 6005 -EntryType Information -Message "The Event log service was started." -ErrorAction SilentlyContinue
        foreach ($a in ($apps | Get-Random -Count ([Math]::Min(3, $apps.Count)) -SetSeed ($d + [int]$p.seed))) {
            try { $proc = Start-Process $a -PassThru -WindowStyle Minimized; Start-Sleep -Seconds 4; Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue } catch { }
        }
        Write-EventLog -LogName System -Source 'EventLog' -EventId 6006 -EntryType Information -Message "The Event log service was stopped." -ErrorAction SilentlyContinue
    }
    Set-Date -Date $now.AddSeconds(($days / 2) * 15) | Out-Null
    Get-Process chrome, msedge, firefox, WINWORD, EXCEL -ErrorAction SilentlyContinue | Stop-Process -Force
    Set-Service W32Time -StartupType Manual -ErrorAction SilentlyContinue
}

Try-Step 'browsers' {
    $chrome = "$profile\AppData\Local\Google\Chrome\User Data\Default"
    $edge = "$profile\AppData\Local\Microsoft\Edge\User Data\Default"
    Get-Process chrome, msedge, firefox -ErrorAction SilentlyContinue | Stop-Process -Force
    foreach ($pair in @(@("chrome", $chrome), @("edge", $edge))) {
        New-Item -ItemType Directory -Force -Path $pair[1] | Out-Null
        foreach ($n in 'History', 'Bookmarks', 'Preferences') {
            if (Test-Path "$src\browser\$($pair[0])\$n") { Copy-Item "$src\browser\$($pair[0])\$n" (Join-Path $pair[1] $n) -Force }
        }
        Remove-Item (Join-Path $pair[1] 'History-journal') -Force -ErrorAction SilentlyContinue
    }
    $ffRoot = "$profile\AppData\Roaming\Mozilla\Firefox"
    $ffProfile = Get-ChildItem "$ffRoot\Profiles" -Directory -Filter '*.default-release' -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $ffProfile) {
        $name = ('{0}.default-release' -f ([guid]::NewGuid().ToString('N').Substring(0, 8)))
        $ffProfile = New-Item -ItemType Directory -Force -Path "$ffRoot\Profiles\$name"
        "[Profile0]`r`nName=default-release`r`nIsRelative=1`r`nPath=Profiles/$name`r`nDefault=1`r`n`r`n[General]`r`nStartWithLastProfile=1`r`nVersion=2`r`n" |
            Set-Content "$ffRoot\profiles.ini" -Encoding ASCII
    }
    foreach ($n in 'places.sqlite', 'cookies.sqlite', 'formhistory.sqlite', 'prefs.js') {
        Copy-Item "$src\browser\firefox\$n" (Join-Path $ffProfile.FullName $n) -Force
    }
    Get-ChildItem $ffProfile.FullName -Filter '*.sqlite-wal' | Remove-Item -Force -ErrorAction SilentlyContinue
}

Try-Step 'mru' {
    $recent = "$profile\AppData\Roaming\Microsoft\Windows\Recent"
    New-Item -ItemType Directory -Force -Path $recent | Out-Null
    $shell = New-Object -ComObject WScript.Shell
    $all = Get-ChildItem "$profile\Documents", "$profile\Desktop", "$profile\Downloads" -Recurse -File -ErrorAction SilentlyContinue
    foreach ($name in $p.mru.recent_docs) {
        $target = $all | Where-Object { $_.Name -eq $name } | Select-Object -First 1
        if ($target) {
            $lnk = $shell.CreateShortcut((Join-Path $recent "$($target.Name).lnk")); $lnk.TargetPath = $target.FullName; $lnk.Save()
            (Get-Item (Join-Path $recent "$($target.Name).lnk")).LastWriteTime = $target.LastWriteTime
        }
    }
    foreach ($app in @(@('Word', $p.mru.office_word), @('Excel', $p.mru.office_excel))) {
        $k = "HKCU:\Software\Microsoft\Office\16.0\$($app[0])\File MRU"
        New-Item -Path $k -Force | Out-Null
        $i = 1
        foreach ($path in $app[1]) {
            $ft = (Get-Date).AddDays(-$i).ToFileTimeUtc().ToString('X16')
            Set-ItemProperty $k "Item $i" "[F00000000][T$ft][O00000000]*$path"; $i++
        }
    }
    $k = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths'
    New-Item -Path $k -Force | Out-Null
    $i = 1; foreach ($t in $p.mru.typed_paths) { Set-ItemProperty $k "url$i" $t; $i++ }
    $k = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU'
    New-Item -Path $k -Force | Out-Null
    $letters = 'abcdefghij'; $order = ''
    for ($j = 0; $j -lt $p.mru.run_mru.Count; $j++) { Set-ItemProperty $k $letters[$j] "$($p.mru.run_mru[$j])\1"; $order += $letters[$j] }
    Set-ItemProperty $k MRUList $order
}

Try-Step 'drives_printers_wifi_wallpaper' {
    foreach ($d in $p.mapped_drives) {
        $k = "HKCU:\Network\$($d.letter)"
        New-Item -Path $k -Force | Out-Null
        Set-ItemProperty $k RemotePath $d.path
        Set-ItemProperty $k ProviderName 'Microsoft Windows Network'
        Set-ItemProperty $k ProviderType 0x20000 -Type DWord
        Set-ItemProperty $k ConnectionType 1 -Type DWord
        Set-ItemProperty $k UserName ''
        Set-ItemProperty $k DeferFlags 4 -Type DWord
    }
    foreach ($pr in $p.printers) {
        $ip = $pr.port -replace '^IP_', ''
        if (-not (Get-PrinterPort -Name $pr.port -ErrorAction SilentlyContinue)) { Add-PrinterPort -Name $pr.port -PrinterHostAddress $ip }
        $driver = @('Microsoft IPP Class Driver', 'Microsoft PS Class Driver', 'Microsoft Print To PDF') |
            Where-Object { Get-PrinterDriver -Name $_ -ErrorAction SilentlyContinue } | Select-Object -First 1
        if ($driver -and -not (Get-Printer -Name $pr.name -ErrorAction SilentlyContinue)) { Add-Printer -Name $pr.name -DriverName $driver -PortName $pr.port }
    }
    $wlan = 'C:\ProgramData\Microsoft\Wlansvc\Profiles\Interfaces\{6B0F1C2A-3D4E-4F50-8A9B-1C2D3E4F5A6B}'
    if ($p.wifi_ssids.Count) { New-Item -ItemType Directory -Force -Path $wlan | Out-Null }
    $n = 0
    foreach ($ssid in $p.wifi_ssids) {
        $hex = ([BitConverter]::ToString([Text.Encoding]::UTF8.GetBytes($ssid)) -replace '-', '')
        $xml = "<?xml version=`"1.0`"?><WLANProfile xmlns=`"http://www.microsoft.com/networking/WLAN/profile/v1`"><name>$ssid</name><SSIDConfig><SSID><hex>$hex</hex><name>$ssid</name></SSID></SSIDConfig><connectionType>ESS</connectionType><connectionMode>manual</connectionMode><MSM><security><authEncryption><authentication>open</authentication><encryption>none</encryption><useOneX>false</useOneX></authEncryption></security></MSM></WLANProfile>"
        $xml | Set-Content (Join-Path $wlan ('{{{0}}}.xml' -f ([guid]::NewGuid()))) -Encoding UTF8
        $n++
    }
    $wall = Get-ChildItem 'C:\Windows\Web\Wallpaper' -Recurse -Filter $p.wallpaper -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $wall) { $wall = Get-ChildItem 'C:\Windows\Web\Wallpaper' -Recurse -Filter *.jpg | Select-Object -First 1 }
    if ($wall) { Set-ItemProperty 'HKCU:\Control Panel\Desktop' Wallpaper $wall.FullName }
    L "wifi profiles $n, wallpaper $($wall.FullName)"
}

L "done, failures=$failures"
Write-Host "decoy realism applied for $userName ($failures failed steps, see $log)"
exit 0
