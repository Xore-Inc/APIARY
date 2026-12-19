#Requires -RunAsAdministrator
# 05-offline-software.ps1 - Packer provisioner for win11-sandbox (#3018, #4182).
#
# Installs the analysis tooling and the "real workstation" applications from
# the build's CD (\offline, the cache fetch-offline-cache.sh made and verified
# on the host; the build VM has no internet). Every
# installer's Authenticode signature is checked first: status Valid and the
# expected signer, or the build stops (the host recorded hashes and OpenPGP
# results in provenance.tsv; this is the second, independent check).
#
# Office Home & Business 2019 comes from the HomeBusiness2019Retail.img contents
# at the root of the same CD (official image from officecdn.microsoft.com,
# hash-checked on the host), installed with the Office Deployment Tool and the
# product key from C:\Windows\Temp\apiary-keys\office2019.txt (uploaded by the
# build, deleted here; never printed). Activation happens later, online through
# the narrow activation proxy (activate-golden.py), not here.
#
# Also: Sysmon with the pinned config, PowerShell script block logging, the
# Inbox/Logs shares the runner's #100 content check requires (#956: never
# rename them back), first-run noise off for Edge/Chrome/Firefox.
$ErrorActionPreference = 'Stop'
$log = 'C:\Windows\Temp\offline-software.log'
function L($m) { Add-Content -Path $log -Value "$(Get-Date -Format o) $m"; Write-Host $m }

$cd = (Get-Volume | Where-Object { $_.DriveLetter -and (Test-Path "$($_.DriveLetter):\offline\SysinternalsSuite.zip") } | Select-Object -First 1).DriveLetter
if (-not $cd) { throw 'build CD with \offline not attached' }
$off = "${cd}:\offline"
L "offline cache at $off"

$signers = @{
    'googlechromestandaloneenterprise64.msi' = 'O=Google LLC'
    'firefox-esr-*.msi' = 'O=Mozilla Corporation'
    'LibreOffice_*.msi' = 'Document Foundation'
    'AcroRdrDCx64*.exe' = 'O=Adobe Inc'
    'vc_redist.*.exe' = 'O=Microsoft Corporation'
    'windowsdesktop-runtime-*.exe' = 'O=Microsoft Corporation'
    'officedeploymenttool_*.exe' = 'O=Microsoft Corporation'
    '7z*-x64.msi' = ''   # 7-Zip MSIs are unsigned; the host matched the release digest
}
function Assert-Signed($path, $expect) {
    if (-not $expect) { L "unsigned by design: $(Split-Path $path -Leaf) (sha256 $((Get-FileHash $path).Hash))"; return }
    $sig = Get-AuthenticodeSignature -FilePath $path
    if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch [regex]::Escape($expect).Replace('\ ', ' ?')) {
        throw "Authenticode check failed on $path : $($sig.Status) $($sig.SignerCertificate.Subject)"
    }
    L "signed ok: $(Split-Path $path -Leaf) by $($sig.SignerCertificate.Subject) sha256 $((Get-FileHash $path).Hash)"
}
$files = @{}
foreach ($pattern in $signers.Keys) {
    foreach ($f in Get-ChildItem $off -Filter $pattern) { Assert-Signed $f.FullName $signers[$pattern]; $files[$f.Name] = $f.FullName }
}
function Run($file, $arguments) {
    L "run $(Split-Path $file -Leaf) $arguments"
    $p = Start-Process -FilePath $file -ArgumentList $arguments -Wait -PassThru
    if ($p.ExitCode -notin 0, 3010, 1641) { throw "$file exited $($p.ExitCode)" }
}
function Msi($path) { Run "$env:WINDIR\System32\msiexec.exe" "/i `"$path`" /qn /norestart" }

# Runtimes
foreach ($f in Get-ChildItem $off -Filter 'vc_redist.*.exe') { Run $f.FullName '/install /quiet /norestart' }
foreach ($f in Get-ChildItem $off -Filter 'windowsdesktop-runtime-*.exe') { Run $f.FullName '/install /quiet /norestart' }

# Sysinternals: Procmon, Sysmon, autorunsc
$si = 'C:\Tools\SysinternalsSuite'
New-Item -ItemType Directory -Force -Path $si | Out-Null
Expand-Archive -Path "$off\SysinternalsSuite.zip" -DestinationPath $si -Force
foreach ($exe in 'Procmon64.exe', 'Sysmon64.exe', 'autorunsc64.exe') { Assert-Signed "$si\$exe" 'O=Microsoft Corporation' }
Copy-Item "$off\sysmonconfig-export.xml" "$si\sysmonconfig.xml" -Force
Run "$si\Sysmon64.exe" "-accepteula -i `"$si\sysmonconfig.xml`""
L "sysmon: $((Get-Service Sysmon64).Status)"
& "$si\Procmon64.exe" /AcceptEula /Terminate 2>$null
New-Item 'HKCU:\Software\Sysinternals\Process Monitor' -Force | Out-Null
Set-ItemProperty 'HKCU:\Software\Sysinternals\Process Monitor' EulaAccepted 1 -Type DWord

# PowerShell script block logging
$k = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
New-Item $k -Force | Out-Null
Set-ItemProperty $k EnableScriptBlockLogging 1 -Type DWord

# Applications a real workstation has
Msi $files['googlechromestandaloneenterprise64.msi']
Msi ($files.Keys | Where-Object { $_ -like 'firefox-esr-*.msi' } | ForEach-Object { $files[$_] } | Select-Object -First 1)
Msi ($files.Keys | Where-Object { $_ -like 'LibreOffice_*.msi' } | ForEach-Object { $files[$_] } | Select-Object -First 1)
Msi ($files.Keys | Where-Object { $_ -like '7z*-x64.msi' } | ForEach-Object { $files[$_] } | Select-Object -First 1)
Run ($files.Keys | Where-Object { $_ -like 'AcroRdrDCx64*.exe' } | ForEach-Object { $files[$_] } | Select-Object -First 1) '/sAll /rs /msi EULA_ACCEPT=YES SUPPRESS_APP_LAUNCH=YES'

# Office Home & Business 2019 (retail, Xore's key). Not on Windows Server: a
# retail Office licence does not cover a server OS (APIARY_INSTALL_OFFICE=0).
$keyFile = 'C:\Windows\Temp\apiary-keys\office2019.txt'
if ($env:APIARY_INSTALL_OFFICE -eq '0') {
    Remove-Item 'C:\Windows\Temp\apiary-keys' -Recurse -Force -ErrorAction SilentlyContinue
    L 'Office skipped (server image)'
} else {
$officeCd = (Get-Volume | Where-Object { $_.DriveLetter -and (Test-Path "$($_.DriveLetter):\Office\Data") } | Select-Object -First 1).DriveLetter
if (-not $officeCd) { throw 'Office image (Office\Data) not attached' }
if (-not (Test-Path $keyFile)) { throw 'office key file missing' }
$key = (Get-Content $keyFile -Raw).Trim()
if ($key -notmatch '^[A-Z0-9]{5}(-[A-Z0-9]{5}){4}$') { throw 'office key file has the wrong shape' }
$odt = 'C:\Windows\Temp\odt'
New-Item -ItemType Directory -Force -Path $odt | Out-Null
$odtExe = ($files.Keys | Where-Object { $_ -like 'officedeploymenttool_*.exe' } | ForEach-Object { $files[$_] } | Select-Object -First 1)
Run $odtExe "/extract:`"$odt`" /quiet"
Assert-Signed "$odt\setup.exe" 'O=Microsoft Corporation'
$config = @"
<Configuration>
  <Add SourcePath="${officeCd}:\" OfficeClientEdition="64" AllowCdnFallback="FALSE">
    <Product ID="HomeBusiness2019Retail" PIDKEY="$key">
      <Language ID="en-us" />
    </Product>
  </Add>
  <Updates Enabled="FALSE" />
  <Display Level="None" AcceptEULA="TRUE" />
  <Property Name="FORCEAPPSHUTDOWN" Value="TRUE" />
</Configuration>
"@
Set-Content "$odt\config.xml" $config -Encoding UTF8
try {
    Run "$odt\setup.exe" "/configure `"$odt\config.xml`""
} finally {
    Remove-Item "$odt\config.xml", $keyFile -Force -ErrorAction SilentlyContinue
    Remove-Item 'C:\Windows\Temp\apiary-keys' -Recurse -Force -ErrorAction SilentlyContinue
    $key = $null; $config = $null
}
if (-not (Test-Path 'C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE')) { throw 'Office did not install (WINWORD.EXE missing)' }
L 'Office Home & Business 2019 installed (activation happens online later)'
New-Item 'HKCU:\Software\Microsoft\Office\16.0\Common\General' -Force | Out-Null
Set-ItemProperty 'HKCU:\Software\Microsoft\Office\16.0\Common\General' ShownFirstRunOptin 1 -Type DWord
New-Item 'HKCU:\Software\Microsoft\Office\16.0\Registration' -Force | Out-Null
Set-ItemProperty 'HKCU:\Software\Microsoft\Office\16.0\Registration' AcceptAllEulas 1 -Type DWord
}

# First-run noise off (corporate machines carry such policies)
# Edge policies (#4320): the same list as edge-policies.reg, which patch-golden.sh
# merges into an existing image (tests/docs/test_4320_edge_policies.py keeps the
# two identical). A fresh profile (URL runs start Edge with a disposable
# --user-data-dir) opens no first-run page, asks nothing about where a download
# goes, and lets the browser itself save the file: SmartScreen and download
# restrictions are off, as they are for the rest of the sandbox (01-hardening.ps1).
$edge = 'HKLM:\SOFTWARE\Policies\Microsoft\Edge'
New-Item $edge -Force | Out-Null
$edgePolicies = [ordered]@{
    HideFirstRunExperience = 1; DefaultBrowserSettingEnabled = 0; BrowserSignin = 0; SyncDisabled = 1
    StartupBoostEnabled = 0; BackgroundModeEnabled = 0; PromptForDownloadLocation = 0; DownloadRestrictions = 0
    SmartScreenEnabled = 0; SmartScreenPuaEnabled = 0; SmartScreenForTrustedDownloadsEnabled = 0
    AutoImportAtFirstRun = 4; ShowRecommendationsEnabled = 0; HubsSidebarEnabled = 0
    CommandLineFlagSecurityWarningsEnabled = 0
}
foreach ($name in $edgePolicies.Keys) { Set-ItemProperty $edge $name $edgePolicies[$name] -Type DWord }
Set-ItemProperty $edge DownloadDirectory '${user_profile}\Downloads' -Type String
$chrome = 'HKLM:\SOFTWARE\Policies\Google\Chrome'
New-Item $chrome -Force | Out-Null
Set-ItemProperty $chrome DefaultBrowserSettingEnabled 0 -Type DWord
Set-ItemProperty $chrome MetricsReportingEnabled 0 -Type DWord
$ff = 'C:\Program Files\Mozilla Firefox\distribution'
New-Item -ItemType Directory -Force -Path $ff | Out-Null
'{"policies":{"DisableAppUpdate":true,"DontCheckDefaultBrowser":true,"OverrideFirstRunPage":"","DisableTelemetry":true}}' | Set-Content "$ff\policies.json" -Encoding ASCII

# The runner's shares (#956, #100): Inbox and Logs under C:\Analysis
foreach ($d in 'C:\Analysis\Inbox', 'C:\Analysis\Logs') { New-Item -ItemType Directory -Force -Path $d | Out-Null }
foreach ($s in @(@('Inbox', 'C:\Analysis\Inbox'), @('Logs', 'C:\Analysis\Logs'))) {
    if (-not (Get-SmbShare -Name $s[0] -ErrorAction SilentlyContinue)) { New-SmbShare -Name $s[0] -Path $s[1] -FullAccess $env:USERNAME | Out-Null }
}
if (-not ((Get-SmbShare -Name Inbox -ErrorAction SilentlyContinue) -and (Get-SmbShare -Name Logs -ErrorAction SilentlyContinue))) { throw 'Inbox/Logs shares missing' }

# Prefetch on, so detonations leave prefetch history
Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters' EnablePrefetcher 3 -Type DWord
L 'offline software done'
exit 0
