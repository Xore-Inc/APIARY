#Requires -RunAsAdministrator
# 03-activate-eval.ps1 -- Packer provisioner, step 3b of win11-cape.pkr.hcl.
#
# Activates the Windows 11 Enterprise evaluation, which starts its 90-day
# period, and records the expiry (#4049). An evaluation installed without
# network stays unactivated: "not genuine", no grace time, and Windows shuts
# down every hour. The build VM has no internet (restrict=on), so activation
# goes through one explicit QEMU guestfwd address to the host's allow-list
# proxy (activation-proxy.py), which only lets the Microsoft licensing hosts
# through and logs every request. The WinHTTP proxy is removed again before
# this script exits, so the golden image carries no proxy setting.
#
# APIARY_ACTIVATION_PROXY is "<ip>:<port>" (the guestfwd address) or empty,
# in which case the step is skipped and the image stays unactivated.

$ErrorActionPreference = 'Continue'
$proxy = $env:APIARY_ACTIVATION_PROXY
$slmgr = "$env:SystemRoot\System32\slmgr.vbs"

function License {
    Get-CimInstance SoftwareLicensingProduct -Filter "ApplicationID='55c92734-d682-4d71-983e-d6ec3f16059f'" |
        Where-Object { $_.PartialProductKey } | Select-Object -First 1
}

if (-not $proxy) {
    Write-Host '[Phase 1] Activation skipped (no activation proxy): the evaluation stays unactivated'
    'eval_activation=skipped' | Add-Content 'C:\golden_image_provenance.txt'
    exit 0
}

Write-Host "[Phase 1] Activating the evaluation through the host allow-list proxy $proxy..."
netsh winhttp set proxy proxy-server="$proxy" bypass-list="<local>" | Out-Null
try {
    cscript //nologo $slmgr /ato | Out-String | Write-Host
} finally {
    netsh winhttp reset proxy | Out-Null
}
$global:LASTEXITCODE = 0

$l = License
# LicenseStatus 1 = licensed. GracePeriodRemaining is in minutes.
$expiry = (Get-Date).ToUniversalTime().AddMinutes([double]$l.GracePeriodRemaining)
$line = "eval_activation=status{0} name={1} grace_minutes={2} expires_utc={3:yyyy-MM-ddTHH:mmZ}" -f `
    $l.LicenseStatus, ($l.Name -replace '\s+', '_'), $l.GracePeriodRemaining, $expiry
Write-Host "[+] $line"
$line | Add-Content 'C:\golden_image_provenance.txt'
Write-Host ("[+] WinHTTP proxy after reset: {0}" -f ((netsh winhttp show proxy) -join ' ').Trim())
$global:LASTEXITCODE = 0
if ($l.LicenseStatus -ne 1) {
    Write-Host '[!] The evaluation did not activate; see the proxy log on the host' -ForegroundColor Red
    exit 1
}
exit 0
