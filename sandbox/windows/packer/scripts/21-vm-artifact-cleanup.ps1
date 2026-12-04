#Requires -RunAsAdministrator
# 21-vm-artifact-cleanup.ps1 - last Packer provisioner for win11-sandbox (#4182).
#
# Removes what the build itself left behind and what reads as "lab machine",
# without touching any driver (SATA, e1000e and the display keep working):
#   * Setup's cached answer files (they hold the build password in clear text
#     and the build's comments);
#   * build marker files, Packer/WinRM leftovers, temp folders;
#   * the WinRM listener and firewall rule the build needed (no remote
#     management on a "workstation" that never had it);
#   * permanent autologon for the persona user (the at-logon task runs the
#     detonation; Windows clears a count-limited autologon, #4049).
# Hardware identity (SMBIOS, disk model/serial, MAC, CPUID) is set host-side in
# the libvirt domain, not here; see docs/sandbox/windows/decoy-realism.md.
$ErrorActionPreference = 'Continue'
$user = $env:APIARY_GUEST_USER
$pass = $env:APIARY_GUEST_PASSWORD
if (-not $user -or -not $pass) { throw 'APIARY_GUEST_USER / APIARY_GUEST_PASSWORD not set' }

$w = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
Set-ItemProperty $w AutoAdminLogon '1'
Set-ItemProperty $w DefaultUserName $user
Set-ItemProperty $w DefaultDomainName $env:COMPUTERNAME
Set-ItemProperty $w DefaultPassword $pass
Remove-ItemProperty $w AutoLogonCount -ErrorAction SilentlyContinue
$pass = $null

Remove-Item 'C:\Windows\Panther\unattend.xml', 'C:\Windows\Panther\Unattend\*', 'C:\Windows\System32\Sysprep\unattend.xml' -Force -ErrorAction SilentlyContinue
# #4182: a non-evaluation build installs Xore's Windows key through the answer file. Windows 11
# also keeps Setup's copy as unattend-original.xml, and Setup's logs name the key; none of it
# may stay in an image a sample runs in. The copies go, and any key-shaped string left in
# Setup's logs is blanked.
Remove-Item 'C:\Windows\Panther\unattend-original.xml', 'C:\Windows\Panther\UnattendGC\unattend*.xml' -Force -ErrorAction SilentlyContinue
$keyShape = '[A-Z0-9]{5}(-[A-Z0-9]{5}){4}'
foreach ($dir in 'C:\Windows\Panther', 'C:\Windows\Logs\DISM', 'C:\Windows\Logs\MoSetup', 'C:\Windows\Logs\CBS') {
    Get-ChildItem $dir -Recurse -File -Include *.log, *.xml -Force -ErrorAction SilentlyContinue | ForEach-Object {
        try {
            $text = [System.IO.File]::ReadAllText($_.FullName)
            if ($text -cmatch $keyShape) { [System.IO.File]::WriteAllText($_.FullName, [regex]::Replace($text, $keyShape, 'XXXXX-XXXXX-XXXXX-XXXXX-XXXXX')) }
        } catch { }
    }
}
Get-ChildItem C:\ -Filter 'golden_image_*.txt' -Force -ErrorAction SilentlyContinue | Remove-Item -Force
Remove-Item 'C:\defender-exclusions.txt', 'C:\Windows\Temp\defender-exclusions.txt' -Force -ErrorAction SilentlyContinue
Remove-Item 'C:\Windows\Temp\persona', 'C:\Windows\Temp\odt', 'C:\Windows\Temp\script-*.ps1', 'C:\Windows\Temp\packer-*' -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item "$env:USERPROFILE\AppData\Local\Temp\*" -Recurse -Force -ErrorAction SilentlyContinue

# UAC back to the Windows default (01-hardening turned it off for the build;
# the run's auto_confirm_uac option flips it per run, #4227).
$sys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
Set-ItemProperty $sys EnableLUA 1 -Type DWord
Set-ItemProperty $sys ConsentPromptBehaviorAdmin 5 -Type DWord
Set-ItemProperty $sys PromptOnSecureDesktop 1 -Type DWord
# Build-only remote management off. The WinRM service is still needed for
# Packer's own shutdown command, which also disables it and turns the
# Windows firewall back on (win11-sandbox.pkr.hcl shutdown_command).
Get-NetFirewallRule -DisplayName 'WinRM*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue

# Default apps: Edge for web links and pages, Acrobat Reader for PDF, so a link
# opened at logon or by a sample does not stop at "Select an app".
$assoc = 'C:\ProgramData\Microsoft\DefaultAssociations.xml'
@'
<?xml version="1.0" encoding="UTF-8"?>
<DefaultAssociations>
  <Association Identifier=".htm" ProgId="MSEdgeHTM" ApplicationName="Microsoft Edge" />
  <Association Identifier=".html" ProgId="MSEdgeHTM" ApplicationName="Microsoft Edge" />
  <Association Identifier="http" ProgId="MSEdgeHTM" ApplicationName="Microsoft Edge" />
  <Association Identifier="https" ProgId="MSEdgeHTM" ApplicationName="Microsoft Edge" />
  <Association Identifier=".pdf" ProgId="Acrobat.Document.DC" ApplicationName="Adobe Acrobat Reader" />
</DefaultAssociations>
'@ | Set-Content $assoc -Encoding UTF8
$pol = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System'
New-Item $pol -Force | Out-Null
Set-ItemProperty $pol DefaultAssociationsConfiguration $assoc

# No hibernation / Fast Startup: the runner writes jobs into the disk offline
# and a hibernated NTFS volume refuses that.
powercfg /h off

# DNS back to DHCP (the build pinned nothing, but be sure).
Get-NetAdapter | ForEach-Object { Set-DnsClientServerAddress -InterfaceIndex $_.ifIndex -ResetServerAddresses -ErrorAction SilentlyContinue }
Write-Host "cleanup done; autologon for $user"
exit 0
