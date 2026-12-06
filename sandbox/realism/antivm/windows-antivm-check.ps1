# windows-antivm-check.ps1: the anti-VM check of a Windows sandbox image (#4182).
#
# Runs ONLY inside a sandbox guest, as an ordinary sample through the Windows
# route (windows-antivm-run.sh stages it with pafish64.exe in the run's tools
# collection). It reads, it never changes anything, and it has no network use.
#
# 1. pafish (built from source by build-pafish.sh) from C:\Analysis\Tools, with
#    its stdout kept (pafish-stdout.txt) so parse_pafish.py sees every check.
# 2. The checks al-khaser and commodity malware make that pafish does not:
#    WMI hardware classes, raw SMBIOS and ACPI firmware tables, PnP device ids,
#    driver services and files, the SCSI/ACPI registry keys, MAC OUI, screen,
#    RAM/CPU/disk size, uptime, user activity. One line per check in
#    antivm-win.txt: "TRACED <check>: <evidence>" or "clean <check>".
#    "info" lines record facts that are not tells (licence state, sizes).
#
# Both files are written to the start directory; the orchestrator copies new
# .txt files from there into the run's Logs\startdir.
$ErrorActionPreference = "Continue"
$dir = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location -LiteralPath $dir
$out = Join-Path $dir "antivm-win.txt"
$lines = New-Object System.Collections.Generic.List[string]
$script:traced = 0
function Report($status, $name, $evidence) {
    if ($status -eq "TRACED") { $script:traced++ }
    $e = ([string]$evidence) -replace "\s+", " "
    if ($e.Length -gt 300) { $e = $e.Substring(0, 300) }
    $lines.Add("$status ${name}: $e")
}
function Check($name, $evidence) {
    if ($evidence -and ([string]$evidence).Trim()) { Report "TRACED" $name $evidence } else { Report "clean" $name "" }
}
$vmRe = "qemu|kvm|bochs|seabios|virtual|vmware|vbox|virtualbox|innotek|xen|red hat|redhat|parallels|hyper-v|standard pc|pc-q35|pc-i440fx|edk ii|ovmf"

# ---- 1. pafish ------------------------------------------------------------------------------
$pafish = if ($env:APIARY_PAFISH) { $env:APIARY_PAFISH } else { "C:\Analysis\Tools\pafish64.exe" }
if (Test-Path -LiteralPath $pafish) {
    Copy-Item -LiteralPath $pafish -Destination (Join-Path $dir "pafish64.exe") -Force
    $p = Start-Process -FilePath "cmd.exe" -ArgumentList "/c", "pafish64.exe < NUL > pafish-stdout.txt 2>&1" -WorkingDirectory $dir -PassThru -WindowStyle Normal
    if (-not $p.WaitForExit(240000)) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue }
    if (Test-Path "pafish.log") { Copy-Item "pafish.log" "pafish-log.txt" -Force }
    Remove-Item -LiteralPath (Join-Path $dir "pafish64.exe") -Force -ErrorAction SilentlyContinue
} else {
    $lines.Add("skip pafish: $pafish is not in the run's tools")
}

# ---- 2. hardware through WMI ----------------------------------------------------------------
function Wmi($class) { try { @(Get-CimInstance -ClassName $class -ErrorAction Stop) } catch { @() } }
$cs = Wmi Win32_ComputerSystem
Check "wmi-computersystem" (($cs | ForEach-Object { "$($_.Manufacturer) $($_.Model)" }) -join "; " | Select-String -Pattern $vmRe -AllMatches | ForEach-Object { $_.Line })
$bios = Wmi Win32_BIOS
Check "wmi-bios" (($bios | ForEach-Object { "$($_.Manufacturer) | $($_.SMBIOSBIOSVersion) | $($_.Version) | $($_.SerialNumber)" }) -join "; " | Select-String -Pattern $vmRe | ForEach-Object { $_.Line })
Check "wmi-bios-serial" (($bios | Where-Object { -not $_.SerialNumber -or $_.SerialNumber -match "^(0|None|To be filled|Default string)$" } | ForEach-Object { "serial '$($_.SerialNumber)'" }) -join "; ")
$bb = Wmi Win32_BaseBoard
Check "wmi-baseboard" (($bb | ForEach-Object { "$($_.Manufacturer) $($_.Product) $($_.SerialNumber)" }) -join "; " | Select-String -Pattern $vmRe | ForEach-Object { $_.Line })
$mem = Wmi Win32_PhysicalMemory
Check "wmi-physicalmemory" (($mem | ForEach-Object { "$($_.Manufacturer) | $($_.PartNumber) | $($_.DeviceLocator)" }) -join "; " | Select-String -Pattern "$vmRe|^\s*\|" | ForEach-Object { $_.Line })
$cpu = Wmi Win32_Processor
Check "wmi-processor" (($cpu | ForEach-Object { "$($_.Name) | $($_.Manufacturer) | socket $($_.SocketDesignation)" }) -join "; " | Select-String -Pattern "$vmRe|socket CPU \d" | ForEach-Object { $_.Line })
$logical = ($cpu | Measure-Object -Property NumberOfLogicalProcessors -Sum).Sum
Check "cpu-count" $(if ($logical -lt 4) { "$logical logical processors" })
$ramGb = [math]::Round((($cs | Select-Object -First 1).TotalPhysicalMemory) / 1GB, 1)
Check "ram-size" $(if ($ramGb -lt 7.5) { "$ramGb GiB" })
$disk = Wmi Win32_DiskDrive
Check "wmi-diskdrive" (($disk | ForEach-Object { "$($_.Model) | $($_.PNPDeviceID) | $($_.SerialNumber)" }) -join "; " | Select-String -Pattern $vmRe | ForEach-Object { $_.Line })
$cd = Wmi Win32_CDROMDrive
Check "wmi-cdrom" (($cd | ForEach-Object { "$($_.Name) | $($_.PNPDeviceID)" }) -join "; " | Select-String -Pattern $vmRe | ForEach-Object { $_.Line })
$cfree = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='C:'" -ErrorAction SilentlyContinue
$cGb = if ($cfree) { [math]::Round($cfree.Size / 1GB) } else { 0 }
Check "disk-size" $(if ($cGb -lt 100) { "C: is $cGb GiB" })
$vid = Wmi Win32_VideoController
Check "wmi-video" (($vid | ForEach-Object { "$($_.Name) | $($_.PNPDeviceID) | $($_.AdapterCompatibility)" }) -join "; " | Select-String -Pattern "$vmRe|VEN_1234|VEN_1AF4|VEN_1B36|VEN_15AD|VEN_80EE" | ForEach-Object { $_.Line })
$res = ($vid | Select-Object -First 1)
Check "screen-resolution" $(if ($res -and ($res.CurrentHorizontalResolution -lt 1280 -or $res.CurrentVerticalResolution -lt 720)) { "$($res.CurrentHorizontalResolution)x$($res.CurrentVerticalResolution)" })
$pnp = Wmi Win32_PnPEntity
Check "pnp-device-ids" (($pnp | Where-Object { $_.PNPDeviceID -match "VEN_1AF4|VEN_1B36|VEN_1234|VEN_15AD|VEN_80EE|QEMU|VBOX|VMWARE" -or $_.Name -match "qemu|virtio|vmware|virtualbox|red hat" } | ForEach-Object { "$($_.Name) [$($_.PNPDeviceID)]" } | Select-Object -Unique -First 12) -join "; ")
$nic = Wmi Win32_NetworkAdapter | Where-Object { $_.MACAddress }
Check "mac-oui" (($nic | Where-Object { $_.MACAddress -match "^(52:54:00|08:00:27|00:0C:29|00:50:56|00:05:69|00:1C:14|00:16:3E|00:1C:42|0A:00:27)" } | ForEach-Object { "$($_.Name) $($_.MACAddress)" }) -join "; ")
Check "nic-name" (($nic | Where-Object { $_.Name -match $vmRe -or $_.Name -match "virtio|netkvm" } | ForEach-Object { $_.Name }) -join "; ")

# ---- 3. firmware tables (al-khaser: GetSystemFirmwareTable) ---------------------------------
Add-Type -Namespace ApiaryCheck -Name Fw -MemberDefinition @"
[DllImport("kernel32.dll")] public static extern uint EnumSystemFirmwareTables(uint provider, byte[] buf, uint size);
[DllImport("kernel32.dll")] public static extern uint GetSystemFirmwareTable(uint provider, uint id, byte[] buf, uint size);
"@
function FwTable([uint32]$prov, [uint32]$id) {
    $n = [ApiaryCheck.Fw]::GetSystemFirmwareTable($prov, $id, $null, 0)
    if ($n -eq 0) { return $null }
    $b = New-Object byte[] $n
    [void][ApiaryCheck.Fw]::GetSystemFirmwareTable($prov, $id, $b, $n)
    return ,$b
}
$RSMB = [uint32]0x52534D42; $ACPI = [uint32]0x41435049
$smb = FwTable $RSMB 0
if ($smb) {
    $txt = [System.Text.Encoding]::ASCII.GetString($smb)
    Check "smbios-raw-strings" ((((Select-String -InputObject $txt -Pattern $vmRe -AllMatches).Matches | ForEach-Object { $_.Value } | Select-Object -Unique)) -join ", ")
    # Type 0 (BIOS): SMBIOS 2.7+ extension byte 2, bit 4 = "system is a virtual machine".
    $i = 8; $vmBit = $null
    while ($i + 4 -lt $smb.Length) {
        $type = $smb[$i]; $len = $smb[$i + 1]
        if ($len -lt 4) { break }
        if ($type -eq 0 -and $len -ge 0x14) { if ($smb[$i + 0x13] -band 0x10) { $vmBit = "type 0 extension byte 2 = 0x{0:x2} (VM bit set)" -f $smb[$i + 0x13] } }
        $j = $i + $len
        while ($j + 1 -lt $smb.Length -and -not ($smb[$j] -eq 0 -and $smb[$j + 1] -eq 0)) { $j++ }
        $i = $j + 2
        if ($type -eq 127) { break }
    }
    Check "smbios-vm-characteristic" $vmBit
} else { $lines.Add("skip smbios-raw-strings: no RSMB table") }
$n = [ApiaryCheck.Fw]::EnumSystemFirmwareTables($ACPI, $null, 0)
$oems = @()
if ($n -gt 0) {
    $ids = New-Object byte[] $n
    [void][ApiaryCheck.Fw]::EnumSystemFirmwareTables($ACPI, $ids, $n)
    for ($k = 0; $k + 3 -lt $n; $k += 4) {
        $tid = [BitConverter]::ToUInt32($ids, $k)
        $t = FwTable $ACPI $tid
        if ($t -and $t.Length -ge 24) { $oems += ("{0}:'{1}'/'{2}'" -f [System.Text.Encoding]::ASCII.GetString($ids, $k, 4), ([System.Text.Encoding]::ASCII.GetString($t, 10, 6) -replace "`0", "\0"), ([System.Text.Encoding]::ASCII.GetString($t, 16, 8) -replace "`0", "\0")) }
    }
}
$lines.Add("info acpi-oem-ids: " + (($oems | Select-Object -Unique) -join " "))
Check "acpi-oem" (($oems | Where-Object { $_ -match "BOCHS|BXPC|QEMU|VBOX|VMWARE|XEN|KVM" } | Select-Object -Unique) -join " ")
# Real firmware pads the 6/8-byte OEM fields with spaces; NUL padding is QEMU's x-oem-id.
Check "acpi-oem-padding" (($oems | Where-Object { $_ -match "\\0" } | Select-Object -Unique -First 3) -join " ")

# ---- 4. registry ----------------------------------------------------------------------------
function RegVal($path, $name) { try { (Get-ItemProperty -LiteralPath $path -Name $name -ErrorAction Stop).$name } catch { $null } }
$sysd = "HKLM:\HARDWARE\DESCRIPTION\System"
Check "reg-systembiosversion" ((@(RegVal $sysd "SystemBiosVersion") -join " ") | Select-String -Pattern "$vmRe|BOCHS|BXPC" | ForEach-Object { $_.Line })
Check "reg-videobiosversion" ((@(RegVal $sysd "VideoBiosVersion") -join " ") | Select-String -Pattern "$vmRe|BOCHS|BXPC" | ForEach-Object { $_.Line })
$bk = "HKLM:\HARDWARE\DESCRIPTION\System\BIOS"
Check "reg-bios-key" ((@("SystemManufacturer", "SystemProductName", "BIOSVendor", "BIOSVersion", "BaseBoardManufacturer") | ForEach-Object { RegVal $bk $_ }) -join " | " | Select-String -Pattern $vmRe | ForEach-Object { $_.Line })
$acpiKeys = foreach ($t in "DSDT", "FADT", "RSDT") { Get-ChildItem -LiteralPath "HKLM:\HARDWARE\ACPI\$t" -ErrorAction SilentlyContinue | ForEach-Object { "$t\$($_.PSChildName)" } }
$lines.Add("info reg-acpi-keys: " + ($acpiKeys -join " "))
Check "reg-acpi-keys" (($acpiKeys | Where-Object { $_ -match "BOCHS|BXPC|QEMU|VBOX|VMWARE|XEN" }) -join " ")
$scsi = Get-ChildItem -LiteralPath "HKLM:\HARDWARE\DEVICEMAP\Scsi" -Recurse -ErrorAction SilentlyContinue | ForEach-Object { RegVal $_.PSPath "Identifier" } | Where-Object { $_ }
Check "reg-scsi-identifier" (($scsi | Where-Object { $_ -match $vmRe }) -join "; ")
$svc = Get-ChildItem -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services" -ErrorAction SilentlyContinue | ForEach-Object { $_.PSChildName }
Check "services" (($svc | Where-Object { $_ -match "^(viostor|vioscsi|netkvm|balloon|BALLOON|vioser|viorng|vioinput|viofs|pvpanic|fwcfg|QEMU-GA|qemu-ga|VBox.*|vmtools|vmhgfs|vmmouse|vm3dmp|VMTools|xen.*)$" }) -join " ")
$enum = Get-ChildItem -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Enum\PCI" -ErrorAction SilentlyContinue | ForEach-Object { $_.PSChildName }
Check "reg-enum-pci" (($enum | Where-Object { $_ -match "VEN_1AF4|VEN_1B36|VEN_1234|VEN_15AD|VEN_80EE" }) -join " ")
$lines.Add("info reg-enum-pci-subsys: " + (($enum | ForEach-Object { if ($_ -match "SUBSYS_([0-9A-F]{8})") { $Matches[1] } } | Select-Object -Unique) -join " "))
Check "pci-subsystem-redhat" (($enum | Where-Object { $_ -match "SUBSYS_11001AF4" }) -join " ")
$drv = Get-ChildItem -LiteralPath "$env:WINDIR\System32\drivers" -ErrorAction SilentlyContinue | Where-Object { $_.Name -match "^(vio.*|netkvm|balloon|qemu.*|vbox.*|vm(hgfs|mouse|x_svga|ci|memctl|rawdsk|usbmouse)|xen.*)\.sys$" } | ForEach-Object { $_.Name }
Check "driver-files" ($drv -join " ")
$procs = Get-Process -ErrorAction SilentlyContinue
Check "processes" (($procs | Where-Object { $_.ProcessName -match "^(qemu-ga|vmtoolsd|vmwaretray|vmwareuser|VBoxService|VBoxTray|xenservice|prl_.*)$" } | ForEach-Object { $_.ProcessName }) -join " ")
Check "process-count" $(if (@($procs).Count -lt 50) { "$(@($procs).Count) processes" })

# ---- 5. time and user activity --------------------------------------------------------------
$os = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue
$up = if ($os) { (Get-Date) - $os.LastBootUpTime } else { [TimeSpan]::FromMilliseconds([uint32][Environment]::TickCount) }
Check "uptime" $(if ($up.TotalMinutes -lt 30) { "{0:N1} minutes since boot" -f $up.TotalMinutes })
if ($os) {
    $age = (Get-Date) - $os.InstallDate
    Check "install-age" $(if ($age.TotalDays -lt 14) { "installed {0:N1} days ago" -f $age.TotalDays })
}
$recent = @(Get-ChildItem -LiteralPath "$env:APPDATA\Microsoft\Windows\Recent" -File -ErrorAction SilentlyContinue).Count
Check "recent-files" $(if ($recent -lt 10) { "$recent recent items" })
$usb = @(Get-ChildItem -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Enum\USBSTOR" -ErrorAction SilentlyContinue).Count
Check "usb-storage-history" $(if ($usb -lt 1) { "no USBSTOR entries" })
$apps = @(Get-ChildItem "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall" -ErrorAction SilentlyContinue).Count
Check "installed-programs" $(if ($apps -lt 15) { "$apps uninstall entries" })
Check "user-name" $(if ($env:USERNAME -match "^(sandbox|malware|virus|sample|test|user|admin|administrator|john|currentuser|cuckoo|vmware|maltest|wdagutilityaccount)$") { $env:USERNAME })
# Setup's own DESKTOP-XXXXXXX / WIN-XXXXXXXXXXX names are what most real PCs keep; only sandbox words count.
Check "host-name" $(if ($env:COMPUTERNAME -match "SANDBOX|MALWARE|VIRUS|SAMPLE|CUCKOO|ANALYS") { $env:COMPUTERNAME })
$lines.Add("info host-name: $env:COMPUTERNAME")
$printers = @(Get-CimInstance Win32_Printer -ErrorAction SilentlyContinue | Where-Object { $_.Name -notmatch "Microsoft (Print to PDF|XPS)|Fax|OneNote" }).Count
Check "printers" $(if ($printers -lt 1) { "no physical printer" })

# ---- 6. facts, not tells --------------------------------------------------------------------
try {
    $lic = Get-CimInstance SoftwareLicensingProduct -Filter "PartialProductKey IS NOT NULL" -ErrorAction Stop |
        ForEach-Object { "$($_.Name): status $($_.LicenseStatus)" }
    $lines.Add("info licence: " + ($lic -join "; "))
} catch { $lines.Add("info licence: query failed") }
$lines.Add("info hardware: $logical logical CPUs, $ramGb GiB RAM, C: $cGb GiB, screen $($res.CurrentHorizontalResolution)x$($res.CurrentVerticalResolution), uptime {0:N1} min" -f $up.TotalMinutes)
$lines.Add("SUMMARY traced=$script:traced")
[IO.File]::WriteAllLines($out, $lines)
