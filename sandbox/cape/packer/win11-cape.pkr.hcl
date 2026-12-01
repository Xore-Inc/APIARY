# win11-cape.pkr.hcl
# Packer build: CAPE detonation golden image for KVM/QEMU (#315)
#
# Adapted directly from sandbox/windows/packer/win11-analysis.pkr.hcl --
# same PXE boot mechanism, same anti-detection hardware posture, same
# retry-worthy WinRM quirks. Differences from that file, and only these:
#   * vm_name/output: win11-cape, not win11-analysis
#   * provisioners: 01-hardening.ps1 (copied, see its own header) + a new
#     02-cape-agent.ps1 (32-bit Python + CAPE's agent.pyw, per CAPEv2's own
#     upstream docs, read directly off the real checkout on this host
#     rather than assumed) -- NOT the sandbox/windows-specific decoy-
#     content/chrome-history/persona-daemon/traffic-noise/vcredist/
#     loldrivers/detonation-orchestrator scripts, none of which apply to
#     CAPE's own, separate detonation architecture (CAPE's own cuckoo.py
#     drives the guest via agent.py, not this repo's run_sample.py)
#   * final cleanup: DNS pinned to 10.40.50.1 (virbr-cape's gateway),
#     not 10.10.10.1 (virbr-sandbox's)
#   * PXE boot files: reused IN PLACE from the existing prepared directory
#     at pxe_dir below, rather than a second copy -- see that variable's
#     own comment for why this is safe to share
#
# NEVER mount the ISO as a bootable CD-ROM and boot from it directly --
# see win11-analysis.pkr.hcl's own extensive PXE-vs-CD-boot comment
# (#288/#406) for the full account of why that path is structurally flaky
# (a keystroke race against "Press any key to boot from CD or DVD" that
# missed far more often than it hit across a full night of builds). The
# ISO is still attached (iso_url below) -- Windows Setup needs its install
# files from *somewhere* -- but the firmware never boots from it; PXE does
# that instead, exactly as win11-analysis.pkr.hcl already established.
#
# Build host requirements (already met on this host, which also builds
# win11-analysis.pkr.hcl):
#   /dev/kvm, qemu-system-x86_64, swtpm (TPM 2.0 emulation for Windows 11)
#   /usr/share/OVMF/OVMF_CODE_4M.fd + OVMF_VARS_4M.fd -- the non-secboot
#     pair this file's source block actually loads; deliberately not the
#     secboot pair win11-analysis.pkr.hcl's requirements list also names,
#     see the comment above the efi_firmware_* lines in the source block
#
# Usage: run build-with-retry.sh, not `packer build` directly (same
# WinRM-transport-error retry reasoning win11-analysis.pkr.hcl's own header
# gives, #194). The full procedure (ISO download and hash, the offline
# staging directory, the guest password file, PXE staging, activation on
# the domain's hardware (activate-golden.py),
# offline Defender pass, installing the result as the golden image) is
# docs/sandbox/cape/golden-image-rebuild.md.
# Output: $output_dir/win11-cape.qcow2 (~20-30 GB, ~1-2 h)
#
# The build VM has no internet (#4049): both QEMU user-mode networks run
# with restrict=on, so the guest reaches only QEMU's built-in DHCP/TFTP (the
# PXE chain) and the WinRM host forward. Everything the guest installs is
# downloaded and checked on the host first and uploaded from var.offline_dir.
# Windows activation (the evaluation's 90 days start there) is NOT done in
# this build: activation is bound to the hardware ID, and this VM's virtual
# hardware differs from the win11-cape domain's beyond tolerance (an image
# activated here came up "Notification, 0xC004F00F" under the domain).
# activate-golden.py activates the finished image afterwards on the
# domain's exact hardware, through the allow-list activation-proxy.py.
#
# The guest password is never in this repository: winrm_pass has no
# default, build-with-retry.sh reads it from a root-only file into
# PKR_VAR_winrm_pass, and autounattend.xml is rendered with templatefile()
# into the build's own CD (cd_content), not written next to this file.
#
# The ISO is not fetched here: a Microsoft Windows 11 Enterprise evaluation
# ISO from the Evaluation Center, downloaded and hashed on the host first
# (see the runbook). No licensed ISO is needed.

packer {
  required_plugins {
    qemu = {
      source  = "github.com/hashicorp/qemu"
      version = ">= 1.0.0"
    }
  }
}

variable "iso_path" {
  description = "Path to the Windows 11 Enterprise evaluation ISO"
  default     = "/var/dockge/sandbox/isos/Win11_26H2_Enterprise_Eval_x64_en-US.iso"
}

variable "iso_checksum" {
  description = <<-EOT
    Checksum of the Windows 11 evaluation ISO, as "sha256:<hex>": the
    hash recorded when the ISO was downloaded (the runbook's ISO step).
  EOT
  default     = "none"
}

variable "output_dir" {
  # NOT /var/dockge/sandbox/golden-images: that directory is a read-only
  # mount (#4047), and Packer's qemu builder refuses to run when
  # output_directory already exists ("It must not exist"). The build lands
  # in a fresh directory under the root-only build area; install-host.sh
  # --golden-only --golden-from installs it as the golden image afterwards.
  default = "/var/lib/apiary-cape-build/out"
}

variable "offline_dir" {
  # Host-side cache uploaded to C:/Windows/Temp/apiary-offline: the 32-bit
  # Python installer and the Pillow wheel, each checked on the host
  # (signature or index hash) before the build. See the runbook.
  default = "/var/lib/apiary-cape-build/offline"
}

variable "interception_ca" {
  # The HTTPS MITM mode's CA certificate (#4102 phase 3). Public part only: the
  # key stays on the host (netgw.py ca init). The golden image trusts it from
  # the first boot, so an intercepted analysis needs nothing injected at run time.
  default = "/etc/honeypot-sandbox/ca/ca.pem"
}

variable "qemu_binary" {
  # EL ships QEMU as /usr/libexec/qemu-kvm.
  default = "qemu-system-x86_64"
}

variable "efi_firmware_code" {
  # Non-secboot OVMF, see the comment in the source block. EL path:
  # /usr/share/edk2/ovmf/OVMF_CODE.fd (+ OVMF_VARS.fd).
  default = "/usr/share/OVMF/OVMF_CODE_4M.fd"
}

variable "efi_firmware_vars" {
  default = "/usr/share/OVMF/OVMF_VARS_4M.fd"
}

variable "vm_name" {
  default = "win11-cape"
}

variable "memory" {
  # Same as win11-analysis.pkr.hcl. #320's resource-coexistence decision
  # (host-wide KVM-detonation lock) means this and win11-sandbox's guest
  # never actually run detonations concurrently, so they can share the
  # same per-guest sizing without the host ever needing to serve both at
  # once.
  default = "16384"
}

variable "cpus" {
  default = "12"
}

variable "disk_size" {
  default = "90000" # 90 GB -- malware checks disk size
}

variable "winrm_user" {
  default = "analyst"
}

variable "winrm_pass" {
  # No default on purpose: the sandbox-only guest password comes from a
  # root-only file via PKR_VAR_winrm_pass (build-with-retry.sh).
  type      = string
  sensitive = true
}

# PXE staging directory. Reused IN PLACE from win11-analysis.pkr.hcl's own
# prepared output, not duplicated: ipxe.efi (compiled + self-signed),
# wimboot, and the BCD/BOOT.SDI/boot.wim extracted from the ISO have
# nothing win11-analysis-specific about them -- they are purely a function
# of the pinned ISO, which this build shares. Duplicating gigabytes of
# build artifacts for an identical PXE chain would be pure waste. If this
# ever needs to diverge (a different ISO, a different signing cert), copy
# sandbox/windows/packer/pxe/ wholesale and run prepare-pxe.sh fresh in the
# copy -- don't edit the shared one out from under win11-analysis's own
# builds.
variable "pxe_dir" {
  # A copy of sandbox/windows/packer/pxe prepared for THIS ISO (the paragraph
  # above: a different ISO means a separate copy). The runbook builds it
  # under the root-only build area with prepare-pxe.sh --no-secureboot.
  default = "/var/lib/apiary-cape-build/pxe"
}

source "qemu" "win11cape" {
  iso_url      = var.iso_path
  iso_checksum = var.iso_checksum

  output_directory = var.output_dir
  vm_name          = "${var.vm_name}.qcow2"
  disk_image       = false
  format           = "qcow2"

  machine_type   = "q35"
  memory         = var.memory
  cpus           = var.cpus
  disk_size      = var.disk_size
  disk_interface = "ide" # see win11-analysis.pkr.hcl's own comment: Windows
                          # 11 setup carries no virtio-blk driver, and AHCI
                          # reads as real hardware rather than a VM tell
  net_device = "e1000e"
  cpu_model  = "host"

  # Non-secboot OVMF, deliberate: this PXE chain was debugged under
  # non-secboot, and the one SECBOOT run attempted back then failed
  # differently (initial PXE fine, then a firmware boot-order fallthrough
  # to "No bootable option" -- the full account and the swap-back plan
  # live in win11-analysis.pkr.hcl's "Secure Boot OFF for now -- TEMPORARY"
  # comment block, #288/#419, above that file's own efi_firmware_* lines).
  # Revisit secure boot only once that reset is root-caused; the pair to
  # move to then is OVMF_CODE_4M.secboot.fd + OVMF_VARS_4M.ms.fd.
  efi_boot          = true
  efi_firmware_code = var.efi_firmware_code
  efi_firmware_vars = var.efi_firmware_vars

  vtpm            = true
  tpm_device_type = "tpm-tis"

  qemu_binary = var.qemu_binary

  # Rendered in memory: the committed autounattend.xml carries only the
  # analyst_password placeholder.
  cd_content = {
    "autounattend.xml" = templatefile("${path.root}/autounattend.xml", { analyst_password = var.winrm_pass })
  }
  cd_label = "cidata"

  communicator   = "winrm"
  winrm_username = var.winrm_user
  winrm_password = var.winrm_pass
  winrm_timeout  = "45m"
  winrm_use_ssl  = false
  winrm_insecure = true

  shutdown_command = "shutdown /s /t 10 /f /d p:4:1 /c \"Packer build complete\""
  shutdown_timeout = "30m"

  accelerator = "kvm"
  headless    = true

  # Own VNC port, distinct from win11-analysis's fixed 5999 -- both builds
  # must never run at once anyway (#320's shared KVM lock is a detonation-
  # time rule, not a build-time one, but two Packer builds sharing a VNC
  # port would still collide), but a distinct port removes the question
  # entirely rather than relying on that discipline.
  vnc_port_min = 5998
  vnc_port_max = 5998

  # PXE boot, not CD-ROM boot -- see this file's own header and
  # win11-analysis.pkr.hcl's #288/#406 comment for the full account of why.
  # Own QMP socket path so pxe/unplug-pxe-on-reset.sh (started separately,
  # pointed at this path) doesn't race win11-analysis's own build.
  qemuargs = [
    ["-qmp", "unix:/tmp/win11-cape-qmp.sock,server,nowait"],
    ["-device", "e1000e,netdev=pxenet0,bootindex=1,id=pxenet0dev"],
    # restrict=on (#4049): no route out of either network. QEMU still serves
    # its own DHCP and TFTP inside them, and the WinRM hostfwd is an
    # explicit forward restrict leaves on.
    # The WinRM forward listens on the host loopback only.
    ["-netdev", "user,id=pxenet0,net=10.0.4.0/24,dhcpstart=10.0.4.15,restrict=on,tftp=${var.pxe_dir},bootfile=ipxe.efi"],
    ["-device", "e1000e,netdev=user.0"],
    ["-netdev", "user,id=user.0,net=10.0.5.0/24,dhcpstart=10.0.5.15,restrict=on,hostfwd=tcp:127.0.0.1:{{ .SSHHostPort }}-:5985"],
  ]
}

build {
  name    = "win11-cape"
  sources = ["source.qemu.win11cape"]

  # Stage the CAPE agent for 02-cape-agent.ps1 to install. Destination is
  # Temp because it is the one directory guaranteed to exist before any
  # provisioner has run -- same convention win11-analysis.pkr.hcl's own
  # fakenet.ini staging step uses.
  provisioner "file" {
    source      = "agent/agent.py"
    destination = "C:/Windows/Temp/agent.py"
  }

  # Offline cache (#4049): the guest has no internet, so the installers
  # 02-cape-agent.ps1 needs come from the host.
  provisioner "file" {
    source      = "${var.offline_dir}/"
    destination = "C:/Windows/Temp/apiary-offline"
  }

  # Step 1: hardening + Chocolatey (copied from sandbox/windows, see its
  # own header for why reuse is correct here).
  provisioner "powershell" {
    script            = "scripts/01-hardening.ps1"
    elevated_user     = var.winrm_user
    elevated_password = var.winrm_pass
    timeout           = "30m"
  }

  # Step 2: settle the guest before installing tooling -- same cheap
  # insurance win11-analysis.pkr.hcl keeps against a pending reboot.
  provisioner "windows-restart" {
    restart_timeout = "30m"
  }

  # Step 3: 32-bit Python + CAPE's agent.pyw, per CAPEv2's own docs.
  provisioner "powershell" {
    script            = "scripts/02-cape-agent.ps1"
    elevated_user     = var.winrm_user
    elevated_password = var.winrm_pass
    # Only for the permanent Winlogon autologon at the end of the script.
    environment_vars = ["APIARY_ANALYST_PASSWORD=${var.winrm_pass}"]
    timeout          = "30m"
  }

  # Step 3b (#4102 phase 3): trust the sandbox's interception CA. Same effect
  # as install-ca-golden.py, which does it on an existing golden image.
  provisioner "file" {
    source      = var.interception_ca
    destination = "C:/Windows/Temp/apiary-interception-ca.pem"
  }
  provisioner "powershell" {
    inline = [
      "certutil -addstore -f Root C:\\Windows\\Temp\\apiary-interception-ca.pem | Out-Null",
      "$c = Get-ChildItem Cert:\\LocalMachine\\Root | Where-Object { $_.Subject -like '*APIARY Sandbox Interception CA*' }",
      "if (-not $c) { throw 'the interception CA is not in the machine Root store' }",
      "Write-Output ('interception CA trusted: ' + $c.Thumbprint)",
      "exit 0"
    ]
  }

  # Step 4: final cleanup -- same structure win11-analysis.pkr.hcl's own
  # step 7 uses (each native call forced back to $LASTEXITCODE=0, ending on
  # an explicit exit 0), for the exact reason that file's own comment
  # records (a single native-command exit code silently became a whole
  # provisioner's failure once already, deleting a multi-hour build's
  # entire output directory for no real reason).
  provisioner "powershell" {
    inline = [
      "Set-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Memory Management\\PrefetchParameters' -Name EnablePrefetcher -Value 3 -Type DWord -Force -ErrorAction SilentlyContinue",
      # DNS back to DHCP (#4049): on virbr-cape the lease from sbx-cape-dhcp
      # names INetSim (10.40.50.2) as the resolver, and the host answers no
      # DNS at all. The old static 10.40.50.1 pin predates that.
      "Get-NetAdapter | ForEach-Object { Set-DnsClientServerAddress -InterfaceIndex $_.ifIndex -ResetServerAddresses -ErrorAction SilentlyContinue }",
      "Get-EventLog -List | ForEach-Object { Clear-EventLog -LogName $_.Log -ErrorAction SilentlyContinue }",
      "wevtutil cl Microsoft-Windows-Sysmon/Operational 2>$null; $global:LASTEXITCODE = 0",
      "wevtutil cl Microsoft-Windows-PowerShell/Operational 2>$null; $global:LASTEXITCODE = 0",
      "Remove-Item -Recurse -Force C:\\Windows\\Temp\\* -ErrorAction SilentlyContinue",
      "Remove-Item -Recurse -Force C:\\Users\\analyst\\AppData\\Local\\Temp\\* -ErrorAction SilentlyContinue",
      "[System.IO.File]::WriteAllText('C:\\golden_image_build.txt', (Get-Date -Format 'yyyy-MM-dd HH:mm:ss UTC'))",
      "Write-Output 'CAPE golden image build complete'",
      "exit 0"
    ]
  }
}
