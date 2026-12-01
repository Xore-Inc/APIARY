// win11-sandbox.pkr.hcl: the golden image of the Windows sandbox route
// (#3018, #3840, #4182). Offline build, same safety model as
// sandbox/cape/packer/win11-cape.pkr.hcl (docs/sandbox/windows/golden-image-rebuild.md):
//   * both QEMU user networks run with restrict=on: the guest gets QEMU's
//     DHCP/TFTP (the PXE chain) and nothing else; Packer reaches WinRM through
//     a host forward on 127.0.0.1;
//   * everything installed comes from the offline CD (fetch-offline-cache.sh,
//     hash/OpenPGP-checked on the host, Authenticode-checked in the guest) and
//     the Office image (second CD);
//   * the identity is the generated persona (sandbox/realism/generate_persona.py):
//     the build account IS the persona user, so HKCU writes land in its hive;
//   * the guest password comes from a root-only file (build-sandbox.sh), the
//     Office key from the licence file, uploaded and deleted by 05-; neither is
//     ever printed (sensitive variables, file uploads, no inline scripts with them).
// Hardware here mirrors the libvirt domain (win11-sandbox-kvm.xml): q35, OVMF,
// TPM, SATA disk, e1000e NIC.

packer {
  required_plugins {
    qemu = {
      source  = "github.com/hashicorp/qemu"
      version = ">= 1.0.0"
    }
  }
}

variable "iso_path" { default = "/var/dockge/sandbox/isos/Win11_26H2_Enterprise_Eval_x64_en-US.iso" }
variable "iso_checksum" { default = "none" }
variable "image_name" { default = "Windows 11 Enterprise Evaluation" }
variable "build_root" { default = "/var/lib/apiary-winsbx-build" }
variable "office_img" { default = "/var/dockge/sandbox/isos/HomeBusiness2019Retail.img" }
variable "persona_dir" { default = "/var/lib/apiary-winsbx-build/persona" }
variable "interception_ca" { default = "/etc/honeypot-sandbox/ca/ca.pem" }
variable "qemu_binary" { default = "qemu-system-x86_64" }
variable "efi_firmware_code" { default = "/usr/share/OVMF/OVMF_CODE_4M.fd" }
variable "efi_firmware_vars" { default = "/usr/share/OVMF/OVMF_VARS_4M.fd" }
variable "vm_name" { default = "win11-sandbox" }
variable "memory" { default = "12288" }
variable "cpus" { default = "8" }
variable "disk_size" { default = "120000" } // 120 GB, thin: malware checks the disk size
variable "guest_user" { type = string }
variable "display_name" { type = string }
variable "organisation" { type = string }
variable "hostname" { type = string }
variable "timezone" { type = string }
variable "title" { type = string }
variable "guest_password" {
  type      = string
  sensitive = true
}

source "qemu" "win11sandbox" {
  iso_url          = var.iso_path
  iso_checksum     = var.iso_checksum
  output_directory = "${var.build_root}/out"
  vm_name          = "${var.vm_name}.qcow2"
  disk_image       = false
  format           = "qcow2"
  machine_type     = "q35"
  memory           = var.memory
  cpus             = var.cpus
  disk_size        = var.disk_size
  disk_interface   = "ide" // the guest sees the ICH9 AHCI (SATA) controller, like the domain
  net_device       = "e1000e"
  cpu_model        = "host"
  efi_boot          = true
  efi_firmware_code = var.efi_firmware_code
  efi_firmware_vars = var.efi_firmware_vars
  vtpm              = true
  tpm_device_type   = "tpm-tis"
  qemu_binary       = var.qemu_binary
  cd_content = {
    "autounattend.xml" = templatefile("${path.root}/autounattend-sandbox.xml", {
      guest_password = var.guest_password, guest_user = var.guest_user, display_name = var.display_name,
      organisation = var.organisation, hostname = var.hostname, timezone = var.timezone, title = var.title
    })
  }
  cd_label       = "cidata"
  communicator   = "winrm"
  winrm_username = var.guest_user
  winrm_password = var.guest_password
  winrm_timeout  = "60m"
  winrm_use_ssl  = false
  winrm_insecure = true
  // Last commands of the build: WinRM off for good, firewall back on, remote
  // admin token filtering back to the default, then shut down.
  shutdown_command = "powershell -NoProfile -Command \"Set-Service WinRM -StartupType Disabled; Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled True; Remove-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' LocalAccountTokenFilterPolicy -ErrorAction SilentlyContinue; shutdown /s /t 10 /f /d p:4:1\""
  shutdown_timeout = "30m"
  accelerator  = "kvm"
  headless     = true
  vnc_port_min = 5997
  vnc_port_max = 5997
  qemuargs = [
    ["-qmp", "unix:/tmp/win11-sandbox-qmp.sock,server,nowait"],
    ["-device", "e1000e,netdev=pxenet0,bootindex=1,id=pxenet0dev"],
    ["-netdev", "user,id=pxenet0,net=10.0.6.0/24,dhcpstart=10.0.6.15,restrict=on,tftp=${var.build_root}/pxe,bootfile=ipxe.efi"],
    ["-device", "e1000e,netdev=user.0"],
    ["-netdev", "user,id=user.0,net=10.0.7.0/24,dhcpstart=10.0.7.15,restrict=on,hostfwd=tcp:127.0.0.1:{{ .SSHHostPort }}-:5985"],
    ["-drive", "file=${var.build_root}/offline.iso,media=cdrom,readonly=on,if=none,id=offcd"],
    ["-device", "ide-cd,drive=offcd,bus=ide.3"],
    ["-drive", "file=${var.office_img},media=cdrom,readonly=on,if=none,id=officecd,format=raw"],
    ["-device", "ide-cd,drive=officecd,bus=ide.4"],
  ]
}

build {
  name    = "win11-sandbox"
  sources = ["source.qemu.win11sandbox"]

  provisioner "powershell" {
    script            = "../../cape/packer/scripts/01-hardening.ps1"
    elevated_user     = var.guest_user
    elevated_password = var.guest_password
    timeout           = "30m"
  }
  provisioner "windows-restart" { restart_timeout = "30m" }

  provisioner "file" {
    source      = "${var.build_root}/keys/"
    destination = "C:/Windows/Temp/apiary-keys"
  }
  provisioner "powershell" {
    script            = "scripts/05-offline-software.ps1"
    elevated_user     = var.guest_user
    elevated_password = var.guest_password
    timeout           = "120m"
  }
  provisioner "windows-restart" { restart_timeout = "30m" }

  provisioner "file" {
    source      = var.interception_ca
    destination = "C:/Windows/Temp/apiary-interception-ca.pem"
  }
  provisioner "powershell" {
    inline = [
      "certutil -addstore -f Root C:\\Windows\\Temp\\apiary-interception-ca.pem | Out-Null",
      "Remove-Item C:\\Windows\\Temp\\apiary-interception-ca.pem -Force",
      "exit 0"
    ]
  }

  provisioner "file" {
    source      = "${var.persona_dir}/"
    destination = "C:/Windows/Temp/persona"
  }
  provisioner "powershell" {
    script            = "scripts/20-decoy-realism.ps1"
    elevated_user     = var.guest_user
    elevated_password = var.guest_password
    timeout           = "90m"
  }
  provisioner "powershell" {
    script            = "scripts/11-detonation-orchestrator.ps1"
    elevated_user     = var.guest_user
    elevated_password = var.guest_password
    environment_vars  = ["APIARY_GUEST_USER=${var.guest_user}"]
    timeout           = "10m"
  }
  provisioner "powershell" {
    script            = "scripts/21-vm-artifact-cleanup.ps1"
    elevated_user     = var.guest_user
    elevated_password = var.guest_password
    environment_vars  = ["APIARY_GUEST_USER=${var.guest_user}", "APIARY_GUEST_PASSWORD=${var.guest_password}"]
    timeout           = "10m"
  }
}
