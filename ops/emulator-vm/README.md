# The emulator's containers run in a small VM

Some web emulators answer by running a short-lived container. The engine that runs
those containers lives in a small virtual machine on the sensor host, not on the
host itself.

| Part | What it is |
|---|---|
| Guest | the kernel of the host, and a read-only root file system made from the image `honeypot-tanner-sandbox`, pinned in `image.txt` |
| Storage | none is kept; everything writable is in memory, a restart is a clean start |
| Network | the VM has no network card |
| Engine socket | leaves the VM over vsock; `apiary-emulator-relay` offers it as `/run/apiary-emulator/engine/docker.sock`, which only the analysis service's user may open and only its container mounts; the guest turns every other caller away |
| Limits | engine and containers 4 CPUs and 3 GiB; the whole VM 8 CPUs and 8 GiB of the host, in practice at most about 6.5 GiB |

`emulator-vm.py` builds, starts, stops and checks it; `units/` are its systemd units.

| Unit | Does |
|---|---|
| `apiary-emulator-vm.service` | starts the VM at boot; rebuilds the boot files first if the pin or the host kernel changed |
| `apiary-emulator-relay.socket`, `.service` | pass the socket on, as an unprivileged user |
| `apiary-emulator-check.timer` | runs one container a minute; restarts the VM after three failures in a row, at once if it is gone; a failing check raises an alarm ([ops/alarms](../alarms/README.md)) |

## Install or update

```bash
sudo ops/emulator-vm/install.sh
```

For a new image take the digest of `tanner-sandbox` from the `image-digests`
artifact of a `main` Containers run ([CI-CD.md](../../docs/CI-CD.md)), put it in
`image.txt`, merge, run the installer again. Do this with every re-pin of the
images of the `tanner` stack. The kernel follows the host: the next start after a
host update rebuilds the boot files. If that fails, the VM starts with the previous
ones and the check raises its alarm. A start takes about ten seconds; requests in
that time get an answer without the container's output.

## Look and restart

```bash
systemctl status apiary-emulator-vm apiary-emulator-relay apiary-emulator-check.timer
sudo tail /var/log/libvirt/qemu/emulator-vm-console.log
sudo systemctl restart apiary-emulator-vm
```

A second instance next to the running one, for a comparison: set
`EMULATOR_VM_NAME`, `EMULATOR_VM_CID`, `EMULATOR_VM_SOCKET` and
`EMULATOR_VM_IMAGE` and run `emulator-vm.py start`.

## Way back

`git revert` the pin and install again. The previous image stays in the registry.
