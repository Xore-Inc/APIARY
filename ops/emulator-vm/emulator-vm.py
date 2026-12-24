#!/usr/bin/python3 -I
"""The small VM that runs the web emulator's containers (README.md).

    emulator-vm.py build    build the boot files if the image or the kernel changed
    emulator-vm.py start    build, start the VM, wait until the engine answers
    emulator-vm.py stop     stop the VM
    emulator-vm.py check    run one container through the socket; restart the VM after 3 failures,
                            at once if it is gone
    emulator-vm.py relay    socket-activated: unix socket -> vsock (unprivileged)

EMULATOR_VM_NAME, _CID, _SOCKET and _IMAGE override the defaults for a second
instance next to the running one.
"""

import errno
import http.client
import json
import os
import pathlib
import random
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from xml.sax.saxutils import escape

NAME = os.environ.get("EMULATOR_VM_NAME", "emulator-vm")
CID = int(os.environ.get("EMULATOR_VM_CID", "4242"))
SOCKET = os.environ.get("EMULATOR_VM_SOCKET", "/run/apiary-emulator/engine/docker.sock")
IMAGE_FILE = pathlib.Path("/etc/apiary/emulator-vm-image.txt")
ROOT = pathlib.Path("/var/lib/apiary-emulator-vm") / NAME
VSOCK_PORT = 2375
GIB = 1024**3
# What the whole VM may take from the host.
HOST_MEMORY = 8 * GIB
HOST_CPUS = 8
FAILURES_BEFORE_RESTART = 3
FIRST_MODULES = ("virtio_blk", "erofs")
MODULES = FIRST_MODULES + (
    "overlay",
    "bridge",
    "veth",
    "dummy",
    "vmw_vsock_virtio_transport",
)


def log(text: str) -> None:
    print(text, flush=True)


def run(*args: str, **kwargs) -> subprocess.CompletedProcess:
    return subprocess.run(args, check=True, **kwargs)


def output(*args: str) -> str:
    return run(*args, stdout=subprocess.PIPE, text=True).stdout.strip()


# --- boot files -------------------------------------------------------------


def image_reference() -> str:
    if override := os.environ.get("EMULATOR_VM_IMAGE"):
        return override
    lines = [line.split("#")[0].strip() for line in IMAGE_FILE.read_text().splitlines()]
    reference = next(line for line in lines if line)
    if "@sha256:" not in reference:
        raise SystemExit(f"{IMAGE_FILE} does not pin a digest: {reference}")
    return reference


def module_files(kernel: str) -> list[pathlib.Path]:
    files: list[pathlib.Path] = []
    for module in MODULES:
        for line in output("modprobe", "-S", kernel, "--show-depends", module).splitlines():
            if line.startswith("insmod "):
                path = pathlib.Path(line.split()[1])
                if path not in files:
                    files.append(path)
    return files


def build_initramfs(tree: pathlib.Path, kernel: str, target: pathlib.Path) -> None:
    """busybox and its loader from the image, the kernel modules of the host."""
    with tempfile.TemporaryDirectory(dir=target.parent) as tmp:
        top = pathlib.Path(tmp)
        for name in ("bin", "lib", "dev", "proc", "sys", "root", "modules"):
            (top / name).mkdir()
        shutil.copy2(tree / "bin/busybox", top / "bin/busybox")
        shutil.copy2(tree / "lib/ld-musl-x86_64.so.1", top / "lib/ld-musl-x86_64.so.1")
        shutil.copy2(tree / "usr/local/share/tanner-sandbox/initramfs-init", top / "init")
        order = []
        for path in module_files(kernel):
            name = path.name.removesuffix(".xz")
            with (top / "modules" / name).open("wb") as out:
                run("xz", "-dc", str(path), stdout=out)
            order.append(name)
        (top / "modules/order").write_text("\n".join(order) + "\n")
        # As the running kernel holds it; the file in /etc may be a newer format.
        policy = pathlib.Path("/sys/fs/selinux/policy")
        if policy.exists():
            (top / "policy").write_bytes(policy.read_bytes())
        with target.open("wb") as out:
            run(
                "sh",
                "-c",
                "find . -print0 | cpio --null --quiet -o -H newc -R 0:0 | gzip -1",
                cwd=top,
                stdout=out,
            )


def wanted() -> dict[str, str]:
    return {"image": image_reference(), "kernel": os.uname().release}


def up_to_date() -> bool:
    stamp_file = ROOT / "built.json"
    return stamp_file.exists() and json.loads(stamp_file.read_text()) == wanted()


def build() -> None:
    if up_to_date():
        return
    stamp = wanted()
    kernel = stamp["kernel"]
    log(f"building the boot files for {stamp}")
    ROOT.mkdir(parents=True, exist_ok=True)
    if (
        subprocess.run(
            ["docker", "image", "inspect", stamp["image"]], capture_output=True
        ).returncode
        != 0
    ):
        run("docker", "pull", "--quiet", stamp["image"])
    with tempfile.TemporaryDirectory(dir=ROOT) as tmp:
        work = pathlib.Path(tmp)
        tree = work / "tree"
        tree.mkdir()
        container = output("docker", "create", "--network", "none", stamp["image"])
        try:
            run(
                "sh",
                "-c",
                'docker export "$1" | tar -C "$2" -xf - --numeric-owner',
                "sh",
                container,
                str(tree),
            )
        finally:
            run("docker", "rm", container, stdout=subprocess.DEVNULL)
        (tree / "var/lib/docker").mkdir(parents=True, exist_ok=True)
        # What the engine copies into its containers.
        (tree / "etc/resolv.conf").write_text("nameserver 127.0.0.11\noptions ndots:0\n")
        build_initramfs(tree, kernel, work / "initramfs")
        run("mkfs.erofs", "--quiet", str(work / "root.erofs"), str(tree))
        shutil.copyfile(f"/boot/vmlinuz-{kernel}", work / "vmlinuz")
        for name in ("root.erofs", "initramfs", "vmlinuz"):
            os.chmod(work / name, 0o600)
            os.replace(work / name, ROOT / name)
    subprocess.run(["restorecon", "-R", str(ROOT)], check=False)
    (ROOT / "built.json").write_text(json.dumps(stamp))


# --- the VM -----------------------------------------------------------------


def host_memory_kib() -> int:
    for line in pathlib.Path("/proc/meminfo").read_text().splitlines():
        if line.startswith("MemTotal:"):
            return int(line.split()[1])
    raise SystemExit("no MemTotal")


def domain_xml() -> str:
    cpus = os.cpu_count() or 2
    cmdline = pathlib.Path("/proc/cmdline").read_text().strip()
    # Nominal size. HOST_MEMORY and HOST_CPUS are what it can really take; the
    # engine inside gets less still.
    memory = host_memory_kib() // 1024 + 2246
    return f"""<domain type='kvm'>
  <name>{escape(NAME)}</name>
  <memory unit='MiB'>{memory}</memory>
  <memtune>
    <hard_limit unit='bytes'>{HOST_MEMORY}</hard_limit>
    <swap_hard_limit unit='bytes'>{HOST_MEMORY}</swap_hard_limit>
  </memtune>
  <vcpu placement='static'>{cpus}</vcpu>
  <cputune>
    <shares>512</shares>
    <global_period>100000</global_period>
    <global_quota>{HOST_CPUS * 100000}</global_quota>
  </cputune>
  <sysinfo type='smbios'/>
  <os>
    <type arch='x86_64' machine='q35'>hvm</type>
    <kernel>{ROOT}/vmlinuz</kernel>
    <initrd>{ROOT}/initramfs</initrd>
    <cmdline>{escape(cmdline)}</cmdline>
    <smbios mode='host'/>
  </os>
  <features><acpi/><apic/></features>
  <cpu mode='host-passthrough' check='none' migratable='off'>
    <topology sockets='1' dies='1' cores='{cpus // 2}' threads='2'/>
    <cache mode='passthrough'/>
    <feature policy='disable' name='hypervisor'/>
    <feature policy='disable' name='vmx'/>
  </cpu>
  <on_poweroff>destroy</on_poweroff>
  <on_reboot>restart</on_reboot>
  <on_crash>restart</on_crash>
  <devices>
    <disk type='file' device='disk'>
      <driver name='qemu' type='raw'/>
      <source file='{ROOT}/root.erofs'/>
      <target dev='vda' bus='virtio'/>
      <readonly/>
    </disk>
    <controller type='usb' model='none'/>
    <serial type='file'>
      <source path='/var/log/libvirt/qemu/{NAME}-console.log' append='off'/>
      <target port='0'/>
    </serial>
    <vsock model='virtio'><cid auto='no' address='{CID}'/></vsock>
    <memballoon model='none'/>
    <rng model='virtio'><backend model='random'>/dev/urandom</backend></rng>
  </devices>
</domain>
"""


def domain_running() -> bool:
    result = subprocess.run(
        ["virsh", "domstate", NAME], capture_output=True, text=True, check=False
    )
    return result.stdout.strip() == "running"


def start() -> None:
    try:
        build()
    except (OSError, subprocess.CalledProcessError) as error:
        if not (ROOT / "built.json").exists():
            raise
        # The previous boot files still work; `check` fails until they are new.
        log(f"could not build the boot files, using the previous ones: {error}")
    if not domain_running():
        with tempfile.NamedTemporaryFile("w", suffix=".xml") as xml:
            xml.write(domain_xml())
            xml.flush()
            # Transient: nothing starts it except this unit.
            run("virsh", "--quiet", "create", xml.name)
    started = time.monotonic()
    while True:
        try:
            with vsock() as probe:
                probe.sendall(b"GET /_ping HTTP/1.0\r\n\r\n")
                if b" 200 " in probe.recv(200):
                    break
        except OSError:
            pass
        if time.monotonic() - started > 120:
            stop()
            raise SystemExit("the engine did not answer within 120 s")
        time.sleep(0.5)
    log(f"{NAME} answers after {time.monotonic() - started:.1f} s")


def stop() -> None:
    # Nothing in it is kept, so there is nothing to shut down.
    if domain_running():
        run("virsh", "--quiet", "destroy", NAME)


# --- check ------------------------------------------------------------------


class UnixConnection(http.client.HTTPConnection):
    def connect(self) -> None:
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(SOCKET)


def api(method: str, path: str, body: dict | None = None) -> bytes:
    connection = UnixConnection("engine", timeout=20)
    try:
        connection.request(
            method,
            path,
            json.dumps(body) if body is not None else None,
            {"Content-Type": "application/json"},
        )
        answer = connection.getresponse()
        data = answer.read()
        if answer.status >= 400:
            raise OSError(f"{method} {path}: {answer.status} {data[:200]!r}")
        return data
    finally:
        connection.close()


def container_runs() -> bool:
    token = os.urandom(8).hex()
    created = api(
        "POST",
        "/containers/create",
        {"Image": "tanner-sandbox:latest", "Cmd": ["echo", token]},
    )
    container = json.loads(created)["Id"]
    try:
        api("POST", f"/containers/{container}/start")
        api("POST", f"/containers/{container}/wait")
        return token.encode() in api("GET", f"/containers/{container}/logs?stdout=1")
    finally:
        api("DELETE", f"/containers/{container}?force=1")


def starting() -> bool:
    """A start or rebuild is under way; if it fails, the next check does too."""
    state = output("systemctl", "show", "-P", "SubState", "apiary-emulator-vm.service")
    return state in {"start", "stop"}


def check() -> None:
    if starting():
        log("the VM is starting, no check")
        return
    counter = pathlib.Path(os.environ.get("STATE_DIRECTORY", ROOT)) / "failures"
    try:
        if container_runs():
            counter.write_text("0")
            if not up_to_date():
                raise SystemExit("the boot files are older than the kernel or the pin")
            return
        problem = "a container gave no output"
    except (OSError, http.client.HTTPException, ValueError, KeyError) as error:
        problem = str(error)
    failures = int(counter.read_text() or 0) + 1 if counter.exists() else 1
    log(f"check failed ({failures} in a row): {problem}")
    if failures >= FAILURES_BEFORE_RESTART or not domain_running():
        counter.write_text("0")
        log("restarting the VM")
        run("systemctl", "restart", "apiary-emulator-vm.service")
        raise SystemExit(1)
    counter.write_text(str(failures))
    raise SystemExit(1)


# --- relay ------------------------------------------------------------------


def bind_low_port(connection: socket.socket) -> None:
    """The guest answers only a port below 1024, which takes a capability."""
    ports = list(range(512, 1024))
    random.shuffle(ports)
    for port in ports:
        try:
            connection.bind((socket.VMADDR_CID_ANY, port))
            return
        except OSError as error:
            if error.errno != errno.EADDRINUSE:
                raise
    raise OSError(errno.EADDRINUSE, "no free port below 1024")


def vsock() -> socket.socket:
    connection = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)
    connection.settimeout(10)
    try:
        bind_low_port(connection)
        connection.connect((CID, VSOCK_PORT))
    except OSError:
        connection.close()
        raise
    return connection


def pump(source: socket.socket, target: socket.socket) -> None:
    try:
        while data := source.recv(65536):
            target.sendall(data)
    except OSError:
        pass
    try:
        target.shutdown(socket.SHUT_WR)
    except OSError:
        pass


def serve(client: socket.socket, slots: threading.Semaphore) -> None:
    try:
        with client:
            try:
                guest = vsock()
            except OSError as error:
                log(f"the VM does not answer: {error}")
                return
            with guest:
                guest.settimeout(None)
                back = threading.Thread(target=pump, args=(guest, client), daemon=True)
                back.start()
                pump(client, guest)
                back.join()
    finally:
        slots.release()


def relay() -> None:
    if os.environ.get("LISTEN_FDS") != "1":
        raise SystemExit("relay is started by its systemd socket")
    listener = socket.socket(fileno=3)
    listener.setblocking(True)
    slots = threading.Semaphore(256)
    while True:
        slots.acquire()
        client, _ = listener.accept()
        threading.Thread(target=serve, args=(client, slots), daemon=True).start()


COMMANDS = {
    "build": build,
    "start": start,
    "stop": stop,
    "check": check,
    "relay": relay,
}

if __name__ == "__main__":
    if len(sys.argv) != 2 or sys.argv[1] not in COMMANDS:
        raise SystemExit(__doc__)
    COMMANDS[sys.argv[1]]()
