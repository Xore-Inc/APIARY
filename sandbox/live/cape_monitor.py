#!/usr/bin/env python3
"""CAPE's behaviour while its analysis runs (#4370): the live feed's processes,
files, registry, connections, DNS and other notable calls of a CAPE task.

CAPE's monitor (capemon) runs inside every process of the sample's tree and
sends each hooked API call to CAPE's result server on this host, which appends
the raw BSON stream to `storage/analyses/<task>/logs/<pid>.bson` as it arrives.
CAPE itself reads those files only when the analysis is over. This module
follows them while they grow and turns the calls that matter into the same
events the Windows guest's Sysmon channel produces (proc, proc_exit, file, reg,
gnet, gdns, gsys), so the workspace shows a CAPE run the way it shows the
Windows sandbox. `files.json` (one JSON line per file the monitor uploads:
dropped files, process dumps, CAPE payloads) becomes file events with their
SHA-256.

Everything in these files comes from the guest and is untrusted: the reader is
a bounded BSON parser of its own (stdlib only, no `bson` package), with a size
cap per message and per read, a nesting limit, only the BSON types capemon
uses, and per-file and per-feed caps on what is kept. A file that breaks the
framing is given up (and said so in a note); it never blocks the other files.
Nothing here writes anywhere or talks to the guest.

Times. capemon stamps each call with milliseconds since its process started
(`t`) and the process start with the guest's FILETIME, but the guest's clock is
not this host's. The offset is measured from the files themselves: after a
read reaches the end of a file, that file's last write (its mtime, this host's
clock) is when its last message arrived, so `mtime - guest time of that message`
is an upper bound of the offset; the smallest bound seen is used. Every event
also carries the guest's own time in `data`.
"""

from __future__ import annotations

import json
import os
import re
import stat
import struct
import time
from pathlib import Path

MAX_DOC = 1 << 20  # one message; capemon's own cap is 20 MiB, larger ones are skipped unread
MAX_FRAME = 32 << 20  # a length field above this is a broken stream, not a big message
READ_BUDGET = 4 << 20  # bytes read from all files in one poll
FILE_READ = 1 << 20  # bytes read from one file in one poll
MAX_FILES = 512  # processes followed in one task
MAX_DEPTH = 4
MAX_ARGS = 64
MAX_VALUE = 4096
MAX_SEEN = 50_000  # de-duplication keys kept per feed
MAX_FILES_JSON_LINE = 64 * 1024
# #4429: the uploaded copies a files.json line can name, under the task directory.
UPLOADED_COPY = re.compile(r"(?:files|CAPE)/[0-9a-f]{64}")
LOG_NAME = re.compile(r"^(\d{1,7})\.bson$")
WINDOWS_EPOCH = 11644473600
SELF_HANDLES = {-1, 0xFFFFFFFF, 0xFFFFFFFFFFFFFFFF}

# NtCreateFile CreateDisposition: SUPERSEDE, CREATE, OVERWRITE, OVERWRITE_IF write a
# file whatever was there; OPEN_IF only when it did not exist.
DISPOSITION_WRITES = {0, 2, 4, 5}
QUIET_DEVICES = (
    "\\device\\condrv",
    "\\device\\null",
    "\\device\\namedpipe",
    "\\device\\afd",
    "\\device\\cng",
    "\\device\\ksecdd",
    "\\device\\deviceapi",
    "\\device\\mountpointmanager",
    "\\??\\pipe\\",
    "\\\\.\\pipe\\",
    "\\??\\nul",
    "\\??\\con",
)
REG_SET = {
    "NtSetValueKey",
    "RegSetValueExA",
    "RegSetValueExW",
    "RegSetKeyValueA",
    "RegSetKeyValueW",
}
REG_CREATE = {
    "NtCreateKey",
    "NtCreateKeyTransacted",
    "RegCreateKeyExA",
    "RegCreateKeyExW",
    "RegCreateKeyA",
    "RegCreateKeyW",
}
REG_DELETE_KEY = {
    "NtDeleteKey",
    "RegDeleteKeyA",
    "RegDeleteKeyW",
    "RegDeleteKeyExA",
    "RegDeleteKeyExW",
    "RegDeleteTreeA",
    "RegDeleteTreeW",
}
REG_DELETE_VALUE = {"NtDeleteValueKey", "RegDeleteValueA", "RegDeleteValueW"}
FILE_DELETE = {"NtDeleteFile", "DeleteFileA", "DeleteFileW"}
FILE_MOVE = {
    "MoveFileWithProgressW",
    "MoveFileWithProgressTransactedW",
    "MoveFileExA",
    "MoveFileExW",
    "MoveFileA",
    "MoveFileW",
}
FILE_COPY = {"CopyFileA", "CopyFileW", "CopyFileExA", "CopyFileExW"}
CONNECT = {"connect", "WSAConnect", "ConnectEx", "WSAConnectByNameW"}
SEND_TO = {"sendto", "WSASendTo"}
HTTP_CONNECT = {"InternetConnectA", "InternetConnectW", "WinHttpConnect"}
URL_OPEN = {
    "InternetOpenUrlA",
    "InternetOpenUrlW",
    "URLDownloadToFileW",
    "URLDownloadToFileA",
    "URLDownloadToCacheFileW",
    "HttpOpenRequestA",
    "HttpOpenRequestW",
    "WinHttpOpenRequest",
}
DNS = {
    "getaddrinfo",
    "GetAddrInfoW",
    "GetAddrInfoExW",
    "GetAddrInfoExA",
    "DnsQuery_A",
    "DnsQuery_W",
    "DnsQuery_UTF8",
    "DnsQueryEx",
    "gethostbyname",
}
PROCESS_CREATE = {
    "CreateProcessInternalW",
    "CreateProcessW",
    "CreateProcessA",
    "NtCreateUserProcess",
    "NtCreateProcess",
    "NtCreateProcessEx",
    "CreateProcessAsUserW",
    "CreateProcessWithTokenW",
    "CreateProcessWithLogonW",
}
REMOTE = {
    "NtWriteVirtualMemory": "Writes another process's memory",
    "WriteProcessMemory": "Writes another process's memory",
    "NtCreateThreadEx": "Starts a thread in another process",
    "CreateRemoteThread": "Starts a thread in another process",
    "CreateRemoteThreadEx": "Starts a thread in another process",
    "RtlCreateUserThread": "Starts a thread in another process",
    "NtQueueApcThread": "Queues an APC in another process",
    "NtQueueApcThreadEx": "Queues an APC in another process",
    "NtSetContextThread": "Changes a thread's context in another process",
    "NtMapViewOfSection": "Maps a section into another process",
    "NtMapViewOfSectionEx": "Maps a section into another process",
}
NOTABLE = {
    "ShellExecuteExW": "ShellExecute",
    "ShellExecuteExA": "ShellExecute",
    "WinExec": "WinExec",
    "CreateServiceA": "Creates a service",
    "CreateServiceW": "Creates a service",
    "StartServiceA": "Starts a service",
    "StartServiceW": "Starts a service",
    "ControlService": "Controls a service",
    "DeleteService": "Deletes a service",
    "NtCreateMutant": "Creates a mutex",
    "CreateMutexA": "Creates a mutex",
    "CreateMutexW": "Creates a mutex",
    "SetWindowsHookExA": "Installs a Windows hook",
    "SetWindowsHookExW": "Installs a Windows hook",
    "LdrLoadDll": "Loads a DLL",
    "IsDebuggerPresent": "Asks whether a debugger is attached",
    "CheckRemoteDebuggerPresent": "Asks whether a debugger is attached",
    "NtLoadDriver": "Loads a driver",
    "CryptEncrypt": "Encrypts data (CryptoAPI)",
    "CryptDecrypt": "Decrypts data (CryptoAPI)",
    "NetUserAdd": "Adds a user account",
    "NetLocalGroupAddMembers": "Adds a local group member",
    "ExitWindowsEx": "Asks Windows to shut down or log off",
    "NtShutdownSystem": "Shuts the system down",
}
NOTABLE_TARGET = (
    "ServiceName",
    "BinaryPathName",
    "MutexName",
    "FileName",
    "FilePath",
    "Parameters",
    "CmdLine",
    "HookIdentifier",
    "DriverServiceName",
    "username",
    "UserName",
)


def clean(value, limit: int = MAX_VALUE) -> str:
    """Text for the feed: guest bytes decoded leniently, control characters out, bounded."""
    if isinstance(value, (bytes, bytearray)):
        value = bytes(value[: limit * 4]).decode("utf-8", "replace")
    elif not isinstance(value, str):
        value = "" if value is None else str(value)
    value = "".join(ch if ch >= " " or ch in "\t" else " " for ch in value[: limit * 2])
    return value[:limit]


def text_or_hex(value) -> str:
    """Guest bytes as text when they read as text (most characters printable), else as hex."""
    if not isinstance(value, (bytes, bytearray)):
        return clean(value)
    raw = bytes(value[:MAX_VALUE])
    text = raw.decode("utf-8", "replace")
    readable = sum(1 for ch in text if ch.isprintable() or ch in "\r\n\t")
    if not text or readable >= 0.9 * len(text):
        return clean(text)
    return "hex:" + raw[:1024].hex()


def num(value, default=None):
    return value if isinstance(value, int) and not isinstance(value, bool) else default


# --- BSON, the subset capemon writes -------------------------------------------------------


class BsonError(ValueError):
    pass


def _cstring(buf: bytes, pos: int, end: int) -> tuple[str, int]:
    zero = buf.find(b"\0", pos, end)
    if zero < 0:
        raise BsonError("unterminated name")
    return buf[pos:zero].decode("utf-8", "replace")[:256], zero + 1


def decode_doc(buf: bytes, pos: int = 0, end: int | None = None, depth: int = 0) -> dict:
    """One BSON document at `pos` (its own length prefix included); bounded and strict."""
    end = len(buf) if end is None else end
    if depth > MAX_DEPTH:
        raise BsonError("nested too deep")
    if pos + 5 > end:
        raise BsonError("short document")
    size = struct.unpack_from("<i", buf, pos)[0]
    if size < 5 or pos + size > end or buf[pos + size - 1] != 0:
        raise BsonError("bad document length")
    stop = pos + size - 1
    pos += 4
    out: dict = {}
    while pos < stop:
        kind = buf[pos]
        name, pos = _cstring(buf, pos + 1, stop)
        if kind == 0x01:  # double
            if pos + 8 > stop:
                raise BsonError("short double")
            value = struct.unpack_from("<d", buf, pos)[0]
            pos += 8
        elif kind == 0x02:  # string
            if pos + 4 > stop:
                raise BsonError("short string")
            n = struct.unpack_from("<i", buf, pos)[0]
            if n < 1 or pos + 4 + n > stop + 1:
                raise BsonError("bad string length")
            value = buf[pos + 4 : pos + 3 + n].decode("utf-8", "replace")
            pos += 4 + n
        elif kind in (0x03, 0x04):  # document, array
            if pos + 4 > stop:
                raise BsonError("short sub-document")
            n = struct.unpack_from("<i", buf, pos)[0]
            if n < 5 or pos + n > stop:
                raise BsonError("bad sub-document length")
            inner = decode_doc(buf, pos, pos + n, depth + 1)
            value = list(inner.values()) if kind == 0x04 else inner
            pos += n
        elif kind == 0x05:  # binary
            if pos + 5 > stop:
                raise BsonError("short binary")
            n = struct.unpack_from("<i", buf, pos)[0]
            if n < 0 or pos + 5 + n > stop:
                raise BsonError("bad binary length")
            value = bytes(buf[pos + 5 : pos + 5 + n])
            pos += 5 + n
        elif kind == 0x08:  # bool
            value = buf[pos] != 0
            pos += 1
        elif kind == 0x0A:  # null
            value = None
        elif kind == 0x10:  # int32
            if pos + 4 > stop:
                raise BsonError("short int32")
            value = struct.unpack_from("<i", buf, pos)[0]
            pos += 4
        elif kind in (0x09, 0x11, 0x12):  # datetime, timestamp, int64
            if pos + 8 > stop:
                raise BsonError("short int64")
            value = struct.unpack_from("<q", buf, pos)[0]
            pos += 8
        else:
            raise BsonError(f"BSON type {kind:#x} is not one capemon writes")
        if len(out) < 256:
            out[name] = value
    return out


class BsonFile:
    """One growing `<pid>.bson`: complete messages out, partial ones kept for the
    next read. Opened without following a symlink; never more than FILE_READ a
    call and never more than MAX_DOC buffered."""

    def __init__(self, path: Path):
        self.path = path
        self.handle = None
        self.buf = bytearray()
        self.skip = 0  # bytes of an oversized message still to discard
        self.dead = ""  # why this file is no longer read
        self.offset = 0
        self.oversized = 0
        self.bad = 0

    def _open(self) -> bool:
        if self.handle is not None:
            return True
        try:
            fd = os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except OSError:
            return False
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            os.close(fd)
            self.dead = "not a regular file"
            return False
        self.handle = os.fdopen(fd, "rb", buffering=0)
        return True

    def messages(self, budget: int) -> tuple[list[dict], int]:
        """(decoded messages, bytes read)."""
        if self.dead or not self._open():
            return [], 0
        data = self.handle.read(max(0, min(FILE_READ, budget)))
        if not data:
            return [], 0
        self.offset += len(data)
        if self.skip:
            dropped = min(self.skip, len(data))
            self.skip -= dropped
            data = data[dropped:]
        self.buf += data
        out = []
        while len(self.buf) >= 4:
            size = struct.unpack_from("<i", self.buf, 0)[0]
            if size < 5 or size > MAX_FRAME:
                self.dead = f"broken framing at byte {self.offset - len(self.buf)} (length {size})"
                self.buf.clear()
                break
            if size > MAX_DOC:
                self.oversized += 1
                take = min(size, len(self.buf))
                del self.buf[:take]
                self.skip = size - take
                continue
            if len(self.buf) < size:
                break
            try:
                out.append(decode_doc(bytes(self.buf[:size])))
            except BsonError:
                self.bad += 1
            del self.buf[:size]
        return out, len(data)

    def mtime(self) -> float:
        try:
            return os.fstat(self.handle.fileno()).st_mtime if self.handle else 0.0
        except OSError:
            return 0.0

    def close(self) -> None:
        if self.handle is not None:
            self.handle.close()
            self.handle = None


# --- capemon messages to feed events -------------------------------------------------------


def _str(args: dict, *names) -> str:
    for name in names:
        if name in args and args[name] not in (None, b"", ""):
            return clean(args[name])
    return ""


def _int(args: dict, *names):
    for name in names:
        value = args.get(name)
        if isinstance(value, int) and not isinstance(value, bool):
            return value
        if isinstance(value, (bytes, str)):
            try:
                return int(clean(value, 32), 0)
            except ValueError:
                continue
    return None


def reg_data(args: dict) -> str:
    """A registry value's data as text: strings decoded (UTF-16 or 8-bit), DWORD/QWORD as numbers, else hex."""
    value = args.get("Buffer", args.get("Data"))
    kind = _int(args, "Type")
    if isinstance(value, int):
        return str(value)
    if not isinstance(value, (bytes, bytearray)):
        return clean(value)
    raw = bytes(value[:MAX_VALUE])
    if kind in (4, 11) and len(raw) in (4, 8):
        return str(int.from_bytes(raw, "little"))
    if kind in (1, 2, 7) or kind is None:
        if len(raw) >= 2 and raw[1:2] == b"\0":
            text = raw.decode("utf-16-le", "replace").rstrip("\0")
        else:
            text = raw.decode("utf-8", "replace").rstrip("\0")
        if kind == 7:
            text = " | ".join(part for part in text.split("\0") if part)
        if text.isprintable() or not text:
            return clean(text)
    return "hex:" + raw[:512].hex()


def call_data(api: str, category: str, msg: dict, args: dict, guest_time: float | None) -> dict:
    """Every argument of the call as text (the raw view), with the call's own fields."""
    out = {"Api": api, "Category": clean(category, 64)}
    for key, value in list(args.items())[:MAX_ARGS]:
        out[clean(key, 128)] = text_or_hex(value)
    for key, name in (
        ("T", "ThreadId"),
        ("t", "MillisecondsSinceProcessStart"),
        ("r", "Repeated"),
        ("R", "ReturnAddress"),
        ("P", "ParentCaller"),
    ):
        if key in msg and isinstance(msg[key], int):
            out[name] = str(msg[key])
    if guest_time:
        out["GuestTime"] = f"{guest_time:.3f}"
    return out


class Proc:
    def __init__(self, pid: int):
        self.pid = pid
        self.ppid = 0
        self.exe = ""
        self.cmd = ""
        self.user = ""
        self.start = None  # guest epoch seconds
        self.infomap: dict = {}
        self.pending = None  # the proc event waiting for its __environ__


class CapeMonitor:
    """The task's `logs/` directory and `files.json`, followed together."""

    def __init__(self, logs: Path | None, files_json: Path | None = None):
        self.logs = logs
        self.files_json = files_json
        self.files: dict = {}  # name -> BsonFile
        self.procs: dict = {}  # pid -> Proc
        self.seen: set = set()
        self.offset = None  # host clock - guest clock, seconds
        self.files_offset = 0
        self.files_partial = b""
        self.notes: list = []
        self.messages = 0
        self.unknown_index = 0

    # time ---------------------------------------------------------------------------------

    def _guest_time(self, proc: Proc, msg: dict):
        t = msg.get("t")
        if proc.start is None or not isinstance(t, int) or isinstance(t, bool) or t < 0:
            return None
        return proc.start + t / 1000.0

    def _host_time(self, guest: float | None, fallback: float) -> float:
        if guest is not None and self.offset is not None:
            return round(guest + self.offset, 3)
        return round(fallback, 3)

    # one message ---------------------------------------------------------------------------

    def _dedupe(self, key) -> bool:
        if key in self.seen:
            return False
        if len(self.seen) < MAX_SEEN:
            self.seen.add(key)
        return True

    def _proc_event(self, proc: Proc, t: float) -> dict:
        name = proc.exe.replace("/", "\\").rsplit("\\", 1)[-1]
        return {
            "k": "proc",
            "source": "cape",
            "origin": "sample",
            "t": t,
            "pid": proc.pid,
            "ppid": proc.ppid,
            "name": clean(name, 256),
            "exe": clean(proc.exe),
            "cmd": clean(proc.cmd),
            "user": clean(proc.user, 128),
            "data": {
                "ProcessId": str(proc.pid),
                "ParentProcessId": str(proc.ppid),
                "ModulePath": proc.exe,
                "CommandLine": proc.cmd,
                "UserName": proc.user,
                **({"GuestTime": f"{proc.start:.3f}"} if proc.start else {}),
            },
        }

    def _flush_pending(self, proc: Proc) -> list:
        if proc.pending is None:
            return []
        ev, proc.pending = proc.pending, None
        ev.update(self._proc_event(proc, None))
        return [ev]

    def handle(self, proc: Proc, msg: dict, now: float) -> list:
        """The feed events of one capemon message (often none)."""
        self.messages += 1
        index = msg.get("I")
        if msg.get("type") == "info":
            if isinstance(index, int) and len(proc.infomap) < 4096:
                names = [
                    clean(a[0] if isinstance(a, list) and a else a, 128)
                    for a in (msg.get("args") or [])
                ][:MAX_ARGS]
                proc.infomap[index] = (
                    clean(msg.get("name"), 128),
                    clean(msg.get("category"), 64),
                    names,
                )
            return []
        if msg.get("type") == "debug":
            return []
        info = proc.infomap.get(index)
        if info is None:
            self.unknown_index += 1
            return []
        api, category, names = info
        values = msg.get("args") if isinstance(msg.get("args"), list) else []
        args = dict(zip(names, values, strict=False))
        out: list = []
        if api == "__process__":
            low, high = _int(args, "TimeLow"), _int(args, "TimeHigh")
            if low is not None and high is not None:
                proc.start = ((high & 0xFFFFFFFF) << 32 | (low & 0xFFFFFFFF)) / 1e7 - WINDOWS_EPOCH
            proc.ppid = _int(args, "ParentProcessIdentifier") or 0
            proc.exe = _str(args, "ModulePath")
            proc.pending = {"k": "proc", "_g": proc.start}
            return []
        if api == "__environ__":
            proc.cmd = _str(args, "CommandLine") or proc.cmd
            proc.user = _str(args, "UserName") or proc.user
            if proc.pending is None and proc.exe:
                # The row went out before its environment arrived: send it again, complete.
                return [{**self._proc_event(proc, None), "_g": proc.start}]
            return self._flush_pending(proc)
        if api.startswith("__"):
            return []
        out += self._flush_pending(proc)
        guest = self._guest_time(proc, msg)
        t = None
        ok = args.get("is_success", 1) not in (0, False)
        base = {
            "source": "cape",
            "origin": "sample",
            "t": t,
            "_g": guest,
            "pid": proc.pid,
            "process": proc.exe,
        }

        def event(**fields):
            ev = dict(base, **fields)
            ev["data"] = call_data(api, category, msg, args, guest)
            out.append(ev)

        if api in ("NtCreateFile",) and ok:
            path = _str(args, "FileName")
            disposition = _int(args, "CreateDisposition")
            existed = _str(args, "ExistedBefore").lower()
            if (
                path
                and not path.lower().startswith(QUIET_DEVICES)
                and (disposition in DISPOSITION_WRITES or (disposition == 3 and existed == "no"))
            ):
                op = "create" if existed != "yes" else "overwrite"
                if self._dedupe((proc.pid, op, path.lower())):
                    event(k="file", op=op, path=path)
        elif api == "NtWriteFile" and ok:
            path = _str(args, "HandleName", "FileName")
            if (
                path
                and not path.lower().startswith(QUIET_DEVICES)
                and self._dedupe((proc.pid, "write", path.lower()))
            ):
                event(k="file", op="write", path=path)
        elif api in FILE_DELETE and ok:
            path = _str(args, "FileName")
            if path and self._dedupe((proc.pid, "delete", path.lower())):
                event(k="file", op="delete", path=path)
        elif (
            api == "NtSetInformationFile"
            and ok
            and _int(args, "FileInformationClass") in (13, 64, 10, 65)
        ):
            path = _str(args, "HandleName")
            op = "delete" if _int(args, "FileInformationClass") in (13, 64) else "rename"
            if path and self._dedupe((proc.pid, op, path.lower())):
                event(k="file", op=op, path=path)
        elif api in FILE_MOVE and ok:
            event(
                k="file",
                op="move",
                path=_str(args, "ExistingFileName"),
                new_name=_str(args, "NewFileName"),
            )
        elif api in FILE_COPY and ok:
            event(
                k="file",
                op="copy",
                path=_str(args, "NewFileName"),
                new_name=_str(args, "ExistingFileName"),
            )
        elif api in REG_SET and ok:
            key = _str(args, "FullName") or _str(args, "ValueName")
            event(k="reg", op="set", key=key, details=reg_data(args))
        elif api in REG_CREATE and ok:
            key = _str(args, "FullName", "ObjectAttributes", "SubKey")
            disposition = _int(args, "Disposition")
            if key and disposition != 2 and self._dedupe((proc.pid, "regcreate", key.lower())):
                event(k="reg", op="create", key=key)
        elif api in REG_DELETE_KEY and ok:
            event(k="reg", op="delete", key=_str(args, "FullName", "SubKey"))
        elif api in REG_DELETE_VALUE and ok:
            event(k="reg", op="delete_value", key=_str(args, "FullName", "ValueName"))
        elif api == "NtRenameKey" and ok:
            event(k="reg", op="rename", key=_str(args, "FullName"), new_name=_str(args, "NewName"))
        elif api in CONNECT:
            dst, port = _str(args, "ip", "IP"), _int(args, "port", "Port")
            if dst and self._dedupe((proc.pid, "tcp", dst, port)):
                event(
                    k="gnet",
                    proto="tcp",
                    initiated=True,
                    dst=clean(dst, 64),
                    dport=port,
                    dst_host=_str(args, "NodeName"),
                )
        elif api in SEND_TO:
            dst, port = _str(args, "ip", "IP"), _int(args, "port", "Port")
            if dst and self._dedupe((proc.pid, "udp", dst, port)):
                event(k="gnet", proto="udp", initiated=True, dst=clean(dst, 64), dport=port)
        elif api in HTTP_CONNECT:
            host, port = _str(args, "ServerName"), _int(args, "ServerPort")
            if host and self._dedupe((proc.pid, "http", host.lower(), port)):
                event(
                    k="gnet",
                    proto="tcp",
                    initiated=True,
                    dst="",
                    dport=port,
                    dst_host=clean(host, 256),
                )
        elif api in URL_OPEN:
            target = _str(args, "URL", "Url", "ObjectName", "Path")
            if target and self._dedupe((proc.pid, "url", target)):
                event(
                    k="gsys",
                    eid=0,
                    what="Opens a URL"
                    if "Open" in api or "Download" in api
                    else "Builds an HTTP request",
                    target=target,
                )
        elif api in DNS:
            name = _str(args, "NodeName", "Name", "pName", "HostName")
            if name and self._dedupe((proc.pid, "dns", name.lower())):
                event(
                    k="gdns",
                    qname=clean(name, 253),
                    status=_int(args, "retval") if _int(args, "retval") is not None else -1,
                )
        elif api in PROCESS_CREATE and ok:
            child = _int(args, "ProcessId")
            exe = _str(args, "ApplicationName", "ImagePathName", "FileName")
            cmd = _str(args, "CommandLine")
            if child and child not in self.procs:
                # The child's own log replaces this row once capemon is inside it.
                kid = self.procs.setdefault(child, Proc(child))
                kid.ppid, kid.exe, kid.cmd = proc.pid, exe or kid.exe, cmd or kid.cmd
                out.append(
                    {
                        **self._proc_event(kid, None),
                        "_g": guest,
                        "data": call_data(api, category, msg, args, guest),
                    }
                )
            elif self._dedupe((proc.pid, "spawn", child or cmd or exe)):
                event(k="gsys", eid=0, what="Starts a process", target=cmd or exe, target_pid=child)
        elif api == "NtTerminateProcess" and ok and _int(args, "ProcessHandle") in SELF_HANDLES:
            out.append(
                {
                    **base,
                    "k": "proc_exit",
                    "exe": clean(proc.exe),
                    "name": clean(proc.exe.rsplit("\\", 1)[-1], 256),
                    "data": call_data(api, category, msg, args, guest),
                }
            )
        elif api in REMOTE and ok:
            target_pid = _int(args, "ProcessId", "TargetProcessId")
            handle = _int(args, "ProcessHandle")
            if target_pid and target_pid != proc.pid and self._dedupe((proc.pid, api, target_pid)):
                event(
                    k="gsys",
                    eid=0,
                    what=REMOTE[api],
                    target=clean(self.procs[target_pid].exe if target_pid in self.procs else ""),
                    target_pid=target_pid,
                )
            elif (
                target_pid is None
                and handle is not None
                and handle not in SELF_HANDLES
                and self._dedupe((proc.pid, api, handle))
            ):
                event(k="gsys", eid=0, what=REMOTE[api] + " (by handle)", target=f"handle {handle}")
        elif api in NOTABLE:
            target = _str(args, *NOTABLE_TARGET)
            if (
                target or api in ("IsDebuggerPresent", "CheckRemoteDebuggerPresent")
            ) and self._dedupe((proc.pid, api, target.lower())):
                event(k="gsys", eid=0, what=NOTABLE[api], target=target)
        return out

    # the files ----------------------------------------------------------------------------

    def _log_files(self) -> list:
        if self.logs is None:
            return []
        try:
            entries = list(os.scandir(self.logs))
        except OSError:
            return []
        for entry in entries:
            m = LOG_NAME.match(entry.name)
            if not m or entry.name in self.files:
                continue
            if len(self.files) >= MAX_FILES:
                if "files" not in self.notes:
                    self.notes.append("files")
                break
            try:
                if not entry.is_file(follow_symlinks=False):
                    continue
            except OSError:
                continue
            self.files[entry.name] = BsonFile(Path(self.logs) / entry.name)
            self.procs.setdefault(int(m.group(1)), Proc(int(m.group(1))))
        return sorted(self.files.items(), key=lambda kv: int(LOG_NAME.match(kv[0]).group(1)))

    def poll(self, now: float) -> list:
        """One round over every process log and files.json; the new events."""
        out: list = []
        budget = READ_BUDGET
        for name, follower in self._log_files():
            if budget <= 0:
                break
            pid = int(LOG_NAME.match(name).group(1))
            proc = self.procs[pid]
            dead_before = follower.dead
            msgs, used = follower.messages(budget)
            budget -= used
            batch: list = []
            for msg in msgs:
                batch += self.handle(proc, msg, now)
            batch += self._flush_pending(proc)
            if msgs and used < min(FILE_READ, budget + used):
                # Read to the end: the file's last write is when its last message arrived.
                last = next(
                    (
                        g
                        for g in (self._guest_time(proc, m) for m in reversed(msgs))
                        if g is not None
                    ),
                    None,
                )
                mtime = follower.mtime()
                if last is not None and mtime:
                    bound = mtime - last
                    if self.offset is None or bound < self.offset:
                        self.offset = bound
            for ev in batch:
                guest = ev.pop("_g", None)
                ev["t"] = self._host_time(guest, now)
            out += batch
            if follower.dead and not dead_before:
                out.append(
                    {
                        "k": "note",
                        "source": "cape",
                        "t": round(now, 3),
                        "msg": f"CAPE monitor log of pid {pid} is no longer read: {follower.dead}",
                    }
                )
        out += self._files_json(now)
        return out

    def _uploaded_at(self, stored: str, now: float) -> float:
        """#4429: when the monitor uploaded the file: the mtime of the copy the
        files.json line names (files/<sha> or CAPE/<sha> in the task's directory;
        the lines carry no time, and a replay would place them at the moment they
        were read). A recording reads them with a run-relative clock, so the copy's
        time is only checked against the wall clock; `now` when it is unknown."""
        if self.files_json is None or not UPLOADED_COPY.fullmatch(stored):
            return now
        try:
            st = os.stat(self.files_json.parent / stored, follow_symlinks=False)
        except OSError:
            return now
        if not stat.S_ISREG(st.st_mode) or st.st_mtime > time.time():
            return now
        return st.st_mtime

    def _files_json(self, now: float) -> list:
        if self.files_json is None:
            return []
        try:
            fd = os.open(self.files_json, os.O_RDONLY | os.O_NOFOLLOW)
        except OSError:
            return []
        with os.fdopen(fd, "rb") as handle:
            handle.seek(self.files_offset)
            data = handle.read(1 << 20)
        if not data:
            return []
        self.files_offset += len(data)
        data = self.files_partial + data
        lines = data.split(b"\n")
        self.files_partial = lines.pop()[:MAX_FILES_JSON_LINE]
        out = []
        for line in lines:
            if len(line) > MAX_FILES_JSON_LINE:
                continue
            try:
                entry = json.loads(line)
            except ValueError:
                continue
            if not isinstance(entry, dict):
                continue
            stored = clean(entry.get("path"), 512)
            sha = stored.rsplit("/", 1)[-1].lower()
            if not re.fullmatch(r"[0-9a-f]{64}", sha):
                sha = ""
            pids = [
                p
                for p in (entry.get("pids") or [])
                if isinstance(p, int) and not isinstance(p, bool)
            ][:16]
            category = clean(entry.get("category"), 32)
            pid = pids[0] if pids else None
            out.append(
                {
                    "k": "file",
                    "source": "cape",
                    "origin": "sample",
                    "t": round(self._uploaded_at(stored, now), 3),
                    "op": f"uploaded ({category or 'file'})",
                    "path": clean(entry.get("filepath")),
                    "sha256": sha,
                    "pid": pid,
                    "process": clean(self.procs[pid].exe) if pid in self.procs else "",
                    "data": {
                        "Api": "files.json",
                        "StoredAs": stored,
                        "GuestPath": clean(entry.get("filepath")),
                        "Category": category,
                        "Pids": ",".join(map(str, pids)),
                        "ParentPids": ",".join(
                            str(p) for p in (entry.get("ppids") or [])[:16] if isinstance(p, int)
                        ),
                        "Metadata": clean(entry.get("metadata"), 1024),
                    },
                }
            )
        return out

    def stats(self) -> dict:
        return {
            "processes": len(self.files),
            "messages": self.messages,
            "unknown_index": self.unknown_index,
            "oversized": sum(f.oversized for f in self.files.values()),
            "bad": sum(f.bad for f in self.files.values()),
            "given_up": sum(1 for f in self.files.values() if f.dead),
            "clock_offset": round(self.offset, 3) if self.offset is not None else None,
        }

    def close(self) -> None:
        for follower in self.files.values():
            follower.close()
