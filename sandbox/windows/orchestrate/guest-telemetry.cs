// guest-telemetry.cs - the Windows guest's live telemetry collector (#4370).
//
// run_sample.py stages this source into C:\Analysis with the job (offline,
// before boot, like the version 3 orchestrator). The orchestrator compiles it
// once per run with the .NET Framework compiler every Windows image has
// (csc.exe, C# 5) and starts it at every logon, so it runs again after a
// reboot and resumes where it stopped.
//
// What it does: tails the Sysmon log (Microsoft-Windows-Sysmon/Operational) by
// record id and writes every event, as compact JSON, to the serial port COM1.
// The port is one-way: nothing is read from it, and on the host QEMU hands its
// output to a socket that a strict, size-bounded parser reads
// (sandbox/live/guest_telemetry.py). No network, no credential, no listener.
//
//   frame:   "\nAPIARYZ <crc32 of the JSON, hex> <base64 of the raw-deflated JSON>\n"
//   hello:   {"k":"hello","v":"1","boot":N,"pid":P,"since":RID,"port":"COM1","tooling":[PID]}  at every start
//            ("tooling": the orchestrator's process, whose own start the cleared log no longer holds)
//   event:   {"k":"ev","rid":RID,"id":EVENTID,"t":EPOCH,"d":{EventData}}
//   events:  {"k":"evs","e":[event, event, ...]}  up to MaxBatch events or MaxBatchBytes
//            of JSON in one frame (#4370 full capture: deflate over similar events
//            carries several times more of them through the serial line)
//   tick:    {"k":"tick","rid":LAST_SENT,"head":NEWEST_IN_LOG,"own":N,"err":N}  every 2 s
//
// Its own events (Sysmon records of its own process) are not sent: counted in
// "own". The host marks the orchestrator's events as tooling. The last record
// sent is kept in the state file, so a restart (the next boot) continues from
// there; the Sysmon log itself survives the reboot. A port that cannot keep up
// makes it lag (the tick shows how far), never drop: the log is the queue.
//
// Pacing (#4370 full capture): at most MaxFramesPerSecond frames a second, below
// the host parser's line rate (guest_telemetry.py LINES_PER_SEC), so a burst of
// Sysmon events (the full-capture configuration logs every registry write) makes
// the collector lag behind the log instead of the host dropping frames.
//
// Export mode (--export PATH): the end-of-run Sysmon export the orchestrator
// writes as Logs\sysmon-events.jsonl, one {"id","rid","time","data"} object per
// line, oldest first, the whole log (capped by --max). The same reader as the
// live channel, compiled already, and many times faster than PowerShell's
// Get-WinEvent | ConvertTo-Json on the tens of thousands of events a
// full-capture run logs.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.IO.Ports;
using System.Text;
using System.Threading;
using System.Xml;

static class Collector {
    const string LogName = "Microsoft-Windows-Sysmon/Operational";
    const int MaxValue = 8192;
    const int MaxJson = 90000;
    const int MaxFramesPerSecond = 1000;
    const int MaxBatch = 200;
    const int MaxBatchBytes = 60000;
    static int ownPid;
    static int boot = 1;
    static int toolingPid;
    static long lastRid;
    static long ownSkipped;
    static long errors;
    static string portName = "COM1";
    // Fixed paths, not arguments: the collector writes nowhere else.
    const string StatePath = @"C:\Analysis\telemetry.state";
    const string LogPath = @"C:\Analysis\Logs\telemetry.log";
    static SerialPort port;
    static double frameTokens = MaxFramesPerSecond;
    static DateTime frameRefill = DateTime.UtcNow;
    static readonly uint[] CrcTable = MakeTable();
    static readonly DateTime Epoch = new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc);

    static int Main(string[] args) {
        string exportPath = null;
        long exportMax = 2000000;
        for (int i = 0; i + 1 < args.Length; i += 2) {
            string v = args[i + 1];
            switch (args[i]) {
                case "--port": portName = v; break;
                case "--boot": int.TryParse(v, out boot); break;
                case "--since": long.TryParse(v, out lastRid); break;
                case "--tooling-pid": int.TryParse(v, out toolingPid); break;
                case "--export": exportPath = v; break;
                case "--max": long.TryParse(v, out exportMax); break;
            }
        }
        if (exportPath != null) return Export(exportPath, exportMax);
        ownPid = Process.GetCurrentProcess().Id;
        long saved;
        try { if (File.Exists(StatePath) && long.TryParse(File.ReadAllText(StatePath).Trim(), out saved) && saved > lastRid) lastRid = saved; }
        catch (Exception e) { Log("state read: " + e.Message); }
        Log("start boot=" + boot + " pid=" + ownPid + " since=" + lastRid + " port=" + portName);
        OpenPort();
        Send("{\"k\":\"hello\",\"v\":\"1\",\"boot\":" + boot + ",\"pid\":" + ownPid + ",\"since\":" + lastRid + ",\"port\":" + Str(portName) + ",\"tooling\":[" + toolingPid + "]}");
        DateTime nextTick = DateTime.UtcNow, nextSave = DateTime.UtcNow;
        long savedRid = lastRid;
        while (true) {
            int sent = 0;
            try { sent = Drain(); }
            catch (Exception e) { errors++; Log("read: " + e.Message); Thread.Sleep(1000); }
            DateTime now = DateTime.UtcNow;
            if (now >= nextTick) {
                nextTick = now.AddSeconds(2);
                Send("{\"k\":\"tick\",\"rid\":" + lastRid + ",\"head\":" + Head() + ",\"own\":" + ownSkipped + ",\"err\":" + errors + "}");
            }
            if (lastRid != savedRid && now >= nextSave) {
                nextSave = now.AddSeconds(1);
                try { File.WriteAllText(StatePath, lastRid.ToString(CultureInfo.InvariantCulture)); savedRid = lastRid; }
                catch (Exception e) { errors++; Log("state write: " + e.Message); }
            }
            if (sent == 0) Thread.Sleep(250);
        }
    }

    // Every event after lastRid, oldest first, in batches; returns how many were handled.
    static int Drain() {
        int n = 0;
        var batch = new StringBuilder(MaxBatchBytes + 4096);
        int inBatch = 0, batchBytes = 0;
        long batchRid = lastRid;
        var query = new EventLogQuery(LogName, PathType.LogName, "*[System[EventRecordID>" + lastRid + "]]");
        using (var reader = new EventLogReader(query)) {
            EventRecord r;
            while (n < 4000 && (r = reader.ReadEvent()) != null) {
                using (r) {
                    long rid = r.RecordId.HasValue ? r.RecordId.Value : batchRid + 1;
                    n++;
                    Dictionary<string, string> data = EventData(r);
                    if (IsOwn(data)) { ownSkipped++; batchRid = rid; if (inBatch == 0) lastRid = rid; continue; }
                    double t = r.TimeCreated.HasValue ? (r.TimeCreated.Value.ToUniversalTime() - Epoch).TotalSeconds : 0;
                    string json = EventJson(rid, r.Id, t, data, MaxValue);
                    int bytes = Encoding.UTF8.GetByteCount(json);
                    if (bytes > MaxBatchBytes) { json = EventJson(rid, r.Id, t, data, 1024); bytes = Encoding.UTF8.GetByteCount(json); }
                    if (bytes > MaxBatchBytes) { json = EventJson(rid, r.Id, t, data, 200); bytes = Encoding.UTF8.GetByteCount(json); }
                    if (inBatch > 0 && batchBytes + bytes + 1 > MaxBatchBytes) {
                        SendBatch(batch, inBatch);
                        lastRid = batchRid;
                        batch.Length = 0;
                        inBatch = batchBytes = 0;
                    }
                    batch.Append(inBatch == 0 ? "" : ",").Append(json);
                    batchBytes += bytes + 1;
                    inBatch++;
                    batchRid = rid;
                    if (inBatch >= MaxBatch) {
                        SendBatch(batch, inBatch);
                        lastRid = batchRid;
                        batch.Length = 0;
                        inBatch = batchBytes = 0;
                    }
                }
            }
        }
        if (inBatch > 0) SendBatch(batch, inBatch);
        lastRid = batchRid;
        return n;
    }

    static void SendBatch(StringBuilder events, int count) {
        Pace();
        Send("{\"k\":\"evs\",\"e\":[" + events.ToString() + "]}");
    }

    // Waits until one more frame fits the rate (a token bucket, one second deep).
    static void Pace() {
        while (true) {
            DateTime now = DateTime.UtcNow;
            frameTokens = Math.Min(MaxFramesPerSecond, frameTokens + (now - frameRefill).TotalSeconds * MaxFramesPerSecond);
            frameRefill = now;
            if (frameTokens >= 1) { frameTokens -= 1; return; }
            Thread.Sleep(5);
        }
    }

    // The whole log as JSON lines (the orchestrator's end-of-run export); 0 on success.
    static int Export(string path, long max) {
        if (!path.StartsWith(@"C:\Analysis\Logs\", StringComparison.OrdinalIgnoreCase) || path.Contains("..")) return 2;
        long n = 0;
        var sw = Stopwatch.StartNew();
        try {
            using (var output = new StreamWriter(path, false, new UTF8Encoding(false), 1 << 20)) {
                var query = new EventLogQuery(LogName, PathType.LogName, "*");
                using (var reader = new EventLogReader(query)) {
                    EventRecord r;
                    while (n < max && (r = reader.ReadEvent()) != null) {
                        using (r) {
                            Dictionary<string, string> data = EventData(r);
                            string time = r.TimeCreated.HasValue ? r.TimeCreated.Value.ToUniversalTime().ToString("o", CultureInfo.InvariantCulture) : "";
                            var sb = new StringBuilder(1024);
                            sb.Append("{\"id\":").Append(r.Id).Append(",\"rid\":").Append(r.RecordId.HasValue ? r.RecordId.Value : 0)
                              .Append(",\"time\":").Append(Str(time)).Append(",\"data\":{");
                            bool first = true;
                            foreach (var kv in data) {
                                if (!first) sb.Append(',');
                                first = false;
                                sb.Append(Str(kv.Key)).Append(':').Append(Str(kv.Value ?? ""));
                            }
                            output.Write(sb.Append("}}\n").ToString());
                            n++;
                        }
                    }
                }
            }
        } catch (Exception e) {
            Log("export: " + e.Message + " after " + n + " events");
            return 1;
        }
        Log("export: " + n + " events in " + sw.ElapsedMilliseconds + " ms to " + path);
        return 0;
    }

    static long Head() {
        try {
            var query = new EventLogQuery(LogName, PathType.LogName) { ReverseDirection = true };
            using (var reader = new EventLogReader(query)) {
                using (EventRecord r = reader.ReadEvent()) {
                    return r != null && r.RecordId.HasValue ? r.RecordId.Value : 0;
                }
            }
        } catch (Exception) { return -1; }
    }

    static bool IsOwn(Dictionary<string, string> d) {
        string own = ownPid.ToString(CultureInfo.InvariantCulture);
        string v;
        return (d.TryGetValue("ProcessId", out v) && v == own) || (d.TryGetValue("SourceProcessId", out v) && v == own);
    }

    static Dictionary<string, string> EventData(EventRecord r) {
        var d = new Dictionary<string, string>();
        // The event's XML comes from the event log service; still no DTD and no resolver.
        var doc = new XmlDocument();
        doc.XmlResolver = null;
        var settings = new XmlReaderSettings();
        settings.DtdProcessing = DtdProcessing.Prohibit;
        settings.XmlResolver = null;
        using (var reader = XmlReader.Create(new StringReader(r.ToXml()), settings)) doc.Load(reader);
        foreach (XmlNode node in doc.GetElementsByTagName("Data")) {
            XmlAttribute name = node.Attributes != null ? node.Attributes["Name"] : null;
            if (name != null && name.Value.Length > 0 && name.Value.Length <= 64 && !d.ContainsKey(name.Value) && d.Count < 48)
                d[name.Value] = node.InnerText;
        }
        return d;
    }

    static string EventJson(long rid, int id, double t, Dictionary<string, string> d, int cap) {
        var sb = new StringBuilder(1024);
        sb.Append("{\"k\":\"ev\",\"rid\":").Append(rid).Append(",\"id\":").Append(id)
          .Append(",\"t\":").Append(t.ToString("0.000", CultureInfo.InvariantCulture)).Append(",\"d\":{");
        bool first = true;
        foreach (var kv in d) {
            if (!first) sb.Append(',');
            first = false;
            string v = kv.Value ?? "";
            if (v.Length > cap) v = v.Substring(0, cap);
            sb.Append(Str(kv.Key)).Append(':').Append(Str(v));
        }
        return sb.Append("}}").ToString();
    }

    static string Str(string s) {
        var sb = new StringBuilder(s.Length + 2);
        sb.Append('"');
        foreach (char c in s) {
            switch (c) {
                case '"': sb.Append("\\\""); break;
                case '\\': sb.Append("\\\\"); break;
                case '\n': sb.Append("\\n"); break;
                case '\r': sb.Append("\\r"); break;
                case '\t': sb.Append("\\t"); break;
                default:
                    if (c < ' ' || (c >= '\uD800' && c <= '\uDFFF')) sb.Append("\\u").Append(((int)c).ToString("x4"));
                    else sb.Append(c);
                    break;
            }
        }
        return sb.Append('"').ToString();
    }

    static void OpenPort() {
        int attempt = 0;
        while (true) {
            try {
                port = new SerialPort(portName, 115200, Parity.None, 8, StopBits.One);
                port.Handshake = Handshake.None;
                port.WriteTimeout = 5000;
                port.WriteBufferSize = 1 << 20;
                port.Open();
                Log("port open " + portName);
                return;
            } catch (Exception e) {
                if (attempt++ % 30 == 0) Log("port " + portName + " not ready: " + e.Message);
                Thread.Sleep(1000);
            }
        }
    }

    static void Send(string json) {
        byte[] raw = Encoding.UTF8.GetBytes(json);
        byte[] packed;
        using (var ms = new MemoryStream()) {
            using (var ds = new DeflateStream(ms, CompressionMode.Compress, true)) ds.Write(raw, 0, raw.Length);
            packed = ms.ToArray();
        }
        string line = "\nAPIARYZ " + Crc(raw).ToString("x8") + " " + Convert.ToBase64String(packed) + "\n";
        byte[] bytes = Encoding.ASCII.GetBytes(line);
        for (int attempt = 0; attempt < 3; attempt++) {
            try { port.Write(bytes, 0, bytes.Length); return; }
            catch (Exception e) {
                errors++;
                Log("write: " + e.Message);
                try { port.Close(); } catch (Exception) { }
                OpenPort();
            }
        }
    }

    static uint[] MakeTable() {
        var table = new uint[256];
        for (uint i = 0; i < 256; i++) {
            uint c = i;
            for (int k = 0; k < 8; k++) c = (c & 1) != 0 ? 0xEDB88320u ^ (c >> 1) : c >> 1;
            table[i] = c;
        }
        return table;
    }

    static uint Crc(byte[] data) {
        uint c = 0xFFFFFFFFu;
        foreach (byte b in data) c = CrcTable[(c ^ b) & 0xFF] ^ (c >> 8);
        return c ^ 0xFFFFFFFFu;
    }

    static void Log(string msg) {
        try {
            var info = new FileInfo(LogPath);
            if (info.Exists && info.Length > 1024 * 1024) return;
            File.AppendAllText(LogPath, DateTime.UtcNow.ToString("o") + " " + msg + "\r\n");
        } catch (Exception) { }
    }
}
