package main

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

type event struct {
	Time      string `json:"time"`
	Sensor    string `json:"sensor"`
	Persona   string `json:"persona_id"`
	Site      string `json:"site_id"`
	Asset     string `json:"asset_id"`
	Org       string `json:"organization"`
	Proto     string `json:"proto"`
	Port      int    `json:"port"`
	SrcIP     string `json:"src_ip"`
	SrcPort   int    `json:"src_port"`
	Event     string `json:"event"`
	Query     string `json:"query,omitempty"`
	QType     int    `json:"qtype,omitempty"`
	Opcode    int    `json:"opcode,omitempty"`
	Recursion bool   `json:"rd,omitempty"`
	ReqBytes  int    `json:"req_bytes,omitempty"`
	RespBytes int    `json:"resp_bytes,omitempty"`
	ednsFields
	Data string `json:"data,omitempty"`
}

type logger struct {
	mu   sync.Mutex
	out  *os.File
	path string
	size int64
	max  int64
}

func newLogger(path string) *logger {
	l := &logger{path: path, max: getenvInt64("LOG_MAX_BYTES", 67108864)}
	if path == "" {
		return l
	}
	if f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640); err == nil {
		l.out = f
		if st, err := f.Stat(); err == nil {
			l.size = st.Size()
		}
	} else {
		fmt.Fprintf(os.Stderr, "dns-honeypot: log file %q unavailable, continuing with stdout only: %v\n", path, err)
	}
	return l
}

// rotate closes the current file, renames it aside with a timestamp suffix,
// and reopens a fresh file at the original path -- #120's contract, ported
// from multipot's logger (see that package's rotate() for the full
// reasoning). Callers must hold l.mu.
func (l *logger) rotate() {
	if l.out == nil || l.path == "" {
		return
	}
	l.out.Close()
	target := l.path + "." + time.Now().UTC().Format("20060102-150405")
	if _, err := os.Stat(target); err == nil {
		for n := 2; ; n++ {
			candidate := fmt.Sprintf("%s.%d", target, n)
			if _, err := os.Stat(candidate); err != nil {
				target = candidate
				break
			}
		}
	}
	os.Rename(l.path, target)
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
	if err != nil {
		l.out = nil
		fmt.Fprintf(os.Stderr, "dns-honeypot: log file %q unavailable after rotation, continuing with stdout only: %v\n", l.path, err)
		return
	}
	l.out = f
	l.size = 0
}

func (l *logger) emit(e event) {
	e.Time = time.Now().UTC().Format(time.RFC3339)
	e.Sensor = "dns-honeypot"
	e.Persona = "nexusai-dns"
	e.Site = "nexusai-eu-edge"
	e.Asset = "dns01"
	e.Org = "NexusAI Research GmbH"
	e.Proto = "dns"
	line, _ := json.Marshal(e)
	l.mu.Lock()
	defer l.mu.Unlock()
	os.Stdout.Write(line)
	os.Stdout.Write([]byte("\n"))
	if l.out != nil {
		if l.max > 0 && l.size >= l.max {
			l.rotate()
		}
		if l.out != nil {
			n1, _ := l.out.Write(line)
			n2, _ := l.out.Write([]byte("\n"))
			l.size += int64(n1 + n2)
		}
	}
}

func getenvInt64(k string, def int64) int64 {
	if v := os.Getenv(k); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil {
			return n
		}
	}
	return def
}

func getenv(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

// waitForMarker blocks until path exists, polling every 3s. See #128 --
// same wait multipot/dnp3/dicompot use, so the log-init job (which chowns
// this container's log directory) has definitely run first.
func waitForMarker(path string) {
	for {
		if _, err := os.Stat(path); err == nil {
			return
		}
		time.Sleep(3 * time.Second)
	}
}

// udpReplyWriter is the one slice of *net.UDPConn handlePacket actually
// needs -- narrowed to an interface so handler_panic_test.go can hand it a
// crafted connection whose replies detonate mid-handler (see #2210); the
// real socket main() passes satisfies it as-is.
type udpReplyWriter interface {
	WriteToUDP(b []byte, addr *net.UDPAddr) (int, error)
}

func handlePacket(conn udpReplyWriter, addr *net.UDPAddr, req []byte, log *logger, port int) {
	// #2210: handlePacket is the whole world past ReadFromUDP -- attacker
	// datagrams are walked question-by-question and answered in a fresh
	// goroutine here with no recover anywhere downstream. dns.go's own
	// parsing is bounds-checked today, but one future edit past it that
	// slips a bounds check kills the entire sensor while restart:
	// unless-stopped hands the attacker the same replayable datagram right
	// back. http-honeypot gets this shield per request from net/http; this
	// low-interaction listener carries it itself, at the top of the
	// per-datagram entrypoint: a panicking datagram costs exactly one
	// attributable handler_panic event while the ReadFromUDP loop and every
	// other live query goroutine keep running.
	defer func() {
		if r := recover(); r != nil {
			log.emit(event{Port: port, SrcIP: addr.IP.String(), SrcPort: addr.Port, Event: "handler_panic", Data: fmt.Sprint(r)})
		}
	}()
	resp := buildCappedResponse(req)
	if resp != nil {
		conn.WriteToUDP(resp, addr)
	}
	// Docker's healthcheck sends a real, well-formed query every 30s from
	// loopback -- respond to it like any other query (proves the listener
	// actually works), but don't let it show up as decoy traffic.
	if addr.IP.IsLoopback() {
		return
	}
	e := event{Port: port, SrcIP: addr.IP.String(), SrcPort: addr.Port, Event: "query", ReqBytes: len(req)}
	if opcode, rd, ok := parseHeaderFlags(req); ok {
		e.Opcode = int(opcode)
		e.Recursion = rd
	}
	_, end, readable := readQuestions(req)
	if readable {
		e.ednsFields = parseEDNS(req, end).fields()
	}
	// A datagram with the response bit set is not a query.
	if q, ok := parseQuestion(req); ok && req[2]&0x80 == 0 {
		e.Query = q.name
		e.QType = int(q.qtype)
	} else {
		e.Event = "malformed_query"
	}
	if resp != nil {
		e.RespBytes = len(resp)
	} else {
		e.Event += "_dropped"
	}
	log.emit(e)
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "-healthcheck" {
		// UDP has no connect-time handshake to fail, so Dial alone proves
		// nothing about whether anything is actually listening -- send a
		// real minimal query and require an actual reply.
		c, err := net.DialTimeout("udp", "127.0.0.1:53", 2*time.Second)
		if err != nil {
			os.Exit(1)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(2 * time.Second))
		// 12-byte header (arbitrary ID, standard query flags) + a single
		// "a." A/IN question -- the smallest legitimate DNS query.
		probe := []byte{
			0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
			0x01, 'a', 0x00, 0x00, 0x01, 0x00, 0x01,
		}
		if _, err := c.Write(probe); err != nil {
			os.Exit(1)
		}
		buf := make([]byte, 512)
		if _, err := c.Read(buf); err != nil {
			os.Exit(1)
		}
		return
	}

	waitForMarker("/markers/log-init.done")

	addr := getenv("LISTEN_ADDR", ":53")
	portStr := addr[strings.LastIndex(addr, ":")+1:]
	port, err := strconv.Atoi(portStr)
	if err != nil {
		port = 53
	}

	udpAddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		panic(err)
	}
	conn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		panic(err)
	}

	log := newLogger(getenv("LOG_FILE", "/var/log/honeypot/dns-honeypot.json"))
	log.emit(event{Port: port, Event: "listening"})

	buf := make([]byte, 4096)
	for {
		n, raddr, err := conn.ReadFromUDP(buf)
		if err != nil {
			continue
		}
		req := make([]byte, n)
		copy(req, buf[:n])
		go handlePacket(conn, raddr, req, log, port)
	}
}
