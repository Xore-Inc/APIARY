// rdp-honeypot is the RDP (3389/tcp) decoy (#238, #412). It started as a port of
// CommunityHoneyNetwork/rdphoney and keeps what that records: the client's first
// packet, the "mstshash" user name in it and the security layers the client offers.
//
// It answers like a Windows server that requires Network Level Authentication
// (negotiation.go). A client that offers CredSSP goes through the TLS handshake, and
// the first CredSSP message it sends is recorded. The connection ends there: no
// CredSSP exchange, no desktop.
package main

import (
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// mstshashRe extracts the username from the RDP cookie token real clients
// send in the X.224 Connection Request: "Cookie: mstshash=<username>\r\n".
// Matches upstream's own regex exactly.
var mstshashRe = regexp.MustCompile(`mstshash=([a-zA-Z0-9\-_@]+)`)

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
	Username  string `json:"username,omitempty"`
	Data      string `json:"data,omitempty"`
	Protocols string `json:"requested_protocols,omitempty"`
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
		fmt.Fprintf(os.Stderr, "rdp-honeypot: log file %q unavailable, continuing with stdout only: %v\n", path, err)
	}
	return l
}

// rotate closes the current file, renames it aside with a timestamp suffix,
// and reopens a fresh file at the original path -- #120's contract, ported
// from multipot's logger (see that package's rotate() for the full
// reasoning: Filebeat tracks by inode so a rename-then-reopen never loses a
// harvester, and the counter suffix avoids #1403's same-second collision).
// Callers must hold l.mu.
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
		fmt.Fprintf(os.Stderr, "rdp-honeypot: log file %q unavailable after rotation, continuing with stdout only: %v\n", l.path, err)
		return
	}
	l.out = f
	l.size = 0
}

func (l *logger) emit(e event) {
	e.Time = time.Now().UTC().Format(time.RFC3339)
	e.Sensor = "rdp-honeypot"
	e.Persona = "nexusai-rdp-jump"
	e.Site = "nexusai-eu-edge"
	e.Asset = "rdpgw01"
	e.Org = "NexusAI Research GmbH"
	e.Proto = "rdp"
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

func getenvInt(k string, def int) int {
	if v := os.Getenv(k); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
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

// waitForMarker blocks until markerPath exists, polling every 3s. See #128.
func waitForMarker(markerPath string) {
	for {
		if _, err := os.Stat(markerPath); err == nil {
			return
		}
		time.Sleep(3 * time.Second)
	}
}

func extractUsername(data []byte) string {
	m := mstshashRe.FindSubmatch(data)
	if m == nil {
		return ""
	}
	return string(m[1])
}

// requestedProtocolNames maps MS-RDPBCGR 2.2.1.1.1's RDP_NEG_REQ
// requestedProtocols bitmask to readable names -- which security layer a
// client offers (plain RDP vs. TLS vs. CredSSP/NLA) is a real client
// fingerprint (e.g. legacy/scripted clients that never offer CredSSP) that
// was present in the raw packet this file already logs verbatim as base64,
// but never broken out into its own filterable field.
var requestedProtocolNames = []struct {
	bit  uint32
	name string
}{
	{0x01, "TLS"},
	{0x02, "CredSSP"},
	{0x04, "RDSTLS"},
	{0x08, "CredSSP-EarlyUserAuth"},
}

// extractNegotiationProtocols reads the RDP_NEG_REQ structure, which
// MS-RDPBCGR fixes as exactly the last 8 bytes of the X.224 Connection
// Request PDU when present: type(1)=0x01, flags(1), length(2)=8,
// requestedProtocols(4), all little-endian.
func extractNegotiationProtocols(data []byte) (string, bool) {
	if len(data) < 8 {
		return "", false
	}
	tail := data[len(data)-8:]
	const typeRDPNegReq = 0x01
	if tail[0] != typeRDPNegReq {
		return "", false
	}
	if binary.LittleEndian.Uint16(tail[2:4]) != 8 {
		return "", false
	}
	flags := binary.LittleEndian.Uint32(tail[4:8])
	if flags == 0 {
		return "RDP", true
	}
	var names []string
	for _, p := range requestedProtocolNames {
		if flags&p.bit != 0 {
			names = append(names, p.name)
		}
	}
	if len(names) == 0 {
		return "RDP", true
	}
	return strings.Join(names, "+"), true
}

// handleConn is the whole world past Accept: PROXY/X.224 attacker bytes are
// decoded straight off the socket inside the spawned goroutine (#2099 moved
// that work out of the accept loop) with no recover anywhere underneath, and
// in Go one unrecovered panic kills the entire sensor while restart:
// unless-stopped hands the attacker the same replayable bytes right back.
// http-honeypot gets this shield per request from net/http; this
// low-interaction listener carries it itself, at the top of the
// per-connection entrypoint so it covers BOTH stages the goroutine runs --
// the decodeProxy leg and the serve body. A panicking connection is closed
// and lands in the normal JSON pipeline as one attributable handler_panic
// event while the accept loop and every other live connection keep running.
// Attribution comes from the RAW accepted conn because it is the one address
// guaranteed valid even if the panic fired before decodeProxy ever returned;
// behind portbridge that is the tunnel peer, not the PROXY-decoded attacker
// IP -- worth one honest field over inventing two-stage bookkeeping for a
// path future edits are expected to trip far more often than production is.
func handleConn(c net.Conn, proxy bool, log *logger, port int) {
	defer func() {
		if r := recover(); r != nil {
			host, portText, _ := net.SplitHostPort(c.RemoteAddr().String())
			srcPort, _ := strconv.Atoi(portText)
			log.emit(event{Port: port, SrcIP: host, SrcPort: srcPort, Event: "handler_panic", Data: fmt.Sprint(r)})
		}
	}()
	serve(decodeProxy(c, proxy), log, port)
}

// tlsConfig is set once in main, before the first connection. Without it (no
// certificate) the decoy stops after the connection confirm.
var tlsConfig *tls.Config

func serve(c net.Conn, log *logger, port int) {
	defer c.Close()
	host, portText, _ := net.SplitHostPort(c.RemoteAddr().String())
	srcPort, _ := strconv.Atoi(portText)

	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	buf := make([]byte, 4096)
	n, err := c.Read(buf)
	if err != nil || n == 0 {
		return
	}
	data := buf[:n]

	e := event{
		Port:     port,
		SrcIP:    host,
		SrcPort:  srcPort,
		Event:    "connect",
		Username: extractUsername(data),
		Data:     base64.StdEncoding.EncodeToString(data),
	}
	if protocols, ok := extractNegotiationProtocols(data); ok {
		e.Protocols = protocols
	}
	log.emit(e)

	reply, startTLS := connectionConfirm(data)
	if reply == nil {
		return
	}
	c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := c.Write(reply); err != nil || !startTLS || tlsConfig == nil {
		return
	}
	conn := tls.Server(c, tlsConfig)
	defer conn.Close()
	n, err = conn.Read(buf)
	if err != nil || n == 0 {
		return
	}
	// The claimed name stays on the connect event alone, so it is counted once.
	e.Event, e.Username, e.Data = "credssp", "", base64.StdEncoding.EncodeToString(buf[:n])
	log.emit(e)
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "-healthcheck" {
		conn, err := net.DialTimeout("tcp", "127.0.0.1:3389", 2*time.Second)
		if err != nil {
			os.Exit(1)
		}
		conn.Close()
		return
	}

	waitForMarker("/markers/log-init.done")

	addr := getenv("LISTEN_ADDR", ":3389")
	_, portStr, _ := net.SplitHostPort(addr)
	port, err := strconv.Atoi(portStr)
	if err != nil {
		port = 3389
	}

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		panic(err)
	}
	// PROXY_PROTOCOL=1: fronted by portbridge with a ":pp" rule, which
	// prepends a PROXY header carrying the real attacker IP.
	proxy := getenv("PROXY_PROTOCOL", "") == "1"

	log := newLogger(getenv("LOG_FILE", "/var/log/honeypot/rdp-honeypot.json"))
	keep := getenv("RDP_CERTIFICATE", filepath.Join(filepath.Dir(getenv("LOG_FILE", "/var/log/honeypot/rdp-honeypot.json")), "host.pem"))
	cert, err := machineCertificate(keep, getenv("RDP_HOSTNAME", ""), time.Now())
	if err != nil {
		fmt.Fprintf(os.Stderr, "rdp-honeypot: no certificate, connections end before TLS: %v\n", err)
	} else {
		tlsConfig = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12}
	}
	log.emit(event{Port: port, Event: "listening"})

	// maxClients bounds concurrent held connections, mirroring
	// endlessh-honeypot's own default (4096, see main.go there): a botnet
	// opening far more connections than this host has file descriptors for
	// would otherwise turn the honeypot into a self-inflicted resource
	// problem instead of the scanner's (#2328).
	maxClients := getenvInt("MAX_CLIENTS", 4096)
	sem := make(chan struct{}, maxClients)

	// acceptBackoff mirrors net/http.Server.Serve's own tempDelay handling
	// (and endlessh-honeypot's port of it, #2328): a bare
	// `if err != nil { continue }` retries an EMFILE-class Accept() error
	// unconditionally, spinning a CPU core at 100% accepting nothing once a
	// botnet holds enough connections to exhaust this container's fd
	// ulimit. Back off (and log) instead.
	var acceptBackoff time.Duration
	for {
		c, err := ln.Accept()
		if err != nil {
			acceptBackoff = nextAcceptBackoff(acceptBackoff)
			log.emit(event{Port: port, Event: "accept_error", Data: err.Error() + "; retrying in " + acceptBackoff.String()})
			time.Sleep(acceptBackoff)
			continue
		}
		acceptBackoff = 0
		select {
		case sem <- struct{}{}:
			spawnServe(c, proxy, log, port, func() { <-sem })
		default:
			// At capacity -- close immediately rather than queueing
			// indefinitely, the same choice endlessh-honeypot makes.
			c.Close()
		}
	}
}

// spawnServe launches the per-connection handler with the PROXY-header
// decode INSIDE the spawned goroutine (#2099). A go statement's arguments
// are evaluated synchronously on the calling goroutine, so the previous
// `go serve(decodeProxy(c, proxy), log, port)` form ran the 5s-bounded
// decode on the shared accept loop before serve ever started -- one
// silent connection stalled admission of every other connection for up
// to 5s each (the same defect #1346 fixed in cisco-asa and #2099 ports
// into citrix/endlessh/http/dnp3). release (#2328) frees the caller's
// MAX_CLIENTS semaphore slot when the connection is fully done, not when
// spawnServe returns -- spawnServe itself must still return immediately.
func spawnServe(c net.Conn, proxy bool, log *logger, port int, release func()) {
	go func() {
		defer release()
		handleConn(c, proxy, log, port)
	}()
}

const maxAcceptBackoff = time.Second

// nextAcceptBackoff returns the next Accept() retry delay given the
// previous one: start small, double each consecutive failure, cap at
// maxAcceptBackoff. Ported verbatim from endlessh-honeypot/main.go (#2328).
func nextAcceptBackoff(prev time.Duration) time.Duration {
	if prev == 0 {
		return 5 * time.Millisecond
	}
	next := prev * 2
	if next > maxAcceptBackoff {
		return maxAcceptBackoff
	}
	return next
}
