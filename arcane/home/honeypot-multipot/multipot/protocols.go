package main

import (
	"bufio"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

// bumpDeadline gives a handler more time after each successful interaction so a
// chatty-but-slow attacker isn't cut off mid-session.
func bumpDeadline(c net.Conn) {
	c.SetDeadline(time.Now().Add(45 * time.Second))
}

// maxLineLength bounds readLine's accumulation buffer (#889): well past any
// real FTP/SMTP/POP3/IMAP command or AUTH-continuation line, but far short
// of unbounded -- an attacker withholding the newline no longer buffers
// data in this goroutine for the whole 45s connection deadline, only until
// this cap is hit.
const maxLineLength = 8192

func readLine(r *bufio.Reader) (string, bool) {
	var buf []byte
	for {
		chunk, err := r.ReadSlice('\n')
		buf = append(buf, chunk...)
		if err == bufio.ErrBufferFull {
			if len(buf) > maxLineLength {
				return "", false
			}
			continue
		}
		if err != nil {
			if len(buf) == 0 {
				return "", false
			}
			return strings.TrimRight(string(buf), "\r\n"), false
		}
		return strings.TrimRight(string(buf), "\r\n"), true
	}
}

/* ---------------- FTP (port 21) ----------------
   vsFTPd-style banner; capture USER/PASS, always "530 Login incorrect". */

func handleFTP(c net.Conn, log *sessionLogger, port int) {
	ip := srcIP(c)
	r := bufio.NewReader(c)
	fmt.Fprint(c, "220 (vsFTPd 3.0.5)\r\n")

	var user string
	for {
		line, ok := readLine(r)
		if line == "" && !ok {
			return
		}
		bumpDeadline(c)
		cmd, arg, _ := strings.Cut(line, " ")
		switch strings.ToUpper(cmd) {
		case "USER":
			user = arg
			fmt.Fprint(c, "331 Please specify the password.\r\n")
		case "PASS":
			log.emit(event{Proto: "ftp", Port: port, SrcIP: ip, Event: "login",
				Username: user, Password: arg})
			fmt.Fprint(c, "530 Login incorrect.\r\n")
		case "QUIT":
			fmt.Fprint(c, "221 Goodbye.\r\n")
			return
		case "SYST":
			fmt.Fprint(c, "215 UNIX Type: L8\r\n")
		case "":
			return
		default:
			log.emit(event{Proto: "ftp", Port: port, SrcIP: ip, Event: "command", Command: line})
			fmt.Fprint(c, "530 Please login with USER and PASS.\r\n")
		}
	}
}

/* ---------------- SMTP (port 25) ----------------
   Postfix-style banner; capture AUTH LOGIN / AUTH PLAIN credentials. */

func handleSMTP(c net.Conn, log *sessionLogger, port int) {
	ip := srcIP(c)
	r := bufio.NewReader(c)
	fmt.Fprint(c, "220 mail01.nexusai.local ESMTP Postfix (Ubuntu)\r\n")

	for {
		line, ok := readLine(r)
		if line == "" && !ok {
			return
		}
		bumpDeadline(c)
		up := strings.ToUpper(line)
		switch {
		case strings.HasPrefix(up, "EHLO"), strings.HasPrefix(up, "HELO"):
			fmt.Fprint(c, "250-mail01.nexusai.local\r\n250-PIPELINING\r\n250-SIZE 52428800\r\n250-STARTTLS\r\n250-AUTH LOGIN PLAIN\r\n250 8BITMIME\r\n")
		case strings.HasPrefix(up, "AUTH LOGIN"):
			fmt.Fprint(c, "334 VXNlcm5hbWU6\r\n") // base64("Username:")
			userB64, _ := readLine(r)
			fmt.Fprint(c, "334 UGFzc3dvcmQ6\r\n") // base64("Password:")
			passB64, _ := readLine(r)
			log.emit(event{Proto: "smtp", Port: port, SrcIP: ip, Event: "login",
				Username: b64(userB64), Password: b64(passB64)})
			fmt.Fprint(c, "535 5.7.8 Error: authentication failed\r\n")
		case strings.HasPrefix(up, "AUTH PLAIN"):
			// Either "AUTH PLAIN <b64>" inline, or a follow-up line.
			payload := strings.TrimSpace(line[len("AUTH PLAIN"):])
			if payload == "" {
				fmt.Fprint(c, "334 \r\n")
				payload, _ = readLine(r)
			}
			u, p := decodeAuthPlain(payload)
			log.emit(event{Proto: "smtp", Port: port, SrcIP: ip, Event: "login",
				Username: u, Password: p})
			fmt.Fprint(c, "535 5.7.8 Error: authentication failed\r\n")
		case strings.HasPrefix(up, "MAIL FROM"), strings.HasPrefix(up, "RCPT TO"):
			log.emit(event{Proto: "smtp", Port: port, SrcIP: ip, Event: "envelope", Command: line})
			fmt.Fprint(c, "250 2.1.0 Ok\r\n")
		case strings.HasPrefix(up, "QUIT"):
			fmt.Fprint(c, "221 2.0.0 Bye\r\n")
			return
		default:
			fmt.Fprint(c, "250 2.0.0 Ok\r\n")
		}
	}
}

func b64(s string) string {
	if dec, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s)); err == nil {
		return string(dec)
	}
	return s
}

// AUTH PLAIN payload decodes to "authzid\0authcid\0password".
func decodeAuthPlain(payload string) (user, pass string) {
	dec, err := base64.StdEncoding.DecodeString(strings.TrimSpace(payload))
	if err != nil {
		return payload, ""
	}
	parts := strings.Split(string(dec), "\x00")
	if len(parts) >= 3 {
		return parts[1], parts[2]
	}
	return string(dec), ""
}

/* ---------------- MySQL (port 3306) ----------------
   Send a v10 server greeting, read the login packet, capture the username,
   answer with "Access denied". Password arrives hashed, so it is not logged. */

func handleMySQL(c net.Conn, log *sessionLogger, port int) {
	ip := srcIP(c)
	c.Write(buildMySQLGreeting())

	// Client login request packet: 4-byte header then payload; username is a
	// NUL-terminated string starting at payload offset 32. Read straight from
	// the conn (no bufio) so byte offsets stay exact.
	header := make([]byte, 4)
	if _, err := readFull(c, header); err != nil {
		return
	}
	plen := int(header[0]) | int(header[1])<<8 | int(header[2])<<16
	if plen <= 0 || plen > 1<<16 {
		return
	}
	payload := make([]byte, plen)
	if _, err := readFull(c, payload); err != nil {
		return
	}
	user := ""
	if len(payload) > 32 {
		if i := indexByte(payload[32:], 0); i >= 0 {
			user = string(payload[32 : 32+i])
		}
	}
	log.emit(event{Proto: "mysql", Port: port, SrcIP: ip, Event: "login", Username: user})

	// ERR packet (seq 2): 0xff, code 1045, '#', SQLSTATE, message.
	msg := fmt.Sprintf("Access denied for user '%s'@'%s' (using password: YES)", user, ip)
	body := []byte{0xff, 0x15, 0x04, '#', '2', '8', '0', '0', '0'}
	body = append(body, []byte(msg)...)
	c.Write(append(mysqlHeader(len(body), 2), body...))
}

func buildMySQLGreeting() []byte {
	var b []byte
	b = append(b, 10) // protocol version
	b = append(b, []byte("8.0.36")...)
	b = append(b, 0)
	b = append(b, 0x0b, 0, 0, 0)             // thread id
	b = append(b, []byte("abcdefgh")...)     // auth-plugin-data part 1
	b = append(b, 0)                         // filler
	b = append(b, 0xff, 0xf7)                // capability flags (low)
	b = append(b, 0x21)                      // charset utf8
	b = append(b, 0x02, 0x00)                // status flags
	b = append(b, 0xff, 0x81)                // capability flags (high)
	b = append(b, 21)                        // auth plugin data len
	b = append(b, make([]byte, 10)...)       // reserved
	b = append(b, []byte("ijklmnopqrst")...) // auth-plugin-data part 2 (12) ...
	b = append(b, 0)                         // ... NUL-terminated (13)
	b = append(b, []byte("mysql_native_password")...)
	b = append(b, 0)
	return append(mysqlHeader(len(b), 0), b...)
}

func mysqlHeader(n, seq int) []byte {
	return []byte{byte(n), byte(n >> 8), byte(n >> 16), byte(seq)}
}

/* ---------------- Elasticsearch (port 9200) ----------------
   Minimal HTTP: log the request line, return a believable ES root document. */

func handleElastic(c net.Conn, log *sessionLogger, port int) {
	ip := srcIP(c)
	r := bufioReader(c)
	reqLine, _ := readLine(r)
	// A request body here is the actual interesting payload -- a crafted
	// _search query (e.g. a Painless scripting injection attempt), not
	// just which path was hit. Previously the body was never read at all,
	// only the headers drained and discarded.
	contentLength := readHTTPHeaders(r)
	e := event{Proto: "elasticsearch", Port: port, SrcIP: ip, Event: "http_request", Command: reqLine}
	if body := readHTTPBody(r, contentLength); body != "" {
		e.Data = body
	}
	log.emit(e)

	body := `{
  "name" : "es-logs-01",
  "cluster_name" : "nexusai-logging-prod",
  "cluster_uuid" : "V1dQfSe2QByOMRPYk1gS3A",
  "version" : {
    "number" : "7.17.9",
    "build_flavor" : "default",
    "lucene_version" : "8.11.1"
  },
  "tagline" : "You Know, for Search"
}`
	fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=UTF-8\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
}

// readHTTPHeaders drains a minimal HTTP header block, returning the parsed
// Content-Length (0 if absent/unparseable) so the caller can read exactly
// the request body a real HTTP server would, rather than either dropping
// it or blocking on a body that was never sent.
func readHTTPHeaders(r *bufio.Reader) int {
	contentLength := 0
	for {
		h, ok := readLine(r)
		if h == "" || !ok {
			break
		}
		if name, value, found := strings.Cut(h, ":"); found && strings.EqualFold(strings.TrimSpace(name), "Content-Length") {
			contentLength = atoiSafe(strings.TrimSpace(value))
		}
	}
	return contentLength
}

// readHTTPBody reads up to contentLength bytes (capped, since this is a
// honeypot reading attacker-controlled input, not a real HTTP server) and
// returns a printable preview.
func readHTTPBody(r *bufio.Reader, contentLength int) string {
	if contentLength <= 0 {
		return ""
	}
	if contentLength > 8192 {
		contentLength = 8192
	}
	buf := make([]byte, contentLength)
	n, _ := io.ReadFull(r, buf)
	if n == 0 {
		return ""
	}
	return printable(buf[:n])
}

/* ---------------- Generic (raw byte logger) ----------------
   For protocols we don't emulate (MSSQL/TDS, MongoDB wire, Docker API): read
   what the client sends and log a printable + hex preview. */

func handleGeneric(c net.Conn, log *sessionLogger, port int) {
	ip := srcIP(c)
	buf := make([]byte, 2048)
	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	n, _ := c.Read(buf)
	if n > 0 {
		data := buf[:n]
		log.emit(event{Proto: protoForPort(port), Port: port, SrcIP: ip, Event: "data",
			Bytes: n, Data: printable(data)})
	}
}

func protoForPort(port int) string {
	switch port {
	case 1433:
		return "mssql"
	case 27017:
		return "mongodb"
	case 2375:
		return "docker"
	default:
		return "tcp"
	}
}

/* ---------------- small helpers ---------------- */

func printable(b []byte) string {
	var sb strings.Builder
	for _, ch := range b {
		if ch >= 0x20 && ch < 0x7f {
			sb.WriteByte(ch)
		} else {
			sb.WriteByte('.')
		}
	}
	s := sb.String()
	if len(s) > 512 {
		s = s[:512]
	}
	return s
}

func atoiSafe(s string) int {
	n := 0
	neg := false
	s = strings.TrimSpace(s)
	for i, ch := range s {
		if i == 0 && ch == '-' {
			neg = true
			continue
		}
		if ch < '0' || ch > '9' {
			break
		}
		n = n*10 + int(ch-'0')
	}
	if neg {
		return -n
	}
	return n
}

func indexByte(b []byte, target byte) int {
	for i, ch := range b {
		if ch == target {
			return i
		}
	}
	return -1
}

func readFull(r interface{ Read([]byte) (int, error) }, buf []byte) (int, error) {
	total := 0
	for total < len(buf) {
		n, err := r.Read(buf[total:])
		total += n
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

// bufioReader wraps a conn once per call site; fine for our short handlers.
// readCounted reads exactly n bytes. The room for them grows as they arrive and is
// covered before it is used, so announcing a length costs nobody anything.
func readCounted(r io.Reader, n int, need func(n int64) bool) ([]byte, error) {
	b := make([]byte, 0, min(n, 4<<10))
	for len(b) < n {
		if len(b) == cap(b) {
			size := min(n, 2*cap(b))
			if !need(int64(len(b) + size)) {
				return nil, errBusy
			}
			b = append(make([]byte, 0, size), b...)
		}
		m, err := r.Read(b[len(b):cap(b)])
		b = b[:len(b)+m]
		if err != nil && len(b) < n {
			return nil, err
		}
	}
	return b, nil
}

func bufioReader(c net.Conn) *bufio.Reader {
	return bufio.NewReader(c)
}
