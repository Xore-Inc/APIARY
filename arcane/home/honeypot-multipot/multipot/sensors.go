package main

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"strings"
	"time"
)

// sensors holds what the handlers share: the identity, the per-visitor state
// and the store for files a visitor sends.
type sensors struct {
	id      *identity
	log     *logger
	uploads *uploadStore
	mem     *byteBudget
	docker  *dockerServer
	redis   *redisServer
	android *androidStore
	missing map[string]string
}

func newSensors(id *identity, log *logger, uploads *uploadStore) *sensors {
	s := &sensors{id: id, log: log, uploads: uploads, mem: newByteBudget(memoryTotal, memoryPerSrc), missing: id.problems()}
	start := func(proto string, f func()) {
		if s.missing[proto] == "" {
			if err := guarded(func() error { f(); return nil }); err != nil {
				s.missing[proto] = err.Error()
			}
		}
	}
	start("docker", func() { s.docker = newDockerServer(id.Docker, uploads, s.mem) })
	start("redis", func() { s.redis = newRedisServer(id.Redis, s.mem) })
	start("adb", func() { s.android = newAndroidStore(id.Android) })
	return s
}

func setDeadline(c net.Conn, d time.Duration) { c.SetDeadline(time.Now().Add(d)) }

// loginDelay is how long a mail server with PAM behind it takes to refuse.
var loginDelay = func() time.Duration {
	return 1700*time.Millisecond + rand.N(2600*time.Millisecond)
}

/* ---------------- PostgreSQL (port 5432) ----------------
   Encryption negotiation, startup message, cleartext password, refusal. */

const (
	pgAuthTimeout = 60 * time.Second // authentication_timeout
	pgSSL         = 80877103
	pgGSS         = 80877104
	pgCancel      = 80877102
)

func (p *postgresIdentity) complete() bool {
	for _, l := range []string{p.AuthFailed, p.EmptyPassword, p.WrongMessage, p.Protocol, p.NoUser, p.Layout} {
		if l == "" {
			return false
		}
	}
	return true
}

func (s *sensors) handlePostgres(c net.Conn, log *sessionLogger, port int) {
	ip := srcIP(c)
	id := s.id.Postgres
	r := bufioReader(c)
	setDeadline(c, pgAuthTimeout)
	fatal := func(code, msg, file, line, routine string) {
		b := []byte("SFATAL\x00VFATAL\x00C" + code + "\x00M" + msg + "\x00F" + file + "\x00L" + line + "\x00R" + routine + "\x00\x00")
		c.Write(append(binary.BigEndian.AppendUint32([]byte{'E'}, uint32(len(b)+4)), b...))
	}
	raw := func(b []byte) {
		if len(b) > 0 {
			log.emit(event{Proto: "postgres", Port: port, SrcIP: ip, Event: "data", Bytes: len(b), Data: printable(b)})
		}
	}

	var version uint32
	var body []byte
	sslDone := false
	for {
		head := make([]byte, 4)
		n, err := readFull(r, head)
		if err != nil {
			raw(head[:n])
			return
		}
		size := int(binary.BigEndian.Uint32(head))
		if size < 8 || size > 10004 {
			rest, _ := r.Peek(r.Buffered())
			raw(append(head, rest...))
			return
		}
		body = make([]byte, size-4)
		if n, err := readFull(r, body); err != nil {
			raw(append(head, body[:n]...))
			return
		}
		version = binary.BigEndian.Uint32(body)
		if version == pgCancel {
			log.emit(event{Proto: "postgres", Port: port, SrcIP: ip, Event: "handshake", Data: "CancelRequest"})
			return
		}
		if version == pgSSL && !sslDone {
			// Asking is not a login, and a server without a certificate says so
			// and carries on in clear text on the same connection.
			sslDone = true
			log.emit(event{Proto: "postgres", Port: port, SrcIP: ip, Event: "handshake", Data: "SSLRequest"})
			c.Write([]byte{'N'})
			continue
		}
		if version == pgGSS {
			log.emit(event{Proto: "postgres", Port: port, SrcIP: ip, Event: "handshake", Data: "GSSENCRequest"})
			c.Write([]byte{'G'})
			// The client's token follows. Without a keytab it is never accepted
			// and the server hangs up; clients come back without GSSAPI.
			token := make([]byte, 4+16384)
			if n, _ := r.Read(token); n > 0 {
				raw(token[:n])
			}
			return
		}
		break
	}
	major, minor := version>>16, version&0xffff
	unsupported := fmt.Sprintf("unsupported frontend protocol %d.%d: server supports 3.0 to 3.0", major, minor)
	if major < 3 {
		raw(body)
		fmt.Fprintf(c, "EFATAL:  %s\n\x00", unsupported)
		return
	}
	if major > 3 {
		raw(body)
		fatal("0A000", unsupported, "postmaster.c", id.Protocol, "ProcessStartupPacket")
		return
	}
	params, options, ok := pgParams(body[4:])
	if !ok {
		raw(body)
		fatal("08P01", "invalid startup packet layout: expected terminator as last byte", "postmaster.c", id.Layout, "ProcessStartupPacket")
		return
	}
	user := params["user"]
	detail := ""
	if params["database"] != "" {
		detail = "database=" + params["database"]
	}
	client := params["application_name"]
	if minor > 0 || len(options) > 0 {
		b := binary.BigEndian.AppendUint32(nil, 3<<16)
		b = binary.BigEndian.AppendUint32(b, uint32(len(options)))
		for _, o := range options {
			b = append(append(b, o...), 0)
		}
		c.Write(append(binary.BigEndian.AppendUint32([]byte{'v'}, uint32(len(b)+4)), b...))
	}
	if user == "" {
		raw(body)
		fatal("28000", "no PostgreSQL user name specified in startup packet", "postmaster.c", id.NoUser, "ProcessStartupPacket")
		return
	}

	// AuthenticationCleartextPassword: 'R' Int32(8) Int32(3)
	c.Write([]byte{'R', 0, 0, 0, 8, 0, 0, 0, 3})
	login := event{Proto: "postgres", Port: port, SrcIP: ip, Event: "login", Username: user, Data: detail, Client: client}
	head := make([]byte, 5)
	if _, err := readFull(r, head); err != nil {
		log.emit(login)
		return
	}
	if head[0] != 'p' {
		log.emit(login)
		fatal("08P01", fmt.Sprintf("expected password response, got message type %d", head[0]), "auth.c", id.WrongMessage, "recv_password_packet")
		return
	}
	n := int(binary.BigEndian.Uint32(head[1:])) - 4
	if n < 0 || n > 65535 {
		log.emit(login)
		return
	}
	pw := make([]byte, n)
	if _, err := readFull(r, pw); err != nil {
		log.emit(login)
		return
	}
	login.Password = strings.TrimRight(string(pw), "\x00")
	log.emit(login)
	if login.Password == "" {
		fatal("28P01", "empty password returned by client", "auth.c", id.EmptyPassword, "recv_password_packet")
		return
	}
	fatal("28P01", fmt.Sprintf("password authentication failed for user \"%s\"", user), "auth.c", id.AuthFailed, "auth_failed")
}

// pgParams reads the name/value list of a startup message. options are the
// protocol extensions a newer client asks for.
func pgParams(b []byte) (params map[string]string, options []string, ok bool) {
	params = map[string]string{}
	for len(b) > 0 && b[0] != 0 {
		k, rest, found := cutNUL(b)
		if !found {
			return params, options, false
		}
		v, rest, found := cutNUL(rest)
		if !found {
			return params, options, false
		}
		b = rest
		if strings.HasPrefix(k, "_pq_.") {
			options = append(options, k)
			continue
		}
		params[k] = v
	}
	return params, options, len(b) == 1 && b[0] == 0
}

func cutNUL(b []byte) (string, []byte, bool) {
	i := indexByte(b, 0)
	if i < 0 {
		return "", nil, false
	}
	return string(b[:i]), b[i+1:], true
}

/* ---------------- VNC (port 5900) ----------------
   RFB 3.3, 3.7 and 3.8 with password authentication. */

const vncIdle = 20 * time.Second

func (s *sensors) handleVNC(c net.Conn, log *sessionLogger, port int) {
	ip := srcIP(c)
	r := bufioReader(c)
	setDeadline(c, vncIdle)
	c.Write([]byte("RFB 003.008\n"))
	hello := make([]byte, 12)
	n, err := readFull(r, hello)
	var major, minor int
	if err == nil {
		_, err = fmt.Sscanf(string(hello), "RFB %03d.%03d\n", &major, &minor)
	}
	if err != nil || major != 3 {
		if n > 0 {
			log.emit(event{Proto: "vnc", Port: port, SrcIP: ip, Event: "data", Bytes: n, Data: printable(hello[:n])})
		}
		return
	}
	log.emit(event{Proto: "vnc", Port: port, SrcIP: ip, Event: "handshake", Client: strings.TrimSpace(string(hello))})
	setDeadline(c, vncIdle)
	challenge := randomBytes(16)
	if minor < 7 {
		// The server decides: security type as a 32-bit number, then at once
		// the challenge.
		c.Write(append([]byte{0, 0, 0, 2}, challenge...))
	} else {
		c.Write([]byte{1, 2})
		pick := make([]byte, 1)
		if _, err := readFull(r, pick); err != nil {
			return
		}
		if pick[0] != 2 {
			log.emit(event{Proto: "vnc", Port: port, SrcIP: ip, Event: "data", Bytes: 1, Data: fmt.Sprintf("security type %d requested", pick[0])})
			return
		}
		c.Write(challenge)
	}
	setDeadline(c, vncIdle)
	resp := make([]byte, 16)
	if _, err := readFull(r, resp); err != nil {
		return
	}
	// With the challenge a weak password can be recovered offline.
	log.emit(event{Proto: "vnc", Port: port, SrcIP: ip, Event: "auth_attempt", Data: fmt.Sprintf("%x", resp), Challenge: fmt.Sprintf("%x", challenge)})
	out := []byte{0, 0, 0, 1}
	if minor >= 8 {
		out = binary.BigEndian.AppendUint32(out, uint32(len(s.id.VNC.FailureReason)))
		out = append(out, s.id.VNC.FailureReason...)
	}
	c.Write(out)
}

/* ---------------- SOCKS5 (port 1080) ----------------
   RFC 1928 negotiation and RFC 1929 login. The target of a request is logged;
   nothing is ever connected to. */

// socks5MethodNames maps RFC 1928 SOCKS5 auth method codes to readable
// names.
var socks5MethodNames = map[byte]string{
	0x00: "no-auth", 0x01: "GSSAPI", 0x02: "username-password", 0xff: "no-acceptable-methods",
}

// formatSOCKS5Methods renders the raw method-code list a client offered
// during the SOCKS5 handshake as a readable, comma-joined string.
func formatSOCKS5Methods(methods []byte) string {
	names := make([]string, len(methods))
	for i, m := range methods {
		if name, ok := socks5MethodNames[m]; ok {
			names[i] = name
		} else {
			names[i] = fmt.Sprintf("0x%02x", m)
		}
	}
	return strings.Join(names, ",")
}

// socksOutcome decides how a connection attempt ends. Nothing is tried; the same
// target always gets the same answer. A negative wait means no answer at all.
func socksOutcome(target string, port uint16) (code byte, wait time.Duration) {
	h := redisHash(fmt.Sprintf("%s:%d", target, port))
	jitter := time.Duration(h>>8%600) * time.Millisecond
	dst := net.ParseIP(target)
	switch {
	case target == "localhost" || dst != nil && (dst.IsLoopback() || dst.IsUnspecified()):
		return 0x05, time.Millisecond
	case dst == nil:
		return 0x04, 50*time.Millisecond + jitter
	case h%10 < 3:
		return 0x05, 20*time.Millisecond + jitter/4
	case h%10 < 6:
		return 0x04, 3*time.Second + jitter/10
	}
	return 0x04, 127*time.Second + jitter
}

// waitOut waits before a refusal, keeps what the client sends meanwhile, and
// reports false when the client gave up.
func waitOut(c net.Conn, r *bufio.Reader, wait time.Duration, first func([]byte)) bool {
	end := time.Now().Add(wait)
	buf := make([]byte, 2048)
	logged := false
	for {
		c.SetReadDeadline(end)
		n, err := r.Read(buf)
		if n > 0 && !logged {
			first(buf[:n])
			logged = true
		}
		if err != nil {
			var timeout net.Error
			c.SetDeadline(time.Now().Add(10 * time.Second))
			return errors.As(err, &timeout) && timeout.Timeout()
		}
	}
}

// socks4 answers the older protocol: request, user ID, optional host name.
func socks4(c net.Conn, r *bufio.Reader, cmd byte, emit func(kind, target string, data []byte, user string)) {
	b := make([]byte, 6)
	if _, err := readFull(r, b); err != nil {
		return
	}
	field := func() (string, bool) {
		var out []byte
		for len(out) < 512 {
			ch, err := r.ReadByte()
			if err != nil {
				return "", false
			}
			if ch == 0 {
				return string(out), true
			}
			out = append(out, ch)
		}
		return "", false
	}
	user, ok := field()
	if !ok {
		return
	}
	target := net.IP(b[2:6]).String()
	if b[2] == 0 && b[3] == 0 && b[4] == 0 && b[5] != 0 {
		if target, ok = field(); !ok {
			return
		}
	}
	port := binary.BigEndian.Uint16(b)
	emit(socksCommand(cmd), fmt.Sprintf("%s:%d", target, port), nil, user)
	_, wait := socksOutcome(target, port)
	if waitOut(c, r, wait, func(d []byte) { emit("data", "", d, "") }) {
		c.Write([]byte{0, 0x5b, 0, 0, 0, 0, 0, 0})
	}
}

func socksCommand(b byte) string {
	switch b {
	case 0x02:
		return "bind_request"
	case 0x03:
		return "udp_request"
	}
	return "connect_request"
}

func handleSOCKS5(c net.Conn, log *sessionLogger, port int) {
	ip := srcIP(c)
	r := bufio.NewReader(c)
	setDeadline(c, streamIdle)

	header := make([]byte, 2)
	n, err := readFull(r, header)
	if err == nil && header[0] == 0x04 && (header[1] == 1 || header[1] == 2) {
		socks4(c, r, header[1], func(kind, target string, data []byte, user string) {
			e := event{Proto: "socks5", Port: port, SrcIP: ip, Event: kind, Data: target, Username: user, Client: "SOCKS4"}
			if len(data) > 0 {
				e.Data, e.Bytes = printable(data), len(data)
			}
			log.emit(e)
		})
		return
	}
	if err != nil || header[0] != 0x05 {
		if n > 0 {
			rest, _ := r.Peek(r.Buffered())
			b := append(header[:n], rest...)
			log.emit(event{Proto: "socks5", Port: port, SrcIP: ip, Event: "data", Bytes: len(b), Data: printable(b)})
		}
		return
	}
	methods := make([]byte, int(header[1]))
	if _, err := readFull(r, methods); err != nil {
		return
	}
	// Which auth methods a client offers is a real fingerprint.
	log.emit(event{Proto: "socks5", Port: port, SrcIP: ip, Event: "handshake",
		Data: fmt.Sprintf("methods offered: %s", formatSOCKS5Methods(methods))})
	switch {
	case indexByte(methods, 0) >= 0:
		c.Write([]byte{0x05, 0x00})
	case indexByte(methods, 2) >= 0:
		c.Write([]byte{0x05, 0x02})
		user, pass, ok := socksLogin(r)
		if !ok {
			return
		}
		log.emit(event{Proto: "socks5", Port: port, SrcIP: ip, Event: "login", Username: user, Password: pass})
		c.Write([]byte{0x01, 0x01})
		return
	default:
		c.Write([]byte{0x05, 0xff})
		return
	}

	reply := func(code byte) { c.Write([]byte{0x05, code, 0x00, 0x01, 0, 0, 0, 0, 0, 0}) }
	req := make([]byte, 4)
	if _, err := readFull(r, req); err != nil || req[0] != 0x05 {
		return
	}
	size := 0
	switch req[3] {
	case 0x01:
		size = 4
	case 0x03:
		l, err := r.ReadByte()
		if err != nil {
			return
		}
		size = int(l)
	case 0x04:
		size = 16
	default:
		reply(0x08)
		return
	}
	addr := make([]byte, size+2)
	if _, err := readFull(r, addr); err != nil {
		return
	}
	target := string(addr[:size])
	if req[3] != 0x03 {
		target = net.IP(addr[:size]).String()
	}
	targetPort := binary.BigEndian.Uint16(addr[size:])
	log.emit(event{Proto: "socks5", Port: port, SrcIP: ip, Event: socksCommand(req[1]), Data: fmt.Sprintf("%s:%d", target, targetPort)})
	if req[1] != 0x01 {
		reply(0x07)
		return
	}
	code, wait := socksOutcome(target, targetPort)
	if waitOut(c, r, wait, func(d []byte) {
		log.emit(event{Proto: "socks5", Port: port, SrcIP: ip, Event: "data", Bytes: len(d), Data: printable(d)})
	}) {
		reply(code)
	}
}

func socksLogin(r *bufio.Reader) (user, pass string, ok bool) {
	field := func() (string, bool) {
		n, err := r.ReadByte()
		if err != nil {
			return "", false
		}
		b := make([]byte, n)
		_, err = readFull(r, b)
		return string(b), err == nil
	}
	if v, err := r.ReadByte(); err != nil || v != 1 {
		return "", "", false
	}
	if user, ok = field(); !ok {
		return "", "", false
	}
	pass, ok = field()
	return user, pass, ok
}

// streamIdle: these services do not close a silent connection themselves; the
// bridge in front does after five minutes.
const streamIdle = 5 * time.Minute

/* ---------------- HL7 / MLLP (port 2575) ----------------
   Messages between 0x0B and 0x1C 0x0D, each answered with an acknowledgement
   that names its control ID. */

const hl7Max = 256 << 10

func (s *sensors) handleHL7(c net.Conn, log *sessionLogger, port int) {
	ip := srcIP(c)
	r := bufio.NewReader(c)
	hold := &lease{b: s.mem, src: sourceKey(ip), t: log.turn}
	defer hold.release()
	for range 1000 {
		setDeadline(c, streamIdle)
		hold.release()
		msg, framed, err := readMLLP(r, hold)
		if len(msg) > 0 {
			if !strings.HasPrefix(string(msg), "MSH") || len(msg) < 8 {
				log.emit(event{Proto: "hl7", Port: port, SrcIP: ip, Event: "data", Bytes: len(msg), Data: printable(msg)})
			} else {
				log.emit(event{Proto: "hl7", Port: port, SrcIP: ip, Event: "message", Bytes: len(msg), Data: logText(msg)})
				if framed {
					fmt.Fprintf(c, "\x0b%s\x1c\r", s.hl7Ack(string(msg), time.Now()))
				}
			}
		}
		if err != nil {
			return
		}
	}
}

// readMLLP returns the next frame. Bytes outside a frame are returned too, once
// the sender stops, because they are what a scanner sends.
func readMLLP(r *bufio.Reader, hold *lease) (msg []byte, framed bool, err error) {
	for {
		b, err := r.ReadByte()
		if err != nil {
			return msg, false, err
		}
		switch {
		case b == 0x0b && !framed:
			if len(msg) > 0 {
				return msg, false, r.UnreadByte()
			}
			framed = true
		case b == 0x1c && framed:
			if next, err := r.Peek(1); err == nil && next[0] == '\r' {
				_, _ = r.ReadByte()
			}
			return msg, true, nil
		default:
			msg = append(msg, b)
			if len(msg) > hl7Max || !hold.need(int64(2*len(msg))) {
				return msg, false, io.ErrShortBuffer
			}
			if !framed && r.Buffered() == 0 {
				return msg, false, nil
			}
		}
	}
}

func (s *sensors) hl7Ack(msg string, now time.Time) string {
	head, _, _ := strings.Cut(strings.ReplaceAll(msg, "\n", "\r"), "\r")
	if len(head) < 4 {
		head = "MSH|^~\\&"
	}
	sep := head[3:4]
	f := strings.Split(head, sep)
	get := func(i int) string {
		if i < len(f) {
			return f[i]
		}
		return ""
	}
	or := func(v, def string) string {
		if v == "" {
			return def
		}
		return v
	}
	stamp := now.Format("20060102150405.000")
	// f[0] is "MSH" and f[1] the encoding characters, so MSH-n is f[n-1].
	kind := "ACK"
	if get(1) != "" {
		part := get(1)[:1]
		if p := strings.Split(get(8), part); len(p) > 1 && p[1] != "" {
			kind += part + p[1]
		}
	}
	out := []string{"MSH", get(1), or(get(4), s.id.HL7.Application), or(get(5), s.id.HL7.Facility), get(2), get(3), stamp, "", kind, stamp, or(get(10), "P"), or(get(11), "2.3")}
	return strings.Join(out, sep) + "\r" + strings.Join([]string{"MSA", "AA", get(9)}, sep) + "\r"
}
