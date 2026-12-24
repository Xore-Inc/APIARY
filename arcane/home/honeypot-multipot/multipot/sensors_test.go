package main

import (
	"archive/tar"
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

func init() { loginDelay = func() time.Duration { return time.Millisecond } }

const exampleIdentity = "testdata/identity.example.json"

func testSensors(t testing.TB) *sensors {
	t.Helper()
	id, err := loadIdentity(exampleIdentity)
	if err != nil {
		t.Fatal(err)
	}
	s := newSensors(id, &logger{out: io.Discard}, newUploadStore(t.TempDir(), 1<<20, 4<<20))
	if len(s.missing) != 0 {
		t.Fatalf("example identity is incomplete: %v", s.missing)
	}
	return s
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) events(t *testing.T) []event {
	l.mu.Lock()
	defer l.mu.Unlock()
	return decodeEvents(t, l.b.String())
}

// listen serves a handler on a real socket and returns its address.
func listen(t *testing.T, h func(net.Conn, *sessionLogger, int)) (string, *lockedBuffer) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	out := &lockedBuffer{}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				h(c, &sessionLogger{logger: &logger{out: out}, id: "t"}, 1)
			}()
		}
	}()
	return ln.Addr().String(), out
}

func waitEvent(t *testing.T, out *lockedBuffer, what string, ok func(event) bool) event {
	t.Helper()
	for range 200 {
		for _, e := range out.events(t) {
			if ok(e) {
				return e
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("no event: %s; got %+v", what, out.events(t))
	return event{}
}

func TestIdentityMissingKeepsPortsClosed(t *testing.T) {
	for _, path := range []string{"", filepath.Join(t.TempDir(), "absent")} {
		id, err := loadIdentity(path)
		if err == nil {
			t.Fatal("want an error")
		}
		out := &lockedBuffer{}
		s := newSensors(id, &logger{out: out}, newUploadStore("", 1, 1))
		up := map[string]bool{}
		for _, x := range services(s) {
			up[x.proto] = true
			if x.handler == nil {
				t.Errorf("%s would start without a handler", x.proto)
			}
		}
		if !up["elasticsearch"] {
			t.Error("elasticsearch does not depend on the identity file")
		}
		for _, p := range []string{"docker", "redis", "postgres", "vnc", "pop3", "imap", "hl7", "adb"} {
			if up[p] {
				t.Errorf("%s started without an identity", p)
			}
			waitEvent(t, out, p, func(e event) bool { return e.Proto == p && e.Event == "identity_missing" })
		}
	}
}

/* ---------------- Docker ---------------- */

type dockerClient struct {
	t    *testing.T
	base string
	out  *lockedBuffer
	s    *dockerServer
}

func newDockerClient(t *testing.T) *dockerClient {
	s := testSensors(t).docker
	addr, out := listen(t, s.handle)
	return &dockerClient{t, "http://" + addr, out, s}
}

func (d *dockerClient) do(method, path, body string) (int, http.Header, string) {
	d.t.Helper()
	req, _ := http.NewRequest(method, d.base+path, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		d.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header, string(b)
}

func (d *dockerClient) want(method, path, body string, code int, contains string) string {
	d.t.Helper()
	got, _, text := d.do(method, path, body)
	if got != code || !strings.Contains(text, contains) {
		d.t.Fatalf("%s %s: %d %q, want %d containing %q", method, path, got, text, code, contains)
	}
	return text
}

func TestDockerReads(t *testing.T) {
	d := newDockerClient(t)
	code, h, body := d.do("GET", "/_ping", "")
	if code != 200 || body != "OK" || h.Get("Api-Version") != "1.51" || h.Get("Swarm") != "inactive" {
		t.Fatalf("ping: %d %v %q", code, h, body)
	}
	d.want("GET", "/version", "", 200, `"Version":"28.5.2"`)
	d.want("GET", "/v1.44/version", "", 200, `"ApiVersion":"1.51"`)
	d.want("GET", "/v9.99/version", "", 400, "client version 9.99 is too new. Maximum supported API version is 1.51")
	d.want("GET", "/v1.10/info", "", 400, "client version 1.10 is too old")
	d.want("GET", "/containers/json?all=1", "", 200, `"Names":["/example-web"]`)
	d.want("GET", "/containers/example-web/json", "", 200, `"Status":"running"`)
	d.want("GET", "/containers/nope/json", "", 404, `{"message":"No such container: nope"}`)
	d.want("GET", "/images/json", "", 200, "busybox:latest")
	d.want("GET", "/info", "", 200, `"ContainersRunning":1`)
	d.want("GET", "/networks", "", 200, "bridge")
	d.want("GET", "/volumes", "", 200, "example-data")
	d.want("GET", "/services", "", 503, "not a swarm manager")
	d.want("GET", "/nope", "", 404, `{"message":"page not found"}`)
	d.want("GET", "/containers/example-web/logs?stdout=1", "", 200, "started")
	d.want("GET", "/containers/example-web/top", "", 200, "httpd -f")
	d.want("GET", "/containers/example-web/stats?stream=0&one-shot=1", "", 200, "cpu_stats")
	d.want("GET", "/system/df", "", 200, "LayersSize")
}

func TestDockerRunLifecycleIsRecorded(t *testing.T) {
	d := newDockerClient(t)
	create := `{"Image":"alpine","Cmd":["sh","-c","echo marker; id; exit 3"],"HostConfig":{"Binds":["/:/host"],"Privileged":true}}`
	d.want("POST", "/containers/create", create, 404, "No such image: alpine:latest")
	d.want("POST", "/images/create?fromImage=alpine&tag=latest", "", 200, "Status: Downloaded newer image for alpine:latest")
	d.want("POST", "/images/create?fromImage=other&tag=latest", "", 500, "server misbehaving")
	var c struct{ Id string }
	if err := json.Unmarshal([]byte(d.want("POST", "/containers/create?name=x1", create, 201, "Id")), &c); err != nil {
		t.Fatal(err)
	}
	d.want("POST", "/containers/x1/start", "", 204, "")
	d.want("POST", "/containers/x1/wait", "", 200, `{"StatusCode":3}`)
	d.want("GET", "/containers/"+c.Id+"/logs?stdout=1&stderr=1", "", 200, "marker\n")
	d.want("GET", "/containers/x1/json", "", 200, `"ExitCode":3`)
	d.want("POST", "/containers/x1/exec", `{"Cmd":["id"]}`, 409, "is not running")
	d.want("DELETE", "/containers/x1", "", 204, "")
	d.want("GET", "/containers/x1/json", "", 404, "No such container")

	waitEvent(t, d.out, "whole body", func(e event) bool { return e.Event == "http_request" && e.Data == create })
	waitEvent(t, d.out, "command line", func(e event) bool {
		return e.Event == "command" && e.Command == "sh -c echo marker; id; exit 3" && strings.Contains(e.Data, "bind=/:/host") && strings.Contains(e.Data, "privileged")
	})
}

func TestDockerExecStream(t *testing.T) {
	d := newDockerClient(t)
	var x struct{ Id string }
	_ = json.Unmarshal([]byte(d.want("POST", "/containers/example-web/exec", `{"AttachStdout":true,"Cmd":["echo","hello"]}`, 201, "Id")), &x)
	c, err := net.Dial("tcp", strings.TrimPrefix(d.base, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintf(c, "POST /v1.51/exec/%s/start HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: tcp\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}", x.Id)
	b, _ := io.ReadAll(c)
	if !bytes.HasPrefix(b, []byte("HTTP/1.1 101 UPGRADED\r\n")) || !bytes.HasSuffix(b, append([]byte{1, 0, 0, 0, 0, 0, 0, 6}, "hello\n"...)) {
		t.Fatalf("exec stream: %q", b)
	}
	d.want("GET", "/exec/"+x.Id+"/json", "", 200, `"ExitCode":0`)
}

func TestDockerKeepsVisitorsApart(t *testing.T) {
	s := testSensors(t).docker
	a, b := s.store.view("192.0.2.1", time.Now()), s.store.view("192.0.2.2", time.Now())
	a.ctrs = nil
	if len(b.ctrs) != 1 || len(s.store.view("192.0.2.3", time.Now()).ctrs) != 1 {
		t.Fatal("one visitor's change reached another")
	}
}

func TestDockerKeepsUploadedFiles(t *testing.T) {
	s := testSensors(t)
	addr, out := listen(t, s.docker.handle)
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	content := []byte("#!/bin/sh\necho sample\n")
	_ = w.WriteHeader(&tar.Header{Name: "../../x.sh", Mode: 0o755, Size: int64(len(content))})
	_, _ = w.Write(content)
	_ = w.Close()
	req, _ := http.NewRequest("PUT", "http://"+addr+"/containers/example-web/archive?path=/tmp", &b)
	resp, err := http.DefaultTransport.RoundTrip(req)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("%v %v", resp, err)
	}
	sum := sha256.Sum256(content)
	name := hex.EncodeToString(sum[:])
	waitEvent(t, out, "upload", func(e event) bool { return e.Event == "file_upload" && e.Shasum == name && e.Bytes == len(content) })
	st, err := os.Stat(filepath.Join(s.uploads.dir, name))
	if err != nil || st.Mode().Perm()&0o111 != 0 {
		t.Fatalf("capture missing or executable: %v %v", st, err)
	}
	entries, _ := os.ReadDir(s.uploads.dir)
	if len(entries) != 1 {
		t.Fatalf("unexpected files: %v", entries)
	}
}

func TestDockerBuildNamesItsImages(t *testing.T) {
	d := newDockerClient(t)
	base := d.s.store.id.imageByRef("busybox:latest")
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	text := "FROM busybox:latest\nENV A=1\nCOPY Dockerfile /f\nRUN echo marker\n"
	_ = w.WriteHeader(&tar.Header{Name: "Dockerfile", Mode: 0o644, Size: int64(len(text))})
	_, _ = w.Write([]byte(text))
	_ = w.Close()
	out := d.want("POST", "/build?t=x1", b.String(), 200, "marker")
	ids := regexp.MustCompile(`---\\u003e ([0-9a-f]{12})\\n`).FindAllStringSubmatch(out, -1)
	if len(ids) != 4 || ids[0][1] != shortImageID(base.ID) || !strings.Contains(out, "Successfully built "+ids[3][1]) {
		t.Fatalf("%v\n%s", ids, out)
	}
	if n := strings.Count(out, "Running in"); n != 2 {
		t.Errorf("%d steps have a container, want 2", n)
	}
	d.want("GET", "/images/x1/json", "", 200, `"Id":"sha256:`+ids[3][1])
}

func TestRedisAnswersBeforeItWaits(t *testing.T) {
	addr, _ := listen(t, testSensors(t).redis.handle)
	for _, sent := range []string{"GET / HTTP/1.0\r\n\r\n", "GET\r\nPI"} {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		c.SetDeadline(time.Now().Add(5 * time.Second))
		_, _ = c.Write([]byte(sent))
		want := "-ERR wrong number of arguments for 'get' command\r\n"
		b := make([]byte, len(want))
		if _, err := io.ReadFull(c, b); err != nil || string(b) != want {
			t.Errorf("%q: %q %v", sent, b, err)
		}
		c.Close()
	}
}

func TestDockerLogsWhatIsNotHTTP(t *testing.T) {
	addr, out := listen(t, testSensors(t).docker.handle)
	c, _ := net.Dial("tcp", addr)
	c.Write([]byte("\x16\x03\x01garbage\r\n\r\n"))
	_, _ = io.ReadAll(c)
	c.Close()
	waitEvent(t, out, "raw bytes", func(e event) bool { return e.Event == "data" && strings.Contains(e.Data, "garbage") })
}

/* ---------------- Redis ---------------- */

func TestRedisReplies(t *testing.T) {
	addr, out := listen(t, testSensors(t).redis.handle)
	c, _ := net.Dial("tcp", addr)
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	r := bufio.NewReader(c)
	for _, x := range [][2]string{
		{"PING", "+PONG"}, {"PING hi", "$2|hi"}, {"foo a", "-ERR unknown command `foo`, with args beginning with: `a`, "}, {`""`, "-ERR unknown command ``, with args beginning with: "},
		{"AUTH x", "-ERR AUTH <password> called without any password configured for the default user. Are you sure your configuration is correct?"},
		{"GET example:counter", "$2|41"}, {"INCR example:counter", ":42"}, {"SET k v", "+OK"}, {"GET k", "$1|v"}, {"TYPE example:queue", "+list"},
		{"GET example:queue", "-WRONGTYPE Operation against a key holding the wrong kind of value"},
		{"CONFIG SET dir /nowhere", "-ERR Changing directory: No such file or directory"}, {"CONFIG SET dir /tmp", "+OK"}, {"CONFIG GET dir", "*2|$3|dir|$4|/tmp"},
		{"SLAVEOF 192.0.2.9 6379", "+OK"}, {"ROLE", "*5|$5|slave|$9|192.0.2.9|:6379|$10|connecting|:-1"}, {"SLAVEOF NO ONE", "+OK"},
		{"MODULE LOAD /tmp/x.so", "-ERR Error loading the extension. Please check the server logs."},
		{"MULTI", "+OK"}, {"SET k 2", "+QUEUED"}, {"EXEC", "*1|+OK"}, {"GET", "-ERR wrong number of arguments for 'get' command"},
		{"COMMAND COUNT", ":205"}, {"SELECT 16", "-ERR DB index is out of range"}, {"SELECT 1", "+OK"}, {"DBSIZE", ":0"},
	} {
		fmt.Fprintf(c, "%s\r\n", x[0])
		for _, want := range strings.Split(x[1], "|") {
			got, err := r.ReadString('\n')
			if err != nil || got != want+"\r\n" {
				t.Fatalf("%s: got %q (%v), want %q", x[0], got, err, want)
			}
		}
	}
	c.Close()
	waitEvent(t, out, "login", func(e event) bool { return e.Event == "login" && e.Password == "x" })
	waitEvent(t, out, "slaveof", func(e event) bool { return e.Command == "SLAVEOF 192.0.2.9 6379" })

	// The change is there for the same source and gone for nobody else.
	c2, _ := net.Dial("tcp", addr)
	defer c2.Close()
	fmt.Fprint(c2, "GET k\r\n")
	if got, _ := bufio.NewReader(c2).ReadString('\n'); got != "$1\r\n" {
		t.Fatalf("write lost between connections: %q", got)
	}
}

func TestRedisInfoMoves(t *testing.T) {
	s := testSensors(t).redis
	v, id := s.view("192.0.2.1")
	c := &redisConn{s: s, v: v, id: id}
	now := time.Now()
	a, b := c.info("default", now), c.info("default", now.Add(time.Hour))
	if a == b || !strings.Contains(a, "uptime_in_seconds:") || !strings.Contains(a, "db0:keys=3,expires=1") {
		t.Fatalf("unexpected INFO: %s", a)
	}
}

/* ---------------- PostgreSQL ---------------- */

func pgStartup(kv ...string) []byte {
	b := binary.BigEndian.AppendUint32(nil, 196608)
	for _, s := range kv {
		b = append(append(b, s...), 0)
	}
	b = append(b, 0)
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(b)+4)), b...)
}

func TestPostgresNegotiatesThenAsksForThePassword(t *testing.T) {
	addr, out := listen(t, testSensors(t).handlePostgres)
	c, _ := net.Dial("tcp", addr)
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	r := bufio.NewReader(c)
	c.Write([]byte{0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f}) // SSLRequest
	if b, _ := r.ReadByte(); b != 'N' {
		t.Fatalf("SSLRequest answered with %q", b)
	}
	c.Write(pgStartup("user", "u1", "database", "d1"))
	auth := make([]byte, 9)
	if _, err := io.ReadFull(r, auth); err != nil || !bytes.Equal(auth, []byte{'R', 0, 0, 0, 8, 0, 0, 0, 3}) {
		t.Fatalf("no password request on the same connection: %v %v", auth, err)
	}
	c.Write(append([]byte{'p', 0, 0, 0, 7}, "pw\x00"...))
	b, _ := io.ReadAll(r)
	if want := "SFATAL\x00VFATAL\x00C28P01\x00Mpassword authentication failed for user \"u1\"\x00Fauth.c\x00L1\x00Rauth_failed\x00\x00"; len(b) < 5 || string(b[5:]) != want {
		t.Fatalf("got %q", b)
	}
	waitEvent(t, out, "login", func(e event) bool {
		return e.Event == "login" && e.Username == "u1" && e.Password == "pw" && e.Data == "database=d1"
	})
	logins := 0
	for _, e := range out.events(t) {
		if e.Event == "login" {
			logins++
		}
	}
	if logins != 1 {
		t.Fatalf("negotiation counted as a login: %+v", out.events(t))
	}
}

/* ---------------- VNC ---------------- */

func TestVNCVersions(t *testing.T) {
	addr, out := listen(t, testSensors(t).handleVNC)
	for _, x := range []struct {
		version string
		pick    bool
		tail    string
	}{{"003.008", true, "\x00\x00\x00\x0fExample failure"}, {"003.007", true, ""}, {"003.003", false, ""}} {
		c, _ := net.Dial("tcp", addr)
		c.SetDeadline(time.Now().Add(5 * time.Second))
		_, _ = io.ReadFull(c, make([]byte, 12))
		fmt.Fprintf(c, "RFB %s\n", x.version)
		if x.pick {
			_, _ = io.ReadFull(c, make([]byte, 2))
			c.Write([]byte{2})
			_, _ = io.ReadFull(c, make([]byte, 16))
		} else {
			b := make([]byte, 20)
			if _, _ = io.ReadFull(c, b); !bytes.Equal(b[:4], []byte{0, 0, 0, 2}) {
				t.Fatalf("%s: %v", x.version, b)
			}
		}
		c.Write(make([]byte, 16))
		if b, _ := io.ReadAll(c); string(b) != "\x00\x00\x00\x01"+x.tail {
			t.Fatalf("%s: %q", x.version, b)
		}
		c.Close()
	}
	waitEvent(t, out, "challenge", func(e event) bool { return e.Event == "auth_attempt" && e.Challenge != "" })
}

/* ---------------- mail ---------------- */

func talk(t *testing.T, addr string, steps ...string) string {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	for _, s := range steps {
		fmt.Fprintf(c, "%s\r\n", s)
	}
	b, _ := io.ReadAll(c)
	return string(b)
}

func TestMailDialogues(t *testing.T) {
	s := testSensors(t)
	pop, popLog := listen(t, s.handlePOP3)
	if got := talk(t, pop, "CAPA", "PASS x", "USER bob", "PASS x", "AUTH PLAIN", "AGJvYgB5", "QUIT"); got != "+OK Example ready.\r\n+OK\r\nCAPA\r\nTOP\r\nUIDL\r\nUSER\r\nSASL PLAIN\r\n.\r\n-ERR No username given.\r\n+OK\r\n-ERR [AUTH] Authentication failed.\r\n+ \r\n-ERR [AUTH] Authentication failed.\r\n+OK Logging out\r\n" {
		t.Errorf("POP3: %q", got)
	}
	waitEvent(t, popLog, "SASL login", func(e event) bool { return e.Event == "login" && e.Username == "bob" && e.Password == "y" })
	imap, imapLog := listen(t, s.handleIMAP)
	if got := talk(t, imap, "a NOOP", `b LOGIN "bob" "x y"`, "c LOGIN {3}", "eve {1}", "z", "d LOGOUT"); got != "* OK [CAPABILITY IMAP4rev1 AUTH=PLAIN] Example ready.\r\na OK NOOP completed.\r\nb NO [AUTHENTICATIONFAILED] Authentication failed.\r\n+ OK\r\n+ OK\r\nc NO [AUTHENTICATIONFAILED] Authentication failed.\r\n* BYE Logging out\r\nd OK Logout completed.\r\n" {
		t.Errorf("IMAP: %q", got)
	}
	waitEvent(t, imapLog, "literal login", func(e event) bool { return e.Event == "login" && e.Username == "eve" && e.Password == "z" })
	if got := talk(t, imap, "x", "", "y"); !strings.HasSuffix(got, "* BYE Too many invalid IMAP commands.\r\n") {
		t.Errorf("IMAP limit: %q", got)
	}
}

/* ---------------- SOCKS, HL7, ADB ---------------- */

func TestSOCKSVariants(t *testing.T) {
	addr, out := listen(t, handleSOCKS5)
	for _, x := range [][2]string{
		{"\x05\x01\x01", "\x05\xff"},
		{"\x05\x01\x02\x01\x01u\x01p", "\x05\x02\x01\x01"},
		{"\x05\x01\x00\x05\x01\x00\x01\x7f\x00\x00\x01\x00\x50", "\x05\x00\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00"},
		{"\x05\x01\x00\x05\x02\x00\x01\x7f\x00\x00\x01\x00\x50", "\x05\x00\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00"},
		{"\x04\x01\x00\x50\x7f\x00\x00\x01me\x00", "\x00\x5b\x00\x00\x00\x00\x00\x00"},
	} {
		c, _ := net.Dial("tcp", addr)
		c.SetDeadline(time.Now().Add(5 * time.Second))
		c.Write([]byte(x[0]))
		if b, _ := io.ReadAll(c); string(b) != x[1] {
			t.Errorf("%q: got %q, want %q", x[0], b, x[1])
		}
		c.Close()
	}
	waitEvent(t, out, "login", func(e event) bool { return e.Event == "login" && e.Username == "u" && e.Password == "p" })
	waitEvent(t, out, "socks4", func(e event) bool { return e.Client == "SOCKS4" && e.Data == "127.0.0.1:80" })
	for i := range 200 {
		target := fmt.Sprintf("198.51.100.%d", i)
		a, wa := socksOutcome(target, 80)
		b, wb := socksOutcome(target, 80)
		if a == 0 || a != b || wa != wb {
			t.Fatalf("%s: outcome %d %v / %d %v", target, a, wa, b, wb)
		}
	}
}

func TestHL7AcknowledgesTheMessage(t *testing.T) {
	s := testSensors(t)
	now := time.Date(2026, 5, 6, 7, 8, 9, 0, time.UTC)
	got := s.hl7Ack("MSH|^~\\&|LAB|WARD|HIS|MAIN|20260101||ORU^R01|C-77|P|2.5\rPID|1\r", now)
	if want := "MSH|^~\\&|HIS|MAIN|LAB|WARD|20260506070809.000||ACK^R01|20260506070809.000|P|2.5\rMSA|AA|C-77\r"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	if got := s.hl7Ack("MSH|^~\\&", now); !strings.Contains(got, "EXAMPLEAPP|EXAMPLEFAC") {
		t.Fatalf("got %q", got)
	}
	addr, _ := listen(t, s.handleHL7)
	c, _ := net.Dial("tcp", addr)
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	r := bufio.NewReader(c)
	for range 2 { // the connection stays open for the next message
		fmt.Fprint(c, "\x0bMSH|^~\\&|A|B|C|D|1||ADT^A01|7|P|2.3\r\x1c\r")
		if b, err := r.ReadString('\x1c'); err != nil || !strings.Contains(b, "MSA|AA|7") {
			t.Fatalf("%q %v", b, err)
		}
	}
}

func adbDial(t *testing.T, addr string) (net.Conn, *bufio.Reader) {
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(5 * time.Second))
	r := bufio.NewReader(c)
	c.Write(encodeADB(adbCNXN, 0x01000000, 4096, []byte("host::")))
	if m := decodeADBHeader(t, r); !strings.HasPrefix(string(m.Data), "device::") {
		t.Fatalf("banner %q", m.Data)
	}
	return c, r
}

func TestADBShellPrintsAndPushKeepsTheFile(t *testing.T) {
	s := testSensors(t)
	addr, out := listen(t, s.handleADB)
	c, r := adbDial(t, addr)
	defer c.Close()
	c.Write(encodeADB(adbOPEN, 9, 0, []byte("shell:getprop ro.product.model\x00")))
	if m := decodeADBHeader(t, r); m.Command != adbOKAY || m.Arg1 != 9 {
		t.Fatalf("%+v", m)
	}
	m := decodeADBHeader(t, r)
	if m.Command != adbWRTE || string(m.Data) != "Example\r\n" {
		t.Fatalf("%x %q", m.Command, m.Data)
	}
	c.Write(encodeADB(adbOKAY, 9, m.Arg0, nil))
	if m := decodeADBHeader(t, r); m.Command != adbCLSE {
		t.Fatalf("%+v", m)
	}

	c.Write(encodeADB(adbOPEN, 10, 0, []byte("sync:\x00")))
	m = decodeADBHeader(t, r)
	data := bytes.Repeat([]byte("sample"), 100)
	target := "/data/local/tmp/x,33261"
	msg := adbSyncReply("SEND", uint32(len(target)), target)
	msg = append(msg, adbSyncReply("DATA", uint32(len(data)), string(data))...)
	msg = append(msg, adbSyncReply("DONE", 1, "")...)
	c.Write(encodeADB(adbWRTE, 10, m.Arg0, msg))
	decodeADBHeader(t, r) // OKAY for the block
	if m := decodeADBHeader(t, r); m.Command != adbWRTE || string(m.Data) != "OKAY\x00\x00\x00\x00" {
		t.Fatalf("%x %q", m.Command, m.Data)
	}
	sum := sha256.Sum256(data)
	e := waitEvent(t, out, "push", func(e event) bool { return e.Event == "file_upload" })
	if e.Shasum != hex.EncodeToString(sum[:]) || !strings.Contains(e.Data, "/data/local/tmp/x") {
		t.Fatalf("%+v", e)
	}
	if _, err := os.Stat(filepath.Join(s.uploads.dir, e.Shasum)); err != nil {
		t.Fatal(err)
	}
}

/* ---------------- uploads and the shell model ---------------- */

func TestUploadLimits(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".part-old"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	u := newUploadStore(dir, 10, 25)
	for i, tc := range []struct {
		ip, text string
		want     bool
		why      string
	}{
		{"192.0.2.9", "0123456789X", false, "over the limit of one file"},
		{"192.0.2.1", "0123456789", true, "at the limit"},
		{"192.0.2.1", "0123456789", true, "the same file again"},
		{"192.0.2.1", "abc", false, "one visitor's day is used up"},
		{"192.0.2.2", "abcdefghij", true, "another visitor"},
		{"192.0.2.3", "klmnop", false, "over the total"},
		{"192.0.2.3", "klm", true, "still fits"},
	} {
		if _, _, _, kept := u.save(tc.ip, strings.NewReader(tc.text), u.maxFile); kept != tc.want {
			t.Errorf("%d: kept=%v: %s", i, kept, tc.why)
		}
	}
	entries, _ := os.ReadDir(u.dir)
	if len(entries) != 3 || u.used != 23 {
		t.Errorf("used %d, files: %v", u.used, entries)
	}
	var done []func()
	for range maxUploadsPerSrc {
		done = append(done, u.begin("192.0.2.1"))
	}
	if u.begin("192.0.2.1") != nil || u.begin("192.0.2.2") == nil {
		t.Error("the number of uploads of one visitor is not limited")
	}
	done[0]()
	if u.begin("192.0.2.1") == nil {
		t.Error("a place was not given back")
	}
}

func TestShellModelStaysBounded(t *testing.T) {
	s := testSensors(t).docker
	v := s.store.view("192.0.2.7", time.Now())
	for _, src := range []string{
		"while true; do echo x; done", "a(){ a; }; a", strings.Repeat("$(", 4000), strings.Repeat("(", 4000),
		"for i in 1 2 3; do for j in 1 2 3; do for k in 1 2 3; do seq 100000; done; done; done", "yes", "cat /dev/zero", "dd if=/dev/zero bs=1G count=100",
		strings.Repeat("echo a | ", 5000) + "cat", "sleep 999999999", "seq 1 99999999999", "printf '%999999999d' 1", "head -c 99999999999 /dev/urandom",
	} {
		done := make(chan simResult, 1)
		go func() {
			res, _ := s.store.env(v, v.ctrs[0], nil, "", "", time.Now()).runArgv([]string{"sh", "-c", src}, nil)
			done <- res
		}()
		select {
		case res := <-done:
			if n := len(res.output()); n > simMaxOutput {
				t.Errorf("%.40q printed %d bytes", src, n)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%.40q did not finish", src)
		}
	}
}
