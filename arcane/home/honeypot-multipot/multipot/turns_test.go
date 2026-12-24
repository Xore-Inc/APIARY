package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// pairOf returns both ends of a real connection: only those have a state.
func pairOf(t *testing.T) (server, client net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if client, err = net.Dial("tcp", ln.Addr().String()); err != nil {
		t.Fatal(err)
	}
	if server, err = ln.Accept(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close(); client.Close() })
	return server, client
}

/* ---------------- turns ---------------- */

func spin(d time.Duration) {
	for end := time.Now().Add(d); time.Now().Before(end); {
	}
}

func TestTurnsAreFairAndLeaveRoom(t *testing.T) {
	g := newTurnGate()
	var mu sync.Mutex
	busy, most := 0, 0
	got := map[string]time.Duration{}
	var wg sync.WaitGroup
	begin := time.Now()
	end := begin.Add(1200 * time.Millisecond)
	work := func(src string) {
		defer wg.Done()
		me := &turn{g: g, src: src}
		for time.Now().Before(end) {
			me.enter()
			mu.Lock()
			busy++
			most = max(most, busy)
			mu.Unlock()
			at := time.Now()
			spin(4 * time.Millisecond)
			mu.Lock()
			got[src] += time.Since(at)
			busy--
			mu.Unlock()
			me.leave()
		}
	}
	// One address with twenty connections against one with a single one.
	for range 20 {
		wg.Add(1)
		go work("many")
	}
	wg.Add(1)
	go work("one")
	wg.Wait()
	all := time.Since(begin)
	if most != 1 {
		t.Errorf("%d turns at the same time", most)
	}
	if got["one"]*2 < got["many"] {
		t.Errorf("the address with one connection got %v, the other %v", got["one"], got["many"])
	}
	if used := got["one"] + got["many"]; float64(used) > float64(all)*turnShare*1.3+float64(turnBurst) {
		t.Errorf("%v of %v used", used, all)
	}
	if g.busy || len(g.next) != 0 {
		t.Error("the gate is not free at the end")
	}
}

func TestTurnIsGivenUpWhileWaiting(t *testing.T) {
	g := newTurnGate()
	server, client := pairOf(t)
	a, b := &turn{g: g, src: "a", conn: server}, &turn{g: g, src: "b"}
	done := make(chan bool)
	go func() {
		a.enter()
		defer a.leave()
		_, _ = (&turnConn{server, a}).Read(make([]byte, 1)) // nothing comes
		done <- a.held
	}()
	time.Sleep(20 * time.Millisecond)
	free := make(chan struct{})
	go func() { b.enter(); b.leave(); close(free) }()
	select {
	case <-free:
	case <-time.After(5 * time.Second):
		t.Fatal("a connection that waits for input keeps the turn")
	}
	client.Write([]byte("x"))
	if !<-done {
		t.Error("the turn did not come back after the wait")
	}
	func() {
		defer func() { _ = recover() }()
		b.enter()
		defer b.leave()
		b.out(func() { panic("x") })
	}()
	c := &turn{g: g, src: "c"}
	c.enter() // hangs if a panic kept the turn
	c.leave()
}

func TestTurnLinesStayFew(t *testing.T) {
	g := newTurnGate()
	for i := range 3 * turnLines {
		x := &turn{g: g, src: fmt.Sprint(i)}
		x.enter()
		x.leave()
	}
	if len(g.lines) > turnLines {
		t.Errorf("%d addresses remembered", len(g.lines))
	}
}

func TestSleepEndsWithTheConnection(t *testing.T) {
	for _, strict := range []bool{false, true} {
		server, client := pairOf(t)
		x := &turn{g: newTurnGate(), src: "a", conn: server, strict: strict}
		x.enter()
		// Unread input must not hide that the client left.
		client.Write([]byte("unread"))
		client.(*net.TCPConn).CloseWrite()
		time.Sleep(20 * time.Millisecond)
		if there := x.sleep(20 * time.Millisecond); there == strict {
			t.Errorf("strict=%v: there=%v after the client finished sending", strict, there)
		}
		x.ended = time.Now().Add(-2 * halfOpen)
		if !strict && x.sleep(20*time.Millisecond) {
			t.Error("a client that finished sending long ago still counts as there")
		}
		x.leave()
	}
	server, client := pairOf(t)
	x := &turn{g: newTurnGate(), src: "a", conn: server}
	client.(*net.TCPConn).SetLinger(0)
	client.Close()
	begin := time.Now()
	if x.sleep(time.Minute) || time.Since(begin) > 5*time.Second {
		t.Error("a sleep outlives a closed connection")
	}
}

/* ---------------- memory ---------------- */

func TestNobodyTakesEverything(t *testing.T) {
	b := newByteBudget(memoryTotal, memoryPerSrc)
	for i := range 100 {
		for b.take(fmt.Sprint("hog", i), 64<<10, 0) {
		}
	}
	if !b.take("new", 64<<10, 0) {
		t.Error("a hundred greedy visitors leave nothing for the next one")
	}
	for i := range 1000 {
		b.take(fmt.Sprint("more", i), memoryFloor, 0)
	}
	if b.free < -memoryExtra {
		t.Errorf("%d bytes beyond the reserve", -memoryExtra-b.free)
	}
}

func TestLeaseSetNeverWaits(t *testing.T) {
	b := newByteBudget(1<<20, 1<<20)
	b.take("other", 500<<10, 0)
	l := &lease{b: b, src: "a"}
	begin := time.Now()
	if l.set(900<<10) || time.Since(begin) > time.Second {
		t.Error("no room, but it was granted or waited for")
	}
	if !l.set(100<<10) || !l.set(20<<10) || l.held != 32<<10 {
		t.Errorf("holds %d", l.held)
	}
	l.release()
	if b.free != 524<<10 {
		t.Errorf("%d free", b.free)
	}
}

func TestAnnouncedLengthsCostNothing(t *testing.T) {
	s := testSensors(t)
	addr, _ := listen(t, s.redis.handle)
	adb, _ := listen(t, s.handleADB)
	for range 20 {
		c, _ := net.Dial("tcp", addr)
		defer c.Close()
		io.WriteString(c, "*8\r\n$1048576\r\n")
		a, _ := net.Dial("tcp", adb)
		defer a.Close()
		head := make([]byte, 24)
		binary.LittleEndian.PutUint32(head, adbCNXN)
		binary.LittleEndian.PutUint32(head[12:], 64<<10)
		a.Write(head)
	}
	time.Sleep(100 * time.Millisecond)
	s.mem.mu.Lock()
	defer s.mem.mu.Unlock()
	if s.mem.free != memoryTotal {
		t.Errorf("%d bytes taken by announcements", memoryTotal-s.mem.free)
	}
}

// budgetSettles waits until the budget holds at least or at most n bytes.
func budgetSettles(b *byteBudget, ok func(used int64) bool) (used int64) {
	for range 500 {
		b.mu.Lock()
		used = memoryTotal - b.free
		b.mu.Unlock()
		if ok(used) {
			return used
		}
		time.Sleep(10 * time.Millisecond)
	}
	return used
}

func execOn(t *testing.T, d *dockerClient, cmd string) string {
	t.Helper()
	id := ""
	for _, c := range d.s.store.id.Containers {
		id = c.ID
		break
	}
	body, _ := json.Marshal(map[string]any{"AttachStdout": true, "Cmd": []string{"sh", "-c", cmd}})
	code, _, text := d.do("POST", "/containers/"+id+"/exec", string(body))
	var x struct {
		ID string `json:"Id"`
	}
	if json.Unmarshal([]byte(text), &x) != nil || x.ID == "" {
		t.Fatalf("exec: %d %s", code, text)
	}
	return x.ID
}

func startExecOn(t *testing.T, d *dockerClient, id, body string) *net.TCPConn {
	t.Helper()
	c, err := net.Dial("tcp", strings.TrimPrefix(d.base, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.(*net.TCPConn).SetReadBuffer(2048)
	fmt.Fprintf(c, "POST /exec/%s/start HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: tcp\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", id, len(body), body)
	return c.(*net.TCPConn)
}

func TestUnreadOutputIsCounted(t *testing.T) {
	s := testSensors(t).docker
	addr, out := listen(t, func(c net.Conn, log *sessionLogger, port int) {
		fixBuffers(c)
		s.handle(c, log, port)
	})
	d := &dockerClient{t, "http://" + addr, out, s}
	b := s.mem
	var open []*net.TCPConn
	for range 4 {
		open = append(open, startExecOn(t, d, execOn(t, d, "for i in 1 2 3 4 5 6 7; do seq 1 4096; done"), "{}"))
	}
	if used := budgetSettles(b, func(n int64) bool { return n >= 4*128<<10 }); used < 4*128<<10 {
		t.Errorf("four unread outputs count %d bytes", used)
	}
	// A client that does read gets everything, in pieces of the usual size.
	open[0].SetReadDeadline(time.Now().Add(20 * time.Second))
	r := bufio.NewReader(open[0])
	resp, err := http.ReadResponse(r, nil)
	if err != nil || resp.StatusCode != 101 {
		t.Fatalf("%v %v", resp, err)
	}
	got := 0
	for {
		head := make([]byte, 8)
		if _, err := io.ReadFull(r, head); err != nil {
			break
		}
		n := int(binary.BigEndian.Uint32(head[4:]))
		if n > dockerPiece {
			t.Fatalf("a piece of %d bytes", n)
		}
		if _, err := io.CopyN(io.Discard, r, int64(n)); err != nil {
			t.Fatal(err)
		}
		got += n
	}
	if got != simMaxOutput {
		t.Errorf("%d bytes read", got)
	}
	for _, c := range open {
		c.SetLinger(0)
		c.Close()
	}
	if used := budgetSettles(b, func(n int64) bool { return n == 0 }); used != 0 {
		t.Errorf("%d bytes still count after everybody left", used)
	}
}

func TestInteractiveWaitsOnce(t *testing.T) {
	d := newDockerClient(t)
	body, _ := json.Marshal(map[string]any{"AttachStdin": true, "AttachStdout": true, "Tty": true, "Cmd": []string{"sh"}})
	_, _, text := d.do("POST", "/containers/"+d.s.store.id.Containers[0].ID+"/exec", string(body))
	var x struct {
		ID string `json:"Id"`
	}
	_ = json.Unmarshal([]byte(text), &x)
	begin := time.Now()
	c := startExecOn(t, d, x.ID, `{"Tty":true}`)
	io.WriteString(c, "for i in 1 2 3; do echo x; sleep 1; done; exit\n")
	c.SetDeadline(time.Now().Add(20 * time.Second))
	_, _ = io.Copy(io.Discard, c)
	if took := time.Since(begin); took < 2900*time.Millisecond || took > 4500*time.Millisecond {
		t.Errorf("three seconds of sleep took %v", took)
	}
}

func TestRedisRepliesOutsideTheLock(t *testing.T) {
	s := testSensors(t).redis
	addr, _ := listen(t, s.handle)
	cmd := func(words ...string) string {
		out := fmt.Sprintf("*%d\r\n", len(words))
		for _, w := range words {
			out += fmt.Sprintf("$%d\r\n%s\r\n", len(w), w)
		}
		return out
	}
	big := strings.Repeat("x", 600<<10)
	if got := talkRaw(t, addr, cmd("SET", "k", big)+cmd("QUIT")); got != "+OK\r\n+OK\r\n" {
		t.Fatalf("%.80q", got)
	}
	slow, _ := net.Dial("tcp", addr)
	defer slow.Close()
	slow.(*net.TCPConn).SetReadBuffer(2048)
	io.WriteString(slow, strings.Repeat(cmd("GET", "k"), 20))
	if used := budgetSettles(s.mem, func(n int64) bool { return n >= 600<<10 }); used < 600<<10 || used > 700<<10 {
		t.Errorf("an unread value counts %d bytes", used)
	}
	begin := time.Now()
	if got := talkRaw(t, addr, cmd("SET", "other", "1")+cmd("GET", "other")+cmd("QUIT")); got != "+OK\r\n$1\r\n1\r\n+OK\r\n" || time.Since(begin) > 5*time.Second {
		t.Errorf("a second connection waits for the slow one: %.80q", got)
	}
	// One value many times is long, but not big.
	want := "*1000\r\n" + strings.Repeat("$614400\r\n"+big+"\r\n", 1)
	many, _ := net.Dial("tcp", addr)
	defer many.Close()
	io.WriteString(many, cmd(append([]string{"MGET"}, slices.Repeat([]string{"k"}, 1000)...)...))
	got := make([]byte, len(want))
	many.SetReadDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.ReadFull(many, got); err != nil || string(got) != want {
		t.Errorf("%v %.60q", err, got)
	}
}

func TestRedisExecInPieces(t *testing.T) {
	addr, _ := listen(t, testSensors(t).redis.handle)
	got := talkRaw(t, addr, "RPUSH l a b\r\nMULTI\r\nLPUSH l c d d\r\nSADD s x y x\r\nHSET h f 1 g 2 f 3\r\nLRANGE l 0 -1\r\nEXEC\r\nSADD s y z\r\nHMGET h f g n\r\nHSET h g 4 i 5\r\nQUIT\r\n")
	want := ":2\r\n+OK\r\n" + strings.Repeat("+QUEUED\r\n", 4) + "*4\r\n:5\r\n:2\r\n:2\r\n*5\r\n$1\r\nd\r\n$1\r\nd\r\n$1\r\nc\r\n$1\r\na\r\n$1\r\nb\r\n:1\r\n*3\r\n$1\r\n3\r\n$1\r\n2\r\n$-1\r\n:1\r\n+OK\r\n"
	if got != want {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}

func TestLongCommandsStayCheap(t *testing.T) {
	s := testSensors(t).redis
	v, id := s.view("192.0.2.1")
	c := &redisConn{s: s, v: v, w: &redisReply{}, id: id}
	many := make([]string, 0, 1002)
	for i := range 1000 {
		many = append(many, fmt.Sprint("v", i))
	}
	begin := time.Now()
	for range 20 {
		for _, w := range [][]string{{"lpush", "l"}, {"sadd", "s"}, {"hset", "h"}, {"hmget", "h"}} {
			c.locked(w[0], append(w, many...), false)
		}
	}
	names := make([]string, 2300)
	for i := range names {
		names[i] = fmt.Sprint("a", i)
	}
	for range 20 {
		c.eval("local "+strings.Join(names, ",")+" return 1", nil, nil)
	}
	if took := time.Since(begin); took > 2*time.Second {
		t.Errorf("took %v", took)
	}
}

func TestLuaDeclarations(t *testing.T) {
	for src, want := range map[string]string{
		"local a,b,c=1,2 return b":              "",
		"local a,b=1 return d":                  "d",
		"for k,v in pairs(KEYS) do x=v end":     "",
		"local function f() end return f":       "",
		"function g(a) end return g":            "a",
		"return redis.foo":                      "",
		", a":                                   "a",
		"local a return a,b":                    "b",
		"local a = {1,z}":                       "z",
		"local a, b, c, d return a..b..c..d..e": "e",
	} {
		toks, _ := luaLex(src)
		if got, _ := luaUnknown(toks); got != want {
			t.Errorf("%q: %q, want %q", src, got, want)
		}
	}
}

func TestADBSessionEndsWithTheClient(t *testing.T) {
	s := testSensors(t)
	ended := make(chan struct{})
	addr, out := listen(t, func(c net.Conn, log *sessionLogger, port int) {
		log.turn = &turn{g: newTurnGate(), src: "a", conn: c}
		log.turn.enter()
		defer log.turn.leave()
		s.handleADB(&turnConn{c, log.turn}, log, port)
		close(ended)
	})
	c, _ := net.Dial("tcp", addr)
	c.Write(encodeADB(adbCNXN, 0x01000000, 4096, []byte("host::\x00")))
	c.Write(encodeADB(adbOPEN, 1, 0, []byte("shell:\x00")))
	c.Write(encodeADB(adbWRTE, 1, 1, append(bytes.Repeat([]byte("sleep 20\n"), 1000), "same message\n"...)))
	c.Write(encodeADB(adbWRTE, 1, 1, []byte("next message\n")))
	time.Sleep(200 * time.Millisecond)
	c.Close()
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Error("the session goes on without its client")
	}
	for _, text := range []string{"same message", "next message"} {
		waitEvent(t, out, text, func(e event) bool { return strings.Contains(e.Data, text) })
	}
}

// Every way a transfer can end gives its place back.
func TestUploadPlacesComeBack(t *testing.T) {
	s := testSensors(t)
	msg := func(id, arg string) string {
		return id + string(binary.LittleEndian.AppendUint32(nil, uint32(len(arg)))) + arg
	}
	send, data := msg("SEND", "/data/local/tmp/x,33188"), msg("DATA", "text")
	wrte := func(text string) []byte { return encodeADB(adbWRTE, 1, 1, []byte(text)) }
	for name, last := range map[string][]byte{
		"quit":            wrte(send + data + msg("QUIT", "")),
		"quit, then okay": append(wrte(msg("STAT", "/")+send+msg("QUIT", "")), encodeADB(adbOKAY, 1, 1, nil)...),
		"done":            wrte(send + data + msg("DONE", "")),
		"done, quit":      wrte(send + data + msg("DONE", "") + msg("QUIT", "")),
		"close":           append(wrte(send+data), encodeADB(adbCLSE, 1, 1, nil)...),
		"second file":     wrte(send + data + send),
		"many files":      wrte(strings.Repeat(send, 9)),
		"unknown request": wrte(send + msg("NOPE", "")),
		"too long":        wrte(send + "DATA\xff\xff\xff\x7f"),
		"half a request":  wrte(send + data[:6]),
		"reboot":          append(wrte(send+data), encodeADB(adbOPEN, 2, 0, []byte("reboot:\x00"))...),
		"huge message":    append(wrte(send), encodeADB(adbWRTE, 1, 1, make([]byte, 65<<10))...),
		"half a message":  append(wrte(send+data), wrte(data)[:30]...),
		"connection gone": wrte(send + data),
	} {
		c, client := net.Pipe()
		go io.Copy(io.Discard, client)
		go func() {
			client.Write(encodeADB(adbCNXN, 0x01000000, 4096, []byte("host::\x00")))
			client.Write(encodeADB(adbOPEN, 1, 0, []byte("sync:\x00")))
			client.Write(last)
			client.Close()
		}()
		s.handleADB(c, &sessionLogger{logger: &logger{out: io.Discard}}, 1)
		c.Close()
		s.uploads.mu.Lock()
		if s.uploads.running != 0 || len(s.uploads.busy) != 0 || s.uploads.part != 0 {
			t.Errorf("%s: %d places and %d bytes are still taken", name, s.uploads.running, s.uploads.part)
		}
		s.uploads.running, s.uploads.busy = 0, map[string]int{}
		s.uploads.mu.Unlock()
	}
}

/* ---------------- what visitors share ---------------- */

// An answer that waits to be sent does not change when the caller uses its
// buffer again.
func TestRepliesAreCopied(t *testing.T) {
	out := httptest.NewRecorder()
	d := &dockerReq{tc: &trackedConn{}, w: &dockerReply{ResponseWriter: out}}
	b := []byte("for this visitor")
	d.w.Write(b)
	copy(b, "for another one!")
	d.send()
	if got := out.Body.String(); got != "for this visitor" {
		t.Errorf("sent %q", got)
	}
}

func TestVisitorsNeverChangeTheIdentity(t *testing.T) {
	d := newDockerClient(t)
	id := d.s.store.id
	before, _ := json.Marshal([]any{id.Containers, id.Networks, id.Volumes, id.Images})
	vol, net, ctr, im := id.Volumes[0].Name, id.Networks[0].Name, id.Containers[0].Name, id.Images[0].Tags[0]
	d.do("POST", "/volumes/create", `{"Name":"`+vol+`","Labels":{"planted":"1"}}`)
	if _, _, list := d.do("GET", "/volumes", ""); strings.Contains(list, "planted") {
		t.Error("creating a volume that exists changed it")
	}
	for _, x := range [][3]string{
		{"POST", "/containers/" + ctr + "/rename?name=other", ""}, {"POST", "/containers/other/stop", ""}, {"POST", "/containers/other/start", ""},
		{"POST", "/images/" + im + "/tag?repo=planted&tag=1", ""}, {"POST", "/commit?container=other&repo=planted2", ""},
		{"POST", "/networks/" + net + "/connect", `{"Container":"other"}`}, {"DELETE", "/networks/" + net, ""}, {"DELETE", "/volumes/" + vol, ""},
		{"DELETE", "/containers/other?force=1", ""}, {"DELETE", "/images/" + im + "?force=1", ""},
	} {
		d.do(x[0], x[1], x[2])
	}
	v := d.s.store.fresh()
	if v.vols[0] == id.Volumes[0] || v.nets[0] == id.Networks[0] || v.ctrs[0] == id.Containers[0] {
		t.Error("a visitor gets the shared record itself")
	}
	if v.nets[0].Options = map[string]string{"a": "b"}; len(v.ctrs[0].Labels) > 0 {
		for k := range v.ctrs[0].Labels {
			v.ctrs[0].Labels[k] = "planted"
		}
	}
	_ = append(v.ctrs[0].Env, "PLANTED=1")
	if after, _ := json.Marshal([]any{id.Containers, id.Networks, id.Volumes, id.Images}); string(after) != string(before) {
		t.Error("a visitor changed what everybody sees")
	}
}

func TestRenameWhileExecIsCreated(t *testing.T) {
	d := newDockerClient(t)
	id := d.s.store.id.Containers[0].ID
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Add(2)
		go func() {
			defer wg.Done()
			d.do("POST", fmt.Sprintf("/containers/%s/rename?name=n%d", id, i), "")
		}()
		go func() {
			defer wg.Done()
			d.do("POST", "/containers/"+id+"/exec", `{"Cmd":["id"]}`)
		}()
	}
	wg.Wait()
}

func TestEmptyEntriesInTheIdentityFile(t *testing.T) {
	raw, err := os.ReadFile(exampleIdentity)
	if err != nil {
		t.Fatal(err)
	}
	for _, list := range []string{"containers", "networks", "volumes"} {
		var doc map[string]map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		doc["docker"][list] = append(doc["docker"][list].([]any), nil)
		b, _ := json.Marshal(doc)
		file := filepath.Join(t.TempDir(), "identity.json")
		os.WriteFile(file, b, 0o600)
		id, err := loadIdentity(file)
		if err != nil {
			t.Fatal(err)
		}
		s := newSensors(id, &logger{out: io.Discard}, newUploadStore("", 1, 1))
		if !strings.Contains(s.missing["docker"], list) || s.docker != nil || s.redis == nil {
			t.Errorf("%s: %v", list, s.missing)
		}
	}
	if err := guarded(func() error { var m map[string]int; m["secret"] = 1; return nil }); err == nil || strings.Contains(err.Error(), "secret") {
		t.Errorf("%v", err)
	}
}

func TestHL7ShortHeads(t *testing.T) {
	s := testSensors(t)
	for _, msg := range []string{"MSH\rabcdef", "MSH", "MSH|", "MSH||||||||ADT^A01", "MSH|^", "MSH|^~\\&|a|b|c|d|||ADT^A01|7|P|2.3"} {
		if out := s.hl7Ack(msg, time.Now()); !strings.HasPrefix(out, "MSH") || !strings.Contains(out, "\rMSA") {
			t.Errorf("%q: %q", msg, out)
		}
	}
}

/* ---------------- files ---------------- */

func TestUploadStoreCannotBeFilledForNothing(t *testing.T) {
	u := newUploadStore(t.TempDir(), 1<<20, 8<<20)
	if _, _, _, kept := u.save("192.0.2.1", bytes.NewReader(make([]byte, 600<<10)), u.maxFile); kept {
		t.Error("a file of zeros was kept")
	}
	if _, _, _, kept := u.save("192.0.2.1", strings.NewReader("\n"), u.maxFile); !kept {
		t.Error("a tiny file was not kept")
	}
	// The zeros count for the day all the same.
	if _, _, _, kept := u.save("192.0.2.1", bytes.NewReader(append(make([]byte, 500<<10), 1)), u.maxFile); kept {
		t.Error("one visitor may send without end")
	}
	big := append(make([]byte, 500<<10), 2)
	_, _, _, kept := u.save("192.0.2.2", bytes.NewReader(big), u.maxFile)
	if !kept || u.used != int64(len(big))+1 || u.part != 0 {
		t.Errorf("kept=%v used=%d part=%d", kept, u.used, u.part)
	}
	u.day-- // the next day
	if _, _, _, kept := u.save("192.0.2.1", strings.NewReader("tomorrow"), u.maxFile); !kept {
		t.Error("the limit of a day never ends")
	}
	// The clean-up of old files happens outside; the store notices it.
	u.used, u.counted = u.maxAll, time.Now().Add(-time.Hour)
	if _, _, _, kept := u.save("192.0.2.3", strings.NewReader("after the clean-up"), u.maxFile); !kept {
		t.Error("a store that was full stays full")
	}
}

func TestArchiveHeadsAreCounted(t *testing.T) {
	u := newUploadStore("", 1<<20, 1<<20)
	archive := oneFileTar("a", bytes.Repeat([]byte("ab"), 10<<10), 0o644, false, time.Now())
	all := func(string) bool { return true }
	if _, err := u.tar("192.0.2.1", bytes.NewReader(archive), nil, tarNeeds{all, func(n int64) bool { return n < 20<<10 }}); !errors.Is(err, errBusy) {
		t.Errorf("%v", err)
	}
	var held int64
	out, err := u.tar("192.0.2.1", bytes.NewReader(archive), nil, tarNeeds{func(n string) bool { return n == "b" }, func(n int64) bool { held = n; return true }})
	if err != nil || len(out) != 1 || out[0].head != nil || held > 1<<10 {
		t.Errorf("%v %d %d", err, len(out), held)
	}
}
