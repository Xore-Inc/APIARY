package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// endless serves an answer without an end and counts what the kernel took from
// it, which is what would cross the tunnel.
func endless(t *testing.T) (addr string, sent, dialled *atomic.Int64) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	sent, dialled = new(atomic.Int64), new(atomic.Int64)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			dialled.Add(1)
			go func() {
				defer c.Close()
				c.(*net.TCPConn).SetWriteBuffer(4096)
				for block := make([]byte, 4096); ; {
					n, err := c.Write(block)
					sent.Add(int64(n))
					if err != nil {
						return
					}
				}
			}()
		}
	}()
	return ln.Addr().String(), sent, dialled
}

// setLimits writes the private file. What a test does not name is as wide as it
// may be. A name that is no limit is set in the environment.
func setLimits(t *testing.T, settings map[string]string) {
	t.Helper()
	is := map[string]string{}
	for _, l := range []limit{slowRate, slowFirst, slowVisitor, slowTotal} {
		is[l.name] = fmt.Sprint(l.max)
	}
	for name, v := range settings {
		if _, ok := is[name]; ok {
			is[name] = v
		} else {
			t.Setenv(name, v)
		}
	}
	var text strings.Builder
	for name, v := range is {
		fmt.Fprintf(&text, "%s=%s\n", name, v)
	}
	path := filepath.Join(t.TempDir(), "limits")
	if err := os.WriteFile(path, []byte(text.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(limitsFileEnv, path)
}

// slowRelay runs the real accept loop in front of target with the settings given.
func slowRelay(t *testing.T, target string, settings map[string]string) (addr, logPath string) {
	t.Helper()
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(probe.Addr().String())
	probe.Close()
	t.Setenv(slowPortsEnv, port)
	setLimits(t, settings)
	logPath = filepath.Join(t.TempDir(), "conn.json")
	cl := newConnLogger(logPath)
	go serveTCP("127.0.0.1", rule{proto: "tcp", listenPort: port, target: target}, cl, nil, newBlackhole(""))
	addr = net.JoinHostPort("127.0.0.1", port)
	for range 100 {
		if c, err := net.Dial("tcp", addr); err == nil {
			c.Close()
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	return addr, logPath
}

func dialFrom(t *testing.T, source, addr string) net.Conn {
	t.Helper()
	d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(source)}, Timeout: 5 * time.Second}
	c, err := d.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

// readFor counts what arrives in d; closed says the relay ended the connection.
func readFor(c net.Conn, d time.Duration) (n int64, closed bool) {
	c.SetReadDeadline(time.Now().Add(d))
	n, err := io.Copy(io.Discard, c)
	var timeout net.Error
	if ne, ok := err.(net.Error); ok {
		timeout = ne
	}
	return n, timeout == nil || !timeout.Timeout()
}

func refusals(t *testing.T, path string) (out []map[string]any) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		var rec map[string]any
		if json.Unmarshal([]byte(line), &rec) == nil && rec["event"] == "refused" {
			out = append(out, rec)
		}
	}
	return out
}

// The answer is slow after its opening, and the service behind the relay is held
// back too, not only the visitor.
func TestSlowPortHoldsTheAnswerAndTheService(t *testing.T) {
	target, sent, _ := endless(t)
	addr, _ := slowRelay(t, target, map[string]string{slowRate.name: "7000", slowFirst.name: "5000"})
	before := sent.Load()
	got, closed := readFor(dialFrom(t, "127.0.0.2", addr), 3*time.Second)
	if closed {
		t.Fatal("the connection was ended")
	}
	// Opening, 3 s at 7000 at most and one piece; at least half the rate.
	if got < 5000+3*3500/2 || got > 5000+3*7000+slowPiece {
		t.Fatalf("visitor got %d bytes in 3 s", got)
	}
	// Loopback buffers: the relay's receive buffer and the service's send buffer.
	if crossed := sent.Load() - before; crossed > got+256<<10 {
		t.Fatalf("service sent %d for %d delivered", crossed, got)
	}
}

// Each setting changes what happens.
func TestSlowPortRateSetting(t *testing.T) {
	target, _, _ := endless(t)
	measure := func(rate string) int64 {
		addr, _ := slowRelay(t, target, map[string]string{slowRate.name: rate, slowFirst.name: "5000"})
		n, _ := readFor(dialFrom(t, "127.0.0.2", addr), 2*time.Second)
		return n - 5000
	}
	slow, quick := measure("1100"), measure("16000")
	if slow > 1100*2+slowPiece || quick < 4*slow {
		t.Fatalf("rates gave %d and %d bytes", slow, quick)
	}
}

func TestSlowPortFirstBytesSetting(t *testing.T) {
	target, _, _ := endless(t)
	for _, first := range []int64{5000, 50000} {
		addr, _ := slowRelay(t, target, map[string]string{slowRate.name: "1100", slowFirst.name: fmt.Sprint(first)})
		got, _ := readFor(dialFrom(t, "127.0.0.2", addr), 400*time.Millisecond)
		if got < first-slowPiece || got > first+2*slowPiece {
			t.Fatalf("opening of %d gave %d bytes", first, got)
		}
	}
}

// Coming back does not bring a new quick opening each time.
func TestSlowPortReconnectsShareOneOpening(t *testing.T) {
	target, _, _ := endless(t)
	addr, _ := slowRelay(t, target, map[string]string{slowRate.name: "1100", slowFirst.name: "20000"})
	var total int64
	for range 10 {
		c := dialFrom(t, "127.0.0.2", addr)
		n, _ := readFor(c, 100*time.Millisecond)
		total += n
		c.Close()
		time.Sleep(20 * time.Millisecond)
	}
	// One opening, its refill in this time and one piece per visit.
	if total > 20000+3300+10*slowPiece {
		t.Fatalf("ten visits took %d bytes", total)
	}
	if other, _ := readFor(dialFrom(t, "127.0.0.3", addr), 200*time.Millisecond); other < 20000-slowPiece {
		t.Fatalf("another visitor's opening was %d bytes", other)
	}
}

// One address can't take all places; the next one is closed, recorded with its
// reason and never reaches the service; a place comes back when somebody leaves.
func TestSlowPortPlaces(t *testing.T) {
	target, _, dialled := endless(t)
	addr, logPath := slowRelay(t, target, map[string]string{slowVisitor.name: "3", slowTotal.name: "8"})
	time.Sleep(200 * time.Millisecond)
	before := dialled.Load()
	var greedy []net.Conn
	for range 3 {
		c := dialFrom(t, "127.0.0.2", addr)
		if n, closed := readFor(c, 200*time.Millisecond); n == 0 || closed {
			t.Fatal("a place within the limit was refused")
		}
		greedy = append(greedy, c)
	}
	if n, closed := readFor(dialFrom(t, "127.0.0.2", addr), 2*time.Second); n != 0 || !closed {
		t.Fatalf("fourth connection of one address got %d bytes, closed=%v", n, closed)
	}
	for _, source := range []string{"127.0.0.3", "127.0.0.4", "127.0.0.6", "127.0.0.7", "127.0.0.8"} {
		if n, closed := readFor(dialFrom(t, source, addr), 200*time.Millisecond); n == 0 || closed {
			t.Fatalf("%s found no place beside one greedy address", source)
		}
	}
	if n, closed := readFor(dialFrom(t, "127.0.0.5", addr), 2*time.Second); n != 0 || !closed {
		t.Fatalf("ninth connection got %d bytes, closed=%v", n, closed)
	}
	if got := dialled.Load() - before; got != 8 {
		t.Fatalf("service was dialled %d times, want 8", got)
	}
	recs := refusals(t, logPath)
	if len(recs) != 2 || recs[0]["reason"] != refusedVisitor || recs[0]["src_ip"] != "127.0.0.2" ||
		recs[1]["reason"] != refusedTotal || recs[1]["src_ip"] != "127.0.0.5" {
		t.Fatalf("refusals recorded: %v", recs)
	}
	if _, has := recs[0]["via_port"]; has {
		t.Fatal("a refused connection names a tunnel port it never had")
	}
	greedy[0].Close()
	for range 50 {
		time.Sleep(50 * time.Millisecond)
		if n, _ := readFor(dialFrom(t, "127.0.0.5", addr), 200*time.Millisecond); n > 0 {
			return
		}
	}
	t.Fatal("a place did not come back")
}

// Visitors who take nothing give their place back.
func TestSlowPortStalledVisitorLeaves(t *testing.T) {
	a, b := net.Pipe() // no buffer: a write waits for the reader
	defer a.Close()
	defer b.Close()
	p := &slowPort{rate: 1000, first: 1000, perVisitor: 1, total: 1, stall: 50 * time.Millisecond, now: time.Now, visitors: map[string]*visitorShare{}}
	v, _ := p.admit("x")
	done := make(chan error, 1)
	go func() { done <- p.copyAnswer(a, strings.NewReader(strings.Repeat("x", 9000)), v) }()
	select {
	case err := <-done:
		if err == nil || err == io.EOF {
			t.Fatalf("ended with %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("still waiting for a visitor who takes nothing")
	}
}

// Behind a proxy every connection comes from one address: they neither share an opening nor crowd each other out.
func TestSlowPortWithoutVisitors(t *testing.T) {
	target, _, _ := endless(t)
	addr, _ := slowRelay(t, target, map[string]string{
		slowRate.name: "1100", slowFirst.name: "9000", slowVisitor.name: "2", slowTotal.name: "12", slowBehindEnv: "true",
	})
	for i := range 12 {
		if n, closed := readFor(dialFrom(t, "127.0.0.2", addr), 150*time.Millisecond); n < 9000-slowPiece || closed {
			t.Fatalf("connection %d got %d bytes, closed=%v", i, n, closed)
		}
	}
	if n, closed := readFor(dialFrom(t, "127.0.0.2", addr), 2*time.Second); n != 0 || !closed {
		t.Fatalf("connection 13 got %d bytes, closed=%v", n, closed)
	}
}

// What was turned away is counted by reason, without addresses, once.
func TestSlowPortReportsRefusals(t *testing.T) {
	log := captureErrOut(t)
	target, _, _ := endless(t)
	p := &slowPort{rate: 1000, perVisitor: 1, total: 1, stall: time.Second, now: time.Now, visitors: map[string]*visitorShare{}}
	p.admit("somebody")
	for _, same := range []bool{true, false, false} {
		if same {
			p.admit("127.0.0.1")
		}
		client, _ := tcpPair(t)
		pipeTCP(client, rule{proto: "tcp", target: target}, nil, p)
	}
	path := filepath.Join(t.TempDir(), "refused.json")
	counts, r := newConnLogger(path), rule{proto: "tcp", listenPort: "8084", target: "x:1"}
	p.report(r, counts)
	p.report(r, counts)
	if out := fmt.Sprint(log()); strings.Count(out, "refused:") != 1 || !strings.Contains(out, "0 visitor_connections, 3 all_connections") {
		t.Fatalf("log: %q", out)
	}
	data, _ := os.ReadFile(path)
	var rec map[string]any
	if err := json.Unmarshal(data, &rec); err != nil {
		t.Fatalf("want one record, got %q", data)
	}
	if rec["event"] != "refused_count" || rec["count"] != 3.0 || rec["reason"] != refusedTotal || rec["port"] != 8084.0 || rec["src_ip"] != nil {
		t.Fatalf("record: %v", rec)
	}
}

func TestSlowPortTableIsBounded(t *testing.T) {
	p := &slowPort{rate: 1, first: 1, perVisitor: 1, total: 2, now: time.Now, visitors: map[string]*visitorShare{}}
	held, _ := p.admit("stays")
	for i := range 3 * slowVisitors {
		v, _ := p.admit(fmt.Sprint(i))
		p.leave(v)
	}
	if len(p.visitors) != slowVisitors {
		t.Fatalf("table holds %d", len(p.visitors))
	}
	if p.visitors["stays"] != held {
		t.Fatal("a visitor with an open connection was forgotten")
	}
}

func TestSlowPortNamedPorts(t *testing.T) {
	log := captureErrOut(t)
	t.Setenv(slowPortsEnv, "8080, 9999")
	setLimits(t, map[string]string{slowRate.name: "1111", slowTotal.name: "22"})
	if newSlowPort("80") != nil || newSlowPort("808") != nil {
		t.Fatal("a port that is not named is limited")
	}
	if p := newSlowPort("8080"); p == nil || p.rate != 1111 || p.total != 22 {
		t.Fatalf("settings not taken: %+v", p)
	}
	warnUnknownSlowPorts([]rule{{proto: "tcp", listenPort: "8080"}, {proto: "udp", listenPort: "9999"}})
	if out := fmt.Sprint(log()); !strings.Contains(out, `"9999"`) || strings.Contains(out, `"8080"`) {
		t.Fatalf("log: %q", out)
	}
}

// A missing or impossible value is named without its number, and replaced by one
// this installation made up once and keeps. There is never no limit.
func TestLimitsOfThisInstallation(t *testing.T) {
	log := captureErrOut(t)
	t.Setenv(slowPortsEnv, "8080")
	dir := t.TempDir()
	t.Setenv(ownFileEnv, filepath.Join(dir, "own"))
	setLimits(t, map[string]string{slowRate.name: "99999999", slowFirst.name: "4k", slowVisitor.name: "0", slowTotal.name: ""})
	first := newSlowPort("8080")
	for l, got := range map[limit]int{slowRate: first.rate, slowFirst: first.first, slowVisitor: first.perVisitor, slowTotal: first.total} {
		if got < l.min || got > l.min+(l.max-l.min)/4 {
			t.Errorf("%s: own value %d is not in the lower quarter of its range", l.name, got)
		}
	}
	out := fmt.Sprint(log())
	for _, l := range []limit{slowRate, slowFirst, slowVisitor, slowTotal} {
		if strings.Count(out, l.name) != 1 {
			t.Errorf("%s is not named once: %q", l.name, out)
		}
	}
	if strings.Contains(out, "99999999") || strings.Contains(out, fmt.Sprint(first.first)) {
		t.Errorf("a value is in the log: %q", out)
	}
	again := newSlowPort("8080")
	if again.rate != first.rate || again.first != first.first || again.perVisitor != first.perVisitor || again.total != first.total {
		t.Error("the next start made other values")
	}
	if info, err := os.Stat(filepath.Join(dir, "own")); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("own values: %v %v", info, err)
	}
	other := 0
	for i := range 5 {
		t.Setenv(ownFileEnv, filepath.Join(dir, fmt.Sprint(i)))
		if newSlowPort("8080").first != first.first {
			other++
		}
	}
	if other == 0 {
		t.Error("every installation has the same value")
	}
	// Nowhere to keep them: still limited, and it says so.
	t.Setenv(ownFileEnv, filepath.Join(dir, "none", "own"))
	if p := newSlowPort("8080"); p.rate > slowRate.max || p.total > slowTotal.max || !strings.Contains(fmt.Sprint(log()), "cannot be kept") {
		t.Error("no limit, or silent, without a place to keep the values")
	}
}

func TestSlowVisitorKey(t *testing.T) {
	key := func(ip string) string { return visitorKey(&net.TCPAddr{IP: net.ParseIP(ip), Port: 1}) }
	if key("2001:db8:1:2::1") != key("2001:db8:1:2:ffff::9") || key("2001:db8:1:2::1") == key("2001:db8:1:3::1") {
		t.Fatal("IPv6 visitors are not counted by /64")
	}
	if key("192.0.2.1") == key("192.0.2.2") {
		t.Fatal("two IPv4 visitors share a count")
	}
}

// A port without the limits is relayed as before, as fast as it is read.
func TestOtherPortsStayQuick(t *testing.T) {
	target, _, _ := endless(t)
	slowAddr, _ := slowRelay(t, target, nil)
	t.Setenv(slowPortsEnv, "1")
	front, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer front.Close()
	go acceptLoop(front, "test", func(c net.Conn) { go pipeTCP(c, rule{proto: "tcp", target: target}, nil, newSlowPort("2")) },
		acceptOptions{backoffMin: time.Millisecond, backoffMax: time.Second})
	var crowd sync.WaitGroup
	for range 8 {
		c := dialFrom(t, "127.0.0.2", slowAddr)
		crowd.Go(func() { readFor(c, time.Second) })
	}
	if n, _ := readFor(dialFrom(t, "127.0.0.2", front.Addr().String()), time.Second); n < 1<<20 {
		t.Fatalf("unlimited port gave %d bytes in a second", n)
	}
	crowd.Wait()
}
