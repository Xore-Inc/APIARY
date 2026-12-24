package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// What one visitor can use up. Each case here once took the memory or the
// processor of the whole program, and with it every other protocol.

var hungryScripts = map[string]string{
	"tr range to the last byte":  `echo a | tr '\000-\377' b`,
	"wide printf":                `printf '%4096s%4096s%4096s%4096s' a b c d; printf "$(printf '%%4096s%.0s' $(seq 1 4000))" a`,
	"printf precision":           `printf '%.99999999d' 1; printf '%9.99999d' 1`,
	"growing replacement":        `a=$(seq 1 4000); while :; do a=${a//1/$a}; done`,
	"many expansions in a word":  `a=$(seq 1 4000); echo ` + strings.Repeat("$a", 12000),
	"xargs with a long word":     `seq 1 4000 | xargs -I x echo ` + strings.Repeat("x", 30000),
	"find with a long command":   `find / -exec echo ` + strings.Repeat("{}", 15000) + ` ;`,
	"sed replacement":            `a=$(seq 1 4000); echo "$a" | sed 's/./` + strings.Repeat("&", 20000) + `/g'`,
	"sed prints":                 `seq 1 4000 | sed '` + strings.Repeat("p\n", 20000) + `'`,
	"awk fields":                 `seq 1 4000 | awk '{print ` + strings.Repeat("$0", 20000) + `}'`,
	"awk empty terms":            `seq 1 4000 | awk '{print ` + strings.Repeat(",", 50000) + `}'`,
	"stat format":                `stat -c '` + strings.Repeat("%n", 20000) + `' /etc/passwd`,
	"files as input":             `dd if=/dev/zero of=/tmp/a bs=1M count=16; ` + strings.Repeat("md5sum /tmp/a;", 3000),
	"cat many files":             `seq 1 4000 > /tmp/a; cat ` + strings.Repeat("/tmp/a ", 9000),
	"chain of commands":          `a` + strings.Repeat("&&a", 20000),
	"chain of true commands":     `:` + strings.Repeat("&&:", 20000),
	"elif":                       `if false; then :; ` + strings.Repeat("elif false; then :; ", 3000) + `fi`,
	"nested arithmetic":          `echo ` + strings.Repeat("$((", 10000) + `1` + strings.Repeat("))", 10000),
	"nested parentheses":         `echo $((` + strings.Repeat("(", 30000) + `1` + strings.Repeat(")", 30000) + `))`,
	"huge numbers":               `head -n 99999999999999999999 /etc/passwd; head -c 9223372036854775808 /etc/passwd; tail -n 18446744073709551615 /etc/passwd`,
	"substring":                  `a=abc; echo ${a:99999999999999999999} ${a:1:99999999999999999999} ${a:9223372036854775808}`,
	"argument zero":              `echo ${00} ${000} $((00))`,
	"shift back":                 `f() { shift -1; echo $1; }; f a b`,
	"dd sizes":                   `dd if=/etc/passwd bs=99999999999G count=99999999999G; dd if=/dev/zero bs=9999999999999G count=1 of=/tmp/x; echo a | dd bs=2 count=9223372036854775807`,
	"deep directories":           `mkdir -p ` + strings.Repeat("/a", 30000) + `; ls -l ` + strings.Repeat("/a", 30000),
	"many directories":           `mkdir -p ` + strings.Repeat("/a/", 2000) + ` ` + strings.Repeat("b/", 2000) + `; find /; ls -lR /`,
	"many stars":                 `a=$(seq 1 900); case "$a" in ` + strings.Repeat("*a", 20000) + `) echo;; esac`,
	"character class":            `a=$(seq 1 900); while :; do case "$a" in *[` + strings.Repeat("a", 50000) + `]*) echo;; esac; done`,
	"trailing pattern":           `a=$(seq 1 1000); while :; do b=${a%%*a*b*c*d*e*f}; done`,
	"big regular expression":     `seq 1 4000 | grep -E '` + strings.Repeat("(a{1000})", 100) + `'`,
	"nested repetition":          `seq 1 4000 | grep -E '((((a{1,100}){1,100}){1,100}){1,100})'`,
	"slow regular expression":    `a=$(seq 1 4000 | tr '\n' a); while :; do echo "$a" | grep -E '(a|b|1|2|3)*x(a|b){1,200}y'; done`,
	"quadratic replacement":      `a=$(seq 1 4000 | tr '\n' a); echo "$a" | sed 's/a.*b\|a/x/g'`,
	"calls to itself":            `f() { f; f; }; f`,
	"nested chroot":              `chroot / ` + strings.Repeat("chroot / ", 6000) + `ls`,
	"nested env":                 `env ` + strings.Repeat("env ", 12000) + `ls`,
	"all arguments":              `set -- a; f() { while :; do a="$@$@$@"; f "$a" "$a"; done; }; f a`,
	"argument count":             `f() { while :; do echo ` + strings.Repeat("${#@}", 9000) + `; done; }; f $(seq 1 4000)`,
	"variables":                  `i=0; while :; do i=$((i+1)); export "a$i=$(seq 1 4000)"; done`,
	"sleep past the end of time": `sleep 9999999d; sleep 9999999d; date`,
	"output in small pieces":     `while :; do echo a; echo b >&2; done`,
	"sort":                       `while :; do seq 1 4000 | sort -u | uniq | wc; done`,
	"here documents":             strings.Repeat("cat <<a <<a <<a\nx\na\n", 3000),
	"functions":                  strings.Repeat("f() { :; }\n", 6000),
}

func TestNoScriptUsesUpTheSensor(t *testing.T) {
	s := testSensors(t).docker
	v := s.store.view("192.0.2.7", time.Now())
	defer s.store.views.leave(v)
	var before, after runtime.MemStats
	for name, src := range hungryScripts {
		for _, c := range v.ctrs {
			c.fs = nil
		}
		v.account()
		runtime.ReadMemStats(&before)
		began := time.Now()
		done := make(chan simResult, 1)
		go func() {
			defer func() {
				if p := recover(); p != nil {
					t.Errorf("%s: panic: %v", name, p)
					close(done)
				}
			}()
			e := s.store.env(v, v.ctrs[0], nil, "", "", time.Now())
			e.flavor = "dash"
			res, _ := e.runArgv([]string{"sh", "-c", src}, nil)
			done <- res
		}()
		select {
		case res := <-done:
			if n := len(res.output()); n > simMaxOutput {
				t.Errorf("%s: printed %d bytes", name, n)
			}
		case <-time.After(20 * time.Second):
			t.Fatalf("%s: did not end", name)
		}
		runtime.ReadMemStats(&after)
		if mb := (after.TotalAlloc - before.TotalAlloc) >> 20; mb > 900 {
			t.Errorf("%s: allocated %d MB in %v", name, mb, time.Since(began))
		}
		if took := time.Since(began); took > 8*time.Second {
			t.Errorf("%s: took %v", name, took)
		}
	}
}

func TestSessionForgetsWhatItCannotKeep(t *testing.T) {
	s := testSensors(t).docker
	v := s.store.view("192.0.2.7", time.Now())
	defer s.store.views.leave(v)
	e := s.store.env(v, v.ctrs[0], nil, "", "", time.Now())
	for i := range 60 {
		e.start, e.clock, e.segs, e.exit = time.Now(), 0, nil, false
		e.runLine(fmt.Sprintf("a%d=$(seq 1 4000); f%d() { %s; }", i, i, strings.Repeat("echo a;", 200)+":"))
		if e.kept > simMaxKept {
			t.Fatalf("a session keeps %d bytes", e.kept)
		}
	}
}

func TestALockIsFreeAfterAPanic(t *testing.T) {
	s := testSensors(t).docker
	v := s.store.view("192.0.2.7", time.Now())
	d := &dockerReq{v: v}
	func() {
		defer func() { _ = recover() }()
		d.locked(func() { panic("x") })
	}()
	if !v.mu.TryLock() {
		t.Fatal("the view of the visitor stays locked")
	}
}

/* ---------------- shared limits ---------------- */

func TestAdmission(t *testing.T) {
	a := newAdmission(16, 3)
	n := 0
	for a.enter("redis") {
		n++
	}
	if n != 14 {
		t.Errorf("%d connections of other protocols, want 14", n)
	}
	if !a.enter("elasticsearch") || !a.enter("elasticsearch") || a.enter("elasticsearch") {
		t.Error("Elasticsearch has no places of its own")
	}
	a.leave("redis")
	if !a.enter("elasticsearch") {
		t.Error("a place was not given back")
	}
	var done func()
	for range 3 {
		done = a.join("redis", "192.0.2.1")
	}
	if a.join("redis", "192.0.2.1") != nil {
		t.Error("no limit per address")
	}
	if a.join("redis", "192.0.2.2") == nil || a.join("elasticsearch", "192.0.2.1") == nil {
		t.Error("the limit of one address hits others")
	}
	done()
	if a.join("redis", "192.0.2.1") == nil {
		t.Error("a closed connection still counts")
	}
	for range 3 {
		a.join("redis", "2001:db8::1")
	}
	if a.join("redis", "2001:db8::2") != nil || a.join("redis", "2001:db8:0:1::2") == nil {
		t.Error("IPv6 networks are not counted as one visitor")
	}
}

func TestServeLimitsOneAddress(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	go serve(service{proto: "test", port: port, handler: func(c net.Conn, _ *sessionLogger, _ int) {
		c.Write([]byte("x"))
		io.Copy(io.Discard, c)
	}}, &logger{out: io.Discard}, true, newAdmission(64, 4), nil)
	served := 0
	for range 10 {
		var c net.Conn
		for range 50 {
			if c, err = net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port)); err == nil {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		io.WriteString(c, "PROXY TCP4 192.0.2.1 192.0.2.9 1025 1\r\n")
		c.SetReadDeadline(time.Now().Add(5 * time.Second))
		if n, _ := c.Read(make([]byte, 1)); n == 1 {
			served++
		}
	}
	if served != 4 {
		t.Errorf("%d connections of one address were served, want 4", served)
	}
}

func TestByteBudget(t *testing.T) {
	b := newByteBudget(1<<20, 600<<10)
	x, y := &lease{b: b, src: "a"}, &lease{b: b, src: "b"}
	if !x.need(memoryFree) || x.held != 0 {
		t.Error("small requests must not be counted")
	}
	if !x.need(500 << 10) {
		t.Fatal("no room in an empty budget")
	}
	if b.take("a", 200<<10, 0) || b.take("a", 700<<10, time.Hour) {
		t.Error("one visitor took more than a share")
	}
	if b.take("b", 300<<10, 0) || !b.take("b", 200<<10, 0) {
		t.Error("one visitor holds more than what is left for the others")
	}
	b.give("b", 200<<10)
	go func() {
		time.Sleep(20 * time.Millisecond)
		x.release()
	}()
	if !y.need(400 << 10) {
		t.Error("waiting for room did not work")
	}
	y.release()
	y.release()
	if b.free != 1<<20 || len(b.used) != 0 {
		t.Errorf("%d bytes free, %v", b.free, b.used)
	}
}

func TestEventText(t *testing.T) {
	for _, s := range []string{strings.Repeat("ä", 40000), strings.Repeat("\xff", 40000), strings.Repeat("a", 40000), "short \xff"} {
		e := event{Command: s, Password: s}
		e.cut()
		line, _ := json.Marshal(e)
		var back event
		if err := json.Unmarshal(line, &back); err != nil || len(back.Command) > 32766 || !utf8.ValidString(back.Command) || back.Password != back.Command {
			t.Errorf("%.10q: %d bytes, %v", s, len(back.Command), err)
		}
	}
}

func TestPacer(t *testing.T) {
	p, now := newPacer(10, 20), time.Now()
	for range 20 {
		if d := p.delay("192.0.2.1", 1, now); d != 0 {
			t.Fatalf("a short burst waits %v", d)
		}
	}
	if d := p.delay("192.0.2.1", 5, now); d < 400*time.Millisecond || d > 600*time.Millisecond {
		t.Errorf("wait %v", d)
	}
	if p.delay("192.0.2.2", 1, now) != 0 || p.delay("192.0.2.1", 1, now.Add(time.Minute)) != 0 {
		t.Error("others wait, or the wait never ends")
	}
	p.wait(&event{Proto: "elasticsearch", SrcIP: "192.0.2.1", Data: strings.Repeat("x", 1<<20)}, nil)
}

/* ---------------- what is kept per visitor ---------------- */

func TestDockerKeepsOnlySoMuch(t *testing.T) {
	d := newDockerClient(t)
	image := d.s.store.id.Images[0].Tags[0]
	big := strings.Repeat("x", 700<<10)
	refused := 0
	for i := range 12 {
		code, _, _ := d.do("POST", fmt.Sprintf("/containers/create?name=big%d", i), fmt.Sprintf(`{"Image":%q,"Cmd":["true"],"Labels":{"a":%q}}`, image, big))
		if code == 500 {
			refused++
		}
		d.do("POST", "/volumes/create", fmt.Sprintf(`{"Name":"v%d","Labels":{"a":%q}}`, i, big))
		d.do("POST", "/networks/create", fmt.Sprintf(`{"Name":"n%d%s"}`, i, big))
	}
	if used := d.s.store.views.pool.used.Load(); refused == 0 || used > dockerMaxView+1<<20 {
		t.Errorf("%d refused, %d bytes kept", refused, used)
	}
	if code, _, body := d.do("GET", "/containers/json?all=1", ""); code != 200 || !strings.Contains(body, "big0") {
		t.Errorf("the list fails afterwards: %d", code)
	}
}

func TestVisitorsLeaveRoom(t *testing.T) {
	s := newVisitors[*redisView](100, 1000)
	fresh := func() *redisView { return &redisView{} }
	now := time.Now()
	stays := s.enter("192.0.2.1", now, fresh)
	stays.size.add(100)
	for i := range 100 {
		v := s.enter(fmt.Sprintf("198.51.100.%d", i), now.Add(time.Duration(i+1)*time.Second), fresh)
		v.size.add(100)
		s.leave(v)
	}
	if used := s.pool.used.Load(); used > 1000 || s.views["192.0.2.1"] != stays {
		t.Errorf("%d bytes kept, or a view in use is gone", used)
	}
	s.leave(stays)
	if v := s.enter("192.0.2.1", now.Add(visitorTTL+time.Hour), fresh); v == stays {
		t.Error("an old view came back")
	}
}

func TestRedisCountsWhatIsThere(t *testing.T) {
	addr, _ := listen(t, testSensors(t).redis.handle)
	big := strings.Repeat("x", 400<<10)
	cmd := func(words ...string) string {
		out := fmt.Sprintf("*%d\r\n", len(words))
		for _, w := range words {
			out += fmt.Sprintf("$%d\r\n%s\r\n", len(w), w)
		}
		return out
	}
	// The same key over and over takes the room of one.
	got := talkRaw(t, addr, strings.Repeat(cmd("SET", "a", big), 6)+cmd("DEL", "a")+cmd("SET", "b", big)+cmd("SET", "c", big)+cmd("SET", "d", big)+cmd("RENAME", "b", strings.Repeat("k", 900<<10))+cmd("QUIT"))
	if want := strings.Repeat("+OK\r\n", 6) + ":1\r\n+OK\r\n+OK\r\n-OOM"; !strings.HasPrefix(got, want) {
		t.Errorf("got %.120q", got)
	}
	if n := strings.Count(got, "-OOM"); n != 2 {
		t.Errorf("%d refusals: %.200q", n, got)
	}
	if got := talkRaw(t, addr, cmd("MULTI")+strings.Repeat(cmd("SET", "a", big), 40)); strings.Count(got, "+QUEUED") != 2 {
		t.Errorf("a queue of %d big commands", strings.Count(got, "+QUEUED"))
	}
}

func talkRaw(t *testing.T, addr, text string) string {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(20 * time.Second))
	go io.WriteString(c, text)
	b, _ := io.ReadAll(c)
	return string(b)
}

/* ---------------- fuzzing ---------------- */

func FuzzShell(f *testing.F) {
	for _, s := range hungryScripts {
		if len(s) < 200 {
			f.Add(s)
		}
	}
	for _, s := range []string{"cat /proc/mounts|grep x>/tmp/a;ls -la /tmp", "for i in a b;do echo $i;done", "a=1;b=${a:-2};echo $((a+b))", "sed -n '1,2p;s/a/b/g' /etc/passwd", "cat <<E\n$a\nE\n", "find / -name '*.conf' -exec cat {} +", "tar xzf /tmp/a", "date +%s; printf '%05d' 3", "echo aGk=|base64 -d|sh", "echo a|sed 's'"} {
		f.Add(s)
	}
	s := testSensors(f).docker
	f.Fuzz(func(t *testing.T, src string) {
		v := s.store.view("192.0.2.7", time.Now())
		defer s.store.views.leave(v)
		v.mu.Lock()
		defer v.mu.Unlock()
		e := s.store.env(v, v.ctrs[0], nil, "", "", time.Now())
		res, _ := e.runArgv([]string{"sh", "-c", src}, nil)
		if len(res.output()) > simMaxOutput || res.Duration < 0 {
			t.Errorf("%d bytes, %v", len(res.output()), res.Duration)
		}
	})
}

func FuzzRedis(f *testing.F) {
	for _, s := range []string{"PING\r\n", "*2\r\n$3\r\nGET\r\n$1\r\na\r\n", "EVAL \"return {KEYS[1],1..'a'}\" 1 a\r\n", "SCAN 0 MATCH *a* COUNT 10\r\n", "MULTI\r\nSET a b\r\nEXEC\r\n", "CONFIG SET dir /tmp\r\nSAVE\r\n", "LRANGE a -1 99999999999\r\n", "SETEX a 99999999999999 b\r\nTTL a\r\n", "\"\"\r\n", "MULTI\r\n\"\"\r\nPING\r\nEXEC\r\n"} {
		f.Add(s)
	}
	s := testSensors(f)
	f.Fuzz(func(t *testing.T, text string) {
		c, client := net.Pipe()
		go io.Copy(io.Discard, client)
		go func() {
			io.WriteString(client, text)
			client.Close()
		}()
		s.redis.handle(c, &sessionLogger{logger: &logger{out: io.Discard}}, 1)
		c.Close()
	})
}

func FuzzDocker(f *testing.F) {
	for _, s := range [][3]string{{"POST", "/v1.51/containers/create", `{"Image":"a","Cmd":["sh"],"HostConfig":{"Binds":["/:/h"],"PortBindings":{"80/tcp":[{"HostPort":"8"}]}}}`}, {"GET", "/containers/json?filters={\"name\":[\"a\"]}", ""}, {"GET", "/images/json", ""}, {"POST", "/images/create?fromImage=a", ""}, {"GET", "/containers/a/archive?path=/", ""}, {"POST", "/containers/a/exec", `{"Cmd":["id"]}`}} {
		f.Add(s[0], s[1], s[2])
	}
	s := testSensors(f).docker
	f.Fuzz(func(t *testing.T, method, target, body string) {
		r, err := http.NewRequest(method, "http://d/", strings.NewReader(body))
		if err != nil {
			return
		}
		if r.URL.Path, r.URL.RawQuery, _ = strings.Cut(target, "?"); strings.HasSuffix(r.URL.Path, "/events") {
			return
		}
		r.Header.Set("Content-Type", "application/json")
		c, client := net.Pipe()
		defer c.Close()
		defer client.Close()
		tc := &trackedConn{Conn: c, log: &sessionLogger{logger: &logger{out: io.Discard}}, done: make(chan struct{}), hold: &lease{b: s.mem, src: "a"}}
		v := s.store.view("", time.Now())
		defer s.store.views.leave(v)
		ctx, cancel := context.WithTimeout(context.WithValue(r.Context(), dockerConnKey{}, net.Conn(tc)), 50*time.Millisecond)
		defer cancel()
		defer func() {
			if p := recover(); p != nil && p != http.ErrAbortHandler {
				t.Errorf("%v", p)
			}
		}()
		var out bytes.Buffer
		tc.log.logger.out = &out
		s.ServeHTTP(httptest.NewRecorder(), r.WithContext(ctx))
		if strings.Contains(out.String(), "handler_panic") {
			t.Errorf("%s %s %s: %s", method, target, body, out.String())
		}
	})
}
