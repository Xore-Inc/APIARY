package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestRedisGlob(t *testing.T) {
	for _, tc := range []struct {
		pattern, key string
		want         bool
	}{
		{"cache:*:v?", "cache:catalog:v3", true},
		{"cache:*:v?", "cache:catalog:v34", false},
		{"[a-c][^0-9][9-0]", "ba2", true},
		{"[^a]", "a", false},
		{`a\*\?\[`, "a*?[", true},
		{"*a*b*c", "aaabbcc", true},
		{"*", "", true},
		{"[", "x", false},
		{strings.Repeat("*", 1<<20) + "x", "y", false},
	} {
		if got := redisMatch(tc.pattern, tc.key); got != tc.want {
			t.Errorf("pattern length %d key %q: got %v", len(tc.pattern), tc.key, got)
		}
	}
}

func TestRedisIndependentReaders(t *testing.T) {
	session := func(id string) func(string, string) {
		client, server := net.Pipe()
		var buf bytes.Buffer
		done := make(chan struct{})
		go func() {
			defer close(done)
			defer server.Close()
			handleRedis(server, &sessionLogger{logger: &logger{out: &buf}, id: id}, 6379)
		}()
		t.Cleanup(func() {
			client.Close()
			<-done
			for _, ev := range decodeEvents(t, buf.String()) {
				if ev.Session != id || ev.Asset != "cache01" || ev.Event != "command" || ev.Proto != "redis" || ev.Port != 6379 || ev.SrcIP != "pipe" {
					t.Errorf("lost attribution: %+v", ev)
				}
				if ev.Command == "GET cache:catalog:v3" {
					return
				}
			}
			t.Error("missing attributed catalog GET")
		})
		r := bufio.NewReader(client)
		return func(cmd, want string) {
			t.Helper()
			client.SetDeadline(time.Now().Add(2 * time.Second))
			fmt.Fprintf(client, "%s\r\n", cmd)
			for _, line := range strings.Split(want, "\n") {
				got, err := r.ReadString('\n')
				if err != nil || got != line+"\r\n" {
					t.Fatalf("%s: got %q (%v), want %q", cmd, got, err, line)
				}
			}
		}
	}
	a, b := session("first"), session("second")
	a("SELECT 1", "+OK")
	a("SELECT 16", "-ERR DB index is out of range")
	a("DBSIZE", ":0")
	a("GET cache:catalog:v3", "$-1")
	a("TTL cache:catalog:v3", ":-2")
	a("TYPE cache:catalog:v3", "+none")
	a("KEYS *", "*0")
	b("DBSIZE", ":6")
	b("KEYS cache:catalog:v3", "*1\n$16\ncache:catalog:v3")
	b("SET cache:catalog:v3 altered", "+OK")
	value := `{"version":3,"items":[]}`
	expected := fmt.Sprintf("$%d\n%s", len(value), value)
	b("GET cache:catalog:v3", expected)
	a("SELECT 0", "+OK")
	a("GET cache:catalog:v3", expected)
	a("TTL cache:catalog:v3", ":-1")
	a("TYPE cache:catalog:v3", "+string")
	a("KEYS", "-ERR wrong number of arguments for 'keys' command")
}

// CGO_ENABLED=0 go test -c -o /tmp/cache01.test
// docker run --rm --network none -v /tmp/cache01.test:/check:ro,Z -e REDIS_REFERENCE=1 --entrypoint /check redis@sha256:29e8589c3f9ba699b5f7aa4b3c7733c58852a3626439e619aa0ee78de08c6ca0 -test.run TestRedisReference -test.v
func TestRedisReference(t *testing.T) {
	if os.Getenv("REDIS_REFERENCE") != "1" {
		t.Skip("requires pinned redis-server and redis-cli")
	}
	for _, bin := range []string{"redis-server", "redis-cli"} {
		version, err := exec.Command(bin, "--version").CombinedOutput()
		if err != nil || !bytes.Contains(version, []byte("7.2.16")) {
			t.Fatalf("%s: %s %v", bin, version, err)
		}
		t.Log(strings.TrimSpace(string(version)))
	}
	dir := t.TempDir()
	ref, sensor := filepath.Join(dir, "ref.sock"), filepath.Join(dir, "cache.sock")
	server := exec.Command("redis-server", "--port", "0", "--unixsocket", ref, "--save", "", "--dir", dir)
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { server.Process.Kill(); server.Wait() }()
	for i := 0; i < 100; i++ {
		if _, err := os.Stat(ref); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	listener, err := net.Listen("unix", sensor)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			handleRedis(conn, &sessionLogger{logger: &logger{out: io.Discard}, id: "stock"}, 6379)
			conn.Close()
		}
	}()
	query := func(sock string, db int, args ...string) string {
		flags := []string{"-s", sock, "-2", "--json", "-n", fmt.Sprint(db)}
		raw, err := exec.Command("redis-cli", append(flags, args...)...).CombinedOutput()
		if err != nil || (args[0] != "INFO" && !json.Valid(raw)) {
			t.Fatalf("%v: %s %v", args, raw, err)
		}
		if args[0] == "KEYS" {
			var keys []string
			if err := json.Unmarshal(raw, &keys); err != nil {
				t.Fatal(err)
			}
			slices.Sort(keys)
			return strings.Join(keys, "|")
		}
		if args[0] == "INFO" {
			// redis-cli emits INFO as raw text even with --json.
			text := string(raw)
			for _, line := range strings.Split(text, "\r\n") {
				if strings.HasPrefix(line, "db0:") {
					return line
				}
			}
			t.Fatal("no database stats")
		}
		return strings.TrimSpace(string(raw))
	}
	commands := [][]string{{"DBSIZE"}, {"INFO", "keyspace"}, {"KEYS", "*"}, {"KEYS", "cache:catalog:v3"}, {"KEYS", "sess:*"}, {"KEYS", "cache:[a-f]*:v?"}, {"KEYS", "[^c]*"}, {"KEYS", `cache:\*`}, {"KEYS", "absent"}, {"GET", "absent"}, {"TYPE", "absent"}, {"TTL", "absent"}}
	for _, item := range cache01() {
		if query(ref, 0, "SET", item.key, item.value) != `"OK"` {
			t.Fatal("reference seeding failed")
		}
		for _, cmd := range []string{"GET", "TYPE", "TTL"} {
			commands = append(commands, []string{cmd, item.key})
		}
	}
	for _, db := range []int{0, 1} {
		for _, cmd := range commands {
			got, want := query(sensor, db, cmd...), query(ref, db, cmd...)
			if got != want {
				t.Errorf("db%d %v: got %q, want %q", db, cmd, got, want)
			}
		}
	}
}
