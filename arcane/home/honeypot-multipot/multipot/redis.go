package main

import (
	"bufio"
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

/* ---------------- Redis (port 6379) ----------------
   The data set lives in memory and per source address: what a visitor writes is
   there for that visitor's next connection and for nobody else. Replies follow
   the 6.0 server. SLAVEOF, MODULE LOAD, SAVE and the like are recorded and
   answered; nothing is connected to, loaded or written to disk. */

type redisIdentity struct {
	Version     string      `json:"version"`
	BuildID     string      `json:"build_id"`
	OS          string      `json:"os"`
	GCC         string      `json:"gcc_version"`
	ProcessID   int         `json:"process_id"`
	RunID       string      `json:"run_id"`
	ReplID      string      `json:"replid"`
	Executable  string      `json:"executable"`
	ConfigFile  string      `json:"config_file"`
	Allocator   string      `json:"allocator"`
	StartedAt   fileTime    `json:"started_at"`
	SystemMemKB int64       `json:"system_mem_kb"`
	BaseMemory  int64       `json:"base_memory"`
	Clients     int         `json:"clients"`
	OpsPerSec   int         `json:"ops_per_sec"`
	Config      [][2]string `json:"config"`
	Dirs        []string    `json:"dirs"` // directories CONFIG SET dir accepts
	Keys        []redisSeed `json:"keys"`

	commands map[string]*redisCommand
}

type redisSeed struct {
	DB    int      `json:"db"`
	Key   string   `json:"key"`
	Type  string   `json:"type"`
	Value []string `json:"value"`
	// TTL in seconds; the entry renews itself, as a cache does under load.
	TTL int64 `json:"ttl"`
}

func (r *redisIdentity) validate() error {
	if r.Version == "" || len(r.RunID) != 40 || len(r.ReplID) != 40 || r.StartedAt.IsZero() || r.SystemMemKB < 1 {
		return errors.New("section redis is incomplete")
	}
	for i, k := range r.Keys {
		if k.Key == "" || len(k.Value) == 0 || k.DB < 0 || k.DB > 15 {
			return fmt.Errorf("redis.keys[%d] is incomplete", i)
		}
	}
	r.commands = redisCommandTable()
	return nil
}

//go:embed redis_commands.txt
var redisCommandText string

type redisCommand struct {
	name              string
	arity             int
	flags             []string
	first, last, step int
	categories        []string
}

func redisCommandTable() map[string]*redisCommand {
	out := map[string]*redisCommand{}
	for _, l := range strings.Split(strings.TrimSpace(redisCommandText), "\n") {
		f := strings.Split(l, " ")
		c := &redisCommand{name: f[0], arity: smallInt(f[1]), flags: strings.Split(f[2], ","), first: smallInt(f[3]), last: smallInt(f[4]), step: smallInt(f[5]), categories: strings.Split(f[6], ",")}
		out[c.name] = c
	}
	return out
}

func (c *redisCommand) has(flag string) bool {
	for _, f := range c.flags {
		if f == flag {
			return true
		}
	}
	return false
}

type redisValue struct {
	kind  string // string, list, set, hash
	items []string
	until time.Time
}

const (
	redisMaxKeys   = 400
	redisMaxBytes  = 1 << 20
	redisMaxTotal  = 24 << 20
	redisItemCost  = 48 // what an entry costs beside its bytes
	redisMaxQueue  = 1 << 20
	redisMaxOutput = 64 << 20 // sent to one connection
)

type redisView struct {
	visitor
	dbs     [16]map[string]*redisValue
	config  map[string]string
	master  string
	lastSav time.Time
	dirty   int
	scripts map[string]string
}

type redisServer struct {
	id    *redisIdentity
	views *visitors[*redisView]
	next  atomic.Int64
	mem   *byteBudget
	now   func() time.Time
}

func newRedisServer(id *redisIdentity, mem *byteBudget) *redisServer {
	return &redisServer{id: id, mem: mem, views: newVisitors[*redisView](redisMaxBytes, redisMaxTotal), now: time.Now}
}

func (s *redisServer) view(ip string) (*redisView, int64) {
	now := s.now()
	client := s.next.Add(1) + int64(now.Sub(s.id.StartedAt.Time)/(47*time.Second))
	v := s.views.enter(ip, now, func() *redisView { return s.fresh(now) })
	v.mu.Lock()
	defer v.mu.Unlock()
	v.recount()
	return v, client
}

func (s *redisServer) fresh(now time.Time) *redisView {
	v := &redisView{config: map[string]string{}}
	for i := range v.dbs {
		v.dbs[i] = map[string]*redisValue{}
	}
	for _, k := range s.id.Keys {
		e := &redisValue{kind: k.Type, items: append([]string(nil), k.Value...)}
		if e.kind == "" {
			e.kind = "string"
		}
		if k.TTL > 0 {
			phase := (now.Unix() + int64(len(k.Key))*7919) % k.TTL
			e.until = now.Add(time.Duration(k.TTL-phase) * time.Second)
		}
		v.dbs[k.DB][k.Key] = e
	}
	v.lastSav = s.lastSave(now)
	return v
}

func redisCost(key string, e *redisValue) int64 {
	if e == nil {
		return 0
	}
	n := int64(len(key)) + 2*redisItemCost
	for _, i := range e.items {
		n += int64(len(i)) + redisItemCost
	}
	return n
}

// recount brings the size of a view up to date after a write. The caller holds
// the view's lock.
func (v *redisView) recount() {
	n := int64(len(v.master))
	for _, db := range v.dbs {
		for k, e := range db {
			n += redisCost(k, e)
		}
	}
	for k, x := range v.config {
		n += int64(len(k) + len(x))
	}
	for k, x := range v.scripts {
		n += int64(len(k) + len(x))
	}
	v.size.set(n)
}

// cappedWriter ends a connection that made the sensor send more than any real
// use does.
type cappedWriter struct {
	w    io.Writer
	left int64
}

func (c *cappedWriter) Write(b []byte) (int, error) {
	if c.left -= int64(len(b)); c.left < 0 {
		return 0, errBusy
	}
	return c.w.Write(b)
}

// lastSave: the server saves on its own now and then.
func (s *redisServer) lastSave(now time.Time) time.Time {
	const every = 3613 * time.Second
	n := now.Sub(s.id.StartedAt.Time) / every
	return s.id.StartedAt.Add(n * every)
}

// redisReply collects the answer to one command, which is worked out under the
// view's lock, and is sent afterwards. Long values are not copied.
type redisReply struct {
	parts []string
	text  []byte
	size  int64
}

const redisMaxReply = 8 << 20 // copied for one command

func (w *redisReply) Write(b []byte) (int, error) {
	if len(w.text)+len(b) > cap(w.text) && len(w.text) > 32<<10 {
		w.parts, w.text = append(w.parts, string(w.text)), nil
	}
	if w.size += int64(len(b)); w.size <= redisMaxReply {
		w.text = append(w.text, b...)
	}
	return len(b), nil
}

func (w *redisReply) WriteString(s string) {
	if len(s) < 1<<10 {
		_, _ = w.Write([]byte(s))
		return
	}
	w.parts = append(w.parts, string(w.text), s)
	w.text = nil
	w.size += 1 << 10
}

// cost is what the parts keep in memory: at most what the visitor has stored and
// what was copied, however often one value is in the answer.
func (w *redisReply) cost(stored int64) int64 {
	n := int64(0)
	for _, p := range w.parts {
		n += int64(len(p))
	}
	return min(n, stored+w.size) + int64(cap(w.text)+16*len(w.parts))
}

type redisConn struct {
	s      *redisServer
	v      *redisView
	w      *redisReply
	out    *bufio.Writer
	t      *turn
	db     int
	id     int64
	name   string
	addr   string
	since  time.Time
	proto  int
	multi  bool
	queued [][]string
	batch  [][]string // of an EXEC, still to run
	waits  int64      // bytes in queued
	conn   net.Conn
	hold   *lease // for the command being read and what is queued
	subs   []string
	watch  bool // MONITOR
}

func (c *redisConn) lines(l ...string) {
	c.raw("*%d\r\n", len(l))
	for _, s := range l {
		c.raw("+%s\r\n", s)
	}
}

func (c *redisConn) raw(f string, a ...any) { fmt.Fprintf(c.w, f, a...) }
func (c *redisConn) ok()                    { c.raw("+OK\r\n") }
func (c *redisConn) err(f string, a ...any) {
	c.raw("-%s\r\n", strings.NewReplacer("\r", " ", "\n", " ").Replace(fmt.Sprintf(f, a...)))
}
func (c *redisConn) num(n int64) { c.raw(":%d\r\n", n) }
func (c *redisConn) bulk(s string) {
	c.raw("$%d\r\n", len(s))
	c.w.WriteString(s)
	c.w.WriteString("\r\n")
}
func (c *redisConn) null() {
	if c.proto == 3 {
		c.raw("_\r\n")
		return
	}
	c.raw("$-1\r\n")
}
func (c *redisConn) array(items []string) {
	c.raw("*%d\r\n", len(items))
	for _, i := range items {
		c.bulk(i)
	}
}

// answerFirst sends what is ready before it waits for more input, so a client
// that pipelines gets its answers together and one that pauses gets them now.
type answerFirst struct {
	net.Conn
	w *bufio.Writer
}

func (a answerFirst) Read(b []byte) (int, error) {
	if err := a.w.Flush(); err != nil {
		return 0, err
	}
	return a.Conn.Read(b)
}

var errRedisProtocol = errors.New("protocol")

func (s *redisServer) handle(conn net.Conn, log *sessionLogger, port int) {
	ip := srcIP(conn)
	w := bufio.NewWriter(&cappedWriter{conn, redisMaxOutput})
	r := bufio.NewReader(answerFirst{conn, w})
	v, id := s.view(ip)
	defer s.views.leave(v)
	hold := &lease{b: s.mem, src: sourceKey(ip), t: log.turn}
	defer hold.release()
	c := &redisConn{s: s, v: v, w: &redisReply{}, out: w, t: log.turn, conn: conn, hold: hold, id: id, addr: conn.RemoteAddr().String(), since: s.now(), proto: 2}
	defer c.out.Flush()
	conn.SetDeadline(time.Now().Add(redisIdle))
	for {
		c.t.yield()
		args, ok := readRESP(r, c, log, ip, port)
		if !ok {
			c.send()
			return
		}
		if len(args) == 0 {
			continue
		}
		conn.SetDeadline(time.Now().Add(redisIdle))
		name := strings.ToLower(args[0])
		full := joinCut(args)
		switch {
		case name == "post" || name == "host:":
			// The server drops these: a browser was talked into sending them.
			log.emit(event{Proto: "redis", Port: port, SrcIP: ip, Event: "command", Command: full})
			c.out.Reset(conn)
			return
		case name == "auth" || name == "hello" && len(args) > 4:
			user, pass := "default", ""
			switch {
			case name == "hello":
				for i := range args {
					if strings.EqualFold(args[i], "auth") && i+2 < len(args) {
						user, pass = args[i+1], args[i+2]
					}
				}
			case len(args) == 2:
				pass = args[1]
			case len(args) > 2:
				user, pass = args[1], args[2]
			}
			log.emit(event{Proto: "redis", Port: port, SrcIP: ip, Event: "login", Username: user, Password: pass})
		case name == "ping" && len(args) == 1:
			// Not logged: a bare PING says nothing and would be the most
			// frequent event here.
		default:
			log.emit(event{Proto: "redis", Port: port, SrcIP: ip, Event: "command", Command: full})
		}
		if !c.command(name, args) {
			return
		}
	}
}

// command runs one command and sends the answer. An EXEC is a row of them. It
// reports false when the connection ends.
func (c *redisConn) command(name string, args []string) bool {
	if c.multi && name != "exec" && name != "discard" && (len(c.queued) >= 1024 || c.waits+redisWaits(args) > redisMaxQueue) {
		return false
	}
	quit := c.locked(name, args, false)
	for len(c.batch) > 0 && !quit {
		if c.w.size > 64<<10 && !c.send() {
			return false
		}
		c.t.yield()
		q := c.batch[0]
		c.batch = c.batch[1:]
		quit = c.locked(strings.ToLower(q[0]), q, true)
	}
	c.batch = nil
	return c.send() && !quit
}

func redisWaits(args []string) int64 {
	n := int64(0)
	for _, a := range args {
		n += int64(len(a)) + redisItemCost
	}
	return n
}

// send hands the answer over. It is charged to the visitor until the client has
// taken it. The caller does not hold the view's lock.
func (c *redisConn) send() bool {
	w := c.w
	c.w = &redisReply{}
	waits := c.waits
	for _, q := range c.batch {
		waits += redisWaits(q)
	}
	if w.size > redisMaxReply || !c.hold.set(2*waits+w.cost(c.v.size.used.Load())) {
		return false
	}
	for i, p := range w.parts {
		if _, err := c.out.WriteString(p); err != nil {
			return false
		}
		w.parts[i] = ""
	}
	if _, err := c.out.Write(w.text); err != nil {
		return false
	}
	return c.hold.set(2 * waits)
}

// joinCut is strings.Join for a log line: it stops where the line is cut anyway.
func joinCut(args []string) string {
	var b strings.Builder
	for i, a := range args {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(a[:min(len(a), maxEventText)])
		if b.Len() > maxEventText {
			return b.String()[:maxEventText]
		}
	}
	return b.String()
}

// locked runs one command; one from a queue was checked when it was queued. The
// lock is released even if the command panics.
func (c *redisConn) locked(name string, args []string, queued bool) (quit bool) {
	c.v.mu.Lock()
	defer c.v.mu.Unlock()
	if queued {
		quit = c.run(name, c.s.id.commands[name], args)
	} else {
		quit = c.do(name, args)
	}
	if cmd := c.s.id.commands[name]; cmd != nil && !cmd.has("readonly") {
		c.v.recount()
	}
	return quit
}

// redisIdle: the server itself never times a client out (timeout 0); the bridge
// in front of the sensor closes a silent connection after five minutes.
const redisIdle = 5 * time.Minute

// redisStall is how long a client may pause inside a command that already takes
// memory of the budget.
const redisStall = 30 * time.Second

func (c *redisConn) do(name string, args []string) (quit bool) {
	cmd := c.s.id.commands[name]
	if name == "quit" {
		c.ok()
		return true
	}
	if cmd == nil {
		tail := ""
		for i, a := range args[1:] {
			if i >= 20 || len(tail) > 128 {
				break
			}
			if len(a) > 128 {
				a = a[:128]
			}
			tail += "`" + a + "`, "
		}
		c.err("ERR unknown command `%s`, with args beginning with: %s", args[0][:min(len(args[0]), 128)], tail)
		return false
	}
	if cmd.arity > 0 && len(args) != cmd.arity || len(args) < -cmd.arity {
		c.err("ERR wrong number of arguments for '%s' command", cmd.name)
		return false
	}
	if len(c.subs) > 0 && c.proto == 2 {
		switch name {
		case "subscribe", "psubscribe", "unsubscribe", "punsubscribe":
		case "ping":
			c.raw("*2\r\n")
			c.bulk("pong")
			c.bulk(strings.Join(args[1:], " "))
			return false
		default:
			c.err("ERR Can't execute '%s': only (P)SUBSCRIBE / (P)UNSUBSCRIBE / PING / QUIT are allowed in this context", cmd.name)
			return false
		}
	}
	if c.watch && name != "auth" && !cmd.has("skip_monitor") {
		now := c.s.now()
		c.raw("+%d.%06d [%d %s]", now.Unix(), now.Nanosecond()/1000, c.db, c.addr)
		for _, a := range args[:min(len(args), 32)] {
			c.raw(" %q", a[:min(len(a), 1024)])
		}
		c.raw("\r\n")
	}
	if c.multi && name != "exec" && name != "discard" && name != "multi" && name != "watch" {
		c.waits += redisWaits(args)
		c.queued = append(c.queued, args)
		c.raw("+QUEUED\r\n")
		return false
	}
	return c.run(name, cmd, args)
}

func (c *redisConn) get(key string) *redisValue {
	e := c.v.dbs[c.db][key]
	if e != nil && !e.until.IsZero() && !c.s.now().Before(e.until) {
		for _, k := range c.s.id.Keys {
			if k.Key == key && k.DB == c.db && k.TTL > 0 {
				e.until = c.s.now().Add(time.Duration(k.TTL) * time.Second)
				return e
			}
		}
		delete(c.v.dbs[c.db], key)
		return nil
	}
	return e
}

func (c *redisConn) keys() []string {
	var out []string
	for k := range c.v.dbs[c.db] {
		if c.get(k) != nil {
			out = append(out, k)
		}
	}
	// A hash table has no useful order; keep it stable but not alphabetical.
	sort.Slice(out, func(i, j int) bool { return redisHash(out[i]) < redisHash(out[j]) })
	return out
}

func redisHash(s string) uint64 {
	h := uint64(14695981039346656037)
	for i := 0; i < len(s); i++ {
		h = (h ^ uint64(s[i])) * 1099511628211
	}
	return h ^ h>>29
}

func (c *redisConn) put(key string, e *redisValue) bool {
	old := c.v.dbs[c.db][key]
	n := redisCost(key, e) - redisCost(key, old)
	total := 0
	for _, db := range c.v.dbs {
		total += len(db)
	}
	if !c.v.size.fits(n) || old == nil && total > redisMaxKeys {
		c.err("OOM command not allowed when used memory > 'maxmemory'.")
		return false
	}
	c.v.size.add(n)
	c.v.dirty++
	c.v.dbs[c.db][key] = e
	return true
}

const redisWrongType = "WRONGTYPE Operation against a key holding the wrong kind of value"

// typed returns the value under key if it has the wanted type. ok is false when
// an error was sent.
func (c *redisConn) typed(key, kind string) (*redisValue, bool) {
	e := c.get(key)
	if e != nil && e.kind != kind {
		c.err(redisWrongType)
		return nil, false
	}
	return e, true
}

func redisInt(s string) (int64, bool) {
	n, err := strconv.ParseInt(s, 10, 64)
	return n, err == nil && strconv.FormatInt(n, 10) == s
}

func (c *redisConn) run(name string, cmd *redisCommand, a []string) (quit bool) {
	now := c.s.now()
	switch name {
	case "ping":
		switch len(a) {
		case 1:
			c.raw("+PONG\r\n")
		case 2:
			c.bulk(a[1])
		default:
			c.err("ERR wrong number of arguments for 'ping' command")
		}
	case "echo":
		c.bulk(a[1])
	case "auth":
		switch {
		case len(a) > 3:
			c.err("ERR syntax error")
		case len(a) == 2:
			c.err("ERR AUTH <password> called without any password configured for the default user. Are you sure your configuration is correct?")
		case a[1] == "default":
			c.ok()
		default:
			c.err("WRONGPASS invalid username-password pair")
		}
	case "hello":
		ver, isInt := redisInt(a[1])
		if !isInt || ver < 2 || ver > 3 {
			c.err("NOPROTO unsupported protocol version")
			return false
		}
		c.proto = int(ver)
		if c.proto == 3 {
			c.raw("%%7\r\n")
		} else {
			c.raw("*14\r\n")
		}
		c.bulk("server")
		c.bulk("redis")
		c.bulk("version")
		c.bulk(c.s.id.Version)
		c.bulk("proto")
		c.num(ver)
		c.bulk("id")
		c.num(c.id)
		c.bulk("mode")
		c.bulk("standalone")
		c.bulk("role")
		c.bulk(map[bool]string{true: "master", false: "replica"}[c.v.master == ""])
		c.bulk("modules")
		c.raw("*0\r\n")
	case "select":
		n, isInt := redisInt(a[1])
		if !isInt {
			c.err("ERR invalid DB index")
			return false
		}
		if n < 0 || n > 15 {
			c.err("ERR DB index is out of range")
			return false
		}
		c.db = int(n)
		c.ok()
	case "info":
		if len(a) > 2 {
			c.err("ERR syntax error")
			return false
		}
		section := "default"
		if len(a) == 2 {
			section = strings.ToLower(a[1])
		}
		c.bulk(c.info(section, now))
	case "dbsize":
		c.num(int64(len(c.keys())))
	case "keys":
		var out []string
		left := redisMatchWork
		for _, k := range c.keys() {
			if redisMatchIn(a[1], k, &left) {
				out = append(out, k)
			}
		}
		c.array(out)
	case "scan":
		if _, isInt := redisInt(a[1]); !isInt {
			c.err("ERR invalid cursor")
			return false
		}
		pat := "*"
		for i := 2; i+1 < len(a); i += 2 {
			if strings.EqualFold(a[i], "match") {
				pat = a[i+1]
			}
		}
		var out []string
		if a[1] == "0" {
			left := redisMatchWork
			for _, k := range c.keys() {
				if redisMatchIn(pat, k, &left) {
					out = append(out, k)
				}
			}
		}
		c.raw("*2\r\n")
		c.bulk("0")
		c.array(out)
	case "randomkey":
		if k := c.keys(); len(k) > 0 {
			c.bulk(k[int(now.UnixNano()/1000)%len(k)])
		} else {
			c.null()
		}
	case "type":
		if e := c.get(a[1]); e != nil {
			c.raw("+%s\r\n", e.kind)
		} else {
			c.raw("+none\r\n")
		}
	case "exists":
		n := int64(0)
		for _, k := range a[1:] {
			if c.get(k) != nil {
				n++
			}
		}
		c.num(n)
	case "ttl", "pttl":
		e := c.get(a[1])
		switch {
		case e == nil:
			c.num(-2)
		case e.until.IsZero():
			c.num(-1)
		case name == "ttl":
			c.num(int64((e.until.Sub(now) + 500*time.Millisecond) / time.Second))
		default:
			c.num(e.until.Sub(now).Milliseconds())
		}
	case "expire", "pexpire", "expireat":
		n, isInt := redisInt(a[2])
		if !isInt {
			c.err("ERR value is not an integer or out of range")
			return false
		}
		e := c.get(a[1])
		if e == nil {
			c.num(0)
			return false
		}
		switch name {
		case "expire":
			e.until = now.Add(time.Duration(min(n, 1<<31)) * time.Second)
		case "pexpire":
			e.until = now.Add(time.Duration(min(n, 1<<41)) * time.Millisecond)
		default:
			e.until = time.Unix(n, 0)
		}
		c.num(1)
	case "persist":
		if e := c.get(a[1]); e != nil && !e.until.IsZero() {
			e.until = time.Time{}
			c.num(1)
		} else {
			c.num(0)
		}
	case "get", "strlen", "getset", "getrange", "substr":
		e, ok := c.typed(a[1], "string")
		if !ok {
			return false
		}
		val := ""
		if e != nil {
			val = e.items[0]
		}
		switch name {
		case "strlen":
			c.num(int64(len(val)))
			return false
		case "getrange", "substr":
			from, ok1 := redisInt(a[2])
			to, ok2 := redisInt(a[3])
			if !ok1 || !ok2 {
				c.err("ERR value is not an integer or out of range")
				return false
			}
			lo, hi := redisRange(from, to, len(val))
			c.bulk(val[lo:hi])
			return false
		case "getset":
			if !c.put(a[1], &redisValue{kind: "string", items: []string{a[2]}}) {
				return false
			}
		}
		if e == nil {
			c.null()
		} else {
			c.bulk(val)
		}
	case "mget":
		c.raw("*%d\r\n", len(a)-1)
		for _, k := range a[1:] {
			if e := c.get(k); e != nil && e.kind == "string" {
				c.bulk(e.items[0])
			} else {
				c.null()
			}
		}
	case "set":
		e := &redisValue{kind: "string", items: []string{a[2]}}
		nx, xx := false, false
		for i := 3; i < len(a); i++ {
			switch o := strings.ToLower(a[i]); {
			case o == "nx":
				nx = true
			case o == "xx":
				xx = true
			case o == "keepttl":
				if old := c.get(a[1]); old != nil {
					e.until = old.until
				}
			case (o == "ex" || o == "px") && i+1 < len(a):
				i++
				n, isInt := redisInt(a[i])
				if !isInt {
					c.err("ERR value is not an integer or out of range")
					return false
				}
				if n <= 0 {
					c.err("ERR invalid expire time in set")
					return false
				}
				unit := time.Second
				if o == "px" {
					unit = time.Millisecond
				}
				e.until = now.Add(time.Duration(min(n, 1<<31)) * unit)
			default:
				c.err("ERR syntax error")
				return false
			}
		}
		if nx && xx {
			c.err("ERR syntax error")
			return false
		}
		if old := c.get(a[1]); nx && old != nil || xx && old == nil {
			c.null()
			return false
		}
		if c.put(a[1], e) {
			c.ok()
		}
	case "setex", "psetex":
		n, isInt := redisInt(a[2])
		if !isInt {
			c.err("ERR value is not an integer or out of range")
			return false
		}
		if n <= 0 {
			c.err("ERR invalid expire time in %s", name)
			return false
		}
		unit := time.Second
		if name == "psetex" {
			unit = time.Millisecond
		}
		if c.put(a[1], &redisValue{kind: "string", items: []string{a[3]}, until: now.Add(time.Duration(min(n, 1<<31)) * unit)}) {
			c.ok()
		}
	case "setnx":
		if c.get(a[1]) != nil {
			c.num(0)
		} else if c.put(a[1], &redisValue{kind: "string", items: []string{a[2]}}) {
			c.num(1)
		}
	case "mset", "msetnx":
		if len(a)%2 == 0 {
			c.err("ERR wrong number of arguments for MSET")
			return false
		}
		for i := 1; i < len(a); i += 2 {
			if !c.put(a[i], &redisValue{kind: "string", items: []string{a[i+1]}}) {
				return false
			}
		}
		if name == "mset" {
			c.ok()
		} else {
			c.num(1)
		}
	case "append":
		e, ok := c.typed(a[1], "string")
		if !ok {
			return false
		}
		n := &redisValue{kind: "string", items: []string{a[2]}}
		if e != nil {
			n.items[0], n.until = e.items[0]+a[2], e.until
		}
		if c.put(a[1], n) {
			c.num(int64(len(n.items[0])))
		}
	case "incr", "decr", "incrby", "decrby":
		by := int64(1)
		if len(a) > 2 {
			n, isInt := redisInt(a[2])
			if !isInt {
				c.err("ERR value is not an integer or out of range")
				return false
			}
			by = n
		}
		if strings.HasPrefix(name, "decr") {
			by = -by
		}
		e, ok := c.typed(a[1], "string")
		if !ok {
			return false
		}
		cur, isInt := int64(0), true
		n := &redisValue{kind: "string"}
		if e != nil {
			cur, isInt = redisInt(e.items[0])
			n.until = e.until
		}
		if !isInt {
			c.err("ERR value is not an integer or out of range")
			return false
		}
		n.items = []string{strconv.FormatInt(cur+by, 10)}
		if c.put(a[1], n) {
			c.num(cur + by)
		}
	case "del", "unlink":
		n := int64(0)
		for _, k := range a[1:] {
			if c.get(k) != nil {
				delete(c.v.dbs[c.db], k)
				c.v.dirty++
				n++
			}
		}
		c.num(n)
	case "rename":
		e := c.get(a[1])
		if e == nil {
			c.err("ERR no such key")
			return false
		}
		if !c.v.size.fits(int64(len(a[2]) - len(a[1]))) {
			c.err("OOM command not allowed when used memory > 'maxmemory'.")
			return false
		}
		delete(c.v.dbs[c.db], a[1])
		c.v.dbs[c.db][a[2]] = e
		c.ok()
	case "flushall", "flushdb":
		for i := range c.v.dbs {
			if name == "flushall" || i == c.db {
				c.v.dbs[i] = map[string]*redisValue{}
			}
		}
		c.ok()
	case "lpush", "rpush", "sadd", "hset", "hmset":
		kind := map[byte]string{'l': "list", 'r': "list", 's': "set", 'h': "hash"}[name[0]]
		if kind == "hash" && len(a)%2 != 0 {
			c.err("ERR wrong number of arguments for HMSET")
			return false
		}
		e, ok := c.typed(a[1], kind)
		if !ok {
			return false
		}
		n := &redisValue{kind: kind}
		if e != nil {
			n.items, n.until = append(n.items, e.items...), e.until
		}
		added := 0
		switch kind {
		case "list":
			if name == "lpush" { // each one goes to the front
				front := slices.Clone(a[2:])
				slices.Reverse(front)
				n.items = append(front, n.items...)
			} else {
				n.items = append(n.items, a[2:]...)
			}
			added = len(n.items)
		case "set":
			known := redisIndex(n.items, 1)
			for _, x := range a[2:] {
				if _, there := known[x]; !there {
					known[x] = len(n.items)
					n.items = append(n.items, x)
					added++
				}
			}
		default:
			known := redisIndex(n.items, 2)
			for i := 2; i+1 < len(a); i += 2 {
				if j, there := known[a[i]]; there {
					n.items[j+1] = a[i+1]
				} else {
					known[a[i]] = len(n.items)
					n.items = append(n.items, a[i], a[i+1])
					added++
				}
			}
		}
		if !c.put(a[1], n) {
			return false
		}
		if name == "hmset" {
			c.ok()
		} else {
			c.num(int64(added))
		}
	case "lrange", "llen", "lpop", "rpop", "lindex":
		e, ok := c.typed(a[1], "list")
		if !ok {
			return false
		}
		var items []string
		if e != nil {
			items = e.items
		}
		switch name {
		case "llen":
			c.num(int64(len(items)))
		case "lrange":
			from, ok1 := redisInt(a[2])
			to, ok2 := redisInt(a[3])
			if !ok1 || !ok2 {
				c.err("ERR value is not an integer or out of range")
				return false
			}
			lo, hi := redisRange(from, to, len(items))
			c.array(items[lo:hi])
		case "lindex":
			n, _ := redisInt(a[2])
			if n < 0 {
				n += int64(len(items))
			}
			if n < 0 || n >= int64(len(items)) {
				c.null()
			} else {
				c.bulk(items[n])
			}
		default:
			if len(items) == 0 {
				c.null()
				return false
			}
			if name == "lpop" {
				c.bulk(items[0])
				e.items = append([]string(nil), items[1:]...)
			} else {
				c.bulk(items[len(items)-1])
				e.items = append([]string(nil), items[:len(items)-1]...)
			}
			if len(e.items) == 0 {
				delete(c.v.dbs[c.db], a[1])
			}
		}
	case "smembers", "scard", "sismember":
		e, ok := c.typed(a[1], "set")
		if !ok {
			return false
		}
		var items []string
		if e != nil {
			items = e.items
		}
		switch name {
		case "smembers":
			if c.proto == 3 {
				c.raw("~%d\r\n", len(items))
				for _, i := range items {
					c.bulk(i)
				}
				return false
			}
			c.array(items)
		case "scard":
			c.num(int64(len(items)))
		default:
			c.num(map[bool]int64{true: 1}[containsString(items, a[2])])
		}
	case "hget", "hgetall", "hkeys", "hvals", "hlen", "hexists", "hmget":
		e, ok := c.typed(a[1], "hash")
		if !ok {
			return false
		}
		var items []string
		if e != nil {
			items = e.items
		}
		switch name {
		case "hgetall":
			if c.proto == 3 {
				c.raw("%%%d\r\n", len(items)/2)
				for _, i := range items {
					c.bulk(i)
				}
				return false
			}
			c.array(items)
		case "hlen":
			c.num(int64(len(items) / 2))
		case "hkeys", "hvals":
			var out []string
			for i := map[string]int{"hkeys": 0, "hvals": 1}[name]; i < len(items); i += 2 {
				out = append(out, items[i])
			}
			c.array(out)
		case "hmget":
			c.raw("*%d\r\n", len(a)-2)
			known := redisIndex(items, 2)
			for _, f := range a[2:] {
				if i, there := known[f]; there {
					c.bulk(items[i+1])
				} else {
					c.null()
				}
			}
		default:
			i := redisField(items, a[2])
			switch {
			case name == "hexists":
				c.num(map[bool]int64{true: 1}[i >= 0])
			case i < 0:
				c.null()
			default:
				c.bulk(items[i+1])
			}
		}
	case "config":
		c.configCmd(a)
	case "save":
		c.v.lastSav, c.v.dirty = now, 0
		c.ok()
	case "bgsave":
		c.v.lastSav, c.v.dirty = now, 0
		c.raw("+Background saving started\r\n")
	case "bgrewriteaof":
		c.raw("+Background append only file rewriting started\r\n")
	case "lastsave":
		c.num(c.savedAt(now).Unix())
	case "slaveof", "replicaof":
		if strings.EqualFold(a[1], "no") && strings.EqualFold(a[2], "one") {
			c.v.master = ""
			c.ok()
			return false
		}
		if n, isInt := redisInt(a[2]); !isInt || n < 0 || n > 65535 {
			c.err("ERR Invalid master port")
			return false
		}
		if c.v.master == a[1]+" "+a[2] {
			c.raw("+OK Already connected to specified master\r\n")
			return false
		}
		c.v.master = a[1][:min(len(a[1]), 512)] + " " + a[2]
		c.ok()
	case "role":
		if c.v.master == "" {
			c.raw("*3\r\n")
			c.bulk("master")
			c.num(0)
			c.raw("*0\r\n")
			return false
		}
		host, p, _ := strings.Cut(c.v.master, " ")
		c.raw("*5\r\n")
		c.bulk("slave")
		c.bulk(host)
		c.num(int64(smallInt(p)))
		c.bulk("connecting")
		c.num(-1)
	case "module":
		switch strings.ToLower(a[1]) {
		case "list":
			c.raw("*0\r\n")
		case "load":
			if len(a) < 3 {
				c.err("ERR Unknown subcommand or wrong number of arguments for '%s'. Try MODULE HELP.", a[1])
				return false
			}
			c.err("ERR Error loading the extension. Please check the server logs.")
		case "unload":
			c.err("ERR Error unloading module: no such module with that name")
		default:
			c.err("ERR Unknown subcommand or wrong number of arguments for '%s'. Try MODULE HELP.", a[1])
		}
	case "client":
		c.clientCmd(a, now)
	case "command":
		c.commandCmd(a)
	case "time":
		c.array([]string{strconv.FormatInt(now.Unix(), 10), strconv.Itoa(now.Nanosecond() / 1000)})
	case "memory":
		if strings.EqualFold(a[1], "usage") && len(a) > 2 {
			if e := c.get(a[2]); e != nil {
				n := 48 + len(a[2])
				for _, i := range e.items {
					n += 8 + len(i)
				}
				c.num(int64(n))
			} else {
				c.null()
			}
			return false
		}
		if strings.EqualFold(a[1], "doctor") {
			c.bulk("Hi Sam, I can't find any memory issue in your instance. I can only account for what occurs on this base.\n")
			return false
		}
		c.err("ERR Unknown subcommand or wrong number of arguments for '%s'. Try MEMORY HELP.", a[1])
	case "object":
		if len(a) == 2 && strings.EqualFold(a[1], "help") {
			c.lines("OBJECT <subcommand> arg arg ... arg. Subcommands are:", "ENCODING <key> -- Return the kind of internal representation used in order to store the value associated with a key.", "FREQ <key> -- Return the access frequency index of the key. The returned integer is proportional to the logarithm of the recent access frequency of the key.", "IDLETIME <key> -- Return the idle time of the key, that is the approximated number of seconds elapsed since the last access to the key.", "REFCOUNT <key> -- Return the number of references of the value associated with the specified key.")
			return false
		}
		if len(a) != 3 || !containsString([]string{"encoding", "freq", "idletime", "refcount"}, strings.ToLower(a[1])) {
			c.err("ERR Unknown subcommand or wrong number of arguments for '%s'. Try OBJECT HELP.", a[1])
			return false
		}
		e := c.get(a[2])
		if e == nil {
			c.null()
			return false
		}
		switch strings.ToLower(a[1]) {
		case "encoding":
			enc := map[string]string{"list": "quicklist", "set": "hashtable", "hash": "ziplist"}[e.kind]
			if e.kind == "string" {
				enc = "raw"
				if _, isInt := redisInt(e.items[0]); isInt {
					enc = "int"
				} else if len(e.items[0]) <= 44 {
					enc = "embstr"
				}
			}
			c.bulk(enc)
		case "refcount":
			c.num(1)
		case "freq":
			c.err("ERR An LFU maxmemory policy is not selected, access frequency not tracked. Please note that when switching between policies at runtime LRU and LFU data will take some time to adjust.")
		default:
			c.num(int64(now.Unix() % 600))
		}
	case "debug":
		switch strings.ToLower(a[1]) {
		case "sleep":
			c.ok()
		case "object":
			e := (*redisValue)(nil)
			if len(a) > 2 {
				e = c.get(a[2])
			}
			if e == nil {
				c.err("ERR no such key")
				return false
			}
			size := 0
			for _, v := range e.items {
				size += len(v) + 1
			}
			enc := map[string]string{"list": "quicklist", "set": "hashtable", "hash": "ziplist", "string": "embstr"}[e.kind]
			c.raw("+Value at:0x7f%010x refcount:1 encoding:%s serializedlength:%d lru:%d lru_seconds_idle:%d\r\n", redisHash(a[2])&0xfffffffff0, enc, size, now.Unix()&0xffffff, now.Unix()%97)
		case "jmap", "segfault", "restart", "crash-and-recover", "panic":
			return true
		default:
			c.err("ERR Unknown subcommand or wrong number of arguments for '%s'. Try DEBUG HELP.", a[1])
		}
	case "slowlog":
		switch strings.ToLower(a[1]) {
		case "len":
			c.num(0)
		case "reset":
			c.ok()
		default:
			c.raw("*0\r\n")
		}
	case "acl":
		switch strings.ToLower(a[1]) {
		case "whoami":
			c.bulk("default")
		case "list":
			c.array([]string{"user default on nopass ~* +@all"})
		case "users":
			c.array([]string{"default"})
		case "setuser", "deluser", "save", "load":
			c.ok()
		default:
			c.err("ERR Unknown subcommand or wrong number of arguments for '%s'. Try ACL HELP.", a[1])
		}
	case "eval", "evalsha":
		if name == "evalsha" {
			src, known := c.v.scripts[strings.ToLower(a[1])]
			if !known {
				c.err("NOSCRIPT No matching script. Please use EVAL.")
				return false
			}
			a = append([]string{a[0], src}, a[2:]...)
		}
		n, isInt := redisInt(a[2])
		if !isInt {
			c.err("ERR value is not an integer or out of range")
			return false
		}
		if n < 0 {
			c.err("ERR Number of keys can't be negative")
			return false
		}
		if n > int64(len(a)-3) {
			c.err("ERR Number of keys can't be greater than number of args")
			return false
		}
		c.eval(a[1], a[3:3+n], a[3+n:])
	case "script":
		switch strings.ToLower(a[1]) {
		case "flush":
			c.v.scripts = nil
			c.ok()
		case "help":
			c.lines("SCRIPT <subcommand> arg arg ... arg. Subcommands are:", "DEBUG (yes|sync|no) -- Set the debug mode for subsequent scripts executed.", "EXISTS <sha1> [<sha1> ...] -- Return information about the existence of the scripts in the script cache.", "FLUSH -- Flush the Lua scripts cache. Very dangerous on replicas.", "KILL -- Kill the currently executing Lua script.", "LOAD <script> -- Load a script into the scripts cache, without executing it.")
		case "kill":
			c.err("NOTBUSY No scripts in execution right now.")
		case "exists":
			c.raw("*%d\r\n", len(a)-2)
			for _, h := range a[2:] {
				_, known := c.v.scripts[strings.ToLower(h)]
				c.num(map[bool]int64{true: 1}[known])
			}
		case "load":
			if len(a) > 2 {
				c.bulk(c.keepScript(a[2]))
				return false
			}
			fallthrough
		default:
			c.err("ERR Unknown subcommand or wrong number of arguments for '%s'. Try SCRIPT HELP.", a[1])
		}
	case "multi":
		if c.multi {
			c.err("ERR MULTI calls can not be nested")
			return false
		}
		c.multi, c.queued, c.waits = true, nil, 0
		c.ok()
	case "discard":
		if !c.multi {
			c.err("ERR DISCARD without MULTI")
			return false
		}
		c.multi, c.queued, c.waits = false, nil, 0
		c.ok()
	case "exec":
		if !c.multi {
			c.err("ERR EXEC without MULTI")
			return false
		}
		c.raw("*%d\r\n", len(c.queued))
		c.batch = c.queued
		c.multi, c.queued, c.waits = false, nil, 0
	case "watch", "unwatch", "asking", "readonly", "readwrite":
		c.ok()
	case "monitor":
		c.watch = true
		c.ok()
	case "replconf":
		c.ok()
	case "psync", "sync":
		// A full copy starts with this line and then takes a while.
		c.raw("+FULLRESYNC %s 0\r\n", c.s.id.ReplID)
	case "subscribe", "psubscribe":
		for i, ch := range a[1:] {
			if i >= 64 {
				break
			}
			c.raw("*3\r\n")
			c.bulk(name)
			c.bulk(ch)
			if ch = ch[:min(len(ch), 256)]; !containsString(c.subs, ch) && len(c.subs) < 256 {
				c.subs = append(c.subs, ch)
			}
			c.num(int64(len(c.subs)))
		}
	case "unsubscribe", "punsubscribe":
		which := a[1:]
		if len(which) == 0 {
			which = append([]string(nil), c.subs...)
		}
		if len(which) == 0 {
			c.raw("*3\r\n")
			c.bulk(name)
			c.null()
			c.num(0)
		}
		for i, ch := range which {
			if i >= 64 {
				break
			}
			for j, s := range c.subs {
				if s == ch {
					c.subs = append(c.subs[:j:j], c.subs[j+1:]...)
					break
				}
			}
			c.raw("*3\r\n")
			c.bulk(name)
			c.bulk(ch)
			c.num(int64(len(c.subs)))
		}
	case "swapdb":
		x, ok1 := redisInt(a[1])
		y, ok2 := redisInt(a[2])
		switch {
		case !ok1:
			c.err("ERR invalid first DB index")
		case !ok2:
			c.err("ERR invalid second DB index")
		case x < 0 || y < 0 || x > 15 || y > 15:
			c.err("ERR DB index is out of range")
		default:
			c.v.dbs[x], c.v.dbs[y] = c.v.dbs[y], c.v.dbs[x]
			c.ok()
		}
	case "cluster":
		c.err("ERR This instance has cluster support disabled")
	case "latency":
		c.raw("*0\r\n")
	case "shutdown":
		if len(a) > 1 && !strings.EqualFold(a[1], "nosave") && !strings.EqualFold(a[1], "save") {
			c.err("ERR syntax error")
			return false
		}
		return true
	case "lolwut":
		c.bulk("Redis ver. " + c.s.id.Version + "\n")
	default:
		// The rest of the command table: empty data gives empty answers.
		switch {
		case cmd.has("readonly") && containsString([]string{"zcard", "zcount", "zscore", "scard", "bitcount", "getbit", "pfcount", "xlen", "touch", "hstrlen"}, name):
			c.num(0)
		case cmd.has("readonly"):
			c.raw("*0\r\n")
		case cmd.has("write"):
			c.v.dirty++
			c.num(1)
		default:
			c.ok()
		}
	}
	return false
}

func containsString(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// redisIndex says where each entry (or, with step 2, each field) is, for commands
// that look up many.
func redisIndex(items []string, step int) map[string]int {
	m := make(map[string]int, len(items)/step)
	for i := 0; i < len(items); i += step {
		if _, there := m[items[i]]; !there {
			m[items[i]] = i
		}
	}
	return m
}

func redisField(items []string, f string) int {
	for i := 0; i+1 < len(items); i += 2 {
		if items[i] == f {
			return i
		}
	}
	return -1
}

func redisRange(from, to int64, n int) (int, int) {
	l := int64(n)
	if from < 0 {
		from = max(0, from+l)
	}
	if to < 0 {
		to += l
	}
	to = min(to, l-1)
	if from > to || from >= math.MaxInt32 || to >= math.MaxInt32 {
		return 0, 0
	}
	return int(from), int(to) + 1
}

func (c *redisConn) savedAt(now time.Time) time.Time {
	if t := c.s.lastSave(now); t.After(c.v.lastSav) {
		return t
	}
	return c.v.lastSav
}

func (c *redisConn) configCmd(a []string) {
	sub := strings.ToLower(a[1])
	value := func(k, def string) string {
		if v, ok := c.v.config[k]; ok {
			return v
		}
		return def
	}
	switch {
	case sub == "get" && len(a) == 3:
		var out []string
		for _, kv := range c.s.id.Config {
			if redisMatch(strings.ToLower(a[2]), kv[0]) {
				out = append(out, kv[0], value(kv[0], kv[1]))
			}
		}
		if c.proto == 3 {
			c.raw("%%%d\r\n", len(out)/2)
			for _, s := range out {
				c.bulk(s)
			}
			return
		}
		c.array(out)
	case sub == "set" && len(a) == 4:
		k := strings.ToLower(a[2])
		for _, kv := range c.s.id.Config {
			if kv[0] != k {
				continue
			}
			if k == "dir" && !containsString(c.s.id.Dirs, strings.TrimRight(a[3], "/")) {
				c.err("ERR Changing directory: No such file or directory")
				return
			}
			if k == "dbfilename" && strings.Contains(a[3], "/") {
				c.err("ERR Invalid argument '%s' for CONFIG SET 'dbfilename' - dbfilename can't be a path, just a filename", a[3])
				return
			}
			if len(a[3]) < 4096 {
				c.v.config[k] = a[3]
			}
			c.ok()
			return
		}
		c.err("ERR Unsupported CONFIG parameter: %s", a[2])
	case sub == "resetstat" && len(a) == 2:
		c.ok()
	case sub == "rewrite" && len(a) == 2:
		c.ok()
	default:
		c.err("ERR Unknown subcommand or wrong number of arguments for '%s'. Try CONFIG HELP.", a[1])
	}
}

func (c *redisConn) clientCmd(a []string, now time.Time) {
	switch sub := strings.ToLower(a[1]); {
	case sub == "list":
		age := int(now.Sub(c.since).Seconds())
		c.bulk(fmt.Sprintf("id=%d addr=%s fd=%d name=%s age=%d idle=0 flags=N db=%d sub=0 psub=0 multi=-1 qbuf=26 qbuf-free=32742 argv-mem=10 obl=0 oll=0 omem=0 tot-mem=61466 events=r cmd=client user=default\n", c.id, c.addr, 8+c.id%40, c.name, age, c.db))
	case sub == "setname" && len(a) == 3:
		if strings.ContainsAny(a[2], " \n") {
			c.err("ERR Client names cannot contain spaces, newlines or special characters.")
			return
		}
		c.name = a[2][:min(len(a[2]), 256)]
		c.ok()
	case sub == "getname" && len(a) == 2:
		if c.name == "" {
			c.null()
		} else {
			c.bulk(c.name)
		}
	case sub == "id" && len(a) == 2:
		c.num(c.id)
	case sub == "reply" || sub == "pause" || sub == "tracking" || sub == "caching":
		c.ok()
	case sub == "kill":
		c.err("ERR No such client")
	default:
		c.err("ERR Unknown subcommand or wrong number of arguments for '%s'. Try CLIENT HELP", a[1])
	}
}

func (c *redisConn) commandCmd(a []string) {
	one := func(cmd *redisCommand) {
		if cmd == nil {
			c.raw("*-1\r\n")
			return
		}
		c.raw("*7\r\n")
		c.bulk(cmd.name)
		c.num(int64(cmd.arity))
		c.raw("*%d\r\n", len(cmd.flags))
		for _, f := range cmd.flags {
			c.raw("+%s\r\n", f)
		}
		c.num(int64(cmd.first))
		c.num(int64(cmd.last))
		c.num(int64(cmd.step))
		c.raw("*%d\r\n", len(cmd.categories))
		for _, f := range cmd.categories {
			c.raw("+%s\r\n", f)
		}
	}
	switch {
	case len(a) == 1:
		c.raw("*%d\r\n", len(c.s.id.commands))
		names := make([]string, 0, len(c.s.id.commands))
		for n := range c.s.id.commands {
			names = append(names, n)
		}
		sort.Slice(names, func(i, j int) bool { return redisHash(names[i]) < redisHash(names[j]) })
		for _, n := range names {
			one(c.s.id.commands[n])
		}
	case strings.EqualFold(a[1], "count"):
		c.num(int64(len(c.s.id.commands)))
	case strings.EqualFold(a[1], "info"):
		c.raw("*%d\r\n", len(a)-2)
		for _, n := range a[2:] {
			one(c.s.id.commands[strings.ToLower(n)])
		}
	default:
		c.err("ERR Unknown subcommand or wrong number of arguments for '%s'. Try COMMAND HELP.", a[1])
	}
}

func redisHuman(n int64) string {
	f := float64(n)
	switch {
	case n < 1024:
		return fmt.Sprintf("%dB", n)
	case n < 1<<20:
		return fmt.Sprintf("%.2fK", f/1024)
	case n < 1<<30:
		return fmt.Sprintf("%.2fM", f/(1<<20))
	}
	return fmt.Sprintf("%.2fG", f/(1<<30))
}

// info builds the INFO text. The numbers grow with the clock, so two calls
// differ the way they do on a server in use.
func (c *redisConn) info(section string, now time.Time) string {
	id := c.s.id
	var b bytes.Buffer
	want := func(name string) bool {
		if section != "default" && section != "all" && section != "everything" && section != strings.ToLower(name) {
			return false
		}
		if b.Len() > 0 {
			b.WriteString("\r\n")
		}
		b.WriteString("# " + name + "\r\n")
		return true
	}
	put := func(kv ...any) {
		for i := 0; i+1 < len(kv); i += 2 {
			fmt.Fprintf(&b, "%v:%v\r\n", kv[i], kv[i+1])
		}
	}
	up := now.Sub(id.StartedAt.Time)
	secs := int64(up.Seconds())
	ops := int64(id.OpsPerSec)
	wobble := int64(redisHash(strconv.FormatInt(now.Unix()/3, 10)) % 100)
	cmds := secs*ops + ops*now.UnixMilli()%1000/1000 + c.id
	mem := id.BaseMemory + wobble*2048 + c.v.size.used.Load()
	peak := id.BaseMemory*131/100 + 700000
	rss := mem + mem/5 + 2<<20
	clients := id.Clients + int(wobble%3) + 1
	conf := func(k, def string) string {
		if v, ok := c.v.config[k]; ok {
			return v
		}
		for _, kv := range id.Config {
			if kv[0] == k {
				return kv[1]
			}
		}
		return def
	}
	if want("Server") {
		put("redis_version", id.Version, "redis_git_sha1", "00000000", "redis_git_dirty", 0, "redis_build_id", id.BuildID, "redis_mode", "standalone", "os", id.OS, "arch_bits", 64, "multiplexing_api", "epoll", "atomicvar_api", "atomic-builtin", "gcc_version", id.GCC, "process_id", id.ProcessID, "run_id", id.RunID, "tcp_port", 6379, "uptime_in_seconds", secs, "uptime_in_days", secs/86400, "hz", 10, "configured_hz", 10, "lru_clock", now.Unix()&(1<<24-1), "executable", id.Executable, "config_file", id.ConfigFile, "io_threads_active", 0)
	}
	if want("Clients") {
		put("connected_clients", clients, "client_recent_max_input_buffer", 16+wobble%8, "client_recent_max_output_buffer", 0, "blocked_clients", 0, "tracking_clients", 0, "clients_in_timeout_table", 0)
	}
	if want("Memory") {
		sys := id.SystemMemKB << 10
		maxmem, _ := strconv.ParseInt(conf("maxmemory", "0"), 10, 64)
		base := int64(803168)
		over := base + int64(clients)*20512
		put("used_memory", mem, "used_memory_human", redisHuman(mem), "used_memory_rss", rss, "used_memory_rss_human", redisHuman(rss), "used_memory_peak", peak, "used_memory_peak_human", redisHuman(peak), "used_memory_peak_perc", fmt.Sprintf("%.2f%%", float64(mem)*100/float64(peak)), "used_memory_overhead", over, "used_memory_startup", base, "used_memory_dataset", mem-over, "used_memory_dataset_perc", fmt.Sprintf("%.2f%%", float64(mem-over)*100/float64(mem-base)),
			"allocator_allocated", mem+124672, "allocator_active", mem+mem/12, "allocator_resident", rss+rss/9, "total_system_memory", sys, "total_system_memory_human", redisHuman(sys), "used_memory_lua", 37888, "used_memory_lua_human", "37.00K", "used_memory_scripts", 0, "used_memory_scripts_human", "0B", "number_of_cached_scripts", 0, "maxmemory", maxmem, "maxmemory_human", redisHuman(maxmem), "maxmemory_policy", conf("maxmemory-policy", "noeviction"),
			"allocator_frag_ratio", fmt.Sprintf("%.2f", float64(mem+mem/12)/float64(mem+124672)), "allocator_frag_bytes", mem/12-124672, "allocator_rss_ratio", fmt.Sprintf("%.2f", float64(rss+rss/9)/float64(mem+mem/12)), "allocator_rss_bytes", rss+rss/9-mem-mem/12, "rss_overhead_ratio", "0.90", "rss_overhead_bytes", -rss/9, "mem_fragmentation_ratio", fmt.Sprintf("%.2f", float64(rss)/float64(mem)), "mem_fragmentation_bytes", rss-mem, "mem_not_counted_for_evict", 0, "mem_replication_backlog", 0, "mem_clients_slaves", 0, "mem_clients_normal", int64(clients)*20512, "mem_aof_buffer", 0, "mem_allocator", id.Allocator, "active_defrag_running", 0, "lazyfree_pending_objects", 0)
	}
	saved := c.savedAt(now)
	if want("Persistence") {
		put("loading", 0, "rdb_changes_since_last_save", int64(now.Sub(saved).Seconds())*ops/7+int64(c.v.dirty), "rdb_bgsave_in_progress", 0, "rdb_last_save_time", saved.Unix(), "rdb_last_bgsave_status", "ok", "rdb_last_bgsave_time_sec", 0, "rdb_current_bgsave_time_sec", -1, "rdb_last_cow_size", 430080+wobble*4096/9*0, "aof_enabled", 0, "aof_rewrite_in_progress", 0, "aof_rewrite_scheduled", 0, "aof_last_rewrite_time_sec", -1, "aof_current_rewrite_time_sec", -1, "aof_last_bgrewrite_status", "ok", "aof_last_write_status", "ok", "aof_last_cow_size", 0, "module_fork_in_progress", 0, "module_fork_last_cow_size", 0)
	}
	if want("Stats") {
		hits := cmds * 5 / 9
		put("total_connections_received", c.id, "total_commands_processed", cmds, "instantaneous_ops_per_sec", max(0, ops+wobble%(ops/3+2)-ops/6), "total_net_input_bytes", cmds*61+wobble, "total_net_output_bytes", cmds*214+wobble*7, "instantaneous_input_kbps", fmt.Sprintf("%.2f", float64(ops*61+wobble)/1024), "instantaneous_output_kbps", fmt.Sprintf("%.2f", float64(ops*214+wobble*5)/1024), "rejected_connections", 0, "sync_full", 0, "sync_partial_ok", 0, "sync_partial_err", 0, "expired_keys", secs*ops/90, "expired_stale_perc", "0.00", "expired_time_cap_reached_count", 0, "expire_cycle_cpu_milliseconds", secs*3/50, "evicted_keys", 0, "keyspace_hits", hits, "keyspace_misses", hits/11, "pubsub_channels", 0, "pubsub_patterns", 0, "latest_fork_usec", 612, "migrate_cached_sockets", 0, "slave_expires_tracked_keys", 0, "active_defrag_hits", 0, "active_defrag_misses", 0, "active_defrag_key_hits", 0, "active_defrag_key_misses", 0, "tracking_total_keys", 0, "tracking_total_items", 0, "tracking_total_prefixes", 0, "unexpected_error_replies", 0, "total_reads_processed", cmds+c.id, "total_writes_processed", cmds, "io_threaded_reads_processed", 0, "io_threaded_writes_processed", 0)
	}
	if want("Replication") {
		if c.v.master == "" {
			put("role", "master")
		} else {
			host, p, _ := strings.Cut(c.v.master, " ")
			put("role", "slave", "master_host", host, "master_port", p, "master_link_status", "down", "master_last_io_seconds_ago", -1, "master_sync_in_progress", 0, "slave_repl_offset", 1, "master_link_down_since_seconds", wobble, "slave_priority", 100, "slave_read_only", 1)
		}
		put("connected_slaves", 0, "master_replid", id.ReplID, "master_replid2", strings.Repeat("0", 40), "master_repl_offset", 0, "second_repl_offset", -1, "repl_backlog_active", 0, "repl_backlog_size", 1048576, "repl_backlog_first_byte_offset", 0, "repl_backlog_histlen", 0)
	}
	if want("CPU") {
		sys := up.Seconds() * (0.0011 + float64(ops)*0.00002)
		put("used_cpu_sys", fmt.Sprintf("%.6f", sys), "used_cpu_user", fmt.Sprintf("%.6f", sys*1.21), "used_cpu_sys_children", fmt.Sprintf("%.6f", float64(secs/3613)*0.0041), "used_cpu_user_children", fmt.Sprintf("%.6f", float64(secs/3613)*0.0187))
	}
	if want("Modules") {
	}
	if section == "commandstats" || section == "all" || section == "everything" {
		if section != "commandstats" {
			b.WriteString("\r\n")
		}
		b.WriteString("# Commandstats\r\n")
		put("cmdstat_get", fmt.Sprintf("calls=%d,usec=%d,usec_per_call=1.62", cmds/2, cmds/2*162/100), "cmdstat_set", fmt.Sprintf("calls=%d,usec=%d,usec_per_call=2.90", cmds/7, cmds/7*290/100))
	}
	if want("Cluster") {
		put("cluster_enabled", 0)
	}
	if want("Keyspace") {
		old := c.db
		for i := range c.v.dbs {
			c.db = i
			k := c.keys()
			if len(k) == 0 {
				continue
			}
			exp, sum := 0, int64(0)
			for _, n := range k {
				if e := c.v.dbs[i][n]; !e.until.IsZero() {
					exp++
					sum += e.until.Sub(now).Milliseconds()
				}
			}
			if exp > 0 {
				sum /= int64(exp)
			}
			fmt.Fprintf(&b, "db%d:keys=%d,expires=%d,avg_ttl=%d\r\n", i, len(k), exp, sum)
		}
		c.db = old
	}
	return b.String()
}

// A crafted *N header can claim thousands of elements, and each $-bulk under
// it is separately capped -- but neither cap bounds the sum, so a stream just
// under both limits still accumulates unbounded bytes in out before either
// fires. maxRESPTotalBytes stops that aggregate, dropping the connection
// before the next bulk is even allocated.
const (
	maxRESPElements   = 1024
	maxRESPTotalBytes = 16 << 20 // 16 MiB
)

// readRESP parses one command: either a RESP array (*N ...) or an inline line.
// A protocol error is answered like the server does and ends the connection.
func readRESP(r *bufio.Reader, c *redisConn, log *sessionLogger, ip string, port int) ([]string, bool) {
	fail := func(what string, got string) ([]string, bool) {
		log.emit(event{Proto: "redis", Port: port, SrcIP: ip, Event: "data", Data: printable([]byte(got))})
		c.err("ERR Protocol error: %s", what)
		return nil, false
	}
	line, ok := readLine(r)
	if !ok {
		return nil, false
	}
	if !strings.HasPrefix(line, "*") {
		args, err := redisSplit(line)
		if err != nil {
			return fail("unbalanced quotes in request", line)
		}
		return args, true
	}
	n, isInt := redisInt(line[1:])
	if !isInt || n > 1024*1024 {
		return fail("invalid multibulk length", line)
	}
	if n <= 0 {
		return []string{}, true
	}
	if n > maxRESPElements {
		log.emit(event{Proto: "redis", Port: port, SrcIP: ip, Event: "resp_limit", Data: "multi-bulk element count exceeded cap, dropping connection"})
		return nil, false
	}
	var out []string
	total := 0
	queue := 2 * c.waits
	need := func(more int64) bool {
		all := queue + 2*int64(total) + more
		if all > memoryFree {
			c.conn.SetReadDeadline(time.Now().Add(redisStall))
		}
		return c.hold.need(all)
	}
	for range n {
		l, ok := readLine(r)
		if !ok {
			return nil, false
		}
		if l == "" || l[0] != '$' {
			first := byte(' ')
			if l != "" {
				first = l[0]
			}
			return fail(fmt.Sprintf("expected '$', got '%c'", first), l)
		}
		size, isInt := redisInt(l[1:])
		if !isInt || size < 0 || size > 512<<20 {
			return fail("invalid bulk length", l)
		}
		over := size > 1<<20 || total+int(size) > maxRESPTotalBytes
		var buf []byte
		if !over {
			var err error
			if buf, err = readCounted(r, int(size)+2, need); err != nil && !errors.Is(err, errBusy) {
				return nil, false
			}
		}
		if total += int(size) + redisItemCost/2; over || buf == nil || !need(0) {
			log.emit(event{Proto: "redis", Port: port, SrcIP: ip, Event: "resp_limit",
				Data: "multi-bulk aggregate exceeded cap, dropping connection"})
			return nil, false
		}
		out = append(out, string(buf[:size]))
	}
	return out, true
}

// redisSplit splits an inline command, with the server's quoting rules.
func redisSplit(s string) ([]string, error) {
	out := []string{}
	for i := 0; i < len(s); {
		for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		if i >= len(s) {
			break
		}
		var cur []byte
		var q byte
		for ; i < len(s); i++ {
			ch := s[i]
			switch {
			case q == '"' && ch == '\\' && i+1 < len(s):
				i++
				switch s[i] {
				case 'n':
					cur = append(cur, '\n')
				case 'r':
					cur = append(cur, '\r')
				case 't':
					cur = append(cur, '\t')
				default:
					cur = append(cur, s[i])
				}
			case q != 0 && ch == q:
				q = 0
				if i+1 < len(s) && s[i+1] != ' ' && s[i+1] != '\t' {
					return nil, errRedisProtocol
				}
			case q != 0:
				cur = append(cur, ch)
			case ch == '"' || ch == '\'':
				q = ch
			case ch == ' ' || ch == '\t':
				goto done
			default:
				cur = append(cur, ch)
			}
		}
	done:
		if q != 0 {
			return nil, errRedisProtocol
		}
		out = append(out, string(cur))
	}
	return out, nil
}
