package main

import (
	"errors"
	"net"
	"os"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

// Everything here answers one question: what can a single visitor use up? Every
// protocol shares one process, so a limit that is missing in one of them would
// take the others down with it.

const (
	connsPerSource = 64        // open connections of one address
	connMaxLife    = time.Hour // of one connection, whatever it does
	memoryTotal    = 48 << 20  // request bytes held at the same time, all visitors
	memoryPerSrc   = 16 << 20  // and one address
	memoryFree     = 8 << 10   // a connection's first bytes are not counted
	memoryFloor    = 128 << 10 // an address gets this much even when the total is used up,
	memoryExtra    = 32 << 20  // out of a reserve that nothing else may touch
	memoryWait     = 20 * time.Second
	goMemoryLimit  = 256 << 20 // the collector works harder from here on
	socketBuffer   = 16 << 10  // each way; the kernel doubles it and charges the container
	maxEventText   = 30000     // bytes per value; Elasticsearch refuses more than 32,766
)

var errBusy = errors.New("no room")

// sourceKey groups an IPv6 network, which is what one visitor has, not one
// address.
func sourceKey(ip string) string {
	p := net.ParseIP(ip)
	if p == nil || p.To4() != nil {
		return ip
	}
	return p.Mask(net.CIDRMask(64, 128)).String()
}

/* ---------------- connections ---------------- */

// admission counts connections. Elasticsearch keeps a part of the places for
// itself, so no other protocol can crowd it out; it has no limit per address.
type admission struct {
	all    chan struct{}
	others chan struct{}
	perSrc int
	mu     sync.Mutex
	open   map[string]int
	turns  *turnGate
}

func newAdmission(total, perSrc int) *admission {
	total = max(total, 1)
	return &admission{all: make(chan struct{}, total), others: make(chan struct{}, max(1, total-total/8)), perSrc: perSrc, open: map[string]int{}, turns: newTurnGate()}
}

func reserved(proto string) bool { return proto == "elasticsearch" }

func (a *admission) enter(proto string) bool {
	if !reserved(proto) {
		select {
		case a.others <- struct{}{}:
		default:
			return false
		}
	}
	select {
	case a.all <- struct{}{}:
		return true
	default:
	}
	if !reserved(proto) {
		<-a.others
	}
	return false
}

func (a *admission) leave(proto string) {
	<-a.all
	if !reserved(proto) {
		<-a.others
	}
}

// join counts a connection for its address. done is nil when the address has too
// many already.
func (a *admission) join(proto, ip string) (done func()) {
	if reserved(proto) {
		return func() {}
	}
	k := sourceKey(ip)
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.open[k] >= a.perSrc {
		return nil
	}
	a.open[k]++
	return func() {
		a.mu.Lock()
		defer a.mu.Unlock()
		if a.open[k]--; a.open[k] <= 0 {
			delete(a.open, k)
		}
	}
}

// fixBuffers keeps the kernel from growing a connection's buffers to several
// megabytes for a client that sends without end or never reads.
func fixBuffers(c net.Conn) {
	if t, ok := c.(*net.TCPConn); ok {
		_ = t.SetReadBuffer(socketBuffer)
		_ = t.SetWriteBuffer(socketBuffer)
	}
}

/* ---------------- memory for requests ---------------- */

type byteBudget struct {
	mu      sync.Mutex
	free    int64
	perSrc  int64
	used    map[string]int64
	changed chan struct{}
}

func newByteBudget(total, perSrc int64) *byteBudget {
	return &byteBudget{free: total, perSrc: perSrc, used: map[string]int64{}, changed: make(chan struct{})}
}

// try takes n bytes. What one address holds never exceeds what stays free for
// everybody else, so the greedy ones share, and a reserve keeps ordinary visitors
// served when many greedy ones have come.
func (b *byteBudget) try(src string, n int64) (ok bool, again chan struct{}) {
	b.mu.Lock()
	defer b.mu.Unlock()
	all := b.used[src] + n
	if all <= b.perSrc && all <= b.free-n || all <= memoryFloor && b.free-n >= -memoryExtra {
		b.free -= n
		b.used[src] = all
		return true, nil
	}
	return false, b.changed
}

func (b *byteBudget) take(src string, n int64, wait time.Duration) bool {
	if n > b.perSrc {
		return false
	}
	end := time.NewTimer(wait)
	defer end.Stop()
	for {
		ok, again := b.try(src, n)
		if ok {
			return true
		}
		select {
		case <-again:
		case <-end.C:
			return false
		}
	}
}

func (b *byteBudget) give(src string, n int64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.free += n
	if b.used[src] -= n; b.used[src] <= 0 {
		delete(b.used, src)
	}
	close(b.changed)
	b.changed = make(chan struct{})
}

// lease is what one connection holds of the budget. It belongs to one goroutine
// at a time.
type lease struct {
	b    *byteBudget
	src  string
	held int64
	t    *turn // given up while need waits
}

// size is what the budget is charged for n bytes, or -1 if it is too much for
// one address.
func (l *lease) size(n int64) int64 {
	const step = 16 << 10
	switch {
	case n <= memoryFree:
		return 0
	case n > l.b.perSrc:
		return -1
	}
	return min((n+step-1)/step*step, l.b.perSrc)
}

// need makes sure n bytes are covered before they are read. It waits for others
// to finish and gives up after a while; the caller then hangs up.
func (l *lease) need(n int64) (ok bool) {
	if l == nil || l.b == nil || n <= l.held {
		return true
	}
	want := l.size(n)
	if want <= l.held {
		return want >= 0
	}
	if ok, _ = l.b.try(l.src, want-l.held); !ok {
		l.t.out(func() { ok = l.b.take(l.src, want-l.held, memoryWait) })
	}
	if ok {
		l.held = want
	}
	return ok
}

// set makes the lease cover exactly n bytes, which are there already. It never
// waits: when there is no room, the caller drops them and hangs up.
func (l *lease) set(n int64) bool {
	if l == nil || l.b == nil {
		return true
	}
	want := l.size(n)
	switch {
	case want < 0:
		return false
	case want > l.held:
		if ok, _ := l.b.try(l.src, want-l.held); !ok {
			return false
		}
	case want < l.held:
		l.b.give(l.src, l.held-want)
	}
	l.held = want
	return true
}

func (l *lease) release() { l.set(0) }

/* ---------------- what is kept per visitor ---------------- */

// pool is what all visitors of one protocol keep together, share what one of
// them keeps. A full pool still leaves everybody shareFloor bytes.
type pool struct {
	used atomic.Int64
	max  int64
}

type share struct {
	used atomic.Int64
	max  int64
	pool *pool
}

const shareFloor = 64 << 10

func (s *share) fits(n int64) bool {
	total := s.used.Load() + n
	return n <= 0 || total <= s.max && (s.pool.used.Load()+n <= s.pool.max || total <= shareFloor)
}

func (s *share) add(n int64) {
	s.used.Add(n)
	s.pool.used.Add(n)
}

func (s *share) set(n int64) { s.pool.used.Add(n - s.used.Swap(n)) }

// visitor is the part every protocol's view of one source has.
type visitor struct {
	mu    sync.Mutex
	seen  time.Time
	users int // requests or connections that use it now
	size  share
}

func (v *visitor) base() *visitor { return v }

type hasVisitor interface {
	comparable
	base() *visitor
}

const (
	visitorsMax = 1500
	visitorTTL  = 72 * time.Hour
)

// visitors finds the view of a source. The one unused for longest goes when
// there are too many or they keep too much; one in use never does.
type visitors[V hasVisitor] struct {
	mu     sync.Mutex
	views  map[string]V
	perOne int64
	pool   pool
}

func newVisitors[V hasVisitor](perOne, total int64) *visitors[V] {
	return &visitors[V]{views: map[string]V{}, perOne: perOne, pool: pool{max: total}}
}

func (s *visitors[V]) enter(ip string, now time.Time, fresh func() V) V {
	s.mu.Lock()
	defer s.mu.Unlock()
	ip = sourceKey(ip)
	if v, ok := s.views[ip]; ok {
		b := v.base()
		if b.users > 0 || now.Sub(b.seen) < visitorTTL {
			b.seen = now
			b.users++
			return v
		}
		s.forget(ip)
	}
	for len(s.views) >= visitorsMax || s.pool.used.Load() > s.pool.max-s.perOne {
		oldest, at := "", time.Time{}
		for k, v := range s.views {
			if b := v.base(); b.users == 0 && (oldest == "" || b.seen.Before(at)) {
				oldest, at = k, b.seen
			}
		}
		if oldest == "" {
			break
		}
		s.forget(oldest)
	}
	v := fresh()
	b := v.base()
	b.seen, b.users = now, 1
	b.size.max, b.size.pool = s.perOne, &s.pool
	s.views[ip] = v
	return v
}

func (s *visitors[V]) forget(ip string) {
	s.views[ip].base().size.set(0)
	delete(s.views, ip)
}

func (s *visitors[V]) leave(v V) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v.base().users--
}

/* ---------------- events ---------------- */

// pacer slows a visitor down who causes more events than anybody can read.
// Nothing is dropped: the answers just come later.
type pacer struct {
	mu   sync.Mutex
	rate float64 // units per second
	full float64
	src  map[string]*paceState
}

type paceState struct {
	left float64
	at   time.Time
}

func newPacer(rate, burst float64) *pacer {
	return &pacer{rate: rate, full: burst, src: map[string]*paceState{}}
}

func (p *pacer) delay(ip string, cost float64, now time.Time) time.Duration {
	p.mu.Lock()
	defer p.mu.Unlock()
	k := sourceKey(ip)
	s := p.src[k]
	if s == nil {
		if len(p.src) >= 10000 {
			for o, x := range p.src {
				if x.left+now.Sub(x.at).Seconds()*p.rate >= p.full {
					delete(p.src, o)
				}
			}
		}
		s = &paceState{left: p.full, at: now}
		p.src[k] = s
	}
	s.left = min(p.full, s.left+now.Sub(s.at).Seconds()*p.rate) - cost
	s.at = now
	if s.left >= 0 {
		return 0
	}
	return min(time.Duration(-s.left/p.rate*float64(time.Second)), 10*time.Second)
}

func (p *pacer) wait(e *event, t *turn) {
	if p == nil || reserved(e.Proto) || e.SrcIP == "" {
		return
	}
	size := len(e.Command) + len(e.Data) + len(e.Client) + len(e.Username) + len(e.Password)
	if d := p.delay(e.SrcIP, 1+float64(min(size, 5*maxEventText))/2048, time.Now()); d > 0 {
		// Not cut short for a client that left: its events are logged as well.
		t.out(func() { time.Sleep(d) })
	}
}

// eventText cuts a value to what the index accepts. Bytes that are not UTF-8
// become U+FFFD one by one, as the JSON encoder would write them.
func eventText(s string) string {
	if len(s) <= maxEventText/3 || len(s) <= maxEventText && utf8.ValidString(s) {
		return s
	}
	var b strings.Builder
	for _, r := range s {
		if b.Len()+utf8.RuneLen(r) > maxEventText {
			break
		}
		b.WriteRune(r)
	}
	return b.String()
}

func (e *event) cut() {
	for _, f := range []*string{&e.Username, &e.Password, &e.Command, &e.Data, &e.Client} {
		*f = eventText(*f)
	}
}

/* ---------------- numbers ---------------- */

// smallInt reads a leading number and stops at a trillion, so nothing a visitor
// writes can wrap around into a negative length.
func smallInt(s string) int {
	const most = 1 << 40
	n, neg := 0, false
	for i, ch := range strings.TrimSpace(s) {
		if i == 0 && ch == '-' {
			neg = true
			continue
		}
		if ch < '0' || ch > '9' {
			break
		}
		n = min(n*10+int(ch-'0'), most)
	}
	if neg {
		return -n
	}
	return n
}

func limitMemory() {
	if os.Getenv("GOMEMLIMIT") == "" {
		debug.SetMemoryLimit(goMemoryLimit)
	}
}
