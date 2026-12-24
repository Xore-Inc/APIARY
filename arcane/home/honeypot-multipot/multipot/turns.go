package main

import (
	"container/heap"
	"net"
	"sync"
	"syscall"
	"time"
)

// All protocols but Elasticsearch share one place to work in. A connection has
// the turn while it works something out and gives it up whenever it waits: for
// input, for a client that reads slowly, for memory or for time to pass. The
// next turn goes to the address that has used the least so far, and all of them
// together get a fixed share of the processor. So one visitor cannot slow the
// others down for long, and Elasticsearch, which never takes a turn, always
// finds the rest free.
//
// Rule for handlers: a visitor's lock is only held during a turn. Nothing that
// gives the turn up may happen under it.

const (
	turnShare = 0.5                    // of one processor, all turns together
	turnBurst = 50 * time.Millisecond  // that may be used without a pause
	turnLong  = 2 * time.Millisecond   // yield hands over after this at the latest
	halfOpen  = 60 * time.Second       // for a client that has finished sending
	writeWait = 60 * time.Second       // for a client to take one piece
	writeSize = 16 << 10               // of one piece
	turnLines = 4096                   // addresses to remember
	aliveStep = 500 * time.Millisecond // between two looks at the connection
)

type turnGate struct {
	mu    sync.Mutex
	busy  bool
	armed bool // a timer will hand out the next turn
	left  time.Duration
	at    time.Time
	clock time.Duration // what the address served last had used
	lines map[string]*turnLine
	next  turnHeap
}

// turnLine is one address: what it has used and who waits there.
type turnLine struct {
	used  time.Duration
	wait  []chan struct{}
	busy  bool
	index int // in the heap, -1 outside
}

type turnHeap []*turnLine

func (h turnHeap) Len() int           { return len(h) }
func (h turnHeap) Less(i, j int) bool { return h[i].used < h[j].used }
func (h turnHeap) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].index, h[j].index = i, j
}
func (h *turnHeap) Push(x any) {
	l := x.(*turnLine)
	l.index = len(*h)
	*h = append(*h, l)
}
func (h *turnHeap) Pop() any {
	old := *h
	l := old[len(old)-1]
	*h, l.index = old[:len(old)-1], -1
	return l
}

func newTurnGate() *turnGate {
	return &turnGate{left: turnBurst, at: time.Now(), lines: map[string]*turnLine{}}
}

func (g *turnGate) line(src string) *turnLine {
	l := g.lines[src]
	if l != nil {
		return l
	}
	if len(g.lines) >= turnLines {
		quiet := !g.busy && len(g.next) == 0
		for k, x := range g.lines {
			if !x.busy && len(x.wait) == 0 && (quiet || x.used <= g.clock) {
				delete(g.lines, k)
			}
		}
	}
	l = &turnLine{used: g.clock, index: -1}
	g.lines[src] = l
	return l
}

func (g *turnGate) refill() time.Duration {
	now := time.Now()
	g.left = min(turnBurst, g.left+time.Duration(float64(now.Sub(g.at))*turnShare))
	g.at = now
	return g.left
}

func (g *turnGate) give(l *turnLine) {
	g.busy, l.busy = true, true
	l.used = max(l.used, g.clock)
	g.clock = l.used
}

func (g *turnGate) dispatch() {
	if g.busy || g.armed || len(g.next) == 0 {
		return
	}
	if left := g.refill(); left <= 0 {
		g.armed = true
		time.AfterFunc(time.Duration(float64(-left)/turnShare)+100*time.Microsecond, func() {
			g.mu.Lock()
			defer g.mu.Unlock()
			g.armed = false
			g.dispatch()
		})
		return
	}
	l := heap.Pop(&g.next).(*turnLine)
	first := l.wait[0]
	l.wait = l.wait[1:]
	g.give(l)
	close(first)
}

// turn is one connection's side of the gate. It belongs to one goroutine. A nil
// turn never waits for anybody, which is what tests use.
type turn struct {
	g      *turnGate
	src    string
	conn   net.Conn // to notice that the client left; may be nil
	strict bool     // the client is gone as soon as it finishes sending
	ended  time.Time
	line   *turnLine
	held   bool
	since  time.Time
	closed bool
}

func (t *turn) enter() {
	if t == nil || t.held {
		return
	}
	g := t.g
	g.mu.Lock()
	t.line = g.line(t.src)
	if !g.busy && len(g.next) == 0 && g.refill() > 0 {
		g.give(t.line)
		g.mu.Unlock()
	} else {
		mine := make(chan struct{})
		t.line.wait = append(t.line.wait, mine)
		if !t.line.busy && t.line.index < 0 {
			t.line.used = max(t.line.used, g.clock)
			heap.Push(&g.next, t.line)
		}
		g.dispatch()
		g.mu.Unlock()
		<-mine
	}
	t.held, t.since = true, time.Now()
}

func (t *turn) leave() {
	if t == nil || !t.held {
		return
	}
	cost := time.Since(t.since)
	t.held = false
	g := t.g
	g.mu.Lock()
	defer g.mu.Unlock()
	g.refill()
	g.left -= cost
	t.line.used += cost
	t.line.busy, g.busy = false, false
	if len(t.line.wait) > 0 {
		heap.Push(&g.next, t.line)
	}
	g.dispatch()
}

// out runs something that waits.
func (t *turn) out(f func()) {
	if t == nil || !t.held {
		f()
		return
	}
	t.leave()
	defer t.enter()
	f()
}

// yield lets others go first between two pieces of work.
func (t *turn) yield() {
	if t == nil || !t.held {
		return
	}
	if time.Since(t.since) < turnLong {
		t.g.mu.Lock()
		waiting := len(t.g.next) > 0
		t.g.mu.Unlock()
		if !waiting {
			return
		}
	}
	t.out(func() {})
}

// sleep waits and reports false as soon as the client is gone.
func (t *turn) sleep(d time.Duration) (there bool) {
	if t == nil {
		time.Sleep(d)
		return true
	}
	end := time.Now().Add(d)
	t.out(func() {
		for there = !t.gone(); there; there = !t.gone() {
			left := time.Until(end)
			if left <= 0 {
				return
			}
			time.Sleep(min(left, aliveStep))
		}
	})
	return there
}

// States of a TCP connection, as the kernel numbers them.
const (
	tcpClosed    = 7
	tcpCloseWait = 8
)

// gone reports whether the client has left. Asking the kernel for the state also
// works while there is unread input.
func (t *turn) gone() bool {
	c, ok := t.conn.(*net.TCPConn)
	if t.closed || !ok {
		return t.closed
	}
	state := tcpClosed
	if raw, err := c.SyscallConn(); err == nil {
		_ = raw.Control(func(fd uintptr) {
			// The first byte of the answer is the state.
			if v, err := syscall.GetsockoptInt(int(fd), syscall.IPPROTO_TCP, syscall.TCP_INFO); err == nil {
				state = v & 0xff
			}
		})
	}
	switch state {
	case tcpClosed:
		t.closed = true
	case tcpCloseWait:
		if t.ended.IsZero() {
			t.ended = time.Now()
		}
		t.closed = t.strict || time.Since(t.ended) > halfOpen
	}
	return t.closed
}

// turnConn gives the turn up while the connection waits for the client.
type turnConn struct {
	net.Conn
	t *turn
}

func (c *turnConn) Read(b []byte) (n int, err error) {
	c.t.out(func() { n, err = c.Conn.Read(b) })
	return n, err
}

func (c *turnConn) Write(b []byte) (n int, err error) {
	c.t.out(func() { n, err = writePieces(c.Conn, b) })
	return n, err
}

// writePieces gives a client that does not read a limited time for each piece.
func writePieces(c net.Conn, b []byte) (int, error) {
	done := 0
	for {
		c.SetWriteDeadline(time.Now().Add(writeWait))
		n, err := c.Write(b[done:min(done+writeSize, len(b))])
		if done += n; err != nil || done >= len(b) {
			return done, err
		}
	}
}
