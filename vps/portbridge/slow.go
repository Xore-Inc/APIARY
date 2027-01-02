package main

import (
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// A service whose answer has no end sends as fast as its visitor reads, and all
// of it crosses the tunnel. For the ports named in TCP_SLOW_PORTS the relay hands
// the answer on slowly and bounds the connections. It reads no faster than it
// writes and asks for a small receive buffer, so the service behind the tunnel is
// held back as well. What all such services may send together is bounded on the
// sending side: ops/firewall/home-uplink-share.sh.
//
// The ports are named in the stack file. The amounts are not: they come from
// the private file TCP_SLOW_LIMITS_FILE (limits.go), within the ranges below.
const (
	slowPortsEnv  = "TCP_SLOW_PORTS"
	slowBehindEnv = "TCP_SLOW_BEHIND_PROXY"

	// The kernel doubles it and offers about half of that as the window.
	slowReceiveBuffer = 16 << 10
	// Largest piece handed on at once after the opening: one packet.
	slowPiece = 1360
	// A visitor who takes nothing for this long gives his place back.
	slowStall = time.Minute
	// Addresses remembered. Only ones without a connection are forgotten.
	slowVisitors = 4096

	refusedVisitor = "visitor_connections"
	refusedTotal   = "all_connections"

	slowReportEvery = time.Minute
)

var (
	slowRate    = limit{"TCP_SLOW_BYTES_PER_SECOND", 1024, 16384}
	slowFirst   = limit{"TCP_SLOW_FIRST_BYTES", 4096, 131072}
	slowVisitor = limit{"TCP_SLOW_VISITOR_CONNECTIONS", 2, 64}
	slowTotal   = limit{"TCP_SLOW_CONNECTIONS", 8, 256}
)

type visitorShare struct {
	open int
	// What is left of the quick opening, refilled at the slow rate, so that
	// coming back again and again does not bring a new one each time.
	first float64
	at    time.Time
}

// slowPort is nil for a port that is not in TCP_SLOW_PORTS.
type slowPort struct {
	rate, first, perVisitor, total int
	// Every connection comes from the proxy in front, which counts visitors.
	behindProxy bool
	stall       time.Duration
	now         func() time.Time

	mu       sync.Mutex
	open     int
	visitors map[string]*visitorShare

	// Connections turned away since report's last line.
	overVisitor, overTotal atomic.Int64
}

func slowPortNames() []string {
	return strings.FieldsFunc(os.Getenv(slowPortsEnv), func(r rune) bool { return r == ' ' || r == ',' })
}

func newSlowPort(port string) *slowPort {
	if !slices.Contains(slowPortNames(), port) {
		return nil
	}
	behindProxy := os.Getenv(slowBehindEnv) == "true"
	wanted := []limit{slowRate, slowFirst, slowTotal}
	if !behindProxy {
		wanted = append(wanted, slowVisitor)
	}
	is := readLimits(wanted)
	return &slowPort{
		rate:        is[slowRate.name],
		first:       is[slowFirst.name],
		perVisitor:  is[slowVisitor.name],
		total:       is[slowTotal.name],
		behindProxy: behindProxy,
		stall:       slowStall,
		now:         time.Now,
		visitors:    map[string]*visitorShare{},
	}
}

// warnUnknownSlowPorts names listed ports no TCP rule has: such a limit would
// look set and do nothing.
func warnUnknownSlowPorts(rules []rule) {
	for _, port := range slowPortNames() {
		if !slices.ContainsFunc(rules, func(r rule) bool { return r.proto == "tcp" && r.listenPort == port }) {
			fmt.Fprintf(errOut, "portbridge: %s names port %q, which no tcp rule has\n", slowPortsEnv, port)
		}
	}
}

// visitorKey is the address, for IPv6 the /64 one customer usually gets.
func visitorKey(a net.Addr) string {
	host, _ := splitHostPort(a)
	if ip := net.ParseIP(host); ip != nil && ip.To4() == nil {
		return ip.Mask(net.CIDRMask(64, 128)).String()
	}
	return host
}

// admit takes a place for one connection, or says which limit has none left.
func (p *slowPort) admit(key string) (*visitorShare, string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.behindProxy {
		// All visitors look like one here: each connection is a visitor.
		if p.open >= p.total {
			return nil, refusedTotal
		}
		p.open++
		return &visitorShare{open: 1, first: float64(p.first), at: p.now()}, ""
	}
	v := p.visitors[key]
	// His own limit first: it is the more exact reason.
	if v != nil && v.open >= p.perVisitor {
		return nil, refusedVisitor
	}
	if p.open >= p.total {
		return nil, refusedTotal
	}
	if v == nil {
		p.forgetLocked()
		v = &visitorShare{first: float64(p.first), at: p.now()}
		p.visitors[key] = v
	}
	v.open++
	p.open++
	return v, ""
}

func (p *slowPort) forgetLocked() {
	if len(p.visitors) < slowVisitors {
		return
	}
	for key, v := range p.visitors {
		if v.open == 0 {
			delete(p.visitors, key)
			return
		}
	}
}

// refuse counts one connection that was turned away.
func (p *slowPort) refuse(reason string) {
	if reason == refusedVisitor {
		p.overVisitor.Add(1)
	} else {
		p.overTotal.Add(1)
	}
}

// report writes what was turned away since the last time, per limit: a line in
// the relay's own log and a record without addresses in counts, if there is one.
func (p *slowPort) report(r rule, counts *connLogger) {
	visitor, total := p.overVisitor.Swap(0), p.overTotal.Swap(0)
	if visitor+total == 0 {
		return
	}
	fmt.Fprintf(errOut, "portbridge: tcp port %s refused: %d %s, %d %s\n", r.listenPort, visitor, refusedVisitor, total, refusedTotal)
	counts.logRefusedCount(r, refusedVisitor, visitor)
	counts.logRefusedCount(r, refusedTotal, total)
}

func (p *slowPort) leave(v *visitorShare) {
	p.mu.Lock()
	defer p.mu.Unlock()
	v.open--
	p.open--
}

// opening takes up to n bytes of the visitor's quick opening.
func (p *slowPort) opening(v *visitorShare, n int) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.now()
	v.first = min(float64(p.first), v.first+now.Sub(v.at).Seconds()*float64(p.rate))
	v.at = now
	// Not in crumbs: what refills while the opening runs is for the next visit.
	if v.first < float64(min(slowPiece, p.first)) {
		return 0
	}
	got := min(n, int(v.first))
	v.first -= float64(got)
	return got
}

// copyAnswer hands the answer on: the opening at once, the rest slowly. Each
// connection has a pace of its own between half the rate and the rate.
func (p *slowPort) copyAnswer(client io.Writer, up io.Reader, v *visitorShare) error {
	buf := make([]byte, slowReceiveBuffer)
	deadline, _ := client.(interface{ SetWriteDeadline(time.Time) error })
	pass := func(n int) (int, error) {
		n, err := up.Read(buf[:n])
		if n > 0 {
			if deadline != nil {
				deadline.SetWriteDeadline(time.Now().Add(p.stall))
			}
			if _, werr := client.Write(buf[:n]); werr != nil {
				return n, werr
			}
		}
		return n, err
	}
	for {
		want := p.opening(v, len(buf))
		if want == 0 {
			break
		}
		n, err := pass(want)
		p.giveBack(v, want-n)
		if err != nil {
			return err
		}
	}
	pace := float64(p.rate) * (0.5 + rand.Float64()/2)
	for {
		n, err := pass(slowPiece/3 + rand.IntN(slowPiece-slowPiece/3) + 1)
		if err != nil {
			return err
		}
		time.Sleep(time.Duration(float64(n) / pace * float64(time.Second)))
	}
}

func (p *slowPort) giveBack(v *visitorShare, n int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	v.first += float64(n)
}

// dialUpstream opens the connection to the service. For a slow port the receive
// buffer is set before the connection is made, because the window is agreed then.
func (p *slowPort) dialUpstream(target string) (net.Conn, error) {
	d := net.Dialer{Timeout: 10 * time.Second}
	if p != nil {
		d.Control = func(_, _ string, c syscall.RawConn) error {
			var setErr error
			if err := c.Control(func(fd uintptr) {
				setErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF, slowReceiveBuffer)
			}); err != nil {
				return err
			}
			return setErr
		}
	}
	return d.Dial("tcp", target)
}
