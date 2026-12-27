package main

import (
	"net"
	"os"
	"slices"
	"strings"
	"time"
)

// A UDP sensor behind the relay sees the relay's address for every visitor, so
// it cannot give each one a share of its replies. For the ports named in
// UDP_SOURCE_LIMIT_PORTS the relay does that: a source address, whatever ports
// it uses, gets sourceRate datagrams a second and holds at most sourceSessions
// sessions (APIARY#5498). Other ports are forwarded as before.
const (
	sourceRate  = 5
	sourceBurst = 20
	sourceTable = 4096
	// A session lives for udpReplyWindow after its datagram, so the rate alone
	// would let one address fill the session table (defaultUDPMaxSessions).
	sourceSessions = 16
)

type sourceBucket struct {
	tokens float64
	at     time.Time
}

// sourceLimit is only used by its rule's read loop, so it takes no lock.
type sourceLimit struct{ buckets map[string]*sourceBucket }

// udpSourceLimit is the limit for one listen port, nil when it has none.
func udpSourceLimit(port string) *sourceLimit {
	ports := strings.FieldsFunc(os.Getenv("UDP_SOURCE_LIMIT_PORTS"), func(r rune) bool { return r == ' ' || r == ',' })
	if !slices.Contains(ports, port) {
		return nil
	}
	return &sourceLimit{buckets: map[string]*sourceBucket{}}
}

func (l *sourceLimit) allow(source string, now time.Time) bool {
	b := l.buckets[source]
	if b == nil {
		// Many (or forged) addresses cannot grow the table: one entry, any
		// one, makes room for the next.
		if len(l.buckets) >= sourceTable {
			for other := range l.buckets {
				delete(l.buckets, other)
				break
			}
		}
		b = &sourceBucket{tokens: sourceBurst, at: now}
		l.buckets[source] = b
	}
	b.tokens = min(sourceBurst, b.tokens+now.Sub(b.at).Seconds()*sourceRate)
	b.at = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// makeRoomLocked closes this address's oldest sessions until it may open one
// more. Called with f.mu held, on the new-session path of a limited port.
func (f *udpForwarder) makeRoomLocked(source net.IP) {
	for {
		var oldestKey string
		var oldest *udpSession
		held := 0
		for key, s := range f.sessions {
			if !s.source.Equal(source) {
				continue
			}
			held++
			if oldest == nil || s.lastUse.Before(oldest.lastUse) {
				oldestKey, oldest = key, s
			}
		}
		if held < sourceSessions {
			return
		}
		oldest.conn.Close()
		delete(f.sessions, oldestKey)
	}
}
