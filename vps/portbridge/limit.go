package main

import (
	"os"
	"slices"
	"strings"
	"time"
)

// A UDP sensor behind the relay sees the relay's address for every visitor, so
// it cannot give each one a share of its replies. For the ports named in
// UDP_SOURCE_LIMIT_PORTS the relay does that: a source address, whatever ports
// it uses, gets sourceRate datagrams a second (APIARY#5498). Other ports are
// forwarded as before.
const (
	sourceRate  = 5
	sourceBurst = 20
	sourceTable = 4096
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
