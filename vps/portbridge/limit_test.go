package main

import (
	"net"
	"testing"
	"time"
)

// One host that changes its port for every datagram gets one share; another
// visitor keeps its own.
func TestUDPSourceLimitSharesByAddress(t *testing.T) {
	echo := udpEcho(t)
	f, clock := newTestForwarder(t, 4096, echo, newBlackhole(""))
	t.Setenv("UDP_SOURCE_LIMIT_PORTS", "5683")
	f.limit = udpSourceLimit("5683")

	flood := func(from int) (sent int) {
		for i := range 100 {
			if f.forward(&net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: from + i}, []byte("x")) > 0 {
				sent++
			}
		}
		return sent
	}
	if got := flood(20000); got != sourceBurst {
		t.Fatalf("flooding host got %d datagrams through, want %d", got, sourceBurst)
	}
	if f.forward(&net.UDPAddr{IP: net.IPv4(198, 51, 100, 7), Port: 40000}, []byte("x")) == 0 {
		t.Fatal("a normal visitor was shed with the flooding host")
	}
	if len(f.sessions) != sourceBurst+1 {
		t.Fatalf("shed datagrams opened sessions: %d", len(f.sessions))
	}
	clock.advance(time.Second)
	if got := flood(30000); got != sourceRate {
		t.Fatalf("after a second %d got through, want %d", got, sourceRate)
	}
}

func TestUDPSourceLimitOnlyOnNamedPortsAndBounded(t *testing.T) {
	t.Setenv("UDP_SOURCE_LIMIT_PORTS", "5683, 9999")
	if udpSourceLimit("53") != nil || udpSourceLimit("568") != nil {
		t.Fatal("a port that is not named is limited")
	}
	l := udpSourceLimit("9999")
	for i := range 3 * sourceTable {
		l.allow(net.IPv4(10, byte(i>>16), byte(i>>8), byte(i)).String(), time.Unix(0, 0))
	}
	if len(l.buckets) != sourceTable {
		t.Fatalf("table holds %d", len(l.buckets))
	}
}
