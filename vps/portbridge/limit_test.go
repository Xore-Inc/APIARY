package main

import (
	"fmt"
	"net"
	"strings"
	"testing"
	"time"
)

// One host that changes its port for every datagram gets one share; another
// visitor keeps its own.
func TestUDPSourceLimitSharesByAddress(t *testing.T) {
	echo := udpEcho(t)
	f, clock := newTestForwarder(t, defaultUDPMaxSessions, echo, newBlackhole(""))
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
	if len(f.sessions) != sourceSessions+1 {
		t.Fatalf("one address holds too many sessions: %d", len(f.sessions))
	}
	clock.advance(time.Second)
	if got := flood(30000); got != sourceRate {
		t.Fatalf("after a second %d got through, want %d", got, sourceRate)
	}
	// Three minutes of flooding, longer than a session lives: the table never
	// fills, and a visitor who comes late is still served.
	for i := range 180 {
		clock.advance(time.Second)
		flood(31000 + 100*i)
	}
	if len(f.sessions) > sourceSessions+1 {
		t.Fatalf("sessions grew to %d", len(f.sessions))
	}
	if f.forward(&net.UDPAddr{IP: net.IPv4(203, 0, 113, 9), Port: 40000}, []byte("x")) == 0 {
		t.Fatal("a late visitor was shed")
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

// A full table is counted per rule and reported without the sources' addresses.
func TestUDPRefusedSessionsAreCounted(t *testing.T) {
	log := captureErrOut(t)
	echo := udpEcho(t)
	f, _ := newTestForwarder(t, 1, echo, newBlackhole(""))
	for i := range 5 {
		f.forward(&net.UDPAddr{IP: net.IPv4(192, 0, 2, byte(i+1)), Port: 4000}, []byte("x"))
	}
	f.reportShed()
	f.reportShed()
	out := fmt.Sprint(log())
	if !strings.Contains(out, "4 new sessions refused") || strings.Count(out, "shed:") != 1 || strings.Contains(out, "192.0.2.") {
		t.Fatalf("log: %q", out)
	}
}
