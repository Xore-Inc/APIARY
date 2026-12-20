package main

import (
	"net"
	"testing"
)

// TestHealthcheckFollowsTheListener (#3587): healthy only while something
// holds the listen address, unhealthy once it is free again.
func TestHealthcheckFollowsTheListener(t *testing.T) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	addr := conn.LocalAddr().String()
	if got := healthcheck(addr); got != 0 {
		t.Errorf("healthcheck(%s) with the listener up = %d, want 0", addr, got)
	}
	conn.Close()
	if got := healthcheck(addr); got != 1 {
		t.Errorf("healthcheck(%s) with the listener closed = %d, want 1", addr, got)
	}
	if got := healthcheck("not an address"); got != 1 {
		t.Errorf("healthcheck(invalid) = %d, want 1", got)
	}
}
