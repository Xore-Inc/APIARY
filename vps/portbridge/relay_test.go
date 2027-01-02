package main

import (
	"io"
	"net"
	"testing"
	"time"
)

// tcpPair returns both ends of a loopback TCP connection.
func tcpPair(t *testing.T) (*net.TCPConn, *net.TCPConn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	go func() { c, _ := ln.Accept(); accepted <- c }()
	a, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	b := <-accepted
	if b == nil {
		t.Fatal("no connection accepted")
	}
	t.Cleanup(func() { a.Close(); b.Close() })
	for _, c := range []net.Conn{a, b} {
		c.SetDeadline(time.Now().Add(10 * time.Second))
	}
	return a.(*net.TCPConn), b.(*net.TCPConn)
}

// relayed returns the far end of a client and of an upstream joined by relayTCP,
// and a channel closed when relayTCP returns.
func relayed(t *testing.T, drain time.Duration) (client, upstream *net.TCPConn, done chan struct{}) {
	t.Helper()
	client, front := tcpPair(t)
	back, upstream := tcpPair(t)
	done = make(chan struct{})
	go func() {
		relayTCP(front, back, drain, func(dst, src net.Conn) { io.Copy(dst, src) })
		front.Close()
		back.Close()
		close(done)
	}()
	return client, upstream, done
}

func waitFor(t *testing.T, done chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("relay did not end")
	}
}

func readAll(t *testing.T, c net.Conn) string {
	t.Helper()
	b, err := io.ReadAll(c)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestRelayDeliversReplyAfterClientFinishesSending(t *testing.T) {
	client, upstream, done := relayed(t, 5*time.Second)
	client.Write([]byte("ask"))
	client.CloseWrite()
	if got := readAll(t, upstream); got != "ask" {
		t.Fatalf("upstream read %q", got)
	}
	time.Sleep(100 * time.Millisecond) // the reply comes well after the end of the request
	upstream.Write([]byte("answer"))
	upstream.Close()
	if got := readAll(t, client); got != "answer" {
		t.Fatalf("client read %q", got)
	}
	waitFor(t, done)
}

func TestRelayEndsSilentUpstreamAfterDrain(t *testing.T) {
	client, _, done := relayed(t, 200*time.Millisecond)
	start := time.Now()
	client.CloseWrite()
	waitFor(t, done)
	if d := time.Since(start); d < 200*time.Millisecond {
		t.Fatalf("ended after %v, before the drain was over", d)
	}
}

func TestRelayEndsWhenUpstreamCloses(t *testing.T) {
	client, upstream, done := relayed(t, time.Hour)
	upstream.Write([]byte("bye"))
	upstream.Close()
	if got := readAll(t, client); got != "bye" {
		t.Fatalf("client read %q", got)
	}
	waitFor(t, done)
}

func TestRelayEndsAtOnceOnClientReset(t *testing.T) {
	client, _, done := relayed(t, time.Hour)
	client.SetLinger(0)
	client.Close()
	waitFor(t, done)
}
