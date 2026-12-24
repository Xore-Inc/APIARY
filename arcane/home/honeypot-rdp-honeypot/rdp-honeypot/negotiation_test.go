package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

// connectionRequest is a client's first packet, with an RDP_NEG_REQ for mask
// when negotiate is set.
func connectionRequest(cookie string, negotiate bool, mask uint32) []byte {
	body := []byte{0xe0, 0, 0, 0, 0, 0}
	body = append(body, cookie...)
	if negotiate {
		body = append(body, negotiationReq, 0, 8, 0)
		body = binary.LittleEndian.AppendUint32(body, mask)
	}
	packet := []byte{3, 0, 0, byte(5 + len(body)), byte(len(body))}
	return append(packet, body...)
}

func TestConnectionConfirm(t *testing.T) {
	const cookie = "Cookie: mstshash=a\r\n"
	for _, c := range []struct {
		name     string
		request  []byte
		want     []byte // the part behind the X.224 header
		length   int
		startTLS bool
	}{
		{"CredSSP offered", connectionRequest(cookie, true, 0x0b), []byte{2, 0x1f, 8, 0, 2, 0, 0, 0}, 19, true},
		{"TLS only", connectionRequest(cookie, true, 1), []byte{3, 0, 8, 0, 5, 0, 0, 0}, 19, false},
		{"standard security", connectionRequest(cookie, true, 0), []byte{3, 0, 8, 0, 5, 0, 0, 0}, 19, false},
		{"no negotiation", connectionRequest(cookie, false, 0), []byte{}, 11, false},
	} {
		reply, startTLS := connectionConfirm(c.request)
		if len(reply) != c.length || int(binary.BigEndian.Uint16(reply[2:4])) != c.length || int(reply[4]) != c.length-5 || reply[5] != 0xd0 {
			t.Errorf("%s: header % x", c.name, reply)
			continue
		}
		if !bytes.Equal(reply[11:], c.want) || startTLS != c.startTLS {
			t.Errorf("%s: % x, TLS %v", c.name, reply[11:], startTLS)
		}
	}
}

func TestOtherProtocolsGetNoAnswer(t *testing.T) {
	for _, request := range []string{"GET / HTTP/1.1\r\n\r\n", "\x03\x00\x00", "\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03", ""} {
		if reply, startTLS := connectionConfirm([]byte(request)); reply != nil || startTLS {
			t.Errorf("%q: % x", request, reply)
		}
	}
}

func TestCertificateLooksLikeTheMachinesOwn(t *testing.T) {
	host := defaultHostname()
	if len(host) != 15 || !strings.HasPrefix(host, "WIN-") || host == defaultHostname() {
		t.Fatalf("host name %q", host)
	}
	cert, err := remoteDesktopCertificate(host, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if leaf.Subject.CommonName != host || leaf.Issuer.CommonName != host {
		t.Errorf("subject %s, issuer %s", leaf.Subject, leaf.Issuer)
	}
	if days := leaf.NotAfter.Sub(leaf.NotBefore).Hours() / 24; days < 175 || days > 190 {
		t.Errorf("valid for %.0f days", days)
	}
}

func TestTheMachineKeepsItsCertificateOverARestart(t *testing.T) {
	path, now := t.TempDir()+"/host.pem", time.Now()
	leaf := func(configured string, at time.Time) *x509.Certificate {
		cert, err := machineCertificate(path, configured, at)
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := x509.ParseCertificate(cert.Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		return parsed
	}
	first := leaf("", now)
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("kept file: %v %v", info, err)
	}
	if !leaf("", now).Equal(first) {
		t.Error("a restart made a new certificate")
	}
	renewed := leaf("", now.AddDate(0, 7, 0))
	if renewed.Equal(first) || renewed.Subject.CommonName != first.Subject.CommonName {
		t.Errorf("after expiry: %s, before %s", renewed.Subject, first.Subject)
	}
	if name := leaf("WIN-CONFIGURED0", now).Subject.CommonName; name != "WIN-CONFIGURED0" {
		t.Errorf("configured name: %s", name)
	}
	if _, err := machineCertificate(t.TempDir()+"/missing/host.pem", "", now); err != nil {
		t.Errorf("a folder that cannot be written: %v", err)
	}
}

func TestServeRecordsTheFirstMessageInsideTLS(t *testing.T) {
	cert, err := remoteDesktopCertificate("WIN-TEST0000000", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	tlsConfig = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	defer func() { tlsConfig = nil }()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	path := t.TempDir() + "/rdp.json"
	done := make(chan struct{})
	go func() {
		defer close(done)
		if c, err := ln.Accept(); err == nil {
			serve(c, newLogger(path), 3389)
		}
	}()

	client, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	client.SetDeadline(time.Now().Add(5 * time.Second))
	client.Write(connectionRequest("Cookie: mstshash=a\r\n", true, 3))
	if _, err := io.ReadFull(client, make([]byte, 19)); err != nil {
		t.Fatal(err)
	}
	secure := tls.Client(client, &tls.Config{InsecureSkipVerify: true}) // #nosec G402 -- the decoy's own self-signed certificate
	message := []byte("0\x37\xa0\x03\x02\x01\x06 first CredSSP message")
	if _, err := secure.Write(message); err != nil {
		t.Fatal(err)
	}
	if name := secure.ConnectionState().PeerCertificates[0].Subject.CommonName; name != "WIN-TEST0000000" {
		t.Errorf("certificate name %q", name)
	}
	<-done

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := bytes.Split(bytes.TrimSpace(raw), []byte("\n"))
	if len(lines) != 2 {
		t.Fatalf("%d events: %s", len(lines), raw)
	}
	var last event
	if err := json.Unmarshal(lines[1], &last); err != nil {
		t.Fatal(err)
	}
	if last.Event != "credssp" || last.Username != "" || last.Data != base64.StdEncoding.EncodeToString(message) {
		t.Errorf("event %+v", last)
	}
}
