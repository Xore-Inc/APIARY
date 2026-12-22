package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const edgeToken = "abcdefghijklmnopqrstuvwxy"

func writeCert(t *testing.T, dir string, serial int64, mtime time.Time) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "*.t.example.test"},
		DNSNames: []string{"*.t.example.test"}, NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, _ := x509.MarshalPKCS8PrivateKey(key)
	for name, block := range map[string]*pem.Block{
		"tls.key": {Type: "PRIVATE KEY", Bytes: pkcs8}, "tls.crt": {Type: "CERTIFICATE", Bytes: der},
	} {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, mtime, mtime); err != nil {
			t.Fatal(err)
		}
	}
}

func startEdge(t *testing.T) (dir, plain, secure string, got *http.Header) {
	t.Helper()
	got = &http.Header{}
	router := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*got = r.Header.Clone()
		got.Set("Host", r.Host)
		w.Header().Set("Server", "upstream/1.0")
		io.WriteString(w, "gif")
	}))
	t.Cleanup(router.Close)
	dir = t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "zone"), []byte("t.example.test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	target, _ := url.Parse(router.URL)
	e, err := newEdge(dir, target)
	if err != nil {
		t.Fatal(err)
	}
	ls, err := edgeListen("tcp4/127.0.0.1:0,tcp4/127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := e.server()
	go srv.Serve(ls[0])
	go srv.ServeTLS(ls[1], "", "")
	t.Cleanup(func() { srv.Close() })
	return dir, ls[0].Addr().String(), ls[1].Addr().String(), got
}

func TestEdgeForwardsATokenNameWithTheRealAddress(t *testing.T) {
	_, plain, _, got := startEdge(t)
	req, _ := http.NewRequest("GET", "http://"+plain+"/a.png", nil)
	req.Host = edgeToken + ".t.example.test"
	req.Header.Set("CF-Connecting-IP", "203.0.113.9")
	req.Header.Set("CF-IPCountry", "XX")
	req.Header.Set("X-Forwarded-For", "203.0.113.9")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "gif" || resp.Header.Get("Server") != "" || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("answer %q %v", body, resp.Header)
	}
	for name, want := range map[string]string{
		"Host": req.Host, "CF-Connecting-IP": "127.0.0.1", "X-Forwarded-For": "127.0.0.1", "CF-IPCountry": "",
	} {
		if got.Get(name) != want {
			t.Errorf("%s = %q, want %q", name, got.Get(name), want)
		}
	}
}

func TestEdgeGivesOtherNamesNoAnswer(t *testing.T) {
	dir, plain, secure, _ := startEdge(t)
	writeCert(t, dir, 1, time.Now())
	for _, host := range []string{"192.0.2.10", "example.test", "t.example.test", "www.t.example.test", edgeToken + ".example.test", "a." + edgeToken + ".t.example.test"} {
		conn, err := net.Dial("tcp", plain)
		if err != nil {
			t.Fatal(err)
		}
		io.WriteString(conn, "GET / HTTP/1.1\r\nHost: "+host+"\r\n\r\n")
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		if answer, _ := io.ReadAll(conn); len(answer) != 0 {
			t.Errorf("http %s: answered %q", host, answer)
		}
		conn.Close()
		tc, err := tls.Dial("tcp", secure, &tls.Config{InsecureSkipVerify: true, ServerName: host})
		if err == nil {
			tc.Close()
			t.Errorf("tls %s: got a certificate", host)
		}
	}
}

func TestEdgeTakesARenewedCertificateWithoutRestart(t *testing.T) {
	dir, _, secure, _ := startEdge(t)
	serial := func() string {
		conn, err := tls.Dial("tcp", secure, &tls.Config{InsecureSkipVerify: true, ServerName: edgeToken + ".t.example.test"})
		if err != nil {
			return "none"
		}
		defer conn.Close()
		return conn.ConnectionState().PeerCertificates[0].SerialNumber.String()
	}
	if s := serial(); s != "none" {
		t.Fatalf("a certificate before there is one: %s", s)
	}
	now := time.Now()
	writeCert(t, dir, 1, now)
	first := serial()
	writeCert(t, dir, 2, now.Add(time.Minute))
	second := serial()
	if err := os.WriteFile(filepath.Join(dir, "tls.crt"), []byte("broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join([]string{first, second, serial()}, " "); got != "1 2 2" {
		t.Fatalf("serials %s, want 1 2 2", got)
	}
}
