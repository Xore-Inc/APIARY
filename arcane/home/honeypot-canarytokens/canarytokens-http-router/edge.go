package main

// The edge mode (`-edge`) runs on the VPS and is the public web address of the
// DNS token names (<token>.<zone>, #4861). Everything else on the VPS's ports 80
// and 443 is for Cloudflare only (vps/cloudflare-origin-guard.sh); a visitor who
// resolves a token name comes directly, and the firewall hands that connection
// to this listener instead of Traefik.
//
// It answers token names only. Any other name, or none, gets no answer at all:
// the TLS handshake fails without showing a certificate, and an HTTP connection
// is closed. What it forwards carries the visitor's address in
// CF-Connecting-IP, the header the token server and snapshotHit read. Whatever
// the visitor sent under that name is dropped first.
//
// EDGE_DIR holds `zone` (the token zone's name) and `tls.crt` and `tls.key`.
// The files are read again when they change, so a renewed certificate needs no
// restart. Without a certificate only HTTP works.

import (
	"crypto/tls"
	"errors"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

const edgeMaxBody = 1 << 20

type edge struct {
	files *os.Root
	zone  string
	proxy *httputil.ReverseProxy

	mu     sync.Mutex
	cert   *tls.Certificate
	loaded time.Time // tls.crt's mtime when cert was read
}

func newEdge(dir string, target *url.URL) (*edge, error) {
	files, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	raw, err := files.ReadFile("zone")
	if err != nil {
		return nil, err
	}
	zone := strings.ToLower(strings.TrimSpace(string(raw)))
	if !strings.Contains(zone, ".") {
		return nil, errors.New("the zone file holds no domain name")
	}
	e := &edge{files: files, zone: zone}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.ResponseHeaderTimeout = 30 * time.Second
	e.proxy = &httputil.ReverseProxy{
		Transport: transport,
		Rewrite: func(p *httputil.ProxyRequest) {
			p.SetURL(target)
			p.Out.Host = p.In.Host
			for name := range p.Out.Header {
				if strings.HasPrefix(name, "Cf-") {
					p.Out.Header.Del(name)
				}
			}
			p.SetXForwarded()
			client, _, _ := net.SplitHostPort(p.In.RemoteAddr)
			p.Out.Header.Set("CF-Connecting-IP", client)
		},
		ModifyResponse: func(r *http.Response) error {
			r.Header.Del("Server")
			r.Header.Set("Cache-Control", "no-store")
			return nil
		},
		ErrorHandler: func(http.ResponseWriter, *http.Request, error) { panic(http.ErrAbortHandler) },
		ErrorLog:     log.New(os.Stderr, "", 0),
	}
	return e, nil
}

// isTokenName reports whether host is exactly <token>.<zone>.
func (e *edge) isTokenName(host string) bool {
	if name, _, err := net.SplitHostPort(host); err == nil {
		host = name
	}
	label, zone, _ := strings.Cut(strings.ToLower(host), ".")
	return zone == e.zone && canarytokenRE.MatchString(label)
}

func (e *edge) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !e.isTokenName(r.Host) {
		panic(http.ErrAbortHandler) // closes the connection without an answer
	}
	r.Body = http.MaxBytesReader(w, r.Body, edgeMaxBody)
	e.proxy.ServeHTTP(w, r)
}

func (e *edge) certificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if !e.isTokenName(hello.ServerName) {
		return nil, errors.New("not a token name")
	}
	info, err := e.files.Stat("tls.crt")
	e.mu.Lock()
	defer e.mu.Unlock()
	if err == nil && !info.ModTime().Equal(e.loaded) {
		cert, err := e.loadPair()
		if err == nil {
			e.cert, e.loaded = &cert, info.ModTime()
		} else {
			// The pair may be half replaced: keep the old one, try again next time.
			log.Printf("certificate not loaded: %v", err)
		}
	}
	if e.cert == nil {
		return nil, errors.New("no certificate")
	}
	return e.cert, nil
}

func (e *edge) loadPair() (tls.Certificate, error) {
	crt, err := e.files.ReadFile("tls.crt")
	if err != nil {
		return tls.Certificate{}, err
	}
	key, err := e.files.ReadFile("tls.key")
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.X509KeyPair(crt, key)
}

func (e *edge) server() *http.Server {
	return &http.Server{
		Handler:           e,
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: e.certificate},
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    16 << 10,
		// Scanners would fill the log with failed handshakes.
		ErrorLog: log.New(discard{}, "", 0),
	}
}

type discard struct{}

func (discard) Write(p []byte) (int, error) { return len(p), nil }

// edgeListen opens the comma-separated `network/address` entries of an EDGE_*
// variable, for example "tcp6/[::]:80,tcp4/0.0.0.0:18480".
func edgeListen(spec string) ([]net.Listener, error) {
	var out []net.Listener
	for _, entry := range strings.Split(spec, ",") {
		network, address, _ := strings.Cut(entry, "/")
		l, err := net.Listen(network, address)
		if err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, nil
}

func runEdge() error {
	target, err := url.Parse(getenv("ROUTER_URL", "http://10.8.0.2:19427"))
	if err != nil {
		return err
	}
	e, err := newEdge(getenv("EDGE_DIR", "/run/secrets/edge"), target)
	if err != nil {
		return err
	}
	plain, err := edgeListen(getenv("EDGE_HTTP", "tcp6/[::]:80,tcp4/0.0.0.0:18480"))
	if err != nil {
		return err
	}
	secure, err := edgeListen(getenv("EDGE_HTTPS", "tcp6/[::]:443,tcp4/0.0.0.0:18443"))
	if err != nil {
		return err
	}
	failed := make(chan error)
	srv := e.server()
	for _, l := range plain {
		go func() { failed <- srv.Serve(l) }()
	}
	for _, l := range secure {
		go func() { failed <- srv.ServeTLS(l, "", "") }()
	}
	log.Printf("token edge: %d HTTP and %d HTTPS listeners", len(plain), len(secure))
	return <-failed
}
