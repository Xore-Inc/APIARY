package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"net"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

/* ---------------- Docker Engine API (port 2375) ----------------
   An unauthenticated daemon as real clients and tools expect it. The daemon is a
   Go net/http server, so this one is too: parsing errors, keep-alive, pipelining
   and header order then come out the same without being imitated.

   Nothing behind it exists. No image is fetched, no container or command is
   started; containers, images and output are records in memory (docker_model.go,
   sim_*.go). Every request is logged before it is answered. */

type dockerServer struct {
	store   dockerStore
	http    *http.Server
	conns   chan net.Conn
	uploads *uploadStore
	mem     *byteBudget
	now     func() time.Time
	perIP   map[string]int
	mu      sync.Mutex
}

const (
	dockerConnsPerSource = 48
	dockerIdle           = 5 * time.Minute
	dockerMaxBody        = 1 << 20
	dockerStreamLimit    = 10 * time.Minute
	dockerUploadLimit    = 20 * time.Minute
)

type dockerConnKey struct{}

// trackedConn reports when the HTTP server is done with a connection and keeps
// its first bytes, so a client that never sent a valid request is logged too.
type trackedConn struct {
	net.Conn
	log   *sessionLogger
	port  int
	once  sync.Once
	done  chan struct{}
	mu    sync.Mutex
	first []byte
	valid bool
	hold  *lease
	got   int64 // bytes of the request that stay in memory
	files bool  // the body goes to disk
}

func (c *trackedConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.valid && len(c.first) < 2048 {
		c.first = append(c.first, b[:min(n, 2048-len(c.first))]...)
	}
	if !c.files {
		if c.got += int64(n); !c.hold.need(2 * c.got) {
			return 0, errBusy
		}
	}
	return n, err
}

// Write gives a client that does not read a limited time.
func (c *trackedConn) Write(b []byte) (int, error) {
	return writePieces(c.Conn, b)
}

// keep waits until n bytes are covered; cover asks for exactly n bytes that are
// there already.
func (c *trackedConn) keep(n int64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.hold.need(n)
}

func (c *trackedConn) cover(n int64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.got = 0
	return c.hold.set(n)
}

func (c *trackedConn) release() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.got, c.files = 0, false
	c.hold.release()
}

func (c *trackedConn) Close() error {
	c.once.Do(func() { close(c.done) })
	return c.Conn.Close()
}

type chanListener struct {
	conns chan net.Conn
	addr  net.Addr
}

func (l chanListener) Accept() (net.Conn, error) { return <-l.conns, nil }
func (l chanListener) Close() error              { return nil }
func (l chanListener) Addr() net.Addr            { return l.addr }

func newDockerServer(id *dockerIdentity, uploads *uploadStore, mem *byteBudget) *dockerServer {
	s := &dockerServer{store: newDockerStore(id), conns: make(chan net.Conn), uploads: uploads, mem: mem, now: time.Now, perIP: map[string]int{}}
	s.http = &http.Server{
		Handler:           s,
		ReadHeaderTimeout: dockerIdle,
		IdleTimeout:       dockerIdle,
		ErrorLog:          log.New(io.Discard, "", 0),
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			return context.WithValue(ctx, dockerConnKey{}, c)
		},
	}
	go s.http.Serve(chanListener{s.conns, &net.TCPAddr{Port: 2375}}) //nolint:errcheck // Accept never fails
	return s
}

func (s *dockerServer) handle(c net.Conn, log *sessionLogger, port int) {
	ip := srcIP(c)
	key := sourceKey(ip)
	s.mu.Lock()
	full := s.perIP[key] >= dockerConnsPerSource
	if !full {
		s.perIP[key]++
	}
	s.mu.Unlock()
	if full {
		return
	}
	defer func() {
		s.mu.Lock()
		if s.perIP[key]--; s.perIP[key] <= 0 {
			delete(s.perIP, key)
		}
		s.mu.Unlock()
	}()
	c.SetDeadline(time.Time{}) // the HTTP server sets its own
	if own := log.turn; own != nil {
		// The HTTP server answers on its own goroutine: that one takes turns.
		own.leave()
		if in, ok := c.(*turnConn); ok {
			c = in.Conn
		}
		log.turn = &turn{g: own.g, src: own.src, conn: own.conn}
	}
	t := &trackedConn{Conn: c, log: log, port: port, done: make(chan struct{}), hold: &lease{b: s.mem, src: key}}
	defer t.release()
	s.conns <- t
	<-t.done
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.valid && len(t.first) > 0 {
		log.emit(event{Proto: "docker", Port: port, SrcIP: ip, Event: "data", Bytes: len(t.first), Data: printable(t.first)})
	}
}

// dockerReq is one request with everything a handler needs.
type dockerReq struct {
	*http.Request
	s    *dockerServer
	tc   *trackedConn
	t    *turn
	w    *dockerReply
	log  *sessionLogger
	ip   string
	port int
	api  [2]int
	body []byte
	q    url.Values
	v    *dockerView
	now  time.Time
	m    []string
}

// dockerReply collects an answer while it is worked out, which may be under the
// view's lock, and sends it afterwards. A stream is written directly.
type dockerReply struct {
	http.ResponseWriter
	t      *turn
	direct bool
	code   int
	parts  [][]byte
	size   int64
}

func (w *dockerReply) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *dockerReply) WriteHeader(code int) {
	if w.direct {
		w.t.out(func() { w.ResponseWriter.WriteHeader(code) })
	} else if w.code == 0 {
		w.code = code
	}
}

// Write copies b: the caller may use it again at once, as http.Error does.
func (w *dockerReply) Write(b []byte) (n int, err error) {
	if w.direct {
		w.t.out(func() { n, err = w.ResponseWriter.Write(b) })
		return n, err
	}
	b = bytes.Clone(b)
	w.parts = append(w.parts, b)
	w.size += int64(cap(b))
	return len(b), nil
}

// send writes what was collected. The answer is charged to the visitor until the
// client has taken it.
func (d *dockerReq) send() {
	w := d.w
	if w.direct {
		return
	}
	d.body = nil
	if !d.cover(w.size) {
		panic(http.ErrAbortHandler)
	}
	w.direct = true
	if w.code != 0 {
		w.WriteHeader(w.code)
	}
	for _, b := range w.parts {
		if _, err := w.Write(b); err != nil {
			return
		}
	}
}

// keep and cover wait for the connection's lock and for memory, so they give the
// turn up.
func (d *dockerReq) keep(n int64) (ok bool) {
	d.t.out(func() { ok = d.tc.keep(n) })
	return ok
}

func (d *dockerReq) cover(n int64) (ok bool) {
	d.t.out(func() { ok = d.tc.cover(n) })
	return ok
}

// turnReader gives the turn up while it waits for input.
type turnReader struct {
	io.Reader
	t *turn
}

func (r turnReader) Read(b []byte) (n int, err error) {
	r.t.out(func() { n, err = r.Reader.Read(b) })
	return n, err
}

// room reports whether the visitor's view may grow by about n bytes, and says so
// if not. The caller holds the view's lock.
func (d *dockerReq) room(n int64) bool {
	d.v.account()
	if d.v.size.fits(n) {
		return true
	}
	d.fail(500, "write /var/lib/docker/tmp/"+newDockerID()[:12]+": no space left on device")
	return false
}

// locked runs f under the view's lock, which is free again even if f panics.
func (d *dockerReq) locked(f func()) {
	d.v.mu.Lock()
	defer d.v.mu.Unlock()
	f()
}

const (
	dockerMaxPath   = 8 << 10
	dockerMaxParams = 10000
)

var dockerVersioned = regexp.MustCompile(`^/v([0-9.]+)(/.*)$`)

func (s *dockerServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	tc := r.Context().Value(dockerConnKey{}).(*trackedConn)
	tc.mu.Lock()
	tc.valid, tc.first = true, nil
	upload := isDockerUpload(r)
	tc.files = upload
	tc.mu.Unlock()
	defer tc.release()
	t := tc.log.turn
	t.enter()
	defer t.leave()
	d := &dockerReq{Request: r, s: s, tc: tc, t: t, w: &dockerReply{ResponseWriter: w, t: t}, log: tc.log, ip: srcIP(tc), port: tc.port, now: s.now(), api: s.store.id.api}
	defer func() {
		if p := recover(); p != nil {
			if p != http.ErrAbortHandler {
				d.emit(event{Event: "handler_panic", Data: fmt.Sprint(p)})
			}
			panic(http.ErrAbortHandler)
		}
	}()
	line := r.Method + " " + r.RequestURI + " " + r.Proto
	rc := http.NewResponseController(w)
	if upload {
		_ = rc.SetReadDeadline(time.Now().Add(dockerUploadLimit))
	} else {
		_ = rc.SetReadDeadline(time.Now().Add(dockerIdle))
		d.body, _ = io.ReadAll(io.LimitReader(turnReader{r.Body, t}, dockerMaxBody))
		_ = rc.SetReadDeadline(time.Time{})
		// Decoded, a body of many short values is far bigger than on the wire.
		if !d.keep(int64(4*len(d.body) + 100*bytes.Count(d.body, []byte(",")))) {
			panic(http.ErrAbortHandler)
		}
	}
	d.emit(event{Event: "http_request", Command: line, Data: logText(d.body), Bytes: len(d.body), Client: r.UserAgent()})
	s.answer(d)
	d.send()
}

func (s *dockerServer) answer(d *dockerReq) {
	r, w := d.Request, d.w
	h := w.Header()
	p := r.URL.Path
	if clean := cleanDockerPath(p); r.Method != "OPTIONS" && clean != p {
		u := *r.URL
		u.Path = clean
		h.Set("Location", u.String())
		w.WriteHeader(http.StatusMovedPermanently)
		return
	}
	if r.Method == "OPTIONS" {
		w.WriteHeader(200)
		return
	}
	if len(p) > dockerMaxPath {
		d.fail(404, "page not found")
		return
	}
	if m := dockerVersioned.FindStringSubmatch(p); m != nil {
		p = m[2]
		if v, ok := parseAPIVersion(m[1]); ok {
			if s.route(d, p, true) {
				s.stamp(h)
				if apiLess(s.store.id.api, v) {
					d.fail(400, fmt.Sprintf("client version %s is too new. Maximum supported API version is %s", m[1], s.store.id.Version.str("ApiVersion")))
					return
				}
				if apiLess(v, s.store.id.min) {
					http.Error(w, fmt.Sprintf("client version %s is too old. Minimum supported API version is %s, please upgrade your client to a newer version", m[1], s.store.id.Version.str("MinAPIVersion")), 400)
					return
				}
			}
			d.api = v
		}
	}
	if strings.Count(r.URL.RawQuery, "&") >= dockerMaxParams {
		d.fail(400, "number of URL query parameters exceeded limit")
		return
	}
	d.q = r.URL.Query()
	if err := d.parseForm(); err != nil {
		d.fail(400, err.Error())
		return
	}
	if !s.route(d, p, true) {
		d.fail(404, "page not found")
		return
	}
	s.stamp(h)
	h.Set("Docker-Experimental", "false")
	d.v = s.store.view(d.ip, d.now)
	defer s.store.views.leave(d.v)
	defer d.locked(d.v.account)
	// A document about everything a visitor keeps is a few times its size.
	if !d.keep(4 * d.v.size.used.Load()) {
		panic(http.ErrAbortHandler)
	}
	s.route(d, p, false)
}

// stamp adds what the daemon says about itself; only its own routes do that.
func (s *dockerServer) stamp(h http.Header) {
	v := s.store.id.Version
	h.Set("Server", "Docker/"+v.str("Version")+" ("+v.str("Os")+")")
	h.Set("Api-Version", v.str("ApiVersion"))
	h.Set("Ostype", v.str("Os"))
}

func cleanDockerPath(p string) string {
	if p == "" {
		return "/"
	}
	if p[0] != '/' {
		p = "/" + p
	}
	np := path.Clean(p)
	if p[len(p)-1] == '/' && np != "/" {
		np += "/"
	}
	return np
}

func (d *dockerReq) parseForm() error {
	if _, err := url.ParseQuery(d.URL.RawQuery); err != nil {
		return err
	}
	return nil
}

func (d *dockerReq) emit(e event) {
	e.Proto, e.Port, e.SrcIP = "docker", d.port, d.ip
	d.log.emit(e)
}

// logText keeps a text body whole (Elasticsearch takes 32,000 characters per
// value) and turns a binary one into printable form.
func logText(b []byte) string {
	const limit = 30000
	if len(b) == 0 {
		return ""
	}
	if !utf8.Valid(b) || bytes.IndexByte(b, 0) >= 0 {
		return printable(b)
	}
	if len(b) > limit {
		return strings.ToValidUTF8(string(b[:limit]), "")
	}
	return string(b)
}

/* ---------------- replies ---------------- */

func (d *dockerReq) json(code int, v any) {
	d.w.Header().Set("Content-Type", "application/json")
	d.w.WriteHeader(code)
	d.w.Write(append(marshalJSON(v), '\n'))
}

func (d *dockerReq) fail(code int, msg string) {
	d.json(code, struct {
		Message string `json:"message"`
	}{msg})
}

func (d *dockerReq) empty(code int) { d.w.WriteHeader(code) }

// stream starts an answer that may take minutes. keep is what it needs in memory
// until the end.
func (d *dockerReq) stream(keep int64) {
	d.body = nil
	if !d.cover(keep) {
		panic(http.ErrAbortHandler)
	}
	d.w.direct = true
	d.w.Header().Set("Content-Type", "application/json")
	d.w.WriteHeader(200)
	d.flush()
}

func (d *dockerReq) flush() {
	d.t.out(func() { _ = http.NewResponseController(d.w).Flush() })
}

// progress writes one line of a JSON message stream.
func (d *dockerReq) progress(v any) {
	b, _ := json.Marshal(v)
	d.w.Write(append(b, '\r', '\n'))
	d.flush()
}

func (d *dockerReq) sleep(t time.Duration) (there bool) {
	end := time.NewTimer(t)
	defer end.Stop()
	d.t.out(func() {
		select {
		case <-d.Context().Done():
		case <-end.C:
			there = true
		}
	})
	return there
}

// decode reads a JSON body with the daemon's own complaints.
func (d *dockerReq) decode(v any, required bool) bool {
	ct := d.Header.Get("Content-Type")
	if ct == "" && len(d.body) == 0 {
		if required {
			d.fail(400, "invalid JSON: got EOF while reading request body")
			return false
		}
		return true
	}
	mt, _, err := mime.ParseMediaType(ct)
	if err != nil {
		d.fail(400, fmt.Sprintf("malformed Content-Type header (%s): %s", ct, err))
		return false
	}
	if mt != "application/json" {
		d.fail(400, fmt.Sprintf("unsupported Content-Type header (%s): must be 'application/json'", ct))
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(d.body))
	if err := dec.Decode(v); err != nil {
		if errors.Is(err, io.EOF) {
			if !required {
				return true
			}
			d.fail(400, "invalid JSON: got EOF while reading request body")
			return false
		}
		d.fail(400, "invalid JSON: "+strings.Replace(err.Error(), "main.", "container.", 1))
		return false
	}
	if dec.More() {
		d.fail(400, "unexpected content after JSON")
		return false
	}
	return true
}

func (d *dockerReq) boolQ(k string) bool {
	v := strings.ToLower(strings.TrimSpace(d.q.Get(k)))
	return !(v == "" || v == "0" || v == "no" || v == "false" || v == "none")
}

/* ---------------- routes ---------------- */

type dockerRoute struct {
	method string
	re     *regexp.Regexp
	fn     func(*dockerReq)
}

var dockerRoutes []dockerRoute

func isDockerUpload(r *http.Request) bool {
	p := r.URL.Path
	return r.Method == "PUT" && strings.HasSuffix(p, "/archive") || r.Method == "POST" && (strings.HasSuffix(p, "/build") || strings.HasSuffix(p, "/images/load"))
}

func (s *dockerServer) route(d *dockerReq, p string, probe bool) bool {
	for _, r := range dockerRoutes {
		if r.method != d.Method {
			continue
		}
		if m := r.re.FindStringSubmatch(p); m != nil {
			if !probe {
				d.m = m
				r.fn(d)
			}
			return true
		}
	}
	return false
}

func init() {
	add := func(method, pattern string, fn func(*dockerReq)) {
		pattern = strings.ReplaceAll(pattern, "{name}", "(.*)")
		pattern = strings.ReplaceAll(pattern, "{id}", "([^/]+)")
		dockerRoutes = append(dockerRoutes, dockerRoute{method, regexp.MustCompile("^" + pattern + "$"), fn})
	}
	ping := func(d *dockerReq) {
		h := d.w.Header()
		h.Set("Builder-Version", d.s.store.id.BuilderPing)
		h.Set("Cache-Control", "no-cache, no-store, must-revalidate")
		h.Set("Pragma", "no-cache")
		h.Set("Swarm", "inactive")
		if d.Method == "HEAD" {
			h.Set("Content-Type", "text/plain; charset=utf-8")
			h.Set("Content-Length", "0")
			d.w.WriteHeader(200)
			return
		}
		d.w.Write([]byte("OK"))
	}
	add("GET", "/_ping", ping)
	add("HEAD", "/_ping", ping)
	add("GET", "/version", func(d *dockerReq) { d.json(200, d.s.store.id.Version) })
	add("GET", "/info", func(d *dockerReq) {
		d.v.mu.Lock()
		o := d.s.store.infoDoc(d.v, d.now)
		d.v.mu.Unlock()
		d.json(200, o)
	})
	add("GET", "/containers/json", (*dockerReq).listContainers)
	add("GET", "/containers/{name}/json", (*dockerReq).inspectContainer)
	add("GET", "/containers/{name}/top", (*dockerReq).top)
	add("GET", "/containers/{name}/logs", (*dockerReq).logs)
	add("GET", "/containers/{name}/stats", (*dockerReq).stats)
	add("GET", "/containers/{name}/changes", (*dockerReq).changes)
	add("GET", "/containers/{name}/export", func(d *dockerReq) {
		if d.ctr() != nil {
			d.w.Header().Set("Content-Type", "application/octet-stream")
			d.w.Write(emptyTar)
		}
	})
	add("GET", "/containers/{name}/archive", (*dockerReq).getArchive)
	add("HEAD", "/containers/{name}/archive", (*dockerReq).getArchive)
	add("PUT", "/containers/{name}/archive", (*dockerReq).putArchive)
	add("POST", "/containers/create", (*dockerReq).createContainer)
	add("POST", "/containers/prune", (*dockerReq).pruneContainers)
	for verb, fn := range map[string]func(*dockerReq){"start": (*dockerReq).start, "stop": (*dockerReq).stop, "kill": (*dockerReq).kill, "restart": (*dockerReq).restart, "pause": (*dockerReq).pause, "unpause": (*dockerReq).unpause, "wait": (*dockerReq).wait, "rename": (*dockerReq).rename, "exec": (*dockerReq).createExec, "attach": (*dockerReq).attach} {
		add("POST", "/containers/{name}/"+verb, fn)
	}
	add("POST", "/containers/{name}/resize", func(d *dockerReq) {
		if d.ctr() != nil {
			d.empty(200)
		}
	})
	add("POST", "/containers/{name}/update", func(d *dockerReq) {
		if d.ctr() != nil {
			d.json(200, jsonRaw(`{"Warnings":null}`))
		}
	})
	add("DELETE", "/containers/{name}", (*dockerReq).removeContainer)
	add("GET", "/exec/{id}/json", (*dockerReq).inspectExec)
	add("POST", "/exec/{id}/start", (*dockerReq).startExec)
	add("POST", "/exec/{id}/resize", func(d *dockerReq) {
		if d.exec() != nil {
			d.empty(200)
		}
	})
	add("GET", "/images/json", (*dockerReq).listImages)
	add("GET", "/images/search", func(d *dockerReq) {
		d.noUpstream("index.docker.io", "/v1/search?q="+url.QueryEscape(d.q.Get("term"))+"&n=25")
	})
	add("GET", "/images/get", func(d *dockerReq) { d.empty(200) })
	add("GET", "/images/{name}/json", func(d *dockerReq) {
		if im := d.image(); im != nil {
			d.v.mu.Lock()
			o := d.s.store.imageInspect(d.v, im)
			d.v.mu.Unlock()
			d.json(200, o)
		}
	})
	add("GET", "/images/{name}/history", (*dockerReq).imageHistory)
	add("GET", "/images/{name}/get", func(d *dockerReq) {
		if d.image() != nil {
			d.w.Header().Set("Content-Type", "application/x-tar")
			d.w.Write(emptyTar)
		}
	})
	add("POST", "/images/create", (*dockerReq).pull)
	add("POST", "/images/load", (*dockerReq).load)
	add("POST", "/images/prune", func(d *dockerReq) { d.json(200, jsonRaw(`{"ImagesDeleted":null,"SpaceReclaimed":0}`)) })
	add("POST", "/images/{name}/tag", (*dockerReq).tagImage)
	add("POST", "/images/{name}/push", (*dockerReq).push)
	add("DELETE", "/images/{name}", (*dockerReq).removeImage)
	add("GET", "/distribution/{name}/json", func(d *dockerReq) { d.noUpstream("registry-1.docker.io", "/v2/") })
	add("GET", "/networks/?", (*dockerReq).listNetworks)
	add("GET", "/networks/{id}", (*dockerReq).inspectNetwork)
	add("POST", "/networks/create", (*dockerReq).createNetwork)
	add("POST", "/networks/prune", func(d *dockerReq) { d.json(200, jsonRaw(`{"NetworksDeleted":null}`)) })
	add("POST", "/networks/{id}/(connect|disconnect)", func(d *dockerReq) {
		if d.net(d.m[1]) != nil {
			d.empty(200)
		}
	})
	add("DELETE", "/networks/{id}", (*dockerReq).removeNetwork)
	add("GET", "/volumes", (*dockerReq).listVolumes)
	add("GET", "/volumes/{name}", func(d *dockerReq) {
		d.v.mu.Lock()
		defer d.v.mu.Unlock()
		for _, x := range d.v.vols {
			if x.Name == d.m[1] {
				d.json(200, x.doc())
				return
			}
		}
		d.fail(404, "get "+d.m[1]+": no such volume")
	})
	add("POST", "/volumes/create", (*dockerReq).createVolume)
	add("POST", "/volumes/prune", func(d *dockerReq) { d.json(200, jsonRaw(`{"VolumesDeleted":[],"SpaceReclaimed":0}`)) })
	add("DELETE", "/volumes/{name}", (*dockerReq).removeVolume)
	add("GET", "/plugins", func(d *dockerReq) { d.json(200, []string{}) })
	add("GET", "/system/df", (*dockerReq).diskUsage)
	add("GET", "/events", (*dockerReq).eventStream)
	add("POST", "/auth", (*dockerReq).auth)
	add("POST", "/build", (*dockerReq).build)
	add("POST", "/build/prune", func(d *dockerReq) { d.json(200, jsonRaw(`{"CachesDeleted":null,"SpaceReclaimed":0}`)) })
	add("POST", "/session", func(d *dockerReq) { d.fail(400, "no upgrade proto in request") })
	add("POST", "/grpc", func(d *dockerReq) { d.fail(500, "no upgrade proto in request") })
	add("POST", "/commit", (*dockerReq).commit)
	noSwarm := func(d *dockerReq) {
		d.fail(503, `This node is not a swarm manager. Use "docker swarm init" or "docker swarm join" to connect this node to swarm and try again.`)
	}
	for _, p := range []string{"swarm", "services", "nodes", "tasks", "secrets", "configs"} {
		add("GET", "/"+p, noSwarm)
		if p != "swarm" {
			add("GET", "/"+p+"/{id}", noSwarm)
			add("DELETE", "/"+p+"/{id}", noSwarm)
		}
	}
	for _, p := range []string{"services/create", "secrets/create", "configs/create", "swarm/update", "swarm/leave", "services/{id}/update"} {
		add("POST", "/"+p, noSwarm)
	}
	swarmStart := func(d *dockerReq) {
		var req struct{ ListenAddr, AdvertiseAddr string }
		if !d.decode(&req, true) {
			return
		}
		host, _, err := net.SplitHostPort(req.ListenAddr)
		if err != nil {
			host = req.ListenAddr
		}
		if host != "" && net.ParseIP(host) == nil {
			d.fail(400, "listen address must be an IP address or network interface (with optional port number)")
			return
		}
		d.fail(500, "manager stopped: failed to listen on remote API address: listen tcp 0.0.0.0:2377: bind: address already in use")
	}
	add("POST", "/swarm/init", swarmStart)
	add("POST", "/swarm/join", swarmStart)
}

var emptyTar = make([]byte, 1024)

// noUpstream is the answer of a daemon whose resolver does not know the public
// registry: the machine only reaches its mirror.
func (d *dockerReq) noUpstream(host, p string) {
	d.fail(500, d.upstreamError(host, p))
}

// upstreamError is what the daemon reports for a host it cannot reach: a name
// does not resolve, an address does not answer.

func (d *dockerReq) upstreamError(host, p string) string {
	u := fmt.Sprintf(`Get "https://%s%s": `, host, p)
	name, port, err := net.SplitHostPort(host)
	if err != nil {
		name, port = host, "443"
	}
	ip := net.ParseIP(name)
	switch {
	case name == "localhost" || ip != nil && ip.IsLoopback():
		return u + "dial tcp 127.0.0.1:" + port + ": connect: connection refused"
	case ip != nil:
		d.sleep(15 * time.Second)
		return u + "context deadline exceeded (Client.Timeout exceeded while awaiting headers)"
	}
	return u + fmt.Sprintf("dial tcp: lookup %s on %s: server misbehaving", name, d.s.store.id.Resolver)
}

func (d *dockerReq) ctr() *dockerCtr {
	d.v.mu.Lock()
	defer d.v.mu.Unlock()
	c := d.v.find(d.m[1])
	if c == nil {
		d.fail(404, "No such container: "+d.m[1])
	}
	return c
}

// nameOf reads what another request may be changing.
func (d *dockerReq) nameOf(c *dockerCtr) string {
	d.v.mu.Lock()
	defer d.v.mu.Unlock()
	return c.Name
}

func (d *dockerReq) image() *dockerImage {
	d.v.mu.Lock()
	defer d.v.mu.Unlock()
	im := d.v.image(d.m[1])
	if im == nil {
		d.fail(404, "No such image: "+normalizeRef(d.m[1]))
	}
	return im
}

func (d *dockerReq) net(ref string) *dockerNet {
	d.v.mu.Lock()
	defer d.v.mu.Unlock()
	n := d.v.network(ref)
	if n == nil {
		d.fail(404, "network "+ref+" not found")
	}
	return n
}

/* ---------------- containers ---------------- */

type dockerFilters map[string]map[string]bool

func (d *dockerReq) filters(known ...string) (dockerFilters, bool) {
	raw := d.q.Get("filters")
	f := dockerFilters{}
	if raw == "" {
		return f, true
	}
	if json.Unmarshal([]byte(raw), &f) != nil {
		old := map[string][]string{}
		if json.Unmarshal([]byte(raw), &old) != nil {
			d.fail(400, "invalid filter")
			return nil, false
		}
		f = dockerFilters{}
		for k, vs := range old {
			f[k] = map[string]bool{}
			for _, v := range vs {
				f[k][v] = true
			}
		}
	}
	for k := range f {
		if !slices.Contains(known, k) {
			d.fail(400, "invalid filter '"+k+"'")
			return nil, false
		}
	}
	return f, true
}

func (f dockerFilters) match(k string, ok func(string) bool) bool {
	if len(f[k]) == 0 {
		return true
	}
	for v := range f[k] {
		if ok(v) {
			return true
		}
	}
	return false
}

func labelMatch(labels map[string]string) func(string) bool {
	return func(want string) bool {
		k, v, hasV := strings.Cut(want, "=")
		got, ok := labels[k]
		return ok && (!hasV || got == v)
	}
}

func (d *dockerReq) listContainers() {
	f, ok := d.filters("ancestor", "before", "expose", "exited", "health", "id", "isolation", "is-task", "label", "name", "network", "publish", "since", "status", "volume")
	if !ok {
		return
	}
	limit := 0
	if l := d.q.Get("limit"); l != "" {
		n, err := strconv.Atoi(l)
		if err != nil {
			d.fail(500, err.Error())
			return
		}
		limit = n
	}
	d.v.mu.Lock()
	defer d.v.mu.Unlock()
	all := append([]*dockerCtr{}, d.v.ctrs...)
	sort.SliceStable(all, func(i, j int) bool { return all[i].Created.After(all[j].Created.Time) })
	out := []docContainer{}
	for _, c := range all {
		st, code, _ := c.state(d.now)
		if limit <= 0 && !d.boolQ("all") && len(f["status"]) == 0 && len(f["exited"]) == 0 && !c.running(d.now) && st != "restarting" {
			continue
		}
		if !f.match("name", func(v string) bool { return strings.Contains("/"+c.Name, v) }) ||
			!f.match("id", func(v string) bool { return strings.HasPrefix(c.ID, v) }) ||
			!f.match("status", func(v string) bool { return v == st }) ||
			!f.match("exited", func(v string) bool { return st == "exited" && v == strconv.Itoa(code) }) ||
			!f.match("ancestor", func(v string) bool { return c.image.matches(v, normalizeRef(v)) }) ||
			!f.match("network", func(v string) bool { return v == c.netMode() }) ||
			!f.match("label", labelMatch(c.Labels)) {
			continue
		}
		out = append(out, d.s.store.listDoc(d.v, c, d.now, d.boolQ("size")))
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	d.json(200, out)
}

func (d *dockerReq) inspectContainer() {
	if c := d.ctr(); c != nil {
		d.v.mu.Lock()
		o := d.s.store.inspectDoc(d.v, c, d.now)
		d.v.mu.Unlock()
		d.json(200, o)
	}
}

type dockerCreate struct {
	Hostname     string
	User         string
	Env          []string
	Cmd          dockerWords
	Entrypoint   dockerWords
	Image        *string
	WorkingDir   string
	Labels       map[string]string
	Tty          bool
	OpenStdin    bool
	ExposedPorts map[string]struct{}
	HostConfig   map[string]jsonRaw
	Volumes      map[string]struct{}
}

// dockerWords accepts a string or a list, as the API does.
type dockerWords []string

func (w *dockerWords) UnmarshalJSON(b []byte) error {
	if string(b) == "null" {
		return nil
	}
	var one string
	if json.Unmarshal(b, &one) == nil {
		*w = dockerWords{one}
		return nil
	}
	var many []string
	if err := json.Unmarshal(b, &many); err != nil {
		return err
	}
	*w = many
	return nil
}

var dockerNameRE = regexp.MustCompile(`^/?[a-zA-Z0-9][a-zA-Z0-9_.-]+$`)

func (d *dockerReq) createContainer() {
	var req dockerCreate
	if !d.decode(&req, true) {
		return
	}
	if req.Image == nil && len(req.HostConfig) == 0 && len(req.Cmd) == 0 && len(req.Entrypoint) == 0 {
		d.fail(400, "config cannot be empty in order to create a container")
		return
	}
	hc := struct {
		Binds         []string
		Mounts        []struct{ Type, Source, Target string }
		NetworkMode   string
		PidMode       string
		Privileged    bool
		AutoRemove    bool
		Memory        int64
		RestartPolicy struct{ Name string }
		PortBindings  map[string][]docBinding
		CapAdd        []string
	}{}
	if raw, err := json.Marshal(req.HostConfig); err == nil {
		_ = json.Unmarshal(raw, &hc)
	}
	ref := ""
	if req.Image != nil {
		ref = *req.Image
	}
	if len(hc.Binds)+len(hc.Mounts) > 256 || len(hc.PortBindings) > 1024 {
		d.fail(400, "invalid argument: too many mounts or ports")
		return
	}
	argv := append(append([]string{}, req.Entrypoint...), req.Cmd...)
	what := []string{"container create", "image=" + ref}
	if n := d.q.Get("name"); n != "" {
		what = append(what, "name="+n)
	}
	if hc.Privileged {
		what = append(what, "privileged")
	}
	for _, b := range hc.Binds {
		what = append(what, "bind="+b)
	}
	for _, m := range hc.Mounts {
		what = append(what, "mount="+m.Source+":"+m.Target)
	}
	for _, x := range []string{"pid=" + hc.PidMode, "net=" + hc.NetworkMode, "restart=" + hc.RestartPolicy.Name} {
		if !strings.HasSuffix(x, "=") {
			what = append(what, x)
		}
	}
	if len(argv) > 0 {
		d.emit(event{Event: "command", Command: logText([]byte(strings.Join(argv, " "))), Data: logText([]byte(strings.Join(what, " "))), Client: d.UserAgent()})
	}

	d.v.mu.Lock()
	defer d.v.mu.Unlock()
	name := strings.TrimPrefix(d.q.Get("name"), "/")
	var im *dockerImage
	if ref != "" {
		if im = d.v.image(ref); im == nil {
			d.fail(404, "No such image: "+normalizeRef(ref))
			return
		}
	}
	if d.q.Get("name") != "" && !dockerNameRE.MatchString(d.q.Get("name")) {
		d.fail(400, fmt.Sprintf("Invalid container name (%s), only [a-zA-Z0-9][a-zA-Z0-9_.-] are allowed", d.q.Get("name")))
		return
	}
	if im == nil {
		d.fail(400, "no command specified")
		return
	}
	if name == "" {
		for name == "" || d.v.find(name) != nil {
			name = randomDockerName()
		}
	}
	for _, c := range d.v.ctrs {
		if c.Name == name {
			d.fail(409, fmt.Sprintf(`Conflict. The container name "/%s" is already in use by container "%s". You have to remove (or rename) that container to be able to reuse that name.`, name, c.ID))
			return
		}
	}
	own := 0
	for _, c := range d.v.ctrs {
		if c.mine {
			own++
		}
	}
	if own >= dockerMaxContainers {
		d.fail(500, "failed to create shim task: mkdir /var/lib/docker/overlay2: no space left on device")
		return
	}
	if !d.room(int64(2*len(d.body) + 100*bytes.Count(d.body, []byte(",")))) {
		return
	}
	entry, cmd := []string(req.Entrypoint), []string(req.Cmd)
	if req.Entrypoint == nil {
		entry = im.Entrypoint
		if req.Cmd == nil {
			cmd = im.Cmd
		}
	}
	if len(entry) == 0 && len(cmd) == 0 {
		cmd = im.Cmd
	}
	if len(entry)+len(cmd) == 0 {
		d.fail(400, "no command specified")
		return
	}
	c := &dockerCtr{ID: newDockerID(), Name: name, Image: ref, image: im, Created: fileTime{d.now}, Entrypoint: entry, Cmd: cmd, Env: append(append([]string{}, req.Env...), missingEnv(req.Env, im.Env)...), User: req.User, Workdir: req.WorkingDir, Hostname: req.Hostname, Labels: req.Labels, Network: hc.NetworkMode, Restart: hc.RestartPolicy.Name, Privileged: hc.Privileged, Memory: hc.Memory, tty: req.Tty, stdin: req.OpenStdin, autoRm: hc.AutoRemove, pidMode: hc.PidMode, hostCfg: req.HostConfig, mine: true}
	if c.Network == "default" {
		c.Network = "bridge"
	}
	if c.User == "" {
		c.User = im.User
	}
	if c.Workdir == "" {
		c.Workdir = im.WorkingDir
	}
	for p := range req.ExposedPorts {
		c.exposed = append(c.exposed, p)
	}
	for k, bs := range hc.PortBindings {
		n, proto, _ := strings.Cut(k, "/")
		if proto == "" {
			proto = "tcp"
		}
		for _, b := range bs {
			pub := smallInt(b.HostPort)
			if pub == 0 {
				pub = 32768 + d.s.store.id.pid(c.ID+k)%20000
			}
			ip := b.HostIp
			if ip == "" {
				ip = "0.0.0.0"
			}
			c.Ports = append(c.Ports, dockerPort{IP: ip, Private: smallInt(n), Public: pub, Proto: proto})
		}
	}
	for _, b := range hc.Binds {
		p := strings.Split(b, ":")
		if len(p) < 2 || !strings.HasPrefix(p[1], "/") {
			d.fail(500, fmt.Sprintf(`invalid volume specification: '%s': invalid mount config for type "volume": invalid mount path: '%s' mount path must be absolute`, b, p[len(p)-1]))
			return
		}
		m := dockerMount{Type: "bind", Source: path.Clean(p[0]), Dest: p[1], RO: len(p) > 2 && strings.Contains(p[2], "ro")}
		if !strings.HasPrefix(p[0], "/") {
			m.Type, m.Name = "volume", p[0]
			d.v.addVolume(p[0], d.now)
		}
		c.Mounts = append(c.Mounts, m)
	}
	for _, m := range hc.Mounts {
		if m.Type == "volume" {
			d.v.addVolume(m.Source, d.now)
		}
		if m.Target != "" && (m.Type == "bind" || m.Type == "volume") {
			c.Mounts = append(c.Mounts, dockerMount{Type: m.Type, Name: map[bool]string{true: m.Source}[m.Type == "volume"], Source: m.Source, Dest: m.Target})
		}
	}
	d.v.ctrs = append(d.v.ctrs, c)
	d.json(201, struct {
		ID       string `json:"Id"`
		Warnings []string
	}{c.ID, []string{}})
}

// randomDockerName follows the daemon's adjective_surname scheme.
func randomDockerName() string {
	left := strings.Fields("admiring agitated amazing blissful bold brave busy charming clever compassionate competent confident cool cranky dazzling determined eager ecstatic elastic elegant epic exciting festive focused friendly frosty gallant gifted goofy gracious happy hopeful hungry infallible inspiring intelligent jolly jovial keen kind laughing loving lucid magical modest musing mystifying naughty nervous nice nifty nostalgic objective optimistic peaceful pedantic pensive practical priceless quirky quizzical recursing relaxed reverent romantic sad serene sharp silly sleepy stoic strange stupefied suspicious sweet tender thirsty trusting unruffled upbeat vibrant vigilant vigorous wizardly wonderful xenodochial youthful zealous zen")
	right := strings.Fields("agnesi albattani allen archimedes ardinghelli aryabhata austin babbage banach bardeen bartik bassi bell benz bhabha blackwell bohr booth borg bose brahmagupta brattain brown burnell cannon carson cerf chandrasekhar chaplygin clarke colden cori cray curie darwin davinci diffie dijkstra dirac driscoll dubinsky easley edison einstein elbakyan elgamal elion ellis engelbart euclid euler fermat fermi feynman franklin gagarin galileo galois gates gauss germain goldberg goldstine goodall gould greider hamilton haslett hawking heisenberg hellman hermann hertz hodgkin hofstadter hoover hopper hugle hypatia jackson jang jemison jennings jepsen johnson joliot jones kalam kapitsa kare keldysh keller kepler khayyam khorana kilby kirch knuth kowalevski lalande lamarr lamport leakey leavitt lederberg lehmann lewin lichterman liskov lovelace lumiere mahavira margulis matsumoto maxwell mayer mccarthy mcclintock mclean mcnulty meitner mendel mendeleev meninsky merkle mestorf mirzakhani montalcini moore morse moser murdock napier nash neumann newton nightingale nobel noether northcutt noyce panini pare pascal pasteur payne perlman pike poincare poitras proskuriakova ptolemy raman ramanujan rhodes ride ritchie robinson roentgen rosalind rubin saha sammet sanderson satoshi shamir shannon shaw shirley shockley shtern sinoussi snyder solomon spence stonebraker sutherland swanson swartz swirles taussig tesla tharp thompson torvalds tu turing varahamihira vaughan villani visvesvaraya volhard wescoff wilbur wiles williams williamson wilson wing wozniak wright wu yalow yonath zhukovsky")
	n, _ := strconv.ParseInt(newDockerID()[:12], 16, 64)
	return left[n%int64(len(left))] + "_" + right[(n>>20)%int64(len(right))]
}

func (v *dockerView) addVolume(name string, now time.Time) *dockerVol {
	for _, x := range v.vols {
		if x.Name == name {
			return x
		}
	}
	x := &dockerVol{Name: name, Created: fileTime{now}, mine: true}
	if len(v.vols) < 64 && len(name) <= 255 {
		v.vols = append(v.vols, x)
	}
	return x
}

func (d *dockerReq) start() {
	c := d.ctr()
	if c == nil {
		return
	}
	d.v.mu.Lock()
	defer d.v.mu.Unlock()
	if c.running(d.now) {
		d.empty(304)
		return
	}
	if msg, code := d.launch(c); code != 0 {
		d.fail(code, msg)
		return
	}
	d.empty(204)
}

// launch starts the record of a container. The caller holds the view's lock.
func (d *dockerReq) launch(c *dockerCtr) (string, int) {
	n := d.v.network(c.netMode())
	if n == nil && !strings.HasPrefix(c.netMode(), "container:") {
		return "failed to set up container networking: network " + c.netMode() + " not found", 404
	}
	if n != nil && n.Subnet != "" && c.IP == "" {
		c.IP = d.v.freeIP(n)
	}
	at := time.Now()
	if d.s.now != nil {
		at = d.s.now()
	}
	if c.mine {
		if stdinShell(c) {
			c.run = &simResult{Forever: true}
		} else {
			c.run = nil
			d.v.account()
			if !d.v.size.fits(simMaxOutput) {
				return "failed to create task for container: write /run/containerd: no space left on device", 500
			}
			e := d.s.store.env(d.v, c, nil, "", "", at)
			res, found := e.runArgv(c.argv(), nil)
			if !found {
				return fmt.Sprintf(`failed to create task for container: failed to create shim task: OCI runtime create failed: runc create failed: unable to start container process: error during container init: exec: "%s": %s: unknown`, c.argv()[0], execReason(c.argv()[0])), 400
			}
			c.run = &res
		}
	}
	c.Started = fileTime{at}
	c.Finished = fileTime{}
	c.stoppedAt, c.paused = time.Time{}, false
	return "", 0
}

func execReason(name string) string {
	if strings.Contains(name, "/") {
		return "stat " + name + ": no such file or directory"
	}
	return "executable file not found in $PATH"
}

func (v *dockerView) freeIP(n *dockerNet) string {
	ip := net.ParseIP(n.Gateway).To4()
	if ip == nil {
		return ""
	}
	for last := int(ip[3]) + 1; last < 250; last++ {
		cand := fmt.Sprintf("%d.%d.%d.%d", ip[0], ip[1], ip[2], last)
		used := false
		for _, c := range v.ctrs {
			used = used || c.IP == cand && c.netMode() == n.Name
		}
		if !used {
			return cand
		}
	}
	return ""
}

func stdinShell(c *dockerCtr) bool {
	a := c.argv()
	return c.stdin && len(a) >= 1 && isShellName(a[0]) && !hasShellScript(a)
}

func isShellName(s string) bool {
	switch path.Base(s) {
	case "sh", "bash", "ash", "dash":
		return true
	}
	return false
}

func hasShellScript(a []string) bool {
	for _, s := range a[1:] {
		if !strings.HasPrefix(s, "-") || strings.HasSuffix(s, "c") {
			return true
		}
	}
	return false
}

func (d *dockerReq) halt(code int, idle func(c *dockerCtr)) {
	c := d.ctr()
	if c == nil {
		return
	}
	d.v.mu.Lock()
	defer d.v.mu.Unlock()
	st, _, _ := c.state(d.now)
	if st != "running" && st != "paused" && st != "restarting" {
		idle(c)
		return
	}
	c.stoppedAt, c.stopCode, c.paused = d.now, code, false
	if c.autoRm {
		d.v.drop(c)
	}
	d.empty(204)
}

func (d *dockerReq) stop() { d.halt(137, func(*dockerCtr) { d.empty(304) }) }

func (d *dockerReq) kill() {
	code := 137
	if s := strings.TrimPrefix(strings.ToUpper(d.q.Get("signal")), "SIG"); s == "TERM" || s == "15" {
		code = 143
	}
	d.halt(code, func(c *dockerCtr) {
		d.fail(409, fmt.Sprintf("cannot kill container: %s: container %s is not running", d.m[1], c.ID))
	})
}

func (d *dockerReq) restart() {
	c := d.ctr()
	if c == nil {
		return
	}
	d.v.mu.Lock()
	defer d.v.mu.Unlock()
	if msg, code := d.launch(c); code != 0 {
		d.fail(code, msg)
		return
	}
	d.empty(204)
}

func (d *dockerReq) pause() {
	if c := d.ctr(); c != nil {
		d.v.mu.Lock()
		defer d.v.mu.Unlock()
		switch st, _, _ := c.state(d.now); st {
		case "running":
			c.paused = true
			d.empty(204)
		case "paused":
			d.fail(409, fmt.Sprintf("cannot pause container: container %s is already paused", c.ID))
		default:
			d.fail(409, fmt.Sprintf("container %s is not running", c.ID))
		}
	}
}

func (d *dockerReq) unpause() {
	if c := d.ctr(); c != nil {
		d.v.mu.Lock()
		defer d.v.mu.Unlock()
		if !c.paused {
			d.fail(500, fmt.Sprintf("Container %s is not paused", c.ID))
			return
		}
		c.paused = false
		d.empty(204)
	}
}

func (d *dockerReq) rename() {
	name := strings.TrimPrefix(d.q.Get("name"), "/")
	c := d.ctr()
	if c == nil {
		return
	}
	d.v.mu.Lock()
	defer d.v.mu.Unlock()
	switch {
	case name == "":
		d.fail(400, "Neither old nor new names may be empty")
	case !dockerNameRE.MatchString(name):
		d.fail(400, fmt.Sprintf("Invalid container name (%s), only [a-zA-Z0-9][a-zA-Z0-9_.-] are allowed", name))
	default:
		for _, x := range d.v.ctrs {
			if x.Name == name && x != c {
				d.fail(409, fmt.Sprintf(`Conflict. The container name "/%s" is already in use by container "%s". You have to remove (or rename) that container to be able to reuse that name.`, name, x.ID))
				return
			}
		}
		c.Name = name
		d.empty(204)
	}
}

func (d *dockerReq) removeContainer() {
	c := d.ctr()
	if c == nil {
		return
	}
	d.v.mu.Lock()
	defer d.v.mu.Unlock()
	if st, _, _ := c.state(d.now); (st == "running" || st == "paused" || st == "restarting") && !d.boolQ("force") {
		d.fail(409, fmt.Sprintf(`cannot remove container "%s": container is %s: stop the container before removing or force remove`, d.m[1], st))
		return
	}
	d.v.drop(c)
	d.empty(204)
}

func (d *dockerReq) pruneContainers() {
	d.v.mu.Lock()
	defer d.v.mu.Unlock()
	var gone []string
	for _, c := range append([]*dockerCtr{}, d.v.ctrs...) {
		if st, _, _ := c.state(d.now); st == "exited" || st == "created" {
			gone = append(gone, c.ID)
			d.v.drop(c)
		}
	}
	d.json(200, struct {
		ContainersDeleted []string
		SpaceReclaimed    int
	}{gone, len(gone) * 48128})
}

func (d *dockerReq) wait() {
	c := d.ctr()
	if c == nil {
		return
	}
	next := d.q.Get("condition") == "next-exit"
	removed := d.q.Get("condition") == "removed"
	d.stream(0)
	end := time.Now().Add(dockerStreamLimit)
	wasUp := false
	for time.Now().Before(end) {
		d.v.mu.Lock()
		now := d.s.now()
		st, code, _ := c.state(now)
		up := st == "running" || st == "paused"
		started := !c.Started.IsZero()
		d.v.mu.Unlock()
		wasUp = wasUp || up || (next || removed) && started && c.Started.After(d.now)
		if !up && st != "restarting" && (st == "exited" && (!next && !removed || wasUp)) {
			d.w.Write([]byte(fmt.Sprintf("{\"StatusCode\":%d}\n", code)))
			return
		}
		if !d.sleep(60 * time.Millisecond) {
			return
		}
	}
}

func (d *dockerReq) top() {
	c := d.ctr()
	if c == nil {
		return
	}
	d.v.mu.Lock()
	defer d.v.mu.Unlock()
	if !c.running(d.now) {
		d.fail(409, fmt.Sprintf("container %s is not running", c.ID))
		return
	}
	pid := d.s.store.id.pid(c.ID + c.Started.String())
	from, _ := c.since(d.now)
	stime := from.Format("15:04")
	if d.now.Sub(from) > 24*time.Hour {
		stime = from.Format("Jan02")
	}
	procs := c.Procs
	if len(procs) == 0 {
		procs = []string{strings.Join(c.argv(), " ")}
	}
	rows := [][]string{}
	for i, p := range procs {
		parent := pid - 23
		if i > 0 {
			parent = pid
		}
		rows = append(rows, []string{"root", strconv.Itoa(pid + i*11), strconv.Itoa(parent), "0", stime, "?", "00:00:00", p})
	}
	d.json(200, struct {
		Processes [][]string
		Titles    []string
	}{rows, []string{"UID", "PID", "PPID", "C", "STIME", "TTY", "TIME", "CMD"}})
}

func (d *dockerReq) stats() {
	c := d.ctr()
	if c == nil {
		return
	}
	once := d.q.Get("stream") != "" && !d.boolQ("stream")
	if once {
		if !d.boolQ("one-shot") && !d.sleep(time.Second) {
			return
		}
		d.v.mu.Lock()
		o := d.s.store.statsDoc(c, d.s.now())
		d.v.mu.Unlock()
		d.json(200, o)
		return
	}
	d.stream(0)
	for end := time.Now().Add(dockerStreamLimit); time.Now().Before(end); {
		d.v.mu.Lock()
		o := d.s.store.statsDoc(c, d.s.now())
		d.v.mu.Unlock()
		if _, err := d.w.Write(append(marshalJSON(o), '\n')); err != nil {
			return
		}
		d.flush()
		if !d.sleep(time.Second) {
			return
		}
	}
}

func (d *dockerReq) changes() {
	c := d.ctr()
	if c == nil {
		return
	}
	d.v.mu.Lock()
	defer d.v.mu.Unlock()
	type change struct {
		Path string
		Kind int
	}
	var out []change
	for _, m := range c.Mounts {
		out = append(out, change{m.Dest, 1})
	}
	if c.fs != nil {
		dirs := map[string]bool{}
		for p, f := range c.fs.over {
			k := 1
			if f.deleted {
				k = 2
			} else if c.fs.base[p] != nil {
				k = 0
			}
			out = append(out, change{p, k})
			if dir := path.Dir(p); dir != "/" && c.fs.over[dir] == nil && !dirs[dir] {
				dirs[dir] = true
				out = append(out, change{dir, 0})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	d.json(200, out)
}

/* ---------------- output streams ---------------- */

const dockerPiece = 32 << 10 // the daemon copies output through a buffer of this size

// output writes what a program printed, in pieces, so nothing big has to be
// built.
func output(w io.Writer, stream byte, b []byte, tty bool) bool {
	for len(b) > 0 {
		part := b[:min(len(b), dockerPiece)]
		b = b[len(part):]
		if tty {
			part = bytes.ReplaceAll(part, []byte("\n"), []byte("\r\n"))
		} else {
			part = dockerFrame(stream, part)
		}
		if _, err := w.Write(part); err != nil {
			return false
		}
	}
	return true
}

// segmentCost is what waiting output takes in memory, the piece on its way
// included.
func segmentCost(segs []simSegment) int64 {
	n, most := 0, 0
	for _, s := range segs {
		n += cap(s.Data) + 64
		most = max(most, len(s.Data))
	}
	return int64(n + 2*min(most, dockerPiece))
}

func dockerFrame(stream byte, b []byte) []byte {
	h := make([]byte, 8, 8+len(b))
	h[0] = stream
	binary.BigEndian.PutUint32(h[4:], uint32(len(b)))
	return append(h, b...)
}

// lineSegments returns the log of a container as timed segments.
func (c *dockerCtr) history() []simSegment {
	var out []simSegment
	for _, l := range c.Logs {
		st := byte(1)
		if l.Stream == "stderr" {
			st = 2
		}
		out = append(out, simSegment{At: l.At.Sub(c.Started.Time), Stream: st, Data: []byte(l.Text + "\n")})
	}
	if c.run != nil {
		out = append(out, c.run.Segments...)
	}
	return out
}

func (d *dockerReq) logs() {
	wantOut, wantErr := d.boolQ("stdout"), d.boolQ("stderr")
	if !wantOut && !wantErr {
		d.fail(400, "Bad parameters: you must choose at least one stream")
		return
	}
	c := d.ctr()
	if c == nil {
		return
	}
	d.v.mu.Lock()
	segs, start, tty := c.history(), c.Started.Time, c.tty
	d.v.mu.Unlock()
	ct := "application/vnd.docker.multiplexed-stream"
	if tty {
		ct = "application/vnd.docker.raw-stream"
	}
	if !apiLess(d.api, [2]int{1, 42}) {
		d.w.Header().Set("Content-Type", ct)
	}
	count := 0
	for _, s := range segs {
		count += 1 + bytes.Count(s.Data, []byte("\n"))
	}
	if !d.cover(segmentCost(segs) + int64(64*count)) {
		panic(http.ErrAbortHandler)
	}
	d.w.direct = true
	d.w.WriteHeader(200)
	type entry struct {
		at     time.Time
		stream byte
		line   []byte
	}
	var lines []entry
	for _, s := range segs {
		if s.Stream == 1 && !wantOut || s.Stream == 2 && !wantErr {
			continue
		}
		for _, l := range bytes.SplitAfter(s.Data, []byte("\n")) {
			if len(l) > 0 {
				lines = append(lines, entry{start.Add(s.At), s.Stream, l})
			}
		}
	}
	shown := 0
	for shown < len(lines) && !lines[shown].at.After(d.now) {
		shown++
	}
	from := 0
	if t := d.q.Get("tail"); t != "" && t != "all" {
		from = max(0, shown-max(0, smallInt(t)))
	}
	since := parseDockerTime(d.q.Get("since"))
	w := bufio.NewWriterSize(d.w, writeSize)
	write := func(e entry) bool {
		if e.at.Before(since) {
			return true
		}
		l := e.line
		if d.boolQ("timestamps") {
			l = append([]byte(e.at.UTC().Format("2006-01-02T15:04:05.000000000Z")+" "), l...)
		}
		if !tty {
			l = dockerFrame(e.stream, l)
		}
		_, err := w.Write(l)
		return err == nil
	}
	for i, e := range lines[from:shown] {
		if !write(e) {
			return
		}
		if i%256 == 0 {
			d.t.yield()
		}
	}
	if w.Flush() != nil {
		return
	}
	d.flush()
	if !d.boolQ("follow") {
		return
	}
	for end := time.Now().Add(dockerStreamLimit); time.Now().Before(end); {
		now := d.s.now()
		for shown < len(lines) && !lines[shown].at.After(now) {
			if !write(lines[shown]) || w.Flush() != nil {
				return
			}
			shown++
			d.flush()
		}
		d.v.mu.Lock()
		up := c.running(now)
		d.v.mu.Unlock()
		if !up || !d.sleep(200*time.Millisecond) {
			return
		}
	}
}

func parseDockerTime(s string) time.Time {
	if s == "" || s == "0" {
		return time.Time{}
	}
	if f, err := strconv.ParseFloat(s, 64); err == nil {
		return time.Unix(int64(f), 0)
	}
	t, _ := time.Parse(time.RFC3339Nano, s)
	return t
}

// hijack takes the connection over the way the daemon does for attach and exec.
// keep is what waits in memory to be sent.
func (d *dockerReq) hijack(tty bool, keep int64) (net.Conn, *bufio.Reader, bool) {
	upgrade := d.Header.Get("Upgrade") != ""
	d.body = nil
	if !d.cover(keep) {
		panic(http.ErrAbortHandler)
	}
	d.w.direct = true
	d.tc.mu.Lock()
	d.tc.files = true // a session is read bit by bit
	d.tc.mu.Unlock()
	conn, rw, err := http.NewResponseController(d.w).Hijack()
	if err != nil {
		return nil, nil, false
	}
	conn = &turnConn{conn, d.t}
	conn.SetDeadline(time.Now().Add(dockerStreamLimit))
	ct := "application/vnd.docker.raw-stream"
	var b bytes.Buffer
	if upgrade {
		if !tty && !apiLess(d.api, [2]int{1, 42}) {
			ct = "application/vnd.docker.multiplexed-stream"
		}
		fmt.Fprintf(&b, "HTTP/1.1 101 UPGRADED\r\nContent-Type: %s\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n", ct)
	} else {
		fmt.Fprintf(&b, "HTTP/1.1 200 OK\r\nContent-Type: %s\r\n", ct)
	}
	_ = d.w.Header().WriteSubset(&b, nil)
	b.WriteString("\r\n")
	if _, err := conn.Write(b.Bytes()); err != nil {
		conn.Close()
		return nil, nil, false
	}
	return conn, bufio.NewReader(turnReader{rw.Reader, d.t}), true
}

// play writes a result to the connection at the pace of its own clock. What has
// been written is given back piece by piece.
func (d *dockerReq) play(conn net.Conn, res simResult, start time.Time, tty bool, alive func() bool) {
	limit := time.Now().Add(dockerStreamLimit)
	until := func(at time.Duration) bool {
		for {
			left := start.Add(at).Sub(d.s.now())
			if left <= 0 {
				return true
			}
			if time.Now().After(limit) || !alive() || !d.t.sleep(min(left, 200*time.Millisecond)) {
				return false
			}
		}
	}
	segs := res.Segments
	res.Segments = nil
	for rest := segmentCost(segs); len(segs) > 0; {
		s := segs[0]
		segs[0] = simSegment{}
		segs = segs[1:]
		if !until(s.At) || !output(conn, s.Stream, s.Data, tty) {
			return
		}
		rest -= int64(cap(s.Data)) + 64
		d.cover(rest)
	}
	if res.Forever {
		until(dockerStreamLimit)
		return
	}
	until(res.Duration)
}

func (d *dockerReq) attach() {
	c := d.ctr()
	if c == nil {
		return
	}
	conn, r, ok := d.hijack(c.tty, 0)
	if !ok {
		return
	}
	defer conn.Close()
	// The client attaches first and starts the container afterwards.
	for i := 0; ; i++ {
		d.v.mu.Lock()
		started := !c.Started.IsZero() && c.stoppedAt.IsZero()
		d.v.mu.Unlock()
		if started {
			break
		}
		if i > 1200 || !d.t.sleep(50*time.Millisecond) {
			return
		}
	}
	if stdinShell(c) {
		var e *simEnv
		d.locked(func() { e = d.s.store.env(d.v, c, nil, "", "", d.s.now()) })
		code := d.interactive(conn, r, e, c.tty, "attach "+c.ID[:12])
		d.v.mu.Lock()
		c.stoppedAt, c.stopCode = d.s.now(), code
		if c.autoRm {
			d.v.drop(c)
		}
		d.v.mu.Unlock()
		return
	}
	d.v.mu.Lock()
	start := c.Started.Time
	res := simResult{Forever: true}
	if c.run != nil {
		res = *c.run
		res.Segments = slices.Clone(res.Segments) // the container keeps its own
	}
	d.v.mu.Unlock()
	if !d.cover(segmentCost(res.Segments)) {
		return
	}
	d.play(conn, res, start, c.tty, func() bool {
		d.v.mu.Lock()
		defer d.v.mu.Unlock()
		return c.stoppedAt.IsZero()
	})
	if c.autoRm {
		d.v.mu.Lock()
		if !c.running(d.s.now()) {
			d.v.drop(c)
		}
		d.v.mu.Unlock()
	}
}

// interactive answers a shell session line by line.
func (d *dockerReq) interactive(conn net.Conn, r *bufio.Reader, e *simEnv, tty bool, where string) int {
	out := func(stream byte, b []byte) bool { return output(conn, stream, b, tty) }
	prompt := func() []byte {
		if !tty {
			return nil
		}
		if e.flavor == "busybox" {
			return []byte(e.cwd + " # ")
		}
		return []byte("root@" + e.hostname + ":" + e.cwd + "# ")
	}
	if p := prompt(); p != nil && !out(1, p) {
		return 0
	}
	var line []byte
	limit := time.Now().Add(dockerStreamLimit)
	for n := 0; n < 500 && time.Now().Before(limit); {
		conn.SetDeadline(time.Now().Add(dockerIdle))
		b, err := r.ReadByte()
		if err != nil {
			if len(line) == 0 {
				return 0
			}
			b = '\n'
		}
		switch {
		case b == 4 && len(line) == 0 && tty:
			conn.Write([]byte("exit\r\n"))
			return e.last
		case b == 3 && tty:
			line = nil
			conn.Write(append([]byte("^C\r\n"), prompt()...))
			continue
		case (b == 127 || b == 8) && tty:
			if len(line) > 0 {
				line = line[:len(line)-1]
				conn.Write([]byte("\b \b"))
			}
			continue
		case b != '\n' && b != '\r':
			if len(line) < maxLineLength {
				line = append(line, b)
				if tty && b >= 32 {
					conn.Write([]byte{b})
				}
			}
			continue
		}
		if tty {
			conn.Write([]byte("\r\n"))
		}
		text := strings.TrimSpace(string(line))
		line = nil
		if text != "" {
			n++
			d.emit(event{Event: "command", Command: logText([]byte(text)), Data: where})
			last := e.last
			var res simResult
			d.locked(func() {
				e.start, e.clock, e.segs, e.exit = d.s.now(), 0, nil, false
				res, _ = e.runLine(text)
			})
			e.segs = nil
			if !d.cover(e.kept + segmentCost(res.Segments)) {
				return last
			}
			if res.Forever {
				// A foreground program that does not end: the terminal just waits.
				d.t.sleep(30 * time.Second)
				return 137
			}
			// Every time is counted from the start of the line.
			begin := time.Now()
			until := func(at time.Duration) bool {
				wait := min(at, 20*time.Second) - time.Since(begin)
				return wait <= 0 || d.t.sleep(wait)
			}
			there := true
			for _, s := range res.Segments {
				if there = there && until(s.At) && out(s.Stream, s.Data); !there {
					break
				}
			}
			if !there || !until(res.Duration) {
				// What was typed ahead is evidence, even if nobody waits for it.
				conn.SetReadDeadline(time.Now().Add(time.Second))
				if rest, _ := io.ReadAll(io.LimitReader(r, 4*maxLineLength)); len(bytes.TrimSpace(rest)) > 0 {
					d.emit(event{Event: "command", Command: logText(bytes.TrimSpace(rest)), Data: where + " (client left)"})
				}
				return last
			}
			d.cover(e.kept)
			if e.exit {
				return e.last
			}
		}
		if err != nil {
			return e.last
		}
		if p := prompt(); p != nil && !out(1, p) {
			return e.last
		}
	}
	return e.last
}

// trim keeps a session from collecting values: what does not fit any more is
// forgotten.
func (e *simEnv) trim() {
	n := 0
	for _, f := range e.funcs {
		n += f.bytes()
	}
	if n > simMaxKept {
		e.funcs, n = nil, 0
	}
	for k, v := range e.vars {
		n += len(k) + len(v) + 96
	}
	for k, v := range e.vars {
		if n <= simMaxKept {
			break
		}
		n -= len(k) + len(v) + 96
		delete(e.vars, k)
	}
	e.kept = int64(n)
}

// bytes is roughly what a parsed command takes in memory.
func (n *simNode) bytes() int {
	word := func(w simWord) int {
		s := 0
		for _, p := range w {
			s += len(p.text) + 32
		}
		return s
	}
	size := 160
	for _, w := range n.words {
		size += 24 + word(w)
	}
	for _, a := range n.assign {
		size += 64 + word(a.value)
	}
	for _, r := range n.redirs {
		size += 64 + word(r.target)
	}
	for _, k := range n.kids {
		size += 8 + k.bytes()
	}
	return size
}

// runLine walks one line of an interactive session and keeps the state.
func (e *simEnv) runLine(text string) (res simResult, ok bool) {
	io := simIO{out: &simOut{env: e, stream: 1}, err: &simOut{env: e, stream: 2}}
	forever := e.bounded(func() { e.last = e.script(text, io) })
	e.jump = 0
	e.trim()
	return simResult{Segments: e.segs, Duration: e.clock, Exit: e.last, Forever: forever}, true
}

/* ---------------- exec ---------------- */

func (d *dockerReq) createExec() {
	c := d.ctr()
	if c == nil {
		return
	}
	var req struct {
		User, WorkingDir                                         string
		Privileged, Tty, AttachStdin, AttachStdout, AttachStderr bool
		Env                                                      []string
		Cmd                                                      []string
	}
	if !d.decode(&req, false) {
		return
	}
	if len(req.Cmd) == 0 {
		d.fail(400, "No exec command specified")
		return
	}
	d.emit(event{Event: "command", Command: logText([]byte(strings.Join(req.Cmd, " "))), Data: "exec in " + d.nameOf(c) + " (" + c.Image + ")", Client: d.UserAgent()})
	d.v.mu.Lock()
	defer d.v.mu.Unlock()
	st, _, _ := c.state(d.now)
	if st == "paused" {
		d.fail(409, fmt.Sprintf("container %s is paused, unpause the container before exec", c.ID))
		return
	}
	if st != "running" {
		d.fail(409, fmt.Sprintf("container %s is not running", c.ID))
		return
	}
	if len(d.v.execs) >= dockerMaxExecs {
		for id, x := range d.v.execs {
			if x.started && d.now.After(x.until) {
				delete(d.v.execs, id)
			}
		}
	}
	if !d.room(int64(2*len(d.body) + 32*bytes.Count(d.body, []byte(",")))) {
		return
	}
	x := &dockerExec{id: newDockerID(), ctr: c, argv: req.Cmd, env: req.Env, user: req.User, workdir: req.WorkingDir, tty: req.Tty, stdin: req.AttachStdin, stdout: req.AttachStdout, stderr: req.AttachStderr, priv: req.Privileged}
	if len(d.v.execs) < 2*dockerMaxExecs {
		d.v.execs[x.id] = x
		if len(c.execs) < dockerMaxExecs {
			c.execs = append(c.execs, x.id)
		}
	}
	d.json(201, struct {
		ID string `json:"Id"`
	}{x.id})
}

func (d *dockerReq) exec() *dockerExec {
	d.v.mu.Lock()
	defer d.v.mu.Unlock()
	x := d.v.execs[d.m[1]]
	if x == nil {
		d.fail(404, "No such exec instance: "+d.m[1])
	}
	return x
}

func (d *dockerReq) inspectExec() {
	x := d.exec()
	if x == nil {
		return
	}
	d.v.mu.Lock()
	defer d.v.mu.Unlock()
	running := x.started && d.now.Before(x.until)
	exit := x.exit
	if running || !x.started {
		exit = nil
	}
	d.json(200, struct {
		ID            string
		Running       bool
		ExitCode      *int
		ProcessConfig struct {
			Tty        bool     `json:"tty"`
			Entrypoint string   `json:"entrypoint"`
			Arguments  []string `json:"arguments"`
			Privileged bool     `json:"privileged"`
			User       string   `json:"user,omitempty"`
		}
		OpenStdin   bool
		OpenStderr  bool
		OpenStdout  bool
		CanRemove   bool
		ContainerID string
		DetachKeys  string
		Pid         int
	}{ID: x.id, Running: running, ExitCode: exit, ProcessConfig: struct {
		Tty        bool     `json:"tty"`
		Entrypoint string   `json:"entrypoint"`
		Arguments  []string `json:"arguments"`
		Privileged bool     `json:"privileged"`
		User       string   `json:"user,omitempty"`
	}{x.tty, x.argv[0], append([]string{}, x.argv[1:]...), x.priv, x.user}, OpenStdin: x.stdin, OpenStderr: x.stderr, OpenStdout: x.stdout, ContainerID: x.ctr.ID, Pid: x.pid})
}

func (d *dockerReq) startExec() {
	var req struct{ Detach, Tty bool }
	if !d.decode(&req, false) {
		return
	}
	x := d.exec()
	if x == nil {
		return
	}
	again := false
	d.locked(func() { again, x.started = x.started, true })
	if again {
		if req.Detach {
			d.fail(409, fmt.Sprintf("exec command %s has already run", x.id))
			return
		}
		if conn, _, ok := d.hijack(req.Tty, 0); ok {
			conn.Write(dockerFrame(1, []byte("exec command "+x.id+" has already run\r\n")))
			conn.Close()
		}
		return
	}
	var e *simEnv
	var res simResult
	shell, found := false, true
	d.locked(func() {
		e = d.s.store.env(d.v, x.ctr, x.env, x.user, x.workdir, d.now)
		x.pid, e.pid = d.s.store.id.pid(x.id), ""
		shell = x.stdin && isShellName(x.argv[0]) && !hasShellScript(x.argv) && e.exists(x.argv[0])
		if shell {
			x.until = d.now.Add(dockerStreamLimit)
			return
		}
		res, found = e.runArgv(x.argv, nil)
		code := res.Exit
		x.exit = &code
		x.until = d.now.Add(res.Duration)
		if res.Forever {
			x.until = d.now.Add(365 * 24 * time.Hour)
		}
	})
	if !found {
		msg := fmt.Sprintf("OCI runtime exec failed: exec failed: unable to start container process: exec: \"%s\": %s: unknown", x.argv[0], execReason(x.argv[0]))
		if req.Detach {
			d.fail(400, msg)
			return
		}
		if conn, _, ok := d.hijack(req.Tty, 0); ok {
			b := []byte(msg + "\r\n")
			if !x.tty {
				b = dockerFrame(1, b)
			}
			conn.Write(b)
			conn.Close()
		}
		return
	}
	if req.Detach {
		d.empty(200)
		return
	}
	keep := res.Segments[:0:0]
	for _, s := range res.Segments {
		if s.Stream == 1 && x.stdout || s.Stream == 2 && (x.stderr || x.tty && x.stdout) {
			keep = append(keep, s)
		}
	}
	res.Segments = keep
	if !shell {
		e = nil // it still knows all of the output
	}
	conn, r, ok := d.hijack(req.Tty, segmentCost(keep))
	if !ok {
		return
	}
	defer conn.Close()
	if shell {
		code := d.interactive(conn, r, e, x.tty, "exec "+d.nameOf(x.ctr))
		d.v.mu.Lock()
		x.exit, x.until = &code, d.s.now()
		d.v.mu.Unlock()
		return
	}
	d.play(conn, res, d.now, x.tty, func() bool { return true })
}

/* ---------------- images ---------------- */

func (d *dockerReq) listImages() {
	f, ok := d.filters("dangling", "label", "before", "since", "reference", "until")
	if !ok {
		return
	}
	d.v.mu.Lock()
	defer d.v.mu.Unlock()
	out := []docImage{}
	for _, im := range d.v.imageDocs(d.boolQ("shared-size")) {
		if f["dangling"]["true"] || f["dangling"]["1"] {
			continue
		}
		if !f.match("reference", func(v string) bool {
			for _, t := range im.RepoTags {
				if m, _ := path.Match(v, t); m || refName(t) == v || t == v {
					return true
				}
				if m, _ := path.Match(v, refName(t)); m {
					return true
				}
			}
			return false
		}) || !f.match("label", labelMatch(im.Labels)) {
			continue
		}
		out = append(out, im)
	}
	d.json(200, out)
}

func (d *dockerReq) imageHistory() {
	im := d.image()
	if im == nil {
		return
	}
	type hist struct {
		Comment   string
		Created   int64
		CreatedBy string
		ID        string `json:"Id"`
		Size      int64
		Tags      []string
	}
	d.v.mu.Lock()
	defer d.v.mu.Unlock()
	if len(im.History) > 0 {
		out := []hist{}
		for i := len(im.History) - 1; i >= 0; i-- {
			h := im.History[i]
			out = append(out, hist{h.Comment, h.Created.Unix(), h.By, "<missing>", h.Size, nil})
		}
		out[0].ID, out[0].Tags = im.ID, d.v.tags(im)
		d.json(200, out)
		return
	}
	cmd, _ := json.Marshal(im.Cmd)
	out := []hist{{im.Comment, im.Created.Unix(), "CMD " + string(cmd), im.ID, 0, d.v.tags(im)}}
	rest := im.Size
	for i := len(im.Layers) - 1; i >= 0; i-- {
		size := im.Layers[i].Size * 5 / 2
		by := "RUN /bin/sh -c #(nop) # buildkit"
		if i == 0 {
			size, by = rest, "ADD rootfs.tar.xz / # buildkit"
		}
		rest -= min(rest, size)
		out = append(out, hist{im.Comment, im.Created.Unix(), by, "<missing>", size, nil})
	}
	d.json(200, out)
}

var dockerRepoRE = regexp.MustCompile(`^[a-z0-9]+(?:[._-]+[a-z0-9]+)*(?::[0-9]+)?(?:/[a-z0-9]+(?:[._-]+[a-z0-9]+)*)*$`)

const dockerMaxRepo = 255

var dockerTagRE = regexp.MustCompile(`^[\w][\w.-]{0,127}$`)

func (d *dockerReq) pull() {
	from, tag := d.q.Get("fromImage"), d.q.Get("tag")
	if from == "" && d.q.Get("fromSrc") != "" {
		d.noUpstream(d.q.Get("fromSrc"), "")
		return
	}
	if from == "" {
		d.fail(500, `Get "http:": http: no Host in request URL`)
		return
	}
	ref := from
	if tag != "" {
		if strings.HasPrefix(tag, "sha256:") {
			ref = refName(from) + "@" + tag
		} else {
			ref = from + ":" + tag
		}
	}
	name := refName(ref)
	if strings.ToLower(name) != name {
		if !strings.Contains(name, "/") {
			name = "library/" + name
		}
		d.fail(400, "invalid reference format: repository name ("+name+") must be lowercase")
		return
	}
	if len(name) > dockerMaxRepo || !dockerRepoRE.MatchString(name) || tag != "" && !strings.HasPrefix(tag, "sha256:") && !dockerTagRE.MatchString(tag) {
		d.fail(400, "invalid reference format")
		return
	}
	norm := normalizeRef(ref)
	im := d.s.store.id.imageByRef(norm)
	if im == nil {
		host := "registry-1.docker.io"
		if h, _, ok := strings.Cut(name, "/"); ok && strings.ContainsAny(h, ".:") && h != "docker.io" {
			host = h
		}
		d.noUpstream(host, "/v2/")
		return
	}
	full := refName(norm)
	if !strings.Contains(full, "/") {
		full = "library/" + full
	}
	id := norm[strings.LastIndexAny(norm, ":@")+1:]
	if strings.Contains(norm, "@") {
		id = im.Digest
	}
	d.v.mu.Lock()
	have := d.v.image(norm) == im
	d.v.mu.Unlock()
	type line struct {
		Status   string `json:"status"`
		Detail   any    `json:"progressDetail,omitempty"`
		Progress string `json:"progress,omitempty"`
		ID       string `json:"id,omitempty"`
	}
	none := struct{}{}
	if !d.sleep(350 * time.Millisecond) {
		return
	}
	d.stream(0)
	d.progress(line{Status: "Pulling from " + full, ID: id})
	if !have {
		for _, l := range im.Layers {
			d.progress(line{Status: "Pulling fs layer", Detail: none, ID: l.short()})
		}
		type detail struct {
			Current int64 `json:"current"`
			Total   int64 `json:"total"`
		}
		steps := func(status string, l dockerLayer, rate int64) bool {
			unit := max(l.Size/12, 540672)
			for cur := min(l.Size, 32768+l.Size%32768); ; cur = min(l.Size, cur+unit) {
				d.progress(line{Status: status, Detail: detail{cur, l.Size}, Progress: dockerBar(cur, l.Size), ID: l.short()})
				if cur == l.Size {
					return true
				}
				if !d.sleep(min(time.Duration(unit*int64(time.Second)/rate), 700*time.Millisecond)) {
					return false
				}
			}
		}
		for _, l := range im.Layers {
			if !steps("Downloading", l, 48<<20) {
				return
			}
			d.progress(line{Status: "Verifying Checksum", Detail: none, ID: l.short()})
			d.progress(line{Status: "Download complete", Detail: none, ID: l.short()})
		}
		for _, l := range im.Layers {
			if !steps("Extracting", l, 90<<20) {
				return
			}
			d.progress(line{Status: "Pull complete", Detail: none, ID: l.short()})
		}
	}
	d.progress(line{Status: "Digest: " + im.Digest})
	word := "Downloaded newer image for "
	if have {
		word = "Image is up to date for "
	}
	d.progress(line{Status: "Status: " + word + strings.TrimPrefix(norm, "library/")})
	d.v.mu.Lock()
	delete(d.v.tagsGone, norm)
	if !slices.Contains(d.v.images, im) {
		d.v.images = append(d.v.images, im)
	}
	d.v.mu.Unlock()
}

func (l dockerLayer) short() string {
	s := strings.TrimPrefix(l.Digest, "sha256:")
	return s[:min(12, len(s))]
}

func dockerBar(cur, total int64) string {
	pct := int(float64(cur) / float64(total) * 100 / 2)
	pct = min(pct, 50)
	bar := "[" + strings.Repeat("=", pct) + ">" + strings.Repeat(" ", 50-pct) + "] "
	h := func(n int64) string {
		f, units := float64(n), []string{"B", "kB", "MB", "GB"}
		i := 0
		for f >= 1000 && i < len(units)-1 {
			f /= 1000
			i++
		}
		return fmt.Sprintf("%.4g%s", f, units[i])
	}
	return bar + fmt.Sprintf(" %8v/%v", h(cur), h(total))[1:]
}

func (d *dockerReq) tagImage() {
	im := d.image()
	if im == nil {
		return
	}
	repo, tag := d.q.Get("repo"), d.q.Get("tag")
	if tag == "" {
		tag = "latest"
	}
	if len(repo) > dockerMaxRepo || !dockerRepoRE.MatchString(repo) || !dockerTagRE.MatchString(tag) {
		d.fail(400, "invalid reference format")
		return
	}
	d.v.mu.Lock()
	defer d.v.mu.Unlock()
	c := *im
	c.mine = true
	c.Tags = append(append([]string{}, im.Tags...), normalizeRef(repo+":"+tag))
	for i, x := range d.v.images {
		if x == im && len(c.Tags) < 40 {
			d.v.images[i] = &c
		}
	}
	d.empty(201)
}

func (d *dockerReq) push() {
	im := d.image()
	if im == nil {
		return
	}
	d.stream(0)
	name := refName(normalizeRef(d.m[1]))
	host := "registry-1.docker.io"
	if !strings.Contains(name, "/") {
		name = "library/" + name
	}
	d.progress(map[string]string{"status": "The push refers to repository [docker.io/" + name + "]"})
	msg := d.upstreamError(host, "/v2/")
	d.progress(jsonRaw(fmt.Sprintf(`{"errorDetail":{"message":%s},"error":%s}`, marshalJSON(msg), marshalJSON(msg))))
}

func (d *dockerReq) removeImage() {
	im := d.image()
	if im == nil {
		return
	}
	d.v.mu.Lock()
	defer d.v.mu.Unlock()
	short := strings.TrimPrefix(im.ID, "sha256:")[:12]
	for _, c := range d.v.ctrs {
		if c.image != im && c.image.ID != im.ID {
			continue
		}
		if c.running(d.now) {
			d.fail(409, fmt.Sprintf(`conflict: unable to remove repository reference "%s" (cannot be forced) - container %s is using its referenced image %s`, d.m[1], c.ID[:12], short))
			return
		}
		if !d.boolQ("force") {
			d.fail(409, fmt.Sprintf(`conflict: unable to remove repository reference "%s" (must force) - container %s is using its referenced image %s`, d.m[1], c.ID[:12], short))
			return
		}
	}
	out := []map[string]string{}
	for _, t := range d.v.tags(im) {
		out = append(out, map[string]string{"Untagged": t})
		d.v.tagsGone[t] = true
	}
	for _, g := range im.digests() {
		out = append(out, map[string]string{"Untagged": g})
	}
	out = append(out, map[string]string{"Deleted": im.ID})
	for i := len(im.Layers) - 1; i >= 0; i-- {
		out = append(out, map[string]string{"Deleted": im.Layers[i].DiffID})
	}
	d.v.images = slices.DeleteFunc(d.v.images, func(x *dockerImage) bool { return x == im })
	for _, t := range im.Tags {
		delete(d.v.tagsGone, t)
	}
	d.json(200, out)
}

func (d *dockerReq) commit() {
	ref := d.q.Get("container")
	d.v.mu.Lock()
	defer d.v.mu.Unlock()
	if ref == "" {
		d.fail(400, `invalid name or ID supplied: ""`)
		return
	}
	c := d.v.find(ref)
	if c == nil {
		d.fail(404, "No such container: "+ref)
		return
	}
	im := *c.image
	im.ID = "sha256:" + newDockerID()
	im.Digest, im.Created, im.Tags, im.mine = "", fileTime{d.now}, nil, true
	if repo := d.q.Get("repo"); len(repo) <= dockerMaxRepo && dockerRepoRE.MatchString(repo) {
		if t := d.q.Get("tag"); dockerTagRE.MatchString(t) {
			repo += ":" + t
		}
		im.Tags = []string{normalizeRef(repo)}
	}
	if len(d.v.images) < 80 {
		d.v.images = append(d.v.images, &im)
	}
	d.json(201, struct {
		ID string `json:"Id"`
	}{im.ID})
}

/* ---------------- networks, volumes, the rest ---------------- */

func (d *dockerReq) listNetworks() {
	f, ok := d.filters("dangling", "driver", "id", "label", "name", "scope", "type")
	if !ok {
		return
	}
	d.v.mu.Lock()
	defer d.v.mu.Unlock()
	out := []docNetwork{}
	for _, n := range d.v.nets {
		if f.match("name", func(v string) bool { return strings.Contains(n.Name, v) }) && f.match("driver", func(v string) bool { return v == n.Driver }) && f.match("id", func(v string) bool { return strings.HasPrefix(n.ID, v) }) && f.match("label", labelMatch(n.Labels)) {
			out = append(out, d.s.store.networkDoc(d.v, n, d.now, false))
		}
	}
	d.json(200, out)
}

func (d *dockerReq) inspectNetwork() {
	if n := d.net(d.m[1]); n != nil {
		d.v.mu.Lock()
		defer d.v.mu.Unlock()
		d.json(200, d.s.store.networkDoc(d.v, n, d.now, true))
	}
}

func (d *dockerReq) createNetwork() {
	var req struct {
		Name, Driver string
		Internal     bool
		Labels       map[string]string
		Options      map[string]string
	}
	if !d.decode(&req, true) {
		return
	}
	d.v.mu.Lock()
	defer d.v.mu.Unlock()
	if strings.TrimSpace(req.Name) == "" {
		d.fail(400, "network name cannot be empty")
		return
	}
	used := map[string]bool{}
	for _, n := range d.v.nets {
		if n.Name == req.Name {
			d.fail(409, "network with name "+req.Name+" already exists")
			return
		}
		used[n.Subnet] = true
	}
	if req.Driver == "" {
		req.Driver = "bridge"
	}
	if !d.room(int64(2*len(d.body) + 100*bytes.Count(d.body, []byte(",")))) {
		return
	}
	n := &dockerNet{mine: true, Name: req.Name, ID: newDockerID(), Created: fileTime{d.now}, Driver: req.Driver, Internal: req.Internal, Labels: req.Labels, Options: req.Options}
	for i := 18; i < 32; i++ {
		if s := fmt.Sprintf("172.%d.0.0/16", i); !used[s] {
			n.Subnet, n.Gateway = s, fmt.Sprintf("172.%d.0.1", i)
			break
		}
	}
	if n.Subnet == "" {
		d.fail(400, "all predefined address pools have been fully subnetted")
		return
	}
	d.v.nets = append(d.v.nets, n)
	d.json(201, struct {
		ID      string `json:"Id"`
		Warning string
	}{ID: n.ID})
}

func (d *dockerReq) removeNetwork() {
	n := d.net(d.m[1])
	if n == nil {
		return
	}
	d.v.mu.Lock()
	defer d.v.mu.Unlock()
	if n.Name == "bridge" || n.Name == "host" || n.Name == "none" {
		d.fail(403, n.Name+" is a pre-defined network and cannot be removed")
		return
	}
	for _, c := range d.v.ctrs {
		if d.v.network(c.netMode()) == n && c.running(d.now) {
			d.fail(403, fmt.Sprintf(`error while removing network: network %s has active endpoints (name:"%s" id:"%s")`, n.Name, c.Name, c.ID[:12]))
			return
		}
	}
	d.v.nets = slices.DeleteFunc(d.v.nets, func(x *dockerNet) bool { return x == n })
	d.empty(204)
}

func (d *dockerReq) listVolumes() {
	f, ok := d.filters("dangling", "driver", "label", "name")
	if !ok {
		return
	}
	d.v.mu.Lock()
	defer d.v.mu.Unlock()
	out := []docVolume{}
	for _, x := range d.v.vols {
		if f.match("name", func(v string) bool { return strings.Contains(x.Name, v) }) && f.match("label", labelMatch(x.Labels)) {
			out = append(out, x.doc())
		}
	}
	d.json(200, struct {
		Volumes  []docVolume
		Warnings []string
	}{out, nil})
}

func (d *dockerReq) createVolume() {
	var req struct {
		Name   string
		Labels map[string]string
	}
	if !d.decode(&req, false) {
		return
	}
	if req.Name == "" {
		req.Name = newDockerID()
	}
	d.v.mu.Lock()
	defer d.v.mu.Unlock()
	if len(req.Name) > 255 {
		d.fail(500, "mkdir /var/lib/docker/volumes/"+req.Name+": file name too long")
		return
	}
	if !d.room(int64(2*len(d.body) + 100*bytes.Count(d.body, []byte(",")))) {
		return
	}
	known := len(d.v.vols)
	x := d.v.addVolume(req.Name, d.now)
	if len(d.v.vols) > known { // one that exists stays as it is
		x.Labels = req.Labels
	}
	d.json(201, x.doc())
}

func (d *dockerReq) removeVolume() {
	d.v.mu.Lock()
	defer d.v.mu.Unlock()
	for i, x := range d.v.vols {
		if x.Name != d.m[1] {
			continue
		}
		for _, c := range d.v.ctrs {
			for _, m := range c.Mounts {
				if m.Type == "volume" && m.Name == x.Name {
					d.fail(409, fmt.Sprintf("remove %s: volume is in use - [%s]", x.Name, c.ID))
					return
				}
			}
		}
		d.v.vols = append(append([]*dockerVol{}, d.v.vols[:i]...), d.v.vols[i+1:]...)
		d.empty(204)
		return
	}
	d.fail(404, "get "+d.m[1]+": no such volume")
}

func (d *dockerReq) diskUsage() {
	d.v.mu.Lock()
	defer d.v.mu.Unlock()
	var layers int64
	for _, im := range d.v.images {
		layers += im.Size
	}
	ctrs := []docContainer{}
	for _, c := range d.v.ctrs {
		ctrs = append(ctrs, d.s.store.listDoc(d.v, c, d.now, true))
	}
	vols := []docVolume{}
	for _, x := range d.v.vols {
		doc := x.doc()
		doc.UsageData = &docUsage{Size: x.Size}
		for _, c := range d.v.ctrs {
			for _, m := range c.Mounts {
				if m.Name == x.Name {
					doc.UsageData.RefCount++
				}
			}
		}
		vols = append(vols, doc)
	}
	d.json(200, struct {
		LayersSize int64
		Images     []docImage
		Containers []docContainer
		Volumes    []docVolume
		BuildCache []string
	}{layers, d.v.imageDocs(true), ctrs, vols, []string{}})
}

func (d *dockerReq) eventStream() {
	d.stream(0)
	if u := d.q.Get("until"); u != "" {
		if t := parseDockerTime(u); !t.After(d.now) {
			return
		}
	}
	d.sleep(dockerStreamLimit)
}

func (d *dockerReq) auth() {
	var req struct {
		Username      string `json:"username"`
		Password      string `json:"password"`
		ServerAddress string `json:"serveraddress"`
	}
	if !d.decode(&req, true) {
		return
	}
	if req.Username != "" || req.Password != "" {
		d.emit(event{Event: "login", Username: req.Username, Password: req.Password, Data: "registry=" + req.ServerAddress})
	}
	host := strings.TrimPrefix(strings.TrimPrefix(req.ServerAddress, "https://"), "http://")
	host, _, _ = strings.Cut(host, "/")
	if host == "" || host == "index.docker.io" || host == "docker.io" {
		host = "registry-1.docker.io"
	}
	d.noUpstream(host, "/v2/")
}

/* ---------------- files a client sends or asks for ---------------- */

func (d *dockerReq) getArchive() {
	c := d.ctr()
	if c == nil {
		return
	}
	p := d.q.Get("path")
	if p == "" {
		d.fail(400, "Bad parameter: 'path' is empty")
		return
	}
	var e *simEnv
	var f *simFile
	var content []byte
	d.locked(func() {
		e = d.s.store.env(d.v, c, nil, "", "", d.now)
		if f = e.fs.stat(p); f != nil {
			content = f.content
			if b, ok := e.device(path.Clean(p)); ok {
				content = b
			}
		}
	})
	if f == nil {
		d.fail(404, fmt.Sprintf("Could not find the file %s in container %s", p, d.m[1]))
		return
	}
	mode := f.mode
	if f.dir {
		mode |= 1 << 31
	}
	at := f.mtime
	if at.IsZero() {
		at = e.fs.born
	}
	st := marshalJSON(struct {
		Name       string `json:"name"`
		Size       int64  `json:"size"`
		Mode       uint32 `json:"mode"`
		Mtime      string `json:"mtime"`
		LinkTarget string `json:"linkTarget"`
	}{path.Base(path.Clean(p)), int64(len(content)), mode, dockerTime(at), ""})
	d.w.Header().Set("X-Docker-Container-Path-Stat", base64.StdEncoding.EncodeToString(st))
	if d.Method == "HEAD" {
		d.empty(200)
		return
	}
	d.w.Header().Set("Content-Type", "application/x-tar")
	d.w.Write(oneFileTar(path.Base(path.Clean(p)), content, int64(f.mode), f.dir, at))
}

// receive reads the archive of a request. head picks the entries whose beginning
// is needed afterwards.
func (d *dockerReq) receive(head func(string) bool) ([]upload, error) {
	return d.s.uploads.tar(d.ip, turnReader{d.Body, d.t}, d.t, tarNeeds{head: head, hold: d.cover})
}

func (d *dockerReq) putArchive() {
	files, err := d.receive(func(string) bool { return true })
	c := d.ctr()
	where := d.q.Get("path")
	name := d.m[1]
	if c != nil {
		name = d.nameOf(c)
	}
	d.logUploads(files, "copy to "+name+":"+where)
	if c == nil {
		return
	}
	d.v.mu.Lock()
	defer d.v.mu.Unlock()
	e := d.s.store.env(d.v, c, nil, "", "", d.now)
	if f := e.fs.stat(where); f == nil {
		d.fail(404, fmt.Sprintf("Could not find the file %s in container %s", where, d.m[1]))
		return
	} else if !f.dir {
		d.fail(400, "extraction point is not a directory")
		return
	}
	for _, f := range files {
		_ = e.fs.put(path.Join(where, path.Clean("/"+f.name)), &simFile{content: f.head, size: f.size, mode: uint32(f.mode) & 0o7777, dir: f.dir, mtime: d.now})
	}
	if err != nil {
		d.fail(500, "Error processing tar file(exit status 1): unexpected EOF")
		return
	}
	d.empty(200)
}

func (d *dockerReq) logUploads(files []upload, where string) {
	for i, f := range files {
		if f.dir {
			continue
		}
		if i >= 64 {
			return
		}
		note := ""
		if !f.kept {
			note = ", not kept"
		}
		d.emit(event{Event: "file_upload", Command: "", Data: fmt.Sprintf("%s: %s (%d bytes%s)", where, f.name, f.size, note), Bytes: int(f.size), Shasum: f.sha256, Client: d.UserAgent()})
	}
}

func shortImageID(id string) string {
	id = strings.TrimPrefix(id, "sha256:")
	return id[:min(12, len(id))]
}

func (d *dockerReq) build() {
	want := d.q.Get("dockerfile")
	if want == "" {
		want = "Dockerfile"
	}
	wanted := func(name string) bool { return path.Clean("/"+name) == path.Clean("/"+want) }
	files, _ := d.receive(wanted)
	d.logUploads(files, "build context "+d.q.Get("t"))
	var text string
	for _, f := range files {
		if wanted(f.name) {
			text = string(f.head)
		}
	}
	files = nil
	if text == "" {
		d.fail(500, "Cannot locate specified Dockerfile: "+want)
		return
	}
	d.emit(event{Event: "command", Command: logText([]byte(text)), Data: "image build " + d.q.Get("t"), Client: d.UserAgent()})
	var steps []string
	for _, l := range strings.Split(strings.ReplaceAll(text, "\\\n", " "), "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
			steps = append(steps, l)
		}
	}
	own := int64(4*len(text) + 16*len(steps))
	d.stream(own)
	say := func(s string) { d.progress(map[string]string{"stream": s}) }
	stop := func(msg string, code int) {
		if code != 0 {
			d.progress(jsonRaw(fmt.Sprintf(`{"errorDetail":{"code":%d,"message":%s},"error":%s}`, code, marshalJSON(msg), marshalJSON(msg))))
			return
		}
		d.progress(jsonRaw(fmt.Sprintf(`{"errorDetail":{"message":%s},"error":%s}`, marshalJSON(msg), marshalJSON(msg))))
	}
	var im *dockerImage
	var last string // the image the newest step left behind
	for i, l := range steps {
		if i > 60 {
			break
		}
		say(fmt.Sprintf("Step %d/%d : %s", i+1, len(steps), l))
		say("\n")
		op, arg, _ := strings.Cut(l, " ")
		switch strings.ToUpper(op) {
		case "FROM":
			ref := strings.Fields(arg + " ")
			if len(ref) == 0 {
				stop("FROM requires either one or three arguments", 0)
				return
			}
			d.v.mu.Lock()
			im = d.v.image(ref[0])
			d.v.mu.Unlock()
			if im == nil {
				if im = d.s.store.id.imageByRef(ref[0]); im == nil {
					stop(d.upstreamError("registry-1.docker.io", "/v2/"), 0)
					return
				}
				if !d.sleep(4 * time.Second) {
					return
				}
			}
			last = im.ID
			say(" ---> " + shortImageID(last) + "\n")
			continue
		case "COPY", "ADD": // no container of its own
		case "RUN":
			if im == nil {
				stop("no build stage in current context", 0)
				return
			}
			c := &dockerCtr{ID: newDockerID(), image: im, Env: im.Env, Created: fileTime{d.now}, Cmd: []string{"sh", "-c", arg}}
			var res simResult
			d.locked(func() {
				e := d.s.store.env(d.v, c, nil, "", "", d.s.now())
				res, _ = e.runArgv(c.Cmd, nil)
				d.v.account() // the files of this step are gone again
			})
			say(" ---> Running in " + c.ID[:12] + "\n")
			if !d.sleep(min(res.Duration, 60*time.Second)) {
				return
			}
			if out := res.output(); len(out) > 0 {
				if !d.cover(own + int64(8*len(out))) {
					return
				}
				say(string(out))
				d.cover(own)
			}
			if res.Exit != 0 && !res.Forever {
				stop(fmt.Sprintf("The command '/bin/sh -c %s' returned a non-zero code: %d", arg, res.Exit), res.Exit)
				return
			}
			say(" ---> Removed intermediate container " + c.ID[:12] + "\n")
		default:
			c := newDockerID()[:12]
			say(" ---> Running in " + c + "\n")
			say(" ---> Removed intermediate container " + c + "\n")
		}
		last = "sha256:" + newDockerID()
		say(" ---> " + shortImageID(last) + "\n")
	}
	if im == nil {
		stop("no build stage in current context", 0)
		return
	}
	built := *im
	built.ID = last
	built.Digest, built.Created, built.Tags, built.mine = "", fileTime{d.now}, nil, true
	for _, t := range d.q["t"] {
		if len(t) <= dockerMaxRepo && len(built.Tags) < 16 && dockerRepoRE.MatchString(refName(t)) {
			built.Tags = append(built.Tags, normalizeRef(t))
		}
	}
	d.v.mu.Lock()
	if len(d.v.images) < 80 {
		d.v.images = append(d.v.images, &built)
	}
	d.v.mu.Unlock()
	d.progress(jsonRaw(`{"aux":{"ID":"` + built.ID + `"}}`))
	say("Successfully built " + shortImageID(built.ID) + "\n")
	for _, t := range built.Tags {
		say("Successfully tagged " + t + "\n")
	}
}

func (d *dockerReq) load() {
	files, _ := d.receive(func(name string) bool { return name == "manifest.json" })
	d.logUploads(files, "image load")
	d.stream(0)
	var tags []string
	for _, f := range files {
		if f.name == "manifest.json" {
			var m []struct{ RepoTags []string }
			_ = json.Unmarshal(f.head, &m)
			for _, x := range m {
				tags = append(tags, x.RepoTags...)
			}
		}
	}
	if len(tags) == 0 {
		msg := "open /var/lib/docker/tmp/docker-import-" + strconv.FormatInt(time.Now().UnixNano()%4000000000, 10) + "/repositories: no such file or directory"
		d.progress(jsonRaw(fmt.Sprintf(`{"errorDetail":{"message":%s},"error":%s}`, marshalJSON(msg), marshalJSON(msg))))
		return
	}
	for _, t := range tags[:min(len(tags), 8)] {
		if len(t) > dockerMaxRepo+129 {
			continue
		}
		im := &dockerImage{mine: true, ownBase: true, ID: "sha256:" + newDockerID(), Tags: []string{normalizeRef(t)}, Created: fileTime{d.now}, Size: 41 << 20, Layers: []dockerLayer{{Digest: "sha256:" + newDockerID(), DiffID: "sha256:" + newDockerID(), Size: 9 << 20}}, Cmd: []string{"/bin/sh"}, Family: "busybox", base: newSimBase(simRootDirs("busybox", false, fileTime{d.now}))}
		d.locked(func() {
			if d.v.account(); len(d.v.images) < 80 && d.v.size.fits(64<<10) {
				d.v.images = append(d.v.images, im)
			}
		})
		d.progress(map[string]string{"stream": "Loaded image: " + normalizeRef(t) + "\n"})
	}
}
