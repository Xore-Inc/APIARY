package main

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"net"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"
)

// simHost holds the machine facts commands can report.
type simHost struct {
	Hostname string   `json:"hostname"`
	Kernel   string   `json:"kernel"`
	KernelV  string   `json:"kernel_version"`
	Arch     string   `json:"arch"`
	NCPU     int      `json:"ncpu"`
	CPUModel string   `json:"cpu_model"`
	MemKB    int64    `json:"mem_kb"`
	DiskKB   int64    `json:"disk_kb"`
	BootedAt fileTime `json:"booted_at"`
}

type simEnv struct {
	flavor   string // busybox, dash, bash, android, none
	host     *simHost
	hostname string
	user     string
	uid      int
	groups   string
	fs       *simFS
	vars     map[string]string
	cwd      string
	bins     map[string]bool // extra programs the image ships
	say      map[string]string

	privileged bool
	procs      func(now time.Time) [][]string
	start      time.Time
	shell      string
	ip         string

	clock time.Duration
	steps int
	bytes int
	work  int       // characters handled, against simMaxWork
	ticks int       // since the clock was last read
	until time.Time // end of the run in real time
	nest  int
	depth int
	kept  int64 // bytes an interactive session keeps between two lines
	last  int
	exit  bool
	jump  byte // break, continue or return on its way out
	args  []string
	funcs map[string]*simNode
	pid   string
	segs  []simSegment
}

type simOut struct {
	env    *simEnv
	stream byte
	buf    *bytes.Buffer // set: collect instead of printing
	null   bool
}

func (o *simOut) write(b []byte) {
	o.env.charge(len(b))
	if o.null || len(b) == 0 {
		return
	}
	if o.env.bytes+len(b) > simMaxOutput {
		b = b[:max(0, simMaxOutput-o.env.bytes)]
	}
	o.env.bytes += len(b)
	if o.buf != nil {
		o.buf.Write(b)
		return
	}
	if n := len(o.env.segs); n > 0 && o.env.segs[n-1].Stream == o.stream && o.env.segs[n-1].At == o.env.clock {
		o.env.segs[n-1].Data = append(o.env.segs[n-1].Data, b...)
		return
	}
	if len(o.env.segs) >= simMaxPieces {
		return
	}
	o.env.segs = append(o.env.segs, simSegment{At: o.env.clock, Stream: o.stream, Data: append([]byte(nil), b...)})
}

func (o *simOut) printf(f string, a ...any) { o.write([]byte(fmt.Sprintf(f, a...))) }

type simIO struct {
	in       []byte
	rd       *simReader // set inside loops and groups
	out, err *simOut
}

// charge counts work: every character a program reads, builds or prints costs
// one, and every call a little more. A run that needs more than any real script
// just ends, and so does one that takes too long on the machine underneath.
func (e *simEnv) charge(n int) {
	if e.work += max(n, 0) + 48; e.work > simMaxWork {
		panic(errSimBudget)
	}
	if e.ticks++; e.ticks&63 == 0 && !e.until.IsZero() && time.Now().After(e.until) {
		panic(errSimBudget)
	}
}

func (e *simEnv) step() {
	if e.steps++; e.steps > simMaxSteps {
		panic(errSimBudget)
	}
	e.charge(0)
}

func (e *simEnv) match(pattern, key string) bool {
	left := redisMatchWork
	ok := redisMatchIn(pattern, key, &left)
	e.charge((redisMatchWork - left) / 4)
	return ok
}

// simRunning keeps the machine free for the other protocols: two command lines
// are worked out at a time, the next one waits for a moment.
var simRunning = make(chan struct{}, 2)

// bounded runs f within the limits of one command line. It reports whether f
// ended on something that never ends.
func (e *simEnv) bounded(f func()) (forever bool) {
	simRunning <- struct{}{}
	defer func() { <-simRunning }()
	e.steps, e.bytes, e.work, e.ticks, e.nest, e.depth = 0, 0, 0, 0, 0, 0
	e.until = time.Now().Add(simMaxTime)
	defer func() {
		if r := recover(); r != nil {
			if r != errSimForever && r != errSimBudget {
				panic(r)
			}
			forever = r == errSimForever
		}
	}()
	f()
	return false
}

func (e *simEnv) now() time.Time { return e.start.Add(e.clock) }

// runArgv models "exec argv". found is false when the program does not exist in
// this file system, which the caller reports the way the container runtime does.
func (e *simEnv) runArgv(argv []string, stdin []byte) (res simResult, found bool) {
	if len(argv) == 0 {
		return simResult{}, true
	}
	if !e.exists(argv[0]) {
		return simResult{Exit: 127}, false
	}
	io := simIO{in: stdin, out: &simOut{env: e, stream: 1}, err: &simOut{env: e, stream: 2}}
	code := 0
	forever := e.bounded(func() { code = e.command(argv, io) })
	return simResult{Segments: e.segs, Duration: e.clock, Exit: code, Forever: forever}, true
}

func (e *simEnv) script(src string, io simIO) int {
	e.charge(16 * len(src))
	n, err := simParse(src)
	switch err {
	case nil:
		return e.run(n, io)
	case errSimSyntax:
		io.err.printf("%s: syntax error: unterminated quoted string\n", e.shellName())
		return 2
	default:
		panic(err)
	}
}

func (e *simEnv) shellName() string {
	if e.shell != "" {
		return e.shell
	}
	return "sh"
}

func (e *simEnv) run(n *simNode, io simIO) int {
	if e.nest++; e.nest > simMaxNest {
		panic(errSimBudget)
	}
	code := e.runNode(n, io)
	e.nest--
	return code
}

func (e *simEnv) runNode(n *simNode, io simIO) int {
	e.step()
	switch n.kind {
	case "seq":
		for _, k := range n.kids {
			if e.jumped() {
				break
			}
			e.last = e.run(k, io)
		}
		return e.last
	case "and":
		if c := e.run(n.kids[0], io); c != 0 || e.jumped() {
			return c
		}
		return e.run(n.kids[1], io)
	case "or":
		if c := e.run(n.kids[0], io); c == 0 || e.jumped() {
			return c
		}
		return e.run(n.kids[1], io)
	case "not":
		if e.run(n.kids[0], io) == 0 {
			return 1
		}
		return 0
	case "bg":
		// Its output still reaches the terminal; its run time does not count.
		clock, exit := e.clock, e.exit
		func() {
			defer func() {
				if r := recover(); r != nil && r != errSimForever {
					panic(r)
				}
			}()
			e.run(n.kids[0], io)
		}()
		e.clock, e.exit = clock, exit
		return 0
	case "group":
		sub, ok := e.redirect(n.redirs, io)
		if !ok {
			return 1
		}
		if sub.io.rd == nil {
			sub.io.rd = &simReader{left: sub.io.in}
		}
		code := e.run(n.kids[0], sub.io)
		sub.done()
		return code
	case "pipe":
		in := io.in
		code := 0
		for i, k := range n.kids {
			step := simIO{in: in, out: io.out, err: io.err}
			var buf bytes.Buffer
			if i < len(n.kids)-1 {
				step.out = &simOut{env: e, buf: &buf}
			}
			exit := e.exit
			code = e.run(k, step)
			e.exit = exit
			in = buf.Bytes()
		}
		return code
	case "if":
		sub, ok := e.redirect(n.redirs, io)
		if !ok {
			return 1
		}
		defer sub.done()
		if e.run(n.kids[0], sub.io) == 0 {
			return e.run(n.kids[1], sub.io)
		}
		if len(n.kids) > 2 {
			return e.run(n.kids[2], sub.io)
		}
		return 0
	case "for":
		sub, ok := e.redirect(n.redirs, io)
		if !ok {
			return 1
		}
		defer sub.done()
		code := 0
		for _, v := range e.expandAll(n.words, io) {
			e.vars[n.name] = v
			code = e.run(n.kids[0], sub.io)
			if e.stopLoop() {
				break
			}
		}
		return code
	case "while", "case", "func":
		sub, ok := e.redirect(n.redirs, io)
		if !ok {
			return 1
		}
		defer sub.done()
		return e.runLang(n, sub.io)
	}
	sub, ok := e.redirect(n.redirs, io)
	if !ok {
		return 1
	}
	defer sub.done()
	argv := e.expandAll(n.words, io)
	saved := map[string]*string{}
	for _, a := range n.assign {
		if len(argv) > 0 {
			if old, had := e.vars[a.name]; had {
				saved[a.name] = &old
			} else {
				saved[a.name] = nil
			}
		}
		e.vars[a.name] = strings.Join(e.expand(a.value, io, false), " ")
	}
	defer func() {
		for k, v := range saved {
			if v == nil {
				delete(e.vars, k)
			} else {
				e.vars[k] = *v
			}
		}
	}()
	if len(argv) == 0 {
		return 0
	}
	if f := e.funcs[argv[0]]; f != nil {
		return e.call(f, argv, sub.io)
	}
	if !e.exists(argv[0]) {
		e.notFound(argv[0], sub.io)
		return 127
	}
	return e.command(argv, sub.io)
}

func (e *simEnv) notFound(name string, io simIO) {
	reason := "not found"
	if strings.Contains(name, "/") && e.flavor != "busybox" && e.flavor != "dash" {
		reason = "No such file or directory"
	}
	flavor := e.flavor
	if flavor == "dash" && path.Base(e.shellName()) == "bash" {
		flavor = "bash"
	}
	switch flavor {
	case "dash":
		io.err.printf("%s: 1: %s: not found\n", e.shellName(), name)
	case "bash":
		if reason == "not found" {
			reason = "command not found"
		}
		io.err.printf("%s: line 1: %s: %s\n", e.shellName(), name, reason)
	case "android":
		io.err.printf("/system/bin/sh: %s: %s\n", name, reason)
	default:
		io.err.printf("%s: %s: not found\n", e.shellName(), name)
	}
}

type simSub struct {
	io   simIO
	done func()
}

func (e *simEnv) redirect(redirs []simRedir, io simIO) (simSub, bool) {
	type pending struct {
		path   string
		buf    *bytes.Buffer
		append bool
	}
	var files []pending
	for _, r := range redirs {
		target := strings.Join(e.expand(r.target, io, false), " ")
		if r.op == ">&" {
			switch {
			case target == "1" && r.fd == '2':
				io.err = io.out
			case target == "2" && r.fd == '1':
				io.out = io.err
			}
			continue
		}
		if r.op == "<<" || r.op == "<<<" {
			if r.op == "<<<" {
				target += "\n"
			}
			io.in, io.rd = []byte(target), nil
			continue
		}
		if r.fd == '0' {
			io.rd = nil
			if target == "/dev/null" {
				io.in = nil
				continue
			}
			f := e.fs.stat(e.abs(target))
			if f == nil || f.dir {
				io.err.printf("%s: can't open %s: no such file\n", e.shellName(), target)
				return simSub{}, false
			}
			io.in = f.content
			continue
		}
		o := &simOut{env: e}
		switch {
		case target == "/dev/null":
			o.null = true
		case strings.HasPrefix(target, "/dev/tcp/"), strings.HasPrefix(target, "/dev/udp/"):
			e.clock += 127 * time.Second
			io.err.printf("%s: connect: Connection timed out\n", e.shellName())
			return simSub{}, false
		case target == "/dev/stdout" || target == "/dev/stderr" || strings.HasPrefix(target, "/dev/"):
			o = io.out
		default:
			p := e.abs(target)
			if err := e.fs.write(p, nil, r.op == ">>", 0, e.now()); err != nil {
				reason := strings.ToLower(err.Error()[:1]) + err.Error()[1:]
				if err.Error() == "No such file or directory" {
					reason = "nonexistent directory"
				}
				io.err.printf("%s: can't create %s: %s\n", e.shellName(), target, reason)
				return simSub{}, false
			}
			o.buf = &bytes.Buffer{}
			files = append(files, pending{p, o.buf, r.op == ">>"})
		}
		switch r.fd {
		case '1':
			io.out = o
		case '2':
			io.err = o
		default:
			io.out, io.err = o, o
		}
	}
	return simSub{io: io, done: func() {
		for _, f := range files {
			_ = e.fs.write(f.path, f.buf.Bytes(), true, 0, e.now())
		}
	}}, true
}

func (e *simEnv) expandAll(words []simWord, io simIO) []string {
	var out []string
	for _, w := range words {
		out = append(out, e.expand(w, io, true)...)
	}
	return out
}

func (e *simEnv) expand(w simWord, io simIO, split bool) []string {
	var fields []string
	var cur strings.Builder
	next := func() {
		fields = append(fields, cur.String())
		cur.Reset()
	}
	has := false
	for i, p := range w {
		v := p.text
		switch p.kind {
		case 'v':
			v = e.param(p.text, io)
		case 'a':
			v = e.arith(p.text, io)
		case 'c':
			if e.depth++; e.depth > simMaxDepth {
				panic(errSimBudget)
			}
			var buf bytes.Buffer
			exit := e.exit
			e.script(p.text, simIO{in: io.in, out: &simOut{env: e, buf: &buf}, err: io.err})
			e.exit = exit
			e.depth--
			v = strings.TrimRight(buf.String(), "\n")
		case 'l':
			if i == 0 && !p.quoted && (v == "~" || strings.HasPrefix(v, "~/")) {
				v = e.vars["HOME"] + v[1:]
			}
		}
		if len(v) > simMaxFileSize {
			v = v[:simMaxFileSize]
		}
		e.charge(len(v))
		if p.quoted || p.kind == 'l' || !split {
			cur.WriteString(v)
			has = has || p.quoted || v != ""
			continue
		}
		parts := strings.Fields(v)
		if len(parts) == 0 {
			continue
		}
		e.charge(32 * len(parts))
		if has && strings.IndexAny(v[:1], " \t\n") == 0 {
			next()
		}
		for j, f := range parts {
			if j > 0 {
				next()
			}
			cur.WriteString(f)
			has = true
		}
	}
	if has || !split {
		next()
	}
	return fields
}

func (e *simEnv) variable(name string) string {
	switch name {
	case "?":
		return strconv.Itoa(e.last)
	case "$":
		if e.pid != "" {
			return e.pid
		}
		return "7"
	case "0":
		return e.shellName()
	case "#":
		return strconv.Itoa(len(e.args))
	case "@", "*":
		all := strings.Join(e.args, " ")
		e.charge(len(all))
		return all
	}
	if name != "" && name[0] >= '0' && name[0] <= '9' {
		if i := smallInt(name); i >= 1 && i <= len(e.args) {
			return e.args[i-1]
		}
		return ""
	}
	return e.vars[name]
}

func (e *simEnv) abs(p string) string {
	if !strings.HasPrefix(p, "/") {
		p = path.Join(e.cwd, p)
	}
	return path.Clean(p)
}

/* ---------------- programs ---------------- */

type simCmd func(e *simEnv, a []string, io simIO) int

var simBuiltins = map[string]bool{"echo": true, "printf": true, "cd": true, "exit": true, "export": true, "set": true, "unset": true, "test": true, "[": true, "true": true, "false": true, ":": true, "pwd": true, "command": true, "type": true, "umask": true, "trap": true, "wait": true, "exec": true, "eval": true, "read": true, "ulimit": true, "kill": true, "shift": true, "local": true, "return": true, "source": true, ".": true, "alias": true}

// Programs every image family ships, and those only some do.
var simCommon = strings.Fields("sh cat ls id whoami hostname uname mkdir rm cp mv touch chmod chown sleep env head tail grep wc tr sort uniq cut ps free df date uptime nproc which base64 nohup sync mount umount stat basename dirname readlink tee seq md5sum sha256sum true false echo printf test pwd kill expr tar gzip find sed awk xargs dd du ln rmdir mktemp chroot sha1sum id tty")

var simFamily = map[string][]string{
	"busybox": strings.Fields("wget nc vi ping ip ifconfig netstat route crond crontab setsid killall pidof top hostid nslookup telnet unzip bunzip2 passwd adduser su busybox"),
	"dash":    strings.Fields("bash setsid apt apt-get dpkg su nice lscpu"),
	"bash":    strings.Fields("bash setsid yum rpm python su nice curl"),
	"android": strings.Fields("getprop setprop pm am settings dumpsys logcat toybox netstat ip ifconfig busybox reboot su"),
}

// What a server installation has beyond the common programs.
var simHostBins = strings.Fields("curl wget crontab systemctl service docker ssh sshd ip ss useradd usermod passwd nc lscpu chattr lsattr")

func (e *simEnv) exists(name string) bool {
	if e.flavor == "none" {
		return e.bins[path.Base(name)]
	}
	if strings.Contains(name, "/") {
		p := e.abs(name)
		if f := e.fs.stat(p); f != nil {
			return !f.dir
		}
		dir := path.Dir(p)
		if dir != "/bin" && dir != "/usr/bin" && dir != "/sbin" && dir != "/usr/sbin" && dir != "/system/bin" && dir != "/system/xbin" {
			return false
		}
		name = path.Base(p)
	} else if simBuiltins[name] {
		return true
	}
	if e.bins[name] {
		return true
	}
	for _, c := range simCommon {
		if c == name {
			return true
		}
	}
	for _, c := range simFamily[e.flavor] {
		if c == name {
			return true
		}
	}
	return e.flavor == "busybox" && name == "apk" && e.fs.stat("/etc/alpine-release") != nil
}

func (e *simEnv) command(a []string, io simIO) int {
	e.step()
	size := 0
	for _, w := range a {
		size += len(w)
	}
	e.charge(size)
	name := path.Base(a[0])
	if (name == "busybox" || name == "toybox") && len(a) > 1 {
		a = a[1:]
		name = a[0]
		if !e.exists(name) {
			io.err.printf("%s: applet not found\n", name)
			return 127
		}
	}
	if len(e.say) > 0 && size < 1024 {
		if out, ok := e.say[strings.Join(append([]string{name}, a[1:]...), " ")]; ok {
			io.out.write([]byte(out))
			return 0
		}
	}
	if f, ok := simPrograms[name]; ok {
		return f(e, a, io)
	}
	if strings.Contains(a[0], "/") {
		// A file the visitor put here. It is data; only a shell script's text is
		// walked by the same model, anything else "runs" without output.
		if f := e.fs.stat(e.abs(a[0])); f != nil {
			if f.mode&0o111 == 0 {
				io.err.printf("%s: %s: Permission denied\n", e.shellName(), a[0])
				return 126
			}
			if bytes.HasPrefix(f.content, []byte("#!")) && int64(len(f.content)) == f.size {
				return e.nested(string(f.content), io)
			}
			if bytes.HasPrefix(f.content, []byte("\x7fELF")) {
				panic(errSimForever)
			}
		}
	}
	return 0
}

func (e *simEnv) nested(src string, io simIO) int {
	if e.depth++; e.depth > simMaxDepth {
		panic(errSimBudget)
	}
	e.last = 0
	code := 0
	if strings.TrimSpace(src) != "" {
		code = e.script(src, io)
	}
	e.exit = false
	e.depth--
	return code
}

var simPrograms map[string]simCmd

// opts splits short flags from operands. Flags in withArg take the next word.
func simOpts(a []string, withArg string) (map[byte]string, []string) {
	f := map[byte]string{}
	var rest []string
	for i := 1; i < len(a); i++ {
		s := a[i]
		if s == "--" {
			return f, append(rest, a[i+1:]...)
		}
		if len(s) < 2 || s[0] != '-' || strings.HasPrefix(s, "--") {
			if !strings.HasPrefix(s, "--") {
				rest = append(rest, s)
			}
			continue
		}
		for j := 1; j < len(s); j++ {
			c := s[j]
			if strings.IndexByte(withArg, c) >= 0 {
				if j+1 < len(s) {
					f[c] = s[j+1:]
				} else if i+1 < len(a) {
					i++
					f[c] = a[i]
				}
				break
			}
			f[c] = ""
		}
	}
	return f, rest
}

func has(f map[byte]string, c byte) bool { _, ok := f[c]; return ok }

func (e *simEnv) cantOpen(cmd, file string, io simIO) {
	if e.flavor == "busybox" {
		io.err.printf("%s: can't open '%s': No such file or directory\n", cmd, file)
		return
	}
	io.err.printf("%s: %s: No such file or directory\n", cmd, file)
}

// input returns the content of the operands, or stdin without any.
func (e *simEnv) input(cmd string, files []string, io simIO) ([]byte, int) {
	if len(files) == 0 {
		e.charge(len(io.in))
		return io.in, 0
	}
	var out []byte
	code := 0
	for _, f := range files {
		if f == "-" {
			e.charge(len(io.in))
			out = append(out, io.in...)
			continue
		}
		if b, ok := e.device(e.abs(f)); ok {
			e.charge(len(b))
			out = append(out, b...)
			continue
		}
		n := e.fs.stat(e.abs(f))
		switch {
		case n == nil:
			e.cantOpen(cmd, f, io)
			code = 1
		case n.dir:
			io.err.printf("%s: read error: Is a directory\n", cmd)
			code = 1
		default:
			e.charge(len(n.content))
			out = append(out, n.content...)
		}
	}
	// Reading a lot costs a share of the budget, so a loop over big files ends.
	if e.steps += len(out) >> 11; e.steps > simMaxSteps {
		panic(errSimBudget)
	}
	return out, code
}

// device answers the live files below /proc that depend on the clock.
func (e *simEnv) device(p string) ([]byte, bool) {
	if e.flavor != "none" {
		if fs, q := e.fs.resolve(p); fs != e.fs {
			p = q
		}
	}
	if text, ok := e.procFile(p); ok {
		return []byte(text), true
	}
	h := e.host
	up := e.now().Sub(h.BootedAt.Time)
	switch p {
	case "/proc/uptime":
		return []byte(fmt.Sprintf("%.2f %.2f\n", up.Seconds(), up.Seconds()*float64(h.NCPU)*0.93)), true
	case "/proc/loadavg":
		l := simLoad(h, e.now())
		return []byte(fmt.Sprintf("%.2f %.2f %.2f %d/%d %d\n", l[0], l[1], l[2], 1+int(l[0]), 380+int(e.now().Unix()/97%40), 20000+int(e.now().Unix()/3%9000))), true
	case "/proc/meminfo":
		m := simMem(h, e.now())
		return []byte(fmt.Sprintf("MemTotal:       %8d kB\nMemFree:        %8d kB\nMemAvailable:   %8d kB\nBuffers:        %8d kB\nCached:         %8d kB\nSwapCached:            0 kB\nSwapTotal:             0 kB\nSwapFree:              0 kB\n", h.MemKB, m[1], m[2], h.MemKB/90, m[3]-h.MemKB/90)), true
	case "/proc/cpuinfo":
		var b strings.Builder
		for i := 0; i < h.NCPU; i++ {
			fmt.Fprintf(&b, "processor\t: %d\nvendor_id\t: %s\nmodel name\t: %s\ncpu cores\t: %d\n\n", i, map[bool]string{true: "AuthenticAMD", false: "GenuineIntel"}[strings.HasPrefix(h.CPUModel, "AMD")], h.CPUModel, h.NCPU)
		}
		return []byte(b.String()), true
	case "/proc/version":
		return []byte(fmt.Sprintf("Linux version %s (buildd@lcy02-amd64-0%d) %s\n", h.Kernel, 10+len(h.Kernel)%80, h.KernelV)), true
	case "/dev/null", "/dev/urandom", "/dev/random", "/dev/zero":
		return nil, true
	}
	return nil, false
}

// simLoad and simMem move slowly with the clock, so two looks differ a little
// and a look tomorrow is not the same as today.
func simLoad(h *simHost, now time.Time) [3]float64 {
	var out [3]float64
	for i, w := range []int64{61, 307, 911} {
		t := now.Unix() / w
		mix := uint64(t)*0x9E3779B97F4A7C15 + uint64(h.BootedAt.Unix())
		mix ^= mix >> 29
		out[i] = float64(h.NCPU) * (0.03 + float64(mix%1000)/1000*0.12/float64(i+1))
	}
	return out
}

func simMem(h *simHost, now time.Time) [4]int64 {
	mix := uint64(now.Unix()/43)*0x9E3779B97F4A7C15 + uint64(h.MemKB)
	mix ^= mix >> 31
	j := int64(mix%1000) * h.MemKB / 40000
	used := h.MemKB*23/100 + j
	cached := h.MemKB*41/100 - j/2
	free := h.MemKB - used - cached
	return [4]int64{used, free, free + cached*9/10, cached}
}

func (e *simEnv) lines(b []byte) []string {
	s := strings.TrimSuffix(string(b), "\n")
	if s == "" && len(b) == 0 {
		return nil
	}
	e.charge(len(s) + 32*strings.Count(s, "\n"))
	return strings.Split(s, "\n")
}

// noRoute models a host without a way out: names do not resolve, addresses time
// out. Nothing is ever looked up or contacted.
func (e *simEnv) noRoute(rawURL string) (host string, isIP bool) {
	u := rawURL
	if _, rest, ok := strings.Cut(u, "://"); ok {
		u = rest
	}
	u, _, _ = strings.Cut(u, "/")
	if i := strings.LastIndexByte(u, '@'); i >= 0 {
		u = u[i+1:]
	}
	h, _, err := net.SplitHostPort(u)
	if err != nil {
		h = u
	}
	return h, net.ParseIP(h) != nil
}

func init() {
	quiet := func(code int) simCmd { return func(*simEnv, []string, simIO) int { return code } }
	wrap := func(skip string) simCmd {
		return func(e *simEnv, a []string, io simIO) int {
			i := 1
			for i < len(a) && (strings.HasPrefix(a[i], "-") || (skip == "env" && strings.Contains(a[i], "="))) {
				i++
			}
			if i >= len(a) {
				return 0
			}
			if !e.exists(a[i]) {
				io.err.printf("%s: can't execute '%s': No such file or directory\n", a[0], a[i])
				return 127
			}
			return e.command(a[i:], io)
		}
	}
	shell := func(e *simEnv, a []string, io simIO) int {
		for i := 1; i < len(a); i++ {
			if strings.HasPrefix(a[i], "-") && strings.HasSuffix(a[i], "c") {
				if i+1 >= len(a) {
					io.err.printf("%s: -c requires an argument\n", a[0])
					return 2
				}
				old := e.shell
				if e.flavor == "bash" || path.Base(a[0]) == "bash" {
					e.shell = path.Base(a[0])
				}
				args := e.args
				if len(a) > i+2 {
					e.shell, e.args = a[i+2], a[i+3:]
				}
				code := e.nested(a[i+1], io)
				e.shell, e.args = old, args
				return code
			}
			if !strings.HasPrefix(a[i], "-") {
				f := e.fs.stat(e.abs(a[i]))
				if f == nil {
					io.err.printf("%s: can't open '%s': No such file or directory\n", a[0], a[i])
					return 2
				}
				old, args := e.shell, e.args
				e.shell, e.args = a[i], a[i+1:]
				code := e.nested(string(f.content), io)
				e.shell, e.args = old, args
				return code
			}
		}
		return e.nested(string(io.in), io)
	}
	test := func(e *simEnv, a []string, io simIO) int {
		w := a[1:]
		if a[0] == "[" {
			if len(w) == 0 || w[len(w)-1] != "]" {
				io.err.printf("%s: [: missing ]\n", e.shellName())
				return 2
			}
			w = w[:len(w)-1]
		}
		not := false
		if len(w) > 0 && w[0] == "!" {
			not, w = true, w[1:]
		}
		ok := false
		switch len(w) {
		case 1:
			ok = w[0] != ""
		case 2:
			f := e.fs.stat(e.abs(w[1]))
			_, dev := e.device(e.abs(w[1]))
			switch w[0] {
			case "-n":
				ok = w[1] != ""
			case "-z":
				ok = w[1] == ""
			case "-d":
				ok = f != nil && f.dir
			case "-f":
				ok = f != nil && !f.dir || dev
			case "-s":
				ok = f != nil && f.size > 0 || dev
			case "-x":
				ok = f != nil && f.mode&0o111 != 0 || f == nil && strings.Contains(w[1], "/") && e.exists(w[1])
			case "-e", "-r", "-w":
				ok = f != nil || dev
			}
		case 3:
			x, _ := strconv.Atoi(w[0])
			y, _ := strconv.Atoi(w[2])
			switch w[1] {
			case "=", "==":
				ok = w[0] == w[2]
			case "!=":
				ok = w[0] != w[2]
			case "-eq":
				ok = x == y
			case "-ne":
				ok = x != y
			case "-gt":
				ok = x > y
			case "-ge":
				ok = x >= y
			case "-lt":
				ok = x < y
			case "-le":
				ok = x <= y
			}
		}
		if ok != not {
			return 0
		}
		return 1
	}
	pkg := func(e *simEnv, a []string, io simIO) int {
		e.clock += 11 * time.Second
		if path.Base(a[0]) == "apk" {
			v := "edge"
			if f := e.fs.stat("/etc/alpine-release"); f != nil {
				p := strings.SplitN(strings.TrimSpace(string(f.content)), ".", 3)
				if len(p) > 1 {
					v = "v" + p[0] + "." + p[1]
				}
			}
			for _, r := range []string{"main", "community"} {
				u := "https://dl-cdn.alpinelinux.org/alpine/" + v + "/" + r
				io.out.printf("fetch %s/x86_64/APKINDEX.tar.gz\n", u)
				io.err.printf("WARNING: updating and opening %s: temporary error (try again later)\n", u)
			}
			n := 0
			for _, w := range a[1:] {
				if !strings.HasPrefix(w, "-") && w != "add" && w != "update" {
					if n == 0 {
						io.err.printf("ERROR: unable to select packages:\n")
					}
					io.err.printf("  %s (no such package):\n    required by: world[%s]\n", w, w)
					n++
				}
			}
			if n == 0 {
				return 2
			}
			return n
		}
		return 0
	}
	simPrograms = map[string]simCmd{
		"sh": shell, "bash": shell, "ash": shell, "dash": shell,
		"true": quiet(0), "false": quiet(1), ":": quiet(0), "umask": quiet(0), "trap": quiet(0), "wait": quiet(0),
		"set": quiet(0), "ulimit": quiet(0), "sync": quiet(0), "alias": quiet(0), "umount": quiet(0),
		"nohup": wrap(""), "setsid": wrap(""), "nice": wrap(""), "env": func(e *simEnv, a []string, io simIO) int {
			if len(a) > 1 {
				return wrap("env")(e, a, io)
			}
			for _, k := range e.envList() {
				io.out.printf("%s\n", k)
			}
			return 0
		},
		"exec": func(e *simEnv, a []string, io simIO) int {
			if len(a) < 2 {
				return 0
			}
			if !e.exists(a[1]) {
				io.err.printf("%s: exec: %s: not found\n", e.shellName(), a[1])
				e.exit, e.last = true, 127
				return 127
			}
			e.last = e.command(a[1:], io)
			e.exit = true
			return e.last
		},
		"eval": func(e *simEnv, a []string, io simIO) int {
			return e.nested(strings.Join(a[1:], " "), io)
		},
		"exit": func(e *simEnv, a []string, io simIO) int {
			e.exit = true
			if len(a) > 1 {
				e.last = smallInt(a[1]) & 0xff
			}
			return e.last
		},
		"cd": func(e *simEnv, a []string, io simIO) int {
			d := e.vars["HOME"]
			if len(a) > 1 {
				d = a[1]
			}
			f := e.fs.stat(e.abs(d))
			if f == nil || !f.dir {
				switch {
				case path.Base(e.shellName()) == "bash":
					io.err.printf("%s: line 1: cd: %s: No such file or directory\n", e.shellName(), d)
				case e.flavor == "dash":
					io.err.printf("%s: 1: cd: can't cd to %s\n", e.shellName(), d)
				default:
					io.err.printf("%s: cd: line 0: can't cd to %s: No such file or directory\n", e.shellName(), d)
				}
				return 2
			}
			e.cwd = e.abs(d)
			return 0
		},
		"pwd": func(e *simEnv, a []string, io simIO) int { io.out.printf("%s\n", e.cwd); return 0 },
		"echo": func(e *simEnv, a []string, io simIO) int {
			a = a[1:]
			nl, esc := true, e.flavor == "dash"
			for len(a) > 0 && (a[0] == "-n" || a[0] == "-e" || a[0] == "-ne" || a[0] == "-en") {
				nl = nl && !strings.Contains(a[0], "n")
				esc = esc || strings.Contains(a[0], "e")
				a = a[1:]
			}
			s := strings.Join(a, " ")
			if esc {
				s = simUnescape(s)
			}
			if nl {
				s += "\n"
			}
			io.out.write([]byte(s))
			return 0
		},
		"printf": func(e *simEnv, a []string, io simIO) int {
			if len(a) < 2 {
				return 2
			}
			io.out.write([]byte(e.printf(a[1], a[2:])))
			return 0
		},
		"export": func(e *simEnv, a []string, io simIO) int {
			for _, w := range a[1:] {
				if k, v, ok := strings.Cut(w, "="); ok {
					e.vars[k] = v
				}
			}
			return 0
		},
		"unset": func(e *simEnv, a []string, io simIO) int {
			for _, w := range a[1:] {
				delete(e.vars, w)
			}
			return 0
		},
		"test": test, "[": test,
		"sleep": func(e *simEnv, a []string, io simIO) int {
			for _, w := range a[1:] {
				if w == "infinity" {
					panic(errSimForever)
				}
				unit := time.Second
				switch {
				case strings.HasSuffix(w, "m"):
					unit = time.Minute
				case strings.HasSuffix(w, "h"):
					unit = time.Hour
				case strings.HasSuffix(w, "d"):
					unit = 24 * time.Hour
				}
				f, _ := strconv.ParseFloat(strings.TrimRight(w, "smhd"), 64)
				if f > 0 && f < 1e7 {
					if f*float64(unit) > float64(366*24*time.Hour) {
						panic(errSimForever)
					}
					e.clock += time.Duration(f * float64(unit))
				}
				if e.clock > 366*24*time.Hour {
					panic(errSimForever)
				}
			}
			return 0
		},
		"cat": func(e *simEnv, a []string, io simIO) int {
			_, files := simOpts(a, "")
			b, code := e.input("cat", files, io)
			io.out.write(b)
			return code
		},
		"tee": func(e *simEnv, a []string, io simIO) int {
			f, files := simOpts(a, "")
			for _, p := range files {
				if err := e.fs.write(e.abs(p), io.in, has(f, 'a'), 0, e.now()); err != nil {
					io.err.printf("tee: %s: %s\n", p, err)
				}
			}
			io.out.write(io.in)
			return 0
		},
		"head": simHeadTail, "tail": simHeadTail,
		"grep": simGrep, "egrep": simGrep,
		"wc": func(e *simEnv, a []string, io simIO) int {
			f, files := simOpts(a, "")
			b, code := e.input("wc", files, io)
			n := []int{bytes.Count(b, []byte("\n")), len(bytes.Fields(b)), len(b)}
			name := ""
			if len(files) > 0 {
				name = " " + files[0]
			}
			switch {
			case has(f, 'l'):
				io.out.printf("%d%s\n", n[0], name)
			case has(f, 'w'):
				io.out.printf("%d%s\n", n[1], name)
			case has(f, 'c'):
				io.out.printf("%d%s\n", n[2], name)
			default:
				io.out.printf("%9d %9d %9d%s\n", n[0], n[1], n[2], name)
			}
			return code
		},
		"tr": func(e *simEnv, a []string, io simIO) int {
			f, w := simOpts(a, "")
			if len(w) == 0 {
				return 1
			}
			from := simTrSet(w[0])
			var to string
			if len(w) > 1 {
				to = simTrSet(w[1])
			}
			out := make([]byte, 0, len(io.in))
			for _, c := range io.in {
				i := strings.IndexByte(from, c)
				switch {
				case i < 0:
					out = append(out, c)
				case has(f, 'd') || to == "":
				case i < len(to):
					out = append(out, to[i])
				default:
					out = append(out, to[len(to)-1])
				}
			}
			io.out.write(out)
			return 0
		},
		"cut": func(e *simEnv, a []string, io simIO) int {
			f, files := simOpts(a, "dfc")
			b, code := e.input("cut", files, io)
			sep := "\t"
			if has(f, 'd') {
				sep = f['d']
			}
			for _, l := range e.lines(b) {
				e.charge(16 * len(l))
				p := strings.Split(l, sep)
				n := smallInt(f['f'])
				switch {
				case has(f, 'f') && len(p) == 1:
					io.out.printf("%s\n", l)
				case has(f, 'f') && n >= 1 && n <= len(p):
					io.out.printf("%s\n", p[n-1])
				default:
					io.out.printf("\n")
				}
			}
			return code
		},
		"sort": func(e *simEnv, a []string, io simIO) int {
			f, files := simOpts(a, "kt")
			b, code := e.input("sort", files, io)
			l := e.lines(b)
			sort.Strings(l)
			prev := ""
			for i, s := range l {
				if !has(f, 'u') || i == 0 || s != prev {
					io.out.printf("%s\n", s)
				}
				prev = s
			}
			return code
		},
		"uniq": func(e *simEnv, a []string, io simIO) int {
			prev := "\x00"
			for _, s := range e.lines(io.in) {
				if s != prev {
					io.out.printf("%s\n", s)
				}
				prev = s
			}
			return 0
		},
		"awk": simAwk,
		"base64": func(e *simEnv, a []string, io simIO) int {
			f, files := simOpts(a, "w")
			b, code := e.input("base64", files, io)
			if has(f, 'd') {
				d, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(string(b)), ""))
				io.out.write(d)
				if err != nil {
					io.err.printf("base64: truncated input\n")
					return 1
				}
				return code
			}
			io.out.printf("%s\n", base64.StdEncoding.EncodeToString(b))
			return code
		},
		"id": func(e *simEnv, a []string, io simIO) int {
			f, _ := simOpts(a, "")
			switch {
			case has(f, 'n'):
				io.out.printf("%s\n", e.user)
			case has(f, 'u'), has(f, 'g'):
				io.out.printf("%d\n", e.uid)
			default:
				io.out.printf("uid=%d(%s) gid=%d(%s) groups=%s\n", e.uid, e.user, e.uid, e.user, e.groups)
			}
			return 0
		},
		"whoami": func(e *simEnv, a []string, io simIO) int { io.out.printf("%s\n", e.user); return 0 },
		"hostname": func(e *simEnv, a []string, io simIO) int {
			f, _ := simOpts(a, "")
			if has(f, 'i') || has(f, 'I') {
				io.out.printf("%s\n", e.ip)
				return 0
			}
			io.out.printf("%s\n", e.hostname)
			return 0
		},
		"logcat": func(_ *simEnv, _ []string, io simIO) int {
			io.out.printf("--------- beginning of main\n--------- beginning of system\n")
			return 0
		},
		"uname": func(e *simEnv, a []string, io simIO) int {
			f, _ := simOpts(a, "")
			h := e.host
			os := "Linux"
			if e.flavor != "android" {
				os = "GNU/Linux"
				if e.flavor == "busybox" {
					os = "Linux"
				}
			}
			switch {
			case has(f, 'a'):
				if e.flavor == "android" {
					io.out.printf("Linux %s %s %s %s\n", e.hostname, h.Kernel, h.KernelV, h.Arch)
					return 0
				}
				io.out.printf("Linux %s %s %s %s %s\n", e.hostname, h.Kernel, h.KernelV, h.Arch, os)
			case has(f, 'r'):
				io.out.printf("%s\n", h.Kernel)
			case has(f, 'm'), has(f, 'p'):
				io.out.printf("%s\n", h.Arch)
			case has(f, 'n'):
				io.out.printf("%s\n", e.hostname)
			case has(f, 'v'):
				io.out.printf("%s\n", h.KernelV)
			case has(f, 'o'):
				io.out.printf("%s\n", os)
			default:
				io.out.printf("Linux\n")
			}
			return 0
		},
		"nproc": func(e *simEnv, a []string, io simIO) int { io.out.printf("%d\n", e.host.NCPU); return 0 },
		"uptime": func(e *simEnv, a []string, io simIO) int {
			up := e.now().Sub(e.host.BootedAt.Time)
			d := int(up.Hours()) / 24
			l := simLoad(e.host, e.now())
			io.out.printf(" %s up %d days, %2d:%02d,  0 users,  load average: %.2f, %.2f, %.2f\n", e.now().UTC().Format("15:04:05"), d, int(up.Hours())%24, int(up.Minutes())%60, l[0], l[1], l[2])
			return 0
		},
		"free": func(e *simEnv, a []string, io simIO) int {
			f, _ := simOpts(a, "")
			div := int64(1)
			if has(f, 'm') {
				div = 1024
			} else if has(f, 'g') {
				div = 1 << 20
			}
			m := simMem(e.host, e.now())
			if e.gnu() {
				io.out.printf("               total        used        free      shared  buff/cache   available\nMem:    %12d %11d %11d %11d %11d %11d\nSwap:   %12d %11d %11d\n", e.host.MemKB/div, m[0]/div, m[1]/div, e.host.MemKB/3000/div, m[3]/div, m[2]/div, 0, 0, 0)
				return 0
			}
			io.out.printf("              total        used        free      shared  buff/cache   available\nMem:    %11d %11d %11d %11d %11d %11d\nSwap:   %11d %11d %11d\n", e.host.MemKB/div, m[0]/div, m[1]/div, e.host.MemKB/3000/div, m[3]/div, m[2]/div, 0, 0, 0)
			return 0
		},
		"which": func(e *simEnv, a []string, io simIO) int {
			code := 0
			for _, w := range a[1:] {
				if !e.exists(w) || simBuiltins[w] && w != "echo" && w != "test" {
					code = 1
					continue
				}
				dir := "/usr/bin/"
				switch w {
				case "sh", "ls", "cat", "bash", "echo", "ps", "mkdir", "rm", "cp", "mv", "chmod", "chown", "hostname", "uname", "date", "sed", "grep", "sleep", "df", "dd", "ln", "touch", "tar", "gzip", "base64", "stat", "su", "pwd", "ping", "netstat", "kill", "mount", "umount", "mktemp", "rmdir", "true", "false", "sync", "vi", "busybox":
					dir = "/bin/"
				}
				if e.gnu() {
					dir = "/usr/bin/"
				}
				if e.flavor == "android" {
					dir = "/system/bin/"
				}
				io.out.printf("%s%s\n", dir, w)
			}
			return code
		},
		"command": func(e *simEnv, a []string, io simIO) int {
			if len(a) > 1 && (a[1] == "-v" || a[1] == "-V") {
				if len(a) < 3 || !e.exists(a[2]) {
					return 127
				}
				if simBuiltins[a[2]] {
					io.out.printf("%s\n", a[2])
					return 0
				}
				return e.command([]string{"which", a[2]}, io)
			}
			if len(a) > 1 {
				if !e.exists(a[1]) {
					e.notFound(a[1], io)
					return 127
				}
				return e.command(a[1:], io)
			}
			return 0
		},
		"type": func(e *simEnv, a []string, io simIO) int {
			for _, w := range a[1:] {
				if !e.exists(w) {
					io.err.printf("%s: not found\n", w)
					return 127
				}
				switch {
				case simBuiltins[w]:
					io.out.printf("%s is a shell builtin\n", w)
				case e.gnu():
					io.out.printf("%s is /usr/bin/%s\n", w, w)
				default:
					io.out.printf("%s is /bin/%s\n", w, w)
				}
			}
			return 0
		},
		"ls": simLs, "date": simDate, "dd": simDD, "df": simDf, "ps": simPs, "mount": simMountCmd, "lscpu": simLscpu,
		"mkdir": func(e *simEnv, a []string, io simIO) int {
			f, dirs := simOpts(a, "m")
			code := 0
			for _, d := range dirs {
				p := e.abs(d)
				e.charge(len(p))
				if n := e.fs.stat(p); n != nil {
					if !has(f, 'p') {
						io.err.printf("mkdir: can't create directory '%s': File exists\n", d)
						code = 1
					}
					continue
				}
				if parent := e.fs.stat(path.Dir(p)); parent == nil && !has(f, 'p') {
					io.err.printf("mkdir: can't create directory '%s': No such file or directory\n", d)
					code = 1
					continue
				}
				var missing []string
				for q := p; q != "/" && len(missing) <= simMaxFiles && e.fs.stat(q) == nil; q = path.Dir(q) {
					missing = append(missing, q)
				}
				for _, q := range missing {
					if err := e.fs.put(q, &simFile{dir: true, mode: 0o755, mtime: e.now()}); err != nil {
						io.err.printf("mkdir: can't create directory '%s': %s\n", d, err)
						return 1
					}
				}
			}
			return code
		},
		"rmdir": simRm, "rm": simRm,
		"touch": func(e *simEnv, a []string, io simIO) int {
			_, files := simOpts(a, "dr")
			for _, f := range files {
				if err := e.fs.write(e.abs(f), nil, true, 0, e.now()); err != nil {
					io.err.printf("touch: %s: %s\n", f, err)
					return 1
				}
			}
			return 0
		},
		"chmod": func(e *simEnv, a []string, io simIO) int {
			var w []string
			for _, s := range a[1:] {
				if s != "-R" && s != "-f" && s != "-v" {
					w = append(w, s)
				}
			}
			if len(w) < 2 {
				return 1
			}
			code := 0
			for _, p := range w[1:] {
				f := e.fs.stat(e.abs(p))
				if f == nil {
					io.err.printf("chmod: %s: No such file or directory\n", p)
					code = 1
					continue
				}
				c := *f
				if m, err := strconv.ParseUint(w[0], 8, 32); err == nil {
					c.mode = uint32(m) & 0o7777
				} else if strings.Contains(w[0], "+") && strings.Contains(w[0], "x") {
					c.mode |= 0o111
				}
				_ = e.fs.put(e.abs(p), &c)
			}
			return code
		},
		"chown": quiet(0),
		"cp":    simCopy, "mv": simCopy, "ln": quiet(0),
		"basename": func(e *simEnv, a []string, io simIO) int {
			if len(a) > 1 {
				io.out.printf("%s\n", path.Base(a[1]))
			}
			return 0
		},
		"dirname": func(e *simEnv, a []string, io simIO) int {
			if len(a) > 1 {
				io.out.printf("%s\n", path.Dir(a[1]))
			}
			return 0
		},
		"seq": func(e *simEnv, a []string, io simIO) int {
			lo, hi := 1, 0
			if len(a) == 2 {
				hi = smallInt(a[1])
			} else if len(a) > 2 {
				lo, hi = smallInt(a[1]), smallInt(a[2])
			}
			for i := lo; i <= hi && i-lo < 4096; i++ {
				io.out.printf("%d\n", i)
			}
			return 0
		},
		"crontab": func(e *simEnv, a []string, io simIO) int {
			file := "/var/spool/cron/crontabs/" + e.user
			if e.fs.stat("/etc/alpine-release") != nil {
				file = "/etc/crontabs/" + e.user
			}
			f, rest := simOpts(a, "u")
			old := e.fs.stat(file)
			switch {
			case has(f, 'l'):
				if old == nil {
					io.err.printf("no crontab for %s\n", e.user)
					return 1
				}
				io.out.write(old.content)
			case has(f, 'r'):
				if old == nil {
					io.err.printf("no crontab for %s\n", e.user)
					return 1
				}
				_ = e.fs.put(file, &simFile{deleted: true})
			case has(f, 'e'):
				return 1
			default:
				text := io.in
				if len(rest) > 0 && rest[0] != "-" {
					src := e.fs.stat(e.abs(rest[0]))
					if src == nil {
						io.err.printf("%s: No such file or directory\n", rest[0])
						return 1
					}
					text = src.content
				}
				if e.fs.write(file, text, false, 0o600, e.now()) != nil {
					return 1
				}
			}
			return 0
		},
		"systemctl": func(e *simEnv, a []string, io simIO) int {
			if len(a) > 1 {
				io.err.printf("Running in chroot, ignoring command '%s'\n", a[1])
			}
			return 0
		},
		"chroot": func(e *simEnv, a []string, io simIO) int {
			if len(a) < 2 {
				return 1
			}
			d := e.fs.stat(e.abs(a[1]))
			if d == nil || !d.dir {
				io.err.printf("chroot: can't change root directory to '%s': No such file or directory\n", a[1])
				return 1
			}
			argv := a[2:]
			if len(argv) == 0 {
				argv = []string{"/bin/sh"}
			}
			if e.depth++; e.depth > simMaxDepth {
				panic(errSimBudget)
			}
			defer func() { e.depth-- }()
			sub := *e
			root := e.abs(a[1])
			sub.fs = &simFS{base: map[string]*simFile{}, mounts: []simMount{{dst: "/", src: root, fs: e.fs}}, born: e.fs.born}
			sub.flavor, sub.cwd, sub.say, sub.groups = "dash", "/", nil, "0(root)"
			sub.bins = map[string]bool{}
			for _, b := range simHostBins {
				sub.bins[b] = true
			}
			if sub.fs.stat("/etc/os-release") == nil {
				sub.flavor, sub.bins, sub.say, sub.groups = e.flavor, e.bins, e.say, e.groups
			}
			if !sub.exists(argv[0]) {
				io.err.printf("chroot: can't execute '%s': No such file or directory\n", argv[0])
				return 127
			}
			swap := func(o *simOut) *simOut { c := *o; c.env = &sub; return &c }
			inner := simIO{in: io.in, out: swap(io.out), err: swap(io.err)}
			defer func() {
				e.segs, e.clock, e.steps, e.bytes, e.work, e.ticks = sub.segs, sub.clock, sub.steps, sub.bytes, sub.work, sub.ticks
			}()
			return sub.command(argv, inner)
		},
		"wget": func(e *simEnv, a []string, io simIO) int {
			f, urls := simOpts(a, "OTtUPo")
			if len(urls) == 0 {
				io.err.printf("BusyBox v1.36.1 multi-call binary.\n\nUsage: wget [-cqS] [--spider] [-O FILE] [-o LOGFILE] [--header STR]\n")
				return 1
			}
			host, ip := e.noRoute(urls[0])
			if !ip {
				e.clock += 10 * time.Second
				io.err.printf("wget: bad address '%s'\n", host)
				return 1
			}
			wait := 127 * time.Second
			if n := smallInt(f['T']); n > 0 && n < 900 {
				wait = time.Duration(n) * time.Second
			}
			if !has(f, 'q') {
				port := "80"
				if strings.HasPrefix(urls[0], "https") {
					port = "443"
				}
				if _, rest, ok := strings.Cut(urls[0], "://"); ok {
					if hp, _, _ := strings.Cut(rest, "/"); strings.Contains(hp, ":") {
						port = hp[strings.LastIndexByte(hp, ':')+1:]
					}
				}
				io.err.printf("Connecting to %s (%s:%s)\n", host, host, port)
			}
			e.clock += wait
			if has(f, 'T') {
				io.err.printf("wget: download timed out\n")
			} else {
				io.err.printf("wget: can't connect to remote host (%s): Operation timed out\n", host)
			}
			return 1
		},
		"curl": func(e *simEnv, a []string, io simIO) int {
			f, urls := simOpts(a, "omHAdXuxTe")
			if len(urls) == 0 {
				io.err.printf("curl: try 'curl --help' or 'curl --manual' for more information\n")
				return 2
			}
			host, ip := e.noRoute(urls[0])
			loud := !has(f, 's') || has(f, 'S')
			if !ip {
				e.clock += 10 * time.Second
				if loud {
					io.err.printf("curl: (6) Could not resolve host: %s\n", host)
				}
				return 6
			}
			wait := 130 * time.Second
			if n := smallInt(f['m']); n > 0 && n < 900 {
				wait = time.Duration(n) * time.Second
			}
			e.clock += wait
			if loud {
				io.err.printf("curl: (28) Connection timed out after %d milliseconds\n", wait.Milliseconds()+1)
			}
			return 28
		},
		"nc": func(e *simEnv, a []string, io simIO) int { e.clock += 127 * time.Second; return 1 },
		"ping": func(e *simEnv, a []string, io simIO) int {
			_, w := simOpts(a, "cwWi")
			if len(w) == 0 {
				return 1
			}
			host, ip := e.noRoute(w[0])
			if !ip {
				e.clock += 10 * time.Second
				io.err.printf("ping: bad address '%s'\n", host)
				return 1
			}
			io.out.printf("PING %s (%s): 56 data bytes\n", host, host)
			e.clock += 12 * time.Second
			io.out.printf("\n--- %s ping statistics ---\n3 packets transmitted, 0 packets received, 100%% packet loss\n", host)
			return 1
		},
		"apk": pkg, "apt": simApt, "apt-get": simApt,
		"kill": quiet(0), "killall": quiet(1),
		"ip": func(e *simEnv, a []string, io simIO) int {
			if len(a) > 1 && strings.HasPrefix(a[1], "a") {
				io.out.printf("1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN qlen 1000\n    inet 127.0.0.1/8 scope host lo\n       valid_lft forever preferred_lft forever\n")
				if e.ip != "" {
					io.out.printf("2: eth0@if%d: <BROADCAST,MULTICAST,UP,LOWER_UP,M-DOWN> mtu 1500 qdisc noqueue state UP \n    inet %s/16 brd %s.255.255 scope global eth0\n       valid_lft forever preferred_lft forever\n", 20+len(e.hostname), e.ip, strings.Join(strings.SplitN(e.ip, ".", 3)[:2], "."))
				}
			}
			return 0
		},
		"getprop": func(e *simEnv, a []string, io simIO) int {
			f := e.fs.stat("/system/build.prop")
			if f == nil {
				return 0
			}
			for _, l := range strings.Split(strings.TrimSpace(string(f.content)), "\n") {
				k, v, _ := strings.Cut(l, "=")
				if len(a) < 2 {
					io.out.printf("[%s]: [%s]\n", k, v)
				} else if a[1] == k {
					io.out.printf("%s\n", v)
					return 0
				}
			}
			if len(a) > 1 {
				io.out.printf("\n")
			}
			return 0
		},
		"su": func(e *simEnv, a []string, io simIO) int {
			for i, w := range a {
				if w == "-c" && i+1 < len(a) {
					return e.nested(a[i+1], io)
				}
			}
			return 0
		},
	}
}

func simUnescape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 >= len(s) {
			b.WriteByte(s[i])
			continue
		}
		i++
		switch s[i] {
		case 'n':
			b.WriteByte('\n')
		case 't':
			b.WriteByte('\t')
		case 'r':
			b.WriteByte('\r')
		case 'e':
			b.WriteByte(27)
		case '\\':
			b.WriteByte('\\')
		case 'x':
			n := i + 1
			for n < len(s) && n < i+3 && strings.IndexByte("0123456789abcdefABCDEF", s[n]) >= 0 {
				n++
			}
			v, _ := strconv.ParseUint(s[i+1:n], 16, 8)
			b.WriteByte(byte(v))
			i = n - 1
		case '0', '1', '2', '3':
			n, v := i, byte(0) // more than 0377 wraps, as in the shell
			for n < len(s) && n < i+4 && s[n] >= '0' && s[n] <= '7' {
				v = v*8 + s[n] - '0'
				n++
			}
			b.WriteByte(v)
			i = n - 1
		default:
			b.WriteByte('\\')
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

func (e *simEnv) printf(format string, args []string) string {
	e.charge(len(format))
	format = simUnescape(format)
	var b strings.Builder
	next := 0
	arg := func() string {
		if next < len(args) {
			next++
			return args[next-1]
		}
		return ""
	}
	for round := 0; round == 0 || next < len(args) && round < 64; round++ {
		before := next
		for i := 0; i < len(format); i++ {
			if b.Len() > simMaxOutput {
				return b.String()
			}
			if format[i] != '%' || i+1 >= len(format) {
				b.WriteByte(format[i])
				continue
			}
			i++
			from := i
			for i < len(format)-1 && strings.IndexByte("-+ #0123456789.", format[i]) >= 0 {
				i++
			}
			flags := format[from:i]
			if len(flags) > 6 {
				flags = ""
			}
			e.charge(0)
			wide, exact, _ := strings.Cut(flags, ".")
			if flags != "" && smallInt(strings.TrimLeft(wide, "-+ #0")) <= 4096 && smallInt(exact) <= 4096 {
				switch c := format[i]; c {
				case 's':
					fmt.Fprintf(&b, "%"+flags+"s", arg())
					continue
				case 'd', 'i', 'u':
					fmt.Fprintf(&b, "%"+flags+"d", smallInt(arg()))
					continue
				case 'x', 'X', 'o', 'c':
					fmt.Fprintf(&b, "%"+flags+string(c), smallInt(arg()))
					continue
				}
			}
			switch format[i] {
			case 'x', 'X', 'o':
				fmt.Fprintf(&b, "%"+string(format[i]), smallInt(arg()))
			case 'i', 'u':
				b.WriteString(strconv.Itoa(smallInt(arg())))
			case 'c':
				if v := arg(); v != "" {
					b.WriteByte(v[0])
				}
			case '%':
				b.WriteByte('%')
			case 's':
				b.WriteString(arg())
			case 'b':
				b.WriteString(simUnescape(arg()))
			case 'd':
				b.WriteString(strconv.Itoa(smallInt(arg())))
			default:
				b.WriteByte('%')
				b.WriteByte(format[i])
			}
		}
		if next == before {
			break
		}
	}
	return b.String()
}

func simTrSet(s string) string {
	s = simUnescape(s[:min(len(s), 4096)])
	for _, c := range [][2]string{{"[:space:]", " \t\n\r"}, {"[:upper:]", "ABCDEFGHIJKLMNOPQRSTUVWXYZ"}, {"[:lower:]", "abcdefghijklmnopqrstuvwxyz"}} {
		s = strings.ReplaceAll(s, c[0], c[1])
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if i+2 < len(s) && s[i+1] == '-' && s[i] < s[i+2] {
			for c := int(s[i]); c <= int(s[i+2]); c++ {
				b.WriteByte(byte(c))
			}
			i += 2
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func simHeadTail(e *simEnv, a []string, io simIO) int {
	n := 10
	var files []string
	bytesMode := false
	for i := 1; i < len(a); i++ {
		switch {
		case (a[i] == "-n" || a[i] == "-c") && i+1 < len(a):
			bytesMode = a[i] == "-c"
			i++
			n = max(0, smallInt(strings.TrimPrefix(a[i], "+")))
		case len(a[i]) > 1 && a[i][0] == '-' && a[i][1] >= '0' && a[i][1] <= '9':
			n = smallInt(a[i][1:])
		case strings.HasPrefix(a[i], "-n"):
			n = max(0, smallInt(a[i][2:]))
		case a[i] == "-f" || a[i] == "-F":
			panic(errSimForever)
		default:
			files = append(files, a[i])
		}
	}
	b, code := e.input(path.Base(a[0]), files, io)
	head := path.Base(a[0]) == "head"
	if bytesMode {
		n = min(n, len(b))
		if head {
			io.out.write(b[:n])
		} else {
			io.out.write(b[len(b)-n:])
		}
		return code
	}
	l := e.lines(b)
	n = min(n, len(l))
	if head {
		l = l[:n]
	} else {
		l = l[len(l)-n:]
	}
	for _, s := range l {
		io.out.printf("%s\n", s)
	}
	return code
}

// simGrep knows fixed strings, alternation and the anchors, which is what the
// usual "is this running / how much memory" checks need.
func simGrep(e *simEnv, a []string, io simIO) int {
	f, w := simOpts(a, "eAB")
	pat := f['e']
	if !has(f, 'e') {
		if len(w) == 0 {
			return 2
		}
		pat, w = w[0], w[1:]
	}
	b, code := e.input("grep", w, io)
	re := simRegexp(pat, path.Base(a[0]) == "egrep" || has(f, 'E') || has(f, 'P'), has(f, 'i'), has(f, 'F'), has(f, 'w'))
	match := func(l string) bool { return re != nil && e.found(re, l) }
	n := 0
	for _, l := range e.lines(b) {
		if match(l) == has(f, 'v') {
			continue
		}
		n++
		if !has(f, 'c') && !has(f, 'q') {
			io.out.printf("%s\n", l)
		}
	}
	if has(f, 'c') {
		io.out.printf("%d\n", n)
	}
	if n == 0 {
		return max(1, code)
	}
	return 0
}

// awkTerm joins the pieces of one expression: $1, $NF, NF, "text".
func (e *simEnv) awkTerm(x, line string, fields []string) string {
	if x == "" {
		return line
	}
	if strings.HasPrefix(x, "int($2/1024)") && len(fields) > 1 {
		return strconv.Itoa(smallInt(fields[1]) / 1024)
	}
	var b strings.Builder
	for x != "" {
		from := b.Len()
		switch {
		case x[0] == '"':
			end := strings.IndexByte(x[1:], '"')
			if end < 0 {
				return b.String()
			}
			b.WriteString(simUnescape(x[1 : 1+end]))
			x = x[end+2:]
		case strings.HasPrefix(x, "$NF"):
			if len(fields) > 0 {
				b.WriteString(fields[len(fields)-1])
			}
			x = x[3:]
		case strings.HasPrefix(x, "NF"):
			b.WriteString(strconv.Itoa(len(fields)))
			x = x[2:]
		case x[0] == '$':
			n := 1
			for n < len(x) && x[n] >= '0' && x[n] <= '9' {
				n++
			}
			if k := smallInt(x[1:n]); n > 1 && k == 0 {
				b.WriteString(line)
			} else if k >= 1 && k <= len(fields) {
				b.WriteString(fields[k-1])
			}
			x = x[n:]
		default:
			x = x[1:]
		}
		e.charge(b.Len() - from)
	}
	return b.String()
}

// simAwk models one form: [/pattern/] {print $N}.
func simAwk(e *simEnv, a []string, io simIO) int {
	f, w := simOpts(a, "Fv")
	if len(w) == 0 {
		return 1
	}
	prog := strings.TrimSpace(w[0])
	b, code := e.input("awk", w[1:], io)
	pat := ""
	if strings.HasPrefix(prog, "/") {
		if i := strings.IndexByte(prog[1:], '/'); i >= 0 {
			pat, prog = prog[1:1+i], strings.TrimSpace(prog[i+2:])
		}
	}
	prog = strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(prog, "{"), "}"))
	arg, ok := strings.CutPrefix(prog, "print")
	if !ok {
		return code
	}
	arg = strings.TrimSpace(strings.SplitN(arg, ";", 2)[0])
	terms := strings.Split(arg, ",")
	for _, l := range e.lines(b) {
		if pat != "" && !strings.Contains(l, strings.Trim(pat, "^$")) {
			continue
		}
		e.charge(16 * len(l))
		fields := strings.Fields(l)
		if has(f, 'F') {
			fields = strings.Split(l, f['F'])
		}
		var out []string
		for _, x := range terms {
			e.charge(len(x))
			out = append(out, e.awkTerm(strings.TrimSpace(x), l, fields))
		}
		io.out.printf("%s\n", strings.Join(out, " "))
	}
	return code
}

func simRm(e *simEnv, a []string, io simIO) int {
	f, files := simOpts(a, "")
	code := 0
	for _, p := range files {
		e.charge(len(p))
		n := e.fs.stat(e.abs(p))
		if n == nil {
			if !has(f, 'f') {
				io.err.printf("%s: can't remove '%s': No such file or directory\n", a[0], p)
				code = 1
			}
			continue
		}
		if n.dir && a[0] == "rm" && !has(f, 'r') && !has(f, 'R') {
			io.err.printf("rm: '%s' is a directory\n", p)
			code = 1
			continue
		}
		_ = e.fs.put(e.abs(p), &simFile{deleted: true})
	}
	return code
}

func simCopy(e *simEnv, a []string, io simIO) int {
	_, w := simOpts(a, "")
	if len(w) < 2 {
		io.err.printf("%s: missing file operand\n", a[0])
		return 1
	}
	dst := e.abs(w[len(w)-1])
	into := e.fs.stat(dst)
	code := 0
	for _, s := range w[:len(w)-1] {
		e.charge(len(s))
		n := e.fs.stat(e.abs(s))
		if n == nil {
			io.err.printf("%s: can't stat '%s': No such file or directory\n", a[0], s)
			code = 1
			continue
		}
		to := dst
		if into != nil && into.dir {
			to = path.Join(dst, path.Base(s))
		}
		if e.fs.stat(path.Dir(to)) == nil {
			io.err.printf("%s: can't create '%s': No such file or directory\n", a[0], w[len(w)-1])
			code = 1
			continue
		}
		c := *n
		c.mtime = e.now()
		if err := e.fs.put(to, &c); err != nil {
			io.err.printf("%s: write error: %s\n", a[0], err)
			return 1
		}
		if a[0] == "mv" {
			_ = e.fs.put(e.abs(s), &simFile{deleted: true})
		}
	}
	return code
}
