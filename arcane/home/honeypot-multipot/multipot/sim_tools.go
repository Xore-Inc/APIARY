package main

import (
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"hash"
	"path"
	"regexp"
	"regexp/syntax"
	"strconv"
	"strings"
	"time"
)

// Smaller tools that scripts lean on: checksums, find, sed, xargs, stat, du and
// the network listings.

var simZeros = make([]byte, 64<<10)

func simSum(kind string) simCmd {
	return func(e *simEnv, a []string, io simIO) int {
		_, files := simOpts(a, "")
		if len(files) == 0 {
			files = []string{"-"}
		}
		code := 0
		for _, f := range files {
			b, c := e.input(kind, []string{f}, io)
			if c != 0 {
				code = 1
				continue
			}
			var h hash.Hash
			switch kind {
			case "md5sum":
				h = md5.New()
			case "sha1sum":
				h = sha1.New()
			default:
				h = sha256.New()
			}
			h.Write(b)
			// A file the visitor padded with dd or truncate keeps only its size;
			// zeros are what it would hold.
			if n := e.fs.stat(e.abs(f)); f != "-" && n != nil && n.size > int64(len(b)) && n.size <= 16<<20 {
				if e.steps += int(n.size >> 11); e.steps > simMaxSteps {
					panic(errSimBudget)
				}
				for left := n.size - int64(len(b)); left > 0; left -= int64(len(simZeros)) {
					h.Write(simZeros[:min(left, int64(len(simZeros)))])
				}
			}
			io.out.printf("%x  %s\n", h.Sum(nil), f)
		}
		return code
	}
}

func simStat(e *simEnv, a []string, io simIO) int {
	f, files := simOpts(a, "c")
	for _, p := range files {
		n := e.fs.stat(e.abs(p))
		if n == nil {
			if e.gnu() {
				io.err.printf("stat: cannot statx '%s': No such file or directory\n", p)
			} else {
				io.err.printf("stat: can't stat '%s': No such file or directory\n", p)
			}
			return 1
		}
		size, kind, links := n.size, "regular file", 1
		if n.dir {
			size, kind, links = 4096, "directory", 2
		} else if size == 0 {
			kind = "regular empty file"
		}
		t := n.mtime
		if t.IsZero() {
			t = e.fs.born
		}
		ino := redisHash(e.abs(p)) % 9000000
		when := t.UTC().Format("2006-01-02 15:04:05.000000000 -0700")
		if format, ok := f['c']; ok {
			e.charge(strings.Count(format, "%") * (len(p) + 40))
			io.out.printf("%s\n", strings.NewReplacer("%s", strconv.FormatInt(size, 10), "%a", strconv.FormatUint(uint64(n.mode), 8), "%A", simModeString(n), "%U", "root", "%G", "root", "%u", "0", "%g", "0", "%n", p, "%Y", strconv.FormatInt(t.Unix(), 10), "%y", when, "%F", kind, "%i", strconv.FormatUint(ino, 10), "%h", strconv.Itoa(links)).Replace(format))
			continue
		}
		io.out.printf("  File: %s\n  Size: %-10d\tBlocks: %-10d IO Block: 4096   %s\nDevice: 801h/2049d\tInode: %-11d Links: %d\nAccess: (%04o/%s)  Uid: (    0/    root)   Gid: (    0/    root)\nAccess: %s\nModify: %s\nChange: %s\n", p, size, e.blocks(n)*2, kind, ino, links, n.mode, simModeString(n), when, when, when)
	}
	return 0
}

// walk visits a tree in name order and stops at a fixed number of entries.
func (e *simEnv) walk(shown, at string, left *int, f func(shown string, n *simFile)) {
	n := e.fs.stat(at)
	if n == nil || *left <= 0 {
		return
	}
	*left--
	e.step()
	f(shown, n)
	if !n.dir {
		return
	}
	for _, k := range e.fs.list(at) {
		e.walk(strings.TrimSuffix(shown, "/")+"/"+k, path.Join(at, k), left, f)
	}
}

func simFind(e *simEnv, a []string, io simIO) int {
	var roots []string
	i := 1
	for ; i < len(a) && !strings.HasPrefix(a[i], "-") && a[i] != "!" && a[i] != "("; i++ {
		roots = append(roots, a[i])
	}
	if len(roots) == 0 {
		roots = []string{"."}
	}
	var names []string
	var run []string
	kind, depth, remove := "", 1<<20, false
	for ; i < len(a); i++ {
		next := ""
		if i+1 < len(a) {
			next = a[i+1]
		}
		switch a[i] {
		case "-name", "-iname":
			names = append(names, next)
			i++
		case "-type":
			kind = next
			i++
		case "-maxdepth":
			depth = smallInt(next)
			i++
		case "-delete":
			remove = true
		case "-exec":
			for i++; i < len(a) && a[i] != ";" && a[i] != "+"; i++ {
				run = append(run, a[i])
			}
		case "-perm", "-user", "-group", "-size", "-mtime", "-mmin", "-path", "-newer", "-mindepth":
			i++
		}
	}
	code, left := 0, 4000
	for _, r := range roots {
		if e.fs.stat(e.abs(r)) == nil {
			if e.gnu() {
				io.err.printf("find: '%s': No such file or directory\n", r)
			} else {
				io.err.printf("find: %s: No such file or directory\n", r)
			}
			code = 1
			continue
		}
		var hits []string
		e.walk(r, e.abs(r), &left, func(p string, n *simFile) {
			if kind == "f" && n.dir || kind == "d" && !n.dir || kind != "" && kind != "f" && kind != "d" {
				return
			}
			if strings.Count(strings.TrimPrefix(p, strings.TrimSuffix(r, "/")), "/") > depth {
				return
			}
			ok := len(names) == 0
			for _, g := range names {
				ok = ok || e.match(g, path.Base(p))
			}
			if ok {
				hits = append(hits, p)
			}
		})
		for _, p := range hits {
			switch {
			case remove:
				_ = e.fs.put(e.abs(p), &simFile{deleted: true})
			case len(run) > 0:
				c := make([]string, len(run))
				for j, w := range run {
					e.charge(len(w) + strings.Count(w, "{}")*len(p))
					c[j] = strings.ReplaceAll(w, "{}", p)
				}
				if !e.exists(c[0]) {
					io.err.printf("find: '%s': No such file or directory\n", c[0])
					continue
				}
				e.command(c, io)
			default:
				io.out.printf("%s\n", p)
			}
		}
	}
	return code
}

// simRegexp turns a basic or extended pattern into a Go one.
func simRegexp(p string, extended, fold, fixed, word bool) *simPattern {
	switch {
	case fixed:
		p = regexp.QuoteMeta(p)
	case !extended:
		p = strings.NewReplacer(`\(`, "(", `\)`, ")", `\{`, "{", `\}`, "}", `\+`, "+", `\?`, "?", `\|`, "|", "(", `\(`, ")", `\)`, "{", `\{`, "}", `\}`, "+", `\+`, "?", `\?`, "|", `\|`).Replace(p)
	}
	if word {
		p = `\b(?:` + p + `)\b`
	}
	if fold {
		p = "(?i)" + p
	}
	if len(p) > 1024 {
		return nil
	}
	tree, err := syntax.Parse(p, syntax.Perl)
	if err != nil {
		return nil
	}
	size := simRegexpSize(tree)
	if size > simMaxRegexp {
		return nil
	}
	r, err := regexp.Compile(p)
	if err != nil {
		return nil
	}
	return &simPattern{r, size}
}

const simMaxRegexp = 2000

// simPattern knows how much work one character of input is for it.
type simPattern struct {
	*regexp.Regexp
	size int
}

// simRegexpSize estimates the program a pattern compiles to, with its
// repetitions written out.
func simRegexpSize(r *syntax.Regexp) int {
	n := 1 + len(r.Rune)/2
	for _, s := range r.Sub {
		n = min(n+simRegexpSize(s), simMaxRegexp+1)
	}
	if r.Op == syntax.OpRepeat {
		n *= max(r.Min, r.Max, 1)
	}
	return min(n, simMaxRegexp+1)
}

func (e *simEnv) found(re *simPattern, s string) bool {
	e.charge(re.size * len(s))
	return re.MatchString(s)
}

// replace is sed's s command. The length of the result is known before it is
// built, and the clock is read between two matches.
func (e *simEnv) replace(re *simPattern, s, to string, all bool) string {
	e.charge(re.size * len(s))
	refs := strings.Count(to, "$")
	if !all {
		m := re.FindStringSubmatchIndex(s)
		if m == nil {
			return s
		}
		e.charge(len(s) + len(to) + refs*len(s))
		return s[:m[0]] + string(re.ExpandString(nil, to, s, m)) + s[m[1]:]
	}
	re.ReplaceAllStringFunc(s, func(m string) string {
		if time.Now().After(e.until) {
			panic(errSimBudget)
		}
		e.charge(len(to) + refs*len(m))
		return ""
	})
	return re.ReplaceAllString(s, to)
}

var simSedRef = regexp.MustCompile(`\\(\d)`)

// simSed covers what droppers use: s///, line deletion, -n p, -i.
func simSed(e *simEnv, a []string, io simIO) int {
	var progs, files []string
	quiet, inPlace, extended := false, false, false
	for i := 1; i < len(a); i++ {
		switch w := a[i]; {
		case w == "-e" && i+1 < len(a):
			i++
			progs = append(progs, a[i])
		case strings.HasPrefix(w, "-i"):
			inPlace = true
		case strings.HasPrefix(w, "-") && len(w) > 1:
			quiet = quiet || strings.Contains(w, "n")
			extended = extended || strings.ContainsAny(w, "rE")
			inPlace = inPlace || strings.Contains(w, "i")
		case len(progs) == 0:
			progs = append(progs, w)
		default:
			files = append(files, w)
		}
	}
	if len(progs) == 0 {
		return 1
	}
	compile := func(s string) *simPattern {
		e.charge(32*len(s) + 4096)
		return simRegexp(s, extended, false, false, false)
	}
	type step struct {
		at         *simPattern
		line, last int
		cmd        byte
		re         *simPattern
		to         string
		all        bool
	}
	var steps []step
	for _, p := range strings.Split(strings.Join(progs, "\n"), "\n") {
		s := step{}
		p = strings.TrimSpace(p)
		if strings.HasPrefix(p, "/") {
			if j := strings.IndexByte(p[1:], '/'); j >= 0 {
				s.at = compile(p[1 : 1+j])
				p = p[j+2:]
			}
		} else {
			n := 0
			for n < len(p) && (p[n] >= '0' && p[n] <= '9' || p[n] == ',' || p[n] == '$') {
				n++
			}
			from, to, ranged := strings.Cut(p[:n], ",")
			s.line = smallInt(from)
			switch {
			case to == "$":
				s.last = 1 << 30
			case ranged:
				s.last = smallInt(to)
			case from == "$":
				s.line = -1
			}
			p = p[n:]
		}
		if p == "" {
			continue
		}
		s.cmd = p[0]
		if s.cmd == 's' {
			parts, cur := []string{}, strings.Builder{}
			for j := 2; j < len(p); j++ {
				if p[j] == '\\' && j+1 < len(p) {
					if p[j+1] != p[1] {
						cur.WriteByte('\\')
					}
					j++
					cur.WriteByte(p[j])
					continue
				}
				if p[j] == p[1] && len(parts) < 2 {
					parts = append(parts, cur.String())
					cur.Reset()
					continue
				}
				cur.WriteByte(p[j])
			}
			if len(parts) < 2 {
				io.err.printf("sed: -e expression #1, char %d: unterminated `s' command\n", len(p))
				return 1
			}
			s.re, s.all = compile(parts[0]), strings.Contains(cur.String(), "g")
			s.to = simSedRef.ReplaceAllString(strings.ReplaceAll(strings.ReplaceAll(parts[1], "$", "$$"), "&", "${0}"), "$${$1}")
			if s.re == nil {
				return 1
			}
		}
		steps = append(steps, s)
	}
	edit := func(src string) string {
		var b strings.Builder
		e.charge(len(src) + 32*strings.Count(src, "\n"))
		lines := strings.SplitAfter(src, "\n")
		if lines[len(lines)-1] == "" {
			lines = lines[:len(lines)-1]
		}
		for i, l := range lines {
			body := strings.TrimSuffix(l, "\n")
			end := l[len(body):]
			show := !quiet
			for _, s := range steps {
				e.charge(0)
				if s.at != nil && !e.found(s.at, body) {
					continue
				}
				if s.line > 0 && (i+1 < s.line || i+1 > max(s.line, s.last)) || s.line < 0 && i != len(lines)-1 {
					continue
				}
				switch s.cmd {
				case 's':
					body = e.replace(s.re, body, s.to, s.all)
				case 'd':
					show, body, end = false, "", ""
				case 'p':
					e.charge(len(body))
					b.WriteString(body + end)
				}
			}
			if show {
				b.WriteString(body + end)
			}
		}
		return b.String()
	}
	if inPlace {
		for _, f := range files {
			n := e.fs.stat(e.abs(f))
			if n == nil {
				io.err.printf("sed: can't read %s: No such file or directory\n", f)
				return 2
			}
			_ = e.fs.write(e.abs(f), []byte(edit(string(n.content))), false, 0, e.now())
		}
		return 0
	}
	in, code := e.input("sed", files, io)
	io.out.write([]byte(edit(string(in))))
	return code
}

func simXargs(e *simEnv, a []string, io simIO) int {
	i, each, repl := 1, 0, ""
	for ; i < len(a) && strings.HasPrefix(a[i], "-"); i++ {
		switch w := a[i]; {
		case w == "-n" || w == "-P" || w == "-I" || w == "-L":
			if i+1 < len(a) {
				i++
				switch w {
				case "-n", "-L":
					each = smallInt(a[i])
				case "-I":
					repl, each = a[i], 1
				}
			}
		case strings.HasPrefix(w, "-I"):
			repl, each = w[2:], 1
		case strings.HasPrefix(w, "-n"):
			each = smallInt(w[2:])
		}
	}
	base := a[i:]
	if len(base) == 0 {
		base = []string{"echo"}
	}
	e.charge(32 * len(io.in))
	words := strings.Fields(string(io.in))
	if len(words) == 0 && (!e.gnu() || strings.Contains(strings.Join(a[1:i], " "), "-r")) {
		return 0
	}
	if !e.exists(base[0]) {
		io.err.printf("xargs: %s: No such file or directory\n", base[0])
		return 127
	}
	if each <= 0 {
		each = max(1, len(words))
	}
	code := 0
	for first := true; first || len(words) > 0; first = false {
		n := min(each, len(words))
		e.charge(16 * (len(base) + n))
		c := append([]string(nil), base...)
		if repl != "" {
			with := strings.Join(words[:n], " ")
			for j := range c {
				e.charge(len(c[j]) + strings.Count(c[j], repl)*len(with))
				c[j] = strings.ReplaceAll(c[j], repl, with)
			}
		} else {
			c = append(c, words[:n]...)
		}
		words = words[n:]
		if e.command(c, simIO{out: io.out, err: io.err}) != 0 {
			code = 123
		}
	}
	return code
}

func simDu(e *simEnv, a []string, io simIO) int {
	f, files := simOpts(a, "d")
	if len(files) == 0 {
		files = []string{"."}
	}
	for _, p := range files {
		if e.fs.stat(e.abs(p)) == nil {
			e.cantOpen("du", p, io)
			return 1
		}
		var kb int64
		left := 20000
		e.walk(p, e.abs(p), &left, func(_ string, n *simFile) { kb += e.blocks(n) })
		if has(f, 'h') {
			io.out.printf("%s\t%s\n", strings.TrimSuffix(strings.ReplaceAll(simDecimal(float64(kb)*1024, 1024, "KMGT", ""), " ", ""), "B"), p)
		} else {
			io.out.printf("%d\t%s\n", kb, p)
		}
	}
	return 0
}

func simIfconfig(e *simEnv, _ []string, io simIO) int {
	if e.ip != "" {
		ip := strings.Split(e.ip, ".")
		var n [4]int
		for i := range ip {
			n[i%4] = smallInt(ip[i])
		}
		io.out.printf("eth0      Link encap:Ethernet  HWaddr 02:42:%02X:%02X:%02X:%02X  \n          inet addr:%s  Bcast:%s.%s.255.255  Mask:255.255.0.0\n          UP BROADCAST RUNNING MULTICAST  MTU:1500  Metric:1\n          RX packets:11 errors:0 dropped:0 overruns:0 frame:0\n          TX packets:3 errors:0 dropped:0 overruns:0 carrier:0\n          collisions:0 txqueuelen:0 \n          RX bytes:962 (962.0 B)  TX bytes:126 (126.0 B)\n\n", n[0], n[1], n[2], n[3], e.ip, ip[0], ip[1])
	}
	io.out.printf("lo        Link encap:Local Loopback  \n          inet addr:127.0.0.1  Mask:255.0.0.0\n          UP LOOPBACK RUNNING  MTU:65536  Metric:1\n          RX packets:0 errors:0 dropped:0 overruns:0 frame:0\n          TX packets:0 errors:0 dropped:0 overruns:0 carrier:0\n          collisions:0 txqueuelen:1000 \n          RX bytes:0 (0.0 B)  TX bytes:0 (0.0 B)\n\n")
	return 0
}

func init() {
	for name, f := range map[string]simCmd{
		"tar": simTar, "md5sum": simSum("md5sum"), "sha1sum": simSum("sha1sum"), "sha256sum": simSum("sha256sum"),
		"stat": simStat, "find": simFind, "sed": simSed, "xargs": simXargs, "du": simDu, "ifconfig": simIfconfig,
		"mktemp": func(e *simEnv, a []string, io simIO) int {
			f, _ := simOpts(a, "")
			p := "/tmp/tmp." + strconv.FormatUint(redisHash(e.hostname+strconv.Itoa(e.steps)), 36)[:6]
			_ = e.fs.put(p, &simFile{dir: has(f, 'd'), mode: map[bool]uint32{true: 0o700, false: 0o600}[has(f, 'd')], mtime: e.now()})
			io.out.printf("%s\n", p)
			return 0
		},
		"readlink": func(e *simEnv, a []string, io simIO) int {
			f, files := simOpts(a, "")
			if !has(f, 'f') || len(files) == 0 {
				return 1
			}
			io.out.printf("%s\n", e.abs(files[0]))
			return 0
		},
		"pidof": func(e *simEnv, a []string, io simIO) int {
			if e.procs == nil {
				return 1
			}
			for _, r := range e.procs(e.now()) {
				if w := strings.Fields(r[3]); len(a) > 1 && len(w) > 0 && path.Base(w[0]) == a[1] {
					io.out.printf("%s\n", r[0])
					return 0
				}
			}
			return 1
		},
		"tty": func(_ *simEnv, _ []string, io simIO) int {
			io.out.printf("not a tty\n")
			return 1
		},
		"netstat": func(e *simEnv, _ []string, io simIO) int {
			if e.gnu() {
				io.out.printf("Active Internet connections (only servers)\nProto Recv-Q Send-Q Local Address           Foreign Address         State      \n")
			} else {
				io.out.printf("Active Internet connections (only servers)\nProto Recv-Q Send-Q Local Address           Foreign Address         State       \n")
			}
			return 0
		},
		"ss": func(_ *simEnv, _ []string, io simIO) int {
			io.out.printf("Netid State  Recv-Q Send-Q Local Address:Port Peer Address:PortProcess\n")
			return 0
		},
		"expr": func(_ *simEnv, a []string, io simIO) int {
			if len(a) != 4 {
				return 2
			}
			x, y := smallInt(a[1]), smallInt(a[3])
			switch a[2] {
			case "+":
				x += y
			case "-":
				x -= y
			case "*":
				x *= y
			case "/", "%":
				if y == 0 {
					io.err.printf("expr: division by zero\n")
					return 2
				}
				if a[2] == "/" {
					x /= y
				} else {
					x %= y
				}
			default:
				return 2
			}
			io.out.printf("%d\n", x)
			return 0
		},
	} {
		simPrograms[name] = f
	}
}

func simTar(e *simEnv, a []string, io simIO) int {
	if len(a) < 2 {
		return 1
	}
	f, files := simOpts(append([]string{"tar", "-" + strings.TrimPrefix(a[1], "-")}, a[2:]...), "fC")
	name := f['f']
	if has(f, 'c') {
		var size int64 = 10240
		for _, p := range files {
			n := e.fs.stat(e.abs(p))
			if n == nil {
				io.err.printf("tar: %s: No such file or directory\n", p)
				return 1
			}
			size += n.size
			if strings.HasPrefix(p, "/") {
				if e.gnu() {
					io.err.printf("tar: Removing leading `/' from member names\n")
				} else {
					io.err.printf("tar: removing leading '/' from member names\n")
				}
			}
		}
		if name != "" && name != "-" {
			_ = e.fs.put(e.abs(name), &simFile{mode: 0o644, size: size, mtime: e.now()})
		}
		return 0
	}
	if name != "" && name != "-" && e.fs.stat(e.abs(name)) == nil {
		if e.gnu() {
			io.err.printf("tar: %s: Cannot open: No such file or directory\ntar: Error is not recoverable: exiting now\n", name)
			return 2
		}
		io.err.printf("tar: can't open '%s': No such file or directory\n", name)
		return 1
	}
	if e.gnu() {
		io.err.printf("tar: This does not look like a tar archive\ntar: Exiting with failure status due to previous errors\n")
		return 2
	}
	io.err.printf("tar: short read\n")
	return 1
}
