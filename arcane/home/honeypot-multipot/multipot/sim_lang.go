package main

import (
	"bytes"
	"strconv"
	"strings"
)

// Loops, functions, case, here-documents, parameter expansion and arithmetic.

const simMaxLoop = 1500

// simReader is standard input that "read" takes line by line inside a loop or a
// group.
type simReader struct{ left []byte }

func (r *simReader) line() (string, bool) {
	if len(r.left) == 0 {
		return "", false
	}
	l, rest, _ := bytes.Cut(r.left, []byte("\n"))
	r.left = rest
	return string(l), true
}

func (p *simParser) loop(until bool) (*simNode, error) {
	cond, err := p.list("do")
	if err != nil {
		return nil, err
	}
	if !p.accept("do") {
		return nil, errSimSyntax
	}
	body, err := p.list("done")
	if err != nil {
		return nil, err
	}
	if !p.accept("done") {
		return nil, errSimSyntax
	}
	n := &simNode{kind: "while", kids: []*simNode{cond, body}}
	if until {
		n.name = "until"
	}
	return p.withRedirs(n)
}

func (p *simParser) caseOf() (*simNode, error) {
	if p.pos >= len(p.toks) || p.op() != "" {
		return nil, errSimSyntax
	}
	n := &simNode{kind: "case", words: []simWord{p.toks[p.pos].word}}
	p.pos++
	skip := func() {
		for p.op() == ";" {
			p.pos++
		}
	}
	skip()
	if !p.accept("in") {
		return nil, errSimSyntax
	}
	for {
		skip()
		if p.accept("esac") {
			return p.withRedirs(n)
		}
		if p.op() == "(" {
			p.pos++
		}
		arm := &simNode{kind: "arm"}
		for p.pos < len(p.toks) && p.op() == "" {
			arm.words = append(arm.words, p.toks[p.pos].word)
			p.pos++
			if p.op() == "|" {
				p.pos++
			}
		}
		if p.op() != ")" || len(arm.words) == 0 {
			return nil, errSimSyntax
		}
		p.pos++
		body, err := p.list("esac")
		if err != nil {
			return nil, err
		}
		arm.kids = []*simNode{body}
		n.kids = append(n.kids, arm)
		if p.op() == ";;" {
			p.pos++
		} else if p.bare() != "esac" {
			return nil, errSimSyntax
		}
	}
}

func (p *simParser) function(name string) (*simNode, error) {
	for p.op() == ";" {
		p.pos++
	}
	body, err := p.command()
	if err != nil {
		return nil, err
	}
	return &simNode{kind: "func", name: name, kids: []*simNode{body}}, nil
}

// jumped reports whether control leaves the current list, and stopLoop whether
// it leaves the loop as well.
func (e *simEnv) jumped() bool { return e.exit || e.jump != 0 }

func (e *simEnv) stopLoop() bool {
	switch e.jump {
	case 'c':
		e.jump = 0
	case 'b':
		e.jump = 0
		return true
	}
	return e.jumped()
}

func (e *simEnv) runLang(n *simNode, io simIO) int {
	switch n.kind {
	case "func":
		if e.funcs == nil {
			e.funcs = map[string]*simNode{}
		}
		e.funcs[n.name] = n.kids[0]
		return 0
	case "case":
		subject := strings.Join(e.expand(n.words[0], io, false), " ")
		for _, arm := range n.kids {
			for _, w := range arm.words {
				if e.match(strings.Join(e.expand(w, io, false), " "), subject) {
					return e.run(arm.kids[0], io)
				}
			}
		}
		return 0
	}
	if io.rd == nil {
		io.rd = &simReader{left: io.in}
	}
	code := 0
	for i := 0; ; i++ {
		if i >= simMaxLoop {
			panic(errSimForever)
		}
		if (e.run(n.kids[0], io) == 0) == (n.name == "until") {
			return code
		}
		if e.jumped() {
			return code
		}
		code = e.run(n.kids[1], io)
		if e.stopLoop() {
			return code
		}
	}
}

func (e *simEnv) call(f *simNode, argv []string, io simIO) int {
	if e.depth++; e.depth > simMaxDepth {
		panic(errSimBudget)
	}
	old := e.args
	e.args = argv[1:]
	code := e.run(f, io)
	if e.jump == 'r' {
		e.jump = 0
		code = e.last
	}
	e.args = old
	e.depth--
	return code
}

// param expands what stands between the braces of ${...}.
func (e *simEnv) param(s string, io simIO) string {
	if s == "" {
		return ""
	}
	if s[0] == '#' && len(s) > 1 {
		return strconv.Itoa(len(e.variable(s[1:])))
	}
	n := 0
	for n < len(s) && (s[n] == '_' || s[n] >= 'a' && s[n] <= 'z' || s[n] >= 'A' && s[n] <= 'Z' || s[n] >= '0' && s[n] <= '9') {
		n++
	}
	if n == 0 && strings.IndexByte("?$!#@*", s[0]) >= 0 {
		n = 1
	}
	name, rest := s[:n], s[n:]
	v := e.variable(name)
	if rest == "" {
		return v
	}
	word := func(w string) string {
		if toks, err := simLex(`"` + strings.ReplaceAll(strings.Trim(w, `"'`), `"`, `\"`) + `"`); err == nil && len(toks) == 1 {
			return strings.Join(e.expand(toks[0].word, io, false), " ")
		}
		return w
	}
	op := rest[:1]
	if op == ":" && len(rest) > 1 {
		op, rest = rest[1:2], rest[1:]
		if v == "" || strings.Contains("+", op) {
			switch op {
			case "-":
				return word(rest[1:])
			case "=":
				v = word(rest[1:])
				e.vars[name] = v
				return v
			case "+":
				if v != "" {
					return word(rest[1:])
				}
				return ""
			}
		}
		if op[0] >= '0' && op[0] <= '9' {
			from, size, ok := strings.Cut(rest, ":")
			i := min(smallInt(from), len(v))
			v = v[i:]
			if ok {
				v = v[:min(max(0, smallInt(size)), len(v))]
			}
		}
		return v
	}
	_, set := e.vars[name]
	switch op {
	case "-":
		if !set {
			return word(rest[1:])
		}
	case "=":
		if !set {
			v = word(rest[1:])
			e.vars[name] = v
		}
	case "+":
		if set {
			return word(rest[1:])
		}
		return ""
	case "%", "#":
		pattern, long := rest[1:], strings.HasPrefix(rest[1:], op)
		if long {
			pattern = pattern[1:]
		}
		if len(v) > 4096 {
			return v
		}
		pattern = word(pattern)
		best := -1
		for i := 0; i <= len(v); i++ {
			cut := i
			if op == "%" {
				cut = len(v) - i
			}
			part := v[:cut]
			if op == "%" {
				part = v[cut:]
			}
			if e.match(pattern, part) {
				best = cut
				if !long {
					break
				}
			}
		}
		if best >= 0 {
			if op == "%" {
				return v[:best]
			}
			return v[best:]
		}
	case "/":
		from, to, _ := strings.Cut(strings.TrimPrefix(rest[1:], "/"), "/")
		count := 1
		if strings.HasPrefix(rest, "//") {
			count = -1
		}
		if from != "" {
			from, to = word(from), word(to)
			n := 0
			if from != "" {
				n = strings.Count(v, from)
			}
			if count > 0 {
				n = min(n, count)
			}
			if n > 0 {
				e.charge(len(v) + n*len(to))
				return strings.Replace(v, from, to, n)
			}
		}
	}
	return v
}

/* ---------------- arithmetic ---------------- */

type simMath struct {
	e     *simEnv
	s     string
	i     int
	depth int
	bad   bool
	zero  bool
}

var simMathOps = []struct {
	op    string
	level int
}{{"||", 1}, {"&&", 2}, {"==", 6}, {"!=", 6}, {"<<", 8}, {">>", 8}, {"<=", 7}, {">=", 7}, {"**", 11}, {"|", 3}, {"^", 4}, {"&", 5}, {"<", 7}, {">", 7}, {"+", 9}, {"-", 9}, {"*", 10}, {"/", 10}, {"%", 10}}

func (m *simMath) space() {
	for m.i < len(m.s) && (m.s[m.i] == ' ' || m.s[m.i] == '\t' || m.s[m.i] == '\n') {
		m.i++
	}
}

func (m *simMath) value() int64 {
	m.space()
	if m.depth++; m.depth > 200 || m.i >= len(m.s) {
		m.bad = true
		return 0
	}
	defer func() { m.depth-- }()
	switch c := m.s[m.i]; {
	case c == '(':
		m.i++
		v := m.expr(1)
		m.space()
		if m.i >= len(m.s) || m.s[m.i] != ')' {
			m.bad = true
			return 0
		}
		m.i++
		return v
	case c == '-':
		m.i++
		return -m.value()
	case c == '+':
		m.i++
		return m.value()
	case c == '~':
		m.i++
		return ^m.value()
	case c == '!':
		m.i++
		return simBool(m.value() == 0)
	case c >= '0' && c <= '9':
		j := m.i
		for j < len(m.s) && (m.s[j] >= '0' && m.s[j] <= '9' || m.s[j] >= 'a' && m.s[j] <= 'f' || m.s[j] >= 'A' && m.s[j] <= 'F' || m.s[j] == 'x' || m.s[j] == 'X') {
			j++
		}
		v, err := strconv.ParseInt(m.s[m.i:j], 0, 64)
		m.bad = m.bad || err != nil
		m.i = j
		return v
	case c == '_' || c == '$' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z':
		if c == '$' {
			m.i++
		}
		j := m.i
		for j < len(m.s) && (m.s[j] == '_' || m.s[j] >= 'a' && m.s[j] <= 'z' || m.s[j] >= 'A' && m.s[j] <= 'Z' || m.s[j] >= '0' && m.s[j] <= '9') {
			j++
		}
		name := m.s[m.i:j]
		m.i = j
		v, _ := strconv.ParseInt(strings.TrimSpace(m.e.variable(name)), 0, 64)
		m.space()
		rest := m.s[m.i:]
		set := func(n int64) { m.e.vars[name] = strconv.FormatInt(n, 10) }
		switch {
		case strings.HasPrefix(rest, "++"):
			m.i += 2
			set(v + 1)
		case strings.HasPrefix(rest, "--"):
			m.i += 2
			set(v - 1)
		case strings.HasPrefix(rest, "=") && !strings.HasPrefix(rest, "=="):
			m.i++
			v = m.expr(1)
			set(v)
		case strings.HasPrefix(rest, "+="), strings.HasPrefix(rest, "-="), strings.HasPrefix(rest, "*="):
			m.i += 2
			n := m.expr(1)
			switch rest[0] {
			case '+':
				v += n
			case '-':
				v -= n
			default:
				v *= n
			}
			set(v)
		}
		return v
	}
	m.bad = true
	return 0
}

func simBool(b bool) int64 {
	if b {
		return 1
	}
	return 0
}

func (m *simMath) expr(level int) int64 {
	x := m.value()
	for !m.bad {
		m.space()
		op, l := "", 0
		for _, o := range simMathOps {
			if strings.HasPrefix(m.s[m.i:], o.op) {
				op, l = o.op, o.level
				break
			}
		}
		if op == "" || l < level {
			break
		}
		m.i += len(op)
		y := m.expr(l + 1)
		switch op {
		case "||":
			x = simBool(x != 0 || y != 0)
		case "&&":
			x = simBool(x != 0 && y != 0)
		case "==":
			x = simBool(x == y)
		case "!=":
			x = simBool(x != y)
		case "<=":
			x = simBool(x <= y)
		case ">=":
			x = simBool(x >= y)
		case "<":
			x = simBool(x < y)
		case ">":
			x = simBool(x > y)
		case "<<":
			x <<= uint64(y) & 63
		case ">>":
			x >>= uint64(y) & 63
		case "|":
			x |= y
		case "^":
			x ^= y
		case "&":
			x &= y
		case "+":
			x += y
		case "-":
			x -= y
		case "*":
			x *= y
		case "**":
			r := int64(1)
			for n := min(max(y, 0), 64); n > 0; n-- {
				r *= x
			}
			x = r
		default:
			if y == 0 {
				m.zero, m.bad = true, true
				return 0
			}
			if op == "/" {
				x /= y
			} else {
				x %= y
			}
		}
	}
	return x
}

func (e *simEnv) arith(s string, io simIO) string {
	if strings.TrimSpace(s) == "" {
		return "0"
	}
	if e.depth++; e.depth > simMaxDepth {
		panic(errSimBudget)
	}
	defer func() { e.depth-- }()
	e.charge(len(s))
	// Command substitutions and braces inside are expanded first.
	if strings.ContainsAny(s, "`{") || strings.Contains(s, "$(") {
		if toks, err := simLex(`"` + s + `"`); err == nil && len(toks) == 1 {
			s = strings.Join(e.expand(toks[0].word, io, false), " ")
		}
	}
	m := &simMath{e: e, s: s}
	v := m.expr(1)
	m.space()
	if !m.bad && m.i >= len(m.s) {
		return strconv.FormatInt(v, 10)
	}
	switch {
	case m.zero && inBash(e):
		io.err.printf("%s: line 1: %s: division by 0 (error token is \"0\")\n", e.shellName(), s)
	case m.zero && e.flavor == "dash":
		io.err.printf("%s: 1: arithmetic expression: division by zero: \"%s\"\n", e.shellName(), s)
	case m.zero:
		io.err.printf("%s: divide by zero\n", e.shellName())
	case inBash(e):
		io.err.printf("%s: line 1: %s: syntax error: operand expected (error token is \"%s\")\n", e.shellName(), s, strings.TrimSpace(m.s[min(m.i, len(m.s)):]))
	case e.flavor == "dash":
		io.err.printf("%s: 1: arithmetic expression: expecting primary: \"%s\"\n", e.shellName(), s)
	default:
		io.err.printf("%s: arithmetic syntax error\n", e.shellName())
	}
	e.exit, e.last = true, 2
	return ""
}

func inBash(e *simEnv) bool { return strings.HasSuffix(e.shellName(), "bash") }

func init() {
	jump := func(k byte) simCmd {
		return func(e *simEnv, a []string, _ simIO) int {
			e.jump = k
			if k == 'r' && len(a) > 1 {
				e.last = smallInt(a[1]) & 0xff
			}
			if k != 'r' {
				return 0
			}
			return e.last
		}
	}
	for name, f := range map[string]simCmd{
		"break": jump('b'), "continue": jump('c'), "return": jump('r'),
		"shift": func(e *simEnv, a []string, _ simIO) int {
			n := 1
			if len(a) > 1 {
				n = smallInt(a[1])
			}
			if n < 0 || n > len(e.args) {
				return 1
			}
			e.args = e.args[n:]
			return 0
		},
		"local": func(e *simEnv, a []string, _ simIO) int {
			for _, w := range a[1:] {
				k, v, _ := strings.Cut(w, "=")
				e.vars[k] = v
			}
			return 0
		},
		"read": func(e *simEnv, a []string, io simIO) int {
			rd := io.rd
			if rd == nil {
				rd = &simReader{left: io.in}
			}
			var names []string
			for i := 1; i < len(a); i++ {
				if w := a[i]; strings.HasPrefix(w, "-") {
					if strings.ContainsAny(w, "tpnd") {
						i++
					}
				} else {
					names = append(names, w)
				}
			}
			if len(names) == 0 {
				names = []string{"REPLY"}
			}
			l, ok := rd.line()
			e.charge(16 * len(l))
			words := strings.Fields(l)
			for i, k := range names {
				switch {
				case i == len(names)-1:
					e.vars[k] = strings.Join(words[min(i, len(words)):], " ")
				case i < len(words):
					e.vars[k] = words[i]
				default:
					e.vars[k] = ""
				}
			}
			if !ok {
				return 1
			}
			return 0
		},
	} {
		simPrograms[name] = f
		simBuiltins[name] = true
	}
}
