package main

import (
	"errors"
	"strings"
	"time"
)

// A tiny model of a shell. It answers "what would this command line print" for
// the short scripts visitors send, by formatting text. It starts no process,
// opens no file and no socket, and it is bounded: a fixed number of steps, a
// fixed amount of output, no unbounded loops. What it does not model it treats
// as a program that prints nothing.

const (
	simMaxSteps  = 20000
	simMaxOutput = 128 << 10
	simMaxDepth  = 12
	simMaxScript = 64 << 10
	simMaxNest   = 400
	simMaxPieces = 4096 // of output
	simMaxWork   = 16 << 20
	simMaxTime   = 500 * time.Millisecond // on the machine underneath, not on the clock shown
	simMaxKept   = 128 << 10              // what one session keeps in variables and functions
)

var (
	errSimSyntax  = errors.New("syntax")
	errSimForever = errors.New("runs until stopped")
	errSimBudget  = errors.New("budget")
)

type simSegment struct {
	At     time.Duration
	Stream byte // 1 stdout, 2 stderr
	Data   []byte
}

type simResult struct {
	Segments []simSegment
	Duration time.Duration
	Exit     int
	Forever  bool
}

func (r simResult) output() []byte {
	var b []byte
	for _, s := range r.Segments {
		b = append(b, s.Data...)
	}
	return b
}

/* ---------------- syntax ---------------- */

type simPart struct {
	text   string
	kind   byte // 'l' literal, 'v' variable, 'c' command substitution, 'a' arithmetic
	quoted bool
}

type simWord []simPart

type simRedir struct {
	fd     byte // '1', '2', '0', '&'
	op     string
	target simWord
}

type simNode struct {
	kind   string // cmd, pipe, and, or, seq, if, for, group, bg, not
	assign []simAssign
	words  []simWord
	redirs []simRedir
	kids   []*simNode
	name   string
}

type simAssign struct {
	name  string
	value simWord
}

type simToken struct {
	op   string // operator, "" for a word
	word simWord
}

func (t simToken) bare() string {
	if t.op != "" || len(t.word) != 1 || t.word[0].kind != 'l' || t.word[0].quoted {
		return ""
	}
	return t.word[0].text
}

func simLex(src string) ([]simToken, error) {
	var out []simToken
	var word simWord
	inWord := false
	lit := strings.Builder{}
	flushLit := func(quoted bool) {
		if lit.Len() > 0 {
			word = append(word, simPart{text: lit.String(), kind: 'l', quoted: quoted})
			lit.Reset()
		}
	}
	flush := func() {
		flushLit(false)
		if inWord {
			out = append(out, simToken{word: word})
		}
		word, inWord = nil, false
	}
	i := 0
	var docs []int // here-documents whose text starts on the next line
	heredocs := func() {
		for _, at := range docs {
			if at+1 >= len(out) || len(out[at+1].word) == 0 {
				continue
			}
			end, quoted := "", false
			for _, p := range out[at+1].word {
				end += p.text
				quoted = quoted || p.quoted
			}
			var body strings.Builder
			for i < len(src) {
				l, _, more := strings.Cut(src[i:], "\n")
				i += len(l)
				if more {
					i++
				}
				if out[at].op == "<<-" {
					l = strings.TrimLeft(l, "\t")
				}
				if l == end {
					break
				}
				body.WriteString(l + "\n")
			}
			w := simWord{{text: body.String(), kind: 'l', quoted: true}}
			if !quoted && strings.ContainsAny(body.String(), "$`\\") {
				if t, err := simLex(`"` + strings.ReplaceAll(body.String(), `"`, `\"`) + `"`); err == nil && len(t) == 1 {
					w = t[0].word
				}
			}
			out[at] = simToken{op: "<<"}
			out[at+1].word = w
		}
		docs = nil
	}
	// dollar parses the expansion that starts at src[i] == '$' or '`'.
	dollar := func(quoted bool) error {
		if src[i] == '`' {
			end := strings.IndexByte(src[i+1:], '`')
			if end < 0 {
				return errSimSyntax
			}
			flushLit(quoted)
			word = append(word, simPart{text: src[i+1 : i+1+end], kind: 'c', quoted: quoted})
			i += end + 2
			return nil
		}
		rest := src[i+1:]
		switch {
		case strings.HasPrefix(rest, "(("):
			n := simMatchParen(rest)
			if n < 0 {
				return errSimSyntax
			}
			flushLit(quoted)
			if n >= 3 && rest[n-1] == ')' {
				word = append(word, simPart{text: rest[2 : n-1], kind: 'a', quoted: quoted})
			} else {
				word = append(word, simPart{text: rest[1:n], kind: 'c', quoted: quoted})
			}
			i += n + 2
		case strings.HasPrefix(rest, "("):
			n := simMatchParen(rest)
			if n < 0 {
				return errSimSyntax
			}
			flushLit(quoted)
			word = append(word, simPart{text: rest[1:n], kind: 'c', quoted: quoted})
			i += n + 2
		case strings.HasPrefix(rest, "{"):
			n := strings.IndexByte(rest, '}')
			if n < 0 {
				return errSimSyntax
			}
			flushLit(quoted)
			word = append(word, simPart{text: rest[1:n], kind: 'v', quoted: quoted})
			i += n + 2
		default:
			n := 0
			for n < len(rest) && (rest[n] == '_' || rest[n] >= 'a' && rest[n] <= 'z' || rest[n] >= 'A' && rest[n] <= 'Z' || n > 0 && rest[n] >= '0' && rest[n] <= '9') {
				n++
			}
			if n == 0 && rest != "" && strings.IndexByte("?$!#@*0123456789", rest[0]) >= 0 {
				n = 1
			}
			if n == 0 {
				lit.WriteByte('$')
				i++
				return nil
			}
			flushLit(quoted)
			word = append(word, simPart{text: rest[:n], kind: 'v', quoted: quoted})
			i += n + 1
		}
		return nil
	}
	for i < len(src) {
		ch := src[i]
		switch {
		case ch == '\\' && i+1 < len(src):
			if src[i+1] != '\n' {
				flushLit(false)
				word = append(word, simPart{text: string(src[i+1]), kind: 'l', quoted: true})
				inWord = true
			}
			i += 2
		case ch == '\'':
			end := strings.IndexByte(src[i+1:], '\'')
			if end < 0 {
				return nil, errSimSyntax
			}
			flushLit(false)
			word = append(word, simPart{text: src[i+1 : i+1+end], kind: 'l', quoted: true})
			inWord = true
			i += end + 2
		case ch == '"':
			flushLit(false)
			inWord = true
			i++
			closed := false
			before := len(word)
			for i < len(src) {
				c := src[i]
				if c == '"' {
					closed = true
					i++
					break
				}
				if c == '\\' && i+1 < len(src) && strings.IndexByte("$`\"\\\n", src[i+1]) >= 0 {
					if src[i+1] != '\n' {
						lit.WriteByte(src[i+1])
					}
					i += 2
					continue
				}
				if c == '$' || c == '`' {
					if err := dollar(true); err != nil {
						return nil, err
					}
					continue
				}
				lit.WriteByte(c)
				i++
			}
			if !closed {
				return nil, errSimSyntax
			}
			flushLit(true)
			if len(word) == before {
				word = append(word, simPart{kind: 'l', quoted: true})
			}
		case ch == '$' || ch == '`':
			inWord = true
			if err := dollar(false); err != nil {
				return nil, err
			}
		case ch == '#' && !inWord:
			for i < len(src) && src[i] != '\n' {
				i++
			}
		case ch == ' ' || ch == '\t' || ch == '\r':
			flush()
			i++
		case ch == '\n':
			flush()
			i++
			heredocs()
			out = append(out, simToken{op: ";"})
		case strings.IndexByte(";|&<>()", ch) >= 0:
			fd := ""
			if (ch == '<' || ch == '>') && inWord && len(word) == 0 && (lit.String() == "1" || lit.String() == "2" || lit.String() == "0") {
				fd = lit.String()
				lit.Reset()
				inWord = false
			}
			flush()
			op := string(ch)
			for _, two := range []string{"&&", "||", ">>", ">&", "<<", "<&", "&>", ";;", "<<-", "<<<"} {
				if strings.HasPrefix(src[i:], two) {
					op = two
				}
			}
			i += len(op)
			if op == "<<" || op == "<<-" {
				docs = append(docs, len(out))
			}
			out = append(out, simToken{op: fd + op})
		default:
			inWord = true
			lit.WriteByte(ch)
			i++
		}
	}
	flush()
	heredocs()
	return out, nil
}

// simMatchParen returns the index of the parenthesis that closes s[0] == '('.
func simMatchParen(s string) int {
	depth := 0
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case quote != 0:
			if c == '\\' && quote == '"' {
				i++
			} else if c == quote {
				quote = 0
			}
		case c == '\\':
			i++
		case c == '\'' || c == '"':
			quote = c
		case c == '(':
			depth++
		case c == ')':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

type simParser struct {
	toks  []simToken
	pos   int
	depth int
}

func simParse(src string) (*simNode, error) {
	if len(src) > simMaxScript {
		return nil, errSimBudget
	}
	toks, err := simLex(src)
	if err != nil {
		return nil, err
	}
	p := &simParser{toks: toks}
	n, err := p.list()
	if err != nil {
		return nil, err
	}
	if p.pos < len(p.toks) {
		return nil, errSimSyntax
	}
	return n, nil
}

func (p *simParser) op() string {
	if p.pos < len(p.toks) {
		return p.toks[p.pos].op
	}
	return ""
}

func (p *simParser) bare() string {
	if p.pos < len(p.toks) {
		return p.toks[p.pos].bare()
	}
	return ""
}

func (p *simParser) accept(word string) bool {
	if p.bare() == word {
		p.pos++
		return true
	}
	return false
}

func (p *simParser) list(until ...string) (*simNode, error) {
	p.depth++
	defer func() { p.depth-- }()
	if p.depth > simMaxDepth {
		return nil, errSimBudget
	}
	seq := &simNode{kind: "seq"}
	for {
		for p.op() == ";" {
			p.pos++
		}
		if p.pos >= len(p.toks) || p.op() == ")" || p.op() == ";;" {
			return seq, nil
		}
		b := p.bare()
		for _, u := range until {
			if b == u {
				return seq, nil
			}
		}
		n, err := p.andOr()
		if err != nil {
			return nil, err
		}
		if p.op() == "&" {
			p.pos++
			n = &simNode{kind: "bg", kids: []*simNode{n}}
		} else if p.pos < len(p.toks) && p.op() != ";" && p.op() != ")" && p.op() != ";;" {
			return nil, errSimSyntax
		}
		seq.kids = append(seq.kids, n)
	}
}

func (p *simParser) andOr() (*simNode, error) {
	left, err := p.pipeline()
	if err != nil {
		return nil, err
	}
	for p.op() == "&&" || p.op() == "||" {
		kind := map[string]string{"&&": "and", "||": "or"}[p.op()]
		p.pos++
		for p.op() == ";" {
			p.pos++
		}
		right, err := p.pipeline()
		if err != nil {
			return nil, err
		}
		left = &simNode{kind: kind, kids: []*simNode{left, right}}
	}
	return left, nil
}

func (p *simParser) pipeline() (*simNode, error) {
	negate := p.accept("!")
	first, err := p.command()
	if err != nil {
		return nil, err
	}
	n := first
	if p.op() == "|" {
		n = &simNode{kind: "pipe", kids: []*simNode{first}}
		for p.op() == "|" {
			p.pos++
			next, err := p.command()
			if err != nil {
				return nil, err
			}
			n.kids = append(n.kids, next)
		}
	}
	if negate {
		n = &simNode{kind: "not", kids: []*simNode{n}}
	}
	return n, nil
}

func (p *simParser) command() (*simNode, error) {
	if p.op() == "(" {
		p.pos++
		body, err := p.list()
		if err != nil {
			return nil, err
		}
		if p.op() != ")" {
			return nil, errSimSyntax
		}
		p.pos++
		return p.withRedirs(&simNode{kind: "group", kids: []*simNode{body}})
	}
	switch p.bare() {
	case "{":
		p.pos++
		body, err := p.list("}")
		if err != nil {
			return nil, err
		}
		if !p.accept("}") {
			return nil, errSimSyntax
		}
		return p.withRedirs(&simNode{kind: "group", kids: []*simNode{body}})
	case "if":
		p.pos++
		n, err := p.ifTail()
		if err != nil {
			return nil, err
		}
		return p.withRedirs(n)
	case "for":
		p.pos++
		name := p.bare()
		if name == "" {
			return nil, errSimSyntax
		}
		p.pos++
		n := &simNode{kind: "for", name: name}
		if p.accept("in") {
			for p.pos < len(p.toks) && p.op() == "" {
				n.words = append(n.words, p.toks[p.pos].word)
				p.pos++
			}
		}
		for p.op() == ";" {
			p.pos++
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
		n.kids = []*simNode{body}
		return p.withRedirs(n)
	case "while", "until":
		until := p.bare() == "until"
		p.pos++
		return p.loop(until)
	case "case":
		p.pos++
		return p.caseOf()
	case "function":
		p.pos++
		name := p.bare()
		if name == "" {
			return nil, errSimSyntax
		}
		p.pos++
		if p.op() == "(" {
			p.pos += 2
		}
		return p.function(name)
	case "select":
		return nil, errSimBudget
	}
	n := &simNode{kind: "cmd"}
	for p.pos < len(p.toks) {
		t := p.toks[p.pos]
		if t.op == "" {
			if len(n.words) == 0 {
				if a, ok := simAssignment(t.word); ok {
					n.assign = append(n.assign, a)
					p.pos++
					continue
				}
			}
			n.words = append(n.words, t.word)
			p.pos++
			continue
		}
		if t.op == "(" {
			if len(n.words) != 1 || p.toks[p.pos-1].bare() == "" || p.pos+1 >= len(p.toks) || p.toks[p.pos+1].op != ")" {
				return nil, errSimSyntax
			}
			p.pos += 2
			return p.function(n.words[0][0].text)
		}
		ok, err := p.redir(n)
		if err != nil {
			return nil, err
		}
		if !ok {
			break
		}
	}
	if len(n.words) == 0 && len(n.assign) == 0 && len(n.redirs) == 0 {
		return nil, errSimSyntax
	}
	return n, nil
}

func (p *simParser) ifTail() (*simNode, error) {
	cond, err := p.list("then")
	if err != nil {
		return nil, err
	}
	if !p.accept("then") {
		return nil, errSimSyntax
	}
	then, err := p.list("elif", "else", "fi")
	if err != nil {
		return nil, err
	}
	n := &simNode{kind: "if", kids: []*simNode{cond, then}}
	switch {
	case p.accept("elif"):
		other, err := p.ifTail()
		if err != nil {
			return nil, err
		}
		n.kids = append(n.kids, other)
		return n, nil
	case p.accept("else"):
		other, err := p.list("fi")
		if err != nil {
			return nil, err
		}
		n.kids = append(n.kids, other)
	}
	if !p.accept("fi") {
		return nil, errSimSyntax
	}
	return n, nil
}

func (p *simParser) withRedirs(n *simNode) (*simNode, error) {
	for {
		ok, err := p.redir(n)
		if err != nil {
			return nil, err
		}
		if !ok {
			return n, nil
		}
	}
}

func (p *simParser) redir(n *simNode) (bool, error) {
	op := p.op()
	if op == "" {
		return false, nil
	}
	fd := byte(0)
	if op[0] >= '0' && op[0] <= '9' {
		fd, op = op[0], op[1:]
	}
	switch op {
	case ">", ">>", ">&":
		if fd == 0 {
			fd = '1'
		}
	case "&>":
		fd = '&'
		op = ">"
	case "<", "<&":
		fd = '0'
	case "<<", "<<<":
		fd = '0'
	default:
		return false, nil
	}
	p.pos++
	if p.pos >= len(p.toks) || p.op() != "" {
		return false, errSimSyntax
	}
	n.redirs = append(n.redirs, simRedir{fd: fd, op: op, target: p.toks[p.pos].word})
	p.pos++
	return true, nil
}

func simAssignment(w simWord) (simAssign, bool) {
	if len(w) == 0 || w[0].kind != 'l' || w[0].quoted {
		return simAssign{}, false
	}
	name, rest, ok := strings.Cut(w[0].text, "=")
	if !ok || name == "" {
		return simAssign{}, false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !(c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || i > 0 && c >= '0' && c <= '9') {
			return simAssign{}, false
		}
	}
	value := simWord{{text: rest, kind: 'l', quoted: true}}
	return simAssign{name: name, value: append(value, w[1:]...)}, true
}
