package main

import (
	"bufio"
	"crypto/sha1"
	"encoding/hex"
	"io"
	"strconv"
	"strings"
)

// Scripts are never run. Their text is read for the few shapes clients and
// probes send ("return 1", "return redis.call('get', KEYS[1])", a global the
// sandbox does not have) and the matching reply is written.

const redisLuaGlobals = " string table math struct cjson cmsgpack bit redis pairs ipairs type tostring tonumber pcall xpcall error unpack select next assert rawget rawset rawequal load loadstring setmetatable getmetatable collectgarbage gcinfo newproxy coroutine KEYS ARGV _VERSION _G "
const redisLuaWords = " and break do else elseif end false for function if in local nil not or repeat return then true until while "

const (
	luaMaxSource = 16 << 10 // longer ones are not kept either
	luaMaxText   = 1 << 20  // characters and list entries one script may build
)

type luaToken struct {
	kind byte // n name, s string, d number, o other
	text string
	line int
}

func luaLex(src string) ([]luaToken, bool) {
	var out []luaToken
	line := 1
	name := func(c byte) bool {
		return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
	}
	for i := 0; i < len(src); {
		c := src[i]
		switch {
		case c == '\n':
			line++
			i++
		case c == ' ' || c == '\t' || c == '\r':
			i++
		case strings.HasPrefix(src[i:], "--"):
			for i < len(src) && src[i] != '\n' {
				i++
			}
		case c == '"' || c == '\'':
			var b strings.Builder
			j := i + 1
			for ; j < len(src) && src[j] != c; j++ {
				if src[j] == '\\' && j+1 < len(src) {
					j++
					switch src[j] {
					case 'n':
						b.WriteByte('\n')
					case 'r':
						b.WriteByte('\r')
					case 't':
						b.WriteByte('\t')
					default:
						b.WriteByte(src[j])
					}
					continue
				}
				b.WriteByte(src[j])
			}
			if j >= len(src) {
				return out, false
			}
			out = append(out, luaToken{'s', b.String(), line})
			i = j + 1
		case name(c):
			j := i
			for j < len(src) && name(src[j]) {
				j++
			}
			k := byte('n')
			if c >= '0' && c <= '9' {
				k = 'd'
			}
			out = append(out, luaToken{k, src[i:j], line})
			i = j
		case strings.HasPrefix(src[i:], ".."):
			out = append(out, luaToken{'o', "..", line})
			i += 2
		default:
			out = append(out, luaToken{'o', string(c), line})
			i++
		}
	}
	return out, true
}

// luaUnknown finds the first global the script reads that the server lacks.
func luaUnknown(toks []luaToken) (string, int) {
	local := " "
	for i, t := range toks {
		if t.kind != 'n' || strings.Contains(redisLuaWords, " "+t.text+" ") {
			continue
		}
		prev, next := "", ""
		if i > 0 {
			prev = toks[i-1].text
		}
		if i+1 < len(toks) {
			next = toks[i+1].text
		}
		declared := prev == "local" || prev == "for" || prev == "function"
		for j := i - 1; !declared && j > 0 && toks[j].text == ","; j -= 2 {
			declared = j >= 2 && (toks[j-2].text == "local" || toks[j-2].text == "for")
		}
		if declared {
			local += t.text + " "
			continue
		}
		if prev == "." || prev == ":" || next == "=" || strings.Contains(redisLuaGlobals, " "+t.text+" ") || strings.Contains(local, " "+t.text+" ") {
			continue
		}
		return t.text, t.line
	}
	return "", 0
}

type luaExpr struct {
	c          *redisConn
	toks       []luaToken
	i          int
	keys, argv []string
	ok         bool
	built      int
}

func (x *luaExpr) build(n int) {
	if x.built += n; x.built > luaMaxText {
		x.ok = false
	}
}

func (x *luaExpr) peek() string {
	if x.i < len(x.toks) && x.toks[x.i].kind != 's' {
		return x.toks[x.i].text
	}
	return ""
}

func (x *luaExpr) take(s string) bool {
	if x.peek() == s {
		x.i++
		return true
	}
	return false
}

type luaCall []string

// value reads one expression. Its result is a string, int64, bool, nil, a list
// or a server command.
func (x *luaExpr) value(depth int) any {
	v := x.term(depth)
	for x.ok {
		switch op := x.peek(); op {
		case "+", "-", "*", "..":
			x.i++
			w := x.term(depth)
			a, isA := v.(int64)
			b, isB := w.(int64)
			switch {
			case op == "..":
				s, ok1 := luaText(v)
				t, ok2 := luaText(w)
				x.ok = x.ok && ok1 && ok2
				if x.build(len(s) + len(t)); x.ok {
					v = s + t
				}
			case !isA || !isB:
				x.ok = false
			case op == "+":
				v = a + b
			case op == "-":
				v = a - b
			default:
				v = a * b
			}
		default:
			return v
		}
	}
	return nil
}

func luaText(v any) (string, bool) {
	switch t := v.(type) {
	case string:
		return t, true
	case int64:
		return strconv.FormatInt(t, 10), true
	}
	return "", false
}

func (x *luaExpr) term(depth int) any {
	if !x.ok || x.i >= len(x.toks) || depth > 6 {
		x.ok = false
		return nil
	}
	t := x.toks[x.i]
	x.i++
	switch {
	case t.kind == 's':
		return t.text
	case t.kind == 'd':
		n, err := strconv.ParseInt(t.text, 10, 64)
		x.ok = x.ok && err == nil
		return n
	case t.text == "true", t.text == "false":
		return t.text == "true"
	case t.text == "nil":
		return nil
	case t.text == "_VERSION":
		return "Lua 5.1"
	case t.text == "(":
		v := x.value(depth + 1)
		x.ok = x.ok && x.take(")")
		return v
	case t.text == "{":
		l := []any{}
		for x.ok && !x.take("}") {
			l = append(l, x.value(depth+1))
			if !x.take(",") && x.peek() != "}" {
				x.ok = false
			}
		}
		return l
	case t.text == "KEYS" || t.text == "ARGV":
		from := x.keys
		if t.text == "ARGV" {
			from = x.argv
		}
		if !x.take("[") {
			l := []any{}
			if x.build(16 * len(from)); !x.ok {
				return nil
			}
			for _, s := range from {
				l = append(l, s)
			}
			return l
		}
		n, _ := x.value(depth + 1).(int64)
		x.ok = x.ok && x.take("]")
		if n < 1 || n > int64(len(from)) {
			return nil
		}
		return from[n-1]
	case t.text == "tostring" && x.take("("):
		s, ok := luaText(x.value(depth + 1))
		x.ok = x.ok && ok && x.take(")")
		return s
	case t.text == "redis" && x.take(".") && (x.take("call") || x.take("pcall")) && x.take("("):
		var call luaCall
		for x.ok && !x.take(")") {
			s, ok := luaText(x.value(depth + 1))
			x.ok = x.ok && ok
			call = append(call, s)
			if !x.take(",") && x.peek() != ")" {
				x.ok = false
			}
		}
		return call
	}
	x.ok = false
	return nil
}

func redisSHA(src string) string {
	h := sha1.Sum([]byte(src))
	return hex.EncodeToString(h[:])
}

func (c *redisConn) keepScript(src string) string {
	h := redisSHA(src)
	if c.v.scripts == nil {
		c.v.scripts = map[string]string{}
	}
	if len(c.v.scripts) < 64 && len(src) <= 16<<10 {
		c.v.scripts[h] = src
	}
	return h
}

func (c *redisConn) eval(src string, keys, argv []string) {
	if len(src) > luaMaxSource {
		c.null()
		return
	}
	toks, ok := luaLex(src)
	if !ok {
		c.err("ERR Error compiling script (new function): user_script:%d: unfinished string near '<eof>'", 1+strings.Count(src, "\n"))
		return
	}
	if len(toks) == 1 && toks[0].kind == 'n' && !strings.Contains(redisLuaWords, " "+toks[0].text+" ") {
		c.err("ERR Error compiling script (new function): user_script:%d: '=' expected near 'end'", toks[0].line+1)
		return
	}
	if len(toks) > 1 && toks[0].kind == 'n' && toks[1].kind == 'n' && !strings.Contains(redisLuaWords, " "+toks[0].text+" ") {
		c.err("ERR Error compiling script (new function): user_script:%d: '=' expected near '%s'", toks[1].line, toks[1].text)
		return
	}
	sha := c.keepScript(src)
	if name, line := luaUnknown(toks); name != "" {
		c.err("ERR Error running script (call to f_%s): @enable_strict_lua:15: user_script:%d: Script attempted to access nonexistent global variable '%s'", sha, line, name)
		return
	}
	x := &luaExpr{c: c, toks: toks, keys: keys, argv: argv, ok: true}
	returns := x.take("return")
	if x.i >= len(toks) {
		c.null()
		return
	}
	v := x.value(0)
	x.take(";")
	if !x.ok || x.i < len(toks) {
		c.null()
		return
	}
	if call, isCall := v.(luaCall); isCall {
		if len(call) == 0 {
			c.null()
			return
		}
		name := strings.ToLower(call[0])
		cmd := c.s.id.commands[name]
		reason := ""
		switch {
		case cmd == nil:
			reason = "Unknown Redis command called from Lua script"
		case cmd.arity > 0 && len(call) != cmd.arity || len(call) < -cmd.arity:
			reason = "Wrong number of args calling Redis command From Lua script"
		case cmd.has("noscript"):
			reason = "This Redis command is not allowed from scripts"
		}
		if reason != "" {
			c.err("ERR Error running script (call to f_%s): @user_script:1: @user_script: 1: %s", sha, reason)
			return
		}
		if !returns {
			keep := c.w
			c.w = bufio.NewWriter(io.Discard)
			c.run(name, cmd, call)
			c.w = keep
			c.null()
			return
		}
		c.run(name, cmd, call)
		return
	}
	c.luaReply(v)
}

func (c *redisConn) luaReply(v any) {
	switch t := v.(type) {
	case string:
		c.bulk(t)
	case int64:
		c.num(t)
	case bool:
		if t {
			c.num(1)
		} else {
			c.null()
		}
	case []any:
		c.raw("*%d\r\n", len(t))
		for _, e := range t {
			c.luaReply(e)
		}
	default:
		c.null()
	}
}
