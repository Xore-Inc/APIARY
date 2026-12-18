package main

import (
	"fmt"
	"net"
	"strconv"
	"strings"
)

// Return an array by value. The simulated write commands never change it.
func cache01() [6]struct{ key, value string } {
	return [...]struct{ key, value string }{
		{"sess:9f2a7c4e1b8d6035", "guest"},
		{"sess:3b4f8e02d6c5a1b9", "guest"},
		{"cache:orders:recent", "[]"},
		{"cache:catalog:v3", `{"version":3,"items":[]}`},
		{"rate:ip:203.0.113.88", "4"},
		{"queue:email:pending", "0"},
	}
}

// Database zero contains persistent strings. Databases 1..15 are empty.
// Only SELECT changes state, and its result belongs to the calling connection.
func redisRead(c net.Conn, db int, cmd string, args []string) int {
	all := cache01()
	entries := all[:]
	if db != 0 {
		entries = nil
	}
	if cmd != "INFO" && ((cmd == "DBSIZE" && len(args) != 0) || (cmd != "DBSIZE" && len(args) != 1)) {
		fmt.Fprintf(c, "-ERR wrong number of arguments for '%s' command\r\n", strings.ToLower(cmd))
		return db
	}
	switch cmd {
	case "SELECT":
		n, err := strconv.Atoi(args[0])
		if err != nil || strconv.Itoa(n) != args[0] {
			fmt.Fprint(c, "-ERR invalid DB index\r\n")
		} else if n < 0 || n >= 16 {
			fmt.Fprint(c, "-ERR DB index is out of range\r\n")
		} else {
			fmt.Fprint(c, "+OK\r\n")
			return n
		}
	case "INFO":
		body := "# Server\r\nredis_version:7.2.4\r\nredis_mode:standalone\r\nos:Linux 5.15.0-119-generic x86_64\r\n" +
			"process_id:1842\r\ntcp_port:6379\r\nconfig_file:/etc/redis/redis.conf\r\n" +
			"# Replication\r\nrole:master\r\nmaster_replid:02f63ec18c499e901f91d9cb3cbf29d345a18d78\r\n" +
			"# Clients\r\nconnected_clients:12\r\n"
		if len(args) == 1 && strings.EqualFold(args[0], "keyspace") {
			body = ""
		}
		body += fmt.Sprintf("# Keyspace\r\ndb0:keys=%d,expires=0,avg_ttl=0\r\n", len(all))
		fmt.Fprintf(c, "$%d\r\n%s\r\n", len(body), body)
	case "DBSIZE":
		fmt.Fprintf(c, ":%d\r\n", len(entries))
	case "KEYS":
		var keys []string
		for _, item := range entries {
			if redisMatch(args[0], item.key) {
				keys = append(keys, item.key)
			}
		}
		writeRESPArray(c, keys)
	default:
		for _, item := range entries {
			if item.key != args[0] {
				continue
			}
			switch cmd {
			case "GET":
				fmt.Fprintf(c, "$%d\r\n%s\r\n", len(item.value), item.value)
			case "TYPE":
				fmt.Fprint(c, "+string\r\n")
			case "TTL":
				fmt.Fprint(c, ":-1\r\n")
			}
			return db
		}
		switch cmd {
		case "GET":
			fmt.Fprint(c, "$-1\r\n")
		case "TYPE":
			fmt.Fprint(c, "+none\r\n")
		case "TTL":
			fmt.Fprint(c, ":-2\r\n")
		}
	}
	return db
}

// Redis globs operate on bytes. Retry only the most recent star, at most
// once per remaining fixture byte. Never recurse on caller-supplied patterns.
func redisMatch(pattern, key string) bool {
	star, retry := -1, 0
	for p, k := 0, 0; ; {
		if p < len(pattern) && pattern[p] == '*' {
			p++
			star, retry = p, k
			continue
		}
		if k == len(key) {
			return p == len(pattern)
		}
		if p < len(pattern) {
			if next, ok := redisToken(pattern, p, key[k]); ok {
				p, k = next, k+1
				continue
			}
		}
		if star < 0 || retry >= len(key) {
			return false
		}
		retry++
		p, k = star, retry
	}
}

func redisToken(pattern string, p int, b byte) (int, bool) {
	switch pattern[p] {
	case '?':
		return p + 1, true
	case '\\':
		if p+1 < len(pattern) {
			p++
		}
	case '[':
		p++
		negate := p < len(pattern) && pattern[p] == '^'
		if negate {
			p++
		}
		match := false
		for p < len(pattern) && pattern[p] != ']' {
			if pattern[p] == '\\' && p+1 < len(pattern) {
				p++
			} else if p+2 < len(pattern) && pattern[p+1] == '-' {
				lo, hi := pattern[p], pattern[p+2]
				match = match || (min(lo, hi) <= b && b <= max(lo, hi))
				p += 3
				continue
			}
			match = match || pattern[p] == b
			p++
		}
		return min(p+1, len(pattern)), match != negate
	}
	return p + 1, pattern[p] == b
}
