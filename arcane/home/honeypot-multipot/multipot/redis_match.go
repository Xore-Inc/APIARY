package main

// Redis globs operate on bytes. Retry only the most recent star, at most
// once per remaining fixture byte. Never recurse on caller-supplied patterns.
func redisMatch(pattern, key string) bool {
	left := redisMatchWork
	return redisMatchIn(pattern, key, &left)
}

// redisMatchWork is the number of steps one command may spend on patterns.
const redisMatchWork = 4 << 20

func redisMatchIn(pattern, key string, left *int) bool {
	star, retry := -1, 0
	for p, k := 0, 0; ; {
		if *left--; *left < 0 {
			return false
		}
		if p < len(pattern) && pattern[p] == '*' {
			p++
			star, retry = p, k
			continue
		}
		if k == len(key) {
			return p == len(pattern)
		}
		if p < len(pattern) {
			next, ok := redisToken(pattern, p, key[k])
			*left -= next - p
			if ok {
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
