package main

import (
	"strings"
	"testing"
)

func TestRedisGlob(t *testing.T) {
	for _, tc := range []struct {
		pattern, key string
		want         bool
	}{
		{"cache:*:v?", "cache:catalog:v3", true},
		{"cache:*:v?", "cache:catalog:v34", false},
		{"[a-c][^0-9][9-0]", "ba2", true},
		{"[^a]", "a", false},
		{`a\*\?\[`, "a*?[", true},
		{"*a*b*c", "aaabbcc", true},
		{"*", "", true},
		{"[", "x", false},
		{strings.Repeat("*", 1<<20) + "x", "y", false},
	} {
		if got := redisMatch(tc.pattern, tc.key); got != tc.want {
			t.Errorf("pattern length %d key %q: got %v", len(tc.pattern), tc.key, got)
		}
	}
}
