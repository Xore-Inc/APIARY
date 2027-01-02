package main

import (
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
)

// limit is a setting whose range is public and whose value is not: whoever knows
// the value knows how far he can go.
//
// The value comes from the private file TCP_SLOW_LIMITS_FILE (NAME=number, one
// a line). One that is missing there or outside its range is named in the log,
// and the relay takes a value of its own: drawn once from the lower quarter of
// the range and kept in TCP_SLOW_OWN_FILE, so it is never "no limit" and never
// the same on every installation.
type limit struct {
	name     string
	min, max int
}

const (
	limitsFileEnv = "TCP_SLOW_LIMITS_FILE"
	ownFileEnv    = "TCP_SLOW_OWN_FILE"
)

var limitsMu sync.Mutex

func (l limit) draw() int { return l.min + rand.IntN((l.max-l.min)/4+1) }

func (l limit) in(from map[string]string) (int, bool) {
	n, err := strconv.Atoi(from[l.name])
	return n, err == nil && n >= l.min && n <= l.max
}

// limitsFile reads NAME=number lines; # starts a comment.
func limitsFile(path string) map[string]string {
	out := map[string]string{}
	if path == "" {
		return out
	}
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil && !os.IsNotExist(err) {
		fmt.Fprintf(errOut, "portbridge: %s cannot be read\n", path)
	}
	for line := range strings.Lines(string(data)) {
		line, _, _ = strings.Cut(line, "#")
		if name, value, ok := strings.Cut(line, "="); ok {
			out[strings.TrimSpace(name)] = strings.TrimSpace(value)
		}
	}
	return out
}

// readLimits never prints a value.
func readLimits(wanted []limit) map[string]int {
	limitsMu.Lock()
	defer limitsMu.Unlock()
	ownPath := os.Getenv(ownFileEnv)
	given, own := limitsFile(os.Getenv(limitsFileEnv)), limitsFile(ownPath)
	out, drawn := map[string]int{}, false
	for _, l := range wanted {
		n, ok := l.in(given)
		if !ok {
			fmt.Fprintf(errOut, "portbridge: %s is missing in the private settings or outside %d to %d, using this installation's own value\n", l.name, l.min, l.max)
			if n, ok = l.in(own); !ok {
				n, drawn = l.draw(), true
				own[l.name] = strconv.Itoa(n)
			}
		}
		out[l.name] = n
	}
	if drawn {
		if err := keepLimits(ownPath, own); err != nil {
			fmt.Fprintf(errOut, "portbridge: own values cannot be kept, the next start makes new ones (%s)\n", ownFileEnv)
		}
	}
	return out
}

func keepLimits(path string, own map[string]string) error {
	if path == "" {
		return os.ErrNotExist
	}
	var text strings.Builder
	for name, value := range own {
		fmt.Fprintf(&text, "%s=%s\n", name, value)
	}
	path = filepath.Clean(path)
	if err := os.WriteFile(path+".new", []byte(text.String()), 0o600); err != nil {
		return err
	}
	return os.Rename(path+".new", path)
}
