package main

import (
	"errors"
	"fmt"
	"path"
	"sort"
	"strings"
	"time"
)

// simFS is a file tree that exists only in memory: a shared read-only base from
// the identity file and a small overlay with what one visitor changed.

const (
	simMaxFiles    = 96
	simMaxFileSize = 32 << 10
	simMaxPath     = 4096
	simMaxDeep     = 64
)

type simFileSpec struct {
	Path    string   `json:"path"`
	Content string   `json:"content"`
	Mode    uint32   `json:"mode"`
	Dir     bool     `json:"dir"`
	Size    int64    `json:"size"`
	MTime   fileTime `json:"mtime"`
	Exec    bool     `json:"exec"`
	Link    string   `json:"link"`
	Device  string   `json:"device"`
}

type simFile struct {
	content []byte
	size    int64
	mode    uint32
	dir     bool
	deleted bool
	link    string // shown by ls; the path itself already behaves like its target
	device  string
	mtime   time.Time
}

type simMount struct {
	dst string
	src string
	fs  *simFS
}

type simFS struct {
	base   map[string]*simFile
	over   map[string]*simFile
	mounts []simMount
	given  map[string]*simFile // what the runtime puts into a container
	born   time.Time
	quota  *share
	gone   bool // its container was removed
}

func simFileCost(p string, e *simFile) int64 {
	if e == nil {
		return 0
	}
	return int64(len(p) + len(e.content) + 160)
}

// keep stores one entry if the visitor has room for it.
func (f *simFS) keep(q string, e *simFile) error {
	old := f.over[q]
	n := simFileCost(q, e) - simFileCost(q, old)
	if f.gone || old == nil && len(f.over) >= simMaxFiles || f.quota != nil && !f.quota.fits(n) {
		return errSimNoSpace
	}
	if f.quota != nil {
		f.quota.add(n)
	}
	if f.over == nil {
		f.over = map[string]*simFile{}
	}
	f.over[q] = e
	return nil
}

func newSimBase(files []simFileSpec) map[string]*simFile {
	base := map[string]*simFile{"/": {dir: true, mode: 0o755}}
	for _, f := range files {
		p := path.Clean("/" + f.Path)
		mode := f.Mode
		if mode == 0 {
			mode = 0o644
			if f.Dir || f.Exec {
				mode = 0o755
			}
		}
		size := f.Size
		if size == 0 {
			size = int64(len(f.Content))
		}
		base[p] = &simFile{content: []byte(f.Content), size: size, mode: mode, dir: f.Dir, mtime: f.MTime.Time, link: f.Link, device: f.Device}
		for d := path.Dir(p); d != "/"; d = path.Dir(d) {
			if base[d] == nil {
				base[d] = &simFile{dir: true, mode: 0o755, mtime: f.MTime.Time}
			}
		}
	}
	return base
}

func (f *simFS) resolve(p string) (*simFS, string) {
	p = path.Clean("/" + p)
	best := -1
	for i, m := range f.mounts {
		if (p == m.dst || strings.HasPrefix(p, strings.TrimSuffix(m.dst, "/")+"/")) && (best < 0 || len(m.dst) > len(f.mounts[best].dst)) {
			best = i
		}
	}
	if best < 0 {
		return f, p
	}
	m := f.mounts[best]
	return m.fs.resolve(path.Join(m.src, strings.TrimPrefix(p, m.dst)))
}

func (f *simFS) stat(p string) *simFile {
	if !simPathOK(p) {
		return nil
	}
	fs, q := f.resolve(p)
	if e := fs.over[q]; e != nil {
		if e.deleted {
			return nil
		}
		return e
	}
	for d := path.Dir(q); d != "/" && d != "."; d = path.Dir(d) {
		if e := fs.over[d]; e != nil && e.deleted {
			return nil
		}
	}
	if e := fs.base[q]; e != nil {
		return e
	}
	for _, m := range f.mounts {
		if q == m.dst {
			return &simFile{dir: true, mode: 0o755, mtime: f.born}
		}
	}
	if fs == f {
		return f.given[q]
	}
	return nil
}

func (f *simFS) list(p string) []string {
	fs, q := f.resolve(p)
	prefix := strings.TrimSuffix(q, "/") + "/"
	seen := map[string]bool{}
	add := func(k string) {
		if rest := strings.TrimPrefix(k, prefix); rest != k && rest != "" && !strings.Contains(rest, "/") {
			seen[rest] = true
		}
	}
	for k := range fs.base {
		add(k)
	}
	for k := range fs.over {
		add(k)
	}
	for k := range fs.given {
		add(k)
	}
	if fs == f {
		for _, m := range f.mounts {
			add(m.dst)
		}
	}
	var out []string
	for name := range seen {
		if f.stat(path.Join(p, name)) != nil {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

var (
	errSimNoSpace = errors.New("No space left on device")
	errSimPath    = errors.New("File name too long")
)

func simPathOK(p string) bool {
	return len(p) <= simMaxPath && strings.Count(p, "/") <= simMaxDeep
}

func (f *simFS) write(p string, data []byte, appendTo bool, mode uint32, now time.Time) error {
	fs, q := f.resolve(p)
	if !simPathOK(p) || !simPathOK(q) {
		return errSimPath
	}
	if e := f.stat(p); e != nil {
		if e.dir {
			return errors.New("Is a directory")
		}
		if appendTo {
			data = append(append([]byte(nil), e.content...), data...)
		}
		if mode == 0 {
			mode = e.mode
		}
	}
	if d := f.stat(path.Dir(path.Clean("/" + p))); d == nil {
		return errors.New("No such file or directory")
	} else if !d.dir {
		return errors.New("Not a directory")
	}
	if strings.HasPrefix(q, "/proc/") || strings.HasPrefix(q, "/sys/") {
		return errors.New("Permission denied")
	}
	if mode == 0 {
		mode = 0o644
	}
	size := int64(len(data))
	if len(data) > simMaxFileSize {
		data = data[:simMaxFileSize]
	}
	return fs.keep(q, &simFile{content: append([]byte(nil), data...), size: size, mode: mode, mtime: now})
}

func (f *simFS) put(p string, e *simFile) error {
	fs, q := f.resolve(p)
	if !simPathOK(p) || !simPathOK(q) {
		return errSimPath
	}
	return fs.keep(q, e)
}

func (f *simFS) bytes() int64 {
	n := int64(0)
	for k, e := range f.over {
		n += simFileCost(k, e)
	}
	return n
}

func simModeString(e *simFile) string {
	s := []byte("-rwxrwxrwx")
	if e.dir {
		s[0] = 'd'
	}
	for i := 0; i < 9; i++ {
		if e.mode&(1<<(8-i)) == 0 {
			s[i+1] = '-'
		}
	}
	if e.mode&0o1000 != 0 {
		s[9] = map[bool]byte{true: 't', false: 'T'}[s[9] == 'x']
	}
	return string(s)
}

func simLsDate(t, now time.Time) string {
	if now.Sub(t) > 182*24*time.Hour || t.After(now) {
		return fmt.Sprintf("%s %2d  %d", t.Format("Jan"), t.Day(), t.Year())
	}
	return fmt.Sprintf("%s %2d %s", t.Format("Jan"), t.Day(), t.Format("15:04"))
}
