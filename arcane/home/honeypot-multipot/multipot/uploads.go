package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"strings"
	"sync"
	"time"
)

// uploadStore keeps files a visitor sends, named by their SHA-256, next to the
// sensor's log. They are captured malware: stored without any execute bit and
// never opened again by this program.
type uploadStore struct {
	dir     string
	root    *os.Root // nothing outside dir can be reached through it; nil: keep nothing
	maxFile int64
	maxAll  int64
	mu      sync.Mutex
	used    int64     // finished files on disk
	part    int64     // unfinished ones
	files   int       // finished files
	counted time.Time // used and files were read from the directory
	day     int64
	sent    map[string]int64 // unpacked bytes of one source on that day
	busy    map[string]int   // uploads of one source that are running
	running int
}

type upload struct {
	name   string
	size   int64
	mode   int64
	dir    bool
	sha256 string
	head   []byte
	kept   bool
}

const (
	maxUploadEntries = 256
	maxUploadFiles   = 50000
	maxUploads       = 16 // at the same time
	maxUploadsPerSrc = 3
	uploadTemp       = ".part-"
	uploadRecount    = 10 * time.Minute // the clean-up of old files runs outside
	uploadPlain      = 512              // a longer file of one repeated byte is not kept
)

func newUploadStore(dir string, maxFile, maxAll int64) *uploadStore {
	u := &uploadStore{dir: dir, maxFile: maxFile, maxAll: maxAll, sent: map[string]int64{}, busy: map[string]int{}}
	if dir == "" {
		return u
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return u
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return u
	}
	u.root = root
	u.count(true)
	return u
}

// count reads from the directory what is there. The caller holds the lock, or is
// the only one yet.
func (u *uploadStore) count(first bool) {
	u.used, u.files, u.counted = 0, 0, time.Now()
	entries, _ := os.ReadDir(u.dir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), uploadTemp) {
			if first {
				_ = u.root.Remove(e.Name()) // left over from a stop in the middle
			}
			continue
		}
		if i, err := e.Info(); err == nil && i.Mode().IsRegular() {
			u.used += i.Size()
			u.files++
		}
	}
}

// allow counts n more unpacked bytes of one source and reports whether they may
// go to the disk. Bytes count for the whole day, kept or not. The caller holds
// the lock.
func (u *uploadStore) allow(key string, n int64) bool {
	if day := time.Now().Unix() / 86400; day != u.day {
		u.day, u.sent = day, map[string]int64{}
	}
	u.sent[key] += n
	if u.sent[key] > max(u.maxAll/8, u.maxFile) {
		return false
	}
	full := func() bool { return u.used+u.part+n > u.maxAll || u.files >= maxUploadFiles }
	if full() && time.Since(u.counted) > uploadRecount {
		u.count(false)
	}
	return !full()
}

// begin takes one of the places for uploads. done is nil when all are taken.
func (u *uploadStore) begin(ip string) (done func()) {
	key := sourceKey(ip)
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.running >= maxUploads || u.busy[key] >= maxUploadsPerSrc {
		return nil
	}
	u.running++
	u.busy[key]++
	return func() {
		u.mu.Lock()
		defer u.mu.Unlock()
		u.running--
		if u.busy[key]--; u.busy[key] <= 0 {
			delete(u.busy, key)
		}
	}
}

// uploadFile is a file on its way to the disk. It gives up, without telling the
// visitor, when the store is full or the visitor has sent enough for one day.
type uploadFile struct {
	u     *uploadStore
	key   string
	f     *os.File
	tmp   string // its name until it is complete
	n     int64
	first byte
	mixed bool // more than one repeated byte
}

func (w *uploadFile) Write(p []byte) (int, error) {
	if w.f == nil {
		return len(p), nil
	}
	if w.n == 0 && len(p) > 0 {
		w.first = p[0]
	}
	w.mixed = w.mixed || bytes.Count(p, []byte{w.first}) != len(p)
	n := int64(len(p))
	w.u.mu.Lock()
	ok := w.u.allow(w.key, n)
	if ok {
		w.u.part += n
		w.n += n
	}
	w.u.mu.Unlock()
	if !ok {
		w.drop()
	} else if _, err := w.f.Write(p); err != nil {
		w.drop()
	}
	return len(p), nil
}

func (w *uploadFile) drop() {
	if w.f == nil {
		return
	}
	w.f.Close()
	_ = w.u.root.Remove(w.tmp)
	w.f = nil
	w.u.mu.Lock()
	defer w.u.mu.Unlock()
	w.u.part -= w.n
}

// finish gives the file its name. A file that is there already stays as it is.
func (w *uploadFile) finish(sum string) bool {
	if w.u.root == nil {
		return false
	}
	if _, err := w.u.root.Stat(sum); err == nil {
		w.drop()
		return true
	}
	if w.f == nil || w.n == 0 || !w.mixed && w.n > uploadPlain {
		w.drop()
		return false
	}
	if w.f.Chmod(0o440) != nil || w.u.root.Rename(w.tmp, sum) != nil {
		w.drop()
		return false
	}
	w.f.Close()
	w.f = nil
	w.u.mu.Lock()
	defer w.u.mu.Unlock()
	w.u.part -= w.n
	w.u.used += w.n
	w.u.files++
	return true
}

// save streams one file to disk, never more than the limits, and returns its
// hash, its size and its first bytes.
func (u *uploadStore) save(ip string, r io.Reader, most int64) (sum string, size int64, head []byte, kept bool) {
	h := sha256.New()
	var first bytes.Buffer
	most = min(most, u.maxFile)
	file := &uploadFile{u: u, key: sourceKey(ip)}
	defer file.drop() // does nothing after finish
	if u.root != nil {
		file.tmp = uploadTemp + rand.Text()
		file.f, _ = u.root.OpenFile(file.tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	}
	size, err := io.Copy(io.MultiWriter(h, &headWriter{&first}, file), io.LimitReader(r, most+1))
	sum = hex.EncodeToString(h.Sum(nil))
	if err == nil && size <= most {
		kept = file.finish(sum)
	}
	return sum, size, first.Bytes(), kept
}

type headWriter struct{ b *bytes.Buffer }

func (h *headWriter) Write(p []byte) (int, error) {
	if room := simMaxFileSize - h.b.Len(); room > 0 {
		h.b.Write(p[:min(room, len(p))])
	}
	return len(p), nil
}

// tarNeeds says what the caller of tar wants to keep in memory: the beginning of
// which entries, and hold covers n bytes or refuses.
type tarNeeds struct {
	head func(name string) bool
	hold func(n int64) bool
}

// tar reads an archive a client sends. Entry names are only ever shown and used
// as keys in memory, never as a path on this machine.
func (u *uploadStore) tar(ip string, body io.Reader, t *turn, needs tarNeeds) ([]upload, error) {
	done := u.begin(ip)
	for end := time.Now().Add(20 * time.Second); done == nil; done = u.begin(ip) {
		if time.Now().After(end) {
			return nil, errBusy
		}
		if !t.sleep(100 * time.Millisecond) {
			return nil, errBusy
		}
	}
	defer done()
	limited := io.LimitReader(body, 2*u.maxFile)
	magic := make([]byte, 2)
	n, _ := io.ReadFull(limited, magic)
	var src io.Reader = io.MultiReader(bytes.NewReader(magic[:n]), limited)
	if n == 2 && magic[0] == 0x1f && magic[1] == 0x8b {
		z, err := gzip.NewReader(src)
		if err != nil {
			return nil, err
		}
		src = io.LimitReader(z, 2*u.maxFile)
	}
	in := tar.NewReader(src)
	var out []upload
	held := int64(0)
	left := 2 * u.maxFile // unpacked: an archive can claim holes it never sent
	for len(out) < maxUploadEntries && left > 0 {
		t.yield()
		h, err := in.Next()
		if err == io.EOF {
			return out, nil
		}
		if err != nil {
			return out, err
		}
		e := upload{name: h.Name, mode: h.Mode, dir: h.Typeflag == tar.TypeDir}
		if len(e.name) > 512 {
			e.name = e.name[:512]
		}
		if h.Typeflag == tar.TypeReg {
			e.sha256, e.size, e.head, e.kept = u.save(ip, in, left)
			left -= e.size
			if !needs.head(e.name) {
				e.head = nil
			}
		}
		if held += int64(2*cap(e.head)) + 256; !needs.hold(held) {
			return out, errBusy
		}
		out = append(out, e)
	}
	return out, nil
}

func oneFileTar(name string, content []byte, mode int64, dir bool, at time.Time) []byte {
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	h := &tar.Header{Name: name, Mode: mode, Size: int64(len(content)), ModTime: at, Typeflag: tar.TypeReg}
	if dir {
		h.Name, h.Size, h.Typeflag = name+"/", 0, tar.TypeDir
	}
	_ = w.WriteHeader(h)
	if !dir {
		_, _ = w.Write(content)
	}
	_ = w.Close()
	return b.Bytes()
}
