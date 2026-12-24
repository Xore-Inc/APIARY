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
	used    int64            // what is on disk, unfinished files included
	files   int              // finished files
	kept    map[string]int64 // of one source since the start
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
)

func newUploadStore(dir string, maxFile, maxAll int64) *uploadStore {
	u := &uploadStore{dir: dir, maxFile: maxFile, maxAll: maxAll, kept: map[string]int64{}, busy: map[string]int{}}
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
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), uploadTemp) {
			_ = root.Remove(e.Name()) // left over from a stop in the middle
			continue
		}
		if i, err := e.Info(); err == nil && i.Mode().IsRegular() {
			u.used += i.Size()
			u.files++
		}
	}
	return u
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
// visitor, when the store or the visitor's quarter of it is full.
type uploadFile struct {
	u   *uploadStore
	key string
	f   *os.File
	tmp string // its name until it is complete
	n   int64
}

func (w *uploadFile) Write(p []byte) (int, error) {
	if w.f == nil {
		return len(p), nil
	}
	n := int64(len(p))
	w.u.mu.Lock()
	full := w.u.used+n > w.u.maxAll || w.u.kept[w.key]+n > max(w.u.maxAll/4, w.u.maxFile) || w.u.files >= maxUploadFiles
	if !full {
		w.u.used += n
		w.u.kept[w.key] += n
		w.n += n
	}
	w.u.mu.Unlock()
	if full {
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
	w.u.used -= w.n
	w.u.kept[w.key] -= w.n
	if w.u.kept[w.key] <= 0 {
		delete(w.u.kept, w.key)
	}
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
	if w.f == nil || w.n == 0 {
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

// tar reads an archive a client sends. Entry names are only ever shown and used
// as keys in memory, never as a path on this machine.
func (u *uploadStore) tar(ip string, body io.Reader) ([]upload, error) {
	done := u.begin(ip)
	for end := time.Now().Add(20 * time.Second); done == nil; done = u.begin(ip) {
		if time.Now().After(end) {
			return nil, errBusy
		}
		time.Sleep(100 * time.Millisecond)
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
	t := tar.NewReader(src)
	var out []upload
	left := 2 * u.maxFile // unpacked: an archive can claim holes it never sent
	for len(out) < maxUploadEntries && left > 0 {
		h, err := t.Next()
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
			e.sha256, e.size, e.head, e.kept = u.save(ip, t, left)
			left -= e.size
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
