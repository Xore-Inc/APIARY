package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// uploadStore keeps files a visitor sends, named by their SHA-256, next to the
// sensor's log. They are captured malware: stored without any execute bit and
// never opened again by this program.
type uploadStore struct {
	dir     string
	maxFile int64
	maxAll  int64
	slots   chan struct{}
	mu      sync.Mutex
	used    int64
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

const maxUploadEntries = 256

func newUploadStore(dir string, maxFile, maxAll int64) *uploadStore {
	u := &uploadStore{dir: dir, maxFile: maxFile, maxAll: maxAll, slots: make(chan struct{}, 4)}
	if dir == "" {
		return u
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		u.dir = ""
		return u
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if i, err := e.Info(); err == nil && i.Mode().IsRegular() {
			u.used += i.Size()
		}
	}
	return u
}

// save streams one file to disk, never more than the limits, and returns its
// hash, its size and its first bytes.
func (u *uploadStore) save(r io.Reader) (sum string, size int64, head []byte, kept bool) {
	h := sha256.New()
	var first bytes.Buffer
	limited := io.LimitReader(r, u.maxFile+1)
	u.mu.Lock()
	room := u.dir != "" && u.used < u.maxAll
	u.mu.Unlock()
	var f *os.File
	if room {
		f, _ = os.CreateTemp(u.dir, ".part-*")
	}
	w := []io.Writer{h, &headWriter{&first}}
	if f != nil {
		w = append(w, f)
	}
	size, err := io.Copy(io.MultiWriter(w...), limited)
	sum = hex.EncodeToString(h.Sum(nil))
	if f != nil {
		f.Close()
		if err == nil && size > 0 && size <= u.maxFile {
			dst := filepath.Join(u.dir, sum)
			if _, serr := os.Stat(dst); serr == nil {
				kept = true
			} else if os.Chmod(f.Name(), 0o440) == nil && os.Rename(f.Name(), dst) == nil {
				kept = true
				u.mu.Lock()
				u.used += size
				u.mu.Unlock()
			}
		}
		_ = os.Remove(f.Name())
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
func (u *uploadStore) tar(body io.Reader) ([]upload, error) {
	select {
	case u.slots <- struct{}{}:
		defer func() { <-u.slots }()
	case <-time.After(20 * time.Second):
		return nil, errors.New("busy")
	}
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
	for len(out) < maxUploadEntries {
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
			e.sha256, e.size, e.head, e.kept = u.save(t)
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
