package main

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"path"
	"strconv"
	"strings"
	"time"
)

/* ---------------- ADB (port 5555) ----------------
   A device with network debugging left on and no authorization. Commands are
   answered from the simulator, files sent with "push" are kept as captures; no
   command and no file is ever run. */

const (
	adbCNXN = 0x4e584e43
	adbOPEN = 0x4e45504f
	adbOKAY = 0x59414b4f
	adbCLSE = 0x45534c43
	adbWRTE = 0x45545257

	adbMaxData    = 4096
	adbMaxStreams = 16
	adbMaxWaiting = 1 << 20 // bytes the client has not asked for yet
)

type adbMessage struct {
	Command uint32
	Arg0    uint32
	Arg1    uint32
	Data    []byte
}

// readADBMessage reads one message. need covers its data before it is read.
func readADBMessage(r io.Reader, need func(n int64) bool) (adbMessage, error) {
	header := make([]byte, 24)
	if _, err := readFull(r, header); err != nil {
		return adbMessage{}, err
	}
	m := adbMessage{
		Command: binary.LittleEndian.Uint32(header[0:4]),
		Arg0:    binary.LittleEndian.Uint32(header[4:8]),
		Arg1:    binary.LittleEndian.Uint32(header[8:12]),
	}
	dataLen := binary.LittleEndian.Uint32(header[12:16])
	// Reject rather than allocate on a bogus or hostile length field.
	if dataLen > 0 {
		if dataLen > 64*1024 {
			return adbMessage{}, fmt.Errorf("adb payload too large: %d", dataLen)
		}
		data, err := readCounted(r, int(dataLen), need)
		if err != nil {
			return adbMessage{}, err
		}
		m.Data = data
	}
	return m, nil
}

func adbChecksum(data []byte) uint32 {
	var sum uint32
	for _, b := range data {
		sum += uint32(b)
	}
	return sum
}

func writeADBMessage(w io.Writer, command, arg0, arg1 uint32, data []byte) error {
	b := make([]byte, 24, 24+len(data))
	binary.LittleEndian.PutUint32(b[0:4], command)
	binary.LittleEndian.PutUint32(b[4:8], arg0)
	binary.LittleEndian.PutUint32(b[8:12], arg1)
	binary.LittleEndian.PutUint32(b[12:16], uint32(len(data)))
	binary.LittleEndian.PutUint32(b[16:20], adbChecksum(data))
	binary.LittleEndian.PutUint32(b[20:24], command^0xffffffff)
	_, err := w.Write(append(b, data...))
	return err
}

// androidStore keeps what each visitor changed on the device.
type androidStore struct {
	id    *androidIdentity
	base  map[string]*simFile
	views *visitors[*androidView]
}

type androidView struct {
	visitor
	fs *simFS
}

func newAndroidStore(id *androidIdentity) *androidStore {
	return &androidStore{id: id, base: newSimBase(id.Files), views: newVisitors[*androidView](1<<20, 16<<20)}
}

func (s *androidStore) view(ip string, now time.Time) *androidView {
	return s.views.enter(ip, now, func() *androidView {
		v := &androidView{fs: &simFS{base: s.base, born: s.id.Host.BootedAt.Time}}
		v.fs.quota = &v.size
		return v
	})
}

func (s *androidStore) env(v *androidView, now time.Time) *simEnv {
	host := s.id.Host
	e := &simEnv{flavor: "android", host: &host, hostname: host.Hostname, user: "shell", uid: 2000, groups: "2000(shell),1004(input),1007(log),1011(adb),1015(sdcard_rw),1028(sdcard_r),3001(net_bt_admin),3002(net_bt),3003(inet),3006(net_bw_stats)", fs: v.fs, vars: map[string]string{"HOME": "/data", "PATH": "/sbin:/vendor/bin:/system/sbin:/system/bin:/system/xbin", "ANDROID_ROOT": "/system", "ANDROID_DATA": "/data"}, cwd: "/", start: now, bins: map[string]bool{}}
	e.procs = func(t time.Time) [][]string {
		return [][]string{{"1", "root", "0:03", "/init"}, {strconv.Itoa(4000 + int(t.Unix()%900)), "shell", "0:00", "ps"}}
	}
	return e
}

type adbStream struct {
	local, remote uint32
	out           [][]byte // waiting for the client's OKAY
	busy          bool
	closing       bool

	env  *simEnv // interactive shell
	line []byte

	sync *adbSync
}

// adbSync is one file transfer stream.
type adbSync struct {
	buf    []byte
	pipe   *io.PipeWriter
	done   chan upload
	target string
	mode   int64
	size   int64
}

type adbConn struct {
	s       *sensors
	c       net.Conn
	t       *turn
	v       *androidView
	ip      string
	hold    *lease
	emit    func(event)
	streams map[uint32]*adbStream
	next    uint32
}

func (s *sensors) handleADB(c net.Conn, log *sessionLogger, port int) {
	ip := srcIP(c)
	r := bufio.NewReader(c)
	setDeadline(c, streamIdle)
	hold := &lease{b: s.mem, src: sourceKey(ip), t: log.turn}
	defer hold.release()
	msg, err := readADBMessage(r, hold.need)
	if err != nil || msg.Command != adbCNXN {
		return
	}
	a := &adbConn{s: s, c: c, t: log.turn, ip: ip, hold: hold, v: s.android.view(ip, time.Now()), streams: map[uint32]*adbStream{}, emit: func(e event) {
		e.Proto, e.Port, e.SrcIP = "adb", port, ip
		log.emit(e)
	}}
	if a.t != nil {
		a.t.strict = true // a device drops everything when the connection ends
	}
	defer s.android.views.leave(a.v)
	defer func() {
		for _, st := range a.streams {
			a.end(st)
		}
	}()
	a.emit(event{Event: "handshake", Client: strings.TrimRight(string(msg.Data), "\x00")})
	if writeADBMessage(c, adbCNXN, 0x01000000, adbMaxData, []byte(s.id.Android.Banner)) != nil {
		return
	}
	for err == nil {
		setDeadline(c, streamIdle)
		// The size of a message is known before it arrives, and it takes its time.
		msg, err = readADBMessage(r, func(n int64) bool { return a.hold.need(a.waiting() + n) })
		if err != nil {
			return
		}
		switch msg.Command {
		case adbOPEN:
			err = a.open(msg)
		case adbOKAY:
			if st := a.streams[msg.Arg1]; st != nil {
				st.busy = false
				err = a.push(st)
			}
		case adbWRTE:
			st := a.streams[msg.Arg1]
			if st == nil {
				a.emit(event{Event: "write", Bytes: len(msg.Data), Data: printable(msg.Data)})
				continue
			}
			if err = writeADBMessage(c, adbOKAY, st.local, st.remote, nil); err == nil {
				err = a.input(st, msg.Data)
			}
		case adbCLSE:
			if st := a.streams[msg.Arg1]; st != nil {
				a.end(st)
				if !st.closing {
					err = writeADBMessage(c, adbCLSE, st.local, st.remote, nil)
				}
			}
		}
		if errors.Is(err, errGone) {
			a.rest(r)
		}
		msg.Data = nil
		if err == nil && !a.hold.set(a.waiting()) {
			err = errBusy
		}
		a.t.yield()
	}
}

// rest logs what a client had sent before it left. Nothing of it is answered.
func (a *adbConn) rest(r io.Reader) {
	setDeadline(a.c, time.Second)
	for {
		msg, err := readADBMessage(r, a.hold.need)
		if err != nil {
			return
		}
		switch msg.Command {
		case adbOPEN:
			a.emit(event{Event: "open", Command: logText(bytes.TrimRight(msg.Data, "\x00"))})
		case adbWRTE:
			a.emit(event{Event: "write", Bytes: len(msg.Data), Data: logText(msg.Data)})
		}
	}
}

func (a *adbConn) open(msg adbMessage) error {
	dest := strings.TrimRight(string(msg.Data), "\x00")
	a.emit(event{Event: "open", Command: logText([]byte(dest))})
	service, arg, _ := strings.Cut(dest, ":")
	known := map[string]bool{"shell": true, "exec": true, "sync": true, "reboot": true, "remount": true, "root": true, "unroot": true, "tcpip": true, "usb": true}
	if !known[service] || len(a.streams) >= adbMaxStreams || msg.Arg0 == 0 {
		return writeADBMessage(a.c, adbCLSE, 0, msg.Arg0, nil)
	}
	a.next++
	st := &adbStream{local: a.next, remote: msg.Arg0}
	a.streams[st.local] = st
	if err := writeADBMessage(a.c, adbOKAY, st.local, st.remote, nil); err != nil {
		return err
	}
	text := func(s string) error {
		st.out, st.closing = append(st.out, []byte(s)), true
		return a.push(st)
	}
	switch service {
	case "sync":
		st.sync = &adbSync{}
		return nil
	case "root":
		return text("adbd cannot run as root in production builds\n")
	case "unroot":
		return text("adbd not running as root\n")
	case "remount":
		return text("remount failed: Operation not permitted\n")
	case "tcpip":
		return text("restarting in TCP mode port: " + arg + "\n")
	case "usb":
		return text("restarting in USB mode\n")
	case "reboot":
		return io.EOF
	}
	e := a.s.android.env(a.v, time.Now())
	if arg == "" && service == "shell" {
		st.env = e
		st.out = append(st.out, []byte(a.s.id.Android.Prompt))
		return a.push(st)
	}
	var res simResult
	a.locked(func() { res = e.scriptResult(arg) })
	return a.answer(st, res, service == "shell", true)
}

// locked runs f under the view's lock, which is free again even if f panics.
func (a *adbConn) locked(f func()) {
	a.v.mu.Lock()
	defer a.v.mu.Unlock()
	f()
}

// end is the only way a stream goes. A file that is not complete is given up, and
// with it its place among the uploads.
func (a *adbConn) end(st *adbStream) {
	st.sync.abort()
	delete(a.streams, st.local)
}

// waiting is what the open streams keep in memory.
func (a *adbConn) waiting() int64 {
	n := int64(0)
	for _, st := range a.streams {
		for _, b := range st.out {
			n += int64(len(b)) + 24
		}
		if st.env != nil {
			n += st.env.kept
		}
		if st.sync != nil {
			n += int64(cap(st.sync.buf) + len(st.sync.target))
		}
	}
	return n
}

// scriptResult runs one command line and returns what it prints and when.
func (e *simEnv) scriptResult(text string) simResult {
	e.start, e.clock, e.segs, e.exit = time.Now(), 0, nil, false
	res, _ := e.runLine(text)
	return res
}

func (a *adbConn) answer(st *adbStream, res simResult, tty, last bool) error {
	begin := time.Now()
	for _, seg := range res.Segments {
		if wait := min(seg.At, 20*time.Second) - time.Since(begin); wait > 0 && !a.t.sleep(wait) {
			return errGone
		}
		b := seg.Data
		if tty {
			b = bytes.ReplaceAll(b, []byte("\n"), []byte("\r\n"))
		}
		st.out = append(st.out, b)
		if err := a.push(st); err != nil {
			return err
		}
	}
	if res.Forever {
		return nil // the program stays in the foreground
	}
	if wait := min(res.Duration, 20*time.Second) - time.Since(begin); wait > 0 && !a.t.sleep(wait) {
		return errGone
	}
	if last {
		st.closing = true
	}
	return a.push(st)
}

// push sends the next block of a stream. The protocol allows one block at a
// time; the client's OKAY asks for the following one.
func (a *adbConn) push(st *adbStream) error {
	if n := a.waiting(); n > adbMaxWaiting || !a.hold.set(n) {
		return errBusy
	}
	if st.busy {
		return nil
	}
	for len(st.out) > 0 && len(st.out[0]) == 0 {
		st.out = st.out[1:]
	}
	if len(st.out) == 0 {
		if st.closing {
			a.end(st)
			return writeADBMessage(a.c, adbCLSE, st.local, st.remote, nil)
		}
		return nil
	}
	b := st.out[0]
	n := min(len(b), adbMaxData)
	st.out[0], st.busy = b[n:], true
	return writeADBMessage(a.c, adbWRTE, st.local, st.remote, b[:n])
}

func (a *adbConn) input(st *adbStream, data []byte) error {
	if st.sync != nil {
		return a.syncInput(st, data)
	}
	if st.env == nil {
		a.emit(event{Event: "write", Bytes: len(data), Data: logText(data)})
		return nil
	}
	for i, b := range data {
		switch {
		case b == 4 && len(st.line) == 0:
			st.closing = true
			return a.push(st)
		case b == 127 || b == 8:
			if len(st.line) > 0 {
				st.line = st.line[:len(st.line)-1]
				st.out = append(st.out, []byte("\b \b"))
			}
			continue
		case b != '\n' && b != '\r':
			if len(st.line) < maxLineLength {
				st.line = append(st.line, b)
				if b >= 32 {
					st.out = append(st.out, []byte{b})
				}
			}
			continue
		}
		st.out = append(st.out, []byte("\r\n"))
		text := strings.TrimSpace(string(st.line))
		st.line = nil
		if text != "" {
			a.emit(event{Event: "command", Command: logText([]byte(text))})
			var res simResult
			a.locked(func() { res = st.env.scriptResult(text) })
			exit := st.env.exit
			if err := a.answer(st, res, true, exit); err != nil || exit || res.Forever {
				if rest := bytes.TrimSpace(data[i+1:]); len(rest) > 0 {
					a.emit(event{Event: "write", Bytes: len(rest), Data: logText(rest)})
				}
				return err
			}
		}
		st.out = append(st.out, []byte(a.s.id.Android.Prompt))
	}
	st.out = [][]byte{bytes.Join(st.out, nil)}
	return a.push(st)
}

var (
	errADBSync = errors.New("sync protocol")
	errGone    = errors.New("the client left")
)

func (y *adbSync) abort() {
	if y != nil && y.pipe != nil {
		y.pipe.CloseWithError(io.ErrUnexpectedEOF)
		<-y.done
		y.pipe = nil
	}
}

func adbSyncReply(id string, n uint32, data string) []byte {
	b := binary.LittleEndian.AppendUint32([]byte(id), n)
	return append(b, data...)
}

// syncInput reads the "sync:" service: STAT, LIST, RECV and SEND with its
// DATA/DONE blocks.
func (a *adbConn) syncInput(st *adbStream, data []byte) error {
	y := st.sync
	y.buf = append(y.buf, data...)
	held := 0
	put := func(b []byte) {
		held += len(b)
		st.out = append(st.out, b)
	}
	fail := func(msg string) { put(adbSyncReply("FAIL", uint32(len(msg)), msg)) }
	for len(y.buf) >= 8 {
		if held > adbMaxWaiting {
			return errBusy
		}
		id, n := string(y.buf[:4]), int(binary.LittleEndian.Uint32(y.buf[4:8]))
		if id == "DONE" {
			y.buf = y.buf[8:]
			if y.pipe == nil {
				fail("invalid data message")
				continue
			}
			y.pipe.Close()
			f := <-y.done
			y.pipe = nil
			note := ""
			if !f.kept {
				note = ", not kept"
			}
			a.emit(event{Event: "file_upload", Data: fmt.Sprintf("push to %s (%d bytes%s)", y.target, f.size, note), Bytes: int(f.size), Shasum: f.sha256})
			var err error
			a.locked(func() {
				err = a.v.fs.put(path.Clean("/"+y.target), &simFile{content: f.head, size: f.size, mode: uint32(y.mode) & 0o777, mtime: time.Now()})
			})
			if err != nil {
				fail("couldn't create file: No space left on device")
				continue
			}
			put(adbSyncReply("OKAY", 0, ""))
			continue
		}
		if n > 64<<10 {
			return errADBSync
		}
		if len(y.buf) < 8+n {
			break
		}
		arg := string(y.buf[8 : 8+n])
		y.buf = y.buf[8+n:]
		a.t.yield()
		switch id {
		case "DATA":
			if y.pipe == nil {
				continue // the rest of a refused file
			}
			if _, err := y.pipe.Write([]byte(arg)); err != nil {
				continue
			}
		case "SEND":
			y.abort()
			target, mode, _ := strings.Cut(arg, ",")
			y.target, y.mode = target, int64(smallInt(mode))
			done := a.s.uploads.begin(a.ip)
			if done == nil {
				fail("couldn't create file: Too many open files")
				continue
			}
			pr, pw := io.Pipe()
			y.pipe, y.done = pw, make(chan upload, 1)
			go func() {
				var u upload
				u.sha256, u.size, u.head, u.kept = a.s.uploads.save(a.ip, pr, a.s.uploads.maxFile)
				pr.CloseWithError(io.ErrShortWrite)
				done() // before anybody who waits for the file goes on
				y.done <- u
			}()
		case "STAT":
			var f *simFile
			a.locked(func() { f = a.v.fs.stat(arg) })
			b := []byte("STAT")
			var mode, size, at uint32
			if f != nil {
				mode, size, at = adbMode(f), uint32(f.size), uint32(a.mtime(f).Unix())
			}
			for _, x := range []uint32{mode, size, at} {
				b = binary.LittleEndian.AppendUint32(b, x)
			}
			put(b)
		case "LIST":
			held += 1 << 10 // walking the tree is work as well
			var all []byte
			a.locked(func() {
				for _, name := range a.v.fs.list(arg) {
					f := a.v.fs.stat(path.Join(arg, name))
					if f == nil {
						continue
					}
					all = append(all, "DENT"...)
					for _, x := range []uint32{adbMode(f), uint32(f.size), uint32(a.mtime(f).Unix()), uint32(len(name))} {
						all = binary.LittleEndian.AppendUint32(all, x)
					}
					all = append(all, name...)
				}
			})
			put(all)
			put(append([]byte("DONE"), make([]byte, 16)...))
		case "RECV":
			var f *simFile
			a.locked(func() { f = a.v.fs.stat(arg) })
			a.emit(event{Event: "command", Command: "pull " + logText([]byte(arg))})
			if f == nil {
				fail("open failed: No such file or directory")
				continue
			}
			if len(f.content) > 0 {
				put(adbSyncReply("DATA", uint32(len(f.content)), string(f.content)))
			}
			put(adbSyncReply("DONE", 0, ""))
		case "QUIT":
			st.closing = true
		default:
			return errADBSync
		}
	}
	return a.push(st)
}

func (a *adbConn) mtime(f *simFile) time.Time {
	if f.mtime.IsZero() {
		return a.v.fs.born
	}
	return f.mtime
}

func adbMode(f *simFile) uint32 {
	if f.dir {
		return 0o040000 | f.mode
	}
	return 0o100000 | f.mode
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}
