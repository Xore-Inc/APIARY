package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// dockerIdentity is the "docker" section of the identity file.
type dockerIdentity struct {
	// Seed keeps derived values (layer directories, MAC addresses, endpoint IDs)
	// stable for this installation and unknown to everyone else.
	Seed        string        `json:"seed"`
	Version     orderedObject `json:"version"`
	Info        orderedObject `json:"info"`
	BuilderPing string        `json:"builder_version"`
	Host        simHost       `json:"host"`
	HostUser    string        `json:"host_user"`
	Files       []simFileSpec `json:"files"`
	Resolver    string        `json:"resolver"`
	Images      []dockerImage `json:"images"`
	Containers  []*dockerCtr  `json:"containers"`
	Networks    []*dockerNet  `json:"networks"`
	Volumes     []*dockerVol  `json:"volumes"`

	base map[string]*simFile
	api  [2]int
	min  [2]int
}

type dockerImage struct {
	ID           string            `json:"id"`
	Tags         []string          `json:"tags"`
	Digest       string            `json:"digest"`
	Created      fileTime          `json:"created"`
	Size         int64             `json:"size"`
	Layers       []dockerLayer     `json:"layers"`
	Cmd          []string          `json:"cmd"`
	Entrypoint   []string          `json:"entrypoint"`
	Env          []string          `json:"env"`
	User         string            `json:"user"`
	WorkingDir   string            `json:"working_dir"`
	Labels       map[string]string `json:"labels"`
	ExposedPorts []string          `json:"exposed_ports"`
	Comment      string            `json:"comment"`
	Family       string            `json:"family"` // busybox, dash, bash, none
	Bins         []string          `json:"bins"`
	Files        []simFileSpec     `json:"files"`
	// Say holds what a program of the image prints for a fixed command line,
	// such as "nginx -v".
	Say     map[string]string `json:"say"`
	History []dockerStep      `json:"history"` // oldest first
	// Present images are on the machine from the start; the others can be
	// pulled, because the registry mirror has them.
	Present bool `json:"present"`

	base    map[string]*simFile
	mine    bool
	ownBase bool
}

type dockerStep struct {
	Created fileTime `json:"created"`
	By      string   `json:"by"`
	Comment string   `json:"comment"`
	Size    int64    `json:"size"`
}

type dockerLayer struct {
	Digest string `json:"digest"`
	DiffID string `json:"diff_id"`
	Size   int64  `json:"size"`
}

type dockerNet struct {
	Name     string            `json:"name"`
	ID       string            `json:"id"`
	Created  fileTime          `json:"created"`
	Driver   string            `json:"driver"`
	Subnet   string            `json:"subnet"`
	Gateway  string            `json:"gateway"`
	Internal bool              `json:"internal"`
	Options  map[string]string `json:"options"`
	Labels   map[string]string `json:"labels"`

	mine bool
}

type dockerVol struct {
	Name    string            `json:"name"`
	Created fileTime          `json:"created"`
	Labels  map[string]string `json:"labels"`
	Size    int64             `json:"size"`

	mine bool
}

type dockerPort struct {
	IP      string `json:"ip"`
	Private int    `json:"private"`
	Public  int    `json:"public"`
	Proto   string `json:"proto"`
}

type dockerMount struct {
	Type   string `json:"type"` // bind or volume
	Name   string `json:"name"`
	Source string `json:"source"`
	Dest   string `json:"dest"`
	RO     bool   `json:"ro"`
}

type dockerLogLine struct {
	At     fileTime `json:"at"`
	Stream string   `json:"stream"`
	Text   string   `json:"text"`
}

// dockerCtr is one container: from the identity file, or created by a visitor.
type dockerCtr struct {
	ID         string            `json:"id"`
	Name       string            `json:"name"`
	Image      string            `json:"image"`
	Created    fileTime          `json:"created"`
	Started    fileTime          `json:"started"`
	Finished   fileTime          `json:"finished"`
	ExitCode   int               `json:"exit_code"`
	Entrypoint []string          `json:"entrypoint"`
	Cmd        []string          `json:"cmd"`
	Env        []string          `json:"env"`
	User       string            `json:"user"`
	Workdir    string            `json:"workdir"`
	Hostname   string            `json:"hostname"`
	Labels     map[string]string `json:"labels"`
	Network    string            `json:"network"`
	IP         string            `json:"ip"`
	Ports      []dockerPort      `json:"ports"`
	Mounts     []dockerMount     `json:"mounts"`
	Restart    string            `json:"restart"`
	Privileged bool              `json:"privileged"`
	Procs      []string          `json:"procs"`
	Logs       []dockerLogLine   `json:"logs"`
	Memory     int64             `json:"memory"`

	image     *dockerImage
	tty       bool
	stdin     bool
	autoRm    bool
	pidMode   string
	exposed   []string
	hostCfg   map[string]json.RawMessage
	paused    bool
	stoppedAt time.Time
	stopCode  int
	restarts  int
	run       *simResult
	fs        *simFS
	mine      bool
	execs     []string
}

func (d *dockerIdentity) validate() error {
	if len(d.Seed) < 32 {
		return errors.New("docker.seed is too short")
	}
	for _, k := range []string{"Version", "ApiVersion", "MinAPIVersion"} {
		if d.Version.str(k) == "" {
			return fmt.Errorf("docker.version.%s missing", k)
		}
	}
	if d.Info.str("ID") == "" || d.Info.str("Name") == "" {
		return errors.New("docker.info.ID or Name missing")
	}
	if d.Host.NCPU < 1 || d.Host.MemKB < 1 || d.Host.Kernel == "" || d.Host.BootedAt.IsZero() || d.Host.DiskKB < 1 {
		return errors.New("docker.host is incomplete")
	}
	var ok bool
	if d.api, ok = parseAPIVersion(d.Version.str("ApiVersion")); !ok {
		return errors.New("docker.version.ApiVersion is not N.N")
	}
	if d.min, ok = parseAPIVersion(d.Version.str("MinAPIVersion")); !ok {
		return errors.New("docker.version.MinAPIVersion is not N.N")
	}
	d.base = newSimBase(d.Files)
	seen := map[string]bool{}
	for i := range d.Images {
		im := &d.Images[i]
		if !strings.HasPrefix(im.ID, "sha256:") || len(im.ID) != 71 || len(im.Tags) == 0 || len(im.Layers) == 0 {
			return fmt.Errorf("docker.images[%d] is incomplete", i)
		}
		im.base = newSimBase(append(simRootDirs(im.Family, im.merged(), im.Created), im.Files...))
	}
	for i, c := range d.Containers {
		if c == nil || len(c.ID) != 64 || c.Name == "" || seen[c.Name] || c.Started.IsZero() || c.Created.IsZero() {
			return fmt.Errorf("docker.containers[%d] is incomplete", i)
		}
		seen[c.Name] = true
		if c.image = d.imageByRef(c.Image); c.image == nil {
			return fmt.Errorf("docker.containers[%d]: its image is not listed", i)
		}
	}
	for i, n := range d.Networks {
		if n == nil || len(n.ID) != 64 || n.Name == "" {
			return fmt.Errorf("docker.networks[%d] is incomplete", i)
		}
	}
	for i, v := range d.Volumes {
		if v == nil || v.Name == "" {
			return fmt.Errorf("docker.volumes[%d] is incomplete", i)
		}
	}
	return nil
}

// merged reports whether /bin and friends are links into /usr, as they are in
// the images of current Debian and Ubuntu.
func (im *dockerImage) merged() bool {
	if im.Family != "dash" && im.Family != "bash" {
		return false
	}
	for _, f := range im.Files {
		if f.Path == "/etc/os-release" {
			return !strings.Contains(f.Content, "ID=debian") || !strings.Contains(f.Content, `VERSION_ID="11"`)
		}
	}
	return true
}

const simProcNames = "acpi bus fs irq sys sysvipc driver tty buddyinfo cgroups cmdline consoles cpuinfo crypto devices diskstats dma execdomains fb filesystems interrupts iomem ioports kallsyms kcore key-users keys kmsg kpagecgroup kpagecount kpageflags loadavg locks mdstat meminfo misc modules mounts mtrr net pagetypeinfo partitions sched_debug schedstat scsi self slabinfo softirqs stat swaps sysrq-trigger thread-self timer_list uptime version version_signature vmallocinfo vmstat zoneinfo"

func simRootDirs(family string, merged bool, built fileTime) []simFileSpec {
	if family == "none" {
		return nil
	}
	var out []simFileSpec
	for _, d := range strings.Fields("bin dev etc home lib media mnt opt proc root run sbin srv sys tmp usr var usr/bin usr/lib usr/local usr/local/bin usr/sbin usr/share usr/include usr/games usr/src var/log var/cache var/opt var/spool/cron var/run var/tmp var/lib var/spool etc/init.d dev/mqueue dev/pts dev/shm proc/1 sys/block sys/bus sys/class sys/dev sys/devices sys/firmware sys/fs sys/fs/cgroup sys/hypervisor sys/kernel sys/module sys/power") {
		s := simFileSpec{Path: "/" + d, Dir: true, MTime: built, Mode: map[string]uint32{"tmp": 0o1777, "var/tmp": 0o1777, "dev/shm": 0o1777, "root": 0o700, "proc": 0o555, "sys": 0o555}[d]}
		switch top, _, _ := strings.Cut(d, "/"); top {
		case "dev", "proc", "sys":
			s.MTime = fileTime{}
		}
		if merged && (d == "bin" || d == "sbin" || d == "lib") {
			s.Link = "usr/" + d
		}
		out = append(out, s)
	}
	if merged {
		for _, d := range []string{"lib32", "lib64", "libx32"} {
			out = append(out, simFileSpec{Path: "/" + d, Dir: true, Link: "usr/" + d, MTime: built})
		}
	}
	if merged || family == "dash" || family == "bash" {
		out = append(out, simFileSpec{Path: "/boot", Dir: true, MTime: built})
	}
	for i, f := range strings.Fields(simProcNames) {
		out = append(out, simFileSpec{Path: "/proc/" + f, Dir: i < 8 || f == "scsi", Mode: map[bool]uint32{true: 0o555, false: 0o444}[i < 8 || f == "scsi"], Link: map[string]string{"mounts": "self/mounts", "net": "self/net", "self": "1", "thread-self": "1/task/1"}[f]})
	}
	for _, f := range strings.Fields("null zero full random urandom tty core fd ptmx stderr stdin stdout") {
		out = append(out, simFileSpec{Path: "/dev/" + f, Mode: 0o666, Link: map[string]string{"core": "/proc/kcore", "fd": "/proc/self/fd", "ptmx": "pts/ptmx", "stderr": "/proc/self/fd/2", "stdin": "/proc/self/fd/0", "stdout": "/proc/self/fd/1"}[f], Device: map[string]string{"null": "1,   3", "zero": "1,   5", "full": "1,   7", "random": "1,   8", "urandom": "1,   9", "tty": "5,   0"}[f]})
	}
	return out
}

func parseAPIVersion(s string) ([2]int, bool) {
	a, b, ok := strings.Cut(s, ".")
	if !ok {
		return [2]int{}, false
	}
	x, e1 := strconv.Atoi(a)
	y, e2 := strconv.Atoi(b)
	return [2]int{x, y}, e1 == nil && e2 == nil
}

func apiLess(a, b [2]int) bool { return a[0] < b[0] || a[0] == b[0] && a[1] < b[1] }

// derive returns n hex characters that depend on the seed and the labels only.
func (d *dockerIdentity) derive(n int, labels ...string) string {
	m := hmac.New(sha256.New, []byte(d.Seed))
	m.Write([]byte(strings.Join(labels, "\x00")))
	return hex.EncodeToString(m.Sum(nil))[:n]
}

func (d *dockerIdentity) mac(id string) string {
	h := d.derive(12, "mac", id)
	b, _ := hex.DecodeString(h)
	b[0] = b[0]&0xfe | 0x02
	return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", b[0], b[1], b[2], b[3], b[4], b[5])
}

func (d *dockerIdentity) pid(id string) int {
	n, _ := strconv.ParseInt(d.derive(4, "pid", id), 16, 32)
	return 1200 + int(n)%58000
}

/* ---------------- image references ---------------- */

// normalizeRef turns what a client may write into "name:tag" or "name@digest"
// the way the daemon shows it (no docker.io/library prefix).
func normalizeRef(ref string) string {
	ref = strings.TrimPrefix(ref, "docker.io/")
	ref = strings.TrimPrefix(ref, "index.docker.io/")
	ref = strings.TrimPrefix(ref, "library/")
	if strings.Contains(ref, "@") {
		return ref
	}
	if !strings.Contains(ref[strings.LastIndexByte(ref, '/')+1:], ":") {
		ref += ":latest"
	}
	return ref
}

func refName(ref string) string {
	if i := strings.IndexByte(ref, '@'); i >= 0 {
		ref = ref[:i]
	}
	if i := strings.LastIndexByte(ref, ':'); i > strings.LastIndexByte(ref, '/') {
		return ref[:i]
	}
	return ref
}

func (d *dockerIdentity) imageByRef(ref string) *dockerImage {
	n := normalizeRef(ref)
	for i := range d.Images {
		if d.Images[i].matches(ref, n) {
			return &d.Images[i]
		}
	}
	return nil
}

func (im *dockerImage) matches(ref, normalized string) bool {
	for _, t := range im.Tags {
		if t == normalized || refName(t)+"@"+im.Digest == normalized {
			return true
		}
	}
	bare := strings.TrimPrefix(ref, "sha256:")
	return len(bare) >= 4 && isHex(bare) && strings.HasPrefix(strings.TrimPrefix(im.ID, "sha256:"), bare)
}

func isHex(s string) bool {
	for i := 0; i < len(s); i++ {
		if !(s[i] >= '0' && s[i] <= '9' || s[i] >= 'a' && s[i] <= 'f') {
			return false
		}
	}
	return s != ""
}

func newDockerID() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

/* ---------------- what one source sees ----------------
   Every source address has its own view: the machine from the identity file
   plus what that source changed. Nobody sees another visitor's changes. */

const (
	dockerMaxView       = 3 << 20
	dockerMaxBytes      = 40 << 20
	dockerMaxContainers = 40
	dockerMaxExecs      = 200
	dockerMaxVars       = 2048
)

type dockerExec struct {
	id      string
	ctr     *dockerCtr
	argv    []string
	env     []string
	user    string
	workdir string
	tty     bool
	stdin   bool
	stdout  bool
	stderr  bool
	priv    bool
	started bool
	exit    *int
	until   time.Time
	pid     int
}

type dockerView struct {
	visitor
	ctrs     []*dockerCtr
	images   []*dockerImage
	nets     []*dockerNet
	vols     []*dockerVol
	execs    map[string]*dockerExec
	host     *simFS
	tagsGone map[string]bool
}

type dockerStore struct {
	id    *dockerIdentity
	views *visitors[*dockerView]
}

func newDockerStore(id *dockerIdentity) dockerStore {
	return dockerStore{id: id, views: newVisitors[*dockerView](dockerMaxView, dockerMaxBytes)}
}

// view returns what one source sees; views.leave gives it back.
func (s *dockerStore) view(ip string, now time.Time) *dockerView {
	return s.views.enter(ip, now, s.fresh)
}

func (s *dockerStore) fresh() *dockerView {
	v := &dockerView{execs: map[string]*dockerExec{}, tagsGone: map[string]bool{}}
	v.host = &simFS{base: s.id.base, born: s.id.Host.BootedAt.Time, quota: &v.size}
	for _, c := range s.id.Containers {
		cp := *c
		cp.Labels = maps.Clone(c.Labels)
		// Read only, and clipped: adding to one makes a copy of it.
		cp.Entrypoint, cp.Cmd, cp.Env = slices.Clip(c.Entrypoint), slices.Clip(c.Cmd), slices.Clip(c.Env)
		cp.Ports, cp.Mounts, cp.Logs, cp.Procs = slices.Clip(c.Ports), slices.Clip(c.Mounts), slices.Clip(c.Logs), slices.Clip(c.Procs)
		v.ctrs = append(v.ctrs, &cp)
	}
	for i := range s.id.Images {
		if s.id.Images[i].Present {
			v.images = append(v.images, &s.id.Images[i])
		}
	}
	for _, n := range s.id.Networks {
		cp := *n
		cp.Labels, cp.Options = maps.Clone(n.Labels), maps.Clone(n.Options)
		v.nets = append(v.nets, &cp)
	}
	for _, x := range s.id.Volumes {
		cp := *x
		cp.Labels = maps.Clone(x.Labels)
		v.vols = append(v.vols, &cp)
	}
	return v
}

func textCost(lists ...[]string) int64 {
	n := 0
	for _, l := range lists {
		for _, s := range l {
			n += len(s) + 32
		}
	}
	return int64(n)
}

func labelCost(m map[string]string) int64 {
	n := 0
	for k, v := range m {
		n += len(k) + len(v) + 96
	}
	return int64(n)
}

func (c *dockerCtr) bytes() int64 {
	n := int64(0)
	if c.fs != nil {
		n += c.fs.bytes()
	}
	if c.run != nil {
		for _, s := range c.run.Segments {
			n += int64(len(s.Data)) + 64
		}
	}
	if !c.mine {
		return n
	}
	n += 2048 + textCost(c.Cmd, c.Entrypoint, c.Env, c.exposed, []string{c.Name, c.Image, c.User, c.Workdir, c.Hostname, c.Network, c.Restart, c.pidMode}) + labelCost(c.Labels)
	for _, m := range c.Mounts {
		n += int64(len(m.Name)+len(m.Source)+len(m.Dest)) + 160
	}
	for _, p := range c.Ports {
		n += int64(len(p.IP)+len(p.Proto)) + 80
	}
	for k, raw := range c.hostCfg {
		n += int64(len(k)+len(raw)) + 96
	}
	return n
}

// account sets the size of a view after a request. What belongs to the identity
// is shared and costs nothing.
func (v *dockerView) account() {
	n := v.host.bytes()
	for _, c := range v.ctrs {
		n += c.bytes()
	}
	for _, x := range v.execs {
		n += 256 + textCost(x.argv, x.env, []string{x.user, x.workdir})
	}
	for _, im := range v.images {
		if im.mine {
			n += 512 + textCost(im.Tags)
		}
		if im.ownBase {
			n += 60 << 10
		}
	}
	for _, x := range v.nets {
		if x.mine {
			n += 256 + int64(len(x.Name)+len(x.Driver)) + labelCost(x.Labels) + labelCost(x.Options)
		}
	}
	for _, x := range v.vols {
		if x.mine {
			n += 128 + int64(len(x.Name)) + labelCost(x.Labels)
		}
	}
	for t := range v.tagsGone {
		n += int64(len(t)) + 64
	}
	v.size.set(n)
}

func (v *dockerView) drop(c *dockerCtr) {
	v.ctrs = slices.DeleteFunc(v.ctrs, func(x *dockerCtr) bool { return x == c })
	for id, x := range v.execs {
		if x.ctr == c {
			delete(v.execs, id)
		}
	}
	if c.fs != nil {
		// A session that is still open must not keep filling it.
		c.fs.over, c.fs.gone = nil, true
	}
}

func (v *dockerView) find(ref string) *dockerCtr {
	ref = strings.TrimPrefix(ref, "/")
	for _, c := range v.ctrs {
		if c.ID == ref || c.Name == ref {
			return c
		}
	}
	if len(ref) >= 1 && isHex(ref) {
		var hit *dockerCtr
		for _, c := range v.ctrs {
			if strings.HasPrefix(c.ID, ref) {
				if hit != nil {
					return nil
				}
				hit = c
			}
		}
		return hit
	}
	return nil
}

func (v *dockerView) image(ref string) *dockerImage {
	n := normalizeRef(ref)
	for _, im := range v.images {
		if im.matches(ref, n) && !v.tagsGone[n] {
			return im
		}
	}
	return nil
}

func (v *dockerView) network(ref string) *dockerNet {
	for _, n := range v.nets {
		if n.Name == ref || len(ref) >= 4 && strings.HasPrefix(n.ID, ref) {
			return n
		}
	}
	return nil
}

/* ---------------- container state over time ---------------- */

func (c *dockerCtr) state(now time.Time) (status string, exit int, finished time.Time) {
	if c.Started.IsZero() {
		return "created", 0, time.Time{}
	}
	if !c.stoppedAt.IsZero() {
		return "exited", c.stopCode, c.stoppedAt
	}
	if !c.Finished.IsZero() {
		return "exited", c.ExitCode, c.Finished.Time
	}
	if c.run != nil && !c.run.Forever {
		if end := c.Started.Add(c.run.Duration); !now.Before(end) {
			if !c.restartsItself() {
				return "exited", c.run.Exit, end
			}
			if c.run.Duration < 10*time.Second {
				return "restarting", c.run.Exit, now.Add(-now.Sub(end) % time.Minute)
			}
		}
	}
	if c.paused {
		return "paused", 0, time.Time{}
	}
	return "running", 0, time.Time{}
}

func (c *dockerCtr) restartsItself() bool {
	return c.Restart == "always" || c.Restart == "unless-stopped" || c.Restart == "on-failure" && c.run != nil && c.run.Exit != 0
}

// since returns when the current run began and how often the restart policy has
// started the container again.
func (c *dockerCtr) since(now time.Time) (time.Time, int) {
	if c.run == nil || c.run.Forever || !c.restartsItself() || !c.stoppedAt.IsZero() {
		return c.Started.Time, c.restarts
	}
	gone := now.Sub(c.Started.Time)
	if c.run.Duration >= 10*time.Second {
		n := int(gone / c.run.Duration)
		return c.Started.Add(time.Duration(n) * c.run.Duration), c.restarts + n
	}
	n := 0
	for wait := 100 * time.Millisecond; gone > c.run.Duration+wait && n < 1000; n++ {
		gone -= c.run.Duration + wait
		wait = min(2*wait, time.Minute)
	}
	return now.Add(-gone), c.restarts + n
}

func (c *dockerCtr) running(now time.Time) bool {
	s, _, _ := c.state(now)
	return s == "running" || s == "paused"
}

func (c *dockerCtr) argv() []string {
	return append(append([]string{}, c.Entrypoint...), c.Cmd...)
}

func (c *dockerCtr) command() string {
	a := c.argv()
	if len(a) == 0 {
		return ""
	}
	var rest []string
	for _, s := range a[1:] {
		if strings.ContainsRune(s, ' ') {
			s = "'" + s + "'"
		}
		rest = append(rest, s)
	}
	return strings.TrimSpace(a[0] + " " + strings.Join(rest, " "))
}

// humanDuration is the wording the daemon uses in "Up 3 days".
func humanDuration(d time.Duration) string {
	if s := int(d.Seconds()); s < 1 {
		return "Less than a second"
	} else if s == 1 {
		return "1 second"
	} else if s < 60 {
		return fmt.Sprintf("%d seconds", s)
	}
	if m := int(d.Minutes()); m == 1 {
		return "About a minute"
	} else if m < 60 {
		return fmt.Sprintf("%d minutes", m)
	}
	if h := int(d.Hours() + 0.5); h == 1 {
		return "About an hour"
	} else if h < 48 {
		return fmt.Sprintf("%d hours", h)
	} else if h < 24*7*2 {
		return fmt.Sprintf("%d days", h/24)
	} else if h < 24*30*2 {
		return fmt.Sprintf("%d weeks", h/24/7)
	} else if h < 24*365*2 {
		return fmt.Sprintf("%d months", h/24/30)
	}
	return fmt.Sprintf("%d years", int(d.Hours())/24/365)
}

func (c *dockerCtr) statusText(now time.Time) string {
	s, code, fin := c.state(now)
	switch s {
	case "created":
		return "Created"
	case "running":
		from, _ := c.since(now)
		return "Up " + humanDuration(now.Sub(from))
	case "paused":
		return "Up " + humanDuration(now.Sub(c.Started.Time)) + " (Paused)"
	case "restarting":
		return fmt.Sprintf("Restarting (%d) %s ago", code, humanDuration(now.Sub(fin)))
	}
	return fmt.Sprintf("Exited (%d) %s ago", code, humanDuration(now.Sub(fin)))
}

/* ---------------- running a command line in the model ---------------- */

func (s *dockerStore) env(v *dockerView, c *dockerCtr, extraEnv []string, user, workdir string, now time.Time) *simEnv {
	if c.fs == nil {
		c.fs = &simFS{base: c.image.base, born: c.Created.Time, quota: &v.size}
		for _, m := range c.Mounts {
			if m.Type == "bind" {
				c.fs.mounts = append(c.fs.mounts, simMount{dst: path.Clean(m.Dest), src: m.Source, fs: v.host})
			}
		}
		if c.pidMode == "host" {
			c.fs.mounts = append(c.fs.mounts, simMount{dst: "/proc/1/root", src: "/", fs: v.host})
		}
	}
	host := s.id.Host
	e := &simEnv{flavor: c.image.Family, host: &host, hostname: c.Hostname, user: "root", fs: c.fs, vars: map[string]string{"HOME": "/root", "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "HOSTNAME": c.Hostname}, cwd: "/", start: now, ip: c.IP, bins: map[string]bool{}}
	if e.hostname == "" {
		e.hostname = c.ID[:12]
	}
	if c.Network == "host" {
		e.hostname = host.Hostname
	}
	e.vars["HOSTNAME"] = e.hostname
	etc := func(s string) *simFile {
		return &simFile{content: []byte(s), size: int64(len(s)), mode: 0o644, mtime: c.Started.Time}
	}
	hosts := "127.0.0.1\tlocalhost\n::1\tlocalhost ip6-localhost ip6-loopback\nfe00::\tip6-localnet\nff00::\tip6-mcastprefix\nff02::1\tip6-allnodes\nff02::2\tip6-allrouters\n"
	if c.IP != "" {
		hosts += c.IP + "\t" + e.hostname + "\n"
	}
	c.fs.given = map[string]*simFile{"/etc/hostname": etc(e.hostname + "\n"), "/etc/hosts": etc(hosts), "/etc/resolv.conf": etc("nameserver " + containerResolver(c, s.id) + "\n"), "/.dockerenv": {mode: 0o755, mtime: c.Created.Time}}
	e.groups = "0(root)"
	if c.image.Family == "busybox" {
		e.groups = "0(root),10(wheel)"
		if e.fs.stat("/etc/alpine-release") != nil {
			e.groups = "0(root),0(root),1(bin),2(daemon),3(sys),4(adm),6(disk),10(wheel),11(floppy),20(dialout),26(tape),27(video)"
		}
	}
	e.say, e.privileged = c.image.Say, c.Privileged
	if a := c.argv(); len(a) > 0 && isShellName(a[0]) && len(c.Procs) == 0 {
		e.pid = "1"
	}
	for _, b := range c.image.Bins {
		e.bins[b] = true
	}
	for _, kv := range append(append([]string{}, c.Env...), extraEnv...) {
		if k, val, ok := strings.Cut(kv, "="); ok && len(e.vars) < dockerMaxVars {
			e.vars[k] = val
		}
	}
	if user == "" {
		user = c.User
	}
	if user != "" && user != "0" && user != "root" && user != "0:0" {
		name, _, _ := strings.Cut(user, ":")
		e.user, e.uid = name, 1000
		if n, err := strconv.Atoi(name); err == nil {
			e.uid = n
		}
		e.groups = fmt.Sprintf("%d(%s)", e.uid, name)
	}
	for _, w := range []string{c.Workdir, workdir} {
		if w != "" {
			e.cwd = path.Clean("/" + w)
		}
	}
	argv := c.argv()
	e.procs = func(t time.Time) [][]string {
		rows := [][]string{}
		if len(c.Procs) > 0 {
			for i, p := range c.Procs {
				rows = append(rows, []string{strconv.Itoa(1 + i*7), "root", "0:00", p})
			}
		} else {
			rows = append(rows, []string{"1", "root", "0:00", strings.Join(argv, " ")})
		}
		return append(rows, []string{strconv.Itoa(6 + max(1, e.steps) + len(c.Procs)*int(20+t.Unix()%400)), "root", "0:00", "ps"})
	}
	return e
}

// containerResolver: user-defined networks have the daemon's own resolver.
func containerResolver(c *dockerCtr, id *dockerIdentity) string {
	if n := c.netMode(); n != "bridge" && n != "host" && n != "none" {
		return "127.0.0.11"
	}
	host, _, _ := strings.Cut(id.Resolver, ":")
	return host
}

func sortedCopy(s []string) []string {
	c := append([]string(nil), s...)
	sort.Strings(c)
	return c
}
