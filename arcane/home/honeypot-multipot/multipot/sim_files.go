package main

import (
	"fmt"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"
)

// The programs and pseudo-files a visitor looks at first: /proc, mounts, ls,
// df, ps, date, dd and the package managers. Formats differ between busybox and
// the GNU tools, so most of them have two forms.

func (e *simEnv) gnu() bool { return e.flavor == "dash" || e.flavor == "bash" }

type simMountRow struct{ dev, dst, kind, opts string }

func (e *simEnv) mountTable() []simMountRow {
	if e.flavor == "android" {
		return []simMountRow{{"rootfs", "/", "rootfs", "ro,seclabel,relatime"}, {"tmpfs", "/dev", "tmpfs", "rw,seclabel,nosuid,relatime,mode=755"}, {"proc", "/proc", "proc", "rw,relatime"}, {"sysfs", "/sys", "sysfs", "rw,seclabel,relatime"}, {"/dev/block/system", "/system", "ext4", "ro,seclabel,noatime,data=ordered"}, {"/dev/block/data", "/data", "ext4", "rw,seclabel,nosuid,nodev,noatime,data=ordered"}}
	}
	id := func(s string) string {
		h := redisHash(e.hostname + s)
		return strings.ToUpper(strconv.FormatUint(h, 32) + strconv.FormatUint(h*31, 32) + "ABCD")[:26]
	}
	long := func(s string) string {
		h := redisHash(e.hostname + s)
		return fmt.Sprintf("%016x%016x%016x%016x", h, h*3, h*7, h*11)
	}
	up := "/var/lib/docker/overlay2/" + long("u")
	rows := []simMountRow{
		{"overlay", "/", "overlay", "rw,relatime,lowerdir=/var/lib/docker/overlay2/l/" + id("a") + ":/var/lib/docker/overlay2/l/" + id("b") + ",upperdir=" + up + "/diff,workdir=" + up + "/work"},
		{"proc", "/proc", "proc", "rw,nosuid,nodev,noexec,relatime"},
		{"tmpfs", "/dev", "tmpfs", "rw,nosuid,size=65536k,mode=755,inode64"},
		{"devpts", "/dev/pts", "devpts", "rw,nosuid,noexec,relatime,gid=5,mode=620,ptmxmode=666"},
		{"sysfs", "/sys", "sysfs", "ro,nosuid,nodev,noexec,relatime"},
		{"cgroup", "/sys/fs/cgroup", "cgroup2", "ro,nosuid,nodev,noexec,relatime,nsdelegate,memory_recursiveprot"},
		{"mqueue", "/dev/mqueue", "mqueue", "rw,nosuid,nodev,noexec,relatime"},
		{"shm", "/dev/shm", "tmpfs", "rw,nosuid,nodev,noexec,relatime,size=65536k,inode64"},
	}
	for _, m := range e.fs.mounts {
		if m.dst != "/" && m.dst != "/proc/1/root" {
			rows = append(rows, simMountRow{"/dev/sda1", m.dst, "ext4", "rw,relatime"})
		}
	}
	for _, f := range []string{"resolv.conf", "hostname", "hosts"} {
		rows = append(rows, simMountRow{"/dev/sda1", "/etc/" + f, "ext4", "rw,relatime"})
	}
	return rows
}

func (e *simEnv) procFile(p string) (string, bool) {
	rest, ok := strings.CutPrefix(p, "/proc/")
	if !ok {
		return "", false
	}
	who, name, _ := strings.Cut(rest, "/")
	h := e.host
	switch who {
	case "mounts":
		who, name = "self", "mounts"
	case "cmdline":
		return "BOOT_IMAGE=/boot/vmlinuz-" + h.Kernel + " root=/dev/sda1 ro\n", true
	case "filesystems":
		return "nodev\tsysfs\nnodev\ttmpfs\nnodev\tproc\nnodev\tcgroup2\nnodev\toverlay\n\text4\n", true
	case "swaps":
		return "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n", true
	}
	if who != "self" && who != "1" && who != "thread-self" {
		return "", false
	}
	switch name {
	case "cgroup":
		return "0::/\n", true
	case "mounts":
		var b strings.Builder
		for _, m := range e.mountTable() {
			fmt.Fprintf(&b, "%s %s %s %s 0 0\n", m.dev, m.dst, m.kind, m.opts)
		}
		return b.String(), true
	case "comm":
		return "sh\n", true
	case "status":
		caps := "00000000a80425fb"
		seccomp := 2
		if e.privileged {
			caps, seccomp = "000001ffffffffff", 0
		}
		pid := 7
		if who == "1" {
			pid = 1
		}
		return fmt.Sprintf("Name:\t%s\nUmask:\t0022\nState:\t%s\nTgid:\t%d\nNgid:\t0\nPid:\t%d\nPPid:\t%d\nTracerPid:\t0\nUid:\t%d\t%d\t%d\t%d\nGid:\t%d\t%d\t%d\t%d\nFDSize:\t64\nGroups:\t0 \nNStgid:\t%d\nNSpid:\t%d\nNSpgid:\t1\nNSsid:\t1\nVmPeak:\t    2940 kB\nVmSize:\t    2940 kB\nVmLck:\t       0 kB\nVmPin:\t       0 kB\nVmHWM:\t    1344 kB\nVmRSS:\t    1344 kB\nThreads:\t1\nCapInh:\t0000000000000000\nCapPrm:\t%s\nCapEff:\t%s\nCapBnd:\t%s\nCapAmb:\t0000000000000000\nNoNewPrivs:\t0\nSeccomp:\t%d\nCpus_allowed_list:\t0-%d\nMems_allowed_list:\t0\n",
			map[bool]string{true: "sh", false: "cat"}[pid == 1], map[bool]string{true: "S (sleeping)", false: "R (running)"}[pid == 1], pid, pid, pid/7, e.uid, e.uid, e.uid, e.uid, e.uid, e.uid, e.uid, e.uid, pid, pid, caps, caps, caps, seccomp, h.NCPU-1), true
	}
	return "", false
}

/* ---------------- date ---------------- */

func simStrftime(f string, t time.Time) string {
	one := map[byte]string{'Y': "2006", 'm': "01", 'd': "02", 'H': "15", 'M': "04", 'S': "05", 'y': "06", 'b': "Jan", 'h': "Jan", 'B': "January", 'a': "Mon", 'A': "Monday", 'e': "_2", 'I': "03", 'p': "PM", 'Z': "UTC", 'z': "-0700", 'F': "2006-01-02", 'T': "15:04:05", 'R': "15:04", 'D': "01/02/06", 'c': "Mon Jan _2 15:04:05 2006", 'x': "01/02/06", 'X': "15:04:05"}
	var b strings.Builder
	for i := 0; i < len(f); i++ {
		if f[i] != '%' || i+1 >= len(f) {
			b.WriteByte(f[i])
			continue
		}
		i++
		switch c := f[i]; c {
		case 's':
			b.WriteString(strconv.FormatInt(t.Unix(), 10))
		case 'N':
			fmt.Fprintf(&b, "%09d", t.Nanosecond())
		case 'j':
			fmt.Fprintf(&b, "%03d", t.YearDay())
		case 'u':
			b.WriteString(strconv.Itoa((int(t.Weekday())+6)%7 + 1))
		case 'w':
			b.WriteString(strconv.Itoa(int(t.Weekday())))
		case 'n':
			b.WriteByte('\n')
		case 't':
			b.WriteByte('\t')
		case '%':
			b.WriteByte('%')
		default:
			if l, ok := one[c]; ok {
				b.WriteString(t.Format(l))
			} else {
				b.WriteString("%" + string(c))
			}
		}
	}
	return b.String()
}

func simDate(e *simEnv, a []string, io simIO) int {
	t := e.now().UTC()
	for i, w := range a[1:] {
		switch {
		case strings.HasPrefix(w, "+"):
			io.out.printf("%s\n", simStrftime(w[1:], t))
			return 0
		case w == "-d" && i+2 < len(a) && strings.HasPrefix(a[i+2], "@"):
			t = time.Unix(int64(smallInt(a[i+2][1:])), 0).UTC()
		case w == "-s" && !e.privileged:
			io.err.printf("date: can't set date: Operation not permitted\n")
			return 1
		}
	}
	io.out.printf("%s\n", t.Format("Mon Jan _2 15:04:05 UTC 2006"))
	return 0
}

/* ---------------- dd ---------------- */

func simSize(s string) int64 {
	n := int64(smallInt(s))
	if s == "" {
		return n
	}
	unit := strings.TrimLeft(s, "0123456789")
	n = min(n, 1<<30)
	switch strings.ToUpper(strings.TrimSuffix(unit, "B")) {
	case "K":
		n <<= 10
	case "M":
		n <<= 20
	case "G":
		n = min(n, 1<<10) << 30
	}
	return n // at most 2^50
}

func simDD(e *simEnv, a []string, io simIO) int {
	o := map[string]string{"bs": "512", "count": "-1"}
	for _, w := range a[1:] {
		if k, v, ok := strings.Cut(w, "="); ok {
			o[k] = v
		}
	}
	bs, count := simSize(o["bs"]), simSize(o["count"])
	if bs <= 0 {
		return 1
	}
	src := io.in
	total := int64(len(src))
	if in := o["if"]; in != "" {
		p := e.abs(in)
		f := e.fs.stat(p)
		switch {
		case p == "/dev/zero" || p == "/dev/urandom" || p == "/dev/random":
			if count < 0 {
				panic(errSimForever)
			}
			if count > 1<<40/bs {
				panic(errSimForever)
			}
			src, total = nil, bs*count
		case p == "/dev/null":
			src, total = nil, 0
		case f == nil:
			if e.gnu() {
				io.err.printf("dd: failed to open '%s': No such file or directory\n", in)
			} else {
				io.err.printf("dd: can't open '%s': No such file or directory\n", in)
			}
			return 1
		default:
			src, total = f.content, f.size
		}
	}
	if count >= 0 && count <= 1<<50/bs && total > bs*count {
		total = bs * count
	}
	free := (e.host.DiskKB - e.diskUsed()) << 10
	full := total > free && o["of"] != ""
	if full {
		total = free
	}
	took := time.Duration(float64(total)/2.1e9*1e9) + 700*time.Microsecond
	if total > 1<<30 {
		took = time.Duration(float64(total) / 4.1e8 * 1e9)
	}
	e.clock += took
	if int64(len(src)) > total {
		src = src[:total]
	}
	if of := o["of"]; of != "" {
		if e.fs.write(e.abs(of), src, false, 0, e.now()) != nil {
			io.err.printf("dd: can't open '%s': No such file or directory\n", of)
			return 1
		}
		if f := e.fs.stat(e.abs(of)); f != nil && !strings.HasPrefix(e.abs(of), "/dev/") {
			f.size = total
		}
	} else if src != nil {
		io.out.write(src)
	}
	part := 0
	if total%bs != 0 {
		part = 1
	}
	if full {
		io.err.printf("dd: error writing '%s': No space left on device\n", o["of"])
	}
	io.err.printf("%d+%d records in\n%d+%d records out\n", total/bs, part, total/bs, part)
	secs := took.Seconds()
	if e.gnu() {
		human := ""
		if total >= 1000 {
			human = " (" + simDecimal(float64(total), 1000, "kMGT", "B") + ", " + simDecimal(float64(total), 1024, "KMGT", "iB") + ")"
		}
		io.err.printf("%d bytes%s copied, %.6g s, %s/s\n", total, human, secs, simDecimal(float64(total)/secs, 1000, "kMGT", "B"))
	} else {
		io.err.printf("%d bytes (%s) copied, %.6f seconds, %s/s\n", total, strings.ReplaceAll(simDecimal(float64(total), 1024, "KMGT", "B"), " ", ""), secs, strings.ReplaceAll(simDecimal(float64(total)/secs, 1024, "KMGT", "B"), " ", ""))
	}
	if full {
		return 1
	}
	return 0
}

func simDecimal(f, base float64, units, tail string) string {
	if f < base {
		return fmt.Sprintf("%.0f B", f)
	}
	u := -1
	for f >= base && u < len(units)-1 {
		f /= base
		u++
	}
	if f < 10 {
		return fmt.Sprintf("%.1f %c%s", f, units[u], tail)
	}
	return fmt.Sprintf("%.0f %c%s", f, units[u], tail)
}

/* ---------------- df, mount, ps, env, lscpu ---------------- */

func (e *simEnv) diskUsed() int64 {
	return e.host.DiskKB*61/100 + int64(e.now().Unix()/600%4096)*4
}

func simDf(e *simEnv, a []string, io simIO) int {
	f, _ := simOpts(a, "t")
	type row struct {
		dev         string
		total, used int64
		dst         string
	}
	total, used := e.host.DiskKB, e.diskUsed()
	rows := []row{{"overlay", total, used, "/"}, {"tmpfs", 65536, 0, "/dev"}, {"shm", 65536, 0, "/dev/shm"}}
	if e.flavor == "android" {
		rows = []row{{"rootfs", e.host.MemKB / 2, 3300, "/"}, {"/dev/block/system", 1032088, 803212, "/system"}, {"/dev/block/data", total, used, "/data"}}
	} else {
		for _, m := range e.fs.mounts {
			if m.dst != "/" && m.dst != "/proc/1/root" {
				rows = append(rows, row{"/dev/sda1", total, used, m.dst})
			}
		}
		rows = append(rows, row{"/dev/sda1", total, used, "/etc/hosts"})
	}
	show := func(k int64) string {
		if !has(f, 'h') {
			return strconv.FormatInt(k, 10)
		}
		if e.gnu() {
			if k == 0 {
				return "0"
			}
			x, u := float64(k), "KMGT"
			i := 0
			for x >= 1024 && i < 3 {
				x /= 1024
				i++
			}
			if x < 9.95 {
				return fmt.Sprintf("%.1f%c", x+0.049, u[i])
			}
			return fmt.Sprintf("%d%c", int64(x+0.999), u[i])
		}
		if k == 0 {
			return "0"
		}
		x, u := float64(k), "KMGT"
		i := 0
		for x >= 1024 && i < 3 {
			x /= 1024
			i++
		}
		return fmt.Sprintf("%.1f%c", x, u[i])
	}
	pct := func(r row) int64 { return (r.used*100 + r.total - 1) / r.total }
	if !e.gnu() {
		size, avail := "1K-blocks", "Available"
		if has(f, 'h') {
			size = "     Size"
		}
		io.out.printf("Filesystem           %s      Used %s Use%% Mounted on\n", size, avail)
		for _, r := range rows {
			io.out.printf("%-20s %9s %9s %9s %3d%% %s\n", r.dev, show(r.total), show(r.used), show(r.total-r.used), pct(r), r.dst)
		}
		return 0
	}
	head := []string{"Filesystem", "1K-blocks", "Used", "Available", "Use%", "Mounted on"}
	if has(f, 'h') {
		head[1], head[3] = "Size", "Avail"
	}
	table := [][]string{head}
	for _, r := range rows {
		table = append(table, []string{r.dev, show(r.total), show(r.used), show(r.total - r.used), strconv.FormatInt(pct(r), 10) + "%", r.dst})
	}
	width := make([]int, 5)
	width[0] = 14
	width[1] = 5
	width[2] = 5
	width[3] = 5
	for _, r := range table {
		for i := range width {
			width[i] = max(width[i], len(r[i]))
		}
	}
	if has(f, 'h') {
		width[1], width[2], width[3] = max(4, width[1]-1), max(4, width[2]-1), max(5, width[3])
	}
	for _, r := range table {
		io.out.printf("%-*s %*s %*s %*s %*s %s\n", width[0], r[0], width[1], r[1], width[2], r[2], width[3], r[3], width[4], r[4], r[5])
	}
	return 0
}

func simMountCmd(e *simEnv, a []string, io simIO) int {
	if len(a) > 1 {
		if e.privileged {
			return 0
		}
		if e.gnu() {
			io.err.printf("mount: %s: permission denied.\n", a[len(a)-1])
			return 32
		}
		io.err.printf("mount: permission denied (are you root?)\n")
		return 1
	}
	for _, m := range e.mountTable() {
		io.out.printf("%s on %s type %s (%s)\n", m.dev, m.dst, m.kind, m.opts)
	}
	return 0
}

func simPs(e *simEnv, a []string, io simIO) int {
	rows := [][]string{}
	if e.procs != nil {
		rows = e.procs(e.now())
	}
	if n := len(rows); n > 0 {
		rows[n-1][3] = strings.Join(a, " ")
	}
	opts := strings.Join(a[1:], "")
	switch {
	case !e.gnu():
		if e.flavor == "android" {
			io.out.printf("USER      PID   PPID  VSIZE  RSS   WCHAN              PC  NAME\n")
			for i, r := range rows {
				io.out.printf("%-9s %-5s %-5d %-6d %-5d %-10s %s S %s\n", r[1], r[0], i, 2800+i*640, 900+i*44, "SyS_epoll_", "00000000", r[3])
			}
			return 0
		}
		io.out.printf("PID   USER     TIME  COMMAND\n")
		for _, r := range rows {
			io.out.printf("%5s %-8s %5s %s\n", r[0], r[1], r[2], r[3])
		}
	case strings.ContainsAny(opts, "ux"):
		io.out.printf("USER         PID %%CPU %%MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\n")
		for i, r := range rows {
			stat := "Ss"
			if i > 0 {
				stat = "S"
			}
			if i == len(rows)-1 {
				stat = "R"
			}
			io.out.printf("%-8s %7s  0.0  0.0 %6d %5d ?        %-4s %s   0:00 %s\n", r[1], r[0], 2900+i*2090, 1844+i*594, stat, e.fs.born.UTC().Format("15:04"), r[3])
		}
	case strings.Contains(opts, "f"):
		io.out.printf("UID          PID    PPID  C STIME TTY          TIME CMD\n")
		for i, r := range rows {
			io.out.printf("%-8s %7s %7d  0 %s ?        00:00:00 %s\n", r[1], r[0], min(i, 1), e.fs.born.UTC().Format("15:04"), r[3])
		}
	default:
		io.out.printf("    PID TTY          TIME CMD\n")
		for _, r := range rows {
			io.out.printf("%7s ?        00:00:00 %s\n", r[0], path.Base(strings.Fields(r[3] + " ")[0]))
		}
	}
	return 0
}

func (e *simEnv) envList() []string {
	var rest []string
	for k, v := range e.vars {
		switch k {
		case "PATH", "HOSTNAME", "HOME", "PWD", "SHLVL":
		default:
			rest = append(rest, k+"="+v)
		}
	}
	sort.Strings(rest)
	p, h, u := "PATH="+e.vars["PATH"], "HOSTNAME="+e.vars["HOSTNAME"], "HOME="+e.vars["HOME"]
	if e.depth == 0 {
		return append(append([]string{p, h}, rest...), u)
	}
	out := []string{h}
	if e.flavor == "busybox" {
		out = append(out, "SHLVL=1")
	}
	out = append(append(append(out, u), rest...), p, "PWD="+e.cwd)
	return out
}

func simLscpu(e *simEnv, _ []string, io simIO) int {
	h := e.host
	vendor := "GenuineIntel"
	if strings.HasPrefix(h.CPUModel, "AMD") {
		vendor = "AuthenticAMD"
	}
	for _, r := range [][2]string{{"Architecture", h.Arch}, {"CPU op-mode(s)", "32-bit, 64-bit"}, {"Address sizes", "48 bits physical, 48 bits virtual"}, {"Byte Order", "Little Endian"}, {"CPU(s)", strconv.Itoa(h.NCPU)}, {"On-line CPU(s) list", fmt.Sprintf("0-%d", h.NCPU-1)}, {"Vendor ID", vendor}, {"Model name", h.CPUModel}, {"Thread(s) per core", "1"}, {"Core(s) per socket", strconv.Itoa(h.NCPU)}, {"Socket(s)", "1"}, {"Hypervisor vendor", "KVM"}, {"Virtualization type", "full"}, {"NUMA node(s)", "1"}, {"NUMA node0 CPU(s)", fmt.Sprintf("0-%d", h.NCPU-1)}} {
		io.out.printf("%-41s%s\n", r[0]+":", r[1])
	}
	return 0
}

/* ---------------- ls ---------------- */

func (e *simEnv) blocks(n *simFile) int64 {
	if n.link != "" || n.device != "" {
		return 0
	}
	if n.dir {
		return 4
	}
	return (n.size + 4095) / 4096 * 4
}

func simLs(e *simEnv, a []string, io simIO) int {
	f, dirs := simOpts(a, "")
	if len(dirs) == 0 {
		dirs = []string{e.cwd}
	}
	sort.Strings(dirs)
	long := has(f, 'l')
	type row struct {
		name  string
		n     *simFile
		links int
		size  int64
	}
	show := func(names []string, at string) {
		rows, wl, ws := []row{}, 1, 1
		for _, name := range names {
			e.step()
			p := path.Join(at, name)
			n := e.fs.stat(p)
			if n == nil {
				continue
			}
			r := row{name, n, 1, n.size}
			if n.dir {
				r.links, r.size = 2, 4096
				if long {
					for _, k := range e.fs.list(p) {
						if x := e.fs.stat(path.Join(p, k)); x != nil && x.dir {
							r.links++
						}
					}
				}
			}
			wl, ws = max(wl, len(strconv.Itoa(r.links))), max(ws, len(strconv.FormatInt(r.size, 10)))
			rows = append(rows, r)
		}
		for _, r := range rows {
			if !long {
				io.out.printf("%s\n", r.name)
				continue
			}
			t := r.n.mtime
			if t.IsZero() {
				t = e.fs.born
			}
			when := simLsDate(t.UTC(), e.now().UTC())
			mode, name := simModeString(r.n), r.name
			switch {
			case r.n.link != "":
				mode, name, r.links, r.size = "lrwxrwxrwx", name+" -> "+r.n.link, 1, int64(len(r.n.link))
			case r.n.device != "":
				mode = "c" + mode[1:]
				if !e.gnu() {
					io.out.printf("%s %4d %-8s %-8s %8s %s %s\n", mode, 1, "root", "root", r.n.device, when, name)
				} else {
					io.out.printf("%s %*d root root %s %s %s\n", mode, wl, 1, strings.ReplaceAll(r.n.device, "  ", ""), when, name)
				}
				continue
			}
			if e.gnu() {
				io.out.printf("%s %*d root root %*d %s %s\n", mode, wl, r.links, ws, r.size, when, name)
			} else {
				io.out.printf("%s %4d %-8s %-8s %9d %s %s\n", mode, r.links, "root", "root", r.size, when, name)
			}
		}
	}
	code := 0
	for i, d := range dirs {
		e.step()
		at := e.abs(d)
		n := e.fs.stat(at)
		if n == nil {
			if e.gnu() {
				io.err.printf("ls: cannot access '%s': No such file or directory\n", d)
				code = 2
			} else {
				io.err.printf("ls: %s: No such file or directory\n", d)
				code = 1
			}
			continue
		}
		if !n.dir || has(f, 'd') {
			// Paths given on the command line keep their spelling.
			if strings.HasPrefix(d, "/") {
				show([]string{d}, "/")
			} else {
				show([]string{d}, e.cwd)
			}
			continue
		}
		if len(dirs) > 1 {
			if i > 0 {
				io.out.printf("\n")
			}
			io.out.printf("%s:\n", d)
		}
		var names []string
		if has(f, 'a') {
			names = append(names, ".", "..")
		}
		var total int64
		for _, name := range e.fs.list(at) {
			if !has(f, 'a') && !has(f, 'A') && strings.HasPrefix(name, ".") {
				continue
			}
			names = append(names, name)
			if x := e.fs.stat(path.Join(at, name)); x != nil {
				total += e.blocks(x)
			}
		}
		if long {
			if has(f, 'a') {
				total += 8
			}
			io.out.printf("total %d\n", total)
		}
		show(names, at)
	}
	return code
}

/* ---------------- package managers ---------------- */

func simApt(e *simEnv, a []string, io simIO) int {
	code, debian := "jammy", false
	if f := e.fs.stat("/etc/os-release"); f != nil {
		for _, l := range strings.Split(string(f.content), "\n") {
			if v, ok := strings.CutPrefix(l, "VERSION_CODENAME="); ok {
				code = v
			}
			debian = debian || l == "ID=debian"
		}
	}
	type source struct{ host, dir, suite string }
	src := []source{{"archive.ubuntu.com", "ubuntu", code}, {"security.ubuntu.com", "ubuntu", code + "-security"}, {"archive.ubuntu.com", "ubuntu", code + "-updates"}, {"archive.ubuntu.com", "ubuntu", code + "-backports"}}
	if debian {
		src = []source{{"deb.debian.org", "debian", code}, {"deb.debian.org", "debian", code + "-updates"}, {"deb.debian.org", "debian-security", code + "-security"}}
	}
	verb := ""
	for _, w := range a[1:] {
		switch {
		case strings.HasPrefix(w, "-"):
		case verb == "":
			verb = w
		case verb == "install":
			e.clock += 400 * time.Millisecond
			io.out.printf("Reading package lists...\nBuilding dependency tree...\nReading state information...\n")
			io.err.printf("E: Unable to locate package %s\n", w)
			return 100
		}
	}
	if verb != "update" {
		return 0
	}
	for range 3 {
		for i, s := range src {
			io.out.printf("Ign:%d http://%s/%s %s InRelease\n", i+1, s.host, s.dir, s.suite)
		}
		e.clock += 2 * time.Second
	}
	for i, s := range src {
		io.out.printf("Err:%d http://%s/%s %s InRelease\n  Temporary failure resolving '%s'\n", i+1, s.host, s.dir, s.suite, s.host)
	}
	io.out.printf("Reading package lists...\n")
	for _, s := range src {
		io.err.printf("W: Failed to fetch http://%s/%s/dists/%s/InRelease  Temporary failure resolving '%s'\n", s.host, s.dir, s.suite, s.host)
	}
	io.err.printf("W: Some index files failed to download. They have been ignored, or old ones used instead.\n")
	return 0
}
