package main

import (
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"
)

// The JSON documents of the Engine API, in the daemon's own field order.

type docPort struct {
	IP          string `json:",omitempty"`
	PrivatePort int
	PublicPort  int `json:",omitempty"`
	Type        string
}

type docEndpoint struct {
	IPAMConfig          *struct{}
	Links               []string
	Aliases             []string
	MacAddress          string
	DriverOpts          map[string]string
	GwPriority          int
	NetworkID           string
	EndpointID          string
	Gateway             string
	IPAddress           string
	IPPrefixLen         int
	IPv6Gateway         string
	GlobalIPv6Address   string
	GlobalIPv6PrefixLen int
	DNSNames            []string
}

type docMount struct {
	Type        string
	Name        string `json:",omitempty"`
	Source      string
	Destination string
	Driver      string `json:",omitempty"`
	Mode        string
	RW          bool
	Propagation string
}

type docContainer struct {
	ID         string `json:"Id"`
	Names      []string
	Image      string
	ImageID    string
	Command    string
	Created    int64
	Ports      []docPort
	SizeRw     int64 `json:",omitempty"`
	SizeRootFs int64 `json:",omitempty"`
	Labels     map[string]string
	State      string
	Status     string
	HostConfig struct{ NetworkMode string }
	Networks   struct {
		Networks map[string]docEndpoint
	} `json:"NetworkSettings"`
	Mounts []docMount
}

func dockerTime(t time.Time) string {
	if t.IsZero() {
		return "0001-01-01T00:00:00Z"
	}
	return t.UTC().Format(time.RFC3339Nano)
}

func (c *dockerCtr) netMode() string {
	if c.Network == "" {
		return "bridge"
	}
	return c.Network
}

func (s *dockerStore) endpoints(v *dockerView, c *dockerCtr, live bool) map[string]docEndpoint {
	mode := c.netMode()
	n := v.network(mode)
	e := docEndpoint{}
	if n != nil && !c.Started.IsZero() {
		e.NetworkID = n.ID
	}
	if live && n != nil {
		e.EndpointID = s.id.derive(64, "endpoint", c.ID, c.Started.String())
		if n.Subnet != "" {
			e.MacAddress = s.id.mac(c.ID)
			e.Gateway, e.IPAddress = n.Gateway, c.IP
			if _, p, err := net.ParseCIDR(n.Subnet); err == nil {
				e.IPPrefixLen, _ = p.Mask.Size()
			}
			if n.Name != "bridge" {
				e.Aliases = []string{c.Name}
				e.DNSNames = []string{c.Name, c.ID[:12]}
			}
		}
	}
	name := mode
	if n != nil {
		name = n.Name
	}
	return map[string]docEndpoint{name: e}
}

func (c *dockerCtr) mountDocs() []docMount {
	out := []docMount{}
	for _, m := range c.Mounts {
		d := docMount{Type: m.Type, Name: m.Name, Source: m.Source, Destination: m.Dest, RW: !m.RO}
		if m.Type == "volume" {
			d.Driver, d.Mode = "local", "z"
			d.Source = "/var/lib/docker/volumes/" + m.Name + "/_data"
		} else {
			d.Propagation = "rprivate"
			if m.Source == "/" {
				d.Propagation = "rslave"
			}
			if m.RO {
				d.Mode = "ro"
			}
		}
		out = append(out, d)
	}
	return out
}

func (s *dockerStore) listDoc(v *dockerView, c *dockerCtr, now time.Time, size bool) docContainer {
	state, _, _ := c.state(now)
	live := state == "running" || state == "paused"
	d := docContainer{ID: c.ID, Names: []string{"/" + c.Name}, Image: c.Image, ImageID: c.image.ID, Command: c.command(), Created: c.Created.Unix(), Ports: []docPort{}, Labels: c.Labels, State: state, Status: c.statusText(now), Mounts: c.mountDocs()}
	if d.Labels == nil {
		d.Labels = map[string]string{}
	}
	d.HostConfig.NetworkMode = c.netMode()
	d.Networks.Networks = s.endpoints(v, c, live)
	if live {
		for _, p := range c.Ports {
			doc := docPort{IP: p.IP, PrivatePort: p.Private, PublicPort: p.Public, Type: p.Proto}
			d.Ports = append(d.Ports, doc)
			if p.IP == "0.0.0.0" {
				doc.IP = "::"
				d.Ports = append(d.Ports, doc)
			}
		}
	}
	if size {
		d.SizeRootFs = c.image.Size
		if c.fs != nil {
			for _, f := range c.fs.over {
				d.SizeRw += f.size
			}
		}
		d.SizeRootFs += d.SizeRw
	}
	return d
}

type docBinding struct{ HostIp, HostPort string }

func (c *dockerCtr) bindings(expand bool) map[string][]docBinding {
	out := map[string][]docBinding{}
	for _, p := range c.Ports {
		k := fmt.Sprintf("%d/%s", p.Private, p.Proto)
		if p.Public == 0 {
			if _, ok := out[k]; !ok && expand {
				out[k] = nil
			}
			continue
		}
		ip := p.IP
		if !expand && ip == "0.0.0.0" {
			ip = ""
		}
		out[k] = append(out[k], docBinding{ip, strconv.Itoa(p.Public)})
		if expand && p.IP == "0.0.0.0" {
			out[k] = append(out[k], docBinding{"::", strconv.Itoa(p.Public)})
		}
	}
	return out
}

type docState struct {
	Status     string
	Running    bool
	Paused     bool
	Restarting bool
	OOMKilled  bool
	Dead       bool
	Pid        int
	ExitCode   int
	Error      string
	StartedAt  string
	FinishedAt string
}

func (s *dockerStore) inspectDoc(v *dockerView, c *dockerCtr, now time.Time) orderedObject {
	state, code, fin := c.state(now)
	live := state == "running" || state == "paused"
	from, restarts := c.since(now)
	st := docState{Status: state, Running: live || state == "restarting", Paused: state == "paused", Restarting: state == "restarting", ExitCode: code, StartedAt: dockerTime(from), FinishedAt: dockerTime(fin)}
	if live {
		st.Pid = s.id.pid(c.ID + c.Started.String())
	}
	dir := "/var/lib/docker/containers/" + c.ID + "/"
	var o orderedObject
	o.values = map[string]jsonRaw{}
	argv := c.argv()
	p, args := "", []string{}
	if len(argv) > 0 {
		p, args = argv[0], argv[1:]
	}
	o.set("Id", c.ID)
	o.set("Created", dockerTime(c.Created.Time))
	o.set("Path", p)
	o.set("Args", args)
	o.set("State", st)
	o.set("Image", c.image.ID)
	started := !c.Started.IsZero()
	file := func(n string) string {
		if !started {
			return ""
		}
		return dir + n
	}
	o.set("ResolvConfPath", file("resolv.conf"))
	o.set("HostnamePath", file("hostname"))
	o.set("HostsPath", file("hosts"))
	o.set("LogPath", file(c.ID+"-json.log"))
	o.set("Name", "/"+c.Name)
	o.set("RestartCount", restarts)
	o.set("Driver", s.id.Info.str("Driver"))
	o.set("Platform", "linux")
	o.set("MountLabel", "")
	o.set("ProcessLabel", "")
	profile := ""
	if strings.Contains(string(s.id.Info.values["SecurityOptions"]), "name=apparmor") {
		profile = "docker-default"
		if c.Privileged {
			profile = "unconfined"
		}
	}
	if c.Started.IsZero() {
		profile = ""
	}
	o.set("AppArmorProfile", profile)
	var execs []string
	if live {
		for _, x := range c.execs {
			if e := v.execs[x]; e != nil && e.started && now.Before(e.until) {
				execs = append(execs, x)
			}
		}
	}
	o.set("ExecIDs", execs)
	o.set("HostConfig", c.hostConfigDoc(s.id))
	layer := s.id.derive(64, "layer", c.ID)
	lower := "/var/lib/docker/overlay2/" + layer + "-init/diff"
	for i := len(c.image.Layers) - 1; i >= 0; i-- {
		lower += ":/var/lib/docker/overlay2/" + s.id.derive(64, "image-layer", c.image.Layers[i].DiffID) + "/diff"
	}
	base := "/var/lib/docker/overlay2/" + layer
	o.set("GraphDriver", struct {
		Data struct{ ID, LowerDir, MergedDir, UpperDir, WorkDir string }
		Name string
	}{struct{ ID, LowerDir, MergedDir, UpperDir, WorkDir string }{c.ID, lower, base + "/merged", base + "/diff", base + "/work"}, s.id.Info.str("Driver")})
	o.set("Mounts", c.mountDocs())
	exposed := map[string]struct{}{}
	for _, pt := range c.Ports {
		exposed[fmt.Sprintf("%d/%s", pt.Private, pt.Proto)] = struct{}{}
	}
	for _, pt := range append(append([]string{}, c.image.ExposedPorts...), c.exposed...) {
		exposed[pt] = struct{}{}
	}
	host := c.Hostname
	if host == "" {
		host = c.ID[:12]
	}
	if c.Network == "host" {
		host = s.id.Host.Hostname
	}
	labels := c.Labels
	if labels == nil {
		labels = map[string]string{}
	}
	cfg := orderedObject{values: map[string]jsonRaw{}}
	cfg.set("Hostname", host)
	cfg.set("Domainname", "")
	cfg.set("User", c.User)
	cfg.set("AttachStdin", false)
	cfg.set("AttachStdout", false)
	cfg.set("AttachStderr", false)
	if len(exposed) > 0 {
		cfg.set("ExposedPorts", exposed)
	}
	cfg.set("Tty", c.tty)
	cfg.set("OpenStdin", c.stdin)
	cfg.set("StdinOnce", false)
	cfg.set("Env", append(append([]string{}, c.Env...), missingEnv(c.Env, c.image.Env)...))
	cfg.set("Cmd", c.Cmd)
	cfg.set("Image", c.Image)
	cfg.set("Volumes", nil)
	cfg.set("WorkingDir", c.Workdir)
	cfg.set("Entrypoint", c.Entrypoint)
	cfg.set("OnBuild", nil)
	cfg.set("Labels", labels)
	o.set("Config", cfg)
	ep := s.endpoints(v, c, live)
	var one docEndpoint
	if n := v.network(c.netMode()); n != nil && n.Name == "bridge" {
		one = ep["bridge"]
	}
	sandbox, key := "", ""
	ports := map[string][]docBinding{}
	if live {
		sandbox = s.id.derive(64, "sandbox", c.ID, c.Started.String())
		key = "/var/run/docker/netns/" + sandbox[:12]
		if c.Network == "host" {
			key = "/var/run/docker/netns/default"
		}
		ports = c.bindings(true)
		for k := range exposed {
			if _, ok := ports[k]; !ok {
				ports[k] = nil
			}
		}
	}
	o.set("NetworkSettings", struct {
		Bridge                 string
		SandboxID              string
		SandboxKey             string
		Ports                  map[string][]docBinding
		HairpinMode            bool
		LinkLocalIPv6Address   string
		LinkLocalIPv6PrefixLen int
		SecondaryIPAddresses   []string
		SecondaryIPv6Addresses []string
		EndpointID             string
		Gateway                string
		GlobalIPv6Address      string
		GlobalIPv6PrefixLen    int
		IPAddress              string
		IPPrefixLen            int
		IPv6Gateway            string
		MacAddress             string
		Networks               map[string]docEndpoint
	}{SandboxID: sandbox, SandboxKey: key, Ports: ports, EndpointID: one.EndpointID, Gateway: one.Gateway, IPAddress: one.IPAddress, IPPrefixLen: one.IPPrefixLen, MacAddress: one.MacAddress, Networks: ep})
	return o
}

func missingEnv(have, more []string) []string {
	var out []string
	for _, kv := range more {
		k, _, _ := strings.Cut(kv, "=")
		found := false
		for _, h := range have {
			found = found || strings.HasPrefix(h, k+"=")
		}
		if !found {
			out = append(out, kv)
		}
	}
	return out
}

// hostConfigDoc starts from the defaults and lets what the client sent win.
func (c *dockerCtr) hostConfigDoc(id *dockerIdentity) orderedObject {
	o := orderedObject{values: map[string]jsonRaw{}}
	var binds []string
	for _, m := range c.Mounts {
		src := m.Source
		if m.Type == "volume" {
			src = m.Name
		}
		b := src + ":" + m.Dest
		if m.RO {
			b += ":ro"
		}
		binds = append(binds, b)
	}
	restart := c.Restart
	if restart == "" {
		restart = "no"
	}
	var pb map[string][]docBinding
	if b := c.bindings(false); len(b) > 0 {
		pb = b
	}
	masked := strings.Fields("/proc/asound /proc/acpi /proc/interrupts /proc/kcore /proc/keys /proc/latency_stats /proc/timer_list /proc/timer_stats /proc/sched_debug /proc/scsi /sys/firmware /sys/devices/virtual/powercap")
	for i := 0; i < id.Host.NCPU; i++ {
		masked = append(masked, fmt.Sprintf("/sys/devices/system/cpu/cpu%d/thermal_throttle", i))
	}
	readonly := strings.Fields("/proc/bus /proc/fs /proc/irq /proc/sys /proc/sysrq-trigger")
	var secopt []string
	if c.Privileged {
		masked, readonly, secopt = nil, nil, []string{"label=disable"}
	}
	// The command line client sends empty lists; a bare API request leaves null.
	empty := []string{}
	if c.mine {
		empty = nil
	}
	var oom any
	if c.Started.IsZero() {
		oom = false
	}
	for _, kv := range []struct {
		k string
		v any
	}{
		{"Binds", binds}, {"ContainerIDFile", ""}, {"LogConfig", jsonRaw(`{"Type":"json-file","Config":{}}`)}, {"NetworkMode", c.netMode()}, {"PortBindings", pb},
		{"RestartPolicy", jsonRaw(fmt.Sprintf(`{"Name":%q,"MaximumRetryCount":0}`, restart))}, {"AutoRemove", c.autoRm}, {"VolumeDriver", ""}, {"VolumesFrom", nil}, {"ConsoleSize", []int{0, 0}},
		{"CapAdd", nil}, {"CapDrop", nil}, {"CgroupnsMode", "private"}, {"Dns", empty}, {"DnsOptions", empty}, {"DnsSearch", empty}, {"ExtraHosts", nil}, {"GroupAdd", nil}, {"IpcMode", "private"},
		{"Cgroup", ""}, {"Links", nil}, {"OomScoreAdj", 0}, {"PidMode", c.pidMode}, {"Privileged", c.Privileged}, {"PublishAllPorts", false}, {"ReadonlyRootfs", false}, {"SecurityOpt", secopt},
		{"UTSMode", ""}, {"UsernsMode", ""}, {"ShmSize", 67108864}, {"Runtime", "runc"}, {"Isolation", ""}, {"CpuShares", 0}, {"Memory", c.Memory}, {"NanoCpus", 0}, {"CgroupParent", ""}, {"BlkioWeight", 0},
		{"BlkioWeightDevice", empty}, {"BlkioDeviceReadBps", empty}, {"BlkioDeviceWriteBps", empty}, {"BlkioDeviceReadIOps", empty}, {"BlkioDeviceWriteIOps", empty}, {"CpuPeriod", 0}, {"CpuQuota", 0},
		{"CpuRealtimePeriod", 0}, {"CpuRealtimeRuntime", 0}, {"CpusetCpus", ""}, {"CpusetMems", ""}, {"Devices", empty}, {"DeviceCgroupRules", nil}, {"DeviceRequests", nil}, {"MemoryReservation", 0},
		{"MemorySwap", c.Memory * 2}, {"MemorySwappiness", nil}, {"OomKillDisable", oom}, {"PidsLimit", nil}, {"Ulimits", empty}, {"CpuCount", 0}, {"CpuPercent", 0}, {"IOMaximumIOps", 0}, {"IOMaximumBandwidth", 0},
		{"MaskedPaths", masked}, {"ReadonlyPaths", readonly},
	} {
		o.set(kv.k, kv.v)
		if sent, ok := c.hostCfg[kv.k]; ok && string(sent) != "null" && kv.k != "NetworkMode" {
			o.set(kv.k, sent)
		}
	}
	return o
}

type docImage struct {
	Containers  int
	Created     int64
	ID          string `json:"Id"`
	Labels      map[string]string
	ParentID    string `json:"ParentId"`
	RepoDigests []string
	RepoTags    []string
	SharedSize  int64
	Size        int64
}

func (v *dockerView) tags(im *dockerImage) []string {
	out := []string{}
	for _, t := range im.Tags {
		if !v.tagsGone[t] {
			out = append(out, t)
		}
	}
	return out
}

func (im *dockerImage) digests() []string {
	if im.Digest == "" {
		return []string{}
	}
	seen := map[string]bool{}
	out := []string{}
	for _, t := range im.Tags {
		if n := refName(t); !seen[n] {
			seen[n] = true
			out = append(out, n+"@"+im.Digest)
		}
	}
	return out
}

func (v *dockerView) imageDocs(shared bool) []docImage {
	out := []docImage{}
	for _, im := range v.images {
		d := docImage{Created: im.Created.Unix(), ID: im.ID, Labels: im.Labels, RepoDigests: im.digests(), RepoTags: v.tags(im), SharedSize: -1, Size: im.Size}
		if shared {
			d.SharedSize = 0
			for _, c := range v.ctrs {
				if c.image == im {
					d.Containers++
				}
			}
		}
		out = append(out, d)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Created > out[j].Created })
	return out
}

func (s *dockerStore) imageInspect(v *dockerView, im *dockerImage) orderedObject {
	o := orderedObject{values: map[string]jsonRaw{}}
	top := im.Layers[len(im.Layers)-1]
	dir := func(l dockerLayer) string {
		return "/var/lib/docker/overlay2/" + s.id.derive(64, "image-layer", l.DiffID)
	}
	data := orderedObject{values: map[string]jsonRaw{}}
	if len(im.Layers) > 1 {
		lower := []string{}
		for i := len(im.Layers) - 2; i >= 0; i-- {
			lower = append(lower, dir(im.Layers[i])+"/diff")
		}
		data.set("LowerDir", strings.Join(lower, ":"))
	}
	data.set("MergedDir", dir(top)+"/merged")
	data.set("UpperDir", dir(top)+"/diff")
	data.set("WorkDir", dir(top)+"/work")
	graph := orderedObject{values: map[string]jsonRaw{}}
	graph.set("Data", data)
	graph.set("Name", s.id.Info.str("Driver"))
	diffs := []string{}
	for _, l := range im.Layers {
		diffs = append(diffs, l.DiffID)
	}
	cfg := orderedObject{values: map[string]jsonRaw{}}
	cfg.set("Cmd", im.Cmd)
	cfg.set("Entrypoint", im.Entrypoint)
	cfg.set("Env", im.Env)
	if len(im.ExposedPorts) > 0 {
		ports := map[string]struct{}{}
		for _, p := range im.ExposedPorts {
			ports[p] = struct{}{}
		}
		cfg.set("ExposedPorts", ports)
	}
	cfg.set("Labels", im.Labels)
	cfg.set("OnBuild", nil)
	cfg.set("User", im.User)
	cfg.set("Volumes", nil)
	cfg.set("WorkingDir", im.WorkingDir)
	for _, kv := range []struct {
		k string
		v any
	}{
		{"Id", im.ID}, {"RepoTags", v.tags(im)}, {"RepoDigests", im.digests()}, {"Parent", ""}, {"Comment", im.Comment}, {"Created", dockerTime(im.Created.Time)}, {"DockerVersion", ""}, {"Author", ""},
		{"Architecture", s.id.Version.str("Arch")}, {"Os", "linux"}, {"Size", im.Size}, {"GraphDriver", graph}, {"RootFS", struct {
			Type   string
			Layers []string
		}{"layers", diffs}}, {"Metadata", jsonRaw(`{"LastTagTime":"0001-01-01T00:00:00Z"}`)}, {"Config", cfg},
	} {
		o.set(kv.k, kv.v)
	}
	return o
}

type docIPAM struct {
	Driver  string
	Options map[string]string
	Config  []docIPAMConfig
}

type docIPAMConfig struct {
	Subnet  string `json:",omitempty"`
	Gateway string `json:",omitempty"`
}

type docNetCtr struct {
	Name        string
	EndpointID  string
	MacAddress  string
	IPv4Address string
	IPv6Address string
}

type docNetwork struct {
	Name       string
	ID         string `json:"Id"`
	Created    string
	Scope      string
	Driver     string
	EnableIPv4 bool
	EnableIPv6 bool
	IPAM       docIPAM
	Internal   bool
	Attachable bool
	Ingress    bool
	ConfigFrom struct{ Network string }
	ConfigOnly bool
	Containers map[string]docNetCtr
	Options    map[string]string
	Labels     map[string]string
}

func (s *dockerStore) networkDoc(v *dockerView, n *dockerNet, now time.Time, withCtrs bool) docNetwork {
	d := docNetwork{Name: n.Name, ID: n.ID, Created: dockerTime(n.Created.Time), Scope: "local", Driver: n.Driver, EnableIPv4: true, IPAM: docIPAM{Driver: "default"}, Internal: n.Internal, Containers: map[string]docNetCtr{}, Options: n.Options, Labels: n.Labels}
	if n.Subnet != "" {
		d.IPAM.Config = []docIPAMConfig{{Subnet: n.Subnet, Gateway: n.Gateway}}
	}
	if d.Options == nil {
		d.Options = map[string]string{}
	}
	if d.Labels == nil {
		d.Labels = map[string]string{}
	}
	if withCtrs {
		for _, c := range v.ctrs {
			if v.network(c.netMode()) != n || !c.running(now) {
				continue
			}
			e := s.endpoints(v, c, true)[n.Name]
			doc := docNetCtr{Name: c.Name, EndpointID: e.EndpointID, MacAddress: e.MacAddress}
			if e.IPAddress != "" {
				doc.IPv4Address = fmt.Sprintf("%s/%d", e.IPAddress, e.IPPrefixLen)
			}
			d.Containers[c.ID] = doc
		}
	}
	return d
}

type docVolume struct {
	CreatedAt  string
	Driver     string
	Labels     map[string]string
	Mountpoint string
	Name       string
	Options    map[string]string
	Scope      string
	UsageData  *docUsage `json:",omitempty"`
}

type docUsage struct {
	RefCount int
	Size     int64
}

func (vol *dockerVol) doc() docVolume {
	return docVolume{CreatedAt: vol.Created.UTC().Format(time.RFC3339), Driver: "local", Labels: vol.Labels, Mountpoint: "/var/lib/docker/volumes/" + vol.Name + "/_data", Name: vol.Name, Scope: "local"}
}

// infoDoc is the info document of the identity file with the counters that move.
func (s *dockerStore) infoDoc(v *dockerView, now time.Time) orderedObject {
	o := s.id.Info.clone()
	run, paused, stopped := 0, 0, 0
	for _, c := range v.ctrs {
		switch st, _, _ := c.state(now); st {
		case "running", "restarting":
			run++
		case "paused":
			paused++
		default:
			stopped++
		}
	}
	o.set("Containers", len(v.ctrs))
	o.set("ContainersRunning", run)
	o.set("ContainersPaused", paused)
	o.set("ContainersStopped", stopped)
	o.set("Images", len(v.images))
	wobble := int(now.Unix()/7) % 9
	o.set("NFd", 28+run*9+wobble)
	o.set("NGoroutines", 52+run*11+wobble*2)
	o.set("SystemTime", dockerTime(now))
	return o
}

func (s *dockerStore) statsDoc(c *dockerCtr, now time.Time) orderedObject {
	h := s.id.Host
	up := now.Sub(h.BootedAt.Time)
	age := now.Sub(c.Started.Time)
	weight := int64(s.id.pid(c.ID)%40 + 3)
	total := age.Milliseconds() * weight * 1000
	mem := int64(6+weight*5) << 20
	mem += (now.Unix() / 5 % 37) << 14
	if c.mine {
		// A visitor's shell or sleep: hardly any memory, no measurable load.
		mem, total, weight = 420<<10+weight<<12, 21000000+weight*400000, 0
	}
	limit := h.MemKB << 10
	if c.Memory > 0 {
		limit = c.Memory
	}
	cpu := func(back int64) jsonRaw {
		t := total - back*weight*1000000
		return jsonRaw(fmt.Sprintf(`{"cpu_usage":{"total_usage":%d,"usage_in_kernelmode":%d,"usage_in_usermode":%d},"system_cpu_usage":%d,"online_cpus":%d,"throttling_data":{"periods":0,"throttled_periods":0,"throttled_time":0}}`, t, t*3/10, t-t*3/10, (up.Milliseconds()-back*1000)*int64(h.NCPU)*1000000, h.NCPU))
	}
	o := orderedObject{values: map[string]jsonRaw{}}
	o.set("name", "/"+c.Name)
	o.set("id", c.ID)
	o.set("read", dockerTime(now))
	o.set("preread", dockerTime(now.Add(-1003*time.Millisecond)))
	o.set("pids_stats", jsonRaw(fmt.Sprintf(`{"current":%d,"limit":%d}`, max(1, len(c.Procs)), int64(h.MemKB/114))))
	o.set("blkio_stats", jsonRaw(`{"io_service_bytes_recursive":null,"io_serviced_recursive":null,"io_queue_recursive":null,"io_service_time_recursive":null,"io_wait_time_recursive":null,"io_merged_recursive":null,"io_time_recursive":null,"sectors_recursive":null}`))
	o.set("num_procs", 0)
	o.set("storage_stats", jsonRaw(`{}`))
	o.set("cpu_stats", cpu(0))
	o.set("precpu_stats", cpu(1))
	k := func(n int64) int64 { return n &^ 4095 }
	o.set("memory_stats", jsonRaw(fmt.Sprintf(`{"usage":%d,"stats":{"active_anon":%d,"active_file":%d,"anon":%d,"anon_thp":0,"file":%d,"file_dirty":0,"file_mapped":%d,"file_writeback":0,"inactive_anon":%d,"inactive_file":%d,"kernel_stack":%d,"pgactivate":%d,"pgdeactivate":0,"pgfault":%d,"pglazyfree":0,"pglazyfreed":0,"pgmajfault":%d,"pgrefill":0,"pgscan":0,"pgsteal":0,"shmem":0,"slab":%d,"slab_reclaimable":%d,"slab_unreclaimable":%d,"sock":0,"thp_collapse_alloc":0,"thp_fault_alloc":0,"unevictable":0,"workingset_activate":0,"workingset_nodereclaim":0,"workingset_refault":0},"limit":%d}`,
		k(mem), k(mem/50), k(mem/10), k(mem*6/10), k(mem*3/10), k(mem*2/10), k(mem*58/100), k(mem*2/10), 16384*weight, weight*211, age.Milliseconds()/40+1300, weight, mem/20, mem/32, mem/20-mem/32, limit)))
	rx := age.Milliseconds()/9*weight + 646
	o.set("networks", jsonRaw(fmt.Sprintf(`{"eth0":{"rx_bytes":%d,"rx_packets":%d,"rx_errors":0,"rx_dropped":0,"tx_bytes":%d,"tx_packets":%d,"tx_errors":0,"tx_dropped":0}}`, rx, rx/210+7, rx*7/10, rx/260+3)))
	return o
}
