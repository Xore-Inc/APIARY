package main

// #3595: `portbridge -healthcheck` for the vps-portbridge stack. The image is
// FROM scratch, so a shell healthcheck is impossible, and a probe connection
// to one of the forwarded ports would be a fake attacker connection: it would
// reach a honeypot and land in CONN_LOG. Instead the check reads the kernel's
// socket tables. Every RULES port must have a listening TCP socket or a bound
// UDP socket, and that socket must belong to PID 1, the serving portbridge in
// the container's PID namespace. A rule whose bind failed (serveTCP and
// serveUDP only log that and carry on) makes the check fail, and so does
// another process holding the port.

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// socketInodes returns the socket inodes PID pid holds open, from
// <proc>/<pid>/fd/* links of the form "socket:[12345]".
func socketInodes(proc string, pid int) (map[string]bool, error) {
	dir := filepath.Join(proc, strconv.Itoa(pid), "fd")
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for _, e := range ents {
		target, err := os.Readlink(filepath.Join(dir, e.Name()))
		if err != nil {
			continue
		}
		if strings.HasPrefix(target, "socket:[") && strings.HasSuffix(target, "]") {
			out[target[len("socket:["):len(target)-1]] = true
		}
	}
	return out, nil
}

// boundPorts parses one /proc/net/{tcp,tcp6,udp,udp6} table and returns the
// local ports in state `state` ("0A" TCP LISTEN, "07" UDP unconnected) whose
// socket inode is in inodes.
func boundPorts(r io.Reader, state string, inodes map[string]bool) map[int]bool {
	out := map[int]bool{}
	sc := bufio.NewScanner(r)
	sc.Scan() // header
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 10 || f[3] != state || !inodes[f[9]] {
			continue
		}
		i := strings.LastIndexByte(f[1], ':')
		if i < 0 {
			continue
		}
		if port, err := strconv.ParseUint(f[1][i+1:], 16, 16); err == nil {
			out[int(port)] = true
		}
	}
	return out
}

// missingListeners lists the rules (as "proto:port") that PID pid does not
// serve, read from the socket tables under proc.
func missingListeners(proc string, pid int, rules []rule) ([]string, error) {
	inodes, err := socketInodes(proc, pid)
	if err != nil {
		return nil, err
	}
	bound := map[string]map[int]bool{"tcp": {}, "udp": {}}
	for _, t := range []struct{ file, proto, state string }{
		{"tcp", "tcp", "0A"}, {"tcp6", "tcp", "0A"}, {"udp", "udp", "07"}, {"udp6", "udp", "07"},
	} {
		f, err := os.Open(filepath.Clean(filepath.Join(proc, strconv.Itoa(pid), "net", t.file)))
		if err != nil {
			continue // no IPv6 table on this kernel, for one
		}
		for p := range boundPorts(f, t.state, inodes) {
			bound[t.proto][p] = true
		}
		f.Close()
	}
	var missing []string
	for _, r := range rules {
		port, err := strconv.Atoi(r.listenPort)
		if err != nil || bound[r.proto] == nil || !bound[r.proto][port] {
			missing = append(missing, r.proto+":"+r.listenPort)
		}
	}
	sort.Strings(missing)
	return missing, nil
}

// healthcheck is `portbridge -healthcheck`: exit 0 when PID 1 serves every
// RULES port, 1 otherwise.
func healthcheck(proc string, w io.Writer) int {
	rules := parseRules(os.Getenv("RULES"))
	if len(rules) == 0 {
		fmt.Fprintln(w, "portbridge healthcheck: no RULES given")
		return 1
	}
	missing, err := missingListeners(proc, 1, rules)
	if err != nil {
		fmt.Fprintf(w, "portbridge healthcheck: %v\n", err)
		return 1
	}
	if len(missing) > 0 {
		fmt.Fprintf(w, "portbridge healthcheck: %d of %d rules not served: %s\n",
			len(missing), len(rules), strings.Join(missing, " "))
		return 1
	}
	fmt.Fprintf(w, "portbridge healthcheck: all %d rules served\n", len(rules))
	return 0
}
