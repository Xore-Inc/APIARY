package main

import (
	"bytes"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

const tcpHeader = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"

// fakeProc builds <root>/1/fd with socket links and <root>/1/net/* tables.
func fakeProc(t *testing.T, inodes []string, tables map[string]string) string {
	t.Helper()
	root := t.TempDir()
	fd := filepath.Join(root, "1", "fd")
	if err := os.MkdirAll(fd, 0o755); err != nil {
		t.Fatal(err)
	}
	for i, ino := range inodes {
		if err := os.Symlink("socket:["+ino+"]", filepath.Join(fd, string(rune('a'+i)))); err != nil {
			t.Fatal(err)
		}
	}
	os.Symlink("/dev/null", filepath.Join(fd, "z"))
	netDir := filepath.Join(root, "1", "net")
	os.MkdirAll(netDir, 0o755)
	for name, body := range tables {
		os.WriteFile(filepath.Join(netDir, name), []byte(tcpHeader+body), 0o644)
	}
	return root
}

func line(local, state, inode string) string {
	return "   0: " + local + " 00000000:0000 " + state + " 00000000:00000000 00:00000000 00000000     0        0 " + inode + " 1 0000000000000000 100 0 0 10 0\n"
}

func TestMissingListeners(t *testing.T) {
	rules := parseRules("tcp:22:10.8.0.2:19022 tcp:8080:10.8.0.2:8080 udp:53:10.8.0.2:19053 udp:161:10.8.0.2:19161")
	proc := fakeProc(t, []string{"100", "101", "102"}, map[string]string{
		// 22 listening as PID 1; 8080 listening but owned by someone else
		"tcp": line("00000000:0016", "0A", "100") + line("00000000:1F90", "0A", "999") +
			// an established socket of PID 1 on another port does not count
			line("0100007F:1F91", "01", "101"),
		"tcp6": "",
		"udp":  line("00000000:0035", "07", "102"),
	})
	missing, err := missingListeners(proc, 1, rules)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(missing, " "); got != "tcp:8080 udp:161" {
		t.Errorf("missing = %q, want %q", got, "tcp:8080 udp:161")
	}
}

func TestMissingListenersIPv6Table(t *testing.T) {
	rules := parseRules("tcp:443:10.8.0.2:443")
	proc := fakeProc(t, []string{"7"}, map[string]string{
		"tcp6": line("00000000000000000000000000000000:01BB", "0A", "7"),
	})
	missing, err := missingListeners(proc, 1, rules)
	if err != nil || len(missing) != 0 {
		t.Errorf("missing = %v, err = %v", missing, err)
	}
}

func TestHealthcheckExitCodes(t *testing.T) {
	proc := fakeProc(t, []string{"100"}, map[string]string{"tcp": line("00000000:0016", "0A", "100")})
	var out bytes.Buffer

	t.Setenv("RULES", "tcp:22:10.8.0.2:19022")
	if code := healthcheck(proc, &out); code != 0 {
		t.Errorf("all served: exit %d, %s", code, out.String())
	}
	out.Reset()
	t.Setenv("RULES", "tcp:22:10.8.0.2:19022 tcp:23:10.8.0.2:19023")
	if code := healthcheck(proc, &out); code != 1 || !strings.Contains(out.String(), "1 of 2 rules not served: tcp:23") {
		t.Errorf("one missing: exit %d, %s", code, out.String())
	}
	out.Reset()
	t.Setenv("RULES", "")
	if code := healthcheck(proc, &out); code != 1 {
		t.Errorf("no rules: exit %d", code)
	}
	t.Setenv("RULES", "tcp:22:10.8.0.2:19022")
	if code := healthcheck(filepath.Join(proc, "nope"), &out); code != 1 {
		t.Errorf("no proc: exit %d", code)
	}
}

// The real kernel tables, read for this test process: a TCP listener and a
// UDP socket it opens are found, a port it does not hold is not.
func TestMissingListenersRealProc(t *testing.T) {
	if _, err := os.Stat("/proc/self/net/tcp"); err != nil {
		t.Skip("no /proc")
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	uc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer uc.Close()
	tcpPort := strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)
	udpPort := strconv.Itoa(uc.LocalAddr().(*net.UDPAddr).Port)
	rules := parseRules("tcp:" + tcpPort + ":x:1 udp:" + udpPort + ":x:1 tcp:1:x:1")
	missing, err := missingListeners("/proc", os.Getpid(), rules)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(missing, " "); got != "tcp:1" {
		t.Errorf("missing = %q, want only tcp:1", got)
	}
}
