// benign-elf.go: the benign test program for the Linux sandbox guests' detonation
// proofs (#4182), cross-built for arm64 (and amd64) by build-proof-samples.sh.
// It does what a dropper's first stage would look like in a report, and nothing
// harmful: one HTTP request to a test name (only the fake internet answers it) and one
// to the public connectivity check guests already contact (so the real-internet modes
// show the sample's own request; both carry a User-Agent with the run token), a
// marker file in the user's home carrying a run token that is new on every run
// (printed too, so the run's captured results show the exec and the write), two
// child processes (id, uname), then exit 0.
package main

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"time"
)

func main() {
	fmt.Printf("APIARY-TEST benign %s/%s pid %d\n", runtime.GOOS, runtime.GOARCH, os.Getpid())
	raw := make([]byte, 12)
	_, _ = rand.Read(raw)
	token := hex.EncodeToString(raw)
	fmt.Println("APIARY-TEST token", token)
	home, _ := os.UserHomeDir()
	marker := filepath.Join(home, "apiary-test-marker.txt")
	line := "APIARY-TEST token=" + token + " arch=" + runtime.GOARCH + " time=" + time.Now().UTC().Format(time.RFC3339) + "\n"
	if err := os.WriteFile(marker, []byte(line), 0o644); err != nil {
		fmt.Println("marker:", err)
		os.Exit(1)
	}
	fmt.Println("wrote", marker, "token", token)
	for _, argv := range [][]string{{"id"}, {"uname", "-a"}} {
		out, err := exec.Command(argv[0], argv[1:]...).CombinedOutput()
		fmt.Printf("%v: %s %v\n", argv, out, err)
	}
	client := &http.Client{Timeout: 10 * time.Second}
	agent := "ApiaryTest/1 (benign-elf; token=" + token + ")"
	for _, target := range [][2]string{
		{"http", "http://cdn-update.example.net/apiary-test?arch=" + runtime.GOARCH},
		{"connectivity", "http://connectivitycheck.gstatic.com/generate_204"},
	} {
		req, _ := http.NewRequest(http.MethodGet, target[1], nil)
		req.Header.Set("User-Agent", agent)
		resp, err := client.Do(req)
		if err != nil {
			fmt.Printf("%s: %v\n", target[0], err)
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 200))
		resp.Body.Close()
		fmt.Printf("%s: %s %q\n", target[0], resp.Status, body)
	}
	time.Sleep(5 * time.Second)
	fmt.Println("APIARY-TEST done")
}
