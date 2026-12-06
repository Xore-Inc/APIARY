// benign-elf.go: the benign test program for the Linux sandbox guests' detonation
// proofs (#4182), cross-built for arm64 (and amd64) by build-proof-samples.sh.
// It does what a dropper's first stage would look like in a report, and nothing
// harmful: one HTTP request to a test name (the fake internet answers it), a
// marker file in the user's cache, two child processes (id, uname), then exit.
package main

import (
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
	home, _ := os.UserHomeDir()
	marker := filepath.Join(home, ".cache", "apiary-test-marker.txt")
	_ = os.MkdirAll(filepath.Dir(marker), 0o755)
	_ = os.WriteFile(marker, []byte("APIARY-TEST "+time.Now().UTC().Format(time.RFC3339)+"\n"), 0o644)
	fmt.Println("wrote", marker)
	for _, argv := range [][]string{{"id"}, {"uname", "-a"}} {
		out, err := exec.Command(argv[0], argv[1:]...).CombinedOutput()
		fmt.Printf("%v: %s %v\n", argv, out, err)
	}
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Get("http://cdn-update.example.net/apiary-test?arch=" + runtime.GOARCH)
	if err != nil {
		fmt.Println("http:", err)
	} else {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 200))
		resp.Body.Close()
		fmt.Printf("http: %s %q\n", resp.Status, body)
	}
	time.Sleep(5 * time.Second)
	fmt.Println("APIARY-TEST done")
}
