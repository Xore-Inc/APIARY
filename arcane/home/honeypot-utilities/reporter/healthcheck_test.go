package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestHealthcheckFollowsTheMetricsSnapshot (#4806): healthy while the
// snapshot is fresh, unhealthy when it is missing or stale.
func TestHealthcheckFollowsTheMetricsSnapshot(t *testing.T) {
	path := filepath.Join(t.TempDir(), "metrics.json")
	now := time.Now()
	if got := healthcheck(path, time.Minute, now); got != 1 {
		t.Errorf("missing snapshot: got %d, want 1", got)
	}
	if err := writeMetricsSnapshot(path, m.snapshot()); err != nil {
		t.Fatal(err)
	}
	if got := healthcheck(path, time.Minute, now); got != 0 {
		t.Errorf("fresh snapshot: got %d, want 0", got)
	}
	old := now.Add(-4 * time.Minute)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
	if got := healthcheck(path, time.Minute, now); got != 1 {
		t.Errorf("snapshot 4m old with a 1m interval: got %d, want 1", got)
	}
	if got := healthcheck(path, 2*time.Minute, now); got != 0 {
		t.Errorf("snapshot 4m old with a 2m interval (6m allowed): got %d, want 0", got)
	}
}
