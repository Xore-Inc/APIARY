package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestBuildEvent_ParsesCanarytokensTimeFormat(t *testing.T) {
	p := alertPayload{
		Channel:      "HTTP",
		TokenType:    "web",
		SrcIP:        "203.0.113.5",
		Token:        "abc123",
		Time:         "2026-08-15 12:34:56 (UTC)",
		Memo:         "planted in cowrie fake home dir",
		ManageURL:    "https://canarytokens.internal.apiary/manage?token=abc123",
		PublicDomain: "canarytokens.internal.apiary",
	}
	ev := buildEvent(p, time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC))

	if ev["sensor"] != "canarytokens" {
		t.Errorf("sensor = %v, want canarytokens", ev["sensor"])
	}
	if ev["timestamp"] != "2026-08-15T12:34:56Z" {
		t.Errorf("timestamp = %v, want 2026-08-15T12:34:56Z", ev["timestamp"])
	}
	if ev["src_ip"] != "203.0.113.5" {
		t.Errorf("src_ip = %v", ev["src_ip"])
	}
	if ev["token_type"] != "web" {
		t.Errorf("token_type = %v", ev["token_type"])
	}
}

// #3899: the webhook test ping is stamped in the sender's zone (CET). It was
// read as UTC, so it landed an hour in the future.
func TestBuildEvent_ReadsSenderZoneAbbreviations(t *testing.T) {
	now := time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)
	cases := map[string]string{
		"2026-11-20 20:18:11 (CET)":  "2026-11-20T19:18:11Z",
		"2026-07-01 12:00:00 (CEST)": "2026-07-01T10:00:00Z",
		"2026-08-15 12:34:56 (UTC)":  "2026-08-15T12:34:56Z",
	}
	for in, want := range cases {
		if got := buildEvent(alertPayload{Time: in}, now)["timestamp"]; got != want {
			t.Errorf("time %q: timestamp = %v, want %s", in, got, want)
		}
	}
}

func TestBuildEvent_FallsBackToNowOnUnparseableTime(t *testing.T) {
	fallback := time.Date(2026, 8, 15, 9, 0, 0, 0, time.UTC)
	p := alertPayload{Time: "not-a-real-timestamp"}
	ev := buildEvent(p, fallback)

	if ev["timestamp"] != "2026-08-15T09:00:00Z" {
		t.Errorf("timestamp = %v, want fallback 2026-08-15T09:00:00Z", ev["timestamp"])
	}
}

func TestWriteEvent_RejectsNonPost(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	writeEvent(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusMethodNotAllowed)
	}
}

func TestWriteEvent_RejectsMalformedJSON(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader("not json"))
	rec := httptest.NewRecorder()
	writeEvent(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusBadRequest)
	}
}

func TestWriteEvent_WritesJSONLineToLogFile(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "canarytokens-*.json")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	logFile = f

	body := `{"channel":"HTTP","token_type":"web","src_ip":"198.51.100.9","token":"tok1","time":"2026-08-15 10:00:00 (UTC)","memo":"test","manage_url":"https://example.invalid/manage","public_domain":"example.invalid"}`
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
	rec := httptest.NewRecorder()
	writeEvent(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}

	written, err := os.ReadFile(f.Name())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(written), `"sensor":"canarytokens"`) {
		t.Errorf("log line missing sensor field: %s", written)
	}
	if !strings.Contains(string(written), `"src_ip":"198.51.100.9"`) {
		t.Errorf("log line missing src_ip: %s", written)
	}
}

// #3899: upstream's webhook test ping is acknowledged but never written.
func TestWriteEvent_DropsUpstreamWebhookTestPing(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "canarytokens-*.json")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	logFile = f

	body := `{"channel":"HTTP","token_type":"web","src_ip":"127.0.0.1","token":"a+test+token","time":"2026-11-20 20:18:11 (CET)","memo":"Congrats! The newly saved webhook works"}`
	rec := httptest.NewRecorder()
	writeEvent(rec, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body)))

	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, want 200 so upstream does not retry", rec.Code)
	}
	written, err := os.ReadFile(f.Name())
	if err != nil {
		t.Fatal(err)
	}
	if len(written) != 0 {
		t.Errorf("test ping was written as a fire: %s", written)
	}
}

func TestBuildEvent_MarksOnlySelfTestMemos(t *testing.T) {
	now := time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC)
	cases := map[string]bool{
		"[apiary self-test] bench adobe_pdf": true,
		"  [APIARY Self-Test] case":          true,
		"payroll 2026":                       false,
		"note [apiary self-test]":            false,
		"":                                   false,
	}
	for memo, want := range cases {
		ev := buildEvent(alertPayload{Memo: memo}, now)
		got, ok := ev["self_test"]
		if ok != want {
			t.Errorf("memo %q: self_test present=%v, want %v", memo, ok, want)
		}
		if ok && got != selfTestMarker {
			t.Errorf("memo %q: self_test=%v, want %q", memo, got, selfTestMarker)
		}
	}
}
