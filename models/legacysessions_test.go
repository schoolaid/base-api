package models

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// LEGACY_SESSION_TELEMETRY: counts only, by client, per window; never an id; a failed lookup is
// its own count.

func captureLegacySessions(t *testing.T, live map[int64]bool, fail bool) *[]string {
	t.Helper()
	var lines []string
	restore := ResetLegacySessionsForTest(func(id int64) (bool, error) {
		if fail {
			return false, errors.New("db down")
		}
		return live[id], nil
	}, func(format string, v ...interface{}) { lines = append(lines, fmt.Sprintf(format, v...)) })
	t.Cleanup(restore)
	return &lines
}

func TestLegacySessionsCountAWindowByClientWithoutIds(t *testing.T) {
	lines := captureLegacySessions(t, map[int64]bool{4242: true}, false)
	t0 := time.Date(2026, 12, 3, 15, 0, 0, 0, time.UTC)
	NoteLegacySessionLogin(4242, "android/general/1.6.18+142", t0)
	NoteLegacySessionLogin(5151, "pre-header", t0.Add(10*time.Second))
	NoteLegacySessionLogin(6161, "pre-header", t0.Add(20*time.Second))
	if len(*lines) != 0 {
		t.Fatalf("a line before the window ended: %q", *lines)
	}
	NoteLegacySessionLogin(5151, "pre-header", t0.Add(legacySessionWindow))
	want := "legacy session telemetry: window=60s with_refresh=1 without_refresh=2 lookup_failed=0 with_refresh_by_client=android/general/1.6.18+142:1 without_refresh_by_client=pre-header:2"
	if len(*lines) != 1 || (*lines)[0] != want {
		t.Fatalf("lines %q, want %q", *lines, want)
	}
	for _, id := range []string{"4242", "5151", "6161"} {
		if strings.Contains((*lines)[0], id) {
			t.Fatalf("the line carries an account id (%s)", id)
		}
	}
	// the next window starts from zero: only the login that opened it is counted
	NoteLegacySessionLogin(7171, "pre-header", t0.Add(2*legacySessionWindow))
	want2 := "legacy session telemetry: window=60s with_refresh=0 without_refresh=1 lookup_failed=0 with_refresh_by_client= without_refresh_by_client=pre-header:1"
	if len(*lines) != 2 || (*lines)[1] != want2 {
		t.Fatalf("second window %q, want %q", *lines, want2)
	}
}

func TestLegacySessionsCountAFailedLookupApart(t *testing.T) {
	lines := captureLegacySessions(t, nil, true)
	t0 := time.Date(2026, 12, 3, 15, 0, 0, 0, time.UTC)
	NoteLegacySessionLogin(1, "pre-header", t0)
	NoteLegacySessionLogin(1, "pre-header", t0.Add(legacySessionWindow))
	if len(*lines) != 1 || !strings.Contains((*lines)[0], "with_refresh=0 without_refresh=0 lookup_failed=1 ") {
		t.Fatalf("lines %q", *lines)
	}
}

func TestLegacySessionTelemetryIsOffUnlessSet(t *testing.T) {
	prev := LegacySessionSetting
	t.Cleanup(func() { LegacySessionSetting = prev })
	for setting, want := range map[string]bool{"": false, "  ": false, "log": true, "1": true} {
		LegacySessionSetting = func() string { return setting }
		if got := LegacySessionTelemetryOn(); got != want {
			t.Errorf("%q: on=%v, want %v", setting, got, want)
		}
	}
}

// The clients map is bounded like the session summary's.
func TestLegacySessionsBoundTheClients(t *testing.T) {
	lines := captureLegacySessions(t, nil, false)
	t0 := time.Date(2026, 12, 3, 15, 0, 0, 0, time.UTC)
	for i := 0; i < maxSummaryClients+5; i++ {
		NoteLegacySessionLogin(int64(i+1), fmt.Sprintf("android/general/1.0.%d+1", i), t0)
	}
	NoteLegacySessionLogin(99, "pre-header", t0.Add(legacySessionWindow))
	if !strings.Contains((*lines)[0], "other:5") {
		t.Fatalf("no 'other' bucket: %q", (*lines)[0])
	}
}
