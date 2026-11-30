package models

import (
	"fmt"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

type sessionCapture struct {
	info, warn, alerts []string
}

func captureSessions(t *testing.T) *sessionCapture {
	t.Helper()
	c := &sessionCapture{}
	prevInfo, prevWarn, prevAlert, prevStats := sessionInfo, sessionWarn, sessionAlert, sessionStats
	t.Cleanup(func() {
		sessionInfo, sessionWarn, sessionAlert, sessionStats = prevInfo, prevWarn, prevAlert, prevStats
	})
	sessionInfo = func(f string, v ...interface{}) { c.info = append(c.info, fmt.Sprintf(f, v...)) }
	sessionWarn = func(f string, v ...interface{}) { c.warn = append(c.warn, fmt.Sprintf(f, v...)) }
	sessionAlert = func(m string) { c.alerts = append(c.alerts, m) }
	sessionStats = newTokenSessionStats()
	return c
}

var t0 = time.Date(2026, 11, 30, 21, 0, 0, 0, time.UTC)

func TestTheSummaryCountsAWindowAtTheNextLogin(t *testing.T) {
	c := captureSessions(t)
	for i := 0; i < 3; i++ {
		NoteTokenSession(true, 1, int64(500+i), "aaaa0001", "android/general/1.6.18+142", t0.Add(time.Duration(i)*time.Second))
	}
	NoteTokenSession(true, 1, 0, "aaaa0002", "pre-header", t0.Add(10*time.Second))
	if len(c.info) != 0 {
		t.Fatalf("a line before the window ended: %v", c.info)
	}

	NoteTokenSession(true, 1, 600, "aaaa0003", "ios/SchoolAid/2.6.92+1", t0.Add(61*time.Second))
	if len(c.info) != 1 {
		t.Fatalf("lines %v", c.info)
	}
	want := "token sessions: window=61s with_user=3 without_user=1 non_app_with_user=0 src_keyed=yes alerts_suppressed=0 clients=android/general/1.6.18+142:3,pre-header:1"
	if c.info[0] != want {
		t.Fatalf("got  %s\nwant %s", c.info[0], want)
	}
	for _, line := range c.info {
		for _, id := range []string{"500", "501", "502", "600"} {
			if strings.Contains(line, "="+id) || strings.Contains(line, ":"+id+",") {
				t.Fatalf("a user id in the summary: %s", line)
			}
		}
	}
}

func TestANonAppCredentialAskingForAUserAlertsOncePerWindow(t *testing.T) {
	c := captureSessions(t)
	NoteTokenSession(false, 66, 0, "bbbb0001", "pre-header", t0) // an integrator without a user: normal
	if len(c.alerts) != 0 {
		t.Fatalf("alerted on an integrator without a user: %v", c.alerts)
	}
	NoteTokenSession(false, 66, 9001, "bbbb0001", "pre-header", t0.Add(time.Second))
	NoteTokenSession(false, 66, 9002, "bbbb0001", "pre-header", t0.Add(2*time.Second))
	if len(c.alerts) != 1 || !strings.Contains(c.alerts[0], "external_user=66") || strings.Contains(c.alerts[0], "9001") {
		t.Fatalf("alerts %v", c.alerts)
	}
	NoteTokenSession(false, 66, 9003, "bbbb0001", "pre-header", t0.Add(11*time.Minute))
	if len(c.alerts) != 2 {
		t.Fatalf("no alert in the next window: %v", c.alerts)
	}
}

func TestOneSourceAskingForManyUsersAlerts(t *testing.T) {
	c := captureSessions(t)
	// a family phone: a few users, and the same ones again
	for i := 0; i < 50; i++ {
		NoteTokenSession(true, 1, int64(700+i%3), "cccc0001", "android/general/1.6.18+142", t0.Add(time.Duration(i)*time.Second))
	}
	if len(c.alerts) != 0 {
		t.Fatalf("a family phone alerted: %v", c.alerts)
	}

	// many users from one source
	for i := 0; i < manyUsersThreshold; i++ {
		NoteTokenSession(true, 1, int64(8000+i), "dddd0001", "pre-header", t0.Add(time.Duration(i)*time.Second))
	}
	if len(c.alerts) != 0 {
		t.Fatalf("alerted at the threshold itself: %v", c.alerts)
	}
	NoteTokenSession(true, 1, 8999, "dddd0001", "pre-header", t0.Add(30*time.Second))
	NoteTokenSession(true, 1, 9999, "dddd0001", "pre-header", t0.Add(31*time.Second))
	if len(c.alerts) != 1 || !strings.Contains(c.alerts[0], "src=dddd0001") || strings.Contains(c.alerts[0], "8999") {
		t.Fatalf("alerts %v", c.alerts)
	}
	if len(c.warn) != 1 {
		t.Fatalf("warn lines %v", c.warn)
	}
}

func TestManyUsersSpreadOverMoreThanTheWindowDontAlert(t *testing.T) {
	c := captureSessions(t)
	for i := 0; i < 40; i++ {
		NoteTokenSession(true, 1, int64(100+i), "eeee0001", "pre-header", t0.Add(time.Duration(i)*time.Minute))
	}
	if len(c.alerts) != 0 {
		t.Fatalf("40 users over 40 minutes alerted: %v", c.alerts)
	}
}

func TestSourcesWithoutATagAreNotTracked(t *testing.T) {
	c := captureSessions(t)
	for _, src := range []string{"unkeyed", "unknown"} {
		for i := 0; i < 30; i++ {
			NoteTokenSession(true, 1, int64(300+i), src, "pre-header", t0.Add(time.Duration(i)*time.Second))
		}
	}
	if len(c.alerts) != 0 || len(sessionStats.sources) != 0 {
		t.Fatalf("alerts %v, sources %d", c.alerts, len(sessionStats.sources))
	}
}

func TestTheTrackingIsBounded(t *testing.T) {
	captureSessions(t)
	for i := 0; i < maxTrackedSources+500; i++ {
		NoteTokenSession(true, 1, 1, fmt.Sprintf("%08x", i), "pre-header", t0)
	}
	if len(sessionStats.sources) > maxTrackedSources {
		t.Fatalf("%d sources tracked", len(sessionStats.sources))
	}
	// one source keeps at most threshold+1 users
	for i := 0; i < 500; i++ {
		NoteTokenSession(true, 1, int64(i+10), "00000000", "pre-header", t0)
	}
	if n := len(sessionStats.sources["00000000"].users); n > manyUsersThreshold+1 {
		t.Fatalf("%d users kept for one source", n)
	}
	// the window's end frees them
	NoteTokenSession(true, 1, 1, "ffff9999", "pre-header", t0.Add(manyUsersWindow+time.Minute))
	if len(sessionStats.sources) > 1 {
		t.Fatalf("%d sources after the window", len(sessionStats.sources))
	}
	for i := 0; i < maxSummaryClients+5; i++ {
		NoteTokenSession(true, 1, 0, "unknown", fmt.Sprintf("c%d", i), t0.Add(manyUsersWindow+time.Minute))
	}
	if len(sessionStats.byClient) > maxSummaryClients+1 {
		t.Fatalf("%d clients", len(sessionStats.byClient))
	}
}

// Review (correctness P2): the window slides. 20 users just before a fixed window's end and 20 just
// after would have gone unnoticed; within any 10 minutes they are 40.
func TestTheWindowSlides(t *testing.T) {
	c := captureSessions(t)
	for i := 0; i < manyUsersThreshold; i++ {
		NoteTokenSession(true, 1, int64(1000+i), "abab0001", "pre-header", t0.Add(9*time.Minute+time.Duration(i)*time.Second))
	}
	for i := 0; i < manyUsersThreshold; i++ {
		NoteTokenSession(true, 1, int64(2000+i), "abab0001", "pre-header", t0.Add(10*time.Minute+time.Duration(i)*time.Second))
	}
	if len(c.alerts) != 1 {
		t.Fatalf("alerts %v", c.alerts)
	}
	// a steady pace under the threshold per 10 minutes stays quiet
	c2 := captureSessions(t)
	for i := 0; i < 200; i++ {
		NoteTokenSession(true, 1, int64(3000+i), "abab0002", "pre-header", t0.Add(time.Duration(i)*31*time.Second))
	}
	if len(c2.alerts) != 0 {
		t.Fatalf("19 users per 10 minutes alerted: %v", c2.alerts)
	}
	// it alerts again after a window, not on every login
	c3 := captureSessions(t)
	for i := 0; i < 100; i++ {
		NoteTokenSession(true, 1, int64(4000+i), "abab0003", "pre-header", t0.Add(time.Duration(i)*time.Second))
	}
	if len(c3.alerts) != 1 {
		t.Fatalf("%d alerts in one window", len(c3.alerts))
	}
}

// Review: a full source map recovers once its sources go quiet for a window.
func TestAFullSourceMapRecovers(t *testing.T) {
	captureSessions(t)
	for i := 0; i < maxTrackedSources; i++ {
		NoteTokenSession(true, 1, 1, fmt.Sprintf("%08x", i), "pre-header", t0)
	}
	NoteTokenSession(true, 1, 2, "fedcba98", "pre-header", t0.Add(time.Second))
	if _, tracked := sessionStats.sources["fedcba98"]; tracked {
		t.Fatal("tracked past the cap")
	}
	NoteTokenSession(true, 1, 2, "fedcba98", "pre-header", t0.Add(manyUsersWindow+time.Second))
	if _, tracked := sessionStats.sources["fedcba98"]; !tracked {
		t.Fatal("not tracked after the old sources expired")
	}
}

// A login never waits on Sentry: the alert is sent after the lock is released.
func TestAlertsAreSentOutsideTheLock(t *testing.T) {
	c := captureSessions(t)
	sessionAlert = func(m string) {
		if !sessionStats.mu.TryLock() {
			t.Fatal("the alert was sent with the lock held")
		}
		sessionStats.mu.Unlock()
		c.alerts = append(c.alerts, m)
	}
	NoteTokenSession(false, 66, 9001, "bbbb0001", "pre-header", t0)
	if len(c.alerts) != 1 {
		t.Fatalf("alerts %v", c.alerts)
	}
}

// Review (adversarial): a flood of sources must not burn the Sentry quota; the excess is counted.
func TestSentryAlertsAreCappedPerWindow(t *testing.T) {
	c := captureSessions(t)
	for src := 0; src < 30; src++ {
		for u := 0; u <= manyUsersThreshold; u++ {
			NoteTokenSession(true, 1, int64(src*100+u+1), fmt.Sprintf("a%07x", src), "pre-header", t0.Add(time.Duration(src)*time.Second))
		}
	}
	if len(c.alerts) != maxAlertsPerWindow {
		t.Fatalf("%d Sentry alerts, want %d", len(c.alerts), maxAlertsPerWindow)
	}
	NoteTokenSession(true, 1, 0, "unknown", "pre-header", t0.Add(2*time.Minute))
	if len(c.info) != 1 || !strings.Contains(c.info[0], " alerts_suppressed=20 ") {
		t.Fatalf("summary %v", c.info)
	}
}

// Without the source key the per-source count is off, and the summary says so.
func TestTheSummarySaysWhenSourcesAreUnkeyed(t *testing.T) {
	c := captureSessions(t)
	NoteTokenSession(true, 1, 5, "unkeyed", "pre-header", t0)
	NoteTokenSession(true, 1, 5, "unkeyed", "pre-header", t0.Add(2*time.Minute))
	if len(c.info) != 1 || !strings.Contains(c.info[0], " src_keyed=no ") {
		t.Fatalf("summary %v", c.info)
	}
}

// The cap on tracked sources is said, once per window, as a Warn (not a Sentry event).
func TestTheCapIsSaidOnce(t *testing.T) {
	c := captureSessions(t)
	for i := 0; i < maxTrackedSources+50; i++ {
		NoteTokenSession(true, 1, 1, fmt.Sprintf("%08x", i), "pre-header", t0)
	}
	capped := 0
	for _, w := range c.warn {
		if strings.Contains(w, "source tracking is at its cap") {
			capped++
		}
	}
	if capped != 1 || len(c.alerts) != 0 {
		t.Fatalf("cap warnings %d, alerts %v", capped, c.alerts)
	}
}

// IPv6 sources are grouped by /64: rotating through one subscriber's /64 is one source.
func TestIPv6SourcesAreGroupedByTheir64(t *testing.T) {
	t.Setenv("TOKEN_LOGIN_SRC_KEY", "a-test-key-of-sixteen+")
	tokenSourceKeyOnce = sync.Once{}
	t.Cleanup(func() { tokenSourceKeyOnce = sync.Once{} })
	tag := func(addr string) string {
		r := httptest.NewRequest("POST", "/token", nil)
		r.RemoteAddr = addr
		return TokenSourcePrefixTag(r)
	}
	a, b := tag("[2001:db8:1:2::1]:443"), tag("[2001:db8:1:2:ffff::9]:443")
	if a != b || a == "unknown" || a == "unkeyed" {
		t.Fatalf("one /64: %s vs %s", a, b)
	}
	if tag("[2001:db8:1:3::1]:443") == a {
		t.Fatal("another /64 shares the tag")
	}
	if tag("198.51.100.7:443") == tag("198.51.100.8:443") {
		t.Fatal("IPv4 addresses must stay apart")
	}
}
