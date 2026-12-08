package models

import (
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/beego/beego/v2/client/orm"
	"github.com/beego/beego/v2/core/logs"
)

// LEGACY_SESSION_TELEMETRY: for legacy-session logins (a /token login that names an account),
// counts how many of those accounts already have a live refresh credential, per window and by
// app build. Measures only; it changes no answer.
//
//	unset  nothing read, nothing logged
//	set    one indexed read per such login, and a summary line per window, counts only:
//	       legacy session telemetry: window=<s> with_refresh=<n> without_refresh=<n>
//	       lookup_failed=<n> with_refresh_by_client=<client:n,…> without_refresh_by_client=<…>
//
// Set it only where app_refresh_token is readable. Nothing here logs an account id, an address
// or a token.
const legacySessionEnv = "LEGACY_SESSION_TELEMETRY"

// LegacySessionSetting reads the switch; a variable so tests can set it.
var LegacySessionSetting = func() string { return os.Getenv(legacySessionEnv) }

// LegacySessionTelemetryOn reports whether the telemetry is on (any non-empty setting).
func LegacySessionTelemetryOn() bool { return strings.TrimSpace(LegacySessionSetting()) != "" }

// hasLiveRefresh: a refresh credential of this account, not revoked, not replaced, not expired
// (idx_app_refresh_token_user). A variable so tests need no database.
var hasLiveRefresh = func(userID int64) (bool, error) {
	var n int
	err := orm.NewOrm().Raw("SELECT COUNT(*) FROM (SELECT 1 FROM app_refresh_token WHERE user_id = ? "+
		"AND revoked_at IS NULL AND replaced_by IS NULL AND expires_at > UTC_TIMESTAMP() LIMIT 1) t", userID).QueryRow(&n)
	return n > 0, err
}

const legacySessionWindow = time.Minute

var legacySessionInfo = func(format string, v ...interface{}) { logs.Info(format, v...) }

type legacySessionStats struct {
	mu           sync.Mutex
	windowStart  time.Time
	has, no, bad int
	hasByClient  map[string]int
	noByClient   map[string]int
}

var legacyStats = &legacySessionStats{hasByClient: map[string]int{}, noByClient: map[string]int{}}

// NoteLegacySessionLogin counts one legacy-session login for userID, by app build client. Call it
// only when LegacySessionTelemetryOn and userID > 0.
func NoteLegacySessionLogin(userID int64, client string, now time.Time) {
	has, err := hasLiveRefresh(userID)
	if err != nil {
		logs.Warn("legacy session telemetry: refresh lookup failed: %v", err)
	}
	if line := legacyStats.note(has, err != nil, client, now); line != "" {
		legacySessionInfo("%s", line)
	}
}

func (s *legacySessionStats) note(has, failed bool, client string, now time.Time) (line string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.windowStart.IsZero() {
		s.windowStart = now
	} else if now.Sub(s.windowStart) >= legacySessionWindow {
		line = s.flush(now)
	}
	switch {
	case failed:
		s.bad++
	case has:
		s.has++
		bump(s.hasByClient, client)
	default:
		s.no++
		bump(s.noByClient, client)
	}
	return line
}

func bump(m map[string]int, client string) {
	if _, known := m[client]; known || len(m) < maxSummaryClients {
		m[client]++
	} else {
		m["other"]++
	}
}

func clientCounts(m map[string]int) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = fmt.Sprintf("%s:%d", k, m[k])
	}
	return strings.Join(parts, ",")
}

func (s *legacySessionStats) flush(now time.Time) string {
	line := fmt.Sprintf("legacy session telemetry: window=%ds with_refresh=%d without_refresh=%d lookup_failed=%d with_refresh_by_client=%s without_refresh_by_client=%s",
		int(now.Sub(s.windowStart).Seconds()), s.has, s.no, s.bad, clientCounts(s.hasByClient), clientCounts(s.noByClient))
	s.windowStart = now
	s.has, s.no, s.bad = 0, 0, 0
	s.hasByClient, s.noByClient = map[string]int{}, map[string]int{}
	return line
}

// ResetLegacySessionsForTest forgets the window and replaces the lookup and the sink (tests only).
func ResetLegacySessionsForTest(lookup func(int64) (bool, error), sink func(string, ...interface{})) (restore func()) {
	pl, ps := hasLiveRefresh, legacySessionInfo
	hasLiveRefresh, legacySessionInfo = lookup, sink
	legacyStats = &legacySessionStats{hasByClient: map[string]int{}, noByClient: map[string]int{}}
	return func() {
		hasLiveRefresh, legacySessionInfo = pl, ps
		legacyStats = &legacySessionStats{hasByClient: map[string]int{}, noByClient: map[string]int{}}
	}
}
