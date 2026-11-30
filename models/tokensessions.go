package models

// Session login telemetry (2026-11-30): counts per window, and alerts on unusual patterns.
//
//   - a summary line per window (counts only): sessions with and without a user, those a non-app
//     credential asked for a user, and per app build (client=). It goes out at the first login after
//     the window ends (no timer: no logins, no line);
//   - an alert (Sentry, and a Warn line) when a non-app credential (an integrator) asks for a user;
//   - an alert when one source tag (a keyed hash, never the address) gets sessions for more than
//     manyUsersThreshold distinct users within any manyUsersWindow (sliding). A device has one user
//     and a family phone a few.
//
// The lines and alerts go out after the lock is released: a login never waits on Sentry.
//
// Nothing here logs or sends a user id, an address or a token: counts, credential ids, source tags
// and app builds only. The user ids it counts stay in memory, bounded, for one window.
//
// Scope: the counters are per process, so with several pods the effective threshold is higher; a
// large shared network may reach it at peak hours. Without TOKEN_LOGIN_SRC_KEY the per-source count
// is off (src_keyed=no in the summary); without sentry.Init the alerts are Warn lines only.

import (
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/beego/beego/v2/core/logs"
	"github.com/getsentry/sentry-go"
)

const (
	sessionSummaryWindow = time.Minute
	manyUsersWindow      = 10 * time.Minute
	manyUsersThreshold   = 20
	maxTrackedSources    = 5000
	maxSummaryClients    = 20
	maxAlertsPerWindow   = 10 // Sentry events per pod per manyUsersWindow; the rest are counted
)

// Seams: the tests capture what would be logged or sent.
var (
	sessionInfo  = func(format string, v ...interface{}) { logs.Info(format, v...) }
	sessionWarn  = func(format string, v ...interface{}) { logs.Warn(format, v...) }
	sessionAlert = func(message string) { sentry.CaptureMessage(message) }
)

type sourceUsers struct {
	users     map[int64]time.Time // the user ids seen, by when last; at most manyUsersThreshold+1
	last      time.Time           // the newest sighting
	alertedAt time.Time
}

type tokenSessionStats struct {
	mu             sync.Mutex
	windowStart    time.Time
	withUser       int
	withoutUser    int
	nonAppWithUser int
	byClient       map[string]int
	sources        map[string]*sourceUsers
	nonAppAlerted  map[int64]time.Time
	unkeyed        int       // sessions whose source had no tag (no TOKEN_LOGIN_SRC_KEY): the per-source count is off
	alertsSince    time.Time // the alert budget's window
	alertsSent     int
	suppressed     int // alerts over the budget this summary window
	atCapWarned    time.Time
}

var sessionStats = newTokenSessionStats()

func newTokenSessionStats() *tokenSessionStats {
	return &tokenSessionStats{byClient: map[string]int{}, sources: map[string]*sourceUsers{}, nonAppAlerted: map[int64]time.Time{}}
}

// NoteTokenSession records a session just issued by the token login: by appCredential (the apps'
// credential) or by credentialID (any other), for claimedUser (0: none), from source tag src, by app
// build client.
func NoteTokenSession(appCredential bool, credentialID, claimedUser int64, src, client string, now time.Time) {
	summary, alerts := sessionStats.note(appCredential, credentialID, claimedUser, src, client, now)
	if summary != "" {
		sessionInfo("%s", summary)
	}
	for _, msg := range alerts {
		sessionWarn("%s", msg)
		if strings.HasPrefix(msg, "token session:") {
			sessionAlert(msg)
		}
	}
}

// budget reports whether one more alert may go to Sentry in this manyUsersWindow; called with mu
// held. Over budget, the alert is counted (suppressed=) instead: a flood of sources must not burn
// the Sentry quota the services' panic reports share.
func (s *tokenSessionStats) budget(now time.Time) bool {
	if s.alertsSince.IsZero() || now.Sub(s.alertsSince) >= manyUsersWindow {
		s.alertsSince, s.alertsSent = now, 0
	}
	if s.alertsSent >= maxAlertsPerWindow {
		s.suppressed++
		return false
	}
	s.alertsSent++
	return true
}

// note counts one session and returns the summary line to write (if a window ended) and the alerts
// to send, which the caller emits after the lock is released.
func (s *tokenSessionStats) note(appCredential bool, credentialID, claimedUser int64, src, client string, now time.Time) (summary string, alerts []string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.windowStart.IsZero() {
		s.windowStart = now
	} else if now.Sub(s.windowStart) >= sessionSummaryWindow {
		summary = s.flush(now)
	}

	if claimedUser > 0 {
		s.withUser++
	} else {
		s.withoutUser++
	}
	if _, known := s.byClient[client]; known || len(s.byClient) < maxSummaryClients {
		s.byClient[client]++
	} else {
		s.byClient["other"]++
	}
	if claimedUser <= 0 {
		return summary, nil
	}

	if !appCredential {
		s.nonAppWithUser++
		if last, ok := s.nonAppAlerted[credentialID]; !ok || now.Sub(last) >= manyUsersWindow {
			s.nonAppAlerted[credentialID] = now
			if s.budget(now) {
				alerts = append(alerts, fmt.Sprintf("token session: a non-app credential asked for a user (external_user=%d client=%s src=%s)", credentialID, client, src))
			}
		}
	}

	if src == "unknown" || src == "unkeyed" || src == "" {
		if src == "unkeyed" {
			s.unkeyed++
		}
		return summary, alerts // no tag to tell sources apart
	}
	entry := s.sources[src]
	if entry == nil {
		if len(s.sources) >= maxTrackedSources {
			s.prune(now)
			if len(s.sources) >= maxTrackedSources {
				// bounded: a flood of sources is not tracked past the cap (said once per window)
				if s.atCapWarned.IsZero() || now.Sub(s.atCapWarned) >= manyUsersWindow {
					s.atCapWarned = now
					alerts = append(alerts, fmt.Sprintf("token sessions: source tracking is at its cap (%d sources in %s); new sources are not tracked", maxTrackedSources, manyUsersWindow))
				}
				return summary, alerts
			}
		}
		entry = &sourceUsers{users: map[int64]time.Time{}}
		s.sources[src] = entry
	}
	entry.last = now
	// sliding: only the users seen within the last manyUsersWindow count
	for id, at := range entry.users {
		if now.Sub(at) >= manyUsersWindow {
			delete(entry.users, id)
		}
	}
	if _, seen := entry.users[claimedUser]; seen || len(entry.users) <= manyUsersThreshold {
		entry.users[claimedUser] = now
	}
	if len(entry.users) > manyUsersThreshold && (entry.alertedAt.IsZero() || now.Sub(entry.alertedAt) >= manyUsersWindow) {
		entry.alertedAt = now
		if !s.budget(now) {
			return summary, alerts
		}
		alerts = append(alerts, fmt.Sprintf("token session: one source got sessions for more than %d distinct users within %s (src=%s client=%s)", manyUsersThreshold, manyUsersWindow, src, client))
	}
	return summary, alerts
}

// flush returns the window's summary line and starts a new window. window= is the time since the
// window opened: with no logins in between, its counts cover all of it. Called with mu held.
func (s *tokenSessionStats) flush(now time.Time) (line string) {
	if s.withUser+s.withoutUser > 0 {
		clients := make([]string, 0, len(s.byClient))
		for c := range s.byClient {
			clients = append(clients, c)
		}
		sort.Slice(clients, func(i, j int) bool {
			if s.byClient[clients[i]] != s.byClient[clients[j]] {
				return s.byClient[clients[i]] > s.byClient[clients[j]]
			}
			return clients[i] < clients[j]
		})
		parts := make([]string, len(clients))
		for i, c := range clients {
			parts[i] = fmt.Sprintf("%s:%d", c, s.byClient[c])
		}
		keyed := "yes"
		if s.unkeyed > 0 {
			keyed = "no" // TOKEN_LOGIN_SRC_KEY missing: the per-source count is off
		}
		line = fmt.Sprintf("token sessions: window=%ds with_user=%d without_user=%d non_app_with_user=%d src_keyed=%s alerts_suppressed=%d clients=%s",
			int(now.Sub(s.windowStart).Seconds()), s.withUser, s.withoutUser, s.nonAppWithUser, keyed, s.suppressed, strings.Join(parts, ","))
	}
	s.windowStart = now
	s.withUser, s.withoutUser, s.nonAppWithUser, s.unkeyed, s.suppressed = 0, 0, 0, 0, 0
	s.byClient = map[string]int{}
	s.prune(now)
	return line
}

// prune forgets sources whose window has ended. Called with mu held.
func (s *tokenSessionStats) prune(now time.Time) {
	for src, e := range s.sources {
		if now.Sub(e.last) >= manyUsersWindow {
			delete(s.sources, src)
		}
	}
	for id, at := range s.nonAppAlerted {
		if now.Sub(at) >= manyUsersWindow {
			delete(s.nonAppAlerted, id)
		}
	}
}

// ResetTokenSessionsForTest forgets every window, source and alert (tests only).
func ResetTokenSessionsForTest() {
	sessionStats.mu.Lock()
	defer sessionStats.mu.Unlock()
	s := sessionStats
	s.windowStart = time.Time{}
	s.withUser, s.withoutUser, s.nonAppWithUser, s.unkeyed, s.suppressed, s.alertsSent = 0, 0, 0, 0, 0, 0
	s.alertsSince, s.atCapWarned = time.Time{}, time.Time{}
	s.byClient, s.sources, s.nonAppAlerted = map[string]int{}, map[string]*sourceUsers{}, map[int64]time.Time{}
}
