package models

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/beego/beego/v2/client/orm"
	"github.com/beego/beego/v2/core/logs"
	beego "github.com/beego/beego/v2/server/web"
	"github.com/getsentry/sentry-go"
	"github.com/go-sql-driver/mysql"
	"golang.org/x/crypto/bcrypt"
)

// MatchTokenLogin decides a POST /token login (Notion 999 / 424c, PR 5 step 1a).
//
// ⚠️ password_hash DECIDES, with bcrypt's exact compare: no MySQL collation (case, trailing spaces
// and accents count now). No hash means disabled (#395's disable nulls it), whatever the plain
// text holds; the plain text never lets anyone in.
//
// Every successful login writes ONE line (never a value):
//
//	token login: external_user=<id> app=<appname> match=hash from=<source> user=<claimed id> src=<tag> client=<app build>
//
// from= is ClassifyTokenSource's label (a configured source, vpc, external or unknown), never an
// address. user= is the user_id the caller claimed (0 if none or not a number). src= is
// TokenSourceTag's keyed tag of the address (or unkeyed / unknown), never the address. client= is
// AppClientTag's platform/flavor/version+build from the X-App-* headers, or pre-header without them.
//
// A refusal for a known username is a Warn line. While the plain-text column still exists, a
// refusal it WOULD have accepted (MySQL's compare, as before 1a) is also a Sentry alert: that is a
// credential the hash locks out, seen before step 1e empties the column (the 7-day gate).
//
// ok is false for a wrong or unknown username or password; err is a failed read (refused).
func MatchTokenLogin(username, password, from, src, client string, claimedUser int64) (id int64, token string, ok bool, err error) {
	var rows []struct {
		Id           int64
		Username     string
		Token        string
		PasswordHash *string
	}
	o := orm.NewOrm()
	if _, err := o.Raw("SELECT id, username, token, password_hash FROM external_user WHERE username = ?", username).QueryRows(&rows); err != nil {
		logs.Warn("token login: credential not read: %v", err)
		return 0, "", false, err
	}
	if len(rows) > 1 {
		// The unique index compares under the same collation, so this can't happen; never guess.
		logs.Warn("token login refused: %d credentials share a username under the collation", len(rows))
		return 0, "", false, nil
	}
	if len(rows) == 0 {
		return 0, "", false, nil
	}
	row := rows[0]
	app := appName()
	if row.PasswordHash == nil || *row.PasswordHash == "" {
		logs.Warn("token login refused: external_user=%d app=%s: no password hash", row.Id, app)
		alertIfPlainTextWouldAccept(o, row.Id, password, app, "no_hash")
		return 0, "", false, nil
	}
	if password == "" || hashVerdict(row.Id, password, *row.PasswordHash) != "yes" {
		logs.Warn("token login refused: external_user=%d app=%s: wrong password", row.Id, app)
		alertIfPlainTextWouldAccept(o, row.Id, password, app, "mismatch")
		return 0, "", false, nil
	}
	logs.Info("token login: external_user=%d app=%s match=hash from=%s user=%d src=%s client=%s",
		row.Id, app, from, claimedUser, src, client)
	return row.Id, row.Token, true, nil
}

// alertIfPlainTextWouldAccept warns, and alerts Sentry, when the plain text would have let this
// refused login in (MySQL's compare, exactly as MatchTokenLogin decided before 1a; a blank plain
// text never did). The message names the credential and the service, never a value.
//
// A missing plain-text column (1054: after PR 5 drops it) is silence; another failed read is a
// Warn line, never an alert.
func alertIfPlainTextWouldAccept(o orm.Ormer, id int64, password, app, reason string) {
	if password == "" {
		return
	}
	var n int64
	err := o.Raw("SELECT COUNT(*) FROM external_user WHERE id = ? AND password = ? AND password <> ''", id, password).QueryRow(&n)
	if err != nil {
		var me *mysql.MySQLError
		if !errors.As(err, &me) || me.Number != 1054 {
			logs.Warn("token login: plain text not read: external_user=%d app=%s: %v", id, app, err)
		}
		return
	}
	if n == 0 {
		return
	}
	msg := fmt.Sprintf("token login refused by the hash, the plain text would have accepted it (external_user=%d app=%s reason=%s)", id, app, reason)
	if send, suppressed := hashRefusalBudget.take(time.Now()); send {
		logs.Warn("%s", msg)
		hashRefusalAlert(msg)
	} else {
		logs.Warn("%s [not sent to Sentry: %d over budget in this window]", msg, suppressed)
	}
}

// hashVerdict is bcrypt's verdict on the sent password against the stored hash: "yes" or "no".
//
// bcrypt (~50ms of CPU) runs at most once per credential, sent password and stored hash (the last
// verdict is remembered, by a fingerprint, never the value), and at most bcryptSlots at a time: the
// services importing this route have no login limiter, and a wrong password now costs a bcrypt.
func hashVerdict(id int64, password, hash string) string {
	fp := sha256.Sum256(append(append([]byte(password), 0), hash...))
	if v, ok := verdicts.Load(id); ok && v.(rememberedVerdict).fingerprint == fp {
		return v.(rememberedVerdict).verdict
	}
	bcryptSlots <- struct{}{}
	defer func() { <-bcryptSlots }()
	runs, _ := bcryptRuns.LoadOrStore(id, new(int64))
	atomic.AddInt64(runs.(*int64), 1)
	verdict := "yes"
	if bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) != nil {
		verdict = "no"
	}
	verdicts.Store(id, rememberedVerdict{fingerprint: fp, verdict: verdict})
	return verdict
}

type rememberedVerdict struct {
	fingerprint [32]byte
	verdict     string
}

var (
	verdicts    sync.Map // int64 -> rememberedVerdict
	bcryptRuns  sync.Map // int64 -> *int64 (tests)
	bcryptSlots = make(chan struct{}, max(1, runtime.NumCPU()/2))

	hashRefusalAlert  = func(message string) { sentry.CaptureMessage(message) }
	hashRefusalBudget = &alertBudget{window: 10 * time.Minute, max: 10}
)

// alertBudget lets at most max alerts per window go to Sentry from this pod (the quota is shared
// with the services' panic reports); the rest are counted on the Warn line.
type alertBudget struct {
	mu         sync.Mutex
	window     time.Duration
	max        int
	since      time.Time
	sent       int
	suppressed int
}

func (b *alertBudget) take(now time.Time) (send bool, suppressed int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.since.IsZero() || now.Sub(b.since) >= b.window {
		b.since, b.sent, b.suppressed = now, 0, 0
	}
	if b.sent >= b.max {
		b.suppressed++
		return false, b.suppressed
	}
	b.sent++
	return true, 0
}

// TransitionBcryptRunsForTest is how many times the verdict ran bcrypt for a credential.
func TransitionBcryptRunsForTest(id int64) int64 {
	if runs, ok := bcryptRuns.Load(id); ok {
		return atomic.LoadInt64(runs.(*int64))
	}
	return 0
}

// HashRefusalAlerts captures the alerts MatchTokenLogin sends to Sentry (tests).
type HashRefusalAlerts struct {
	mu       sync.Mutex
	messages []string
	restore  func()
}

// CaptureHashRefusalAlertsForTest routes the alerts here, with no budget, until Restore.
func CaptureHashRefusalAlertsForTest() *HashRefusalAlerts {
	c := &HashRefusalAlerts{}
	prevAlert, prevBudget := hashRefusalAlert, hashRefusalBudget
	hashRefusalAlert = func(m string) {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.messages = append(c.messages, m)
	}
	hashRefusalBudget = &alertBudget{window: time.Hour, max: 1 << 30}
	c.restore = func() { hashRefusalAlert, hashRefusalBudget = prevAlert, prevBudget }
	return c
}

func (c *HashRefusalAlerts) Restore() { c.restore() }

func (c *HashRefusalAlerts) All() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.messages...)
}

// Contains reports whether an alert holds this text.
func (c *HashRefusalAlerts) Contains(text string) bool {
	for _, m := range c.All() {
		if strings.Contains(m, text) {
			return true
		}
	}
	return false
}

// appName names the service in the transition line (each of positions-api, schoolaid-api and
// menu-api imports this route), so the window can be checked per service.
func appName() string {
	if name, err := beego.AppConfig.String("appname"); err == nil && name != "" {
		return name
	}
	return "unknown"
}
