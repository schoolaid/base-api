package models

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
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
// and accents count now). No hash means disabled (#395's disable nulls it). Two modes:
//
//   - default, until step 1e: the hash AND the plain text must agree. The hash must accept the
//     password, and the stored plain text must hold exactly it (BINARY). A blank plain text
//     still disables a credential, as it does in external-api, and a plain text edited by hand
//     (a rotation) refuses the old password. Support's hand edits keep working until 1e.
//   - TOKEN_LOGIN_HASH_ONLY set (step 1e sets it on every service BEFORE the plain text is
//     emptied): the hash alone decides. After that the rollback floor is this commit: an older
//     base-api treats the emptied column as "disabled" and refuses everyone, the apps included.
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
// A refusal for a known username is a Warn line (at most refusalLinesPerWindow per credential per
// window, then counted). Sentry gets the refusals that are the 7-day gate's signal: one the plain
// text would have accepted (reason=mismatch|no_hash), a plain text that disagrees with an
// accepting hash (plain_text_differs), and a hash bcrypt can't use (unusable_hash). Once per
// credential and reason per hour, and at most 10 per 10 minutes per pod.
//
// Cost: every refusal of a username (known or not, with a hash or not) runs one bcrypt, so the
// time doesn't say which usernames exist or are disabled (as external-api's route). bcrypt runs
// on at most bcryptSlots goroutines with at most maxBcryptWaiters waiting, each for at most
// bcryptWait; past that the login is refused with ErrLoginBusy (503), never queued without end.
//
// ok is false for a wrong or unknown username or password; err is a failed read or ErrLoginBusy.
func MatchTokenLogin(username, password, from, src, client string, claimedUser int64) (id int64, token string, ok bool, err error) {
	// bcrypt reads only 72 bytes: a longer password would match any string sharing its first 72.
	if len(password) > maxPasswordBytes || len(username) > maxUsernameBytes {
		return 0, "", false, nil
	}
	var rows []struct {
		Id           int64
		Username     string
		Token        string
		PasswordHash *string
	}
	o := orm.NewOrm()
	if _, err := o.Raw("SELECT id, username, token, password_hash FROM external_user WHERE username = ?", username).QueryRows(&rows); err != nil {
		logs.Warn("token login: credential not read: %s", errorClass(err))
		return 0, "", false, err
	}
	if len(rows) > 1 {
		// The unique index compares under the same collation, so this can't happen; never guess.
		logs.Warn("token login refused: %d credentials share a username under the collation", len(rows))
		return 0, "", false, nil
	}
	if len(rows) == 0 {
		return 0, "", false, dummyBcrypt(password)
	}
	row := rows[0]
	app := appName()
	where := fmt.Sprintf("from=%s src=%s client=%s", from, src, client)
	if row.PasswordHash == nil || *row.PasswordHash == "" {
		if err := dummyBcrypt(password); err != nil {
			return 0, "", false, err
		}
		refusalLine(row.Id, "token login refused: external_user=%d app=%s: no password hash (%s)", row.Id, app, where)
		alertIfPlainTextWouldAccept(o, row.Id, password, app, "no_hash", where)
		return 0, "", false, nil
	}
	hash := *row.PasswordHash
	if cost, err := bcrypt.Cost([]byte(hash)); err != nil || cost < minBcryptCost || cost > maxBcryptCost {
		// The dummy keeps the time a real refusal's (qa-1 on #10: no path may answer faster).
		if err := dummyBcrypt(password); err != nil {
			return 0, "", false, err
		}
		refusalLine(row.Id, "token login refused: external_user=%d app=%s: unusable password hash (%s)", row.Id, app, where)
		alert(row.Id, "unusable_hash", fmt.Sprintf("token login refused: unusable password hash (external_user=%d app=%s reason=unusable_hash %s)", row.Id, app, where))
		return 0, "", false, nil
	}
	if password == "" {
		if err := dummyBcrypt(password); err != nil {
			return 0, "", false, err
		}
		refusalLine(row.Id, "token login refused: external_user=%d app=%s: wrong password (%s)", row.Id, app, where)
		return 0, "", false, nil
	}
	accepted, err := hashAccepts(row.Id, password, hash)
	if err != nil {
		logs.Warn("token login refused: external_user=%d app=%s: %v (%s)", row.Id, app, err, where)
		return 0, "", false, err
	}
	if !accepted {
		refusalLine(row.Id, "token login refused: external_user=%d app=%s: wrong password (%s)", row.Id, app, where)
		alertIfPlainTextWouldAccept(o, row.Id, password, app, "mismatch", where)
		return 0, "", false, nil
	}
	if !hashOnly() {
		beforePlainTextCheck()
		agrees, why, err := plainTextAgrees(o, row.Id, row.Token, password)
		if err != nil {
			logs.Warn("token login refused: external_user=%d app=%s: plain text not read: %s (%s)", row.Id, app, errorClass(err), where)
			return 0, "", false, err
		}
		if !agrees {
			refusalLine(row.Id, "token login refused: external_user=%d app=%s: %s (%s)", row.Id, app, why, where)
			switch why {
			case whyDiffers:
				alert(row.Id, "plain_text_differs", fmt.Sprintf("token login refused: the hash accepted a password the plain text no longer holds (external_user=%d app=%s reason=plain_text_differs %s)", row.Id, app, where))
			case whyBlank:
				// Before step 1e: support's hand-disable. After it: this pod is missing
				// TOKEN_LOGIN_HASH_ONLY and refuses every login, so it must be loud (as external-api #66).
				alert(row.Id, "blank_plain_text", fmt.Sprintf("token login refused: a blank plain text disabled a credential with a hash; after step 1e this means %s is missing on this pod (external_user=%d app=%s reason=blank_plain_text %s)", hashOnlyEnv, row.Id, app, where))
			}
			return 0, "", false, nil
		}
	}
	logs.Info("token login: external_user=%d app=%s match=hash from=%s user=%d src=%s client=%s",
		row.Id, app, from, claimedUser, src, client)
	return row.Id, row.Token, true, nil
}

// ErrLoginBusy: no bcrypt slot came free in time. The controller answers 503.
var ErrLoginBusy = errors.New("login busy: no bcrypt slot")

const (
	maxPasswordBytes = 72
	maxUsernameBytes = 50 // external_user.username VARCHAR(50)
	minBcryptCost    = 4
	maxBcryptCost    = 12 // admin and external-api write 10; more would hold a slot for seconds
	hashOnlyEnv      = "TOKEN_LOGIN_HASH_ONLY"
)

// hashOnly: step 1e's switch. Only a true value turns it on (1, true, yes, on; any case);
// anything else, "false", "0" or a typo included, is the default mode and a Warn line (qa-1 on
// #10: "false" must never mean on). A variable so tests can flip it.
var hashOnly = func() bool {
	on, valid := parseHashOnly(os.Getenv(hashOnlyEnv))
	if !valid {
		hashOnlyWarnOnce.Do(func() {
			logs.Warn("token login: %s has a value that is not a true one (1, true, yes, on): the default mode (hash and plain text) stays", hashOnlyEnv)
		})
	}
	return on
}

var hashOnlyWarnOnce sync.Once

// parseHashOnly: on for a true value; valid is false for a non-empty value that isn't one of the
// known true or false spellings.
func parseHashOnly(v string) (on, valid bool) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true, true
	case "", "0", "false", "no", "off":
		return false, true
	}
	return false, false
}

// LogLoginMode writes the mode line. The /token route's registration (routers' init) calls it, so
// every service logs its mode at start-up and step 1e can check every pod before the UPDATE.
func LogLoginMode() { logs.Info("token login mode: %s", loginMode()) }

func loginMode() string {
	if hashOnly() {
		return "hash_only (" + hashOnlyEnv + " set)"
	}
	return "hash_and_plain_text (until step 1e sets " + hashOnlyEnv + ")"
}

const (
	whyBlank   = "blank plain text (disabled)"
	whyDiffers = "plain text differs"
)

// plainTextAgrees: until step 1e, the stored plain text must hold exactly the accepted password.
// A blank (or NULL) one is a disable (as before 1a, and as external-api). A credential whose token
// changed since the lookup was reset or disabled in between: refused without a drift alert (as
// external-api #66). A missing column (1054, dropped after 1e) agrees: there is nothing left to
// disagree.
func plainTextAgrees(o orm.Ormer, id int64, dbToken, password string) (bool, string, error) {
	var r []struct {
		Blank     bool
		Same      bool
		SameToken bool
	}
	_, err := o.Raw("SELECT COALESCE(password, '') = '' AS blank, BINARY password = BINARY ? AS same, BINARY token = BINARY ? AS same_token FROM external_user WHERE id = ?", password, dbToken, id).QueryRows(&r)
	if err != nil {
		var me *mysql.MySQLError
		if errors.As(err, &me) && me.Number == 1054 {
			return true, "", nil
		}
		return false, "", err
	}
	switch {
	case len(r) != 1:
		return false, "credential gone", nil
	case !r[0].SameToken:
		return false, "credential changed meanwhile", nil
	case r[0].Blank:
		return false, whyBlank, nil
	case !r[0].Same:
		return false, whyDiffers, nil
	}
	return true, "", nil
}

// alertIfPlainTextWouldAccept alerts when the plain text would have let this refused login in
// (MySQL's compare, exactly as MatchTokenLogin decided before 1a; a blank plain text never did).
// A missing plain-text column (1054) is silence; another failed read is a Warn line naming only
// the error's class (a driver message can quote the bound password).
func alertIfPlainTextWouldAccept(o orm.Ormer, id int64, password, app, reason, where string) {
	if password == "" {
		return
	}
	var n int64
	err := o.Raw("SELECT COUNT(*) FROM external_user WHERE id = ? AND password = ? AND password <> ''", id, password).QueryRow(&n)
	if err != nil {
		var me *mysql.MySQLError
		if !errors.As(err, &me) || me.Number != 1054 {
			logs.Warn("token login: plain text not read: external_user=%d app=%s: %s", id, app, errorClass(err))
		}
		return
	}
	if n == 0 {
		return
	}
	alert(id, reason, fmt.Sprintf("token login refused by the hash, the plain text would have accepted it (external_user=%d app=%s reason=%s %s)", id, app, reason, where))
}

// errorClass names a failed read without its message: a MySQL error by number, else the type.
func errorClass(err error) string {
	var me *mysql.MySQLError
	if errors.As(err, &me) {
		return fmt.Sprintf("mysql error %d", me.Number)
	}
	return fmt.Sprintf("%T", err)
}

// hashAccepts is bcrypt's verdict on the sent password against the stored hash.
//
// A "yes" is remembered per credential (by a fingerprint of password and hash, never the value)
// and a "no" can never displace it: the apps' shared credential keeps its cached yes however many
// wrong guesses arrive. A "no" is NOT remembered (qa-1 on #10): a cached refusal answered in a
// fraction of a millisecond, which told a known username from an unknown one; every wrong password
// costs a real bcrypt, as every unknown one costs the dummy. Concurrent misses for the same pair
// re-check after the slot, so they share one bcrypt.
func hashAccepts(id int64, password, hash string) (bool, error) {
	fp := sha256.Sum256(append(append([]byte(password), 0), hash...))
	if known, verdict := rememberedVerdict(id, fp); known {
		return verdict, nil
	}
	release, err := acquireBcryptSlot()
	if err != nil {
		return false, err
	}
	defer release()
	if known, verdict := rememberedVerdict(id, fp); known {
		return verdict, nil
	}
	runs, _ := bcryptRuns.LoadOrStore(id, new(int64))
	atomic.AddInt64(runs.(*int64), 1)
	if bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) != nil {
		return false, nil
	}
	accepted.Store(id, fp)
	return true, nil
}

func rememberedVerdict(id int64, fp [32]byte) (known, verdict bool) {
	if v, ok := accepted.Load(id); ok && v.([32]byte) == fp {
		return true, true
	}
	return false, false
}

// dummyBcrypt spends one bcrypt on a fixed hash, so a refusal for an unknown or hashless username
// takes as long as a wrong password. Through the same bounded slots; never remembered.
func dummyBcrypt(password string) error {
	dummyOnce.Do(func() {
		h, _ := bcrypt.GenerateFromPassword([]byte("schoolaid-token-login-dummy"), 10)
		dummyHash = h
	})
	release, err := acquireBcryptSlot()
	if err != nil {
		return err
	}
	defer release()
	atomic.AddInt64(&dummyRuns, 1)
	_ = bcrypt.CompareHashAndPassword(dummyHash, []byte(password))
	return nil
}

// acquireBcryptSlot waits at most bcryptWait for one of bcryptSlots, with at most maxBcryptWaiters
// waiting; past either it answers ErrLoginBusy at once, so a flood can't queue without end.
func acquireBcryptSlot() (func(), error) {
	if atomic.AddInt64(&bcryptWaiters, 1) > int64(maxBcryptWaiters) {
		atomic.AddInt64(&bcryptWaiters, -1)
		return nil, ErrLoginBusy
	}
	timer := time.NewTimer(bcryptWait)
	defer timer.Stop()
	select {
	case bcryptSlots <- struct{}{}:
		atomic.AddInt64(&bcryptWaiters, -1)
		return func() { <-bcryptSlots }, nil
	case <-timer.C:
		atomic.AddInt64(&bcryptWaiters, -1)
		return nil, ErrLoginBusy
	}
}

var (
	accepted   sync.Map // int64 -> [32]byte: the fingerprint the hash accepted
	bcryptRuns sync.Map // int64 -> *int64 (tests)
	dummyRuns  int64    // (tests)
	dummyOnce  sync.Once
	dummyHash  []byte

	// GOMAXPROCS, not NumCPU: a pod's share, not the node's. 1 on a 2-vCPU node.
	bcryptSlots      = make(chan struct{}, max(1, runtime.GOMAXPROCS(0)/2))
	// A legitimate burst (the nightly jobs from one NAT after a restart, a wave of app logins)
	// fits: at ~60ms a bcrypt, one slot serves 16 waiters within the wait. Past either bound the
	// login answers busy at once, so a flood holds at most this many goroutines per pod.
	maxBcryptWaiters = 16 * cap(bcryptSlots)
	bcryptWait       = 2 * time.Second
	bcryptWaiters    int64

	hashRefusalAlert  = func(message, reason string) { sendAlert(message, reason) }
	hashRefusalBudget = &alertBudget{window: 10 * time.Minute, max: 10}
	alertedRecently   = &recentKeys{every: time.Hour}
	refusalLines      = &lineBudget{window: 10 * time.Minute, max: refusalLinesPerWindow}
)

const refusalLinesPerWindow = 20

func sendAlert(message, reason string) {
	hub := sentry.CurrentHub().Clone()
	hub.Scope().SetFingerprint([]string{"token-login-refusal", reason})
	hub.CaptureMessage(message)
}

// alert sends one alert per credential and reason per hour, within the pod's budget; the rest are
// Warn lines that say why they weren't sent.
func alert(id int64, reason, message string) {
	now := time.Now()
	if !alertedRecently.first(fmt.Sprintf("%d/%s", id, reason), now) {
		logs.Warn("%s [already alerted within the hour]", message)
		return
	}
	if send, suppressed := hashRefusalBudget.take(now); !send {
		logs.Warn("%s [not sent to Sentry: %d over budget in this window]", message, suppressed)
		return
	}
	logs.Warn("%s", message)
	hashRefusalAlert(message, reason)
}

// refusalLine writes a refusal Warn line, at most max per credential per window; the first one
// over says the rest are counted, and the next window's first line carries the count.
func refusalLine(id int64, format string, v ...interface{}) {
	write, note := refusalLines.take(id, time.Now())
	if note != "" {
		logs.Warn("token login: external_user=%d: %s", id, note)
	}
	if write {
		logs.Warn(format, v...)
	}
}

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

// recentKeys: first reports whether key was not seen within every (and records it). Keys are a
// credential id and a reason, so the map is bounded by the table (~89 rows x 4 reasons).
type recentKeys struct {
	mu    sync.Mutex
	every time.Duration
	seen  map[string]time.Time
}

func (r *recentKeys) first(key string, now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.seen == nil {
		r.seen = map[string]time.Time{}
	}
	if at, ok := r.seen[key]; ok && now.Sub(at) < r.every {
		return false
	}
	r.seen[key] = now
	return true
}

// lineBudget: per credential, at most max lines per window.
type lineBudget struct {
	mu     sync.Mutex
	window time.Duration
	max    int
	by     map[int64]*lineCount
}

type lineCount struct {
	since      time.Time
	written    int
	suppressed int
}

func (b *lineBudget) take(id int64, now time.Time) (write bool, note string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.by == nil {
		b.by = map[int64]*lineCount{}
	}
	c := b.by[id]
	if c == nil || now.Sub(c.since) >= b.window {
		if c != nil && c.suppressed > 0 {
			note = fmt.Sprintf("%d refusal lines not written in the last window", c.suppressed)
		}
		c = &lineCount{since: now}
		b.by[id] = c
	}
	if c.written >= b.max {
		if c.suppressed == 0 {
			note = fmt.Sprintf("over %d refusals in %s: the rest of this window is counted, not written", b.max, b.window)
		}
		c.suppressed++
		return false, note
	}
	c.written++
	return true, note
}

// TransitionBcryptRunsForTest is how many times bcrypt ran against a credential's hash.
func TransitionBcryptRunsForTest(id int64) int64 {
	if runs, ok := bcryptRuns.Load(id); ok {
		return atomic.LoadInt64(runs.(*int64))
	}
	return 0
}

// DummyBcryptRunsForTest is how many refusals spent the dummy bcrypt.
func DummyBcryptRunsForTest() int64 { return atomic.LoadInt64(&dummyRuns) }

// HoldBcryptSlotsForTest takes every bcrypt slot until the returned release is called.
func HoldBcryptSlotsForTest() (release func()) {
	for i := 0; i < cap(bcryptSlots); i++ {
		bcryptSlots <- struct{}{}
	}
	return func() {
		for i := 0; i < cap(bcryptSlots); i++ {
			<-bcryptSlots
		}
	}
}

// beforePlainTextCheck runs between the lookup and the plain-text check (tests: a reset lands there).
var beforePlainTextCheck = func() {}

// SetBeforePlainTextCheckForTest runs f between the lookup and the plain-text check until restore.
func SetBeforePlainTextCheckForTest(f func()) (restore func()) {
	prev := beforePlainTextCheck
	beforePlainTextCheck = f
	return func() { beforePlainTextCheck = prev }
}

// SetHashOnlyForTest flips step 1e's switch until the returned restore is called.
func SetHashOnlyForTest(on bool) (restore func()) {
	prev := hashOnly
	hashOnly = func() bool { return on }
	return func() { hashOnly = prev }
}

// HashRefusalAlerts captures the alerts MatchTokenLogin sends to Sentry (tests).
type HashRefusalAlerts struct {
	mu       sync.Mutex
	messages []string
	restore  func()
}

// CaptureHashRefusalAlertsForTest routes the alerts here, with a fresh per-credential memory and
// no pod budget, until Restore.
func CaptureHashRefusalAlertsForTest() *HashRefusalAlerts {
	c := &HashRefusalAlerts{}
	prevAlert, prevBudget, prevRecent, prevLines := hashRefusalAlert, hashRefusalBudget, alertedRecently, refusalLines
	hashRefusalAlert = func(m, _ string) {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.messages = append(c.messages, m)
	}
	hashRefusalBudget = &alertBudget{window: time.Hour, max: 1 << 30}
	alertedRecently = &recentKeys{every: time.Hour}
	refusalLines = &lineBudget{window: 10 * time.Minute, max: refusalLinesPerWindow}
	c.restore = func() {
		hashRefusalAlert, hashRefusalBudget, alertedRecently, refusalLines = prevAlert, prevBudget, prevRecent, prevLines
	}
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

// Count is how many alerts hold this text.
func (c *HashRefusalAlerts) Count(text string) int {
	n := 0
	for _, m := range c.All() {
		if strings.Contains(m, text) {
			n++
		}
	}
	return n
}

// appName names the service in the transition line (each of positions-api, schoolaid-api and
// menu-api imports this route), so the window can be checked per service.
func appName() string {
	if name, err := beego.AppConfig.String("appname"); err == nil && name != "" {
		return name
	}
	return "unknown"
}
