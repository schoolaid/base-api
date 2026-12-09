package app

import (
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/beego/beego/v2/core/logs"
	"github.com/beego/beego/v2/server/web/context"
)

// PR 5 step (2), Notion 424c: a reset, disable or enable in schoolaid-admin rotates
// external_user.token, the JWT's `token` claim. ParseJWT refuses an integrator's JWT whose
// credential no longer carries its claim, within credentialCacheTTL instead of the JWT's ≤24 h. The
// apps' tokens (kind app_user) are never looked up, so a database error can't touch an app login.

// TestMain: the package's other tests (dual keys, minting, logs) parse kind-less tokens with no
// database; they get an explicit "every credential is live" instead of relying on a recovered panic.
func TestMain(m *testing.M) {
	defaultCredentialLookup = reflect.ValueOf(credentialTokenLive).Pointer()
	credentialTokenLive = func(int64, string) (bool, error) { return true, nil }
	os.Exit(m.Run())
}

// defaultCredentialLookup: the lookup the package starts with, before TestMain's fake.
var defaultCredentialLookup uintptr

// The TL on #13: in production the read is the real one; only a test that calls the hook changes it.
func TestTheDefaultCredentialLookupIsTheRealRead(t *testing.T) {
	if defaultCredentialLookup != reflect.ValueOf(realCredentialTokenLive).Pointer() {
		t.Error("the package's default credential lookup is not realCredentialTokenLive")
	}
}

// Nothing but a _test.go file may call SetCredentialLookupForTest: a production caller would replace
// the revocation check.
func TestOnlyTestsCallTheLookupHook(t *testing.T) {
	root := ".."
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (d.Name() == "vendor" || strings.HasPrefix(d.Name(), ".")) && path != root {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if strings.Contains(string(b), "SetCredentialLookupForTest(") && !strings.Contains(string(b), "func SetCredentialLookupForTest(") {
			t.Errorf("%s calls SetCredentialLookupForTest outside a test", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

type fakeCredentials struct {
	mu    sync.Mutex
	live  map[string]bool // "<eu>|<token>"
	err   error
	delay time.Duration
	calls int64
}

func (f *fakeCredentials) lookup(eu int64, token string) (bool, error) {
	atomic.AddInt64(&f.calls, 1)
	if f.delay > 0 {
		time.Sleep(f.delay)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return false, f.err
	}
	return f.live[fmt.Sprintf("%d|%s", eu, token)], nil
}

func (f *fakeCredentials) set(err error, live map[string]bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.err = err
	if live != nil {
		f.live = live
	}
}

func (f *fakeCredentials) n() int64 { return atomic.LoadInt64(&f.calls) }

func withCredentials(t *testing.T, f *fakeCredentials) *time.Time {
	t.Helper()
	prevSecret, prevLookup, prevNow := Secret_key, credentialTokenLive, timeNow
	Secret_key = []byte("base-api-test-secret")
	credentialTokenLive = f.lookup
	now := time.Now()
	var mu sync.Mutex
	timeNow = func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	resetCredentialCacheForTest()
	t.Cleanup(func() {
		Secret_key, credentialTokenLive, timeNow = prevSecret, prevLookup, prevNow
		resetCredentialCacheForTest()
	})
	return &now
}

func mintFor(t *testing.T, dbToken, kind string, eu int64) string {
	t.Helper()
	var (
		s   string
		err error
	)
	if kind == "" {
		s, _, err = NewAuthToken(dbToken, 7, time.Now())
	} else {
		s, _, err = NewKindAuthToken(dbToken, 7, kind, eu, time.Now())
	}
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func mint(t *testing.T, dbToken, kind string) string { return mintFor(t, dbToken, kind, 42) }

func parseWith(jwt string) (bool, string) {
	req := httptest.NewRequest("GET", "/api/anything", nil)
	req.Header.Set("Authorization", jwt)
	ctx := context.NewContext()
	ctx.Reset(httptest.NewRecorder(), req)
	ok, _, msg := ParseJWT(ctx)
	return ok, msg
}

func TestAnIntegratorTokenOfARotatedCredentialIsRefused(t *testing.T) {
	f := &fakeCredentials{live: map[string]bool{"42|db-token-live": true}}
	withCredentials(t, f)
	if ok, msg := parseWith(mint(t, "db-token-live", KindExternalUser)); !ok {
		t.Errorf("a live credential's token: refused (%s)", msg)
	}
	if ok, msg := parseWith(mint(t, "db-token-rotated", KindExternalUser)); ok || msg != "Invalid Token" {
		t.Errorf("a rotated credential's token: ok=%v %q, want Invalid Token", ok, msg)
	}
}

// Reviewers on #12: the claim is checked against ITS credential. A value another row still holds
// (a copied row) keeps nothing alive.
func TestTheClaimIsBoundToItsCredential(t *testing.T) {
	f := &fakeCredentials{live: map[string]bool{"99|shared-token": true}}
	withCredentials(t, f)
	if ok, _ := parseWith(mintFor(t, "shared-token", KindExternalUser, 42)); ok {
		t.Error("credential 42's token was accepted because credential 99 holds the same value")
	}
	if ok, _ := parseWith(mintFor(t, "shared-token", KindExternalUser, 99)); !ok {
		t.Error("credential 99's own token was refused")
	}
	if ok, _ := parseWith(mintFor(t, "shared-token", KindExternalUser, 0)); ok {
		t.Error("an integrator token without eu was accepted")
	}
}

// The TL's rule: fail closed applies only to integrator tokens. The apps' tokens are never looked
// up, so a database error never refuses an app login.
func TestAnAppTokenIsNeverLookedUpAndSurvivesADatabaseError(t *testing.T) {
	f := &fakeCredentials{err: errors.New("database down")}
	withCredentials(t, f)
	if ok, msg := parseWith(mint(t, "app-db-token", KindAppUser)); !ok {
		t.Errorf("an app token with the database down: refused (%s)", msg)
	}
	if f.n() != 0 {
		t.Errorf("an app token looked up its credential %d times, want 0", f.n())
	}
}

// An integrator's unanswerable read is "unavailable" (ApiController: 503), not "Invalid Token":
// the client retries instead of dropping its credential. Any kind but app_user and none is treated
// as an integrator.
func TestAnIntegratorTokenIsUnavailableOnADatabaseError(t *testing.T) {
	f := &fakeCredentials{err: errors.New("database down")}
	withCredentials(t, f)
	for _, kind := range []string{KindExternalUser, "service"} {
		resetCredentialCacheForTest()
		if ok, msg := parseWith(mint(t, "db-token-live", kind)); ok || msg != MsgCredentialUnavailable {
			t.Errorf("kind %q with the database down: ok=%v %q, want %q", kind, ok, msg, MsgCredentialUnavailable)
		}
	}
}

// A token minted before kinds is looked up by its claim alone (no eu): refused when rotated,
// accepted when the read fails (it could be an app's). One with no claim at all is accepted
// unchecked, as before (external-api's shape).
func TestATokenWithoutAKindIsCheckedButFailsOpen(t *testing.T) {
	f := &fakeCredentials{live: map[string]bool{"0|legacy-live": true}}
	withCredentials(t, f)
	if ok, _ := parseWith(mint(t, "legacy-live", "")); !ok {
		t.Error("a live legacy token was refused")
	}
	if ok, _ := parseWith(mint(t, "legacy-rotated", "")); ok {
		t.Error("a rotated legacy token was accepted")
	}
	before := f.n()
	if ok, _ := parseWith(mint(t, "", "")); !ok || f.n() != before {
		t.Error("a kind-less token without a claim was refused or looked up")
	}
	f.set(errors.New("database down"), nil)
	resetCredentialCacheForTest()
	if ok, _ := parseWith(mint(t, "legacy-live", "")); !ok {
		t.Error("a legacy token was refused on a database error (it could be an app's)")
	}
}

func TestAnIntegratorTokenWithoutATokenClaimIsRefused(t *testing.T) {
	f := &fakeCredentials{live: map[string]bool{"42|": true}}
	withCredentials(t, f)
	if ok, msg := parseWith(mint(t, "", KindExternalUser)); ok || msg != "Invalid Token" {
		t.Errorf("an integrator token with an empty claim: ok=%v %q", ok, msg)
	}
}

// One read per credential per credentialCacheTTL, live or revoked.
func TestTheCredentialReadIsCachedForTheTTL(t *testing.T) {
	f := &fakeCredentials{live: map[string]bool{"42|db-token-live": true}}
	now := withCredentials(t, f)
	jwt := mint(t, "db-token-live", KindExternalUser)
	revoked := mint(t, "db-token-rotated", KindExternalUser)
	for i := 0; i < 5; i++ {
		parseWith(jwt)
		parseWith(revoked)
	}
	if f.n() != 2 {
		t.Errorf("%d reads for 5 calls on each of 2 credentials within the TTL, want 2", f.n())
	}
	f.set(nil, map[string]bool{})
	*now = now.Add(credentialCacheTTL - time.Second)
	if ok, _ := parseWith(jwt); !ok {
		t.Error("the cached live answer was not used within the TTL")
	}
	*now = now.Add(2 * time.Second)
	if ok, _ := parseWith(jwt); ok {
		t.Error("after the TTL a rotated credential's token was still accepted")
	}
}

// Reviewers on #12: through a database blip a recent answer is served (a revoked credential stays
// refused, a live one keeps working) for credentialStaleTTL; after that it's unavailable. A failed
// read isn't retried within credentialErrorBackoff.
func TestARecentAnswerIsServedThroughABlipAndErrorsBackOff(t *testing.T) {
	f := &fakeCredentials{live: map[string]bool{"42|db-token-live": true}}
	now := withCredentials(t, f)
	live := mint(t, "db-token-live", KindExternalUser)
	revoked := mint(t, "db-token-rotated", KindExternalUser)
	parseWith(live)
	parseWith(revoked)
	f.set(errors.New("failover"), nil)
	*now = now.Add(credentialCacheTTL + time.Second)
	if ok, msg := parseWith(live); !ok {
		t.Errorf("a live credential during a blip, its answer 31s old: refused (%s)", msg)
	}
	if ok, msg := parseWith(revoked); ok || msg != "Invalid Token" {
		t.Errorf("a revoked credential during a blip: ok=%v %q, want still revoked", ok, msg)
	}
	calls := f.n()
	for i := 0; i < 10; i++ {
		parseWith(live)
	}
	if f.n() != calls {
		t.Errorf("%d reads within the error backoff, want 0", f.n()-calls)
	}
	*now = now.Add(credentialErrorBackoff)
	parseWith(live)
	if f.n() != calls+1 {
		t.Errorf("after the backoff %d reads, want 1", f.n()-calls)
	}
	*now = now.Add(credentialStaleTTL)
	if ok, msg := parseWith(live); ok || msg != MsgCredentialUnavailable {
		t.Errorf("past the stale TTL during the blip: ok=%v %q, want unavailable", ok, msg)
	}
	f.set(nil, nil)
	*now = now.Add(credentialErrorBackoff)
	if ok, _ := parseWith(live); !ok {
		t.Error("after the database came back the live credential was refused")
	}
}

// Reviewers on #12: concurrent misses of one credential share one read.
func TestConcurrentMissesShareOneRead(t *testing.T) {
	f := &fakeCredentials{live: map[string]bool{"42|db-token-live": true}, delay: 50 * time.Millisecond}
	withCredentials(t, f)
	jwt := mint(t, "db-token-live", KindExternalUser)
	var wg sync.WaitGroup
	var refused int64
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if ok, _ := parseWith(jwt); !ok {
				atomic.AddInt64(&refused, 1)
			}
		}()
	}
	wg.Wait()
	if f.n() != 1 || refused != 0 {
		t.Errorf("50 concurrent misses: %d reads, %d refused; want 1 read, 0 refused", f.n(), refused)
	}
}

// A read that panics (no database registered) is a failed read, named as such: an integrator is
// unavailable, a legacy token accepted, the request never crashes.
func TestAPanickingReadIsAFailedRead(t *testing.T) {
	f := &fakeCredentials{}
	withCredentials(t, f)
	credentialTokenLive = realCredentialTokenLive // no database is registered in this binary
	if ok, msg := parseWith(mint(t, "db-token", KindExternalUser)); ok || msg != MsgCredentialUnavailable {
		t.Errorf("an integrator with a panicking read: ok=%v %q, want unavailable", ok, msg)
	}
	if _, err := realCredentialTokenLive(42, "x"); errorClass(err) != "panic" {
		t.Errorf("a recovered panic is classed %q, want panic", errorClass(err))
	}
}

func TestRefusalLinesAreThrottledAndCarryNoTokenOrJWT(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "jwt.log")
	if err := logs.SetLogger(logs.AdapterFile, fmt.Sprintf(`{"filename":%q,"level":7}`, file)); err != nil {
		t.Fatal(err)
	}
	defer logs.Reset()
	f := &fakeCredentials{}
	now := withCredentials(t, f)
	read := func() string { logs.GetBeeLogger().Flush(); b, _ := os.ReadFile(file); return string(b) }
	revoked := mint(t, "db-token-secret-rotated", KindExternalUser)
	for i := 0; i < 5; i++ {
		parseWith(revoked)
	}
	if n := strings.Count(read(), "jwt refused (credential revoked): eu=42 kind=external_user"); n != 1 {
		t.Errorf("%d refusal lines for 5 calls within the window, want 1", n)
	}
	*now = now.Add(credentialLogWindow)
	parseWith(revoked)
	if !strings.Contains(read(), "jwt refused (credential revoked): eu=42 kind=external_user (and 4 more since the last line)") {
		t.Error("the next window's line doesn't carry the held-back count")
	}
	f.set(errors.New("database down"), nil)
	resetCredentialCacheForTest()
	down := mint(t, "db-token-secret-down", KindExternalUser)
	parseWith(down)
	legacy := mint(t, "db-token-secret-legacy", "")
	parseWith(legacy)
	written := read()
	if !strings.Contains(written, "refused as unavailable (credential not read") || !strings.Contains(written, "accepted without the credential check") {
		t.Fatal("the failed-read lines were not written: the check below would prove nothing")
	}
	for _, secret := range []string{"db-token-secret-rotated", "db-token-secret-down", "db-token-secret-legacy", revoked, down, legacy} {
		if strings.Contains(written, secret) {
			t.Errorf("the log holds secret material (%d chars)", len(secret))
		}
	}
}

// The exported hook a service's unit tests use: it replaces the read, forgets the cache, and its
// restore puts the previous read back.
func TestSetCredentialLookupForTest(t *testing.T) {
	f := &fakeCredentials{live: map[string]bool{"42|db-token-live": true}}
	withCredentials(t, f)
	jwt := mint(t, "db-token-live", KindExternalUser)
	if ok, _ := parseWith(jwt); !ok {
		t.Fatal("control: the fake's live credential was refused")
	}
	restore := SetCredentialLookupForTest(func(int64, string) (bool, error) { return false, nil })
	if ok, _ := parseWith(jwt); ok {
		t.Error("the hook's lookup wasn't used (the cached answer was)")
	}
	restore()
	if ok, _ := parseWith(jwt); !ok {
		t.Error("restore didn't put the previous lookup back")
	}
}

// qa-1 on #13: the hook swaps the read under credentialMu, and the single-flight reads it under the
// same lock, so parses running while a test swaps the read are race-free (run with -race).
func TestSwappingTheLookupWhileParsingIsRaceFree(t *testing.T) {
	f := &fakeCredentials{live: map[string]bool{"42|db-token-live": true}}
	withCredentials(t, f)
	jwt := mint(t, "db-token-live", KindExternalUser)
	var wg sync.WaitGroup
	stop := make(chan struct{})
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					parseWith(jwt)
				}
			}
		}()
	}
	// Each swap forgets the cache, so the parses keep missing and reading the lookup.
	for i := 0; i < 3000; i++ {
		restore := SetCredentialLookupForTest(func(int64, string) (bool, error) { return true, nil })
		restore()
	}
	close(stop)
	wg.Wait()
}
