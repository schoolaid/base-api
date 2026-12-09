package app

import (
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/beego/beego/v2/core/logs"
	"github.com/beego/beego/v2/server/web/context"
)

// PR 5 step (2), Notion 424c: a reset, disable or enable in schoolaid-admin rotates
// external_user.token, the JWT's `token` claim. ParseJWT refuses an integrator's JWT whose claim no
// longer exists, within credentialCacheTTL instead of the JWT's ≤24 h. The apps' tokens (kind
// app_user) are never looked up, so a database error can't touch an app login.

type fakeCredentials struct {
	live  map[string]bool
	err   error
	calls int
}

func (f *fakeCredentials) lookup(token string) (bool, error) {
	f.calls++
	if f.err != nil {
		return false, f.err
	}
	return f.live[token], nil
}

func withCredentials(t *testing.T, f *fakeCredentials) *time.Time {
	t.Helper()
	prevSecret, prevLookup, prevNow := Secret_key, credentialTokenLive, timeNow
	Secret_key = []byte("base-api-test-secret")
	credentialTokenLive = f.lookup
	now := time.Now()
	timeNow = func() time.Time { return now }
	resetCredentialCacheForTest()
	t.Cleanup(func() {
		Secret_key, credentialTokenLive, timeNow = prevSecret, prevLookup, prevNow
		resetCredentialCacheForTest()
	})
	return &now
}

func mint(t *testing.T, dbToken, kind string) string {
	t.Helper()
	var (
		s   string
		err error
	)
	if kind == "" {
		s, _, err = NewAuthToken(dbToken, 7, time.Now())
	} else {
		s, _, err = NewKindAuthToken(dbToken, 7, kind, 42, time.Now())
	}
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func parseWith(jwt string) (bool, string) {
	req := httptest.NewRequest("GET", "/api/anything", nil)
	req.Header.Set("Authorization", jwt)
	ctx := context.NewContext()
	ctx.Reset(httptest.NewRecorder(), req)
	ok, _, msg := ParseJWT(ctx)
	return ok, msg
}

func TestAnIntegratorTokenOfARotatedCredentialIsRefused(t *testing.T) {
	f := &fakeCredentials{live: map[string]bool{"db-token-live": true}}
	withCredentials(t, f)
	if ok, msg := parseWith(mint(t, "db-token-live", KindExternalUser)); !ok {
		t.Errorf("a live credential's token: refused (%s)", msg)
	}
	if ok, msg := parseWith(mint(t, "db-token-rotated", KindExternalUser)); ok || msg != "Invalid Token" {
		t.Errorf("a rotated credential's token: ok=%v %q, want Invalid Token", ok, msg)
	}
}

// The TL's rule: fail closed applies only to integrator tokens. The apps' tokens are never looked up,
// so a database error (or a rotated token, which #395 refuses for the apps' credential anyway) never
// refuses an app login.
func TestAnAppTokenIsNeverLookedUpAndSurvivesADatabaseError(t *testing.T) {
	f := &fakeCredentials{err: errors.New("database down")}
	withCredentials(t, f)
	if ok, msg := parseWith(mint(t, "app-db-token", KindAppUser)); !ok {
		t.Errorf("an app token with the database down: refused (%s)", msg)
	}
	if f.calls != 0 {
		t.Errorf("an app token looked up its credential %d times, want 0", f.calls)
	}
}

func TestAnIntegratorTokenFailsClosedOnADatabaseError(t *testing.T) {
	f := &fakeCredentials{err: errors.New("database down")}
	withCredentials(t, f)
	if ok, _ := parseWith(mint(t, "db-token-live", KindExternalUser)); ok {
		t.Error("an integrator token was accepted while its credential couldn't be read")
	}
}

// A token minted before kinds (none live past their 24 h now, but a minter this code can't see
// might still mint one) is looked up too: refused when rotated, accepted when the read fails (it
// could be an app's).
func TestATokenWithoutAKindIsCheckedButFailsOpen(t *testing.T) {
	f := &fakeCredentials{live: map[string]bool{"legacy-live": true}}
	withCredentials(t, f)
	if ok, _ := parseWith(mint(t, "legacy-live", "")); !ok {
		t.Error("a live legacy token was refused")
	}
	if ok, _ := parseWith(mint(t, "legacy-rotated", "")); ok {
		t.Error("a rotated legacy token was accepted")
	}
	f.err = errors.New("database down")
	resetCredentialCacheForTest()
	if ok, _ := parseWith(mint(t, "legacy-live", "")); !ok {
		t.Error("a legacy token was refused on a database error (it could be an app's)")
	}
}

func TestAnIntegratorTokenWithoutATokenClaimIsRefused(t *testing.T) {
	f := &fakeCredentials{live: map[string]bool{"": true}}
	withCredentials(t, f)
	if ok, _ := parseWith(mint(t, "", KindExternalUser)); ok {
		t.Error("an integrator token with an empty token claim was accepted")
	}
}

// One read per credential per credentialCacheTTL, live or revoked; a failed read is not remembered.
func TestTheCredentialReadIsCachedForTheTTLButAnErrorIsNot(t *testing.T) {
	f := &fakeCredentials{live: map[string]bool{"db-token-live": true}}
	now := withCredentials(t, f)
	jwt := mint(t, "db-token-live", KindExternalUser)
	revoked := mint(t, "db-token-rotated", KindExternalUser)
	for i := 0; i < 5; i++ {
		parseWith(jwt)
		parseWith(revoked)
	}
	if f.calls != 2 {
		t.Errorf("%d reads for 5 calls on each of 2 credentials within the TTL, want 2", f.calls)
	}
	// Revoked within the TTL: a live answer cached before the rotation holds at most this long.
	delete(f.live, "db-token-live")
	*now = now.Add(credentialCacheTTL - time.Second)
	if ok, _ := parseWith(jwt); !ok {
		t.Error("the cached live answer was not used within the TTL")
	}
	*now = now.Add(2 * time.Second)
	if ok, _ := parseWith(jwt); ok {
		t.Error("after the TTL a rotated credential's token was still accepted")
	}
	f.err = errors.New("blip")
	resetCredentialCacheForTest()
	parseWith(jwt)
	f.err = nil
	f.live["db-token-live"] = true
	if ok, _ := parseWith(jwt); !ok {
		t.Error("a failed read was remembered: the next call should read again")
	}
}

func TestTheRefusalLogCarriesNoTokenOrJWT(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "jwt.log")
	if err := logs.SetLogger(logs.AdapterFile, fmt.Sprintf(`{"filename":%q,"level":7}`, file)); err != nil {
		t.Fatal(err)
	}
	defer logs.Reset()
	f := &fakeCredentials{}
	withCredentials(t, f)
	revoked := mint(t, "db-token-secret-rotated", KindExternalUser)
	parseWith(revoked)
	f.err = errors.New("database down")
	resetCredentialCacheForTest()
	parseWith(mint(t, "db-token-secret-down", KindExternalUser))
	logs.GetBeeLogger().Flush()
	b, _ := os.ReadFile(file)
	written := string(b)
	if !strings.Contains(written, "jwt refused (credential revoked): eu=42") || !strings.Contains(written, "jwt refused (credential not read") {
		t.Fatalf("the refusals were not logged: the check below would prove nothing")
	}
	for _, secret := range []string{"db-token-secret-rotated", "db-token-secret-down", revoked} {
		if strings.Contains(written, secret) {
			t.Errorf("the log holds secret material (%d chars)", len(secret))
		}
	}
}
