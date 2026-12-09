//go:build integration

package token

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/BenMz/base_api/app"
	"github.com/BenMz/base_api/controllers"
	"github.com/BenMz/base_api/models"
	"github.com/beego/beego/v2/client/orm"
	beego "github.com/beego/beego/v2/server/web"
)

// The table exactly as schoolaid-admin's migration creates it (the schema lives there).
const refreshDDL = `CREATE TABLE app_refresh_token (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  family_id BIGINT UNSIGNED NOT NULL DEFAULT 0,
  user_id BIGINT NOT NULL,
  subaccount_id BIGINT NULL,
  device_id VARCHAR(64) NULL,
  token_hash BINARY(32) NOT NULL,
  created_at DATETIME NOT NULL,
  expires_at DATETIME NOT NULL,
  used_at DATETIME NULL,
  replaced_by BIGINT UNSIGNED NULL,
  next_nonce VARBINARY(16) NULL,
  revoked_at DATETIME NULL,
  revoked_reason VARCHAR(32) NULL,
  PRIMARY KEY (id),
  KEY idx_app_refresh_token_user (user_id),
  KEY idx_app_refresh_token_subaccount (subaccount_id),
  KEY idx_app_refresh_token_family (family_id),
  KEY idx_app_refresh_token_expires (expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`

type refreshEnvelope struct {
	Success int    `json:"success"`
	Message string `json:"message"`
	Data    *struct {
		Token            string `json:"token"`
		ExpireAt         int64  `json:"expire_at"`
		RefreshToken     string `json:"refresh_token"`
		RefreshExpiresAt int64  `json:"refresh_expires_at"`
	} `json:"data"`
}

func refresh(t *testing.T, credential string) (int, refreshEnvelope) {
	t.Helper()
	form := url.Values{"refresh_token": {credential}}
	r := httptest.NewRequest("POST", "/token/refresh", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	beego.BeeApp.Handlers.ServeHTTP(w, r)
	var e refreshEnvelope
	if err := json.Unmarshal(w.Body.Bytes(), &e); err != nil {
		t.Fatalf("POST /token/refresh: %d %q", w.Code, w.Body.String())
	}
	return w.Code, e
}

// claimsOf reads a JWT's payload (the signature is the route's business; this checks the claims).
func claimsOf(t *testing.T, jwt string) map[string]interface{} {
	t.Helper()
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		t.Fatalf("not a JWT (%d parts)", len(parts))
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]interface{}
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// appCredential makes a credential and names it the apps' own (appExternalUserId).
func appCredential(t *testing.T) int64 {
	t.Helper()
	id, _ := credential(t, "App-pw", bcryptOf(t, "App-pw"))
	_ = beego.AppConfig.Set("appExternalUserId", fmt.Sprint(id))
	t.Cleanup(func() { _ = beego.AppConfig.Set("appExternalUserId", "") })
	return id
}

func clockAt(t *testing.T, at time.Time) *time.Time {
	t.Helper()
	now := at
	restore := controllers.SetRefreshNowForTest(func() time.Time { return now })
	t.Cleanup(restore)
	return &now
}

func TestARefreshMintsForTheCredentialsUserAndRotates(t *testing.T) {
	appID := appCredential(t)
	now := clockAt(t, time.Now().UTC().Truncate(time.Second))
	first, _, err := models.IssueRefreshToken(models.RefreshSubject{UserID: 4242}, "device-a", *now)
	if err != nil {
		t.Fatal(err)
	}
	code, e := refresh(t, first)
	if code != 200 || e.Success != 1 || e.Data == nil {
		t.Fatalf("refresh: %d %+v", code, e)
	}
	c := claimsOf(t, e.Data.Token)
	if c["user_id"].(float64) != 4242 || c["kind"] != "app_user" || int64(c["eu"].(float64)) != appID {
		t.Fatalf("claims: %v", c)
	}
	if _, isString := c["expire_at"].(string); !isString {
		t.Fatalf("expire_at must stay a string (the contract): %v", c["expire_at"])
	}
	if e.Data.RefreshToken == first || !strings.HasPrefix(e.Data.RefreshToken, models.RefreshTokenPrefix) {
		t.Fatal("the credential was not rotated")
	}
	if want := now.Add(models.RefreshLifetime).Unix(); e.Data.RefreshExpiresAt != want {
		t.Fatalf("refresh_expires_at %d, want %d (90 days from use)", e.Data.RefreshExpiresAt, want)
	}

	// The new one works and rotates again.
	*now = now.Add(time.Hour)
	if code, e2 := refresh(t, e.Data.RefreshToken); code != 200 || e2.Data.RefreshToken == e.Data.RefreshToken {
		t.Fatalf("second refresh: %d %+v", code, e2)
	}
}

func TestParallelRefreshesWithinTheGraceGetTheSameReplacement(t *testing.T) {
	appCredential(t)
	now := clockAt(t, time.Now().UTC().Truncate(time.Second))
	first, _, _ := models.IssueRefreshToken(models.RefreshSubject{UserID: 77}, "", *now)
	_, a := refresh(t, first)
	*now = now.Add(20 * time.Second)
	code, b := refresh(t, first)
	if code != 200 || b.Data == nil || b.Data.RefreshToken != a.Data.RefreshToken {
		t.Fatalf("within the grace the same replacement must come back: %d %+v", code, b)
	}
	if !logged(t, "token refresh: grace user=77") {
		t.Error("no grace line")
	}
	// The replacement still works: the family was not revoked.
	if code, _ := refresh(t, a.Data.RefreshToken); code != 200 {
		t.Fatalf("the replacement was revoked by a grace hit: %d", code)
	}
}

func TestReusingAReplacedCredentialAfterTheGraceRevokesTheFamily(t *testing.T) {
	appCredential(t)
	now := clockAt(t, time.Now().UTC().Truncate(time.Second))
	first, _, _ := models.IssueRefreshToken(models.RefreshSubject{UserID: 78}, "", *now)
	_, a := refresh(t, first)
	*now = now.Add(31 * time.Second)
	if code, e := refresh(t, first); code != 401 || e.Success != 0 || e.Data != nil {
		t.Fatalf("a reuse after the grace must be refused: %d %+v", code, e)
	}
	if code, _ := refresh(t, a.Data.RefreshToken); code != 401 {
		t.Fatalf("the family's live credential must be revoked too: %d", code)
	}
	if !logged(t, "reason=reuse") {
		t.Error("the family revoke was not logged with its reason")
	}
}

func TestAPasswordChangeRevokesEveryCredential(t *testing.T) {
	appCredential(t)
	now := clockAt(t, time.Now().UTC().Truncate(time.Second))
	a, _, _ := models.IssueRefreshToken(models.RefreshSubject{UserID: 79}, "phone", *now)
	b, _, _ := models.IssueRefreshToken(models.RefreshSubject{UserID: 79}, "tablet", *now)
	other, _, _ := models.IssueRefreshToken(models.RefreshSubject{UserID: 80}, "", *now)
	if n, err := models.RevokeUserRefreshTokens(79, "password_change", *now); err != nil || n != 2 {
		t.Fatalf("revoked %d (%v), want 2", n, err)
	}
	for _, c := range []string{a, b} {
		if code, _ := refresh(t, c); code != 401 {
			t.Errorf("a revoked credential refreshed: %d", code)
		}
	}
	if code, _ := refresh(t, other); code != 200 {
		t.Errorf("another user's credential was revoked: %d", code)
	}
}

func TestASubaccountsPasswordChangeRevokesOnlyItsOwn(t *testing.T) {
	appCredential(t)
	now := clockAt(t, time.Now().UTC().Truncate(time.Second))
	parent, _, _ := models.IssueRefreshToken(models.RefreshSubject{UserID: 81}, "", *now)
	sub, _, _ := models.IssueRefreshToken(models.RefreshSubject{UserID: 81, SubaccountID: 9001}, "", *now)
	if n, _ := models.RevokeSubaccountRefreshTokens(9001, "password_change", *now); n != 1 {
		t.Fatalf("revoked %d, want 1", n)
	}
	if code, _ := refresh(t, sub); code != 401 {
		t.Error("the subaccount's credential still refreshes")
	}
	if code, _ := refresh(t, parent); code != 200 {
		t.Error("the parent's credential was revoked")
	}
}

func TestAnExpiredCredentialIsRefused(t *testing.T) {
	appCredential(t)
	issued := time.Now().UTC().Add(-91 * 24 * time.Hour).Truncate(time.Second)
	c, _, _ := models.IssueRefreshToken(models.RefreshSubject{UserID: 82}, "", issued)
	clockAt(t, time.Now().UTC())
	if code, _ := refresh(t, c); code != 401 {
		t.Fatalf("an expired credential refreshed: %d", code)
	}
}

func TestAForgedOrMalformedCredentialIsRefusedAndRevokesNothing(t *testing.T) {
	appCredential(t)
	now := clockAt(t, time.Now().UTC().Truncate(time.Second))
	real, _, _ := models.IssueRefreshToken(models.RefreshSubject{UserID: 83}, "", *now)
	id := strings.Split(strings.TrimPrefix(real, models.RefreshTokenPrefix), ".")[0]
	forged := models.RefreshTokenPrefix + id + "." + base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	for _, c := range []string{"", "garbage", "rt1.", "rt1.x.y", forged, "rt1.999999999." + strings.Repeat("A", 43)} {
		if code, e := refresh(t, c); code != 401 || e.Success != 0 {
			t.Errorf("%q (%d chars): %d %+v", c[:min(len(c), 8)], len(c), code, e)
		}
	}
	if code, _ := refresh(t, real); code != 200 {
		t.Fatal("a forged secret for a real id revoked or spent the real credential")
	}
}

func TestTokenMintsTheKindOfItsCredential(t *testing.T) {
	appID, appUser := credential(t, "Kind-app", bcryptOf(t, "Kind-app"))
	intID, intUser := credential(t, "Kind-int", bcryptOf(t, "Kind-int"))
	_ = beego.AppConfig.Set("appExternalUserId", fmt.Sprint(appID))
	defer beego.AppConfig.Set("appExternalUserId", "")
	for _, c := range []struct {
		user, pw, want string
		eu             int64
	}{
		{appUser, "Kind-app", "app_user", appID},
		{intUser, "Kind-int", "external_user", intID},
	} {
		e := login(t, c.user, c.pw)
		if e.Success != 1 || e.Data == nil {
			t.Fatalf("login %s: %+v", c.want, e)
		}
		claims := claimsOf(t, e.Data.Token)
		if claims["kind"] != c.want || int64(claims["eu"].(float64)) != c.eu {
			t.Errorf("want kind=%s eu=%d, got kind=%v eu=%v", c.want, c.eu, claims["kind"], claims["eu"])
		}
		if _, isString := claims["expire_at"].(string); !isString {
			t.Error("expire_at must stay a string")
		}
	}
}

// probeController stands for any app route served by ApiController.
type probeController struct{ controllers.ApiController }

func (c *probeController) Get() {
	c.Data["json"] = map[string]int{"success": 1}
	c.ServeJSON()
}

func TestAnIntegratorTokenOnAnAppRouteIsLoggedNotRefused(t *testing.T) {
	beego.Router("/probe/:id", &probeController{})
	now := time.Now()
	restore := controllers.ResetIntegratorRouteLogForTest(func() time.Time { return now })
	defer restore()
	_, integrator := credential(t, "Dry-pw", bcryptOf(t, "Dry-pw"))
	appCredential(t) // a different credential is the apps'
	tok := login(t, integrator, "Dry-pw").Data.Token
	call := func() int {
		r := httptest.NewRequest("GET", "/probe/5", nil)
		r.Header.Set("Authorization", tok)
		w := httptest.NewRecorder()
		beego.BeeApp.Handlers.ServeHTTP(w, r)
		return w.Code
	}
	for i := 0; i < 3; i++ {
		if code := call(); code != 200 {
			t.Fatalf("dry run: an integrator token must still be served, got %d", code)
		}
	}
	if !logged(t, "integrator token on an app route (dry run): eu=") || !logged(t, "route=GET /probe/:id count=1\n") {
		t.Fatal("the first call was not logged")
	}
	now = now.Add(11 * time.Minute)
	call()
	if !logged(t, "route=GET /probe/:id count=3\n") {
		t.Error("after the window the line must carry the calls since the last one (2 held + this one)")
	}
}

// Review C3: within R1's grace, after R2 was itself rotated to R3, R1 gets nothing (superseded) and
// nothing is revoked: R3 keeps working.
func TestALateRequestAfterTheReplacementMovedOnIsRefusedWithoutARevoke(t *testing.T) {
	appCredential(t)
	now := clockAt(t, time.Now().UTC().Truncate(time.Second))
	r1, _, _ := models.IssueRefreshToken(models.RefreshSubject{UserID: 84}, "", *now)
	_, a := refresh(t, r1)
	*now = now.Add(5 * time.Second)
	_, b := refresh(t, a.Data.RefreshToken)
	*now = now.Add(5 * time.Second)
	if code, e := refresh(t, r1); code != 401 || e.Data != nil {
		t.Fatalf("R1 after R2 moved on: %d %+v", code, e)
	}
	if code, _ := refresh(t, b.Data.RefreshToken); code != 200 {
		t.Fatal("a superseded late request revoked the family")
	}
	if !logged(t, "token refresh: superseded user=84") {
		t.Error("no superseded line")
	}
}

// Review (adversarial): a credential in the URL query string is not read, so it can't be pushed into
// access logs by a client that works.
func TestACredentialInTheQueryStringIsNotRead(t *testing.T) {
	appCredential(t)
	now := clockAt(t, time.Now().UTC().Truncate(time.Second))
	c, _, _ := models.IssueRefreshToken(models.RefreshSubject{UserID: 85}, "", *now)
	r := httptest.NewRequest("POST", "/token/refresh?refresh_token="+url.QueryEscape(c), nil)
	w := httptest.NewRecorder()
	beego.BeeApp.Handlers.ServeHTTP(w, r)
	if w.Code != 401 {
		t.Fatalf("a query-string credential was accepted: %d", w.Code)
	}
	if code, _ := refresh(t, c); code != 200 {
		t.Fatal("the credential was spent by the query-string request")
	}
}

// Review C1: when the apps' credential can't be read, the refresh answers 503 BEFORE rotating, so the
// presented credential is not spent and a later retry still works.
func TestAMissingAppCredentialAnswers503AndSpendsNothing(t *testing.T) {
	now := clockAt(t, time.Now().UTC().Truncate(time.Second))
	_ = beego.AppConfig.Set("appExternalUserId", "999999999")
	c, _, _ := models.IssueRefreshToken(models.RefreshSubject{UserID: 86}, "", *now)
	if code, e := refresh(t, c); code != 503 || e.Message != "unavailable" {
		t.Fatalf("want 503 unavailable, got %d %+v", code, e)
	}
	appCredential(t)
	*now = now.Add(time.Hour)
	if code, _ := refresh(t, c); code != 200 {
		t.Fatalf("the credential was spent by the 503: %d", code)
	}
}

// Review C4 / adversarial: nothing that would yield a live credential is stored, so an idle family's
// replacement is reachable only by its holder: after the grace, presenting the replaced one revokes.
func TestTheReplacementIsNotStoredAndStillWorksAfterAnIdleGap(t *testing.T) {
	appCredential(t)
	now := clockAt(t, time.Now().UTC().Truncate(time.Second))
	c, _, _ := models.IssueRefreshToken(models.RefreshSubject{UserID: 87}, "", *now)
	_, a := refresh(t, c)
	*now = now.Add(30 * 24 * time.Hour)
	if code, b := refresh(t, a.Data.RefreshToken); code != 200 || b.Data.RefreshToken == a.Data.RefreshToken {
		t.Fatalf("after an idle month the replacement must still rotate: %d", code)
	}
}

// A test-only derivation key (conf refreshDeriveKey; set in TestMain).
const testDeriveKey = "refresh-derive-test-key-0123456789abcdef"

func credentialParts(t *testing.T, c string) (int64, []byte) {
	t.Helper()
	parts := strings.Split(strings.TrimPrefix(c, models.RefreshTokenPrefix), ".")
	var id int64
	fmt.Sscan(parts[0], &id)
	secret, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	return id, secret
}

// chainStep reads what an attacker with a copy of the table has for one row: its replacement's id and
// the nonce it was derived with.
func chainStep(t *testing.T, id int64) (int64, []byte) {
	t.Helper()
	var rows []struct {
		ReplacedBy int64
		NextNonce  string
	}
	if _, err := orm.NewOrm().Raw("SELECT IFNULL(replaced_by, 0) AS replaced_by, IFNULL(HEX(next_nonce), '') AS next_nonce FROM app_refresh_token WHERE id = ?", id).QueryRows(&rows); err != nil || len(rows) != 1 {
		t.Fatalf("row %d: %v", id, err)
	}
	nonce, _ := hex.DecodeString(rows[0].NextNonce)
	return rows[0].ReplacedBy, nonce
}

// walk derives two replacements ahead from c0 and the table, with a guessed key and label.
func walk(t *testing.T, c0 string, key []byte, label string, keyedBySecret bool) string {
	t.Helper()
	id, secret := credentialParts(t, c0)
	for step := 0; step < 2; step++ {
		next, nonce := chainStep(t, id)
		k := key
		if keyedBySecret {
			k = secret
		}
		m := hmac.New(sha256.New, k)
		m.Write([]byte(label))
		if !keyedBySecret {
			m.Write(secret)
		}
		m.Write(nonce)
		secret, id = m.Sum(nil), next
	}
	return fmt.Sprintf("%s%d.%s", models.RefreshTokenPrefix, id, base64.RawURLEncoding.EncodeToString(secret))
}

// qa-1 (#6, P2): an old spent credential plus a read of app_refresh_token (a replica, a backup) must
// not walk the chain forward to the live credential. The attacker has C0 and every row (nonces,
// replaced_by) but not the server's derivation key: nothing they derive two rotations ahead
// refreshes, and the live credential is untouched.
func TestAnOldCredentialPlusTheTableCantDeriveTheLiveOne(t *testing.T) {
	appCredential(t)
	now := clockAt(t, time.Now().UTC().Truncate(time.Second))
	c0, _, _ := models.IssueRefreshToken(models.RefreshSubject{UserID: 88}, "", *now)
	*now = now.Add(time.Minute)
	_, a := refresh(t, c0)
	*now = now.Add(time.Minute)
	_, b := refresh(t, a.Data.RefreshToken)

	// The control: with the real key the walk DOES reach the live credential, so the refusals below
	// are the key's doing, not a broken walk.
	if got := walk(t, c0, []byte(testDeriveKey), "app_refresh_token successor v2", false); got != b.Data.RefreshToken {
		t.Fatal("the control walk with the server key does not reproduce the live credential")
	}
	for _, guess := range []struct {
		key     []byte
		label   string
		bySecrt bool
	}{
		{nil, "app_refresh_token successor v1", true}, // the old, unkeyed derivation qa-1 broke
		{[]byte("not the server key"), "app_refresh_token successor v2", false},
		{make([]byte, 32), "app_refresh_token successor v2", false},
	} {
		if code, _ := refresh(t, walk(t, c0, guess.key, guess.label, guess.bySecrt)); code != 401 {
			t.Fatalf("a credential derived without the server key refreshed (%s): %d", guess.label, code)
		}
	}
	if code, _ := refresh(t, b.Data.RefreshToken); code != 200 {
		t.Fatalf("the live credential was disturbed: %d", code)
	}
}

// No derivation key configured: replacements are random and the grace is off; a parallel request is
// refused as superseded, never a revoke.
func TestWithoutADeriveKeyTheGraceIsOffAndNothingIsRevoked(t *testing.T) {
	appCredential(t)
	_ = beego.AppConfig.Set("refreshDeriveKey", "")
	defer beego.AppConfig.Set("refreshDeriveKey", testDeriveKey)
	now := clockAt(t, time.Now().UTC().Truncate(time.Second))
	c, _, _ := models.IssueRefreshToken(models.RefreshSubject{UserID: 89}, "", *now)
	code, a := refresh(t, c)
	if code != 200 {
		t.Fatalf("rotation without a key: %d", code)
	}
	*now = now.Add(5 * time.Second)
	if code, _ := refresh(t, c); code != 401 {
		t.Fatalf("without a key the grace must be off: %d", code)
	}
	if code, _ := refresh(t, a.Data.RefreshToken); code != 200 {
		t.Fatal("the refused parallel request revoked the family")
	}
}

// qa-1 (#6, P3): a user_id in the request is ignored; the JWT is for the credential's user.
func TestAUserIDInTheRequestIsIgnored(t *testing.T) {
	appCredential(t)
	now := clockAt(t, time.Now().UTC().Truncate(time.Second))
	c, _, _ := models.IssueRefreshToken(models.RefreshSubject{UserID: 90}, "", *now)
	form := url.Values{"refresh_token": {c}, "user_id": {"4242"}}
	r := httptest.NewRequest("POST", "/token/refresh?user_id=4243", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	beego.BeeApp.Handlers.ServeHTTP(w, r)
	var e refreshEnvelope
	if err := json.Unmarshal(w.Body.Bytes(), &e); err != nil || w.Code != 200 || e.Data == nil {
		t.Fatalf("refresh: %d", w.Code)
	}
	if uid := claimsOf(t, e.Data.Token)["user_id"].(float64); uid != 90 {
		t.Fatalf("user_id %v, want 90 (the credential's)", uid)
	}
}

// A service's subject check (a deleted or switched-off account): the refresh answers 401 and every
// credential of that user is revoked; other users are untouched.
func TestARefusedSubjectGets401AndLosesEveryCredential(t *testing.T) {
	appCredential(t)
	controllers.RefreshSubjectCheck = func(userID, _ int64) (bool, string, error) { return userID != 91, "deleted", nil }
	defer func() { controllers.RefreshSubjectCheck = nil }()
	now := clockAt(t, time.Now().UTC().Truncate(time.Second))
	a, _, _ := models.IssueRefreshToken(models.RefreshSubject{UserID: 91}, "phone", *now)
	b, _, _ := models.IssueRefreshToken(models.RefreshSubject{UserID: 91}, "tablet", *now)
	other, _, _ := models.IssueRefreshToken(models.RefreshSubject{UserID: 92}, "", *now)
	if code, e := refresh(t, a); code != 401 || e.Data != nil {
		t.Fatalf("a refused subject got %d %+v", code, e)
	}
	controllers.RefreshSubjectCheck = nil
	if code, _ := refresh(t, b); code != 401 {
		t.Fatal("the refused user's other credential still refreshes")
	}
	if code, _ := refresh(t, other); code != 200 {
		t.Fatal("another user was affected")
	}
	if !logged(t, "token refresh refused: user=91 reason=deleted") {
		t.Error("no refusal line")
	}
}

// qa-1 (#6): the check runs BEFORE the rotation. When it can't answer (a database blip), the refresh is
// a 503 with nothing changed: no revoke, no rotation; the same credential works once the check answers.
func TestASubjectCheckErrorChangesNothing(t *testing.T) {
	appCredential(t)
	controllers.RefreshSubjectCheck = func(int64, int64) (bool, string, error) { return false, "", fmt.Errorf("db blip") }
	defer func() { controllers.RefreshSubjectCheck = nil }()
	now := clockAt(t, time.Now().UTC().Truncate(time.Second))
	c, _, _ := models.IssueRefreshToken(models.RefreshSubject{UserID: 93}, "", *now)
	if code, e := refresh(t, c); code != 503 || e.Message != "unavailable" {
		t.Fatalf("a failed check must be 503 unavailable, got %d %+v", code, e)
	}
	var used []struct{ N int }
	if _, err := orm.NewOrm().Raw("SELECT COUNT(*) AS n FROM app_refresh_token WHERE user_id = 93 AND (used_at IS NOT NULL OR revoked_at IS NOT NULL)").QueryRows(&used); err != nil || used[0].N != 0 {
		t.Fatalf("a failed check rotated or revoked something (%v)", err)
	}
	controllers.RefreshSubjectCheck = func(int64, int64) (bool, string, error) { return true, "", nil }
	if code, _ := refresh(t, c); code != 200 {
		t.Fatalf("the credential must still work once the check answers: %d", code)
	}
}

// The check sees the credential's row before any rotation: a refused user's refresh rotates nothing.
func TestARefusedSubjectRotatesNothing(t *testing.T) {
	appCredential(t)
	controllers.RefreshSubjectCheck = func(int64, int64) (bool, string, error) { return false, "inactive", nil }
	defer func() { controllers.RefreshSubjectCheck = nil }()
	now := clockAt(t, time.Now().UTC().Truncate(time.Second))
	c, _, _ := models.IssueRefreshToken(models.RefreshSubject{UserID: 94}, "", *now)
	refresh(t, c)
	var rows []struct{ N int }
	_, _ = orm.NewOrm().Raw("SELECT COUNT(*) AS n FROM app_refresh_token WHERE user_id = 94").QueryRows(&rows)
	if rows[0].N != 1 {
		t.Fatalf("a refused refresh inserted a replacement: %d rows", rows[0].N)
	}
}

// PR 5 step (2): a reset, disable or enable in schoolaid-admin rotates external_user.token. An
// integrator's JWT minted before it is refused on every ApiController route (within the cache's
// 30 s; the cache is reset here), not after its ≤24 h. The apps' JWTs are never looked up.
func TestACutOffCredentialsJWTIsRefusedButTheAppsIsNot(t *testing.T) {
	beego.Router("/probe-cutoff/:id", &probeController{})
	app.ResetCredentialCacheForTest()
	intID, integrator := credential(t, "Cutoff-int", bcryptOf(t, "Cutoff-int"))
	appID := appCredential(t)
	var appUser string
	if err := orm.NewOrm().Raw("SELECT username FROM external_user WHERE id = ?", appID).QueryRow(&appUser); err != nil {
		t.Fatal(err)
	}
	intTok := login(t, integrator, "Cutoff-int").Data.Token
	appTok := login(t, appUser, "App-pw").Data.Token
	call := func(tok string) int {
		r := httptest.NewRequest("GET", "/probe-cutoff/5", nil)
		r.Header.Set("Authorization", tok)
		w := httptest.NewRecorder()
		beego.BeeApp.Handlers.ServeHTTP(w, r)
		return w.Code
	}
	if call(intTok) != 200 || call(appTok) != 200 {
		t.Fatal("before the cut-off both tokens must be served")
	}
	run(t, "UPDATE external_user SET token = ? WHERE id = ?", fmt.Sprintf("rotated-%d", intID), intID)
	run(t, "UPDATE external_user SET token = ? WHERE id = ?", fmt.Sprintf("rotated-app-%d", appID), appID)
	app.ResetCredentialCacheForTest()
	if code := call(intTok); code != 401 {
		t.Errorf("an integrator's JWT after its credential was cut off: %d, want 401", code)
	}
	if !logged(t, fmt.Sprintf("jwt refused (credential revoked): eu=%d kind=external_user", intID)) {
		t.Error("the refusal was not logged by credential")
	}
	if code := call(appTok); code != 200 {
		t.Errorf("the apps' JWT was refused (%d): app tokens are never looked up", code)
	}
}

// Reviewers on #12: when the credential can't be read (here, the column is gone), an integrator's
// JWT is answered 503 with Retry-After (retry, don't drop the credential), never 401; the apps' JWT
// is never looked up and keeps working.
func TestAnUnreadableCredentialIs503ForIntegratorsAndNothingForTheApps(t *testing.T) {
	beego.Router("/probe-unread/:id", &probeController{})
	app.ResetCredentialCacheForTest()
	_, integrator := credential(t, "Unread-int", bcryptOf(t, "Unread-int"))
	appID := appCredential(t)
	var appUser string
	if err := orm.NewOrm().Raw("SELECT username FROM external_user WHERE id = ?", appID).QueryRow(&appUser); err != nil {
		t.Fatal(err)
	}
	intTok := login(t, integrator, "Unread-int").Data.Token
	appTok := login(t, appUser, "App-pw").Data.Token
	run(t, "ALTER TABLE external_user RENAME COLUMN token TO token_away")
	defer run(t, "ALTER TABLE external_user RENAME COLUMN token_away TO token")
	app.ResetCredentialCacheForTest()
	call := func(tok string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", "/probe-unread/5", nil)
		r.Header.Set("Authorization", tok)
		w := httptest.NewRecorder()
		beego.BeeApp.Handlers.ServeHTTP(w, r)
		return w
	}
	if w := call(intTok); w.Code != 503 || w.Header().Get("Retry-After") == "" {
		t.Errorf("an integrator's JWT with its credential unreadable: %d, Retry-After %q; want 503 with Retry-After", w.Code, w.Header().Get("Retry-After"))
	}
	if w := call(appTok); w.Code != 200 {
		t.Errorf("the apps' JWT with credentials unreadable: %d, want 200", w.Code)
	}
}
