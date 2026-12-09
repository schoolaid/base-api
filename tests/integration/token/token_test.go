//go:build integration

// The token route after PR 5's step 1a (Notion 999 / 424c): password_hash decides, with bcrypt's
// exact compare; no hash means disabled. The plain text no longer lets anyone in. While it still
// exists, a refusal it would have accepted is a Warn line and a Sentry alert, so a credential the
// hash locks out is seen before step 1e empties the column. The model doesn't map the password
// column, so emptying or dropping it can't break GetExternalUser or the login.
//
//	BASEAPI_TEST_MYSQL_DSN='user:pass@tcp(127.0.0.1:3306)/baseapi_token_test' go test -tags integration ./tests/integration/token/
package token

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BenMz/base_api/models"
	"github.com/BenMz/base_api/routers"

	"github.com/beego/beego/v2/client/orm"
	"github.com/beego/beego/v2/core/logs"
	beego "github.com/beego/beego/v2/server/web"
	"golang.org/x/crypto/bcrypt"
)

var logFile string

const ddl = `CREATE TABLE external_user (
	id INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
	name VARCHAR(30) NULL,
	username VARCHAR(50) CHARACTER SET utf8mb3 COLLATE utf8mb3_general_ci NOT NULL,
	password VARCHAR(255) CHARACTER SET utf8mb3 COLLATE utf8mb3_general_ci NOT NULL,
	token VARCHAR(100) NOT NULL,
	password_hash VARCHAR(255) NULL,
	UNIQUE KEY external_user_username_unique (username)
)`

func TestMain(m *testing.M) {
	if !strings.HasSuffix(os.Getenv("BASEAPI_TEST_MYSQL_DSN"), "_test") {
		fmt.Println("BASEAPI_TEST_MYSQL_DSN must name a database ending in _test")
		os.Exit(1)
	}
	dir, _ := os.MkdirTemp("", "baseapi-token")
	logFile = filepath.Join(dir, "token.log")
	if err := logs.SetLogger(logs.AdapterFile, fmt.Sprintf(`{"filename":%q,"level":7}`, logFile)); err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	for _, q := range []string{"DROP TABLE IF EXISTS external_user", ddl, "DROP TABLE IF EXISTS app_refresh_token", refreshDDL} {
		if _, err := orm.NewOrm().Raw(q).Exec(); err != nil {
			fmt.Println(q, err)
			os.Exit(1)
		}
	}
	routers.RegisterTokenRefresh(nil)
	_ = beego.AppConfig.Set("refreshDeriveKey", testDeriveKey)
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

var seq int

// credential inserts a credential with this stored plain text (and hash, if any), and returns its
// id and username.
func credential(t *testing.T, plaintext string, hash *string) (int64, string) {
	t.Helper()
	seq++
	username := fmt.Sprintf("integrator-%d", seq)
	var h interface{}
	if hash != nil {
		h = *hash
	}
	res, err := orm.NewOrm().Raw("INSERT INTO external_user (name, username, password, token, password_hash) VALUES (?, ?, ?, ?, ?)",
		"it", username, plaintext, fmt.Sprintf("db-token-%d", seq), h).Exec()
	if err != nil {
		t.Fatal(err)
	}
	id, _ := res.LastInsertId()
	return id, username
}

type envelope struct {
	Success int    `json:"success"`
	Message string `json:"message"`
	Data    *struct {
		Token string `json:"token"`
	} `json:"data"`
}

func login(t *testing.T, username, password string) envelope {
	t.Helper()
	form := url.Values{"username": {username}, "password": {password}}
	r := httptest.NewRequest("POST", "/token", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	beego.BeeApp.Handlers.ServeHTTP(w, r)
	var e envelope
	if err := json.Unmarshal(w.Body.Bytes(), &e); err != nil {
		t.Fatalf("POST /token: %d %q", w.Code, w.Body.String())
	}
	return e
}

func logged(t *testing.T, line string) bool {
	t.Helper()
	logs.GetBeeLogger().Flush()
	b, _ := os.ReadFile(logFile)
	return strings.Contains(string(b), line)
}

func hashOf(s string) *string { return &s }

func bcryptOf(t *testing.T, plaintext string) *string {
	t.Helper()
	h, err := bcrypt.GenerateFromPassword([]byte(plaintext), 10)
	if err != nil {
		t.Fatal(err)
	}
	return hashOf(string(h))
}

// okLine is the line every successful login writes (models/tokenlogin.go). It ends in a field
// after the id, so external_user=2 never matches external_user=20.
func okLine(id int64) string {
	return fmt.Sprintf("token login: external_user=%d app=base_api match=hash", id)
}

func refusedLine(id int64, why string) string {
	return fmt.Sprintf("token login refused: external_user=%d app=base_api: %s", id, why)
}

// wouldHaveAccepted is the Warn line and Sentry alert for a login the plain text would have let in.
func wouldHaveAccepted(id int64, reason string) string {
	return fmt.Sprintf("token login refused by the hash, the plain text would have accepted it (external_user=%d app=base_api reason=%s ", id, reason)
}

func refusedAsToday(e envelope) bool {
	return e.Success == 0 && e.Message == "Invalid username or password"
}

func TestTheRightPasswordLogsIn(t *testing.T) {
	id, user := credential(t, "Exact-pw-1", bcryptOf(t, "Exact-pw-1"))
	e := login(t, user, "Exact-pw-1")
	if e.Success != 1 || e.Data == nil || e.Data.Token == "" {
		t.Fatalf("the right password: %+v", e)
	}
	if !logged(t, okLine(id)) {
		t.Error("a login did not write its line")
	}
}

// PR 5: the hash decides. A spelling only MySQL's collation accepted (case, trailing spaces,
// accents) is refused; the plain text would have let it in, so it is a Warn line and an alert.
func TestACollationOnlySpellingIsRefusedAndAlerted(t *testing.T) {
	alerts := models.CaptureHashRefusalAlertsForTest()
	defer alerts.Restore()
	for _, sent := range []string{"exact-pw-2", "EXACT-PW-2", "Exact-pw-2  ", "Exáct-pw-2"} {
		id, user := credential(t, "Exact-pw-2", bcryptOf(t, "Exact-pw-2"))
		if e := login(t, user, sent); !refusedAsToday(e) {
			t.Errorf("%q against a hash of %q: %+v, want a refusal", sent, "Exact-pw-2", e)
			continue
		}
		if !logged(t, wouldHaveAccepted(id, "mismatch")) || !alerts.Contains(wouldHaveAccepted(id, "mismatch")) {
			t.Errorf("%q: refused without the plain-text line and alert", sent)
		}
	}
}

// Support changes a password by editing the plain text, leaving the hash behind. Until step 1e
// both must agree: the edited password is refused by the hash (alerted: the plain text would have
// let it in), and the old one by the plain text (alerted: plain_text_differs). After 1e's switch
// the hash alone decides.
func TestAStaleHashLogsNobodyInUntilStep1e(t *testing.T) {
	alerts := models.CaptureHashRefusalAlertsForTest()
	defer alerts.Restore()
	id, user := credential(t, "Changed-by-support", bcryptOf(t, "Old-pw"))
	if e := login(t, user, "Changed-by-support"); !refusedAsToday(e) {
		t.Errorf("the plain text decided: %+v", e)
	}
	if !alerts.Contains(wouldHaveAccepted(id, "mismatch")) {
		t.Error("the refusal the plain text would have accepted was not alerted")
	}
	if e := login(t, user, "Old-pw"); !refusedAsToday(e) {
		t.Errorf("before 1e, the hash alone let the old password in: %+v", e)
	}
	if !logged(t, refusedLine(id, "plain text differs")) || !alerts.Contains(fmt.Sprintf("(external_user=%d app=base_api reason=plain_text_differs ", id)) {
		t.Error("a plain text that disagrees with an accepting hash was not logged and alerted")
	}
	defer models.SetHashOnlyForTest(true)()
	if e := login(t, user, "Old-pw"); e.Success != 1 {
		t.Errorf("after 1e's switch the hash's password was refused: %+v", e)
	}
}

// No hash = disabled (#395's disable nulls it), whatever the plain text holds. When the plain
// text would have accepted the login, that is alerted: a credential nobody hashed.
func TestNoHashMeansDisabled(t *testing.T) {
	alerts := models.CaptureHashRefusalAlertsForTest()
	defer alerts.Restore()
	for _, hash := range []*string{nil, hashOf("")} {
		id, user := credential(t, "No-hash-pw", hash)
		for _, sent := range []string{"No-hash-pw", "", "anything"} {
			if e := login(t, user, sent); !refusedAsToday(e) {
				t.Errorf("no hash, sent %q: %+v", sent, e)
			}
		}
		if e := loginWithoutPassword(t, user); !refusedAsToday(e) {
			t.Errorf("no hash, no password field: %+v", e)
		}
		if !logged(t, refusedLine(id, "no password hash")) {
			t.Error("the refusal was not logged")
		}
		if !alerts.Contains(wouldHaveAccepted(id, "no_hash")) {
			t.Error("a plain text that would have let it in was not alerted")
		}
	}
}

// Id 72 today: disabled by #395 (plain text and hash both blank). Refused, and no alert: nothing
// would have let it in.
func TestADisabledCredentialIsRefusedWithoutAnAlert(t *testing.T) {
	alerts := models.CaptureHashRefusalAlertsForTest()
	defer alerts.Restore()
	for _, blank := range []string{"", "   "} {
		id, user := credential(t, blank, nil)
		for _, sent := range []string{"", " ", blank, "x"} {
			if e := login(t, user, sent); !refusedAsToday(e) {
				t.Errorf("disabled, sent %q: %+v", sent, e)
			}
		}
		if !logged(t, refusedLine(id, "no password hash")) {
			t.Error("the refusal was not logged")
		}
		if alerts.Contains(fmt.Sprintf("external_user=%d ", id)) {
			t.Error("a disabled credential was alerted")
		}
	}
}

// Until step 1e a blank plain text still disables a credential, whatever its hash (as before 1a,
// and as external-api): support's hand-disable keeps working. Logged and alerted (blank_plain_text,
// once an hour): after step 1e the same refusal means a pod without TOKEN_LOGIN_HASH_ONLY, which
// would otherwise refuse every login silently.
func TestBeforeStep1eABlankPlainTextStillDisables(t *testing.T) {
	alerts := models.CaptureHashRefusalAlertsForTest()
	defer alerts.Restore()
	for _, blank := range []string{"", "   "} {
		id, user := credential(t, blank, bcryptOf(t, "Hand-disabled-pw"))
		if e := login(t, user, "Hand-disabled-pw"); !refusedAsToday(e) {
			t.Errorf("plain text %q, right password: %+v, want the disable to hold", blank, e)
		}
		if !logged(t, refusedLine(id, "blank plain text (disabled)")) {
			t.Error("the refusal was not logged")
		}
		if !alerts.Contains(fmt.Sprintf("(external_user=%d app=base_api reason=blank_plain_text ", id)) {
			t.Error("a hash refused by a blank plain text was not alerted")
		}
	}
}

// Step 1e sets TOKEN_LOGIN_HASH_ONLY, then empties the plain text: the hash alone keeps the login.
func TestAfterStep1eAnEmptiedPlainTextStillLogsIn(t *testing.T) {
	defer models.SetHashOnlyForTest(true)()
	for _, blank := range []string{"", "   "} {
		id, user := credential(t, blank, bcryptOf(t, "After-1e-pw"))
		if e := login(t, user, "After-1e-pw"); e.Success != 1 {
			t.Errorf("plain text %q, right password: %+v", blank, e)
		}
		if !logged(t, okLine(id)) {
			t.Error("no login line")
		}
		if e := login(t, user, blank); !refusedAsToday(e) {
			t.Errorf("plain text %q, sent it: %+v", blank, e)
		}
	}
}

// The apps' credential (id 1 in prod): every app login. It passes today (hash and plain text
// agree, as all 88 live credentials do in prod), and after step 1e by its hash alone; it still
// mints app_user. PHP writes $2y$ hashes: the same algorithm, accepted.
func TestTheAppCredentialLogsInBeforeAndAfterStep1e(t *testing.T) {
	hash := strings.Replace(*bcryptOf(t, "App-1-pw"), "$2a$", "$2y$", 1)
	id, user := credential(t, "App-1-pw", &hash)
	_ = beego.AppConfig.Set("appExternalUserId", fmt.Sprint(id))
	defer beego.AppConfig.Set("appExternalUserId", "")
	check := func(when string) {
		e := login(t, user, "App-1-pw")
		if e.Success != 1 || e.Data == nil {
			t.Fatalf("%s: the app login was refused: %+v", when, e)
		}
		if k := claimsOf(t, e.Data.Token)["kind"]; k != "app_user" {
			t.Errorf("%s: kind %v, want app_user", when, k)
		}
	}
	check("today")
	restore := models.SetHashOnlyForTest(true)
	defer restore()
	check("after the switch, before the UPDATE")
	run(t, "UPDATE external_user SET password = '' WHERE id = ?", id)
	check("after step 1e")
}

func TestAWrongPasswordOrUsernameIsRefused(t *testing.T) {
	alerts := models.CaptureHashRefusalAlertsForTest()
	defer alerts.Restore()
	id, user := credential(t, "Right-pw-3", bcryptOf(t, "Right-pw-3"))
	for _, c := range [][2]string{{user, "wrong"}, {user, ""}, {user, "Right-pw-3x"}, {"nobody-" + user, "Right-pw-3"}} {
		if e := login(t, c[0], c[1]); !refusedAsToday(e) {
			t.Errorf("%q/%q: %+v, want today's refusal", c[0], c[1], e)
		}
	}
	if alerts.Contains(fmt.Sprintf("external_user=%d ", id)) {
		t.Error("a plain wrong password was alerted (only one the plain text would accept is)")
	}
}

// Without schoolaid-admin's password_hash column nothing can decide: refused, and said why.
func TestWithoutThePasswordHashColumnNobodyLogsIn(t *testing.T) {
	_, user := credential(t, "Old-schema-pw", bcryptOf(t, "Old-schema-pw"))
	run(t, "ALTER TABLE external_user RENAME COLUMN password_hash TO password_hash_away")
	defer run(t, "ALTER TABLE external_user RENAME COLUMN password_hash_away TO password_hash")
	if e := login(t, user, "Old-schema-pw"); !refusedAsToday(e) {
		t.Errorf("without password_hash: %+v", e)
	}
	if !logged(t, "token login: credential not read: ") {
		t.Error("the failed read was not logged")
	}
}

// After PR 5 the plain-text column may go: the login must not need it, and a refusal must not
// break on it either.
func TestWithoutThePlainTextColumnTheHashStillDecides(t *testing.T) {
	alerts := models.CaptureHashRefusalAlertsForTest()
	defer alerts.Restore()
	id, user := credential(t, "No-column-pw", bcryptOf(t, "No-column-pw"))
	run(t, "ALTER TABLE external_user RENAME COLUMN password TO password_away")
	defer run(t, "ALTER TABLE external_user RENAME COLUMN password_away TO password")
	if e := login(t, user, "No-column-pw"); e.Success != 1 {
		t.Errorf("without the plain-text column: %+v", e)
	}
	if e := login(t, user, "Wrong-no-column"); !refusedAsToday(e) {
		t.Errorf("without the plain-text column, a wrong password: %+v", e)
	}
	if alerts.Contains(fmt.Sprintf("external_user=%d ", id)) || logged(t, fmt.Sprintf("plain text not read: external_user=%d ", id)) {
		t.Error("a missing plain-text column was alerted or logged as a read failure (1054 not recognised)")
	}
}

// The contract step drops the plain-text column; nothing but the token route may read it.
func TestGetExternalUserDoesNotReadThePassword(t *testing.T) {
	_, _ = credential(t, "Model-pw", nil)
	run(t, "ALTER TABLE external_user RENAME COLUMN password TO password_away")
	defer run(t, "ALTER TABLE external_user RENAME COLUMN password_away TO password")
	if _, err := models.GetExternalUser(fmt.Sprintf("db-token-%d", seq)); err != nil {
		t.Errorf("GetExternalUser without the password column: %v", err)
	}
}

func loginWithoutPassword(t *testing.T, username string) envelope {
	t.Helper()
	form := url.Values{"username": {username}}
	r := httptest.NewRequest("POST", "/token", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	beego.BeeApp.Handlers.ServeHTTP(w, r)
	var e envelope
	if err := json.Unmarshal(w.Body.Bytes(), &e); err != nil {
		t.Fatalf("POST /token: %d %q", w.Code, w.Body.String())
	}
	return e
}

func run(t *testing.T, q string, args ...interface{}) {
	t.Helper()
	if _, err := orm.NewOrm().Raw(q, args...).Exec(); err != nil {
		t.Fatal(q, err)
	}
}

// qa-1: a right password's bcrypt (~50ms of CPU) runs once per credential, password and hash (the
// apps' shared credential logs in all day). A wrong one runs every time (qa-1 on #10: a cached
// refusal answered faster, an oracle), bounded by the slots.
func TestBcryptRunsOncePerCredentialPasswordAndHash(t *testing.T) {
	id, user := credential(t, "Loop-pw", bcryptOf(t, "Loop-pw"))
	for i := 0; i < 3; i++ {
		if e := login(t, user, "Loop-pw"); e.Success != 1 {
			t.Fatalf("login %d: %+v", i, e)
		}
	}
	if n := models.TransitionBcryptRunsForTest(id); n != 1 {
		t.Errorf("bcrypt ran %d times for 3 logins with the same password, want 1", n)
	}
	for i := 0; i < 3; i++ {
		login(t, user, "Loop-wrong")
	}
	if n := models.TransitionBcryptRunsForTest(id); n != 4 {
		t.Errorf("bcrypt ran %d times after 3 identical wrong passwords, want 4 (each wrong one runs)", n)
	}
	// A wrong password never displaces the remembered yes (the apps' shared credential): the right
	// one after a wrong one logs in with no bcrypt, and a wrong one after it is still refused.
	if e := login(t, user, "Loop-pw"); e.Success != 1 {
		t.Errorf("the right password after a wrong one: %+v", e)
	}
	if e := login(t, user, "Loop-wrong"); !refusedAsToday(e) {
		t.Errorf("a wrong password after the right one: %+v", e)
	}
	login(t, user, "Loop-other-wrong")
	if e := login(t, user, "Loop-pw"); e.Success != 1 {
		t.Errorf("the right password after two wrong ones: %+v", e)
	}
	if n := models.TransitionBcryptRunsForTest(id); n != 6 {
		t.Errorf("bcrypt ran %d times (right x3, wrong x3, right, wrong, other wrong, right), want 6: 7 means a wrong guess evicted the yes", n)
	}
	// A new stored hash (a reset) is a new verdict: the old password is refused.
	run(t, "UPDATE external_user SET password_hash = ? WHERE id = ?", *bcryptOf(t, "Other-pw"), id)
	if e := login(t, user, "Loop-pw"); !refusedAsToday(e) {
		t.Errorf("the old password after a new hash: %+v", e)
	}
}

// qa-1 and the TL: no secret material in any token-route line or alert: not the sent password, not
// the stored plain text, not the hash, not the credential's token, not the minted JWT.
func TestNoSecretMaterialInTheLogOrAlerts(t *testing.T) {
	alerts := models.CaptureHashRefusalAlertsForTest()
	defer alerts.Restore()
	stored, sent := "Secret-Stored-Pw-9", "SECRET-STORED-PW-9 "
	hash := bcryptOf(t, stored)
	_, user := credential(t, stored, hash)
	dbToken := fmt.Sprintf("db-token-%d", seq)
	e := login(t, user, stored)
	if e.Success != 1 || e.Data == nil {
		t.Fatalf("the right password: %+v", e)
	}
	login(t, user, sent)
	login(t, user, "Wrong-Secret-9")
	_, staleUser := credential(t, "Stale-Secret-9", bcryptOf(t, "Older-Secret-9"))
	staleToken := fmt.Sprintf("db-token-%d", seq)
	login(t, staleUser, "Stale-Secret-9")
	_, noHashUser := credential(t, "NoHash-Secret-9", nil)
	noHashToken := fmt.Sprintf("db-token-%d", seq)
	login(t, noHashUser, "NoHash-Secret-9")
	_, blankUser := credential(t, "   ", nil)
	login(t, blankUser, "Blank-Secret-9")
	if len(alerts.All()) < 3 {
		t.Fatalf("%d alerts, want the 3 refusals the plain text would have accepted: the check below would prove nothing", len(alerts.All()))
	}
	logs.GetBeeLogger().Flush()
	b, _ := os.ReadFile(logFile)
	written := strings.ToLower(string(b) + "\n" + strings.Join(alerts.All(), "\n"))
	for _, secret := range []string{stored, strings.TrimSpace(sent), "Wrong-Secret-9", "Stale-Secret-9", "Older-Secret-9", "NoHash-Secret-9", "Blank-Secret-9",
		*hash, (*hash)[7:29], dbToken, staleToken, noHashToken, e.Data.Token} {
		if strings.Contains(written, strings.ToLower(secret)) {
			t.Errorf("the log or an alert holds secret material (%d chars)", len(secret))
		}
	}
}

// loginFrom is a login whose request carries this X-Forwarded-For (as the load balancer passes
// it on) and comes from this peer address.
func loginFrom(t *testing.T, username, password, xff, remote string) envelope {
	t.Helper()
	form := url.Values{"username": {username}, "password": {password}}
	r := httptest.NewRequest("POST", "/token", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if xff != "" {
		r.Header.Set("X-Forwarded-For", xff)
	}
	r.RemoteAddr = remote
	w := httptest.NewRecorder()
	beego.BeeApp.Handlers.ServeHTTP(w, r)
	var e envelope
	if err := json.Unmarshal(w.Body.Bytes(), &e); err != nil {
		t.Fatalf("POST /token: %d %q", w.Code, w.Body.String())
	}
	return e
}

// Where a login came from, classified, never logged raw: a known source by its configured label
// (TOKEN_LOGIN_KNOWN_SOURCES, label=IP-or-CIDR pairs), else "vpc" for a private address, else
// "external" ("unknown" if it doesn't parse). Only the rightmost X-Forwarded-For hop counts (the
// one the load balancer appends); anything the client put before it is ignored. With no header,
// the peer address.
func TestTheLoginLineSaysWhereItCameFrom(t *testing.T) {
	t.Setenv("TOKEN_LOGIN_KNOWN_SOURCES", "nat=198.51.100.7,old-box=203.0.113.0/29")
	models.ResetTokenSourcesForTest()
	defer models.ResetTokenSourcesForTest()
	for _, c := range []struct {
		name, xff, remote, want string
	}{
		{"through the load balancer from our NAT", "198.51.100.7", "10.0.3.4:4431", "nat"},
		{"from a known host in a range", "203.0.113.5", "10.0.3.4:4431", "old-box"},
		{"from outside", "192.0.2.44", "10.0.3.4:4431", "external"},
		{"a client-supplied hop is ignored", "198.51.100.7, 192.0.2.44", "10.0.3.4:4431", "external"},
		{"in the cluster, no load balancer", "", "10.0.9.8:5512", "vpc"},
		{"a bad hop", "not-an-ip", "10.0.3.4:4431", "unknown"},
	} {
		id, user := credential(t, "From-pw", bcryptOf(t, "From-pw"))
		if e := loginFrom(t, user, "From-pw", c.xff, c.remote); e.Success != 1 {
			t.Fatalf("%s: %+v", c.name, e)
		}
		if !logged(t, okLine(id)+" from="+c.want+" user=") {
			t.Errorf("%s: no line with from=%s", c.name, c.want)
		}
	}
	logs.GetBeeLogger().Flush()
	b, _ := os.ReadFile(logFile)
	for _, raw := range []string{"198.51.100.7", "203.0.113.5", "192.0.2.44", "10.0.9.8", "10.0.3.4"} {
		if strings.Contains(string(b), raw) {
			t.Errorf("a raw address reached the log (%d chars)", len(raw))
		}
	}
}

func TestAMalformedKnownSourceIsIgnored(t *testing.T) {
	t.Setenv("TOKEN_LOGIN_KNOWN_SOURCES", "good=198.51.100.9,BAD LABEL=198.51.100.10,nolabel,x=not-an-ip")
	models.ResetTokenSourcesForTest()
	defer models.ResetTokenSourcesForTest()
	id, user := credential(t, "Malformed-pw", bcryptOf(t, "Malformed-pw"))
	loginFrom(t, user, "Malformed-pw", "198.51.100.10", "10.0.3.4:4431")
	if !logged(t, okLine(id)+" from=external user=") {
		t.Error("an entry with a bad label was used")
	}
	id2, user2 := credential(t, "Malformed-pw-2", bcryptOf(t, "Malformed-pw-2"))
	loginFrom(t, user2, "Malformed-pw-2", "198.51.100.9", "10.0.3.4:4431")
	if !logged(t, okLine(id2)+" from=good user=") {
		t.Error("a good entry next to bad ones was dropped")
	}
}

// qa-1 (P3): a request can carry X-Forwarded-For on more than one header line; the load balancer's
// hop is the rightmost one of the LAST line.
func TestTwoForwardedForLinesUseTheLastLinesRightmostHop(t *testing.T) {
	t.Setenv("TOKEN_LOGIN_KNOWN_SOURCES", "nat=198.51.100.7")
	models.ResetTokenSourcesForTest()
	defer models.ResetTokenSourcesForTest()
	id, user := credential(t, "Two-lines-pw", bcryptOf(t, "Two-lines-pw"))
	form := url.Values{"username": {user}, "password": {"Two-lines-pw"}}
	r := httptest.NewRequest("POST", "/token", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Add("X-Forwarded-For", "198.51.100.7")
	r.Header.Add("X-Forwarded-For", "192.0.2.10, 192.0.2.44")
	r.RemoteAddr = "10.0.3.4:4431"
	w := httptest.NewRecorder()
	beego.BeeApp.Handlers.ServeHTTP(w, r)
	if !logged(t, okLine(id)+" from=external user=") {
		t.Error("the first X-Forwarded-For line (client-controlled) decided the source")
	}
}

// qa-1 (P3): spaces around `=` or `,` are trimmed, so a hand-edited value doesn't silently lose a
// source; an entry that is still malformed is ignored and logged by its position, never its value.
func TestKnownSourcesTrimSpacesAndLogWhatTheyIgnore(t *testing.T) {
	t.Setenv("TOKEN_LOGIN_KNOWN_SOURCES", " nat = 198.51.100.7 , old-box= 203.0.113.0/29,BAD LABEL=198.51.100.10, x=not-an-ip-203.0.113.250")
	models.ResetTokenSourcesForTest()
	defer models.ResetTokenSourcesForTest()
	id, user := credential(t, "Trim-pw", bcryptOf(t, "Trim-pw"))
	loginFrom(t, user, "Trim-pw", "198.51.100.7", "10.0.3.4:4431")
	if !logged(t, okLine(id)+" from=nat user=") {
		t.Error("a source with spaces around = was dropped")
	}
	id2, user2 := credential(t, "Trim-pw-2", bcryptOf(t, "Trim-pw-2"))
	loginFrom(t, user2, "Trim-pw-2", "203.0.113.5", "10.0.3.4:4431")
	if !logged(t, okLine(id2)+" from=old-box user=") {
		t.Error("a source with a space after = was dropped")
	}
	for _, i := range []string{"3", "4"} {
		if !logged(t, "TOKEN_LOGIN_KNOWN_SOURCES entry "+i+" ignored (malformed)") {
			t.Errorf("malformed entry %s was dropped without a log line", i)
		}
	}
	logs.GetBeeLogger().Flush()
	b, _ := os.ReadFile(logFile)
	for _, v := range []string{"BAD LABEL", "198.51.100.10", "not-an-ip-203.0.113.250"} {
		if strings.Contains(string(b), v) {
			t.Errorf("an ignored entry's value reached the log (%d chars)", len(v))
		}
	}
}

// loginAs is a login that sends this user_id form field (as the apps do), from this
// X-Forwarded-For and peer.
func loginAs(t *testing.T, username, password, userID, xff, remote string) {
	t.Helper()
	form := url.Values{"username": {username}, "password": {password}}
	if userID != "" {
		form.Set("user_id", userID)
	}
	r := httptest.NewRequest("POST", "/token", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if xff != "" {
		r.Header.Set("X-Forwarded-For", xff)
	}
	r.RemoteAddr = remote
	beego.BeeApp.Handlers.ServeHTTP(httptest.NewRecorder(), r)
}

const srcTestKey = "src-tag-test-key-0123456789abcdef"

func srcTag(addr string) string {
	m := hmac.New(sha256.New, []byte(srcTestKey))
	m.Write([]byte(addr))
	return hex.EncodeToString(m.Sum(nil))[:8]
}

// The line carries the user_id the caller claimed (the apps send it) and a keyed tag of the
// address the load balancer saw, so an hour of lines shows how many users one source mints. Never
// the address itself.
func TestTheLoginLineCarriesTheClaimedUserAndAKeyedSource(t *testing.T) {
	t.Setenv("TOKEN_LOGIN_SRC_KEY", srcTestKey)
	models.ResetTokenSourcesForTest()
	defer models.ResetTokenSourcesForTest()
	for _, c := range []struct {
		name, userID, xff, remote, want string
	}{
		{"the apps' user", "42", "198.51.100.7", "10.0.3.4:4431", " user=42 src=" + srcTag("198.51.100.7") + " client=pre-header\n"},
		{"no user_id", "", "198.51.100.7", "10.0.3.4:4431", " user=0 src=" + srcTag("198.51.100.7") + " client=pre-header\n"},
		{"a non-numeric user_id", "abc", "198.51.100.7", "10.0.3.4:4431", " user=0 src=" + srcTag("198.51.100.7") + " client=pre-header\n"},
		{"a client-supplied hop is ignored", "7", "203.0.113.99, 198.51.100.8", "10.0.3.4:4431", " user=7 src=" + srcTag("198.51.100.8") + " client=pre-header\n"},
		{"no load balancer: the peer", "7", "", "10.0.9.8:5512", " user=7 src=" + srcTag("10.0.9.8") + " client=pre-header\n"},
		{"a mapped IPv4 tags as the IPv4", "7", "::ffff:198.51.100.7", "10.0.3.4:4431", " user=7 src=" + srcTag("198.51.100.7") + " client=pre-header\n"},
		{"an unparseable hop", "7", "not-an-ip", "10.0.3.4:4431", " user=7 src=unknown client=pre-header\n"},
	} {
		id, user := credential(t, "Src-pw", bcryptOf(t, "Src-pw"))
		loginAs(t, user, "Src-pw", c.userID, c.xff, c.remote)
		if !logged(t, okLine(id)+" from=") || !logged(t, c.want) {
			t.Errorf("%s: no line ending %q", c.name, strings.TrimSpace(c.want))
		}
	}
	logs.GetBeeLogger().Flush()
	b, _ := os.ReadFile(logFile)
	for _, raw := range []string{"198.51.100.7", "198.51.100.8", "203.0.113.99", "10.0.9.8"} {
		if strings.Contains(string(b), raw) {
			t.Errorf("a raw address reached the log (%d chars)", len(raw))
		}
	}
}

// No key, or one too short to be a key: src=unkeyed, never the address and never a hash anyone
// could recompute from a list of addresses.
func TestWithoutAUsableKeyTheSourceIsUnkeyed(t *testing.T) {
	for _, key := range []string{"", "   ", "short-key"} {
		t.Setenv("TOKEN_LOGIN_SRC_KEY", key)
		models.ResetTokenSourcesForTest()
		id, user := credential(t, "Unkeyed-pw", bcryptOf(t, "Unkeyed-pw"))
		loginAs(t, user, "Unkeyed-pw", "5", "198.51.100.9", "10.0.3.4:4431")
		if !logged(t, okLine(id)+" from=external user=5 src=unkeyed client=pre-header\n") {
			t.Errorf("key %q (%d chars): src was not unkeyed", key, len(key))
		}
	}
	models.ResetTokenSourcesForTest()
}

// A refused login logs nothing new: the line is for minted tokens.
func TestARefusedLoginCarriesNoUserLine(t *testing.T) {
	t.Setenv("TOKEN_LOGIN_SRC_KEY", srcTestKey)
	models.ResetTokenSourcesForTest()
	defer models.ResetTokenSourcesForTest()
	_, user := credential(t, "Right-pw", bcryptOf(t, "Right-pw"))
	loginAs(t, user, "Wrong-pw", "9191", "198.51.100.7", "10.0.3.4:4431")
	if logged(t, " user=9191 ") {
		t.Error("a refused login logged a claimed user")
	}
}

// The X-App-* headers every app sends from the release after 2026-11-30 end the login line as
// client=platform/flavor/version+build; a login without them says client=pre-header.
func TestTheLoginLineSaysWhichAppBuild(t *testing.T) {
	for _, c := range []struct {
		name    string
		headers map[string]string
		want    string
	}{
		{"an Android build", map[string]string{"X-App-Platform": "android", "X-App-Flavor": "general", "X-App-Version": "1.6.98", "X-App-Build": "4123"}, " client=android/general/1.6.98+4123\n"},
		{"an iOS build, lower-case names", map[string]string{"x-app-platform": "ios", "x-app-flavor": "SchoolAid", "x-app-version": "3.2.1", "x-app-build": "877"}, " client=ios/SchoolAid/3.2.1+877\n"},
		{"an old app", nil, " client=pre-header\n"},
		{"a forged value stays one field", map[string]string{"X-App-Platform": "ios\nsrc=forged", "X-App-Version": "1 2"}, " client=iossrcforged/-/12+-\n"},
	} {
		id, user := credential(t, "Client-pw", bcryptOf(t, "Client-pw"))
		form := url.Values{"username": {user}, "password": {"Client-pw"}, "user_id": {"9"}}
		r := httptest.NewRequest("POST", "/token", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		for k, v := range c.headers {
			r.Header.Set(k, v) // net/http canonicalizes names on the server side too
		}
		r.RemoteAddr = "10.0.3.4:4431"
		beego.BeeApp.Handlers.ServeHTTP(httptest.NewRecorder(), r)
		if !logged(t, okLine(id)+" from=") || !logged(t, c.want) {
			t.Errorf("%s: no line ending %q", c.name, strings.TrimSpace(c.want))
		}
	}
}

// Alerts on sessions asked for a user (models/tokensessions.go), through the real token login.
func TestAnIntegratorAskingForAUserIsAlerted(t *testing.T) {
	t.Setenv("TOKEN_LOGIN_SRC_KEY", srcTestKey)
	models.ResetTokenSourcesForTest()
	models.ResetTokenSessionsForTest()
	defer models.ResetTokenSourcesForTest()
	appCredential(t) // a different credential is the apps'
	id, integrator := credential(t, "Alert-int", bcryptOf(t, "Alert-int"))

	loginAs(t, integrator, "Alert-int", "", "198.51.100.40", "10.0.3.4:4431")
	if logged(t, fmt.Sprintf("a non-app credential asked for a user (external_user=%d ", id)) {
		t.Fatal("an integrator without a user_id alerted")
	}
	loginAs(t, integrator, "Alert-int", "4242", "198.51.100.40", "10.0.3.4:4431")
	if !logged(t, fmt.Sprintf("a non-app credential asked for a user (external_user=%d client=pre-header src=%s)", id, srcTag("198.51.100.40"))) {
		t.Fatal("no alert for an integrator asking for a user")
	}
	if logged(t, "4242)") {
		t.Fatal("the user id is in the alert")
	}
}

func TestOneSourceAskingForManyUsersIsAlerted(t *testing.T) {
	t.Setenv("TOKEN_LOGIN_SRC_KEY", srcTestKey)
	models.ResetTokenSourcesForTest()
	models.ResetTokenSessionsForTest()
	defer models.ResetTokenSourcesForTest()
	appID, appUser := credential(t, "Alert-app", bcryptOf(t, "Alert-app"))
	_ = beego.AppConfig.Set("appExternalUserId", fmt.Sprint(appID))
	defer beego.AppConfig.Set("appExternalUserId", "")

	want := fmt.Sprintf("one source got sessions for more than 20 distinct users within 10m0s (src=%s ", srcTag("198.51.100.41"))
	for u := 1; u <= 20; u++ {
		loginAs(t, appUser, "Alert-app", fmt.Sprint(7000+u), "198.51.100.41", "10.0.3.4:4431")
	}
	if logged(t, want) {
		t.Fatal("alerted at 20 users")
	}
	loginAs(t, appUser, "Alert-app", "7021", "198.51.100.41", "10.0.3.4:4431")
	if !logged(t, want) {
		t.Fatal("no alert at 21 distinct users from one source")
	}
}

// loginRecorder is a login's whole response.
func loginRecorder(t *testing.T, username, password string) *httptest.ResponseRecorder {
	t.Helper()
	form := url.Values{"username": {username}, "password": {password}}
	r := httptest.NewRequest("POST", "/token", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	beego.BeeApp.Handlers.ServeHTTP(w, r)
	return w
}

// loginStatus is a login's HTTP status and envelope.
func loginStatus(t *testing.T, username, password string) (int, envelope) {
	t.Helper()
	form := url.Values{"username": {username}, "password": {password}}
	r := httptest.NewRequest("POST", "/token", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	beego.BeeApp.Handlers.ServeHTTP(w, r)
	var e envelope
	if err := json.Unmarshal(w.Body.Bytes(), &e); err != nil {
		t.Fatalf("POST /token: %d %q", w.Code, w.Body.String())
	}
	return w.Code, e
}

// Adversarial review: with every bcrypt slot taken (a flood), a login that needs bcrypt is refused
// as busy (503) within the wait, never queued without end; a remembered yes needs no slot; once a
// slot frees, logins work again.
func TestAFullBcryptQueueAnswersBusyInsteadOfWaiting(t *testing.T) {
	_, warm := credential(t, "Warm-pw", bcryptOf(t, "Warm-pw"))
	if e := login(t, warm, "Warm-pw"); e.Success != 1 {
		t.Fatalf("warm-up: %+v", e)
	}
	_, cold := credential(t, "Cold-pw", bcryptOf(t, "Cold-pw"))
	release := models.HoldBcryptSlotsForTest()
	released := false
	defer func() {
		if !released {
			release()
		}
	}()
	// A login that waits without bound must fail here, not hang the suite until go test's timeout.
	within := func(what string, f func()) {
		t.Helper()
		done := make(chan struct{})
		go func() { defer close(done); f() }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatalf("%s still waiting after 5s with every slot taken: the wait is not bounded", what)
		}
	}
	var w *httptest.ResponseRecorder
	within("a cold login", func() { w = loginRecorder(t, cold, "Cold-pw") })
	var e envelope
	_ = json.Unmarshal(w.Body.Bytes(), &e)
	if w.Code != 503 || e.Success != 0 || e.Message != "busy" || w.Header().Get("Retry-After") == "" {
		t.Errorf("cold login with every slot taken: %d %+v Retry-After %q, want 503 busy with Retry-After", w.Code, e, w.Header().Get("Retry-After"))
	}
	var unknownCode int
	within("an unknown username", func() { unknownCode, _ = loginStatus(t, "nobody-at-all", "x") })
	if unknownCode != 503 {
		t.Errorf("an unknown username with every slot taken: %d, want 503 (its dummy bcrypt needs a slot too)", unknownCode)
	}
	if e := login(t, warm, "Warm-pw"); e.Success != 1 {
		t.Errorf("a remembered yes needed a slot: %+v", e)
	}
	release()
	released = true
	if e := login(t, cold, "Cold-pw"); e.Success != 1 {
		t.Errorf("after the slots freed: %+v", e)
	}
}

// bcrypt reads only 72 bytes: a longer password sharing the first 72 must not log in.
func TestAPasswordOver72BytesIsRefused(t *testing.T) {
	stored := strings.Repeat("a", 72)
	_, user := credential(t, stored, bcryptOf(t, stored))
	defer models.SetHashOnlyForTest(true)()
	if e := login(t, user, stored+"ATTACKER"); !refusedAsToday(e) {
		t.Errorf("72 bytes + more: %+v", e)
	}
	if e := login(t, user, stored); e.Success != 1 {
		t.Errorf("exactly 72 bytes: %+v", e)
	}
}

// A hash bcrypt can't use (garbage, or a cost that would hold a slot for seconds) is refused with
// no bcrypt, logged and alerted as unusable, not as a wrong password.
func TestAnUnusableHashIsRefusedWithoutBcrypt(t *testing.T) {
	alerts := models.CaptureHashRefusalAlertsForTest()
	defer alerts.Restore()
	h13, err := bcrypt.GenerateFromPassword([]byte("Costly-pw"), 13)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ plain, hash string }{{"Garbage-pw", "not-a-bcrypt-hash"}, {"Costly-pw", string(h13)}} {
		hash := c.hash
		id, user := credential(t, c.plain, &hash)
		if e := login(t, user, c.plain); !refusedAsToday(e) {
			t.Errorf("%s: %+v", c.plain, e)
		}
		if n := models.TransitionBcryptRunsForTest(id); n != 0 {
			t.Errorf("%s: bcrypt ran %d times on an unusable hash", c.plain, n)
		}
		before := models.DummyBcryptRunsForTest()
		login(t, user, c.plain)
		if n := models.DummyBcryptRunsForTest() - before; n != 1 {
			t.Errorf("%s: %d dummy bcrypts for a refusal on an unusable hash, want 1 (it must take a real refusal's time)", c.plain, n)
		}
		if !logged(t, refusedLine(id, "unusable password hash")) || !alerts.Contains(fmt.Sprintf("(external_user=%d app=base_api reason=unusable_hash ", id)) {
			t.Errorf("%s: not logged and alerted as unusable", c.plain)
		}
	}
}

// Adversarial review: an unknown username and a hashless one cost a bcrypt like a wrong password,
// so the time doesn't say which usernames exist or are disabled.
func TestUnknownAndHashlessUsernamesSpendABcrypt(t *testing.T) {
	_, hashless := credential(t, "Hashless-pw", nil)
	before := models.DummyBcryptRunsForTest()
	login(t, "nobody-"+hashless, "x")
	login(t, hashless, "Hashless-pw")
	if n := models.DummyBcryptRunsForTest() - before; n != 2 {
		t.Errorf("%d dummy bcrypts for an unknown and a hashless username, want 2", n)
	}
}

// One alert per credential and reason per hour: a flood of variants can't burn the Sentry quota
// or bury another credential's alert. The refusal lines say where the login came from.
func TestAlertsAreOncePerCredentialAndReason(t *testing.T) {
	alerts := models.CaptureHashRefusalAlertsForTest()
	defer alerts.Restore()
	id, user := credential(t, "Flood-pw", bcryptOf(t, "Flood-pw"))
	other, otherUser := credential(t, "Other-flood-pw", bcryptOf(t, "Other-flood-pw"))
	for _, sent := range []string{"FLOOD-PW", "flood-pw", "Flood-pw ", "FLOOD-pw"} {
		login(t, user, sent)
	}
	login(t, otherUser, "OTHER-FLOOD-PW")
	if n := alerts.Count(fmt.Sprintf("(external_user=%d app=base_api reason=mismatch ", id)); n != 1 {
		t.Errorf("%d alerts for 4 variants of one credential, want 1", n)
	}
	if n := alerts.Count(fmt.Sprintf("(external_user=%d app=base_api reason=mismatch ", other)); n != 1 {
		t.Errorf("another credential's alert: %d, want 1", n)
	}
	if !alerts.Contains("from=") || !alerts.Contains(" src=") || !alerts.Contains(" client=") {
		t.Error("the alert doesn't say where the login came from")
	}
}

// qa-1 on #10 (F1): no refusal of a known username may answer faster than a bcrypt, or one request
// tells it from an unknown one. Each path spends one: an empty password and an unusable hash the
// dummy, a wrong password (repeated or not) the real one.
func TestEveryRefusalOfAKnownUsernameSpendsABcrypt(t *testing.T) {
	id, user := credential(t, "Oracle-pw", bcryptOf(t, "Oracle-pw"))
	dummy := func(f func()) int64 { before := models.DummyBcryptRunsForTest(); f(); return models.DummyBcryptRunsForTest() - before }
	real := func(f func()) int64 { before := models.TransitionBcryptRunsForTest(id); f(); return models.TransitionBcryptRunsForTest(id) - before }
	if n := dummy(func() { login(t, user, "") }); n != 1 {
		t.Errorf("an empty password: %d dummy bcrypts, want 1", n)
	}
	if n := real(func() { login(t, user, "Oracle-wrong"); login(t, user, "Oracle-wrong") }); n != 2 {
		t.Errorf("the same wrong password twice: %d bcrypts, want 2 (a cached refusal is an oracle)", n)
	}
	garbage := "not-a-bcrypt-hash"
	_, unusable := credential(t, "Oracle-garbage-pw", &garbage)
	if n := dummy(func() { login(t, unusable, "Oracle-garbage-pw") }); n != 1 {
		t.Errorf("an unusable hash: %d dummy bcrypts, want 1", n)
	}
}

// As external-api #66: a reset (a new token) between the lookup and the plain-text check refuses
// the login without a false plain_text_differs alert.
func TestAResetDuringTheLoginIsRefusedWithoutADriftAlert(t *testing.T) {
	alerts := models.CaptureHashRefusalAlertsForTest()
	defer alerts.Restore()
	id, user := credential(t, "Race-pw", bcryptOf(t, "Race-pw"))
	defer models.SetBeforePlainTextCheckForTest(func() {
		run(t, "UPDATE external_user SET password = ?, password_hash = ?, token = ? WHERE id = ?", "Race-new-pw", *bcryptOf(t, "Race-new-pw"), fmt.Sprintf("tok-after-reset-%d", id), id)
	})()
	if e := login(t, user, "Race-pw"); !refusedAsToday(e) {
		t.Fatalf("a login that straddled a reset: %+v, want refused", e)
	}
	if !logged(t, refusedLine(id, "credential changed meanwhile")) {
		t.Error("not logged as a credential changed meanwhile")
	}
	if alerts.Contains(fmt.Sprintf("external_user=%d ", id)) {
		t.Error("a reset race was alerted as drift")
	}
}
