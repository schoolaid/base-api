//go:build integration

// The token route during PR 5's transition (Notion 999): the plain text still decides, exactly as
// MySQL compares it (utf8mb3_general_ci ignores case, trailing spaces and accents), and two log
// lines tell the contract step when it is safe to let the hash decide alone:
//   - "collation-only match": MySQL accepted a password an exact compare would refuse;
//   - "no password hash": a login succeeded for a credential without a password_hash.
//
// A blanked plain text logs nothing in. The model no longer maps the password column, so dropping
// it can't break GetExternalUser.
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

// line is the transition line every successful login writes (models/tokenlogin.go). It ends in
// a field after the id, so external_user=2 never matches external_user=20.
func line(id int64, match, hashAccepts string) string {
	return fmt.Sprintf("token login: external_user=%d app=base_api match=%s hash_accepts=%s", id, match, hashAccepts)
}

func TestAnExactPasswordWithAMatchingHashLogsInClean(t *testing.T) {
	id, user := credential(t, "Exact-pw-1", bcryptOf(t, "Exact-pw-1"))
	e := login(t, user, "Exact-pw-1")
	if e.Success != 1 || e.Data == nil || e.Data.Token == "" {
		t.Fatalf("an exact password: %+v", e)
	}
	if !logged(t, line(id, "exact", "yes")) {
		t.Error("a clean login did not write its positive line (silence must never read as safe)")
	}
}

// (b), the TL's call: accepted as today, and logged, until the contract step.
func TestACollationOnlyMatchIsAcceptedAndLogged(t *testing.T) {
	for _, sent := range []string{"exact-pw-2", "EXACT-PW-2", "Exact-pw-2  ", "Exáct-pw-2"} {
		id, user := credential(t, "Exact-pw-2", bcryptOf(t, "Exact-pw-2"))
		if e := login(t, user, sent); e.Success != 1 {
			t.Errorf("%q against %q: refused (%q), want today's acceptance", sent, "Exact-pw-2", e.Message)
			continue
		}
		// The hash is of the stored spelling, so it refuses the typed one: what the contract step would do.
		if !logged(t, line(id, "collation", "no")) {
			t.Errorf("%q: not logged as a collation-only match the hash would refuse", sent)
		}
	}
}

// Adversarial review: support changes a password by editing the plain text, so a hash made before
// stays behind. That login must say the hash would refuse it.
func TestAStaleHashIsLogged(t *testing.T) {
	id, user := credential(t, "Changed-by-support", bcryptOf(t, "Old-pw"))
	if e := login(t, user, "Changed-by-support"); e.Success != 1 {
		t.Fatalf("the plain text must still decide: %+v", e)
	}
	if !logged(t, line(id, "exact", "no")) {
		t.Error("a stale hash was not logged as one the hash would refuse")
	}
}

func TestALoginWithoutAHashIsLogged(t *testing.T) {
	id, user := credential(t, "No-hash-pw", nil)
	login(t, user, "No-hash-pw")
	if !logged(t, line(id, "exact", "absent")) {
		t.Error("a login without a password_hash was not logged")
	}
}

func TestAWrongPasswordOrUsernameIsRefused(t *testing.T) {
	_, user := credential(t, "Right-pw-3", nil)
	for _, c := range [][2]string{{user, "wrong"}, {user, ""}, {"nobody-" + user, "Right-pw-3"}} {
		if e := login(t, c[0], c[1]); e.Success != 0 || e.Message != "Invalid username or password" {
			t.Errorf("%q/%q: %+v, want today's refusal", c[0], c[1], e)
		}
	}
}

// Notion 999, as in external-api: blanking the plain text disables a credential, whatever is sent
// (no field at all included). The refusal is logged, so it can't pass for a wrong password.
func TestABlankedPlaintextLogsNothingIn(t *testing.T) {
	for _, blank := range []string{"", "   "} {
		id, user := credential(t, blank, nil)
		for _, sent := range []string{"", " ", blank} {
			if e := login(t, user, sent); e.Success != 0 {
				t.Errorf("stored %q, sent %q: logged in", blank, sent)
			}
		}
		if e := loginWithoutPassword(t, user); e.Success != 0 {
			t.Errorf("stored %q, no password field: logged in", blank)
		}
		if !logged(t, fmt.Sprintf("token login refused: external_user=%d app=base_api: blanked plain text", id)) {
			t.Errorf("stored %q: the refusal was not logged", blank)
		}
	}
}

// A database without schoolaid-admin's password_hash migration: the route works as before, and
// says it can't tell, not a spurious read warning.
func TestWithoutThePasswordHashColumn(t *testing.T) {
	id, user := credential(t, "Old-schema-pw", nil)
	run(t, "ALTER TABLE external_user RENAME COLUMN password_hash TO password_hash_away")
	defer run(t, "ALTER TABLE external_user RENAME COLUMN password_hash_away TO password_hash")
	if e := login(t, user, "Old-schema-pw"); e.Success != 1 {
		t.Errorf("without password_hash: %+v", e)
	}
	if !logged(t, line(id, "exact", "unknown")) {
		t.Error("no transition line without the column")
	}
	if logged(t, fmt.Sprintf("password hash not read: external_user=%d ", id)) {
		t.Error("a missing column was logged as a read failure (1054 not recognised)")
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

// qa-1: bcrypt (~50ms of CPU) runs only for an exact spelling, at most once per credential and
// stored hash: the services importing this route have no login limiter of their own. A
// collation-only spelling can't match a hash of the stored spelling, so it needs no bcrypt.
func TestBcryptRunsOncePerCredentialAndHash(t *testing.T) {
	id, user := credential(t, "Loop-pw", bcryptOf(t, "Loop-pw"))
	for i := 0; i < 3; i++ {
		login(t, user, "Loop-pw")
	}
	for i := 1; i <= 4; i++ {
		login(t, user, "LOOP-PW"+strings.Repeat(" ", i))
	}
	if n := models.TransitionBcryptRunsForTest(id); n != 1 {
		t.Errorf("bcrypt ran %d times for 3 exact + 4 collation logins, want 1", n)
	}
	if !logged(t, line(id, "collation", "no")) {
		t.Error("the collation logins lost their verdict")
	}
	// A new stored hash (support set a new password) is a new verdict.
	run(t, "UPDATE external_user SET password_hash = ? WHERE id = ?", *bcryptOf(t, "Other-pw"), id)
	login(t, user, "Loop-pw")
	if n := models.TransitionBcryptRunsForTest(id); n != 2 {
		t.Errorf("after a new hash, bcrypt ran %d times in all, want 2", n)
	}
}

// qa-1: no secret material in any token-route line: not the sent password, not the stored plain
// text, not the hash.
func TestNoSecretMaterialInTheLog(t *testing.T) {
	stored, sent := "Secret-Stored-Pw-9", "SECRET-STORED-PW-9 "
	hash := bcryptOf(t, stored)
	_, user := credential(t, stored, hash)
	login(t, user, stored)
	login(t, user, sent)
	login(t, user, "Wrong-Secret-9")
	blankId, blankUser := credential(t, "   ", nil)
	_ = blankId
	login(t, blankUser, "Blank-Secret-9")
	logs.GetBeeLogger().Flush()
	b, _ := os.ReadFile(logFile)
	for _, secret := range []string{stored, strings.TrimSpace(sent), "Wrong-Secret-9", "Blank-Secret-9", *hash, (*hash)[7:29]} {
		if strings.Contains(strings.ToLower(string(b)), strings.ToLower(secret)) {
			t.Errorf("the log holds secret material (%d chars)", len(secret))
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
		if !logged(t, line(id, "exact", "yes")+" from="+c.want+" user=") {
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
	if !logged(t, line(id, "exact", "yes")+" from=external user=") {
		t.Error("an entry with a bad label was used")
	}
	id2, user2 := credential(t, "Malformed-pw-2", bcryptOf(t, "Malformed-pw-2"))
	loginFrom(t, user2, "Malformed-pw-2", "198.51.100.9", "10.0.3.4:4431")
	if !logged(t, line(id2, "exact", "yes")+" from=good user=") {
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
	if !logged(t, line(id, "exact", "yes")+" from=external user=") {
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
	if !logged(t, line(id, "exact", "yes")+" from=nat user=") {
		t.Error("a source with spaces around = was dropped")
	}
	id2, user2 := credential(t, "Trim-pw-2", bcryptOf(t, "Trim-pw-2"))
	loginFrom(t, user2, "Trim-pw-2", "203.0.113.5", "10.0.3.4:4431")
	if !logged(t, line(id2, "exact", "yes")+" from=old-box user=") {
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
		if !logged(t, line(id, "exact", "yes")+" from=") || !logged(t, c.want) {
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
		if !logged(t, line(id, "exact", "yes")+" from=external user=5 src=unkeyed client=pre-header\n") {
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
		if !logged(t, line(id, "exact", "yes")+" from=") || !logged(t, c.want) {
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
