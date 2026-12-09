package app

import(
    jwt "github.com/golang-jwt/jwt/v5"
    "github.com/beego/beego/v2/client/orm"
    "github.com/beego/beego/v2/core/logs"
    beego "github.com/beego/beego/v2/server/web"
    "github.com/beego/beego/v2/server/web/context"
    "crypto/sha256"
    "encoding/json"
    "errors"
    "fmt"
    "strconv"
    "strings"
    "sync"
    "testing"
    "time"

    "github.com/go-sql-driver/mysql"
)

func hasExpiredJWT(exp string) bool{
	expire_at, _ := strconv.Atoi(exp);
	time_now := int(time.Now().UTC().Unix());
        
  return time_now>expire_at
}

// MintJWT signs the token /token hands out: HS256, "expire_at" a STRING of unix
// seconds, "user_id" a number, and the external user's own token.
//
// ⚠️ THE SHAPE IS A CONTRACT: ParseJWT, and every client holding one of these
// tokens, reads expire_at as a string. Change it only with both sides.
func MintJWT(userToken string, userId int64, expireAt int64) (string, error) {
	return jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"token":     userToken,
		"expire_at": strconv.FormatInt(expireAt, 10),
		"user_id":   userId,
	}).SignedString(Secret_key)
}

// DefaultTokenLifetimeSeconds is how long a /token token lives when the
// service's conf sets no tokenLifetimeSeconds: 24 h, upstream's value since
// 2025-09-25 (it was 10 h before).
const DefaultTokenLifetimeSeconds int64 = 86400

// TokenLifetimeSeconds reads tokenLifetimeSeconds from the service's conf.
//
// ⚠️ READ AT CALL TIME, NOT IN init(). Services call LoadAppConfig again after
// startup, and each load replaces AppConfig; a value captured at init would be
// the one from before that reload.
//
// A missing, unparseable, zero or negative value falls back to the default: a
// token that expires the moment it is minted locks every integration out.
func TokenLifetimeSeconds() int64 {
	v := beego.AppConfig.DefaultInt64("tokenLifetimeSeconds", DefaultTokenLifetimeSeconds)
	if v <= 0 {
		return DefaultTokenLifetimeSeconds
	}
	return v
}

// NewAuthToken mints the token /token hands out, expiring TokenLifetimeSeconds
// after now, and returns it with its expiry (unix seconds).
func NewAuthToken(userToken string, userId int64, now time.Time) (string, int64, error) {
	exp := now.UTC().Unix() + TokenLifetimeSeconds()
	token, err := MintJWT(userToken, userId, exp)
	return token, exp, err
}

// Token kinds (sessions phase A). KindAppUser: the apps' credential, or a refresh of an app login.
// KindExternalUser: any other credential (an integrator). A token minted before kinds has none.
const (
	KindAppUser      = "app_user"
	KindExternalUser = "external_user"
)

// NewKindAuthToken is NewAuthToken plus two claims: kind, and eu, the id of the credential that
// minted it. The shape is otherwise unchanged (expire_at a string, user_id a number, token), so every
// verifier keeps reading it as before.
func NewKindAuthToken(userToken string, userId int64, kind string, credentialID int64, now time.Time) (string, int64, error) {
	exp := now.UTC().Unix() + TokenLifetimeSeconds()
	token, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"token":     userToken,
		"expire_at": strconv.FormatInt(exp, 10),
		"user_id":   userId,
		"kind":      kind,
		"eu":        credentialID,
	}).SignedString(Secret_key)
	return token, exp, err
}

// AppCredentialID is the external_user id of the apps' own credential (conf appExternalUserId,
// default 1): its tokens are KindAppUser, every other credential's are KindExternalUser.
func AppCredentialID() int64 {
	v := beego.AppConfig.DefaultInt64("appExternalUserId", 1)
	if v <= 0 {
		return 1
	}
	return v
}

// RefreshDeriveKey is the server key the refresh replacements are derived under (conf
// refreshDeriveKey, from Secrets Manager; deliberately NOT the JWT signing key). Read per call, like
// the other keys. Shorter than 32 bytes (or unset) means none: replacements are then fully random and
// the 30 s grace is off, which is safe. Warns once while it is missing.
func RefreshDeriveKey() []byte {
	v := strings.TrimSpace(beego.AppConfig.DefaultString("refreshDeriveKey", ""))
	if len(v) < 32 {
		refreshDeriveKeyWarning.Do(func() {
			logs.Warn("refreshDeriveKey is unset or shorter than 32 bytes: refresh replacements are random and the grace is off")
		})
		return nil
	}
	return []byte(v)
}

var refreshDeriveKeyWarning sync.Once

// Context keys ParseJWT sets on a verified token (absent on a token minted before kinds).
const (
	CtxTokenKind       = "jwt_kind"
	CtxTokenCredential = "jwt_eu"
)

// timeNow is time.Now, replaceable in tests.
var timeNow = time.Now

// hmacMethods are the algorithms the old library accepted with a []byte key:
// the HMAC family, and nothing else. Naming them keeps "none", RS*, ES* and PS*
// out before the key is even looked up.
var hmacMethods = []string{
	jwt.SigningMethodHS256.Alg(),
	jwt.SigningMethodHS384.Alg(),
	jwt.SigningMethodHS512.Alg(),
}

// parserOptions reproduce what dgrijalva/jwt-go v3 accepted, so replacing it
// changes no answer for any token (the one intended difference is that
// malformed claims are refused instead of panicking; see ParseJWT).
//
//   - WithPaddingAllowed: v3 decoded "="-padded base64url segments; v5 refuses
//     them by default. An HMAC signature always pads (HS256's 32 bytes are 44
//     characters ending in "="), so a minter that pads would otherwise lose
//     EVERY token. Minting is unaffected: v5 always encodes unpadded.
//   - WithJSONNumber: makes v5 decode the payload with a json.Decoder, which is
//     what v3 did; v3Claims.UnmarshalJSON then reads it exactly as v3 did.
var parserOptions = []jwt.ParserOption{
	jwt.WithValidMethods(hmacMethods),
	jwt.WithPaddingAllowed(),
	jwt.WithJSONNumber(),
}

// parseToken verifies the method, the signature and the registered time
// claims, and nothing else.
func parseToken(tokenString string) (*jwt.Token, v3Claims, error) {
	var claims v3Claims
	token, err := jwt.ParseWithClaims(tokenString, &claims, func(token *jwt.Token) (interface{}, error) {
		return verificationKeys(), nil
	}, parserOptions...)
	return token, claims, err
}

// verificationKeys is the key a signature is checked against: Secret_key, and
// during a rotation the previous key as well.
//
// ⚠️ TWO KEYS DURING A ROTATION. Tokens are always SIGNED with Secret_key; the
// previous key only VERIFIES, so the tokens clients already hold keep working
// while new ones are minted with the new key. A rotation becomes a conf change
// with no forced re-login: move the old key to previousSecretKey, set the new
// secretKey, and delete previousSecretKey once every old token has passed its
// expire_at.
//
// Only the SIGNATURE check sees two keys. v5 tries them in order and stops at
// the first match; the method allow-list runs before it and the claims after
// it, once, exactly as with one key.
func verificationKeys() interface{} {
	prev := previousSecretKey()
	if prev == nil {
		return Secret_key
	}
	return jwt.VerificationKeySet{Keys: []jwt.VerificationKey{Secret_key, prev}}
}

// previousSecretKey is the key tokens were signed with before the last
// rotation, from the service's conf ("previousSecretKey"). Empty means no
// rotation is in progress.
//
// ⚠️ READ PER CALL, like tokenLifetimeSeconds: dropping the old key is a conf
// change, and a value captured at startup would outlive a config reload.
//
// ⚠️ EMPTY MUST MEAN DISABLED, NEVER "THE EMPTY KEY". HMAC accepts a zero-length
// key, so treating "" as a key would let anyone sign a token with nothing.
func previousSecretKey() []byte {
	v, _ := beego.AppConfig.String("previousSecretKey")
	if strings.TrimSpace(v) == "" {
		return nil
	}
	return []byte(v)
}

// v3Claims holds the payload the way dgrijalva/jwt-go v3's MapClaims did, and
// validates exp/iat/nbf by v3's rules instead of v5's.
//
// ⚠️ THE RULES ARE v3's ON PURPOSE. Tokens for the apps are minted outside these
// repos, so any input v3 accepted may be in the wild. v5 differs on each of:
//   - exp/iat/nbf of a non-numeric type or null: v3 ignored the claim, v5 fails;
//   - a value of 0: v3 ignored it, v5 reads exp 0 as absent too but iat/nbf
//     only when checked;
//   - exp == now: v3 accepted (now <= exp), v5 refuses (now < exp);
//   - a future iat: v3 refused, v5 only checks iat with WithIssuedAt;
//   - fractions: v3 truncated to whole seconds, v5 keeps them.
//
// The v5 getters below answer "absent" so v5's own validator checks nothing;
// Validate, which v5 calls after the signature is verified, applies v3's rules.
type v3Claims map[string]interface{}

// UnmarshalJSON decodes as v3 did: the first JSON value of the payload only
// (v3's json.Decoder ignored anything after it) and numbers as float64 (so a
// number that overflows float64 fails the token). With WithJSONNumber, v5 hands
// this method exactly that first value.
func (c *v3Claims) UnmarshalJSON(b []byte) error {
	var m map[string]interface{}
	if err := json.Unmarshal(b, &m); err != nil {
		return err
	}
	*c = m
	return nil
}

func (c v3Claims) GetExpirationTime() (*jwt.NumericDate, error) { return nil, nil }
func (c v3Claims) GetIssuedAt() (*jwt.NumericDate, error)       { return nil, nil }
func (c v3Claims) GetNotBefore() (*jwt.NumericDate, error)      { return nil, nil }
func (c v3Claims) GetIssuer() (string, error)                   { return "", nil }
func (c v3Claims) GetSubject() (string, error)                  { return "", nil }
func (c v3Claims) GetAudience() (jwt.ClaimStrings, error)       { return nil, nil }

// Validate is dgrijalva/jwt-go v3's MapClaims.Valid, rule for rule: whole
// seconds, a claim that is absent, non-numeric or 0 is ignored, exp passes
// while now <= exp, iat and nbf pass while now >= them.
func (c v3Claims) Validate() error {
	now := timeNow().Unix()
	if exp, ok := v3Seconds(c["exp"]); ok && now > exp {
		return jwt.ErrTokenExpired
	}
	if iat, ok := v3Seconds(c["iat"]); ok && now < iat {
		return jwt.ErrTokenUsedBeforeIssued
	}
	if nbf, ok := v3Seconds(c["nbf"]); ok && now < nbf {
		return jwt.ErrTokenNotValidYet
	}
	return nil
}

// v3Seconds reads a registered time claim as v3 did: a float64, truncated to
// whole seconds, where 0 (after truncation) means "not set".
func v3Seconds(v interface{}) (int64, bool) {
	f, ok := v.(float64)
	if !ok {
		return 0, false
	}
	s := int64(f)
	return s, s != 0
}

// refusalReason names which check refused a token, from v5's error sentinels.
func refusalReason(err error) string {
	switch {
	case errors.Is(err, jwt.ErrTokenMalformed):
		return "malformed"
	case errors.Is(err, jwt.ErrTokenUnverifiable):
		return "unverifiable"
	case errors.Is(err, jwt.ErrTokenSignatureInvalid):
		return "signature"
	case errors.Is(err, jwt.ErrTokenExpired):
		return "expired"
	case errors.Is(err, jwt.ErrTokenUsedBeforeIssued):
		return "used_before_issued"
	case errors.Is(err, jwt.ErrTokenNotValidYet):
		return "not_valid_yet"
	case errors.Is(err, jwt.ErrTokenInvalidClaims):
		return "claims"
	}
	return "other"
}

// ParseJWT validates the Authorization header and returns the caller's user id.
//
// ⚠️ THE CLAIMS ARE READ ONLY AFTER THE SIGNATURE IS VERIFIED. The keyfunc runs
// before verification, so reading claims there with bare type assertions let a
// caller WITHOUT the secret panic the request (no expire_at, or a non-numeric
// user_id). A verified token with malformed claims is now refused, not a panic.
func ParseJWT(ctx *context.Context) (bool, int64, string) {
	header := ctx.Input.Header("Authorization")
	token, claims, err := parseToken(header)
	if err != nil || token == nil || !token.Valid {
		// ⚠️ LOG WHY, NEVER THE TOKEN. Every refusal answers the same "Invalid
		// Token", so without the library's reason a deploy that locks real users
		// out (a minter this code cannot see) looks exactly like forgeries.
		if header != "" && err != nil {
			logs.Warn("jwt refused (%s): %v", refusalReason(err), err)
		}
		return false, 0, "Invalid Token"
	}
	expire_at, ok := claims["expire_at"].(string)
	if !ok {
		return false, 0, "Invalid Token"
	}
	// A missing user_id has always been accepted as user 0; keep that.
	var userId int64
	if val, present := claims["user_id"]; present {
		f, isNumber := val.(float64)
		if !isNumber {
			return false, 0, "Invalid Token"
		}
		userId = int64(f)
	}
	if hasExpiredJWT(expire_at) {
		return false, 0, "Token has expired"
	}
	// kind / eu: optional (tokens minted before them have neither); read, never required.
	kind, _ := claims["kind"].(string)
	eu, _ := claims["eu"].(float64)
	if ok, unavailable := credentialStillLive(kind, int64(eu), claims); !ok {
		if unavailable {
			return false, 0, MsgCredentialUnavailable
		}
		return false, 0, "Invalid Token"
	}
	if kind != "" {
		ctx.Input.SetData(CtxTokenKind, kind)
	}
	if _, ok := claims["eu"].(float64); ok {
		ctx.Input.SetData(CtxTokenCredential, int64(eu))
	}
	return true, userId, "Success"
}

// credentialStillLive: PR 5 step (2), Notion 424c. schoolaid-admin's reset, disable and enable
// rotate external_user.token, the JWT's `token` claim, so a JWT whose credential no longer carries
// its claim was cut off: refused within credentialCacheTTL instead of living until it expires
// (≤ 24 h). It answers live, revoked (401) or unavailable (the read failed: 503, so a client
// retries instead of dropping its credential, reviewers on #12).
//
//   - kind app_user (the apps' credential, or a refresh of an app login): never looked up. The
//     apps' credential can't be rotated from the screen (#395 answers 409), and a database error
//     must never refuse an app login (the TL's rule).
//   - no kind (minted before kinds, or by a service still pinned before them): looked up by the
//     claim alone (it has no eu); an unanswerable read accepts it, as before this check (it could
//     be an app's). With no claim at all it is accepted unchecked, as before (counted in the log).
//   - any other kind (external_user, an integrator): looked up by its credential AND claim
//     (id = eu, BINARY token: a value another row shares keeps nothing alive). An unanswerable read
//     refuses as unavailable (fail closed). An empty claim, or no eu, refuses.
//
// "Unanswerable": the read failed and no answer for that credential is under credentialStaleTTL
// old. A recent answer is served through a blip (stale-on-error), so a revoked credential stays
// refused and a live one keeps working while the database fails over.
//
// Lines name the credential (eu), the kind and the reason, never the claim or the JWT, at most one
// per credential and reason per credentialLogWindow (with the count since the last).
func credentialStillLive(kind string, eu int64, claims v3Claims) (ok bool, unavailable bool) {
	if kind == KindAppUser {
		return true, false
	}
	dbToken, _ := claims["token"].(string)
	legacy := kind == ""
	if legacy && dbToken == "" {
		credentialLog(eu, "none", "accepted unchecked (no kind, no credential claim)")
		return true, false
	}
	if !legacy && (dbToken == "" || eu <= 0) {
		credentialLog(eu, kind, "refused (no credential claim)")
		return false, false
	}
	if legacy {
		eu = 0
	}
	live, err := cachedCredentialLive(eu, dbToken)
	switch {
	case err != nil && legacy:
		credentialLog(eu, "none", "accepted without the credential check (credential not read: "+errorClass(err)+")")
		return true, false
	case err != nil:
		credentialLog(eu, kind, "refused as unavailable (credential not read: "+errorClass(err)+")")
		return false, true
	case !live:
		k := kind
		if legacy {
			k = "none"
		}
		credentialLog(eu, k, "refused (credential revoked)")
		return false, false
	}
	return true, false
}

// MsgCredentialUnavailable is ParseJWT's message when the credential couldn't be checked: callers
// answer 503 (ApiController does), never 401.
const MsgCredentialUnavailable = "Credential check unavailable"

const (
	// credentialCacheTTL: how long a credential's answer is reused. A cut-off reaches every pod
	// within this, at one indexed read per credential per pod per TTL.
	credentialCacheTTL = 30 * time.Second
	// credentialStaleTTL: how old an answer may be and still be served when the read fails.
	credentialStaleTTL = 5 * time.Minute
	// credentialErrorBackoff: a failed read is not retried for this long (per credential and pod),
	// so an outage costs one read per credential per backoff, not one per call.
	credentialErrorBackoff = 2 * time.Second
	credentialLogWindow    = time.Minute
)

// credentialTokenLive reports whether credential eu still carries dbToken (eu 0: whether any
// credential does, for a token minted before kinds). A variable so tests need no database.
var credentialTokenLive = realCredentialTokenLive

// realCredentialTokenLive: a primary-key read for an integrator (id = eu, BINARY token), the claim
// alone for a kind-less token. A panic (no database registered) is a failed read, never a crashed
// request; its type is logged once, never its value.
func realCredentialTokenLive(eu int64, dbToken string) (live bool, err error) {
	defer func() {
		if r := recover(); r != nil {
			credentialPanicOnce.Do(func() { logs.Error("jwt credential read panicked (%T); every such read now counts as failed", r) })
			live, err = false, errCredentialReadPanicked
		}
	}()
	var n int
	if eu > 0 {
		err = orm.NewOrm().Raw("SELECT COUNT(*) FROM external_user WHERE id = ? AND BINARY token = BINARY ?", eu, dbToken).QueryRow(&n)
	} else {
		err = orm.NewOrm().Raw("SELECT COUNT(*) FROM external_user WHERE BINARY token = BINARY ?", dbToken).QueryRow(&n)
	}
	return n > 0, err
}

var (
	errCredentialReadPanicked = errors.New("credential read panicked")
	credentialPanicOnce       sync.Once
)

type credentialKey struct {
	eu int64
	fp [32]byte
}

type credentialAnswer struct {
	live     bool
	at       time.Time // the last answer's time
	failedAt time.Time // the last failed read's time (zero: none since the answer)
	err      error
}

type credentialFlight struct {
	done chan struct{}
	live bool
	err  error
}

var (
	credentialMu      sync.Mutex
	credentialCache   = map[credentialKey]credentialAnswer{} // by eu and a fingerprint of the claim
	credentialFlights = map[credentialKey]*credentialFlight{}
)

// cachedCredentialLive answers from the cache within credentialCacheTTL; otherwise one read per
// key at a time (concurrent callers wait for it). A failed read serves the last answer while it is
// under credentialStaleTTL old, and isn't retried within credentialErrorBackoff.
func cachedCredentialLive(eu int64, dbToken string) (bool, error) {
	key := credentialKey{eu: eu, fp: sha256.Sum256([]byte(dbToken))}
	now := timeNow()
	credentialMu.Lock()
	a, known := credentialCache[key]
	if known && !a.at.IsZero() && now.Sub(a.at) < credentialCacheTTL {
		credentialMu.Unlock()
		return a.live, nil
	}
	if known && !a.failedAt.IsZero() && now.Sub(a.failedAt) < credentialErrorBackoff {
		credentialMu.Unlock()
		return staleOr(a, now)
	}
	if f, ok := credentialFlights[key]; ok {
		credentialMu.Unlock()
		<-f.done
		return f.live, f.err
	}
	f := &credentialFlight{done: make(chan struct{})}
	credentialFlights[key] = f
	read := credentialTokenLive // under the lock: SetCredentialLookupForTest swaps it (qa-1 on #13)
	credentialMu.Unlock()

	live, err := read(eu, dbToken)

	credentialMu.Lock()
	delete(credentialFlights, key)
	prev := credentialCache[key]
	if err != nil {
		prev.failedAt, prev.err = now, err
		credentialCache[key] = prev
		f.live, f.err = staleOr(prev, now)
	} else {
		credentialCache[key] = credentialAnswer{live: live, at: now}
		f.live, f.err = live, nil
	}
	credentialMu.Unlock()
	close(f.done)
	return f.live, f.err
}

// staleOr: the last answer if it is under credentialStaleTTL old, else the failed read's error.
func staleOr(a credentialAnswer, now time.Time) (bool, error) {
	if !a.at.IsZero() && now.Sub(a.at) < credentialStaleTTL {
		return a.live, nil
	}
	return false, a.err
}

func resetCredentialCacheForTest() {
	credentialMu.Lock()
	defer credentialMu.Unlock()
	credentialCache = map[credentialKey]credentialAnswer{}
	credentialFlights = map[credentialKey]*credentialFlight{}
	credentialLogs = map[string]*credentialLogCount{}
}

// ResetCredentialCacheForTest forgets every cached credential answer (integration tests).
func ResetCredentialCacheForTest() { resetCredentialCacheForTest() }

// SetCredentialLookupForTest replaces the credential read (and forgets the cache) until the returned
// restore is called. For a service's unit tests that put integrator JWTs through ParseJWT with no
// database (positions-api's anonymous-write tests): without it the read fails, and an integrator's
// token is answered as unavailable. It panics outside `go test` (qa-1 on #13), whatever repo calls it.
func SetCredentialLookupForTest(f func(eu int64, dbToken string) (bool, error)) (restore func()) {
	if !testing.Testing() {
		panic("app.SetCredentialLookupForTest called outside a test")
	}
	credentialMu.Lock()
	prev := credentialTokenLive
	credentialTokenLive = f
	credentialMu.Unlock()
	resetCredentialCacheForTest()
	return func() {
		credentialMu.Lock()
		credentialTokenLive = prev
		credentialMu.Unlock()
		resetCredentialCacheForTest()
	}
}

type credentialLogCount struct {
	last       time.Time
	suppressed int
}

var credentialLogs = map[string]*credentialLogCount{}

// credentialLog writes "jwt <outcome>: eu=<id> kind=<kind>" at most once per credential, kind and
// outcome per credentialLogWindow, carrying how many were held back since the last line.
func credentialLog(eu int64, kind, outcome string) {
	key := fmt.Sprintf("%d|%s|%s", eu, kind, outcome)
	now := timeNow()
	credentialMu.Lock()
	c := credentialLogs[key]
	if c == nil {
		c = &credentialLogCount{}
		credentialLogs[key] = c
	}
	if !c.last.IsZero() && now.Sub(c.last) < credentialLogWindow {
		c.suppressed++
		credentialMu.Unlock()
		return
	}
	held := c.suppressed
	c.last, c.suppressed = now, 0
	credentialMu.Unlock()
	if held > 0 {
		logs.Warn("jwt %s: eu=%d kind=%s (and %d more since the last line)", outcome, eu, kind, held)
		return
	}
	logs.Warn("jwt %s: eu=%d kind=%s", outcome, eu, kind)
}

// errorClass names a failed read without its message: a MySQL error by number, a recovered panic as
// such, else the type.
func errorClass(err error) string {
	var me *mysql.MySQLError
	switch {
	case errors.As(err, &me):
		return fmt.Sprintf("mysql error %d", me.Number)
	case errors.Is(err, errCredentialReadPanicked):
		return "panic"
	}
	return fmt.Sprintf("%T", err)
}
