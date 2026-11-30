package models

// App refresh credentials (sessions phase A, hsingli 2026-11-30): a login hands the app a long-lived
// refresh credential, and POST /token/refresh trades it for a short-lived JWT for the user the
// credential was issued to.
//
// ⚠️ THE CREDENTIAL NAMES ITS ROW: "rt1.<id>.<secret>". The row is read by id and the secret is
// compared by hash in constant time, never searched for by hash. Only sha256(secret) is stored.
//
// ⚠️ SHA-256, NOT A SLOW HASH. A secret is 32 bytes nobody can guess, so a slow hash adds nothing and
// would let a flood of wrong credentials burn CPU.
//
// Rotation: every refresh replaces the presented credential with the next one in its family, valid
// RefreshLifetime from that use. Presenting a credential that was already replaced revokes the whole
// family (a copy is in someone else's hands), except within RefreshGrace of its replacement: parallel
// requests at app start all present the same credential, and each gets the same replacement back.
//
// ⚠️ THE REPLACEMENT IS DERIVED, NOT STORED: HMAC-SHA256 under a DEDICATED SERVER KEY (conf
// refreshDeriveKey, from Secrets Manager; not the JWT key) of the presented secret and a random nonce
// kept on the replaced row. Within the grace, whoever presents the replaced credential recomputes it,
// and it is checked against the replacement's stored hash. The key is what makes this safe (qa-1, #6):
// without it, an old spent credential plus a read of this table (a replica, a backup) walked the chain
// forward to the live credential. With it, a database copy, an old credential, or both yield nothing.
// No key configured: each replacement is fully random and the grace is off (a parallel request at app
// start gets "superseded", never a revoke). A family revoke also clears its nonces.

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/beego/beego/v2/client/orm"
	"github.com/beego/beego/v2/core/logs"
)

const (
	RefreshTokenPrefix = "rt1."
	// RefreshLifetime: 90 days from issue or from the last use (each use replaces the credential).
	RefreshLifetime = 90 * 24 * time.Hour
	// RefreshGrace: how long the credential a refresh just replaced still gets that same replacement.
	RefreshGrace = 30 * time.Second
	// refreshMaxLen bounds what is parsed: "rt1." + up to 19 digits + "." + 43 characters of secret.
	refreshMaxLen = 80
)

// Refusals (the client gets one generic answer; the log and the tests get the reason).
var (
	ErrRefreshInvalid    = errors.New("invalid")
	ErrRefreshRevoked    = errors.New("revoked")
	ErrRefreshExpired    = errors.New("expired")
	ErrRefreshReused     = errors.New("reused")
	ErrRefreshSuperseded = errors.New("superseded")   // within the grace, but the replacement moved on: no revoke
	ErrRefreshRefused    = errors.New("refused")      // the service's subject check refused the user: revoked
	ErrRefreshCheck      = errors.New("check failed") // the subject check couldn't answer: nothing changed
)

// SubjectCheck is the mounting service's view of an account at every refresh: ok, or refused with a
// reason, or err when it couldn't tell (a database blip). It runs BEFORE any lock or rotation, from the
// credential's row: a refused user loses every credential, an error changes nothing.
type SubjectCheck func(userID, subaccountID int64) (ok bool, reason string, err error)

// RefreshSubject is who a refresh credential was issued to: the id the JWT's user_id carries, and the
// subaccount when a subaccount logged in (0 otherwise).
type RefreshSubject struct {
	UserID       int64
	SubaccountID int64
}

// RefreshResult is a successful refresh: the credential to keep from now on and its expiry, and whose
// it is.
type RefreshResult struct {
	Credential string
	ExpiresAt  time.Time
	Subject    RefreshSubject
	FamilyID   int64
	Grace      bool
}

// IssueRefreshToken starts a new family for a login and returns its first credential.
func IssueRefreshToken(subject RefreshSubject, deviceID string, now time.Time) (string, time.Time, error) {
	if subject.UserID <= 0 {
		return "", time.Time{}, errors.New("refresh token: no user")
	}
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return "", time.Time{}, err
	}
	o := orm.NewOrm()
	tx, err := o.Begin()
	if err != nil {
		return "", time.Time{}, err
	}
	id, expires, err := insertRefreshRow(tx, 0, subject, nullableDevice(deviceID), secret, now)
	if err == nil {
		_, err = tx.Raw("UPDATE app_refresh_token SET family_id = ? WHERE id = ?", id, id).Exec()
	}
	if err != nil {
		_ = tx.Rollback()
		return "", time.Time{}, err
	}
	if err = tx.Commit(); err != nil {
		return "", time.Time{}, err
	}
	logs.Info("refresh token issued: user=%d subaccount=%d family=%d", subject.UserID, subject.SubaccountID, id)
	return refreshCredential(id, secret), expires, nil
}

// refreshRow is read with plain columns only (HEX, IFNULL, DATE_FORMAT): beego's QueryRows doesn't
// fill []byte, sql.Null* or nullable times. Times are UTC wall clock, written and read as strings, so
// the service DSN's loc setting can't shift them.
type refreshRow struct {
	Id           int64
	FamilyId     int64
	UserId       int64
	SubaccountId int64
	DeviceId     string
	TokenHash    string // hex
	ExpiresAt    string
	UsedAt       string // "" when never used
	ReplacedBy   int64  // 0 when never used
	NextNonce    string // hex, "" when never used
	Revoked      int
}

const refreshRowColumns = `id, family_id, user_id, IFNULL(subaccount_id, 0) AS subaccount_id,
	IFNULL(device_id, '') AS device_id, HEX(token_hash) AS token_hash,
	DATE_FORMAT(expires_at, '%Y-%m-%d %H:%i:%s') AS expires_at,
	IFNULL(DATE_FORMAT(used_at, '%Y-%m-%d %H:%i:%s'), '') AS used_at,
	IFNULL(replaced_by, 0) AS replaced_by, IFNULL(HEX(next_nonce), '') AS next_nonce,
	IF(revoked_at IS NULL, 0, 1) AS revoked`

const sqlTime = "2006-01-02 15:04:05"

func utcString(t time.Time) string { return t.UTC().Format(sqlTime) }

func parseUTC(s string) (time.Time, bool) {
	t, err := time.ParseInLocation(sqlTime, s, time.UTC)
	return t, err == nil
}

// RotateRefreshToken trades a credential for its replacement. deriveKey is the server's derivation key
// (nil: no grace); check, if not nil, is asked about the credential's user before anything changes. A
// refusal is one of the Err* values (ErrRefreshCheck wraps the check's error).
func RotateRefreshToken(credential string, now time.Time, deriveKey []byte, check SubjectCheck) (*RefreshResult, error) {
	id, secret, ok := parseRefreshCredential(credential)
	if !ok {
		return nil, ErrRefreshInvalid
	}
	o := orm.NewOrm()
	// ⚠️ CHECK THE SECRET BEFORE TAKING ANY LOCK: a locking read of an id nobody holds (above the
	// table's max) would take a gap lock that stalls every login's insert. A plain read first; the
	// lock only for a credential whose secret matched.
	row, err := readRefreshRow(o, id, false)
	if err != nil {
		return nil, err
	}
	if row == nil || !hashMatches(secret, row.TokenHash) {
		return nil, ErrRefreshInvalid
	}
	if check != nil && row.Revoked == 0 {
		ok, reason, err := check(row.UserId, row.SubaccountId)
		if err != nil {
			logs.Error("token refresh: subject check failed user=%d: %v", row.UserId, err)
			return nil, fmt.Errorf("%w: %v", ErrRefreshCheck, err)
		}
		if !ok {
			if _, err := RevokeUserRefreshTokens(row.UserId, "refused:"+reason, now); err != nil {
				logs.Error("token refresh: refused user=%d not revoked: %v", row.UserId, err)
				return nil, fmt.Errorf("%w: %v", ErrRefreshCheck, err)
			}
			logs.Info("token refresh refused: user=%d reason=%s", row.UserId, reason)
			return nil, ErrRefreshRefused
		}
	}
	tx, err := o.Begin()
	if err != nil {
		return nil, err
	}
	result, refusal, err := rotateInTx(tx, id, secret, now, deriveKey)
	if err != nil {
		_ = tx.Rollback()
		return nil, err
	}
	// A refusal still commits: a reuse's family revoke must stick.
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	if refusal != nil {
		return nil, refusal
	}
	return result, nil
}

func readRefreshRow(q orm.QueryExecutor, id int64, lock bool) (*refreshRow, error) {
	sql := "SELECT " + refreshRowColumns + " FROM app_refresh_token WHERE id = ?"
	if lock {
		sql += " FOR UPDATE"
	}
	var rows []refreshRow
	if _, err := q.Raw(sql, id).QueryRows(&rows); err != nil {
		return nil, err
	}
	if len(rows) != 1 {
		return nil, nil
	}
	return &rows[0], nil
}

func hashMatches(secret []byte, storedHex string) bool {
	stored, err := hex.DecodeString(storedHex)
	sum := sha256.Sum256(secret)
	return err == nil && subtle.ConstantTimeCompare(sum[:], stored) == 1
}

// rotateInTx re-reads the row under its lock and returns a refusal as a value (not an error), so a
// family revoke still commits.
func rotateInTx(tx orm.TxOrmer, id int64, secret []byte, now time.Time, deriveKey []byte) (*RefreshResult, error, error) {
	row, err := readRefreshRow(tx, id, true)
	if err != nil {
		return nil, nil, err
	}
	if row == nil || !hashMatches(secret, row.TokenHash) {
		return nil, ErrRefreshInvalid, nil
	}
	subject := RefreshSubject{UserID: row.UserId, SubaccountID: row.SubaccountId}
	if row.Revoked != 0 {
		return nil, ErrRefreshRevoked, nil
	}
	expiresAt, ok := parseUTC(row.ExpiresAt)
	if !ok || now.After(expiresAt) {
		return nil, ErrRefreshExpired, nil
	}
	if row.UsedAt != "" {
		usedAt, _ := parseUTC(row.UsedAt)
		if now.Sub(usedAt) <= RefreshGrace {
			return graceReplacement(tx, row, secret, subject, deriveKey)
		}
		if err := revokeFamily(tx, row.FamilyId, "reuse", now); err != nil {
			return nil, nil, err
		}
		logs.Warn("refresh family revoked: family=%d user=%d reason=reuse", row.FamilyId, row.UserId)
		return nil, ErrRefreshReused, nil
	}
	var nextSecret []byte
	nonceHex := ""
	if len(deriveKey) > 0 {
		nonce := make([]byte, 16)
		if _, err := rand.Read(nonce); err != nil {
			return nil, nil, err
		}
		nextSecret = successorSecret(deriveKey, secret, nonce)
		nonceHex = hex.EncodeToString(nonce)
	} else {
		// No derivation key: a fully random replacement, and no grace for it.
		nextSecret = make([]byte, 32)
		if _, err := rand.Read(nextSecret); err != nil {
			return nil, nil, err
		}
	}
	nextID, expires, err := insertRefreshRow(tx, row.FamilyId, subject, nullableDevice(row.DeviceId), nextSecret, now)
	if err != nil {
		return nil, nil, err
	}
	if nonceHex != "" {
		_, err = tx.Raw("UPDATE app_refresh_token SET used_at = ?, replaced_by = ?, next_nonce = UNHEX(?) WHERE id = ?",
			utcString(now), nextID, nonceHex, row.Id).Exec()
	} else {
		_, err = tx.Raw("UPDATE app_refresh_token SET used_at = ?, replaced_by = ?, next_nonce = NULL WHERE id = ?",
			utcString(now), nextID, row.Id).Exec()
	}
	if err != nil {
		return nil, nil, err
	}
	logs.Info("token refresh: rotated user=%d family=%d", row.UserId, row.FamilyId)
	return &RefreshResult{Credential: refreshCredential(nextID, nextSecret), ExpiresAt: expires, Subject: subject, FamilyID: row.FamilyId}, nil, nil
}

// graceReplacement: the presented credential was replaced less than RefreshGrace ago. The same
// replacement comes back only while it is itself live and unused, and only if it recomputes to the
// stored hash; otherwise the request is refused WITHOUT a revoke (a late or parallel request is no
// sign of theft, and the chain can't be walked forward from a replaced credential).
func graceReplacement(tx orm.TxOrmer, row *refreshRow, secret []byte, subject RefreshSubject, deriveKey []byte) (*RefreshResult, error, error) {
	next, err := readRefreshRow(tx, row.ReplacedBy, false)
	if err != nil {
		return nil, nil, err
	}
	nonce, err := hex.DecodeString(row.NextNonce)
	if err != nil || len(nonce) == 0 || len(deriveKey) == 0 || next == nil || next.Revoked != 0 || next.UsedAt != "" {
		logs.Info("token refresh: superseded user=%d family=%d", row.UserId, row.FamilyId)
		return nil, ErrRefreshSuperseded, nil
	}
	nextSecret := successorSecret(deriveKey, secret, nonce)
	if !hashMatches(nextSecret, next.TokenHash) {
		logs.Warn("token refresh: grace replacement does not recompute user=%d family=%d", row.UserId, row.FamilyId)
		return nil, ErrRefreshSuperseded, nil
	}
	nextExpires, _ := parseUTC(next.ExpiresAt)
	logs.Info("token refresh: grace user=%d family=%d", row.UserId, row.FamilyId)
	return &RefreshResult{Credential: refreshCredential(next.Id, nextSecret), ExpiresAt: nextExpires, Subject: subject, FamilyID: row.FamilyId, Grace: true}, nil, nil
}

// successorSecret: the replacement's secret, under the server's derivation key (see the file comment).
func successorSecret(deriveKey, secret, nonce []byte) []byte {
	m := hmac.New(sha256.New, deriveKey)
	m.Write([]byte("app_refresh_token successor v2"))
	m.Write(secret)
	m.Write(nonce)
	return m.Sum(nil)
}

// RevokeUserRefreshTokens ends every live credential of a user (a password change or reset). It
// returns how many were revoked.
func RevokeUserRefreshTokens(userID int64, reason string, now time.Time) (int64, error) {
	res, err := orm.NewOrm().Raw("UPDATE app_refresh_token SET revoked_at = ?, revoked_reason = ? WHERE user_id = ? AND revoked_at IS NULL",
		utcString(now), reason, userID).Exec()
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	logs.Info("refresh tokens revoked: user=%d count=%d reason=%s", userID, n, reason)
	return n, nil
}

// RevokeSubaccountRefreshTokens ends every live credential of one subaccount (its password changed).
func RevokeSubaccountRefreshTokens(subaccountID int64, reason string, now time.Time) (int64, error) {
	res, err := orm.NewOrm().Raw("UPDATE app_refresh_token SET revoked_at = ?, revoked_reason = ? WHERE subaccount_id = ? AND revoked_at IS NULL",
		utcString(now), reason, subaccountID).Exec()
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	logs.Info("refresh tokens revoked: subaccount=%d count=%d reason=%s", subaccountID, n, reason)
	return n, nil
}

// revokeFamily locks the family's rows in id order first, so it can't deadlock against a rotation
// in the same family (which locks only its own row).
func revokeFamily(tx orm.TxOrmer, familyID int64, reason string, now time.Time) error {
	var ids []int64
	if _, err := tx.Raw("SELECT id FROM app_refresh_token WHERE family_id = ? ORDER BY id FOR UPDATE", familyID).QueryRows(&ids); err != nil {
		return err
	}
	_, err := tx.Raw("UPDATE app_refresh_token SET revoked_at = ?, revoked_reason = ?, next_nonce = NULL WHERE family_id = ? AND revoked_at IS NULL",
		utcString(now), reason, familyID).Exec()
	return err
}

func insertRefreshRow(tx orm.TxOrmer, familyID int64, subject RefreshSubject, deviceID string, secret []byte, now time.Time) (int64, time.Time, error) {
	sum := sha256.Sum256(secret)
	expires := now.UTC().Add(RefreshLifetime).Truncate(time.Second)
	// An absent value is a NULL literal: beego's Raw drops a nil argument when it flattens them and
	// refuses sql.Null* types; binary values go in as hex through UNHEX (it expands a []byte).
	cols := []string{"?", "?"}
	args := []interface{}{familyID, subject.UserID}
	if subject.SubaccountID > 0 {
		cols = append(cols, "?")
		args = append(args, subject.SubaccountID)
	} else {
		cols = append(cols, "NULL")
	}
	if deviceID != "" {
		cols = append(cols, "?")
		args = append(args, deviceID)
	} else {
		cols = append(cols, "NULL")
	}
	args = append(args, hex.EncodeToString(sum[:]), utcString(now), utcString(expires))
	res, err := tx.Raw(`INSERT INTO app_refresh_token (family_id, user_id, subaccount_id, device_id, token_hash, created_at, expires_at)
		VALUES (`+strings.Join(cols, ", ")+`, UNHEX(?), ?, ?)`, args...).Exec()
	if err != nil {
		return 0, time.Time{}, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, time.Time{}, err
	}
	return id, expires, nil
}

func refreshCredential(id int64, secret []byte) string {
	return RefreshTokenPrefix + strconv.FormatInt(id, 10) + "." + base64.RawURLEncoding.EncodeToString(secret)
}

func parseRefreshCredential(s string) (int64, []byte, bool) {
	if len(s) > refreshMaxLen || !strings.HasPrefix(s, RefreshTokenPrefix) {
		return 0, nil, false
	}
	parts := strings.Split(strings.TrimPrefix(s, RefreshTokenPrefix), ".")
	if len(parts) != 2 || parts[0] == "" || parts[0][0] < '1' || parts[0][0] > '9' {
		return 0, nil, false
	}
	id, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || id <= 0 {
		return 0, nil, false
	}
	secret, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || len(secret) != 32 {
		return 0, nil, false
	}
	return id, secret, true
}

// nullableDevice keeps a device id the column can hold, or "" (stored as NULL).
func nullableDevice(deviceID string) string {
	d := strings.TrimSpace(deviceID)
	if len(d) > 64 {
		return ""
	}
	return d
}
