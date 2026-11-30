package controllers

import (
	"errors"
	"time"

	"github.com/go-sql-driver/mysql"

	"github.com/BenMz/base_api/app"
	"github.com/BenMz/base_api/models"
	"github.com/beego/beego/v2/core/logs"
	beego "github.com/beego/beego/v2/server/web"
)

// TokenRefreshController serves POST /token/refresh (sessions phase A): a refresh credential from an
// app login, traded for a JWT for the user it was issued to (user_id from the credential's row, never
// from the request) and the credential to keep from now on. Registered only by the service that owns
// app_refresh_token (routers.RegisterTokenRefresh).
type TokenRefreshController struct {
	beego.Controller
}

// refreshResponse is /token's envelope (success, message, data) with the rotated credential in data.
type refreshResponse struct {
	Success int                  `json:"success"`
	Message string               `json:"message"`
	Data    *RefreshResponseData `json:"data"`
}

// RefreshResponseData is /token's Auth plus the rotated refresh credential.
type RefreshResponseData struct {
	Token            string `json:"token"`
	Expire_at        int64  `json:"expire_at"`
	RefreshToken     string `json:"refresh_token"`
	RefreshExpiresAt int64  `json:"refresh_expires_at"`
}

var refreshNow = time.Now

// RefreshSubjectCheck, when set by the service that mounts the route (routers.RegisterTokenRefresh),
// says whether a refreshed credential's user may still get a JWT: the service knows its own accounts
// (deleted, switched off, an expired subaccount); this module doesn't. A user it refuses gets every
// refresh credential revoked, and the refresh answers 401. Unset: every live credential refreshes.
var RefreshSubjectCheck func(userID, subaccountID int64) (ok bool, reason string)

func (c *TokenRefreshController) Post() {
	// ⚠️ FROM THE POST BODY ONLY. GetString also reads the URL query, and a 90-day credential in a
	// query string lands in every access, proxy and ingress log on the way.
	credential := c.Ctx.Request.PostFormValue("refresh_token")
	response := &refreshResponse{Success: 0, Message: "invalid_refresh_token"}
	defer func() {
		c.Data["json"] = response
		c.ServeJSON()
	}()

	// Everything that can fail goes BEFORE the rotation: once it commits, the presented credential is
	// spent, and a 503 after it would leave the app holding a replaced credential (a retry after the
	// grace would read as reuse and revoke the family).
	appCredential, err := models.GetExternalUserByID(app.AppCredentialID())
	if err != nil {
		logs.Error("token refresh: the apps' credential could not be read: %v", err)
		response.Message = "unavailable"
		c.Ctx.Output.SetStatus(503)
		return
	}
	now := refreshNow()
	result, err := models.RotateRefreshToken(credential, now, app.RefreshDeriveKey())
	if err != nil {
		switch {
		case errors.Is(err, models.ErrRefreshInvalid), errors.Is(err, models.ErrRefreshRevoked),
			errors.Is(err, models.ErrRefreshExpired), errors.Is(err, models.ErrRefreshReused),
			errors.Is(err, models.ErrRefreshSuperseded):
			logs.Info("token refresh refused: %v", err)
			c.Ctx.Output.SetStatus(401)
		case isLockConflict(err):
			// A deadlock victim (two refreshes of one family racing a revoke): its transaction rolled
			// back and nothing changed, so the presented credential is untouched. 401, like any refused
			// refresh (qa-1, #6); the app retries or logs in again.
			logs.Info("token refresh refused: lock conflict: %v", err)
			c.Ctx.Output.SetStatus(401)
		default:
			logs.Error("token refresh failed: %v", err)
			response.Message = "unavailable"
			c.Ctx.Output.SetStatus(503)
		}
		return
	}
	if check := RefreshSubjectCheck; check != nil {
		if ok, reason := check(result.Subject.UserID, result.Subject.SubaccountID); !ok {
			if _, err := models.RevokeUserRefreshTokens(result.Subject.UserID, "refused:"+reason, now); err != nil {
				logs.Error("token refresh: refused user=%d not revoked: %v", result.Subject.UserID, err)
			}
			logs.Info("token refresh refused: user=%d reason=%s", result.Subject.UserID, reason)
			c.Ctx.Output.SetStatus(401)
			return
		}
	}
	// Minting is local (HMAC with the service secret); it fails only on a broken key.
	jwtString, exp, err := app.NewKindAuthToken(appCredential.Token, result.Subject.UserID, app.KindAppUser, appCredential.Id, now)
	if err != nil {
		logs.Error("token refresh: mint failed after rotation (family=%d): %v", result.FamilyID, err)
		response.Message = "unavailable"
		c.Ctx.Output.SetStatus(503)
		return
	}
	response.Success = 1
	response.Message = "Success"
	response.Data = &RefreshResponseData{
		Token:            jwtString,
		Expire_at:        exp,
		RefreshToken:     result.Credential,
		RefreshExpiresAt: result.ExpiresAt.Unix(),
	}
}

// SetRefreshNowForTest replaces the refresh route's clock (tests only) and returns the restore.
func SetRefreshNowForTest(now func() time.Time) (restore func()) {
	old := refreshNow
	refreshNow = now
	return func() { refreshNow = old }
}

// isLockConflict: MySQL/MariaDB's deadlock (1213) or lock wait timeout (1205).
func isLockConflict(err error) bool {
	var me *mysql.MySQLError
	return errors.As(err, &me) && (me.Number == 1213 || me.Number == 1205)
}
