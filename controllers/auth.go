package controllers

import (
    "errors"
    "github.com/BenMz/base_api/app"
    "github.com/BenMz/base_api/models"
    beego "github.com/beego/beego/v2/server/web"
    "time"
)

func init() {

}
type AuthController struct {
    beego.Controller
}

func (c *AuthController) Post() {
    username := c.GetString("username");
    password := c.GetString("password");

    // password_hash decides (PR 5 step 1a, models/tokenlogin.go); the plain text never does.
    claimedUser, _ := c.GetInt64("user_id")
    src, client := models.TokenSourceTag(c.Ctx.Request), models.AppClientTag(c.Ctx.Request.Header)
    credentialID, dbToken, ok, err := models.MatchTokenLogin(username, password, models.ClassifyTokenSource(c.Ctx.Request), src, client, claimedUser)

    response := &app.AuthResponse {
        Success: 0,
        Message: "unknown_error",
    }

    if errors.Is(err, models.ErrLoginBusy) {
        // every bcrypt slot busy (a flood): try again shortly, not "wrong password"
        c.Ctx.Output.Header("Retry-After", "1")
        c.Ctx.Output.SetStatus(503)
        response.Message = "busy";
    } else if err != nil || !ok {
        response.Message = "Invalid username or password";
    } else {
        response.Success = 1;
        response.Message = "Success";
        user_id, _ := c.GetInt64("user_id") 
        // kind: the apps' credential mints app_user, any other (an integrator) external_user.
        kind := app.KindExternalUser
        if credentialID == app.AppCredentialID() {
            kind = app.KindAppUser
        }
        // The service's own say on the named account, before anything is signed (accountsession.go).
        allowed := kind != app.KindAppUser || accountMayGetSession(user_id, client)
        tokenString, exp, mintErr := "", int64(0), error(nil)
        if allowed {
            tokenString, exp, mintErr = app.NewKindAuthToken(dbToken, user_id, kind, credentialID, time.Now())
        }
        if mintErr == nil {
            // counts and alerts on sessions asked for a user (models/tokensessions.go), refused ones too
            models.NoteTokenSession(kind == app.KindAppUser, credentialID, user_id, models.TokenSourcePrefixTag(c.Ctx.Request), client, time.Now())
            // LEGACY_SESSION_TELEMETRY (models/legacysessions.go): counts only
            if kind == app.KindAppUser && user_id > 0 && models.LegacySessionTelemetryOn() {
                models.NoteLegacySessionLogin(user_id, client, time.Now())
            }
        }
        if allowed {
            var responseUser *app.Auth = new(app.Auth);
            responseUser.Token = tokenString;
            responseUser.Expire_at = exp;
            response.Data  = responseUser;
        } else {
            response.Success = 0;
            response.Message = MsgAccountRefused;
        }
    }

    c.Data["json"] = response;
    c.ServeJSON();
}
