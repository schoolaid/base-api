package controllers

import (
	"github.com/BenMz/base_api/app"
    beego "github.com/beego/beego/v2/server/web"
)

type NestPreparer interface {
    NestPrepare()
}

type ApiController struct {
    beego.Controller
}

func (c *ApiController) Prepare() {
	if isValid, user_id, message := app.ParseJWT(c.Ctx); isValid {
		c.Data["logged_user"] = user_id;
		noteIntegratorOnParentRoute(c.Ctx)
        if a, ok := c.AppController.(NestPreparer); ok {
                a.NestPrepare()
        }
	} else {
	    response := &app.AuthResponse {
	        Success: 0,
	        Message: message,
	    }
	    c.Data["json"] = response;
        if message == app.MsgCredentialUnavailable {
            // The credential couldn't be checked (a database blip): retry, don't drop the credential.
            c.Ctx.Output.Header("Retry-After", "1")
            c.Ctx.Output.SetStatus(503)
        } else {
            c.Ctx.Output.SetStatus(401)
        }
	    c.ServeJSON();
	    return ;
	}
}